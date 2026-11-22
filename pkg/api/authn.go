package api

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	guuid "github.com/gofrs/uuid"
	"github.com/google/go-github/v62/github"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	godigest "github.com/opencontainers/go-digest"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
	githubOAuth "golang.org/x/oauth2/github"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	apiErr "zotregistry.dev/zot/v2/pkg/api/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	reqCtx "zotregistry.dev/zot/v2/pkg/requestcontext"
)

const (
	issuedAtOffset           = 5 * time.Second
	relyingPartyCookieMaxAge = 120
	// bounds a single relying party initialization, without a deadline the oidc client waits 30s
	// on an unreachable issuer, and every login for that provider waits with it.
	relyingPartyInitTimeout = 10 * time.Second
)

type AuthnMiddleware struct {
	htpasswd   *HTPasswd
	ldapClient *LDAPClient
	bearerAuth *BearerAuth
	log        log.Logger
}

type AuthSetup struct {
	Middleware   mux.MiddlewareFunc
	TokenHandler http.HandlerFunc
}

func AuthHandler(ctlr *Controller) AuthSetup {
	authnMiddleware := &AuthnMiddleware{
		htpasswd: ctlr.HTPasswd,
		log:      ctlr.Log,
	}

	authConfig := ctlr.Config.CopyAuthConfig()
	if authConfig.ShouldInitializeBearerAuth() {
		bearerAuth := NewBearerAuth(authConfig, ctlr.Log)
		authnMiddleware.bearerAuth = bearerAuth
	}

	var tokenHandler http.HandlerFunc
	if authnMiddleware.bearerAuth != nil {
		tokenHandler = authnMiddleware.bearerAuth.TokenExchangeHandler(ctlr)
	}

	return AuthSetup{
		Middleware:   authnMiddleware.tryAuthnHandlers(ctlr),
		TokenHandler: tokenHandler,
	}
}

// storedUserGroups returns the groups of a user authenticated without presenting login credentials
// (an API key or a session cookie), where the identity provider cannot be asked again. The groups
// the provider reported at the last login are read from MetaDB, and the accessControl groups are
// resolved from the current config, so removing the user from a config group takes effect at once
// instead of on the user's next login.
//
// Records stored before provider groups were kept apart mix in the config groups of that time and
// cannot be split, so their groups are ignored until the user logs in again: keeping them would let
// a revoked config group live on.
func storedUserGroups(ctx context.Context, ctlr *Controller, identity string) ([]string, error) {
	userData, err := ctlr.MetaDB.GetUserData(ctx)
	if err != nil {
		return nil, err
	}

	var groups []string

	if ctlr.Config.CopyAccessControlConfig() != nil {
		groups = NewAccessController(ctlr.Config).getUserGroups(identity)
	}

	if userData.ProviderGroupsOnly {
		groups = append(groups, userData.Groups...)
	} else if len(userData.Groups) > 0 {
		ctlr.Log.Debug().Str("identity", identity).
			Msg("ignoring stored groups saved by an older version, they are restored on the user's next login")
	}

	return groups, nil
}

func (amw *AuthnMiddleware) sessionAuthn(ctlr *Controller, userAc *reqCtx.UserAccessControl,
	response http.ResponseWriter, request *http.Request,
) (bool, error) {
	identity, ok := GetAuthUserFromRequestSession(ctlr.CookieStore, request, ctlr.Log)
	if !ok {
		// let the client know that this session is invalid/expired
		cookie := &http.Cookie{ //nolint: gosec
			Name:    "session",
			Value:   "",
			Path:    "/",
			Expires: time.Unix(0, 0),

			HttpOnly: true,
		}

		http.SetCookie(response, cookie)

		return false, nil
	}

	userAc.SetUsername(identity)
	userAc.SaveOnRequest(request)

	groups, err := storedUserGroups(request.Context(), ctlr, identity)
	if err != nil {
		ctlr.Log.Err(err).Str("identity", identity).Msg("failed to get user profile in DB")

		if errors.Is(err, zerr.ErrUserDataNotFound) {
			// we handle this case as an authentication failure, not an internal server error
			err = nil
		}

		return false, err
	}

	userAc.AddGroups(groups)
	userAc.SaveOnRequest(request)

	return true, nil
}

func (amw *AuthnMiddleware) mTLSAuthn(ctlr *Controller, userAc *reqCtx.UserAccessControl,
	request *http.Request,
) (bool, error) {
	// Check if mTLS is configured and client certificates are present
	if request.TLS == nil || len(request.TLS.PeerCertificates) == 0 {
		return false, nil
	}

	// Check if client certificate has verified chain
	verifiedChains := request.TLS.VerifiedChains
	if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
		ctlr.Log.Debug().Msg("mTLS authentication failed - user provided certificate not signed by CA")

		return false, nil
	}

	// Extract identity from certificate
	leafCert := request.TLS.PeerCertificates[0]

	// Get mTLS config from auth config
	authConfig := ctlr.Config.CopyAuthConfig()
	mtlsConfig := authConfig.GetMTLSConfig()

	identity, err := extractMTLSIdentity(leafCert, mtlsConfig)
	if err != nil || identity == "" {
		ctlr.Log.Debug().Err(err).Msg("mTLS authentication failed - could not extract identity")

		return false, nil
	}

	// Process request with mTLS identity
	var groups []string

	accessControl := ctlr.Config.CopyAccessControlConfig()
	if accessControl != nil {
		ac := NewAccessController(ctlr.Config)
		groups = ac.getUserGroups(identity)
	}

	userAc.SetUsername(identity)
	userAc.AddGroups(groups)
	userAc.SaveOnRequest(request)

	// Update user groups in MetaDB if available. A certificate carries no provider groups, and the
	// config groups are resolved again on every request, so nothing is stored (see storedUserGroups).
	if ctlr.MetaDB != nil {
		if err := ctlr.MetaDB.SetUserGroups(request.Context(), nil); err != nil {
			ctlr.Log.Error().Err(err).Str("identity", identity).Msg("failed to update user profile")

			return false, err
		}
	}

	ctlr.Log.Debug().Str("identity", identity).Msg("mTLS authentication successful")

	return true, nil
}

func (amw *AuthnMiddleware) basicAuthn(ctlr *Controller, userAc *reqCtx.UserAccessControl,
	response http.ResponseWriter, request *http.Request,
) (bool, error) {
	cookieStore := ctlr.CookieStore

	// Get auth config once to avoid multiple calls
	authConfig := ctlr.Config.CopyAuthConfig()
	if authConfig == nil {
		return false, nil
	}

	identity, passphrase, err := getUsernamePasswordBasicAuth(request)
	if err != nil {
		ctlr.Log.Error().Err(err).Msg("failed to parse authorization header")

		return false, nil
	}

	// first, HTTPPassword authN (which is local)
	htOk, _ := amw.htpasswd.Authenticate(identity, passphrase)
	if htOk {
		// Process request
		var groups []string

		accessControl := ctlr.Config.CopyAccessControlConfig()
		if accessControl != nil {
			ac := NewAccessController(ctlr.Config)
			groups = ac.getUserGroups(identity)
		}

		userAc.SetUsername(identity)
		userAc.AddGroups(groups)
		userAc.SaveOnRequest(request)

		// saved logged session only if the request comes from web (has UI session header value)
		if hasSessionHeader(request) {
			secure := ctlr.Config.UseSecureSession()
			if err := saveUserLoggedSession(cookieStore, response, request, identity, "", secure, ctlr.Log); err != nil {
				return false, err
			}
		}

		// we have already populated the request context with userAc; htpasswd has no provider
		// groups, and the config groups are resolved again on every request (see storedUserGroups)
		if err := ctlr.MetaDB.SetUserGroups(request.Context(), nil); err != nil {
			ctlr.Log.Error().Err(err).Str("identity", identity).Msg("failed to update user profile")

			return false, err
		}

		ctlr.Log.Info().Str("identity", identity).Msgf("user profile successfully set")

		return true, nil
	}

	// next, LDAP if configured (network-based which can lose connectivity). A
	// reload can enable ldap without a client existing to serve it, which
	// LoadNewConfig warns about once rather than on every request through here.
	if authConfig.IsLdapAuthEnabled() && amw.ldapClient != nil {
		ok, _, ldapgroups, err := amw.ldapClient.Authenticate(identity, passphrase)
		if ok && err == nil {
			// Process request
			var groups []string

			accessControl := ctlr.Config.CopyAccessControlConfig()
			if accessControl != nil {
				ac := NewAccessController(ctlr.Config)
				groups = ac.getUserGroups(identity)
			}

			groups = append(groups, ldapgroups...)

			userAc.SetUsername(identity)
			userAc.AddGroups(groups)
			userAc.SaveOnRequest(request)

			// saved logged session only if the request comes from web (has UI session header value)
			if hasSessionHeader(request) {
				secure := ctlr.Config.UseSecureSession()
				if err := saveUserLoggedSession(cookieStore, response, request, identity, "", secure, ctlr.Log); err != nil {
					return false, err
				}
			}

			// we have already populated the request context with userAc; only the LDAP groups are
			// stored, the config groups are resolved again on every request (see storedUserGroups)
			if err := ctlr.MetaDB.SetUserGroups(request.Context(), ldapgroups); err != nil {
				ctlr.Log.Error().Err(err).Str("identity", identity).Msg("failed to update user profile")

				return false, err
			}

			return true, nil
		}
	}

	// last try API keys
	if authConfig.IsAPIKeyEnabled() {
		return authenticateAPIKeyCredential(ctlr, userAc, request, identity, passphrase)
	}

	return false, nil
}

// apiKeyExceedsMaxLifetime reports whether the key is older than apikeyMaxLifetime.
// This also covers keys created before the cap was set, or with a longer one.
// The stored key is not changed, so raising or removing the cap restores it.
func apiKeyExceedsMaxLifetime(ctlr *Controller, request *http.Request, hashedKey string) (bool, error) {
	authConfig := ctlr.Config.CopyAuthConfig()
	if authConfig == nil || authConfig.APIKeyMaxLifetime <= 0 {
		return false, nil
	}

	userData, err := ctlr.MetaDB.GetUserData(request.Context())
	if err != nil {
		return false, err
	}

	// A missing key or creation time gives a zero CreatedAt, which is past any cap.
	createdAt := userData.APIKeys[hashedKey].CreatedAt

	return time.Now().After(createdAt.Add(authConfig.APIKeyMaxLifetime)), nil
}

func authenticateAPIKeyCredential(ctlr *Controller, userAc *reqCtx.UserAccessControl, request *http.Request,
	identity, apiKey string,
) (bool, error) {
	if !strings.HasPrefix(apiKey, constants.APIKeysPrefix) {
		if ctlr != nil {
			ctlr.Log.Error().Msg("invalid api token format")
		}

		return false, nil
	}

	if ctlr == nil || ctlr.MetaDB == nil {
		return false, zerr.ErrAPIKeyMetadataDBRequired
	}

	trimmedAPIKey := strings.TrimPrefix(apiKey, constants.APIKeysPrefix)

	hashedKey := hashUUID(trimmedAPIKey)

	storedIdentity, err := ctlr.MetaDB.GetUserAPIKeyInfo(hashedKey)
	if err != nil {
		if errors.Is(err, zerr.ErrUserAPIKeyNotFound) {
			ctlr.Log.Info().Err(err).Msgf("failed to find any user info for hashed key %s in DB", hashedKey)

			return false, nil
		}

		ctlr.Log.Error().Err(err).Msgf("failed to get user info for hashed key %s in DB", hashedKey)

		return false, err
	}

	if storedIdentity != identity {
		return false, nil
	}

	userAc.SetUsername(identity)
	userAc.SaveOnRequest(request)

	isExpired, err := ctlr.MetaDB.IsAPIKeyExpired(request.Context(), hashedKey)
	if err != nil {
		ctlr.Log.Err(err).Str("identity", identity).Msg("failed to verify if api key expired")

		return false, err
	}

	if isExpired {
		return false, nil
	}

	exceeded, err := apiKeyExceedsMaxLifetime(ctlr, request, hashedKey)
	if err != nil {
		ctlr.Log.Err(err).Str("identity", identity).Msg("failed to verify api key max lifetime")

		return false, err
	}

	if exceeded {
		ctlr.Log.Info().Str("identity", identity).Msg("api key is older than apikeyMaxLifetime")

		return false, nil
	}

	err = ctlr.MetaDB.UpdateUserAPIKeyLastUsed(request.Context(), hashedKey)
	if err != nil {
		ctlr.Log.Err(err).Str("identity", identity).Msg("failed to update user profile in DB")

		return false, err
	}

	groups, err := storedUserGroups(request.Context(), ctlr, identity)
	if err != nil {
		ctlr.Log.Err(err).Str("identity", identity).Msg("failed to get user groups in DB")

		return false, err
	}

	userAc.AddGroups(groups)
	userAc.SetAPIKeyAuthenticated()
	userAc.SaveOnRequest(request)

	return true, nil
}

func (amw *AuthnMiddleware) tryAuthnHandlers(ctlr *Controller) mux.MiddlewareFunc { //nolint: gocyclo,cyclop
	// Get auth config once to avoid multiple calls
	authConfig := ctlr.Config.CopyAuthConfig()

	// ldap and htpasswd based authN
	if authConfig.IsLdapAuthEnabled() {
		ldapConfig := authConfig.LDAP

		ctlr.LDAPClient = &LDAPClient{
			Host:               ldapConfig.Address,
			Port:               ldapConfig.Port,
			UseSSL:             !ldapConfig.Insecure,
			SkipTLS:            !ldapConfig.StartTLS,
			Base:               ldapConfig.BaseDN,
			BindDN:             ldapConfig.BindDN(),
			BindPassword:       ldapConfig.BindPassword(),
			UserGroupAttribute: ldapConfig.UserGroupAttribute, // from config
			UserAttribute:      ldapConfig.UserAttribute,
			UserFilter:         ldapConfig.UserFilter,
			InsecureSkipVerify: ldapConfig.SkipVerify,
			ServerName:         ldapConfig.Address,
			Log:                ctlr.Log,
			SubtreeSearch:      ldapConfig.SubtreeSearch,
			CACertPath:         ldapConfig.CACert,
		}

		amw.ldapClient = ctlr.LDAPClient

		if authConfig.LDAP.CACert != "" {
			caCert, err := os.ReadFile(authConfig.LDAP.CACert)
			if err != nil {
				amw.log.Panic().Err(err).Str("caCert", authConfig.LDAP.CACert).
					Msg("failed to read caCert")
			}

			caCertPool := x509.NewCertPool()

			if !caCertPool.AppendCertsFromPEM(caCert) {
				amw.log.Panic().Err(zerr.ErrBadCACert).Str("caCert", authConfig.LDAP.CACert).
					Msg("failed to read caCert")
			}

			amw.ldapClient.ClientCAs = caCertPool
		} else {
			// default to system cert pool
			caCertPool, err := x509.SystemCertPool()
			if err != nil {
				amw.log.Panic().Err(zerr.ErrBadCACert).Str("caCert", authConfig.LDAP.CACert).
					Msg("failed to get system cert pool")
			}

			amw.ldapClient.ClientCAs = caCertPool
		}
	}

	if authConfig.IsHtpasswdAuthEnabled() {
		err := amw.htpasswd.Reload(authConfig.HTPasswd.Path)
		if err != nil {
			amw.log.Panic().Err(err).Str("credsFile", authConfig.HTPasswd.Path).
				Msg("failed to open creds-file")
		}
	}

	// openid based authN
	if authConfig.IsOpenIDAuthEnabled() {
		ctlr.RelyingParties = make(map[string]*LazyRelyingParty)

		for provider := range authConfig.OpenID.Providers {
			if config.IsOpenIDSupported(provider) {
				// OIDC relying parties perform discovery against the issuer, so they are initialized
				// on first use to avoid making zot startup depend on the identity provider availability.
				ctlr.RelyingParties[provider] = NewLazyRelyingParty(newRelyingPartyOIDCFunc(ctlr.Config, provider,
					authConfig.SessionHashKey, authConfig.SessionEncryptKey, ctlr.Log))
			} else if config.IsOauth2Supported(provider) {
				rp := NewRelyingPartyGithub(ctlr.Config, provider, authConfig.SessionHashKey,
					authConfig.SessionEncryptKey, ctlr.Log)
				ctlr.RelyingParties[provider] = NewInitializedRelyingParty(rp)
			}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			if request.Method == http.MethodOptions {
				next.ServeHTTP(response, request)
				response.WriteHeader(http.StatusNoContent)

				return
			}

			isMgmtRequested := request.RequestURI == constants.FullMgmt
			isV2Requested := strings.TrimSuffix(request.URL.Path, "/") == constants.RoutePrefix
			// Docker decides whether to send stored credentials from the /v2/ ping.
			// Match both Docker registry User-Agent shapes:
			//   - dockerd's own client, including the engine WSLc runs:
			//     "docker/<version> go/... git-commit/... kernel/... os/... arch/..."
			//   - daemon-proxied tools (CLI, Compose, Buildx), which keep the
			//     "docker/<version>" prefix and add UpstreamClient(...)
			// Direct Docker CLI requests use "Docker-Client/...".
			ua := request.Header.Get("User-Agent")
			isDockerClient := strings.Contains(ua, "Docker-Client") || strings.HasPrefix(ua, "docker/")

			// Get auth config safely
			authConfig := ctlr.Config.CopyAuthConfig()
			delay := authConfig.GetFailDelay()
			realm := ctlr.Config.GetRealm()

			// Get access control config safely
			accessControlConfig := ctlr.Config.CopyAccessControlConfig()
			allowAnonymous := accessControlConfig != nil && accessControlConfig.AnonymousPolicyExists()

			// Allow anonymous access to the metrics endpoint only if configured.
			extensionsConfig := ctlr.Config.CopyExtensionsConfig()
			isMetricsRequestedWithAnonymousAccess := isAnonymousMetricsRequest(request, accessControlConfig, extensionsConfig)
			allowsUnauthenticatedRequest := isMgmtRequested || isMetricsRequestedWithAnonymousAccess || allowAnonymous

			// build user access control info
			userAc := reqCtx.NewUserAccessControl()
			// if it will not be populated by authn handlers, this represents an anonymous user
			userAc.SaveOnRequest(request)

			authenticated := false
			needsBearerChallenge := !allowsUnauthenticatedRequest ||
				(isV2Requested && accessControlConfig.HasMixedAnonymousAndAuthenticatedPolicies())

			var err error

			// Switch authentication methods based on the credential transport the client chose.
			switch {
			// Reject requests with multiple Authorization headers as a security measure.
			case hasMultipleAuthorizationHeaders(request):
				authenticated = false

			case hasBearerAuthorizationHeader(request) && amw.bearerAuth != nil:
				result, err := amw.bearerAuth.Authenticate(ctlr, userAc, request)
				if err != nil {
					response.WriteHeader(http.StatusInternalServerError)

					return
				}

				if result.authenticated {
					amCtx := NewAccessController(ctlr.Config).getAuthnMiddlewareContext(result.authnType, request)
					next.ServeHTTP(response, request.WithContext(amCtx)) //nolint:contextcheck

					return
				}

				amw.bearerAuth.writeAuthenticationFailure(response, request, result)

				return

			case hasBasicAuthorizationHeader(request) && authConfig.CanAuthenticateWithBasicCredentials():
				authenticated, err = amw.basicAuthn(ctlr, userAc, response, request)
				if !authenticated && err == nil && hasEmptyBasicAuthorizationHeader(request) &&
					allowsUnauthenticatedRequest {
					authenticated = true
				}

			// The session header is an explicit attempt to use session authentication.
			// CookieStore is only created when basic authn is enabled; without it, skip session
			// handling so open/anonymous access still works for UI clients that send
			// X-ZOT-API-CLIENT (see allowAnonymousAccess in mgmt -> zot-ui).
			case hasSessionHeader(request) && ctlr.CookieStore != nil:
				authenticated, err = amw.sessionAuthn(ctlr, userAc, response, request)
				if err != nil {
					break
				}

				// If session authentication fails, but anonymous or management access is allowed,
				// treat the request as authenticated. This fallback is necessary because the session
				// header may be present for anonymous or management requests.
				authenticated = authenticated || allowsUnauthenticatedRequest

			// Try mTLS authentication if client certificates are present.
			case ctlr.Config.IsMTLSAuthEnabled() && request.TLS != nil && len(request.TLS.PeerCertificates) > 0:
				authenticated, err = amw.mTLSAuthn(ctlr, userAc, request)

			case isAuthorizationHeaderEmpty(request) && amw.shouldChallengeWithBearer(authConfig) &&
				needsBearerChallenge:
				bearerAuthFail(response, request, authConfig, delay)

				return

			// If no auth methods enabled at all - then just authenticate anything.
			case !ctlr.Config.IsAuthnEnabled():
				authenticated = true

			// Reject Authorization credentials that were not handled by any enabled auth method.
			case !isAuthorizationHeaderEmpty(request):
				authenticated = false

			// Check anonymous / mgmt / metrics fallback for requests not handled by an enabled credential method.
			case allowsUnauthenticatedRequest:
				// Docker workaround: force 401 on /v2/ when anonymous policies coexist with
				// authenticated-only policies. Otherwise Docker treats 200 on /v2/ as "no auth"
				// and will not send stored credentials for protected repositories.
				// See: https://github.com/opencontainers/wg-auth/blob/main/docs/implementations/moby.md
				hasMixedPolicy := accessControlConfig.HasMixedAnonymousAndAuthenticatedPolicies()
				if isDockerClient && isV2Requested && hasMixedPolicy && authConfig.CanAuthenticateWithBasicCredentials() {
					authenticated = false
				} else {
					authenticated = true
				}
			}

			// If error occurred during authn process - return 500 error
			if err != nil {
				response.WriteHeader(http.StatusInternalServerError)

				return
			}

			if authenticated {
				next.ServeHTTP(response, request)
			} else {
				amw.authFail(response, request, authConfig, realm, delay)
			}
		})
	}
}

func setBearerAuthChallenge(
	response http.ResponseWriter,
	authConfig *config.AuthConfig,
	requestedAccess *ResourceAction,
) {
	if !authConfig.HasBearerChallengeConfig() {
		return
	}

	challenge := AuthChallengeError{
		realm:          authConfig.Bearer.Realm,
		service:        authConfig.Bearer.Service,
		resourceAction: requestedAccess,
	}

	response.Header().Set("WWW-Authenticate", challenge.Header())
}

func setBearerAuthChallengeForNonSessionClient(
	response http.ResponseWriter,
	request *http.Request,
	authConfig *config.AuthConfig,
	requestedAccess *ResourceAction,
) {
	if hasSessionHeader(request) {
		return
	}

	setBearerAuthChallenge(response, authConfig, requestedAccess)
}

func canonicalOrigin(parsedURL *url.URL) (string, bool) {
	if parsedURL == nil {
		return "", false
	}

	scheme := strings.ToLower(parsedURL.Scheme)
	if scheme != constants.SchemeHTTP && scheme != constants.SchemeHTTPS {
		return "", false
	}

	host := strings.ToLower(parsedURL.Hostname())
	if host == "" {
		return "", false
	}

	port := parsedURL.Port()
	if port == "" {
		if scheme == constants.SchemeHTTP {
			port = "80"
		} else {
			port = "443"
		}
	}

	return scheme + "://" + net.JoinHostPort(host, port), true
}

func canonicalOriginString(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}

	// Only accept absolute http(s) URLs for allowlist entries.
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", false
	}

	return canonicalOrigin(parsed)
}

// ValidateCallbackUI validates the callback_ui parameter used for post-login redirects.
// - Relative paths (starting with "/") are always allowed.
// - Absolute http(s) URLs are allowed only when their origin matches allowOrigins.
// It returns the validated redirect target, or "/" as fallback, or "" if the input is empty.
func ValidateCallbackUI(callbackUI string, allowOrigins []string) string {
	if callbackUI == "" {
		return ""
	}

	// Prevent header injection.
	if strings.ContainsAny(callbackUI, "\r\n") {
		return "/"
	}

	parsed, err := url.Parse(callbackUI)
	if err != nil {
		return "/"
	}

	// Reject backslash in the path — browsers may normalize /\evil.com to //evil.com
	// (open redirect). url.Parse decodes %5C, so this also covers encoded forms.
	if strings.Contains(parsed.Path, `\`) {
		return "/"
	}

	// Reject protocol-relative URLs (e.g. //evil.com/path)
	if strings.HasPrefix(callbackUI, "//") {
		return "/"
	}

	// Relative path to root (safe default).
	if parsed.Scheme == "" && parsed.Host == "" {
		if !strings.HasPrefix(callbackUI, "/") {
			return "/"
		}

		return callbackUI
	}

	// Absolute URL: only allow http(s) and only when origin is allowlisted.
	if parsed.Scheme != constants.SchemeHTTP && parsed.Scheme != constants.SchemeHTTPS {
		return "/"
	}

	if parsed.Host == "" {
		return "/"
	}

	origin, ok := canonicalOrigin(parsed)
	if !ok {
		return "/"
	}

	for _, rawAllowed := range allowOrigins {
		allowedOrigin, ok := canonicalOriginString(rawAllowed)
		if !ok {
			continue
		}

		if allowedOrigin == origin {
			return callbackUI
		}
	}

	return "/"
}

func (rh *RouteHandler) AuthURLHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()

		allowOrigins := []string{}
		if authCfg := rh.c.Config.CopyAuthConfig(); authCfg != nil {
			if authCfg.OpenID != nil {
				allowOrigins = append(allowOrigins, authCfg.OpenID.CallbackAllowOrigins...)
			}
		}

		// If an ExternalURL is configured, allow redirects back to that origin.
		if rh.c.Config.HTTP.ExternalURL != "" {
			allowOrigins = append(allowOrigins, rh.c.Config.HTTP.ExternalURL)
		}

		callbackUI := ValidateCallbackUI(query.Get(constants.CallbackUIQueryParam), allowOrigins)

		provider := query.Get("provider")

		client, ok := rh.getRelyingParty(w, r, provider)
		if !ok {
			return
		}

		/* save cookie containing state to later verify it and
		callback ui where we will redirect after openid/oauth2 logic is completed*/
		session, _ := rh.c.CookieStore.Get(r, "statecookie")

		session.Options.Secure = rh.c.Config.UseSecureSession()
		session.Options.HttpOnly = true
		session.Options.SameSite = http.SameSiteDefaultMode
		session.Options.Path = constants.CallbackBasePath

		state := uuid.New().String()

		session.Values["state"] = state
		session.Values["callback"] = callbackUI

		// let the session set its own id
		err := session.Save(r, w)
		if err != nil {
			rh.c.Log.Error().Err(err).Msg("failed to save http session")

			w.WriteHeader(http.StatusInternalServerError)

			return
		}

		stateFunc := func() string {
			return state
		}

		rp.AuthURLHandler(stateFunc, client)(w, r)
	}
}

// getRelyingParty returns the relying party of the given provider, initializing it if needed.
// If the provider is unknown or currently unavailable, it writes the error response and returns false.
func (rh *RouteHandler) getRelyingParty(w http.ResponseWriter, r *http.Request, provider string,
) (rp.RelyingParty, bool) {
	lazyRelyingParty, ok := rh.c.RelyingParties[provider]
	if !ok {
		rh.c.Log.Error().Msg("failed to authenticate due to unrecognized openid provider")

		w.WriteHeader(http.StatusBadRequest)

		return nil, false
	}

	relyingParty, err := lazyRelyingParty.Get(r.Context())
	if err != nil {
		rh.c.Log.Error().Err(err).Str("provider", provider).
			Msg("failed to authenticate due to unavailable openid provider")

		w.WriteHeader(http.StatusServiceUnavailable)

		return nil, false
	}

	return relyingParty, true
}

// LazyRelyingParty defers the creation of a relying party until it is first needed.
// A failed initialization is not cached, so it is retried on the next call.
type LazyRelyingParty struct {
	mu           sync.Mutex
	relyingParty rp.RelyingParty
	// initDone is non-nil while an initialization is in flight, and is closed when it finishes.
	initDone chan struct{}
	initErr  error
	newFn    func(ctx context.Context) (rp.RelyingParty, error)
	// initTimeout bounds a single initialization, independently of the callers' contexts.
	initTimeout time.Duration
}

func NewLazyRelyingParty(newFn func(ctx context.Context) (rp.RelyingParty, error)) *LazyRelyingParty {
	return &LazyRelyingParty{newFn: newFn, initTimeout: relyingPartyInitTimeout}
}

// NewInitializedRelyingParty wraps an already initialized relying party.
func NewInitializedRelyingParty(relyingParty rp.RelyingParty) *LazyRelyingParty {
	return &LazyRelyingParty{relyingParty: relyingParty}
}

// Get returns the relying party, initializing it if this was not successfully done before.
// Concurrent callers share a single initialization, which runs without holding the lock,
// so a slow or unreachable issuer only delays the callers which actually need it.
// The initialization is detached from the caller's cancellation, so a caller giving up
// does not abort it for the others, but it is bounded by its own timeout.
func (l *LazyRelyingParty) Get(ctx context.Context) (rp.RelyingParty, error) {
	l.mu.Lock()

	if l.relyingParty != nil {
		relyingParty := l.relyingParty
		l.mu.Unlock()

		return relyingParty, nil
	}

	done := l.initDone
	if done == nil {
		done = make(chan struct{})
		l.initDone = done

		go l.initialize(context.WithoutCancel(ctx), done)
	}

	l.mu.Unlock()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-done:
		l.mu.Lock()
		defer l.mu.Unlock()

		if l.relyingParty != nil {
			return l.relyingParty, nil
		}

		return nil, l.initErr
	}
}

// GetIfInitialized returns the relying party only if it was already initialized,
// it never contacts the issuer.
func (l *LazyRelyingParty) GetIfInitialized() (rp.RelyingParty, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.relyingParty, l.relyingParty != nil
}

func (l *LazyRelyingParty) initialize(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, l.initTimeout)
	defer cancel()

	relyingParty, err := l.newFn(ctx)
	if err == nil && relyingParty == nil {
		err = zerr.ErrOpenIDRelyingPartyNil
	}

	l.mu.Lock()
	// set the result before closing done, so waiters woken up by it observe the result.
	// Only a successful result is published, anything else is retried by the next Get.
	if err == nil {
		l.relyingParty = relyingParty
	}

	l.initErr = err
	l.initDone = nil
	l.mu.Unlock()

	close(done)
}

// newRelyingPartyOIDCFunc validates the provider configuration and returns a function
// which initializes the relying party, performing the OIDC discovery against the issuer.
func newRelyingPartyOIDCFunc(config *config.Config, provider string,
	hashKey, encryptKey []byte, log log.Logger,
) func(ctx context.Context) (rp.RelyingParty, error) {
	issuer, clientID, clientSecret, redirectURI, scopes, options := getRelyingPartyArgs(config,
		provider, hashKey, encryptKey, log)

	// Accept the ID token signing algorithms advertised by the issuer in its discovery document
	// (id_token_signing_alg_values_supported) instead of the library default of RS256, ES256 and PS256.
	// If the issuer does not advertise any, the library default is kept.
	options = append(options, rp.WithSigningAlgsFromDiscovery())

	return func(ctx context.Context) (rp.RelyingParty, error) {
		relyingParty, err := rp.NewRelyingPartyOIDC(ctx, issuer, clientID, clientSecret, redirectURI, scopes, options...)
		if err != nil {
			log.Error().Err(err).Str("provider", provider).Str("issuer", issuer).Str("redirectURI", redirectURI).
				Strs("scopes", scopes).Msg("failed to initialize new relying party oidc")

			return nil, err
		}

		return relyingParty, nil
	}
}

func NewRelyingPartyOIDC(ctx context.Context, config *config.Config, provider string,
	hashKey, encryptKey []byte, log log.Logger,
) rp.RelyingParty {
	relyingParty, err := newRelyingPartyOIDCFunc(config, provider, hashKey, encryptKey, log)(ctx)
	if err != nil {
		log.Panic().Err(err).Str("provider", provider).Msg("failed to initialize new relying party oidc")
	}

	return relyingParty
}

func NewRelyingPartyGithub(config *config.Config, provider string, hashKey, encryptKey []byte, log log.Logger,
) rp.RelyingParty {
	_, clientID, clientSecret, redirectURI, scopes,
		options := getRelyingPartyArgs(config, provider, hashKey, encryptKey, log)

	var endpoint oauth2.Endpoint

	// Use custom endpoints if provided, otherwise fallback to GitHub's endpoints
	if provider := config.HTTP.Auth.OpenID.Providers[provider]; provider.AuthURL != "" && provider.TokenURL != "" {
		endpoint = oauth2.Endpoint{
			AuthURL:  provider.AuthURL,
			TokenURL: provider.TokenURL,
		}
	} else {
		endpoint = githubOAuth.Endpoint
	}

	rpConfig := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURI,
		Scopes:       scopes,
		Endpoint:     endpoint,
	}

	relyingParty, err := rp.NewRelyingPartyOAuth(rpConfig, options...)
	if err != nil {
		log.Panic().Err(err).Str("redirectURI", redirectURI).Strs("scopes", scopes).
			Msg("failed to initialize new relying party oauth")
	}

	return relyingParty
}

// originFromConfig returns the server's base URL (scheme + host[:port], no trailing
// slash) used as the origin for OIDC redirect URIs. It prefers ExternalURL; otherwise
// it derives the origin from cfg.HTTP.Address, cfg.HTTP.Port, and cfg.HTTP.TLS. Using
// a single source for both the login redirect_uri and the logout
// post_logout_redirect_uri ensures the IdP sees matching origins.
func originFromConfig(cfg *config.Config) string {
	if trimmed := strings.TrimSuffix(cfg.HTTP.ExternalURL, "/"); trimmed != "" {
		return trimmed
	}

	scheme := constants.SchemeHTTP
	if cfg.HTTP.TLS != nil {
		scheme = constants.SchemeHTTPS
	}

	return scheme + "://" + net.JoinHostPort(cfg.HTTP.Address, cfg.HTTP.Port)
}

func getRelyingPartyArgs(cfg *config.Config, provider string, hashKey, encryptKey []byte, log log.Logger) (
	string, string, string, string, []string, []rp.Option,
) {
	if _, ok := cfg.HTTP.Auth.OpenID.Providers[provider]; !ok {
		log.Panic().Err(zerr.ErrOpenIDProviderDoesNotExist).Str("provider", provider).Msg("")
	}

	providerConfig := cfg.HTTP.Auth.OpenID.Providers[provider]
	clientID := providerConfig.ClientID
	clientSecret := providerConfig.ClientSecret

	scopes := providerConfig.Scopes
	// openid scope must be the first one in list
	if !slices.Contains(scopes, oidc.ScopeOpenID) && config.IsOpenIDSupported(provider) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}

	issuer := providerConfig.Issuer
	keyPath := providerConfig.KeyPath

	callback := constants.CallbackBasePath + "/" + provider
	redirectURI := originFromConfig(cfg) + callback

	options := []rp.Option{
		rp.WithVerifierOpts(rp.WithIssuedAtOffset(issuedAtOffset)),
	}

	cookieHandler := httphelper.NewCookieHandler(hashKey, encryptKey, httphelper.WithMaxAge(relyingPartyCookieMaxAge))

	options = append(options, rp.WithCookieHandler(cookieHandler))

	if clientSecret == "" {
		options = append(options, rp.WithPKCE(cookieHandler))
	}

	if keyPath != "" {
		options = append(options, rp.WithJWTProfile(rp.SignerFromKeyPath(keyPath)))
	}

	// The discovery document is fetched from this URL instead of <issuer>/.well-known/openid-configuration.
	// Its issuer must still match the configured one.
	if providerConfig.DiscoveryURL != "" {
		options = append(options, rp.WithCustomDiscoveryUrl(providerConfig.DiscoveryURL))
	}

	return issuer, clientID, clientSecret, redirectURI, scopes, options
}

func (amw *AuthnMiddleware) authFail(w http.ResponseWriter, r *http.Request, authConfig *config.AuthConfig,
	realm string, delay int,
) {
	if amw.shouldChallengeWithBearer(authConfig) {
		bearerAuthFail(w, r, authConfig, delay)

		return
	}

	authFail(w, r, realm, delay)
}

func (amw *AuthnMiddleware) shouldChallengeWithBearer(authConfig *config.AuthConfig) bool {
	return amw.bearerAuth != nil && authConfig.ShouldAdvertiseBearerChallenge()
}

func bearerAuthFail(w http.ResponseWriter, r *http.Request, authConfig *config.AuthConfig, delay int) {
	if !isAuthorizationHeaderEmpty(r) || hasSessionHeader(r) {
		time.Sleep(time.Duration(delay) * time.Second)
	}

	setBearerAuthChallengeForNonSessionClient(w, r, authConfig, requestedBearerResourceAction(r))

	w.Header().Set("Content-Type", "application/json")
	zcommon.WriteJSON(w, http.StatusUnauthorized, apiErr.NewError(apiErr.UNAUTHORIZED))
}

func authFail(w http.ResponseWriter, r *http.Request, realm string, delay int) {
	if !isAuthorizationHeaderEmpty(r) || hasSessionHeader(r) {
		time.Sleep(time.Duration(delay) * time.Second)
	}

	// don't send auth headers if request is coming from UI (see suppressBasicAuthChallenge)
	if !suppressBasicAuthChallenge(r) {
		setBasicAuthChallenge(w, realm)
	}

	w.Header().Set("Content-Type", "application/json")
	zcommon.WriteJSON(w, http.StatusUnauthorized, apiErr.NewError(apiErr.UNAUTHORIZED))
}

func setBasicAuthChallenge(response http.ResponseWriter, realm string) {
	if realm == "" {
		realm = "Authorization Required"
	}

	response.Header().Set("WWW-Authenticate", "Basic realm="+strconv.Quote(realm))
}

func isAnonymousMetricsRequest(request *http.Request, accessControlConfig *config.AccessControlConfig,
	extensionsConfig *extconf.ExtensionConfig,
) bool {
	prometheusConfig := extensionsConfig.GetMetricsPrometheusConfig()

	return isAuthorizationHeaderEmpty(request) &&
		slices.Contains(accessControlConfig.GetMetrics().AnonymousPolicy, constants.ReadPermission) &&
		extensionsConfig.IsMetricsEnabled() &&
		prometheusConfig != nil &&
		strings.HasPrefix(request.URL.Path, prometheusConfig.Path)
}

func hasBasicAuthorizationHeader(request *http.Request) bool {
	return hasAuthorizationScheme(request, "basic")
}

func hasEmptyBasicAuthorizationHeader(request *http.Request) bool {
	username, password, err := getUsernamePasswordBasicAuth(request)

	return err == nil && username == "" && password == ""
}

func hasBearerAuthorizationHeader(request *http.Request) bool {
	return hasAuthorizationScheme(request, "bearer")
}

func hasAuthorizationScheme(request *http.Request, scheme string) bool {
	authScheme, _, ok := splitAuthorizationHeader(request.Header.Get("Authorization"))
	if !ok {
		return false
	}

	return strings.EqualFold(authScheme, scheme)
}

func isAuthorizationHeaderEmpty(request *http.Request) bool {
	header := request.Header.Get("Authorization")

	if header == "" || (strings.ToLower(header) == "basic og==") {
		return true
	}

	return false
}

// hasMultipleAuthorizationHeaders checks if the request has multiple Authorization headers.
// This is a security concern as it could be used to bypass authentication or cause confusion.
func hasMultipleAuthorizationHeaders(request *http.Request) bool {
	authHeaders := request.Header.Values("Authorization")

	return len(authHeaders) > 1
}

func hasSessionHeader(request *http.Request) bool {
	clientHeader := request.Header.Get(constants.SessionClientHeaderName)

	return clientHeader == constants.SessionClientHeaderValue
}

// suppressBasicAuthChallenge reports whether a 401 should omit "WWW-Authenticate: Basic".
// Only the zot UI (X-ZOT-API-CLIENT: zot-ui) is exempt: it has its own login form, and a
// challenge would make the browser show its native prompt and cache credentials that take
// precedence over the session cookie (issue #4699). Every other client keeps the challenge,
// including browsers opening the GraphQL playground, Swagger UI or a /v2/ URL directly:
// they do not send the UI header, so their session cookie is ignored and the native prompt
// is their only way to authenticate. Credentials cached that way are cleared by the UI
// logout's Clear-Site-Data on HTTPS. Authentication is still enforced either way; only the
// challenge is dropped. pkg/common's authz failure writers apply the same UI-only rule.
func suppressBasicAuthChallenge(request *http.Request) bool {
	return hasSessionHeader(request)
}

func getUsernamePasswordBasicAuth(request *http.Request) (string, string, error) {
	scheme, credential, ok := splitAuthorizationHeader(request.Header.Get("Authorization"))
	if !ok || !strings.EqualFold(scheme, "basic") {
		return "", "", zerr.ErrParsingAuthHeader
	}

	return decodeBasicCredential(credential)
}

// decodeBasicCredential decodes the credential of a Basic authorization value into the username
// and password.
func decodeBasicCredential(credential string) (string, string, error) {
	decodedStr, err := base64.StdEncoding.DecodeString(credential)
	if err != nil {
		return "", "", err
	}

	pair := strings.SplitN(string(decodedStr), ":", 2) //nolint:mnd
	if len(pair) != 2 {                                //nolint:mnd
		return "", "", zerr.ErrParsingAuthHeader
	}

	identity := pair[0]
	passphrase := pair[1]

	return identity, passphrase, nil
}

func splitAuthorizationHeader(header string) (string, string, bool) {
	fields := strings.Fields(header)
	if len(fields) != 2 {
		return "", "", false
	}

	return fields[0], fields[1], true
}

func GetGithubUserInfo(ctx context.Context, client *github.Client, log log.Logger) (string, []string, error) {
	var primaryEmail string

	userEmails, _, err := client.Users.ListEmails(ctx, nil)
	if err != nil {
		log.Error().Err(err).Msg("failed to fetch github user emails")

		return "", []string{}, err
	}

	if len(userEmails) != 0 {
		for _, email := range userEmails { // should have at least one primary email, if any
			if email.GetPrimary() { // check if it's primary email
				primaryEmail = email.GetEmail()

				break
			}
		}
	}

	log.Debug().Int("emailCount", len(userEmails)).Bool("hasPrimaryEmail", primaryEmail != "").
		Msg("fetched github user emails")

	groups := []string{}

	orgsOpt := &github.ListOptions{PerPage: 100}
	for {
		orgs, resp, err := client.Organizations.List(ctx, "", orgsOpt)
		if err != nil {
			var ghErr *github.ErrorResponse

			if errors.As(err, &ghErr) && ghErr.Response != nil && ghErr.Response.StatusCode == http.StatusForbidden {
				log.Warn().Err(err).Msg("skipping github orgs: read:org scope not granted or access denied")

				break
			}

			log.Error().Err(err).Msg("failed to fetch github organizations")

			return "", []string{}, err
		}

		for _, org := range orgs {
			if org.Login != nil {
				groups = append(groups, *org.Login)
			}
		}

		log.Debug().Int("orgsInPage", len(orgs)).Int("nextPage", func() int {
			if resp == nil {
				return 0
			}

			return resp.NextPage
		}()).Msg("processed github organization page")

		if resp == nil || resp.NextPage == 0 {
			break
		}

		orgsOpt.Page = resp.NextPage
	}

	teamsOpt := &github.ListOptions{PerPage: 100}
	for {
		teams, resp, err := client.Teams.ListUserTeams(ctx, teamsOpt)
		if err != nil {
			var ghErr *github.ErrorResponse

			if errors.As(err, &ghErr) && ghErr.Response != nil && ghErr.Response.StatusCode == http.StatusForbidden {
				log.Warn().Err(err).Msg("skipping github teams: read:org scope not granted or access denied")

				break
			}

			log.Error().Err(err).Msg("failed to fetch user teams")

			return "", []string{}, err
		}

		for _, team := range teams {
			if team.Organization != nil && team.Organization.Login != nil && team.Slug != nil {
				groups = append(groups, fmt.Sprintf("%s/%s", *team.Organization.Login, *team.Slug))
			}
		}

		log.Debug().Int("teamsInPage", len(teams)).Int("nextPage", func() int {
			if resp == nil {
				return 0
			}

			return resp.NextPage
		}()).Msg("processed github team page")

		if resp == nil || resp.NextPage == 0 {
			break
		}

		teamsOpt.Page = resp.NextPage
	}

	log.Debug().Int("totalGroups", len(groups)).Msg("computed github groups for user")

	return primaryEmail, groups, nil
}

func saveUserLoggedSession(cookieStore sessions.Store, response http.ResponseWriter,
	request *http.Request, identity, provider string, secure bool, log log.Logger,
) error {
	session, _ := cookieStore.Get(request, "session")

	session.Options.Secure = secure
	session.Options.HttpOnly = true
	session.Options.SameSite = http.SameSiteDefaultMode
	session.Values["authStatus"] = true
	session.Values["user"] = identity

	if provider != "" {
		session.Values["provider"] = provider
	} else {
		delete(session.Values, "provider")
	}

	// let the session set its own id
	err := session.Save(request, response)
	if err != nil {
		log.Error().Err(err).Str("identity", identity).Msg("failed to save http session")

		return err
	}

	userInfoCookie := sessions.NewCookie("user", identity, &sessions.Options{
		Secure:   secure,
		HttpOnly: false,
		MaxAge:   cookiesMaxAge,
		SameSite: http.SameSiteDefaultMode,
		Path:     "/",
	})

	http.SetCookie(response, userInfoCookie)

	return nil
}

const (
	defaultUsernameClaim = "email"
	defaultGroupsClaim   = "groups"
)

// getOpenIDClaimMapping resolves which OIDC claims supply identity (see ClaimMapping.Username)
// and groups for a given provider.
// The third return value reports whether the identity username claim was explicitly configured
// (false means the default "email" claim is being used).
func getOpenIDClaimMapping(authConfig *config.AuthConfig, providerName string) (string, string, bool) {
	identityClaim := defaultUsernameClaim
	groupsClaim := defaultGroupsClaim
	identityConfigured := false

	if authConfig == nil || authConfig.OpenID == nil || providerName == "" {
		return identityClaim, groupsClaim, identityConfigured
	}

	providerConfig, ok := authConfig.OpenID.Providers[providerName]
	if !ok || providerConfig.ClaimMapping == nil {
		return identityClaim, groupsClaim, identityConfigured
	}

	if providerConfig.ClaimMapping.Username != "" {
		identityClaim = providerConfig.ClaimMapping.Username
		identityConfigured = true
	}

	if providerConfig.ClaimMapping.Groups != "" {
		groupsClaim = providerConfig.ClaimMapping.Groups
	}

	return identityClaim, groupsClaim, identityConfigured
}

func getOpenIDIdentity(info *oidc.UserInfo, claimName string) string {
	if info == nil {
		return ""
	}

	switch claimName {
	case "preferred_username":
		return info.PreferredUsername
	case defaultUsernameClaim:
		return info.UserInfoEmail.Email
	case "sub":
		return info.Subject
	case "name":
		return info.Name
	default:
		if val, ok := info.Claims[claimName].(string); ok {
			return val
		}
	}

	return ""
}

func appendOpenIDGroups(groups []string, claims map[string]any, claimName string) ([]string, bool) {
	switch val := claims[claimName].(type) {
	case []any:
		for _, group := range val {
			if group == nil {
				continue
			}

			if str := fmt.Sprint(group); str != "" {
				groups = append(groups, str)
			}
		}

		return groups, true
	case []string:
		for _, group := range val {
			if group != "" {
				groups = append(groups, group)
			}
		}

		return groups, true
	case string:
		if val != "" {
			groups = append(groups, val)
		}

		return groups, true
	}

	return groups, false
}

// extractOpenIDIdentity resolves identity and groups for an OIDC callback
// based on the provider's configured claim mapping. It returns the resolved
// identity string, the deduplicated/sorted groups, and a boolean reporting whether
// identity could be resolved at all (false means callers should reject).
func extractOpenIDIdentity(logger log.Logger, authConfig *config.AuthConfig, providerName string,
	info *oidc.UserInfo, idTokenClaims map[string]any,
) (string, []string, bool) {
	identityClaim, groupsClaim, identityConfigured := getOpenIDClaimMapping(authConfig, providerName)

	identity := getOpenIDIdentity(info, identityClaim)
	fellBackToDefaultClaim := false

	if identity == "" && identityConfigured && identityClaim != defaultUsernameClaim {
		fellBackToDefaultClaim = true
		configuredClaim := identityClaim
		identityClaim = defaultUsernameClaim
		identity = getOpenIDIdentity(info, identityClaim)

		logger.Warn().
			Str("provider", providerName).
			Str("claim", configuredClaim).
			Msgf("configured username claim missing or empty, falling back to %q claim", defaultUsernameClaim)
	}

	if identity == "" {
		return "", nil, false
	}

	logger.Debug().
		Str("provider", providerName).
		Str("claim", identityClaim).
		Str("identity", identity).
		Bool("fellBackToDefaultClaim", fellBackToDefaultClaim).
		Msg("extracted identity")

	var groups []string

	if info != nil {
		groups, _ = appendOpenIDGroups(groups, info.Claims, groupsClaim)
	}

	if idTokenClaims != nil {
		groups, _ = appendOpenIDGroups(groups, idTokenClaims, groupsClaim)
	}

	slices.Sort(groups)
	groups = slices.Compact(groups)

	if len(groups) == 0 {
		logger.Debug().
			Str("provider", providerName).
			Str("groupsClaim", groupsClaim).
			Str("identity", identity).
			Msg("no groups claim values found in UserInfo or ID token claims")
	}

	return identity, groups, true
}

// OAuth2Callback is the callback logic where openid/oauth2 will redirect back to our app.
func OAuth2Callback(ctlr *Controller, w http.ResponseWriter, r *http.Request, state, identity, provider string,
	groups []string,
) (string, error) {
	stateCookie, _ := ctlr.CookieStore.Get(r, "statecookie")

	stateOrigin, ok := stateCookie.Values["state"].(string)
	if !ok {
		ctlr.Log.Error().Err(zerr.ErrInvalidStateCookie).Str("component", "openID").
			Msg("failed to get 'state' cookie from request")

		return "", zerr.ErrInvalidStateCookie
	}

	if stateOrigin != state {
		ctlr.Log.Error().Err(zerr.ErrInvalidStateCookie).Str("component", "openID").
			Msg("'state' cookie differs from the actual one")

		return "", zerr.ErrInvalidStateCookie
	}

	// besides the groups received from the provider, the user is also a member of the
	// accessControl groups listing it, same as for htpasswd, LDAP and mTLS users
	providerGroups := groups

	accessControl := ctlr.Config.CopyAccessControlConfig()
	if accessControl != nil {
		ac := NewAccessController(ctlr.Config)
		groups = append(ac.getUserGroups(identity), groups...)
	}

	userAc := reqCtx.NewUserAccessControl()
	userAc.SetUsername(identity)
	userAc.AddGroups(groups)
	userAc.SaveOnRequest(r)

	// if this line has been reached, then a new session should be created
	// if the `session` key is already on the cookie, it's not a valid one
	secure := ctlr.Config.UseSecureSession()
	if err := saveUserLoggedSession(ctlr.CookieStore, w, r, identity, provider, secure, ctlr.Log); err != nil {
		return "", err
	}

	// only the provider groups are stored, the config groups are resolved again on every request
	// that relies on the stored groups (see storedUserGroups)
	if err := ctlr.MetaDB.SetUserGroups(r.Context(), providerGroups); err != nil {
		ctlr.Log.Error().Err(err).Str("identity", identity).Msg("failed to update the user profile")

		return "", err
	}

	ctlr.Log.Info().Str("identity", identity).Msg("user profile set successfully")

	// redirect to UI
	callbackUI, _ := stateCookie.Values["callback"].(string)

	return callbackUI, nil
}

func hashUUID(uuid string) string {
	// API key digests are stable metadata lookup keys; existing keys depend on
	// this exact SHA-256 encoded output.
	return godigest.FromString(uuid).Encoded()
}

/*
GetAuthUserFromRequestSession returns the authenticated user identifier
and auth status if on the request's cookie session is a logged in user.
*/
func GetAuthUserFromRequestSession(cookieStore sessions.Store, request *http.Request, log log.Logger,
) (string, bool) {
	session, err := cookieStore.Get(request, "session")
	if err != nil {
		log.Error().Err(err).Msg("failed to decode existing session")
		// expired cookie, no need to return err
		return "", false
	}

	// at this point we should have a session set on cookie.
	// if created in the earlier Get() call then user is not logged in with sessions.
	if session.IsNew {
		return "", false
	}

	authenticated := session.Values["authStatus"]
	if authenticated != true {
		log.Error().Msg("failed to get `user` session value")

		return "", false
	}

	identity, ok := session.Values["user"].(string)
	if !ok {
		log.Error().Msg("failed to get `user` session value")

		return "", false
	}

	return identity, true
}

func GenerateAPIKey(uuidGenerator guuid.Generator, log log.Logger,
) (string, string, error) {
	apiKeyBase, err := uuidGenerator.NewV4()
	if err != nil {
		log.Error().Err(err).Msg("failed to generate uuid for api key base")

		return "", "", err
	}

	apiKey := strings.ReplaceAll(apiKeyBase.String(), "-", "")

	// will be used for identifying a specific api key
	apiKeyID, err := uuidGenerator.NewV4()
	if err != nil {
		log.Error().Err(err).Msg("failed to generate uuid for api key id")

		return "", "", err
	}

	return apiKey, apiKeyID.String(), err
}

// extractIdentityFromCertificate attempts to extract identity from a specific identity attribute.
func extractIdentityFromCertificate(cert *x509.Certificate, identityAttribute string, mtlsConfig *config.MTLSConfig,
) (string, error) {
	// Normalize to lowercase for case-insensitive matching
	normalizedIdentityAttribute := strings.ToLower(strings.TrimSpace(identityAttribute))

	switch normalizedIdentityAttribute {
	case "commonname", "cn":
		if cert.Subject.CommonName == "" {
			return "", zerr.ErrNoIdentityInCommonName
		}

		return cert.Subject.CommonName, nil

	case "subject", "dn":
		return cert.Subject.String(), nil

	case "url", "uri":
		if len(cert.URIs) == 0 {
			return "", zerr.ErrNoURISANFound
		}
		idx := 0
		if mtlsConfig != nil {
			idx = mtlsConfig.URISANIndex
		}
		if idx < 0 || idx >= len(cert.URIs) {
			return "", fmt.Errorf("%w: %d", zerr.ErrURISANIndexOutOfRange, idx)
		}
		uri := cert.URIs[idx].String()

		// Apply pattern if specified
		if mtlsConfig != nil && mtlsConfig.URISANPattern != "" {
			re, err := regexp.Compile(mtlsConfig.URISANPattern)
			if err != nil {
				return "", fmt.Errorf("%w: %w", zerr.ErrInvalidURISANPattern, err)
			}
			matches := re.FindStringSubmatch(uri)
			if len(matches) < 2 {
				return "", fmt.Errorf("%w", zerr.ErrURISANPatternDidNotMatch)
			}

			return matches[1], nil // Return first capture group
		}

		return uri, nil

	case "dnsname", "dns":
		if len(cert.DNSNames) == 0 {
			return "", zerr.ErrNoDNSANFound
		}
		idx := 0
		if mtlsConfig != nil {
			idx = mtlsConfig.DNSANIndex
		}
		if idx < 0 || idx >= len(cert.DNSNames) {
			return "", fmt.Errorf("%w: %d", zerr.ErrDNSANIndexOutOfRange, idx)
		}

		return cert.DNSNames[idx], nil

	case "email", "rfc822name":
		if len(cert.EmailAddresses) == 0 {
			return "", zerr.ErrNoEmailSANFound
		}
		idx := 0
		if mtlsConfig != nil {
			idx = mtlsConfig.EmailSANIndex
		}
		if idx < 0 || idx >= len(cert.EmailAddresses) {
			return "", fmt.Errorf("%w: %d", zerr.ErrEmailSANIndexOutOfRange, idx)
		}

		return cert.EmailAddresses[idx], nil

	default:
		return "", fmt.Errorf("%w: %s", zerr.ErrUnsupportedIdentityAttribute, identityAttribute)
	}
}

// extractMTLSIdentity extracts identity from certificate using configured identity attributes with fallback chain.
func extractMTLSIdentity(cert *x509.Certificate, mtlsConfig *config.MTLSConfig) (string, error) {
	identityAttributes := []string{"CommonName"} // Default
	if mtlsConfig != nil && len(mtlsConfig.IdentityAttibutes) > 0 {
		identityAttributes = mtlsConfig.IdentityAttibutes
	}

	var cummulatedErr error

	for _, identityAttribute := range identityAttributes {
		identity, err := extractIdentityFromCertificate(cert, identityAttribute, mtlsConfig)
		if err == nil {
			return identity, nil
		}

		cummulatedErr = errors.Join(cummulatedErr, err)
	}

	return "", fmt.Errorf("no identity found in any configured identity attributes: %w", cummulatedErr)
}

func loadPublicKeyFromFile(path string) (crypto.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w, path %s", zerr.ErrCouldNotLoadPublicKey, err, path)
	}

	return loadPublicKeyFromBytes(raw)
}

func loadPublicKeyFromBytes(raw []byte) (crypto.PublicKey, error) {
	var keySet jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &keySet); err == nil {
		if len(keySet.Keys) != 1 {
			return nil, fmt.Errorf("%w: expected 1 key in JWKS, found %d", zerr.ErrCouldNotLoadPublicKey, len(keySet.Keys))
		}

		return keySet.Keys[0].Key, nil
	}

	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%w: no valid PEM data found", zerr.ErrCouldNotLoadPublicKey)
	}

	pemBytes := block.Bytes

	if cert, err := x509.ParseCertificate(pemBytes); err == nil {
		return cert.PublicKey, nil
	}

	if key, err := x509.ParsePKIXPublicKey(pemBytes); err == nil {
		return key, nil
	}

	if key, err := x509.ParsePKCS1PublicKey(pemBytes); err == nil {
		return key, nil
	}

	return nil, fmt.Errorf("%w: no valid x509 certificate or public key found", zerr.ErrCouldNotLoadPublicKey)
}
