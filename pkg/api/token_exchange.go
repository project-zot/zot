package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
)

const (
	wrappedCredentialBearerPrefix = "zot_cred_v1." //nolint:gosec // Public token marker, not a credential.
	wrappedCredentialVersion      = 1
	wrappedCredentialTypeAPIKey   = "api-key"
	// anonymousBearerToken is a public marker. Presenting it is the same privilege as
	// sending no Authorization header: later requests are authorized only by anonymousPolicy.
	anonymousBearerToken          = "zot_anon_v1" //nolint:gosec // Public token marker, not a credential.
	anonymousBearerTokenExpiresIn = int64(60)
)

type tokenExchangeCredential struct {
	Username string
	Secret   string
}

type tokenExchangeRequest struct {
	credentials []tokenExchangeCredential
	// discardedFormSecret is set when a form password or token field was present
	// but empty after trim. That attempt must not receive the anonymous marker.
	discardedFormSecret bool
	// hasLocalFormValue is set when any form field, not only the credential fields parsed
	// above, carries a Zot-owned credential; such a request must not be proxied upstream.
	hasLocalFormValue bool
}

type localOIDCTokenOwner int

const (
	localOIDCTokenOwnerNone localOIDCTokenOwner = iota
	localOIDCTokenOwnerBearer
	localOIDCTokenOwnerOpenID
)

type unverifiedJWTClaims struct {
	issuer    string
	audiences []string
}

type wrappedCredentialBearer struct {
	Version  int    `json:"v"`
	Type     string `json:"typ"`
	Username string `json:"username"`
	Secret   string `json:"secret"`
}

func normalizeTokenExchangeRequest(request *http.Request) (*tokenExchangeRequest, error) {
	tokenRequest := &tokenExchangeRequest{}

	// Use the same tolerant Basic parser as the registry routes so that
	// non-canonical whitespace (e.g. "Basic\t<cred>") is still recognized as a
	// local credential and never forwarded to an upstream token service.
	if username, password, err := getUsernamePasswordBasicAuth(request); err == nil && password != "" {
		tokenRequest.addCredential(username, password)
	}

	if token, ok := bearerTokenFromAuthHeader(request.Header.Get("Authorization")); ok {
		tokenRequest.addCredential("", token)
	}

	if request.Body == nil || request.Body == http.NoBody || !isFormURLEncoded(request.Header.Get("Content-Type")) {
		return tokenRequest, nil
	}

	bodyBytes, err := readTokenRequestFormBody(request.Body)
	if err != nil {
		return nil, err
	}

	request.Body = io.NopCloser(bytes.NewReader(bodyBytes))

	form, parseErr := url.ParseQuery(string(bodyBytes))
	if parseErr != nil {
		return nil, fmt.Errorf("%w: %w", zerr.ErrInvalidTokenProxyForm, parseErr)
	}

	for _, values := range form {
		if slices.ContainsFunc(values, isLocalCredentialValue) {
			tokenRequest.hasLocalFormValue = true
		}
	}

	formUsername := form.Get("username")
	if formUsername == "" {
		formUsername = form.Get("account")
	}

	for _, value := range form["password"] {
		tokenRequest.addFormCredential(formUsername, value)
	}

	for _, field := range []string{"id_token", "access_token", "refresh_token", "token"} {
		for _, value := range form[field] {
			tokenRequest.addFormCredential("", value)
		}
	}

	return tokenRequest, nil
}

// addFormCredential records a form secret. An empty or whitespace value is kept as
// evidence that the client supplied a credential, so the anonymous marker is not minted.
func (request *tokenExchangeRequest) addFormCredential(username, secret string) {
	if strings.TrimSpace(secret) == "" {
		request.discardedFormSecret = true

		return
	}

	request.addCredential(username, secret)
}

func (request *tokenExchangeRequest) addCredential(username, secret string) {
	credential := tokenExchangeCredential{
		Username: strings.TrimSpace(username),
		Secret:   strings.TrimSpace(secret),
	}
	if credential.Secret == "" || request.hasCredential(credential) {
		return
	}

	request.credentials = append(request.credentials, credential)
}

func (request *tokenExchangeRequest) hasCredential(credential tokenExchangeCredential) bool {
	if credential.hasAPIKeySecret() {
		return slices.Contains(request.credentials, credential)
	}

	return slices.ContainsFunc(request.credentials, func(existing tokenExchangeCredential) bool {
		return existing.Secret == credential.Secret
	})
}

func (credential tokenExchangeCredential) isAPIKey() bool {
	return credential.Username != "" && credential.hasAPIKeySecret()
}

func (credential tokenExchangeCredential) hasAPIKeySecret() bool {
	return strings.HasPrefix(credential.Secret, constants.APIKeysPrefix)
}

func (credential tokenExchangeCredential) hasWrappedCredentialSecret() bool {
	return isWrappedCredentialBearerToken(credential.Secret)
}

// isLocalCredentialSecret reports whether a secret is owned by this Zot instance
// (an API key or a Zot-issued wrapped credential) and must stay local.
func isLocalCredentialSecret(secret string) bool {
	return strings.HasPrefix(secret, constants.APIKeysPrefix) || isWrappedCredentialBearerToken(secret)
}

func isWrappedCredentialBearerToken(token string) bool {
	return strings.HasPrefix(token, wrappedCredentialBearerPrefix)
}

func readTokenRequestFormBody(body io.Reader) ([]byte, error) {
	reader := io.LimitReader(body, int64(constants.MaxTokenRequestBodySize)+1)

	bodyBytes, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}

	if len(bodyBytes) > constants.MaxTokenRequestBodySize {
		return nil, zerr.ErrTokenRequestBodyTooLarge
	}

	return bodyBytes, nil
}

func newWrappedCredentialBearerToken(username, secret string) string {
	payload, _ := json.Marshal(wrappedCredentialBearer{ //nolint:errchkjson,gosec // Fixed scalar struct.
		Version:  wrappedCredentialVersion,
		Type:     wrappedCredentialTypeAPIKey,
		Username: username,
		Secret:   secret,
	})

	return wrappedCredentialBearerPrefix + base64.RawURLEncoding.EncodeToString(payload)
}

func newWrappedCredentialTokenResponse(token string) oidcBearerTokenResponse {
	return oidcBearerTokenResponse{
		Token:       token,
		AccessToken: token,
		IssuedAt:    time.Now().UTC().Format(time.RFC3339),
	}
}

func isAnonymousBearerToken(token string) bool {
	return token == anonymousBearerToken
}

func newAnonymousBearerTokenResponse(now time.Time) oidcBearerTokenResponse {
	if now.IsZero() {
		now = time.Now()
	}

	return oidcBearerTokenResponse{
		Token:       anonymousBearerToken,
		AccessToken: anonymousBearerToken,
		ExpiresIn:   anonymousBearerTokenExpiresIn,
		IssuedAt:    now.UTC().Format(time.RFC3339),
	}
}

func wrappedCredentialFromBearerAuthHeader(header string) (wrappedCredentialBearer, bool, error) {
	token, ok := bearerTokenFromAuthHeader(header)
	if !ok || !isWrappedCredentialBearerToken(token) {
		return wrappedCredentialBearer{}, false, nil
	}

	wrapped, err := parseWrappedCredentialBearerToken(token)

	return wrapped, true, err
}

func bearerTokenFromAuthHeader(header string) (string, bool) {
	scheme, token, ok := splitAuthorizationHeader(header)
	if !ok || !strings.EqualFold(scheme, "bearer") {
		return "", false
	}

	return token, true
}

// requestHasLocalCredential reports whether the request carries a Zot-owned
// credential (an API key or a Zot-issued wrapped credential) in the Authorization
// header, or as any query parameter or header value. This is a defense-in-depth
// guard for the upstream token proxy, which forwards query parameters and headers
// as they are: even if a credential is sent in a way the local exchange parsing
// does not recognize, it must never be forwarded to a third-party token service.
// Form bodies are covered by normalizeTokenExchangeRequest, and other bodies are
// never proxied.
func requestHasLocalCredential(request *http.Request) bool {
	if _, password, err := getUsernamePasswordBasicAuth(request); err == nil && isLocalCredentialSecret(password) {
		return true
	}

	token, ok := bearerTokenFromAuthHeader(request.Header.Get("Authorization"))
	if ok && isLocalCredentialSecret(token) {
		return true
	}

	for _, values := range request.URL.Query() {
		if slices.ContainsFunc(values, isLocalCredentialValue) {
			return true
		}
	}

	for _, values := range request.Header {
		if slices.ContainsFunc(values, isLocalCredentialValue) {
			return true
		}
	}

	return false
}

// isLocalCredentialValue reports whether a free-form request value is a Zot-owned
// credential, either on its own or after an auth scheme ("Bearer zak_...", or a
// Basic credential whose password is one). Only whole values are matched: "_" is a
// base64url character, so searching for the prefix inside values would also match
// random upstream tokens. The scheme is split off the way the Authorization header
// is (any whitespace, so "Bearer\tzak_..." matches too), since the proxy forwards
// these values unchanged and an upstream may parse them the same way.
func isLocalCredentialValue(value string) bool {
	value = strings.TrimSpace(value)
	if isLocalCredentialSecret(value) {
		return true
	}

	scheme, credential, ok := splitAuthorizationHeader(value)
	if !ok {
		return false
	}

	if isLocalCredentialSecret(credential) {
		return true
	}

	if !strings.EqualFold(scheme, "basic") {
		return false
	}

	_, password, err := decodeBasicCredential(credential)

	return err == nil && isLocalCredentialSecret(password)
}

func parseWrappedCredentialBearerToken(token string) (wrappedCredentialBearer, error) {
	encoded := strings.TrimPrefix(token, wrappedCredentialBearerPrefix)
	if encoded == "" || len(encoded) > constants.MaxTokenRequestBodySize {
		return wrappedCredentialBearer{}, zerr.ErrInvalidWrappedBearerCredential
	}

	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return wrappedCredentialBearer{}, fmt.Errorf("%w: %w", zerr.ErrInvalidWrappedBearerCredential, err)
	}

	var wrapped wrappedCredentialBearer
	if err := json.Unmarshal(payload, &wrapped); err != nil {
		return wrappedCredentialBearer{}, fmt.Errorf("%w: %w", zerr.ErrInvalidWrappedBearerCredential, err)
	}

	if wrapped.Version != wrappedCredentialVersion || wrapped.Type == "" ||
		wrapped.Username == "" || wrapped.Secret == "" {
		return wrappedCredentialBearer{}, zerr.ErrInvalidWrappedBearerCredential
	}

	return wrapped, nil
}

func localOIDCTokenOwnerForCredential(credential string, authConfig *config.AuthConfig) localOIDCTokenOwner {
	claims, ok := parseUnverifiedJWTClaims(credential)
	if !ok {
		return localOIDCTokenOwnerNone
	}

	if bearerOIDCOwnsClaims(claims, authConfig) {
		return localOIDCTokenOwnerBearer
	}

	if openIDOwnsClaims(claims, authConfig) {
		return localOIDCTokenOwnerOpenID
	}

	return localOIDCTokenOwnerNone
}

func parseUnverifiedJWTClaims(token string) (unverifiedJWTClaims, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return unverifiedJWTClaims{}, false
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return unverifiedJWTClaims{}, false
	}

	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()

	rawClaims := map[string]any{}
	if err := decoder.Decode(&rawClaims); err != nil {
		return unverifiedJWTClaims{}, false
	}

	issuer, _ := rawClaims["iss"].(string)
	audiences := audiencesFromClaim(rawClaims["aud"])
	if issuer == "" || len(audiences) == 0 {
		return unverifiedJWTClaims{}, false
	}

	return unverifiedJWTClaims{issuer: issuer, audiences: audiences}, true
}

func audiencesFromClaim(rawAudience any) []string {
	switch audience := rawAudience.(type) {
	case string:
		if audience != "" {
			return []string{audience}
		}
	case []string:
		return slices.DeleteFunc(slices.Clone(audience), func(value string) bool { return value == "" })
	case []any:
		audiences := make([]string, 0, len(audience))
		for _, value := range audience {
			if str, ok := value.(string); ok && str != "" {
				audiences = append(audiences, str)
			}
		}

		return audiences
	}

	return nil
}

func bearerOIDCOwnsClaims(claims unverifiedJWTClaims, authConfig *config.AuthConfig) bool {
	if authConfig == nil || authConfig.Bearer == nil {
		return false
	}

	for _, provider := range authConfig.Bearer.OIDC {
		if provider.Issuer == claims.issuer && intersects(claims.audiences, provider.Audiences) {
			return true
		}
	}

	return false
}

func openIDOwnsClaims(claims unverifiedJWTClaims, authConfig *config.AuthConfig) bool {
	if authConfig == nil || authConfig.OpenID == nil {
		return false
	}

	for providerName, provider := range authConfig.OpenID.Providers {
		if !config.IsOpenIDSupported(providerName) {
			continue
		}

		if provider.Issuer == claims.issuer &&
			provider.ClientID != "" &&
			slices.Contains(claims.audiences, provider.ClientID) {
			return true
		}
	}

	return false
}

func intersects(left, right []string) bool {
	for _, lval := range left {
		if slices.Contains(right, lval) {
			return true
		}
	}

	return false
}

func newOIDCBearerTokenResponse(token string, claims map[string]any, now time.Time) oidcBearerTokenResponse {
	expiresIn := int64(0)
	if now.IsZero() {
		now = time.Now()
	}

	if expiresAt, ok := unixTimeClaim(claims["exp"]); ok {
		expiresIn = max(int64(time.Unix(expiresAt, 0).Sub(now).Seconds()), 0)
	}

	issuedAt := ""
	if issuedAtUnix, ok := unixTimeClaim(claims["iat"]); ok {
		issuedAt = time.Unix(issuedAtUnix, 0).UTC().Format(time.RFC3339)
	}

	return oidcBearerTokenResponse{
		Token:       token,
		AccessToken: token,
		ExpiresIn:   expiresIn,
		IssuedAt:    issuedAt,
	}
}

func unixTimeClaim(value any) (int64, bool) {
	switch typed := value.(type) {
	case json.Number:
		if parsed, err := typed.Int64(); err == nil {
			return parsed, true
		}

		if parsed, err := strconv.ParseFloat(typed.String(), 64); err == nil {
			return int64(parsed), true
		}
	case float64:
		return int64(typed), true
	case float32:
		return int64(typed), true
	case int64:
		return typed, true
	case int:
		return int64(typed), true
	case string:
		if parsed, err := strconv.ParseInt(typed, 10, 64); err == nil {
			return parsed, true
		}
	}

	return 0, false
}
