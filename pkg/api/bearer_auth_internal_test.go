package api

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/mux"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	apiErr "zotregistry.dev/zot/v2/pkg/api/errors"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	reqCtx "zotregistry.dev/zot/v2/pkg/requestcontext"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

var errTestTokenProxyRead = errors.New("test token proxy read error")

type errTokenProxyReadCloser struct{}

func (errTokenProxyReadCloser) Read(_ []byte) (int, error) {
	return 0, errTestTokenProxyRead
}

func (errTokenProxyReadCloser) Close() error {
	return nil
}

func newTestBearerAuth(bearerConfig *config.BearerConfig) *BearerAuth {
	if bearerConfig != nil && len(bearerConfig.OIDC) == 0 {
		bearerConfig.OIDC = []config.BearerOIDCConfig{{Issuer: "https://issuer.example.com", Audiences: []string{"zot"}}}
	}

	authConfig := &config.AuthConfig{Bearer: bearerConfig}

	return &BearerAuth{
		authConfig:   authConfig,
		bearerConfig: bearerConfig,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}
}

func TestNewBearerAuthWithoutBearerConfig(t *testing.T) {
	t.Parallel()

	bearerAuth := NewBearerAuth(&config.AuthConfig{}, log.NewTestLogger())
	if bearerAuth == nil {
		t.Fatal("expected bearer auth")
	}

	if bearerAuth.TokenExchangeHandler(nil) != nil {
		t.Fatal("expected no token exchange handler without OIDC")
	}
}

func TestNewBearerAuthInvalidCertPanics(t *testing.T) {
	t.Parallel()

	certPath := filepath.Join(t.TempDir(), "invalid.pem")
	if err := os.WriteFile(certPath, []byte("invalid"), 0o600); err != nil {
		t.Fatalf("failed to write invalid cert: %v", err)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for invalid bearer cert")
		}
	}()

	NewBearerAuth(&config.AuthConfig{Bearer: &config.BearerConfig{Cert: certPath}}, log.NewTestLogger())
}

func TestBearerAuthMiddlewareBypassesMgmtWithoutCredentials(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{Bearer: &config.BearerConfig{Realm: "realm", Service: "service"}}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}

	called := false
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		called = true
		response.WriteHeader(http.StatusAccepted)
	})

	request := httptest.NewRequest(http.MethodGet, constants.FullMgmt, nil)
	response := httptest.NewRecorder()
	bearerAuth.Middleware(ctlr)(next).ServeHTTP(response, request)

	if !called {
		t.Fatal("expected next handler to be called")
	}

	if response.Code != http.StatusAccepted {
		t.Fatalf("expected status %d, got %d", http.StatusAccepted, response.Code)
	}
}

func TestBearerAuthMiddlewareDefaultsUnknownMethodsToPull(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{Bearer: &config.BearerConfig{Realm: "realm", Service: "service"}}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}

	request := httptest.NewRequest(http.MethodTrace, "/v2/repo/manifests/latest", nil)
	request = mux.SetURLVars(request, map[string]string{"name": "repo"})
	response := httptest.NewRecorder()
	bearerAuth.Middleware(ctlr)(http.NotFoundHandler()).ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
	}

	if !strings.Contains(response.Header().Get("WWW-Authenticate"), "scope=\"repository:repo:pull\"") {
		t.Fatalf("expected pull challenge, got %q", response.Header().Get("WWW-Authenticate"))
	}
}

func TestBearerAuthChallengesInvalidTokens(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	expiredToken, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, ClaimsWithAccess{
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
		IssuedAt:  jwt.NewNumericDate(time.Now().Add(-time.Hour)),
		Access:    []ResourceAccess{{Type: "repository", Name: "repo", Actions: []string{"pull", "push"}}},
	}).SignedString(privateKey)
	if err != nil {
		t.Fatal(err)
	}

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{Bearer: &config.BearerConfig{Realm: "realm", Service: "service"}}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}
	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          ctlr.Log,
		traditional: NewBearerAuthorizer("realm", "service", func(context.Context, *jwt.Token) (any, error) {
			return publicKey, nil
		}),
	}
	authn := &AuthnMiddleware{bearerAuth: bearerAuth, log: ctlr.Log}

	middlewares := map[string]mux.MiddlewareFunc{
		"bearer only":   bearerAuth.Middleware(ctlr),
		"combined auth": authn.tryAuthnHandlers(ctlr),
	}

	for name, middleware := range middlewares {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			serve := func(authorization string) *httptest.ResponseRecorder {
				request := httptest.NewRequest(http.MethodPatch, "/v2/repo/blobs/uploads/session", nil)
				request = mux.SetURLVars(request, map[string]string{"name": "repo"})
				request.Header.Set("Authorization", authorization)
				response := httptest.NewRecorder()

				middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Fatal("expected protected handler not to be called")
				})).ServeHTTP(response, request)

				return response
			}

			response := serve("Bearer " + expiredToken)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
			}

			wantChallenge := `Bearer realm="realm",service="service",scope="repository:repo:push",error="invalid_token"`
			if challenge := response.Header().Get("WWW-Authenticate"); challenge != wantChallenge {
				t.Fatalf("expected challenge %q, got %q", wantChallenge, challenge)
			}

			if !strings.Contains(response.Body.String(), apiErr.UNAUTHORIZED.String()) {
				t.Fatalf("expected %s error, got %s", apiErr.UNAUTHORIZED.String(), response.Body.String())
			}
		})
	}

	t.Run("a credential that is not a bearer token is not challenged", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodGet, "/v2/repo/manifests/latest", nil)
		request = mux.SetURLVars(request, map[string]string{"name": "repo"})
		request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:pass")))
		response := httptest.NewRecorder()

		bearerAuth.Middleware(ctlr)(http.NotFoundHandler()).ServeHTTP(response, request)

		if response.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
		}

		if challenge := response.Header().Get("WWW-Authenticate"); challenge != "" {
			t.Fatalf("expected no challenge, got %q", challenge)
		}
	})
}

func TestRequestedBearerResourceActionBaseRoute(t *testing.T) {
	t.Parallel()

	request := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	if action := requestedBearerResourceAction(request); action != nil {
		t.Fatalf("expected no resource action for base route, got %#v", action)
	}

	request = httptest.NewRequest(http.MethodGet, "/v2/?n=10", nil)
	if action := requestedBearerResourceAction(request); action != nil {
		t.Fatalf("expected no resource action for base route with query, got %#v", action)
	}

	request = httptest.NewRequest(http.MethodGet, "/v2/_oci/ext/discover", nil)
	if action := requestedBearerResourceAction(request); action != nil {
		t.Fatalf("expected no resource action without repository route variable, got %#v", action)
	}
}

func TestBearerAuthMiddlewareRejectsInvalidWrappedCredential(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}

	called := false
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		called = true
		response.WriteHeader(http.StatusAccepted)
	})

	request := httptest.NewRequest(http.MethodGet, "/v2/repo/manifests/latest", nil)
	request = mux.SetURLVars(request, map[string]string{"name": "repo"})
	request.Header.Set("Authorization", "Bearer "+wrappedCredentialBearerPrefix+"not-base64!")
	response := httptest.NewRecorder()

	bearerAuth.Middleware(ctlr)(next).ServeHTTP(response, request)

	if called {
		t.Fatal("expected protected handler not to be called")
	}

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
	}

	if !strings.Contains(response.Header().Get("WWW-Authenticate"), "scope=\"repository:repo:pull\"") {
		t.Fatalf("expected pull challenge, got %q", response.Header().Get("WWW-Authenticate"))
	}
}

func TestBearerAuthMiddlewareSuppressesWrappedCredentialChallengeForSessionClient(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}

	called := false
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		called = true
		response.WriteHeader(http.StatusAccepted)
	})

	request := httptest.NewRequest(http.MethodGet, "/v2/repo/manifests/latest", nil)
	request = mux.SetURLVars(request, map[string]string{"name": "repo"})
	request.Header.Set("Authorization", "Bearer "+wrappedCredentialBearerPrefix+"not-base64!")
	request.Header.Set(constants.SessionClientHeaderName, constants.SessionClientHeaderValue)
	response := httptest.NewRecorder()

	bearerAuth.Middleware(ctlr)(next).ServeHTTP(response, request)

	if called {
		t.Fatal("expected protected handler not to be called")
	}

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
	}

	if challenge := response.Header().Get("WWW-Authenticate"); challenge != "" {
		t.Fatalf("expected no challenge for session client, got %q", challenge)
	}
}

func TestBearerAuthMiddlewareHandlesAPIKeyErrors(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetUserAPIKeyInfoFn: func(hashedKey string) (string, error) {
				return "", errors.New("metadata unavailable")
			},
		},
	}

	called := false
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		called = true
		response.WriteHeader(http.StatusAccepted)
	})

	token := newWrappedCredentialBearerToken("alice", constants.APIKeysPrefix+"key")
	request := httptest.NewRequest(http.MethodGet, "/v2/repo/manifests/latest", nil)
	request = mux.SetURLVars(request, map[string]string{"name": "repo"})
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()

	bearerAuth.Middleware(ctlr)(next).ServeHTTP(response, request)

	if called {
		t.Fatal("expected protected handler not to be called")
	}

	if response.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d, got %d", http.StatusInternalServerError, response.Code)
	}
}

func TestBearerAuthMiddlewareRejectsMissingMetadataDBForAPIKey(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}

	called := false
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		called = true
		response.WriteHeader(http.StatusAccepted)
	})

	token := newWrappedCredentialBearerToken("alice", constants.APIKeysPrefix+"key")
	request := httptest.NewRequest(http.MethodGet, "/v2/repo/manifests/latest", nil)
	request = mux.SetURLVars(request, map[string]string{"name": "repo"})
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()

	bearerAuth.Middleware(ctlr)(next).ServeHTTP(response, request)

	if called {
		t.Fatal("expected protected handler not to be called")
	}

	if response.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d, got %d", http.StatusInternalServerError, response.Code)
	}
}

func TestAPIKeyTokenExchangeRejectsInvalidLocalCredential(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetUserAPIKeyInfoFn: func(hashedKey string) (string, error) {
				return "", zerr.ErrUserAPIKeyNotFound
			},
		},
	}

	request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
	request.SetBasicAuth("alice", constants.APIKeysPrefix+"missing")
	response := httptest.NewRecorder()

	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	handler(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
	}
}

func TestAPIKeyTokenExchangeRejectsAPIKeySecretWithoutUsername(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:   "/token",
				Service: "upstream",
			},
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}

	request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
	request.SetBasicAuth("", constants.APIKeysPrefix+"secret")
	response := httptest.NewRecorder()

	handler := bearerAuth.TokenExchangeHandler(nil)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	handler(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
	}
}

func TestTokenExchangeDoesNotProxyWrappedCredentialBearerTokens(t *testing.T) {
	var upstreamCalls atomic.Int32

	proxyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		response.WriteHeader(http.StatusTeapot)
	}))
	defer proxyServer.Close()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             proxyServer.URL + "/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(nil)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	token := newWrappedCredentialBearerToken("alice", constants.APIKeysPrefix+"secret")
	tests := []struct {
		name    string
		request *http.Request
	}{
		{
			name:    "authorization bearer header",
			request: httptest.NewRequest(http.MethodGet, constants.TokenPath, nil),
		},
		{
			name:    "basic password",
			request: httptest.NewRequest(http.MethodGet, constants.TokenPath, nil),
		},
		{
			name: "form password",
			request: httptest.NewRequest(http.MethodPost, constants.TokenPath,
				strings.NewReader("username=alice&password="+token)),
		},
		{
			name: "form token",
			request: httptest.NewRequest(http.MethodPost, constants.TokenPath,
				strings.NewReader("token="+token)),
		},
	}
	tests[0].request.Header.Set("Authorization", "Bearer "+token)
	tests[1].request.SetBasicAuth("alice", token)
	tests[2].request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tests[3].request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			callsBefore := upstreamCalls.Load()
			response := httptest.NewRecorder()

			handler(response, test.request)

			if response.Code != http.StatusUnauthorized {
				t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
			}

			if calls := upstreamCalls.Load(); calls != callsBefore {
				t.Fatalf("expected wrapped credential to stay local, upstream calls changed from %d to %d",
					callsBefore, calls)
			}
		})
	}
}

func TestTokenExchangeDoesNotProxyLocalBearerAuthorizationCredentials(t *testing.T) {
	t.Parallel()

	const issuer = "https://issuer.example.com"
	const audience = "zot"

	var upstreamCalls atomic.Int32

	proxyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		response.WriteHeader(http.StatusTeapot)
	}))
	defer proxyServer.Close()

	authConfig := &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
			OIDC: config.BearerOIDCConfigs{{
				Issuer:    issuer,
				Audiences: []string{audience},
			}},
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             proxyServer.URL + "/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		},
	}
	bearerAuth := &BearerAuth{
		authConfig:   authConfig,
		bearerConfig: authConfig.Bearer,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}
	handler := bearerAuth.TokenExchangeHandler(nil)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	tests := []struct {
		name  string
		token string
	}{
		{name: "api key", token: constants.APIKeysPrefix + "secret"},
		{name: "local bearer oidc jwt", token: testJWT(map[string]any{"iss": issuer, "aud": []string{audience}})},
		{name: "wrapped api key bearer", token: newWrappedCredentialBearerToken("alice", constants.APIKeysPrefix+"secret")},
	}

	for _, test := range tests {
		test := test

		t.Run(test.name, func(t *testing.T) {
			callsBefore := upstreamCalls.Load()
			request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
			request.Header.Set("Authorization", "Bearer "+test.token)
			response := httptest.NewRecorder()

			handler(response, request)

			if response.Code != http.StatusUnauthorized {
				t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
			}

			if calls := upstreamCalls.Load(); calls != callsBefore {
				t.Fatalf("expected local bearer credential not to be proxied, upstream calls changed from %d to %d",
					callsBefore, calls)
			}
		})
	}
}

// A Zot-owned credential must not reach the upstream token service through any channel the
// proxy forwards: query parameters, form fields, headers, cookies or raw bodies.
func TestTokenExchangeDoesNotProxyLocalCredentialsInOtherChannels(t *testing.T) {
	t.Parallel()

	type upstreamRequest struct {
		header http.Header
		query  string
		body   string
	}

	upstreamRequests := make(chan upstreamRequest, 16)

	proxyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		upstreamRequests <- upstreamRequest{request.Header.Clone(), request.URL.RawQuery, string(body)}

		http.SetCookie(response, &http.Cookie{Name: "session", Value: "upstream-cookie"})
		response.WriteHeader(http.StatusOK)
	}))
	defer proxyServer.Close()

	authConfig := &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
			OIDC: config.BearerOIDCConfigs{{
				Issuer:    "https://issuer.example.com",
				Audiences: []string{"zot"},
			}},
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             proxyServer.URL + "/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		},
	}
	bearerAuth := &BearerAuth{
		authConfig:   authConfig,
		bearerConfig: authConfig.Bearer,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}

	handler := bearerAuth.TokenExchangeHandler(nil)
	apiKey := constants.APIKeysPrefix + "CANARYSECRET123"
	wrapped := newWrappedCredentialBearerToken("alice", apiKey)

	send := func(method, query, contentType, body string, headers map[string]string) *httptest.ResponseRecorder {
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}

		request := httptest.NewRequest(method, constants.TokenPath+"?"+query, reader)
		if contentType != "" {
			request.Header.Set("Content-Type", contentType)
		}

		for key, value := range headers {
			request.Header.Set(key, value)
		}

		// Drop what an earlier failed subtest left behind, so failures do not cascade.
		for len(upstreamRequests) > 0 {
			<-upstreamRequests
		}

		response := httptest.NewRecorder()
		handler(response, request)

		return response
	}

	notProxied := func(t *testing.T, response *httptest.ResponseRecorder, status int) {
		t.Helper()

		if response.Code != status {
			t.Fatalf("expected status %d, got %d", status, response.Code)
		}

		select {
		case got := <-upstreamRequests:
			t.Fatalf("expected no upstream request, got %+v", got)
		default:
		}
	}

	proxied := func(t *testing.T, response *httptest.ResponseRecorder) upstreamRequest {
		t.Helper()

		if response.Code != http.StatusOK {
			t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
		}

		select {
		case got := <-upstreamRequests:
			return got
		default:
			t.Fatal("expected the request to be proxied upstream")
		}

		return upstreamRequest{}
	}

	// Subtests share the upstream channel, so they run sequentially.
	t.Run("query parameter", func(t *testing.T) {
		notProxied(t, send(http.MethodGet, "account=alice&password="+apiKey, "", "", nil), http.StatusUnauthorized)
	})

	t.Run("wrapped credential in query", func(t *testing.T) {
		notProxied(t, send(http.MethodGet, "token="+wrapped, "", "", nil), http.StatusUnauthorized)
	})

	t.Run("unparsed form field", func(t *testing.T) {
		notProxied(t, send(http.MethodPost, "", "application/x-www-form-urlencoded",
			"grant_type=client_credentials&client_secret="+apiKey, nil), http.StatusUnauthorized)
	})

	t.Run("custom header", func(t *testing.T) {
		notProxied(t, send(http.MethodGet, "", "", "", map[string]string{"X-Custom": apiKey}), http.StatusUnauthorized)
	})

	t.Run("custom header with auth scheme", func(t *testing.T) {
		notProxied(t, send(http.MethodGet, "", "", "", map[string]string{"X-Custom": "Bearer " + wrapped}),
			http.StatusUnauthorized)
	})

	t.Run("custom header with tab after auth scheme", func(t *testing.T) {
		notProxied(t, send(http.MethodGet, "", "", "", map[string]string{"X-Custom": "Bearer\t" + apiKey}),
			http.StatusUnauthorized)
	})

	t.Run("custom header with basic credential", func(t *testing.T) {
		basic := base64.StdEncoding.EncodeToString([]byte("alice:" + apiKey))
		notProxied(t, send(http.MethodGet, "", "", "", map[string]string{"X-Custom": "Basic " + basic}),
			http.StatusUnauthorized)
	})

	t.Run("json body", func(t *testing.T) {
		notProxied(t, send(http.MethodPost, "", "application/json", `{"password":"`+apiKey+`"}`, nil),
			http.StatusUnsupportedMediaType)
	})

	t.Run("cookies stay on zot's origin", func(t *testing.T) {
		response := send(http.MethodGet, "scope=repository:app:pull", "", "",
			map[string]string{"Cookie": "session=ZOT-SESSION-SECRET"})

		got := proxied(t, response)
		if got.header.Get("Cookie") != "" {
			t.Fatalf("expected the zot session cookie not to be forwarded, got %q", got.header.Get("Cookie"))
		}

		if setCookie := response.Header().Get("Set-Cookie"); setCookie != "" {
			t.Fatalf("expected the upstream cookie not to be relayed, got %q", setCookie)
		}
	})

	t.Run("upstream credentials are still forwarded", func(t *testing.T) {
		// "zak_" inside a value is not a zot credential: only whole values are matched.
		upstreamToken := "eyJhbGciOi.payload_zak_tail.sig"

		got := proxied(t, send(http.MethodPost, "scope=repository:app:pull", "application/x-www-form-urlencoded",
			"grant_type=refresh_token&refresh_token="+upstreamToken, map[string]string{
				"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("extuser:upstream-pw")),
			}))

		if !strings.Contains(got.body, "refresh_token="+upstreamToken) {
			t.Fatalf("expected the upstream refresh token to be forwarded, got body %q", got.body)
		}

		if !strings.HasPrefix(got.header.Get("Authorization"), "Basic ") {
			t.Fatalf("expected the upstream Basic credential to be forwarded, got %q", got.header.Get("Authorization"))
		}
	})
}

func TestTokenExchangeDoesNotProxyLocalBasicAuthorizationCredentials(t *testing.T) {
	t.Parallel()

	var upstreamCalls atomic.Int32

	proxyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		response.WriteHeader(http.StatusTeapot)
	}))
	defer proxyServer.Close()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             proxyServer.URL + "/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetUserAPIKeyInfoFn:        func(_ string) (string, error) { return "alice", nil },
			IsAPIKeyExpiredFn:          func(_ context.Context, _ string) (bool, error) { return false, nil },
			UpdateUserAPIKeyLastUsedFn: func(_ context.Context, _ string) error { return nil },
			GetUserDataFn:              func(_ context.Context) (mTypes.UserData, error) { return mTypes.UserData{}, nil },
		},
	}

	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	// The registry accepts tab- and extra-space-separated Basic credentials, so the
	// token exchange must treat them as local credentials too and never proxy them.
	credential := base64.StdEncoding.EncodeToString([]byte("alice:" + constants.APIKeysPrefix + "secret"))
	for _, header := range []string{"Basic\t" + credential, "Basic  " + credential} {
		t.Run(header, func(t *testing.T) {
			callsBefore := upstreamCalls.Load()
			request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
			request.Header.Set("Authorization", header)
			response := httptest.NewRecorder()

			handler(response, request)

			if response.Code != http.StatusOK {
				t.Fatalf("expected status %d, got %d: %s", http.StatusOK, response.Code, response.Body.String())
			}

			var tokenResponse oidcBearerTokenResponse
			if err := json.Unmarshal(response.Body.Bytes(), &tokenResponse); err != nil {
				t.Fatalf("failed to decode token response: %v", err)
			}

			if !isWrappedCredentialBearerToken(tokenResponse.Token) {
				t.Fatalf("expected wrapped credential token, got %q", tokenResponse.Token)
			}

			if calls := upstreamCalls.Load(); calls != callsBefore {
				t.Fatalf("expected local api key not to be proxied, upstream calls changed from %d to %d", callsBefore, calls)
			}
		})
	}
}

func TestIsLocalCredentialValue(t *testing.T) {
	t.Parallel()

	apiKey := constants.APIKeysPrefix + "secret"
	wrapped := newWrappedCredentialBearerToken("alice", apiKey)
	basic := func(userPass string) string { return base64.StdEncoding.EncodeToString([]byte(userPass)) }

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "bare api key", value: apiKey, want: true},
		{name: "bare wrapped credential", value: wrapped, want: true},
		{name: "space after scheme", value: "Bearer " + apiKey, want: true},
		{name: "tab after scheme", value: "Bearer\t" + apiKey, want: true},
		{name: "extra whitespace", value: " Bearer \t " + wrapped + "\t", want: true},
		{name: "basic api key", value: "Basic " + basic("alice:"+apiKey), want: true},
		{name: "tab-separated basic api key", value: "Basic\t" + basic("alice:"+apiKey), want: true},
		{name: "lowercase basic scheme", value: "basic " + basic("alice:"+apiKey), want: true},
		{name: "upstream basic credential", value: "Basic " + basic("alice:upstream-password")},
		{name: "basic without password separator", value: "Basic " + basic(apiKey)},
		{name: "basic scheme with a raw api key", value: "Basic " + apiKey, want: true},
		{name: "basic with invalid base64", value: "Basic not-base64!"},
		{name: "upstream bearer token", value: "Bearer upstream-token"},
		{name: "prefix inside a value", value: "abc" + apiKey},
		{name: "empty"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := isLocalCredentialValue(test.value); got != test.want {
				t.Fatalf("isLocalCredentialValue(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestRequestHasLocalCredential(t *testing.T) {
	t.Parallel()

	basicCredential := base64.StdEncoding.EncodeToString([]byte("alice:" + constants.APIKeysPrefix + "secret"))
	wrapped := newWrappedCredentialBearerToken("alice", constants.APIKeysPrefix+"secret")

	tests := []struct {
		name   string
		header string
		want   bool
	}{
		{name: "canonical basic api key", header: "Basic " + basicCredential, want: true},
		{name: "tab-separated basic api key", header: "Basic\t" + basicCredential, want: true},
		{name: "extra space basic api key", header: "Basic  " + basicCredential, want: true},
		{name: "bearer api key", header: "Bearer " + constants.APIKeysPrefix + "secret", want: true},
		{name: "wrapped credential bearer", header: "Bearer " + wrapped, want: true},
		{name: "upstream bearer token", header: "Bearer upstream-token"},
		{name: "upstream basic credential", header: "Basic " +
			base64.StdEncoding.EncodeToString([]byte("alice:upstream-password"))},
		{name: "no credentials"},
	}

	for _, test := range tests {
		test := test

		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
			if test.header != "" {
				request.Header.Set("Authorization", test.header)
			}

			if got := requestHasLocalCredential(request); got != test.want {
				t.Fatalf("requestHasLocalCredential() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestWrappedAPIKeyBearerTokenUsesReloadedAPIKeyConfig(t *testing.T) {
	t.Parallel()

	var upstreamCalls atomic.Int32

	proxyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		response.WriteHeader(http.StatusTeapot)
	}))
	defer proxyServer.Close()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             proxyServer.URL + "/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		},
	}

	var apiKeyLookups atomic.Int32

	ctlr := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetUserAPIKeyInfoFn: func(_ string) (string, error) {
				apiKeyLookups.Add(1)

				return "alice", nil
			},
		},
	}

	bearerAuth := NewBearerAuth(conf.CopyAuthConfig(), log.NewTestLogger())
	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	apiKey := constants.APIKeysPrefix + "key"
	mintRequest := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
	mintRequest.SetBasicAuth("alice", apiKey)
	mintResponse := httptest.NewRecorder()

	handler(mintResponse, mintRequest)

	if mintResponse.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, mintResponse.Code)
	}

	var tokenResponse oidcBearerTokenResponse
	if err := json.Unmarshal(mintResponse.Body.Bytes(), &tokenResponse); err != nil {
		t.Fatalf("failed to parse token response: %v", err)
	}

	if !strings.HasPrefix(tokenResponse.Token, wrappedCredentialBearerPrefix) {
		t.Fatalf("expected wrapped bearer token, got %q", tokenResponse.Token)
	}

	reloadedConfig := config.New()
	reloadedConfig.HTTP.Auth = &config.AuthConfig{}
	conf.UpdateReloadableConfig(reloadedConfig)

	called := false
	next := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		called = true
		response.WriteHeader(http.StatusAccepted)
	})

	bearerRequest := httptest.NewRequest(http.MethodGet, "/v2/repo/manifests/latest", nil)
	bearerRequest = mux.SetURLVars(bearerRequest, map[string]string{"name": "repo"})
	bearerRequest.Header.Set("Authorization", "Bearer "+tokenResponse.Token)
	bearerResponse := httptest.NewRecorder()

	bearerAuth.Middleware(ctlr)(next).ServeHTTP(bearerResponse, bearerRequest)

	if called {
		t.Fatal("expected wrapped bearer credential to be rejected after api keys are disabled")
	}

	if bearerResponse.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, bearerResponse.Code)
	}

	exchangeRequest := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
	exchangeRequest.SetBasicAuth("alice", apiKey)
	exchangeResponse := httptest.NewRecorder()

	handler(exchangeResponse, exchangeRequest)

	if exchangeResponse.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, exchangeResponse.Code)
	}

	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected disabled local api key credential not to be proxied, got %d upstream calls", upstreamCalls.Load())
	}

	if apiKeyLookups.Load() != 1 {
		t.Fatalf("expected api key lookup only while minting wrapper, got %d lookups", apiKeyLookups.Load())
	}
}

func TestWrappedAPIKeyBearerTokenMarksAPIKeyAuthentication(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
		},
	}

	ctlr := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetUserAPIKeyInfoFn: func(_ string) (string, error) {
				return "alice", nil
			},
		},
	}

	token := newWrappedCredentialBearerToken("alice", constants.APIKeysPrefix+"key")
	bearerAuth := NewBearerAuth(conf.CopyAuthConfig(), log.NewTestLogger())

	called := false
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		called = true

		userAc, err := reqCtx.UserAcFromContext(request.Context())
		if err != nil {
			t.Fatalf("failed to get user access control: %v", err)
		}

		if !userAc.IsAPIKeyAuthenticated() {
			t.Fatal("expected wrapped api key bearer token to mark api key authentication")
		}

		response.WriteHeader(http.StatusOK)
	})

	request := httptest.NewRequest(http.MethodPost, constants.APIKeyPath, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()

	bearerAuth.Middleware(ctlr)(next).ServeHTTP(response, request)

	if !called {
		t.Fatalf("expected request to be authenticated, got status %d", response.Code)
	}
}

func TestAPIKeyTokenExchangeHandlesCredentialErrors(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	ctlr := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetUserAPIKeyInfoFn: func(hashedKey string) (string, error) {
				return "", errors.New("metadata unavailable")
			},
		},
	}

	request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
	request.SetBasicAuth("alice", constants.APIKeysPrefix+"key")
	response := httptest.NewRecorder()

	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	handler(response, request)

	if response.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d, got %d", http.StatusInternalServerError, response.Code)
	}
}

func TestAPIKeyTokenExchangeRejectsMissingControllerState(t *testing.T) {
	t.Parallel()

	authConfig := &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
		},
	}
	bearerAuth := &BearerAuth{authConfig: authConfig, bearerConfig: authConfig.Bearer, log: log.NewTestLogger()}

	handler := bearerAuth.TokenExchangeHandler(nil)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	for _, test := range []struct {
		name string
		ctlr *Controller
	}{
		{name: "nil controller"},
		{name: "nil metadata database", ctlr: &Controller{Config: config.New(), Log: log.NewTestLogger()}},
	} {
		test := test

		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
			request.SetBasicAuth("alice", constants.APIKeysPrefix+"key")
			response := httptest.NewRecorder()

			handler(response, request)

			if response.Code != http.StatusInternalServerError {
				t.Fatalf("expected status %d, got %d", http.StatusInternalServerError, response.Code)
			}
		})
	}
}

func TestTokenProxyRequestBody(t *testing.T) {
	t.Parallel()

	t.Run("nil body", func(t *testing.T) {
		t.Parallel()

		body, contentLength, err := tokenProxyRequestBody(&http.Request{}, "upstream")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if body != nil {
			t.Fatal("expected nil body")
		}

		if contentLength != 0 {
			t.Fatalf("expected content length 0, got %d", contentLength)
		}
	})

	t.Run("passes through non-form body", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader("raw-body"))
		request.Header.Set("Content-Type", "application/json")
		request.ContentLength = int64(len("raw-body"))

		body, contentLength, err := tokenProxyRequestBody(request, "upstream")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		bodyBytes, err := io.ReadAll(body)
		if err != nil {
			t.Fatalf("failed to read body: %v", err)
		}

		if string(bodyBytes) != "raw-body" {
			t.Fatalf("expected raw body to be preserved, got %q", string(bodyBytes))
		}

		if contentLength != int64(len("raw-body")) {
			t.Fatalf("expected content length %d, got %d", len("raw-body"), contentLength)
		}
	})

	t.Run("rewrites form service", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(
			"grant_type=password&service=zot-service&scope=repository:test:pull",
		))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

		body, _, err := tokenProxyRequestBody(request, "upstream")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		bodyBytes, err := io.ReadAll(body)
		if err != nil {
			t.Fatalf("failed to read body: %v", err)
		}

		got := string(bodyBytes)
		if !strings.Contains(got, "service=upstream") {
			t.Fatalf("expected service to be rewritten, got %q", got)
		}

		if !strings.Contains(got, "scope=repository%3Atest%3Apull") {
			t.Fatalf("expected scope to be preserved, got %q", got)
		}
	})

	t.Run("returns body read errors", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, "/token", nil)
		request.Body = errTokenProxyReadCloser{}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		_, _, err := tokenProxyRequestBody(request, "upstream")
		if !errors.Is(err, errTestTokenProxyRead) {
			t.Fatalf("expected read error, got %v", err)
		}
	})

	t.Run("returns form parse errors", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader("service=%zz"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		_, _, err := tokenProxyRequestBody(request, "upstream")
		if !errors.Is(err, zerr.ErrInvalidTokenProxyForm) {
			t.Fatalf("expected invalid form error, got %v", err)
		}
	})

	t.Run("rejects oversized form body", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, "/token",
			strings.NewReader(strings.Repeat("a", constants.MaxTokenRequestBodySize+1)))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		_, _, err := tokenProxyRequestBody(request, "upstream")
		if !errors.Is(err, zerr.ErrTokenRequestBodyTooLarge) {
			t.Fatalf("expected body too large error, got %v", err)
		}
	})
}

func TestTokenProxyHeaders(t *testing.T) {
	t.Parallel()

	src := http.Header{}
	src.Add("Connection", "X-Hop, X-Also-Hop")
	src.Set("X-Hop", "drop")
	src.Set("X-Also-Hop", "drop")
	src.Set("Content-Length", "10")
	src.Set("Keep-Alive", "timeout=5")
	src.Set("X-Keep", "preserve")

	dst := http.Header{}
	copyTokenProxyHeaders(dst, src)

	if dst.Get("X-Keep") != "preserve" {
		t.Fatalf("expected X-Keep to be preserved, got %q", dst.Get("X-Keep"))
	}

	for _, header := range []string{"X-Hop", "X-Also-Hop", "Content-Length", "Keep-Alive", "Connection"} {
		if dst.Get(header) != "" {
			t.Fatalf("expected %s to be stripped, got %q", header, dst.Get(header))
		}
	}
}

func TestIsFormURLEncoded(t *testing.T) {
	t.Parallel()

	if isFormURLEncoded("application/%zz") {
		t.Fatal("expected unexpected media type to be rejected")
	}

	if isFormURLEncoded("application/x-www-form-urlencoded; bad") {
		t.Fatal("expected invalid content type to be rejected")
	}
}

func TestProxyOIDCBearerTokenExchangeErrorsAndRedirect(t *testing.T) {
	t.Parallel()

	t.Run("rejects invalid upstream token endpoint realm", func(t *testing.T) {
		t.Parallel()

		bearerAuth := newTestBearerAuth(&config.BearerConfig{UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{Realm: "http://[::1", Service: "upstream"}})
		err := bearerAuth.proxyOIDCBearerTokenExchange(
			httptest.NewRecorder(),
			httptest.NewRequest(http.MethodGet, "/token", nil),
		)
		if !errors.Is(err, zerr.ErrInvalidUpstreamTokenEndpoint) {
			t.Fatalf("expected invalid upstream token endpoint realm error, got %v", err)
		}
	})

	t.Run("rejects relative upstream token endpoint realm", func(t *testing.T) {
		t.Parallel()

		bearerAuth := newTestBearerAuth(&config.BearerConfig{UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{Realm: "/token", Service: "upstream"}})
		err := bearerAuth.proxyOIDCBearerTokenExchange(
			httptest.NewRecorder(),
			httptest.NewRequest(http.MethodGet, "/token", nil),
		)
		if !errors.Is(err, zerr.ErrInvalidUpstreamTokenEndpoint) {
			t.Fatalf("expected invalid upstream token endpoint realm error, got %v", err)
		}
	})

	t.Run("rejects insecure upstream token endpoint realm by default", func(t *testing.T) {
		t.Parallel()

		bearerAuth := newTestBearerAuth(&config.BearerConfig{UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{Realm: "http://example.com/token", Service: "upstream"}})
		err := bearerAuth.proxyOIDCBearerTokenExchange(
			httptest.NewRecorder(),
			httptest.NewRequest(http.MethodGet, "/token", nil),
		)
		if !errors.Is(err, zerr.ErrInvalidUpstreamTokenEndpoint) {
			t.Fatalf("expected invalid upstream token endpoint realm error, got %v", err)
		}
	})

	t.Run("returns form rewrite errors", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader("service=%zz"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		bearerAuth := newTestBearerAuth(&config.BearerConfig{
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             "http://example.com/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		})
		err := bearerAuth.proxyOIDCBearerTokenExchange(
			httptest.NewRecorder(),
			request,
		)
		if !errors.Is(err, zerr.ErrInvalidTokenProxyForm) {
			t.Fatalf("expected invalid form error, got %v", err)
		}
	})

	t.Run("returns request construction errors", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodGet, "/token", nil)
		request.Method = "bad\nmethod"

		bearerAuth := newTestBearerAuth(&config.BearerConfig{
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             "http://example.com/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		})
		err := bearerAuth.proxyOIDCBearerTokenExchange(
			httptest.NewRecorder(),
			request,
		)
		if err == nil {
			t.Fatal("expected request construction error")
		}
	})

	t.Run("returns upstream request errors", func(t *testing.T) {
		t.Parallel()

		proxyServer := httptest.NewServer(http.NotFoundHandler())
		upstreamRealm := proxyServer.URL + "/token"
		proxyServer.Close()

		bearerAuth := newTestBearerAuth(&config.BearerConfig{
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             upstreamRealm,
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		})
		err := bearerAuth.proxyOIDCBearerTokenExchange(
			httptest.NewRecorder(),
			httptest.NewRequest(http.MethodGet, "/token", nil),
		)
		if err == nil {
			t.Fatal("expected upstream request error")
		}
	})

	t.Run("relays redirect responses", func(t *testing.T) {
		t.Parallel()

		proxyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			http.Redirect(response, request, "/next", http.StatusFound)
		}))
		defer proxyServer.Close()

		response := httptest.NewRecorder()
		bearerAuth := newTestBearerAuth(&config.BearerConfig{
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             proxyServer.URL + "/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		})
		err := bearerAuth.proxyOIDCBearerTokenExchange(
			response,
			httptest.NewRequest(http.MethodGet, "/token", nil),
		)
		if err != nil {
			t.Fatalf("unexpected proxy error: %v", err)
		}

		if response.Code != http.StatusFound {
			t.Fatalf("expected status %d, got %d", http.StatusFound, response.Code)
		}

		if response.Header().Get("Location") != "/next" {
			t.Fatalf("expected redirect location to be relayed, got %q", response.Header().Get("Location"))
		}
	})
}

func TestOIDCBearerTokenExchangeProxyError(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		Bearer: &config.BearerConfig{
			Realm:   "zot",
			Service: "zot",
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:   "/token",
				Service: "upstream",
			},
		},
	}

	bearerAuth := newTestBearerAuth(conf.HTTP.Auth.Bearer)

	request := httptest.NewRequest(http.MethodGet, "/zot/auth/token", nil)
	request.SetBasicAuth("user", "not-an-oidc-token")

	response := httptest.NewRecorder()
	bearerAuth.TokenExchangeHandler(nil)(response, request)

	if response.Code != http.StatusBadGateway {
		t.Fatalf("expected status %d, got %d", http.StatusBadGateway, response.Code)
	}

	var tokenErr apiErr.Error
	if err := json.Unmarshal(response.Body.Bytes(), &tokenErr); err != nil {
		t.Fatalf("expected JSON proxy error: %v", err)
	}
}

func TestOIDCBearerTokenExchangeRejectsUnsupportedMethod(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{Bearer: &config.BearerConfig{
		Realm: "zot",
		OIDC:  []config.BearerOIDCConfig{{Issuer: "https://issuer.example.com", Audiences: []string{"zot"}}},
	}}

	ctlr := NewController(conf)
	ctlr.Router = mux.NewRouter()
	NewRouteHandler(ctlr)

	request := httptest.NewRequest(http.MethodPut, constants.TokenPath, nil)
	response := httptest.NewRecorder()
	ctlr.Router.ServeHTTP(response, request)

	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected status %d, got %d", http.StatusMethodNotAllowed, response.Code)
	}
}

func TestOIDCBearerTokenExchangeRejectsMultipleAuthorizationHeaders(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{Bearer: &config.BearerConfig{Realm: "zot"}}

	bearerAuth := newTestBearerAuth(conf.HTTP.Auth.Bearer)

	request := httptest.NewRequest(http.MethodGet, "/zot/auth/token", nil)
	request.Header.Add("Authorization", "Basic dXNlcjpwYXNz")
	request.Header.Add("Authorization", "Bearer token")
	response := httptest.NewRecorder()

	bearerAuth.TokenExchangeHandler(nil)(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
	}
}

func TestOIDCBearerTokenExchangeRequestParseErrors(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{Bearer: &config.BearerConfig{Realm: "zot"}}

	bearerAuth := newTestBearerAuth(conf.HTTP.Auth.Bearer)

	t.Run("rejects invalid form body", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, constants.TokenPath, strings.NewReader("password=%zz"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()

		bearerAuth.TokenExchangeHandler(nil)(response, request)

		if response.Code != http.StatusBadRequest {
			t.Fatalf("expected status %d, got %d", http.StatusBadRequest, response.Code)
		}
	})

	t.Run("rejects unreadable form body", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, constants.TokenPath, nil)
		request.Body = errTokenProxyReadCloser{}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()

		bearerAuth.TokenExchangeHandler(nil)(response, request)

		if response.Code != http.StatusBadRequest {
			t.Fatalf("expected status %d, got %d", http.StatusBadRequest, response.Code)
		}
	})

	t.Run("rejects oversized form body", func(t *testing.T) {
		t.Parallel()

		request := httptest.NewRequest(http.MethodPost, constants.TokenPath,
			strings.NewReader(strings.Repeat("a", constants.MaxTokenRequestBodySize+1)))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()

		bearerAuth.TokenExchangeHandler(nil)(response, request)

		if response.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected status %d, got %d", http.StatusRequestEntityTooLarge, response.Code)
		}
	})
}

func TestOIDCBearerTokenExchangeRequiresOIDCAuthorizer(t *testing.T) {
	t.Parallel()

	bearerAuth := &BearerAuth{}
	if bearerAuth.TokenExchangeHandler(nil) != nil {
		t.Fatal("expected token exchange handler to be nil without OIDC authorizer")
	}
}

func TestTokenExchangeProxyStripsBasicChallengeForUI(t *testing.T) {
	t.Parallel()

	proxyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Add("WWW-Authenticate", `Basic realm="upstream"`)
		response.Header().Add("WWW-Authenticate", `Bearer realm="https://upstream/token"`)
		response.WriteHeader(http.StatusUnauthorized)
	}))
	// Cleanup, not defer: the parallel subtests run after this function returns.
	t.Cleanup(proxyServer.Close)

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true, // the token exchange handler is only built with OIDC or API keys enabled
		Bearer: &config.BearerConfig{
			Realm:   "realm",
			Service: "service",
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             proxyServer.URL + "/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		},
	}
	bearerAuth := &BearerAuth{authConfig: conf.HTTP.Auth, bearerConfig: conf.HTTP.Auth.Bearer, log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(nil)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	tests := []struct {
		name     string
		headers  map[string]string
		expected []string
	}{
		{
			name:     "registry client keeps upstream challenges",
			expected: []string{`Basic realm="upstream"`, `Bearer realm="https://upstream/token"`},
		},
		{
			name:     "browser without ui header keeps upstream challenges",
			headers:  map[string]string{"Sec-Fetch-Mode": "navigate"},
			expected: []string{`Basic realm="upstream"`, `Bearer realm="https://upstream/token"`},
		},
		{
			name:     "ui client drops basic challenge",
			headers:  map[string]string{constants.SessionClientHeaderName: constants.SessionClientHeaderValue},
			expected: []string{`Bearer realm="https://upstream/token"`},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
			for name, value := range test.headers {
				request.Header.Set(name, value)
			}

			response := httptest.NewRecorder()
			handler(response, request)

			if response.Code != http.StatusUnauthorized {
				t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
			}

			got := response.Header().Values("WWW-Authenticate")
			if strings.Join(got, "\n") != strings.Join(test.expected, "\n") {
				t.Fatalf("expected WWW-Authenticate %q, got %q", test.expected, got)
			}
		})
	}
}

func TestRemoveBasicAuthChallenges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		values   []string
		expected []string
	}{
		{name: "no header", values: nil, expected: nil},
		{name: "bearer only", values: []string{`Bearer realm="a",service="s"`},
			expected: []string{`Bearer realm="a",service="s"`}},
		{name: "basic only, any case", values: []string{`basic realm="b"`}, expected: nil},
		{name: "bare basic", values: []string{`Basic`}, expected: nil},
		{name: "basic with token68", values: []string{`Basic dXNlcjpwYXNz==`}, expected: nil},
		{name: "separate values", values: []string{`Bearer realm="a"`, `Basic realm="b"`},
			expected: []string{`Bearer realm="a"`}},
		// Bearer must survive when it shares a field value with Basic, in either order.
		{name: "bearer then basic in one value",
			values:   []string{`Bearer realm="https://upstream/token", service="u", Basic realm="upstream"`},
			expected: []string{`Bearer realm="https://upstream/token", service="u"`}},
		{name: "basic then bearer in one value",
			values:   []string{`Basic realm="upstream", charset="UTF-8", Bearer realm="https://upstream/token"`},
			expected: []string{`Bearer realm="https://upstream/token"`}},
		// Commas and "Basic" inside quoted-strings are parameter data, not challenge boundaries.
		{name: "quoted param containing , Basic", values: []string{`Bearer realm="x, Basic y", service="s"`},
			expected: []string{`Bearer realm="x, Basic y", service="s"`}},
		{name: "escaped quote inside quoted param", values: []string{`Bearer error_description="a \", Basic b", scope="c"`},
			expected: []string{`Bearer error_description="a \", Basic b", scope="c"`}},
		{name: "param value starting with basic", values: []string{`Bearer realm="basically"`},
			expected: []string{`Bearer realm="basically"`}},
		{name: "other schemes kept", values: []string{`Negotiate, Basic realm="b", Digest realm="d", nonce="n"`},
			expected: []string{`Negotiate, Digest realm="d", nonce="n"`}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			header := http.Header{}
			for _, value := range test.values {
				header.Add("WWW-Authenticate", value)
			}

			removeBasicAuthChallenges(header)

			got := header.Values("WWW-Authenticate")
			if strings.Join(got, "\n") != strings.Join(test.expected, "\n") {
				t.Fatalf("expected %q, got %q", test.expected, got)
			}
		})
	}
}

func anonymousReadAccessControl() *config.AccessControlConfig {
	return &config.AccessControlConfig{
		Repositories: config.Repositories{
			"public/**": config.PolicyGroup{
				AnonymousPolicy: []string{constants.ReadPermission},
				Policies: []config.Policy{{
					Users:   []string{"pusher"},
					Actions: []string{constants.ReadPermission, constants.CreatePermission},
				}},
			},
		},
	}
}

func TestCredentialLessTokenExchangeMintsAnonymousBearerToken(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		Bearer: &config.BearerConfig{
			Realm:   "https://zot.example.test/zot/auth/token",
			Service: "zot",
			OIDC: config.BearerOIDCConfigs{{
				Issuer:    "https://issuer.example.com",
				Audiences: []string{"zot"},
			}},
		},
	}
	conf.HTTP.AccessControl = anonymousReadAccessControl()

	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	requests := []*http.Request{
		httptest.NewRequest(http.MethodGet, constants.TokenPath+"?service=zot&scope=repository:public/app:pull", nil),
		httptest.NewRequest(http.MethodPost, constants.TokenPath+"?scope=repository:public/app:pull",
			strings.NewReader("scope=repository:public/app:pull")),
	}
	requests[1].Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, request := range requests {
		response := httptest.NewRecorder()
		handler(response, request)

		if response.Code != http.StatusOK {
			t.Fatalf("%s: expected status %d, got %d: %s", request.Method, http.StatusOK, response.Code, response.Body.String())
		}

		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: expected Cache-Control no-store, got %q", request.Method, response.Header().Get("Cache-Control"))
		}

		var tokenResponse oidcBearerTokenResponse
		if err := json.Unmarshal(response.Body.Bytes(), &tokenResponse); err != nil {
			t.Fatalf("%s: failed to decode token response: %v", request.Method, err)
		}

		if tokenResponse.Token != anonymousBearerToken || tokenResponse.AccessToken != anonymousBearerToken {
			t.Fatalf("%s: expected anonymous marker, got token %q access_token %q",
				request.Method, tokenResponse.Token, tokenResponse.AccessToken)
		}

		if tokenResponse.ExpiresIn != anonymousBearerTokenExpiresIn || tokenResponse.IssuedAt == "" {
			t.Fatalf("%s: expected expires_in %d and issued_at, got %d %q",
				request.Method, anonymousBearerTokenExpiresIn, tokenResponse.ExpiresIn, tokenResponse.IssuedAt)
		}
	}
}

func TestCredentialLessTokenExchangeStaysUnauthorizedWithoutAnonymousPolicy(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		APIKey: true,
		Bearer: &config.BearerConfig{
			Realm:   "https://zot.example.test/zot/auth/token",
			Service: "zot",
		},
	}
	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          log.NewTestLogger(),
	}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
	response := httptest.NewRecorder()
	handler(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d: %s", http.StatusUnauthorized, response.Code, response.Body.String())
	}

	if strings.Contains(response.Body.String(), anonymousBearerToken) {
		t.Fatalf("expected no anonymous marker, got %s", response.Body.String())
	}
}

func TestTokenExchangeDoesNotMintAnonymousTokenForFailedCredential(t *testing.T) {
	t.Parallel()

	const issuer = "https://issuer.example.com"
	const audience = "zot"

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		Bearer: &config.BearerConfig{
			Realm:   "https://zot.example.test/zot/auth/token",
			Service: "zot",
			OIDC: config.BearerOIDCConfigs{{
				Issuer:    issuer,
				Audiences: []string{audience},
			}},
		},
	}
	conf.HTTP.AccessControl = anonymousReadAccessControl()

	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	ownedJWT := testJWT(map[string]any{"iss": issuer, "aud": []string{audience}})
	requests := []*http.Request{
		httptest.NewRequest(http.MethodGet, constants.TokenPath, nil),
		httptest.NewRequest(http.MethodGet, constants.TokenPath, nil),
	}
	requests[0].SetBasicAuth("alice", ownedJWT)
	requests[1].SetBasicAuth("alice", "not-a-jwt")

	for _, request := range requests {
		response := httptest.NewRecorder()
		handler(response, request)

		if response.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d: %s", http.StatusUnauthorized, response.Code, response.Body.String())
		}

		if strings.Contains(response.Body.String(), anonymousBearerToken) {
			t.Fatalf("expected failed credential to stay unauthorized, got %s", response.Body.String())
		}
	}
}

func TestTokenExchangeDoesNotMintAnonymousTokenForDroppedAuthorizationHeader(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		Bearer: &config.BearerConfig{
			Realm:   "https://zot.example.test/zot/auth/token",
			Service: "zot",
			OIDC: config.BearerOIDCConfigs{{
				Issuer:    "https://issuer.example.com",
				Audiences: []string{"zot"},
			}},
		},
	}
	conf.HTTP.AccessControl = anonymousReadAccessControl()

	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	requests := []*http.Request{
		httptest.NewRequest(http.MethodGet, constants.TokenPath, nil),
		httptest.NewRequest(http.MethodGet, constants.TokenPath, nil),
		httptest.NewRequest(http.MethodGet, constants.TokenPath, nil),
	}
	requests[0].SetBasicAuth("alice", "")
	requests[1].SetBasicAuth("alice", "   ")
	requests[2].Header.Set("Authorization", "Basic !!!")

	for _, request := range requests {
		response := httptest.NewRecorder()
		handler(response, request)

		if response.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected status %d, got %d: %s",
				request.Header.Get("Authorization"), http.StatusUnauthorized, response.Code, response.Body.String())
		}

		if strings.Contains(response.Body.String(), anonymousBearerToken) {
			t.Fatalf("%s: expected dropped authorization to stay unauthorized, got %s",
				request.Header.Get("Authorization"), response.Body.String())
		}
	}
}

func TestTokenExchangeAnonymousMarkerAcceptsOnlyExactEmptyBasicPayload(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		Bearer: &config.BearerConfig{
			Realm:   "https://zot.example.test/zot/auth/token",
			Service: "zot",
			OIDC: config.BearerOIDCConfigs{{
				Issuer:    "https://issuer.example.com",
				Audiences: []string{"zot"},
			}},
		},
	}
	conf.HTTP.AccessControl = anonymousReadAccessControl()

	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	for _, header := range []string{"Basic Og==", "BASIC Og=="} {
		request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
		request.Header.Set("Authorization", header)

		response := httptest.NewRecorder()
		handler(response, request)

		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), anonymousBearerToken) {
			t.Fatalf("%s: expected anonymous marker, got %d: %s", header, response.Code, response.Body.String())
		}
	}

	for _, header := range []string{"Basic OG==", "Basic og==", "Basic oG=="} {
		request := httptest.NewRequest(http.MethodGet, constants.TokenPath, nil)
		request.Header.Set("Authorization", header)

		response := httptest.NewRecorder()
		handler(response, request)

		if response.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected status %d, got %d: %s",
				header, http.StatusUnauthorized, response.Code, response.Body.String())
		}

		if strings.Contains(response.Body.String(), anonymousBearerToken) {
			t.Fatalf("%s: expected case-variant payload to stay unauthorized, got %s", header, response.Body.String())
		}
	}
}

func TestTokenExchangeDoesNotMintAnonymousTokenForEmptyFormSecret(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		Bearer: &config.BearerConfig{
			Realm:   "https://zot.example.test/zot/auth/token",
			Service: "zot",
			OIDC: config.BearerOIDCConfigs{{
				Issuer:    "https://issuer.example.com",
				Audiences: []string{"zot"},
			}},
		},
	}
	conf.HTTP.AccessControl = anonymousReadAccessControl()

	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	bodies := []string{
		"grant_type=password&username=alice&password=",
		"grant_type=password&username=alice&password=%20%20%20",
		"scope=repository:public/app:pull&token=",
	}

	for _, body := range bodies {
		request := httptest.NewRequest(http.MethodPost, constants.TokenPath, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		response := httptest.NewRecorder()
		handler(response, request)

		if response.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected status %d, got %d: %s",
				body, http.StatusUnauthorized, response.Code, response.Body.String())
		}

		if strings.Contains(response.Body.String(), anonymousBearerToken) {
			t.Fatalf("%s: expected empty form secret to stay unauthorized, got %s", body, response.Body.String())
		}
	}
}

func TestCredentialLessTokenExchangeProxiesWhenUpstreamIsConfigured(t *testing.T) {
	t.Parallel()

	var upstreamCalls atomic.Int32

	proxyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		response.Header().Set("Content-Type", "application/json")
		response.WriteHeader(http.StatusAccepted)
		_, _ = response.Write([]byte(`{"token":"proxied-token","access_token":"proxied-token"}`))
	}))
	defer proxyServer.Close()

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		Bearer: &config.BearerConfig{
			Realm:   "https://zot.example.test/zot/auth/token",
			Service: "zot",
			OIDC: config.BearerOIDCConfigs{{
				Issuer:    "https://issuer.example.com",
				Audiences: []string{"zot"},
			}},
			UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{
				Realm:             proxyServer.URL + "/token",
				Service:           "upstream",
				AllowInsecureHTTP: true,
			},
		},
	}
	conf.HTTP.AccessControl = anonymousReadAccessControl()

	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          log.NewTestLogger(),
		oidc:         &OIDCBearerAuthorizer{},
	}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}
	handler := bearerAuth.TokenExchangeHandler(ctlr)
	if handler == nil {
		t.Fatal("expected token exchange handler")
	}

	request := httptest.NewRequest(http.MethodGet, constants.TokenPath+"?service=zot&scope=repository:public/app:pull", nil)
	response := httptest.NewRecorder()
	handler(response, request)

	if response.Code != http.StatusAccepted {
		t.Fatalf("expected status %d, got %d: %s", http.StatusAccepted, response.Code, response.Body.String())
	}

	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected one upstream call, got %d", upstreamCalls.Load())
	}

	if strings.Contains(response.Body.String(), anonymousBearerToken) || !strings.Contains(response.Body.String(), "proxied-token") {
		t.Fatalf("expected proxied token, got %s", response.Body.String())
	}
}

func TestAuthenticateAcceptsAnonymousBearerTokenAsEmptyIdentity(t *testing.T) {
	t.Parallel()

	const issuer = "https://issuer.example.com"
	const audience = "zot"

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	authorizer, err := NewOIDCBearerAuthorizer([]config.BearerOIDCConfig{{
		Issuer: issuer, Audiences: []string{audience},
	}}, log.NewTestLogger())
	if err != nil {
		t.Fatal(err)
	}

	provider := authorizer.providers[0]
	provider.verifier = oidc.NewVerifier(provider.issuer, &oidc.StaticKeySet{
		PublicKeys: []crypto.PublicKey{&key.PublicKey},
	}, &oidc.Config{SkipClientIDCheck: true})
	provider.verifierDeadline = time.Now().Add(time.Hour)

	conf := config.New()
	conf.HTTP.Auth = &config.AuthConfig{
		Bearer: &config.BearerConfig{
			Realm:   "https://zot.example.test/zot/auth/token",
			Service: "zot",
			OIDC:    config.BearerOIDCConfigs{{Issuer: issuer, Audiences: []string{audience}}},
		},
	}
	conf.HTTP.AccessControl = anonymousReadAccessControl()

	bearerAuth := &BearerAuth{
		authConfig:   conf.HTTP.Auth,
		bearerConfig: conf.HTTP.Auth.Bearer,
		log:          log.NewTestLogger(),
		oidc:         authorizer,
	}
	ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}

	anonymousAc := reqCtx.NewUserAccessControl()
	anonymousRequest := httptest.NewRequest(http.MethodGet, "/v2/public/app/manifests/latest", nil)
	anonymousRequest.Header.Set("Authorization", "Bearer "+anonymousBearerToken)

	anonymousResult, err := bearerAuth.Authenticate(ctlr, anonymousAc, anonymousRequest)
	if err != nil {
		t.Fatal(err)
	}

	if !anonymousResult.authenticated || anonymousResult.authnType != BEARER_OIDC {
		t.Fatalf("expected anonymous bearer to authenticate as %s, got authenticated=%t type=%s",
			BEARER_OIDC, anonymousResult.authenticated, anonymousResult.authnType)
	}

	if anonymousAc.GetUsername() != "" || !anonymousAc.IsAnonymous() {
		t.Fatalf("expected empty anonymous identity, got %q", anonymousAc.GetUsername())
	}

	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer,
		"aud": []string{audience},
		"sub": "alice",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	oidcAc := reqCtx.NewUserAccessControl()
	oidcRequest := httptest.NewRequest(http.MethodGet, "/v2/public/app/manifests/latest", nil)
	oidcRequest.Header.Set("Authorization", "Bearer "+signed)

	oidcResult, err := bearerAuth.Authenticate(ctlr, oidcAc, oidcRequest)
	if err != nil {
		t.Fatal(err)
	}

	if !oidcResult.authenticated || oidcResult.authnType != BEARER_OIDC {
		t.Fatalf("expected OIDC bearer to authenticate as %s, got authenticated=%t type=%s",
			BEARER_OIDC, oidcResult.authenticated, oidcResult.authnType)
	}

	if oidcAc.GetUsername() != issuer+"/alice" {
		t.Fatalf("expected mapped username %q, got %q", issuer+"/alice", oidcAc.GetUsername())
	}
}

func TestAuthenticateRejectsAnonymousBearerTokenWithoutAnonymousPolicy(t *testing.T) {
	t.Parallel()

	userOnly := &config.AccessControlConfig{
		Repositories: config.Repositories{
			"**": config.PolicyGroup{
				Policies: []config.Policy{{
					Users:   []string{"pusher"},
					Actions: []string{constants.ReadPermission},
				}},
			},
		},
	}

	for _, accessControl := range []*config.AccessControlConfig{nil, userOnly} {
		conf := config.New()
		conf.HTTP.Auth = &config.AuthConfig{
			Bearer: &config.BearerConfig{
				Realm:   "https://zot.example.test/zot/auth/token",
				Service: "zot",
			},
		}
		conf.HTTP.AccessControl = accessControl

		bearerAuth := &BearerAuth{
			authConfig:   conf.HTTP.Auth,
			bearerConfig: conf.HTTP.Auth.Bearer,
			log:          log.NewTestLogger(),
			traditional: NewBearerAuthorizer("https://zot.example.test/token", "zot",
				func(context.Context, *jwt.Token) (any, error) {
					return nil, zerr.ErrInvalidBearerToken
				}),
		}
		ctlr := &Controller{Config: conf, Log: log.NewTestLogger()}

		userAc := reqCtx.NewUserAccessControl()
		request := httptest.NewRequest(http.MethodGet, "/v2/public/app/manifests/latest", nil)
		request.Header.Set("Authorization", "Bearer "+anonymousBearerToken)

		result, err := bearerAuth.Authenticate(ctlr, userAc, request)
		if err != nil {
			t.Fatal(err)
		}

		if result.authenticated {
			t.Fatal("expected anonymous marker to stay unauthenticated without an anonymous policy")
		}

		if result.unsupported || result.challengeHeader != "" {
			t.Fatalf("expected the marker to be rejected before bearer verification, got unsupported=%t challenge=%q",
				result.unsupported, result.challengeHeader)
		}

		if userAc.GetUsername() != "" || !userAc.IsAnonymous() {
			t.Fatalf("expected no identity, got %q", userAc.GetUsername())
		}
	}
}

func TestDefaultBearerAudiences(t *testing.T) {
	testCases := []struct {
		name   string
		config *config.BearerConfig
		want   []string
	}{
		{
			name:   "service only",
			config: &config.BearerConfig{Service: "prod-registry"},
			want:   []string{"prod-registry"},
		},
		{
			name:   "configured audiences win over service",
			config: &config.BearerConfig{Service: "myauth", Audiences: []string{"zot"}},
			want:   []string{"zot"},
		},
		{
			name: "upstream token service is accepted too",
			config: &config.BearerConfig{
				Service:               "prod-registry",
				UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{Realm: "https://up", Service: "upstream"},
			},
			want: []string{"prod-registry", "upstream"},
		},
		{
			name: "upstream token service equal to service is not repeated",
			config: &config.BearerConfig{
				Service:               "prod-registry",
				UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{Service: "prod-registry"},
			},
			want: []string{"prod-registry"},
		},
		{
			name: "configured audiences win over upstream service",
			config: &config.BearerConfig{
				Service:               "prod-registry",
				Audiences:             []string{"zot"},
				UpstreamTokenEndpoint: &config.UpstreamTokenEndpointConfig{Service: "upstream"},
			},
			want: []string{"zot"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := defaultBearerAudiences(testCase.config)
			if !slices.Equal(got, testCase.want) {
				t.Fatalf("expected audiences %v, got %v", testCase.want, got)
			}
		})
	}
}
