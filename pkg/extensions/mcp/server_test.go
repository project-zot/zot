package mcp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/extensions/mcp"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	reqCtx "zotregistry.dev/zot/v2/pkg/requestcontext"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

const testUserHeader = "X-Test-User"

// withTestIdentity stands in for zot's authentication middleware: it attaches the user named in
// a request header to the request context.
func withTestIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		uac := reqCtx.NewUserAccessControl()

		if username := request.Header.Get(testUserHeader); username != "" {
			uac.SetUsername(username)
			uac.AddGroups([]string{username + "-group"})
		}

		next.ServeHTTP(response, request.WithContext(uac.DeriveContext(request.Context())))
	})
}

type userTransport struct {
	username string
}

func (t userTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request = request.Clone(request.Context())
	request.Header.Set(testUserHeader, t.username)

	return http.DefaultTransport.RoundTrip(request)
}

func connect(ctx context.Context, endpoint, username string) (*gomcp.ClientSession, error) {
	client := gomcp.NewClient(&gomcp.Implementation{Name: "test-client", Version: "v0.0.1"}, nil)

	return client.Connect(ctx, &gomcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           &http.Client{Transport: userTransport{username: username}},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
}

func newMCPConfig(mcpConfig *extconf.MCPConfig) *config.Config {
	enable := true
	mcpConfig.Enable = &enable

	conf := config.New()
	conf.Extensions = &extconf.ExtensionConfig{
		Search: &extconf.SearchConfig{Enable: &enable},
		MCP:    mcpConfig,
	}

	return conf
}

func postInitialize(t *testing.T, endpoint, username, origin string) int {
	t.Helper()

	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",` +
		`"capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}`

	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint,
		strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")

	if username != "" {
		request.Header.Set(testUserHeader, username)
	}

	if origin != "" {
		request.Header.Set("Origin", origin)
		request.Header.Set("Sec-Fetch-Site", "cross-site")
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()

	return response.StatusCode
}

func TestHandler(t *testing.T) {
	image := CreateRandomImage()
	digest := image.DigestStr()

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: func(ctx context.Context, repo string) (mTypes.RepoMeta, error) {
			return mTypes.RepoMeta{
				Name: repo,
				Tags: map[mTypes.Tag]mTypes.Descriptor{
					"1.0": {Digest: digest, MediaType: ispec.MediaTypeImageManifest},
				},
			}, nil
		},
		FilterImageMetaFn: func(ctx context.Context, digests []string) (map[string]mTypes.ImageMeta, error) {
			return map[string]mTypes.ImageMeta{digest: image.AsImageMeta()}, nil
		},
	}

	Convey("MCP handler", t, func() {
		conf := newMCPConfig(&extconf.MCPConfig{
			Access: &extconf.MCPAccessConfig{AllowedUsers: []string{"alice", "carol"}},
		})

		server := httptest.NewServer(withTestIdentity(mcp.NewHandler(conf, metaDB, log.NewTestLogger())))
		defer server.Close()

		ctx := context.Background()

		Convey("Anonymous callers are rejected by default", func() {
			So(postInitialize(t, server.URL, "", ""), ShouldEqual, http.StatusUnauthorized)
		})

		Convey("Callers outside the allowlist are rejected", func() {
			So(postInitialize(t, server.URL, "bob", ""), ShouldEqual, http.StatusForbidden)
		})

		Convey("Cross-origin browser requests are rejected", func() {
			So(postInitialize(t, server.URL, "alice", "https://evil.example"), ShouldEqual, http.StatusForbidden)
		})

		Convey("Allowed callers can list and call tools", func() {
			session, err := connect(ctx, server.URL, "alice")
			So(err, ShouldBeNil)

			defer session.Close()

			tools, err := session.ListTools(ctx, nil)
			So(err, ShouldBeNil)
			So(tools.Tools, ShouldHaveLength, len(mcp.ToolNames()))

			for _, tool := range tools.Tools {
				So(tool.Annotations, ShouldNotBeNil)
				So(tool.Annotations.ReadOnlyHint, ShouldBeTrue)
				So(tool.Annotations.IdempotentHint, ShouldBeTrue)
			}

			result, err := session.CallTool(ctx, &gomcp.CallToolParams{
				Name:      mcp.GetImageTool,
				Arguments: map[string]any{"image": "team/api:1.0"},
			})
			So(err, ShouldBeNil)
			So(result.IsError, ShouldBeFalse)

			var output mcp.GetImageOutput

			raw, err := json.Marshal(result.StructuredContent)
			So(err, ShouldBeNil)
			So(json.Unmarshal(raw, &output), ShouldBeNil)
			So(output.Digest, ShouldEqual, digest)

			result, err = session.CallTool(ctx, &gomcp.CallToolParams{
				Name:      mcp.GetImageTool,
				Arguments: map[string]any{"image": "team/api:2.0"},
			})
			So(err, ShouldBeNil)
			So(result.IsError, ShouldBeTrue)

			// Arguments outside the input schema are rejected as a tool error.
			result, err = session.CallTool(ctx, &gomcp.CallToolParams{
				Name:      mcp.GetImageTool,
				Arguments: map[string]any{"image": "team/api:1.0", "unexpected": true},
			})
			So(err, ShouldBeNil)
			So(result.IsError, ShouldBeTrue)
		})

		Convey("Configuration reloads apply to the next request", func() {
			newConf := newMCPConfig(&extconf.MCPConfig{
				Tools: &extconf.MCPToolsConfig{Deny: []string{mcp.ListReferrersTool}},
			})
			conf.UpdateReloadableConfig(newConf)

			So(postInitialize(t, server.URL, "bob", ""), ShouldEqual, http.StatusOK)

			session, err := connect(ctx, server.URL, "bob")
			So(err, ShouldBeNil)

			defer session.Close()

			tools, err := session.ListTools(ctx, nil)
			So(err, ShouldBeNil)
			So(slices.ContainsFunc(tools.Tools, func(tool *gomcp.Tool) bool {
				return tool.Name == mcp.ListReferrersTool
			}), ShouldBeFalse)

			disabled := false
			newConf.Extensions.MCP.Enable = &disabled
			conf.UpdateReloadableConfig(newConf)

			So(postInitialize(t, server.URL, "bob", ""), ShouldEqual, http.StatusNotFound)
		})
	})
}

func TestHandlerTrustedOrigins(t *testing.T) {
	Convey("Origins listed in http.allowOrigin may call the endpoint from a browser", t, func() {
		conf := newMCPConfig(&extconf.MCPConfig{})
		conf.HTTP.AllowOrigin = "https://ui.example.com, not-an-origin"

		server := httptest.NewServer(withTestIdentity(mcp.NewHandler(conf, mocks.MetaDBMock{}, log.NewTestLogger())))
		defer server.Close()

		So(postInitialize(t, server.URL, "alice", "https://ui.example.com"), ShouldEqual, http.StatusOK)
		So(postInitialize(t, server.URL, "alice", "https://evil.example"), ShouldEqual, http.StatusForbidden)

		Convey("Preflight requests of trusted origins are answered without credentials", func() {
			status, header := sendPreflight(t, server.URL, "https://ui.example.com")
			So(status, ShouldEqual, http.StatusNoContent)
			So(header.Get("Access-Control-Allow-Origin"), ShouldEqual, "https://ui.example.com")
			So(header.Get("Access-Control-Allow-Headers"), ShouldContainSubstring, "Mcp-Protocol-Version")
			So(header.Get("Access-Control-Allow-Headers"), ShouldContainSubstring, "Authorization")
			So(header.Get("Vary"), ShouldEqual, "Origin")
		})

		Convey("Other origins get no CORS headers", func() {
			status, header := sendPreflight(t, server.URL, "https://evil.example")
			So(status, ShouldEqual, http.StatusNoContent)
			So(header.Get("Access-Control-Allow-Origin"), ShouldBeEmpty)
			So(header.Get("Access-Control-Allow-Headers"), ShouldBeEmpty)
		})
	})

	Convey("A wildcard in http.allowOrigin trusts no origin", t, func() {
		conf := newMCPConfig(&extconf.MCPConfig{})
		conf.HTTP.AllowOrigin = "*"

		server := httptest.NewServer(withTestIdentity(mcp.NewHandler(conf, mocks.MetaDBMock{}, log.NewTestLogger())))
		defer server.Close()

		_, header := sendPreflight(t, server.URL, "https://ui.example.com")
		So(header.Get("Access-Control-Allow-Origin"), ShouldBeEmpty)
		So(postInitialize(t, server.URL, "alice", "https://ui.example.com"), ShouldEqual, http.StatusForbidden)
	})
}

// sendPreflight sends the CORS preflight a browser sends before an authenticated MCP request, and
// returns the response status and headers.
func sendPreflight(t *testing.T, endpoint, origin string) (int, http.Header) {
	t.Helper()

	request, err := http.NewRequestWithContext(context.Background(), http.MethodOptions, endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("Origin", origin)
	request.Header.Set("Access-Control-Request-Method", http.MethodPost)
	request.Header.Set("Access-Control-Request-Headers", "authorization, content-type, mcp-protocol-version")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()

	return response.StatusCode, response.Header
}
