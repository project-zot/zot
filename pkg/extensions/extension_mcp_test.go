//go:build search && mcp

package extensions_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gorilla/mux"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	. "github.com/smartystreets/goconvey/convey"
	"gopkg.in/resty.v1"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	"zotregistry.dev/zot/v2/pkg/extensions"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/extensions/mcp"
	"zotregistry.dev/zot/v2/pkg/log"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

type basicAuthTransport struct {
	username string
	password string
}

func (t basicAuthTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request = request.Clone(request.Context())
	request.SetBasicAuth(t.username, t.password)

	return http.DefaultTransport.RoundTrip(request)
}

func connectMCP(ctx context.Context, baseURL, username, password string) (*gomcp.ClientSession, error) {
	client := gomcp.NewClient(&gomcp.Implementation{Name: "zot-test", Version: "v0.0.1"}, nil)

	return client.Connect(ctx, &gomcp.StreamableClientTransport{
		Endpoint:             baseURL + constants.FullMCP,
		HTTPClient:           &http.Client{Transport: basicAuthTransport{username: username, password: password}},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
}

func callTool[Out any](ctx context.Context, session *gomcp.ClientSession, name string, arguments map[string]any,
) (Out, bool, error) {
	var output Out

	result, err := session.CallTool(ctx, &gomcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		return output, false, err
	}

	if result.IsError {
		return output, true, nil
	}

	raw, err := json.Marshal(result.StructuredContent)
	if err != nil {
		return output, false, err
	}

	return output, false, json.Unmarshal(raw, &output)
}

func TestMCPExtension(t *testing.T) {
	const (
		adminUser     = "admin"
		adminPassword = "admin"
		agentUser     = "agent"
		agentPassword = "agent"
	)

	Convey("MCP extension with authentication and access control", t, func() {
		enable := true

		conf := config.New()
		conf.HTTP.Port = "0"
		conf.HTTP.Auth = &config.AuthConfig{
			HTPasswd: config.AuthHTPasswd{
				Path: test.MakeHtpasswdFileFromString(t, test.GetBcryptCredString(adminUser, adminPassword)+"\n"+
					test.GetBcryptCredString(agentUser, agentPassword)),
			},
		}
		conf.HTTP.AccessControl = &config.AccessControlConfig{
			Repositories: config.Repositories{
				"public/**": config.PolicyGroup{
					Policies: []config.Policy{
						{Users: []string{agentUser}, Actions: []string{"read"}},
						{Users: []string{adminUser}, Actions: []string{"read", "create"}},
					},
				},
				"private/**": config.PolicyGroup{
					Policies: []config.Policy{
						{Users: []string{adminUser}, Actions: []string{"read", "create"}},
					},
				},
			},
		}
		conf.Extensions = &extconf.ExtensionConfig{
			Search: &extconf.SearchConfig{Enable: &enable},
			MCP:    &extconf.MCPConfig{Enable: &enable},
		}

		ctlr := api.NewController(conf)
		ctlr.Config.Storage.RootDirectory = t.TempDir()

		ctrlManager := test.NewControllerManager(ctlr)

		baseURL := ctrlManager.StartAndWait()
		defer ctrlManager.StopServer()

		publicImage := CreateRandomImage()
		So(UploadImageWithBasicAuth(publicImage, baseURL, "public/app", "1.0", adminUser, adminPassword), ShouldBeNil)

		sbom := CreateImageWith().RandomLayers(1, 10).DefaultConfig().
			ArtifactType("application/spdx+json").Subject(publicImage.DescriptorRef()).Build()
		So(UploadImageWithBasicAuth(sbom, baseURL, "public/app", sbom.DigestStr(), adminUser, adminPassword),
			ShouldBeNil)

		privateImage := CreateRandomImage()
		So(UploadImageWithBasicAuth(privateImage, baseURL, "private/app", "1.0", adminUser, adminPassword),
			ShouldBeNil)

		ctx := context.Background()

		Convey("The endpoint is discoverable", func() {
			resp, err := resty.R().SetBasicAuth(agentUser, agentPassword).
				Get(baseURL + constants.RoutePrefix + constants.ExtOciDiscoverPrefix)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusOK)
			So(string(resp.Body()), ShouldContainSubstring, constants.FullMCP)
		})

		Convey("Unauthenticated requests are rejected", func() {
			resp, err := resty.R().SetHeader("Content-Type", "application/json").
				SetBody(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`).Post(baseURL + constants.FullMCP)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusUnauthorized)
		})

		Convey("An agent only sees the repositories its identity can read", func() {
			session, err := connectMCP(ctx, baseURL, agentUser, agentPassword)
			So(err, ShouldBeNil)

			defer session.Close()

			tools, err := session.ListTools(ctx, nil)
			So(err, ShouldBeNil)

			names := []string{}
			for _, tool := range tools.Tools {
				names = append(names, tool.Name)
			}

			slices.Sort(names)
			expected := mcp.ToolNames()
			slices.Sort(expected)
			So(names, ShouldResemble, expected)

			found, isError, err := callTool[mcp.SearchImagesOutput](ctx, session, mcp.SearchImagesTool,
				map[string]any{"query": "app"})
			So(err, ShouldBeNil)
			So(isError, ShouldBeFalse)
			So(found.Total, ShouldEqual, 1)
			So(found.Repositories[0].Name, ShouldEqual, "public/app")

			image, isError, err := callTool[mcp.GetImageOutput](ctx, session, mcp.GetImageTool,
				map[string]any{"image": "public/app:1.0"})
			So(err, ShouldBeNil)
			So(isError, ShouldBeFalse)
			So(image.Digest, ShouldEqual, publicImage.DigestStr())

			_, isError, err = callTool[mcp.GetImageOutput](ctx, session, mcp.GetImageTool,
				map[string]any{"image": "private/app:1.0"})
			So(err, ShouldBeNil)
			So(isError, ShouldBeTrue)

			referrers, isError, err := callTool[mcp.ListReferrersOutput](ctx, session, mcp.ListReferrersTool,
				map[string]any{"image": "public/app:1.0"})
			So(err, ShouldBeNil)
			So(isError, ShouldBeFalse)
			So(referrers.Referrers, ShouldHaveLength, 1)
			So(referrers.Referrers[0].ArtifactType, ShouldEqual, "application/spdx+json")
			So(referrers.Referrers[0].Digest, ShouldEqual, sbom.DigestStr())

			_, isError, err = callTool[mcp.ListReferrersOutput](ctx, session, mcp.ListReferrersTool,
				map[string]any{"image": "private/app:1.0"})
			So(err, ShouldBeNil)
			So(isError, ShouldBeTrue)
		})

		Convey("The access policy narrows who may use MCP", func() {
			newConf := config.New()
			newConf.HTTP.Auth = conf.CopyAuthConfig()
			newConf.HTTP.AccessControl = conf.CopyAccessControlConfig()
			newConf.Extensions = &extconf.ExtensionConfig{
				Search: &extconf.SearchConfig{Enable: &enable},
				MCP: &extconf.MCPConfig{
					Enable: &enable,
					Access: &extconf.MCPAccessConfig{AllowedUsers: []string{adminUser}},
				},
			}
			ctlr.Config.UpdateReloadableConfig(newConf)

			_, err := connectMCP(ctx, baseURL, agentUser, agentPassword)
			So(err, ShouldNotBeNil)

			session, err := connectMCP(ctx, baseURL, adminUser, adminPassword)
			So(err, ShouldBeNil)
			So(session.Close(), ShouldBeNil)
		})
	})
}

func TestSetupMCPRoutes(t *testing.T) {
	Convey("The mcp route is set up whenever search is enabled", t, func() {
		enable, disable := true, false

		routeExists := func(conf *config.Config) bool {
			router := mux.NewRouter()
			extensions.SetupMCPRoutes(conf, router, mocks.MetaDBMock{}, log.NewTestLogger())

			request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, constants.ExtMCP, nil)

			return router.Match(request, &mux.RouteMatch{})
		}

		conf := config.New()
		conf.Extensions = &extconf.ExtensionConfig{
			Search: &extconf.SearchConfig{Enable: &enable},
			MCP:    &extconf.MCPConfig{Enable: &enable},
		}
		So(routeExists(conf), ShouldBeTrue)

		conf.Extensions.Search.Enable = &disable
		So(routeExists(conf), ShouldBeFalse)

		// MCP itself is checked on every request, so that it can be enabled on a reload.
		conf.Extensions.Search.Enable = &enable
		conf.Extensions.MCP.Enable = &disable
		So(routeExists(conf), ShouldBeTrue)

		conf.Extensions.MCP = nil
		So(routeExists(conf), ShouldBeTrue)
	})

	Convey("The mcp config is validated", t, func() {
		So(extensions.IsBuiltWithMCPExtension(), ShouldBeTrue)
		So(extensions.ValidateMCPConfig(&extconf.MCPConfig{}), ShouldBeNil)
		So(extensions.ValidateMCPConfig(&extconf.MCPConfig{
			Tools: &extconf.MCPToolsConfig{Allow: []string{"push_image"}},
		}), ShouldNotBeNil)
	})
}

func TestMCPEnabledOnReload(t *testing.T) {
	Convey("MCP can be enabled on a configuration reload", t, func() {
		enable, disable := true, false
		access := &extconf.MCPAccessConfig{AllowAnonymous: true}

		conf := config.New()
		conf.HTTP.Port = "0"
		conf.Extensions = &extconf.ExtensionConfig{
			Search: &extconf.SearchConfig{Enable: &enable},
			MCP:    &extconf.MCPConfig{Enable: &disable, Access: access},
		}

		ctlr := api.NewController(conf)
		ctlr.Config.Storage.RootDirectory = t.TempDir()

		ctrlManager := test.NewControllerManager(ctlr)

		baseURL := ctrlManager.StartAndWait()
		defer ctrlManager.StopServer()

		ctx := context.Background()

		_, err := connectMCP(ctx, baseURL, "", "")
		So(err, ShouldNotBeNil)

		newConf := config.New()
		newConf.Extensions = &extconf.ExtensionConfig{
			Search: &extconf.SearchConfig{Enable: &enable},
			MCP:    &extconf.MCPConfig{Enable: &enable, Access: access},
		}
		ctlr.Config.UpdateReloadableConfig(newConf)

		session, err := connectMCP(ctx, baseURL, "", "")
		So(err, ShouldBeNil)
		So(session.Close(), ShouldBeNil)
	})
}
