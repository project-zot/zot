//go:build !mcp

package extensions_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	"zotregistry.dev/zot/v2/pkg/extensions"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

func TestMCPExtensionDisabled(t *testing.T) {
	Convey("Binaries built without the mcp extension never serve it", t, func() {
		enable := true

		So(extensions.IsBuiltWithMCPExtension(), ShouldBeFalse)
		So(extensions.ValidateMCPConfig(&extconf.MCPConfig{
			Tools: &extconf.MCPToolsConfig{Allow: []string{"push_image"}},
		}), ShouldBeNil)

		for _, mcpEnabled := range []bool{false, true} {
			conf := config.New()
			conf.Extensions = &extconf.ExtensionConfig{
				Search: &extconf.SearchConfig{Enable: &enable},
				MCP:    &extconf.MCPConfig{Enable: &mcpEnabled},
			}

			router := mux.NewRouter()
			extensions.SetupMCPRoutes(conf, router, mocks.MetaDBMock{}, log.NewTestLogger())

			request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, constants.ExtMCP, nil)
			So(router.Match(request, &mux.RouteMatch{}), ShouldBeFalse)
		}
	})
}
