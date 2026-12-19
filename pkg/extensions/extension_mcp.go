//go:build mcp

package extensions

import (
	"net/http"

	"github.com/gorilla/mux"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/extensions/mcp"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
)

func IsBuiltWithMCPExtension() bool {
	return true
}

// ValidateMCPConfig checks the mcp extension configuration.
func ValidateMCPConfig(mcpConfig *extconf.MCPConfig) error {
	return mcp.ValidateConfig(mcpConfig)
}

func SetupMCPRoutes(conf *config.Config, router *mux.Router, metaDB mTypes.MetaDB, log log.Logger) {
	extensionsConfig := conf.CopyExtensionsConfig()
	if !extensionsConfig.IsMCPEnabled() || !extensionsConfig.IsSearchEnabled() {
		log.Info().Msg("skip enabling the mcp route as the config prerequisites are not met")

		return
	}

	log.Info().Msg("setting up mcp routes")

	mcpRouter := router.PathPrefix(constants.ExtMCP).Subrouter()
	mcpRouter.Use(zcommon.AddExtensionSecurityHeaders())
	mcpRouter.Use(zcommon.MaxBodySizeMiddleware(constants.MaxSearchBodySize))
	mcpRouter.Methods(http.MethodPost, http.MethodGet, http.MethodDelete, http.MethodOptions).
		Handler(mcp.NewHandler(conf, metaDB, log))

	log.Info().Msg("finished setting up mcp routes")
}
