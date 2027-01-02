//go:build !mcp

package extensions

import (
	"github.com/gorilla/mux"

	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
)

func IsBuiltWithMCPExtension() bool {
	return false
}

// ValidateMCPConfig accepts any mcp configuration when the extension is not built in.
func ValidateMCPConfig(mcpConfig *extconf.MCPConfig) error {
	return nil
}

func SetupMCPRoutes(config *config.Config, router *mux.Router, metaDB mTypes.MetaDB, log log.Logger) {
	if !config.CopyExtensionsConfig().IsMCPEnabled() {
		return
	}

	log.Warn().Msg("skipping setting up mcp routes because given zot binary doesn't include this feature, " +
		"please build a binary that does so")
}
