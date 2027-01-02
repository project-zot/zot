package mcp

import (
	"fmt"
	"slices"
	"time"

	zerr "zotregistry.dev/zot/v2/errors"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
)

const (
	SearchImagesTool  = "search_images"
	GetImageTool      = "get_image"
	ListReferrersTool = "list_referrers"

	// DefaultMaxResults is used when limits.maxResults is not configured.
	DefaultMaxResults = 50
	// MaxResultsCeiling is the largest value limits.maxResults can take.
	MaxResultsCeiling = 100
	// DefaultCallTimeout is used when limits.callTimeout is not configured.
	DefaultCallTimeout = 30 * time.Second
	// defaultLimit is the number of results a tool returns when the agent does not pass a limit.
	defaultLimit = 20
)

// Cost classifies how much work one call of a tool can cause.
type Cost int

const (
	// CostLow reads the metadata of one image or its referrers, or searches repository names.
	CostLow Cost = iota
	// CostMedium does work proportional to one repository's tags or cached results for one or two images.
	CostMedium
	// CostHigh does work proportional to every image in the registry.
	CostHigh
)

// toolInfo describes a tool of the catalog independently of its implementation.
type toolInfo struct {
	name string
	cost Cost
}

// catalog lists every tool zot can offer to agents. It is fixed in source: tools cannot be
// defined at runtime.
var catalog = []toolInfo{ //nolint:gochecknoglobals
	{name: SearchImagesTool, cost: CostLow},
	{name: GetImageTool, cost: CostLow},
	{name: ListReferrersTool, cost: CostLow},
}

// enabledByDefault reports whether a tool is offered without being listed in tools.allow.
func (t toolInfo) enabledByDefault() bool {
	return t.cost != CostHigh
}

// ToolNames returns the names of all tools in the catalog.
func ToolNames() []string {
	names := make([]string, 0, len(catalog))

	for _, tool := range catalog {
		names = append(names, tool.name)
	}

	return names
}

// EnabledTools returns the names of the tools offered under the given configuration:
// low- and medium-cost tools unless denied, and high-cost tools only when allowed.
func EnabledTools(tools *extconf.MCPToolsConfig) []string {
	if tools == nil {
		tools = &extconf.MCPToolsConfig{}
	}

	names := []string{}

	for _, tool := range catalog {
		if slices.Contains(tools.Deny, tool.name) {
			continue
		}

		if tool.enabledByDefault() || slices.Contains(tools.Allow, tool.name) {
			names = append(names, tool.name)
		}
	}

	return names
}

// ValidateConfig checks the MCP configuration for values zot cannot honor.
func ValidateConfig(mcpConfig *extconf.MCPConfig) error {
	if mcpConfig == nil {
		return nil
	}

	if mcpConfig.Tools != nil {
		known := ToolNames()

		for _, name := range slices.Concat(mcpConfig.Tools.Allow, mcpConfig.Tools.Deny) {
			if !slices.Contains(known, name) {
				return fmt.Errorf("%w: %q", zerr.ErrMCPUnknownTool, name)
			}
		}
	}

	if mcpConfig.Limits != nil {
		if mcpConfig.Limits.MaxResults < 0 || mcpConfig.Limits.MaxResults > MaxResultsCeiling {
			return fmt.Errorf("%w: limits.maxResults must be between 1 and %d", zerr.ErrBadConfig, MaxResultsCeiling)
		}

		if mcpConfig.Limits.CallTimeout < 0 {
			return fmt.Errorf("%w: limits.callTimeout must not be negative", zerr.ErrBadConfig)
		}
	}

	return nil
}

// limits are the effective limits after applying defaults.
type limits struct {
	maxResults  int
	callTimeout time.Duration
}

func effectiveLimits(mcpConfig *extconf.MCPConfig) limits {
	result := limits{maxResults: DefaultMaxResults, callTimeout: DefaultCallTimeout}

	if mcpConfig == nil || mcpConfig.Limits == nil {
		return result
	}

	if mcpConfig.Limits.MaxResults > 0 {
		result.maxResults = mcpConfig.Limits.MaxResults
	}

	if mcpConfig.Limits.CallTimeout > 0 {
		result.callTimeout = mcpConfig.Limits.CallTimeout
	}

	return result
}

// defaultLimit is the page size of a tool when the agent does not pass a limit.
func (l limits) defaultLimit() int {
	return min(defaultLimit, l.maxResults)
}

// resolvePage validates the limit and offset an agent passed, and returns the page to read. A limit
// of 0 means the default.
func (l limits) resolvePage(requested, offset int) (int, int, error) {
	if requested < 0 || requested > l.maxResults {
		return 0, 0, fmt.Errorf("%w: limit must be between 1 and %d", zerr.ErrMCPInvalidArgument, l.maxResults)
	}

	if offset < 0 {
		return 0, 0, fmt.Errorf("%w: offset must not be negative", zerr.ErrMCPInvalidArgument)
	}

	if requested == 0 {
		return l.defaultLimit(), offset, nil
	}

	return requested, offset, nil
}
