package config

import (
	"time"

	"zotregistry.dev/zot/v2/pkg/extensions/config/events"
	"zotregistry.dev/zot/v2/pkg/extensions/config/sync"
	syncConstants "zotregistry.dev/zot/v2/pkg/extensions/sync/constants"
)

// BaseConfig has params applicable to all extensions.
type BaseConfig struct {
	Enable *bool `mapstructure:",omitempty"`
}

type ExtensionConfig struct {
	Search  *SearchConfig
	Sync    *sync.Config
	Metrics *MetricsConfig
	Scrub   *ScrubConfig
	Lint    *LintConfig
	UI      *UIConfig
	Mgmt    *MgmtConfig
	APIKey  *APIKeyConfig
	Trust   *ImageTrustConfig
	Events  *events.Config
	MCP     *MCPConfig
}

type ImageTrustConfig struct {
	BaseConfig `mapstructure:",squash"`

	Cosign   bool
	Notation bool
}

type APIKeyConfig struct {
	BaseConfig `mapstructure:",squash"`
}

type MgmtConfig struct {
	BaseConfig `mapstructure:",squash"`
}

type LintConfig struct {
	BaseConfig `mapstructure:",squash"`

	MandatoryAnnotations []string
	// SkipSyncedImages skips the checks for images that the sync extension copies from an upstream
	// registry, so that third-party images missing the mandatory annotations can still be mirrored.
	// Images pushed by clients are always checked. Defaults to false.
	SkipSyncedImages bool
}

type SearchConfig struct {
	BaseConfig `mapstructure:",squash"`

	CVE *CVEConfig
}

type CVEConfig struct {
	UpdateInterval time.Duration // should be 2 hours or more, if not specified default be kept as 2 hours
	Trivy          *TrivyConfig
}

type TrivyConfig struct {
	DBRepository     string // default is "ghcr.io/aquasecurity/trivy-db"
	JavaDBRepository string // default is "ghcr.io/aquasecurity/trivy-java-db"
	// IgnoreFile specifies the path to a Trivy ignore file (same as Trivy's --ignorefile).
	IgnoreFile string
	// VulnSeveritySources controls Trivy's severity source selection (same as Trivy's --vuln-severity-source).
	// If empty, zot will default it to ["auto"].
	VulnSeveritySources []string
	DetectionPriority   string // default is "precise", same as Trivy's --detection-priority flag
	ScanRemovedPkgs     bool   // default is false, same as Trivy's --removed-pkgs flag
	IncludeDevDeps      bool   // default is false, same as Trivy's --include-dev-deps flag
	SBOM                *SBOMConfig
}

type SBOMConfig struct {
	Enable bool
	// Format controls the generated SBOM output format.
	// Supported values are "spdx-json" (default) and "cyclonedx".
	Format string
}

type MetricsConfig struct {
	BaseConfig `mapstructure:",squash"`

	Prometheus *PrometheusConfig
}

type PrometheusConfig struct {
	Path string // default is "/metrics"
}

type ScrubConfig struct {
	BaseConfig `mapstructure:",squash"`

	Interval time.Duration
}

type UIConfig struct {
	BaseConfig `mapstructure:",squash"`
}

// MCPConfig configures the read-only Model Context Protocol endpoint for AI agents.
type MCPConfig struct {
	BaseConfig `mapstructure:",squash"`

	Access *MCPAccessConfig
	Tools  *MCPToolsConfig
	Limits *MCPLimitsConfig
}

// MCPAccessConfig restricts which identities may use the MCP endpoint. It only narrows access:
// results are always filtered by the repository permissions of the caller.
type MCPAccessConfig struct {
	// AllowAnonymous admits unauthenticated callers, independent of the anonymous pull policy.
	AllowAnonymous bool
	// AllowedUsers and AllowedGroups, when either is set, restrict MCP to the listed identities.
	AllowedUsers  []string
	AllowedGroups []string
}

// MCPToolsConfig selects the tools offered to agents.
type MCPToolsConfig struct {
	// Allow enables tools that are disabled by default.
	Allow []string
	// Deny disables tools, it takes precedence over Allow.
	Deny []string
}

// MCPLimitsConfig bounds the work a single tool call can cause.
type MCPLimitsConfig struct {
	// MaxResults caps the number of items one call returns.
	MaxResults int
	// CallTimeout caps how long one call may run.
	CallTimeout time.Duration
}

// isSearchEnabledInternal checks if search is enabled (internal use only).
func (e *ExtensionConfig) isSearchEnabledInternal() bool {
	return e != nil && e.Search != nil && e.Search.Enable != nil && *e.Search.Enable
}

// isUIEnabledInternal checks if UI is enabled (internal use only).
func (e *ExtensionConfig) isUIEnabledInternal() bool {
	return e != nil && e.UI != nil && e.UI.Enable != nil && *e.UI.Enable
}

// IsCveScanningEnabled checks if CVE scanning is enabled in this extensions config.
func (e *ExtensionConfig) IsCveScanningEnabled() bool {
	if e == nil {
		return false
	}

	return e.Search != nil && e.Search.Enable != nil && *e.Search.Enable &&
		e.Search.CVE != nil && e.Search.CVE.Trivy != nil
}

// IsEventRecorderEnabled checks if event recording is enabled in this extensions config.
func (e *ExtensionConfig) IsEventRecorderEnabled() bool {
	if e == nil {
		return false
	}

	return e.Events != nil && e.Events.Enable != nil && *e.Events.Enable
}

// IsSearchEnabled checks if search is enabled in this extensions config.
func (e *ExtensionConfig) IsSearchEnabled() bool {
	return e.isSearchEnabledInternal()
}

// IsSyncEnabled checks if sync is enabled in this extensions config.
func (e *ExtensionConfig) IsSyncEnabled() bool {
	if e == nil {
		return false
	}

	// Sync is enabled if either:
	// 1. Explicitly enabled (Enable == true), OR
	// 2. There are registries configured (enabled by default when registries exist)
	// This matches the behavior in root.go where Sync.Enable defaults to true when registries are present
	return e.Sync != nil && ((e.Sync.Enable != nil && *e.Sync.Enable) ||
		(e.Sync.Enable == nil && len(e.Sync.Registries) > 0))
}

// IsScrubEnabled checks if scrub is enabled in this extensions config.
func (e *ExtensionConfig) IsScrubEnabled() bool {
	if e == nil {
		return false
	}

	return e.Scrub != nil && e.Scrub.Enable != nil && *e.Scrub.Enable
}

// IsMetricsEnabled checks if metrics are enabled in this extensions config.
func (e *ExtensionConfig) IsMetricsEnabled() bool {
	if e == nil {
		return false
	}

	return e.Metrics != nil && e.Metrics.Enable != nil && *e.Metrics.Enable
}

// IsCosignEnabled checks if Cosign is enabled in this extensions config.
func (e *ExtensionConfig) IsCosignEnabled() bool {
	if e == nil {
		return false
	}

	return e.Trust != nil && e.Trust.Enable != nil && *e.Trust.Enable && e.Trust.Cosign
}

// IsNotationEnabled checks if Notation is enabled in this extensions config.
func (e *ExtensionConfig) IsNotationEnabled() bool {
	if e == nil {
		return false
	}

	return e.Trust != nil && e.Trust.Enable != nil && *e.Trust.Enable && e.Trust.Notation
}

// IsImageTrustEnabled checks if image trust is enabled in this extensions config.
func (e *ExtensionConfig) IsImageTrustEnabled() bool {
	if e == nil {
		return false
	}

	return e.Trust != nil && e.Trust.Enable != nil && *e.Trust.Enable
}

// IsUIEnabled checks if UI is enabled in this extensions config.
func (e *ExtensionConfig) IsUIEnabled() bool {
	return e.isUIEnabledInternal()
}

// AreUserPrefsEnabled checks if user preferences are enabled in this extensions config.
func (e *ExtensionConfig) AreUserPrefsEnabled() bool {
	if e == nil {
		return false
	}

	return e.isSearchEnabledInternal() && e.isUIEnabledInternal()
}

// IsMCPEnabled checks if the MCP endpoint is enabled in this extensions config.
func (e *ExtensionConfig) IsMCPEnabled() bool {
	if e == nil {
		return false
	}

	return e.MCP != nil && e.MCP.Enable != nil && *e.MCP.Enable
}

// GetMCPConfig returns the MCP config.
func (e *ExtensionConfig) GetMCPConfig() *MCPConfig {
	if e == nil {
		return nil
	}

	return e.MCP
}

// GetSearchCVEConfig returns the search CVE config.
func (e *ExtensionConfig) GetSearchCVEConfig() *CVEConfig {
	if e == nil {
		return nil
	}

	if e.Search != nil {
		return e.Search.CVE
	}

	return nil
}

// GetScrubInterval returns the scrub interval.
func (e *ExtensionConfig) GetScrubInterval() time.Duration {
	if e == nil {
		return 0
	}

	if e.Scrub != nil {
		return e.Scrub.Interval
	}

	return 0
}

// GetSyncConfig returns the sync config.
func (e *ExtensionConfig) GetSyncConfig() *sync.Config {
	if e == nil {
		return nil
	}

	return e.Sync
}

// SyncStagingDownloadDir returns extensions.sync.downloadDir when configured.
func (e *ExtensionConfig) SyncStagingDownloadDir() string {
	if e == nil || e.Sync == nil {
		return ""
	}

	return e.Sync.DownloadDir
}

// LargestSyncTimeout returns the largest configured sync registry timeout.
func (e *ExtensionConfig) LargestSyncTimeout() time.Duration {
	if e == nil || e.Sync == nil {
		return syncConstants.DefaultSyncTimeout
	}

	return e.Sync.LargestSyncTimeout()
}

// GetMetricsPrometheusConfig returns the metrics prometheus config.
func (e *ExtensionConfig) GetMetricsPrometheusConfig() *PrometheusConfig {
	if e == nil {
		return nil
	}

	if e.Metrics != nil {
		return e.Metrics.Prometheus
	}

	return nil
}

// GetEventsConfig returns the events config.
func (e *ExtensionConfig) GetEventsConfig() *events.Config {
	if e == nil {
		return nil
	}

	return e.Events
}
