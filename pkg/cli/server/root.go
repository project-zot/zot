package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	glob "github.com/bmatcuk/doublestar/v4"
	"github.com/go-viper/mapstructure/v2"
	distspec "github.com/opencontainers/distribution-spec/specs-go"
	"github.com/regclient/regclient/types/platform"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	eventsconf "zotregistry.dev/zot/v2/pkg/extensions/config/events"
	syncconf "zotregistry.dev/zot/v2/pkg/extensions/config/sync"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	syncConstants "zotregistry.dev/zot/v2/pkg/extensions/sync/constants"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
)

const (
	defaultReadTimeout     = 60 * time.Second
	defaultWriteTimeout    = 60 * time.Second
	defaultShutdownTimeout = 30 * time.Second
)

// metadataConfig reports metadata after parsing, which we use to track
// errors.
func metadataConfig(md *mapstructure.Metadata) viper.DecoderConfigOption {
	return func(c *mapstructure.DecoderConfig) {
		c.Metadata = md
	}
}

// configDecodeHook composes the mapstructure decode hooks used to unmarshal the config
// file. Declared at package level, rather than inline in LoadConfiguration, because that
// function's "config" parameter shadows the "config" package.
func configDecodeHook() mapstructure.DecodeHookFunc {
	return mapstructure.ComposeDecodeHookFunc(
		mapstructure.StringToTimeDurationHookFunc(),
		eventsconf.SinkConfigDecoderHook(),
		config.GCTimeWindowDecodeHook(),
	)
}

func newServeCmd(conf *config.Config) *cobra.Command {
	var forceReparse bool

	// "serve"
	serveCmd := &cobra.Command{
		Use:     "serve <config>",
		Aliases: []string{"serve"},
		Short:   "`serve` stores and distributes OCI images",
		Long:    "`serve` stores and distributes OCI images",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Do not show usage on errors which are not related to command line arguments
			cmd.SilenceUsage = true

			logger := zlog.NewLogger("info", "")

			if len(args) > 0 {
				if err := LoadConfiguration(conf, args[0]); err != nil {
					return err
				}
			}

			if forceReparse {
				disable := false
				conf.Storage.FastRestart = &disable
			}

			ctlr, hotReloader, err := InitController(conf, args[0])
			if err != nil {
				return err
			}

			defer hotReloader.Stop()

			shutdownDone := initShutDownRoutine(ctlr, hotReloader)

			if err := ctlr.Run(); err != nil {
				// Serve returns ErrServerClosed as soon as a signal starts the shutdown;
				// wait for in-flight requests to finish and for the controller to close.
				if errors.Is(err, http.ErrServerClosed) {
					<-shutdownDone

					return nil
				}

				logger.Error().Err(err).Msg("failed to start controller, exiting")

				return err
			}

			return nil
		},
	}

	serveCmd.Flags().BoolVar(&forceReparse, "force-reparse", false,
		"force a full storage->metaDB reparse on startup, ignoring the fast-restart stamp")

	return serveCmd
}

// InitController creates a controller, initializes it, then starts the config hot-reloader.
// On init failure it shuts down the controller and stops the reloader before returning.
// After a successful return the caller must stop both the controller and the hot reloader.
func InitController(conf *config.Config, configPath string) (*api.Controller, *HotReloader, error) {
	ctlr := api.NewController(conf)

	ldapCredentials := ""
	if conf.HTTP.Auth != nil && conf.HTTP.Auth.LDAP != nil {
		ldapCredentials = conf.HTTP.Auth.LDAP.CredentialsFile
	}

	hotReloader := NewHotReloader(ctlr, configPath, ldapCredentials)

	if err := ctlr.Init(); err != nil {
		hotReloader.Stop()
		ctlr.Shutdown() //nolint: contextcheck
		ctlr.Log.Error().Err(err).Msg("failed to init controller")

		return nil, nil, err
	}

	hotReloader.Start()

	return ctlr, hotReloader, nil
}

func newScrubCmd(conf *config.Config) *cobra.Command {
	// "scrub"
	scrubCmd := &cobra.Command{
		Use:     "scrub <config>",
		Aliases: []string{"scrub"},
		Short:   "`scrub` checks manifest/blob integrity",
		Long:    "`scrub` checks manifest/blob integrity",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			logger := zlog.NewLogger("info", "")

			if err := LoadConfiguration(conf, args[0]); err != nil {
				return err
			}

			// Do not show usage on errors which are not related to cummand line arguments
			cmd.SilenceUsage = true

			// checking if the server is  already running
			req, err := http.NewRequestWithContext(context.Background(),
				http.MethodGet,
				fmt.Sprintf("http://%s/v2", net.JoinHostPort(conf.HTTP.Address, conf.HTTP.Port)),
				nil)
			if err != nil {
				logger.Error().Err(err).Msg("failed to create a new http request")

				return err
			}

			response, err := http.DefaultClient.Do(req)
			if err == nil {
				response.Body.Close()
				logger.Warn().Err(zerr.ErrServerIsRunning).
					Msg("server is running, in order to perform the scrub command the server should be shut down")

				return zerr.ErrServerIsRunning
			} else {
				// server is down
				ctlr := api.NewController(conf)
				ctlr.Metrics = monitoring.NewMetricsServer(false, ctlr.Log)
				defer ctlr.Metrics.Stop()

				if err := ctlr.InitImageStore(); err != nil {
					return err
				}

				result, err := ctlr.StoreController.CheckAllBlobsIntegrity(cmd.Context())
				if err != nil {
					return err
				}

				result.PrintScrubResults(cmd.OutOrStdout())
			}

			return nil
		},
	}

	return scrubCmd
}

func newVerifyCmd(conf *config.Config) *cobra.Command {
	// verify
	verifyCmd := &cobra.Command{
		Use:     "verify <config>",
		Aliases: []string{"verify"},
		Short:   "`verify` validates a zot config file",
		Long:    "`verify` validates a zot config file",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Do not show usage on errors which are not related to command line arguments
			cmd.SilenceUsage = true

			logger := zlog.NewLogger("info", "")

			if err := LoadConfiguration(conf, args[0]); err != nil {
				logger.Error().Str("config", args[0]).Msg("invalid config file")

				return err
			}

			logger.Info().Str("config", args[0]).Msg("config file is valid")

			return nil
		},
	}

	return verifyCmd
}

func newVerifyFeatureCmd(conf *config.Config) *cobra.Command {
	verifyFeatureCmd := &cobra.Command{
		Use:   "verify-feature",
		Short: "`verify-feature` validates specific zot features",
		Long:  "`verify-feature` validates specific zot features",
	}

	// Add subcommands
	verifyFeatureCmd.AddCommand(newVerifyFeatureRetentionCmd(conf))

	return verifyFeatureCmd
}

// NewServerRootCmd creates a "zot" registry server command.
func NewServerRootCmd() *cobra.Command {
	showVersion := false
	conf := config.New()

	rootCmd := &cobra.Command{
		Use:   "zot",
		Short: "`zot`",
		Long:  "`zot`",
		RunE: func(cmd *cobra.Command, args []string) error {
			logger := zlog.NewLogger("info", "")

			if showVersion {
				commit, binaryType, goVersion, _ := conf.GetVersionInfo()
				logger.Info().Str("distribution-spec", distspec.Version).Str("commit", commit).
					Str("binary-type", binaryType).Str("go version", goVersion).Msg("version")
			} else {
				_ = cmd.Usage()
				cmd.SilenceErrors = false
			}

			return nil
		},
	}

	// "serve"
	rootCmd.AddCommand(newServeCmd(conf))
	// "verify"
	rootCmd.AddCommand(newVerifyCmd(conf))
	// "scrub"
	rootCmd.AddCommand(newScrubCmd(conf))
	// "schema"
	rootCmd.AddCommand(newSchemaCmd())
	// "verify-feature"
	rootCmd.AddCommand(newVerifyFeatureCmd(conf))
	// "healthcheck"
	rootCmd.AddCommand(newHealthcheckCmd(conf))
	// "version"
	rootCmd.Flags().BoolVarP(&showVersion, "version", "v", false, "show the version and exit")

	return rootCmd
}

// isPathInside checks if path1 is inside path2 (path1 is a subdirectory of path2)
// This function is platform-agnostic and handles Windows drive letters, UNC paths, and symlinks.
func isPathInside(path1, path2 string) bool {
	// Normalize paths to absolute paths (handles platform-specific separators and symlinks)
	abs1, err1 := filepath.Abs(path1)
	abs2, err2 := filepath.Abs(path2)

	if err1 != nil || err2 != nil {
		return false
	}

	// On Windows, if paths are on different drives, filepath.Rel returns an error
	// which we handle by returning false (paths on different drives are not nested)
	rel, err := filepath.Rel(abs2, abs1)
	if err != nil {
		return false
	}

	// If the relative path doesn't start with "..", then path1 is inside path2
	// Also check that it's not "." (same directory) or empty (same path)
	// On Windows, filepath.Rel uses backslashes, but strings.HasPrefix works with any separator
	return rel != "." && rel != "" && !strings.HasPrefix(rel, "..")
}

// pathsConflict checks if two paths conflict (identical or nested) and returns:
// - 0: no conflict
// - 1: paths are identical
// - 2: path1 is inside path2
// - 3: path2 is inside path1.
func pathsConflict(path1, path2 string) int {
	if strings.EqualFold(filepath.Clean(path1), filepath.Clean(path2)) {
		return 1
	}

	if isPathInside(path1, path2) {
		return 2
	}

	if isPathInside(path2, path1) {
		return 3
	}

	return 0
}

// getStorageType returns the storage driver type name.
// Returns "local" if StorageDriver is nil, otherwise extracts the name from StorageDriver["name"].
func getStorageType(storageDriver map[string]any) string {
	if storageDriver == nil {
		return storageConstants.LocalStorageDriverName
	}

	storeName := fmt.Sprintf("%v", storageDriver["name"])
	if storeName == storageConstants.S3StorageDriverName {
		return storageConstants.S3StorageDriverName
	}

	if storeName == storageConstants.GCSStorageDriverName {
		return storageConstants.GCSStorageDriverName
	}

	return storeName
}

func validateStorageConfig(cfg *config.Config, logger zlog.Logger) error {
	storageConfig := cfg.CopyStorageConfig()
	defaultRootDir := storageConfig.RootDirectory
	defaultStorageType := getStorageType(storageConfig.StorageDriver)

	// Collect all store root directories (default + substores) for nested path checking
	type storeInfo struct {
		route       string // empty for default store
		rootDir     string
		storageType string
	}
	allStores := make([]storeInfo, 0, 1+len(storageConfig.SubPaths))

	allStores = append(allStores, storeInfo{route: "", rootDir: defaultRootDir, storageType: defaultStorageType})
	for route, subStorageConfig := range storageConfig.SubPaths {
		allStores = append(allStores, storeInfo{
			route:       route,
			rootDir:     subStorageConfig.RootDirectory,
			storageType: getStorageType(subStorageConfig.StorageDriver),
		})
	}

	// Sort stores by route to ensure deterministic ordering
	slices.SortFunc(allStores, func(a, b storeInfo) int {
		return strings.Compare(a.route, b.route)
	})

	// Validate each store
	for _, store := range allStores {
		route := store.route
		rootDir := store.rootDir
		storageType := store.storageType

		// Check if this store conflicts with any other store of the same type (identical or nested paths)
		conflictingIdx := slices.IndexFunc(allStores, func(other storeInfo) bool {
			return other.route != route &&
				other.storageType == storageType &&
				pathsConflict(rootDir, other.rootDir) != 0
		})

		if conflictingIdx >= 0 {
			other := allStores[conflictingIdx]
			conflictType := pathsConflict(rootDir, other.rootDir)

			var storeName, otherStoreName string
			if route == "" {
				storeName = "default storage"
			} else {
				storeName = fmt.Sprintf("substore (route: %s)", route)
			}
			if other.route == "" {
				otherStoreName = "default storage"
			} else {
				otherStoreName = fmt.Sprintf("substore (route: %s)", other.route)
			}

			var msg string
			switch conflictType {
			case 1: // identical
				msg = fmt.Sprintf("invalid storage config, %s and %s cannot use the same root directory", storeName, otherStoreName)
			case 2: // rootDir is inside other.rootDir
				msg = fmt.Sprintf("invalid storage config, %s root directory cannot be inside %s root directory",
					storeName, otherStoreName)
			case 3: // other.rootDir is inside rootDir
				msg = fmt.Sprintf("invalid storage config, %s root directory cannot be inside %s root directory",
					otherStoreName, storeName)
			}

			logger.Error().Err(zerr.ErrBadConfig).
				Str("rootDir", rootDir).
				Str("otherRootDir", other.rootDir).
				Str("route", route).
				Str("otherRoute", other.route).
				Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}
	}

	return nil
}

func validateCacheConfig(cfg *config.Config, logger zlog.Logger) error {
	// global
	storageConfig := cfg.CopyStorageConfig()
	// dedupe true, remote storage, remoteCache true, but no cacheDriver (remote)
	//nolint: lll
	if storageConfig.Dedupe && storageConfig.StorageDriver != nil && storageConfig.RemoteCache && storageConfig.CacheDriver == nil {
		msg := "invalid database config, dedupe set to true with remote storage and database, but no remote database configured"
		logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if storageConfig.CacheDriver != nil && storageConfig.RemoteCache {
		// local storage with remote database
		// redis is supported with both local and S3 storage, while dynamodb is only supported with S3
		// redis is only supported with local storage in a non-clustering scenario with a single zot instance,
		if storageConfig.StorageDriver == nil && storageConfig.CacheDriver["name"] != storageConstants.RedisDriverName {
			msg := "invalid database config, cannot have local storage driver with remote database!"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		// unsupported database driver
		if storageConfig.CacheDriver["name"] != storageConstants.DynamoDBDriverName &&
			storageConfig.CacheDriver["name"] != storageConstants.RedisDriverName {
			msg := "invalid database config, unsupported database driver"
			logger.Error().Err(zerr.ErrBadConfig).Interface("cacheDriver", storageConfig.CacheDriver["name"]).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}
	}

	if !storageConfig.RemoteCache && storageConfig.CacheDriver != nil {
		logger.Warn().Err(zerr.ErrBadConfig).Str("directory", storageConfig.RootDirectory).
			Msg("invalid database config, remoteCache set to false but cacheDriver config (remote database)" +
				" provided for directory will ignore and use local database")
	}

	// subpaths
	for _, subPath := range storageConfig.SubPaths {
		// dedupe true, remote storage, remoteCache true, but no cacheDriver (remote)
		//nolint: lll
		if subPath.Dedupe && subPath.StorageDriver != nil && subPath.RemoteCache && subPath.CacheDriver == nil {
			msg := "invalid database config, dedupe set to true with remote storage and database, but no remote database configured!"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		if subPath.CacheDriver != nil && subPath.RemoteCache {
			// local storage with remote caching
			if subPath.StorageDriver == nil {
				msg := "invalid database config, cannot have local storage driver with remote database!"
				logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

				return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
			}

			// unsupported cache driver
			if subPath.CacheDriver["name"] != storageConstants.DynamoDBDriverName {
				msg := "invalid database config, unsupported database driver"
				logger.Error().Err(zerr.ErrBadConfig).Interface("cacheDriver", subPath.CacheDriver["name"]).Msg(msg)

				return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
			}
		}

		if !subPath.RemoteCache && subPath.CacheDriver != nil {
			logger.Warn().Err(zerr.ErrBadConfig).Str("directory", subPath.RootDirectory).
				Msg("invalid database config, remoteCache set to false but cacheDriver config (remote database)" +
					"provided for directory, will ignore and use local database")
		}
	}

	return nil
}

func validateRemoteSessionStoreConfig(cfg *config.Config, logger zlog.Logger) error {
	// it is okay for the session driver config to be nil
	// this is backwards compatible for older configs
	authConfig := cfg.CopyAuthConfig()
	if authConfig == nil || authConfig.SessionDriver == nil {
		return nil
	}

	sessionDriverName, ok := authConfig.SessionDriver["name"]
	if !ok {
		msg := "must provide session driver name!"
		logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	allowedDriverNames := []string{
		storageConstants.RedisDriverName,
		storageConstants.LocalStorageDriverName,
	}

	isValidDriver := false

	for _, allowedDriverName := range allowedDriverNames {
		if allowedDriverName == sessionDriverName {
			isValidDriver = true

			break
		}
	}

	if !isValidDriver {
		msg := fmt.Sprintf("session store driver %s is not allowed!", sessionDriverName)
		logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	// If the redis driver is being used, then session keys must not be configured
	// as redis session store does not support these yet.

	if sessionDriverName == storageConstants.RedisDriverName {
		if authConfig.SessionKeysFile != "" {
			msg := "session keys not supported when redis session driver is used!"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}
	}

	return nil
}

func validateOTelConfig(cfg *extconf.ExtensionConfig) error {
	if !cfg.IsOTelEnabled() {
		return nil
	}

	otelCfg := cfg.GetOTelConfig()

	if otelCfg.Protocol != "" && otelCfg.Protocol != "grpc" && otelCfg.Protocol != "http" {
		return fmt.Errorf("%w: %q", zerr.ErrInvalidOTelProtocol, otelCfg.Protocol)
	}

	if otelCfg.Traces != nil && otelCfg.Traces.SampleRatio != nil &&
		(*otelCfg.Traces.SampleRatio < 0 || *otelCfg.Traces.SampleRatio > 1) {
		return fmt.Errorf("%w: %v", zerr.ErrInvalidOTelSampleRatio, *otelCfg.Traces.SampleRatio)
	}

	if otelCfg.Metrics != nil && otelCfg.Metrics.Interval < 0 {
		return fmt.Errorf("%w: %s", zerr.ErrInvalidOTelInterval, otelCfg.Metrics.Interval)
	}

	scheme, err := validateOTelEndpoint(otelCfg.Endpoint)
	if err != nil {
		return err
	}

	return validateOTelTLS(otelCfg, scheme)
}

// validateOTelEndpoint makes sure that the endpoint is valid. It returns its URL scheme in lower case,
// or an empty string if it is host:port or unset.
// The error does not contain the endpoint, because it can hold a secret.
func validateOTelEndpoint(endpoint string) (string, error) {
	if endpoint == "" {
		return "", nil
	}

	parsed, err := extconf.ParseOTelEndpoint(endpoint)
	if err != nil {
		return "", err
	}

	return parsed.Scheme, nil
}

func validateOTelTLS(otelCfg *extconf.OTelConfig, scheme string) error {
	if otelCfg.Insecure && scheme == "https" {
		return fmt.Errorf("%w: insecure cannot be used with an https endpoint", zerr.ErrInvalidOTelTLS)
	}

	if otelCfg.TLS == nil {
		return nil
	}

	if otelCfg.Insecure {
		return fmt.Errorf("%w: insecure cannot be combined with tls", zerr.ErrInvalidOTelTLS)
	}

	if scheme == "http" {
		return fmt.Errorf("%w: tls cannot be used with an http endpoint", zerr.ErrInvalidOTelTLS)
	}

	if (otelCfg.TLS.Cert == "") != (otelCfg.TLS.Key == "") {
		return fmt.Errorf("%w: cert and key must be set together", zerr.ErrInvalidOTelTLS)
	}

	for _, file := range []string{otelCfg.TLS.CACert, otelCfg.TLS.Cert, otelCfg.TLS.Key} {
		if file == "" {
			continue
		}

		if _, err := os.Stat(file); err != nil {
			return fmt.Errorf("%w: %w", zerr.ErrInvalidOTelTLS, err)
		}
	}

	return nil
}

func validateMetricsConfig(cfg *extconf.ExtensionConfig) error {
	metricsCfg := cfg.GetMetricsPrometheusConfig()
	if metricsCfg == nil {
		return nil
	}

	cleanedPath := path.Clean(metricsCfg.Path)
	// The path when cleaned should be exactly the same as in config
	// to avoid invalid paths from being used for metrics.
	if metricsCfg.Path != cleanedPath {
		return zerr.ErrInvalidMetricsPath
	}

	if !strings.HasPrefix(metricsCfg.Path, "/") {
		return zerr.ErrInvalidMetricsPathPrefix
	}

	disallowedMetricsPaths := []string{"/", "/v2"}

	if slices.Contains(disallowedMetricsPaths, metricsCfg.Path) {
		return zerr.ErrDisallowedMetricsPath
	}

	return nil
}

func validateEventsConfig(cfg *extconf.ExtensionConfig) error {
	eventsCfg := cfg.GetEventsConfig()
	if eventsCfg == nil {
		return nil
	}

	// The prefix replaces the leading segment of dot-separated event types,
	// so it must not create empty segments in the rendered type.
	prefix := eventsCfg.TypePrefix
	if strings.HasPrefix(prefix, ".") || strings.HasSuffix(prefix, ".") || strings.Contains(prefix, "..") {
		return fmt.Errorf("%w: events typePrefix must not contain a leading, trailing or double dot", zerr.ErrBadConfig)
	}

	return nil
}

func validateExtensionsConfig(cfg *config.Config, logger zlog.Logger) error {
	extensionsConfig := cfg.CopyExtensionsConfig()
	if extensionsConfig != nil && extensionsConfig.Mgmt != nil {
		logger.Warn().Msg("mgmt extensions configuration option has been made redundant and will be ignored.")
	}

	if extensionsConfig != nil && extensionsConfig.APIKey != nil {
		logger.Warn().Msg("apikey extension configuration will be ignored as API keys " +
			"are now configurable in the HTTP settings.")
	}

	if extensionsConfig != nil {
		if metricsValErr := validateMetricsConfig(extensionsConfig); metricsValErr != nil {
			joinedErr := errors.Join(zerr.ErrBadConfig, metricsValErr)
			logger.Error().Err(joinedErr).Msg("invalid metrics config")

			return joinedErr
		}

		if otelValErr := validateOTelConfig(extensionsConfig); otelValErr != nil {
			joinedErr := errors.Join(zerr.ErrBadConfig, otelValErr)
			logger.Error().Err(joinedErr).Msg("invalid otel config")

			return joinedErr
		}

		if eventsValErr := validateEventsConfig(extensionsConfig); eventsValErr != nil {
			logger.Error().Err(eventsValErr).Msg("invalid events config")

			return eventsValErr
		}

		if extensionsConfig.Search != nil && extensionsConfig.Search.CVE != nil &&
			extensionsConfig.Search.CVE.Trivy != nil && extensionsConfig.Search.CVE.Trivy.IgnoreFile != "" {
			ignoreFile := extensionsConfig.Search.CVE.Trivy.IgnoreFile

			file, err := os.Open(ignoreFile)
			if err != nil {
				wrappedErr := fmt.Errorf("%w: failed to open Trivy ignore file %q: %w", zerr.ErrBadConfig, ignoreFile, err)
				logger.Error().Err(wrappedErr).Msg("invalid Trivy ignore file")

				return wrappedErr
			}

			fileInfo, statErr := file.Stat()
			closeErr := file.Close()
			if statErr != nil {
				wrappedErr := fmt.Errorf("%w: failed to stat Trivy ignore file %q: %w", zerr.ErrBadConfig, ignoreFile, statErr)
				logger.Error().Err(wrappedErr).Msg("invalid Trivy ignore file")

				return wrappedErr
			}

			if closeErr != nil {
				wrappedErr := fmt.Errorf("%w: failed to close Trivy ignore file %q: %w", zerr.ErrBadConfig, ignoreFile, closeErr)
				logger.Error().Err(wrappedErr).Msg("invalid Trivy ignore file")

				return wrappedErr
			}

			if !fileInfo.Mode().IsRegular() {
				wrappedErr := fmt.Errorf("%w: Trivy ignore file %q is not a regular file", zerr.ErrBadConfig, ignoreFile)
				logger.Error().Err(wrappedErr).Msg("invalid Trivy ignore file")

				return wrappedErr
			}
		}
	}

	if extensionsConfig.IsUIEnabled() {
		// it would make sense to also check for mgmt and user prefs to be enabled,
		// but those are both enabled by having the search and ui extensions enabled
		if !extensionsConfig.IsSearchEnabled() {
			msg := "failed to enable ui, search extension must be enabled"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}
	}

	//nolint:lll
	storageConfig := cfg.CopyStorageConfig()
	if storageConfig.StorageDriver != nil && extensionsConfig.IsCveScanningEnabled() {
		msg := "failed to enable cve scanning due to incompatibility with remote storage, please disable cve"
		logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	for _, subPath := range storageConfig.SubPaths {
		//nolint:lll
		if subPath.StorageDriver != nil && extensionsConfig.IsCveScanningEnabled() {
			msg := "failed to enable cve scanning due to incompatibility with remote storage, please disable cve"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}
	}

	return nil
}

func validateStorageConfigSection(
	cfg *config.Config, logger zlog.Logger, storageConfig config.GlobalStorageConfig,
) error {
	// Redirect mode requires a backend capable of issuing external signed URLs.
	// With local storage there is no target URL to redirect clients to.
	if storageConfig.RedirectBlobURL && len(storageConfig.StorageDriver) == 0 {
		msg := "invalid storage config, redirectBlobURL is supported only for s3/gcs/azure storage"
		logger.Error().Err(zerr.ErrBadConfig).Bool("redirectBlobURL", storageConfig.RedirectBlobURL).
			Str("storageDriver", storageConstants.LocalStorageDriverName).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if len(storageConfig.StorageDriver) != 0 {
		// enforce s3/gcs/azure driver in case of using storage driver
		if storageConfig.StorageDriver["name"] != storageConstants.S3StorageDriverName &&
			storageConfig.StorageDriver["name"] != storageConstants.GCSStorageDriverName &&
			storageConfig.StorageDriver["name"] != storageConstants.AzureStorageDriverName {
			msg := "unsupported storage driver"
			logger.Error().Err(zerr.ErrBadConfig).Interface("storageDriver", storageConfig.StorageDriver["name"]).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		// enforce tmpDir in case sync + s3/gcs
		extensionsConfig := cfg.CopyExtensionsConfig()
		if extensionsConfig.IsSyncEnabled() && extensionsConfig.Sync.DownloadDir == "" {
			msg := "using both sync and remote storage features needs config.Extensions.Sync.DownloadDir to be specified"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}
	}

	// enforce s3/gcs driver on subpaths in case of using storage driver
	if len(storageConfig.SubPaths) > 0 {
		for route, subStorageConfig := range storageConfig.SubPaths {
			// Apply the same redirect precondition per subpath because subpaths can
			// override driver config independently from the default store.
			if subStorageConfig.RedirectBlobURL && len(subStorageConfig.StorageDriver) == 0 {
				msg := "invalid storage config, redirectBlobURL is supported only for s3/gcs/azure storage"
				logger.Error().Err(zerr.ErrBadConfig).Str("subpath", route).
					Bool("redirectBlobURL", subStorageConfig.RedirectBlobURL).
					Str("storageDriver", storageConstants.LocalStorageDriverName).Msg(msg)

				return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
			}

			if len(subStorageConfig.StorageDriver) != 0 {
				if subStorageConfig.StorageDriver["name"] != storageConstants.S3StorageDriverName &&
					subStorageConfig.StorageDriver["name"] != storageConstants.GCSStorageDriverName &&
					subStorageConfig.StorageDriver["name"] != storageConstants.AzureStorageDriverName {
					msg := "unsupported storage driver"
					logger.Error().Err(zerr.ErrBadConfig).Str("subpath", route).Interface("storageDriver",
						subStorageConfig.StorageDriver["name"]).Msg(msg)

					return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
				}

				// enforce tmpDir in case sync + s3/gcs
				extensionsConfig := cfg.CopyExtensionsConfig()
				if extensionsConfig.IsSyncEnabled() && extensionsConfig.Sync.DownloadDir == "" {
					msg := "using both sync and remote storage features needs config.Extensions.Sync.DownloadDir to be specified"
					logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

					return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
				}
			}
		}
	}

	return nil
}

func validateConfiguration(config *config.Config, logger zlog.Logger) error {
	if err := validateHTTP(config, logger); err != nil {
		return err
	}

	if err := validateGC(config, logger); err != nil {
		return err
	}

	if err := validateAPIKeyMaxLifetime(config, logger); err != nil {
		return err
	}

	if err := validateLDAP(config, logger); err != nil {
		return err
	}

	if err := validateMTLS(config, logger); err != nil {
		return err
	}

	if err := validateOpenIDConfig(config, logger); err != nil {
		return err
	}

	if err := validateBearerConfig(config, logger); err != nil {
		return err
	}

	if err := validateSync(config, logger); err != nil {
		return err
	}

	if err := validateStorageConfig(config, logger); err != nil {
		return err
	}

	if err := validateCacheConfig(config, logger); err != nil {
		return err
	}

	if err := validateRemoteSessionStoreConfig(config, logger); err != nil {
		return err
	}

	if err := validateExtensionsConfig(config, logger); err != nil {
		return err
	}

	// check authorization config, it should have basic auth enabled or ldap, api keys or OpenID
	accessControlConfig := config.CopyAccessControlConfig()
	if accessControlConfig != nil {
		// checking for anonymous policy only authorization config: no users, no policies but anonymous policy
		if err := validateAuthzPolicies(config, logger); err != nil {
			return err
		}
	}

	storageConfig := config.CopyStorageConfig()
	if err := validateStorageConfigSection(config, logger, storageConfig); err != nil {
		return err
	}

	// check glob patterns in authz config are compilable
	if accessControlConfig != nil {
		for pattern := range accessControlConfig.Repositories {
			ok := glob.ValidatePattern(pattern)
			if !ok {
				msg := "failed to compile authorization pattern"
				logger.Error().Err(glob.ErrBadPattern).Str("pattern", pattern).Msg(msg)

				return fmt.Errorf("%w: %s", glob.ErrBadPattern, msg)
			}
		}
	}

	// check validity of scale out cluster config
	if err := validateClusterConfig(config, logger); err != nil {
		return err
	}

	return nil
}

func validateOpenIDConfig(cfg *config.Config, logger zlog.Logger) error {
	authConfig := cfg.CopyAuthConfig()
	// can't check with IsOpenIDAuthEnabled(), because it can't test invalid providers
	if authConfig != nil && authConfig.OpenID != nil && len(authConfig.OpenID.Providers) > 0 {
		for provider, providerConfig := range authConfig.OpenID.Providers {
			//nolint: gocritic
			if config.IsOpenIDSupported(provider) {
				if providerConfig.ClientID == "" || providerConfig.Issuer == "" ||
					len(providerConfig.Scopes) == 0 {
					msg := "OpenID provider config requires clientid, issuer and scopes parameters"
					logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

					return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
				}
			} else if config.IsOauth2Supported(provider) {
				if providerConfig.ClientID == "" || len(providerConfig.Scopes) == 0 {
					msg := "OAuth2 provider config requires clientid and scopes parameters"
					logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

					return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
				}
			} else {
				msg := "unsupported openid/oauth2 provider"
				logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

				return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
			}
		}
	}

	return nil
}

func validateBearerConfig(cfg *config.Config, logger zlog.Logger) error {
	authConfig := cfg.CopyAuthConfig()
	if authConfig == nil || authConfig.Bearer == nil {
		return nil
	}

	bearer := authConfig.Bearer

	if bearer.Cert != "" && bearer.AWSSecretsManager != nil {
		msg := "cannot configure both cert and awsSecretsManager for bearer authentication"
		logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if bearer.UpstreamTokenEndpoint != nil {
		upstreamTokenEndpoint := bearer.UpstreamTokenEndpoint
		if upstreamTokenEndpoint.Realm == "" || upstreamTokenEndpoint.Service == "" {
			msg := "upstreamTokenEndpoint.realm and upstreamTokenEndpoint.service must be configured together"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		upstreamRealm, err := url.Parse(upstreamTokenEndpoint.Realm)
		if err != nil || upstreamRealm.Scheme == "" || upstreamRealm.Host == "" {
			msg := "upstreamTokenEndpoint.realm must be an absolute URL"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		if !strings.EqualFold(upstreamRealm.Scheme, constants.SchemeHTTPS) {
			if !strings.EqualFold(upstreamRealm.Scheme, constants.SchemeHTTP) || !upstreamTokenEndpoint.AllowInsecureHTTP {
				msg := "upstreamTokenEndpoint.realm must use https unless " +
					"upstreamTokenEndpoint.allowInsecureHttp is true"
				logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

				return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
			}

			logger.Warn().Msg("upstreamTokenEndpoint.allowInsecureHttp is enabled; " +
				"token endpoint credentials may be sent over plaintext HTTP")
		}
	}

	if bearer.AWSSecretsManager != nil {
		asm := bearer.AWSSecretsManager

		if asm.Region == "" {
			msg := "awsSecretsManager region must be specified"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		if asm.SecretName == "" {
			msg := "awsSecretsManager secretName must be specified"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		if asm.RefreshInterval < 0 {
			msg := "awsSecretsManager refreshInterval must be non-negative"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}
	}

	return nil
}

func validateAuthzPolicies(config *config.Config, logger zlog.Logger) error {
	authConfig := config.CopyAuthConfig()
	accessControlConfig := config.CopyAccessControlConfig()

	logger.Info().Msg("checking if anonymous authorization is the only type of authorization policy configured")

	// if no authentication is configured, policies must be anonymous-only;
	if !authConfig.IsBasicAuthnEnabled() && !config.IsMTLSAuthEnabled() && !authConfig.IsBearerAuthEnabled() &&
		!accessControlConfig.ContainsOnlyAnonymousPolicy() &&
		!accessControlConfig.ContainsOnlyMetricsAnonymousPolicy() {
		msg := "access control config requires one of htpasswd, ldap, openid or mTLS authentication " +
			"or using only 'anonymousPolicy' policies"
		logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if _, err := api.CompileAccessControl(accessControlConfig); err != nil {
		logger.Error().Err(err).Msg("failed to compile access control policy conditions")

		return fmt.Errorf("%w: %w", zerr.ErrBadConfig, err)
	}

	return nil
}

//nolint:gocyclo,cyclop,nestif
func applyDefaultValues(config *config.Config, viperInstance *viper.Viper, logger zlog.Logger) {
	defaultVal := true

	if config.Extensions == nil && viperInstance.Get("extensions") != nil {
		config.Extensions = &extconf.ExtensionConfig{}

		extMap := viperInstance.GetStringMap("extensions")
		_, ok := extMap["metrics"]

		if ok {
			// we found a config like `"extensions": {"metrics": {}}`
			// Note: In case metrics is not empty the config.Extensions will not be nil and we will not reach here
			config.Extensions.Metrics = &extconf.MetricsConfig{}
		}

		_, ok = extMap["search"]
		if ok {
			// we found a config like `"extensions": {"search": {}}`
			// Note: In case search is not empty the config.Extensions will not be nil and we will not reach here
			config.Extensions.Search = &extconf.SearchConfig{}
		}

		_, ok = extMap["scrub"]
		if ok {
			// we found a config like `"extensions": {"scrub:": {}}`
			// Note: In case scrub is not empty the config.Extensions will not be nil and we will not reach here
			config.Extensions.Scrub = &extconf.ScrubConfig{}
		}

		_, ok = extMap["trust"]
		if ok {
			// we found a config like `"extensions": {"trust:": {}}`
			// Note: In case trust is not empty the config.Extensions will not be nil and we will not reach here
			config.Extensions.Trust = &extconf.ImageTrustConfig{}
		}

		_, ok = extMap["ui"]
		if ok {
			// we found a config like `"extensions": {"ui:": {}}`
			// Note: In case UI is not empty the config.Extensions will not be nil and we will not reach here
			config.Extensions.UI = &extconf.UIConfig{}
		}
	}

	if config.Extensions != nil {
		if config.Extensions.Sync != nil {
			if config.Extensions.Sync.Enable == nil {
				config.Extensions.Sync.Enable = &defaultVal
			}

			for idx := range config.Extensions.Sync.Registries {
				regCfg := &config.Extensions.Sync.Registries[idx]
				if regCfg.TLSVerify == nil {
					regCfg.TLSVerify = &defaultVal
				}

				if regCfg.SyncTimeout == 0 {
					regCfg.SyncTimeout = syncConstants.DefaultSyncTimeout
				}

				if regCfg.ResponseHeaderTimeout == 0 {
					regCfg.ResponseHeaderTimeout = syncConstants.DefaultResponseHeaderTimeout
				}

				if regCfg.PreserveDigest {
					logger.Warn().Int("registryIndex", idx).
						Msg("extensions.sync.registries[].preserveDigest is deprecated and ignored; " +
							"docker media types are stored as-is when http.compat includes docker2s2, " +
							"otherwise sync rejects them")
				}
			}
		}

		if config.Extensions.Search != nil {
			if config.Extensions.Search.Enable == nil {
				config.Extensions.Search.Enable = &defaultVal
			}

			if *config.Extensions.Search.Enable && config.Extensions.Search.CVE != nil {
				defaultUpdateInterval, _ := time.ParseDuration("2h")

				if config.Extensions.Search.CVE.UpdateInterval < defaultUpdateInterval {
					config.Extensions.Search.CVE.UpdateInterval = defaultUpdateInterval

					logger.Warn().Msg("cve update interval set to too-short interval < 2h, " +
						"changing update duration to 2 hours and continuing.")
				}

				if config.Extensions.Search.CVE.Trivy == nil {
					config.Extensions.Search.CVE.Trivy = &extconf.TrivyConfig{}
				}

				if config.Extensions.Search.CVE.Trivy.DBRepository == "" {
					defaultDBDownloadURL := "ghcr.io/aquasecurity/trivy-db"
					logger.Info().Str("url", defaultDBDownloadURL).Str("component", "config").
						Msg("using default trivy-db download URL.")

					config.Extensions.Search.CVE.Trivy.DBRepository = defaultDBDownloadURL
				}

				if config.Extensions.Search.CVE.Trivy.JavaDBRepository == "" {
					defaultJavaDBDownloadURL := "ghcr.io/aquasecurity/trivy-java-db"
					logger.Info().Str("url", defaultJavaDBDownloadURL).Str("component", "config").
						Msg("using default trivy-java-db download URL.")

					config.Extensions.Search.CVE.Trivy.JavaDBRepository = defaultJavaDBDownloadURL
				}

				if len(config.Extensions.Search.CVE.Trivy.VulnSeveritySources) == 0 {
					defaultVulnSeveritySources := []string{"auto"}
					logger.Info().Strs("vulnSeveritySources", defaultVulnSeveritySources).Str("component", "config").
						Msg("using default trivy vulnerability severity sources.")

					config.Extensions.Search.CVE.Trivy.VulnSeveritySources = defaultVulnSeveritySources
				}

				if config.Extensions.Search.CVE.Trivy.DetectionPriority == "" {
					defaultDetectionPriority := "precise"
					logger.Info().Str("detectionPriority", defaultDetectionPriority).Str("component", "config").
						Msg("using default trivy detection priority.")
					config.Extensions.Search.CVE.Trivy.DetectionPriority = defaultDetectionPriority
				}
			}
		}

		if config.Extensions.Metrics != nil {
			if config.Extensions.Metrics.Enable == nil {
				config.Extensions.Metrics.Enable = &defaultVal
			}

			if config.Extensions.Metrics.Prometheus == nil {
				config.Extensions.Metrics.Prometheus = &extconf.PrometheusConfig{Path: constants.DefaultMetricsExtensionRoute}
			}
		}

		if config.Extensions.Scrub != nil {
			if config.Extensions.Scrub.Enable == nil {
				config.Extensions.Scrub.Enable = &defaultVal
			}

			if config.Extensions.Scrub.Interval == 0 {
				config.Extensions.Scrub.Interval = 24 * time.Hour //nolint:mnd
			}

			// Validate minimum scrub interval
			minScrubInterval, _ := time.ParseDuration("2h")
			if config.Extensions.Scrub.Interval < minScrubInterval {
				config.Extensions.Scrub.Interval = minScrubInterval

				logger.Warn().Msg("scrub interval set to too-short interval < 2h, " +
					"changing scrub duration to 2 hours and continuing.")
			}
		}

		if config.Extensions.UI != nil {
			if config.Extensions.UI.Enable == nil {
				config.Extensions.UI.Enable = &defaultVal
			}
		}

		if config.Extensions.Trust != nil {
			if config.Extensions.Trust.Enable == nil {
				config.Extensions.Trust.Enable = &defaultVal
			}
		}

		if config.Extensions.Lint != nil {
			if config.Extensions.Lint.Enable == nil {
				config.Extensions.Lint.Enable = &defaultVal
			}
		}
	}

	// set default values in case GC is disabled
	if !config.Storage.GC {
		if viperInstance.Get("storage::gcdelay") == nil {
			config.Storage.GCDelay = 0
		}

		if viperInstance.Get("storage::retention::delay") == nil {
			config.Storage.Retention.Delay = 0
		}

		if viperInstance.Get("storage::gcinterval") == nil {
			config.Storage.GCInterval = 0
		}
	} else if !viperInstance.IsSet("storage::retention::delay") {
		// if GC is enabled, retentionDelay is set to gcDelay by default
		// it could be default gcDelay or the custom value set in the config file
		config.Storage.Retention.Delay = config.Storage.GCDelay
	}

	// apply deleteUntagged default
	for idx := range config.Storage.Retention.Policies {
		if !viperInstance.IsSet("storage::retention::policies::" + strconv.Itoa(idx) + "::deleteUntagged") {
			config.Storage.Retention.Policies[idx].DeleteUntagged = &defaultVal
		}
	}

	// cache settings

	// global storage

	// if dedupe is true but remoteCache bool not set in config file
	// for cloud based storage, remoteCache defaults to true
	if config.Storage.Dedupe && !viperInstance.IsSet("storage::remotecache") && config.Storage.StorageDriver != nil {
		config.Storage.RemoteCache = true
	}

	if config.Storage.StorageDriver != nil {
		// s3 dedup=false, check for previous dedupe usage and set to true if cachedb found
		if !config.Storage.Dedupe {
			cacheDir, _ := config.Storage.StorageDriver["rootdirectory"].(string)
			cachePath := path.Join(cacheDir, storageConstants.BoltdbName+storageConstants.DBExtensionName)

			if _, err := os.Stat(cachePath); err == nil {
				logger.Info().Str("component", "config").Msg("dedupe set to false for s3 driver but used to be true.")
				logger.Info().Str("cache path", cachePath).Msg("found cache database")

				config.Storage.RemoteCache = false
			}
		}

		// backward compatibility for s3 storage driver
		// if regionendpoint is provided, forcepathstyle should be set to true
		// ref: https://github.com/distribution/distribution/pull/4291
		if config.Storage.StorageDriver["name"] == storageConstants.S3StorageDriverName {
			_, hasRegionEndpoint := config.Storage.StorageDriver["regionendpoint"]
			_, hasForcePathStyle := config.Storage.StorageDriver["forcepathstyle"]

			if hasRegionEndpoint && !hasForcePathStyle {
				logger.Warn().
					Msg("deprecated: automatically setting forcepathstyle to true for s3 storage driver.")
				config.Storage.StorageDriver["forcepathstyle"] = true
			}
		}
	}

	// subpaths
	for name, storageConfig := range config.Storage.SubPaths {
		// if dedupe is true but remoteCache bool not set in config file
		// for cloud based storage, remoteCache defaults to true
		if storageConfig.Dedupe && !viperInstance.IsSet("storage::subpaths::"+name+"::remotecache") && storageConfig.StorageDriver != nil { //nolint:lll
			storageConfig.RemoteCache = true
		}

		// s3 dedup=false, check for previous dedupe usage and set to true if cachedb found
		if !storageConfig.Dedupe && storageConfig.StorageDriver != nil {
			subpathCacheDir, _ := storageConfig.StorageDriver["rootdirectory"].(string)
			subpathCachePath := path.Join(subpathCacheDir, storageConstants.BoltdbName+storageConstants.DBExtensionName)

			if _, err := os.Stat(subpathCachePath); err == nil {
				logger.Info().Str("component", "config").Msg("dedupe set to false for s3 driver but used to be true. ")
				logger.Info().Str("cache path", subpathCachePath).Msg("found cache database")

				storageConfig.RemoteCache = false
			}
		}

		// if gc is enabled
		if storageConfig.GC {
			// and gcDelay is not set, it is set to default value
			if !viperInstance.IsSet("storage::subpaths::" + name + "::gcdelay") {
				storageConfig.GCDelay = storageConstants.DefaultGCDelay
			}

			// and retentionDelay is not set, it is set to default value
			if !viperInstance.IsSet("storage::subpaths::" + name + "::retention::delay") {
				// retentionDelay is set to gcDelay by default
				// it could be default gcDelay or the custom value set in the config file
				storageConfig.Retention.Delay = storageConfig.GCDelay
			}

			// and gcInterval is not set, it is set to default value
			if !viperInstance.IsSet("storage::subpaths::" + name + "::gcinterval") {
				storageConfig.GCInterval = storageConstants.DefaultGCInterval
			}
		}

		// apply deleteUntagged default
		for idx := range storageConfig.Retention.Policies {
			deleteUntaggedKey := fmt.Sprintf("storage::subpaths::%s::retention::policies::%d::deleteUntagged",
				name, idx,
			)
			if !viperInstance.IsSet(deleteUntaggedKey) {
				storageConfig.Retention.Policies[idx].DeleteUntagged = &defaultVal
			}
		}

		config.Storage.SubPaths[name] = storageConfig
	}

	if config.HTTP.ReadTimeout == nil {
		readTimeout := defaultReadTimeout
		config.HTTP.ReadTimeout = &readTimeout
	}

	if config.HTTP.WriteTimeout == nil {
		writeTimeout := defaultWriteTimeout
		config.HTTP.WriteTimeout = &writeTimeout
	}

	if config.HTTP.ShutdownTimeout == nil {
		shutdownTimeout := defaultShutdownTimeout
		config.HTTP.ShutdownTimeout = &shutdownTimeout
	}

	// if OpenID authentication is enabled,
	// API Keys are also enabled in order to provide data path authentication
	if config.HTTP.Auth != nil && config.HTTP.Auth.OpenID != nil {
		config.HTTP.Auth.APIKey = true
	}
}

func updateDistSpecVersion(config *config.Config, logger zlog.Logger) {
	if config.DistSpecVersion == distspec.Version {
		return
	}

	logger.Warn().Str("config version", config.DistSpecVersion).Str("supported version", distspec.Version).
		Msg("config dist-spec version differs from version actually used")

	config.DistSpecVersion = distspec.Version
}

func LoadConfiguration(config *config.Config, configPath string) error {
	logger := zlog.NewLogger("info", "")

	// Default is dot (.) but because we allow glob patterns in authz
	// we need another key delimiter.
	viperInstance := viper.NewWithOptions(viper.KeyDelimiter("::"))

	ext := filepath.Ext(configPath)
	ext = strings.Replace(ext, ".", "", 1)

	/* if file extension is not supported, try everything
	it's also possible that the filename is starting with a dot eg: ".config". */
	if !slices.Contains(viper.SupportedExts, ext) {
		ext = ""
	}

	switch ext {
	case "":
		logger.Info().Str("path", configPath).Msg("config file with no extension, trying all supported config types")

		var err error

		for _, configType := range viper.SupportedExts {
			viperInstance.SetConfigType(configType)
			viperInstance.SetConfigFile(configPath)

			err = viperInstance.ReadInConfig()
			if err == nil {
				break
			}
		}

		if err != nil {
			logger.Error().Err(err).Str("path", configPath).Msg("failed to read configuration, tried all supported config types")

			return err
		}
	default:
		viperInstance.SetConfigFile(configPath)

		if err := viperInstance.ReadInConfig(); err != nil {
			logger.Error().Err(err).Str("path", configPath).Msg("failed to read configuration")

			return err
		}
	}

	metaData := &mapstructure.Metadata{}

	decoderOpts := []viper.DecoderConfigOption{
		metadataConfig(metaData),
		viper.DecodeHook(configDecodeHook()),
	}

	if err := viperInstance.UnmarshalExact(&config, decoderOpts...); err != nil {
		logger.Error().Err(err).Msg("failed to unmarshal new config")

		return err
	}

	// Validate log level before creating logger to avoid panic
	if _, err := zlog.ParseLevel(config.Log.Level); err != nil {
		logger.Error().Err(zerr.ErrBadConfig).Str("level", config.Log.Level).Msg(err.Error())

		return err
	}

	log := zlog.NewLogger(config.Log.Level, config.Log.Output)

	if len(metaData.Keys) == 0 {
		msg := "failed to load config due to the absence of any key:value pair"
		logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if len(metaData.Unused) > 0 {
		msg := "failed to load config due to unknown keys"
		logger.Error().Err(zerr.ErrBadConfig).Strs("keys", metaData.Unused).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if err := updateLDAPConfig(config); err != nil {
		logger.Error().Err(err).Msg("failed to read ldap config file")

		return err
	}

	if err := updateOpenIDConfig(config); err != nil {
		logger.Error().Err(err).Msg("failed to read openid provider config file(s)")

		return err
	}

	if err := loadSessionKeys(config); err != nil {
		logger.Error().Err(err).Msg("failed to read sessionKeysFile")

		return err
	}

	// defaults
	applyDefaultValues(config, viperInstance, log)

	// various config checks
	if err := validateConfiguration(config, log); err != nil {
		return err
	}

	// update distSpecVersion
	updateDistSpecVersion(config, log)

	return nil
}

func loadSessionKeys(conf *config.Config) error {
	if conf.HTTP.Auth != nil && conf.HTTP.Auth.SessionKeysFile != "" {
		var sessionKeys config.SessionKeys

		if err := readSecretFile(conf.HTTP.Auth.SessionKeysFile, &sessionKeys, false); err != nil {
			return err
		}

		if sessionKeys.HashKey != "" {
			conf.HTTP.Auth.SessionHashKey = []byte(sessionKeys.HashKey)
		}

		if sessionKeys.EncryptKey != "" {
			conf.HTTP.Auth.SessionEncryptKey = []byte(sessionKeys.EncryptKey)
		}
	}

	return nil
}

func updateLDAPConfig(conf *config.Config) error {
	if conf.HTTP.Auth == nil || conf.HTTP.Auth.LDAP == nil {
		return nil
	}

	if conf.HTTP.Auth.LDAP.CredentialsFile == "" {
		conf.HTTP.Auth.LDAP.SetBindDN("anonym-user")

		return nil
	}

	var newLDAPCredentials config.LDAPCredentials

	if err := readSecretFile(conf.HTTP.Auth.LDAP.CredentialsFile, &newLDAPCredentials, true); err != nil {
		return err
	}

	conf.HTTP.Auth.LDAP.SetBindDN(newLDAPCredentials.BindDN)
	conf.HTTP.Auth.LDAP.SetBindPassword(newLDAPCredentials.BindPassword)

	return nil
}

func updateOpenIDConfig(conf *config.Config) error {
	logger := zlog.NewLogger("info", "")

	if conf.HTTP.Auth == nil || conf.HTTP.Auth.OpenID == nil {
		return nil
	}

	for name, provider := range conf.HTTP.Auth.OpenID.Providers {
		if provider.CredentialsFile != "" {
			var newOpenIDCredentials config.OpenIDCredentials

			if err := readSecretFile(provider.CredentialsFile, &newOpenIDCredentials, true); err != nil {
				return err
			}

			provider.ClientID = newOpenIDCredentials.ClientID
			provider.ClientSecret = newOpenIDCredentials.ClientSecret

			conf.HTTP.Auth.OpenID.Providers[name] = provider
		} else {
			logger.Warn().Str("provider", name).
				Msg("deprecated: use the new OpenID provider credentialsfile instead of clientid and clientsecret.")
		}
	}

	return nil
}

func readSecretFile(path string, v any, checkUnsetFields bool) error { //nolint: varnamelen
	logger := zlog.NewLogger("info", "")

	viperInstance := viper.NewWithOptions(viper.KeyDelimiter("::"))

	viperInstance.SetConfigFile(path)

	if err := viperInstance.ReadInConfig(); err != nil {
		logger.Error().Err(err).Str("path", path).Msg("failed to read secret file configuration")

		return errors.Join(zerr.ErrBadConfig, err)
	}

	metaData := &mapstructure.Metadata{}
	if err := viperInstance.Unmarshal(v, metadataConfig(metaData)); err != nil {
		logger.Error().Err(err).Str("path", path).Msg("failed to unmarshal secret file config")

		return errors.Join(zerr.ErrBadConfig, err)
	}

	if len(metaData.Keys) == 0 {
		msg := "failed to load secret file due to the absence of any key:value pair"
		logger.Error().Err(zerr.ErrBadConfig).Str("path", path).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if len(metaData.Unused) > 0 {
		msg := "failed to load secret file due to unknown keys"
		logger.Error().Err(zerr.ErrBadConfig).Str("path", path).Strs("keys", metaData.Unused).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if checkUnsetFields && len(metaData.Unset) > 0 {
		msg := "failed to load secret file due to unset keys"
		logger.Error().Err(zerr.ErrBadConfig).Strs("keys", metaData.Unset).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	return nil
}

func validateLDAP(config *config.Config, logger zlog.Logger) error {
	// LDAP mandatory configuration
	authConfig := config.CopyAuthConfig()
	if authConfig.IsLdapAuthEnabled() {
		ldap := authConfig.LDAP
		if ldap.UserAttribute == "" {
			msg := "invalid LDAP configuration, missing mandatory key: userAttribute"
			logger.Error().Str("userAttribute", ldap.UserAttribute).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrLDAPConfig, msg)
		}

		if ldap.Address == "" {
			msg := "invalid LDAP configuration, missing mandatory key: address"
			logger.Error().Str("address", ldap.Address).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrLDAPConfig, msg)
		}

		if ldap.BaseDN == "" {
			msg := "invalid LDAP configuration, missing mandatory key: basedn"
			logger.Error().Str("basedn", ldap.BaseDN).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrLDAPConfig, msg)
		}
	}

	return nil
}

// validateMTLS checks if the authentication settings for MTLS are valid.
func validateMTLS(config *config.Config, logger zlog.Logger) error {
	mtlsConfig := config.CopyAuthConfig().GetMTLSConfig()
	if mtlsConfig == nil {
		return nil
	}

	// If mTLS config is present, TLS must be properly configured
	if !config.IsMTLSAuthEnabled() {
		msg := "mTLS configuration requires TLS to be enabled with CA certificate"
		logger.Error().Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if len(mtlsConfig.IdentityAttibutes) > 0 {
		validIdentityAttributes := []string{
			"CommonName", "CN", "Subject", "DN", "Email", "rfc822name", "URI", "URL", "DNSName", "DNS",
		}

		var unrecognizedIdentityAttributes []string

		for _, source := range mtlsConfig.IdentityAttibutes {
			idx := slices.IndexFunc(validIdentityAttributes,
				func(s string) bool {
					return strings.EqualFold(strings.TrimSpace(source), strings.TrimSpace(s))
				},
			)

			if idx < 0 {
				unrecognizedIdentityAttributes = append(unrecognizedIdentityAttributes, source)
			}
		}

		if len(unrecognizedIdentityAttributes) > 0 {
			logger.Error().Strs("identityAttributes", unrecognizedIdentityAttributes).Msg("unsupported identityAttributes")

			return fmt.Errorf("%w: %s", zerr.ErrUnsupportedIdentityAttribute, strings.Join(unrecognizedIdentityAttributes, ","))
		}
	}

	idx := slices.IndexFunc(mtlsConfig.IdentityAttibutes,
		func(s string) bool {
			return strings.ToLower(strings.TrimSpace(s)) == "uri" || strings.ToLower(strings.TrimSpace(s)) == "url"
		},
	)

	useSan := idx >= 0

	if mtlsConfig.DNSANIndex != 0 && !useSan {
		logger.Error().Int("dnsSanIndex", mtlsConfig.DNSANIndex).Strs("identityAttributes", mtlsConfig.IdentityAttibutes).
			Msg("dnsSanIndex is only supported for URI/URL MTLS identity attribute")

		return fmt.Errorf("%w: dnsSanIndex is only supported for URI/URL MTLS identity attribute",
			zerr.ErrBadConfig)
	}

	if mtlsConfig.EmailSANIndex != 0 && !useSan {
		logger.Error().Int("emailSanIndex", mtlsConfig.EmailSANIndex).
			Strs("identityAttributes", mtlsConfig.IdentityAttibutes).
			Msg("emailSanIndex is only supported for URI/URL MTLS identity attribute")

		return fmt.Errorf("%w: emailSanIndex is only supported for URI/URL MTLS identity attribute",
			zerr.ErrBadConfig)
	}

	if mtlsConfig.URISANIndex != 0 && !useSan {
		logger.Error().Int("uriSanIndex", mtlsConfig.URISANIndex).Strs("identityAttributes", mtlsConfig.IdentityAttibutes).
			Msg("uriSanIndex is only supported for URI/URL MTLS identity attribute")

		return fmt.Errorf("%w: uriSanIndex is only supported for URI/URL MTLS identity attribute",
			zerr.ErrBadConfig)
	}

	if mtlsConfig.URISANPattern != "" {
		if !useSan {
			logger.Error().Str("uriSanPattern", mtlsConfig.URISANPattern).
				Strs("identityAttributes", mtlsConfig.IdentityAttibutes).
				Msg("uriSanPattern is only supported for URI/URL MTLS identity attribute")

			return fmt.Errorf("%w: uriSanPattern is only supported for URI/URL MTLS identity attribute",
				zerr.ErrBadConfig)
		}

		if _, err := regexp.Compile(mtlsConfig.URISANPattern); err != nil {
			logger.Error().Str("uriSanPattern", mtlsConfig.URISANPattern).Msg("invalid regex pattern")

			return fmt.Errorf("%w: %s", zerr.ErrInvalidURISANPattern, mtlsConfig.URISANPattern)
		}
	}

	return nil
}

func validateHTTP(config *config.Config, logger zlog.Logger) error {
	port := config.GetHTTPPort()
	if port != "" {
		portInt, err := strconv.ParseInt(port, 10, 64)
		if err != nil || (portInt < 0 || portInt > 65535) {
			logger.Error().Str("port", port).Msg("invalid port")

			return fmt.Errorf("%w: invalid port %s", zerr.ErrBadConfig, port)
		}
	}

	return nil
}

func validateAPIKeyMaxLifetime(config *config.Config, logger zlog.Logger) error {
	authConfig := config.CopyAuthConfig()
	if authConfig == nil || authConfig.APIKeyMaxLifetime == 0 {
		return nil
	}

	if authConfig.APIKeyMaxLifetime < 0 {
		logger.Error().Err(zerr.ErrBadConfig).Dur("apikeyMaxLifetime", authConfig.APIKeyMaxLifetime).
			Msg("invalid api key max lifetime, must be positive")

		return fmt.Errorf("%w: invalid api key max lifetime %s, must be positive",
			zerr.ErrBadConfig, authConfig.APIKeyMaxLifetime)
	}

	if !authConfig.IsAPIKeyEnabled() {
		logger.Warn().Err(zerr.ErrBadConfig).
			Msg("api key max lifetime specified without enabling api keys, will be ignored")
	}

	return nil
}

func validateGC(config *config.Config, logger zlog.Logger) error {
	// enforce GC params
	storageConfig := config.CopyStorageConfig()
	if storageConfig.GCDelay < 0 {
		logger.Error().Err(zerr.ErrBadConfig).Dur("delay", storageConfig.GCDelay).
			Msg("invalid garbage-collect delay specified")

		return fmt.Errorf("%w: invalid garbage-collect delay specified %s",
			zerr.ErrBadConfig, storageConfig.GCDelay)
	}

	if storageConfig.GCInterval < 0 {
		logger.Error().Err(zerr.ErrBadConfig).Dur("interval", storageConfig.GCInterval).
			Msg("invalid garbage-collect interval specified")

		return fmt.Errorf("%w: invalid garbage-collect interval specified %s",
			zerr.ErrBadConfig, storageConfig.GCInterval)
	}

	if !storageConfig.GC {
		if storageConfig.GCDelay != 0 {
			logger.Warn().Err(zerr.ErrBadConfig).
				Msg("garbage-collect delay specified without enabling garbage-collect, will be ignored")
		}

		if storageConfig.GCInterval != 0 {
			logger.Warn().Err(zerr.ErrBadConfig).
				Msg("periodic garbage-collect interval specified without enabling garbage-collect, will be ignored")
		}

		if storageConfig.GCTimeWindow.IsSet() {
			logger.Warn().Err(zerr.ErrBadConfig).
				Msg("garbage-collect time window specified without enabling garbage-collect, will be ignored")
		}
	}

	if err := validateGCRules(storageConfig.Retention, logger); err != nil {
		return err
	}

	// subpaths
	for name, subPath := range storageConfig.SubPaths {
		if subPath.GC && subPath.GCDelay <= 0 {
			logger.Error().Err(zerr.ErrBadConfig).
				Str("subPath", name).
				Interface("gcDelay", subPath.GCDelay).
				Msg("invalid GC delay configuration - cannot be negative or zero")

			return fmt.Errorf("%w: invalid GC delay configuration - cannot be negative or zero: %s",
				zerr.ErrBadConfig, subPath.GCDelay)
		}

		if !subPath.GC && subPath.GCTimeWindow.IsSet() {
			logger.Warn().Err(zerr.ErrBadConfig).
				Str("subPath", name).
				Str("gcTimeWindow", subPath.GCTimeWindow.String()).
				Msg("garbage-collect time window specified without enabling garbage-collect, will be ignored")
		}

		if err := validateGCRules(subPath.Retention, logger); err != nil {
			return err
		}
	}

	return nil
}

func validateGCRules(retention config.ImageRetention, logger zlog.Logger) error {
	for _, policy := range retention.Policies {
		for _, pattern := range policy.Repositories {
			if ok := glob.ValidatePattern(pattern); !ok {
				logger.Error().Err(glob.ErrBadPattern).Str("pattern", pattern).
					Msg("retention repo glob pattern could not be compiled")

				return fmt.Errorf("%w: retention repo glob pattern could not be compiled: %s",
					zerr.ErrBadConfig, pattern)
			}
		}

		for _, tagRule := range policy.KeepTags {
			for _, regex := range tagRule.Patterns {
				_, err := regexp.Compile(regex)
				if err != nil {
					logger.Error().Err(glob.ErrBadPattern).Str("regex", regex).
						Msg("retention tag regex could not be compiled")

					return fmt.Errorf("%w: retention tag regex could not be compiled: %s",
						zerr.ErrBadConfig, regex)
				}
			}
		}
	}

	return nil
}

// validateRegistryManifestCheckInterval rejects a manifestCheckInterval that cannot take effect.
// The interval only throttles or disables on-demand manifest checks, so it is meaningless
// without onDemand.
func validateRegistryManifestCheckInterval(regCfg syncconf.RegistryConfig) error {
	if regCfg.ManifestCheckInterval != 0 && !regCfg.OnDemand {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "manifestCheckInterval requires onDemand to be enabled")
	}

	return nil
}

// validateRegistryManifestCheckTimeout rejects a manifestCheckTimeout that cannot take effect.
// The timeout only bounds on-demand upstream manifest requests, so it is meaningless without
// onDemand.
func validateRegistryManifestCheckTimeout(regCfg syncconf.RegistryConfig) error {
	if regCfg.ManifestCheckTimeout < 0 {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "manifestCheckTimeout cannot be negative")
	}

	if regCfg.ManifestCheckTimeout != 0 && !regCfg.OnDemand {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "manifestCheckTimeout requires onDemand to be enabled")
	}

	return nil
}

// validateRegistryOnDemandInBackground rejects onDemandInBackground settings that cannot
// take effect or conflict with blocking on-demand refresh semantics.
func validateRegistryOnDemandInBackground(regCfg syncconf.RegistryConfig) error {
	if !regCfg.IsOnDemandInBackgroundEnabled() {
		return nil
	}

	if !regCfg.OnDemand {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "onDemandInBackground requires onDemand to be enabled")
	}

	if regCfg.ManifestCheckInterval != 0 {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig,
			"onDemandInBackground is incompatible with manifestCheckInterval")
	}

	return nil
}

func validateRegistryPlatforms(regCfg syncconf.RegistryConfig) error {
	if err := validatePlatformsList(regCfg.Platforms); err != nil {
		return err
	}

	for _, content := range regCfg.Content {
		if content.Platforms == nil {
			continue
		}

		if err := validatePlatformsList(*content.Platforms); err != nil {
			return err
		}
	}

	return nil
}

func validatePlatformsList(platforms []string) error {
	for _, platformEntry := range platforms {
		if platformEntry == "" {
			// Empty string is intentional: copy index children that have no platform.
			continue
		}

		// Rely on regclient platform.Parse (os/arch[/variant]). It ignores slash tokens
		// beyond the first three rather than rejecting them.
		if _, err := platform.Parse(platformEntry); err != nil {
			return fmt.Errorf("%w: invalid platforms entry %q: %w", zerr.ErrBadConfig, platformEntry, err)
		}
	}

	return nil
}

func validateSync(config *config.Config, logger zlog.Logger) error {
	// check glob patterns in sync config are compilable
	extensionsConfig := config.CopyExtensionsConfig()
	// can't check with IsSyncEnabled(), because it can't test invalid sync configs
	if extensionsConfig == nil || extensionsConfig.Sync == nil || len(extensionsConfig.Sync.Registries) == 0 {
		return nil
	}

	for regID, regCfg := range extensionsConfig.Sync.Registries {
		if err := validateSyncRegistry(config, regID, regCfg, logger); err != nil {
			return err
		}
	}

	if err := validateStreamingMaxConcurrentStreams(extensionsConfig.Sync.Registries); err != nil {
		return err
	}

	return nil
}

// validateStreamingMaxConcurrentStreams rejects streaming registries that disagree on
// maxConcurrentStreams: the shared stream manager takes the first one's, so others would be
// silently ignored. Unset counts as the default, so [unset, 8] is rejected too.
func validateStreamingMaxConcurrentStreams(registries []syncconf.RegistryConfig) error {
	var first *int

	for idx := range registries {
		regCfg := &registries[idx]

		if !regCfg.IsStreamEnabled() {
			continue
		}

		effective := syncConstants.DefaultMaxConcurrentStreams
		if regCfg.MaxConcurrentStreams != nil {
			effective = *regCfg.MaxConcurrentStreams
		}

		if first == nil {
			first = &effective

			continue
		}

		if effective != *first {
			return fmt.Errorf("%w: %s", zerr.ErrBadConfig,
				"maxConcurrentStreams must be the same across every streaming registry - it is a single "+
					"limit shared by all of them, not set per registry (an unset value counts as its default)")
		}
	}

	return nil
}

// validateRegistryStreamingSyncConfig rejects an unsafe Stream config. Bytes reach clients before
// the digest is verified, so the upstream must be authenticated: https with TLS verification.
func validateRegistryStreamingSyncConfig(regCfg syncconf.RegistryConfig) error {
	if !regCfg.IsStreamEnabled() {
		return nil
	}

	if !regCfg.OnDemand {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "stream requires onDemand to be enabled")
	}

	// The two answer a local miss oppositely: a 404 and a queued sync, versus the upstream manifest.
	if regCfg.IsOnDemandInBackgroundEnabled() {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "stream cannot be combined with onDemandInBackground")
	}

	if regCfg.MaxRetries != nil || regCfg.RetryDelay != nil {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "stream cannot be combined with maxRetries/retryDelay")
	}

	if regCfg.TLSVerify != nil && !*regCfg.TLSVerify {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "stream cannot be combined with tlsVerify: false")
	}

	// Require an explicit https://host: url.Parse reads a bare "host:port" as scheme "host" with an
	// empty host, which sync would then use as an empty registry hostname.
	for _, rawURL := range regCfg.URLs {
		parsed, err := url.Parse(rawURL)
		if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
			return fmt.Errorf("%w: stream requires https upstream URLs (https://host[:port]), got %q",
				zerr.ErrBadConfig, rawURL)
		}
	}

	if regCfg.MaxConcurrentStreams != nil && *regCfg.MaxConcurrentStreams <= 0 {
		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, "maxConcurrentStreams must be greater than 0")
	}

	return nil
}

func validateSyncRegistry(config *config.Config, regID int, regCfg syncconf.RegistryConfig, logger zlog.Logger) error {
	if bgValidationErr := validateRegistryOnDemandInBackground(regCfg); bgValidationErr != nil {
		logger.Error().Err(bgValidationErr).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg("invalid config for onDemandInBackground")

		return bgValidationErr
	}

	if intervalValidationErr := validateRegistryManifestCheckInterval(regCfg); intervalValidationErr != nil {
		logger.Error().Err(intervalValidationErr).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg("invalid config for manifestCheckInterval")

		return intervalValidationErr
	}

	if timeoutValidationErr := validateRegistryManifestCheckTimeout(regCfg); timeoutValidationErr != nil {
		logger.Error().Err(timeoutValidationErr).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg("invalid config for manifestCheckTimeout")

		return timeoutValidationErr
	}

	if streamValidationErr := validateRegistryStreamingSyncConfig(regCfg); streamValidationErr != nil {
		logger.Error().Err(streamValidationErr).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg("invalid config for stream")

		return streamValidationErr
	}

	// check retry options are configured for sync
	if regCfg.MaxRetries != nil && regCfg.RetryDelay == nil {
		msg := "retryDelay is required when using maxRetries"
		logger.Error().Err(zerr.ErrBadConfig).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if regCfg.MaxRetryDelay != nil && regCfg.RetryDelay == nil {
		msg := "retryDelay is required when using maxRetryDelay"
		logger.Error().Err(zerr.ErrBadConfig).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if regCfg.MaxRetryDelay != nil && regCfg.RetryDelay != nil &&
		*regCfg.MaxRetryDelay < *regCfg.RetryDelay {
		msg := "maxRetryDelay must be greater than or equal to retryDelay"
		logger.Error().Err(zerr.ErrBadConfig).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if err := validateSyncReqLimits(regID, regCfg, logger); err != nil {
		return err
	}

	if err := validateRegistryPlatforms(regCfg); err != nil {
		logger.Error().Err(err).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg("invalid config for platforms")

		return err
	}

	// check the oauth2 credential helper config is complete and consistent
	if regCfg.CredentialHelper == "oauth2" {
		oauth2Config, err := syncconf.OAuth2HelperConfigFromMap(regCfg.Oauth2CredentialHelper)
		if err == nil {
			err = oauth2Config.Validate()
		}

		if err != nil {
			msg := "invalid oauth2CredentialHelper config"
			logger.Error().Err(zerr.ErrBadConfig).Int("id", regID).Interface("extensions.sync.registries[id]",
				regCfg).Msg(msg)

			return fmt.Errorf("%w: %s: %w", zerr.ErrBadConfig, msg, err)
		}
	}

	if err := validateSyncExclude(regCfg, logger); err != nil {
		return err
	}

	return validateSyncContent(config, regCfg, logger)
}

// validateSyncExclude checks the exclude patterns compile, so that a typo can't silently let an
// excluded repository be synced.
func validateSyncExclude(regCfg syncconf.RegistryConfig, logger zlog.Logger) error {
	for _, pattern := range regCfg.Exclude {
		if ok := glob.ValidatePattern(pattern); !ok {
			msg := "sync exclude pattern could not be compiled"
			logger.Error().Err(glob.ErrBadPattern).Str("pattern", pattern).Msg(msg)

			return fmt.Errorf("%w: %s: %s", zerr.ErrBadConfig, msg, pattern)
		}
	}

	return nil
}

// invalidOptionalPositiveFloat reports whether an optional float setting is set to a value that is
// not a finite number strictly greater than zero. NaN and +/-Inf bypass a naive `*v <= 0` check
// (NaN compares false against everything), so they are rejected explicitly.
func invalidOptionalPositiveFloat(value *float64) bool {
	return value != nil && (*value <= 0 || math.IsNaN(*value) || math.IsInf(*value, 0))
}

func validateSyncReqLimits(regID int, regCfg syncconf.RegistryConfig, logger zlog.Logger) error {
	if regCfg.ReqConcurrent != nil && *regCfg.ReqConcurrent <= 0 {
		msg := "reqConcurrent must be greater than 0"
		logger.Error().Err(zerr.ErrBadConfig).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	if invalidOptionalPositiveFloat(regCfg.ReqPerSec) {
		msg := "reqPerSec must be a finite value greater than 0"
		logger.Error().Err(zerr.ErrBadConfig).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	// Only checked when the pointer is set: 0 silently means DefaultMaxIdleConnsPerHost (2) to Go's
	// transport, and a negative value would otherwise pass straight through to it. disableHTTP2 with
	// maxIdleConnsPerHost omitted is unaffected by this check; newClient fills the idle pool itself.
	if regCfg.MaxIdleConnsPerHost != nil && *regCfg.MaxIdleConnsPerHost <= 0 {
		msg := "maxIdleConnsPerHost must be greater than 0"
		logger.Error().Err(zerr.ErrBadConfig).Int("id", regID).Interface("extensions.sync.registries[id]",
			regCfg).Msg(msg)

		return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
	}

	return nil
}

func validateSyncContent(config *config.Config, regCfg syncconf.RegistryConfig, logger zlog.Logger) error {
	for _, content := range regCfg.Content {
		ok := glob.ValidatePattern(content.Prefix)
		if !ok {
			msg := "sync prefix could not be compiled"
			logger.Error().Err(glob.ErrBadPattern).Str("prefix", content.Prefix).Msg(msg)

			return fmt.Errorf("%w: %s: %s", zerr.ErrBadConfig, msg, content.Prefix)
		}

		if content.Tags != nil && content.Tags.Regex != nil {
			_, err := regexp.Compile(*content.Tags.Regex)
			if err != nil {
				msg := "sync content regex could not be compiled"
				logger.Error().Err(glob.ErrBadPattern).Str("regex", *content.Tags.Regex).Msg(msg)

				return fmt.Errorf("%w: %s: %s", zerr.ErrBadConfig, msg, *content.Tags.Regex)
			}
		}

		if content.Tags != nil && content.Tags.ExcludeRegex != nil {
			_, err := regexp.Compile(*content.Tags.ExcludeRegex)
			if err != nil {
				msg := "sync content excludeRegex could not be compiled"
				logger.Error().Err(glob.ErrBadPattern).Str("excludeRegex", *content.Tags.ExcludeRegex).Msg(msg)

				return fmt.Errorf("%w: %s: %s", zerr.ErrBadConfig, msg, *content.Tags.ExcludeRegex)
			}
		}

		if content.StripPrefix && !strings.Contains(content.Prefix, "/*") && content.Destination == "/" {
			msg := "can not use stripPrefix true and destination '/' without using glob patterns in prefix"
			logger.Error().Err(zerr.ErrBadConfig).
				Interface("sync content", content).Str("component", "sync").Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		// check sync config doesn't overlap with retention config
		validateRetentionSyncOverlaps(config, content, regCfg.URLs, logger)
	}

	return nil
}

func validateClusterConfig(config *config.Config, logger zlog.Logger) error {
	clusterConfig := config.CopyClusterConfig()
	if clusterConfig != nil {
		if len(clusterConfig.Members) == 0 {
			msg := "cannot have 0 members in a scale out cluster"
			logger.Error().Err(zerr.ErrBadConfig).Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}

		// the allowed length is 16 as the siphash requires a 128 bit key.
		// that translates to 16 characters * 8 bits each.
		allowedHashKeyLength := 16
		if len(clusterConfig.HashKey) != allowedHashKeyLength {
			msg := fmt.Sprintf("hashKey for scale out cluster must have %d characters", allowedHashKeyLength)
			logger.Error().Err(zerr.ErrBadConfig).
				Str("hashkey", clusterConfig.HashKey).
				Msg(msg)

			return fmt.Errorf("%w: %s", zerr.ErrBadConfig, msg)
		}
	}

	return nil
}
