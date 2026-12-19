package sftp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	"github.com/distribution/distribution/v3/registry/storage/driver/base"
	"github.com/distribution/distribution/v3/registry/storage/driver/factory"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
)

// minThreads is 2, not 1: ImageStore.verifiedSnapshot holds a Reader open while
// it opens a Writer, and each handle holds a pool slot, so one slot deadlocks
// until IOTimeout. Lower values are clamped up, as GetLimitFromParameter does.
const minThreads = uint64(2)

// maxThreadsLimit caps maxthreads, which sizes two channels newPool allocates
// eagerly. Well above any sshd's MaxSessions, so it constrains nothing real.
const maxThreadsLimit = uint64(256)

var (
	errHostRequired         = errors.New("sftp: host is required")
	errUsernameRequired     = errors.New("sftp: username is required")
	errIOTimeoutNotPositive = errors.New("sftp: iotimeout must be positive")
	errMaxThreadsTooLarge   = errors.New("sftp: maxthreads is too large")
	errPortOutOfRange       = errors.New("sftp: port must be between 1 and 65535")
)

func init() { //nolint:gochecknoinits // driver self-registration, matching upstream drivers
	factory.Register(storageConstants.SFTPStorageDriverName, &sftpDriverFactory{})
}

type sftpDriverFactory struct{}

func (f *sftpDriverFactory) Create(_ context.Context, parameters map[string]any,
) (storagedriver.StorageDriver, error) {
	cfg, rootDirectory, err := parseParameters(parameters)
	if err != nil {
		return nil, err
	}

	return newDriver(cfg, rootDirectory)
}

func stringParam(parameters map[string]any, key string) string {
	value, ok := parameters[key]
	if !ok || value == nil {
		return ""
	}

	return fmt.Sprintf("%v", value)
}

// InsecureHostKeyConfigured reports whether host-key verification is off, so
// the wiring code, which holds a logger this package does not import, can warn.
func InsecureHostKeyConfigured(parameters map[string]any) bool {
	return boolParam(parameters, "insecurehostkey")
}

func boolParam(parameters map[string]any, key string) bool {
	value, ok := parameters[key]
	if !ok || value == nil {
		return false
	}

	if asBool, ok := value.(bool); ok {
		return asBool
	}

	return fmt.Sprintf("%v", value) == "true"
}

func parseParameters(parameters map[string]any) (Config, string, error) {
	cfg := Config{
		Host:                 stringParam(parameters, "host"),
		Username:             stringParam(parameters, "username"),
		Password:             stringParam(parameters, "password"),
		PrivateKey:           stringParam(parameters, "privatekey"),
		PrivateKeyPassphrase: stringParam(parameters, "privatekeypassphrase"),
		KnownHosts:           stringParam(parameters, "knownhosts"),
		InsecureHostKey:      boolParam(parameters, "insecurehostkey"),
	}

	if cfg.Host == "" {
		return cfg, "", errHostRequired
	}

	if cfg.Username == "" {
		return cfg, "", errUsernameRequired
	}

	// Same condition dial()'s authMethods will hit later; reuse its sentinel
	// so the message is consistent whether validation fails here or there.
	if cfg.Password == "" && cfg.PrivateKey == "" {
		return cfg, "", errNoAuthMethod
	}

	// Same condition dial()'s hostKeyCallback will hit later; reuse its
	// sentinel rather than duplicating the message.
	if !cfg.InsecureHostKey && cfg.KnownHosts == "" {
		return cfg, "", errKnownHostsRequired
	}

	if raw, ok := parameters["port"]; ok && raw != nil {
		parsed, err := strconv.Atoi(fmt.Sprintf("%v", raw))
		if err != nil {
			return cfg, "", fmt.Errorf("sftp: invalid port: %w", err)
		}

		if parsed < 1 || parsed > 65535 {
			return cfg, "", fmt.Errorf("%w: %d", errPortOutOfRange, parsed)
		}

		cfg.Port = parsed
	}

	// JSON configs decode numbers as float64, which GetLimitFromParameter rejects.
	maxThreadsParam := parameters["maxthreads"]
	if asFloat, ok := maxThreadsParam.(float64); ok {
		maxThreadsParam = int64(asFloat)
	}

	// Parsed the way distribution's own filesystem driver parses it.
	maxThreads, err := base.GetLimitFromParameter(maxThreadsParam, minThreads, defaultMaxThreads)
	if err != nil {
		return cfg, "", fmt.Errorf("sftp: maxthreads config error: %w", err)
	}

	if maxThreads > maxThreadsLimit {
		return cfg, "", fmt.Errorf("%w: %d exceeds %d", errMaxThreadsTooLarge, maxThreads, maxThreadsLimit)
	}

	cfg.MaxThreads = maxThreads

	if raw := stringParam(parameters, "iotimeout"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return cfg, "", fmt.Errorf("sftp: invalid iotimeout: %w", err)
		}

		// A non-positive value makes pool.acquire's context expire before it is
		// consulted, failing every operation with an unexplained timeout.
		if parsed <= 0 {
			return cfg, "", fmt.Errorf("%w: %s", errIOTimeoutNotPositive, raw)
		}

		cfg.IOTimeout = parsed
	}

	rootDirectory := stringParam(parameters, "rootdirectory")
	if rootDirectory == "" {
		rootDirectory = "/zot"
	}

	return cfg, rootDirectory, nil
}
