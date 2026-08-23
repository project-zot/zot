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

const minThreads = uint64(1)

// maxThreadsLimit caps maxthreads: the value sizes two channels newPool
// allocates eagerly, so an absurd config value becomes an absurd allocation at
// process start. base.GetLimitFromParameter only enforces the minimum. The cap
// is far above any sshd's MaxSessions, so it constrains nothing real.
const maxThreadsLimit = uint64(256)

var (
	errHostRequired         = errors.New("sftp: host is required")
	errUsernameRequired     = errors.New("sftp: username is required")
	errIOTimeoutNotPositive = errors.New("sftp: iotimeout must be positive")
	errMaxThreadsTooLarge   = errors.New("sftp: maxthreads is too large")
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

// InsecureHostKeyConfigured reports whether the sftp storage driver's raw
// config parameters disable host-key verification, so the code wiring up the
// driver — which holds a logger this package does not import — can warn
// operators that man-in-the-middle protection is off.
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

		cfg.Port = parsed
	}

	// base.GetLimitFromParameter validates the configured value and supplies
	// defaultMaxThreads when maxthreads is absent, matching how distribution's
	// own filesystem driver parses the same parameter.
	maxThreads, err := base.GetLimitFromParameter(parameters["maxthreads"], minThreads, defaultMaxThreads)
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

		// A non-positive value would make context.WithTimeout in pool.acquire
		// expire before it is even consulted, so every operation — the startup
		// probe dial included — would fail with an unexplained timeout.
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
