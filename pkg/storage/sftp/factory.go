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

var (
	errHostRequired     = errors.New("sftp: host is required")
	errUsernameRequired = errors.New("sftp: username is required")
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

	driver, err := newDriver(cfg, rootDirectory)
	if err != nil {
		return nil, err
	}

	// Bound concurrent operations so a shared host's session cap is respected.
	return base.NewRegulator(driver, cfg.MaxThreads), nil
}

func stringParam(parameters map[string]any, key string) string {
	value, ok := parameters[key]
	if !ok || value == nil {
		return ""
	}

	return fmt.Sprintf("%v", value)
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

	// GetLimitFromParameter also supplies defaultMaxThreads when maxthreads is
	// absent: unlike Port and IOTimeout, this value must be resolved here
	// rather than left to newPool's own defaulting, because it is also the
	// limit passed to the regulator below.
	maxThreads, err := base.GetLimitFromParameter(parameters["maxthreads"], minThreads, defaultMaxThreads)
	if err != nil {
		return cfg, "", fmt.Errorf("sftp: maxthreads config error: %w", err)
	}

	cfg.MaxThreads = maxThreads

	if raw := stringParam(parameters, "iotimeout"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return cfg, "", fmt.Errorf("sftp: invalid iotimeout: %w", err)
		}

		cfg.IOTimeout = parsed
	}

	rootDirectory := stringParam(parameters, "rootdirectory")
	if rootDirectory == "" {
		rootDirectory = "/zot"
	}

	return cfg, rootDirectory, nil
}
