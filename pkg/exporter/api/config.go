//go:build !metrics

package api

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	zerr "zotregistry.dev/zot/v2/errors"
)

// LogConfig and the other types below are exported so the cli package can read them from configuration file.
type LogConfig struct {
	Level  string
	Output string
}

type MetricsConfig struct {
	Path string
}

type ServerConfig struct {
	Protocol string
	Host     string
	Port     string
	// CACert is an optional path to a PEM-encoded CA certificate used to verify
	// the zot server's TLS certificate.  Required when the server uses a
	// self-signed or private CA.  Leave empty to use the system cert pool.
	CACert string
	// CredentialsFile is an optional path to a JSON file with the username and
	// password used for basic authentication against the zot server.  Needed
	// when the server requires authentication for its metrics endpoint.
	CredentialsFile string
}

// serverCredentials is the content of ServerConfig.CredentialsFile.
type serverCredentials struct {
	Username string
	Password string
}

type ExporterConfig struct {
	Port         string
	ReadTimeout  *time.Duration `mapstructure:"readTimeout,omitempty"`
	WriteTimeout *time.Duration `mapstructure:"writeTimeout,omitempty"`
	Log          *LogConfig
	Metrics      *MetricsConfig
}

type Config struct {
	Server   ServerConfig
	Exporter ExporterConfig
}

func DefaultConfig() *Config {
	readTimeout := defaultTimeout
	writeTimeout := defaultTimeout

	return &Config{
		Server: ServerConfig{Protocol: "http", Host: "localhost", Port: "8080"},
		Exporter: ExporterConfig{
			Port:         "8081",
			ReadTimeout:  &readTimeout,
			WriteTimeout: &writeTimeout,
			Log:          &LogConfig{Level: "debug"},
			Metrics:      &MetricsConfig{Path: "/metrics"},
		},
	}
}

func readServerCredentials(path string) (*serverCredentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", zerr.ErrBadConfig, err)
	}

	creds := &serverCredentials{}
	if err := json.Unmarshal(data, creds); err != nil {
		return nil, fmt.Errorf("%w: %w", zerr.ErrBadConfig, err)
	}

	if creds.Username == "" || creds.Password == "" {
		return nil, fmt.Errorf("%w: username and password are required", zerr.ErrBadConfig)
	}

	return creds, nil
}
