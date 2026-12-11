package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	zerr "zotregistry.dev/zot/v2/errors"
)

// OTelConfig configures OTLP export of traces and metrics.
type OTelConfig struct {
	BaseConfig `mapstructure:",squash"`

	// Endpoint is host:port, or an http(s) URL. Empty means the OTLP defaults and OTEL_* environment variables.
	// ParseOTelEndpoint parses it.
	Endpoint string
	// Protocol is "grpc" or "http".
	Protocol string
	// Insecure disables TLS towards the collector.
	Insecure bool
	TLS      *OTelTLSConfig
	// Headers go with every export request, for example for authentication.
	Headers     map[string]string
	ServiceName string
	Traces      *OTelTracesConfig
	Metrics     *OTelMetricsConfig
}

type OTelTLSConfig struct {
	CACert string
	Cert   string
	Key    string
}

type OTelTracesConfig struct {
	Enable      *bool
	SampleRatio *float64
}

type OTelMetricsConfig struct {
	Enable   *bool
	Interval time.Duration
}

// OTelEndpoint is a parsed otel endpoint.
type OTelEndpoint struct {
	// Scheme is "http" or "https" in lower case. It is empty for a bare host:port.
	Scheme string
	// HostPort is the host and the optional port.
	HostPort string
	// Path is the URL path. It is empty for a bare host:port.
	Path string
}

// IsURL reports whether the endpoint is an http or https URL, not a bare host:port.
func (e OTelEndpoint) IsURL() bool {
	return e.Scheme != ""
}

// ParseOTelEndpoint parses an otel endpoint: a bare host:port, or an http or https URL.
// The scheme is case-insensitive. A URL cannot hold credentials, a query or a fragment.
// The errors do not contain the endpoint, because it can hold a secret.
func ParseOTelEndpoint(endpoint string) (OTelEndpoint, error) {
	if strings.Contains(endpoint, "://") {
		parsed, err := url.Parse(endpoint)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return OTelEndpoint{}, fmt.Errorf("%w: the endpoint must be an http or https URL with a host",
				zerr.ErrInvalidOTelEndpoint)
		}

		if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(endpoint, "#") {
			return OTelEndpoint{}, fmt.Errorf("%w: the endpoint URL cannot contain credentials, a query or a fragment, "+
				"put credentials in headers", zerr.ErrInvalidOTelEndpoint)
		}

		return OTelEndpoint{Scheme: parsed.Scheme, HostPort: parsed.Host, Path: parsed.Path}, nil
	}

	errBare := fmt.Errorf("%w: the endpoint must be host:port or an http or https URL", zerr.ErrInvalidOTelEndpoint)

	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || strings.ContainsAny(endpoint, "@/?#") ||
		strings.IndexFunc(endpoint, unicode.IsSpace) >= 0 {
		return OTelEndpoint{}, errBare
	}

	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return OTelEndpoint{}, fmt.Errorf("%w: the endpoint port must be a number from 0 to 65535",
			zerr.ErrInvalidOTelEndpoint)
	}

	// The exporters get the endpoint as a URL. Make sure that the URL keeps the same host and port.
	parsed, err := url.Parse((&url.URL{Scheme: "https", Host: endpoint}).String())
	if err != nil || parsed.Host != endpoint || parsed.User != nil {
		return OTelEndpoint{}, errBare
	}

	return OTelEndpoint{HostPort: endpoint}, nil
}
