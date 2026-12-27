package telemetry

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/url"
	"os"
	"strings"

	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	zerr "zotregistry.dev/zot/v2/errors"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
)

const (
	protocolGRPC = "grpc"
	protocolHTTP = "http"

	envProtocol        = "OTEL_EXPORTER_OTLP_PROTOCOL"
	envTracesProtocol  = "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"
	envMetricsProtocol = "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL"

	envEndpoint        = "OTEL_EXPORTER_OTLP_ENDPOINT"
	envTracesEndpoint  = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	envMetricsEndpoint = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"

	signalTraces  = "traces"
	signalMetrics = "metrics"
)

// resolveProtocol returns "grpc" or "http". The configuration wins over the environment,
// and the signal specific variable wins over the general one.
func resolveProtocol(cfg *extconf.OTelConfig, signalEnv string) (string, error) {
	if cfg.Protocol != "" {
		switch cfg.Protocol {
		case protocolGRPC, protocolHTTP:
			return cfg.Protocol, nil
		default:
			return "", fmt.Errorf("%w: %q", zerr.ErrInvalidOTelProtocol, cfg.Protocol)
		}
	}

	value := os.Getenv(signalEnv)
	if value == "" {
		value = os.Getenv(envProtocol)
	}

	switch value {
	case "", protocolGRPC:
		return protocolGRPC, nil
	case "http/protobuf":
		return protocolHTTP, nil
	default:
		return "", fmt.Errorf("%w: %q", zerr.ErrInvalidOTelEnvProtocol, value)
	}
}

// hasURLScheme reports whether an endpoint from the environment is an http(s) URL. The scheme is case-insensitive.
func hasURLScheme(endpoint string) bool {
	lower := strings.ToLower(endpoint)

	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// envEndpointFor returns the endpoint of a signal from the environment.
// The signal specific variable wins over the general one, as in the SDK.
func envEndpointFor(signal string) string {
	signalEnv := envTracesEndpoint
	if signal == signalMetrics {
		signalEnv = envMetricsEndpoint
	}

	if value := os.Getenv(signalEnv); value != "" {
		return value
	}

	return os.Getenv(envEndpoint)
}

// envInsecure reports whether to disable TLS when the endpoint comes from the environment.
// For a URL the scheme decides, so the insecure field only applies to a bare host:port.
func envInsecure(cfg *extconf.OTelConfig, signal string) bool {
	return cfg.Insecure && !hasURLScheme(envEndpointFor(signal))
}

// configuredEndpointURL returns the full URL for the configured endpoint, and whether it is plaintext.
// The SDK applies the OTEL_* environment variables first, and the options after them.
// WithEndpoint replaces only the host, so the scheme and path of the environment stay.
// A full URL sets host, scheme and path from the configuration.
// If insecure is set, a bare host:port uses http. Otherwise it uses https. For OTLP/HTTP the URL holds the signal path.
func configuredEndpointURL(cfg *extconf.OTelConfig, signal string, withPath bool) (string, bool, error) {
	endpoint, err := extconf.ParseOTelEndpoint(cfg.Endpoint)
	if err != nil {
		return "", false, err
	}

	scheme := endpoint.Scheme
	if !endpoint.IsURL() {
		scheme = "https"
		if cfg.Insecure {
			scheme = "http"
		}
	}

	target := url.URL{Scheme: scheme, Host: endpoint.HostPort}
	if withPath {
		target.Path = strings.TrimRight(endpoint.Path, "/") + "/v1/" + signal
	}

	// The SDK logs a URL that it cannot parse and keeps the endpoint from the environment.
	// Fail here instead, so the configured headers never go to another collector.
	if parsed, err := url.Parse(target.String()); err != nil || parsed.Host != endpoint.HostPort {
		return "", false, fmt.Errorf("%w: the endpoint is not a valid URL host", zerr.ErrInvalidOTelEndpoint)
	}

	return target.String(), scheme == "http", nil
}

// tlsConfig builds a client TLS configuration from the configured files, or nil if none are set.
func tlsConfig(cfg *extconf.OTelTLSConfig) (*tls.Config, error) {
	if cfg == nil || (cfg.CACert == "" && cfg.Cert == "" && cfg.Key == "") {
		return nil, nil //nolint:nilnil
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}

	if cfg.CACert != "" {
		pem, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("reading otel CA certificate: %w", err)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%w: %s", zerr.ErrBadCACert, cfg.CACert)
		}

		tlsCfg.RootCAs = pool
	}

	if cfg.Cert != "" || cfg.Key != "" {
		cert, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		if err != nil {
			return nil, fmt.Errorf("loading otel client certificate: %w", err)
		}

		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}

// httpOptionFuncs are the option constructors of one OTLP/HTTP exporter package.
type httpOptionFuncs[O any] struct {
	endpointURL func(string) O
	insecure    func() O
	headers     func(map[string]string) O
	tlsConfig   func(*tls.Config) O
}

// grpcOptionFuncs are the option constructors of one OTLP/gRPC exporter package.
type grpcOptionFuncs[O any] struct {
	endpointURL func(string) O
	insecure    func() O
	headers     func(map[string]string) O
	tlsCreds    func(credentials.TransportCredentials) O
}

func buildHTTPOptions[O any](cfg *extconf.OTelConfig, signal string, fns httpOptionFuncs[O]) ([]O, error) {
	var opts []O

	if cfg.Endpoint != "" {
		target, plaintext, err := configuredEndpointURL(cfg, signal, true)
		if err != nil {
			return nil, err
		}

		opts = append(opts, fns.endpointURL(target))

		if plaintext {
			// Drop a TLS configuration from the OTEL_* certificate variables. The SDK rejects it for http.
			opts = append(opts, fns.tlsConfig(nil))
		}
	} else if envInsecure(cfg, signal) {
		opts = append(opts, fns.insecure())
	}

	if len(cfg.Headers) > 0 {
		opts = append(opts, fns.headers(cfg.Headers))
	}

	tlsCfg, err := tlsConfig(cfg.TLS)
	if err != nil {
		return nil, err
	}

	if tlsCfg != nil {
		opts = append(opts, fns.tlsConfig(tlsCfg))
	}

	return opts, nil
}

func buildGRPCOptions[O any](cfg *extconf.OTelConfig, signal string, fns grpcOptionFuncs[O]) ([]O, error) {
	var opts []O

	if cfg.Endpoint != "" {
		target, plaintext, err := configuredEndpointURL(cfg, signal, false)
		if err != nil {
			return nil, err
		}

		opts = append(opts, fns.endpointURL(target))

		if plaintext {
			// The SDK prefers credentials over the insecure flag. Credentials from the OTEL_* certificate
			// variables turn TLS back on, so set plaintext credentials explicitly.
			opts = append(opts, fns.tlsCreds(insecure.NewCredentials()))
		}
	} else if envInsecure(cfg, signal) {
		opts = append(opts, fns.insecure())
	}

	if len(cfg.Headers) > 0 {
		opts = append(opts, fns.headers(cfg.Headers))
	}

	tlsCfg, err := tlsConfig(cfg.TLS)
	if err != nil {
		return nil, err
	}

	if tlsCfg != nil {
		opts = append(opts, fns.tlsCreds(credentials.NewTLS(tlsCfg)))
	}

	return opts, nil
}

func newTraceHTTPOptions(cfg *extconf.OTelConfig) ([]otlptracehttp.Option, error) {
	return buildHTTPOptions(cfg, signalTraces, httpOptionFuncs[otlptracehttp.Option]{
		endpointURL: otlptracehttp.WithEndpointURL,
		insecure:    otlptracehttp.WithInsecure,
		headers:     otlptracehttp.WithHeaders,
		tlsConfig:   otlptracehttp.WithTLSClientConfig,
	})
}

func newTraceGRPCOptions(cfg *extconf.OTelConfig) ([]otlptracegrpc.Option, error) {
	return buildGRPCOptions(cfg, signalTraces, grpcOptionFuncs[otlptracegrpc.Option]{
		endpointURL: otlptracegrpc.WithEndpointURL,
		insecure:    otlptracegrpc.WithInsecure,
		headers:     otlptracegrpc.WithHeaders,
		tlsCreds:    otlptracegrpc.WithTLSCredentials,
	})
}

func newMetricHTTPOptions(cfg *extconf.OTelConfig) ([]otlpmetrichttp.Option, error) {
	return buildHTTPOptions(cfg, signalMetrics, httpOptionFuncs[otlpmetrichttp.Option]{
		endpointURL: otlpmetrichttp.WithEndpointURL,
		insecure:    otlpmetrichttp.WithInsecure,
		headers:     otlpmetrichttp.WithHeaders,
		tlsConfig:   otlpmetrichttp.WithTLSClientConfig,
	})
}

func newMetricGRPCOptions(cfg *extconf.OTelConfig) ([]otlpmetricgrpc.Option, error) {
	return buildGRPCOptions(cfg, signalMetrics, grpcOptionFuncs[otlpmetricgrpc.Option]{
		endpointURL: otlpmetricgrpc.WithEndpointURL,
		insecure:    otlpmetricgrpc.WithInsecure,
		headers:     otlpmetricgrpc.WithHeaders,
		tlsCreds:    otlpmetricgrpc.WithTLSCredentials,
	})
}
