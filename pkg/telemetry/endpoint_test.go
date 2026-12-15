package telemetry_test

import (
	"context"
	"strings"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/telemetry"
	"zotregistry.dev/zot/v2/pkg/test/otlp"
)

// conflictingEnv points the OTLP environment variables at another collector with a path prefix.
// The configured endpoint must win for host, scheme and path.
var conflictingEnv = []struct{ name, value string }{ //nolint:gochecknoglobals
	{"OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1/prefix"},
	{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:1/prefix/v1/traces"},
}

// sendSpan sets up telemetry, sends one span with the given name and shuts down.
func sendSpan(cfg *extconf.ExtensionConfig, name string) {
	sendSpanWithin(cfg, name, telemetry.ShutdownTimeout)
}

// sendSpanWithin is sendSpan with a shorter shutdown timeout, for an export that is expected to fail.
// The exporter retries a failed export until the timeout ends.
func sendSpanWithin(cfg *extconf.ExtensionConfig, name string, timeout time.Duration) {
	prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
	So(err, ShouldBeNil)

	_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), name)
	span.End()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// An export error goes to the OTel error handler, not to Shutdown.
	_ = prov.Shutdown(ctx)
}

// failTimeout bounds the shutdown of an export that is expected to fail.
const failTimeout = 500 * time.Millisecond

func tracesOnly(c *extconf.OTelConfig) {
	c.Metrics = &extconf.OTelMetricsConfig{Enable: boolPtr(false)}
}

func TestHTTPEndpointIgnoresEnvironment(t *testing.T) {
	for _, env := range conflictingEnv {
		Convey("with "+env.name+" set to another collector", t, func() {
			clearEnv(t)
			t.Setenv(env.name, env.value)

			Convey("a bare host:port with tls uses TLS and the standard path", func() {
				recv, caPath := otlp.NewTLSReceiver(t)
				cfg := httpCfg(strings.TrimPrefix(recv.URL(), "https://"), func(c *extconf.OTelConfig) {
					tracesOnly(c)
					c.TLS = &extconf.OTelTLSConfig{CACert: caPath}
				})

				sendSpan(cfg, "tls-span")

				So(recv.SpanNames(), ShouldContain, "tls-span")
				So(recv.Paths(), ShouldNotBeEmpty)

				for _, path := range recv.Paths() {
					So(path, ShouldEqual, "/v1/traces")
				}
			})

			Convey("a bare host:port without insecure sends nothing in plaintext", func() {
				recv := otlp.NewReceiver(t)
				cfg := httpCfg(strings.TrimPrefix(recv.URL(), "http://"), func(c *extconf.OTelConfig) {
					tracesOnly(c)
					c.Headers = map[string]string{"Authorization": "Bearer secret"}
				})

				sendSpanWithin(cfg, "plain-span", failTimeout)

				So(recv.Paths(), ShouldBeEmpty)
				So(recv.Headers(), ShouldBeEmpty)
			})

			Convey("a bare host:port with insecure uses the standard path", func() {
				recv := otlp.NewReceiver(t)
				cfg := httpCfg(strings.TrimPrefix(recv.URL(), "http://"), func(c *extconf.OTelConfig) {
					tracesOnly(c)
					c.Insecure = true
				})

				sendSpan(cfg, "insecure-span")

				So(recv.SpanNames(), ShouldContain, "insecure-span")

				for _, path := range recv.Paths() {
					So(path, ShouldEqual, "/v1/traces")
				}
			})

			Convey("an http URL uses its own path", func() {
				recv := otlp.NewReceiver(t)
				cfg := httpCfg(recv.URL(), tracesOnly)

				sendSpan(cfg, "url-span")

				So(recv.SpanNames(), ShouldContain, "url-span")

				for _, path := range recv.Paths() {
					So(path, ShouldEqual, "/v1/traces")
				}
			})
		})
	}
}

func TestHTTPEndpointUppercaseScheme(t *testing.T) {
	Convey("an upper-case URL scheme works", t, func() {
		clearEnv(t)

		recv := otlp.NewReceiver(t)
		cfg := httpCfg(strings.Replace(recv.URL(), "http://", "HTTP://", 1), tracesOnly)

		sendSpan(cfg, "upper-span")

		So(recv.SpanNames(), ShouldContain, "upper-span")
	})
}

func TestHTTPEndpointInsecureDoesNotDowngradeHTTPS(t *testing.T) {
	Convey("an https URL with insecure still uses TLS", t, func() {
		clearEnv(t)

		recv := otlp.NewReceiver(t)
		cfg := httpCfg(strings.Replace(recv.URL(), "http://", "https://", 1), func(c *extconf.OTelConfig) {
			tracesOnly(c)
			c.Insecure = true
		})

		sendSpanWithin(cfg, "downgrade-span", failTimeout)

		So(recv.Paths(), ShouldBeEmpty)
	})
}

func grpcCfg(endpoint string, mutate func(*extconf.OTelConfig)) *extconf.ExtensionConfig {
	cfg := httpCfg(endpoint, mutate)
	cfg.OTel.Protocol = "grpc"

	return cfg
}

func TestGRPCEndpointIgnoresEnvironment(t *testing.T) {
	for _, env := range conflictingEnv {
		Convey("with "+env.name+" set to another collector", t, func() {
			clearEnv(t)
			t.Setenv(env.name, env.value)

			Convey("a bare host:port with tls uses TLS", func() {
				recv, caPath := otlp.NewGRPCTLSReceiver(t)
				cfg := grpcCfg(recv.Addr(), func(c *extconf.OTelConfig) {
					tracesOnly(c)
					c.TLS = &extconf.OTelTLSConfig{CACert: caPath}
				})

				sendSpan(cfg, "grpc-tls-span")

				So(recv.SpanNames(), ShouldContain, "grpc-tls-span")
			})

			Convey("a bare host:port without insecure does not use plaintext", func() {
				recv := otlp.NewGRPCReceiver(t)
				cfg := grpcCfg(recv.Addr(), tracesOnly)

				sendSpanWithin(cfg, "grpc-plain-span", failTimeout)

				So(recv.SpanNames(), ShouldBeEmpty)
			})

			Convey("a bare host:port with insecure uses plaintext", func() {
				recv := otlp.NewGRPCReceiver(t)
				cfg := grpcCfg(recv.Addr(), func(c *extconf.OTelConfig) {
					tracesOnly(c)
					c.Insecure = true
				})

				sendSpan(cfg, "grpc-insecure-span")

				So(recv.SpanNames(), ShouldContain, "grpc-insecure-span")
			})

			Convey("an upper-case https URL with tls uses TLS", func() {
				recv, caPath := otlp.NewGRPCTLSReceiver(t)
				cfg := grpcCfg("HTTPS://"+recv.Addr(), func(c *extconf.OTelConfig) {
					tracesOnly(c)
					c.TLS = &extconf.OTelTLSConfig{CACert: caPath}
				})

				sendSpan(cfg, "grpc-url-span")

				So(recv.SpanNames(), ShouldContain, "grpc-url-span")
			})
		})
	}
}

func TestGRPCHeaders(t *testing.T) {
	Convey("the configured headers go with a gRPC export", t, func() {
		clearEnv(t)

		recv := otlp.NewGRPCReceiver(t)
		sendSpan(grpcCfg(recv.Addr(), func(c *extconf.OTelConfig) {
			tracesOnly(c)
			c.Insecure = true
			c.Headers = map[string]string{"x-token": "abc"}
		}), "grpc-header-span")

		So(recv.Headers(), ShouldNotBeEmpty)
		So(recv.Headers()[0].Get("x-token"), ShouldResemble, []string{"abc"})
	})
}

func TestShutdownTwice(t *testing.T) {
	Convey("a second Shutdown returns the result of the first", t, func() {
		clearEnv(t)

		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(), httpCfg(recv.URL(), nil),
			telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		So(shutdown(prov), ShouldBeNil)
		So(shutdown(prov), ShouldBeNil)
	})
}

func TestPlaintextEndpointIgnoresEnvCertificate(t *testing.T) {
	Convey("a plaintext endpoint in the configuration ignores OTEL_EXPORTER_OTLP_CERTIFICATE", t, func() {
		clearEnv(t)

		_, caPath := otlp.NewTLSReceiver(t)
		t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", caPath)

		Convey("http protocol with an http URL", func() {
			recv := otlp.NewReceiver(t)
			sendSpan(httpCfg(recv.URL(), tracesOnly), "http-env-cert-span")

			So(recv.SpanNames(), ShouldContain, "http-env-cert-span")
		})

		Convey("grpc protocol with insecure", func() {
			recv := otlp.NewGRPCReceiver(t)
			sendSpan(grpcCfg(recv.Addr(), func(c *extconf.OTelConfig) {
				tracesOnly(c)
				c.Insecure = true
			}), "grpc-env-cert-span")

			So(recv.SpanNames(), ShouldContain, "grpc-env-cert-span")
		})
	})
}
