package telemetry //nolint:testpackage // tests unexported helpers

import (
	"bytes"
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	tlsutils "zotregistry.dev/zot/v2/pkg/test/tls"
)

func TestResolveProtocol(t *testing.T) {
	Convey("resolveProtocol", t, func() {
		reset := func() {
			t.Setenv(envProtocol, "")
			t.Setenv(envTracesProtocol, "")
		}

		Convey("configuration http", func() {
			reset()
			got, err := resolveProtocol(&extconf.OTelConfig{Protocol: "http"}, envTracesProtocol)
			So(err, ShouldBeNil)
			So(got, ShouldEqual, "http")
		})

		Convey("general env", func() {
			reset()
			t.Setenv(envProtocol, "http/protobuf")
			got, err := resolveProtocol(&extconf.OTelConfig{}, envTracesProtocol)
			So(err, ShouldBeNil)
			So(got, ShouldEqual, "http")
		})

		Convey("traces env wins over general env", func() {
			reset()
			t.Setenv(envProtocol, "grpc")
			t.Setenv(envTracesProtocol, "http/protobuf")
			got, err := resolveProtocol(&extconf.OTelConfig{}, envTracesProtocol)
			So(err, ShouldBeNil)
			So(got, ShouldEqual, "http")
		})

		Convey("configuration wins over env", func() {
			reset()
			t.Setenv(envProtocol, "http/protobuf")
			got, err := resolveProtocol(&extconf.OTelConfig{Protocol: "grpc"}, envTracesProtocol)
			So(err, ShouldBeNil)
			So(got, ShouldEqual, "grpc")
		})

		Convey("default", func() {
			reset()
			got, err := resolveProtocol(&extconf.OTelConfig{}, envTracesProtocol)
			So(err, ShouldBeNil)
			So(got, ShouldEqual, "grpc")
		})

		Convey("an unknown protocol in the configuration is an error", func() {
			reset()
			_, err := resolveProtocol(&extconf.OTelConfig{Protocol: "udp"}, envTracesProtocol)
			So(errors.Is(err, zerr.ErrInvalidOTelProtocol), ShouldBeTrue)
		})

		Convey("http/json is an error", func() {
			reset()
			t.Setenv(envProtocol, "http/json")
			_, err := resolveProtocol(&extconf.OTelConfig{}, envTracesProtocol)
			So(errors.Is(err, zerr.ErrInvalidOTelEnvProtocol), ShouldBeTrue)
			So(err.Error(), ShouldContainSubstring, "http/json")
		})
	})
}

func TestConfiguredEndpointURL(t *testing.T) {
	Convey("configuredEndpointURL sets scheme, host and path from the configuration", t, func() {
		tests := []struct {
			endpoint  string
			insecure  bool
			signal    string
			withPath  bool
			want      string
			plaintext bool
		}{
			{"c:4318", false, signalTraces, true, "https://c:4318/v1/traces", false},
			{"c:4318", true, signalMetrics, true, "http://c:4318/v1/metrics", true},
			{"c:4317", false, signalTraces, false, "https://c:4317", false},
			{"c:4317", true, signalTraces, false, "http://c:4317", true},
			{"https://c:4318", false, signalTraces, true, "https://c:4318/v1/traces", false},
			{"https://c:4318/otlp/", false, signalMetrics, true, "https://c:4318/otlp/v1/metrics", false},
			{"HTTPS://c:4318/otlp", false, signalTraces, true, "https://c:4318/otlp/v1/traces", false},
			{"Http://c:4318", false, signalTraces, true, "http://c:4318/v1/traces", true},
			// For a URL the scheme decides, not the insecure setting.
			{"https://c:4318", true, signalTraces, true, "https://c:4318/v1/traces", false},
			{"https://c:4317/ignored", false, signalTraces, false, "https://c:4317", false},
		}

		for _, tc := range tests {
			got, plaintext, err := configuredEndpointURL(
				&extconf.OTelConfig{Endpoint: tc.endpoint, Insecure: tc.insecure}, tc.signal, tc.withPath)
			So(err, ShouldBeNil)
			So(got, ShouldEqual, tc.want)
			So(plaintext, ShouldEqual, tc.plaintext)
		}

		_, _, err := configuredEndpointURL(&extconf.OTelConfig{Endpoint: "https://user@c:4318"}, signalTraces, true)
		So(err, ShouldNotBeNil)

		// A bare host:port that is not a valid URL host is an error, never a fallback to the environment.
		for _, endpoint := range []string{"token@host:4317", "ho st:4317", "host/path:4317"} {
			_, err = newTraceHTTPOptions(&extconf.OTelConfig{Endpoint: endpoint})
			So(err, ShouldNotBeNil)

			_, err = newTraceGRPCOptions(&extconf.OTelConfig{Endpoint: endpoint})
			So(err, ShouldNotBeNil)
		}

		got, _, err := configuredEndpointURL(&extconf.OTelConfig{Endpoint: "[fe80::1%eth0]:4317"}, signalTraces, false)
		So(err, ShouldBeNil)
		So(got, ShouldEqual, "https://[fe80::1%25eth0]:4317")

		_, err = newTraceHTTPOptions(&extconf.OTelConfig{Endpoint: "c:notaport"})
		So(err, ShouldNotBeNil)

		_, err = newMetricGRPCOptions(&extconf.OTelConfig{Endpoint: "ftp://c:21"})
		So(err, ShouldNotBeNil)
	})
}

func TestEnvInsecure(t *testing.T) {
	Convey("with an empty endpoint, the scheme of the environment endpoint decides TLS", t, func() {
		insecure := &extconf.OTelConfig{Insecure: true}

		Convey("no endpoint in the environment", func() {
			t.Setenv(envEndpoint, "")
			t.Setenv(envTracesEndpoint, "")
			t.Setenv(envMetricsEndpoint, "")

			So(envInsecure(insecure, signalTraces), ShouldBeTrue)
			So(envInsecure(&extconf.OTelConfig{}, signalTraces), ShouldBeFalse)
		})

		Convey("general variable with a URL", func() {
			t.Setenv(envEndpoint, "HTTPS://c:4318")
			t.Setenv(envTracesEndpoint, "")
			t.Setenv(envMetricsEndpoint, "")

			So(envInsecure(insecure, signalTraces), ShouldBeFalse)
			So(envInsecure(insecure, signalMetrics), ShouldBeFalse)
		})

		Convey("general variable with a bare host:port", func() {
			t.Setenv(envEndpoint, "c:4317")
			t.Setenv(envTracesEndpoint, "")
			t.Setenv(envMetricsEndpoint, "")

			So(envInsecure(insecure, signalTraces), ShouldBeTrue)
		})

		Convey("the signal variable wins over the general variable", func() {
			t.Setenv(envEndpoint, "c:4317")
			t.Setenv(envTracesEndpoint, "https://c:4318/v1/traces")
			t.Setenv(envMetricsEndpoint, "")

			So(envInsecure(insecure, signalTraces), ShouldBeFalse)
			So(envInsecure(insecure, signalMetrics), ShouldBeTrue)

			t.Setenv(envMetricsEndpoint, "https://c:4318/v1/metrics")
			So(envInsecure(insecure, signalMetrics), ShouldBeFalse)
		})

		Convey("a bare host:port in the environment with insecure adds the insecure option", func() {
			t.Setenv(envEndpoint, "c:4317")
			t.Setenv(envTracesEndpoint, "")

			opts, err := newTraceHTTPOptions(insecure)
			So(err, ShouldBeNil)
			So(opts, ShouldHaveLength, 1)

			gopts, err := newTraceGRPCOptions(insecure)
			So(err, ShouldBeNil)
			So(gopts, ShouldHaveLength, 1)
		})

		Convey("an https URL in the environment with insecure adds no option", func() {
			t.Setenv(envEndpoint, "https://c:4318")
			t.Setenv(envTracesEndpoint, "")

			opts, err := newTraceHTTPOptions(insecure)
			So(err, ShouldBeNil)
			So(opts, ShouldBeEmpty)

			gopts, err := newTraceGRPCOptions(insecure)
			So(err, ShouldBeNil)
			So(gopts, ShouldBeEmpty)
		})
	})
}

func TestTLSConfig(t *testing.T) {
	Convey("tlsConfig", t, func() {
		dir := t.TempDir()

		caCert, caKey, err := tlsutils.GenerateCACert()
		So(err, ShouldBeNil)

		caPath := filepath.Join(dir, "ca.crt")
		So(os.WriteFile(caPath, caCert, 0o600), ShouldBeNil)

		certPath := filepath.Join(dir, "client.crt")
		keyPath := filepath.Join(dir, "client.key")
		So(tlsutils.GenerateClientCertToFile(caCert, caKey, certPath, keyPath, nil), ShouldBeNil)

		Convey("no files gives no configuration", func() {
			got, err := tlsConfig(nil)
			So(err, ShouldBeNil)
			So(got, ShouldBeNil)

			got, err = tlsConfig(&extconf.OTelTLSConfig{})
			So(err, ShouldBeNil)
			So(got, ShouldBeNil)
		})

		Convey("a CA file without a PEM certificate is an error", func() {
			badPath := filepath.Join(dir, "bad.pem")
			So(os.WriteFile(badPath, []byte("not a certificate"), 0o600), ShouldBeNil)

			_, err := tlsConfig(&extconf.OTelTLSConfig{CACert: badPath})
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrBadCACert), ShouldBeTrue)
		})

		Convey("a missing CA file is an error", func() {
			_, err := tlsConfig(&extconf.OTelTLSConfig{CACert: filepath.Join(dir, "missing.pem")})
			So(err, ShouldNotBeNil)
			So(errors.Is(err, os.ErrNotExist), ShouldBeTrue)
		})

		Convey("a missing client key is an error", func() {
			_, err := tlsConfig(&extconf.OTelTLSConfig{Cert: certPath, Key: filepath.Join(dir, "missing.key")})
			So(err, ShouldNotBeNil)
		})

		Convey("a valid CA and a client certificate", func() {
			got, err := tlsConfig(&extconf.OTelTLSConfig{CACert: caPath, Cert: certPath, Key: keyPath})
			So(err, ShouldBeNil)
			So(got, ShouldNotBeNil)
			So(got.RootCAs, ShouldNotBeNil)
			So(got.Certificates, ShouldHaveLength, 1)
			So(got.MinVersion, ShouldEqual, tls.VersionTLS12)
		})
	})
}

func TestErrorHandlerRateLimit(t *testing.T) {
	Convey("export errors are logged at most once per interval", t, func() {
		var out bytes.Buffer

		current := time.Unix(1000, 0)
		handler := newErrorHandler(log.NewLoggerWithWriter("debug", &out), time.Minute,
			func() time.Time { return current })

		handler.Handle(errors.New("first")) //nolint:err113
		So(strings.Count(out.String(), "failed to process otel telemetry"), ShouldEqual, 1)
		So(out.String(), ShouldContainSubstring, "first")

		current = current.Add(30 * time.Second)
		handler.Handle(errors.New("second")) //nolint:err113
		So(strings.Count(out.String(), "failed to process otel telemetry"), ShouldEqual, 1)
		So(out.String(), ShouldNotContainSubstring, "second")

		current = current.Add(31 * time.Second)
		handler.Handle(errors.New("third")) //nolint:err113
		So(strings.Count(out.String(), "failed to process otel telemetry"), ShouldEqual, 2)
		So(out.String(), ShouldContainSubstring, "third")
	})
}
