package telemetry_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"
	"go.opentelemetry.io/otel"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/telemetry"
	"zotregistry.dev/zot/v2/pkg/test/otlp"
)

func clearEnv(t *testing.T) {
	t.Helper()

	t.Cleanup(func() {
		// The SDK has no getter for the handler, so install a silent one instead of leaving ours.
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {}))
	})

	otlp.ClearEnv(t)
}

func boolPtr(b bool) *bool { return new(b) }

func otelCfg(enable bool) *extconf.OTelConfig {
	cfg := &extconf.OTelConfig{}
	cfg.Enable = boolPtr(enable)

	return cfg
}

func httpCfg(url string, mutate func(*extconf.OTelConfig)) *extconf.ExtensionConfig {
	cfg := otelCfg(true)
	cfg.Endpoint = url
	cfg.Protocol = "http"

	if mutate != nil {
		mutate(cfg)
	}

	return &extconf.ExtensionConfig{OTel: cfg}
}

func attr(res *resourcepb.Resource, key string) string {
	return pointAttr(res.GetAttributes(), key)
}

func shutdown(p *telemetry.Provider) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return p.Shutdown(ctx)
}

func TestSetupDisabled(t *testing.T) {
	Convey("disabled setup is a no-op", t, func() {
		clearEnv(t)

		before := otel.GetTracerProvider()
		beforeMP := otel.GetMeterProvider()

		for _, cfg := range []*extconf.ExtensionConfig{
			nil,
			{OTel: otelCfg(false)},
		} {
			prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
			So(err, ShouldBeNil)
			So(prov.HTTPInstrumentationEnabled(), ShouldBeFalse)
			So(prov.TracerProvider(), ShouldNotBeNil)
			So(shutdown(prov), ShouldBeNil)
		}

		So(otel.GetTracerProvider(), ShouldEqual, before)
		So(otel.GetMeterProvider(), ShouldEqual, beforeMP)

		var nilProvider *telemetry.Provider
		So(shutdown(nilProvider), ShouldBeNil)
	})
}

func TestHTTPInstrumentationEnabled(t *testing.T) {
	Convey("HTTPInstrumentationEnabled is true with a real tracer or meter provider", t, func() {
		clearEnv(t)

		var nilProvider *telemetry.Provider
		So(nilProvider.HTTPInstrumentationEnabled(), ShouldBeFalse)
		So(nilProvider.MeterProvider(), ShouldHaveSameTypeAs, metricnoop.MeterProvider{})

		setup := func(cfg *extconf.ExtensionConfig) *telemetry.Provider {
			prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
			So(err, ShouldBeNil)

			return prov
		}

		disabled := setup(&extconf.ExtensionConfig{OTel: otelCfg(false)})
		So(disabled.HTTPInstrumentationEnabled(), ShouldBeFalse)

		recv := otlp.NewReceiver(t)

		signals := func(traces, metrics bool) func(c *extconf.OTelConfig) {
			return func(c *extconf.OTelConfig) {
				c.Traces = &extconf.OTelTracesConfig{Enable: boolPtr(traces)}
				c.Metrics = &extconf.OTelMetricsConfig{Enable: boolPtr(metrics)}
			}
		}

		bothOff := setup(httpCfg(recv.URL(), signals(false, false)))
		So(bothOff, ShouldNotBeNil)
		So(bothOff.HTTPInstrumentationEnabled(), ShouldBeFalse)
		So(shutdown(bothOff), ShouldBeNil)

		tracesOnly := setup(httpCfg(recv.URL(), signals(true, false)))
		So(tracesOnly.HTTPInstrumentationEnabled(), ShouldBeTrue)
		So(tracesOnly.MeterProvider(), ShouldHaveSameTypeAs, metricnoop.MeterProvider{})
		So(shutdown(tracesOnly), ShouldBeNil)

		// Metrics alone also need the HTTP middleware, for the HTTP server metrics. This holds in every build.
		metricsOnly := setup(httpCfg(recv.URL(), signals(false, true)))
		So(metricsOnly.HTTPInstrumentationEnabled(), ShouldBeTrue)
		So(metricsOnly.MeterProvider(), ShouldHaveSameTypeAs, &sdkmetric.MeterProvider{})
		So(shutdown(metricsOnly), ShouldBeNil)
	})
}

func TestSetupSendsSpan(t *testing.T) {
	Convey("spans reach the receiver with resource attributes", t, func() {
		clearEnv(t)

		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(), httpCfg(recv.URL(), nil),
			telemetry.VersionInfo{ReleaseTag: "v1.2.3"}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(prov.HTTPInstrumentationEnabled(), ShouldBeTrue)

		_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "my-span")
		span.End()
		So(shutdown(prov), ShouldBeNil)

		So(recv.SpanNames(), ShouldContain, "my-span")

		resources := recv.TraceResources()
		So(resources, ShouldNotBeEmpty)

		res := resources[0]
		So(attr(res, "service.name"), ShouldEqual, "zot")
		So(attr(res, "service.version"), ShouldEqual, "v1.2.3")
	})
}

func TestSetupSendsSpanOverTLS(t *testing.T) {
	Convey("spans reach an HTTPS receiver that the configured CA certificate trusts", t, func() {
		clearEnv(t)

		recv, caPath := otlp.NewTLSReceiver(t)
		So(recv.URL(), ShouldStartWith, "https://")

		cfg := httpCfg(recv.URL(), func(c *extconf.OTelConfig) {
			c.TLS = &extconf.OTelTLSConfig{CACert: caPath}
			c.Metrics = &extconf.OTelMetricsConfig{Enable: boolPtr(false)}
		})

		prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "tls-span")
		span.End()
		So(shutdown(prov), ShouldBeNil)

		So(recv.SpanNames(), ShouldContain, "tls-span")
	})

	Convey("without the CA certificate the receiver is not trusted and no span arrives", t, func() {
		clearEnv(t)

		recv, _ := otlp.NewTLSReceiver(t)
		cfg := httpCfg(recv.URL(), func(c *extconf.OTelConfig) {
			c.Metrics = &extconf.OTelMetricsConfig{Enable: boolPtr(false)}
		})

		prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "untrusted")
		span.End()
		// The batch processor reports the export error to the OTel error handler, not to Shutdown.
		_ = shutdown(prov)

		So(recv.Spans(), ShouldBeEmpty)
	})
}

func TestSetupPartialResource(t *testing.T) {
	Convey("a malformed OTEL_RESOURCE_ATTRIBUTES gives a warning, not a failure", t, func() {
		clearEnv(t)
		t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "team=registry,broken")

		var buf bytes.Buffer

		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(), httpCfg(recv.URL(), nil), telemetry.VersionInfo{},
			log.NewLoggerWithWriter("debug", &buf))
		So(err, ShouldBeNil)
		So(prov.HTTPInstrumentationEnabled(), ShouldBeTrue)

		_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "partial")
		span.End()
		So(shutdown(prov), ShouldBeNil)

		So(buf.String(), ShouldContainSubstring, `"level":"warn"`)
		So(buf.String(), ShouldContainSubstring, "partial resource")

		resources := recv.TraceResources()
		So(resources, ShouldNotBeEmpty)
		So(attr(resources[0], "service.name"), ShouldEqual, "zot")
		So(attr(resources[0], "team"), ShouldEqual, "registry")
	})
}

func TestSetupServiceNameEnv(t *testing.T) {
	Convey("service name", t, func() {
		clearEnv(t)
		t.Setenv("OTEL_SERVICE_NAME", "zot-edge")

		run := func(name string) string {
			recv := otlp.NewReceiver(t)
			prov, err := telemetry.Setup(context.Background(),
				httpCfg(recv.URL(), func(c *extconf.OTelConfig) { c.ServiceName = name }),
				telemetry.VersionInfo{}, log.NewTestLogger())
			So(err, ShouldBeNil)

			_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "s")
			span.End()
			So(shutdown(prov), ShouldBeNil)

			resources := recv.TraceResources()
			So(resources, ShouldNotBeEmpty)

			return attr(resources[0], "service.name")
		}

		So(run(""), ShouldEqual, "zot-edge")
		So(run("zot-a"), ShouldEqual, "zot-a")
	})
}

func TestSetupSampleRatioZero(t *testing.T) {
	Convey("sampleRatio 0 drops all spans", t, func() {
		clearEnv(t)

		ratio := 0.0
		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(),
			httpCfg(recv.URL(), func(c *extconf.OTelConfig) { c.Traces = &extconf.OTelTracesConfig{SampleRatio: &ratio} }),
			telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "dropped")
		span.End()
		So(shutdown(prov), ShouldBeNil)

		So(recv.Spans(), ShouldBeEmpty)
	})
}

func TestSetupHeaders(t *testing.T) {
	Convey("headers are sent", t, func() {
		clearEnv(t)

		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(),
			httpCfg(recv.URL(), func(c *extconf.OTelConfig) { c.Headers = map[string]string{"X-Token": "abc"} }),
			telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "s")
		span.End()
		So(shutdown(prov), ShouldBeNil)

		headers := recv.Headers()
		So(headers, ShouldNotBeEmpty)
		So(headers[0].Get("X-Token"), ShouldEqual, "abc")
	})
}

func TestSetupUnreachable(t *testing.T) {
	Convey("unreachable collector does not block", t, func() {
		clearEnv(t)

		unreachable := otelCfg(true)
		unreachable.Endpoint = "127.0.0.1:1"
		unreachable.Insecure = true
		cfg := &extconf.ExtensionConfig{OTel: unreachable}

		start := time.Now()
		prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(time.Since(start), ShouldBeLessThan, time.Second)

		_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "s")
		span.End()

		start = time.Now()
		_ = shutdown(prov)
		So(time.Since(start), ShouldBeLessThan, 6*time.Second)
	})
}

func TestSetupUnsupportedEnvProtocol(t *testing.T) {
	Convey("http/json env value is rejected", t, func() {
		clearEnv(t)
		t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json")

		cfg := httpCfg("", func(c *extconf.OTelConfig) { c.Protocol = "" })
		_, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "http/json")
	})
}

func TestSetupLeavesGlobals(t *testing.T) {
	Convey("Setup does not change the global tracer provider or propagator", t, func() {
		clearEnv(t)

		beforeTP := otel.GetTracerProvider()
		beforeMP := otel.GetMeterProvider()
		beforeProp := otel.GetTextMapPropagator()

		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(), httpCfg(recv.URL(), nil),
			telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(prov.HTTPInstrumentationEnabled(), ShouldBeTrue)

		So(otel.GetTracerProvider(), ShouldEqual, beforeTP)
		So(otel.GetMeterProvider(), ShouldEqual, beforeMP)
		So(otel.GetTextMapPropagator(), ShouldEqual, beforeProp)
		So(shutdown(prov), ShouldBeNil)
	})
}

func TestSetupExporterErrors(t *testing.T) {
	Convey("Setup fails if an exporter cannot be built", t, func() {
		clearEnv(t)

		signals := map[string]func(c *extconf.OTelConfig){
			"traces": tracesOnly,
			"metrics": func(c *extconf.OTelConfig) {
				c.Traces = &extconf.OTelTracesConfig{Enable: boolPtr(false)}
			},
		}

		for signal, only := range signals {
			for _, protocol := range []string{"http", "grpc"} {
				Convey(signal+" over "+protocol+" with a missing CA file", func() {
					cfg := httpCfg("https://127.0.0.1:1", func(c *extconf.OTelConfig) {
						only(c)
						c.Protocol = protocol
						c.TLS = &extconf.OTelTLSConfig{CACert: filepath.Join(t.TempDir(), "missing.pem")}
					})

					prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
					So(errors.Is(err, os.ErrNotExist), ShouldBeTrue)
					So(prov, ShouldBeNil)
				})
			}

			// The SDK rejects this combination when it builds the exporter.
			Convey(signal+" over http with a TLS configuration for a plaintext endpoint", func() {
				_, caPath := otlp.NewTLSReceiver(t)
				cfg := httpCfg("http://127.0.0.1:1", func(c *extconf.OTelConfig) {
					only(c)
					c.TLS = &extconf.OTelTLSConfig{CACert: caPath}
				})

				prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "exporter")
				So(prov, ShouldBeNil)
			})
		}
	})
}
