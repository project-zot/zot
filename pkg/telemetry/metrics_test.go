package telemetry_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	. "github.com/smartystreets/goconvey/convey"
	"go.opentelemetry.io/otel"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/telemetry"
	"zotregistry.dev/zot/v2/pkg/test/otlp"
)

// metricsCfg exports metrics only, with a short interval.
func metricsCfg(url string) *extconf.ExtensionConfig {
	return httpCfg(url, func(c *extconf.OTelConfig) {
		c.Traces = &extconf.OTelTracesConfig{Enable: boolPtr(false)}
		c.Metrics = &extconf.OTelMetricsConfig{Interval: 100 * time.Millisecond}
	})
}

func TestMetricsPush(t *testing.T) {
	Convey("zot metrics are recorded natively and pushed over OTLP in every build", t, func() {
		clearEnv(t)

		// A unique repository keeps repeated runs apart.
		repo := "otel-push-" + uuid.NewString()

		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(), metricsCfg(recv.URL()),
			telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		metricServer := monitoring.NewMetricsServer(false, log.NewTestLogger(),
			monitoring.WithMeterProvider(prov.MeterProvider()))
		defer metricServer.Stop()

		for range 3 {
			monitoring.IncUploadCounter(metricServer, repo)
		}

		So(shutdown(prov), ShouldBeNil)

		metric := recv.Metric("zot.repository.uploads")
		So(metric, ShouldNotBeNil)
		So(metric.GetUnit(), ShouldEqual, "{upload}")
		So(metric.GetSum().GetIsMonotonic(), ShouldBeTrue)

		found := false

		for _, point := range metric.GetSum().GetDataPoints() {
			if pointAttr(point.GetAttributes(), "zot.repository.name") == repo {
				found = true

				So(point.GetAsInt(), ShouldEqual, 3)
			}
		}

		So(found, ShouldBeTrue)
		So(recv.MetricScope("zot.repository.uploads"), ShouldEqual, "zotregistry.dev/zot/v2/pkg/extensions/monitoring")
	})
}

// pointAttr returns the string value of an attribute of a data point, or "".
func pointAttr(attrs []*commonpb.KeyValue, key string) string {
	for _, kv := range attrs {
		if kv.GetKey() == key {
			return kv.GetValue().GetStringValue()
		}
	}

	return ""
}

func TestShutdownFlushesMetricsWhenTracesHang(t *testing.T) {
	Convey("a trace collector that hangs does not use up the budget of the final metric flush", t, func() {
		clearEnv(t)

		// The trace collector never answers. It is released before the server closes.
		release := make(chan struct{})
		hang := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(hang.Close)
		t.Cleanup(func() { close(release) })

		recv := otlp.NewReceiver(t)
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", hang.URL+"/v1/traces")
		t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", recv.URL()+"/v1/metrics")

		cfg := httpCfg("", func(c *extconf.OTelConfig) {
			// Only the final flush at shutdown sends metrics.
			c.Metrics = &extconf.OTelMetricsConfig{Interval: time.Hour}
		})

		prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		_, span := prov.TracerProvider().Tracer("test").Start(context.Background(), "stuck")
		span.End()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		err = prov.Shutdown(ctx)
		So(err, ShouldNotBeNil) // the trace flush times out

		So(recv.Metric("go.goroutine.count"), ShouldNotBeNil)
	})
}

func TestSetupMetricsFailureInstallsNothing(t *testing.T) {
	Convey("a metrics setup error leaves the globals alone", t, func() {
		clearEnv(t)
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/protobuf")
		t.Setenv("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "bogus")

		before := otel.GetTracerProvider()

		cfg := &extconf.ExtensionConfig{OTel: otelCfg(true)}

		prov, err := telemetry.Setup(context.Background(), cfg, telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldNotBeNil)
		So(prov, ShouldBeNil)
		So(otel.GetTracerProvider(), ShouldEqual, before)
	})
}
