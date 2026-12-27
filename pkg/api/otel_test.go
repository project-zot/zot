//go:build metrics

package api_test

import (
	"net/http"
	"slices"
	"testing"

	. "github.com/smartystreets/goconvey/convey"
	"gopkg.in/resty.v1"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	"zotregistry.dev/zot/v2/pkg/test/otlp"
)

func TestOTelMetricsWithoutPrometheus(t *testing.T) {
	Convey("OTLP metrics are recorded and pushed without extensions.metrics", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelMetricsController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()

		defer ctlrManager.StopServer()

		resp, err := resty.R().Get(baseURL + "/v2/")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)

		So(func() bool {
			return slices.Contains(okGetRoutes(recv), "/v2/") &&
				recv.Metric("zot.repository.request.duration") != nil
		}, shouldEventuallyBeTrue)

		// otelhttp replaces the Prometheus HTTP metrics in OTLP.
		names := recv.MetricNames()
		So(names, ShouldNotContain, "zot_http_requests_total")
		So(names, ShouldNotContain, "zot_http_method_latency_seconds")
		So(recv.MetricScope("zot.repository.request.duration"), ShouldEqual,
			"zotregistry.dev/zot/v2/pkg/extensions/monitoring")

		resp, err = resty.R().Get(baseURL + "/metrics")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusNotFound)
	})
}

func TestOTelExcludedMetricsPath(t *testing.T) {
	Convey("The Prometheus metrics path gets no span", t, func() {
		otlp.ClearEnv(t)

		recv := otlp.NewReceiver(t)

		enable := true
		conf := config.New()
		conf.HTTP.Port = "0"
		conf.Extensions = &extconf.ExtensionConfig{
			Metrics: &extconf.MetricsConfig{
				Enable:     &enable,
				Prometheus: &extconf.PrometheusConfig{Path: "/metrics"},
			},
			OTel: &extconf.OTelConfig{
				Enable:   &enable,
				Endpoint: recv.URL(),
				Protocol: "http",
				Metrics:  &extconf.OTelMetricsConfig{Enable: new(false)},
			},
		}

		ctlr := api.NewController(conf)
		ctlr.Config.Storage.RootDirectory = t.TempDir()
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		resp, err := resty.R().Get(baseURL + "/metrics")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)

		resp, err = resty.R().Get(baseURL + "/v2/")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)

		stop()

		So(spanNamesForPaths(recv, "/metrics"), ShouldBeEmpty)
		So(spanNamesForPaths(recv, "/v2/"), ShouldResemble, []string{"GET /v2/"})
	})
}
