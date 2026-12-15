package api_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"
	"gopkg.in/resty.v1"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	"zotregistry.dev/zot/v2/pkg/test/otlp"
)

const manifestSpanName = "GET /v2/{name}/manifests/{reference}"

// spanNamesForPaths returns the names of the spans recorded for requests to the given paths.
// The controller manager probes the server while it starts, so tests cannot count all spans.
func spanNamesForPaths(recv *otlp.Receiver, paths ...string) []string {
	names := []string{}

	for _, span := range recv.Spans() {
		for _, attr := range span.GetAttributes() {
			if attr.GetKey() == "url.path" && slices.Contains(paths, attr.GetValue().GetStringValue()) {
				names = append(names, span.GetName())
			}
		}
	}

	return names
}

// stopOnce returns a function that stops the server once. A test calls it to flush the spans
// before it reads them. The cleanup stops the server if a failed assertion ends the test first.
func stopOnce(t *testing.T, ctlrManager test.ControllerManager) func() {
	t.Helper()

	var once sync.Once

	stop := func() { once.Do(ctlrManager.StopServer) }
	t.Cleanup(stop)

	return stop
}

// isOTelHandler reports whether the server handler is the otelhttp wrapper.
// otelhttp returns an http.HandlerFunc closure, so the function name is the only cheap test.
func isOTelHandler(handler http.Handler) bool {
	fn, ok := handler.(http.HandlerFunc)
	if !ok {
		return false
	}

	return strings.Contains(runtime.FuncForPC(reflect.ValueOf(fn).Pointer()).Name(), "otelhttp")
}

// newOTelTraceController builds a controller that exports traces to the endpoint.
func newOTelTraceController(t *testing.T, endpoint string) *api.Controller {
	t.Helper()
	otlp.ClearEnv(t)

	enable := true
	conf := config.New()
	conf.HTTP.Port = "0"
	conf.Extensions = &extconf.ExtensionConfig{
		OTel: &extconf.OTelConfig{
			Enable:   &enable,
			Endpoint: endpoint,
			Protocol: "http",
			Metrics:  &extconf.OTelMetricsConfig{Enable: new(false)},
		},
	}

	ctlr := api.NewController(conf)
	ctlr.Config.Storage.RootDirectory = t.TempDir()

	return ctlr
}

func TestOTelSpanName(t *testing.T) {
	Convey("The span name holds the method and the route template only", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelTraceController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		So(isOTelHandler(ctlr.Server.Handler), ShouldBeTrue)

		_, err := resty.R().Get(baseURL + "/v2/repo/manifests/latest")
		So(err, ShouldBeNil)

		stop()

		names := recv.SpanNames()
		So(names, ShouldContain, manifestSpanName)

		for _, name := range names {
			So(name, ShouldNotContainSubstring, "repo")
			So(name, ShouldNotContainSubstring, "latest")
			So(name, ShouldNotContainSubstring, "[")
			So(name, ShouldNotContainSubstring, ":")
		}
	})
}

func TestOTelUnmatchedRoute(t *testing.T) {
	Convey("Requests that match no route get a span named with the method only", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelTraceController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		_, err := resty.R().Get(baseURL + "/does/not/exist")
		So(err, ShouldBeNil)

		_, err = resty.R().Get(baseURL + "/other/missing")
		So(err, ShouldBeNil)

		stop()

		So(spanNamesForPaths(recv, "/does/not/exist", "/other/missing"), ShouldResemble, []string{"GET", "GET"})
	})
}

func TestOTelUnknownMethod(t *testing.T) {
	Convey("An unknown method gives the span name HTTP, so the method cannot add span names", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelTraceController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		for _, path := range []string{"/does/not/exist", "/v2/", "/v2/repo/manifests/latest"} {
			_, err := resty.R().Execute("FOO123", baseURL+path)
			So(err, ShouldBeNil)
		}

		stop()

		names := spanNamesForPaths(recv, "/does/not/exist", "/v2/", "/v2/repo/manifests/latest")
		So(names, ShouldHaveLength, 3)

		for _, name := range names {
			So(name == "HTTP" || strings.HasPrefix(name, "HTTP /"), ShouldBeTrue)
			So(name, ShouldNotContainSubstring, "FOO123")
		}
	})
}

func TestOTelExcludedPaths(t *testing.T) {
	Convey("Health paths and the metrics path get no span", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelTraceController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		for _, path := range []string{"/livez", "/readyz", "/startupz"} {
			resp, err := resty.R().Get(baseURL + path)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusOK)
		}

		// The minimal build always serves /metrics, even without the metrics extension.
		_, err := resty.R().Get(baseURL + "/metrics")
		So(err, ShouldBeNil)

		_, err = resty.R().Get(baseURL + "/v2/")
		So(err, ShouldBeNil)

		stop()

		So(spanNamesForPaths(recv, "/livez", "/readyz", "/startupz", "/metrics"), ShouldBeEmpty)
		So(spanNamesForPaths(recv, "/v2/"), ShouldResemble, []string{"GET /v2/"})
	})
}

func TestOTelTraceparent(t *testing.T) {
	Convey("A request with a traceparent header continues that trace", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelTraceController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		_, err := resty.R().
			SetHeader("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").
			Get(baseURL + "/v2/")
		So(err, ShouldBeNil)

		stop()

		found := 0

		for _, span := range recv.Spans() {
			if hex.EncodeToString(span.GetTraceId()) == "4bf92f3577b34da6a3ce929d0e0e4736" {
				found++

				So(hex.EncodeToString(span.GetParentSpanId()), ShouldEqual, "00f067aa0ba902b7")
			}
		}

		So(found, ShouldEqual, 1)
	})
}

func TestOTelCollectorDown(t *testing.T) {
	Convey("An unreachable collector does not block startup or requests", t, func() {
		ctlr := newOTelTraceController(t, "127.0.0.1:1")
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()

		defer ctlrManager.StopServer()

		start := time.Now()
		resp, err := resty.R().Get(baseURL + "/v2/")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)
		So(time.Since(start), ShouldBeLessThan, 2*time.Second)
	})
}

func TestOTelDisabled(t *testing.T) {
	Convey("Without an otel block telemetry is off and requests work", t, func() {
		otlp.ClearEnv(t)

		conf := config.New()
		conf.HTTP.Port = "0"

		ctlr := api.NewController(conf)
		ctlr.Config.Storage.RootDirectory = t.TempDir()
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()

		defer ctlrManager.StopServer()

		So(ctlr.Telemetry.HTTPInstrumentationEnabled(), ShouldBeFalse)
		So(isOTelHandler(ctlr.Server.Handler), ShouldBeFalse)

		resp, err := resty.R().Get(baseURL + "/v2/")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)
	})
}

func TestOTelSetupError(t *testing.T) {
	Convey("Init fails if telemetry cannot be set up", t, func() {
		ctlr := newOTelTraceController(t, "https://127.0.0.1:1")
		ctlr.Config.Extensions.OTel.TLS = &extconf.OTelTLSConfig{CACert: filepath.Join(t.TempDir(), "missing.pem")}

		So(errors.Is(ctlr.Init(), os.ErrNotExist), ShouldBeTrue)
	})
}

func TestOTelShutdownError(t *testing.T) {
	Convey("A collector that rejects the final flush gives a warning, and zot still stops", t, func() {
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "rejected", http.StatusBadRequest)
		}))
		defer collector.Close()

		var out bytes.Buffer

		ctlr := newOTelMetricsController(t, collector.URL)
		// Only the final flush at shutdown sends metrics.
		ctlr.Config.Extensions.OTel.Metrics.Interval = time.Hour
		ctlr.Log = log.NewLoggerWithWriter("debug", &out)

		So(ctlr.Init(), ShouldBeNil)
		ctlr.Shutdown()

		So(out.String(), ShouldContainSubstring, "failed to shut down telemetry")
	})
}
