package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
)

func TestStripRouteVarPatterns(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"plain", "/v2/", "/v2/"},
		{"one pattern", "/v2/{name:[a-z]+}/manifests/{reference}", "/v2/{name}/manifests/{reference}"},
		{"quantifier", "/x/{id:[0-9]{2,4}}", "/x/{id}"},
		{"no pattern", "/v2/{reference}", "/v2/{reference}"},
		{"two patterns", "/{a:[a-z]+}/{b:\\d{1,2}}/end", "/{a}/{b}/end"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stripRouteVarPatterns(tt.in); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSpanMethod(t *testing.T) {
	tests := []struct{ in, want string }{
		{http.MethodGet, "GET"},
		{http.MethodHead, "HEAD"},
		{http.MethodPost, "POST"},
		{http.MethodPut, "PUT"},
		{http.MethodPatch, "PATCH"},
		{http.MethodDelete, "DELETE"},
		{http.MethodOptions, "OPTIONS"},
		{http.MethodConnect, "CONNECT"},
		{http.MethodTrace, "TRACE"},
		// Methods are case-sensitive, so a lowercase method is unknown.
		{"get", "HTTP"},
		{"FOO123", "HTTP"},
		{"", "HTTP"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Method = tt.in

			if got := spanMethod(req); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSpanRouteNameMiddleware(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))

	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	router := mux.NewRouter()
	router.Use(spanRouteNameMiddleware)
	// This route has no method matcher, so any method reaches the middleware.
	router.HandleFunc("/x/{id:[0-9]+}", func(http.ResponseWriter, *http.Request) {})

	handler := otelHandler(router, provider, metricnoop.NewMeterProvider(), "")

	for _, method := range []string{http.MethodGet, "FOO123", "get"} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/x/42", nil))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/missing", nil))
	}

	type nameRoute struct{ name, route string }

	got := []nameRoute{}

	for _, span := range recorder.Ended() {
		route := ""

		for _, kv := range span.Attributes() {
			if kv.Key == semconv.HTTPRouteKey {
				route = kv.Value.AsString()
			}
		}

		got = append(got, nameRoute{span.Name(), route})
	}

	want := []nameRoute{
		{"GET /x/{id}", "/x/{id}"}, {"GET", ""},
		{"HTTP /x/{id}", "/x/{id}"}, {"HTTP", ""},
		{"HTTP /x/{id}", "/x/{id}"}, {"HTTP", ""},
	}

	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestOTelHandlerFilter(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))

	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	handler := otelHandler(http.NotFoundHandler(), provider, metricnoop.NewMeterProvider(), "/custom")

	tests := []struct {
		path   string
		traced bool
	}{
		{"/livez", false},
		{"/livez/", false},
		{"/readyz", false},
		{"/startupz/", false},
		{"/livezz", true},
		{"/livez/x", true},
		// The metrics routes are path prefixes, so every path below them is excluded.
		{"/metrics", false},
		{"/metrics/", false},
		{"/metrics/x", false},
		{"/custom", false},
		{"/custom/x", false},
		{"/v2/", true},
		{"/v2/metrics", true},
	}

	for _, tt := range tests {
		before := len(recorder.Ended())

		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, tt.path, nil))

		if traced := len(recorder.Ended()) > before; traced != tt.traced {
			t.Errorf("path %q: traced %v, want %v", tt.path, traced, tt.traced)
		}
	}
}

func TestOTelHandlerPropagator(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))

	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	// The global propagator is a no-op, so only the propagator of otelHandler reads the header.
	handler := otelHandler(http.NotFoundHandler(), provider, metricnoop.NewMeterProvider(), "")

	req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	ended := recorder.Ended()
	if len(ended) != 1 {
		t.Fatalf("got %d spans, want 1", len(ended))
	}

	if got := ended[0].SpanContext().TraceID().String(); got != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Errorf("got trace ID %q, want the trace ID of the traceparent header", got)
	}
}

// requestDurationPoints returns the data points of http.server.request.duration from the reader.
func requestDurationPoints(t *testing.T, reader sdkmetric.Reader) []metricdata.HistogramDataPoint[float64] {
	t.Helper()

	var data metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &data); err != nil {
		t.Fatal(err)
	}

	for _, scope := range data.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name != "http.server.request.duration" {
				continue
			}

			hist, ok := metric.Data.(metricdata.Histogram[float64])
			if !ok {
				t.Fatalf("got %T, want a histogram", metric.Data)
			}

			return hist.DataPoints
		}
	}

	return nil
}

func TestOTelHandlerHTTPMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	router := mux.NewRouter()
	router.Use(spanRouteNameMiddleware)
	router.HandleFunc("/x/{id:[0-9]+}", func(http.ResponseWriter, *http.Request) {})
	router.HandleFunc("/livez", func(http.ResponseWriter, *http.Request) {})

	// Traces are off: the tracer provider is a no-op, but the metrics still carry http.route.
	handler := otelHandler(router, tracenoop.NewTracerProvider(), provider, "")

	for _, path := range []string{"/x/42", "/x/43", "/missing", "/livez", "/metrics"} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}

	type point struct {
		route  string
		status int64
		count  uint64
	}

	got := []point{}

	for _, dataPoint := range requestDurationPoints(t, reader) {
		route, _ := dataPoint.Attributes.Value(semconv.HTTPRouteKey)
		status, _ := dataPoint.Attributes.Value(semconv.HTTPResponseStatusCodeKey)

		if method, _ := dataPoint.Attributes.Value(semconv.HTTPRequestMethodKey); method.AsString() != "GET" {
			t.Errorf("got method %q, want GET", method.AsString())
		}

		got = append(got, point{route.AsString(), status.AsInt64(), dataPoint.Count})
	}

	slices.SortFunc(got, func(a, b point) int { return strings.Compare(a.route, b.route) })

	// The health path and the metrics path record nothing. An unmatched request has no route.
	want := []point{{"", http.StatusNotFound, 1}, {"/x/{id}", http.StatusOK, 2}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestMetricsPath(t *testing.T) {
	enable := true
	metrics := func(prometheus *extconf.PrometheusConfig) *extconf.ExtensionConfig {
		return &extconf.ExtensionConfig{Metrics: &extconf.MetricsConfig{Enable: &enable, Prometheus: prometheus}}
	}

	tests := []struct {
		name       string
		extensions *extconf.ExtensionConfig
		want       string
	}{
		{"no extensions", nil, ""},
		{"metrics without prometheus", metrics(nil), ""},
		{"metrics with prometheus", metrics(&extconf.PrometheusConfig{Path: "/custom"}), "/custom"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf := config.New()
			conf.Extensions = tt.extensions

			if got := NewController(conf).metricsPath(); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
