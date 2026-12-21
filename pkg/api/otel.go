package api

import (
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/gorilla/mux"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"

	"zotregistry.dev/zot/v2/pkg/api/constants"
)

// healthPaths get no span and no HTTP metrics. Probes would otherwise fill the telemetry with noise.
var healthPaths = []string{"/livez", "/readyz", "/startupz"} //nolint:gochecknoglobals

// otelHandler starts a server span and records the HTTP server metrics for each request.
// The span name is only the method here. spanRouteNameMiddleware adds the route template once the router
// has matched the request. A no-op tracer or meter provider turns off the spans or the metrics.
// The W3C trace context propagator reads the traceparent and tracestate headers of the caller.
// zot sets no global propagator, so otelHandler sets this one on the handler.
// The health paths and the metrics paths get no span and no metrics. metricsPath is the configured
// Prometheus path, or "".
func otelHandler(next http.Handler, tracerProvider trace.TracerProvider, meterProvider metric.MeterProvider,
	metricsPath string,
) http.Handler {
	// The minimal build always serves the default metrics path, so it is always excluded.
	metricsPaths := []string{constants.DefaultMetricsExtensionRoute}
	if metricsPath != "" {
		metricsPaths = append(metricsPaths, metricsPath)
	}

	return otelhttp.NewHandler(next, "zot",
		otelhttp.WithTracerProvider(tracerProvider),
		otelhttp.WithPropagators(propagation.TraceContext{}),
		otelhttp.WithMeterProvider(meterProvider),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			return spanMethod(r)
		}),
		otelhttp.WithFilter(func(r *http.Request) bool {
			return isTracedPath(r.URL.Path, metricsPaths)
		}),
	)
}

// isTracedPath reports whether a request path gets a span. A health path matches exactly or with
// a trailing slash. The metrics routes are path prefixes in the router, so a metrics path matches as a prefix.
func isTracedPath(path string, metricsPaths []string) bool {
	for _, health := range healthPaths {
		if path == health || path == health+"/" {
			return false
		}
	}

	for _, metrics := range metricsPaths {
		if strings.HasPrefix(path, metrics) {
			return false
		}
	}

	return true
}

// knownMethods are the HTTP methods that a span name can hold.
var knownMethods = []string{ //nolint:gochecknoglobals
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
	http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace,
}

// spanMethod returns the method for the span name. Go accepts any token as a method,
// so an unknown method becomes "HTTP", as the OTel semantic conventions require.
// Otherwise each client can add new span names. Methods are case-sensitive.
// otelhttp records the original method in the attribute http.request.method_original.
func spanMethod(r *http.Request) string {
	if slices.Contains(knownMethods, r.Method) {
		return r.Method
	}

	return "HTTP"
}

// stripRouteVarPatterns removes the regular expression of each variable in a mux route template,
// so "/v2/{name:[a-z]+}/manifests/{reference}" becomes "/v2/{name}/manifests/{reference}".
// It counts brace depth, so it skips quantifiers such as {2,4} inside a pattern.
func stripRouteVarPatterns(tmpl string) string {
	var out strings.Builder

	depth := 0
	inName := false

	for _, char := range tmpl {
		switch {
		case char == '{':
			if depth == 0 {
				inName = true

				out.WriteRune(char)
			}

			depth++
		case char == '}':
			depth--
			if depth == 0 {
				out.WriteRune(char)
			}
		case depth == 0:
			out.WriteRune(char)
		case depth == 1 && inName && char == ':':
			inName = false
		case inName:
			out.WriteRune(char)
		}
	}

	return out.String()
}

// httpRoute is the route template of a mux route without its variable patterns, and its http.route attribute.
type httpRoute struct {
	name string
	attr attribute.KeyValue
}

// httpRoutes maps a mux route template to its httpRoute. The router has a fixed set of templates,
// so the map stays small.
var httpRoutes sync.Map //nolint:gochecknoglobals

// httpRouteOf returns the httpRoute of a mux route template. It strips the template only once.
func httpRouteOf(template string) httpRoute {
	if cached, ok := httpRoutes.Load(template); ok {
		return cached.(httpRoute) //nolint:forcetypeassert // the map holds only httpRoute values
	}

	name := stripRouteVarPatterns(template)
	route := httpRoute{name: name, attr: semconv.HTTPRoute(name)}
	httpRoutes.Store(template, route)

	return route
}

// spanRouteNameMiddleware renames the span of the request to the method and the route template,
// and sets the attribute http.route to the template on the span and on the HTTP server metrics.
// A template never holds a repository name or a digest.
func spanRouteNameMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if route := mux.CurrentRoute(request); route != nil {
			if template, err := route.GetPathTemplate(); err == nil {
				route := httpRouteOf(template)
				span := trace.SpanFromContext(request.Context())
				span.SetName(spanMethod(request) + " " + route.name)
				span.SetAttributes(route.attr)

				// otelhttp puts a labeler in the context. Its attributes go on the HTTP server metrics.
				if labeler, ok := otelhttp.LabelerFromContext(request.Context()); ok {
					labeler.Add(route.attr)
				}
			}
		}

		next.ServeHTTP(response, request)
	})
}

// metricRepoName returns the repository name that the router matched, or "" if the request has none.
// It also returns "" for the referrers endpoint. That endpoint gives 200 for a repository that does not exist,
// so a client could otherwise create a time series for any name.
func metricRepoName(request *http.Request) string {
	if route := mux.CurrentRoute(request); route != nil {
		if template, err := route.GetPathTemplate(); err == nil && strings.HasSuffix(template, "/referrers/{digest}") {
			return ""
		}
	}

	return mux.Vars(request)["name"]
}
