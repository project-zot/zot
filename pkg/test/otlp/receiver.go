// Package otlp provides fake OTLP/HTTP and OTLP/gRPC receivers for tests.
package otlp

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	colmetricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	metricpb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// ClearEnv sets each OTEL_* variable that the OTel SDK reads to "" for the test.
// Values from the environment of the developer then cannot change the result of a test.
func ClearEnv(t *testing.T) {
	t.Helper()

	names := []string{
		"OTEL_SERVICE_NAME", "OTEL_RESOURCE_ATTRIBUTES", "OTEL_TRACES_SAMPLER", "OTEL_TRACES_SAMPLER_ARG",
		"OTEL_METRIC_EXPORT_INTERVAL", "OTEL_PROPAGATORS", "OTEL_SDK_DISABLED",
	}

	for _, suffix := range []string{
		"ENDPOINT", "PROTOCOL", "INSECURE", "HEADERS", "CERTIFICATE", "CLIENT_CERTIFICATE", "CLIENT_KEY",
	} {
		names = append(names, "OTEL_EXPORTER_OTLP_"+suffix,
			"OTEL_EXPORTER_OTLP_TRACES_"+suffix, "OTEL_EXPORTER_OTLP_METRICS_"+suffix)
	}

	for _, name := range names {
		t.Setenv(name, "")
	}
}

// Receiver is a fake OTLP/HTTP collector that records what it receives.
type Receiver struct {
	server *httptest.Server

	mu      sync.Mutex
	traces  []*tracepb.ResourceSpans
	metrics []*metricpb.ResourceMetrics
	headers []http.Header
	paths   []string
}

// NewReceiver starts a receiver. t.Cleanup closes it.
func NewReceiver(t *testing.T) *Receiver {
	t.Helper()

	recv := &Receiver{}
	recv.server = httptest.NewServer(recv.handler())
	t.Cleanup(recv.server.Close)

	return recv
}

// NewTLSReceiver starts a receiver that serves HTTPS. t.Cleanup closes it.
// It also returns the path of a PEM file with the server certificate, for use as the CA certificate.
func NewTLSReceiver(t *testing.T) (*Receiver, string) {
	t.Helper()

	recv := &Receiver{}
	recv.server = httptest.NewTLSServer(recv.handler())
	t.Cleanup(recv.server.Close)

	caPath := filepath.Join(t.TempDir(), "otlp-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: recv.server.Certificate().Raw})

	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("writing the receiver CA certificate: %v", err)
	}

	return recv, caPath
}

// handler records the path of every request, then serves the OTLP paths.
func (r *Receiver) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/traces", r.handleTraces)
	mux.HandleFunc("/v1/metrics", r.handleMetrics)

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.paths = append(r.paths, req.URL.Path)
		r.mu.Unlock()

		mux.ServeHTTP(w, req)
	})
}

// URL returns the base URL of the receiver.
func (r *Receiver) URL() string {
	return r.server.URL
}

func (r *Receiver) handleTraces(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	var msg coltracepb.ExportTraceServiceRequest
	if err := proto.Unmarshal(body, &msg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	r.mu.Lock()
	r.traces = append(r.traces, msg.GetResourceSpans()...)
	r.headers = append(r.headers, req.Header.Clone())
	r.mu.Unlock()

	reply(w, &coltracepb.ExportTraceServiceResponse{})
}

func (r *Receiver) handleMetrics(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	var msg colmetricpb.ExportMetricsServiceRequest
	if err := proto.Unmarshal(body, &msg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	r.mu.Lock()
	r.metrics = append(r.metrics, msg.GetResourceMetrics()...)
	r.headers = append(r.headers, req.Header.Clone())
	r.mu.Unlock()

	reply(w, &colmetricpb.ExportMetricsServiceResponse{})
}

func reply(w http.ResponseWriter, msg proto.Message) {
	out, err := proto.Marshal(msg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "application/x-protobuf")
	_, _ = w.Write(out)
}

// Spans returns all received spans.
func (r *Receiver) Spans() []*tracepb.Span {
	r.mu.Lock()
	defer r.mu.Unlock()

	var spans []*tracepb.Span

	for _, rs := range r.traces {
		for _, ss := range rs.GetScopeSpans() {
			spans = append(spans, ss.GetSpans()...)
		}
	}

	return spans
}

// SpanNames returns the names of all received spans.
func (r *Receiver) SpanNames() []string {
	spans := r.Spans()
	names := make([]string, 0, len(spans))

	for _, span := range spans {
		names = append(names, span.GetName())
	}

	return names
}

// TraceResources returns the resource of every received trace batch.
func (r *Receiver) TraceResources() []*resourcepb.Resource {
	r.mu.Lock()
	defer r.mu.Unlock()

	resources := make([]*resourcepb.Resource, 0, len(r.traces))
	for _, rs := range r.traces {
		resources = append(resources, rs.GetResource())
	}

	return resources
}

// MetricResources returns the resource of every received metric batch.
func (r *Receiver) MetricResources() []*resourcepb.Resource {
	r.mu.Lock()
	defer r.mu.Unlock()

	resources := make([]*resourcepb.Resource, 0, len(r.metrics))
	for _, rm := range r.metrics {
		resources = append(resources, rm.GetResource())
	}

	return resources
}

func (r *Receiver) allMetrics() []*metricpb.Metric {
	r.mu.Lock()
	defer r.mu.Unlock()

	var all []*metricpb.Metric

	for _, rm := range r.metrics {
		for _, sm := range rm.GetScopeMetrics() {
			all = append(all, sm.GetMetrics()...)
		}
	}

	return all
}

// MetricNames returns the names of all received metrics, without duplicates.
func (r *Receiver) MetricNames() []string {
	seen := map[string]bool{}

	var names []string

	for _, m := range r.allMetrics() {
		if !seen[m.GetName()] {
			seen[m.GetName()] = true
			names = append(names, m.GetName())
		}
	}

	return names
}

// Metric returns the most recently received metric with the given name, or nil.
func (r *Receiver) Metric(name string) *metricpb.Metric {
	all := r.allMetrics()
	for _, metric := range slices.Backward(all) {
		if metric.GetName() == name {
			return metric
		}
	}

	return nil
}

// MetricScope returns the instrumentation scope name of the most recently received metric with the given name,
// or "".
func (r *Receiver) MetricScope(name string) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	scope := ""

	for _, rm := range r.metrics {
		for _, sm := range rm.GetScopeMetrics() {
			for _, metric := range sm.GetMetrics() {
				if metric.GetName() == name {
					scope = sm.GetScope().GetName()
				}
			}
		}
	}

	return scope
}

// Headers returns the HTTP headers of every received export request.
func (r *Receiver) Headers() []http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]http.Header(nil), r.headers...)
}

// Paths returns the path of every received request, including requests to unknown paths.
func (r *Receiver) Paths() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]string(nil), r.paths...)
}
