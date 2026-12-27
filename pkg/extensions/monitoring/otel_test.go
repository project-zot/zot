package monitoring_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
)

const monitoringScope = "zotregistry.dev/zot/v2/pkg/extensions/monitoring"

// otelPoint is one OTel data point in a form that the test can compare.
// value is the sum for a counter, the value for a gauge and the sum for a histogram.
type otelPoint struct {
	unit   string
	attrs  map[string]string
	value  float64
	count  uint64
	bounds []float64
}

// collectPoints reads the reader once and returns the data points of the monitoring scope by metric name.
func collectPoints(t *testing.T, reader sdkmetric.Reader) map[string][]otelPoint {
	t.Helper()

	var data metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &data); err != nil {
		t.Fatal(err)
	}

	points := map[string][]otelPoint{}

	for _, scope := range data.ScopeMetrics {
		if scope.Scope.Name != monitoringScope {
			t.Errorf("unexpected scope %q", scope.Scope.Name)

			continue
		}

		for _, metric := range scope.Metrics {
			points[metric.Name] = append(points[metric.Name], toPoints(t, metric)...)
		}
	}

	return points
}

func attrMap(set attribute.Set) map[string]string {
	attrs := map[string]string{}
	for _, kv := range set.ToSlice() {
		attrs[string(kv.Key)] = kv.Value.Emit()
	}

	return attrs
}

func toPoints(t *testing.T, metric metricdata.Metrics) []otelPoint {
	t.Helper()

	var points []otelPoint

	switch data := metric.Data.(type) {
	case metricdata.Sum[int64]:
		if !data.IsMonotonic {
			t.Errorf("%s: counter is not monotonic", metric.Name)
		}

		for _, p := range data.DataPoints {
			points = append(points, otelPoint{unit: metric.Unit, attrs: attrMap(p.Attributes), value: float64(p.Value)})
		}
	case metricdata.Gauge[int64]:
		for _, p := range data.DataPoints {
			points = append(points, otelPoint{unit: metric.Unit, attrs: attrMap(p.Attributes), value: float64(p.Value)})
		}
	case metricdata.Histogram[float64]:
		for _, p := range data.DataPoints {
			points = append(points, otelPoint{
				unit: metric.Unit, attrs: attrMap(p.Attributes), value: p.Sum, count: p.Count, bounds: p.Bounds,
			})
		}
	default:
		t.Errorf("%s: unexpected data type %T", metric.Name, metric.Data)
	}

	return points
}

// withoutInf removes the +Inf sentinel that the minimal build adds to its bucket limits.
func withoutInf(bounds []float64) []float64 {
	return slices.DeleteFunc(slices.Clone(bounds), func(b float64) bool { return b == math.MaxFloat64 })
}

func TestOTelRecording(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	rootDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootDir, "otel-repo"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(rootDir, "otel-repo", "blob"), []byte("1234"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The Prometheus side is off. OTel recording must not depend on it.
	metricServer := monitoring.NewMetricsServer(false, log.NewTestLogger(), monitoring.WithMeterProvider(provider))
	t.Cleanup(metricServer.Stop)

	monitoring.IncDownloadCounter(metricServer, "otel-repo")
	monitoring.IncUploadCounter(metricServer, "otel-repo")
	monitoring.IncUploadCounter(metricServer, "otel-repo")
	monitoring.ObserveRepoRequestDuration(metricServer, "otel-repo", 200, 2*time.Second)
	monitoring.ObserveRepoRequestDuration(metricServer, "", 200, time.Second)
	monitoring.SetStorageUsage(metricServer, rootDir, "otel-repo")
	monitoring.ObserveStorageLockLatency(metricServer, 3*time.Millisecond, "otel-store", "RW")
	monitoring.ObserveStorageOperationTime(metricServer, 5*time.Millisecond, "otel-op", "otel-part")
	monitoring.IncSchedulerGenerators(metricServer)
	monitoring.SetSchedulerGenerators(metricServer, map[string]map[string]uint64{"low": {"ready": 2}})
	monitoring.SetSchedulerNumWorkers(metricServer, 4)
	monitoring.SetSchedulerWorkers(metricServer, map[string]int{"idle": 3})
	monitoring.SetSchedulerTasksQueue(metricServer, map[string]int{"high": 5})
	monitoring.ObserveWorkersTasksDuration(metricServer, "otel-task", time.Second)
	monitoring.IncGCRuns(metricServer, true)
	monitoring.ObserveGCDuration(metricServer, 7*time.Second)
	monitoring.IncGCDeleted(metricServer, "manifest", 3)
	// These four have no OTel instrument. otelhttp, ObserveRepoRequestDuration and the resource attributes
	// replace them.
	monitoring.ObserveHTTPRepoLatency(metricServer, "/v2/otel-repo/manifests/latest", 2*time.Second)
	monitoring.IncHTTPConnRequests(metricServer, "GET", "200")
	monitoring.ObserveHTTPMethodLatency(metricServer, "GET", time.Second)
	monitoring.SetServerInfo(metricServer, "commit", "binary", "go", "v1")

	defaultBounds := withoutInf(monitoring.GetDefaultBuckets())
	storageBounds := withoutInf(monitoring.GetStorageLatencyBuckets())
	repo := map[string]string{"zot.repository.name": "otel-repo"}

	want := map[string][]otelPoint{
		"zot.repository.downloads": {{unit: "{download}", attrs: repo, value: 1}},
		"zot.repository.uploads":   {{unit: "{upload}", attrs: repo, value: 2}},
		"zot.repository.request.duration": {
			{unit: "s", attrs: repo, value: 2, count: 1, bounds: defaultBounds},
			{unit: "s", attrs: map[string]string{"zot.repository.name": "N/A"}, value: 1, count: 1, bounds: defaultBounds},
		},
		"zot.repository.storage.size": {{unit: "By", attrs: repo, value: 4}},
		"zot.storage.lock.duration": {{
			unit: "s", attrs: map[string]string{"zot.storage.name": "otel-store", "zot.storage.lock.type": "RW"},
			value: 0.003, count: 1, bounds: storageBounds,
		}},
		"zot.storage.operation.duration": {{
			unit:  "s",
			attrs: map[string]string{"zot.storage.operation.name": "otel-op", "zot.storage.operation.part": "otel-part"},
			value: 0.005, count: 1, bounds: storageBounds,
		}},
		"zot.scheduler.generator.registrations": {{unit: "{generator}", attrs: map[string]string{}, value: 1}},
		"zot.scheduler.generator.count": {{
			unit:  "{generator}",
			attrs: map[string]string{"zot.scheduler.priority": "low", "zot.scheduler.generator.state": "ready"},
			value: 2,
		}},
		"zot.scheduler.worker.limit": {{unit: "{worker}", attrs: map[string]string{}, value: 4}},
		"zot.scheduler.worker.count": {{
			unit: "{worker}", attrs: map[string]string{"zot.scheduler.worker.state": "idle"}, value: 3,
		}},
		"zot.scheduler.queue.size": {{unit: "{task}", attrs: map[string]string{"zot.scheduler.priority": "high"}, value: 5}},
		"zot.scheduler.task.duration": {{
			unit: "s", attrs: map[string]string{"zot.scheduler.task.name": "otel-task"},
			value: 1, count: 1, bounds: defaultBounds,
		}},
		"zot.gc.runs":     {{unit: "{run}", attrs: map[string]string{"zot.gc.error": "true"}, value: 1}},
		"zot.gc.duration": {{unit: "s", attrs: map[string]string{}, value: 7, count: 1, bounds: defaultBounds}},
		"zot.gc.deleted":  {{unit: "{item}", attrs: map[string]string{"zot.gc.item.type": "manifest"}, value: 3}},
	}

	got := collectPoints(t, reader)

	for name, wantPoints := range want {
		gotPoints := got[name]
		if len(gotPoints) != len(wantPoints) {
			t.Errorf("%s: got %d data points %v, want %d", name, len(gotPoints), gotPoints, len(wantPoints))

			continue
		}

		for _, wantPoint := range wantPoints {
			if !slices.ContainsFunc(gotPoints, func(p otelPoint) bool { return equalPoint(p, wantPoint) }) {
				t.Errorf("%s: no data point %+v in %+v", name, wantPoint, gotPoints)
			}
		}
	}

	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("unexpected metric %s", name)
		}
	}
}

func equalPoint(got, want otelPoint) bool {
	return got.unit == want.unit && math.Abs(got.value-want.value) < 1e-9 && got.count == want.count &&
		slices.Equal(got.bounds, want.bounds) && len(got.attrs) == len(want.attrs) &&
		func() bool {
			for key, value := range want.attrs {
				if got.attrs[key] != value {
					return false
				}
			}

			return true
		}()
}

// newOTelServer returns a metric server with the Prometheus side off and an OTel manual reader.
func newOTelServer(t *testing.T) (monitoring.MetricServer, sdkmetric.Reader) {
	t.Helper()

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	metricServer := monitoring.NewMetricsServer(false, log.NewTestLogger(), monitoring.WithMeterProvider(provider))
	t.Cleanup(metricServer.Stop)

	return metricServer, reader
}

func TestOTelRepoRequestDurationStatus(t *testing.T) {
	metricServer, reader := newOTelServer(t)

	// Only a status below 400 records a point. A missing repository or a failed login creates no series.
	monitoring.ObserveRepoRequestDuration(metricServer, "ok-repo", 200, time.Second)
	monitoring.ObserveRepoRequestDuration(metricServer, "ok-repo", 202, time.Second)
	monitoring.ObserveRepoRequestDuration(metricServer, "missing-repo", 404, time.Second)
	monitoring.ObserveRepoRequestDuration(metricServer, "secret-repo", 401, time.Second)
	monitoring.ObserveRepoRequestDuration(metricServer, "broken-repo", 500, time.Second)

	points := collectPoints(t, reader)["zot.repository.request.duration"]
	if len(points) != 1 || points[0].attrs["zot.repository.name"] != "ok-repo" || points[0].count != 2 {
		t.Errorf("got %+v, want one point for ok-repo with count 2", points)
	}

	// The Prometheus helper does not record into OTel.
	monitoring.ObserveHTTPRepoLatency(metricServer, "/v2/other-repo/manifests/latest", time.Second)

	if points := collectPoints(t, reader)["zot.repository.request.duration"]; len(points) != 1 {
		t.Errorf("ObserveHTTPRepoLatency recorded into OTel: %+v", points)
	}
}

func TestOTelGaugeLastValueWins(t *testing.T) {
	metricServer, reader := newOTelServer(t)

	monitoring.SetSchedulerNumWorkers(metricServer, 4)
	monitoring.SetSchedulerNumWorkers(metricServer, 2)
	monitoring.SetSchedulerWorkers(metricServer, map[string]int{"idle": 3})
	monitoring.SetSchedulerWorkers(metricServer, map[string]int{"idle": 1})

	points := collectPoints(t, reader)

	if got := points["zot.scheduler.worker.limit"]; len(got) != 1 || got[0].value != 2 {
		t.Errorf("zot.scheduler.worker.limit: got %+v, want 2", got)
	}

	if got := points["zot.scheduler.worker.count"]; len(got) != 1 || got[0].value != 1 {
		t.Errorf("zot.scheduler.worker.count: got %+v, want 1", got)
	}
}

func TestOTelGCDeletedZero(t *testing.T) {
	metricServer, reader := newOTelServer(t)

	monitoring.IncGCDeleted(metricServer, "manifest", 0)

	if got := collectPoints(t, reader)["zot.gc.deleted"]; len(got) != 0 {
		t.Errorf("got %+v, want no data point for a count of 0", got)
	}
}

func TestIsEnabledWithOTel(t *testing.T) {
	// The scheduler counts running tasks and their duration only if IsEnabled is true.
	// With OTel on, that must hold even if the Prometheus side is off or turned itself off.
	metricServer, _ := newOTelServer(t)
	if !metricServer.IsEnabled() {
		t.Error("IsEnabled is false with OTel instruments")
	}

	for name, provider := range map[string]metric.MeterProvider{"nil": nil, "no-op": metricnoop.NewMeterProvider()} {
		off := monitoring.NewMetricsServer(false, log.NewTestLogger(), monitoring.WithMeterProvider(provider))
		if off.IsEnabled() {
			t.Errorf("IsEnabled is true with a %s meter provider and Prometheus off", name)
		}

		off.Stop()
	}
}

func TestOTelRecordingWithoutMeter(t *testing.T) {
	// Without a meter provider the helpers record nothing in OTel and do not fail.
	for _, metricServer := range []monitoring.MetricServer{
		monitoring.NewMetricsServer(false, log.NewTestLogger()),
		monitoring.NewNopMetricServer(),
	} {
		monitoring.IncDownloadCounter(metricServer, "repo")
		monitoring.ObserveGCDuration(metricServer, time.Second)
		monitoring.SetSchedulerNumWorkers(metricServer, 1)
		monitoring.IncGCDeleted(metricServer, "manifest", 1)
		monitoring.ObserveRepoRequestDuration(metricServer, "repo", 200, time.Second)
		metricServer.Stop()
	}
}

var errInstrument = errors.New("instrument error")

// failingMeterProvider gives a meter that cannot create an Int64Counter.
type failingMeterProvider struct{ metricnoop.MeterProvider }

func (failingMeterProvider) Meter(string, ...metric.MeterOption) metric.Meter { return failingMeter{} }

type failingMeter struct{ metricnoop.Meter }

func (failingMeter) Int64Counter(string, ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	return metricnoop.Int64Counter{}, errInstrument
}

func TestOTelInstrumentError(t *testing.T) {
	var out bytes.Buffer

	metricServer := monitoring.NewMetricsServer(false, log.NewLoggerWithWriter("debug", &out),
		monitoring.WithMeterProvider(failingMeterProvider{}))
	defer metricServer.Stop()

	if !strings.Contains(out.String(), "failed to create some otel metric instruments") ||
		!strings.Contains(out.String(), errInstrument.Error()) {
		t.Errorf("the instrument error is not in the log: %s", out.String())
	}

	// The helpers still work with the no-op instrument.
	monitoring.IncUploadCounter(metricServer, "repo")
}
