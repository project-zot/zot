//go:build metrics

package monitoring_test

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
)

// headFamilies are the zot metric families and help texts that /metrics served before OTel.
// OTel recording must not change them.
var headFamilies = map[string]string{ //nolint:gochecknoglobals
	"zot_http_requests_total":            "Total number of http request in zot",
	"zot_http_repo_latency_seconds":      "Latency of serving HTTP requests",
	"zot_http_method_latency_seconds":    "Latency of serving HTTP requests",
	"zot_repo_storage_bytes":             "Storage used per zot repo",
	"zot_repo_uploads_total":             "Total number times an image was uploaded",
	"zot_repo_downloads_total":           "Total number times an image was downloaded",
	"zot_info":                           "Server general information",
	"zot_storage_lock_latency_seconds":   "Latency of serving HTTP requests",
	"zot_storage_operation_time_seconds": "Time spent in storage operations, split by operation and part",
	"zot_scheduler_generators_total":     "Total number of generators registered in scheduler",
	"zot_scheduler_generators_status":    "Scheduler generators by priority & state",
	"zot_scheduler_workers_total":        "Total number of available workers to perform scheduler tasks",
	"zot_scheduler_workers":              "Scheduler workers state",
	"zot_scheduler_tasksqueue_length": "Number of tasks waiting in the queue to pe processed by " +
		"scheduler workers",
	"zot_scheduler_workers_tasks_duration_seconds": "How long it takes for a worker to execute a task",
	"zot_gc_runs_total":                            "Total number of garbage collection runs",
	"zot_gc_duration_seconds":                      "Duration of garbage collection runs",
	"zot_gc_deleted_total":                         "Total number of items deleted by garbage collection",
}

// gatherZot returns the zot metric families of the default registry by name.
func gatherZot(t *testing.T) map[string]*dto.MetricFamily {
	t.Helper()

	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}

	zot := map[string]*dto.MetricFamily{}

	for _, family := range families {
		if strings.HasPrefix(family.GetName(), "zot_") {
			zot[family.GetName()] = family
		}
	}

	return zot
}

// promMetric returns the metric of a family with exactly the given labels, or nil.
func promMetric(families map[string]*dto.MetricFamily, family string, labels map[string]string) *dto.Metric {
	for _, metric := range families[family].GetMetric() {
		got := map[string]string{}
		for _, label := range metric.GetLabel() {
			got[label.GetName()] = label.GetValue()
		}

		if maps.Equal(got, labels) {
			return metric
		}
	}

	return nil
}

func TestOTelRecordingKeepsPrometheus(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	rootDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootDir, "prom-repo"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(rootDir, "prom-repo", "blob"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}

	// zot_scheduler_generators_total has no labels and other tests also add to it, so compare the change.
	generatorsBefore := promMetric(gatherZot(t), "zot_scheduler_generators_total", map[string]string{}).
		GetCounter().GetValue()

	metricServer := monitoring.NewMetricsServer(true, log.NewTestLogger(), monitoring.WithMeterProvider(provider))

	monitoring.IncHTTPConnRequests(metricServer, "PROMTEST", "299")
	monitoring.ObserveHTTPRepoLatency(metricServer, "/v2/prom-repo/blobs/sha256:abc", 2*time.Second)
	monitoring.ObserveRepoRequestDuration(metricServer, "/v2/prom-repo/blobs/sha256:abc", 200, 2*time.Second)
	monitoring.ObserveHTTPMethodLatency(metricServer, "PROMTEST", 2*time.Second)
	monitoring.IncDownloadCounter(metricServer, "prom-repo")
	monitoring.IncUploadCounter(metricServer, "prom-repo")
	monitoring.SetStorageUsage(metricServer, rootDir, "prom-repo")
	monitoring.SetServerInfo(metricServer, "prom-commit", "prom-binary", "prom-go", "prom-version")
	monitoring.ObserveStorageLockLatency(metricServer, 2*time.Millisecond, "prom-store", "RO")
	monitoring.ObserveStorageOperationTime(metricServer, 2*time.Millisecond, "prom-op", "prom-part")
	monitoring.IncSchedulerGenerators(metricServer)
	monitoring.SetSchedulerGenerators(metricServer, map[string]map[string]uint64{"prom-priority": {"prom-state": 7}})
	monitoring.SetSchedulerNumWorkers(metricServer, 9)
	monitoring.SetSchedulerWorkers(metricServer, map[string]int{"prom-state": 6})
	monitoring.SetSchedulerTasksQueue(metricServer, map[string]int{"prom-priority": 8})
	monitoring.ObserveWorkersTasksDuration(metricServer, "prom-task", 2*time.Second)
	monitoring.IncGCRuns(metricServer, true)
	monitoring.ObserveGCDuration(metricServer, 2*time.Second)
	monitoring.IncGCDeleted(metricServer, "prom-type", 4)

	families := gatherZot(t)

	// The same families with the same help texts.
	if got, want := slices.Sorted(maps.Keys(families)), slices.Sorted(maps.Keys(headFamilies)); !slices.Equal(got, want) {
		t.Errorf("got families %v, want %v", got, want)
	}

	for name, help := range headFamilies {
		if got := families[name].GetHelp(); got != help {
			t.Errorf("%s: got help %q, want %q", name, got, help)
		}
	}

	type check struct {
		family string
		labels map[string]string
		value  func(*dto.Metric) float64
		want   float64
	}

	counter := func(m *dto.Metric) float64 { return m.GetCounter().GetValue() }
	gauge := func(m *dto.Metric) float64 { return m.GetGauge().GetValue() }
	summaryCount := func(m *dto.Metric) float64 { return float64(m.GetSummary().GetSampleCount()) }
	histogramSum := func(m *dto.Metric) float64 { return m.GetHistogram().GetSampleSum() }

	checks := []check{
		{"zot_http_requests_total", map[string]string{"method": "PROMTEST", "code": "299"}, counter, 1},
		{"zot_http_repo_latency_seconds", map[string]string{"repo": "prom-repo"}, summaryCount, 1},
		{"zot_http_method_latency_seconds", map[string]string{"method": "PROMTEST"}, histogramSum, 2},
		{"zot_repo_downloads_total", map[string]string{"repo": "prom-repo"}, counter, 1},
		{"zot_repo_uploads_total", map[string]string{"repo": "prom-repo"}, counter, 1},
		{"zot_repo_storage_bytes", map[string]string{"repo": "prom-repo"}, gauge, 5},
		{"zot_info", map[string]string{
			"commit": "prom-commit", "binaryType": "prom-binary", "goVersion": "prom-go", "version": "prom-version",
		}, gauge, 0},
		{
			"zot_storage_lock_latency_seconds",
			map[string]string{"storageName": "prom-store", "lockType": "RO"},
			histogramSum, 0.002,
		},
		{
			"zot_storage_operation_time_seconds",
			map[string]string{"operation": "prom-op", "part": "prom-part"},
			histogramSum, 0.002,
		},
		{"zot_scheduler_generators_status", map[string]string{"priority": "prom-priority", "state": "prom-state"}, gauge, 7},
		{"zot_scheduler_workers_total", map[string]string{}, gauge, 9},
		{"zot_scheduler_workers", map[string]string{"state": "prom-state"}, gauge, 6},
		{"zot_scheduler_tasksqueue_length", map[string]string{"priority": "prom-priority"}, gauge, 8},
		{"zot_scheduler_workers_tasks_duration_seconds", map[string]string{"name": "prom-task"}, histogramSum, 2},
		{"zot_gc_deleted_total", map[string]string{"type": "prom-type"}, counter, 4},
	}

	for _, check := range checks {
		metric := promMetric(families, check.family, check.labels)
		if metric == nil {
			t.Errorf("%s%v: missing", check.family, check.labels)

			continue
		}

		if got := check.value(metric); got != check.want {
			t.Errorf("%s%v: got %v, want %v", check.family, check.labels, got, check.want)
		}
	}

	if got := promMetric(families, "zot_scheduler_generators_total", map[string]string{}).GetCounter().GetValue(); got !=
		generatorsBefore+1 {
		t.Errorf("zot_scheduler_generators_total: got %v, want %v", got, generatorsBefore+1)
	}

	// The histograms keep their Prometheus buckets.
	lockLabels := map[string]string{"storageName": "prom-store", "lockType": "RO"}
	lock := promMetric(families, "zot_storage_lock_latency_seconds", lockLabels)
	wantBuckets := len(monitoring.GetStorageLatencyBuckets())

	if got := len(lock.GetHistogram().GetBucket()); got != wantBuckets {
		t.Errorf("zot_storage_lock_latency_seconds: got %d buckets, want %d", got, wantBuckets)
	}

	// OTel got the same values.
	points := collectPoints(t, reader)
	if len(points["zot.repository.downloads"]) != 1 || points["zot.repository.downloads"][0].value != 1 {
		t.Errorf("zot.repository.downloads: got %+v", points["zot.repository.downloads"])
	}
}
