package scheduler_test

import (
	"context"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
)

type otelTask struct{}

func (otelTask) DoWork(context.Context) error { return nil }
func (otelTask) Name() string                 { return "otel-task" }
func (otelTask) String() string               { return "otel-task" }

// taskDurationCount returns the number of zot.scheduler.task.duration observations for otel-task.
func taskDurationCount(t *testing.T, reader sdkmetric.Reader) uint64 {
	t.Helper()

	var data metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &data); err != nil {
		t.Fatal(err)
	}

	for _, scope := range data.ScopeMetrics {
		for _, metric := range scope.Metrics {
			hist, ok := metric.Data.(metricdata.Histogram[float64])
			if metric.Name != "zot.scheduler.task.duration" || !ok {
				continue
			}

			for _, point := range hist.DataPoints {
				if name, _ := point.Attributes.Value("zot.scheduler.task.name"); name.AsString() == "otel-task" {
					return point.Count
				}
			}
		}
	}

	return 0
}

func TestSchedulerRecordsOTelWithPrometheusOff(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	// The Prometheus side is off, as when the minimal server turns itself off without a scrape.
	metricServer := monitoring.NewMetricsServer(false, log.NewTestLogger(), monitoring.WithMeterProvider(provider))
	t.Cleanup(metricServer.Stop)

	sch := scheduler.NewScheduler(config.New(), metricServer, log.NewTestLogger())
	sch.RunScheduler()

	t.Cleanup(sch.Shutdown)

	sch.SubmitTask(otelTask{}, scheduler.HighPriority)

	deadline := time.Now().Add(5 * time.Second)
	for taskDurationCount(t, reader) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	if got := taskDurationCount(t, reader); got != 1 {
		t.Errorf("got %d task duration observations, want 1", got)
	}
}
