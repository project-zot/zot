package monitoring

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"

	"zotregistry.dev/zot/v2/pkg/log"
)

// otelScope is the instrumentation scope of the zot metrics in OTLP.
const otelScope = "zotregistry.dev/zot/v2/pkg/extensions/monitoring"

// otelInstruments records the zot metrics with the OTel metrics API, next to the Prometheus metrics.
// The names, units and attribute keys follow the OTel semantic conventions. A nil *otelInstruments records nothing.
// zot_http_requests_total, zot_http_method_latency_seconds and zot_info have no instrument here:
// the http.server.* metrics of otelhttp and the OTel resource attributes replace them.
type otelInstruments struct {
	repoRequestDuration    metric.Float64Histogram // zot_http_repo_latency_seconds
	repoStorageSize        metric.Int64Gauge       // zot_repo_storage_bytes
	repoUploads            metric.Int64Counter     // zot_repo_uploads_total
	repoDownloads          metric.Int64Counter     // zot_repo_downloads_total
	storageLockDuration    metric.Float64Histogram // zot_storage_lock_latency_seconds
	storageOperationTime   metric.Float64Histogram // zot_storage_operation_time_seconds
	generatorRegistrations metric.Int64Counter     // zot_scheduler_generators_total
	generatorCount         metric.Int64Gauge       // zot_scheduler_generators_status
	workerLimit            metric.Int64Gauge       // zot_scheduler_workers_total
	workerCount            metric.Int64Gauge       // zot_scheduler_workers
	queueSize              metric.Int64Gauge       // zot_scheduler_tasksqueue_length
	taskDuration           metric.Float64Histogram // zot_scheduler_workers_tasks_duration_seconds
	gcRuns                 metric.Int64Counter     // zot_gc_runs_total
	gcDuration             metric.Float64Histogram // zot_gc_duration_seconds
	gcDeleted              metric.Int64Counter     // zot_gc_deleted_total
}

// otelBounds returns the bucket limits for an OTel histogram. OTel adds the +Inf bucket itself,
// so the math.MaxFloat64 limit of the minimal build is left out.
func otelBounds(buckets []float64) metric.HistogramOption {
	return metric.WithExplicitBucketBoundaries(
		slices.DeleteFunc(slices.Clone(buckets), func(b float64) bool { return b == math.MaxFloat64 })...)
}

// newOTelInstruments creates the instruments from the meter provider. It returns nil if meterProvider is nil
// or a no-op provider, so the helpers do no OTel work at all when OTel metrics are off.
// If an instrument cannot be created, the error is logged and the OTel API gives a no-op instrument.
func newOTelInstruments(meterProvider metric.MeterProvider, logger log.Logger) *otelInstruments {
	if meterProvider == nil {
		return nil
	}

	if _, ok := meterProvider.(metricnoop.MeterProvider); ok {
		return nil
	}

	meter := meterProvider.Meter(otelScope)
	defaultBounds := otelBounds(GetDefaultBuckets())
	storageBounds := otelBounds(GetStorageLatencyBuckets())

	var (
		errs []error
		err  error
	)

	// keep collects the error of each instrument. errors.Join skips nil errors.
	keep := func(err error) { errs = append(errs, err) }

	instruments := &otelInstruments{}

	instruments.repoRequestDuration, err = meter.Float64Histogram("zot.repository.request.duration",
		metric.WithUnit("s"), metric.WithDescription("Latency of serving HTTP requests"), defaultBounds)
	keep(err)
	instruments.repoStorageSize, err = meter.Int64Gauge("zot.repository.storage.size",
		metric.WithUnit("By"), metric.WithDescription("Storage used per zot repo"))
	keep(err)
	instruments.repoUploads, err = meter.Int64Counter("zot.repository.uploads",
		metric.WithUnit("{upload}"), metric.WithDescription("Total number times an image was uploaded"))
	keep(err)
	instruments.repoDownloads, err = meter.Int64Counter("zot.repository.downloads",
		metric.WithUnit("{download}"), metric.WithDescription("Total number times an image was downloaded"))
	keep(err)
	instruments.storageLockDuration, err = meter.Float64Histogram("zot.storage.lock.duration",
		metric.WithUnit("s"), metric.WithDescription("Latency of storage locks"), storageBounds)
	keep(err)
	instruments.storageOperationTime, err = meter.Float64Histogram("zot.storage.operation.duration",
		metric.WithUnit("s"),
		metric.WithDescription("Time spent in storage operations, split by operation and part"), storageBounds)
	keep(err)
	instruments.generatorRegistrations, err = meter.Int64Counter("zot.scheduler.generator.registrations",
		metric.WithUnit("{generator}"), metric.WithDescription("Total number of generators registered in scheduler"))
	keep(err)
	instruments.generatorCount, err = meter.Int64Gauge("zot.scheduler.generator.count",
		metric.WithUnit("{generator}"), metric.WithDescription("Scheduler generators by priority & state"))
	keep(err)
	instruments.workerLimit, err = meter.Int64Gauge("zot.scheduler.worker.limit",
		metric.WithUnit("{worker}"),
		metric.WithDescription("Total number of available workers to perform scheduler tasks"))
	keep(err)
	instruments.workerCount, err = meter.Int64Gauge("zot.scheduler.worker.count",
		metric.WithUnit("{worker}"), metric.WithDescription("Scheduler workers state"))
	keep(err)
	instruments.queueSize, err = meter.Int64Gauge("zot.scheduler.queue.size",
		metric.WithUnit("{task}"),
		metric.WithDescription("Number of tasks waiting in the queue to be processed by scheduler workers"))
	keep(err)
	instruments.taskDuration, err = meter.Float64Histogram("zot.scheduler.task.duration",
		metric.WithUnit("s"), metric.WithDescription("How long it takes for a worker to execute a task"), defaultBounds)
	keep(err)
	instruments.gcRuns, err = meter.Int64Counter("zot.gc.runs",
		metric.WithUnit("{run}"), metric.WithDescription("Total number of garbage collection runs"))
	keep(err)
	instruments.gcDuration, err = meter.Float64Histogram("zot.gc.duration",
		metric.WithUnit("s"), metric.WithDescription("Duration of garbage collection runs"), defaultBounds)
	keep(err)
	instruments.gcDeleted, err = meter.Int64Counter("zot.gc.deleted",
		metric.WithUnit("{item}"), metric.WithDescription("Total number of items deleted by garbage collection"))
	keep(err)

	if err := errors.Join(errs...); err != nil {
		logger.Error().Err(err).Msg("failed to create some otel metric instruments")
	}

	return instruments
}

// otelRecorder is a MetricServer that records into OTel.
type otelRecorder interface {
	otelInstruments() *otelInstruments
}

// Option changes how NewMetricsServer builds a MetricServer.
type Option func(*serverOptions)

type serverOptions struct {
	meterProvider metric.MeterProvider
}

// WithMeterProvider makes the MetricServer record the zot metrics into OTel with meterProvider.
// Without this option, or with a nil or no-op provider, the MetricServer records nothing into OTel.
func WithMeterProvider(meterProvider metric.MeterProvider) Option {
	return func(o *serverOptions) {
		o.meterProvider = meterProvider
	}
}

// meterProviderOf returns the meter provider that opts set, or nil.
func meterProviderOf(opts []Option) metric.MeterProvider {
	var options serverOptions

	for _, opt := range opts {
		opt(&options)
	}

	return options.meterProvider
}

// otelHolder keeps the OTel instruments of a metricServer. Both builds embed it in their metricServer.
type otelHolder struct {
	otel *otelInstruments
}

func (h otelHolder) otelInstruments() *otelInstruments {
	return h.otel
}

// otelOf returns the OTel instruments of a MetricServer, or nil if it records nothing into OTel.
func otelOf(ms MetricServer) *otelInstruments {
	if recorder, ok := ms.(otelRecorder); ok {
		return recorder.otelInstruments()
	}

	return nil
}

// The record methods below take the same values as the Prometheus helpers. The instruments are synchronous
// and aggregate in memory, so a call does not block. The helpers have no request context, so the methods
// use context.Background.

func (o *otelInstruments) observeRepoLatency(repo string, seconds float64) {
	if o != nil {
		o.repoRequestDuration.Record(context.Background(), seconds,
			metric.WithAttributes(attribute.String("zot.repository.name", repo)))
	}
}

func (o *otelInstruments) setRepoStorage(repo string, bytes int64) {
	if o != nil {
		o.repoStorageSize.Record(context.Background(), bytes,
			metric.WithAttributes(attribute.String("zot.repository.name", repo)))
	}
}

func (o *otelInstruments) incUploads(repo string) {
	if o != nil {
		o.repoUploads.Add(context.Background(), 1, metric.WithAttributes(attribute.String("zot.repository.name", repo)))
	}
}

func (o *otelInstruments) incDownloads(repo string) {
	if o != nil {
		o.repoDownloads.Add(context.Background(), 1,
			metric.WithAttributes(attribute.String("zot.repository.name", repo)))
	}
}

func (o *otelInstruments) observeStorageLock(seconds float64, storageName, lockType string) {
	if o != nil {
		o.storageLockDuration.Record(context.Background(), seconds, metric.WithAttributes(
			attribute.String("zot.storage.name", storageName), attribute.String("zot.storage.lock.type", lockType)))
	}
}

func (o *otelInstruments) observeStorageOperation(seconds float64, operation, part string) {
	if o != nil {
		o.storageOperationTime.Record(context.Background(), seconds, metric.WithAttributes(
			attribute.String("zot.storage.operation.name", operation),
			attribute.String("zot.storage.operation.part", part)))
	}
}

func (o *otelInstruments) incGeneratorRegistrations() {
	if o != nil {
		o.generatorRegistrations.Add(context.Background(), 1)
	}
}

// setGeneratorCounts records the number of generators for each priority and state.
func (o *otelInstruments) setGeneratorCounts(gen map[string]map[string]uint64) {
	if o == nil {
		return
	}

	for priority, states := range gen {
		for state, value := range states {
			o.generatorCount.Record(context.Background(), int64(value), //nolint:gosec // a count of generators
				metric.WithAttributes(attribute.String("zot.scheduler.priority", priority),
					attribute.String("zot.scheduler.generator.state", state)))
		}
	}
}

func (o *otelInstruments) setWorkerLimit(value int64) {
	if o != nil {
		o.workerLimit.Record(context.Background(), value)
	}
}

// setWorkerCounts records the number of workers for each state.
func (o *otelInstruments) setWorkerCounts(workers map[string]int) {
	if o == nil {
		return
	}

	for state, value := range workers {
		o.workerCount.Record(context.Background(), int64(value),
			metric.WithAttributes(attribute.String("zot.scheduler.worker.state", state)))
	}
}

// setQueueSizes records the number of queued tasks for each priority.
func (o *otelInstruments) setQueueSizes(queue map[string]int) {
	if o == nil {
		return
	}

	for priority, value := range queue {
		o.queueSize.Record(context.Background(), int64(value),
			metric.WithAttributes(attribute.String("zot.scheduler.priority", priority)))
	}
}

func (o *otelInstruments) observeTaskDuration(taskName string, seconds float64) {
	if o != nil {
		o.taskDuration.Record(context.Background(), seconds,
			metric.WithAttributes(attribute.String("zot.scheduler.task.name", taskName)))
	}
}

func (o *otelInstruments) incGCRuns(hasError string) {
	if o != nil {
		o.gcRuns.Add(context.Background(), 1, metric.WithAttributes(attribute.String("zot.gc.error", hasError)))
	}
}

func (o *otelInstruments) observeGCDuration(seconds float64) {
	if o != nil {
		o.gcDuration.Record(context.Background(), seconds)
	}
}

// addGCDeleted adds count to the deleted items of artifactType. It records nothing if count is not positive.
func (o *otelInstruments) addGCDeleted(artifactType string, count int) {
	if o != nil && count > 0 {
		o.gcDeleted.Add(context.Background(), int64(count),
			metric.WithAttributes(attribute.String("zot.gc.item.type", artifactType)))
	}
}

// ObserveRepoRequestDuration records the latency of a request for a repository in zot.repository.request.duration.
// It records only requests with a status below 400. A client can then not create a series for a repository
// that does not exist or that it cannot access. It does nothing if OTel metrics are off.
// An empty repo means that the request has no repository name, and is recorded as "N/A".
// The Prometheus metric zot_http_repo_latency_seconds comes from ObserveHTTPRepoLatency and does not change.
func ObserveRepoRequestDuration(ms MetricServer, repo string, statusCode int, latency time.Duration) {
	instruments := otelOf(ms)
	if instruments == nil || statusCode >= http.StatusBadRequest {
		return
	}

	if repo == "" {
		repo = "N/A"
	}

	instruments.observeRepoLatency(repo, latency.Seconds())
}
