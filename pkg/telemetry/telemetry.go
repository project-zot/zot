// Package telemetry sets up OTLP export of traces and metrics.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
)

// ShutdownTimeout bounds the flush of telemetry when zot stops.
const ShutdownTimeout = 5 * time.Second

const (
	defaultServiceName = "zot"
	errorLogInterval   = time.Minute
)

// VersionInfo describes the running binary. zot reports it in the OTel resource.
type VersionInfo struct {
	ReleaseTag string
	Commit     string
	BinaryType string
}

// instanceID is the service.instance.id of this process: a random UUID, as the OTel semantic conventions advise.
var instanceID = sync.OnceValue(uuid.NewString) //nolint:gochecknoglobals

// Provider owns the OTel SDK providers. The zero value and nil are valid no-op providers.
type Provider struct {
	tracerProvider *sdktrace.TracerProvider
	meterProvider  *sdkmetric.MeterProvider

	shutdownOnce sync.Once
	shutdownErr  error
}

// Setup builds the OTel providers from the configuration. It returns a no-op Provider if OTel is disabled.
// Exporters connect lazily, so an unreachable collector does not block Setup.
func Setup(
	ctx context.Context, cfg *extconf.ExtensionConfig, version VersionInfo, logger log.Logger,
) (*Provider, error) {
	if !cfg.IsOTelEnabled() {
		return &Provider{}, nil
	}

	otelCfg := cfg.GetOTelConfig()

	res, err := newResource(ctx, otelCfg, version, logger)
	if err != nil {
		return nil, fmt.Errorf("creating otel resource: %w", err)
	}

	provider := &Provider{}

	// Shut down whatever was built if a later step fails, so no provider is left running.
	fail := func(err error) (*Provider, error) {
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ShutdownTimeout)
		defer cancel()

		_ = provider.Shutdown(shutdownCtx)

		return nil, err
	}

	if cfg.IsOTelTracesEnabled() {
		provider.tracerProvider, err = newTracerProvider(ctx, otelCfg, res)
		if err != nil {
			return fail(err)
		}
	}

	if cfg.IsOTelMetricsEnabled() {
		provider.meterProvider, err = newMeterProvider(ctx, otelCfg, res)
		if err != nil {
			return fail(err)
		}
	}

	// zot sets no global tracer provider or propagator, so libraries that use the OTel globals stay off.
	// The SDK reports export errors only through the global error handler, so zot sets that one.
	otel.SetErrorHandler(newErrorHandler(logger, errorLogInterval, time.Now))

	return provider, nil
}

func newResource(ctx context.Context, cfg *extconf.OTelConfig, version VersionInfo, logger log.Logger,
) (*resource.Resource, error) {
	defaults := []attribute.KeyValue{
		attribute.String("service.name", defaultServiceName),
		attribute.String("service.version", version.ReleaseTag),
		attribute.String("service.instance.id", instanceID()),
	}

	if version.Commit != "" {
		defaults = append(defaults, attribute.String("zot.build.commit", version.Commit))
	}

	if version.BinaryType != "" {
		defaults = append(defaults, attribute.String("zot.build.type", version.BinaryType))
	}

	opts := []resource.Option{
		resource.WithAttributes(defaults...),
		resource.WithHost(),
		resource.WithProcessRuntimeName(),
		resource.WithProcessRuntimeVersion(),
		resource.WithProcessRuntimeDescription(),
		// Environment values override the defaults above.
		resource.WithFromEnv(),
	}

	// A value in config.json wins over the environment.
	if cfg.ServiceName != "" {
		opts = append(opts, resource.WithAttributes(attribute.String("service.name", cfg.ServiceName)))
	}

	res, err := resource.New(ctx, opts...)
	if err != nil && errors.Is(err, resource.ErrPartialResource) && res != nil {
		// For example a malformed OTEL_RESOURCE_ATTRIBUTES. The valid attributes are still usable.
		logger.Warn().Err(err).Msg("otel resource is incomplete, continuing with the valid attributes")

		return res, nil
	}

	return res, err
}

func newTracerProvider(ctx context.Context, cfg *extconf.OTelConfig, res *resource.Resource,
) (*sdktrace.TracerProvider, error) {
	protocol, err := resolveProtocol(cfg, envTracesProtocol)
	if err != nil {
		return nil, err
	}

	var client otlptrace.Client

	if protocol == protocolHTTP {
		opts, err := newTraceHTTPOptions(cfg)
		if err != nil {
			return nil, err
		}

		client = otlptracehttp.NewClient(opts...)
	} else {
		opts, err := newTraceGRPCOptions(cfg)
		if err != nil {
			return nil, err
		}

		client = otlptracegrpc.NewClient(opts...)
	}

	exporter, err := otlptrace.New(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("creating otlp trace exporter: %w", err)
	}

	tpOpts := []sdktrace.TracerProviderOption{
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
	}

	if cfg.Traces != nil && cfg.Traces.SampleRatio != nil {
		tpOpts = append(tpOpts, sdktrace.WithSampler(
			sdktrace.ParentBased(sdktrace.TraceIDRatioBased(*cfg.Traces.SampleRatio))))
	}

	return sdktrace.NewTracerProvider(tpOpts...), nil
}

// newErrorHandler logs OTel errors through the zot logger, at most once per interval.
func newErrorHandler(logger log.Logger, interval time.Duration, now func() time.Time) otel.ErrorHandler {
	var (
		lock sync.Mutex
		last time.Time
	)

	return otel.ErrorHandlerFunc(func(err error) {
		lock.Lock()
		defer lock.Unlock()

		if !last.IsZero() && now().Sub(last) < interval {
			return
		}

		last = now()

		logger.Error().Err(err).Msg("failed to process otel telemetry")
	})
}

// HTTPInstrumentationEnabled reports whether OTel traces or metrics are on, with a real provider.
// If it is false, the HTTP server installs no OTel middleware.
func (p *Provider) HTTPInstrumentationEnabled() bool {
	return p != nil && (p.tracerProvider != nil || p.meterProvider != nil)
}

// TracerProvider returns the tracer provider, or a no-op provider if traces are off.
func (p *Provider) TracerProvider() trace.TracerProvider {
	if p == nil || p.tracerProvider == nil {
		return noop.NewTracerProvider()
	}

	return p.tracerProvider
}

// MeterProvider returns the meter provider, or a no-op provider if metrics are off.
func (p *Provider) MeterProvider() metric.MeterProvider {
	if p == nil || p.meterProvider == nil {
		return metricnoop.NewMeterProvider()
	}

	return p.meterProvider
}

// Shutdown flushes and stops the providers. The caller sets the timeout through ctx.
// The providers shut down at the same time, so each one gets the full timeout.
// A collector that does not answer the trace flush cannot use up the time of the final metric flush.
// Only the first call does the work. A later call returns the result of the first call.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}

	p.shutdownOnce.Do(func() {
		var (
			wg                  sync.WaitGroup
			tracerErr, meterErr error
		)

		if p.tracerProvider != nil {
			wg.Go(func() { tracerErr = p.tracerProvider.Shutdown(ctx) })
		}

		if p.meterProvider != nil {
			wg.Go(func() { meterErr = p.meterProvider.Shutdown(ctx) })
		}

		wg.Wait()

		p.shutdownErr = errors.Join(tracerErr, meterErr)
	})

	return p.shutdownErr
}
