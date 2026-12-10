package telemetry

import (
	"context"
	"fmt"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
)

// MetricsRecordingEnabled reports whether zot must record its own metrics: for the Prometheus /metrics endpoint,
// or for OTLP export. Both builds export the zot metrics over OTLP.
func MetricsRecordingEnabled(cfg *extconf.ExtensionConfig) bool {
	return cfg.IsMetricsEnabled() || cfg.IsOTelMetricsEnabled()
}

// httpMetricAttributes are the only attribute keys that the HTTP server metrics of otelhttp keep.
// otelhttp also sets server.address and server.port from the Host header of the request. A client can send
// any Host header, so these attributes would let a client create new time series without limit.
// The HTTP semantic conventions mark them as opt-in for the http.server.* metrics.
var httpMetricAttributes = []attribute.Key{ //nolint:gochecknoglobals
	"http.request.method",
	"http.response.status_code",
	"http.route",
	"url.scheme",
	"network.protocol.name",
	"network.protocol.version",
	"error.type",
}

// httpMetricsView keeps only httpMetricAttributes on the http.server.* metrics of otelhttp.
func httpMetricsView() sdkmetric.View {
	return sdkmetric.NewView(
		sdkmetric.Instrument{Name: "http.server.*", Scope: instrumentation.Scope{Name: otelhttp.ScopeName}},
		sdkmetric.Stream{AttributeFilter: attribute.NewAllowKeysFilter(httpMetricAttributes...)},
	)
}

// newMeterProvider builds a meter provider that pushes metrics over OTLP: the HTTP metrics of otelhttp,
// the Go runtime metrics, and the zot metrics that pkg/extensions/monitoring records.
// It is not installed as the global meter provider, so libraries add no metrics of their own.
func newMeterProvider(ctx context.Context, cfg *extconf.OTelConfig, res *resource.Resource,
) (*sdkmetric.MeterProvider, error) {
	protocol, err := resolveProtocol(cfg, envMetricsProtocol)
	if err != nil {
		return nil, err
	}

	var exporter sdkmetric.Exporter

	if protocol == protocolHTTP {
		opts, optErr := newMetricHTTPOptions(cfg)
		if optErr != nil {
			return nil, optErr
		}

		exporter, err = otlpmetrichttp.New(ctx, opts...)
	} else {
		opts, optErr := newMetricGRPCOptions(cfg)
		if optErr != nil {
			return nil, optErr
		}

		exporter, err = otlpmetricgrpc.New(ctx, opts...)
	}

	if err != nil {
		return nil, fmt.Errorf("creating otlp metric exporter: %w", err)
	}

	var readerOpts []sdkmetric.PeriodicReaderOption

	// With no interval, the SDK reads OTEL_METRIC_EXPORT_INTERVAL.
	if cfg.Metrics != nil && cfg.Metrics.Interval > 0 {
		readerOpts = append(readerOpts, sdkmetric.WithInterval(cfg.Metrics.Interval))
	}

	meterProvider := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exporter, readerOpts...)),
		sdkmetric.WithView(httpMetricsView()),
	)

	// The runtime metrics are callbacks of the meter provider. They stop when the meter provider shuts down.
	if err := runtime.Start(runtime.WithMeterProvider(meterProvider)); err != nil {
		_ = meterProvider.Shutdown(ctx)

		return nil, fmt.Errorf("starting go runtime metrics: %w", err)
	}

	return meterProvider, nil
}
