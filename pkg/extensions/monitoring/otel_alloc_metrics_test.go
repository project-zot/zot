//go:build metrics

package monitoring_test

// allocLimits are the allocation counts of each helper before OTel, in the metrics build,
// with Prometheus recording off. The Prometheus helpers allocate the closure for SendMetric.
var allocLimits = map[string]float64{ //nolint:gochecknoglobals
	"ObserveStorageLockLatency": 1,
	"ObserveHTTPRepoLatency":    1,
	// ObserveRepoRequestDuration is new. Without OTel it does nothing.
	"ObserveRepoRequestDuration": 0,
}
