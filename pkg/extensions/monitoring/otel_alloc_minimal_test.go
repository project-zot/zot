//go:build !metrics

package monitoring_test

// allocLimits are the allocation counts of each helper before OTel, in the minimal build,
// with the minimal metrics server off. The helpers build the metric value before SendMetric drops it.
var allocLimits = map[string]float64{ //nolint:gochecknoglobals
	"ObserveStorageLockLatency": 3,
	"ObserveHTTPRepoLatency":    5,
	// ObserveRepoRequestDuration is new. Without OTel it does nothing.
	"ObserveRepoRequestDuration": 0,
}
