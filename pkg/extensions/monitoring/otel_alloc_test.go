package monitoring_test

import (
	"runtime/debug"
	"testing"
	"time"

	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
)

// TestNoOTelCostWhenOff makes sure that the OTel code adds no allocation when OTel and Prometheus are off.
// The limits in allocLimits are the allocation counts before OTel.
func TestNoOTelCostWhenOff(t *testing.T) {
	if raceEnabled() {
		t.Skip("the race detector adds allocations")
	}

	metricServer := monitoring.NewMetricsServer(false, log.NewTestLogger())
	defer metricServer.Stop()

	helpers := map[string]func(){
		"ObserveStorageLockLatency": func() {
			monitoring.ObserveStorageLockLatency(metricServer, time.Millisecond, "store", "RW")
		},
		"ObserveHTTPRepoLatency": func() {
			monitoring.ObserveHTTPRepoLatency(metricServer, "/v2/repo/manifests/latest", time.Millisecond)
		},
		"ObserveRepoRequestDuration": func() {
			monitoring.ObserveRepoRequestDuration(metricServer, "/v2/repo/manifests/latest", 200, time.Millisecond)
		},
	}

	for name, helper := range helpers {
		allocs := testing.AllocsPerRun(1000, helper)
		t.Logf("%s: %v allocations, the limit is %v", name, allocs, allocLimits[name])

		if allocs > allocLimits[name] {
			t.Errorf("%s: got %v allocations, want at most %v", name, allocs, allocLimits[name])
		}
	}
}

// raceEnabled reports whether the test binary runs with the race detector. The race detector adds allocations.
func raceEnabled() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}

	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			return setting.Value == "true"
		}
	}

	return false
}
