package telemetry_test

import (
	"context"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/telemetry"
	"zotregistry.dev/zot/v2/pkg/test/otlp"
)

func TestRuntimeMetrics(t *testing.T) {
	Convey("Go runtime metrics reach the receiver in every build", t, func() {
		clearEnv(t)

		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(), metricsCfg(recv.URL()),
			telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(shutdown(prov), ShouldBeNil)

		names := recv.MetricNames()
		So(names, ShouldContain, "go.goroutine.count")
		So(names, ShouldContain, "go.memory.used")

		// zot sends no Prometheus metric over OTLP.
		for _, name := range names {
			So(name, ShouldNotStartWith, "go_")
			So(name, ShouldNotStartWith, "process_")
			So(name, ShouldNotStartWith, "zot_")
		}
	})
}

// metricGoroutines returns the stacks of the goroutines that run OTel metrics code, by goroutine header.
// Trace exporters of earlier tests can still retry in the background, so the test looks at metrics code only.
func metricGoroutines() map[string]string {
	buf := make([]byte, 1<<20)
	buf = buf[:goruntime.Stack(buf, true)]

	stacks := map[string]string{}

	for stack := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(stack, "go.opentelemetry.io/otel/sdk/metric") ||
			strings.Contains(stack, "go.opentelemetry.io/otel/exporters/otlp/otlpmetric") ||
			strings.Contains(stack, "go.opentelemetry.io/contrib/instrumentation/runtime") {
			// The first line is "goroutine N [state]:". The ID identifies the goroutine.
			id, _, _ := strings.Cut(stack, " [")
			stacks[id] = stack
		}
	}

	return stacks
}

// newMetricGoroutines waits until no metrics goroutine runs that is not in before, and returns the ones left.
func newMetricGoroutines(before map[string]string) []string {
	deadline := time.Now().Add(5 * time.Second)

	for {
		var started []string

		for id, stack := range metricGoroutines() {
			if _, ok := before[id]; !ok {
				started = append(started, stack)
			}
		}

		if len(started) == 0 || time.Now().After(deadline) {
			return started
		}

		time.Sleep(20 * time.Millisecond)
	}
}

func TestMetricsStopAtShutdown(t *testing.T) {
	Convey("Shutdown stops the periodic reader and the runtime metrics", t, func() {
		clearEnv(t)

		before := metricGoroutines()

		recv := otlp.NewReceiver(t)
		prov, err := telemetry.Setup(context.Background(), metricsCfg(recv.URL()),
			telemetry.VersionInfo{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		// The periodic reader runs in its own goroutine until Shutdown.
		So(len(metricGoroutines()), ShouldBeGreaterThan, len(before))
		So(shutdown(prov), ShouldBeNil)

		So(newMetricGoroutines(before), ShouldBeEmpty)
	})
}

func TestResourceAttributes(t *testing.T) {
	Convey("the resource has a random instance ID, the Go runtime and the build", t, func() {
		clearEnv(t)

		version := telemetry.VersionInfo{ReleaseTag: "v1.2.3", Commit: "abc123", BinaryType: "-metrics"}

		run := func() map[string]string {
			recv := otlp.NewReceiver(t)
			prov, err := telemetry.Setup(context.Background(), metricsCfg(recv.URL()), version, log.NewTestLogger())
			So(err, ShouldBeNil)
			So(shutdown(prov), ShouldBeNil)

			resources := recv.MetricResources()
			So(resources, ShouldNotBeEmpty)

			attrs := map[string]string{}
			for _, kv := range resources[0].GetAttributes() {
				attrs[kv.GetKey()] = kv.GetValue().GetStringValue()
			}

			return attrs
		}

		attrs := run()

		id, err := uuid.Parse(attrs["service.instance.id"])
		So(err, ShouldBeNil)
		So(id.Version(), ShouldEqual, uuid.Version(4))

		So(attrs["service.version"], ShouldEqual, "v1.2.3")
		So(attrs["zot.build.commit"], ShouldEqual, "abc123")
		So(attrs["zot.build.type"], ShouldEqual, "-metrics")
		So(attrs["process.runtime.name"], ShouldEqual, "go")
		So(attrs["process.runtime.version"], ShouldEqual, goruntime.Version())
		So(attrs["process.runtime.description"], ShouldNotBeEmpty)

		Convey("the instance ID stays the same for the whole process", func() {
			So(run()["service.instance.id"], ShouldEqual, attrs["service.instance.id"])
		})

		Convey("OTEL_RESOURCE_ATTRIBUTES overrides the instance ID", func() {
			t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "service.instance.id=zot-a")
			So(run()["service.instance.id"], ShouldEqual, "zot-a")
		})
	})
}
