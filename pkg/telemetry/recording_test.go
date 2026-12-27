package telemetry_test

import (
	"testing"

	. "github.com/smartystreets/goconvey/convey"

	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/telemetry"
)

func TestMetricsRecordingEnabled(t *testing.T) {
	Convey("MetricsRecordingEnabled", t, func() {
		prometheusOn := &extconf.ExtensionConfig{Metrics: &extconf.MetricsConfig{}}
		prometheusOn.Metrics.Enable = boolPtr(true)

		otelMetricsOnly := &extconf.ExtensionConfig{OTel: otelCfg(true)}

		otelMetricsOff := &extconf.ExtensionConfig{OTel: otelCfg(true)}
		otelMetricsOff.OTel.Metrics = &extconf.OTelMetricsConfig{Enable: boolPtr(false)}

		So(telemetry.MetricsRecordingEnabled(nil), ShouldBeFalse)
		So(telemetry.MetricsRecordingEnabled(&extconf.ExtensionConfig{}), ShouldBeFalse)
		So(telemetry.MetricsRecordingEnabled(&extconf.ExtensionConfig{OTel: otelCfg(false)}), ShouldBeFalse)
		So(telemetry.MetricsRecordingEnabled(otelMetricsOff), ShouldBeFalse)
		So(telemetry.MetricsRecordingEnabled(prometheusOn), ShouldBeTrue)

		// Both builds export the zot metrics over OTLP, so OTel metrics alone turn recording on.
		So(telemetry.MetricsRecordingEnabled(otelMetricsOnly), ShouldBeTrue)
	})
}
