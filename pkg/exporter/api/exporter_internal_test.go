//go:build !metrics

package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
)

func TestExporterTimeoutSelection(t *testing.T) {
	Convey("exporter uses the provided default timeout when configured value is nil or non-positive", t, func() {
		positive := 10 * time.Second
		zero := time.Duration(0)
		negative := -5 * time.Second

		So(selectedTimeout(nil), ShouldEqual, defaultTimeout)
		So(selectedTimeout(&zero), ShouldEqual, defaultTimeout)
		So(selectedTimeout(&negative), ShouldEqual, defaultTimeout)
		So(selectedTimeout(&positive), ShouldEqual, positive)
	})
}

func TestReadServerCredentials(t *testing.T) {
	Convey("read zot server credentials from a file", t, func() {
		credsPath := filepath.Join(t.TempDir(), "credentials.json")

		Convey("valid file", func() {
			err := os.WriteFile(credsPath, []byte(`{"username": "metrics", "password": "secret"}`), 0o600)
			So(err, ShouldBeNil)

			creds, err := readServerCredentials(credsPath)
			So(err, ShouldBeNil)
			So(creds.Username, ShouldEqual, "metrics")
			So(creds.Password, ShouldEqual, "secret")
		})

		Convey("missing file", func() {
			_, err := readServerCredentials(credsPath)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("invalid json", func() {
			err := os.WriteFile(credsPath, []byte("metrics:secret"), 0o600)
			So(err, ShouldBeNil)

			_, err = readServerCredentials(credsPath)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("missing password", func() {
			err := os.WriteFile(credsPath, []byte(`{"username": "metrics"}`), 0o600)
			So(err, ShouldBeNil)

			_, err = readServerCredentials(credsPath)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("missing username", func() {
			err := os.WriteFile(credsPath, []byte(`{"password": "secret"}`), 0o600)
			So(err, ShouldBeNil)

			_, err = readServerCredentials(credsPath)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})
	})
}

func TestGetCollectorPlaintextCredentialsWarning(t *testing.T) {
	Convey("collector warns when credentials are sent over plain http", t, func() {
		tempDir := t.TempDir()
		credsPath := filepath.Join(tempDir, "credentials.json")
		logPath := filepath.Join(tempDir, "zxp.log")

		err := os.WriteFile(credsPath, []byte(`{"username": "metrics", "password": "secret"}`), 0o600)
		So(err, ShouldBeNil)

		config := DefaultConfig()
		config.Exporter.Log.Output = logPath
		config.Server.CredentialsFile = credsPath

		const warning = "zot server credentials are sent over plaintext HTTP"

		Convey("http", func() {
			config.Server.Protocol = "http"
			So(GetCollector(NewController(config)), ShouldNotBeNil)

			logs, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)
			So(string(logs), ShouldContainSubstring, warning)
		})

		Convey("https", func() {
			config.Server.Protocol = "https"
			So(GetCollector(NewController(config)), ShouldNotBeNil)

			logs, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)
			So(string(logs), ShouldNotContainSubstring, warning)
		})
	})
}

func TestGetCollectorBadCredentialsFile(t *testing.T) {
	Convey("collector panics when the credentials file cannot be loaded", t, func() {
		config := DefaultConfig()
		config.Server.CredentialsFile = filepath.Join(t.TempDir(), "credentials.json")

		So(func() { GetCollector(NewController(config)) }, ShouldPanicWith,
			"failed to load zot server credentials")
	})
}

// newTestCollector returns a collector scraping the given metrics and its log file.
func newTestCollector(t *testing.T, metrics *monitoring.MetricsCopy) (*Collector, string) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(metrics)
	}))
	t.Cleanup(srv.Close)

	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(t.TempDir(), "zxp.log")

	config := DefaultConfig()
	config.Exporter.Log.Output = logPath
	config.Server.Host = host
	config.Server.Port = port

	return GetCollector(NewController(config)), logPath
}

func gatheredNames(t *testing.T, collector *Collector) ([]string, error) {
	t.Helper()

	registry := prometheus.NewPedanticRegistry()
	if err := registry.Register(collector); err != nil {
		t.Fatal(err)
	}

	families, err := registry.Gather()

	names := make([]string, 0, len(families))
	for _, family := range families {
		names = append(names, family.GetName())
	}

	return names, err
}

func TestCollectSkipsMetricsItCannotDescribe(t *testing.T) {
	Convey("zot server returns metrics the exporter cannot describe", t, func() {
		known := monitoring.GaugeValue{Name: "zot.scheduler.workers.total", Value: 4}

		Convey("only known metrics", func() {
			collector, logPath := newTestCollector(t, &monitoring.MetricsCopy{
				Gauges: []monitoring.GaugeValue{known},
			})

			names, err := gatheredNames(t, collector)
			So(err, ShouldBeNil)
			So(names, ShouldResemble, []string{"zot_scheduler_workers_total", "zot_up"})

			logs, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)
			So(string(logs), ShouldNotContainSubstring, "skipping metric")
		})

		Convey("unknown names of every metric type", func() {
			collector, logPath := newTestCollector(t, &monitoring.MetricsCopy{
				Gauges: []monitoring.GaugeValue{
					known,
					{Name: "zot.future.gauge", Value: 1},
				},
				Counters: []monitoring.CounterValue{
					{Name: "zot.future.counter", Count: 2},
				},
				Summaries: []monitoring.SummaryValue{
					{Name: "zot.future.summary", Count: 3, Sum: 1.5},
				},
				Histograms: []monitoring.HistogramValue{
					{
						Name: "zot.future.histogram", Count: 1, Sum: 0.5,
						Buckets:     map[string]int{"+Inf": 1},
						LabelNames:  []string{"operation"},
						LabelValues: []string{"read"},
					},
				},
			})

			names, err := gatheredNames(t, collector)
			So(err, ShouldBeNil)
			So(names, ShouldResemble, []string{"zot_scheduler_workers_total", "zot_up"})

			// a second scrape must not log the same metrics again
			_, err = gatheredNames(t, collector)
			So(err, ShouldBeNil)

			logs, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)

			for _, name := range []string{
				"zot.future.gauge", "zot.future.counter", "zot.future.summary", "zot.future.histogram",
			} {
				So(strings.Count(string(logs), `"metric":"`+name+`"`), ShouldEqual, 1)
			}

			So(strings.Count(string(logs), "skipping metric unknown to zxp"), ShouldEqual, 4)
			So(strings.Count(string(logs), `"level":"warn"`), ShouldEqual, 4)
		})

		Convey("known name with a different number of labels", func() {
			collector, logPath := newTestCollector(t, &monitoring.MetricsCopy{
				Gauges: []monitoring.GaugeValue{known},
				Counters: []monitoring.CounterValue{
					{
						Name: "zot.repo.downloads", Count: 7,
						LabelNames:  []string{"repo", "tag"},
						LabelValues: []string{"alpine", "latest"},
					},
				},
			})

			names, err := gatheredNames(t, collector)
			So(err, ShouldBeNil)
			So(names, ShouldResemble, []string{"zot_scheduler_workers_total", "zot_up"})

			_, err = gatheredNames(t, collector)
			So(err, ShouldBeNil)

			logs, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)
			So(strings.Count(string(logs), `"metric":"zot.repo.downloads"`), ShouldEqual, 1)
			So(string(logs), ShouldContainSubstring, "zxp and the zot server may be different versions")
		})
	})
}
