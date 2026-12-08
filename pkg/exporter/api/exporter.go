//go:build !metrics

//nolint:varnamelen
package api

import (
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
)

const (
	idleTimeout       = 120 * time.Second
	readHeaderTimeout = 5 * time.Second
	defaultTimeout    = 30 * time.Second
)

type Collector struct {
	Client       *monitoring.MetricsClient
	MetricsDesc  map[string]*prometheus.Desc // all known metrics descriptions
	invalidChars *regexp.Regexp
	log          log.Logger
	skipped      *sync.Map // metrics already reported as skipped
}

// Describe implements prometheus.Collector interface.
func (zc Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, metricDescription := range zc.MetricsDesc {
		ch <- metricDescription
	}
}

// Collect implements prometheus.Collector interface.
func (zc Collector) Collect(ch chan<- prometheus.Metric) {
	metrics, err := zc.Client.GetMetrics()
	if err != nil {
		fmt.Printf("error getting metrics: %v\n", err)
		ch <- prometheus.MustNewConstMetric(zc.MetricsDesc["zot_up"], prometheus.GaugeValue, 0)

		return
	}
	ch <- prometheus.MustNewConstMetric(zc.MetricsDesc["zot_up"], prometheus.GaugeValue, 1)

	for _, g := range metrics.Gauges {
		name := zc.invalidChars.ReplaceAllLiteralString(g.Name, "_")
		zc.send(ch, g.Name, name, prometheus.GaugeValue, g.Value, g.LabelValues...)
	}

	for _, c := range metrics.Counters {
		name := zc.invalidChars.ReplaceAllLiteralString(c.Name, "_")
		name += "_total"
		zc.send(ch, c.Name, name, prometheus.CounterValue, float64(c.Count), c.LabelValues...)
	}

	for _, summary := range metrics.Summaries {
		mname := zc.invalidChars.ReplaceAllLiteralString(summary.Name, "_")
		name := mname + "_count"
		zc.send(ch, summary.Name, name, prometheus.CounterValue, float64(summary.Count), summary.LabelValues...)

		name = mname + "_sum"
		zc.send(ch, summary.Name, name, prometheus.CounterValue, summary.Sum, summary.LabelValues...)
	}

	for _, h := range metrics.Histograms {
		mname := zc.invalidChars.ReplaceAllLiteralString(h.Name, "_")
		name := mname + "_count"
		zc.send(ch, h.Name, name, prometheus.CounterValue, float64(h.Count), h.LabelValues...)

		name = mname + "_sum"
		zc.send(ch, h.Name, name, prometheus.CounterValue, h.Sum, h.LabelValues...)

		if h.Buckets != nil {
			for _, fvalue := range monitoring.GetBuckets(h.Name) {
				var svalue string
				if fvalue == math.MaxFloat64 {
					svalue = "+Inf"
				} else {
					svalue = strconv.FormatFloat(fvalue, 'f', -1, 64)
				}

				name = mname + "_bucket"
				zc.send(ch, h.Name, name, prometheus.CounterValue, float64(h.Buckets[svalue]),
					append(h.LabelValues, svalue)...)
			}
		}
	}
}

// send emits a metric received from the zot server, skipping the ones zxp
// cannot describe so that they do not fail the whole scrape.
func (zc Collector) send(ch chan<- prometheus.Metric, metricName, name string, valueType prometheus.ValueType,
	value float64, labelValues ...string,
) {
	desc, ok := zc.MetricsDesc[name]
	if !ok {
		if zc.firstSkip(metricName) {
			zc.log.Warn().Str("metric", metricName).
				Msg("skipping metric unknown to zxp, the zot server may be a newer version")
		}

		return
	}

	metric, err := prometheus.NewConstMetric(desc, valueType, value, labelValues...)
	if err != nil {
		if zc.firstSkip(metricName) {
			zc.log.Warn().Err(err).Str("metric", metricName).
				Msg("skipping metric, zxp and the zot server may be different versions")
		}

		return
	}

	ch <- metric
}

// firstSkip reports whether a metric is skipped for the first time.
func (zc Collector) firstSkip(metricName string) bool {
	_, seen := zc.skipped.LoadOrStore(metricName, struct{}{})

	return !seen
}

func panicOnDuplicateMetricName(m map[string]*prometheus.Desc, name string, log log.Logger) {
	if _, present := m[name]; present {
		log.Fatal().Str("metric", name).Msg("duplicate key found")
	}
}

func GetCollector(c *Controller) *Collector {
	// compute all metrics description map
	MetricsDesc := map[string]*prometheus.Desc{
		"zot_up": prometheus.NewDesc(
			"zot_up",
			"Connection to zot server was successfully established.",
			nil, nil,
		),
	}
	invalidChars := regexp.MustCompile("[^a-zA-Z0-9:_]")

	for metricName, metricLabelNames := range monitoring.GetCounters() {
		name := invalidChars.ReplaceAllLiteralString(metricName, "_")
		name += "_total"
		panicOnDuplicateMetricName(MetricsDesc, name, c.Log)
		MetricsDesc[name] = prometheus.NewDesc(name, "Metric "+name, metricLabelNames, nil)
	}

	for metricName, metricLabelNames := range monitoring.GetGauges() {
		name := invalidChars.ReplaceAllLiteralString(metricName, "_")
		panicOnDuplicateMetricName(MetricsDesc, name, c.Log)
		MetricsDesc[name] = prometheus.NewDesc(name, "Metric "+name, metricLabelNames, nil)
	}

	for metricName, metricLabelNames := range monitoring.GetSummaries() {
		mname := invalidChars.ReplaceAllLiteralString(metricName, "_")

		name := mname + "_count"
		panicOnDuplicateMetricName(MetricsDesc, name, c.Log)
		MetricsDesc[name] = prometheus.NewDesc(name, "Metric "+name, metricLabelNames, nil)

		name = mname + "_sum"
		panicOnDuplicateMetricName(MetricsDesc, name, c.Log)
		MetricsDesc[name] = prometheus.NewDesc(name, "Metric "+name, metricLabelNames, nil)
	}

	for metricName, metricLabelNames := range monitoring.GetHistograms() {
		mname := invalidChars.ReplaceAllLiteralString(metricName, "_")

		name := mname + "_count"
		panicOnDuplicateMetricName(MetricsDesc, name, c.Log)
		MetricsDesc[name] = prometheus.NewDesc(name, "Metric "+name, metricLabelNames, nil)

		name = mname + "_sum"
		panicOnDuplicateMetricName(MetricsDesc, name, c.Log)
		MetricsDesc[name] = prometheus.NewDesc(name, "Metric "+name, metricLabelNames, nil)

		name = mname + "_bucket"
		panicOnDuplicateMetricName(MetricsDesc, name, c.Log)
		// Append a new label to hitogram bucket - le - 'lower or equal'
		MetricsDesc[name] = prometheus.NewDesc(name, "Metric "+name, append(metricLabelNames, "le"), nil)
	}

	// parameters to connect to the zot server
	serverAddr := fmt.Sprintf("%s://%s:%s", c.Config.Server.Protocol,
		c.Config.Server.Host, c.Config.Server.Port)
	cfg := &monitoring.MetricsConfig{Address: serverAddr, CACert: c.Config.Server.CACert}

	if c.Config.Server.CredentialsFile != "" {
		creds, err := readServerCredentials(c.Config.Server.CredentialsFile)
		if err != nil {
			c.Log.Panic().Err(err).Str("path", c.Config.Server.CredentialsFile).
				Msg("failed to load zot server credentials")
		}

		cfg.Username = creds.Username
		cfg.Password = creds.Password

		if !strings.EqualFold(c.Config.Server.Protocol, "https") {
			c.Log.Warn().Msg("zot server credentials are sent over plaintext HTTP")
		}
	}

	return &Collector{
		Client:       monitoring.NewMetricsClient(cfg, c.Log),
		MetricsDesc:  MetricsDesc,
		invalidChars: invalidChars,
		log:          c.Log,
		skipped:      &sync.Map{},
	}
}

func selectedTimeout(configured *time.Duration) time.Duration {
	if configured != nil && *configured > 0 {
		return *configured
	}

	return defaultTimeout
}

func runExporter(c *Controller) {
	exporterAddr := ":" + c.Config.Exporter.Port
	readTimeout := selectedTimeout(c.Config.Exporter.ReadTimeout)
	writeTimeout := selectedTimeout(c.Config.Exporter.WriteTimeout)

	server := &http.Server{
		Addr:              exporterAddr,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	err := prometheus.Register(GetCollector(c))
	if err != nil {
		c.Log.Debug().Err(err).Msg("ignoring error")
	}

	http.Handle(c.Config.Exporter.Metrics.Path, promhttp.Handler())
	c.Log.Info().Str("addr", exporterAddr).
		Str("path", c.Config.Exporter.Metrics.Path).
		Msg("exporter listening")

	serverAddr := fmt.Sprintf("%s://%s:%s", c.Config.Server.Protocol,
		c.Config.Server.Host, c.Config.Server.Port)
	c.Log.Info().Str("serverAddr", serverAddr).Msg("scraping metrics")
	c.Log.Fatal().Err(server.ListenAndServe()).Msg("exporter stopped")
}
