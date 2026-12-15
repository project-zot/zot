package api_test

import (
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	"gopkg.in/resty.v1"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	image "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/otlp"
)

func shouldEventuallyBeTrue(actual any, _ ...any) string {
	check, _ := actual.(func() bool)
	deadline := time.Now().Add(5 * time.Second)

	for time.Now().Before(deadline) {
		if check() {
			return ""
		}

		time.Sleep(50 * time.Millisecond)
	}

	return "condition not met within 5s"
}

// newOTelMetricsController builds a controller that exports metrics only, without the Prometheus extension.
func newOTelMetricsController(t *testing.T, endpoint string) *api.Controller {
	t.Helper()
	otlp.ClearEnv(t)

	enable := true
	conf := config.New()
	conf.HTTP.Port = "0"
	conf.Extensions = &extconf.ExtensionConfig{
		OTel: &extconf.OTelConfig{
			Enable:   &enable,
			Endpoint: endpoint,
			Protocol: "http",
			Traces:   &extconf.OTelTracesConfig{Enable: new(false)},
			Metrics:  &extconf.OTelMetricsConfig{Interval: 100 * time.Millisecond},
		},
	}

	ctlr := api.NewController(conf)
	ctlr.Config.Storage.RootDirectory = t.TempDir()

	return ctlr
}

// attrValue returns the value of an attribute as a string, or "" if the attribute is missing.
func attrValue(attrs []*commonpb.KeyValue, key string) string {
	for _, attr := range attrs {
		if attr.GetKey() != key {
			continue
		}

		if _, ok := attr.GetValue().GetValue().(*commonpb.AnyValue_IntValue); ok {
			return strconv.FormatInt(attr.GetValue().GetIntValue(), 10)
		}

		return attr.GetValue().GetStringValue()
	}

	return ""
}

// okGetRoutes returns the http.route of every http.server.request.duration data point
// for GET requests with the status 200.
func okGetRoutes(recv *otlp.Receiver) []string {
	routes := []string{}

	for _, point := range recv.Metric("http.server.request.duration").GetHistogram().GetDataPoints() {
		attrs := point.GetAttributes()
		if attrValue(attrs, "http.request.method") == http.MethodGet &&
			attrValue(attrs, "http.response.status_code") == "200" {
			routes = append(routes, attrValue(attrs, "http.route"))
		}
	}

	return routes
}

func TestOTelHTTPAndRuntimeMetrics(t *testing.T) {
	Convey("HTTP server metrics, Go runtime metrics and zot metrics arrive in every build", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelMetricsController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		// Traces are off, but the HTTP metrics need the otelhttp handler.
		So(ctlr.Telemetry.HTTPInstrumentationEnabled(), ShouldBeTrue)
		So(isOTelHandler(ctlr.Server.Handler), ShouldBeTrue)

		So(image.UploadImage(image.CreateRandomImage(), baseURL, "otel-repo", "1.0"), ShouldBeNil)

		// A request for a repository that does not exist must not create a series for it.
		resp, err := resty.R().Get(baseURL + "/v2/missing-otel-repo/manifests/1.0")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusNotFound)

		resp, err = resty.R().Get(baseURL + "/v2/")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)

		// The query string is not part of the path, so it must not create a repository series.
		resp, err = resty.R().Get(baseURL + "/v2/?q=query-repo/manifests/x")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)

		resp, err = resty.R().Get(baseURL + "/livez")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)

		So(func() bool {
			return len(okGetRoutes(recv)) > 0 && recv.Metric("go.goroutine.count") != nil &&
				recv.Metric("zot.repository.uploads") != nil
		}, shouldEventuallyBeTrue)

		stop()

		So(okGetRoutes(recv), ShouldContain, "/v2/")
		// The health paths record no HTTP metrics.
		So(okGetRoutes(recv), ShouldNotContain, "/livez")
		So(recv.Metric("http.server.request.duration").GetUnit(), ShouldEqual, "s")

		uploads := recv.Metric("zot.repository.uploads")
		So(uploads.GetUnit(), ShouldEqual, "{upload}")
		So(uploads.GetSum().GetDataPoints(), ShouldHaveLength, 1)
		So(attrValue(uploads.GetSum().GetDataPoints()[0].GetAttributes(), "zot.repository.name"), ShouldEqual, "otel-repo")
		So(uploads.GetSum().GetDataPoints()[0].GetAsInt(), ShouldEqual, 1)
		So(recv.MetricScope("zot.repository.uploads"), ShouldEqual, "zotregistry.dev/zot/v2/pkg/extensions/monitoring")

		repos := []string{}
		repoDurationSum := 0.0

		for _, point := range recv.Metric("zot.repository.request.duration").GetHistogram().GetDataPoints() {
			repo := attrValue(point.GetAttributes(), "zot.repository.name")
			repos = append(repos, repo)

			if repo == "otel-repo" {
				repoDurationSum += point.GetSum()
			}
		}

		So(repos, ShouldContain, "otel-repo")
		So(repos, ShouldNotContain, "missing-otel-repo")

		for _, repo := range repos {
			So(repo, ShouldNotContainSubstring, "?")
			So(repo, ShouldNotContainSubstring, "query-repo")
		}

		// The requests take less than a second. A duration truncated to whole seconds gives a sum of 0.
		So(repoDurationSum, ShouldBeGreaterThan, 0)

		for _, name := range recv.MetricNames() {
			So(name, ShouldNotStartWith, "zot_")
		}
	})
}

func TestOTelHTTPMetricsDropClientAttributes(t *testing.T) {
	Convey("HTTP metrics carry no attribute that the client controls, except the method and the route", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelMetricsController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/v2/", nil)
		So(err, ShouldBeNil)

		// A random Host header must not reach the metrics as server.address or server.port.
		req.Host = "random-" + uuid.NewString() + ".example:31337"
		req.Header.Set("User-Agent", "otel-cardinality-test/"+uuid.NewString())

		resp, err := http.DefaultClient.Do(req)
		So(err, ShouldBeNil)
		So(resp.Body.Close(), ShouldBeNil)
		So(resp.StatusCode, ShouldEqual, http.StatusOK)

		stop()

		points := recv.Metric("http.server.request.duration").GetHistogram().GetDataPoints()
		So(points, ShouldNotBeEmpty)

		found := false

		for _, point := range points {
			keys := []string{}
			for _, attr := range point.GetAttributes() {
				keys = append(keys, attr.GetKey())
			}

			for _, key := range []string{"server.address", "server.port", "user_agent.original", "client.address"} {
				So(keys, ShouldNotContain, key)
			}

			attrs := point.GetAttributes()
			if attrValue(attrs, "http.route") == "/v2/" && attrValue(attrs, "http.request.method") == http.MethodGet &&
				attrValue(attrs, "http.response.status_code") == "200" {
				found = true
			}
		}

		So(found, ShouldBeTrue)
	})
}

// repoDurationNames returns the repository name of every zot.repository.request.duration data point.
func repoDurationNames(recv *otlp.Receiver) []string {
	names := []string{}

	for _, point := range recv.Metric("zot.repository.request.duration").GetHistogram().GetDataPoints() {
		names = append(names, attrValue(point.GetAttributes(), "zot.repository.name"))
	}

	return names
}

func TestOTelRepoNameLabel(t *testing.T) {
	Convey("The repository name comes from the router, and a client cannot add names of its own", t, func() {
		recv := otlp.NewReceiver(t)
		ctlr := newOTelMetricsController(t, recv.URL())
		ctlrManager := test.NewControllerManager(ctlr)
		baseURL := ctlrManager.StartAndWait()
		stop := stopOnce(t, ctlrManager)

		// "tags" and "manifests" are valid parts of a repository name. zot reserves "blobs".
		So(image.UploadImage(image.CreateRandomImage(), baseURL, "foo/tags/bar", "1.0"), ShouldBeNil)

		// A preflight request succeeds without authentication and without a look at the repository.
		for _, path := range []string{"tags/list", "manifests/1.0", "referrers/" + godigest.FromString("x").String()} {
			resp, err := resty.R().Options(baseURL + "/v2/preflight-repo/" + path)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldBeLessThan, http.StatusBadRequest)
		}

		// The referrers endpoint gives 200 for a repository that does not exist.
		resp, err := resty.R().Get(baseURL + "/v2/missing-repo/referrers/" + godigest.FromString("x").String())
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)

		stop()

		names := repoDurationNames(recv)
		slices.Sort(names)
		So(slices.Compact(names), ShouldResemble, []string{"N/A", "foo/tags/bar"})
	})
}
