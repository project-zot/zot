package otlp_test

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"zotregistry.dev/zot/v2/pkg/test/otlp"
)

func TestClearEnv(t *testing.T) {
	names := []string{
		"OTEL_SERVICE_NAME",
		"OTEL_EXPORTER_OTLP_COMPRESSION",
		"OTEL_EXPORTER_OTLP_TRACES_COMPRESSION",
		"OTEL_EXPORTER_OTLP_METRICS_COMPRESSION",
		"OTEL_EXPORTER_OTLP_TIMEOUT",
	}

	for _, name := range names {
		t.Setenv(name, "gzip")
	}

	otlp.ClearEnv(t)

	for _, name := range names {
		if got := os.Getenv(name); got != "" {
			t.Errorf("%s: got %q, want it to be empty", name, got)
		}
	}
}

func TestReceiverRejectsBadRequests(t *testing.T) {
	recv := otlp.NewReceiver(t)

	for _, path := range []string{"/v1/traces", "/v1/metrics"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, recv.URL()+path,
			strings.NewReader("not a protobuf message"))
		if err != nil {
			t.Fatal(err)
		}

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}

		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: got status %d, want %d", path, resp.StatusCode, http.StatusBadRequest)
		}
	}

	if len(recv.Headers()) != 0 {
		t.Errorf("the receiver recorded a bad request: %v", recv.Headers())
	}
}
