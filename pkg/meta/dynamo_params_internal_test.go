package meta

import (
	"io"
	"testing"

	"zotregistry.dev/zot/v2/pkg/log"
	mdynamodb "zotregistry.dev/zot/v2/pkg/meta/dynamodb"
)

func TestGetDynamoParamsEndpoint(t *testing.T) {
	tests := []struct {
		name      string
		change    func(map[string]any)
		want      string
		wantPanic bool
	}{
		{
			name:   "custom endpoint",
			change: func(cfg map[string]any) { cfg["endpoint"] = "http://localhost:4566" },
			want:   "http://localhost:4566",
		},
		{
			name:   "omitted endpoint",
			change: func(cfg map[string]any) { delete(cfg, "endpoint") },
		},
		{
			name:   "empty endpoint",
			change: func(cfg map[string]any) { cfg["endpoint"] = "" },
		},
		{
			name:      "non-string endpoint",
			change:    func(cfg map[string]any) { cfg["endpoint"] = 123 },
			wantPanic: true,
		},
		{
			name:      "list endpoint",
			change:    func(cfg map[string]any) { cfg["endpoint"] = []any{"http://localhost:4566"} },
			wantPanic: true,
		},
		{
			name:      "null endpoint",
			change:    func(cfg map[string]any) { cfg["endpoint"] = nil },
			wantPanic: true,
		},
		{
			name: "missing region without endpoint",
			change: func(cfg map[string]any) {
				delete(cfg, "endpoint")
				delete(cfg, "region")
			},
			wantPanic: true,
		},
		{
			name: "missing table without endpoint",
			change: func(cfg map[string]any) {
				delete(cfg, "endpoint")
				delete(cfg, "repometatablename")
			},
			wantPanic: true,
		},
	}

	logger := log.NewLoggerWithWriter("error", io.Discard)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/config")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/credentials")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := map[string]any{
				"endpoint":               "http://localhost:4566",
				"region":                 "us-east-2",
				"repometatablename":      "repos",
				"repoblobsinfotablename": "blobs",
				"imagemetatablename":     "images",
				"apikeytablename":        "keys",
				"versiontablename":       "version",
				"userdatatablename":      "users",
			}
			tt.change(cfg)

			var (
				params    mdynamodb.DBDriverParameters
				recovered any
			)

			func() {
				defer func() { recovered = recover() }()
				params = getDynamoParams(cfg, logger)
			}()

			if tt.wantPanic {
				if recovered == nil {
					t.Fatal("expected invalid DynamoDB parameters to panic")
				}
				return
			}
			if recovered != nil {
				t.Fatalf("unexpected panic: %v", recovered)
			}
			if params.Endpoint != tt.want {
				t.Fatalf("endpoint = %q, want %q", params.Endpoint, tt.want)
			}

			client, err := mdynamodb.GetDynamoClient(params)
			if err != nil {
				t.Fatal(err)
			}
			got := client.Options().BaseEndpoint
			if tt.want == "" {
				if got != nil {
					t.Fatalf("expected the SDK default endpoint, got %q", *got)
				}
			} else if got == nil || *got != tt.want {
				t.Fatalf("client endpoint = %v, want %q", got, tt.want)
			}
		})
	}
}
