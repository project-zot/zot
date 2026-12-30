package server_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	cli "zotregistry.dev/zot/v2/pkg/cli/server"
	test "zotregistry.dev/zot/v2/pkg/test/common"
)

func TestScrubReportsAffectedImages(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		damage    string
		wantError bool
		wantTable string
	}{
		{name: "healthy", wantTable: "ok"},
		{name: "corrupted layer", damage: "corrupt", wantError: true, wantTable: "affected"},
		{name: "missing layer", damage: "remove", wantError: true, wantTable: "affected"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			dir := t.TempDir()
			repo := filepath.Join(dir, "repo")
			blobs := filepath.Join(repo, "blobs", "sha256")

			if err := os.MkdirAll(blobs, 0o755); err != nil {
				t.Fatal(err)
			}

			write := func(path string, data []byte) {
				t.Helper()

				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			blob := func(mediaType string, value any) ispec.Descriptor {
				t.Helper()

				data, ok := value.([]byte)
				if !ok {
					var err error

					data, err = json.Marshal(value)
					if err != nil {
						t.Fatal(err)
					}
				}

				sum := sha256.Sum256(data)
				digest := hex.EncodeToString(sum[:])
				write(filepath.Join(blobs, digest), data)

				return ispec.Descriptor{
					MediaType: mediaType,
					Digest:    godigest.FromBytes(data),
					Size:      int64(len(data)),
				}
			}

			config := blob(ispec.MediaTypeImageConfig, []byte(`{"architecture":"amd64","os":"linux"}`))
			layer := blob(ispec.MediaTypeImageLayer, []byte("layer content"))
			manifest := blob(ispec.MediaTypeImageManifest, map[string]any{
				"schemaVersion": 2,
				"mediaType":     ispec.MediaTypeImageManifest,
				"config":        config,
				"layers":        []ispec.Descriptor{layer},
			})
			manifest.Annotations = map[string]string{ispec.AnnotationRefName: "latest"}

			write(filepath.Join(repo, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`))

			index, err := json.Marshal(map[string]any{
				"schemaVersion": 2,
				"manifests":     []ispec.Descriptor{manifest},
			})
			if err != nil {
				t.Fatal(err)
			}

			write(filepath.Join(repo, "index.json"), index)

			layerPath := filepath.Join(blobs, layer.Digest.Encoded())

			switch testCase.damage {
			case "corrupt":
				write(layerPath, []byte("other content"))
			case "remove":
				if err := os.Remove(layerPath); err != nil {
					t.Fatal(err)
				}
			}

			port := test.GetFreePort()

			cfg, err := json.Marshal(map[string]any{
				"storage": map[string]any{"rootDirectory": dir},
				"http":    map[string]any{"address": "127.0.0.1", "port": port},
				"log":     map[string]any{"level": "error", "output": filepath.Join(t.TempDir(), "zot.log")},
			})
			if err != nil {
				t.Fatal(err)
			}

			cfgPath := filepath.Join(t.TempDir(), "config.json")
			write(cfgPath, cfg)

			var out bytes.Buffer

			cmd := cli.NewServerRootCmd()
			cmd.SetArgs([]string{"scrub", cfgPath})
			cmd.SetOut(&out)

			err = cmd.Execute()
			if (err != nil) != testCase.wantError {
				t.Errorf("scrub error = %v, want error: %v", err, testCase.wantError)
			}

			if !bytes.Contains(out.Bytes(), []byte(testCase.wantTable)) ||
				!bytes.Contains(out.Bytes(), []byte("latest")) {
				t.Errorf("unexpected scrub output: %s", out.String())
			}
		})
	}
}
