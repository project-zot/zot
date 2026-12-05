package api_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"
	"gopkg.in/resty.v1"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

func startQuotaServer(t *testing.T, maxRepos int) (string, func()) {
	t.Helper()

	conf := config.New()
	conf.HTTP.Port = "0"
	conf.Storage.RootDirectory = t.TempDir()
	conf.Storage.MaxRepos = maxRepos

	ctlr := api.NewController(conf)
	ctlrManager := test.NewControllerManager(ctlr)
	baseURL := ctlrManager.StartAndWait()

	return baseURL, func() { ctlrManager.StopServer() }
}

func startByteQuotaServer(t *testing.T, maxRepoBytes int64) (string, func()) {
	t.Helper()

	conf := config.New()
	conf.HTTP.Port = "0"
	conf.Storage.RootDirectory = t.TempDir()
	conf.Storage.MaxRepoBytes = maxRepoBytes

	ctlr := api.NewController(conf)
	ctlrManager := test.NewControllerManager(ctlr)
	baseURL := ctlrManager.StartAndWait()

	return baseURL, func() { ctlrManager.StopServer() }
}

func TestQuotaEnforcement(t *testing.T) {
	Convey("Given a registry with maxRepos set to 2", t, func() {
		baseURL, stop := startQuotaServer(t, 2)
		defer stop()

		Convey("Push to two different repos succeeds", func() {
			err := UploadImage(CreateRandomImage(), baseURL, "repo1", "v1")
			So(err, ShouldBeNil)

			err = UploadImage(CreateRandomImage(), baseURL, "repo2", "v1")
			So(err, ShouldBeNil)

			Convey("Push to a third new repo is rejected with 413", func() {
				img := CreateRandomImage()
				manifestBody, err := json.Marshal(img.Manifest)
				So(err, ShouldBeNil)

				resp, err := resty.R().
					SetHeader("Content-Type", "application/vnd.oci.image.manifest.v1+json").
					SetBody(manifestBody).
					Put(baseURL + "/v2/repo3/manifests/v1")
				So(err, ShouldBeNil)
				So(resp.StatusCode(), ShouldEqual, http.StatusRequestEntityTooLarge)

				var body map[string]any
				So(json.Unmarshal(resp.Body(), &body), ShouldBeNil)
				errors, ok := body["errors"].([]any)
				So(ok, ShouldBeTrue)
				So(len(errors), ShouldBeGreaterThan, 0)
				firstErr, ok := errors[0].(map[string]any)
				So(ok, ShouldBeTrue)
				So(firstErr["code"], ShouldEqual, "DENIED")

				detail, ok := firstErr["detail"].(map[string]any)
				So(ok, ShouldBeTrue)
				So(detail["limit"], ShouldEqual, "2")
				So(detail["current"], ShouldEqual, "2")
				So(detail["projected"], ShouldEqual, "3")
			})

			Convey("Push a new tag to an existing repo is allowed at the limit", func() {
				err := UploadImage(CreateRandomImage(), baseURL, "repo1", "v2")
				So(err, ShouldBeNil)
			})

			Convey("Re-pushing an existing tag is allowed at the limit", func() {
				err := UploadImage(CreateRandomImage(), baseURL, "repo2", "v1")
				So(err, ShouldBeNil)
			})
		})
	})
}

// Blob uploads create the repository layout on disk before any manifest is pushed, so at the
// limit they must be rejected for a new repository too, or blob-only repositories would pile up
// past maxRepos until GC reaps them.
func TestQuotaRejectsBlobUploadToNewRepoAtLimit(t *testing.T) {
	Convey("Given a registry at its maxRepos limit", t, func() {
		baseURL, stop := startQuotaServer(t, 2)
		defer stop()

		So(UploadImage(CreateRandomImage(), baseURL, "repo1", "v1"), ShouldBeNil)
		So(UploadImage(CreateRandomImage(), baseURL, "repo2", "v1"), ShouldBeNil)

		blob := []byte("quota-bypass-blob")
		digest := godigest.FromBytes(blob)

		Convey("Every way of starting an upload into a new repo is rejected with 413", func() {
			requests := map[string]*resty.Request{
				"session": resty.R(),
				"monolithic": resty.R().SetQueryParam("digest", digest.String()).
					SetHeader("Content-Type", "application/octet-stream").SetBody(blob),
				"mount": resty.R().SetQueryParam("mount", digest.String()).SetQueryParam("from", "repo1"),
			}

			for name, req := range requests {
				resp, err := req.Post(baseURL + "/v2/bypass-" + name + "/blobs/uploads/")
				So(err, ShouldBeNil)
				So(resp.StatusCode(), ShouldEqual, http.StatusRequestEntityTooLarge)
				So(string(resp.Body()), ShouldContainSubstring, `"limit":"2"`)
			}

			resp, err := resty.R().Get(baseURL + "/v2/_catalog")
			So(err, ShouldBeNil)
			So(string(resp.Body()), ShouldNotContainSubstring, "bypass-")
		})

		Convey("Uploads into an existing repo are still allowed", func() {
			resp, err := resty.R().Post(baseURL + "/v2/repo1/blobs/uploads/")
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)
		})
	})

	Convey("Below the limit, a new repo can start with blob uploads", t, func() {
		baseURL, stop := startQuotaServer(t, 2)
		defer stop()

		So(UploadImage(CreateRandomImage(), baseURL, "repo1", "v1"), ShouldBeNil)

		resp, err := resty.R().Post(baseURL + "/v2/repo2/blobs/uploads/")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

		So(UploadImage(CreateRandomImage(), baseURL, "repo2", "v1"), ShouldBeNil)
	})
}

// A blob POST into a new repo is admitted under the maxRepos lock but must not hold it while its
// body streams: a slow monolithic upload would otherwise block every other new repo.
func TestQuotaBlobUploadDoesNotHoldRepoCountLock(t *testing.T) {
	baseURL, stop := startQuotaServer(t, 10)
	defer stop()

	blob := []byte("slow-monolithic-blob")
	reader, writer := io.Pipe()

	// Runs before stop: on failure the stalled upload ends, so shutdown does not wait for it.
	defer writer.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		baseURL+"/v2/slow/blobs/uploads/?digest="+godigest.FromBytes(blob).String(), reader)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = int64(len(blob))

	slowDone := make(chan int, 1)

	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			slowDone <- -1

			return
		}

		_ = resp.Body.Close()
		slowDone <- resp.StatusCode
	}()

	// The slow upload is admitted and streaming once its first byte is read.
	if _, err := writer.Write(blob[:1]); err != nil {
		t.Fatal(err)
	}

	client := resty.New().SetTimeout(5 * time.Second)

	resp, err := client.R().Post(baseURL + "/v2/other/blobs/uploads/")
	if err != nil {
		t.Fatalf("upload start into another new repo blocked behind a streaming upload: %v", err)
	}

	if resp.StatusCode() != http.StatusAccepted {
		t.Fatalf("unexpected status %d", resp.StatusCode())
	}

	if err := UploadImage(CreateRandomImage(), baseURL, "pushed", "v1"); err != nil {
		t.Fatal(err)
	}

	if _, err := writer.Write(blob[1:]); err != nil {
		t.Fatal(err)
	}

	_ = writer.Close()

	if status := <-slowDone; status != http.StatusCreated {
		t.Fatalf("slow upload finished with %d", status)
	}
}

func TestQuotaDisabled(t *testing.T) {
	Convey("Given a registry with maxRepos set to 0 (disabled)", t, func() {
		baseURL, stop := startQuotaServer(t, 0)
		defer stop()

		Convey("Pushing any number of repos succeeds", func() {
			for _, repo := range []string{"repo1", "repo2", "repo3"} {
				err := UploadImage(CreateRandomImage(), baseURL, repo, "v1")
				So(err, ShouldBeNil)
			}
		})
	})
}

func TestRepoByteQuotaRejectsProjectedManifestSize(t *testing.T) {
	Convey("Given a registry with maxRepoBytes below the actual image size", t, func() {
		image := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		baseURL, stop := startByteQuotaServer(t, int64(image.Size()-1))
		defer stop()

		So(UploadImage(image, baseURL, "byte-quota", "v1"), ShouldEqual, ErrPutBlob)
	})
}

func TestRepoByteQuotaRejectsMissingBlob(t *testing.T) {
	Convey("Given a registry with maxRepoBytes enabled", t, func() {
		baseURL, stop := startByteQuotaServer(t, 1<<30)
		defer stop()

		manifestBody := []byte(`{"schemaVersion":2,` +
			`"mediaType":"application/vnd.oci.image.manifest.v1+json",` +
			`"config":{"mediaType":"application/vnd.oci.image.config.v1+json",` +
			`"digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",` +
			`"size":2},"layers":[]}`)
		resp, err := resty.R().
			SetHeader("Content-Type", ispec.MediaTypeImageManifest).
			SetBody(manifestBody).
			Put(baseURL + "/v2/byte-quota/manifests/missing-blob")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusBadRequest)

		var body map[string]any
		So(json.Unmarshal(resp.Body(), &body), ShouldBeNil)
		errors, ok := body["errors"].([]any)
		So(ok, ShouldBeTrue)
		firstErr, ok := errors[0].(map[string]any)
		So(ok, ShouldBeTrue)
		So(firstErr["code"], ShouldEqual, "MANIFEST_BLOB_UNKNOWN")
		detail, ok := firstErr["detail"].(map[string]any)
		So(ok, ShouldBeTrue)
		So(detail["digest"], ShouldEqual,
			"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
	})
}

func TestRepoByteQuotaRejectsInvalidDescriptorDigest(t *testing.T) {
	Convey("Given a registry with maxRepoBytes enabled", t, func() {
		for _, testCase := range []struct {
			name   string
			digest string
		}{
			{name: "empty", digest: ""},
			{name: "malformed", digest: "not-a-digest"},
		} {
			Convey(testCase.name, func() {
				baseURL, stop := startByteQuotaServer(t, 1<<30)
				defer stop()

				manifestBody := []byte(fmt.Sprintf(`{"schemaVersion":2,`+
					`"mediaType":"application/vnd.oci.image.manifest.v1+json",`+
					`"config":{"mediaType":"application/vnd.oci.image.config.v1+json",`+
					`"digest":%q,"size":2},"layers":[]}`, testCase.digest))
				resp, err := resty.R().
					SetHeader("Content-Type", ispec.MediaTypeImageManifest).
					SetBody(manifestBody).
					Put(baseURL + "/v2/byte-quota/manifests/invalid-digest")
				So(err, ShouldBeNil)
				So(resp.StatusCode(), ShouldEqual, http.StatusBadRequest)

				var body map[string]any
				So(json.Unmarshal(resp.Body(), &body), ShouldBeNil)
				errors, ok := body["errors"].([]any)
				So(ok, ShouldBeTrue)
				firstErr, ok := errors[0].(map[string]any)
				So(ok, ShouldBeTrue)
				So(firstErr["code"], ShouldEqual, "MANIFEST_INVALID")
			})
		}
	})
}

func TestRepoByteQuotaAllowsMissingForeignLayer(t *testing.T) {
	Convey("Given a manifest with a non-distributable layer", t, func() {
		baseURL, stop := startByteQuotaServer(t, 1<<30)
		defer stop()

		first := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		So(UploadImage(first, baseURL, "foreign-layer", "v1"), ShouldBeNil)

		manifest := first.Manifest
		manifest.Layers = []ispec.Descriptor{{
			MediaType: "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
			Digest:    godigest.FromString("foreign-layer"),
			Size:      123,
		}}
		manifestBody, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		resp, err := resty.R().
			SetHeader("Content-Type", ispec.MediaTypeImageManifest).
			SetBody(manifestBody).
			Put(baseURL + "/v2/foreign-layer/manifests/v2")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusCreated)
	})
}

// TestRepoByteQuotaRejectsUnderstatedStoredForeignLayer covers the understated-size check for non-distributable
// layers: one stored locally is kept like any blob, so its declared size must match the stored blob.
func TestRepoByteQuotaRejectsUnderstatedStoredForeignLayer(t *testing.T) {
	Convey("Given a locally stored non-distributable layer", t, func() {
		image := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		baseURL, stop := startByteQuotaServer(t, 1<<30)
		defer stop()

		So(UploadImage(image, baseURL, "foreign-layer", "v1"), ShouldBeNil)

		manifest := image.Manifest
		manifest.Layers = append([]ispec.Descriptor(nil), image.Manifest.Layers...)
		manifest.Layers[0].MediaType = "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"

		for _, size := range []int64{0, manifest.Layers[0].Size} {
			manifest.Layers[0].Size = size
			manifestBody, err := json.Marshal(manifest)
			So(err, ShouldBeNil)

			expected := http.StatusCreated
			if size == 0 {
				expected = http.StatusBadRequest
			}

			resp, err := resty.R().
				SetHeader("Content-Type", ispec.MediaTypeImageManifest).
				SetBody(manifestBody).
				Put(baseURL + "/v2/foreign-layer/manifests/v2")
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, expected)
		}
	})
}

func TestRepoByteQuotaRejectsInvalidDescriptorSize(t *testing.T) {
	Convey("Given a registry with maxRepoBytes enabled", t, func() {
		baseURL, stop := startByteQuotaServer(t, 1<<30)
		defer stop()

		manifestBody := []byte(`{"schemaVersion":2,` +
			`"mediaType":"application/vnd.oci.image.manifest.v1+json",` +
			`"config":{"mediaType":"application/vnd.oci.image.config.v1+json",` +
			`"digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",` +
			`"size":-1},"layers":[]}`)
		resp, err := resty.R().
			SetHeader("Content-Type", ispec.MediaTypeImageManifest).
			SetBody(manifestBody).
			Put(baseURL + "/v2/byte-quota/manifests/invalid-size")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusBadRequest)

		var body map[string]any
		So(json.Unmarshal(resp.Body(), &body), ShouldBeNil)
		errors, ok := body["errors"].([]any)
		So(ok, ShouldBeTrue)
		firstErr, ok := errors[0].(map[string]any)
		So(ok, ShouldBeTrue)
		So(firstErr["code"], ShouldEqual, "MANIFEST_INVALID")
	})
}

func TestRepoByteQuotaAllowsCurrentSizeAndRejectsGrowth(t *testing.T) {
	Convey("Given a registry with a quota equal to the current image size", t, func() {
		first := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		second := CreateImageWith().RandomLayers(2, 10).RandomConfig().Build()
		firstSize := int64(first.Size())
		baseURL, stop := startByteQuotaServer(t, firstSize)
		defer stop()

		So(UploadImage(first, baseURL, "byte-quota", "v1"), ShouldBeNil)
		So(UploadImage(second, baseURL, "byte-quota", "v2"), ShouldEqual, ErrPutBlob)
	})
}

func TestRepoByteQuotaAcceptsShortCosignLikeTag(t *testing.T) {
	Convey("Given a registry with maxRepoBytes enabled", t, func() {
		baseURL, stop := startByteQuotaServer(t, 1<<30)
		defer stop()

		So(UploadImage(CreateRandomImage(), baseURL, "byte-quota", "sha256-x.sig"), ShouldBeNil)

		resp, err := resty.R().Get(baseURL + "/v2/byte-quota/manifests/sha256-x.sig")
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusOK)
	})
}

func TestRepoByteQuotaCountsShortSha256Tag(t *testing.T) {
	Convey("Given a registry with maxRepoBytes enabled", t, func() {
		first := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		second := CreateImageWith().RandomLayers(2, 10).RandomConfig().Build()
		limit := int64(first.Size())
		if second.Size() > int(limit) {
			limit = int64(second.Size())
		}

		baseURL, stop := startByteQuotaServer(t, limit)
		defer stop()

		So(UploadImage(first, baseURL, "short-sha256-tag", "sha256-x"), ShouldBeNil)
		So(UploadImage(second, baseURL, "short-sha256-tag", "v2"), ShouldEqual,
			ErrPutBlob)
	})
}

func TestRepoByteQuotaCountsCosignLikeIndexTag(t *testing.T) {
	Convey("Given an image index with a cosign-like tag", t, func() {
		indexBody := []byte(`{"schemaVersion":2,"mediaType":"` + ispec.MediaTypeImageIndex + `","manifests":[]}`)
		baseURL, stop := startByteQuotaServer(t, int64(len(indexBody)-1))
		defer stop()

		signatureTag := "sha256-" + strings.Repeat("a", 64) + ".sig"
		resp, err := resty.R().
			SetHeader("Content-Type", ispec.MediaTypeImageIndex).
			SetBody(indexBody).
			Put(baseURL + "/v2/index-quota/manifests/" + signatureTag)
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusRequestEntityTooLarge)
	})
}

func TestRepoByteQuotaCountsCosignLikeIndexExtraTag(t *testing.T) {
	Convey("Given an image index with a cosign-like extra tag", t, func() {
		indexBody := []byte(`{"schemaVersion":2,"mediaType":"` + ispec.MediaTypeImageIndex + `","manifests":[]}`)
		baseURL, stop := startByteQuotaServer(t, int64(len(indexBody)-1))
		defer stop()

		indexDigest := godigest.FromBytes(indexBody).String()
		signatureTag := "sha256-" + strings.Repeat("b", 64) + ".sig"
		resp, err := resty.R().
			SetHeader("Content-Type", ispec.MediaTypeImageIndex).
			SetQueryParam("tag", signatureTag).
			SetBody(indexBody).
			Put(baseURL + "/v2/index-quota/manifests/" + indexDigest)
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusRequestEntityTooLarge)
	})
}

func TestRepoByteQuotaSerializesConcurrentGrowth(t *testing.T) {
	Convey("Given a repository with room for one concurrent manifest", t, func() {
		first := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		candidateBodies := make([][]byte, 2)

		for i, value := range []string{"a", "b"} {
			candidateManifest := first.Manifest
			candidateManifest.Annotations = map[string]string{
				"quota-test": strings.Repeat(value, 64),
			}

			body, err := json.Marshal(candidateManifest)
			So(err, ShouldBeNil)
			candidateBodies[i] = body
		}

		limit := first.ManifestDescriptor.Size + first.ConfigDescriptor.Size +
			int64(len(first.Layers[0])) + int64(len(candidateBodies[0]))
		baseURL, stop := startByteQuotaServer(t, limit)
		defer stop()

		So(UploadImage(first, baseURL, "concurrent-byte-quota", "base"), ShouldBeNil)

		results := make([]int, len(candidateBodies))

		var wg sync.WaitGroup

		for i, body := range candidateBodies {
			idx := i
			candidateBody := body
			wg.Go(func() {
				resp, err := resty.R().
					SetHeader("Content-Type", ispec.MediaTypeImageManifest).
					SetBody(candidateBody).
					Put(baseURL + fmt.Sprintf("/v2/concurrent-byte-quota/manifests/candidate-%d", idx))
				if err != nil {
					return
				}

				results[idx] = resp.StatusCode()
			})
		}
		wg.Wait()

		created := 0
		rejected := 0

		for _, status := range results {
			switch status {
			case http.StatusCreated:
				created++
			case http.StatusRequestEntityTooLarge:
				rejected++
			}
		}

		So(created, ShouldEqual, 1)
		So(rejected, ShouldEqual, 1)
	})
}

func TestQuotaConcurrency(t *testing.T) {
	Convey("Given a registry with maxRepos set to 5", t, func() {
		baseURL, stop := startQuotaServer(t, 5)
		defer stop()

		Convey("Concurrent pushes to different new repos do not exceed the limit", func() {
			const goroutines = 10

			var wg sync.WaitGroup
			results := make([]int, goroutines)

			for i := range goroutines {
				idx := i
				wg.Go(func() {
					err := UploadImage(CreateRandomImage(), baseURL, fmt.Sprintf("concurrent-repo-%d", idx), "v1")
					if err != nil {
						results[idx] = http.StatusRequestEntityTooLarge
					} else {
						results[idx] = http.StatusCreated
					}
				})
			}
			wg.Wait()

			created := 0
			rejected := 0

			for _, code := range results {
				if code == http.StatusCreated {
					created++
				} else {
					rejected++
				}
			}

			So(created, ShouldBeLessThanOrEqualTo, 5)
			So(rejected, ShouldBeGreaterThanOrEqualTo, 5)
		})
	})
}

// startQuotaServerAt starts a quota-enforcing registry on a given root directory, so a test can restart
// the server over the same storage.
func startQuotaServerAt(t *testing.T, maxRepos int, rootDir string, gc bool) (string, func()) {
	t.Helper()

	conf := config.New()
	conf.HTTP.Port = "0"
	conf.Storage.RootDirectory = rootDir
	conf.Storage.MaxRepos = maxRepos
	// Dedupe keeps its cache open past Shutdown, blocking a restart on the same dir.
	conf.Storage.Dedupe = false

	if gc {
		conf.Storage.GC = true
		conf.Storage.GCDelay = 1 * time.Second
		conf.Storage.GCInterval = 2 * time.Second
	}

	ctlr := api.NewController(conf)
	ctlrManager := test.NewControllerManager(ctlr)
	baseURL := ctlrManager.StartAndWait()

	return baseURL, func() { ctlrManager.StopServer() }
}

func manifestDigest(t *testing.T, baseURL, repo, ref string) string {
	t.Helper()

	resp, err := resty.R().
		SetHeader("Accept", ispec.MediaTypeImageManifest).
		Get(baseURL + "/v2/" + repo + "/manifests/" + ref)
	So(err, ShouldBeNil)

	return resp.Header().Get("Docker-Content-Digest")
}

// uploadNewRepo pushes a complete image into a new repo.
func uploadNewRepo(t *testing.T, baseURL, repo string) error {
	t.Helper()

	return UploadImage(CreateRandomImage(), baseURL, repo, "v1")
}

// catalogRepos lists the repositories the catalog currently reports.
func catalogRepos(t *testing.T, baseURL string) []string {
	t.Helper()

	resp, err := resty.R().Get(baseURL + "/v2/_catalog")
	So(err, ShouldBeNil)
	So(resp.StatusCode(), ShouldEqual, http.StatusOK)

	var catalog struct {
		Repositories []string `json:"repositories"`
	}

	So(json.Unmarshal(resp.Body(), &catalog), ShouldBeNil)

	return catalog.Repositories
}

// pushNewRepoStatus reports how the quota answers a new-repo push. Only a refusal is meaningful: the
// manifest is sent without blobs, so an allowed push fails later in the handler. Use uploadNewRepo to
// assert acceptance.
func pushNewRepoStatus(t *testing.T, baseURL, repo string) int {
	t.Helper()

	img := CreateRandomImage()

	manifestBody, err := json.Marshal(img.Manifest)
	So(err, ShouldBeNil)

	resp, err := resty.R().
		SetHeader("Content-Type", ispec.MediaTypeImageManifest).
		SetBody(manifestBody).
		Put(baseURL + "/v2/" + repo + "/manifests/v1")
	So(err, ShouldBeNil)

	return resp.StatusCode()
}

// TestQuotaSlotReleasedOnDelete checks that a partial delete keeps the slot, a full delete releases it,
// and the remaining images stay pullable.
func TestQuotaSlotReleasedOnDelete(t *testing.T) {
	Convey("Given a registry at its repo limit", t, func() {
		rootDir := t.TempDir()
		baseURL, stop := startQuotaServerAt(t, 3, rootDir, false)
		defer stop()

		first := CreateRandomImage()
		second := CreateRandomImage()

		So(UploadImage(first, baseURL, "shared", "v1"), ShouldBeNil)
		So(UploadImage(second, baseURL, "shared", "v2"), ShouldBeNil)
		So(UploadImage(CreateRandomImage(), baseURL, "second", "v1"), ShouldBeNil)
		So(UploadImage(CreateRandomImage(), baseURL, "third", "v1"), ShouldBeNil)

		So(pushNewRepoStatus(t, baseURL, "overflow"), ShouldEqual, http.StatusRequestEntityTooLarge)

		Convey("Deleting one tag of a two-tag repo releases nothing", func() {
			resp, err := resty.R().Delete(baseURL + "/v2/shared/manifests/" + first.DigestStr())
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

			// The sibling tag is untouched, and still serves the same bytes.
			So(manifestDigest(t, baseURL, "shared", "v2"), ShouldEqual, second.DigestStr())

			// The repo still holds content, so it still holds its slot.
			So(pushNewRepoStatus(t, baseURL, "overflow"), ShouldEqual, http.StatusRequestEntityTooLarge)

			Convey("Deleting the last tag releases the slot, and the name is reusable", func() {
				resp, err := resty.R().Delete(baseURL + "/v2/shared/manifests/" + second.DigestStr())
				So(err, ShouldBeNil)
				So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

				// The layout goes with the meta record, so the catalog and the quota
				// count cannot diverge.
				So(catalogRepos(t, baseURL), ShouldNotContain, "shared")

				Convey("A differently named repo can take the freed slot", func() {
					So(uploadNewRepo(t, baseURL, "afterfree"), ShouldBeNil)
				})

				Convey("The emptied name can be reused, and round-trips intact", func() {
					reused := CreateRandomImage()
					So(UploadImage(reused, baseURL, "shared", "again"), ShouldBeNil)
					So(manifestDigest(t, baseURL, "shared", "again"), ShouldEqual, reused.DigestStr())
				})
			})
		})
	})
}

// TestQuotaSlotStaysReleasedAcrossRestart checks the startup reparse does not hand back a slot that a
// delete released.
func TestQuotaSlotStaysReleasedAcrossRestart(t *testing.T) {
	Convey("Given a repo emptied while at the limit", t, func() {
		rootDir := t.TempDir()
		baseURL, stop := startQuotaServerAt(t, 2, rootDir, false)

		doomed := CreateRandomImage()
		keeper := CreateRandomImage()

		So(UploadImage(doomed, baseURL, "doomed", "v1"), ShouldBeNil)
		So(UploadImage(keeper, baseURL, "keeper", "v1"), ShouldBeNil)
		So(pushNewRepoStatus(t, baseURL, "extra"), ShouldEqual, http.StatusRequestEntityTooLarge)

		resp, err := resty.R().Delete(baseURL + "/v2/doomed/manifests/" + doomed.DigestStr())
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

		stop()

		Convey("The slot is still free after a restart, and the survivor is intact", func() {
			restartedURL, stopAgain := startQuotaServerAt(t, 2, rootDir, false)
			defer stopAgain()

			So(manifestDigest(t, restartedURL, "keeper", "v1"), ShouldEqual, keeper.DigestStr())
			So(uploadNewRepo(t, restartedURL, "extra"), ShouldBeNil)
		})
	})
}

// TestQuotaSlotReleaseWithGCEnabled runs the release path with GC active, since GC also writes to
// metadata.
func TestQuotaSlotReleaseWithGCEnabled(t *testing.T) {
	Convey("Given a registry with GC enabled and at its limit", t, func() {
		rootDir := t.TempDir()
		baseURL, stop := startQuotaServerAt(t, 2, rootDir, true)
		defer stop()

		doomed := CreateRandomImage()
		keeper := CreateRandomImage()

		So(UploadImage(doomed, baseURL, "doomed", "v1"), ShouldBeNil)
		So(UploadImage(keeper, baseURL, "keeper", "v1"), ShouldBeNil)

		resp, err := resty.R().Delete(baseURL + "/v2/doomed/manifests/" + doomed.DigestStr())
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

		So(uploadNewRepo(t, baseURL, "extra"), ShouldBeNil)

		// Let several GC cycles run over the emptied repo.
		time.Sleep(6 * time.Second)

		So(manifestDigest(t, baseURL, "keeper", "v1"), ShouldEqual, keeper.DigestStr())
		So(pushNewRepoStatus(t, baseURL, "yetanother"), ShouldEqual, http.StatusRequestEntityTooLarge)
	})
}

// TestQuotaRepushOfRemovedNameCounts checks that a repo whose delete released its slot is treated as
// brand new when pushed again: it must consume a slot, not slip past the limit.
func TestQuotaRepushOfRemovedNameCounts(t *testing.T) {
	Convey("Given a repo emptied while at the limit", t, func() {
		rootDir := t.TempDir()
		baseURL, stop := startQuotaServerAt(t, 2, rootDir, false)
		defer stop()

		doomed := CreateRandomImage()

		So(UploadImage(doomed, baseURL, "doomed", "v1"), ShouldBeNil)
		So(UploadImage(CreateRandomImage(), baseURL, "keeper", "v1"), ShouldBeNil)
		So(pushNewRepoStatus(t, baseURL, "extra"), ShouldEqual, http.StatusRequestEntityTooLarge)

		resp, err := resty.R().Delete(baseURL + "/v2/doomed/manifests/" + doomed.DigestStr())
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)
		So(catalogRepos(t, baseURL), ShouldNotContain, "doomed")

		Convey("Re-pushing the removed name succeeds but consumes the freed slot", func() {
			repushed := CreateRandomImage()
			So(UploadImage(repushed, baseURL, "doomed", "v2"), ShouldBeNil)
			So(manifestDigest(t, baseURL, "doomed", "v2"), ShouldEqual, repushed.DigestStr())

			// Had the re-push slipped past the limit, a further new name would still fit.
			So(pushNewRepoStatus(t, baseURL, "onemore"), ShouldEqual, http.StatusRequestEntityTooLarge)
		})
	})
}

// pushImageStatus uploads img's blobs to the "signed" repo and returns the status of the manifest PUT,
// so a test can tell a manifest-level quota rejection apart from a blob-level one.
func pushImageStatus(t *testing.T, baseURL, ref string, img Image) int {
	t.Helper()

	const repo = "signed"

	configBlob := img.ConfigDescriptor.Data
	if len(configBlob) == 0 {
		var err error

		configBlob, err = json.Marshal(img.Config)
		if err != nil {
			t.Fatal(err)
		}
	}

	for _, blob := range append(append([][]byte{}, img.Layers...), configBlob) {
		resp, err := resty.R().Post(baseURL + "/v2/" + repo + "/blobs/uploads/")
		if err != nil || resp.StatusCode() != http.StatusAccepted {
			t.Fatalf("blob upload start failed: %v %v", err, resp)
		}

		resp, err = resty.R().
			SetHeader("Content-Type", "application/octet-stream").
			SetQueryParam("digest", godigest.FromBytes(blob).String()).
			SetBody(blob).
			Put(baseURL + resp.Header().Get("Location"))
		if err != nil || resp.StatusCode() != http.StatusCreated {
			t.Fatalf("blob upload failed: %v %v", err, resp)
		}
	}

	resp, err := resty.R().
		SetHeader("Content-Type", ispec.MediaTypeImageManifest).
		SetBody(img.ManifestDescriptor.Data).
		Put(baseURL + "/v2/" + repo + "/manifests/" + ref)
	if err != nil {
		t.Fatal(err)
	}

	return resp.StatusCode()
}

// TestRepoByteQuotaCountsSignaturesAndReferrers is a regression test: signature
// and referrer manifests are kept by GC as long as their subject, so their layers must count toward
// maxRepoBytes instead of giving unbounded, quota-invisible storage.
func TestRepoByteQuotaCountsSignaturesAndReferrers(t *testing.T) {
	const attachedLayerSize = 4096

	type attached struct {
		name  string
		build func(subject Image) (Image, string)
	}

	cases := []attached{
		{"cosign tag signature", func(subject Image) (Image, string) {
			sig := CreateImageWith().RandomLayers(1, attachedLayerSize).EmptyConfig().
				Subject(subject.DescriptorRef()).Build()

			return sig, "sha256-" + subject.Digest().Encoded() + ".sig"
		}},
		{"cosign referrer signature", func(subject Image) (Image, string) {
			sig := CreateImageWith().RandomLayers(1, attachedLayerSize).EmptyConfig().
				Subject(subject.DescriptorRef()).ArtifactType(zcommon.ArtifactTypeCosign).Build()

			return sig, sig.DigestStr()
		}},
		{"notation signature", func(subject Image) (Image, string) {
			sig := CreateImageWith().RandomLayers(1, attachedLayerSize).EmptyConfig().
				Subject(subject.DescriptorRef()).ArtifactType(zcommon.ArtifactTypeNotation).Build()

			return sig, sig.DigestStr()
		}},
		{"referrer artifact", func(subject Image) (Image, string) {
			ref := CreateImageWith().RandomLayers(1, attachedLayerSize).EmptyConfig().
				Subject(subject.DescriptorRef()).ArtifactType("application/vnd.example.sbom").Build()

			return ref, ref.DigestStr()
		}},
	}

	for _, testCase := range cases {
		Convey("Given a tagged image and a "+testCase.name+" with a large layer", t, func() {
			base := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
			extra, ref := testCase.build(base)
			baseSize := int64(base.Size())
			extraSize := int64(extra.Size())

			Convey("The push is rejected when its layers do not fit", func() {
				// Room for the layer blob on its own, but not for the manifest that keeps it alive.
				baseURL, stop := startByteQuotaServer(t, baseSize+attachedLayerSize+64)
				defer stop()

				So(UploadImage(base, baseURL, "signed", "v1"), ShouldBeNil)
				So(pushImageStatus(t, baseURL, ref, extra), ShouldEqual,
					http.StatusRequestEntityTooLarge)
			})

			Convey("An accepted push is charged until it is deleted", func() {
				// Slack for the probe's blobs, so the blob-level check passes, but not its manifest:
				// the probe only fits if the signature or referrer was left uncounted.
				probe := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
				slack := probe.ConfigDescriptor.Size + 10 + 16

				baseURL, stop := startByteQuotaServer(t, baseSize+extraSize+slack)
				defer stop()

				So(UploadImage(base, baseURL, "signed", "v1"), ShouldBeNil)
				So(pushImageStatus(t, baseURL, ref, extra), ShouldEqual, http.StatusCreated)

				So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual,
					http.StatusRequestEntityTooLarge)

				resp, err := resty.R().Delete(baseURL + "/v2/signed/manifests/" + extra.DigestStr())
				So(err, ShouldBeNil)
				So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

				So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusCreated)
			})
		})
	}
}

// A legacy cosign signature tag holds one signature: pushing another under the same tag replaces
// the stored one, so the quota projection must not charge both.
func TestRepoByteQuotaReplacesCosignTagSignature(t *testing.T) {
	Convey("Given a tagged image signed under its legacy cosign tag", t, func() {
		subject := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		layer := bytes.Repeat([]byte("s"), 4096)
		first := CreateImageWith().LayerBlobs([][]byte{layer}).EmptyConfig().
			Subject(subject.DescriptorRef()).Build()
		// Same blobs, so only the manifest differs and the blob upload check is not involved.
		second := CreateImageWith().LayerBlobs([][]byte{layer}).EmptyConfig().
			Subject(subject.DescriptorRef()).Annotations(map[string]string{"replaced": "true"}).Build()
		ref := "sha256-" + subject.Digest().Encoded() + ".sig"

		// Room for one signature manifest, not for both.
		baseURL, stop := startByteQuotaServer(t, int64(subject.Size())+int64(max(first.Size(), second.Size()))+8)
		defer stop()

		So(UploadImage(subject, baseURL, "signed", "v1"), ShouldBeNil)
		So(pushImageStatus(t, baseURL, ref, first), ShouldEqual, http.StatusCreated)

		Convey("A new signature under the same tag replaces the old one", func() {
			So(pushImageStatus(t, baseURL, ref, second), ShouldEqual, http.StatusCreated)
		})
	})
}

// A notation signature pushed under a legacy cosign tag is still a notation signature: it is
// added to the subject's notation list and does not replace the cosign signature under that tag,
// so the projection must charge both.
func TestRepoByteQuotaChargesNotationSignatureUnderCosignTag(t *testing.T) {
	Convey("Given a tagged image signed under its legacy cosign tag", t, func() {
		subject := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		layer := bytes.Repeat([]byte("s"), 4096)
		cosignSig := CreateImageWith().LayerBlobs([][]byte{layer}).EmptyConfig().
			Subject(subject.DescriptorRef()).Build()
		// Same blobs, so only the manifest differs and the blob upload check is not involved.
		notationSig := CreateImageWith().LayerBlobs([][]byte{layer}).EmptyConfig().
			Subject(subject.DescriptorRef()).ArtifactType(zcommon.ArtifactTypeNotation).Build()
		ref := "sha256-" + subject.Digest().Encoded() + ".sig"

		// Room for one signature manifest, not for both.
		baseURL, stop := startByteQuotaServer(t,
			int64(subject.Size())+int64(max(cosignSig.Size(), notationSig.Size()))+8)
		defer stop()

		So(UploadImage(subject, baseURL, "signed", "v1"), ShouldBeNil)
		So(pushImageStatus(t, baseURL, ref, cosignSig), ShouldEqual, http.StatusCreated)

		Convey("A notation signature under the same tag is charged on top of it", func() {
			So(pushImageStatus(t, baseURL, ref, notationSig), ShouldEqual,
				http.StatusRequestEntityTooLarge)
		})
	})
}

// A manifest can list another manifest of the repository as a layer or config, at its real size.
// Recording that descriptor must not replace the other manifest's record, or its config and layers
// drop out of the repository size and later pushes get past maxRepoBytes.
func TestRepoByteQuotaKeepsManifestReusedAsLayer(t *testing.T) {
	cases := []struct {
		name string
		ref  func(subject Image) string
		with func(builder ManifestBuilder, subject Image) ManifestBuilder
	}{
		{"cosign tag signature", func(subject Image) string {
			return "sha256-" + subject.Digest().Encoded() + ".sig"
		}, func(builder ManifestBuilder, subject Image) ManifestBuilder {
			return builder.Subject(subject.DescriptorRef())
		}},
		{"tagged image", func(Image) string {
			return "reuser"
		}, func(builder ManifestBuilder, _ Image) ManifestBuilder {
			return builder
		}},
	}

	for _, testCase := range cases {
		Convey("Given a tagged image and a "+testCase.name+" whose layer is that image's manifest", t, func() {
			subject := CreateImageWith().RandomLayers(1, 4096).RandomConfig().Build()
			reuser := testCase.with(CreateImageWith().LayerBlobs([][]byte{subject.ManifestDescriptor.Data}).
				EmptyConfig(), subject).Build()
			probe := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()

			// Room for the subject, the reuser's own manifest and config, and the probe's blobs, but
			// not for the probe's manifest: the probe only fits if the subject's blobs stopped counting.
			limit := int64(subject.Size()) + int64(len(reuser.ManifestDescriptor.Data)) +
				reuser.ConfigDescriptor.Size + probe.ConfigDescriptor.Size + 10 + 16

			baseURL, stop := startByteQuotaServer(t, limit)
			defer stop()

			So(UploadImage(subject, baseURL, "signed", "v1"), ShouldBeNil)
			So(pushImageStatus(t, baseURL, testCase.ref(subject), reuser), ShouldEqual, http.StatusCreated)

			So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusRequestEntityTooLarge)
		})
	}
}

// Deleting the last tag of a manifest that a tagged index lists keeps the manifest in storage
// (untagged in index.json and referenced by the index), and GC keeps its signature with it, so the
// signature must stay charged.
func TestRepoByteQuotaChargesSignatureOfIndexChildAfterItsTagIsRemoved(t *testing.T) {
	Convey("Given a signed manifest tagged directly and through a tagged index", t, func() {
		child := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		index := CreateMultiarchWith().Images([]Image{child}).Build()
		signature := CreateImageWith().RandomLayers(1, 4096).EmptyConfig().
			Subject(child.DescriptorRef()).Build()
		probe := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()

		// Room for the probe's blobs, but not its manifest: the probe only fits once the
		// signature stops counting.
		limit := int64(child.Size()) + index.IndexDescriptor.Size + int64(signature.Size()) +
			probe.ConfigDescriptor.Size + 10 + 16

		baseURL, stop := startByteQuotaServer(t, limit)
		defer stop()

		So(UploadImage(child, baseURL, "signed", "child"), ShouldBeNil)
		So(UploadMultiarchImage(index, baseURL, "signed", "index"), ShouldBeNil)
		So(pushImageStatus(t, baseURL, "sha256-"+child.Digest().Encoded()+".sig", signature),
			ShouldEqual, http.StatusCreated)
		So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusRequestEntityTooLarge)

		Convey("Removing the child's own tag leaves the signature charged", func() {
			resp, err := resty.R().Delete(baseURL + "/v2/signed/manifests/child")
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

			So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusRequestEntityTooLarge)
		})
	})
}

// Deleting the last tag of a manifest with a subject leaves it in storage, untagged, and GC keeps it
// as a referrer while the subject exists, so it must stay charged until it is deleted by digest.
// Otherwise pushing attachments under a tag and then untagging them stores bytes beyond maxRepoBytes.
func TestRepoByteQuotaChargesReferrerAfterItsLastTagIsRemoved(t *testing.T) {
	byTag := func(Image) string { return "attachment" }

	cases := []struct {
		name string
		ref  func(subject Image) string
		with func(builder ManifestBuilder) ManifestBuilder
	}{
		{"referrer", byTag, func(builder ManifestBuilder) ManifestBuilder {
			return builder.ArtifactType("application/vnd.example.sbom")
		}},
		{"notation signature", byTag, func(builder ManifestBuilder) ManifestBuilder {
			return builder.ArtifactType(zcommon.ArtifactTypeNotation)
		}},
		{"cosign referrer signature", byTag, func(builder ManifestBuilder) ManifestBuilder {
			return builder.ArtifactType(zcommon.ArtifactTypeCosign)
		}},
		{"referrer under a cosign signature tag", func(subject Image) string {
			return "sha256-" + subject.Digest().Encoded() + ".sig"
		}, func(builder ManifestBuilder) ManifestBuilder {
			return builder
		}},
	}

	for _, testCase := range cases {
		Convey("Given a tagged image and a "+testCase.name+" pushed under a tag", t, func() {
			subject := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
			attachment := testCase.with(CreateImageWith().RandomLayers(1, 4096).EmptyConfig().
				Subject(subject.DescriptorRef())).Build()
			probe := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()

			// Room for the probe's blobs, but not its manifest: the probe only fits once the
			// attachment stops counting.
			limit := int64(subject.Size()) + int64(attachment.Size()) + probe.ConfigDescriptor.Size + 10 + 16

			baseURL, stop := startByteQuotaServer(t, limit)
			defer stop()

			So(UploadImage(subject, baseURL, "signed", "v1"), ShouldBeNil)
			So(pushImageStatus(t, baseURL, testCase.ref(subject), attachment), ShouldEqual, http.StatusCreated)
			So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusRequestEntityTooLarge)

			resp, err := resty.R().Delete(baseURL + "/v2/signed/manifests/" + testCase.ref(subject))
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

			// Still stored, and still listed as a referrer of the subject.
			resp, err = resty.R().Get(baseURL + "/v2/signed/referrers/" + subject.DigestStr())
			So(err, ShouldBeNil)
			So(string(resp.Body()), ShouldContainSubstring, attachment.DigestStr())

			So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusRequestEntityTooLarge)

			Convey("Deleting it by digest frees its bytes", func() {
				resp, err := resty.R().Delete(baseURL + "/v2/signed/manifests/" + attachment.DigestStr())
				So(err, ShouldBeNil)
				So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

				So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusCreated)
			})
		})
	}
}

// A delete by digest removes a manifest under every tag. A tag-form signature also pushed
// under an ordinary tag must lose that tag in MetaDB too, or its blobs stay charged.
func TestRepoByteQuotaDigestDeleteOfSignatureDropsItsTags(t *testing.T) {
	Convey("Given a cosign tag signature also pushed under an ordinary tag", t, func() {
		subject := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		signature := CreateImageWith().RandomLayers(1, 4096).EmptyConfig().
			Subject(subject.DescriptorRef()).Build()
		probe := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		slack := probe.ConfigDescriptor.Size + 10 + 16

		baseURL, stop := startByteQuotaServer(t, int64(subject.Size())+int64(signature.Size())+slack)
		defer stop()

		So(UploadImage(subject, baseURL, "signed", "v1"), ShouldBeNil)
		So(pushImageStatus(t, baseURL, "sha256-"+subject.Digest().Encoded()+".sig", signature),
			ShouldEqual, http.StatusCreated)
		So(pushImageStatus(t, baseURL, "alias", signature), ShouldEqual, http.StatusCreated)
		So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusRequestEntityTooLarge)

		resp, err := resty.R().Delete(baseURL + "/v2/signed/manifests/" + signature.DigestStr())
		So(err, ShouldBeNil)
		So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

		resp, err = resty.R().Get(baseURL + "/v2/signed/tags/list")
		So(err, ShouldBeNil)
		So(string(resp.Body()), ShouldNotContainSubstring, "alias")

		So(pushImageStatus(t, baseURL, "probe", probe), ShouldEqual, http.StatusCreated)
	})
}

// TestRepoByteQuotaChargesSignaturePushedBeforeSubject covers the other push order: a
// signature whose subject is not tagged yet is not charged (like any untagged manifest, GC reclaims it per
// retention policy), but it must be charged once its subject is tagged, so the subject push is checked
// against both.
func TestRepoByteQuotaChargesSignaturePushedBeforeSubject(t *testing.T) {
	Convey("Given a cosign tag signature pushed before the image it signs", t, func() {
		subject := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		signature := CreateImageWith().RandomLayers(1, 4096).EmptyConfig().Build()
		ref := "sha256-" + subject.Digest().Encoded() + ".sig"

		// Each fits on its own, both together do not.
		baseURL, stop := startByteQuotaServer(t, int64(subject.Size())+int64(signature.Size())-1)
		defer stop()

		So(pushImageStatus(t, baseURL, ref, signature), ShouldEqual, http.StatusCreated)
		So(pushImageStatus(t, baseURL, "v1", subject), ShouldEqual, http.StatusRequestEntityTooLarge)

		Convey("Deleting the signature makes room for the subject", func() {
			resp, err := resty.R().Delete(baseURL + "/v2/signed/manifests/" + signature.DigestStr())
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

			So(pushImageStatus(t, baseURL, "v1", subject), ShouldEqual, http.StatusCreated)
		})
	})
}

// TestRepoByteQuotaRejectsUnderstatedDescriptorSize is the regression test for the size mechanism:
// maxRepoBytes charges the descriptor sizes in a manifest, so a manifest declaring
// less than a stored blob's size must be rejected rather than keep the whole blob for almost nothing.
func TestRepoByteQuotaRejectsUnderstatedDescriptorSize(t *testing.T) {
	Convey("Given an image whose manifest understates a blob size", t, func() {
		img := CreateImageWith().RandomLayers(1, 4096).RandomConfig().Build()
		baseURL, stop := startByteQuotaServer(t, int64(img.Size())+4096)
		defer stop()

		for _, understate := range []struct {
			name string
			set  func(manifest *ispec.Manifest)
		}{
			{"layer", func(manifest *ispec.Manifest) { manifest.Layers[0].Size = 1 }},
			{"config", func(manifest *ispec.Manifest) { manifest.Config.Size = 1 }},
		} {
			Convey("The "+understate.name+" size is checked against the stored blob", func() {
				lying := img
				manifest := img.Manifest
				manifest.Layers = append([]ispec.Descriptor{}, img.Manifest.Layers...)
				understate.set(&manifest)

				body, err := json.Marshal(manifest)
				So(err, ShouldBeNil)

				lying.ManifestDescriptor.Data = body

				for _, ref := range []string{"v1", godigest.FromBytes(body).String()} {
					So(pushImageStatus(t, baseURL, ref, lying), ShouldEqual, http.StatusBadRequest)
				}

				So(pushImageStatus(t, baseURL, "v1", img), ShouldEqual, http.StatusCreated)
			})
		}
	})
}

// A manifest may be pushed before a blob it references when that blob is allowed to be missing
// (here a non-distributable layer), so ValidateManifest cannot check the declared size then. The
// blob arriving later, by any route, must have the declared size: otherwise it is kept for the
// tagged manifest while charged at the declared size.
func TestRepoByteQuotaRejectsBlobArrivingAfterUnderstatingManifest(t *testing.T) {
	Convey("Given a tagged manifest that understates a blob pushed after it", t, func() {
		conf := config.New()
		conf.HTTP.Port = "0"
		conf.Storage.RootDirectory = t.TempDir()
		conf.Storage.MaxRepoBytes = 1 << 30
		conf.Storage.Dedupe = true
		conf.Storage.HydrateBlobOnRead = true // HEAD may link from the dedupe cache

		ctlrManager := test.NewControllerManager(api.NewController(conf))
		baseURL := ctlrManager.StartAndWait()

		defer ctlrManager.StopServer()

		const repo = "lying"

		base := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		So(UploadImage(base, baseURL, repo, "v1"), ShouldBeNil)

		blob := bytes.Repeat([]byte("x"), 4096)
		digest := godigest.FromBytes(blob)

		pushManifestWithForeignLayer := func(tag string, layer ispec.Descriptor) {
			manifest := base.Manifest
			manifest.Layers = []ispec.Descriptor{layer}

			body, err := json.Marshal(manifest)
			So(err, ShouldBeNil)

			resp, err := resty.R().SetHeader("Content-Type", ispec.MediaTypeImageManifest).SetBody(body).
				Put(baseURL + "/v2/" + repo + "/manifests/" + tag)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusCreated)
		}

		pushManifestWithForeignLayer("v2", ispec.Descriptor{
			MediaType: "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
			Digest:    digest,
			Size:      1,
		})

		blobInRepo := func() bool {
			resp, err := resty.R().Head(baseURL + "/v2/" + repo + "/blobs/" + digest.String())
			So(err, ShouldBeNil)

			return resp.StatusCode() == http.StatusOK
		}

		startSession := func() string {
			resp, err := resty.R().Post(baseURL + "/v2/" + repo + "/blobs/uploads/")
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

			return baseURL + resp.Header().Get("Location")
		}

		Convey("A monolithic POST is rejected", func() {
			resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").SetBody(blob).
				Post(baseURL + "/v2/" + repo + "/blobs/uploads/?digest=" + digest.String())
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusBadRequest)
			So(string(resp.Body()), ShouldContainSubstring, "SIZE_INVALID")
			So(blobInRepo(), ShouldBeFalse)
		})

		Convey("A session finished by a PUT with the body is rejected", func() {
			resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").SetBody(blob).
				SetQueryParam("digest", digest.String()).Put(startSession())
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusBadRequest)
			So(string(resp.Body()), ShouldContainSubstring, "SIZE_INVALID")
			So(blobInRepo(), ShouldBeFalse)
		})

		Convey("A session finished by an empty PUT after PATCH is rejected", func() {
			location := startSession()

			resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").SetBody(blob).
				Patch(location)
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)

			resp, err = resty.R().SetQueryParam("digest", digest.String()).Put(baseURL + resp.Header().Get("Location"))
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusBadRequest)
			So(string(resp.Body()), ShouldContainSubstring, "SIZE_INVALID")
			So(blobInRepo(), ShouldBeFalse)
		})

		Convey("A mount or HEAD from the dedupe cache does not link it", func() {
			// The blob is uploaded to another repo, which records no size for it.
			resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").SetBody(blob).
				Post(baseURL + "/v2/other/blobs/uploads/?digest=" + digest.String())
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusCreated)

			// HEAD with hydrateBlobOnRead would link it into the repo.
			So(blobInRepo(), ShouldBeFalse)

			// The mount falls back to a fresh upload session instead of linking.
			resp, err = resty.R().Post(baseURL + "/v2/" + repo + "/blobs/uploads/?mount=" + digest.String() +
				"&from=other")
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusAccepted)
			So(blobInRepo(), ShouldBeFalse)

			// HEAD also applies the recorded size to a blob already in the repo, so check the
			// filesystem: the refused HEAD and mount must not have linked the content at all.
			_, err = os.Stat(path.Join(conf.Storage.RootDirectory, repo, "blobs", digest.Algorithm().String(),
				digest.Encoded()))
			So(errors.Is(err, fs.ErrNotExist), ShouldBeTrue)
		})

		Convey("A recorded blob of the declared size is still accepted", func() {
			honest := []byte("honest-foreign-layer")
			honestDigest := godigest.FromBytes(honest)

			pushManifestWithForeignLayer("v3", ispec.Descriptor{
				MediaType: "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
				Digest:    honestDigest,
				Size:      int64(len(honest)),
			})

			resp, err := resty.R().SetHeader("Content-Type", "application/octet-stream").SetBody(honest).
				Post(baseURL + "/v2/" + repo + "/blobs/uploads/?digest=" + honestDigest.String())
			So(err, ShouldBeNil)
			So(resp.StatusCode(), ShouldEqual, http.StatusCreated)
		})
	})
}
