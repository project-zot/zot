package storage_test

import (
	"bytes"
	"context"
	_ "crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/distribution/distribution/v3/registry/storage/driver/factory"
	_ "github.com/distribution/distribution/v3/registry/storage/driver/gcs"
	_ "github.com/distribution/distribution/v3/registry/storage/driver/s3-aws"
	guuid "github.com/gofrs/uuid"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/redis/go-redis/v9"
	. "github.com/smartystreets/goconvey/convey"
	"gopkg.in/resty.v1"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	rediscfg "zotregistry.dev/zot/v2/pkg/api/config/redis"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	"zotregistry.dev/zot/v2/pkg/extensions/events"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/azure"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	storageCommon "zotregistry.dev/zot/v2/pkg/storage/common"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/gc"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	"zotregistry.dev/zot/v2/pkg/storage/s3"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	"zotregistry.dev/zot/v2/pkg/test/azurite"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
	tskip "zotregistry.dev/zot/v2/pkg/test/skip"
)

var trueVal bool = true //nolint: gochecknoglobals

var DeleteReferrers = config.ImageRetention{ //nolint: gochecknoglobals
	Delay: storageConstants.DefaultGCDelay,
	Policies: []config.RetentionPolicy{
		{
			Repositories:    []string{"**"},
			DeleteReferrers: true,
			DeleteUntagged:  &trueVal,
		},
	},
}

func TestCheckIsImageSignatureCosignTag(t *testing.T) {
	manifestBlob, err := json.Marshal(ispec.Manifest{})
	if err != nil {
		t.Fatal(err)
	}

	Convey("CheckIsImageSignature validates legacy cosign tags", t, func() {
		Convey("a short cosign-looking tag is not a signature", func() {
			isSignature, signatureType, digest, err := storage.CheckIsImageSignature(
				"repo", manifestBlob, "sha256-abc.sig")
			So(err, ShouldBeNil)
			So(isSignature, ShouldBeFalse)
			So(signatureType, ShouldBeEmpty)
			So(digest, ShouldBeEmpty)
		})

		Convey("an overlong cosign-looking tag is not a signature", func() {
			tag := "sha256-" + strings.Repeat("a", 65) + ".sig"
			isSignature, signatureType, digest, err := storage.CheckIsImageSignature("repo", manifestBlob, tag)
			So(err, ShouldBeNil)
			So(isSignature, ShouldBeFalse)
			So(signatureType, ShouldBeEmpty)
			So(digest, ShouldBeEmpty)
		})

		Convey("a non-hex digest of the expected length is not a signature", func() {
			tag := "sha256-" + strings.Repeat("z", 64) + ".sig"
			isSignature, signatureType, digest, err := storage.CheckIsImageSignature("repo", manifestBlob, tag)
			So(err, ShouldBeNil)
			So(isSignature, ShouldBeFalse)
			So(signatureType, ShouldBeEmpty)
			So(digest, ShouldBeEmpty)
		})

		Convey("a valid cosign tag identifies its signed manifest", func() {
			signedDigest := godigest.FromString("signed-image")
			tag := "sha256-" + signedDigest.Encoded() + ".sig"
			isSignature, signatureType, digest, err := storage.CheckIsImageSignature("repo", manifestBlob, tag)
			So(err, ShouldBeNil)
			So(isSignature, ShouldBeTrue)
			So(signatureType, ShouldEqual, storage.CosignType)
			So(digest, ShouldEqual, signedDigest)
		})
	})
}

func cleanupStorage(store storageTypes.Driver, name string) {
	if store != nil {
		_ = store.Delete(name)
	}
}

type createObjectStoreOpts struct {
	storageType   string
	rootDir       string
	cacheDir      string
	cacheType     string
	miniRedisAddr string
}

func createObjectsStore(options createObjectStoreOpts) (
	storageTypes.Driver, storageTypes.ImageStore, storageTypes.Cache, error,
) {
	var (
		cacheDriver storageTypes.Cache
		useRelPaths bool
	)

	log := zlog.NewTestLogger()

	if options.storageType == storageConstants.S3StorageDriverName ||
		options.storageType == storageConstants.AzureStorageDriverName {
		useRelPaths = false
	} else {
		useRelPaths = true
	}

	if options.cacheType == storageConstants.RedisDriverName {
		client, _ := rediscfg.GetRedisClient(map[string]any{"url": options.miniRedisAddr}, log)

		cacheDriver, _ = storage.Create("redis", cache.RedisDriverParameters{
			Client:      client,
			RootDir:     options.cacheDir,
			UseRelPaths: useRelPaths,
		}, log)
	} else {
		cacheDriver, _ = storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     options.cacheDir,
			Name:        "cache",
			UseRelPaths: useRelPaths,
		}, log)
	}

	metrics := monitoring.NewNopMetricServer()

	if options.storageType == storageConstants.AzureStorageDriverName {
		params := azurite.DriverParams(options.rootDir)
		// Mirror production: default the prefix and pass RootDir() ("/") into the image store
		// so the driver (not the image store) owns the rootdirectory prefix.
		storage.NormalizeRootDirectory(storageConstants.AzureStorageDriverName, params)

		azureDriver, err := factory.Create(context.Background(), storageConstants.AzureStorageDriverName, params)
		if err != nil {
			panic(err)
		}

		if err := azurite.EnsureContainer(); err != nil {
			panic(err)
		}

		imgStore := azure.NewImageStore(storage.RootDir(storageConstants.AzureStorageDriverName, params),
			options.cacheDir, true, false, log, metrics, nil, azureDriver, cacheDriver, nil, nil)

		return azure.New(azureDriver), imgStore, cacheDriver, nil
	}

	if options.storageType != storageConstants.S3StorageDriverName {
		storeDriver := local.New(true)

		imgStore := imagestore.NewImageStore(options.rootDir, options.cacheDir, true,
			true, log, metrics, nil, storeDriver, cacheDriver, nil, nil)

		return storeDriver, imgStore, cacheDriver, nil
	}

	bucket := "zot-storage-test"
	endpoint := os.Getenv("S3MOCK_ENDPOINT")
	storageDriverParams := map[string]any{
		"rootDir":        options.rootDir,
		"name":           "s3",
		"region":         "us-east-2",
		"bucket":         bucket,
		"regionendpoint": endpoint,
		"accesskey":      "minioadmin",
		"secretkey":      "minioadmin",
		"secure":         false,
		"skipverify":     false,
		"forcepathstyle": true,
	}

	storeName := fmt.Sprintf("%v", storageDriverParams["name"])

	s3Driver, err := factory.Create(context.Background(), storeName, storageDriverParams)
	if err != nil {
		panic(err)
	}

	// create bucket if it doesn't exists
	_, err = resty.R().Put("http://" + endpoint + "/" + bucket)
	if err != nil {
		panic(err)
	}

	imgStore := s3.NewImageStore(options.rootDir, options.cacheDir, true, false, log,
		metrics, nil, s3Driver, cacheDriver, nil, nil)

	return s3.New(s3Driver), imgStore, cacheDriver, err
}

// newLocalImageStoreWithEventRecorder builds a filesystem-backed image store for tests with a non-nil
// events.Recorder.
func newLocalImageStoreWithEventRecorder(t *testing.T, recorder events.Recorder) storageTypes.ImageStore {
	t.Helper()

	return newLocalImageStoreWithEventRecorderAndLinter(t, recorder, nil)
}

// newLocalImageStoreWithEventRecorderAndLinter builds a filesystem-backed image store with an optional
// events.Recorder and an optional linter (nil disables linting).
func newLocalImageStoreWithEventRecorderAndLinter(t *testing.T, recorder events.Recorder,
	linter storageCommon.Lint,
) storageTypes.ImageStore {
	t.Helper()

	cacheDir := t.TempDir()
	rootDir := t.TempDir()
	log := zlog.NewTestLogger()

	cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
		RootDir:     cacheDir,
		Name:        "cache",
		UseRelPaths: true,
	}, log)
	if err != nil {
		t.Fatal(err)
	}

	storeDriver := local.New(true)
	metrics := monitoring.NewNopMetricServer()

	return imagestore.NewImageStore(rootDir, cacheDir, true, true, log, metrics, linter,
		storeDriver, cacheDriver, nil, recorder)
}

// newLocalImageStoreWithDriver builds a filesystem-backed image store for tests with a configurable
// storage driver (nil means local.New(true)). The returned cleanup is a no-op retained for call-site compatibility.
func newLocalImageStoreWithDriver(t *testing.T, storeDriver storageTypes.Driver) (
	string, storageTypes.ImageStore, func(),
) {
	t.Helper()

	rootDir := t.TempDir()
	log := zlog.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()
	cleanup := func() {}

	cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
		RootDir:     rootDir,
		Name:        "cache",
		UseRelPaths: true,
	}, log)
	if err != nil {
		t.Fatal(err)
	}

	if storeDriver == nil {
		storeDriver = local.New(true)
	}

	imgStore := imagestore.NewImageStore(rootDir, rootDir, true, true, log, metrics, nil,
		storeDriver, cacheDriver, nil, nil)
	if imgStore == nil {
		t.Fatal("NewImageStore returned nil")
	}

	return rootDir, imgStore, cleanup
}

//nolint:gochecknoglobals
var testCases = []struct {
	testCaseName string
	storageType  string
	cacheType    string
}{
	{
		testCaseName: "S3APIs_BoltDB",
		storageType:  storageConstants.S3StorageDriverName,
		cacheType:    storageConstants.BoltdbName,
	},
	{
		testCaseName: "FileSystemAPIs_BoltDB",
		storageType:  storageConstants.LocalStorageDriverName,
		cacheType:    storageConstants.BoltdbName,
	},
	{
		testCaseName: "S3APIs_Redis",
		storageType:  storageConstants.S3StorageDriverName,
		cacheType:    storageConstants.RedisDriverName,
	},
	{
		testCaseName: "FileSystemAPIs_Redis",
		storageType:  storageConstants.LocalStorageDriverName,
		cacheType:    storageConstants.RedisDriverName,
	},
	{
		testCaseName: "AzureAPIs_BoltDB",
		storageType:  storageConstants.AzureStorageDriverName,
		cacheType:    storageConstants.BoltdbName,
	},
	{
		testCaseName: "AzureAPIs_Redis",
		storageType:  storageConstants.AzureStorageDriverName,
		cacheType:    storageConstants.RedisDriverName,
	},
}

func TestStorageNew(t *testing.T) {
	Convey("New fail", t, func() {
		// store name is wrong
		conf := config.New()
		conf.Storage.RootDirectory = "dir"
		conf.Storage.StorageDriver = map[string]any{}

		_, err := storage.New(conf, nil, nil, zlog.NewTestLogger(), nil)
		So(err, ShouldNotBeNil)
	})
}

// TestStorageNewDefaultStoreCreateFails covers the nil-check guards around the image-store
// constructors: imagestore.NewImageStore returns nil (not an error) when it can't create its
// root dir, so New/getSubStore must translate that into ErrDefaultImgStoreCreate/
// ErrSubpathImgStoreCreate instead of handing callers a nil ImageStore.
func TestStorageNewDefaultStoreCreateFails(t *testing.T) {
	Convey("New returns ErrDefaultImgStoreCreate when the root dir can't be created", t, func() {
		// A regular file as an ancestor of RootDirectory makes MkdirAll fail with ENOTDIR,
		// regardless of the test process' privileges (unlike permission-bit failures).
		blocker := filepath.Join(t.TempDir(), "blocker")
		So(os.WriteFile(blocker, []byte(""), 0o600), ShouldBeNil)

		conf := config.New()
		conf.Storage.RootDirectory = filepath.Join(blocker, "root")

		_, err := storage.New(conf, nil, nil, zlog.NewTestLogger(), nil)
		So(err, ShouldEqual, zerr.ErrDefaultImgStoreCreate)
	})
}

func TestGetSubStoreCreateFails(t *testing.T) {
	Convey("getSubStore returns ErrSubpathImgStoreCreate when a subpath root dir can't be created", t, func() {
		blocker := filepath.Join(t.TempDir(), "blocker")
		So(os.WriteFile(blocker, []byte(""), 0o600), ShouldBeNil)

		conf := &config.Config{
			Storage: config.GlobalStorageConfig{
				StorageConfig: config.StorageConfig{RootDirectory: t.TempDir()},
				SubPaths: map[string]config.StorageConfig{
					"a/": {RootDirectory: filepath.Join(blocker, "sub")},
				},
			},
		}

		_, err := storage.New(conf, nil, nil, zlog.NewTestLogger(), nil)
		So(errors.Is(err, zerr.ErrSubpathImgStoreCreate), ShouldBeTrue)
	})
}

func TestGetSubStoreCacheErrorDoesNotLogSecrets(t *testing.T) {
	Convey("a subpath cache driver failure does not log storage or cache credentials", t, func() {
		const (
			storageSecret = "s3-secret-value"
			redisSecret   = "redis-secret-pass"
		)

		conf := &config.Config{
			Storage: config.GlobalStorageConfig{
				StorageConfig: config.StorageConfig{RootDirectory: t.TempDir()},
				SubPaths: map[string]config.StorageConfig{
					"a/": {
						RootDirectory: "/zot-sub",
						RemoteCache:   true,
						StorageDriver: map[string]any{
							"name":           "s3",
							"region":         "us-east-2",
							"bucket":         "zot-storage-test",
							"regionendpoint": "http://127.0.0.1:1",
							"accesskey":      "s3-access-key",
							"secretkey":      storageSecret,
							"secure":         false,
							"forcepathstyle": true,
						},
						CacheDriver: map[string]any{
							"name": "redis",
							// nothing listens here, so the redis ping fails
							"url": "redis://user:" + redisSecret + "@127.0.0.1:1",
						},
					},
				},
			},
		}

		var logBuf bytes.Buffer

		_, err := storage.New(conf, nil, nil, zlog.NewLoggerWithWriter("debug", &logBuf), nil)
		So(err, ShouldNotBeNil)
		So(logBuf.String(), ShouldContainSubstring, "failed to create storage driver")
		So(logBuf.String(), ShouldNotContainSubstring, storageSecret)
		So(logBuf.String(), ShouldNotContainSubstring, redisSecret)
	})
}

// TestPutImageManifestExtraTagsAndEvents covers extra-tag digest pushes, index updates, and ImageUpdated events.
// One Convey uses createObjectsStore (nil recorder); the rest use newLocalImageStoreWithEventRecorder.
func TestPutImageManifestExtraTagsAndEvents(t *testing.T) {
	countUntaggedIndexEntriesForDigest := func(t *testing.T, imgStore storageTypes.ImageStore, repo string,
		dgst godigest.Digest,
	) int {
		t.Helper()

		raw, err := imgStore.GetIndexContent(repo)
		So(err, ShouldBeNil)

		var idx ispec.Index

		err = json.Unmarshal(raw, &idx)
		So(err, ShouldBeNil)

		n := 0

		for _, m := range idx.Manifests {
			if m.Digest.String() != dgst.String() {
				continue
			}

			if _, ok := m.Annotations[ispec.AnnotationRefName]; !ok {
				n++
			}
		}

		return n
	}

	// Uses createObjectsStore (nil event recorder); all other Conveys use newLocalImageStoreWithEventRecorder.
	Convey("non-digest path reference with extraTags returns ErrBadManifest", t, func() {
		cacheDir := t.TempDir()

		opts := createObjectStoreOpts{
			rootDir:     cacheDir,
			cacheDir:    cacheDir,
			cacheType:   storageConstants.BoltdbName,
			storageType: storageConstants.LocalStorageDriverName,
		}

		_, imgStore, _, err := createObjectsStore(opts)
		So(err, ShouldBeNil)

		repo := "badtagquery"

		cblob, cdigest := GetRandomImageConfig()
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("layer")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(layerBytes), layerDigest)
		So(err, ShouldBeNil)

		manifest := ispec.Manifest{SchemaVersion: 2}
		manifest.Config = ispec.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cdigest,
			Size:      int64(len(cblob)),
		}
		manifest.Layers = []ispec.Descriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: layerDigest, Size: int64(len(layerBytes))},
		}

		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, "1.0", ispec.MediaTypeImageManifest, manifestBuf,
			[]string{"extra"})
		So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
	})

	Convey("digest push with multiple extra tags applies tags, emits ImageUpdated per tag, idempotent replay", t, func() {
		eventCapture := &mocks.EventRecorderMock{}
		imgStore := newLocalImageStoreWithEventRecorder(t, eventCapture)

		repo := "mquery"

		cblob, cdigest := GetRandomImageConfig()
		_, _, err := imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("layer-bytes")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(layerBytes), layerDigest)
		So(err, ShouldBeNil)

		manifest := ispec.Manifest{SchemaVersion: 2}
		manifest.Config = ispec.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cdigest,
			Size:      int64(len(cblob)),
		}
		manifest.Layers = []ispec.Descriptor{
			{
				MediaType: "application/vnd.oci.image.layer.v1.tar",
				Digest:    layerDigest,
				Size:      int64(len(layerBytes)),
			},
		}

		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		manifestDigest := godigest.FromBytes(manifestBuf)
		extraTags := []string{"v1.2.3", "v1.2", "latest"}

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, extraTags)
		So(err, ShouldBeNil)

		tags, err := imgStore.GetImageTags(repo)
		So(err, ShouldBeNil)

		for _, qt := range extraTags {
			So(slices.Contains(tags, qt), ShouldBeTrue)
		}

		eventCapture.Lock()
		So(len(eventCapture.ImageUpdatedCalls), ShouldEqual, 3)

		wantRefs := map[string]struct{}{"v1.2.3": {}, "v1.2": {}, "latest": {}}

		for _, imageUpd := range eventCapture.ImageUpdatedCalls {
			So(imageUpd.Name, ShouldEqual, repo)
			So(imageUpd.Digest, ShouldEqual, manifestDigest.String())
			So(imageUpd.MediaType, ShouldEqual, ispec.MediaTypeImageManifest)
			So(imageUpd.Manifest, ShouldEqual, string(manifestBuf))
			_, ok := wantRefs[imageUpd.Reference]
			So(ok, ShouldBeTrue)

			delete(wantRefs, imageUpd.Reference)
		}

		So(len(wantRefs), ShouldEqual, 0)
		eventCapture.Unlock()

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, extraTags)
		So(err, ShouldBeNil)

		eventCapture.Lock()
		So(len(eventCapture.ImageUpdatedCalls), ShouldEqual, 3)
		eventCapture.Unlock()
	})

	Convey("digest push then digest+tags removes untagged index row for that digest", t, func() {
		eventCapture := &mocks.EventRecorderMock{}
		imgStore := newLocalImageStoreWithEventRecorder(t, eventCapture)

		repo := "strip-untagged"

		cblob, cdigest := GetRandomImageConfig()
		_, _, err := imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("layer-strip")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(layerBytes), layerDigest)
		So(err, ShouldBeNil)

		manifest := ispec.Manifest{SchemaVersion: 2}
		manifest.Config = ispec.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cdigest,
			Size:      int64(len(cblob)),
		}
		manifest.Layers = []ispec.Descriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: layerDigest, Size: int64(len(layerBytes))},
		}

		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		manifestDigest := godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldBeNil)

		eventCapture.Lock()
		So(len(eventCapture.ImageUpdatedCalls), ShouldEqual, 1)
		So(eventCapture.ImageUpdatedCalls[0].Name, ShouldEqual, repo)
		So(eventCapture.ImageUpdatedCalls[0].Reference, ShouldEqual, manifestDigest.String())
		So(eventCapture.ImageUpdatedCalls[0].Digest, ShouldEqual, manifestDigest.String())
		eventCapture.Unlock()

		So(countUntaggedIndexEntriesForDigest(t, imgStore, repo, manifestDigest), ShouldEqual, 1)

		extraTags := []string{"after-tag"}

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, extraTags)
		So(err, ShouldBeNil)

		eventCapture.Lock()
		So(len(eventCapture.ImageUpdatedCalls), ShouldEqual, 2)
		So(eventCapture.ImageUpdatedCalls[1].Reference, ShouldEqual, "after-tag")
		So(eventCapture.ImageUpdatedCalls[1].Digest, ShouldEqual, manifestDigest.String())
		eventCapture.Unlock()

		So(countUntaggedIndexEntriesForDigest(t, imgStore, repo, manifestDigest), ShouldEqual, 0)

		tags, err := imgStore.GetImageTags(repo)
		So(err, ShouldBeNil)
		So(slices.Contains(tags, "after-tag"), ShouldBeTrue)
	})

	Convey("digest push with tag subset is no-op for index and events; new tag adds one event", t, func() {
		eventCapture := &mocks.EventRecorderMock{}
		imgStore := newLocalImageStoreWithEventRecorder(t, eventCapture)

		repo := "tag-subset"

		cblob, cdigest := GetRandomImageConfig()
		_, _, err := imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("layer-subset")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(layerBytes), layerDigest)
		So(err, ShouldBeNil)

		manifest := ispec.Manifest{SchemaVersion: 2}
		manifest.Config = ispec.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cdigest,
			Size:      int64(len(cblob)),
		}
		manifest.Layers = []ispec.Descriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: layerDigest, Size: int64(len(layerBytes))},
		}

		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		manifestDigest := godigest.FromBytes(manifestBuf)
		firstTags := []string{"tag-a", "tag-b", "tag-c"}

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, firstTags)
		So(err, ShouldBeNil)

		tags, err := imgStore.GetImageTags(repo)
		So(err, ShouldBeNil)

		for _, qt := range firstTags {
			So(slices.Contains(tags, qt), ShouldBeTrue)
		}

		eventCapture.Lock()
		So(len(eventCapture.ImageUpdatedCalls), ShouldEqual, 3)
		eventCapture.Unlock()

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, []string{"tag-b"})
		So(err, ShouldBeNil)

		tags, err = imgStore.GetImageTags(repo)
		So(err, ShouldBeNil)

		for _, qt := range firstTags {
			So(slices.Contains(tags, qt), ShouldBeTrue)
		}

		eventCapture.Lock()
		So(len(eventCapture.ImageUpdatedCalls), ShouldEqual, 3)
		eventCapture.Unlock()

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, []string{"tag-d"})
		So(err, ShouldBeNil)

		tags, err = imgStore.GetImageTags(repo)
		So(err, ShouldBeNil)
		So(slices.Contains(tags, "tag-d"), ShouldBeTrue)

		for _, qt := range firstTags {
			So(slices.Contains(tags, qt), ShouldBeTrue)
		}

		eventCapture.Lock()
		So(len(eventCapture.ImageUpdatedCalls), ShouldEqual, 4)
		So(eventCapture.ImageUpdatedCalls[3].Reference, ShouldEqual, "tag-d")
		So(eventCapture.ImageUpdatedCalls[3].Digest, ShouldEqual, manifestDigest.String())
		So(eventCapture.ImageUpdatedCalls[3].Manifest, ShouldEqual, string(manifestBuf))
		eventCapture.Unlock()
	})
}

// TestTagOverwriteRetainsDigestAccess covers issue #4444: overwriting the last tag that
// references a digest must leave that digest pullable (same as delete-by-tag).
func TestTagOverwriteRetainsDigestAccess(t *testing.T) {
	Convey("last tag overwrite keeps previous single-arch digest pullable", t, func() {
		rootDir := t.TempDir()
		log := zlog.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		imgStore := local.NewImageStore(rootDir, false, true, log, metrics, nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imgStore}

		repo := "myimage"
		tag := "tag1"

		first := CreateRandomImage()
		So(WriteImageToFileSystem(first, repo, tag, storeController), ShouldBeNil)
		firstDigest := first.Digest()

		_, _, _, err := imgStore.GetImageManifest(repo, firstDigest.String())
		So(err, ShouldBeNil)

		second := CreateRandomImage()
		So(WriteImageToFileSystem(second, repo, tag, storeController), ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest(repo, firstDigest.String())
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest(repo, tag)
		So(err, ShouldBeNil)

		raw, err := imgStore.GetIndexContent(repo)
		So(err, ShouldBeNil)

		var idx ispec.Index
		So(json.Unmarshal(raw, &idx), ShouldBeNil)

		untaggedOld := 0

		for _, manifest := range idx.Manifests {
			if manifest.Digest != firstDigest {
				continue
			}

			_, hasTag := manifest.Annotations[ispec.AnnotationRefName]
			if !hasTag {
				untaggedOld++
			}
		}
		So(untaggedOld, ShouldEqual, 1)
	})

	Convey("last tag overwrite keeps previous multi-arch index and platform digests pullable", t, func() {
		rootDir := t.TempDir()
		log := zlog.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		imgStore := local.NewImageStore(rootDir, false, true, log, metrics, nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imgStore}

		repo := "multi"
		tag := "latest"

		first := CreateRandomMultiarch()
		So(WriteMultiArchImageToFileSystem(first, repo, tag, storeController), ShouldBeNil)
		firstIndexDigest := first.Digest()

		_, _, _, err := imgStore.GetImageManifest(repo, firstIndexDigest.String())
		So(err, ShouldBeNil)

		for _, img := range first.Images {
			_, _, _, err = imgStore.GetImageManifest(repo, img.DigestStr())
			So(err, ShouldBeNil)
		}

		second := CreateRandomMultiarch()
		So(WriteMultiArchImageToFileSystem(second, repo, tag, storeController), ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest(repo, firstIndexDigest.String())
		So(err, ShouldBeNil)

		for _, img := range first.Images {
			_, _, _, err = imgStore.GetImageManifest(repo, img.DigestStr())
			So(err, ShouldBeNil)
		}
	})

	Convey("overwrite when another tag still references old digest does not add untagged duplicate", t, func() {
		rootDir := t.TempDir()
		log := zlog.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		imgStore := local.NewImageStore(rootDir, false, true, log, metrics, nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imgStore}

		repo := "shared"
		image := CreateRandomImage()
		So(WriteImageToFileSystem(image, repo, "keep", storeController), ShouldBeNil)
		So(WriteImageToFileSystem(image, repo, "move", storeController), ShouldBeNil)

		replacement := CreateRandomImage()
		So(WriteImageToFileSystem(replacement, repo, "move", storeController), ShouldBeNil)

		_, _, _, err := imgStore.GetImageManifest(repo, image.DigestStr())
		So(err, ShouldBeNil)

		raw, err := imgStore.GetIndexContent(repo)
		So(err, ShouldBeNil)

		var idx ispec.Index
		So(json.Unmarshal(raw, &idx), ShouldBeNil)

		entriesForOld := 0
		untaggedForOld := 0

		for _, manifest := range idx.Manifests {
			if manifest.Digest != image.Digest() {
				continue
			}

			entriesForOld++
			if _, hasTag := manifest.Annotations[ispec.AnnotationRefName]; !hasTag {
				untaggedForOld++
			}
		}
		So(entriesForOld, ShouldEqual, 1)
		So(untaggedForOld, ShouldEqual, 0)
	})
}

func TestDeleteImageManifestEvents(t *testing.T) {
	Convey("delete by tag emits ImageDeleted with manifest digest and tag reference", t, func() {
		eventCapture := &mocks.EventRecorderMock{}
		imgStore := newLocalImageStoreWithEventRecorder(t, eventCapture)

		repo := "delrepo"
		tag := "v1"

		cblob, cdigest := GetRandomImageConfig()
		_, _, err := imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("layer-del")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(layerBytes), layerDigest)
		So(err, ShouldBeNil)

		manifest := ispec.Manifest{SchemaVersion: 2}
		manifest.Config = ispec.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cdigest,
			Size:      int64(len(cblob)),
		}
		manifest.Layers = []ispec.Descriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: layerDigest, Size: int64(len(layerBytes))},
		}

		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, tag,
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldBeNil)

		err = imgStore.DeleteImageManifest(context.Background(), repo, tag, false)
		So(err, ShouldBeNil)

		eventCapture.Lock()
		So(len(eventCapture.ImageDeletedCalls), ShouldEqual, 1)
		So(eventCapture.ImageDeletedCalls[0].Name, ShouldEqual, repo)
		So(eventCapture.ImageDeletedCalls[0].Reference, ShouldEqual, tag)
		So(eventCapture.ImageDeletedCalls[0].Digest, ShouldEqual, manifestDigest.String())
		So(eventCapture.ImageDeletedCalls[0].MediaType, ShouldEqual, ispec.MediaTypeImageManifest)
		eventCapture.Unlock()
	})

	Convey("delete by digest emits ImageDeleted with digest reference", t, func() {
		eventCapture := &mocks.EventRecorderMock{}
		imgStore := newLocalImageStoreWithEventRecorder(t, eventCapture)

		repo := "delrepo-digest"

		cblob, cdigest := GetRandomImageConfig()
		_, _, err := imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("layer-del-d")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(layerBytes), layerDigest)
		So(err, ShouldBeNil)

		manifest := ispec.Manifest{SchemaVersion: 2}
		manifest.Config = ispec.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cdigest,
			Size:      int64(len(cblob)),
		}
		manifest.Layers = []ispec.Descriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: layerDigest, Size: int64(len(layerBytes))},
		}

		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldBeNil)

		err = imgStore.DeleteImageManifest(context.Background(), repo, manifestDigest.String(), false)
		So(err, ShouldBeNil)

		eventCapture.Lock()
		So(len(eventCapture.ImageDeletedCalls), ShouldEqual, 1)
		So(eventCapture.ImageDeletedCalls[0].Name, ShouldEqual, repo)
		So(eventCapture.ImageDeletedCalls[0].Reference, ShouldEqual, manifestDigest.String())
		So(eventCapture.ImageDeletedCalls[0].Digest, ShouldEqual, manifestDigest.String())
		eventCapture.Unlock()
	})

	Convey("delete of missing reference does not emit ImageDeleted", t, func() {
		eventCapture := &mocks.EventRecorderMock{}
		imgStore := newLocalImageStoreWithEventRecorder(t, eventCapture)

		repo := "delrepo-missing"

		cblob, cdigest := GetRandomImageConfig()
		_, _, err := imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("layer-missing")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(layerBytes), layerDigest)
		So(err, ShouldBeNil)

		manifest := ispec.Manifest{SchemaVersion: 2}
		manifest.Config = ispec.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cdigest,
			Size:      int64(len(cblob)),
		}
		manifest.Layers = []ispec.Descriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: layerDigest, Size: int64(len(layerBytes))},
		}

		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, "real",
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldBeNil)

		err = imgStore.DeleteImageManifest(context.Background(), repo, "missing", false)
		So(err, ShouldNotBeNil)

		eventCapture.Lock()
		So(len(eventCapture.ImageDeletedCalls), ShouldEqual, 0)
		eventCapture.Unlock()
	})
}

func TestImageLintFailedEvents(t *testing.T) {
	failingLinter := &mocks.MockedLint{
		LintFn: func(repo string, manifestDigest godigest.Digest, imageStore storageTypes.ImageStore) (bool, error) {
			return false, nil
		},
	}

	buildManifest := func(t *testing.T, imgStore storageTypes.ImageStore, repo string) ([]byte, godigest.Digest) {
		t.Helper()

		cblob, cdigest := GetRandomImageConfig()
		_, _, err := imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("layer-lint")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(layerBytes), layerDigest)
		So(err, ShouldBeNil)

		manifest := ispec.Manifest{SchemaVersion: 2}
		manifest.Config = ispec.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cdigest,
			Size:      int64(len(cblob)),
		}
		manifest.Layers = []ispec.Descriptor{
			{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: layerDigest, Size: int64(len(layerBytes))},
		}

		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		return manifestBuf, godigest.FromBytes(manifestBuf)
	}

	Convey("tag push that fails lint emits ImageLintFailed for the tag reference", t, func() {
		eventCapture := &mocks.EventRecorderMock{}
		imgStore := newLocalImageStoreWithEventRecorderAndLinter(t, eventCapture, failingLinter)

		repo := "lintrepo"
		manifestBuf, manifestDigest := buildManifest(t, imgStore, repo)

		_, _, err := imgStore.PutImageManifest(context.Background(), repo, "v1",
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldNotBeNil)

		eventCapture.Lock()
		So(len(eventCapture.ImageLintFailedCalls), ShouldEqual, 1)
		So(eventCapture.ImageLintFailedCalls[0].Name, ShouldEqual, repo)
		So(eventCapture.ImageLintFailedCalls[0].Reference, ShouldEqual, "v1")
		So(eventCapture.ImageLintFailedCalls[0].Digest, ShouldEqual, manifestDigest.String())
		So(eventCapture.ImageLintFailedCalls[0].MediaType, ShouldEqual, ispec.MediaTypeImageManifest)
		eventCapture.Unlock()
	})

	Convey("digest push with extra tags that fails lint emits a single ImageLintFailed", t, func() {
		eventCapture := &mocks.EventRecorderMock{}
		imgStore := newLocalImageStoreWithEventRecorderAndLinter(t, eventCapture, failingLinter)

		repo := "lintrepo-multi"
		manifestBuf, manifestDigest := buildManifest(t, imgStore, repo)

		extraTags := []string{"a", "b"}

		_, _, err := imgStore.PutImageManifest(context.Background(), repo, manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, extraTags)
		So(err, ShouldNotBeNil)

		eventCapture.Lock()
		// lint is a property of the manifest, not the tag(s), so only one event is emitted.
		So(len(eventCapture.ImageLintFailedCalls), ShouldEqual, 1)
		So(eventCapture.ImageLintFailedCalls[0].Name, ShouldEqual, repo)
		So(eventCapture.ImageLintFailedCalls[0].Digest, ShouldEqual, manifestDigest.String())
		So(eventCapture.ImageLintFailedCalls[0].Reference, ShouldEqual, extraTags[0])
		eventCapture.Unlock()
	})
}

func TestGetAllDedupeReposCandidates(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			var imgStore storageTypes.ImageStore

			cacheDir := t.TempDir()

			opts := createObjectStoreOpts{
				rootDir:     cacheDir,
				cacheDir:    cacheDir,
				cacheType:   testcase.cacheType,
				storageType: testcase.storageType,
			}

			if testcase.cacheType == storageConstants.RedisDriverName {
				miniRedis := miniredis.RunT(t)
				opts.miniRedisAddr = "redis://" + miniRedis.Addr()
				defer DumpKeys(t, opts.miniRedisAddr)
			}

			switch testcase.storageType {
			case storageConstants.S3StorageDriverName:
				tskip.SkipS3(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir := path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				var store storageTypes.Driver

				store, imgStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(store, testDir)
			case storageConstants.AzureStorageDriverName:
				tskip.SkipAzure(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir := path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				var store storageTypes.Driver

				store, imgStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(store, "/")
			default:
				_, imgStore, _, _ = createObjectsStore(opts)
			}

			Convey("Push repos with deduped blobs", t, func(c C) {
				repoNames := []string{
					"first",
					"second",
					"repo/a",
					"repo/a/b/c/d/e/f",
					"repo/repo-b/cache",
					"foo/bar/baz",
					"myblobs/foo/bar/cache",
					"myblobs",
					"myblobs/foo",
				}

				storeController := storage.StoreController{DefaultStore: imgStore}

				image := CreateRandomImage()

				for _, repoName := range repoNames {
					err := WriteImageToFileSystem(image, repoName, tag, storeController)
					So(err, ShouldBeNil)
				}

				randomBlobDigest := image.Manifest.Layers[0].Digest

				repos, err := imgStore.GetAllDedupeReposCandidates(randomBlobDigest)
				So(err, ShouldBeNil)
				slices.Sort(repoNames)
				slices.Sort(repos)
				So(repoNames, ShouldResemble, repos)
			})

			Convey("A digest with no cached blob returns no candidates and no error", t, func(c C) {
				// A cache miss is the normal case for a not-yet-cached blob (e.g. the
				// first push of a new blob, or a cross-repo mount check during a push).
				// It must surface as "no dedupe/mount candidates", NOT as an error the
				// caller logs as "unexpected error".
				uncachedDigest := godigest.FromBytes([]byte("blob that was never pushed to any repo"))

				repos, err := imgStore.GetAllDedupeReposCandidates(uncachedDigest)
				So(err, ShouldBeNil)
				So(repos, ShouldBeEmpty)
			})
		})
	}
}

func TestStorageAPIs(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			var imgStore storageTypes.ImageStore

			cacheDir := t.TempDir()

			opts := createObjectStoreOpts{
				rootDir:     cacheDir,
				cacheDir:    cacheDir,
				cacheType:   testcase.cacheType,
				storageType: testcase.storageType,
			}

			if testcase.cacheType == storageConstants.RedisDriverName {
				miniRedis := miniredis.RunT(t)
				opts.miniRedisAddr = "redis://" + miniRedis.Addr()
				defer DumpKeys(t, opts.miniRedisAddr)
			}

			switch testcase.storageType {
			case storageConstants.S3StorageDriverName:
				tskip.SkipS3(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir := path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				var store storageTypes.Driver

				store, imgStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(store, testDir)
			case storageConstants.AzureStorageDriverName:
				tskip.SkipAzure(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir := path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				var store storageTypes.Driver

				store, imgStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(store, "/")
			default:
				_, imgStore, _, _ = createObjectsStore(opts)
			}

			Convey("Repo layout", t, func(c C) {
				repoName := "test"

				Convey("Get all blobs from repo without initialization", func() {
					allBlobs, err := imgStore.GetAllBlobs(repoName)
					So(err, ShouldBeNil)
					So(allBlobs, ShouldBeEmpty)

					ok := imgStore.DirExists(path.Join(imgStore.RootDir(), repoName))
					So(ok, ShouldBeFalse)
				})

				Convey("Validate repo without initialization", func() {
					v, err := imgStore.ValidateRepo(repoName)
					So(v, ShouldEqual, false)
					So(err, ShouldNotBeNil)

					ok := imgStore.DirExists(path.Join(imgStore.RootDir(), repoName))
					So(ok, ShouldBeFalse)
				})

				Convey("Initialize repo", func() {
					err := imgStore.InitRepo(context.Background(), repoName)
					So(err, ShouldBeNil)

					ok := imgStore.DirExists(path.Join(imgStore.RootDir(), repoName))
					So(ok, ShouldBeTrue)

					storeController := storage.StoreController{}
					storeController.DefaultStore = imgStore
					So(storeController.GetImageStore("test"), ShouldResemble, imgStore)
				})

				Convey("Validate repo", func() {
					repos, err := imgStore.ValidateRepo(repoName)
					So(err, ShouldBeNil)
					So(repos, ShouldEqual, true)
				})

				Convey("Get repos", func() {
					repos, err := imgStore.GetRepositories()
					So(err, ShouldBeNil)
					So(repos, ShouldNotBeEmpty)

					repos, more, err := imgStore.GetNextRepositories("", -1, func(repo string) (bool, error) {
						return true, nil
					})

					So(more, ShouldBeFalse)
					So(err, ShouldBeNil)
					So(repos, ShouldNotBeEmpty)
				})

				Convey("Get image tags", func() {
					v, err := imgStore.GetImageTags("test")
					So(err, ShouldBeNil)
					So(v, ShouldBeEmpty)
				})

				Convey("Full blob upload unavailable algorithm", func() {
					body := []byte("this blob will be hashed using an unavailable hashing algorithm")
					buf := bytes.NewBuffer(body)
					digest := godigest.Digest("md5:8114c3f59ef9dcf737410e0f4b00a154")
					upload, n, err := imgStore.FullBlobUpload(context.Background(), "test", buf, digest)
					So(err, ShouldEqual, godigest.ErrDigestUnsupported)
					So(n, ShouldEqual, -1)
					So(upload, ShouldEqual, "")

					// Check no blobs are returned and there are no errors
					// if other paths for different algorithms are missing
					digests, err := imgStore.GetAllBlobs("test")
					So(err, ShouldBeNil)
					So(digests, ShouldBeEmpty)
				})

				Convey("Full blob upload", func() {
					body := []byte("this is a blob")
					buf := bytes.NewBuffer(body)
					digest := godigest.FromBytes(body)
					upload, n, err := imgStore.FullBlobUpload(context.Background(), "test", buf, digest)
					So(err, ShouldBeNil)
					So(n, ShouldEqual, len(body))
					So(upload, ShouldNotBeEmpty)

					err = imgStore.VerifyBlobDigestValue("test", digest)
					So(err, ShouldBeNil)

					// Check the blob is returned and there are no errors
					// if other paths for different algorithms are missing
					digests, err := imgStore.GetAllBlobs("test")
					So(err, ShouldBeNil)
					So(digests, ShouldContain, digest)
					So(len(digests), ShouldEqual, 1)
				})

				Convey("Full blob upload sha512", func() {
					body := []byte("this blob will be hashed using sha512")
					buf := bytes.NewBuffer(body)
					digest := godigest.SHA512.FromBytes(body)
					upload, n, err := imgStore.FullBlobUpload(context.Background(), "test", buf, digest)
					So(err, ShouldBeNil)
					So(n, ShouldEqual, len(body))
					So(upload, ShouldNotBeEmpty)

					// Check the blob is returned and there are no errors
					// if other paths for different algorithms are missing
					digests, err := imgStore.GetAllBlobs("test")
					So(err, ShouldBeNil)
					So(digests, ShouldContain, digest)
					// imgStore is reused so look for this digest and
					// the ones uploaded by previous tests
					So(len(digests), ShouldEqual, 2)
				})

				Convey("Full blob upload sha384", func() {
					body := []byte("this blob will be hashed using sha384")
					buf := bytes.NewBuffer(body)
					digest := godigest.SHA384.FromBytes(body)
					upload, n, err := imgStore.FullBlobUpload(context.Background(), "test", buf, digest)
					So(err, ShouldBeNil)
					So(n, ShouldEqual, len(body))
					So(upload, ShouldNotBeEmpty)

					// Check the blob is returned and there are no errors
					// if other paths for different algorithms are missing
					digests, err := imgStore.GetAllBlobs("test")
					So(err, ShouldBeNil)
					So(digests, ShouldContain, digest)
					// imgStore is reused so look for this digest and
					// the ones uploaded by previous tests
					So(len(digests), ShouldEqual, 3)
				})

				Convey("New blob upload", func() {
					upload, err := imgStore.NewBlobUpload(context.Background(), "test", godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					err = imgStore.DeleteBlobUpload("test", upload)
					So(err, ShouldBeNil)

					upload, err = imgStore.NewBlobUpload(context.Background(), "test", godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					Convey("Get blob upload", func() {
						bupload, err := imgStore.GetBlobUpload("test", "invalid")
						So(err, ShouldNotBeNil)
						So(bupload, ShouldEqual, -1)

						bupload, err = imgStore.GetBlobUpload("hi", " \255")
						So(err, ShouldNotBeNil)
						So(bupload, ShouldEqual, -1)

						bupload, err = imgStore.GetBlobUpload("test", upload)
						So(err, ShouldBeNil)
						So(bupload, ShouldBeGreaterThanOrEqualTo, 0)

						bupload, err = imgStore.BlobUploadInfo("test", upload)
						So(err, ShouldBeNil)
						So(bupload, ShouldBeGreaterThanOrEqualTo, 0)

						content := []byte("test-data1")
						firstChunkContent := []byte("test")
						firstChunkBuf := bytes.NewBuffer(firstChunkContent)
						secondChunkContent := []byte("-data1")
						secondChunkBuf := bytes.NewBuffer(secondChunkContent)
						firstChunkLen := firstChunkBuf.Len()
						secondChunkLen := secondChunkBuf.Len()

						buf := bytes.NewBuffer(content)
						buflen := buf.Len()
						digest := godigest.FromBytes(content)
						blobDigest := digest

						// invalid chunk range
						_, err = imgStore.PutBlobChunk(context.Background(), "test", upload, 10, int64(buflen), buf)
						So(err, ShouldNotBeNil)

						bupload, err = imgStore.PutBlobChunk(context.Background(), "test", upload, 0, int64(firstChunkLen), firstChunkBuf)
						So(err, ShouldBeNil)
						So(bupload, ShouldEqual, firstChunkLen)

						bupload, err = imgStore.GetBlobUpload("test", upload)
						So(err, ShouldBeNil)
						So(bupload, ShouldEqual, int64(firstChunkLen))

						bupload, err = imgStore.BlobUploadInfo("test", upload)
						So(err, ShouldBeNil)
						So(bupload, ShouldEqual, int64(firstChunkLen))

						bupload, err = imgStore.PutBlobChunk(context.Background(), "test", upload,
							int64(firstChunkLen), int64(buflen), secondChunkBuf)
						So(err, ShouldBeNil)
						So(bupload, ShouldEqual, int64(firstChunkLen+secondChunkLen))

						err = imgStore.FinishBlobUpload("test", upload, buf, digest)
						So(err, ShouldBeNil)

						_, _, err = imgStore.CheckBlob(context.Background(), "test", digest)
						So(err, ShouldBeNil)

						ok, _, _, err := imgStore.StatBlob("test", digest)
						So(ok, ShouldBeTrue)
						So(err, ShouldBeNil)

						blob, _, err := imgStore.GetBlob("test", digest, "application/vnd.oci.image.layer.v1.tar+gzip")
						So(err, ShouldBeNil)

						blobBuf := new(strings.Builder)
						n, err := io.Copy(blobBuf, blob)
						// check errors
						So(n, ShouldEqual, buflen)
						So(err, ShouldBeNil)
						So(blobBuf.String(), ShouldEqual, buf.String())

						blobContent, err := imgStore.GetBlobContent("test", digest)
						So(err, ShouldBeNil)
						So(blobContent, ShouldResemble, content)

						err = blob.Close()
						So(err, ShouldBeNil)

						manifest := ispec.Manifest{SchemaVersion: 2}
						manifestBuf, err := json.Marshal(manifest)
						So(err, ShouldBeNil)

						Convey("Bad image manifest", func() {
							_, _, err = imgStore.PutImageManifest(context.Background(), "test", digest.String(), "application/json",
								manifestBuf, nil)
							So(err, ShouldNotBeNil)

							_, _, err = imgStore.PutImageManifest(context.Background(),
								"test", digest.String(), ispec.MediaTypeImageManifest,
								[]byte{}, nil)
							So(err, ShouldNotBeNil)

							_, _, err = imgStore.PutImageManifest(context.Background(),
								"test", digest.String(), ispec.MediaTypeImageManifest,
								[]byte(`{"test":true}`), nil)
							So(err, ShouldNotBeNil)

							_, _, err = imgStore.PutImageManifest(context.Background(),
								"test", digest.String(), ispec.MediaTypeImageManifest,
								manifestBuf, nil)
							So(err, ShouldNotBeNil)

							_, _, _, err = imgStore.GetImageManifest("test", digest.String())
							So(err, ShouldNotBeNil)

							_, _, _, err = imgStore.GetImageManifest("inexistent", digest.String())
							So(err, ShouldNotBeNil)
						})

						Convey("Good image manifest", func() {
							cblob, cdigest := GetRandomImageConfig()
							_, clen, err := imgStore.FullBlobUpload(context.Background(), "test", bytes.NewReader(cblob), cdigest)
							So(err, ShouldBeNil)
							So(clen, ShouldEqual, len(cblob))

							hasBlob, _, err := imgStore.CheckBlob(context.Background(), "test", cdigest)
							So(err, ShouldBeNil)
							So(hasBlob, ShouldEqual, true)

							annotationsMap := make(map[string]string)
							annotationsMap[ispec.AnnotationRefName] = "1.0"
							manifest := ispec.Manifest{
								SchemaVersion: 2,
								Config: ispec.Descriptor{
									MediaType: "application/vnd.oci.image.config.v1+json",
									Digest:    cdigest,
									Size:      int64(len(cblob)),
								},
								Layers: []ispec.Descriptor{
									{
										MediaType: "application/vnd.oci.image.layer.v1.tar",
										Digest:    digest,
										Size:      int64(buflen),
									},
								},
								Annotations: annotationsMap,
							}
							manifestBuf, err = json.Marshal(manifest)
							So(err, ShouldBeNil)

							digest := godigest.FromBytes(manifestBuf)

							// bad manifest
							manifest.Layers[0].Digest = godigest.FromBytes([]byte("inexistent"))
							badMb, err := json.Marshal(manifest)
							So(err, ShouldBeNil)

							_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0",
								ispec.MediaTypeImageManifest, badMb, nil)
							So(err, ShouldNotBeNil)

							_, _, err = imgStore.PutImageManifest(context.Background(),
								"test", "1.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
							So(err, ShouldBeNil)

							// same manifest for coverage
							_, _, err = imgStore.PutImageManifest(context.Background(),
								"test", "1.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
							So(err, ShouldBeNil)

							_, _, err = imgStore.PutImageManifest(context.Background(),
								"test", "2.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
							So(err, ShouldBeNil)

							_, _, err = imgStore.PutImageManifest(context.Background(),
								"test", "3.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
							So(err, ShouldBeNil)

							_, err = imgStore.GetImageTags("inexistent")
							So(err, ShouldNotBeNil)

							// total tags should be 3 but they have same reference.
							tags, err := imgStore.GetImageTags("test")
							So(err, ShouldBeNil)
							So(len(tags), ShouldEqual, 3)

							_, _, _, err = imgStore.GetImageManifest("test", digest.String())
							So(err, ShouldBeNil)

							_, _, _, err = imgStore.GetImageManifest("test", "3.0")
							So(err, ShouldBeNil)

							err = imgStore.DeleteImageManifest(context.Background(), "test", "1.0", false)
							So(err, ShouldBeNil)

							tags, err = imgStore.GetImageTags("test")
							So(err, ShouldBeNil)
							So(len(tags), ShouldEqual, 2)

							repos, err := imgStore.GetRepositories()
							So(err, ShouldBeNil)
							So(len(repos), ShouldEqual, 1)
							So(repos[0], ShouldEqual, "test")

							repos, more, err := imgStore.GetNextRepositories("", -1, func(repo string) (bool, error) {
								return true, nil
							})
							So(err, ShouldBeNil)
							So(more, ShouldBeFalse)
							So(len(repos), ShouldEqual, 1)
							So(repos[0], ShouldEqual, "test")

							repos, more, err = imgStore.GetNextRepositories("", -1, func(repo string) (bool, error) {
								return false, nil
							})
							So(err, ShouldBeNil)
							So(more, ShouldBeFalse)
							So(len(repos), ShouldEqual, 0)

							// We deleted only one tag, make sure blob should not be removed.
							hasBlob, _, err = imgStore.CheckBlob(context.Background(), "test", digest)
							So(err, ShouldBeNil)
							So(hasBlob, ShouldEqual, true)

							// with detectManifestCollision should get error
							err = imgStore.DeleteImageManifest(context.Background(), "test", digest.String(), true)
							So(err, ShouldNotBeNil)

							// If we pass reference all manifest with input reference should be deleted.
							err = imgStore.DeleteImageManifest(context.Background(), "test", digest.String(), false)
							So(err, ShouldBeNil)

							tags, err = imgStore.GetImageTags("test")
							So(err, ShouldBeNil)
							So(len(tags), ShouldEqual, 0)

							// All tags/references are deleted, blob should not be present in disk.
							hasBlob, _, err = imgStore.CheckBlob(context.Background(), "test", digest)
							So(err, ShouldNotBeNil)
							So(hasBlob, ShouldEqual, false)

							hasBlob, _, _, err = imgStore.StatBlob("test", digest)
							So(err, ShouldNotBeNil)
							So(hasBlob, ShouldEqual, false)

							err = imgStore.DeleteBlob("test", "inexistent")
							So(err, ShouldNotBeNil)

							err = imgStore.DeleteBlob("test", godigest.FromBytes([]byte("inexistent")))
							So(err, ShouldNotBeNil)

							err = imgStore.DeleteBlob("test", blobDigest)
							So(err, ShouldBeNil)

							_, _, _, err = imgStore.GetImageManifest("test", digest.String())
							So(err, ShouldNotBeNil)
						})
					})

					err = imgStore.DeleteBlobUpload("test", upload)
					if testcase.storageType == storageConstants.AzureStorageDriverName {
						// Azure Delete is idempotent, so an unknown upload deletes as a no-op.
						So(err, ShouldBeNil)
					} else {
						So(err, ShouldNotBeNil)
					}
				})

				Convey("New blob upload streamed", func() {
					bupload, err := imgStore.NewBlobUpload(context.Background(), "test", godigest.Canonical)
					So(err, ShouldBeNil)
					So(bupload, ShouldNotBeEmpty)

					Convey("Get blob upload", func() {
						upload, err := imgStore.GetBlobUpload("test", "invalid")
						So(err, ShouldNotBeNil)
						So(upload, ShouldEqual, -1)

						upload, err = imgStore.GetBlobUpload("test", bupload)
						So(err, ShouldBeNil)
						So(upload, ShouldBeGreaterThanOrEqualTo, 0)

						_, err = imgStore.BlobUploadInfo("test", "inexistent")
						So(err, ShouldNotBeNil)

						upload, err = imgStore.BlobUploadInfo("test", bupload)
						So(err, ShouldBeNil)
						So(upload, ShouldBeGreaterThanOrEqualTo, 0)

						content := []byte("test-data2")
						buf := bytes.NewBuffer(content)
						buflen := buf.Len()
						digest := godigest.FromBytes(content)
						upload, err = imgStore.PutBlobChunkStreamed(context.Background(), "test", bupload, buf)
						So(err, ShouldBeNil)
						So(upload, ShouldEqual, buflen)

						_, err = imgStore.PutBlobChunkStreamed(context.Background(), "test", "inexistent", buf)
						So(err, ShouldNotBeNil)

						err = imgStore.FinishBlobUpload("test", "inexistent", buf, digest)
						So(err, ShouldNotBeNil)

						// invalid digest
						err = imgStore.FinishBlobUpload("test", "inexistent", buf, "sha256:invalid")
						So(err, ShouldNotBeNil)

						err = imgStore.FinishBlobUpload("test", bupload, buf, digest)
						So(err, ShouldBeNil)

						ok, _, err := imgStore.CheckBlob(context.Background(), "test", digest)
						So(ok, ShouldBeTrue)
						So(err, ShouldBeNil)

						ok, _, _, err = imgStore.StatBlob("test", digest)
						So(ok, ShouldBeTrue)
						So(err, ShouldBeNil)

						_, _, err = imgStore.GetBlob("test", "inexistent", "application/vnd.oci.image.layer.v1.tar+gzip")
						So(err, ShouldNotBeNil)

						blob, _, err := imgStore.GetBlob("test", digest, "application/vnd.oci.image.layer.v1.tar+gzip")
						So(err, ShouldBeNil)
						err = blob.Close()
						So(err, ShouldBeNil)

						blobContent, err := imgStore.GetBlobContent("test", digest)
						So(err, ShouldBeNil)
						So(content, ShouldResemble, blobContent)

						_, err = imgStore.GetBlobContent("inexistent", digest)
						So(err, ShouldNotBeNil)

						manifest := ispec.Manifest{SchemaVersion: 2}
						manifestBuf, err := json.Marshal(manifest)
						So(err, ShouldBeNil)

						Convey("Bad digests", func() {
							_, _, err := imgStore.FullBlobUpload(context.Background(), "test", bytes.NewBuffer([]byte{}), "inexistent")
							So(err, ShouldNotBeNil)

							_, _, err = imgStore.CheckBlob(context.Background(), "test", "inexistent")
							So(err, ShouldNotBeNil)

							_, _, _, err = imgStore.StatBlob("test", "inexistent")
							So(err, ShouldNotBeNil)
						})

						Convey("Bad image manifest", func() {
							_, _, err = imgStore.PutImageManifest(context.Background(), "test", digest.String(),
								ispec.MediaTypeImageManifest, manifestBuf, nil)
							So(err, ShouldNotBeNil)

							_, _, err = imgStore.PutImageManifest(context.Background(), "test", digest.String(),
								ispec.MediaTypeImageManifest, []byte("bad json"), nil)
							So(err, ShouldNotBeNil)

							_, _, _, err = imgStore.GetImageManifest("test", digest.String())
							So(err, ShouldNotBeNil)
						})

						Convey("Good image manifest", func() {
							cblob, cdigest := GetRandomImageConfig()
							_, clen, err := imgStore.FullBlobUpload(context.Background(), "test", bytes.NewReader(cblob), cdigest)
							So(err, ShouldBeNil)
							So(clen, ShouldEqual, len(cblob))

							hasBlob, _, err := imgStore.CheckBlob(context.Background(), "test", cdigest)
							So(err, ShouldBeNil)
							So(hasBlob, ShouldEqual, true)

							manifest := ispec.Manifest{
								SchemaVersion: 2,
								Config: ispec.Descriptor{
									MediaType: "application/vnd.oci.image.config.v1+json",
									Digest:    cdigest,
									Size:      int64(len(cblob)),
								},
								Layers: []ispec.Descriptor{
									{
										MediaType: "application/vnd.oci.image.layer.v1.tar",
										Digest:    digest,
										Size:      int64(buflen),
									},
								},
							}
							manifestBuf, err = json.Marshal(manifest)
							So(err, ShouldBeNil)

							digest := godigest.FromBytes(manifestBuf)

							_, _, err = imgStore.PutImageManifest(context.Background(), "test", digest.String(),
								ispec.MediaTypeImageManifest, manifestBuf, nil)
							So(err, ShouldBeNil)

							// same manifest for coverage
							_, _, err = imgStore.PutImageManifest(context.Background(), "test", digest.String(),
								ispec.MediaTypeImageManifest, manifestBuf, nil)
							So(err, ShouldBeNil)

							_, _, _, err = imgStore.GetImageManifest("test", digest.String())
							So(err, ShouldBeNil)

							_, err = imgStore.GetIndexContent("inexistent")
							So(err, ShouldNotBeNil)

							indexContent, err := imgStore.GetIndexContent("test")
							So(err, ShouldBeNil)

							if testcase.storageType == storageConstants.LocalStorageDriverName {
								err = os.Chmod(path.Join(imgStore.RootDir(), "test", "index.json"), 0o000)
								So(err, ShouldBeNil)
								_, err = imgStore.GetIndexContent("test")
								So(err, ShouldNotBeNil)
								err = os.Chmod(path.Join(imgStore.RootDir(), "test", "index.json"), 0o644)
								So(err, ShouldBeNil)
							}

							var index ispec.Index

							err = json.Unmarshal(indexContent, &index)
							So(err, ShouldBeNil)

							So(len(index.Manifests), ShouldEqual, 1)

							err = imgStore.DeleteImageManifest(context.Background(), "test", "1.0", false)
							So(err, ShouldNotBeNil)

							err = imgStore.DeleteImageManifest(context.Background(), "inexistent", "1.0", false)
							So(err, ShouldNotBeNil)

							err = imgStore.DeleteImageManifest(context.Background(), "test", digest.String(), false)
							So(err, ShouldBeNil)

							_, _, _, err = imgStore.GetImageManifest("test", digest.String())
							So(err, ShouldNotBeNil)
						})
					})

					err = imgStore.DeleteBlobUpload("test", bupload)
					if testcase.storageType == storageConstants.AzureStorageDriverName {
						// Azure Delete is idempotent, so an unknown upload deletes as a no-op.
						So(err, ShouldBeNil)
					} else {
						So(err, ShouldNotBeNil)
					}
				})

				Convey("Modify manifest in-place", func() {
					// original blob
					upload, err := imgStore.NewBlobUpload(context.Background(), "replace", godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					content := []byte("test-data-replace-1")
					buf := bytes.NewBuffer(content)
					buflen := buf.Len()
					digest := godigest.FromBytes(content)
					blob, err := imgStore.PutBlobChunkStreamed(context.Background(), "replace", upload, buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					blobDigest1 := strings.Split(digest.String(), ":")[1]
					So(blobDigest1, ShouldNotBeEmpty)

					err = imgStore.FinishBlobUpload("replace", upload, buf, digest)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					cblob, cdigest := GetRandomImageConfig()
					_, clen, err := imgStore.FullBlobUpload(context.Background(), "replace", bytes.NewReader(cblob), cdigest)
					So(err, ShouldBeNil)
					So(clen, ShouldEqual, len(cblob))

					hasBlob, _, err := imgStore.CheckBlob(context.Background(), "replace", cdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					manifest := ispec.Manifest{
						SchemaVersion: 2,
						Config: ispec.Descriptor{
							MediaType: "application/vnd.oci.image.config.v1+json",
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/vnd.oci.image.layer.v1.tar",
								Digest:    digest,
								Size:      int64(buflen),
							},
						},
					}
					manifestBuf, err := json.Marshal(manifest)
					So(err, ShouldBeNil)

					digest = godigest.FromBytes(manifestBuf)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						"replace", "1.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldBeNil)

					_, _, _, err = imgStore.GetImageManifest("replace", digest.String())
					So(err, ShouldBeNil)

					// new blob to replace
					upload, err = imgStore.NewBlobUpload(context.Background(), "replace", godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					content = []byte("test-data-replace-2")
					buf = bytes.NewBuffer(content)
					buflen = buf.Len()
					digest = godigest.FromBytes(content)
					blob, err = imgStore.PutBlobChunkStreamed(context.Background(), "replace", upload, buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					blobDigest2 := strings.Split(digest.String(), ":")[1]
					So(blobDigest2, ShouldNotBeEmpty)

					err = imgStore.FinishBlobUpload("replace", upload, buf, digest)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					cblob, cdigest = GetRandomImageConfig()
					_, clen, err = imgStore.FullBlobUpload(context.Background(), "replace", bytes.NewReader(cblob), cdigest)
					So(err, ShouldBeNil)
					So(clen, ShouldEqual, len(cblob))

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), "replace", cdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					manifest = ispec.Manifest{
						Config: ispec.Descriptor{
							MediaType: "application/vnd.oci.image.config.v1+json",
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/vnd.oci.image.layer.v1.tar",
								Digest:    digest,
								Size:      int64(buflen),
							},
						},

						SchemaVersion: 2,
					}
					manifestBuf, err = json.Marshal(manifest)
					So(err, ShouldBeNil)

					_ = godigest.FromBytes(manifestBuf)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						"replace", "1.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldBeNil)
				})

				Convey("Locks", func() {
					// in parallel, a mix of read and write locks - mainly for coverage
					var wg sync.WaitGroup
					for range 1000 {
						wg.Add(2)

						go func() {
							defer wg.Done()

							_ = imgStore.WithRepoLock("test", func() error { return nil })
						}()
						go func() {
							defer wg.Done()

							_ = imgStore.WithRepoReadLock("test", func() error { return nil })
						}()
					}

					wg.Wait()
				})
			})
		})
	}
}

func TestMandatoryAnnotations(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			var (
				imgStore storageTypes.ImageStore
				store    storageTypes.Driver
				testDir  string
			)

			log := zlog.NewTestLogger()
			metrics := monitoring.NewNopMetricServer()

			cacheDir := t.TempDir()

			opts := createObjectStoreOpts{
				rootDir:     cacheDir,
				cacheDir:    cacheDir,
				cacheType:   testcase.cacheType,
				storageType: testcase.storageType,
			}

			if testcase.cacheType == storageConstants.RedisDriverName {
				miniRedis := miniredis.RunT(t)
				opts.miniRedisAddr = "redis://" + miniRedis.Addr()
				defer DumpKeys(t, opts.miniRedisAddr)
			}

			switch testcase.storageType {
			case storageConstants.S3StorageDriverName:
				tskip.SkipS3(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir = path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				var cacheDriver storageTypes.Cache

				store, _, cacheDriver, _ = createObjectsStore(opts)

				imgStore = imagestore.NewImageStore(testDir, cacheDir, false, false, log, metrics,
					&mocks.MockedLint{
						LintFn: func(repo string, manifestDigest godigest.Digest, imageStore storageTypes.ImageStore) (bool, error) {
							return false, nil
						},
					}, store, cacheDriver, nil, nil)

				defer cleanupStorage(store, testDir)
			case storageConstants.AzureStorageDriverName:
				tskip.SkipAzure(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir = path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				var cacheDriver storageTypes.Cache

				store, _, cacheDriver, _ = createObjectsStore(opts)

				imgStore = imagestore.NewImageStore("/", cacheDir, false, false, log, metrics,
					&mocks.MockedLint{
						LintFn: func(repo string, manifestDigest godigest.Digest, imageStore storageTypes.ImageStore) (bool, error) {
							return false, nil
						},
					}, store, cacheDriver, nil, nil)

				defer cleanupStorage(store, "/")
			default:
				var cacheDriver storageTypes.Cache

				store, _, cacheDriver, _ = createObjectsStore(opts)

				imgStore = imagestore.NewImageStore(cacheDir, cacheDir, true, true, log, metrics,
					&mocks.MockedLint{
						LintFn: func(repo string, manifestDigest godigest.Digest, imageStore storageTypes.ImageStore) (bool, error) {
							return false, nil
						},
					}, store, cacheDriver, nil, nil)
			}

			Convey("Setup manifest", t, func() {
				content := []byte("test-data1")
				buf := bytes.NewBuffer(content)
				buflen := buf.Len()
				digest := godigest.FromBytes(content)

				_, _, err := imgStore.FullBlobUpload(context.Background(), "test", bytes.NewReader(buf.Bytes()), digest)
				So(err, ShouldBeNil)

				cblob, cdigest := GetRandomImageConfig()
				_, clen, err := imgStore.FullBlobUpload(context.Background(), "test", bytes.NewReader(cblob), cdigest)
				So(err, ShouldBeNil)
				So(clen, ShouldEqual, len(cblob))

				annotationsMap := make(map[string]string)
				annotationsMap[ispec.AnnotationRefName] = "1.0"

				manifest := ispec.Manifest{
					SchemaVersion: 2,
					Config: ispec.Descriptor{
						MediaType: "application/vnd.oci.image.config.v1+json",
						Digest:    cdigest,
						Size:      int64(len(cblob)),
					},
					Layers: []ispec.Descriptor{
						{
							MediaType: "application/vnd.oci.image.layer.v1.tar",
							Digest:    digest,
							Size:      int64(buflen),
						},
					},
					Annotations: annotationsMap,
				}
				manifestBuf, err := json.Marshal(manifest)
				So(err, ShouldBeNil)

				Convey("Missing mandatory annotations", func() {
					_, _, err = imgStore.PutImageManifest(context.Background(),
						"test", "1.0.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldNotBeNil)
				})

				Convey("Error on mandatory annotations", func() {
					switch testcase.storageType {
					case storageConstants.S3StorageDriverName:
						imgStore = imagestore.NewImageStore(testDir, cacheDir, false, false, log, metrics,
							&mocks.MockedLint{
								LintFn: func(repo string, manifestDigest godigest.Digest, imageStore storageTypes.ImageStore) (bool, error) {
									//nolint: err113
									return false, errors.New("linter error")
								},
							}, store, nil, nil, nil)
					case storageConstants.AzureStorageDriverName:
						imgStore = imagestore.NewImageStore("/", cacheDir, false, false, log, metrics,
							&mocks.MockedLint{
								LintFn: func(repo string, manifestDigest godigest.Digest, imageStore storageTypes.ImageStore) (bool, error) {
									//nolint: err113
									return false, errors.New("linter error")
								},
							}, store, nil, nil, nil)
					default:
						var cacheDriver storageTypes.Cache
						store, _, cacheDriver, err := createObjectsStore(opts)
						if err != nil {
							t.Fatal(err)
						}
						imgStore = imagestore.NewImageStore(cacheDir, cacheDir, true, true, log, metrics,
							&mocks.MockedLint{
								LintFn: func(repo string, manifestDigest godigest.Digest, imageStore storageTypes.ImageStore) (bool, error) {
									//nolint: err113
									return false, errors.New("linter error")
								},
							}, store, cacheDriver, nil, nil)
					}

					_, _, err = imgStore.PutImageManifest(context.Background(),
						"test", "1.0.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldNotBeNil)
				})
			})
		})
	}
}

func TestStorageSubpaths(t *testing.T) {
	Convey("Reach for coverage", t, func() {
		tmpDirSubpath := t.TempDir()
		config := &config.Config{
			Storage: config.GlobalStorageConfig{
				StorageConfig: config.StorageConfig{RootDirectory: t.TempDir()},
				SubPaths: map[string]config.StorageConfig{
					"a/":          {RootDirectory: tmpDirSubpath},
					tmpDirSubpath: {RootDirectory: tmpDirSubpath},
				},
			},
		}

		_, err := storage.New(config, nil, nil, zlog.NewTestLogger(), nil)
		So(err, ShouldBeNil)
	})

	Convey("Create unique subpath, error for cache driver", t, func() {
		tmpDirSubpath := t.TempDir()
		config := &config.Config{
			Storage: config.GlobalStorageConfig{
				StorageConfig: config.StorageConfig{RootDirectory: t.TempDir()},
				SubPaths: map[string]config.StorageConfig{
					"a/": {
						RootDirectory: tmpDirSubpath,
						RemoteCache:   true,
						StorageDriver: map[string]any{},
						Dedupe:        true,
					},
				},
			},
		}

		// create boltdb file and make it un-openable
		dbPath := path.Join(tmpDirSubpath, storageConstants.BoltdbName+storageConstants.DBExtensionName)
		err := os.WriteFile(dbPath, []byte(""), 0o000)
		So(err, ShouldBeNil)

		_, err = storage.New(config, nil, nil, zlog.NewTestLogger(), nil)
		So(err, ShouldNotBeNil)

		err = os.Chmod(dbPath, 0o600)
		So(err, ShouldBeNil)
	})

	Convey("storeName != constants.S3StorageDriverName", t, func() {
		tmpDirSubpath := t.TempDir()
		config := &config.Config{
			Storage: config.GlobalStorageConfig{
				StorageConfig: config.StorageConfig{RootDirectory: t.TempDir()},
				SubPaths: map[string]config.StorageConfig{
					"a/": {
						RootDirectory: tmpDirSubpath,
						RemoteCache:   true,
						StorageDriver: map[string]any{
							"name": "bad-name",
						},
					},
				},
			},
		}

		_, err := storage.New(config, nil, nil, zlog.NewTestLogger(), nil)
		So(err, ShouldNotBeNil)
	})
}

func TestRootDir(t *testing.T) {
	Convey("S3 with rootdirectory preserves it for backward compatibility", t, func() {
		rootDir := storage.RootDir(storageConstants.S3StorageDriverName, map[string]any{
			"rootdirectory": "/custom-prefix",
		})
		So(rootDir, ShouldEqual, "/custom-prefix")
	})

	Convey("S3 without rootdirectory defaults to /", t, func() {
		rootDir := storage.RootDir(storageConstants.S3StorageDriverName, map[string]any{})
		So(rootDir, ShouldEqual, "/")
	})

	Convey("GCS with rootdirectory uses / to avoid double-prefixing", t, func() {
		rootDir := storage.RootDir(storageConstants.GCSStorageDriverName, map[string]any{
			"rootdirectory": "/custom-prefix",
		})
		So(rootDir, ShouldEqual, "/")
	})

	Convey("GCS without rootdirectory defaults to /", t, func() {
		rootDir := storage.RootDir(storageConstants.GCSStorageDriverName, map[string]any{})
		So(rootDir, ShouldEqual, "/")
	})

	Convey("Azure with rootdirectory uses / to avoid double-prefixing", t, func() {
		rootDir := storage.RootDir(storageConstants.AzureStorageDriverName, map[string]any{
			"rootdirectory": "/custom-prefix",
		})
		So(rootDir, ShouldEqual, "/")
	})

	Convey("Azure without rootdirectory defaults to /", t, func() {
		rootDir := storage.RootDir(storageConstants.AzureStorageDriverName, map[string]any{})
		So(rootDir, ShouldEqual, "/")
	})
}

func TestNormalizeRootDirectory(t *testing.T) {
	Convey("GCS without rootdirectory defaults to /zot", t, func() {
		params := map[string]any{}
		storage.NormalizeRootDirectory(storageConstants.GCSStorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "/zot")
	})

	Convey("GCS with rootdirectory / is overwritten to /zot", t, func() {
		params := map[string]any{"rootdirectory": "/"}
		storage.NormalizeRootDirectory(storageConstants.GCSStorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "/zot")
	})

	Convey("GCS with empty rootdirectory defaults to /zot", t, func() {
		params := map[string]any{"rootdirectory": ""}
		storage.NormalizeRootDirectory(storageConstants.GCSStorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "/zot")
	})

	Convey("GCS with custom rootdirectory is preserved", t, func() {
		params := map[string]any{"rootdirectory": "my-prefix"}
		storage.NormalizeRootDirectory(storageConstants.GCSStorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "my-prefix")
	})

	Convey("S3 params are not affected", t, func() {
		params := map[string]any{"rootdirectory": "/"}
		storage.NormalizeRootDirectory(storageConstants.S3StorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "/")
	})

	Convey("Azure without rootdirectory defaults to /zot", t, func() {
		params := map[string]any{}
		storage.NormalizeRootDirectory(storageConstants.AzureStorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "/zot")
	})

	Convey("Azure with rootdirectory / is overwritten to /zot", t, func() {
		params := map[string]any{"rootdirectory": "/"}
		storage.NormalizeRootDirectory(storageConstants.AzureStorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "/zot")
	})

	Convey("Azure with empty rootdirectory defaults to /zot", t, func() {
		params := map[string]any{"rootdirectory": ""}
		storage.NormalizeRootDirectory(storageConstants.AzureStorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "/zot")
	})

	Convey("Azure with custom rootdirectory is preserved", t, func() {
		params := map[string]any{"rootdirectory": "my-prefix"}
		storage.NormalizeRootDirectory(storageConstants.AzureStorageDriverName, params)
		So(params["rootdirectory"], ShouldEqual, "my-prefix")
	})
}

func TestDeleteBlobsInUse(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			var imgStore storageTypes.ImageStore

			log := zlog.NewTestLogger()

			cacheDir := t.TempDir()

			opts := createObjectStoreOpts{
				rootDir:     cacheDir,
				cacheDir:    cacheDir,
				cacheType:   testcase.cacheType,
				storageType: testcase.storageType,
			}

			if testcase.cacheType == storageConstants.RedisDriverName {
				miniRedis := miniredis.RunT(t)
				opts.miniRedisAddr = "redis://" + miniRedis.Addr()
				defer DumpKeys(t, opts.miniRedisAddr)
			}

			switch testcase.storageType {
			case storageConstants.S3StorageDriverName:
				tskip.SkipS3(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir := path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				var store storageTypes.Driver
				store, imgStore, _, _ = createObjectsStore(opts)

				defer cleanupStorage(store, testDir)
			case storageConstants.AzureStorageDriverName:
				tskip.SkipAzure(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir := path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				var store storageTypes.Driver
				store, imgStore, _, _ = createObjectsStore(opts)

				defer cleanupStorage(store, "/")
			default:
				_, imgStore, _, _ = createObjectsStore(opts)
			}

			Convey("Setup manifest", t, func() {
				// Unique repo per GoConvey leaf: parent Setup re-runs for each nested
				// Convey, and last-tag overwrite retains prior digests in index.json.
				repoUUID, err := guuid.NewV4()
				So(err, ShouldBeNil)
				repo := "repo-" + repoUUID.String()

				// put an unused blob
				content := []byte("unused blob")
				buf := bytes.NewBuffer(content)
				unusedDigest := godigest.FromBytes(content)

				_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(buf.Bytes()), unusedDigest)
				So(err, ShouldBeNil)

				content = []byte("test-data1")
				buf = bytes.NewBuffer(content)
				buflen := buf.Len()
				digest := godigest.FromBytes(content)

				_, _, err = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(buf.Bytes()), digest)
				So(err, ShouldBeNil)

				cblob, cdigest := GetRandomImageConfig()
				_, clen, err := imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(cblob), cdigest)
				So(err, ShouldBeNil)
				So(clen, ShouldEqual, len(cblob))

				annotationsMap := make(map[string]string)
				annotationsMap[ispec.AnnotationRefName] = tag

				manifest := ispec.Manifest{
					SchemaVersion: 2,
					Config: ispec.Descriptor{
						MediaType: "application/vnd.oci.image.config.v1+json",
						Digest:    cdigest,
						Size:      int64(len(cblob)),
					},
					Layers: []ispec.Descriptor{
						{
							MediaType: "application/vnd.oci.image.layer.v1.tar",
							Digest:    digest,
							Size:      int64(buflen),
						},
					},
					Annotations: annotationsMap,
				}
				manifestBuf, err := json.Marshal(manifest)
				So(err, ShouldBeNil)

				manifestDigest, _, err := imgStore.PutImageManifest(context.Background(),
					repo, tag, ispec.MediaTypeImageManifest, manifestBuf, nil)
				So(err, ShouldBeNil)

				Convey("Try to delete blob currently in use", func() {
					// layer blob
					err := imgStore.DeleteBlob(repo, digest)
					So(err, ShouldEqual, zerr.ErrBlobReferenced)

					// manifest
					err = imgStore.DeleteBlob(repo, manifestDigest)
					So(err, ShouldEqual, zerr.ErrBlobReferenced)

					// config
					err = imgStore.DeleteBlob(repo, cdigest)
					So(err, ShouldEqual, zerr.ErrBlobReferenced)
				})

				Convey("Delete unused blob", func() {
					err := imgStore.DeleteBlob(repo, unusedDigest)
					So(err, ShouldBeNil)
				})

				Convey("Delete manifest first, then blob", func() {
					err := imgStore.DeleteImageManifest(context.Background(), repo, manifestDigest.String(), false)
					So(err, ShouldBeNil)

					err = imgStore.DeleteBlob(repo, digest)
					So(err, ShouldBeNil)

					// config
					err = imgStore.DeleteBlob(repo, cdigest)
					So(err, ShouldBeNil)
				})

				if testcase.storageType == storageConstants.LocalStorageDriverName {
					Convey("get image manifest error", func() {
						err := os.Chmod(path.Join(imgStore.RootDir(), repo, "blobs", "sha256", manifestDigest.Encoded()), 0o000)
						So(err, ShouldBeNil)

						ok, err := storageCommon.IsBlobReferenced(imgStore, repo, unusedDigest, log)
						So(err, ShouldNotBeNil)
						So(ok, ShouldBeFalse)

						err = os.Chmod(path.Join(imgStore.RootDir(), repo, "blobs", "sha256", manifestDigest.Encoded()), 0o755)
						So(err, ShouldBeNil)
					})

					Convey("DeleteBlob fails closed when reference check errors", func() {
						err := os.Chmod(path.Join(imgStore.RootDir(), repo, "blobs", "sha256", manifestDigest.Encoded()), 0o000)
						So(err, ShouldBeNil)

						err = imgStore.DeleteBlob(repo, digest)
						So(err, ShouldNotBeNil)

						err = os.Chmod(path.Join(imgStore.RootDir(), repo, "blobs", "sha256", manifestDigest.Encoded()), 0o755)
						So(err, ShouldBeNil)

						ok, _, err := imgStore.CheckBlob(context.Background(), repo, digest)
						So(err, ShouldBeNil)
						So(ok, ShouldBeTrue)
					})
				}
			})

			Convey("Setup multiarch manifest", t, func() {
				// Unique repo per GoConvey leaf (same reason as Setup manifest above).
				repoUUID, err := guuid.NewV4()
				So(err, ShouldBeNil)
				repoName := "test-" + repoUUID.String()

				// put an unused blob
				content := []byte("unused blob")
				buf := bytes.NewBuffer(content)
				unusedDigest := godigest.FromBytes(content)

				_, _, err = imgStore.FullBlobUpload(context.Background(), repoName, bytes.NewReader(buf.Bytes()), unusedDigest)
				So(err, ShouldBeNil)

				// create a blob/layer
				upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
				So(err, ShouldBeNil)
				So(upload, ShouldNotBeEmpty)

				content = []byte("this is a blob1")
				buf = bytes.NewBuffer(content)
				buflen := buf.Len()
				digest := godigest.FromBytes(content)
				So(digest, ShouldNotBeNil)

				blob, err := imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
				So(err, ShouldBeNil)
				So(blob, ShouldEqual, buflen)

				bdgst1 := digest
				bsize1 := len(content)

				err = imgStore.FinishBlobUpload(repoName, upload, buf, digest)
				So(err, ShouldBeNil)
				So(blob, ShouldEqual, buflen)

				var index ispec.Index
				index.SchemaVersion = 2
				index.MediaType = ispec.MediaTypeImageIndex

				var cdigest godigest.Digest

				var cblob []byte

				//nolint: dupl
				for range 4 {
					// upload image config blob
					upload, err = imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					cblob, cdigest = GetRandomImageConfig()
					buf = bytes.NewBuffer(cblob)
					buflen = buf.Len()
					blob, err = imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repoName, upload, buf, cdigest)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					// create a manifest
					manifest := ispec.Manifest{
						SchemaVersion: 2,
						Config: ispec.Descriptor{
							MediaType: ispec.MediaTypeImageConfig,
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: ispec.MediaTypeImageLayer,
								Digest:    bdgst1,
								Size:      int64(bsize1),
							},
						},
					}
					content, err = json.Marshal(manifest)
					So(err, ShouldBeNil)

					digest = godigest.FromBytes(content)
					So(digest, ShouldNotBeNil)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						repoName, digest.String(), ispec.MediaTypeImageManifest, content, nil)
					So(err, ShouldBeNil)

					index.Manifests = append(index.Manifests, ispec.Descriptor{
						Digest:    digest,
						MediaType: ispec.MediaTypeImageManifest,
						Size:      int64(len(content)),
					})
				}

				// upload index image
				indexContent, err := json.Marshal(index)
				So(err, ShouldBeNil)

				indexDigest := godigest.FromBytes(indexContent)
				So(indexDigest, ShouldNotBeNil)

				indexManifestDigest, _, err := imgStore.PutImageManifest(context.Background(),
					repoName, "index", ispec.MediaTypeImageIndex, indexContent, nil)
				So(err, ShouldBeNil)

				Convey("Try to delete manifest being referenced by image index", func() {
					// modifying multi arch images should not be allowed
					err := imgStore.DeleteImageManifest(context.Background(), repoName, digest.String(), false)
					So(err, ShouldEqual, zerr.ErrManifestReferenced)
				})

				if testcase.storageType == storageConstants.LocalStorageDriverName {
					Convey("DeleteImageManifest guard fails closed when image index read errors", func() {
						err := os.Chmod(
							path.Join(imgStore.RootDir(), repoName, "blobs", "sha256", indexManifestDigest.Encoded()),
							0o000)
						So(err, ShouldBeNil)

						err = imgStore.DeleteImageManifest(context.Background(), repoName, digest.String(), false)
						So(err, ShouldNotBeNil)

						err = os.Chmod(
							path.Join(imgStore.RootDir(), repoName, "blobs", "sha256", indexManifestDigest.Encoded()),
							0o755)
						So(err, ShouldBeNil)

						// child manifest must still be present/referenceable, not deleted
						_, _, _, err = imgStore.GetImageManifest(repoName, digest.String())
						So(err, ShouldBeNil)
					})
				}

				Convey("Try to delete blob currently in use", func() {
					// layer blob
					err := imgStore.DeleteBlob(repoName, bdgst1)
					So(err, ShouldEqual, zerr.ErrBlobReferenced)

					// manifest
					err = imgStore.DeleteBlob(repoName, digest)
					So(err, ShouldEqual, zerr.ErrBlobReferenced)

					// config
					err = imgStore.DeleteBlob(repoName, cdigest)
					So(err, ShouldEqual, zerr.ErrBlobReferenced)
				})

				Convey("Delete unused blob", func() {
					err := imgStore.DeleteBlob(repoName, unusedDigest)
					So(err, ShouldBeNil)
				})

				Convey("Delete manifests first, then blob", func() {
					err := imgStore.DeleteImageManifest(context.Background(), repoName, indexManifestDigest.String(), false)
					So(err, ShouldBeNil)

					for _, manifestDesc := range index.Manifests {
						err := imgStore.DeleteImageManifest(context.Background(), repoName, manifestDesc.Digest.String(), false)
						So(err, ShouldBeNil)
					}

					err = imgStore.DeleteBlob(repoName, bdgst1)
					So(err, ShouldBeNil)

					// config
					err = imgStore.DeleteBlob(repoName, cdigest)
					So(err, ShouldBeNil)
				})

				if testcase.storageType == storageConstants.LocalStorageDriverName {
					Convey("repo not found", func() {
						// delete repo
						err := os.RemoveAll(path.Join(imgStore.RootDir(), repoName))
						So(err, ShouldBeNil)

						ok, err := storageCommon.IsBlobReferenced(imgStore, repoName, bdgst1, log)
						So(err, ShouldNotBeNil)
						So(ok, ShouldBeFalse)
					})

					Convey("index.json not found", func() {
						err := os.Remove(path.Join(imgStore.RootDir(), repoName, "index.json"))
						So(err, ShouldBeNil)

						ok, err := storageCommon.IsBlobReferenced(imgStore, repoName, bdgst1, log)
						So(err, ShouldNotBeNil)
						So(ok, ShouldBeFalse)
					})

					Convey("multiarch image not found", func() {
						err := os.Remove(path.Join(imgStore.RootDir(), repoName, "blobs", "sha256", indexManifestDigest.Encoded()))
						So(err, ShouldBeNil)

						ok, err := storageCommon.IsBlobReferenced(imgStore, repoName, unusedDigest, log)
						So(err, ShouldBeNil)
						So(ok, ShouldBeFalse)
					})
				}
			})
		})
	}
}

// TestDeleteImageManifestDockerCompatReferenced guards D3: a docker schema2 manifest
// referenced by a tagged docker manifest-list must be protected from digest-delete the
// same way an OCI manifest referenced by an OCI index already is (see the "Try to
// delete manifest being referenced by image index" case above); the manifest-list
// itself must be deletable once nothing references it anymore.
func TestDeleteImageManifestDockerCompatReferenced(t *testing.T) {
	Convey("tagged docker manifest-list image", t, func() {
		log := zlog.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		rootDir := t.TempDir()

		compatMediaTypes := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}
		imgStore := local.NewImageStore(rootDir, false, false, log, metrics, nil, nil, compatMediaTypes, nil)

		storeController := storage.StoreController{}
		storeController.DefaultStore = imgStore

		repoName := "docker-compat-referenced"

		dockerList := CreateRandomMultiarch().AsDockerImage()

		err := WriteMultiArchImageToFileSystem(dockerList, repoName, "0.0.1", storeController)
		So(err, ShouldBeNil)

		Convey("deleting a nested docker manifest by digest is blocked", func() {
			err := imgStore.DeleteImageManifest(context.Background(), repoName,
				dockerList.Images[0].ManifestDescriptor.Digest.String(), false)
			So(err, ShouldEqual, zerr.ErrManifestReferenced)
		})

		Convey("deleting the tagged manifest-list by digest succeeds once it is the target", func() {
			err := imgStore.DeleteImageManifest(context.Background(), repoName,
				dockerList.IndexDescriptor.Digest.String(), false)
			So(err, ShouldBeNil)
		})
	})
}

func TestPutImageManifestDockerCompatSubject(t *testing.T) {
	Convey("docker schema2 manifest with subject returns subject digest", t, func() {
		log := zlog.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		rootDir := t.TempDir()

		compatMediaTypes := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}
		imgStore := local.NewImageStore(rootDir, false, false, log, metrics, nil, nil, compatMediaTypes, nil)

		storeController := storage.StoreController{DefaultStore: imgStore}
		repoName := "docker-compat-subject"

		subject := CreateRandomImage().AsDockerImage()
		err := WriteImageToFileSystem(subject, repoName, "subject", storeController)
		So(err, ShouldBeNil)

		referrer := CreateImageWith().RandomLayers(1, 10).DefaultConfig().
			Subject(subject.DescriptorRef()).Build().AsDockerImage()
		err = WriteImageToFileSystem(referrer, repoName, "referrer", storeController)
		So(err, ShouldBeNil)

		_, subjectDigest, err := imgStore.PutImageManifest(context.Background(), repoName, "referrer-again",
			referrer.ManifestDescriptor.MediaType, referrer.ManifestDescriptor.Data, nil)
		So(err, ShouldBeNil)
		So(subjectDigest, ShouldEqual, subject.Digest())
	})
}

func TestReuploadCorruptedBlob(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			var (
				imgStore storageTypes.ImageStore
				driver   storageTypes.Driver
			)

			cacheDir := t.TempDir()

			opts := createObjectStoreOpts{
				rootDir:     cacheDir,
				cacheDir:    cacheDir,
				cacheType:   testcase.cacheType,
				storageType: testcase.storageType,
			}

			if testcase.cacheType == storageConstants.RedisDriverName {
				miniRedis := miniredis.RunT(t)
				opts.miniRedisAddr = "redis://" + miniRedis.Addr()
				defer DumpKeys(t, opts.miniRedisAddr)
			}

			switch testcase.storageType {
			case storageConstants.S3StorageDriverName:
				tskip.SkipS3(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir := path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				driver, imgStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(driver, testDir)
			case storageConstants.AzureStorageDriverName:
				tskip.SkipAzure(t)

				uuid, err := guuid.NewV4()
				if err != nil {
					panic(err)
				}

				testDir := path.Join("/oci-repo-test", uuid.String())
				opts.rootDir = testDir

				driver, imgStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(driver, "/")
			default:
				driver, imgStore, _, _ = createObjectsStore(opts)
			}

			Convey("Test errors paths", t, func() {
				storeController := storage.StoreController{DefaultStore: imgStore}

				image := CreateRandomImage()

				err := WriteImageToFileSystem(image, repoName, tag, storeController)
				So(err, ShouldBeNil)
			})

			Convey("Test reupload repair corrupted image", t, func() {
				storeController := storage.StoreController{DefaultStore: imgStore}

				image := CreateRandomImage()

				err := WriteImageToFileSystem(image, repoName, tag, storeController)
				So(err, ShouldBeNil)

				blob := image.Layers[0]
				blobDigest := godigest.FromBytes(blob)
				blobSize := len(blob)
				blobPath := imgStore.BlobPath(repoName, blobDigest)

				ok, size, err := imgStore.CheckBlob(context.Background(), repoName, blobDigest)
				So(ok, ShouldBeTrue)
				So(size, ShouldEqual, blobSize)
				So(err, ShouldBeNil)

				_, err = driver.WriteFile(blobPath, []byte("corrupted"))
				So(err, ShouldBeNil)

				ok, size, err = imgStore.CheckBlob(context.Background(), repoName, blobDigest)
				So(ok, ShouldBeFalse)
				So(size, ShouldNotEqual, blobSize)
				So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)

				err = WriteImageToFileSystem(image, repoName, tag, storeController)
				So(err, ShouldBeNil)

				ok, size, _, err = imgStore.StatBlob(repoName, blobDigest)
				So(ok, ShouldBeTrue)
				So(blobSize, ShouldEqual, size)
				So(err, ShouldBeNil)

				ok, size, err = imgStore.CheckBlob(context.Background(), repoName, blobDigest)
				So(ok, ShouldBeTrue)
				So(size, ShouldEqual, blobSize)
				So(err, ShouldBeNil)
			})

			Convey("Test reupload repair corrupted image index", t, func() {
				storeController := storage.StoreController{DefaultStore: imgStore}

				image := CreateRandomMultiarch()

				tag := "index"

				err := WriteMultiArchImageToFileSystem(image, repoName, tag, storeController)
				So(err, ShouldBeNil)

				blob := image.Images[0].Layers[0]
				blobDigest := godigest.FromBytes(blob)
				blobSize := len(blob)
				blobPath := imgStore.BlobPath(repoName, blobDigest)

				ok, size, err := imgStore.CheckBlob(context.Background(), repoName, blobDigest)
				So(ok, ShouldBeTrue)
				So(size, ShouldEqual, blobSize)
				So(err, ShouldBeNil)

				_, err = driver.WriteFile(blobPath, []byte("corrupted"))
				So(err, ShouldBeNil)

				ok, size, err = imgStore.CheckBlob(context.Background(), repoName, blobDigest)
				So(ok, ShouldBeFalse)
				So(size, ShouldNotEqual, blobSize)
				So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)

				err = WriteMultiArchImageToFileSystem(image, repoName, tag, storeController)
				So(err, ShouldBeNil)

				ok, size, _, err = imgStore.StatBlob(repoName, blobDigest)
				So(ok, ShouldBeTrue)
				So(blobSize, ShouldEqual, size)
				So(err, ShouldBeNil)

				ok, size, err = imgStore.CheckBlob(context.Background(), repoName, blobDigest)
				So(ok, ShouldBeTrue)
				So(size, ShouldEqual, blobSize)
				So(err, ShouldBeNil)
			})
		})
	}
}

func TestReuploadEqualSizeCorruptedManifest(t *testing.T) {
	Convey("Equal-size corrupted manifests are repaired", t, func() {
		for _, reference := range []string{"1.0", "digest"} {
			Convey(reference, func() {
				rootDir := t.TempDir()
				log := zlog.NewTestLogger()
				metrics := monitoring.NewNopMetricServer()
				imgStore := local.NewImageStore(rootDir, false, true, log, metrics, nil, nil, nil, nil)
				storeController := storage.StoreController{DefaultStore: imgStore}

				image := CreateRandomImage()
				image.Manifest.Annotations = map[string]string{"probe": "good"}
				So(WriteImageToFileSystem(image, repoName, "1.0", storeController), ShouldBeNil)

				manifestBody, manifestDigest, mediaType, err := imgStore.GetImageManifest(repoName, "1.0")
				So(err, ShouldBeNil)
				So(imgStore.VerifyBlobDigestValue(repoName, manifestDigest), ShouldBeNil)

				corruptedBody := bytes.Replace(manifestBody, []byte("good"), []byte("baad"), 1)
				So(corruptedBody, ShouldNotResemble, manifestBody)
				So(len(corruptedBody), ShouldEqual, len(manifestBody))

				manifestPath := imgStore.BlobPath(repoName, manifestDigest)
				storeDriver := local.New(true)
				_, err = storeDriver.WriteFile(manifestPath, corruptedBody)
				So(err, ShouldBeNil)
				So(imgStore.VerifyBlobDigestValue(repoName, manifestDigest), ShouldEqual, zerr.ErrBadBlobDigest)

				requestReference := "1.0"
				if reference == "digest" {
					requestReference = manifestDigest.String()
				}

				_, _, err = imgStore.PutImageManifest(context.Background(), repoName, requestReference,
					mediaType, manifestBody, nil)
				So(err, ShouldBeNil)

				storedBody, err := storeDriver.ReadFile(manifestPath)
				So(err, ShouldBeNil)
				So(storedBody, ShouldResemble, manifestBody)
				So(imgStore.VerifyBlobDigestValue(repoName, manifestDigest), ShouldBeNil)
			})
		}
	})
}

type recordingMetricServer struct {
	sendMetricCalls      int
	forceSendMetricCalls int
}

func (m *recordingMetricServer) SendMetric(any) {
	m.sendMetricCalls++
}

func (m *recordingMetricServer) ForceSendMetric(any) {
	m.forceSendMetricCalls++
}

func (*recordingMetricServer) ReceiveMetrics() any {
	return nil
}

func (*recordingMetricServer) IsEnabled() bool {
	return true
}

func (*recordingMetricServer) Stop() {}

func TestReuploadMissingManifestRecordsMetrics(t *testing.T) {
	Convey("A missing manifest repaired by re-upload records success metrics", t, func() {
		const repo = "manifest-missing"

		rootDir := t.TempDir()
		log := zlog.NewTestLogger()
		metrics := &recordingMetricServer{}
		storeDriver := local.New(true)

		cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     rootDir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)
		So(err, ShouldBeNil)

		imgStore := imagestore.NewImageStore(rootDir, rootDir, true, true, log, metrics, nil,
			storeDriver, cacheDriver, nil, nil)
		storeController := storage.StoreController{DefaultStore: imgStore}
		image := CreateRandomImage()

		So(WriteImageToFileSystem(image, repo, "1.0", storeController), ShouldBeNil)

		manifestBody, manifestDigest, mediaType, err := imgStore.GetImageManifest(repo, "1.0")
		So(err, ShouldBeNil)
		manifestPath := imgStore.BlobPath(repo, manifestDigest)
		sendMetricCalls := metrics.sendMetricCalls
		forceSendMetricCalls := metrics.forceSendMetricCalls

		So(storeDriver.Delete(manifestPath), ShouldBeNil)

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, "1.0", mediaType, manifestBody, nil)
		So(err, ShouldBeNil)
		So(imgStore.VerifyBlobDigestValue(repo, manifestDigest), ShouldBeNil)
		// Re-upload emits two lock-latency metrics and one upload metric.
		So(metrics.sendMetricCalls, ShouldEqual, sendMetricCalls+3)
		So(metrics.forceSendMetricCalls, ShouldEqual, forceSendMetricCalls+1)
	})
}

func TestReuploadEqualSizeCorruptedManifestWithDedupe(t *testing.T) {
	Convey("Equal-size corrupted hard-linked manifests are repaired for every repository", t, func() {
		const (
			repoA = "manifest-dedupe-a"
			repoB = "manifest-dedupe-b"
		)

		storeDriver := local.New(true)
		_, imgStore, cleanup := newLocalImageStoreWithDriver(t, storeDriver)
		defer cleanup()

		storeController := storage.StoreController{DefaultStore: imgStore}
		image := CreateRandomImage()
		image.Manifest.Annotations = map[string]string{"probe": "good"}

		So(WriteImageToFileSystem(image, repoA, "1.0", storeController), ShouldBeNil)
		So(WriteImageToFileSystem(image, repoB, "1.0", storeController), ShouldBeNil)

		manifestBody, manifestDigest, mediaType, err := imgStore.GetImageManifest(repoA, "1.0")
		So(err, ShouldBeNil)

		manifestPathA := imgStore.BlobPath(repoA, manifestDigest)
		manifestPathB := imgStore.BlobPath(repoB, manifestDigest)
		So(storeDriver.Link(manifestPathA, manifestPathB), ShouldBeNil)
		So(storeDriver.SameFile(manifestPathA, manifestPathB), ShouldBeTrue)

		corruptedBody := bytes.Replace(manifestBody, []byte("good"), []byte("baad"), 1)
		So(corruptedBody, ShouldNotResemble, manifestBody)
		So(len(corruptedBody), ShouldEqual, len(manifestBody))

		_, err = storeDriver.WriteFile(manifestPathA, corruptedBody)
		So(err, ShouldBeNil)
		So(imgStore.VerifyBlobDigestValue(repoA, manifestDigest), ShouldEqual, zerr.ErrBadBlobDigest)
		So(imgStore.VerifyBlobDigestValue(repoB, manifestDigest), ShouldEqual, zerr.ErrBadBlobDigest)

		_, _, err = imgStore.PutImageManifest(context.Background(), repoA, "1.0", mediaType, manifestBody, nil)
		So(err, ShouldBeNil)

		storedBodyA, err := storeDriver.ReadFile(manifestPathA)
		So(err, ShouldBeNil)
		So(storedBodyA, ShouldResemble, manifestBody)

		storedBodyB, err := storeDriver.ReadFile(manifestPathB)
		So(err, ShouldBeNil)
		So(storedBodyB, ShouldResemble, manifestBody)
		So(storeDriver.SameFile(manifestPathA, manifestPathB), ShouldBeTrue)
		So(imgStore.VerifyBlobDigestValue(repoA, manifestDigest), ShouldBeNil)
		So(imgStore.VerifyBlobDigestValue(repoB, manifestDigest), ShouldBeNil)
	})
}

func TestReuploadManifestRepairsRemoteDedupeOrigin(t *testing.T) {
	Convey("Remote dedupe manifest re-upload repairs the cache origin", t, func() {
		const (
			repoA = "remote-manifest-dedupe-a"
			repoB = "remote-manifest-dedupe-b"
			repoC = "remote-manifest-dedupe-c"
		)

		cases := []struct {
			name         string
			deleteOrigin bool
			deleteCache  bool
		}{
			{name: "equal-size corrupted origin"},
			{name: "missing origin", deleteOrigin: true},
			{name: "missing cache", deleteCache: true},
		}

		for _, testCase := range cases {
			Convey(testCase.name, func() {
				rootDir := t.TempDir()
				log := zlog.NewTestLogger()
				storeDriver := &remoteMarkerDriver{Driver: local.New(true)}

				cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
					RootDir:     rootDir,
					Name:        "cache",
					UseRelPaths: true,
				}, log)
				So(err, ShouldBeNil)

				imgStore := imagestore.NewImageStore(rootDir, rootDir, true, true, log,
					monitoring.NewNopMetricServer(), nil, storeDriver, cacheDriver, nil, nil)
				storeController := storage.StoreController{DefaultStore: imgStore}
				image := CreateRandomImage()
				image.Manifest.Annotations = map[string]string{"probe": "good"}

				for _, repo := range []string{repoA, repoB, repoC} {
					So(WriteImageToFileSystem(image, repo, "1.0", storeController), ShouldBeNil)
				}

				manifestBody, manifestDigest, mediaType, err := imgStore.GetImageManifest(repoA, "1.0")
				So(err, ShouldBeNil)

				manifestPaths := []string{
					imgStore.BlobPath(repoA, manifestDigest),
					imgStore.BlobPath(repoB, manifestDigest),
					imgStore.BlobPath(repoC, manifestDigest),
				}
				So(imgStore.RunDedupeForDigest(context.Background(), manifestDigest, true, manifestPaths), ShouldBeNil)

				cachedOrigin, err := cacheDriver.GetBlob(manifestDigest)
				So(err, ShouldBeNil)
				So(path.Clean(path.Join(rootDir, cachedOrigin)), ShouldEqual, path.Clean(manifestPaths[0]))

				switch {
				case testCase.deleteCache:
					for _, manifestPath := range manifestPaths {
						So(cacheDriver.DeleteBlob(manifestDigest, manifestPath), ShouldBeNil)
					}
				case testCase.deleteOrigin:
					So(storeDriver.Delete(manifestPaths[0]), ShouldBeNil)
				default:
					corruptedBody := bytes.Replace(manifestBody, []byte("good"), []byte("baad"), 1)
					So(corruptedBody, ShouldNotResemble, manifestBody)
					So(len(corruptedBody), ShouldEqual, len(manifestBody))
					_, err = storeDriver.WriteFile(manifestPaths[0], corruptedBody)
					So(err, ShouldBeNil)
				}

				_, _, err = imgStore.PutImageManifest(context.Background(), repoB, "1.0", mediaType, manifestBody, nil)

				if testCase.deleteCache {
					So(errors.Is(err, zerr.ErrManifestCacheLookup), ShouldBeTrue)
					So(errors.Is(err, zerr.ErrCacheMiss), ShouldBeTrue)
					storedBody, readErr := storeDriver.ReadFile(manifestPaths[1])
					So(readErr, ShouldBeNil)
					So(storedBody, ShouldBeEmpty)

					return
				}

				So(err, ShouldBeNil)
				storedOrigin, err := storeDriver.ReadFile(manifestPaths[0])
				So(err, ShouldBeNil)
				So(storedOrigin, ShouldResemble, manifestBody)

				for _, manifestPath := range manifestPaths[1:] {
					blobInfo, statErr := storeDriver.Stat(manifestPath)
					So(statErr, ShouldBeNil)
					So(blobInfo.Size(), ShouldEqual, 0)
				}

				cachedOrigin, err = cacheDriver.GetBlob(manifestDigest)
				So(err, ShouldBeNil)
				So(path.Clean(path.Join(rootDir, cachedOrigin)), ShouldEqual, path.Clean(manifestPaths[0]))

				for _, repo := range []string{repoA, repoB, repoC} {
					storedBody, _, _, readErr := imgStore.GetImageManifest(repo, "1.0")
					So(readErr, ShouldBeNil)
					So(storedBody, ShouldResemble, manifestBody)
				}
			})
		}
	})
}

func TestReuploadManifestShortWrite(t *testing.T) {
	Convey("A short manifest repair write returns an error", t, func() {
		const repo = "manifest-short-write"

		baseDriver := local.New(true)
		hookDriver := &stagingHookDriver{Driver: baseDriver}
		_, imgStore, cleanup := newLocalImageStoreWithDriver(t, hookDriver)
		defer cleanup()

		storeController := storage.StoreController{DefaultStore: imgStore}
		image := CreateRandomImage()
		image.Manifest.Annotations = map[string]string{"probe": "good"}
		So(WriteImageToFileSystem(image, repo, "1.0", storeController), ShouldBeNil)

		manifestBody, manifestDigest, mediaType, err := imgStore.GetImageManifest(repo, "1.0")
		So(err, ShouldBeNil)

		corruptedBody := bytes.Replace(manifestBody, []byte("good"), []byte("baad"), 1)
		So(corruptedBody, ShouldNotResemble, manifestBody)
		So(len(corruptedBody), ShouldEqual, len(manifestBody))

		manifestPath := imgStore.BlobPath(repo, manifestDigest)
		_, err = baseDriver.WriteFile(manifestPath, corruptedBody)
		So(err, ShouldBeNil)

		hookDriver.writeFileHook = func(filePath string, content []byte) (int, error, bool) {
			if filePath == manifestPath {
				return len(content) - 1, nil, true
			}

			return 0, nil, false
		}

		_, _, err = imgStore.PutImageManifest(context.Background(), repo, "1.0", mediaType, manifestBody, nil)
		So(errors.Is(err, io.ErrShortWrite), ShouldBeTrue)

		storedBody, err := baseDriver.ReadFile(manifestPath)
		So(err, ShouldBeNil)
		So(storedBody, ShouldResemble, corruptedBody)
	})
}

func TestStorageHandler(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			var (
				firstStore    storageTypes.ImageStore
				secondStore   storageTypes.ImageStore
				thirdStore    storageTypes.ImageStore
				firstRootDir  string
				secondRootDir string
				thirdRootDir  string
			)

			opts := createObjectStoreOpts{
				cacheType:   testcase.cacheType,
				storageType: testcase.storageType,
			}

			if testcase.cacheType == storageConstants.RedisDriverName {
				miniRedis := miniredis.RunT(t)
				opts.miniRedisAddr = "redis://" + miniRedis.Addr()
				defer DumpKeys(t, opts.miniRedisAddr)
			}

			switch testcase.storageType {
			case storageConstants.S3StorageDriverName:
				tskip.SkipS3(t)

				var (
					firstStorageDriver  storageTypes.Driver
					secondStorageDriver storageTypes.Driver
					thirdStorageDriver  storageTypes.Driver
				)

				firstRootDir = "/util_test1"
				opts.rootDir = firstRootDir
				opts.cacheDir = t.TempDir()

				firstStorageDriver, firstStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(firstStorageDriver, firstRootDir)

				secondRootDir = "/util_test2"
				opts.rootDir = secondRootDir
				opts.cacheDir = t.TempDir()

				secondStorageDriver, secondStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(secondStorageDriver, secondRootDir)

				thirdRootDir = "/util_test3"
				opts.rootDir = thirdRootDir
				opts.cacheDir = t.TempDir()

				thirdStorageDriver, thirdStore, _, _ = createObjectsStore(opts)
				defer cleanupStorage(thirdStorageDriver, thirdRootDir)
			case storageConstants.AzureStorageDriverName:
				// The azure image store always reports RootDir() "/" (the driver owns the
				// rootdirectory prefix), so the per-store routing assertions below, which rely
				// on distinct root directories, do not apply to the single-container model.
				t.Skip("storage handler routing assertions are not applicable to azure")
			default:
				firstRootDir = t.TempDir()
				opts.rootDir = firstRootDir
				opts.cacheDir = firstRootDir

				_, firstStore, _, _ = createObjectsStore(opts)

				secondRootDir = t.TempDir()
				opts.rootDir = secondRootDir
				opts.cacheDir = secondRootDir

				_, secondStore, _, _ = createObjectsStore(opts)

				thirdRootDir = t.TempDir()
				opts.rootDir = thirdRootDir
				opts.cacheDir = thirdRootDir

				_, thirdStore, _, _ = createObjectsStore(opts)
			}

			Convey("Test storage handler", t, func() {
				storeController := storage.StoreController{}

				storeController.DefaultStore = firstStore

				subStore := make(map[string]storageTypes.ImageStore)

				subStore["/a"] = secondStore
				subStore["/b"] = thirdStore

				storeController.SubStore = subStore

				imgStore := storeController.GetImageStore("zot-x-test")
				So(imgStore.RootDir(), ShouldEqual, firstRootDir)

				imgStore = storeController.GetImageStore("a/zot-a-test")
				So(imgStore.RootDir(), ShouldEqual, secondRootDir)

				imgStore = storeController.GetImageStore("b/zot-b-test")
				So(imgStore.RootDir(), ShouldEqual, thirdRootDir)

				imgStore = storeController.GetImageStore("c/zot-c-test")
				So(imgStore.RootDir(), ShouldEqual, firstRootDir)
			})
		})
	}
}

func TestRoutePrefix(t *testing.T) {
	Convey("Test route prefix", t, func() {
		routePrefix := storage.GetRoutePrefix("test:latest")
		So(routePrefix, ShouldEqual, "/")

		routePrefix = storage.GetRoutePrefix("a/test:latest")
		So(routePrefix, ShouldEqual, "/a")

		routePrefix = storage.GetRoutePrefix("a/b/test:latest")
		So(routePrefix, ShouldEqual, "/a")
	})
}

func TestGarbageCollectImageManifest(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			log := zlog.NewTestLogger()
			audit := zlog.NewAuditLogger("debug", "")
			metrics := monitoring.NewNopMetricServer()

			ctx := context.Background()

			//nolint: contextcheck
			Convey("Repo layout", t, func(c C) {
				cacheDir := t.TempDir()

				opts := createObjectStoreOpts{
					rootDir:     cacheDir,
					cacheDir:    cacheDir,
					cacheType:   testcase.cacheType,
					storageType: testcase.storageType,
				}

				if testcase.cacheType == storageConstants.RedisDriverName {
					miniRedis := miniredis.RunT(t)
					opts.miniRedisAddr = "redis://" + miniRedis.Addr()
					defer DumpKeys(t, opts.miniRedisAddr)
				}

				Convey("Garbage collect with default/long delay", func() {
					var imgStore storageTypes.ImageStore

					switch testcase.storageType {
					case storageConstants.S3StorageDriverName:
						tskip.SkipS3(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, testDir)
					case storageConstants.AzureStorageDriverName:
						tskip.SkipAzure(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, "/")
					default:
						_, imgStore, _, _ = createObjectsStore(opts)
					}

					gc := gc.NewGarbageCollect(imgStore, mocks.MetaDBMock{}, gc.Options{
						Delay: storageConstants.DefaultGCDelay,
						ImageRetention: config.ImageRetention{
							Delay: storageConstants.DefaultGCDelay,
							Policies: []config.RetentionPolicy{
								{
									Repositories:    []string{"**"},
									DeleteReferrers: true,
								},
							},
						},
					}, audit, log, metrics)

					repoName := "gc-long"

					upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					content := []byte("test-data1")
					buf := bytes.NewBuffer(content)
					buflen := buf.Len()
					bdigest := godigest.FromBytes(content)

					blob, err := imgStore.PutBlobChunk(context.Background(), repoName, upload, 0, int64(buflen), buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repoName, upload, buf, bdigest)
					So(err, ShouldBeNil)

					annotationsMap := make(map[string]string)
					annotationsMap[ispec.AnnotationRefName] = tag

					cblob, cdigest := GetRandomImageConfig()
					_, clen, err := imgStore.FullBlobUpload(context.Background(), repoName, bytes.NewReader(cblob), cdigest)
					So(err, ShouldBeNil)
					So(clen, ShouldEqual, len(cblob))

					hasBlob, _, err := imgStore.CheckBlob(context.Background(), repoName, cdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					manifest := ispec.Manifest{
						SchemaVersion: 2,
						Config: ispec.Descriptor{
							MediaType: "application/vnd.oci.image.config.v1+json",
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/vnd.oci.image.layer.v1.tar",
								Digest:    bdigest,
								Size:      int64(buflen),
							},
						},
						Annotations: annotationsMap,
					}
					manifestBuf, err := json.Marshal(manifest)
					So(err, ShouldBeNil)

					digest := godigest.FromBytes(manifestBuf)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						repoName, tag, ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldBeNil)

					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					// put artifact referencing above image
					artifactBlob := []byte("artifact")
					artifactBlobDigest := godigest.FromBytes(artifactBlob)

					// push layer
					_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
						bytes.NewReader(artifactBlob), artifactBlobDigest)
					So(err, ShouldBeNil)

					// push config
					_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
						bytes.NewReader(ispec.DescriptorEmptyJSON.Data), ispec.DescriptorEmptyJSON.Digest)
					So(err, ShouldBeNil)

					artifactManifest := ispec.Manifest{
						MediaType: ispec.MediaTypeImageManifest,
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/octet-stream",
								Digest:    artifactBlobDigest,
								Size:      int64(len(artifactBlob)),
							},
						},
						Config: ispec.DescriptorEmptyJSON,
						Subject: &ispec.Descriptor{
							MediaType: "application/vnd.oci.image.manifest.v1+json",
							Digest:    digest,
							Size:      int64(len(manifestBuf)),
						},

						SchemaVersion: 2,
					}

					artifactManifestBuf, err := json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactDigest := godigest.FromBytes(artifactManifestBuf)

					// push artifact manifest

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, bdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					err = imgStore.DeleteImageManifest(context.Background(), repoName, digest.String(), false)
					So(err, ShouldBeNil)

					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, bdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)
				})

				Convey("Garbage collect with short delay", func() {
					var imgStore storageTypes.ImageStore

					gcDelay := 1 * time.Second

					switch testcase.storageType {
					case storageConstants.S3StorageDriverName:
						tskip.SkipS3(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, testDir)
					case storageConstants.AzureStorageDriverName:
						tskip.SkipAzure(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, "/")
					default:
						_, imgStore, _, _ = createObjectsStore(opts)
					}

					gc := gc.NewGarbageCollect(imgStore, mocks.MetaDBMock{}, gc.Options{
						Delay: gcDelay,
						ImageRetention: config.ImageRetention{ //nolint: gochecknoglobals
							Delay: gcDelay,
							Policies: []config.RetentionPolicy{
								{
									Repositories:    []string{"**"},
									DeleteReferrers: true,
									DeleteUntagged:  &trueVal,
								},
							},
						},
					}, audit, log, metrics)

					// upload orphan blob
					upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					content := []byte("test-data1")
					buf := bytes.NewBuffer(content)
					buflen := buf.Len()
					odigest := godigest.FromBytes(content)

					blob, err := imgStore.PutBlobChunk(context.Background(), repoName, upload, 0, int64(buflen), buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repoName, upload, buf, odigest)
					So(err, ShouldBeNil)

					// sleep so orphan blob can be GC'ed
					time.Sleep(1 * time.Second)

					// upload blob
					upload, err = imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					content = []byte("test-data2")
					buf = bytes.NewBuffer(content)
					buflen = buf.Len()
					bdigest := godigest.FromBytes(content)

					blob, err = imgStore.PutBlobChunk(context.Background(), repoName, upload, 0, int64(buflen), buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repoName, upload, buf, bdigest)
					So(err, ShouldBeNil)

					annotationsMap := make(map[string]string)
					annotationsMap[ispec.AnnotationRefName] = tag

					cblob, cdigest := GetRandomImageConfig()
					_, clen, err := imgStore.FullBlobUpload(context.Background(), repoName, bytes.NewReader(cblob), cdigest)
					So(err, ShouldBeNil)
					So(clen, ShouldEqual, len(cblob))

					hasBlob, _, err := imgStore.CheckBlob(context.Background(), repoName, cdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					manifest := ispec.Manifest{
						SchemaVersion: 2,
						Config: ispec.Descriptor{
							MediaType: "application/vnd.oci.image.config.v1+json",
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/vnd.oci.image.layer.v1.tar",
								Digest:    bdigest,
								Size:      int64(buflen),
							},
						},
						Annotations: annotationsMap,
					}
					manifestBuf, err := json.Marshal(manifest)
					So(err, ShouldBeNil)

					digest := godigest.FromBytes(manifestBuf)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						repoName, tag, ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldBeNil)

					// put artifact referencing above image
					artifactBlob := []byte("artifact")
					artifactBlobDigest := godigest.FromBytes(artifactBlob)

					// push layer
					_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
						bytes.NewReader(artifactBlob), artifactBlobDigest)
					So(err, ShouldBeNil)

					// push config
					_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
						bytes.NewReader(ispec.DescriptorEmptyJSON.Data), ispec.DescriptorEmptyJSON.Digest)
					So(err, ShouldBeNil)

					artifactManifest := ispec.Manifest{
						MediaType: ispec.MediaTypeImageManifest,
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/octet-stream",
								Digest:    artifactBlobDigest,
								Size:      int64(len(artifactBlob)),
							},
						},
						Config: ispec.DescriptorEmptyJSON,
						Subject: &ispec.Descriptor{
							MediaType: ispec.MediaTypeImageManifest,
							Digest:    digest,
							Size:      int64(len(manifestBuf)),
						},

						SchemaVersion: 2,
					}

					artifactManifestBuf, err := json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactDigest := godigest.FromBytes(artifactManifestBuf)

					// push artifact manifest

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					// push artifact manifest pointing to artifact above
					artifactManifest.Subject = &ispec.Descriptor{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    artifactDigest,
						Size:      int64(len(artifactManifestBuf)),
					}
					artifactManifest.ArtifactType = "application/forArtifact" //nolint: goconst

					artifactManifestBuf, err = json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactOfArtifactManifestDigest := godigest.FromBytes(artifactManifestBuf)

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactOfArtifactManifestDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					// push orphan artifact (missing subject)
					artifactManifest.Subject = &ispec.Descriptor{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    godigest.FromBytes([]byte("miss")),
						Size:      int64(30),
					}
					artifactManifest.ArtifactType = "application/orphan" //nolint: goconst

					artifactManifestBuf, err = json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					orphanArtifactManifestDigest := godigest.FromBytes(artifactManifestBuf)

					// push orphan artifact manifest

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, orphanArtifactManifestDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, odigest)
					So(err, ShouldNotBeNil)
					So(hasBlob, ShouldEqual, false)

					hasBlob, _, _, err = imgStore.StatBlob(repoName, odigest)
					So(err, ShouldNotBeNil)
					So(hasBlob, ShouldEqual, false)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, bdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					hasBlob, _, _, err = imgStore.StatBlob(repoName, bdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					// sleep so orphan blob can be GC'ed
					time.Sleep(1 * time.Second)

					Convey("Garbage collect blobs after manifest is removed", func() {
						err = imgStore.DeleteImageManifest(context.Background(), repoName, digest.String(), false)
						So(err, ShouldBeNil)

						err = gc.CleanRepo(ctx, repoName)
						So(err, ShouldBeNil)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, bdigest)
						So(err, ShouldNotBeNil)
						So(hasBlob, ShouldEqual, false)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
						So(err, ShouldNotBeNil)
						So(hasBlob, ShouldEqual, false)

						// check artifacts are gc'ed
						_, _, _, err := imgStore.GetImageManifest(repoName, artifactDigest.String())
						So(err, ShouldNotBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
						So(err, ShouldNotBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, orphanArtifactManifestDigest.String())
						So(err, ShouldNotBeNil)

						// check it gc'ed repo
						exists := imgStore.DirExists(path.Join(imgStore.RootDir(), repoName))
						So(exists, ShouldBeFalse)
					})

					Convey("Garbage collect - don't gc manifests/blobs which are referenced by another image", func() {
						// upload same image with another tag
						_, _, err = imgStore.PutImageManifest(context.Background(),
							repoName, "2.0", ispec.MediaTypeImageManifest, manifestBuf, nil)
						So(err, ShouldBeNil)

						err = imgStore.DeleteImageManifest(context.Background(), repoName, tag, false)
						So(err, ShouldBeNil)

						err = gc.CleanRepo(ctx, repoName)
						So(err, ShouldBeNil)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, bdigest)
						So(err, ShouldBeNil)
						So(hasBlob, ShouldEqual, true)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, digest)
						So(err, ShouldBeNil)
						So(hasBlob, ShouldEqual, true)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
						So(err, ShouldBeNil)
						So(hasBlob, ShouldEqual, true)

						// orphan artifact should be deleted
						_, _, _, err = imgStore.GetImageManifest(repoName, orphanArtifactManifestDigest.String())
						So(err, ShouldNotBeNil)

						// check artifacts manifests
						_, _, _, err := imgStore.GetImageManifest(repoName, artifactDigest.String())
						So(err, ShouldBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
						So(err, ShouldBeNil)
					})
				})

				Convey("Garbage collect with dedupe", func() {
					// garbage-collect is repo-local and dedupe is global and they can interact in strange ways
					var imgStore storageTypes.ImageStore

					gcDelay := 3 * time.Second

					switch testcase.storageType {
					case storageConstants.S3StorageDriverName:
						tskip.SkipS3(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, testDir)
					case storageConstants.AzureStorageDriverName:
						tskip.SkipAzure(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, "/")
					default:
						_, imgStore, _, _ = createObjectsStore(opts)
					}

					gc := gc.NewGarbageCollect(imgStore, mocks.MetaDBMock{}, gc.Options{
						Delay:          gcDelay,
						ImageRetention: DeleteReferrers,
					}, audit, log, metrics)

					// first upload an image to the first repo and wait for GC timeout

					repo1Name := "gc1"

					// upload blob
					upload, err := imgStore.NewBlobUpload(context.Background(), repo1Name, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					content := []byte("test-data")
					buf := bytes.NewBuffer(content)
					buflen := buf.Len()
					bdigest := godigest.FromBytes(content)
					tdigest := bdigest

					blob, err := imgStore.PutBlobChunk(context.Background(), repo1Name, upload, 0, int64(buflen), buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repo1Name, upload, buf, bdigest)
					So(err, ShouldBeNil)

					annotationsMap := make(map[string]string)
					annotationsMap[ispec.AnnotationRefName] = tag

					cblob, cdigest := GetRandomImageConfig()
					_, clen, err := imgStore.FullBlobUpload(context.Background(), repo1Name, bytes.NewReader(cblob), cdigest)
					So(err, ShouldBeNil)
					So(clen, ShouldEqual, len(cblob))

					hasBlob, _, err := imgStore.CheckBlob(context.Background(), repo1Name, cdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					manifest := ispec.Manifest{
						SchemaVersion: 2,
						Config: ispec.Descriptor{
							MediaType: "application/vnd.oci.image.config.v1+json",
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/vnd.oci.image.layer.v1.tar",
								Digest:    bdigest,
								Size:      int64(buflen),
							},
						},
						Annotations: annotationsMap,
					}
					manifestBuf, err := json.Marshal(manifest)
					So(err, ShouldBeNil)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						repo1Name, tag, ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldBeNil)

					// sleep so past GC timeout
					time.Sleep(3 * time.Second)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repo1Name, tdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repo1Name, tdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					// upload another image into a second repo with the same blob contents so dedupe is triggered

					repo2Name := "gc2"

					upload, err = imgStore.NewBlobUpload(context.Background(), repo2Name, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					buf = bytes.NewBuffer(content)
					buflen = buf.Len()

					blob, err = imgStore.PutBlobChunk(context.Background(), repo2Name, upload, 0, int64(buflen), buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repo2Name, upload, buf, bdigest)
					So(err, ShouldBeNil)

					annotationsMap = make(map[string]string)
					annotationsMap[ispec.AnnotationRefName] = tag

					cblob, cdigest = GetRandomImageConfig()
					_, clen, err = imgStore.FullBlobUpload(context.Background(), repo2Name, bytes.NewReader(cblob), cdigest)
					So(err, ShouldBeNil)
					So(clen, ShouldEqual, len(cblob))

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repo2Name, cdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					manifest = ispec.Manifest{
						Config: ispec.Descriptor{
							MediaType: "application/vnd.oci.image.config.v1+json",
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/vnd.oci.image.layer.v1.tar",
								Digest:    bdigest,
								Size:      int64(buflen),
							},
						},
						Annotations: annotationsMap,

						SchemaVersion: 2,
					}
					manifestBuf, err = json.Marshal(manifest)
					So(err, ShouldBeNil)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						repo2Name, tag, ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldBeNil)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repo2Name, bdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					// immediately upload any other image to second repo which should invoke GC inline, but expect layers to persist

					upload, err = imgStore.NewBlobUpload(context.Background(), repo2Name, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					content = []byte("test-data-more")
					buf = bytes.NewBuffer(content)
					buflen = buf.Len()
					bdigest = godigest.FromBytes(content)

					blob, err = imgStore.PutBlobChunk(context.Background(), repo2Name, upload, 0, int64(buflen), buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repo2Name, upload, buf, bdigest)
					So(err, ShouldBeNil)

					annotationsMap = make(map[string]string)
					annotationsMap[ispec.AnnotationRefName] = tag

					cblob, cdigest = GetRandomImageConfig()
					_, clen, err = imgStore.FullBlobUpload(context.Background(), repo2Name, bytes.NewReader(cblob), cdigest)
					So(err, ShouldBeNil)
					So(clen, ShouldEqual, len(cblob))

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repo2Name, cdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					manifest = ispec.Manifest{
						Config: ispec.Descriptor{
							MediaType: "application/vnd.oci.image.config.v1+json",
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/vnd.oci.image.layer.v1.tar",
								Digest:    bdigest,
								Size:      int64(buflen),
							},
						},
						Annotations: annotationsMap,

						SchemaVersion: 2,
					}
					manifestBuf, err = json.Marshal(manifest)
					So(err, ShouldBeNil)

					digest := godigest.FromBytes(manifestBuf)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						repo2Name, tag, ispec.MediaTypeImageManifest, manifestBuf, nil)
					So(err, ShouldBeNil)

					err = gc.CleanRepo(ctx, repo2Name)
					So(err, ShouldBeNil)

					// original blob should exist
					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repo2Name, tdigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					_, _, _, err = imgStore.GetImageManifest(repo2Name, digest.String())
					So(err, ShouldBeNil)
				})
			})
		})
	}
}

func TestGarbageCollectImageIndex(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			log := zlog.NewTestLogger()
			audit := zlog.NewAuditLogger("debug", "")
			metrics := monitoring.NewNopMetricServer()

			ctx := context.Background()

			//nolint: contextcheck
			Convey("Repo layout", t, func(c C) {
				cacheDir := t.TempDir()

				opts := createObjectStoreOpts{
					rootDir:     cacheDir,
					cacheDir:    cacheDir,
					cacheType:   testcase.cacheType,
					storageType: testcase.storageType,
				}

				if testcase.cacheType == storageConstants.RedisDriverName {
					miniRedis := miniredis.RunT(t)
					opts.miniRedisAddr = "redis://" + miniRedis.Addr()
					defer DumpKeys(t, opts.miniRedisAddr)
				}

				Convey("Garbage collect with default/long delay", func() {
					var imgStore storageTypes.ImageStore

					switch testcase.storageType {
					case storageConstants.S3StorageDriverName:
						tskip.SkipS3(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, testDir)
					case storageConstants.AzureStorageDriverName:
						tskip.SkipAzure(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, "/")
					default:
						_, imgStore, _, _ = createObjectsStore(opts)
					}

					gc := gc.NewGarbageCollect(imgStore, mocks.MetaDBMock{}, gc.Options{
						Delay:          storageConstants.DefaultGCDelay,
						ImageRetention: DeleteReferrers,
					}, audit, log, metrics)

					repoName := "gc-long"

					bdgst, digest, indexDigest, indexSize := pushRandomImageIndex(imgStore, repoName)

					// put artifact referencing above image
					artifactBlob := []byte("artifact")
					artifactBlobDigest := godigest.FromBytes(artifactBlob)

					// push layer
					_, _, err := imgStore.FullBlobUpload(context.Background(), repoName,
						bytes.NewReader(artifactBlob), artifactBlobDigest)
					So(err, ShouldBeNil)

					// push config
					_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
						bytes.NewReader(ispec.DescriptorEmptyJSON.Data), ispec.DescriptorEmptyJSON.Digest)
					So(err, ShouldBeNil)

					artifactManifest := ispec.Manifest{
						MediaType: ispec.MediaTypeImageManifest,
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/octet-stream",
								Digest:    artifactBlobDigest,
								Size:      int64(len(artifactBlob)),
							},
						},
						Config: ispec.DescriptorEmptyJSON,
						Subject: &ispec.Descriptor{
							MediaType: ispec.MediaTypeImageIndex,
							Digest:    indexDigest,
							Size:      indexSize,
						},

						SchemaVersion: 2,
					}

					artifactManifestBuf, err := json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactDigest := godigest.FromBytes(artifactManifestBuf)

					// push artifact manifest referencing index image

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					artifactManifest.Subject = &ispec.Descriptor{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    digest,
						Size:      indexSize,
					}

					artifactManifestBuf, err = json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactManifestDigest := godigest.FromBytes(artifactManifestBuf)

					// push artifact manifest referencing a manifest from index image

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactManifestDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					hasBlob, _, err := imgStore.CheckBlob(context.Background(), repoName, bdgst)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					Convey("delete index manifest, layers should be persisted", func() {
						err = imgStore.DeleteImageManifest(context.Background(), repoName, indexDigest.String(), false)
						So(err, ShouldBeNil)

						err = gc.CleanRepo(ctx, repoName)
						So(err, ShouldBeNil)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, bdgst)
						So(err, ShouldBeNil)
						So(hasBlob, ShouldEqual, true)

						// check last manifest from index image
						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, digest)
						So(err, ShouldBeNil)
						So(hasBlob, ShouldEqual, true)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
						So(err, ShouldBeNil)
						So(hasBlob, ShouldEqual, true)
					})
				})

				Convey("Garbage collect with short delay", func() {
					var imgStore storageTypes.ImageStore

					gcDelay := 2 * time.Second
					imageRetentionDelay := 2 * time.Second

					switch testcase.storageType {
					case storageConstants.S3StorageDriverName:
						tskip.SkipS3(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, testDir)
					case storageConstants.AzureStorageDriverName:
						tskip.SkipAzure(t)

						uuid, err := guuid.NewV4()
						if err != nil {
							panic(err)
						}

						testDir := path.Join("/oci-repo-test", uuid.String())
						opts.rootDir = testDir

						var store storageTypes.Driver

						store, imgStore, _, _ = createObjectsStore(opts)
						defer cleanupStorage(store, "/")
					default:
						_, imgStore, _, _ = createObjectsStore(opts)
					}

					gc := gc.NewGarbageCollect(imgStore, mocks.MetaDBMock{}, gc.Options{
						Delay: gcDelay,
						ImageRetention: config.ImageRetention{ //nolint: gochecknoglobals
							Delay: imageRetentionDelay,
							Policies: []config.RetentionPolicy{
								{
									Repositories:    []string{"**"},
									DeleteReferrers: true,
									DeleteUntagged:  &trueVal,
								},
							},
						},
					}, audit, log, metrics)

					// upload orphan blob
					upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					content := []byte("test-data1")
					buf := bytes.NewBuffer(content)
					buflen := buf.Len()
					odigest := godigest.FromBytes(content)

					blob, err := imgStore.PutBlobChunk(context.Background(), repoName, upload, 0, int64(buflen), buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repoName, upload, buf, odigest)
					So(err, ShouldBeNil)

					bdgst, digest, indexDigest, indexSize := pushRandomImageIndex(imgStore, repoName)

					// put artifact referencing above image
					artifactBlob := []byte("artifact")
					artifactBlobDigest := godigest.FromBytes(artifactBlob)

					// push layer
					_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
						bytes.NewReader(artifactBlob), artifactBlobDigest)
					So(err, ShouldBeNil)

					// push config
					_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
						bytes.NewReader(ispec.DescriptorEmptyJSON.Data), ispec.DescriptorEmptyJSON.Digest)
					So(err, ShouldBeNil)

					// push artifact manifest pointing to index
					artifactManifest := ispec.Manifest{
						MediaType: ispec.MediaTypeImageManifest,
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/octet-stream",
								Digest:    artifactBlobDigest,
								Size:      int64(len(artifactBlob)),
							},
						},
						Config: ispec.DescriptorEmptyJSON,
						Subject: &ispec.Descriptor{
							MediaType: ispec.MediaTypeImageIndex,
							Digest:    indexDigest,
							Size:      indexSize,
						},
						ArtifactType: "application/forIndex",

						SchemaVersion: 2,
					}

					artifactManifestBuf, err := json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactDigest := godigest.FromBytes(artifactManifestBuf)

					// push artifact manifest

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					artifactManifest.Subject = &ispec.Descriptor{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    digest,
						Size:      int64(len(content)),
					}
					artifactManifest.ArtifactType = "application/forManifestInIndex"

					artifactManifestIndexBuf, err := json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactManifestIndexDigest := godigest.FromBytes(artifactManifestIndexBuf)

					// push artifact manifest referencing a manifest from index image

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactManifestIndexDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestIndexBuf, nil)
					So(err, ShouldBeNil)

					// push artifact manifest pointing to artifact above
					artifactManifest.Subject = &ispec.Descriptor{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    artifactDigest,
						Size:      int64(len(artifactManifestBuf)),
					}
					artifactManifest.ArtifactType = "application/forArtifact"

					artifactManifestBuf, err = json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactOfArtifactManifestDigest := godigest.FromBytes(artifactManifestBuf)

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactOfArtifactManifestDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					// push orphan artifact (missing subject)
					artifactManifest.Subject = &ispec.Descriptor{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    godigest.FromBytes([]byte("miss")),
						Size:      int64(30),
					}
					artifactManifest.ArtifactType = "application/orphan"

					artifactManifestBuf, err = json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					orphanArtifactManifestDigest := godigest.FromBytes(artifactManifestBuf)

					// push orphan artifact manifest

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, orphanArtifactManifestDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)

					hasBlob, _, err := imgStore.CheckBlob(context.Background(), repoName, bdgst)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					hasBlob, _, _, err = imgStore.StatBlob(repoName, bdgst)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
					So(err, ShouldBeNil)
					So(hasBlob, ShouldEqual, true)

					time.Sleep(2 * time.Second)

					Convey("delete inner referenced manifest", func() {
						err = gc.CleanRepo(ctx, repoName)
						So(err, ShouldBeNil)

						// check orphan artifact is gc'ed
						_, _, _, err = imgStore.GetImageManifest(repoName, orphanArtifactManifestDigest.String())
						So(err, ShouldNotBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
						So(err, ShouldBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
						So(err, ShouldBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactDigest.String())
						So(err, ShouldBeNil)

						err = imgStore.DeleteImageManifest(context.Background(), repoName, artifactDigest.String(), false)
						So(err, ShouldBeNil)

						err = gc.CleanRepo(ctx, repoName)
						So(err, ShouldBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
						So(err, ShouldNotBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
						So(err, ShouldBeNil)
					})

					Convey("delete index manifest, references should not be persisted", func() {
						err = gc.CleanRepo(ctx, repoName)
						So(err, ShouldBeNil)

						// check orphan artifact is gc'ed
						_, _, _, err = imgStore.GetImageManifest(repoName, orphanArtifactManifestDigest.String())
						So(err, ShouldNotBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
						So(err, ShouldBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
						So(err, ShouldBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactDigest.String())
						So(err, ShouldBeNil)

						err = imgStore.DeleteImageManifest(context.Background(), repoName, indexDigest.String(), false)
						So(err, ShouldBeNil)

						err = gc.CleanRepo(ctx, repoName)
						So(err, ShouldBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactDigest.String())
						So(err, ShouldNotBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
						So(err, ShouldNotBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
						So(err, ShouldNotBeNil)

						// orphan blob
						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, odigest)
						So(err, ShouldNotBeNil)
						So(hasBlob, ShouldEqual, false)

						hasBlob, _, _, err = imgStore.StatBlob(repoName, odigest)
						So(err, ShouldNotBeNil)
						So(hasBlob, ShouldEqual, false)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, bdgst)
						So(err, ShouldNotBeNil)
						So(hasBlob, ShouldEqual, false)

						// check last manifest from index image
						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, digest)
						So(err, ShouldNotBeNil)
						So(hasBlob, ShouldEqual, false)

						// check referrer is gc'ed
						_, _, _, err := imgStore.GetImageManifest(repoName, artifactDigest.String())
						So(err, ShouldNotBeNil)

						_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
						So(err, ShouldNotBeNil)

						hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
						So(err, ShouldNotBeNil)
						So(hasBlob, ShouldEqual, false)

						// check it gc'ed repo
						exists := imgStore.DirExists(path.Join(imgStore.RootDir(), repoName))
						So(exists, ShouldBeFalse)
					})
				})
			})
		})
	}
}

func TestGarbageCollectChainedImageIndexes(t *testing.T) {
	for _, testcase := range testCases {
		t.Run(testcase.testCaseName, func(t *testing.T) {
			log := zlog.NewTestLogger()
			audit := zlog.NewAuditLogger("debug", "")
			metrics := monitoring.NewNopMetricServer()

			ctx := context.Background()

			//nolint: contextcheck
			Convey("Garbage collect with short delay", t, func() {
				var imgStore storageTypes.ImageStore

				gcDelay := 5 * time.Second
				imageRetentionDelay := 5 * time.Second

				cacheDir := t.TempDir()

				opts := createObjectStoreOpts{
					rootDir:     cacheDir,
					cacheDir:    cacheDir,
					cacheType:   testcase.cacheType,
					storageType: testcase.storageType,
				}

				if testcase.cacheType == storageConstants.RedisDriverName {
					miniRedis := miniredis.RunT(t)
					opts.miniRedisAddr = "redis://" + miniRedis.Addr()
					defer DumpKeys(t, opts.miniRedisAddr)
				}

				switch testcase.storageType {
				case storageConstants.S3StorageDriverName:
					tskip.SkipS3(t)

					uuid, err := guuid.NewV4()
					if err != nil {
						panic(err)
					}

					testDir := path.Join("/oci-repo-test", uuid.String())
					opts.rootDir = testDir

					var store storageTypes.Driver

					store, imgStore, _, _ = createObjectsStore(opts)
					defer cleanupStorage(store, testDir)
				case storageConstants.AzureStorageDriverName:
					tskip.SkipAzure(t)

					uuid, err := guuid.NewV4()
					if err != nil {
						panic(err)
					}

					testDir := path.Join("/oci-repo-test", uuid.String())
					opts.rootDir = testDir

					var store storageTypes.Driver

					store, imgStore, _, _ = createObjectsStore(opts)
					defer cleanupStorage(store, "/")
				default:
					_, imgStore, _, _ = createObjectsStore(opts)
				}

				gc := gc.NewGarbageCollect(imgStore, mocks.MetaDBMock{}, gc.Options{
					Delay: gcDelay,
					ImageRetention: config.ImageRetention{ //nolint: gochecknoglobals
						Delay: imageRetentionDelay,
						Policies: []config.RetentionPolicy{
							{
								Repositories:    []string{"**"},
								DeleteReferrers: true,
								DeleteUntagged:  &trueVal,
							},
						},
					},
				}, audit, log, metrics)

				// upload orphan blob
				upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
				So(err, ShouldBeNil)
				So(upload, ShouldNotBeEmpty)

				content := []byte("test-data1")
				buf := bytes.NewBuffer(content)
				buflen := buf.Len()
				odigest := godigest.FromBytes(content)

				blob, err := imgStore.PutBlobChunk(context.Background(), repoName, upload, 0, int64(buflen), buf)
				So(err, ShouldBeNil)
				So(blob, ShouldEqual, buflen)

				err = imgStore.FinishBlobUpload(repoName, upload, buf, odigest)
				So(err, ShouldBeNil)

				content = []byte("this is a blob")
				bdgst := godigest.FromBytes(content)
				So(bdgst, ShouldNotBeNil)

				_, bsize, err := imgStore.FullBlobUpload(context.Background(), repoName, bytes.NewReader(content), bdgst)
				So(err, ShouldBeNil)
				So(bsize, ShouldEqual, len(content))

				artifactBlob := []byte("artifact")
				artifactBlobDigest := godigest.FromBytes(artifactBlob)

				// push layer
				_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
					bytes.NewReader(artifactBlob), artifactBlobDigest)
				So(err, ShouldBeNil)

				// push config
				_, _, err = imgStore.FullBlobUpload(context.Background(), repoName,
					bytes.NewReader(ispec.DescriptorEmptyJSON.Data), ispec.DescriptorEmptyJSON.Digest)
				So(err, ShouldBeNil)

				var index ispec.Index
				index.SchemaVersion = 2
				index.MediaType = ispec.MediaTypeImageIndex

				var digest godigest.Digest

				for range 4 { //nolint: dupl
					// upload image config blob
					upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					cblob, cdigest := GetRandomImageConfig()
					buf := bytes.NewBuffer(cblob)
					buflen := buf.Len()
					blob, err := imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repoName, upload, buf, cdigest)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					// create a manifest
					manifest := ispec.Manifest{
						SchemaVersion: 2,
						Config: ispec.Descriptor{
							MediaType: ispec.MediaTypeImageConfig,
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: ispec.MediaTypeImageLayer,
								Digest:    bdgst,
								Size:      bsize,
							},
						},
					}
					content, err = json.Marshal(manifest)
					So(err, ShouldBeNil)

					digest = godigest.FromBytes(content)
					So(digest, ShouldNotBeNil)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						repoName, digest.String(), ispec.MediaTypeImageManifest, content, nil)
					So(err, ShouldBeNil)

					index.Manifests = append(index.Manifests, ispec.Descriptor{
						Digest:    digest,
						MediaType: ispec.MediaTypeImageManifest,
						Size:      int64(len(content)),
					})

					// for each manifest inside index, push an artifact
					artifactManifest := ispec.Manifest{
						MediaType: ispec.MediaTypeImageManifest,
						Layers: []ispec.Descriptor{
							{
								MediaType: "application/octet-stream",
								Digest:    artifactBlobDigest,
								Size:      int64(len(artifactBlob)),
							},
						},
						Config: ispec.DescriptorEmptyJSON,
						Subject: &ispec.Descriptor{
							MediaType: ispec.MediaTypeImageManifest,
							Digest:    digest,
							Size:      int64(len(content)),
						},
						ArtifactType: "application/forManifestInInnerIndex",

						SchemaVersion: 2,
					}

					artifactManifestBuf, err := json.Marshal(artifactManifest)
					So(err, ShouldBeNil)

					artifactDigest := godigest.FromBytes(artifactManifestBuf)

					// push artifact manifest

					_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactDigest.String(),
						ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
					So(err, ShouldBeNil)
				}

				// also add a new image index inside this one
				var innerIndex ispec.Index
				innerIndex.SchemaVersion = 2
				innerIndex.MediaType = ispec.MediaTypeImageIndex

				for range 3 { //nolint: dupl
					// upload image config blob
					upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
					So(err, ShouldBeNil)
					So(upload, ShouldNotBeEmpty)

					cblob, cdigest := GetRandomImageConfig()
					buf := bytes.NewBuffer(cblob)
					buflen := buf.Len()
					blob, err := imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					err = imgStore.FinishBlobUpload(repoName, upload, buf, cdigest)
					So(err, ShouldBeNil)
					So(blob, ShouldEqual, buflen)

					// create a manifest
					manifest := ispec.Manifest{
						SchemaVersion: 2,
						Config: ispec.Descriptor{
							MediaType: ispec.MediaTypeImageConfig,
							Digest:    cdigest,
							Size:      int64(len(cblob)),
						},
						Layers: []ispec.Descriptor{
							{
								MediaType: ispec.MediaTypeImageLayer,
								Digest:    bdgst,
								Size:      bsize,
							},
						},
					}
					content, err = json.Marshal(manifest)
					So(err, ShouldBeNil)

					digest := godigest.FromBytes(content)
					So(digest, ShouldNotBeNil)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						repoName, digest.String(), ispec.MediaTypeImageManifest, content, nil)
					So(err, ShouldBeNil)

					innerIndex.Manifests = append(innerIndex.Manifests, ispec.Descriptor{
						Digest:    digest,
						MediaType: ispec.MediaTypeImageManifest,
						Size:      int64(len(content)),
					})
				}

				// upload inner index image
				innerIndexContent, err := json.Marshal(index)
				So(err, ShouldBeNil)

				innerIndexDigest := godigest.FromBytes(innerIndexContent)
				So(innerIndexDigest, ShouldNotBeNil)

				_, _, err = imgStore.PutImageManifest(context.Background(), repoName, innerIndexDigest.String(),
					ispec.MediaTypeImageIndex, innerIndexContent, nil)
				So(err, ShouldBeNil)

				// add inner index into  root index
				index.Manifests = append(index.Manifests, ispec.Descriptor{
					Digest:    innerIndexDigest,
					MediaType: ispec.MediaTypeImageIndex,
					Size:      int64(len(innerIndexContent)),
				})

				// push root index
				// upload index image
				indexContent, err := json.Marshal(index)
				So(err, ShouldBeNil)

				indexDigest := godigest.FromBytes(indexContent)
				So(indexDigest, ShouldNotBeNil)

				_, _, err = imgStore.PutImageManifest(context.Background(),
					repoName, "1.0", ispec.MediaTypeImageIndex, indexContent, nil)
				So(err, ShouldBeNil)

				artifactManifest := ispec.Manifest{
					MediaType: ispec.MediaTypeImageManifest,
					Layers: []ispec.Descriptor{
						{
							MediaType: "application/octet-stream",
							Digest:    artifactBlobDigest,
							Size:      int64(len(artifactBlob)),
						},
					},
					Config: ispec.DescriptorEmptyJSON,
					Subject: &ispec.Descriptor{
						MediaType: ispec.MediaTypeImageIndex,
						Digest:    indexDigest,
						Size:      int64(len(indexContent)),
					},
					ArtifactType: "application/forIndex",

					SchemaVersion: 2,
				}

				artifactManifestBuf, err := json.Marshal(artifactManifest)
				So(err, ShouldBeNil)

				artifactDigest := godigest.FromBytes(artifactManifestBuf)

				// push artifact manifest

				_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactDigest.String(),
					ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
				So(err, ShouldBeNil)

				artifactManifest.Subject = &ispec.Descriptor{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    digest,
					Size:      int64(len(content)),
				}
				artifactManifest.ArtifactType = "application/forManifestInIndex"

				artifactManifestIndexBuf, err := json.Marshal(artifactManifest)
				So(err, ShouldBeNil)

				artifactManifestIndexDigest := godigest.FromBytes(artifactManifestIndexBuf)

				// push artifact manifest referencing a manifest from index image

				_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactManifestIndexDigest.String(),
					ispec.MediaTypeImageManifest, artifactManifestIndexBuf, nil)
				So(err, ShouldBeNil)

				artifactManifest.Subject = &ispec.Descriptor{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    innerIndexDigest,
					Size:      int64(len(innerIndexContent)),
				}
				artifactManifest.ArtifactType = "application/forInnerIndex"

				artifactManifestInnerIndexBuf, err := json.Marshal(artifactManifest)
				So(err, ShouldBeNil)

				artifactManifestInnerIndexDigest := godigest.FromBytes(artifactManifestInnerIndexBuf)

				// push artifact manifest referencing a manifest from index image

				_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactManifestInnerIndexDigest.String(),
					ispec.MediaTypeImageManifest, artifactManifestInnerIndexBuf, nil)
				So(err, ShouldBeNil)

				// push artifact manifest pointing to artifact above

				artifactManifest.Subject = &ispec.Descriptor{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    artifactDigest,
					Size:      int64(len(artifactManifestBuf)),
				}
				artifactManifest.ArtifactType = "application/forArtifact"

				artifactManifestBuf, err = json.Marshal(artifactManifest)
				So(err, ShouldBeNil)

				artifactOfArtifactManifestDigest := godigest.FromBytes(artifactManifestBuf)

				_, _, err = imgStore.PutImageManifest(context.Background(), repoName, artifactOfArtifactManifestDigest.String(),
					ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
				So(err, ShouldBeNil)

				// push orphan artifact (missing subject)
				artifactManifest.Subject = &ispec.Descriptor{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    godigest.FromBytes([]byte("miss")),
					Size:      int64(30),
				}
				artifactManifest.ArtifactType = "application/orphan"

				artifactManifestBuf, err = json.Marshal(artifactManifest)
				So(err, ShouldBeNil)

				orphanArtifactManifestDigest := godigest.FromBytes(artifactManifestBuf)

				// push orphan artifact manifest

				_, _, err = imgStore.PutImageManifest(context.Background(), repoName, orphanArtifactManifestDigest.String(),
					ispec.MediaTypeImageManifest, artifactManifestBuf, nil)
				So(err, ShouldBeNil)

				hasBlob, _, err := imgStore.CheckBlob(context.Background(), repoName, bdgst)
				So(err, ShouldBeNil)
				So(hasBlob, ShouldEqual, true)

				hasBlob, _, _, err = imgStore.StatBlob(repoName, bdgst)
				So(err, ShouldBeNil)
				So(hasBlob, ShouldEqual, true)

				hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
				So(err, ShouldBeNil)
				So(hasBlob, ShouldEqual, true)

				time.Sleep(5 * time.Second)

				Convey("delete inner referenced manifest", func() {
					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					// check orphan artifact is gc'ed
					_, _, _, err = imgStore.GetImageManifest(repoName, orphanArtifactManifestDigest.String())
					So(err, ShouldNotBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
					So(err, ShouldBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
					So(err, ShouldBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactDigest.String())
					So(err, ShouldBeNil)

					err = imgStore.DeleteImageManifest(context.Background(), repoName, artifactDigest.String(), false)
					So(err, ShouldBeNil)

					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
					So(err, ShouldNotBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
					So(err, ShouldBeNil)
				})

				Convey("delete index manifest, references should not be persisted", func() {
					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					// check orphan artifact is gc'ed
					_, _, _, err = imgStore.GetImageManifest(repoName, orphanArtifactManifestDigest.String())
					So(err, ShouldNotBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
					So(err, ShouldBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
					So(err, ShouldBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactDigest.String())
					So(err, ShouldBeNil)

					err = imgStore.DeleteImageManifest(context.Background(), repoName, indexDigest.String(), false)
					So(err, ShouldBeNil)

					err = gc.CleanRepo(ctx, repoName)
					So(err, ShouldBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactDigest.String())
					So(err, ShouldNotBeNil)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactOfArtifactManifestDigest.String())
					So(err, ShouldNotBeNil)

					// orphan blob
					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, odigest)
					So(err, ShouldNotBeNil)
					So(hasBlob, ShouldEqual, false)

					hasBlob, _, _, err = imgStore.StatBlob(repoName, odigest)
					So(err, ShouldNotBeNil)
					So(hasBlob, ShouldEqual, false)

					// check artifact is gc'ed
					_, _, _, err := imgStore.GetImageManifest(repoName, artifactDigest.String())
					So(err, ShouldNotBeNil)

					// check inner index artifact is gc'ed
					_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestInnerIndexDigest.String())
					So(err, ShouldNotBeNil)

					// check last manifest from index image
					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, digest)
					So(err, ShouldNotBeNil)
					So(hasBlob, ShouldEqual, false)

					_, _, _, err = imgStore.GetImageManifest(repoName, artifactManifestIndexDigest.String())
					So(err, ShouldNotBeNil)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, artifactBlobDigest)
					So(err, ShouldNotBeNil)
					So(hasBlob, ShouldEqual, false)

					hasBlob, _, err = imgStore.CheckBlob(context.Background(), repoName, bdgst)
					So(err, ShouldNotBeNil)
					So(hasBlob, ShouldEqual, false)

					// check it gc'ed repo
					exists := imgStore.DirExists(path.Join(imgStore.RootDir(), repoName))
					So(exists, ShouldBeFalse)
				})
			})
		})
	}
}

func pushRandomImageIndex(imgStore storageTypes.ImageStore, repoName string,
) (godigest.Digest, godigest.Digest, godigest.Digest, int64) {
	content := []byte("this is a blob")
	bdgst := godigest.FromBytes(content)
	So(bdgst, ShouldNotBeNil)

	_, bsize, err := imgStore.FullBlobUpload(context.Background(), repoName, bytes.NewReader(content), bdgst)
	So(err, ShouldBeNil)
	So(bsize, ShouldEqual, len(content))

	var index ispec.Index
	index.SchemaVersion = 2
	index.MediaType = ispec.MediaTypeImageIndex

	var digest godigest.Digest

	for range 4 { //nolint: dupl
		// upload image config blob
		upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		cblob, cdigest := GetRandomImageConfig()
		buf := bytes.NewBuffer(cblob)
		buflen := buf.Len()
		blob, err := imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		err = imgStore.FinishBlobUpload(repoName, upload, buf, cdigest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		// create a manifest
		manifest := ispec.Manifest{
			SchemaVersion: 2,
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    cdigest,
				Size:      int64(len(cblob)),
			},
			Layers: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageLayer,
					Digest:    bdgst,
					Size:      bsize,
				},
			},
		}
		content, err = json.Marshal(manifest)
		So(err, ShouldBeNil)

		digest = godigest.FromBytes(content)
		So(digest, ShouldNotBeNil)

		_, _, err = imgStore.PutImageManifest(context.Background(),
			repoName, digest.String(), ispec.MediaTypeImageManifest, content, nil)
		So(err, ShouldBeNil)

		index.Manifests = append(index.Manifests, ispec.Descriptor{
			Digest:    digest,
			MediaType: ispec.MediaTypeImageManifest,
			Size:      int64(len(content)),
		})
	}

	// upload index image
	indexContent, err := json.Marshal(index)
	So(err, ShouldBeNil)

	indexDigest := godigest.FromBytes(indexContent)
	So(indexDigest, ShouldNotBeNil)

	_, _, err = imgStore.PutImageManifest(context.Background(), repoName, "1.0",
		ispec.MediaTypeImageIndex, indexContent, nil)
	So(err, ShouldBeNil)

	return bdgst, digest, indexDigest, int64(len(indexContent))
}

func DumpKeys(t *testing.T, redisURL string) {
	t.Helper()

	// Initialize redis client
	connOpts, err := redis.ParseURL(redisURL)
	if err != nil {
		return
	}

	client := redis.NewClient(connOpts)

	// Retrieve all keys
	keys, err := client.Keys(context.Background(), "*").Result()
	if err != nil {
		t.Log("Error retrieving keys:", err)

		return
	}

	// Print the keys
	t.Log("Keys in Redis:")

	for _, key := range keys {
		keyType, err := client.Type(context.Background(), key).Result()
		if err != nil {
			t.Logf("Error retrieving type for key %s: %v\n", key, err)

			continue
		}

		var value string

		switch keyType {
		case "string":
			value, err = client.Get(context.Background(), key).Result()
		case "list":
			values, err := client.LRange(context.Background(), key, 0, -1).Result()
			if err == nil {
				value = fmt.Sprintf("%v", values)
			}
		case "hash":
			values, err := client.HGetAll(context.Background(), key).Result()
			if err == nil {
				value = fmt.Sprintf("%v", values)
			}
		case "set":
			values, err := client.SMembers(context.Background(), key).Result()
			if err == nil {
				value = fmt.Sprintf("%v", values)
			}
		case "zset":
			values, err := client.ZRange(context.Background(), key, 0, -1).Result()
			if err == nil {
				value = fmt.Sprintf("%v", values)
			}
		default:
			value = "Unsupported type"
		}

		if err != nil {
			t.Logf("Error retrieving value for key %s: %v\n", key, err)
		} else {
			t.Logf("Key: %s, Type: %s, Value: %s\n", key, keyType, value)
		}
	}
}

// remoteMarkerDriver models object-storage dedupe: Link creates a zero-byte object
// instead of a filesystem hard link, while all other operations use local storage.
type remoteMarkerDriver struct {
	*local.Driver
}

func (d *remoteMarkerDriver) Name() string {
	return storageConstants.S3StorageDriverName
}

func (d *remoteMarkerDriver) Link(_, dest string) error {
	_, err := d.Driver.WriteFile(dest, nil)

	return err
}

// stagingHookDriver wraps the local driver so staged-write tests can inject WriteFile / Move failures.
type stagingHookDriver struct {
	*local.Driver

	writeFileHook func(filePath string, content []byte) (n int, err error, handled bool)
	moveHook      func(src, dst string) (err error, handled bool)
}

func (h *stagingHookDriver) WriteFile(filePath string, content []byte) (int, error) {
	if h.writeFileHook != nil {
		if n, err, ok := h.writeFileHook(filePath, content); ok {
			return n, err
		}
	}

	return h.Driver.WriteFile(filePath, content)
}

func (h *stagingHookDriver) Move(src, dst string) error {
	if h.moveHook != nil {
		if err, ok := h.moveHook(src, dst); ok {
			return err
		}
	}

	return h.Driver.Move(src, dst)
}

func TestDeleteImageManifest_atomicIndexReplace(t *testing.T) {
	Convey("DeleteImageManifest stages index.json under .uploads then renames it into place", t, func() {
		const repo = "r1"

		// armed once the repo is set up, so only the delete's own writes are hooked
		var armed atomic.Bool

		hookDriver := &stagingHookDriver{Driver: local.New(true)}

		root, imgStore, cleanup := newLocalImageStoreWithDriver(t, hookDriver)
		defer cleanup()

		storeController := storage.StoreController{DefaultStore: imgStore}
		So(WriteImageToFileSystem(CreateRandomImage(), repo, "tag1", storeController), ShouldBeNil)
		So(WriteImageToFileSystem(CreateRandomImage(), repo, "tag2", storeController), ShouldBeNil)

		indexPath := path.Join(root, repo, ispec.ImageIndexFile)

		before, err := os.ReadFile(indexPath)
		So(err, ShouldBeNil)

		Convey("a failed write never leaves index.json torn", func() {
			// an overwrite that is not atomic, as Azure's delete-then-append: a failure part way
			// leaves the file with only some of the new content
			hookDriver.writeFileHook = func(filePath string, content []byte) (int, error, bool) {
				if !armed.Load() || filepath.Base(filePath) != ispec.ImageIndexFile {
					return 0, nil, false
				}

				n, err := hookDriver.Driver.WriteFile(filePath, content[:len(content)/2])
				if err != nil {
					return n, err, true
				}

				return n, io.ErrUnexpectedEOF, true
			}
			armed.Store(true)

			So(imgStore.DeleteImageManifest(context.Background(), repo, "tag1", false), ShouldBeNil)

			after, err := os.ReadFile(indexPath)
			So(err, ShouldBeNil)

			// whole: tag1 is gone, and tag2 is still there
			var index ispec.Index
			So(json.Unmarshal(after, &index), ShouldBeNil)

			tags := []string{}

			for _, desc := range index.Manifests {
				if tag, ok := desc.Annotations[ispec.AnnotationRefName]; ok {
					tags = append(tags, tag)
				}
			}

			So(tags, ShouldResemble, []string{"tag2"})

			_, _, _, err = imgStore.GetImageManifest(repo, "tag2")
			So(err, ShouldBeNil)
		})

		Convey("a failed staging write leaves index.json and every tag unchanged", func() {
			// the disk fills part way through the staging write, leaving a partial staging file
			hookDriver.writeFileHook = func(filePath string, content []byte) (int, error, bool) {
				if armed.Load() && filepath.Base(filepath.Dir(filePath)) == storageConstants.BlobUploadDir {
					n, err := hookDriver.Driver.WriteFile(filePath, content[:len(content)/2])
					if err != nil {
						return n, err, true
					}

					return n, syscall.ENOSPC, true
				}

				return 0, nil, false
			}
			armed.Store(true)

			So(imgStore.DeleteImageManifest(context.Background(), repo, "tag1", false), ShouldNotBeNil)

			after, err := os.ReadFile(indexPath)
			So(err, ShouldBeNil)
			So(string(after), ShouldEqual, string(before))

			for _, tag := range []string{"tag1", "tag2"} {
				_, _, _, err = imgStore.GetImageManifest(repo, tag)
				So(err, ShouldBeNil)
			}

			// the partial staging file is removed
			uploadOrphans, err := filepath.Glob(path.Join(root, repo, storageConstants.BlobUploadDir, "*"))
			So(err, ShouldBeNil)
			So(uploadOrphans, ShouldBeEmpty)
		})
	})
}

func TestPutIndexContent_atomicReplace(t *testing.T) {
	Convey("PutIndexContent stages under .uploads then renames (atomic replace)", t, func() {
		const repo = "r1"

		Convey("staging WriteFile failure leaves index.json unchanged", func() {
			hookDriver := &stagingHookDriver{Driver: local.New(true)}

			root, imgStore, cleanup := newLocalImageStoreWithDriver(t, hookDriver)
			defer cleanup()

			So(imgStore.InitRepo(context.Background(), repo), ShouldBeNil)

			hookDriver.writeFileHook = func(filePath string, content []byte) (int, error, bool) {
				if filepath.Base(filepath.Dir(filePath)) == storageConstants.BlobUploadDir {
					return -1, syscall.ENOSPC, true
				}

				return 0, nil, false
			}

			before, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)
			So(len(before), ShouldBeGreaterThan, 0)

			var idx ispec.Index
			So(json.Unmarshal(before, &idx), ShouldBeNil)
			idx.SchemaVersion = 999

			So(imgStore.PutIndexContent(repo, idx), ShouldNotBeNil)

			after, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)
			So(string(after), ShouldEqual, string(before))

			uploadOrphans, err := filepath.Glob(path.Join(root, repo, storageConstants.BlobUploadDir, "*"))
			So(err, ShouldBeNil)
			So(uploadOrphans, ShouldBeEmpty)
		})

		Convey("short staging write leaves index.json unchanged", func() {
			hookDriver := &stagingHookDriver{Driver: local.New(true)}

			root, imgStore, cleanup := newLocalImageStoreWithDriver(t, hookDriver)
			defer cleanup()

			So(imgStore.InitRepo(context.Background(), repo), ShouldBeNil)

			hookDriver.writeFileHook = func(filePath string, content []byte) (int, error, bool) {
				if filepath.Base(filepath.Dir(filePath)) == storageConstants.BlobUploadDir {
					return len(content) - 1, nil, true
				}

				return 0, nil, false
			}

			before, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)

			var idx ispec.Index
			So(json.Unmarshal(before, &idx), ShouldBeNil)
			idx.SchemaVersion = 1000

			So(errors.Is(imgStore.PutIndexContent(repo, idx), io.ErrShortWrite), ShouldBeTrue)

			after, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)
			So(string(after), ShouldEqual, string(before))

			uploadOrphans, err := filepath.Glob(path.Join(root, repo, storageConstants.BlobUploadDir, "*"))
			So(err, ShouldBeNil)
			So(uploadOrphans, ShouldBeEmpty)
		})

		Convey("Move into index.json failure leaves index.json unchanged", func() {
			hookDriver := &stagingHookDriver{Driver: local.New(true)}

			root, imgStore, cleanup := newLocalImageStoreWithDriver(t, hookDriver)
			defer cleanup()

			So(imgStore.InitRepo(context.Background(), repo), ShouldBeNil)

			hookDriver.moveHook = func(src, dst string) (error, bool) {
				if filepath.Base(dst) == ispec.ImageIndexFile {
					//nolint: err113
					return errors.New("forced move failure"), true
				}

				return nil, false
			}

			before, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)

			var idx ispec.Index
			So(json.Unmarshal(before, &idx), ShouldBeNil)
			idx.SchemaVersion = 42

			So(imgStore.PutIndexContent(repo, idx), ShouldNotBeNil)

			after, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)
			So(string(after), ShouldEqual, string(before))

			uploadOrphans, err := filepath.Glob(path.Join(root, repo, storageConstants.BlobUploadDir, "*"))
			So(err, ShouldBeNil)
			So(uploadOrphans, ShouldBeEmpty)
		})

		Convey("Move error after replacing index.json is treated as committed", func() {
			baseDriver := local.New(true)
			hookDriver := &stagingHookDriver{Driver: baseDriver}

			root, imgStore, cleanup := newLocalImageStoreWithDriver(t, hookDriver)
			defer cleanup()

			So(imgStore.InitRepo(context.Background(), repo), ShouldBeNil)

			hookDriver.moveHook = func(src, dst string) (error, bool) {
				if filepath.Base(dst) != ispec.ImageIndexFile {
					return nil, false
				}

				if err := baseDriver.Move(src, dst); err != nil {
					return err, true
				}

				//nolint: err113
				return errors.New("forced post-commit move failure"), true
			}

			var idx ispec.Index
			before, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)
			So(json.Unmarshal(before, &idx), ShouldBeNil)

			idx.SchemaVersion = 43
			So(imgStore.PutIndexContent(repo, idx), ShouldBeNil)

			after, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)

			var got ispec.Index
			So(json.Unmarshal(after, &got), ShouldBeNil)
			So(got.SchemaVersion, ShouldEqual, 43)

			uploadOrphans, err := filepath.Glob(path.Join(root, repo, storageConstants.BlobUploadDir, "*"))
			So(err, ShouldBeNil)
			So(uploadOrphans, ShouldBeEmpty)
		})

		Convey("success updates index.json and leaves .uploads empty", func() {
			root, imgStore, cleanup := newLocalImageStoreWithDriver(t, nil)
			defer cleanup()

			So(imgStore.InitRepo(context.Background(), repo), ShouldBeNil)

			var idx ispec.Index
			buf, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)
			So(json.Unmarshal(buf, &idx), ShouldBeNil)

			idx.SchemaVersion = 7
			So(imgStore.PutIndexContent(repo, idx), ShouldBeNil)

			after, err := os.ReadFile(path.Join(root, repo, ispec.ImageIndexFile))
			So(err, ShouldBeNil)

			var got ispec.Index
			So(json.Unmarshal(after, &got), ShouldBeNil)
			So(got.SchemaVersion, ShouldEqual, 7)

			uploadOrphans, err := filepath.Glob(path.Join(root, repo, storageConstants.BlobUploadDir, "*"))
			So(err, ShouldBeNil)
			So(uploadOrphans, ShouldBeEmpty)
		})
	})
}

func TestInitRepo_atomicLayoutFiles(t *testing.T) {
	Convey("InitRepo stages oci-layout and index.json under .uploads before moving into place", t, func() {
		const repo = "r1"

		newStore := func(storeDriver storageTypes.Driver) (string, storageTypes.ImageStore) {
			root := t.TempDir()
			imgStore := imagestore.NewImageStore(root, root, true, false, zlog.NewTestLogger(),
				monitoring.NewNopMetricServer(), nil, storeDriver, nil, nil, nil)

			return root, imgStore
		}

		isUploadPath := func(filePath string) bool {
			return filepath.Base(filepath.Dir(filePath)) == storageConstants.BlobUploadDir
		}

		assertNoOrphans := func(root string) {
			uploadOrphans, err := filepath.Glob(path.Join(root, repo, storageConstants.BlobUploadDir, "*"))
			So(err, ShouldBeNil)
			So(uploadOrphans, ShouldBeEmpty)
		}

		layoutExists := func(layoutPath string) bool {
			_, err := os.Stat(layoutPath)

			return err == nil
		}

		hookIndexStage := func(
			writeFn func(filePath string, content []byte) (int, error),
		) func(string, []byte) (int, error, bool) {
			return func(filePath string, content []byte) (int, error, bool) {
				if !isUploadPath(filePath) {
					return 0, nil, false
				}

				layoutPath := path.Join(filepath.Dir(filepath.Dir(filePath)), ispec.ImageLayoutFile)
				if !layoutExists(layoutPath) {
					return 0, nil, false
				}

				n, err := writeFn(filePath, content)

				return n, err, true
			}
		}

		Convey("partial staging ENOSPC for index.json leaves no truncated file and retry succeeds", func() {
			failStaging := true
			base := local.New(true)
			hookDriver := &stagingHookDriver{Driver: base}
			hookDriver.writeFileHook = hookIndexStage(func(filePath string, content []byte) (int, error) {
				if !failStaging {
					return base.WriteFile(filePath, content)
				}

				n, err := base.WriteFile(filePath, content[:len(content)/2])
				if err != nil {
					return n, err
				}

				return n, syscall.ENOSPC
			})

			root, imgStore := newStore(hookDriver)

			indexPath := path.Join(root, repo, ispec.ImageIndexFile)
			So(errors.Is(imgStore.InitRepo(context.Background(), repo), syscall.ENOSPC), ShouldBeTrue)

			_, statErr := os.Stat(indexPath)
			So(errors.Is(statErr, os.ErrNotExist), ShouldBeTrue)
			assertNoOrphans(root)

			failStaging = false
			So(imgStore.InitRepo(context.Background(), repo), ShouldBeNil)

			after, err := os.ReadFile(indexPath)
			So(err, ShouldBeNil)

			var idx ispec.Index
			So(json.Unmarshal(after, &idx), ShouldBeNil)
			So(idx.SchemaVersion, ShouldEqual, 2)
		})

		Convey("partial staging ENOSPC for oci-layout leaves no truncated file and retry succeeds", func() {
			failStaging := true
			base := local.New(true)
			hookDriver := &stagingHookDriver{
				Driver: base,
				writeFileHook: func(filePath string, content []byte) (int, error, bool) {
					if !failStaging || !isUploadPath(filePath) {
						return 0, nil, false
					}

					n, err := base.WriteFile(filePath, content[:len(content)/2])
					if err != nil {
						return n, err, true
					}

					return n, syscall.ENOSPC, true
				},
			}

			root, imgStore := newStore(hookDriver)

			layoutPath := path.Join(root, repo, ispec.ImageLayoutFile)
			So(errors.Is(imgStore.InitRepo(context.Background(), repo), syscall.ENOSPC), ShouldBeTrue)

			_, statErr := os.Stat(layoutPath)
			So(errors.Is(statErr, os.ErrNotExist), ShouldBeTrue)
			_, statErr = os.Stat(path.Join(root, repo, ispec.ImageIndexFile))
			So(errors.Is(statErr, os.ErrNotExist), ShouldBeTrue)
			assertNoOrphans(root)

			failStaging = false
			So(imgStore.InitRepo(context.Background(), repo), ShouldBeNil)

			after, err := os.ReadFile(layoutPath)
			So(err, ShouldBeNil)

			var layout ispec.ImageLayout
			So(json.Unmarshal(after, &layout), ShouldBeNil)
			So(layout.Version, ShouldEqual, ispec.ImageLayoutVersion)
		})

		Convey("short write and Move failure for index.json leave no file and clean up staging", func() {
			base := local.New(true)
			hookDriver := &stagingHookDriver{Driver: base}
			hookDriver.writeFileHook = hookIndexStage(func(_ string, content []byte) (int, error) {
				return len(content) - 1, nil
			})

			root, imgStore := newStore(hookDriver)

			So(errors.Is(imgStore.InitRepo(context.Background(), repo), io.ErrShortWrite), ShouldBeTrue)
			_, statErr := os.Stat(path.Join(root, repo, ispec.ImageIndexFile))
			So(errors.Is(statErr, os.ErrNotExist), ShouldBeTrue)
			assertNoOrphans(root)

			hookDriver.writeFileHook = nil
			hookDriver.moveHook = func(_, dst string) (error, bool) {
				if filepath.Base(dst) == ispec.ImageIndexFile {
					return errors.New("forced move failure"), true //nolint: err113
				}

				return nil, false
			}

			So(imgStore.InitRepo(context.Background(), repo), ShouldNotBeNil)
			_, statErr = os.Stat(path.Join(root, repo, ispec.ImageIndexFile))
			So(errors.Is(statErr, os.ErrNotExist), ShouldBeTrue)
			assertNoOrphans(root)
		})
	})
}

// TestCheckBlobEmptyBlob covers the zero-size blob branch added to CheckBlob and
// originalBlobInfo.  Three sub-cases are tested for the local (filesystem) driver:
//
//  1. A genuine empty blob uploaded via the normal path returns (true, 0, nil).
//  2. StatBlob on the same genuine empty blob also returns (true, 0, ...).
//  3. A zero-size file planted at a blob path whose digest does NOT match the
//     hash of empty content is reported as not found: such a copy is never
//     served, whichever storage it is on.
func TestCheckBlobEmptyBlob(t *testing.T) {
	const repo = "empty-blob-test"

	_, imgStore, cleanup := newLocalImageStoreWithDriver(t, nil)
	defer cleanup()

	ctx := context.Background()

	assertExpectation := func(actual any, assertion func(any, ...any) string, expected ...any) {
		t.Helper()

		if msg := assertion(actual, expected...); msg != "" {
			t.Fatal(msg)
		}
	}

	// Initialise the repository so blob uploads can proceed.
	if err := imgStore.InitRepo(ctx, repo); err != nil {
		t.Fatalf("InitRepo: %v", err)
	}

	// ------------------------------------------------------------------ //
	// Case 1 & 2: genuine empty blob (sha256:e3b0c44...).
	// ------------------------------------------------------------------ //
	emptyContent := []byte{}
	emptyDigest := godigest.FromBytes(emptyContent)

	upload, err := imgStore.NewBlobUpload(ctx, repo, godigest.Canonical)
	if err != nil {
		t.Fatalf("NewBlobUpload: %v", err)
	}

	err = imgStore.FinishBlobUpload(repo, upload, bytes.NewReader(emptyContent), emptyDigest)
	if err != nil {
		t.Fatalf("FinishBlobUpload: %v", err)
	}

	// Case 1: CheckBlob must report the empty blob as present with size 0.
	ok, size, err := imgStore.CheckBlob(ctx, repo, emptyDigest)
	assertExpectation(ok, ShouldBeTrue)
	assertExpectation(size, ShouldEqual, int64(0))
	assertExpectation(err, ShouldBeNil)

	// Case 2: StatBlob must also succeed and report size 0.
	statOk, statSize, _, statErr := imgStore.StatBlob(repo, emptyDigest)
	assertExpectation(statOk, ShouldBeTrue)
	assertExpectation(statSize, ShouldEqual, int64(0))
	assertExpectation(statErr, ShouldBeNil)

	// ------------------------------------------------------------------ //
	// Case 3: zero-size placeholder whose digest is NOT the empty-content hash.
	//
	// Plant an empty file at the expected blob path for an arbitrary non-empty
	// digest.  This simulates what object-store deduplication drivers (S3, GCS,
	// Azure) write when they hard-link blobs via the cache: they leave a
	// zero-byte stub file.  CheckBlob must NOT mistakenly accept such a stub as
	// a genuine empty blob; it should fall through to the cache lookup and
	// return ErrBlobNotFound when there is no cache entry.
	// ------------------------------------------------------------------ //
	nonEmptyContent := []byte("not-empty")
	nonEmptyDigest := godigest.FromBytes(nonEmptyContent)

	blobPath := imgStore.BlobPath(repo, nonEmptyDigest)

	// Ensure the parent directory exists before writing the stub.
	if err := os.MkdirAll(path.Dir(blobPath), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	if err := os.WriteFile(blobPath, []byte{}, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	ok, size, err = imgStore.CheckBlob(ctx, repo, nonEmptyDigest)
	assertExpectation(ok, ShouldBeFalse)
	assertExpectation(size, ShouldEqual, int64(-1))
	if !errors.Is(err, zerr.ErrBlobNotFound) {
		t.Fatalf("expected ErrBlobNotFound, got %v", err)
	}
}

func TestCheckIsImageSignature(t *testing.T) {
	Convey("CheckIsImageSignature tells signatures from attestations and other referrers", t, func() {
		image := CreateRandomImage()
		subject := image.DescriptorRef()

		check := func(manifest Image, reference string) (bool, string, godigest.Digest) {
			isSignature, signatureType, signedDigest, err := storage.CheckIsImageSignature("repo",
				manifest.ManifestDescriptor.Data, reference)
			So(err, ShouldBeNil)

			return isSignature, signatureType, signedDigest
		}

		Convey("a notation signature", func() {
			signature := CreateMockNotationSignature(subject)

			isSignature, signatureType, signedDigest := check(signature, signature.DigestStr())
			So(isSignature, ShouldBeTrue)
			So(signatureType, ShouldEqual, storage.NotationType)
			So(signedDigest, ShouldEqual, image.Digest())
		})

		Convey("a legacy cosign signature referrer", func() {
			signature := CreateMockCosignSignature(subject)

			isSignature, signatureType, signedDigest := check(signature, signature.DigestStr())
			So(isSignature, ShouldBeTrue)
			So(signatureType, ShouldEqual, storage.CosignType)
			So(signedDigest, ShouldEqual, image.Digest())
		})

		Convey("a cosign sign bundle, with and without the predicate type annotation", func() {
			for _, signature := range []Image{
				CreateMockCosignBundleSignature(subject),
				CreateMockCosignBundleAttestation(subject, zcommon.CosignSignPredicateType),
			} {
				isSignature, signatureType, signedDigest := check(signature, signature.DigestStr())
				So(isSignature, ShouldBeTrue)
				So(signatureType, ShouldEqual, storage.CosignType)
				So(signedDigest, ShouldEqual, image.Digest())
			}
		})

		Convey("a cosign attest bundle is not a signature", func() {
			attestation := CreateMockCosignBundleAttestation(subject, "https://spdx.dev/Document")

			isSignature, signatureType, signedDigest := check(attestation, attestation.DigestStr())
			So(isSignature, ShouldBeFalse)
			So(signatureType, ShouldBeEmpty)
			So(signedDigest, ShouldBeEmpty)
		})

		Convey("a legacy cosign signature tag", func() {
			signature := CreateRandomImage()
			tag := fmt.Sprintf("sha256-%s.sig", image.Digest().Encoded())

			isSignature, signatureType, signedDigest := check(signature, tag)
			So(isSignature, ShouldBeTrue)
			So(signatureType, ShouldEqual, storage.CosignType)
			So(signedDigest, ShouldEqual, image.Digest())
		})

		Convey("an image is not a signature", func() {
			isSignature, signatureType, signedDigest := check(image, "latest")
			So(isSignature, ShouldBeFalse)
			So(signatureType, ShouldBeEmpty)
			So(signedDigest, ShouldBeEmpty)
		})

		Convey("a manifest that does not parse", func() {
			_, _, _, err := storage.CheckIsImageSignature("repo", []byte("not a manifest"), "latest")
			So(err, ShouldNotBeNil)
		})
	})
}

// TestCloudRemoteCacheDedupePreservesLateOrigin reproduces the issue-4463 setup:
// remote object store + redis cache + dedupe, late-sorting repo holds the origin,
// early-sorting repo is a stub; a startup-style dedupe walk must not empty the origin.
func TestCloudRemoteCacheDedupePreservesLateOrigin(t *testing.T) {
	cases := []struct {
		name        string
		storageType string
	}{
		{name: "S3_Redis", storageType: storageConstants.S3StorageDriverName},
		{name: "Azure_Redis", storageType: storageConstants.AzureStorageDriverName},
	}

	for _, testcase := range cases {
		t.Run(testcase.name, func(t *testing.T) {
			switch testcase.storageType {
			case storageConstants.S3StorageDriverName:
				tskip.SkipS3(t)
			case storageConstants.AzureStorageDriverName:
				tskip.SkipAzure(t)
			}

			miniRedis := miniredis.RunT(t)
			redisAddr := "redis://" + miniRedis.Addr()
			defer DumpKeys(t, redisAddr)

			uuid, err := guuid.NewV4()
			if err != nil {
				panic(err)
			}

			testDir := path.Join("/oci-repo-test", uuid.String())
			cacheDir := t.TempDir()

			opts := createObjectStoreOpts{
				rootDir:       testDir,
				cacheDir:      cacheDir,
				cacheType:     storageConstants.RedisDriverName,
				storageType:   testcase.storageType,
				miniRedisAddr: redisAddr,
			}

			store, imgStore, _, err := createObjectsStore(opts)
			if err != nil {
				t.Fatal(err)
			}

			cleanupRoot := testDir
			if testcase.storageType == storageConstants.AzureStorageDriverName {
				cleanupRoot = "/"
			}
			defer cleanupStorage(store, cleanupRoot)

			Convey("push late origin then early stub, rebuild without emptying origin", t, func() {
				ctx := context.Background()
				content := []byte("shared-layer-content-for-dedupe-origin-preserve")
				digest := godigest.FromBytes(content)

				// Late-sorting repo first so redis records it as the origin.
				_, _, err := imgStore.FullBlobUpload(ctx, "b/img", bytes.NewReader(content), digest)
				So(err, ShouldBeNil)

				// Early-sorting repo second: stored as a 0-byte remote Link stub.
				_, _, err = imgStore.FullBlobUpload(ctx, "a/img", bytes.NewReader(content), digest)
				So(err, ShouldBeNil)

				originPath := imgStore.BlobPath("b/img", digest)
				stubPath := imgStore.BlobPath("a/img", digest)

				originInfo, err := store.Stat(originPath)
				So(err, ShouldBeNil)
				So(originInfo.Size(), ShouldBeGreaterThan, 0)

				stubInfo, err := store.Stat(stubPath)
				So(err, ShouldBeNil)
				So(stubInfo.Size(), ShouldEqual, 0)

				// Restart-style: new ImageStore, same remote objects + same redis cache.
				_, imgStore2, _, err := createObjectsStore(opts)
				So(err, ShouldBeNil)

				err = imgStore2.RunDedupeForDigest(ctx, digest, true, []string{stubPath, originPath})
				So(err, ShouldBeNil)

				originInfo, err = store.Stat(originPath)
				So(err, ShouldBeNil)
				So(originInfo.Size(), ShouldEqual, int64(len(content)))

				got, err := imgStore2.GetBlobContent("b/img", digest)
				So(err, ShouldBeNil)
				So(got, ShouldResemble, content)

				got, err = imgStore2.GetBlobContent("a/img", digest)
				So(err, ShouldBeNil)
				So(got, ShouldResemble, content)
			})
		})
	}
}
