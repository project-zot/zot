package s3_test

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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	"github.com/distribution/distribution/v3/registry/storage/driver/factory"
	_ "github.com/distribution/distribution/v3/registry/storage/driver/s3-aws"
	guuid "github.com/gofrs/uuid"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"
	"gopkg.in/resty.v1"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/s3"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/inject"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
	tskip "zotregistry.dev/zot/v2/pkg/test/skip"
)

//nolint:gochecknoglobals
var (
	testImage      = "test"
	errorText      = "new s3 error"
	errS3          = errors.New(errorText)
	errCache       = errors.New("new cache error")
	zotStorageTest = "zot-storage-test"
	s3Region       = "us-east-2"
)

func cleanupStorage(store driver.StorageDriver, name string) {
	_ = store.Delete(context.Background(), name)
}

// emptyIndexContent returns the marshaled bytes of a valid, empty OCI index.json,
// so mocked GetContentFn hooks can make common.GetIndex succeed instead of hitting
// ErrRepoBadVersion on an empty/unparseable index.
func emptyIndexContent() []byte {
	var index ispec.Index
	index.SchemaVersion = 2

	content, err := json.Marshal(index)
	if err != nil {
		panic(err)
	}

	return content
}

// upgradedStoreDriver reports the global blobstore upgrade as done, so that a store over a mock
// driver opens without running it, as the tests built on these helpers expect.
type upgradedStoreDriver struct {
	driver.StorageDriver
}

func (d upgradedStoreDriver) Stat(ctx context.Context, statPath string) (driver.FileInfo, error) {
	if path.Base(statPath) == storageConstants.BlobstoreMigratedMarker {
		return driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{Path: statPath}}, nil
	}

	return d.StorageDriver.Stat(ctx, statPath)
}

// Delete drops the marker, which only this wrapper holds, as a store opened with dedupe off does.
func (d upgradedStoreDriver) Delete(ctx context.Context, deletePath string) error {
	if path.Base(deletePath) == storageConstants.BlobstoreMigratedMarker {
		return nil
	}

	return d.StorageDriver.Delete(ctx, deletePath)
}

func createMockStorage(rootDir string, cacheDir string, dedupe bool, store driver.StorageDriver,
) storageTypes.ImageStore {
	log := log.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()

	var cacheDriver storageTypes.Cache

	// from pkg/cli/server/root.go/applyDefaultValues, s3 magic
	if _, err := os.Stat(path.Join(cacheDir,
		storageConstants.BoltdbName+storageConstants.DBExtensionName)); dedupe || (!dedupe && err == nil) {
		cacheDriver, _ = storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     cacheDir,
			Name:        "cache",
			UseRelPaths: false,
		}, log)
	}

	il := s3.NewImageStore(rootDir, cacheDir, dedupe, false, log, metrics, nil, upgradedStoreDriver{store},
		cacheDriver, nil, nil)

	return il
}

func createMockStorageWithMockCache(rootDir string, store driver.StorageDriver,
	cacheDriver storageTypes.Cache,
) storageTypes.ImageStore {
	return createMockStorageWithMockCacheDedupe(rootDir, true, store, cacheDriver)
}

func createMockStorageWithMockCacheDedupe(rootDir string, dedupe bool, store driver.StorageDriver,
	cacheDriver storageTypes.Cache,
) storageTypes.ImageStore {
	log := log.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()

	il := s3.NewImageStore(rootDir, "", dedupe, false, log, metrics, nil, upgradedStoreDriver{store}, cacheDriver,
		nil, nil)

	return il
}

func createStoreDriver(rootDir string) driver.StorageDriver {
	bucket := zotStorageTest
	endpoint := os.Getenv("S3MOCK_ENDPOINT")
	storageDriverParams := map[string]any{
		"rootDir":        rootDir,
		"name":           "s3",
		"region":         s3Region,
		"bucket":         bucket,
		"regionendpoint": endpoint,
		"accesskey":      "minioadmin",
		"secretkey":      "minioadmin",
		"secure":         false,
		"skipverify":     false,
		"forcepathstyle": true,
	}

	storeName := fmt.Sprintf("%v", storageDriverParams["name"])

	store, err := factory.Create(context.Background(), storeName, storageDriverParams)
	if err != nil {
		panic(err)
	}

	// create bucket if it doesn't exists
	_, err = resty.R().Put("http://" + endpoint + "/" + bucket)
	if err != nil {
		panic(err)
	}

	return store
}

func createObjectsStore(rootDir string, cacheDir string, dedupe bool) (
	driver.StorageDriver,
	storageTypes.ImageStore,
	error,
) {
	store := createStoreDriver(rootDir)

	log := log.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()

	var cacheDriver storageTypes.Cache

	// from pkg/cli/server/root.go/applyDefaultValues, s3 magic
	s3CacheDBPath := path.Join(cacheDir, storageConstants.BoltdbName+storageConstants.DBExtensionName)

	var err error

	if _, err = os.Stat(s3CacheDBPath); dedupe || (!dedupe && err == nil) {
		cacheDriver, _ = storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     cacheDir,
			Name:        "cache",
			UseRelPaths: false,
		}, log)
	}

	il := s3.NewImageStore(rootDir, cacheDir, dedupe, false, log, metrics, nil, store, cacheDriver, nil, nil)

	return store, il, err
}

func createObjectsStoreDynamo(rootDir string, cacheDir string, dedupe bool, tableName string) (
	driver.StorageDriver,
	storageTypes.ImageStore,
	error,
) {
	store := createStoreDriver(rootDir)

	log := log.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()

	var cacheDriver storageTypes.Cache

	// from pkg/cli/server/root.go/applyDefaultValues, s3 magic
	tableName = strings.ReplaceAll(tableName, "/", "")

	cacheDriver, _ = storage.Create("dynamodb", cache.DynamoDBDriverParameters{
		Endpoint:  os.Getenv("DYNAMODBMOCK_ENDPOINT"),
		Region:    s3Region,
		TableName: tableName,
	}, log)

	//nolint:errcheck
	cacheDriverDynamo, _ := cacheDriver.(*cache.DynamoDBDriver)

	err := cacheDriverDynamo.NewTable(tableName)
	if err != nil {
		panic(err)
	}

	il := s3.NewImageStore(rootDir, cacheDir, dedupe, false, log, metrics, nil, store, cacheDriver, nil, nil)

	return store, il, err
}

func runAndGetScheduler() *scheduler.Scheduler {
	log := log.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()
	taskScheduler := scheduler.NewScheduler(config.New(), metrics, log)
	taskScheduler.RateLimit = 50 * time.Millisecond

	taskScheduler.RunScheduler()

	return taskScheduler
}

func TestStorageDriverStatFunction(t *testing.T) {
	tskip.SkipS3(t)

	uuid, err := guuid.NewV4()
	if err != nil {
		panic(err)
	}

	testDir := path.Join("/oci-repo-test", uuid.String())

	storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
	defer cleanupStorage(storeDriver, testDir)

	/* There is an issue with storageDriver.Stat() that returns a storageDriver.FileInfo()
	which falsely reports isDir() as true for paths under certain circumstances
	for example:
	1) create a file, eg: repo/testImageA/file
	2) run storageDriver.Stat() on a partial path, eg: storageDriver.Stat("repo/testImage") - without 'A' char
	3) the returned storageDriver.FileInfo will report that isDir() is true.
	*/
	Convey("Validate storageDriver.Stat() and isDir() functions with zot storage API", t, func(c C) {
		repo1 := "repo/testimagea"
		repo2 := "repo/testimage"

		So(imgStore, ShouldNotBeNil)

		err = imgStore.InitRepo(context.Background(), repo1)
		So(err, ShouldBeNil)

		isValid, err := imgStore.ValidateRepo(repo1)
		So(err, ShouldBeNil)
		So(isValid, ShouldBeTrue)

		err = imgStore.InitRepo(context.Background(), repo2)
		So(err, ShouldBeNil)

		isValid, err = imgStore.ValidateRepo(repo2)
		So(err, ShouldBeNil)
		So(isValid, ShouldBeTrue)
	})

	Convey("Validate storageDriver.Stat() and isDir() functions with storageDriver API", t, func(c C) {
		testFile := "/ab/cd/file"

		shouldBeDirectoryPath1 := "/ab/cd"
		shouldBeDirectoryPath2 := "/ab"

		shouldNotBeDirectoryPath1 := "/ab/c"
		shouldNotBeDirectoryPath2 := "/a"

		err := storeDriver.PutContent(context.Background(), testFile, []byte("file contents"))
		So(err, ShouldBeNil)

		fileInfo, err := storeDriver.Stat(context.Background(), testFile)
		So(err, ShouldBeNil)

		So(fileInfo.IsDir(), ShouldBeFalse)

		fileInfo, err = storeDriver.Stat(context.Background(), shouldBeDirectoryPath1)
		So(err, ShouldBeNil)
		So(fileInfo.IsDir(), ShouldBeTrue)

		fileInfo, err = storeDriver.Stat(context.Background(), shouldBeDirectoryPath2)
		So(err, ShouldBeNil)
		So(fileInfo.IsDir(), ShouldBeTrue)

		fileInfo, err = storeDriver.Stat(context.Background(), shouldNotBeDirectoryPath1)
		// err should actually be storageDriver.PathNotFoundError but it's nil
		So(err, ShouldBeNil)
		// should be false instead
		So(fileInfo.IsDir(), ShouldBeTrue)

		fileInfo, err = storeDriver.Stat(context.Background(), shouldNotBeDirectoryPath2)
		// err should actually be storageDriver.PathNotFoundError but it's nils
		So(err, ShouldBeNil)
		// should be false instead
		So(fileInfo.IsDir(), ShouldBeTrue)
	})
}

func TestGetOCIReferrers(t *testing.T) {
	tskip.SkipS3(t)

	repo := "zot-test"

	uuid, err := guuid.NewV4()
	if err != nil {
		panic(err)
	}

	tdir := t.TempDir()
	testDir := path.Join("/oci-repo-test", uuid.String())

	_, imgStore, _ := createObjectsStore(testDir, tdir, true)

	Convey("Upload test image", t, func(c C) {
		image := CreateDefaultImage()

		manifest := image.Manifest
		cfg := image.Config
		layers := image.Layers

		for _, content := range layers {
			upload, err := imgStore.NewBlobUpload(context.Background(), repo, godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			buf := bytes.NewBuffer(content)
			buflen := buf.Len()
			digest := godigest.FromBytes(content)

			blob, err := imgStore.PutBlobChunkStreamed(context.Background(), repo, upload, buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			blobDigest1 := digest
			So(blobDigest1, ShouldNotBeEmpty)

			err = imgStore.FinishBlobUpload(repo, upload, buf, digest)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)
		}

		// upload config blob
		cblob, err := json.Marshal(cfg)
		So(err, ShouldBeNil)

		buf := bytes.NewBuffer(cblob)
		buflen := buf.Len()
		digest := godigest.FromBytes(cblob)

		_, clen, err := imgStore.FullBlobUpload(context.Background(), repo, buf, digest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, buflen)

		// upload manifest
		mblob, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		mbuf := bytes.NewBuffer(mblob)
		mbuflen := mbuf.Len()
		mdigest := godigest.FromBytes(mblob)

		d, _, err := imgStore.PutImageManifest(context.Background(), repo, "1.0",
			ispec.MediaTypeImageManifest, mbuf.Bytes(), nil)
		So(d, ShouldEqual, mdigest)
		So(err, ShouldBeNil)

		body := []byte("this is an artifact")
		digest = godigest.FromBytes(body)
		buf = bytes.NewBuffer(body)
		buflen = buf.Len()

		_, n, err := imgStore.FullBlobUpload(context.Background(), repo, buf, digest)
		So(err, ShouldBeNil)
		So(n, ShouldEqual, buflen)

		Convey("Get OCI Referrers - application/vnd.oci.image.manifest.v1+json", func(c C) {
			artifactType := "application/vnd.example.icecream.v1"
			// push artifact config blob
			configBody := []byte("{}")
			configDigest := godigest.FromBytes(configBody)
			configBuf := bytes.NewBuffer(configBody)
			configBufLen := configBuf.Len()

			_, n, err := imgStore.FullBlobUpload(context.Background(), repo, configBuf, configDigest)
			So(err, ShouldBeNil)
			So(n, ShouldEqual, configBufLen)

			artifactManifest := ispec.Manifest{
				MediaType: ispec.MediaTypeImageManifest,
				Config: ispec.Descriptor{
					MediaType: artifactType,
					Size:      int64(configBufLen),
					Digest:    configDigest,
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: "application/octet-stream",
						Size:      int64(buflen),
						Digest:    digest,
					},
				},
				Subject: &ispec.Descriptor{
					MediaType: ispec.MediaTypeImageManifest,
					Size:      int64(mbuflen),
					Digest:    mdigest,
				},

				SchemaVersion: 2,
			}

			manBuf, err := json.Marshal(artifactManifest)
			So(err, ShouldBeNil)

			manBufLen := len(manBuf)
			manDigest := godigest.FromBytes(manBuf)

			_, _, err = imgStore.PutImageManifest(context.Background(),
				repo, manDigest.Encoded(), ispec.MediaTypeImageManifest, manBuf, nil)
			So(err, ShouldBeNil)

			index, err := imgStore.GetReferrers(repo, mdigest, []string{artifactType})
			So(err, ShouldBeNil)
			So(index, ShouldNotBeEmpty)
			So(index.Manifests[0].ArtifactType, ShouldEqual, artifactType)
			So(index.Manifests[0].MediaType, ShouldEqual, ispec.MediaTypeImageManifest)
			So(index.Manifests[0].Size, ShouldEqual, manBufLen)
			So(index.Manifests[0].Digest, ShouldEqual, manDigest)
		})
	})
}

func TestNegativeCasesObjectsStorage(t *testing.T) {
	tskip.SkipS3(t)

	uuid, err := guuid.NewV4()
	if err != nil {
		panic(err)
	}

	tdir := t.TempDir()
	testDir := path.Join("/oci-repo-test", uuid.String())

	Convey("With dedupe", t, func(c C) {
		storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, true)
		defer cleanupStorage(storeDriver, testDir)

		Convey("Invalid repo name", func(c C) {
			// Validate repo should fail if repo name does not match spec
			_, err := imgStore.ValidateRepo(".")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			_, err = imgStore.ValidateRepo("..")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			_, err = imgStore.ValidateRepo("_test-dir")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			_, err = imgStore.ValidateRepo(".test-dir")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			_, err = imgStore.ValidateRepo("-test-dir")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			// Init repo should fail if repo name does not match spec
			err = imgStore.InitRepo(context.Background(), ".")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			err = imgStore.InitRepo(context.Background(), "..")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			err = imgStore.InitRepo(context.Background(), "_test-dir")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			err = imgStore.InitRepo(context.Background(), ".test-dir")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)

			err = imgStore.InitRepo(context.Background(), "-test-dir")
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrInvalidRepositoryName), ShouldBeTrue)
		})

		Convey("Invalid validate repo", func(c C) {
			So(imgStore.InitRepo(context.Background(), testImage), ShouldBeNil)
			objects, err := storeDriver.List(context.Background(), path.Join(imgStore.RootDir(), testImage))
			So(err, ShouldBeNil)

			for _, object := range objects {
				t.Logf("Removing object: %s", object)
				err := storeDriver.Delete(context.Background(), object)
				So(err, ShouldBeNil)
			}

			_, err = imgStore.ValidateRepo(testImage)
			So(err, ShouldNotBeNil)
			_, err = imgStore.GetRepositories()
			So(err, ShouldBeNil)
		})

		Convey("Unable to create subpath cache db", func(c C) {
			bucket := zotStorageTest
			endpoint := os.Getenv("S3MOCK_ENDPOINT")

			storageDriverParams := config.GlobalStorageConfig{
				Dedupe:        true,
				RootDirectory: t.TempDir(),
				RemoteCache:   false,
				SubPaths: map[string]config.StorageConfig{
					"/a": {
						Dedupe:        true,
						RootDirectory: t.TempDir(),
						StorageDriver: map[string]any{
							// keep the store under testDir: rooted at the shared bucket's root, its
							// startup blobstore upgrade would walk every other test's repos
							"rootdirectory":  path.Join(testDir, "a"),
							"name":           "s3",
							"region":         s3Region,
							"bucket":         bucket,
							"regionendpoint": endpoint,
							"accesskey":      "minioadmin",
							"secretkey":      "minioadmin",
							"secure":         false,
							"skipverify":     false,
						},
						RemoteCache: false,
					},
				},
			}
			conf := config.New()
			conf.Storage = storageDriverParams
			controller := api.NewController(conf)
			So(controller, ShouldNotBeNil)

			err = controller.InitImageStore()
			So(err, ShouldBeNil)
		})

		Convey("Invalid get image tags", func(c C) {
			So(imgStore.InitRepo(context.Background(), testImage), ShouldBeNil)

			So(storeDriver.Move(context.Background(), path.Join(testDir, testImage, "index.json"),
				path.Join(testDir, testImage, "blobs")), ShouldBeNil)

			ok, _ := imgStore.ValidateRepo(testImage)
			So(ok, ShouldBeFalse)

			_, err = imgStore.GetImageTags(testImage)
			So(err, ShouldNotBeNil)

			So(storeDriver.Delete(context.Background(), path.Join(testDir, testImage)), ShouldBeNil)

			So(imgStore.InitRepo(context.Background(), testImage), ShouldBeNil)
			So(storeDriver.PutContent(context.Background(), path.Join(testDir, testImage, "index.json"), []byte{}), ShouldBeNil)
			_, err = imgStore.GetImageTags(testImage)
			So(err, ShouldNotBeNil)
		})
	})

	Convey("Without dedupe", t, func(c C) {
		tdir := t.TempDir()

		storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, false)
		defer cleanupStorage(storeDriver, testDir)

		Convey("Invalid get image manifest", func(c C) {
			So(imgStore.InitRepo(context.Background(), testImage), ShouldBeNil)
			So(storeDriver.Delete(context.Background(), path.Join(testDir, testImage, "index.json")), ShouldBeNil)
			_, _, _, err = imgStore.GetImageManifest(testImage, "")
			So(err, ShouldNotBeNil)
			So(storeDriver.Delete(context.Background(), path.Join(testDir, testImage)), ShouldBeNil)
			So(imgStore.InitRepo(context.Background(), testImage), ShouldBeNil)
			So(storeDriver.PutContent(context.Background(), path.Join(testDir, testImage, "index.json"), []byte{}), ShouldBeNil)
			_, _, _, err = imgStore.GetImageManifest(testImage, "")
			So(err, ShouldNotBeNil)
		})

		Convey("Invalid validate repo", func(c C) {
			So(imgStore, ShouldNotBeNil)

			So(imgStore.InitRepo(context.Background(), testImage), ShouldBeNil)
			So(storeDriver.Delete(context.Background(), path.Join(testDir, testImage, "index.json")), ShouldBeNil)
			_, err = imgStore.ValidateRepo(testImage)
			So(err, ShouldNotBeNil)
			So(storeDriver.Delete(context.Background(), path.Join(testDir, testImage)), ShouldBeNil)
			So(imgStore.InitRepo(context.Background(), testImage), ShouldBeNil)
			So(storeDriver.Move(context.Background(), path.Join(testDir, testImage, "index.json"),
				path.Join(testDir, testImage, "_index.json")), ShouldBeNil)

			ok, err := imgStore.ValidateRepo(testImage)
			So(err, ShouldBeNil)
			So(ok, ShouldBeFalse)
		})

		Convey("Invalid finish blob upload", func(c C) {
			So(imgStore, ShouldNotBeNil)

			So(imgStore.InitRepo(context.Background(), testImage), ShouldBeNil)
			upload, err := imgStore.NewBlobUpload(context.Background(), testImage, godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			content := []byte("test-data1")
			buf := bytes.NewBuffer(content)
			buflen := buf.Len()
			digest := godigest.FromBytes(content)

			blob, err := imgStore.PutBlobChunk(context.Background(), testImage, upload, 0, int64(buflen), buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			src := imgStore.BlobUploadPath(testImage, upload)
			stwr, err := storeDriver.Writer(context.Background(), src, true)
			So(err, ShouldBeNil)

			_, err = stwr.Write([]byte("another-chunk-of-data"))
			So(err, ShouldBeNil)

			err = stwr.Close()
			So(err, ShouldBeNil)

			err = imgStore.FinishBlobUpload(testImage, upload, buf, digest)
			So(err, ShouldNotBeNil)
		})

		Convey("Test storage driver errors", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				ListFn: func(ctx context.Context, path string) ([]string, error) {
					return []string{testImage}, errS3
				},
				MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
					return errS3
				},
				GetContentFn: func(ctx context.Context, path string) ([]byte, error) {
					return []byte{}, errS3
				},
				PutContentFn: func(ctx context.Context, path string, content []byte) error {
					return errS3
				},
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{}, errS3
				},
				ReaderFn: func(ctx context.Context, path string, offset int64) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader("")), errS3
				},
				WalkFn: func(ctx context.Context, path string, f driver.WalkFn, options ...func(*driver.WalkOptions)) error {
					return errS3
				},
				StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
					return &mocks.FileInfoMock{}, errS3
				},
				DeleteFn: func(ctx context.Context, path string) error {
					return errS3
				},
			})
			So(imgStore, ShouldNotBeNil)

			So(imgStore.InitRepo(context.Background(), testImage), ShouldNotBeNil)
			_, err := imgStore.ValidateRepo(testImage)
			So(err, ShouldNotBeNil)

			upload, err := imgStore.NewBlobUpload(context.Background(), testImage, godigest.Canonical)
			So(err, ShouldNotBeNil)

			content := []byte("test-data1")
			buf := bytes.NewBuffer(content)
			buflen := buf.Len()
			digest := godigest.FromBytes(content)

			_, err = imgStore.PutBlobChunk(context.Background(), testImage, upload, 0, int64(buflen), buf)
			So(err, ShouldNotBeNil)

			err = imgStore.FinishBlobUpload(testImage, upload, buf, digest)
			So(err, ShouldNotBeNil)

			err = imgStore.DeleteBlob(testImage, digest)
			So(err, ShouldNotBeNil)

			err = imgStore.DeleteBlobUpload(testImage, upload)
			So(err, ShouldNotBeNil)

			err = imgStore.DeleteImageManifest(context.Background(), testImage, "1.0", false)
			So(err, ShouldNotBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(), testImage, "1.0", "application/json", []byte{}, nil)
			So(err, ShouldNotBeNil)

			_, err = imgStore.PutBlobChunkStreamed(context.Background(), testImage, upload, bytes.NewBufferString(testImage))
			So(err, ShouldNotBeNil)

			_, _, err = imgStore.FullBlobUpload(context.Background(), testImage, bytes.NewBuffer([]byte{}), "inexistent")
			So(err, ShouldNotBeNil)

			_, _, err = imgStore.CheckBlob(context.Background(), testImage, digest)
			So(err, ShouldNotBeNil)

			_, _, _, err = imgStore.StatBlob(testImage, digest)
			So(err, ShouldNotBeNil)
		})

		Convey("Test ValidateRepo", func(c C) {
			tdir := t.TempDir()

			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				ListFn: func(ctx context.Context, path string) ([]string, error) {
					return []string{testImage, testImage}, errS3
				},
			})

			_, err := imgStore.ValidateRepo(testImage)
			So(err, ShouldNotBeNil)
		})

		Convey("Test GetRepositories", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WalkFn: func(ctx context.Context, path string, f driver.WalkFn, options ...func(*driver.WalkOptions)) error {
					return f(new(mocks.FileInfoMock))
				},
			})
			repos, err := imgStore.GetRepositories()
			So(repos, ShouldBeEmpty)
			So(err, ShouldBeNil)
		})

		Convey("Test DeleteImageManifest", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				GetContentFn: func(ctx context.Context, path string) ([]byte, error) {
					return []byte{}, errS3
				},
			})
			err := imgStore.DeleteImageManifest(context.Background(), testImage, "1.0", false)
			So(err, ShouldNotBeNil)
		})

		Convey("Test GetIndexContent", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				GetContentFn: func(ctx context.Context, path string) ([]byte, error) {
					return []byte{}, driver.PathNotFoundError{}
				},
			})
			_, err := imgStore.GetIndexContent(testImage)
			So(err, ShouldNotBeNil)
		})

		Convey("Test DeleteImageManifest2", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{})
			err := imgStore.DeleteImageManifest(context.Background(), testImage, "1.0", false)
			So(err, ShouldNotBeNil)
		})

		Convey("Test NewBlobUpload", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return nil, errS3
				},
			})
			_, err := imgStore.NewBlobUpload(context.Background(), testImage, godigest.Canonical)
			So(err, ShouldNotBeNil)
		})

		Convey("Test GetBlobUpload", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return nil, errS3
				},
			})
			_, err := imgStore.GetBlobUpload(testImage, "uuid")
			So(err, ShouldNotBeNil)
		})

		Convey("Test BlobUploadInfo", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return nil, errS3
				},
			})
			_, err := imgStore.BlobUploadInfo(testImage, "uuid")
			So(err, ShouldNotBeNil)
		})

		Convey("Test PutBlobChunkStreamed", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{}, errS3
				},
			})
			_, err := imgStore.PutBlobChunkStreamed(context.Background(), testImage, "uuid", io.NopCloser(strings.NewReader("")))
			So(err, ShouldNotBeNil)
		})

		Convey("Test PutBlobChunkStreamed2", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{WriteFn: func(b []byte) (int, error) {
						return 0, errS3
					}}, errS3
				},
			})
			_, err := imgStore.PutBlobChunkStreamed(context.Background(), testImage, "uuid", io.NopCloser(strings.NewReader("")))
			So(err, ShouldNotBeNil)
		})

		Convey("Test PutBlobChunk", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{}, errS3
				},
			})
			_, err := imgStore.PutBlobChunk(context.Background(), testImage, "uuid", 0, 100, io.NopCloser(strings.NewReader("")))
			So(err, ShouldNotBeNil)
		})

		Convey("Test PutBlobChunk2", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{
						WriteFn: func(b []byte) (int, error) {
							return 0, errS3
						},
						CancelFn: func() error {
							return errS3
						},
					}, nil
				},
			})
			_, err := imgStore.PutBlobChunk(context.Background(), testImage, "uuid", 0, 100, io.NopCloser(strings.NewReader("")))
			So(err, ShouldNotBeNil)
		})

		Convey("Test PutBlobChunk3", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{
						WriteFn: func(b []byte) (int, error) {
							return 0, errS3
						},
					}, errS3
				},
			})
			_, err := imgStore.PutBlobChunk(context.Background(), testImage, "uuid", 12, 100,
				io.NopCloser(strings.NewReader("")))
			So(err, ShouldNotBeNil)
		})

		Convey("Test PutBlobChunk4", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{}, driver.PathNotFoundError{}
				},
			})
			_, err := imgStore.PutBlobChunk(context.Background(), testImage, "uuid", 0, 100, io.NopCloser(strings.NewReader("")))
			So(err, ShouldNotBeNil)
		})

		Convey("Test FinishBlobUpload", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{
						CommitFn: func() error {
							return errS3
						},
					}, nil
				},
			})
			d := godigest.FromBytes([]byte("test"))
			err := imgStore.FinishBlobUpload(testImage, "uuid", io.NopCloser(strings.NewReader("")), d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test FinishBlobUpload2", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{
						CloseFn: func() error {
							return errS3
						},
					}, nil
				},
			})
			d := godigest.FromBytes([]byte("test"))
			err := imgStore.FinishBlobUpload(testImage, "uuid", io.NopCloser(strings.NewReader("")), d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test FinishBlobUpload3", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				ReaderFn: func(ctx context.Context, path string, offset int64) (io.ReadCloser, error) {
					return nil, errS3
				},
			})
			d := godigest.FromBytes([]byte("test"))
			err := imgStore.FinishBlobUpload(testImage, "uuid", io.NopCloser(strings.NewReader("")), d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test FinishBlobUpload4", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
					return errS3
				},
			})
			d := godigest.FromBytes([]byte(""))
			err := imgStore.FinishBlobUpload(testImage, "uuid", io.NopCloser(strings.NewReader("")), d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test FullBlobUpload", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
					return &mocks.FileWriterMock{}, errS3
				},
			})
			d := godigest.FromBytes([]byte(""))
			_, _, err := imgStore.FullBlobUpload(context.Background(), testImage, io.NopCloser(strings.NewReader("")), d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test FullBlobUpload2", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{})
			d := godigest.FromBytes([]byte(" "))
			_, _, err := imgStore.FullBlobUpload(context.Background(), testImage, io.NopCloser(strings.NewReader("")), d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test FullBlobUpload3", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
					return errS3
				},
			})
			d := godigest.FromBytes([]byte(""))
			_, _, err := imgStore.FullBlobUpload(context.Background(), testImage, io.NopCloser(strings.NewReader("")), d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test GetBlob", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				ReaderFn: func(ctx context.Context, path string, offset int64) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader("")), errS3
				},
			})
			d := godigest.FromBytes([]byte(""))
			_, _, err := imgStore.GetBlob(testImage, d, "")
			So(err, ShouldNotBeNil)
		})

		Convey("Test GetBlobContent", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				GetContentFn: func(ctx context.Context, path string) ([]byte, error) {
					return []byte{}, errS3
				},
			})

			d := godigest.FromBytes([]byte(""))
			_, err := imgStore.GetBlobContent(testImage, d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test DeleteBlob", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
				StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
					return mocks.FileInfoFile(0), nil
				},
				DeleteFn: func(ctx context.Context, path string) error {
					return errS3
				},
			})
			d := godigest.FromBytes([]byte(""))
			err := imgStore.DeleteBlob(testImage, d)
			So(err, ShouldNotBeNil)
		})

		Convey("Test GetReferrers", func(c C) {
			imgStore = createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{})
			d := godigest.FromBytes([]byte(""))
			_, err := imgStore.GetReferrers(testImage, d, []string{"application/image"})
			So(err, ShouldNotBeNil)
			So(err, ShouldEqual, zerr.ErrRepoBadVersion)
		})
	})
}

func TestS3Dedupe(t *testing.T) {
	tskip.SkipS3(t)
	tskip.SkipDynamo(t)
	Convey("Dedupe", t, func(c C) {
		uuid, err := guuid.NewV4()
		if err != nil {
			panic(err)
		}

		testDir := path.Join("/oci-repo-test", uuid.String())

		tdir := t.TempDir()

		storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, true)
		defer cleanupStorage(storeDriver, testDir)

		// manifest1
		upload, err := imgStore.NewBlobUpload(context.Background(), "dedupe1", godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		content := []byte("test-data3")
		buf := bytes.NewBuffer(content)
		buflen := buf.Len()
		digest := godigest.FromBytes(content)
		blob, err := imgStore.PutBlobChunkStreamed(context.Background(), "dedupe1", upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		blobDigest1 := digest
		So(blobDigest1, ShouldNotBeEmpty)

		err = imgStore.FinishBlobUpload("dedupe1", upload, buf, digest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		ok, checkBlobSize1, err := imgStore.CheckBlob(context.Background(), "dedupe1", digest)
		So(ok, ShouldBeTrue)
		So(checkBlobSize1, ShouldBeGreaterThan, 0)
		So(err, ShouldBeNil)

		ok, checkBlobSize1, _, err = imgStore.StatBlob("dedupe1", digest)
		So(ok, ShouldBeTrue)
		So(checkBlobSize1, ShouldBeGreaterThan, 0)
		So(err, ShouldBeNil)

		blobReadCloser, getBlobSize1, err := imgStore.GetBlob("dedupe1", digest,
			"application/vnd.oci.image.layer.v1.tar+gzip")
		So(getBlobSize1, ShouldBeGreaterThan, 0)
		So(err, ShouldBeNil)
		err = blobReadCloser.Close()
		So(err, ShouldBeNil)

		cblob, cdigest := GetRandomImageConfig()
		_, clen, err := imgStore.FullBlobUpload(context.Background(), "dedupe1", bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, len(cblob))

		hasBlob, _, err := imgStore.CheckBlob(context.Background(), "dedupe1", cdigest)
		So(err, ShouldBeNil)
		So(hasBlob, ShouldEqual, true)

		manifest := ispec.Manifest{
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
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		manifestDigest := godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), "dedupe1", manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest("dedupe1", manifestDigest.String())
		So(err, ShouldBeNil)

		// manifest2
		upload, err = imgStore.NewBlobUpload(context.Background(), "dedupe2", godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		content = []byte("test-data3")
		buf = bytes.NewBuffer(content)
		buflen = buf.Len()
		digest = godigest.FromBytes(content)

		blob, err = imgStore.PutBlobChunkStreamed(context.Background(), "dedupe2", upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		blobDigest2 := digest
		So(blobDigest2, ShouldNotBeEmpty)

		err = imgStore.FinishBlobUpload("dedupe2", upload, buf, digest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		_, checkBlobSize2, err := imgStore.CheckBlob(context.Background(), "dedupe2", digest)
		So(err, ShouldBeNil)
		So(checkBlobSize2, ShouldBeGreaterThan, 0)

		blobReadCloser, getBlobSize2, err := imgStore.GetBlob("dedupe2", digest,
			"application/vnd.oci.image.layer.v1.tar+gzip")
		So(err, ShouldBeNil)
		So(getBlobSize2, ShouldBeGreaterThan, 0)
		So(checkBlobSize1, ShouldEqual, checkBlobSize2)
		So(getBlobSize1, ShouldEqual, getBlobSize2)

		err = blobReadCloser.Close()
		So(err, ShouldBeNil)

		blobContent, err := imgStore.GetBlobContent("dedupe2", digest)
		So(err, ShouldBeNil)
		So(len(blobContent), ShouldBeGreaterThan, 0)
		So(checkBlobSize1, ShouldEqual, len(blobContent))
		So(getBlobSize1, ShouldEqual, len(blobContent))

		err = blobReadCloser.Close()
		So(err, ShouldBeNil)

		cblob, cdigest = GetRandomImageConfig()
		_, clen, err = imgStore.FullBlobUpload(context.Background(), "dedupe2", bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, len(cblob))

		hasBlob, _, err = imgStore.CheckBlob(context.Background(), "dedupe2", cdigest)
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

		manifestDigest2 := godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), "dedupe2", "1.0", ispec.MediaTypeImageManifest,
			manifestBuf, nil)
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest("dedupe2", manifestDigest2.String())
		So(err, ShouldBeNil)

		fi1, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
			blobDigest1.Encoded()))
		So(err, ShouldBeNil)

		fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
			blobDigest2.Encoded()))
		So(err, ShouldBeNil)

		// the content is in the global blobstore, and both repo copies are placeholders
		So(fi1.Size(), ShouldEqual, 0)
		So(fi2.Size(), ShouldEqual, 0)

		fi1, err = storeDriver.Stat(context.Background(), path.Join(testDir, storageConstants.GlobalBlobsRepo,
			"blobs", "sha256", blobDigest1.Encoded()))
		So(err, ShouldBeNil)
		So(fi1.Size(), ShouldBeGreaterThan, 0)

		Convey("delete blobs from storage/cache should work when dedupe is true", func() {
			So(blobDigest1, ShouldEqual, blobDigest2)

			// to not trigger BlobInUse err, delete manifest first
			err = imgStore.DeleteImageManifest(context.Background(), "dedupe1", manifestDigest.String(), false)
			So(err, ShouldBeNil)

			// delete tag, but not manifest
			err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", "1.0", false)
			So(err, ShouldBeNil)

			// delete should succeed as the manifest was deleted
			err = imgStore.DeleteBlob("dedupe1", blobDigest1)
			So(err, ShouldBeNil)

			// delete should fail, as the blob is referenced by an untagged manifest
			err = imgStore.DeleteBlob("dedupe2", blobDigest2)
			So(err, ShouldEqual, zerr.ErrBlobReferenced)

			err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", manifestDigest2.String(), false)
			So(err, ShouldBeNil)

			err = imgStore.DeleteBlob("dedupe2", blobDigest2)
			So(err, ShouldBeNil)
		})

		Convey("Deleting one repo copy leaves the payload for the other", func() {
			// to not trigger BlobInUse err, delete manifest first
			err = imgStore.DeleteImageManifest(context.Background(), "dedupe1", manifestDigest.String(), false)
			So(err, ShouldBeNil)

			err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", manifestDigest2.String(), false)
			So(err, ShouldBeNil)

			err = imgStore.DeleteBlob("dedupe1", blobDigest1)
			So(err, ShouldBeNil)

			_, err = storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
				blobDigest1.Encoded()))
			So(err, ShouldNotBeNil)

			// the payload stays in the global blobstore, where dedupe2's placeholder reads it
			content, err := imgStore.GetBlobContent("dedupe2", blobDigest2)
			So(err, ShouldBeNil)
			So(int64(len(content)), ShouldEqual, fi1.Size())

			err = imgStore.DeleteBlob("dedupe2", blobDigest2)
			So(err, ShouldBeNil)

			_, err = storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				blobDigest2.Encoded()))
			So(err, ShouldNotBeNil)
		})

		Convey("Check backward compatibility - switch dedupe to false", func() {
			/* copy cache to the new storage with dedupe false (doing this because we
			already have a cache object holding the lock on cache db file) */
			//nolint:gosec // test path is tempdir-scoped
			input, err := os.ReadFile(path.Join(
				tdir,
				storageConstants.BoltdbName+storageConstants.DBExtensionName,
			))
			So(err, ShouldBeNil)

			tdir = t.TempDir()

			//nolint:gosec // test path is tempdir-scoped
			err = os.WriteFile(path.Join(
				tdir,
				storageConstants.BoltdbName+storageConstants.DBExtensionName,
			), input, 0o600)
			So(err, ShouldBeNil)

			storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, false)
			defer cleanupStorage(storeDriver, testDir)

			// manifest3 without dedupe
			upload, err = imgStore.NewBlobUpload(context.Background(), "dedupe3", godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			content = []byte("test-data3")
			buf = bytes.NewBuffer(content)
			buflen = buf.Len()
			digest = godigest.FromBytes(content)

			blob, err = imgStore.PutBlobChunkStreamed(context.Background(), "dedupe3", upload, buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			blobDigest2 := digest
			So(blobDigest2, ShouldNotBeEmpty)

			err = imgStore.FinishBlobUpload("dedupe3", upload, buf, digest)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			_, _, err = imgStore.CheckBlob(context.Background(), "dedupe3", digest)
			So(err, ShouldBeNil)

			// check that we retrieve the real dedupe2/blob (which is deduped earlier - 0 size) when switching to dedupe false
			blobReadCloser, getBlobSize2, err = imgStore.GetBlob("dedupe2", digest,
				"application/vnd.oci.image.layer.v1.tar+gzip")
			So(err, ShouldBeNil)
			So(getBlobSize1, ShouldEqual, getBlobSize2)

			err = blobReadCloser.Close()
			So(err, ShouldBeNil)

			_, checkBlobSize2, err := imgStore.CheckBlob(context.Background(), "dedupe2", digest)
			So(err, ShouldBeNil)
			So(checkBlobSize2, ShouldBeGreaterThan, 0)
			So(checkBlobSize2, ShouldEqual, getBlobSize2)

			_, getBlobSize3, err := imgStore.GetBlob("dedupe3", digest, "application/vnd.oci.image.layer.v1.tar+gzip")
			So(err, ShouldBeNil)
			So(getBlobSize1, ShouldEqual, getBlobSize3)

			blobContent, err := imgStore.GetBlobContent("dedupe3", digest)
			So(err, ShouldBeNil)
			So(getBlobSize1, ShouldEqual, len(blobContent))

			_, checkBlobSize3, err := imgStore.CheckBlob(context.Background(), "dedupe3", digest)
			So(err, ShouldBeNil)
			So(checkBlobSize3, ShouldBeGreaterThan, 0)
			So(checkBlobSize3, ShouldEqual, getBlobSize3)

			cblob, cdigest = GetRandomImageConfig()
			_, clen, err = imgStore.FullBlobUpload(context.Background(), "dedupe3", bytes.NewReader(cblob), cdigest)
			So(err, ShouldBeNil)
			So(clen, ShouldEqual, len(cblob))

			hasBlob, _, err = imgStore.CheckBlob(context.Background(), "dedupe3", cdigest)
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

			manifestDigest3 := godigest.FromBytes(manifestBuf)

			_, _, err = imgStore.PutImageManifest(context.Background(), "dedupe3", "1.0", ispec.MediaTypeImageManifest,
				manifestBuf, nil)
			So(err, ShouldBeNil)

			_, _, _, err = imgStore.GetImageManifest("dedupe3", manifestDigest3.String())
			So(err, ShouldBeNil)

			fi1, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
				blobDigest1.Encoded()))
			So(err, ShouldBeNil)

			fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				blobDigest1.Encoded()))
			So(err, ShouldBeNil)
			So(fi2.Size(), ShouldEqual, 0)

			fi3, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe3", "blobs", "sha256",
				blobDigest2.Encoded()))
			So(err, ShouldBeNil)

			// the new blob with dedupe false holds the content, as the global blobstore payload does
			So(fi1.Size(), ShouldEqual, 0)

			payload, err := storeDriver.Stat(context.Background(), path.Join(testDir, storageConstants.GlobalBlobsRepo,
				"blobs", "sha256", blobDigest1.Encoded()))
			So(err, ShouldBeNil)
			So(payload.Size(), ShouldEqual, fi3.Size())

			Convey("delete blobs from storage/cache should work when dedupe is false", func() {
				So(blobDigest1, ShouldEqual, blobDigest2)
				// to not trigger BlobInUse err, delete manifest first
				err = imgStore.DeleteImageManifest(context.Background(), "dedupe1", manifestDigest.String(), false)
				So(err, ShouldBeNil)

				err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", manifestDigest2.String(), false)
				So(err, ShouldBeNil)

				err = imgStore.DeleteImageManifest(context.Background(), "dedupe3", manifestDigest3.String(), false)
				So(err, ShouldBeNil)

				err = imgStore.DeleteBlob("dedupe1", blobDigest1)
				So(err, ShouldBeNil)

				err = imgStore.DeleteBlob("dedupe2", blobDigest2)
				So(err, ShouldBeNil)

				err = imgStore.DeleteBlob("dedupe3", blobDigest2)
				So(err, ShouldBeNil)
			})

			Convey("rebuild s3 dedupe index from true to false", func() { //nolint: dupl
				taskScheduler := runAndGetScheduler()
				defer taskScheduler.Shutdown()

				storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), false)
				defer cleanupStorage(storeDriver, testDir)

				// rebuild with dedupe false, should have all blobs with content
				imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)
				// wait until rebuild finishes

				time.Sleep(10 * time.Second)

				taskScheduler.Shutdown()

				fi1, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
					blobDigest1.Encoded()))
				So(fi1.Size(), ShouldBeGreaterThan, 0)
				So(err, ShouldBeNil)

				fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
					blobDigest2.Encoded()))
				So(err, ShouldBeNil)
				So(fi2.Size(), ShouldEqual, fi1.Size())

				blobContent, err := imgStore.GetBlobContent("dedupe2", blobDigest2)
				So(err, ShouldBeNil)
				So(len(blobContent), ShouldEqual, fi1.Size())

				Convey("rebuild s3 dedupe index from false to true", func() {
					taskScheduler := runAndGetScheduler()
					defer taskScheduler.Shutdown()

					storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
					defer cleanupStorage(storeDriver, testDir)

					// rebuild with dedupe false, should have all blobs with content
					imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)
					// wait until rebuild finishes

					time.Sleep(10 * time.Second)

					taskScheduler.Shutdown()

					fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
						blobDigest2.Encoded()))
					So(err, ShouldBeNil)
					So(fi2.Size(), ShouldEqual, 0)

					blobContent, err := imgStore.GetBlobContent("dedupe2", blobDigest2)
					So(err, ShouldBeNil)
					So(len(blobContent), ShouldBeGreaterThan, 0)
				})
			})
		})
	})

	Convey("Dedupe with dynamodb", t, func(c C) {
		uuid, err := guuid.NewV4()
		if err != nil {
			panic(err)
		}

		testDir := path.Join("/oci-repo-test", uuid.String())

		tdir := t.TempDir()

		storeDriver, imgStore, _ := createObjectsStoreDynamo(testDir, tdir, true, tdir)
		defer cleanupStorage(storeDriver, testDir)

		// manifest1
		upload, err := imgStore.NewBlobUpload(context.Background(), "dedupe1", godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		content := []byte("test-data3")
		buf := bytes.NewBuffer(content)
		buflen := buf.Len()
		digest := godigest.FromBytes(content)
		blob, err := imgStore.PutBlobChunkStreamed(context.Background(), "dedupe1", upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		blobDigest1 := digest
		So(blobDigest1, ShouldNotBeEmpty)

		err = imgStore.FinishBlobUpload("dedupe1", upload, buf, digest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		_, checkBlobSize1, err := imgStore.CheckBlob(context.Background(), "dedupe1", digest)
		So(checkBlobSize1, ShouldBeGreaterThan, 0)
		So(err, ShouldBeNil)

		blobReadCloser, getBlobSize1, err := imgStore.GetBlob("dedupe1", digest,
			"application/vnd.oci.image.layer.v1.tar+gzip")
		So(getBlobSize1, ShouldBeGreaterThan, 0)
		So(err, ShouldBeNil)
		err = blobReadCloser.Close()
		So(err, ShouldBeNil)

		cblob, cdigest := GetRandomImageConfig()
		_, clen, err := imgStore.FullBlobUpload(context.Background(), "dedupe1", bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, len(cblob))

		hasBlob, _, err := imgStore.CheckBlob(context.Background(), "dedupe1", cdigest)
		So(err, ShouldBeNil)
		So(hasBlob, ShouldEqual, true)

		manifest := ispec.Manifest{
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
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		manifestDigest := godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), "dedupe1", manifestDigest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest("dedupe1", manifestDigest.String())
		So(err, ShouldBeNil)

		// manifest2
		upload, err = imgStore.NewBlobUpload(context.Background(), "dedupe2", godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		content = []byte("test-data3")
		buf = bytes.NewBuffer(content)
		buflen = buf.Len()
		digest = godigest.FromBytes(content)

		blob, err = imgStore.PutBlobChunkStreamed(context.Background(), "dedupe2", upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		blobDigest2 := digest
		So(blobDigest2, ShouldNotBeEmpty)

		err = imgStore.FinishBlobUpload("dedupe2", upload, buf, digest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		_, checkBlobSize2, err := imgStore.CheckBlob(context.Background(), "dedupe2", digest)
		So(err, ShouldBeNil)
		So(checkBlobSize2, ShouldBeGreaterThan, 0)

		blobReadCloser, getBlobSize2, err := imgStore.GetBlob("dedupe2", digest,
			"application/vnd.oci.image.layer.v1.tar+gzip")
		So(err, ShouldBeNil)
		So(getBlobSize2, ShouldBeGreaterThan, 0)
		So(checkBlobSize1, ShouldEqual, checkBlobSize2)
		So(getBlobSize1, ShouldEqual, getBlobSize2)

		err = blobReadCloser.Close()
		So(err, ShouldBeNil)

		cblob, cdigest = GetRandomImageConfig()
		_, clen, err = imgStore.FullBlobUpload(context.Background(), "dedupe2", bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, len(cblob))

		hasBlob, _, err = imgStore.CheckBlob(context.Background(), "dedupe2", cdigest)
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

		manifestDigest2 := godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), "dedupe2", "1.0", ispec.MediaTypeImageManifest,
			manifestBuf, nil)
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest("dedupe2", manifestDigest2.String())
		So(err, ShouldBeNil)

		fi1, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
			blobDigest1.Encoded()))
		So(err, ShouldBeNil)

		fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
			blobDigest2.Encoded()))
		So(err, ShouldBeNil)

		// the content is in the global blobstore, and both repo copies are placeholders
		So(fi1.Size(), ShouldEqual, 0)
		So(fi2.Size(), ShouldEqual, 0)

		fi1, err = storeDriver.Stat(context.Background(), path.Join(testDir, storageConstants.GlobalBlobsRepo,
			"blobs", "sha256", blobDigest1.Encoded()))
		So(err, ShouldBeNil)
		So(fi1.Size(), ShouldBeGreaterThan, 0)

		Convey("delete blobs from storage/cache should work when dedupe is true", func() {
			So(blobDigest1, ShouldEqual, blobDigest2)

			// to not trigger BlobInUse err, delete manifest first
			err = imgStore.DeleteImageManifest(context.Background(), "dedupe1", manifestDigest.String(), false)
			So(err, ShouldBeNil)

			// delete tag, but not manifest
			err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", "1.0", false)
			So(err, ShouldBeNil)

			// Delete should succeed as the manifest was deleted
			err = imgStore.DeleteBlob("dedupe1", blobDigest1)
			So(err, ShouldBeNil)

			// Delete should fail, as the blob is referenced by an untagged manifest
			err = imgStore.DeleteBlob("dedupe2", blobDigest2)
			So(err, ShouldEqual, zerr.ErrBlobReferenced)

			err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", manifestDigest2.String(), false)
			So(err, ShouldBeNil)

			err = imgStore.DeleteBlob("dedupe2", blobDigest2)
			So(err, ShouldBeNil)
		})

		Convey("rebuild s3 dedupe index from true to false", func() { //nolint: dupl
			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), false)
			defer cleanupStorage(storeDriver, testDir)

			// rebuild with dedupe false, should have all blobs with content
			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)
			// wait until rebuild finishes

			time.Sleep(10 * time.Second)

			taskScheduler.Shutdown()

			fi1, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
				blobDigest1.Encoded()))
			So(fi1.Size(), ShouldBeGreaterThan, 0)
			So(err, ShouldBeNil)

			fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				blobDigest2.Encoded()))
			So(err, ShouldBeNil)
			So(fi2.Size(), ShouldEqual, fi1.Size())

			blobContent, err := imgStore.GetBlobContent("dedupe2", blobDigest2)
			So(err, ShouldBeNil)
			So(len(blobContent), ShouldEqual, fi1.Size())

			Convey("delete blobs from storage/cache should work when dedupe is false", func() {
				So(blobDigest1, ShouldEqual, blobDigest2)

				// to not trigger BlobInUse err, delete manifest first
				err = imgStore.DeleteImageManifest(context.Background(), "dedupe1", manifestDigest.String(), false)
				So(err, ShouldBeNil)

				// delete tag, but not manifest
				err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", "1.0", false)
				So(err, ShouldBeNil)

				// delete should succeed as the manifest was deleted
				err = imgStore.DeleteBlob("dedupe1", blobDigest1)
				So(err, ShouldBeNil)

				// delete should fail, as the blob is referenced by an untagged manifest
				err = imgStore.DeleteBlob("dedupe2", blobDigest2)
				So(err, ShouldEqual, zerr.ErrBlobReferenced)

				err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", manifestDigest2.String(), false)
				So(err, ShouldBeNil)

				err = imgStore.DeleteBlob("dedupe2", blobDigest2)
				So(err, ShouldBeNil)
			})

			Convey("rebuild s3 dedupe index from false to true", func() {
				taskScheduler := runAndGetScheduler()
				defer taskScheduler.Shutdown()

				storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
				defer cleanupStorage(storeDriver, testDir)

				// rebuild with dedupe false, should have all blobs with content
				imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)
				// wait until rebuild finishes

				time.Sleep(10 * time.Second)

				taskScheduler.Shutdown()

				fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
					blobDigest2.Encoded()))
				So(err, ShouldBeNil)
				So(fi2.Size(), ShouldEqual, 0)

				blobContent, err := imgStore.GetBlobContent("dedupe2", blobDigest2)
				So(err, ShouldBeNil)
				So(len(blobContent), ShouldBeGreaterThan, 0)
			})
		})

		Convey("Deleting one repo copy leaves the payload for the other", func() {
			// to not trigger BlobInUse err, delete manifest first
			err = imgStore.DeleteImageManifest(context.Background(), "dedupe1", manifestDigest.String(), false)
			So(err, ShouldBeNil)

			err = imgStore.DeleteImageManifest(context.Background(), "dedupe2", manifestDigest2.String(), false)
			So(err, ShouldBeNil)

			err = imgStore.DeleteBlob("dedupe1", blobDigest1)
			So(err, ShouldBeNil)

			_, err = storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
				blobDigest1.Encoded()))
			So(err, ShouldNotBeNil)

			// the payload stays in the global blobstore, where dedupe2's placeholder reads it
			content, err := imgStore.GetBlobContent("dedupe2", blobDigest2)
			So(err, ShouldBeNil)
			So(int64(len(content)), ShouldEqual, fi1.Size())

			err = imgStore.DeleteBlob("dedupe2", blobDigest2)
			So(err, ShouldBeNil)

			_, err = storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				blobDigest2.Encoded()))
			So(err, ShouldNotBeNil)
		})
	})
}

func TestRebuildDedupeIndex(t *testing.T) {
	tskip.SkipS3(t)

	Convey("Push images with dedupe true", t, func() {
		uuid, err := guuid.NewV4()
		if err != nil {
			panic(err)
		}

		testDir := path.Join("/oci-repo-test", uuid.String())

		tdir := t.TempDir()

		storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, true)
		defer cleanupStorage(storeDriver, testDir)

		// push image1
		content := []byte("test-data3")
		buf := bytes.NewBuffer(content)
		buflen := buf.Len()
		digest := godigest.FromBytes(content)

		blobDigest1 := digest

		_, blen, err := imgStore.FullBlobUpload(context.Background(), "dedupe1", buf, digest)
		So(err, ShouldBeNil)
		So(blen, ShouldEqual, buflen)

		hasBlob, blen1, err := imgStore.CheckBlob(context.Background(), "dedupe1", digest)
		So(blen1, ShouldEqual, buflen)
		So(hasBlob, ShouldEqual, true)
		So(err, ShouldBeNil)

		cblob, cdigest := GetRandomImageConfig()
		_, clen, err := imgStore.FullBlobUpload(context.Background(), "dedupe1", bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, len(cblob))

		hasBlob, clen, err = imgStore.CheckBlob(context.Background(), "dedupe1", cdigest)
		So(err, ShouldBeNil)
		So(hasBlob, ShouldEqual, true)
		So(clen, ShouldEqual, len(cblob))

		manifest := ispec.Manifest{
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
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		digest = godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), "dedupe1", digest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest("dedupe1", digest.String())
		So(err, ShouldBeNil)

		content = []byte("test-data3")
		buf = bytes.NewBuffer(content)
		buflen = buf.Len()
		digest = godigest.FromBytes(content)

		blobDigest2 := digest

		_, blen, err = imgStore.FullBlobUpload(context.Background(), "dedupe2", buf, digest)
		So(err, ShouldBeNil)
		So(blen, ShouldEqual, buflen)

		hasBlob, blen1, err = imgStore.CheckBlob(context.Background(), "dedupe2", digest)
		So(blen1, ShouldEqual, buflen)
		So(hasBlob, ShouldEqual, true)
		So(err, ShouldBeNil)

		_, clen, err = imgStore.FullBlobUpload(context.Background(), "dedupe2", bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, len(cblob))

		hasBlob, clen, err = imgStore.CheckBlob(context.Background(), "dedupe2", cdigest)
		So(err, ShouldBeNil)
		So(hasBlob, ShouldEqual, true)
		So(clen, ShouldEqual, len(cblob))

		digest = godigest.FromBytes(manifestBuf)

		_, _, err = imgStore.PutImageManifest(context.Background(), "dedupe2", digest.String(),
			ispec.MediaTypeImageManifest, manifestBuf, nil)
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.GetImageManifest("dedupe2", digest.String())
		So(err, ShouldBeNil)

		configFi1, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
			cdigest.Encoded()))
		So(err, ShouldBeNil)

		configFi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
			cdigest.Encoded()))
		So(err, ShouldBeNil)

		fi1, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe1", "blobs", "sha256",
			blobDigest1.Encoded()))
		So(err, ShouldBeNil)

		fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
			blobDigest2.Encoded()))
		So(err, ShouldBeNil)

		// the content is in the global blobstore, and both repo copies are placeholders
		So(fi1.Size(), ShouldEqual, 0)
		So(fi2.Size(), ShouldEqual, 0)

		fi1, err = storeDriver.Stat(context.Background(), path.Join(testDir, storageConstants.GlobalBlobsRepo,
			"blobs", "sha256", blobDigest1.Encoded()))
		So(err, ShouldBeNil)
		So(fi1.Size(), ShouldBeGreaterThan, 0)

		So(configFi1.Size(), ShouldEqual, 0)
		So(configFi2.Size(), ShouldEqual, 0)

		configFi1, err = storeDriver.Stat(context.Background(), path.Join(testDir, storageConstants.GlobalBlobsRepo,
			"blobs", "sha256", cdigest.Encoded()))
		So(err, ShouldBeNil)
		So(configFi1.Size(), ShouldBeGreaterThan, 0)

		Convey("Intrerrupt rebuilding and restart, checking idempotency", func() {
			for i := range 10 {
				log := log.NewTestLogger()
				metrics := monitoring.NewNopMetricServer()
				taskScheduler := scheduler.NewScheduler(config.New(), metrics, log)
				taskScheduler.RateLimit = 1 * time.Millisecond

				taskScheduler.RunScheduler()
				defer taskScheduler.Shutdown()

				storeDriver, imgStore, _ = createObjectsStore(testDir, t.TempDir(), false)
				defer cleanupStorage(storeDriver, testDir)

				// rebuild with dedupe false, should have all blobs with content
				imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

				sleepValue := i * 5
				time.Sleep(time.Duration(sleepValue) * time.Millisecond)

				taskScheduler.Shutdown()
			}

			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(10 * time.Second)

			taskScheduler.Shutdown()

			fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				blobDigest2.Encoded()))
			So(err, ShouldBeNil)
			So(fi2.Size(), ShouldEqual, fi1.Size())

			configFi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				cdigest.Encoded()))
			So(err, ShouldBeNil)
			So(configFi2.Size(), ShouldEqual, configFi1.Size())

			// now from dedupe false to true
			for i := range 10 {
				log := log.NewTestLogger()
				metrics := monitoring.NewNopMetricServer()
				taskScheduler := scheduler.NewScheduler(config.New(), metrics, log)
				taskScheduler.RateLimit = 1 * time.Millisecond

				taskScheduler.RunScheduler()
				defer taskScheduler.Shutdown()

				storeDriver, imgStore, _ = createObjectsStore(testDir, t.TempDir(), true)
				defer cleanupStorage(storeDriver, testDir)

				// rebuild with dedupe false, should have all blobs with content
				imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

				sleepValue := i * 5
				time.Sleep(time.Duration(sleepValue) * time.Millisecond)

				taskScheduler.Shutdown()
			}

			taskScheduler = runAndGetScheduler()
			defer taskScheduler.Shutdown()

			// rebuild with dedupe false, should have all blobs with content
			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(10 * time.Second)

			taskScheduler.Shutdown()

			fi2, err = storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				blobDigest2.Encoded()))
			So(err, ShouldBeNil)
			So(fi2.Size(), ShouldNotEqual, fi1.Size())
			So(fi2.Size(), ShouldEqual, 0)

			configFi2, err = storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				cdigest.Encoded()))
			So(err, ShouldBeNil)
			So(configFi2.Size(), ShouldNotEqual, configFi1.Size())
			So(configFi2.Size(), ShouldEqual, 0)
		})

		Convey("Trigger ErrDedupeRebuild because cache is nil", func() {
			storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, true)
			defer cleanupStorage(storeDriver, testDir)

			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(3 * time.Second)
		})

		Convey("Rebuild dedupe index already rebuilt", func() {
			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
			defer cleanupStorage(storeDriver, testDir)

			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(5 * time.Second)
		})

		Convey("Trigger Stat error while getting original blob", func() {
			tdir := t.TempDir()

			storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, false)
			defer cleanupStorage(storeDriver, testDir)

			// remove original blob
			err := storeDriver.PutContent(context.Background(), fi1.Path(), []byte{})
			So(err, ShouldBeNil)

			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(5 * time.Second)
		})

		Convey("Trigger ErrDedupeRebuild while statting original blob", func() {
			// remove original blob
			err := storeDriver.Delete(context.Background(), fi1.Path())
			So(err, ShouldBeNil)

			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
			defer cleanupStorage(storeDriver, testDir)

			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(5 * time.Second)
		})

		Convey("Trigger ErrDedupeRebuild when original blob has 0 size", func() {
			// remove original blob
			err := storeDriver.PutContent(context.Background(), fi1.Path(), []byte{})
			So(err, ShouldBeNil)

			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
			defer cleanupStorage(storeDriver, testDir)

			// rebuild with dedupe false, should have all blobs with content
			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(5 * time.Second)
		})

		Convey("Trigger GetNextDigestWithBlobPaths path not found err", func() {
			tdir := t.TempDir()

			storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, true)
			defer cleanupStorage(storeDriver, testDir)

			// remove rootDir
			err := storeDriver.Delete(context.Background(), imgStore.RootDir())
			So(err, ShouldBeNil)

			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			// rebuild with dedupe false, should have all blobs with content
			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(5 * time.Second)
		})

		Convey("Rebuild from true to false", func() {
			taskScheduler := runAndGetScheduler()
			defer taskScheduler.Shutdown()

			storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), false)
			defer cleanupStorage(storeDriver, testDir)

			// rebuild with dedupe false, should have all blobs with content
			imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

			// wait until rebuild finishes
			time.Sleep(10 * time.Second)

			taskScheduler.Shutdown()

			fi2, err := storeDriver.Stat(context.Background(), path.Join(testDir, "dedupe2", "blobs", "sha256",
				blobDigest2.Encoded()))
			So(err, ShouldBeNil)
			So(fi2.Size(), ShouldEqual, fi1.Size())
		})
	})
}

func TestRebuildDedupeMockStoreDriver(t *testing.T) {
	uuid, err := guuid.NewV4()
	if err != nil {
		panic(err)
	}

	testDir := path.Join("/oci-repo-test", uuid.String())

	tdir := t.TempDir()

	validDigest := godigest.FromString("digest")

	// Helper function to generate standard OCI blob path
	blobPath := func(repo string, digest godigest.Digest) string {
		return fmt.Sprintf("%s/%s/%s/%s", repo, ispec.ImageBlobsDir, digest.Algorithm().String(), digest.Encoded())
	}

	Convey("Trigger Stat error in getOriginalBlobFromDisk()", t, func() {
		imgStore := createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return &mocks.FileInfoMock{}, errS3
			},
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				return walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to", validDigest)
					},
				})
			},
		})

		digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldBeNil)

		err = imgStore.RunDedupeForDigest(context.TODO(), digest, false, duplicateBlobs)
		So(err, ShouldNotBeNil)
	})

	Convey("Trigger GetContent error in restoreDedupedBlobs()", t, func() {
		imgStore := createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == blobPath("path/to", validDigest) {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn: func() int64 {
							return int64(0)
						},
					}, nil
				}

				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return int64(10)
					},
				}, nil
			},
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to", validDigest)
					},
				})
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to/second", validDigest)
					},
				})

				return nil
			},
			GetContentFn: func(ctx context.Context, path string) ([]byte, error) {
				return []byte{}, errS3
			},
		})

		digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldBeNil)

		err = imgStore.RunDedupeForDigest(context.TODO(), digest, false, duplicateBlobs)
		So(err, ShouldNotBeNil)
	})

	Convey("Trigger GetContent error in restoreDedupedBlobs()", t, func() {
		imgStore := createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == blobPath("path/to", validDigest) {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn: func() int64 {
							return int64(0)
						},
					}, nil
				}

				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return int64(10)
					},
				}, nil
			},
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to", validDigest)
					},
				})
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to/second", validDigest)
					},
				})

				return nil
			},
			PutContentFn: func(ctx context.Context, path string, content []byte) error {
				return errS3
			},
		})

		digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldBeNil)

		err = imgStore.RunDedupeForDigest(context.TODO(), digest, false, duplicateBlobs)
		So(err, ShouldNotBeNil)
	})

	Convey("Trigger Stat() error in restoreDedupedBlobs()", t, func() {
		imgStore := createMockStorage(testDir, tdir, false, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == blobPath("path/to", validDigest) {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn: func() int64 {
							return int64(10)
						},
					}, nil
				}

				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return int64(10)
					},
				}, errS3
			},
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to", validDigest)
					},
				})
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to/second", validDigest)
					},
				})

				return nil
			},
		})

		digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldBeNil)

		err = imgStore.RunDedupeForDigest(context.TODO(), digest, false, duplicateBlobs)
		So(err, ShouldNotBeNil)

		Convey("Trigger Stat() error in dedupeBlobs()", func() {
			imgStore := createMockStorage(testDir, t.TempDir(), true, &mocks.StorageDriverMock{
				StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
					if path == blobPath("path/to", validDigest) {
						return &mocks.FileInfoMock{
							IsDirFn: func() bool { return false },
							SizeFn: func() int64 {
								return int64(10)
							},
						}, nil
					}

					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn: func() int64 {
							return int64(10)
						},
					}, errS3
				},
				WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
					_ = walkFn(&mocks.FileInfoMock{
						IsDirFn: func() bool {
							return false
						},
						PathFn: func() string {
							return blobPath("path/to", validDigest)
						},
					})
					_ = walkFn(&mocks.FileInfoMock{
						IsDirFn: func() bool {
							return false
						},
						PathFn: func() string {
							return blobPath("path/to/second", validDigest)
						},
					})

					return nil
				},
			})

			digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
			So(err, ShouldBeNil)

			err = imgStore.RunDedupeForDigest(context.TODO(), digest, false, duplicateBlobs)
			So(err, ShouldNotBeNil)
		})
	})

	Convey("Trigger PutContent() error in dedupeBlobs()", t, func() {
		tdir := t.TempDir()
		// Two full copies: the first becomes the origin; linking the second must hit PutContent.
		imgStore := createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return int64(10)
					},
				}, nil
			},
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to", validDigest)
					},
				})
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to/second", validDigest)
					},
				})

				return nil
			},
			PutContentFn: func(ctx context.Context, path string, content []byte) error {
				return errS3
			},
		})

		digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldBeNil)

		err = imgStore.RunDedupeForDigest(context.TODO(), digest, true, duplicateBlobs)
		So(err, ShouldNotBeNil)
	})

	Convey("No copy holds the content in dedupeBlobs()", t, func() {
		payloadPath := path.Join(testDir, storageConstants.GlobalBlobsRepo, ispec.ImageBlobsDir,
			validDigest.Algorithm().String(), validDigest.Encoded())
		copies := []string{blobPath("path/to", validDigest), blobPath("path/to/second", validDigest)}

		// every copy is empty, and the payload lookup gives payloadErr
		newStore := func(payloadErr error) (storageTypes.ImageStore, storageTypes.Cache) {
			cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
				RootDir: t.TempDir(), Name: "cache", UseRelPaths: false,
			}, log.NewTestLogger())
			So(err, ShouldBeNil)

			return createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
				StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
					if path == payloadPath {
						return nil, payloadErr
					}

					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn:  func() int64 { return 0 },
					}, nil
				},
			}, cacheDriver), cacheDriver
		}

		// The blob is lost until it is pushed again, which no retry of the walk changes: failing it
		// would keep the walk from ever completing, and the reclaim sweep off for every digest.
		Convey("owns the copies and does not fail the walk", func() {
			imgStore, cacheDriver := newStore(driver.PathNotFoundError{Path: payloadPath})

			So(imgStore.RunDedupeForDigest(context.TODO(), validDigest, true, copies), ShouldBeNil)

			refs, err := cacheDriver.GetReferences(validDigest)
			So(err, ShouldBeNil)
			So(refs, ShouldHaveLength, 2)

			for _, copyPath := range copies {
				So(refs, ShouldContain, copyPath)
			}
		})

		// a failed lookup does not show the content is lost, so the walk has to run again
		Convey("still fails the walk when the payload cannot be looked up", func() {
			imgStore, _ := newStore(errS3)

			So(imgStore.RunDedupeForDigest(context.TODO(), validDigest, true, copies), ShouldNotBeNil)
		})
	})

	//nolint: dupl
	Convey("Trigger Stat() error in dedupeBlobs()", t, func() {
		tdir := t.TempDir()
		imgStore := createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == blobPath("path/to", validDigest) {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn: func() int64 {
							return int64(10)
						},
					}, nil
				}

				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return int64(10)
					},
				}, errS3
			},
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to", validDigest)
					},
				})
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to/second", validDigest)
					},
				})

				return nil
			},
		})

		digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldBeNil)

		err = imgStore.RunDedupeForDigest(context.TODO(), digest, true, duplicateBlobs)
		So(err, ShouldNotBeNil)
	})

	Convey("Trigger getNextDigestWithBlobPaths err", t, func() {
		tdir := t.TempDir()
		imgStore := createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			WalkFn: func(ctx context.Context, path string, f driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				return errS3
			},
		})

		_, _, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldNotBeNil)
	})

	Convey("Skip files with invalid algorithm directory", t, func() {
		tdir := t.TempDir()
		imgStore := createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				// File in blobs directory but with invalid algorithm name
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return fmt.Sprintf("path/to/%s/invalid-algo/digest-hash", ispec.ImageBlobsDir)
					},
				})

				return nil
			},
		})

		digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldBeNil)
		// Should return empty digest because invalid algorithm directory is skipped
		So(digest.String(), ShouldEqual, "")
		So(duplicateBlobs, ShouldBeEmpty)
	})

	Convey("Skip files with invalid digest hash", t, func() {
		tdir := t.TempDir()
		imgStore := createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				// File with valid algorithm but invalid hash format
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return fmt.Sprintf("path/to/%s/sha256/invalid-hash-format", ispec.ImageBlobsDir)
					},
				})

				return nil
			},
		})

		digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
		So(err, ShouldBeNil)
		// Should return empty digest because invalid hash format is skipped
		So(digest.String(), ShouldEqual, "")
		So(duplicateBlobs, ShouldBeEmpty)
	})

	Convey("Trigger cache errors", t, func() {
		storageDriverMockIfBranch := &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == blobPath("path/to", validDigest) {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn: func() int64 {
							return int64(0)
						},
					}, nil
				}

				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return int64(10)
					},
				}, nil
			},
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to", validDigest)
					},
				})
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to/second", validDigest)
					},
				})

				return nil
			},
		}

		storageDriverMockElseBranch := &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == blobPath("path/to", validDigest) {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn: func() int64 {
							return int64(10)
						},
					}, nil
				}

				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return int64(10)
					},
				}, nil
			},
			WalkFn: func(ctx context.Context, path string, walkFn driver.WalkFn, options ...func(*driver.WalkOptions)) error {
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to", validDigest)
					},
				})
				_ = walkFn(&mocks.FileInfoMock{
					IsDirFn: func() bool {
						return false
					},
					PathFn: func() string {
						return blobPath("path/to/second", validDigest)
					},
				})

				return nil
			},
		}

		Convey("on original blob", func() {
			imgStore := createMockStorageWithMockCache(testDir, storageDriverMockIfBranch,
				&mocks.CacheMock{
					HasBlobFn: func(digest godigest.Digest, path string) bool {
						return false
					},
					PutBlobFn: func(digest godigest.Digest, path string) error {
						return errCache
					},
				})

			digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
			So(err, ShouldBeNil)

			err = imgStore.RunDedupeForDigest(context.TODO(), digest, true, duplicateBlobs)
			So(err, ShouldNotBeNil)
		})

		Convey("on dedupe blob", func() {
			imgStore := createMockStorageWithMockCache(testDir, storageDriverMockIfBranch,
				&mocks.CacheMock{
					HasBlobFn: func(digest godigest.Digest, path string) bool {
						return false
					},
					PutBlobFn: func(digest godigest.Digest, path string) error {
						if path == blobPath("path/to", validDigest) {
							return errCache
						}

						return nil
					},
				})

			digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
			So(err, ShouldBeNil)

			err = imgStore.RunDedupeForDigest(context.TODO(), digest, true, duplicateBlobs)
			So(err, ShouldNotBeNil)
		})

		Convey("on else branch", func() {
			imgStore := createMockStorageWithMockCache(testDir, storageDriverMockElseBranch,
				&mocks.CacheMock{
					HasBlobFn: func(digest godigest.Digest, path string) bool {
						return false
					},
					PutBlobFn: func(digest godigest.Digest, path string) error {
						return errCache
					},
				})

			digest, duplicateBlobs, err := imgStore.GetNextDigestWithBlobPaths([]string{"path/to"}, []godigest.Digest{})
			So(err, ShouldBeNil)

			err = imgStore.RunDedupeForDigest(context.TODO(), digest, true, duplicateBlobs)
			So(err, ShouldNotBeNil)
		})
	})
}

func dedupeTestBlobPath(repo string, digest godigest.Digest) string {
	return fmt.Sprintf("%s/%s/%s/%s", repo, ispec.ImageBlobsDir, digest.Algorithm().String(), digest.Encoded())
}

// mockDedupeSizesDriver tracks object sizes and records paths emptied by Link/PutContent.
func mockDedupeSizesDriver(sizes map[string]int64, emptied *[]string) *mocks.StorageDriverMock {
	return &mocks.StorageDriverMock{
		StatFn: func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
			size, ok := sizes[objectPath]
			if !ok {
				return nil, driver.PathNotFoundError{Path: objectPath}
			}

			return &mocks.FileInfoMock{
				IsDirFn: func() bool { return false },
				SizeFn:  func() int64 { return size },
				PathFn:  func() string { return objectPath },
			}, nil
		},
		PutContentFn: func(ctx context.Context, objectPath string, content []byte) error {
			if len(content) == 0 {
				*emptied = append(*emptied, objectPath)
				sizes[objectPath] = 0
			}

			return nil
		},
		// the walk copies a repo origin into the global blobstore: a copy of a path's size
		ReaderFn: func(ctx context.Context, objectPath string, offset int64) (io.ReadCloser, error) {
			size, ok := sizes[objectPath]
			if !ok {
				return nil, driver.PathNotFoundError{Path: objectPath}
			}

			return io.NopCloser(bytes.NewReader(make([]byte, size-offset))), nil
		},
		WriterFn: func(ctx context.Context, objectPath string, isAppend bool) (driver.FileWriter, error) {
			var written int64

			return &mocks.FileWriterMock{
				WriteFn: func(buf []byte) (int, error) {
					written += int64(len(buf))

					return len(buf), nil
				},
				CommitFn: func() error {
					sizes[objectPath] = written

					return nil
				},
			}, nil
		},
		// the copy is staged, then moved over the global blobstore path
		MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
			size, ok := sizes[sourcePath]
			if !ok {
				return driver.PathNotFoundError{Path: sourcePath}
			}

			sizes[destPath] = size
			delete(sizes, sourcePath)

			return nil
		},
	}
}

// mutableCacheOriginMock models PutBlob's "first origin wins" behavior for repair tests.
func mutableCacheOriginMock(cachedOrigin *string) *mocks.CacheMock {
	return &mocks.CacheMock{
		GetAllBlobsFn: func(digest godigest.Digest) ([]string, error) {
			if *cachedOrigin == "" {
				return nil, zerr.ErrCacheMiss
			}

			return []string{*cachedOrigin}, nil
		},
		GetBlobFn: func(digest godigest.Digest) (string, error) {
			if *cachedOrigin == "" {
				return "", zerr.ErrCacheMiss
			}

			return *cachedOrigin, nil
		},
		DeleteBlobFn: func(digest godigest.Digest, objectPath string) error {
			if objectPath == *cachedOrigin {
				*cachedOrigin = ""
			}

			return nil
		},
		PutBlobFn: func(digest godigest.Digest, objectPath string) error {
			if *cachedOrigin == "" {
				*cachedOrigin = objectPath
			}

			return nil
		},
	}
}

func TestDedupeBlobsPreservesOrigin(t *testing.T) {
	const originSize int64 = 42

	testDir := t.TempDir()
	// the digest of the content mockDedupeSizesDriver serves, so that a promoted copy verifies
	validDigest := godigest.FromBytes(make([]byte, originSize))
	stubPath := dedupeTestBlobPath("a/img", validDigest)
	originPath := dedupeTestBlobPath("b/img", validDigest)

	// with no global blobstore payload, the walk copies the content into one and links every
	// repo copy to it, the old origin included: the content must reach the payload whole
	globalPath := path.Join(testDir, storageConstants.GlobalBlobsRepo, "blobs",
		validDigest.Algorithm().String(), validDigest.Encoded())

	Convey("startup dedupe walk must not empty the content-bearing original", t, func() {
		Convey("stub listed before origin, cache points at origin", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				&mocks.CacheMock{
					GetBlobFn: func(digest godigest.Digest) (string, error) {
						return originPath, nil
					},
				})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldBeNil)
			So(sizes[globalPath], ShouldEqual, originSize)
			So(emptied, ShouldNotContain, globalPath)
		})

		Convey("still replaces a second full copy with a stub", func() {
			dupPath := dedupeTestBlobPath("c/img", validDigest)
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
				dupPath:    originSize,
			}
			emptied := []string{}

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				&mocks.CacheMock{
					GetBlobFn: func(digest godigest.Digest) (string, error) {
						return originPath, nil
					},
				})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath, dupPath})
			So(err, ShouldBeNil)
			So(sizes[globalPath], ShouldEqual, originSize)
			So(sizes[dupPath], ShouldEqual, 0)
			So(emptied, ShouldContain, dupPath)
			So(emptied, ShouldNotContain, globalPath)
		})

		Convey("a failed copy into the global blobstore fails the walk and empties no copy", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}
			driverMock := mockDedupeSizesDriver(sizes, &emptied)
			driverMock.WriterFn = func(ctx context.Context, objectPath string, isAppend bool) (driver.FileWriter, error) {
				return &mocks.FileWriterMock{CommitFn: func() error { return errS3 }}, nil
			}

			imgStore := createMockStorageWithMockCache(testDir, driverMock, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					return originPath, nil
				},
			})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldNotBeNil)
			So(sizes[originPath], ShouldEqual, originSize)
			So(emptied, ShouldBeEmpty)
		})

		Convey("full copy between stub and cached origin does not empty the origin", func() {
			midPath := dedupeTestBlobPath("c/img", validDigest)
			sizes := map[string]int64{
				stubPath:   0,
				midPath:    originSize,
				originPath: originSize,
			}
			emptied := []string{}

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				&mocks.CacheMock{
					GetBlobFn: func(digest godigest.Digest) (string, error) {
						return originPath, nil
					},
				})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, midPath, originPath})
			So(err, ShouldBeNil)
			So(sizes[globalPath], ShouldEqual, originSize)
			So(sizes[midPath], ShouldEqual, 0)
			So(emptied, ShouldContain, midPath)
			So(emptied, ShouldNotContain, globalPath)
		})

		Convey("non-PathNotFound stat error on cached origin fails the rebuild", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}
			deleteCalls := 0
			driverMock := mockDedupeSizesDriver(sizes, &emptied)
			baseStat := driverMock.StatFn
			driverMock.StatFn = func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
				// Fail the first Stat (checkCacheBlob) so rebuild must not treat it as a miss.
				if objectPath == originPath {
					return nil, errS3
				}

				return baseStat(ctx, objectPath)
			}

			imgStore := createMockStorageWithMockCache(testDir, driverMock, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					return originPath, nil
				},
				DeleteBlobFn: func(digest godigest.Digest, objectPath string) error {
					deleteCalls++

					return nil
				},
			})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldNotBeNil)
			So(deleteCalls, ShouldEqual, 0)
			So(sizes[originPath], ShouldEqual, originSize)
			So(emptied, ShouldNotContain, originPath)
		})

		Convey("transient Stat after checkCacheBlob still fails the rebuild", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			originStatCount := 0
			emptied := []string{}
			driverMock := mockDedupeSizesDriver(sizes, &emptied)
			baseStat := driverMock.StatFn
			driverMock.StatFn = func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
				if objectPath == originPath {
					originStatCount++
					// Succeed for checkCacheBlob; transient error on getOriginalBlob size check.
					if originStatCount == 2 {
						return nil, errS3
					}
				}

				return baseStat(ctx, objectPath)
			}

			imgStore := createMockStorageWithMockCache(testDir, driverMock, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					return originPath, nil
				},
			})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldNotBeNil)
			So(sizes[originPath], ShouldEqual, originSize)
			So(emptied, ShouldNotContain, originPath)
		})

		Convey("DeleteBlob error after PathNotFound in checkCacheBlob fails the rebuild", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}
			driverMock := mockDedupeSizesDriver(sizes, &emptied)
			baseStat := driverMock.StatFn
			driverMock.StatFn = func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
				if objectPath == originPath {
					return nil, driver.PathNotFoundError{Path: objectPath}
				}

				return baseStat(ctx, objectPath)
			}

			imgStore := createMockStorageWithMockCache(testDir, driverMock, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					return originPath, nil
				},
				DeleteBlobFn: func(digest godigest.Digest, objectPath string) error {
					return errS3
				},
			})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldNotBeNil)
			So(emptied, ShouldNotContain, originPath)
		})

		Convey("PathNotFound on checkCacheBlob falls through to disk search", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}
			deleteCalls := 0
			originStatCount := 0
			driverMock := mockDedupeSizesDriver(sizes, &emptied)
			baseStat := driverMock.StatFn
			driverMock.StatFn = func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
				if objectPath == originPath {
					originStatCount++
					// First Stat is checkCacheBlob: missing origin is cleared from cache.
					if originStatCount == 1 {
						return nil, driver.PathNotFoundError{Path: objectPath}
					}
				}

				return baseStat(ctx, objectPath)
			}

			cachedOrigin := originPath
			imgStore := createMockStorageWithMockCache(testDir, driverMock, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					if cachedOrigin == "" {
						return "", zerr.ErrCacheMiss
					}

					return cachedOrigin, nil
				},
				DeleteBlobFn: func(digest godigest.Digest, objectPath string) error {
					deleteCalls++
					if objectPath == cachedOrigin {
						cachedOrigin = ""
					}

					return nil
				},
				PutBlobFn: func(digest godigest.Digest, objectPath string) error {
					if cachedOrigin == "" {
						cachedOrigin = objectPath
					}

					return nil
				},
			})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldBeNil)
			// one to drop the missing origin: the repo copy is never recorded as the origin on the way,
			// only the promoted payload is
			So(deleteCalls, ShouldEqual, 1)
			So(sizes[globalPath], ShouldEqual, originSize)
			So(emptied, ShouldNotContain, globalPath)
			So(cachedOrigin, ShouldEqual, globalPath)
		})

		Convey("PathNotFound on cached origin validation falls through to disk search", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			originStatCount := 0
			emptied := []string{}
			driverMock := mockDedupeSizesDriver(sizes, &emptied)
			baseStat := driverMock.StatFn
			driverMock.StatFn = func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
				if objectPath == originPath {
					originStatCount++
					// Succeed for checkCacheBlob; PathNotFound on getOriginalBlob size check.
					if originStatCount == 2 {
						return nil, driver.PathNotFoundError{Path: objectPath}
					}
				}

				return baseStat(ctx, objectPath)
			}

			imgStore := createMockStorageWithMockCache(testDir, driverMock, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					return originPath, nil
				},
			})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldBeNil)
			So(sizes[globalPath], ShouldEqual, originSize)
			So(emptied, ShouldNotContain, globalPath)
		})

		Convey("remote rebuild does not rewrite existing stubs", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				&mocks.CacheMock{
					GetBlobFn: func(digest godigest.Digest) (string, error) {
						return originPath, nil
					},
				})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldBeNil)
			So(sizes[globalPath], ShouldEqual, originSize)
			// Size-0 remote stubs are already placeholders; rebuild only repairs cache.
			So(emptied, ShouldNotContain, stubPath)
			So(emptied, ShouldNotContain, globalPath)
		})

		Convey("genuine empty-content digest origin is kept", func() {
			emptyDigest := godigest.FromBytes(nil)
			emptyStub := dedupeTestBlobPath("a/img", emptyDigest)
			emptyOrigin := dedupeTestBlobPath("b/img", emptyDigest)

			imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
				StatFn: func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn:  func() int64 { return 0 },
						PathFn:  func() string { return objectPath },
					}, nil
				},
				PutContentFn: func(ctx context.Context, objectPath string, content []byte) error {
					t.Fatalf("Link/PutContent must not run for empty digests, got path %s", objectPath)

					return nil
				},
			}, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					return emptyOrigin, nil
				},
			})

			err := imgStore.RunDedupeForDigest(context.TODO(), emptyDigest, true,
				[]string{emptyStub, emptyOrigin})
			So(err, ShouldBeNil)
		})

		Convey("genuine empty-content digest is found on disk after cache miss", func() {
			emptyDigest := godigest.FromBytes(nil)
			emptyStub := dedupeTestBlobPath("a/img", emptyDigest)
			emptyOrigin := dedupeTestBlobPath("b/img", emptyDigest)
			cachedOrigin := ""

			imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
				StatFn: func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn:  func() int64 { return 0 },
						PathFn:  func() string { return objectPath },
					}, nil
				},
				PutContentFn: func(ctx context.Context, objectPath string, content []byte) error {
					t.Fatalf("Link/PutContent must not run for empty digests, got path %s", objectPath)

					return nil
				},
			}, mutableCacheOriginMock(&cachedOrigin))

			err := imgStore.RunDedupeForDigest(context.TODO(), emptyDigest, true,
				[]string{emptyStub, emptyOrigin})
			So(err, ShouldBeNil)
			So(cachedOrigin, ShouldEqual, emptyStub)
		})
	})
}

func TestCopyBlobLinkFailure(t *testing.T) {
	testDir := t.TempDir()
	originPath := path.Join(testDir, "origin-blob")

	Convey("copyBlob Link failure when cache origin exists", t, func() {
		imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
				if objectPath == originPath {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn:  func() int64 { return 42 },
						PathFn:  func() string { return objectPath },
					}, nil
				}

				return nil, driver.PathNotFoundError{Path: objectPath}
			},
			PutContentFn: func(ctx context.Context, objectPath string, content []byte) error {
				return errS3
			},
		}, &mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return originPath, nil
			},
		})

		digest := godigest.FromString("copyblob-link-fail")
		_, _, err := imgStore.CheckBlob(context.Background(), "repo", digest)
		So(err, ShouldNotBeNil)
		// Link/PutContent failure is a storage I/O error, not blob absence.
		So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeFalse)
	})
}

func TestDedupeBlobsRepairsCacheOrigin(t *testing.T) {
	const originSize int64 = 42

	testDir := t.TempDir()
	// the digest of the content mockDedupeSizesDriver serves, so that a promoted copy verifies
	validDigest := godigest.FromBytes(make([]byte, originSize))
	stubPath := dedupeTestBlobPath("a/img", validDigest)
	originPath := dedupeTestBlobPath("b/img", validDigest)

	// with no global blobstore payload, the walk copies the content into one and links every
	// repo copy to it, the old origin included: the content must reach the payload whole
	globalPath := path.Join(testDir, storageConstants.GlobalBlobsRepo, "blobs",
		validDigest.Algorithm().String(), validDigest.Encoded())

	Convey("dedupe rebuild repairs stale cache origin metadata", t, func() {
		Convey("stub listed before origin, stale cache points at stub", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}
			cachedOrigin := stubPath

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				mutableCacheOriginMock(&cachedOrigin))

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldBeNil)
			So(sizes[globalPath], ShouldEqual, originSize)
			So(emptied, ShouldNotContain, globalPath)
			So(cachedOrigin, ShouldEqual, globalPath)
		})

		Convey("origin listed before stub still repairs stale cache origin", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}
			cachedOrigin := stubPath

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				mutableCacheOriginMock(&cachedOrigin))

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{originPath, stubPath})
			So(err, ShouldBeNil)
			So(sizes[globalPath], ShouldEqual, originSize)
			So(emptied, ShouldNotContain, globalPath)
			So(cachedOrigin, ShouldEqual, globalPath)
		})

		Convey("cache backend errors during origin repair are not treated as misses", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			putCalls := 0
			getBlobCalls := 0
			emptied := []string{}

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				&mocks.CacheMock{
					GetBlobFn: func(digest godigest.Digest) (string, error) {
						getBlobCalls++
						// checkCacheBlob succeeds; SetOrigin must not treat
						// a later backend failure as ErrCacheMiss.
						if getBlobCalls == 1 {
							return stubPath, nil
						}

						return "", errS3
					},
					PutBlobFn: func(digest godigest.Digest, objectPath string) error {
						putCalls++

						return nil
					},
				})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldNotBeNil)
			So(putCalls, ShouldEqual, 0)
		})

		Convey("does not delete duplicate cache entries when origin already matches", func() {
			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			emptied := []string{}
			deleted := []string{}

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				&mocks.CacheMock{
					GetBlobFn: func(digest godigest.Digest) (string, error) {
						return originPath, nil
					},
					DeleteBlobFn: func(digest godigest.Digest, objectPath string) error {
						deleted = append(deleted, objectPath)

						return nil
					},
				})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldBeNil)
			// only the origin record moves, to the payload: the stub's entry stays
			So(deleted, ShouldResemble, []string{originPath})
			So(sizes[globalPath], ShouldEqual, originSize)
		})

		Convey("repairs cache origin when many stale entries are present", func() {
			stalePaths := make([]string, 40)
			for i := range stalePaths {
				stalePaths[i] = dedupeTestBlobPath(fmt.Sprintf("stale%d/img", i), validDigest)
			}

			sizes := map[string]int64{
				stubPath:   0,
				originPath: originSize,
			}
			for _, p := range stalePaths {
				sizes[p] = 0
			}

			emptied := []string{}

			cachedPaths := append([]string{}, stalePaths...)

			imgStore := createMockStorageWithMockCache(testDir, mockDedupeSizesDriver(sizes, &emptied),
				&mocks.CacheMock{
					GetBlobFn: func(digest godigest.Digest) (string, error) {
						if len(cachedPaths) == 0 {
							return "", zerr.ErrCacheMiss
						}

						return cachedPaths[0], nil
					},
					DeleteBlobFn: func(digest godigest.Digest, objectPath string) error {
						for i, p := range cachedPaths {
							if p == objectPath {
								cachedPaths = append(cachedPaths[:i], cachedPaths[i+1:]...)

								break
							}
						}

						return nil
					},
					PutBlobFn: func(digest godigest.Digest, objectPath string) error {
						if slices.Contains(cachedPaths, objectPath) {
							return nil
						}

						cachedPaths = append([]string{objectPath}, cachedPaths...)

						return nil
					},
				})

			err := imgStore.RunDedupeForDigest(context.TODO(), validDigest, true,
				[]string{stubPath, originPath})
			So(err, ShouldBeNil)
			So(sizes[globalPath], ShouldEqual, originSize)
			So(emptied, ShouldNotContain, globalPath)
			So(len(cachedPaths), ShouldBeGreaterThan, 0)
			So(cachedPaths[0], ShouldEqual, globalPath)
		})
	})
}

func TestS3PullRange(t *testing.T) {
	tskip.SkipS3(t)

	Convey("Test against s3 image store", t, func() {
		uuid, err := guuid.NewV4()
		if err != nil {
			panic(err)
		}

		testDir := path.Join("/oci-repo-test", uuid.String())

		storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
		defer cleanupStorage(storeDriver, testDir)

		// create a blob/layer
		upload, err := imgStore.NewBlobUpload(context.Background(), "index", godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		content := []byte("0123456789")
		buf := bytes.NewBuffer(content)
		buflen := buf.Len()
		digest := godigest.FromBytes(content)
		So(digest, ShouldNotBeNil)

		blob, err := imgStore.PutBlobChunkStreamed(context.Background(), "index", upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		err = imgStore.FinishBlobUpload("index", upload, buf, digest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		Convey("Without Dedupe", func() {
			reader, _, _, err := imgStore.GetBlobPartial("index", digest, "*/*", 0, -1)
			So(err, ShouldBeNil)
			rdbuf, err := io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content)
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("index", digest, "application/octet-stream", 0, -1)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content)
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("index", digest, "*/*", 0, 100)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content)
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("index", digest, "*/*", 0, 10)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content)
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("index", digest, "*/*", 0, 0)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content[0:1])
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("index", digest, "*/*", 0, 1)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content[0:2])
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("index", digest, "*/*", 2, 3)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content[2:4])
			reader.Close()
		})

		Convey("With Dedupe", func() {
			// create a blob/layer with same content
			upload, err := imgStore.NewBlobUpload(context.Background(), "dupindex", godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			dupcontent := []byte("0123456789")
			buf := bytes.NewBuffer(dupcontent)
			buflen := buf.Len()
			digest := godigest.FromBytes(dupcontent)
			So(digest, ShouldNotBeNil)

			blob, err := imgStore.PutBlobChunkStreamed(context.Background(), "dupindex", upload, buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			err = imgStore.FinishBlobUpload("dupindex", upload, buf, digest)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			reader, _, _, err := imgStore.GetBlobPartial("dupindex", digest, "*/*", 0, -1)
			So(err, ShouldBeNil)
			rdbuf, err := io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content)
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("dupindex", digest, "application/octet-stream", 0, -1)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content)
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("dupindex", digest, "*/*", 0, 100)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content)
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("dupindex", digest, "*/*", 0, 10)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content)
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("dupindex", digest, "*/*", 0, 0)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content[0:1])
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("dupindex", digest, "*/*", 0, 1)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content[0:2])
			reader.Close()

			reader, _, _, err = imgStore.GetBlobPartial("dupindex", digest, "*/*", 2, 3)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content[2:4])
			reader.Close()

			// delete original blob
			err = imgStore.DeleteBlob("index", digest)
			So(err, ShouldBeNil)

			reader, _, _, err = imgStore.GetBlobPartial("dupindex", digest, "*/*", 2, 3)
			So(err, ShouldBeNil)
			rdbuf, err = io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(rdbuf, ShouldResemble, content[2:4])
			reader.Close()
		})

		Convey("Negative cases", func() {
			_, _, _, err := imgStore.GetBlobPartial("index", "deadBEEF", "*/*", 0, -1)
			So(err, ShouldNotBeNil)

			content := []byte("invalid content")
			digest := godigest.FromBytes(content)

			_, _, _, err = imgStore.GetBlobPartial("index", digest, "*/*", 0, -1)
			So(err, ShouldNotBeNil)
		})
	})
}

func TestS3ManifestImageIndex(t *testing.T) {
	tskip.SkipS3(t)

	Convey("Test against s3 image store", t, func() {
		uuid, err := guuid.NewV4()
		if err != nil {
			panic(err)
		}

		testDir := path.Join("/oci-repo-test", uuid.String())

		storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
		defer cleanupStorage(storeDriver, testDir)

		// create a blob/layer
		upload, err := imgStore.NewBlobUpload(context.Background(), "index", godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		content := []byte("this is a blob1")
		buf := bytes.NewBuffer(content)
		buflen := buf.Len()
		digest := godigest.FromBytes(content)
		So(digest, ShouldNotBeNil)

		blob, err := imgStore.PutBlobChunkStreamed(context.Background(), "index", upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		bdgst1 := digest
		bsize1 := len(content)

		err = imgStore.FinishBlobUpload("index", upload, buf, digest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		// upload image config blob
		upload, err = imgStore.NewBlobUpload(context.Background(), "index", godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		cblob, cdigest := GetRandomImageConfig()
		buf = bytes.NewBuffer(cblob)
		buflen = buf.Len()
		blob, err = imgStore.PutBlobChunkStreamed(context.Background(), "index", upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		err = imgStore.FinishBlobUpload("index", upload, buf, cdigest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		// create a manifest
		manifest := ispec.Manifest{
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

			SchemaVersion: 2,
		}
		content, err = json.Marshal(manifest)
		So(err, ShouldBeNil)

		digest = godigest.FromBytes(content)
		So(digest, ShouldNotBeNil)

		m1content := content

		_, _, err = imgStore.PutImageManifest(context.Background(),
			"index", "test:1.0", ispec.MediaTypeImageManifest, content, nil)
		So(err, ShouldBeNil)

		// create another manifest but upload using its sha256 reference

		// upload image config blob
		upload, err = imgStore.NewBlobUpload(context.Background(), "index", godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		cblob, cdigest = GetRandomImageConfig()
		buf = bytes.NewBuffer(cblob)
		buflen = buf.Len()
		blob, err = imgStore.PutBlobChunkStreamed(context.Background(), "index", upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		err = imgStore.FinishBlobUpload("index", upload, buf, cdigest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		// create a manifest
		manifest = ispec.Manifest{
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

			SchemaVersion: 2,
		}
		content, err = json.Marshal(manifest)
		So(err, ShouldBeNil)

		digest = godigest.FromBytes(content)
		So(digest, ShouldNotBeNil)
		m2dgst := digest
		m2size := len(content)

		_, _, err = imgStore.PutImageManifest(context.Background(),
			"index", digest.String(), ispec.MediaTypeImageManifest, content, nil)
		So(err, ShouldBeNil)

		Convey("Image index", func() {
			// upload image config blob
			upload, err = imgStore.NewBlobUpload(context.Background(), "index", godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			cblob, cdigest = GetRandomImageConfig()
			buf = bytes.NewBuffer(cblob)
			buflen = buf.Len()
			blob, err = imgStore.PutBlobChunkStreamed(context.Background(), "index", upload, buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			err = imgStore.FinishBlobUpload("index", upload, buf, cdigest)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			// create a manifest
			manifest := ispec.Manifest{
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

				SchemaVersion: 2,
			}
			content, err = json.Marshal(manifest)
			So(err, ShouldBeNil)

			digest = godigest.FromBytes(content)
			So(digest, ShouldNotBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(),
				"index", digest.String(), ispec.MediaTypeImageManifest, content, nil)
			So(err, ShouldBeNil)

			var index ispec.Index
			index.SchemaVersion = 2
			index.Manifests = []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    digest,
					Size:      int64(len(content)),
				},
				{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    m2dgst,
					Size:      int64(m2size),
				},
			}

			content, err = json.Marshal(index)
			So(err, ShouldBeNil)

			digest = godigest.FromBytes(content)
			So(digest, ShouldNotBeNil)
			index1dgst := digest

			_, _, err = imgStore.PutImageManifest(context.Background(),
				"index", "test:index1", ispec.MediaTypeImageIndex, content, nil)
			So(err, ShouldBeNil)
			_, _, _, err = imgStore.GetImageManifest("index", "test:index1")
			So(err, ShouldBeNil)

			// upload another image config blob
			upload, err = imgStore.NewBlobUpload(context.Background(), "index", godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			cblob, cdigest = GetRandomImageConfig()
			buf = bytes.NewBuffer(cblob)
			buflen = buf.Len()
			blob, err = imgStore.PutBlobChunkStreamed(context.Background(), "index", upload, buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			err = imgStore.FinishBlobUpload("index", upload, buf, cdigest)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			// create another manifest
			manifest = ispec.Manifest{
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

				SchemaVersion: 2,
			}
			content, err = json.Marshal(manifest)
			So(err, ShouldBeNil)

			digest = godigest.FromBytes(content)
			So(digest, ShouldNotBeNil)
			m4dgst := digest
			m4size := len(content)

			_, _, err = imgStore.PutImageManifest(context.Background(),
				"index", digest.String(), ispec.MediaTypeImageManifest, content, nil)
			So(err, ShouldBeNil)

			index.SchemaVersion = 2
			index.Manifests = []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    digest,
					Size:      int64(len(content)),
				},
				{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    m2dgst,
					Size:      int64(m2size),
				},
			}

			content, err = json.Marshal(index)
			So(err, ShouldBeNil)

			digest = godigest.FromBytes(content)
			So(digest, ShouldNotBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(),
				"index", "test:index2", ispec.MediaTypeImageIndex, content, nil)
			So(err, ShouldBeNil)
			_, _, _, err = imgStore.GetImageManifest("index", "test:index2")
			So(err, ShouldBeNil)

			Convey("List tags", func() {
				tags, err := imgStore.GetImageTags("index")
				So(err, ShouldBeNil)
				So(len(tags), ShouldEqual, 3)
				So(tags, ShouldContain, "test:1.0")
				So(tags, ShouldContain, "test:index1")
				So(tags, ShouldContain, "test:index2")
			})

			Convey("Another index with same manifest", func() {
				var index ispec.Index
				index.SchemaVersion = 2
				index.Manifests = []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageIndex,
						Digest:    m4dgst,
						Size:      int64(m4size),
					},
				}

				content, err = json.Marshal(index)
				So(err, ShouldBeNil)

				digest = godigest.FromBytes(content)
				So(digest, ShouldNotBeNil)

				_, _, err = imgStore.PutImageManifest(context.Background(),
					"index", "test:index3", ispec.MediaTypeImageIndex, content, nil)
				So(err, ShouldBeNil)
				_, _, _, err = imgStore.GetImageManifest("index", "test:index3")
				So(err, ShouldBeNil)
			})

			Convey("Another index using digest with same manifest", func() {
				var index ispec.Index
				index.SchemaVersion = 2
				index.Manifests = []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageIndex,
						Digest:    m4dgst,
						Size:      int64(m4size),
					},
				}

				content, err = json.Marshal(index)
				So(err, ShouldBeNil)

				digest = godigest.FromBytes(content)
				So(digest, ShouldNotBeNil)

				_, _, err = imgStore.PutImageManifest(context.Background(),
					"index", digest.String(), ispec.MediaTypeImageIndex, content, nil)
				So(err, ShouldBeNil)
				_, _, _, err = imgStore.GetImageManifest("index", digest.String())
				So(err, ShouldBeNil)
			})

			Convey("Deleting an image index", func() {
				// delete manifest by tag should pass
				err := imgStore.DeleteImageManifest(context.Background(), "index", "test:index3", false)
				So(err, ShouldNotBeNil)
				_, _, _, err = imgStore.GetImageManifest("index", "test:index3")
				So(err, ShouldNotBeNil)

				err = imgStore.DeleteImageManifest(context.Background(), "index", "test:index1", false)
				So(err, ShouldBeNil)

				_, _, _, err = imgStore.GetImageManifest("index", "test:index1")
				So(err, ShouldNotBeNil)

				_, _, _, err = imgStore.GetImageManifest("index", "test:index2")
				So(err, ShouldBeNil)
			})

			Convey("Deleting an image index by digest", func() {
				// delete manifest by tag should pass
				err := imgStore.DeleteImageManifest(context.Background(), "index", "test:index3", false)
				So(err, ShouldNotBeNil)
				_, _, _, err = imgStore.GetImageManifest("index", "test:index3")
				So(err, ShouldNotBeNil)

				err = imgStore.DeleteImageManifest(context.Background(), "index", index1dgst.String(), false)
				So(err, ShouldBeNil)
				_, _, _, err = imgStore.GetImageManifest("index", "test:index1")
				So(err, ShouldNotBeNil)

				_, _, _, err = imgStore.GetImageManifest("index", "test:index2")
				So(err, ShouldBeNil)
			})

			Convey("Update an index tag with different manifest", func() {
				// create a blob/layer
				upload, err := imgStore.NewBlobUpload(context.Background(), "index", godigest.Canonical)
				So(err, ShouldBeNil)
				So(upload, ShouldNotBeEmpty)

				content := []byte("this is another blob")
				buf := bytes.NewBuffer(content)
				buflen := buf.Len()
				digest := godigest.FromBytes(content)
				So(digest, ShouldNotBeNil)

				blob, err := imgStore.PutBlobChunkStreamed(context.Background(), "index", upload, buf)
				So(err, ShouldBeNil)
				So(blob, ShouldEqual, buflen)

				err = imgStore.FinishBlobUpload("index", upload, buf, digest)
				So(err, ShouldBeNil)
				So(blob, ShouldEqual, buflen)

				// create a manifest with same blob but a different tag
				manifest = ispec.Manifest{
					Config: ispec.Descriptor{
						MediaType: ispec.MediaTypeImageConfig,
						Digest:    cdigest,
						Size:      int64(len(cblob)),
					},
					Layers: []ispec.Descriptor{
						{
							MediaType: ispec.MediaTypeImageLayer,
							Digest:    digest,
							Size:      int64(len(content)),
						},
					},

					SchemaVersion: 2,
				}
				content, err = json.Marshal(manifest)
				So(err, ShouldBeNil)

				digest = godigest.FromBytes(content)
				So(digest, ShouldNotBeNil)

				_, _, err = imgStore.PutImageManifest(context.Background(),
					"index", digest.String(), ispec.MediaTypeImageManifest, content, nil)
				So(err, ShouldBeNil)
				_, _, _, err = imgStore.GetImageManifest("index", digest.String())
				So(err, ShouldBeNil)

				index.SchemaVersion = 2
				index.Manifests = []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageIndex,
						Digest:    digest,
						Size:      int64(len(content)),
					},
				}

				content, err = json.Marshal(index)
				So(err, ShouldBeNil)

				digest = godigest.FromBytes(content)
				So(digest, ShouldNotBeNil)

				_, _, err = imgStore.PutImageManifest(context.Background(),
					"index", "test:index1", ispec.MediaTypeImageIndex, content, nil)
				So(err, ShouldBeNil)
				_, _, _, err = imgStore.GetImageManifest("index", "test:index1")
				So(err, ShouldBeNil)

				err = imgStore.DeleteImageManifest(context.Background(), "index", "test:index1", false)
				So(err, ShouldBeNil)
				_, _, _, err = imgStore.GetImageManifest("index", "test:index1")
				So(err, ShouldNotBeNil)
			})

			Convey("Negative test cases", func() {
				Convey("Delete index", func() {
					cleanupStorage(storeDriver, path.Join(testDir, "index", "blobs",
						index1dgst.Algorithm().String(), index1dgst.Encoded()))

					err = imgStore.DeleteImageManifest(context.Background(), "index", index1dgst.String(), false)
					So(err, ShouldNotBeNil)
					_, _, _, err = imgStore.GetImageManifest("index", "test:index1")
					So(err, ShouldNotBeNil)
				})

				Convey("Corrupt index", func() {
					wrtr, err := storeDriver.Writer(context.Background(),
						path.Join(testDir, "index", "blobs",
							index1dgst.Algorithm().String(), index1dgst.Encoded()),
						false)
					So(err, ShouldBeNil)
					_, err = wrtr.Write([]byte("deadbeef"))
					So(err, ShouldBeNil)
					wrtr.Close()

					err = imgStore.DeleteImageManifest(context.Background(), "index", index1dgst.String(), false)
					So(err, ShouldBeNil)
					_, _, _, err = imgStore.GetImageManifest("index", "test:index1")
					So(err, ShouldNotBeNil)
				})

				Convey("Change media-type", func() {
					// previously a manifest, try writing an image index
					var index ispec.Index
					index.SchemaVersion = 2
					index.Manifests = []ispec.Descriptor{
						{
							MediaType: ispec.MediaTypeImageIndex,
							Digest:    m4dgst,
							Size:      int64(m4size),
						},
					}

					content, err = json.Marshal(index)
					So(err, ShouldBeNil)

					digest = godigest.FromBytes(content)
					So(digest, ShouldNotBeNil)

					_, _, err = imgStore.PutImageManifest(context.Background(),
						"index", "test:1.0", ispec.MediaTypeImageIndex, content, nil)
					So(err, ShouldBeNil)

					// previously an image index, try writing a manifest
					_, _, err = imgStore.PutImageManifest(context.Background(),
						"index", "test:index1", ispec.MediaTypeImageManifest, m1content, nil)
					So(err, ShouldBeNil)
				})
			})
		})
	})

	Convey("Test image index as artifact with subject against s3 image store", t, func() {
		uuid, err := guuid.NewV4()
		if err != nil {
			panic(err)
		}

		testDir := path.Join("/oci-repo-test", uuid.String())

		storeDriver, imgStore, _ := createObjectsStore(testDir, t.TempDir(), true)
		defer cleanupStorage(storeDriver, testDir)

		// create and upload a blob/layer
		// create and upload 2 configs
		// create and upload 2 manifests
		// index creation/testing is handled in the other conveys

		// layer blob
		content := []byte("this is a blob1")
		buf := bytes.NewBuffer(content)
		buflen := buf.Len()
		bdigest := godigest.FromBytes(content)
		bsize := len(content)

		So(bdigest, ShouldNotBeNil)

		_, clen, err := imgStore.FullBlobUpload(context.Background(), "index", buf, bdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, buflen)

		// first config
		cblob, cdigest := GetRandomImageConfig()
		buf = bytes.NewBuffer(cblob)
		buflen = buf.Len()

		_, clen, err = imgStore.FullBlobUpload(context.Background(), "index", buf, cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, buflen)

		// first manifest
		manifest := ispec.Manifest{
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    cdigest,
				Size:      int64(len(cblob)),
			},
			Layers: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageLayer,
					Digest:    bdigest,
					Size:      int64(bsize),
				},
			},

			SchemaVersion: 2,
		}
		content, err = json.Marshal(manifest)
		So(err, ShouldBeNil)

		m1digest := godigest.FromBytes(content)
		So(m1digest, ShouldNotBeNil)

		m1size := len(content)

		_, _, err = imgStore.PutImageManifest(context.Background(),
			"index", "test:1.0", ispec.MediaTypeImageManifest, content, nil)
		So(err, ShouldBeNil)

		// second config
		cblob, cdigest = GetRandomImageConfig()
		buf = bytes.NewBuffer(cblob)
		buflen = buf.Len()

		_, clen, err = imgStore.FullBlobUpload(context.Background(), "index", buf, cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, buflen)

		// second manifest
		manifest = ispec.Manifest{
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    cdigest,
				Size:      int64(len(cblob)),
			},
			Layers: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageLayer,
					Digest:    bdigest,
					Size:      int64(bsize),
				},
			},

			SchemaVersion: 2,
		}
		content, err = json.Marshal(manifest)
		So(err, ShouldBeNil)

		m2digest := godigest.FromBytes(content)
		So(m2digest, ShouldNotBeNil)

		m2size := len(content)

		_, _, err = imgStore.PutImageManifest(context.Background(),
			"index", m2digest.String(), ispec.MediaTypeImageManifest, content, nil)
		So(err, ShouldBeNil)

		Convey("Put image index with valid subject", func() {
			// create an image index containing the 2nd manifest, having the 1st manifest as subject
			var index ispec.Index
			index.SchemaVersion = 2
			index.Manifests = []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    m2digest,
					Size:      int64(m2size),
				},
			}
			index.Subject = &ispec.Descriptor{
				MediaType: ispec.MediaTypeImageManifest,
				Digest:    m1digest,
				Size:      int64(m1size),
			}

			content, err := json.Marshal(index)
			So(err, ShouldBeNil)

			idigest := godigest.FromBytes(content)
			So(idigest, ShouldNotBeNil)

			digest1, digest2, err := imgStore.PutImageManifest(context.Background(),
				"index", "test:index1", ispec.MediaTypeImageIndex, content, nil)
			So(err, ShouldBeNil)
			So(digest1.String(), ShouldEqual, idigest.String())
			So(digest2.String(), ShouldEqual, m1digest.String())

			_, _, _, err = imgStore.GetImageManifest("index", "test:index1")
			So(err, ShouldBeNil)
		})
	})
}

func TestDedupeBlobOriginStatClasses(t *testing.T) {
	Convey("Transient origin Stat does not DeleteBlob", t, func() {
		staleOrigin := "/repo-a/blobs/sha256/deadbeef"
		deleted := false

		imgStore := createMockStorageWithMockCache("root", &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == staleOrigin {
					return nil, errclass.MarkTransient(errors.New("stat blip")) //nolint:err113 // test
				}

				return &mocks.FileInfoMock{}, nil
			},
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return staleOrigin, nil
			},
			DeleteBlobFn: func(digest godigest.Digest, path string) error {
				deleted = true

				return nil
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		digest := godigest.FromString("digest")
		err := imgStore.DedupeBlob("/uploads/src", digest, "repo-b", "/repo-b/blobs/sha256/digest")
		So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
		So(deleted, ShouldBeFalse)
	})

	Convey("Missing origin Stat still heals the cache", t, func() {
		staleOrigin := "/repo-a/blobs/sha256/deadbeef"
		deleted := false
		moved := false

		imgStore := createMockStorageWithMockCache("root", &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == staleOrigin {
					return nil, driver.PathNotFoundError{Path: path}
				}

				return &mocks.FileInfoMock{}, nil
			},
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				moved = true

				return nil
			},
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				if deleted {
					return "", zerr.ErrCacheMiss
				}

				return staleOrigin, nil
			},
			DeleteBlobFn: func(digest godigest.Digest, path string) error {
				deleted = true

				return nil
			},
			PutBlobFn: func(digest godigest.Digest, path string) error {
				return nil
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		digest := godigest.FromString("digest")
		err := imgStore.DedupeBlob("/uploads/src", digest, "repo-b", "/repo-b/blobs/sha256/digest")
		So(err, ShouldBeNil)
		So(deleted, ShouldBeTrue)
		So(moved, ShouldBeTrue)
	})
}

// withoutGlobalPayloads makes driverMock report a global blobstore copy missing until a Move puts
// it there, as storage does before the first copy of a digest; other paths answer as before. A
// mock that reports every path present would otherwise make each push find a payload to record.
func withoutGlobalPayloads(driverMock *mocks.StorageDriverMock) *mocks.StorageDriverMock {
	moved := map[string]bool{}
	stat, move := driverMock.StatFn, driverMock.MoveFn

	driverMock.StatFn = func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
		if strings.Contains(objectPath, "/"+storageConstants.GlobalBlobsRepo+"/") && !moved[objectPath] {
			return nil, driver.PathNotFoundError{Path: objectPath}
		}

		if stat != nil {
			return stat(ctx, objectPath)
		}

		return mocks.FileInfoFile(10), nil
	}

	driverMock.MoveFn = func(ctx context.Context, sourcePath, destPath string) error {
		if move != nil {
			if err := move(ctx, sourcePath, destPath); err != nil {
				return err
			}
		}

		moved[destPath] = true

		return nil
	}

	return driverMock
}

func TestDedupeBlobRemoteCacheRace(t *testing.T) {
	// statNoGlobalPayload reports every path present except the global blobstore's, as storage
	// does for the first copy of a digest
	statNoGlobalPayload := func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
		if strings.Contains(objectPath, "/"+storageConstants.GlobalBlobsRepo+"/") {
			return nil, driver.PathNotFoundError{Path: objectPath}
		}

		return &mocks.FileInfoMock{}, nil
	}

	Convey("concurrent DeleteBlob cache miss is retried as a miss", t, func() {
		// Scale-out Redis: two nodes Stat a phantom/stale origin, both DeleteBlob;
		// the second DeleteBlob sees ErrCacheMiss. That must retry as a cache miss,
		// not fail the upload with HTTP 500.
		staleOrigin := "/repo-a/blobs/sha256/deadbeef"
		getCalls := 0
		moved := false
		putPaths := []string{}

		imgStore := createMockStorageWithMockCache("root", &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == staleOrigin {
					return nil, driver.PathNotFoundError{Path: path}
				}

				return statNoGlobalPayload(ctx, path)
			},
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				moved = true

				return nil
			},
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				getCalls++
				if getCalls == 1 {
					return staleOrigin, nil
				}

				return "", zerr.ErrCacheMiss
			},
			DeleteBlobFn: func(digest godigest.Digest, path string) error {
				So(path, ShouldEqual, staleOrigin)

				return zerr.ErrCacheMiss
			},
			PutBlobFn: func(digest godigest.Digest, path string) error {
				putPaths = append(putPaths, path)

				return nil
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		digest := godigest.FromString("digest")
		err := imgStore.DedupeBlob("/uploads/src", digest, "repo-b", "/repo-b/blobs/sha256/digest")
		So(err, ShouldBeNil)
		So(moved, ShouldBeTrue)
		So(putPaths, ShouldResemble, []string{
			imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest), "/repo-b/blobs/sha256/digest",
		})
		So(getCalls, ShouldBeGreaterThanOrEqualTo, 2)
	})

	Convey("first digest writer moves before publishing cache origin", t, func() {
		var sequence []string

		imgStore := createMockStorageWithMockCache("root", &mocks.StorageDriverMock{
			StatFn: statNoGlobalPayload,
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				sequence = append(sequence, "move:"+destPath)

				return nil
			},
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return "", zerr.ErrCacheMiss
			},
			PutBlobFn: func(digest godigest.Digest, path string) error {
				sequence = append(sequence, "put:"+path)

				return nil
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		digest := godigest.FromString("digest")
		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		err := imgStore.DedupeBlob("/uploads/src", digest, "repo", "/repo/blobs/sha256/digest")
		So(err, ShouldBeNil)
		// the payload goes to the global blobstore and is recorded before the repo copy is
		So(sequence, ShouldResemble, []string{
			"move:" + globalBlobPath,
			"put:" + globalBlobPath,
			"put:/repo/blobs/sha256/digest",
		})
	})

	Convey("a payload already in the global blobstore is recorded and linked to, not moved over", t, func() {
		var sequence []string

		origin := ""

		imgStore := createMockStorageWithMockCache("root", &mocks.StorageDriverMock{
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				sequence = append(sequence, "move:"+destPath)

				return nil
			},
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				if origin == "" {
					return "", zerr.ErrCacheMiss
				}

				return origin, nil
			},
			PutBlobFn: func(digest godigest.Digest, path string) error {
				sequence = append(sequence, "put:"+path)

				if origin == "" {
					origin = path
				}

				return nil
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		digest := godigest.FromString("digest")
		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		err := imgStore.DedupeBlob("/uploads/src", digest, "repo", "/repo/blobs/sha256/digest")
		So(err, ShouldBeNil)
		So(sequence, ShouldResemble, []string{"put:" + globalBlobPath, "put:/repo/blobs/sha256/digest"})
	})

	Convey("a push fails, moving nothing, when storage cannot say whether the payload exists", t, func() {
		moved := false

		imgStore := createMockStorageWithMockCache("root", &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, objectPath string) (driver.FileInfo, error) {
				if strings.Contains(objectPath, "/"+storageConstants.GlobalBlobsRepo+"/") {
					return nil, errS3
				}

				return &mocks.FileInfoMock{}, nil
			},
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				moved = true

				return nil
			},
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return "", zerr.ErrCacheMiss
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		err := imgStore.DedupeBlob("/uploads/src", godigest.FromString("digest"), "repo", "/repo/blobs/sha256/digest")
		So(err, ShouldNotBeNil)
		So(moved, ShouldBeFalse)
	})

	Convey("A first push whose payload cannot be recorded fails, for the client to retry", t, func() {
		moved := false

		imgStore := createMockStorageWithMockCache("root", &mocks.StorageDriverMock{
			StatFn: statNoGlobalPayload,
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				moved = true

				return nil
			},
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return "", zerr.ErrCacheMiss
			},
			PutBlobFn: func(digest godigest.Digest, path string) error {
				return errCache
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		digest := godigest.FromString("digest")
		err := imgStore.DedupeBlob("/uploads/src", digest, "repo", "/repo/blobs/sha256/digest")
		So(errors.Is(err, errCache), ShouldBeTrue)
		So(moved, ShouldBeTrue)
	})

	Convey("Failing to record the repo copy after the commit still succeeds", t, func() {
		imgStore := createMockStorageWithMockCache("root", &mocks.StorageDriverMock{
			StatFn: statNoGlobalPayload,
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return "", zerr.ErrCacheMiss
			},
			PutBlobFn: func(digest godigest.Digest, path string) error {
				if path == "/repo/blobs/sha256/digest" {
					return errCache
				}

				return nil
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		digest := godigest.FromString("digest")
		err := imgStore.DedupeBlob("/uploads/src", digest, "repo", "/repo/blobs/sha256/digest")
		So(err, ShouldBeNil)
	})
}

func TestS3DedupeErr(t *testing.T) {
	tskip.SkipS3(t)

	uuid, err := guuid.NewV4()
	if err != nil {
		panic(err)
	}

	testDir := path.Join("/oci-repo-test", uuid.String())

	tdir := t.TempDir()

	storeDriver, imgStore, _ := createObjectsStore(testDir, tdir, true)
	defer cleanupStorage(storeDriver, testDir)

	Convey("Test DedupeBlob", t, func(c C) {
		tdir := t.TempDir()

		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{})

		err = os.Remove(path.Join(tdir, storageConstants.BoltdbName+storageConstants.DBExtensionName))
		digest := godigest.FromString("digest")

		// an empty dst cannot own the payload, so nothing is moved
		err := imgStore.DedupeBlob("", digest, "", "")
		So(errors.Is(err, zerr.ErrEmptyValue), ShouldBeTrue)

		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			MoveFn: func(ctx context.Context, sourcePath string, destPath string) error {
				return errS3
			},
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return driver.FileInfoInternal{}, errS3
			},
		})

		// trigger unable to rename blob
		err = imgStore.DedupeBlob("", digest, "", "dst")
		So(err, ShouldNotBeNil)

		// trigger retry
		err = imgStore.DedupeBlob("", digest, "", "dst")
		So(err, ShouldNotBeNil)
	})

	Convey("Test DedupeBlob - error on second store.Stat()", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == "dst2" {
					return driver.FileInfoInternal{}, errS3
				}

				return driver.FileInfoInternal{}, nil
			},
		})

		digest := godigest.FromString("digest")
		err := imgStore.DedupeBlob("", digest, "", "dst")
		So(err, ShouldBeNil)

		// error will be triggered in driver.SameFile()
		err = imgStore.DedupeBlob("", digest, "", "dst2")
		So(err, ShouldBeNil)
	})

	Convey("Test DedupeBlob - error on store.PutContent()", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			PutContentFn: func(ctx context.Context, path string, content []byte) error {
				return errS3
			},
			// a blob with content at whatever path is asked, so that SameFile tells copies apart
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{Path: path, Size: 10}}, nil
			},
		})

		digest := godigest.FromString("digest")
		// the first push gives its repo a placeholder too, so it fails like any later one
		err := imgStore.DedupeBlob("", digest, "", "dst")
		So(err, ShouldNotBeNil)

		err = imgStore.DedupeBlob("", digest, "", "dst2")
		So(err, ShouldNotBeNil)
	})

	Convey("Test DedupeBlob - error on cache.PutBlob()", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			// a blob with content at whatever path is asked, so that SameFile tells copies apart
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{Path: path, Size: 10}}, nil
			},
		})

		digest := godigest.FromString("digest")
		err := imgStore.DedupeBlob("", digest, "", "dst")
		So(err, ShouldBeNil)

		err = imgStore.DedupeBlob("", digest, "", "")
		So(err, ShouldNotBeNil)
	})

	Convey("Test DedupeBlob - error on store.Delete()", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, withoutGlobalPayloads(&mocks.StorageDriverMock{
			DeleteFn: func(ctx context.Context, path string) error {
				return errS3
			},
			// a blob with content at whatever path is asked, so that SameFile tells copies apart
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{Path: path, Size: 10}}, nil
			},
		}))

		digest := godigest.FromString("digest")
		err := imgStore.DedupeBlob("", digest, "", "dst")
		So(err, ShouldBeNil)

		err = imgStore.DedupeBlob("", digest, "", "dst")
		So(err, ShouldNotBeNil)
	})

	Convey("Test copyBlob() - error on initRepo()", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			PutContentFn: func(ctx context.Context, path string, content []byte) error {
				return errS3
			},
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return driver.FileInfoInternal{}, errS3
			},
			WriterFn: func(ctx context.Context, path string, isAppend bool) (driver.FileWriter, error) {
				return &mocks.FileWriterMock{}, errS3
			},
		})

		digest := godigest.NewDigestFromEncoded(godigest.SHA256,
			"7173b809ca12ec5dee4506cd86be934c4596dd234ee82c0662eac04a8c2c71dc")

		// the placeholder write fails, so the push does too
		err := imgStore.DedupeBlob("repo", digest, "", "dst")
		So(err, ShouldNotBeNil)

		_, _, err = imgStore.CheckBlob(context.Background(), "repo", digest)
		So(err, ShouldNotBeNil)
	})

	Convey("Test copyBlob() - error on store.PutContent()", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			PutContentFn: func(ctx context.Context, path string, content []byte) error {
				return errS3
			},
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return driver.FileInfoInternal{}, errS3
			},
		})

		digest := godigest.NewDigestFromEncoded(godigest.SHA256,
			"7173b809ca12ec5dee4506cd86be934c4596dd234ee82c0662eac04a8c2c71dc")

		// the placeholder write fails, so the push does too
		err := imgStore.DedupeBlob("repo", digest, "", "dst")
		So(err, ShouldNotBeNil)

		_, _, err = imgStore.CheckBlob(context.Background(), "repo", digest)
		So(err, ShouldNotBeNil)
	})

	Convey("Test copyBlob() - error on store.Stat()", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, withoutGlobalPayloads(&mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return driver.FileInfoInternal{}, errS3
			},
		}))

		digest := godigest.NewDigestFromEncoded(godigest.SHA256,
			"7173b809ca12ec5dee4506cd86be934c4596dd234ee82c0662eac04a8c2c71dc")

		err := imgStore.DedupeBlob("repo", digest, "", "dst")
		So(err, ShouldBeNil)

		_, _, err = imgStore.CheckBlob(context.Background(), "repo", digest)
		So(err, ShouldNotBeNil)
	})

	Convey("Test GetBlob() - origin gone, another copy holds the content", t, func(c C) {
		digest := godigest.NewDigestFromEncoded(godigest.SHA256,
			"7173b809ca12ec5dee4506cd86be934c4596dd234ee82c0662eac04a8c2c71dc")

		// What an earlier release left: the origin is repo1's copy and repo2's is a duplicate.
		// Only repo2's copy holds the content once repo1's is gone.
		origin := "/repo1/dst1"

		var statsOfGoneOrigin atomic.Int32

		imgStore = createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				// the recorded origin is gone
				if strings.Contains(path, "repo1/dst1") {
					statsOfGoneOrigin.Add(1)

					return driver.FileInfoInternal{}, driver.PathNotFoundError{}
				}

				// Only the other tracked copy holds content. The repo-local blob
				// path must stay a zero-size placeholder so GetBlob still walks
				// the cache.
				if strings.Contains(path, "repo2/dst2") {
					return &mocks.FileInfoMock{
						IsDirFn: func() bool { return false },
						SizeFn:  func() int64 { return 1 },
						PathFn:  func() string { return path },
					}, nil
				}

				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn:  func() int64 { return 0 },
					PathFn:  func() string { return path },
				}, nil
			},
			GetContentFn: func(ctx context.Context, path string) ([]byte, error) {
				if strings.Contains(path, "repo2/dst2") {
					return []byte{0x1}, nil
				}

				return []byte{}, nil
			},
			ReaderFn: func(ctx context.Context, path string, offset int64) (io.ReadCloser, error) {
				if strings.Contains(path, "repo2/dst2") {
					return io.NopCloser(strings.NewReader("\x01")), nil
				}

				return io.NopCloser(strings.NewReader("")), nil
			},
		}, mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return origin, nil
			},
			GetAllBlobsFn: func(digest godigest.Digest) ([]string, error) {
				return []string{origin, "/repo2/dst2"}, nil
			},
			// the missing-origin repair makes the copy with content the origin
			ReplaceBlobFn: func(digest godigest.Digest, oldPath, newPath string) error {
				if oldPath != origin {
					return zerr.ErrCacheConflict
				}

				origin = newPath

				return nil
			},
			DeleteBlobFn: func(digest godigest.Digest, path string) error {
				if path == origin {
					origin = "/repo2/dst2"
				}

				return nil
			},
			UsesRelativePathsFn: func() bool { return false },
		})

		// the read finds the origin gone, makes the copy holding the content the
		// origin, and is served by it
		reader, size, err := imgStore.GetBlob("repo2", digest, "application/vnd.oci.image.layer.v1.tar+gzip")
		So(err, ShouldBeNil)
		So(size, ShouldEqual, 1)
		So(reader.Close(), ShouldBeNil)
		So(statsOfGoneOrigin.Load(), ShouldEqual, 1)

		// the cache no longer leads to the gone origin
		_, err = imgStore.GetBlobContent("repo2", digest)
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.StatBlob("repo2", digest)
		So(err, ShouldBeNil)

		_, _, _, err = imgStore.GetBlobPartial("repo2", digest, "application/vnd.oci.image.layer.v1.tar+gzip", 0, 0)
		So(err, ShouldBeNil)

		So(statsOfGoneOrigin.Load(), ShouldEqual, 1)
	})

	Convey("Test GetBlob() - error on store.Reader()", t, func(c C) {
		tdir := t.TempDir()

		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{})

		digest := godigest.NewDigestFromEncoded(godigest.SHA256,
			"7173b809ca12ec5dee4506cd86be934c4596dd234ee82c0662eac04a8c2c71dc")

		err := imgStore.DedupeBlob("/src/dst", digest, "", "/repo1/dst1")
		So(err, ShouldBeNil)

		err = imgStore.DedupeBlob("/src/dst", digest, "", "/repo2/dst2")
		So(err, ShouldBeNil)

		// copy cache db to the new imagestore
		input, err := os.ReadFile(path.Join(tdir, storageConstants.BoltdbName+storageConstants.DBExtensionName))
		So(err, ShouldBeNil)

		tdir = t.TempDir()

		//nolint:gosec // test path is tempdir-scoped
		err = os.WriteFile(path.Join(
			tdir,
			storageConstants.BoltdbName+storageConstants.DBExtensionName,
		), input, 0o600)
		So(err, ShouldBeNil)

		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return 0
					},
					PathFn: func() string {
						return "repo1/dst1"
					},
				}, nil
			},
			ReaderFn: func(ctx context.Context, path string, offset int64) (io.ReadCloser, error) {
				if strings.Contains(path, "repo1/dst1") {
					return io.NopCloser(strings.NewReader("")), errS3
				}

				return io.NopCloser(strings.NewReader("")), nil
			},

			GetContentFn: func(ctx context.Context, path string) ([]byte, error) {
				if strings.Contains(path, "repo1/dst1") {
					return []byte{}, errS3
				}

				return []byte{}, nil
			},
		})

		_, _, err = imgStore.GetBlob("repo2", digest, "application/vnd.oci.image.layer.v1.tar+gzip")
		So(err, ShouldNotBeNil)

		_, err = imgStore.GetBlobContent("repo2", digest)
		So(err, ShouldNotBeNil)

		_, _, _, err = imgStore.GetBlobPartial("repo2", digest, "application/vnd.oci.image.layer.v1.tar+gzip", 0, 1)
		So(err, ShouldNotBeNil)
	})

	Convey("Test GetBlob() - error on checkCacheBlob()", t, func(c C) {
		tdir := t.TempDir()

		digest := godigest.NewDigestFromEncoded(godigest.SHA256,
			"7173b809ca12ec5dee4506cd86be934c4596dd234ee82c0662eac04a8c2c71dc")

		imgStore = createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return &mocks.FileInfoMock{
					IsDirFn: func() bool { return false },
					SizeFn: func() int64 {
						return 0
					},
				}, nil
			},
		})

		_, _, err = imgStore.GetBlob("repo2", digest, "application/vnd.oci.image.layer.v1.tar+gzip")
		So(err, ShouldNotBeNil)

		_, err = imgStore.GetBlobContent("repo2", digest)
		So(err, ShouldNotBeNil)

		_, _, _, err = imgStore.StatBlob("repo2", digest)
		So(err, ShouldNotBeNil)

		_, _, _, err = imgStore.GetBlobPartial("repo2", digest, "application/vnd.oci.image.layer.v1.tar+gzip", 0, 1)
		So(err, ShouldNotBeNil)
	})

	Convey("Test DeleteBlob() - error on store.Move()", t, func(c C) {
		tdir := t.TempDir()
		hash := "7173b809ca12ec5dee4506cd86be934c4596dd234ee82c0662eac04a8c2c71dc" // #nosec G101

		digest := godigest.NewDigestFromEncoded(godigest.SHA256, hash)

		blobPath := path.Join(testDir, "repo/blobs/sha256", hash)
		globalBlobPath := path.Join(testDir, storageConstants.GlobalBlobsRepo, "blobs/sha256", hash)

		imgStore = createMockStorage(testDir, tdir, true, withoutGlobalPayloads(&mocks.StorageDriverMock{
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				if destPath == blobPath || destPath == globalBlobPath {
					return nil
				}

				return errS3
			},
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path != blobPath && path != globalBlobPath {
					// Mock driver skips formatErr; classify Missing so CheckBlob can
					// heal from the cache. A bare/unclassified error is Transient and
					// must not Link.
					return nil, errclass.MarkMissing(
						driver.PathNotFoundError{Path: path, DriverName: "s3"})
				}

				// Non-zero size: this digest is non-empty, and CheckBlob rejects an
				// empty origin (lacksContent). FileInfoFile keeps IsDir false.
				return mocks.FileInfoFile(10), nil
			},
		}))

		err := imgStore.DedupeBlob("repo", digest, "", blobPath)
		So(err, ShouldBeNil)

		_, _, err = imgStore.CheckBlob(context.Background(), "repo2", digest)
		So(err, ShouldBeNil)

		err = imgStore.DeleteBlob("repo", digest)
		So(err, ShouldNotBeNil)
	})

	Convey("Test FullBlobUpload", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, withoutGlobalPayloads(&mocks.StorageDriverMock{
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				return errS3
			},
		}))
		d := godigest.FromBytes([]byte(""))
		_, _, err := imgStore.FullBlobUpload(context.Background(), testImage, io.NopCloser(strings.NewReader("")), d)
		So(err, ShouldNotBeNil)
	})

	Convey("Test FinishBlobUpload", t, func(c C) {
		tdir := t.TempDir()
		imgStore = createMockStorage(testDir, tdir, true, withoutGlobalPayloads(&mocks.StorageDriverMock{
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				return errS3
			},
		}))
		d := godigest.FromBytes([]byte(""))
		err := imgStore.FinishBlobUpload(testImage, "uuid", io.NopCloser(strings.NewReader("")), d)
		So(err, ShouldNotBeNil)
	})
}

// TestS3DedupeZeroSizeBlob covers the zero-size blob branches in CheckBlob and
// StatBlob (via originalBlobInfo) for the S3+dedupe configuration.  Sub-cases
// are exercised using mock storage so no real S3 endpoint is needed:
//
//  1. A genuine empty blob (digest == hash-of-zero-bytes) is short-circuited:
//     CheckBlob returns (true, 0, nil) and the cache is never consulted.
//  2. StatBlob on the same genuine empty blob returns (true, 0, ..., nil) –
//     this specifically exercises the "return binfo, nil" branch inside
//     originalBlobInfo that was previously untested.
//  3. A zero-size S3 deduplication placeholder (non-empty digest, empty file)
//     is resolved via the cache: CheckBlob falls through to the cache lookup
//     and returns the real blob size.
//  4. The same deduplication-placeholder path exercised through StatBlob.
//  5. A cache "origin" that is itself empty must not be served as HTTP 200 for
//     a non-empty digest (dedupe on or off) — StatBlob/GetBlob/CheckBlob return
//     ErrBlobNotFound instead.
func TestS3DedupeZeroSizeBlob(t *testing.T) {
	testDir := "/oci-repo-test/dedupe-zero-size"

	const repo = "dedupe-zero-size-repo"

	// ------------------------------------------------------------------ //
	// Cases 1 & 2: genuine empty blob (sha256:e3b0c44...).
	//
	// Stat always returns size 0; the digest is the hash of zero bytes.
	// Neither CheckBlob nor StatBlob should consult the cache.
	// ------------------------------------------------------------------ //
	Convey("CheckBlob and StatBlob with genuine empty blob in S3+dedupe mode", t, func() {
		emptyDigest := godigest.FromBytes(nil)

		cacheGetBlobCalled := false

		imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return mocks.FileInfoFile(0), nil
			},
		}, &mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				cacheGetBlobCalled = true

				return "", zerr.ErrCacheMiss
			},
		})

		// Case 1: CheckBlob must report the empty blob as present with size 0
		// and must NOT fall through to the cache lookup.
		ok, size, err := imgStore.CheckBlob(context.Background(), repo, emptyDigest)
		So(ok, ShouldBeTrue)
		So(size, ShouldEqual, int64(0))
		So(err, ShouldBeNil)
		So(cacheGetBlobCalled, ShouldBeFalse)

		// Case 2: StatBlob must also succeed and report size 0.
		// This exercises the "return binfo, nil" branch in originalBlobInfo.
		statOk, statSize, _, statErr := imgStore.StatBlob(repo, emptyDigest)
		So(statOk, ShouldBeTrue)
		So(statSize, ShouldEqual, int64(0))
		So(statErr, ShouldBeNil)
		So(cacheGetBlobCalled, ShouldBeFalse)
	})

	// ------------------------------------------------------------------ //
	// Case 3: S3-style deduplication placeholder.
	//
	// A non-empty digest is stored as a zero-size stub file (S3 Link writes
	// empty content).  CheckBlob must fall through to the cache, retrieve the
	// original blob path, copy it back via Link, and return the real size.
	// StatBlob must do the same via originalBlobInfo.
	// ------------------------------------------------------------------ //
	Convey("CheckBlob with S3-style deduplication placeholder in S3+dedupe mode", t, func() {
		nonEmptyContent := []byte("non-empty-blob-content")
		nonEmptyDigest := godigest.FromBytes(nonEmptyContent)
		dstRecord := testDir + "/dedupe-src/blobs/sha256/real-blob"
		realSize := int64(len(nonEmptyContent))

		imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == dstRecord {
					return mocks.FileInfoFile(realSize), nil
				}

				// Blob placeholder and repo metadata files all appear as zero-size.
				return mocks.FileInfoFile(0), nil
			},
			// S3 Link is implemented as PutContent with empty bytes.
			PutContentFn: func(ctx context.Context, path string, content []byte) error {
				return nil
			},
		}, &mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return dstRecord, nil
			},
			PutBlobFn: func(digest godigest.Digest, path string) error {
				return nil
			},
		})

		ok, size, err := imgStore.CheckBlob(context.Background(), repo, nonEmptyDigest)
		So(ok, ShouldBeTrue)
		So(size, ShouldEqual, realSize)
		So(err, ShouldBeNil)
	})

	Convey("StatBlob with S3-style deduplication placeholder in S3+dedupe mode", t, func() {
		nonEmptyContent := []byte("non-empty-blob-content")
		nonEmptyDigest := godigest.FromBytes(nonEmptyContent)
		dstRecord := testDir + "/dedupe-src/blobs/sha256/real-blob"
		realSize := int64(len(nonEmptyContent))
		entryModTime := time.Now().Add(-time.Minute)
		originalModTime := time.Now().Add(-7 * 24 * time.Hour)

		imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				if path == dstRecord {
					return &mocks.FileInfoMock{
						IsDirFn:   func() bool { return false },
						SizeFn:    func() int64 { return realSize },
						ModTimeFn: func() time.Time { return originalModTime },
					}, nil
				}

				return &mocks.FileInfoMock{
					IsDirFn:   func() bool { return false },
					SizeFn:    func() int64 { return 0 },
					ModTimeFn: func() time.Time { return entryModTime },
				}, nil
			},
		}, &mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return dstRecord, nil
			},
		})

		// StatBlob exercises the deduped-placeholder branch in originalBlobInfo.
		statOk, statSize, statMod, statErr := imgStore.StatBlob(repo, nonEmptyDigest)
		So(statOk, ShouldBeTrue)
		So(statSize, ShouldEqual, realSize)
		So(statErr, ShouldBeNil)
		So(statMod.Equal(originalModTime), ShouldBeTrue)

		// StatBlobEntry keeps the placeholder's own age for GC delay checks.
		entryOk, entrySize, entryMod, entryErr := imgStore.StatBlobEntry(repo, nonEmptyDigest)
		So(entryOk, ShouldBeTrue)
		So(entrySize, ShouldEqual, 0)
		So(entryErr, ShouldBeNil)
		So(entryMod.Equal(entryModTime), ShouldBeTrue)
	})

	// ------------------------------------------------------------------ //
	// Case 5: cache "origin" is itself a zero-size stub. Serving that as
	// HTTP 200 would return a body that does not match the digest. Both
	// StatBlob/GetBlob and CheckBlob must fail closed with ErrBlobNotFound
	// (errors.Is; may also carry ErrStorageMissing), whether or not the store's
	// dedupe flag is enabled.
	// ------------------------------------------------------------------ //
	for _, dedupe := range []bool{true, false} {
		Convey(fmt.Sprintf("StatBlob/GetBlob reject empty cache origin (dedupe=%t)", dedupe), t, func() {
			nonEmptyContent := []byte("non-empty-blob-content")
			nonEmptyDigest := godigest.FromBytes(nonEmptyContent)
			emptyOrigin := testDir + "/dedupe-src/blobs/sha256/empty-origin"

			imgStore := createMockStorageWithMockCacheDedupe(testDir, dedupe, &mocks.StorageDriverMock{
				StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
					return mocks.FileInfoFile(0), nil
				},
			}, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					return emptyOrigin, nil
				},
			})

			statOk, _, _, statErr := imgStore.StatBlob(repo, nonEmptyDigest)
			So(statOk, ShouldBeFalse)
			So(errors.Is(statErr, zerr.ErrBlobNotFound), ShouldBeTrue)

			_, _, getErr := imgStore.GetBlob(repo, nonEmptyDigest, "application/octet-stream")
			So(errors.Is(getErr, zerr.ErrBlobNotFound), ShouldBeTrue)
		})

		Convey(fmt.Sprintf("CheckBlob rejects empty cache origin (dedupe=%t)", dedupe), t, func() {
			nonEmptyContent := []byte("non-empty-blob-content")
			nonEmptyDigest := godigest.FromBytes(nonEmptyContent)
			emptyOrigin := testDir + "/dedupe-src/blobs/sha256/empty-origin"

			imgStore := createMockStorageWithMockCacheDedupe(testDir, dedupe, &mocks.StorageDriverMock{
				StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
					return mocks.FileInfoFile(0), nil
				},
				PutContentFn: func(ctx context.Context, path string, content []byte) error {
					return nil
				},
			}, &mocks.CacheMock{
				GetBlobFn: func(digest godigest.Digest) (string, error) {
					return emptyOrigin, nil
				},
				PutBlobFn: func(digest godigest.Digest, path string) error {
					return nil
				},
			})

			ok, size, err := imgStore.CheckBlob(context.Background(), repo, nonEmptyDigest)
			So(ok, ShouldBeFalse)
			So(size, ShouldEqual, int64(-1))
			So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		})
	}
}

func TestInjectDedupe(t *testing.T) {
	tdir := t.TempDir()

	uuid, err := guuid.NewV4()
	if err != nil {
		panic(err)
	}

	testDir := path.Join("/oci-repo-test", uuid.String())

	Convey("Inject errors in DedupeBlob function", t, func() {
		// Missing origin Stat drives the cache-heal path; Transient would fail closed.
		imgStore := createMockStorage(testDir, tdir, true, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return &mocks.FileInfoMock{}, driver.PathNotFoundError{Path: path}
			},
		})
		err := imgStore.DedupeBlob("blob", godigest.FromString("digest"), "", "newblob")
		So(err, ShouldBeNil)

		injected := inject.InjectFailure(0)
		err = imgStore.DedupeBlob("blob", godigest.FromString("digest"), "", "newblob")

		if injected {
			So(err, ShouldNotBeNil)
		} else {
			So(err, ShouldBeNil)
		}

		// A missing global blobstore origin keeps its record and is rebuilt, so the record is
		// dropped (injection point 1, after the lookup) only for a repo copy origin: seed a fresh
		// cache with one.
		digest := godigest.FromString("digest")
		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     t.TempDir(),
			Name:        "cache",
			UseRelPaths: false,
		}, log.NewTestLogger())
		So(cacheDriver.PutBlob(digest, path.Join(testDir, "repo", "blobs",
			digest.Algorithm().String(), digest.Encoded())), ShouldBeNil)

		imgStore = createMockStorageWithMockCacheDedupe(testDir, true, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, path string) (driver.FileInfo, error) {
				return &mocks.FileInfoMock{}, driver.PathNotFoundError{Path: path}
			},
		}, cacheDriver)

		injected = inject.InjectFailure(1)
		err = imgStore.DedupeBlob("blob", digest, "", "newblob")

		if injected {
			So(err, ShouldNotBeNil)
		} else {
			So(err, ShouldBeNil)
		}
	})
}

// Deleting a blob the dedupe cache cannot account for must be
// deferred until the startup dedupe walk completes.
func TestDeleteBlobDeferredDuringDedupeRebuild(t *testing.T) {
	testDir := "/oci-repo-test/dedupe-rebuild-delete"
	repoName := "repo"

	content := []byte("content-bearing-blob")
	contentDigest := godigest.FromBytes(content)
	contentBlobPath := path.Join(testDir, repoName, "blobs",
		contentDigest.Algorithm().String(), contentDigest.Encoded())
	repoDirPath := path.Join(testDir, repoName)
	indexPath := path.Join(testDir, repoName, ispec.ImageIndexFile)

	newStoppedScheduler := func() *scheduler.Scheduler {
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		taskScheduler := scheduler.NewScheduler(config.New(), metrics, log)
		taskScheduler.RateLimit = 50 * time.Millisecond

		return taskScheduler
	}

	Convey("content blob with no cache record: delete deferred, then allowed after rebuild", t, func() {
		var deletedContentBlob atomic.Bool

		imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, statPath string) (driver.FileInfo, error) {
				if statPath == contentBlobPath {
					return mocks.FileInfoFile(int64(len(content))), nil
				}

				if statPath == repoDirPath {
					return &mocks.FileInfoMock{IsDirFn: func() bool { return true }}, nil
				}

				return nil, driver.PathNotFoundError{Path: statPath}
			},
			GetContentFn: func(ctx context.Context, readPath string) ([]byte, error) {
				if readPath == indexPath {
					return emptyIndexContent(), nil
				}

				return nil, driver.PathNotFoundError{Path: readPath}
			},
			DeleteFn: func(ctx context.Context, deletePath string) error {
				if deletePath == contentBlobPath {
					deletedContentBlob.Store(true)
				}

				return nil
			},
		}, &mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return "", zerr.ErrCacheMiss
			},
			HasBlobFn: func(digest godigest.Digest, blob string) bool {
				return false
			},
		})

		// walk submitted but not yet run: delete deferred, content preserved
		taskScheduler := newStoppedScheduler()
		imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

		err := imgStore.DeleteBlob(repoName, contentDigest)
		So(err, ShouldNotBeNil)
		So(errors.Is(err, zerr.ErrDedupeRebuildInProgress), ShouldBeTrue)
		So(deletedContentBlob.Load(), ShouldBeFalse)

		// empty storage: the walk completes immediately once the scheduler runs
		taskScheduler.RunScheduler()
		defer taskScheduler.Shutdown()

		for range 100 {
			err = imgStore.DeleteBlob(repoName, contentDigest)
			if err == nil {
				break
			}

			So(errors.Is(err, zerr.ErrDedupeRebuildInProgress), ShouldBeTrue)
			time.Sleep(100 * time.Millisecond)
		}

		So(err, ShouldBeNil)
		So(deletedContentBlob.Load(), ShouldBeTrue)
	})

	Convey("zero-size placeholder can still be deleted while the rebuild is running", t, func() {
		var deletedPlaceholder atomic.Bool

		imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, statPath string) (driver.FileInfo, error) {
				if statPath == contentBlobPath {
					return mocks.FileInfoFile(0), nil
				}

				if statPath == repoDirPath {
					return &mocks.FileInfoMock{IsDirFn: func() bool { return true }}, nil
				}

				return nil, driver.PathNotFoundError{Path: statPath}
			},
			GetContentFn: func(ctx context.Context, readPath string) ([]byte, error) {
				if readPath == indexPath {
					return emptyIndexContent(), nil
				}

				return nil, driver.PathNotFoundError{Path: readPath}
			},
			DeleteFn: func(ctx context.Context, deletePath string) error {
				if deletePath == contentBlobPath {
					deletedPlaceholder.Store(true)
				}

				return nil
			},
		}, &mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return "", zerr.ErrCacheMiss
			},
			HasBlobFn: func(digest godigest.Digest, blob string) bool {
				return false
			},
		})

		// zero-size placeholders are deletable while the walk is pending
		imgStore.RunDedupeBlobs(time.Duration(0), newStoppedScheduler())

		err := imgStore.DeleteBlob(repoName, contentDigest)
		So(err, ShouldBeNil)
		So(deletedPlaceholder.Load(), ShouldBeTrue)
	})

	Convey("content blob known to the cache is deleted normally during the rebuild", t, func() {
		var deletedContentBlob atomic.Bool

		removedFromCache := false

		imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, statPath string) (driver.FileInfo, error) {
				if statPath == contentBlobPath {
					return mocks.FileInfoFile(int64(len(content))), nil
				}

				if statPath == repoDirPath {
					return &mocks.FileInfoMock{IsDirFn: func() bool { return true }}, nil
				}

				return nil, driver.PathNotFoundError{Path: statPath}
			},
			GetContentFn: func(ctx context.Context, readPath string) ([]byte, error) {
				if readPath == indexPath {
					return emptyIndexContent(), nil
				}

				return nil, driver.PathNotFoundError{Path: readPath}
			},
			DeleteFn: func(ctx context.Context, deletePath string) error {
				if deletePath == contentBlobPath {
					deletedContentBlob.Store(true)
				}

				return nil
			},
		}, &mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				if removedFromCache {
					return "", zerr.ErrCacheMiss
				}

				return contentBlobPath, nil
			},
			HasBlobFn: func(digest godigest.Digest, blob string) bool {
				return !removedFromCache
			},
			DeleteBlobFn: func(digest godigest.Digest, blob string) error {
				removedFromCache = true

				return nil
			},
		})

		// cache-known blob: delete proceeds while the walk is pending
		imgStore.RunDedupeBlobs(time.Duration(0), newStoppedScheduler())

		err := imgStore.DeleteBlob(repoName, contentDigest)
		So(err, ShouldBeNil)
		So(deletedContentBlob.Load(), ShouldBeTrue)
	})
}

// Restore-direction gating (dedupe=false, no cache): leftover zero-size
// duplicates are refilled by the restore walk, so content deletes are deferred
// until it completes; the restore-complete marker skips both the walk and the
// deferral on later startups.
func TestDeleteBlobDeferredDuringRestoreWalk(t *testing.T) {
	testDir := "/oci-repo-test/restore-walk-delete"
	repoName := "repo"

	content := []byte("restore-content-blob")
	contentDigest := godigest.FromBytes(content)
	contentBlobPath := path.Join(testDir, repoName, "blobs",
		contentDigest.Algorithm().String(), contentDigest.Encoded())
	repoDirPath := path.Join(testDir, repoName)
	indexPath := path.Join(testDir, repoName, ispec.ImageIndexFile)

	newStoppedScheduler := func() *scheduler.Scheduler {
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		taskScheduler := scheduler.NewScheduler(config.New(), metrics, log)
		taskScheduler.RateLimit = 50 * time.Millisecond

		return taskScheduler
	}

	newMockDriver := func(markerContent string, deleted *atomic.Bool, markerWritten *atomic.Bool, writeErr error,
	) *mocks.StorageDriverMock {
		return &mocks.StorageDriverMock{
			StatFn: func(ctx context.Context, statPath string) (driver.FileInfo, error) {
				if statPath == contentBlobPath {
					return mocks.FileInfoFile(int64(len(content))), nil
				}

				if statPath == repoDirPath {
					return &mocks.FileInfoMock{IsDirFn: func() bool { return true }}, nil
				}

				return nil, driver.PathNotFoundError{Path: statPath}
			},
			GetContentFn: func(ctx context.Context, readPath string) ([]byte, error) {
				if markerContent != "" && strings.HasSuffix(readPath, storageConstants.DedupeRestoreCompleteMarker) {
					return []byte(markerContent), nil
				}

				if readPath == indexPath {
					return emptyIndexContent(), nil
				}

				return nil, driver.PathNotFoundError{Path: readPath}
			},
			PutContentFn: func(ctx context.Context, writePath string, content []byte) error {
				if strings.HasSuffix(writePath, storageConstants.DedupeRestoreCompleteMarker) {
					if writeErr != nil {
						return writeErr
					}

					markerWritten.Store(true)
				}

				return nil
			},
			DeleteFn: func(ctx context.Context, deletePath string) error {
				if deletePath == contentBlobPath {
					deleted.Store(true)
				}

				return nil
			},
		}
	}

	Convey("no marker: content delete deferred until the restore walk completes, then marker written", t, func() {
		var deleted, markerWritten atomic.Bool

		imgStore := createMockStorage(testDir, t.TempDir(), false,
			newMockDriver("", &deleted, &markerWritten, nil))

		taskScheduler := newStoppedScheduler()
		imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

		err := imgStore.DeleteBlob(repoName, contentDigest)
		So(err, ShouldNotBeNil)
		So(errors.Is(err, zerr.ErrDedupeRebuildInProgress), ShouldBeTrue)
		So(deleted.Load(), ShouldBeFalse)

		taskScheduler.RunScheduler()
		defer taskScheduler.Shutdown()

		for range 100 {
			err = imgStore.DeleteBlob(repoName, contentDigest)
			if err == nil {
				break
			}

			time.Sleep(100 * time.Millisecond)
		}

		So(err, ShouldBeNil)
		So(deleted.Load(), ShouldBeTrue)
		So(markerWritten.Load(), ShouldBeTrue)
	})

	Convey("restore-complete marker present: walk skipped, deletes proceed immediately", t, func() {
		var deleted, markerWritten atomic.Bool

		imgStore := createMockStorage(testDir, t.TempDir(), false,
			newMockDriver(storageConstants.DedupeRestoreMarkerComplete, &deleted, &markerWritten, nil))

		imgStore.RunDedupeBlobs(time.Duration(0), newStoppedScheduler())

		err := imgStore.DeleteBlob(repoName, contentDigest)
		So(err, ShouldBeNil)
		So(deleted.Load(), ShouldBeTrue)
	})

	Convey("marker write failure: deletes still proceed once the walk completed", t, func() {
		var deleted, markerWritten atomic.Bool

		imgStore := createMockStorage(testDir, t.TempDir(), false,
			newMockDriver("", &deleted, &markerWritten, errS3))

		taskScheduler := newStoppedScheduler()
		imgStore.RunDedupeBlobs(time.Duration(0), taskScheduler)

		taskScheduler.RunScheduler()
		defer taskScheduler.Shutdown()

		var err error
		for range 100 {
			err = imgStore.DeleteBlob(repoName, contentDigest)
			if err == nil {
				break
			}

			time.Sleep(100 * time.Millisecond)
		}

		So(err, ShouldBeNil)
		So(deleted.Load(), ShouldBeTrue)
		So(markerWritten.Load(), ShouldBeFalse)
	})
}

// One repo holds the only content-bearing copy, another holds a
// zero-size deduped placeholder. With an empty cache and the rebuild gate armed,
// GC must not delete the original or every duplicate becomes permanently unreadable.
func TestDeleteBlobDeferredIssue2625CrossRepoOriginal(t *testing.T) {
	testDir := "/oci-repo-test/dedupe-2625-cross-repo"
	repoA := "repo-a"
	repoB := "repo-b"

	content := []byte("shared-layer-content")
	digest := godigest.FromBytes(content)

	originalPath := path.Join(testDir, repoA, ispec.ImageBlobsDir,
		digest.Algorithm().String(), digest.Encoded())
	placeholderPath := path.Join(testDir, repoB, ispec.ImageBlobsDir,
		digest.Algorithm().String(), digest.Encoded())
	repoADirPath := path.Join(testDir, repoA)
	repoBDirPath := path.Join(testDir, repoB)
	indexPathA := path.Join(testDir, repoA, ispec.ImageIndexFile)
	indexPathB := path.Join(testDir, repoB, ispec.ImageIndexFile)

	newStoppedScheduler := func() *scheduler.Scheduler {
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		taskScheduler := scheduler.NewScheduler(config.New(), metrics, log)
		taskScheduler.RateLimit = 50 * time.Millisecond

		return taskScheduler
	}

	statFn := func(_ context.Context, statPath string) (driver.FileInfo, error) {
		switch statPath {
		case originalPath:
			return mocks.FileInfoFile(int64(len(content))), nil
		case placeholderPath:
			return mocks.FileInfoFile(0), nil
		case repoADirPath, repoBDirPath:
			return &mocks.FileInfoMock{IsDirFn: func() bool { return true }}, nil
		default:
			return nil, driver.PathNotFoundError{Path: statPath}
		}
	}

	getContentFn := func(_ context.Context, readPath string) ([]byte, error) {
		switch readPath {
		case indexPathA, indexPathB:
			return emptyIndexContent(), nil
		default:
			return nil, driver.PathNotFoundError{Path: readPath}
		}
	}

	Convey("content original is preserved while rebuild is armed; placeholder still deletable", t, func() {
		var deletedOriginal, deletedPlaceholder atomic.Bool

		imgStore := createMockStorageWithMockCache(testDir, &mocks.StorageDriverMock{
			StatFn:       statFn,
			GetContentFn: getContentFn,
			DeleteFn: func(ctx context.Context, deletePath string) error {
				switch deletePath {
				case originalPath:
					deletedOriginal.Store(true)
				case placeholderPath:
					deletedPlaceholder.Store(true)
				}

				return nil
			},
		}, &mocks.CacheMock{
			GetBlobFn: func(digest godigest.Digest) (string, error) {
				return "", zerr.ErrCacheMiss
			},
			HasBlobFn: func(digest godigest.Digest, blob string) bool {
				return false
			},
		})

		imgStore.RunDedupeBlobs(time.Duration(0), newStoppedScheduler())

		err := imgStore.DeleteBlob(repoA, digest)
		So(err, ShouldNotBeNil)
		So(errors.Is(err, zerr.ErrDedupeRebuildInProgress), ShouldBeTrue)
		So(deletedOriginal.Load(), ShouldBeFalse)

		err = imgStore.DeleteBlob(repoB, digest)
		So(err, ShouldBeNil)
		So(deletedPlaceholder.Load(), ShouldBeTrue)
		So(deletedOriginal.Load(), ShouldBeFalse)
	})
}
