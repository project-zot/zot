package storage_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/distribution/distribution/v3/manifest/manifestlist"
	docker "github.com/distribution/distribution/v3/manifest/schema2"
	driver "github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/compat"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	common "zotregistry.dev/zot/v2/pkg/storage/common"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	tcommon "zotregistry.dev/zot/v2/pkg/test/common"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

var ErrTestError = errors.New("TestError")

func TestValidateManifest(t *testing.T) {
	Convey("Make manifest", t, func(c C) {
		dir := t.TempDir()

		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)
		imgStore := local.NewImageStore(dir, true, true, log, metrics, nil, cacheDriver, nil, nil)

		content := []byte("this is a blob")
		digest := godigest.FromBytes(content)
		So(digest, ShouldNotBeNil)

		_, blen, err := imgStore.FullBlobUpload(context.Background(), "test", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)
		So(blen, ShouldEqual, len(content))

		cblob, cdigest := GetRandomImageConfig()
		_, clen, err := imgStore.FullBlobUpload(context.Background(), "test", bytes.NewReader(cblob), cdigest)
		So(err, ShouldBeNil)
		So(clen, ShouldEqual, len(cblob))

		Convey("bad manifest mediatype", func() {
			manifest := ispec.Manifest{}

			body, err := json.Marshal(manifest)
			So(err, ShouldBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0", ispec.MediaTypeImageConfig, body, nil)
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)

			var internalErr *zerr.Error

			So(errors.As(err, &internalErr), ShouldBeTrue)
			So(internalErr.GetDetails()["mediaType"], ShouldEqual, ispec.MediaTypeImageConfig)
		})

		Convey("empty manifest with bad media type", func() {
			_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0",
				ispec.MediaTypeImageConfig, []byte(""), nil)
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
		})

		Convey("empty manifest with correct media type", func() {
			_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0",
				ispec.MediaTypeImageManifest, []byte(""), nil)
			So(err, ShouldNotBeNil)
			So(err, ShouldEqual, zerr.ErrBadManifest)
		})

		Convey("bad manifest schema version", func() {
			manifest := ispec.Manifest{
				SchemaVersion: 999,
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
			}

			body, err := json.Marshal(manifest)
			So(err, ShouldBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0", ispec.MediaTypeImageManifest, body, nil)
			So(err, ShouldNotBeNil)

			var internalErr *zerr.Error

			So(errors.As(err, &internalErr), ShouldBeTrue)
			So(internalErr.GetDetails(), ShouldContainKey, "jsonSchemaValidation")
			So(internalErr.GetDetails()["jsonSchemaValidation"], ShouldContainSubstring, "must be <= 2 but found 999")
		})

		Convey("bad config blob", func() {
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
						Digest:    digest,
						Size:      int64(len(content)),
					},
				},
			}

			configBlobPath := imgStore.BlobPath("test", cdigest)

			err := os.WriteFile(configBlobPath, []byte("bad config blob"), 0o000)
			So(err, ShouldBeNil)

			body, err := json.Marshal(manifest)
			So(err, ShouldBeNil)

			// The stored config no longer has the size the descriptor declares.
			_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0", ispec.MediaTypeImageManifest, body, nil)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
		})

		// A descriptor understating a stored blob's size kept the blob referenced
		// while maxRepoBytes charged only the declared size.
		Convey("descriptor size must match the stored blob", func() {
			pushWithLayer := func(configMediaType string, layer ispec.Descriptor) error {
				manifest := ispec.Manifest{
					SchemaVersion: 2,
					Config: ispec.Descriptor{
						MediaType: configMediaType,
						Digest:    cdigest,
						Size:      int64(len(cblob)),
					},
					Layers: []ispec.Descriptor{layer},
				}

				body, err := json.Marshal(manifest)
				So(err, ShouldBeNil)

				_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0",
					ispec.MediaTypeImageManifest, body, nil)

				return err
			}

			for _, testCase := range []struct {
				name            string
				configMediaType string
				layerMediaType  string
			}{
				{"image layer", ispec.MediaTypeImageConfig, ispec.MediaTypeImageLayer},
				{
					"stored non-distributable layer", ispec.MediaTypeImageConfig,
					ispec.MediaTypeImageLayerNonDistributable,
				}, //nolint:staticcheck
				{"artifact layer", "application/vnd.example.config", "application/vnd.example.data"},
			} {
				Convey(testCase.name, func() {
					understated := ispec.Descriptor{MediaType: testCase.layerMediaType, Digest: digest, Size: 1}

					err := pushWithLayer(testCase.configMediaType, understated)
					So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)

					var internalErr *zerr.Error

					So(errors.As(err, &internalErr), ShouldBeTrue)
					So(internalErr.GetDetails()["digest"], ShouldEqual, digest.String())
					So(internalErr.GetDetails()["reason"], ShouldContainSubstring, "does not match blob size")

					honest := understated
					honest.Size = int64(len(content))
					So(pushWithLayer(testCase.configMediaType, honest), ShouldBeNil)
				})
			}

			Convey("config", func() {
				manifest := ispec.Manifest{
					SchemaVersion: 2,
					Config:        ispec.Descriptor{MediaType: ispec.MediaTypeImageConfig, Digest: cdigest, Size: 1},
					Layers: []ispec.Descriptor{
						{MediaType: ispec.MediaTypeImageLayer, Digest: digest, Size: int64(len(content))},
					},
				}

				body, err := json.Marshal(manifest)
				So(err, ShouldBeNil)

				_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0",
					ispec.MediaTypeImageManifest, body, nil)
				So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
			})
		})

		Convey("manifest with non-distributable layers", func() {
			content := []byte("this blob doesn't exist")
			digest := godigest.FromBytes(content)
			So(digest, ShouldNotBeNil)

			manifest := ispec.Manifest{
				Config: ispec.Descriptor{
					MediaType: ispec.MediaTypeImageConfig,
					Digest:    cdigest,
					Size:      int64(len(cblob)),
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageLayerNonDistributable, //nolint:staticcheck
						Digest:    digest,
						Size:      int64(len(content)),
					},
				},

				SchemaVersion: 2,
			}

			body, err := json.Marshal(manifest)
			So(err, ShouldBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0", ispec.MediaTypeImageManifest, body, nil)
			So(err, ShouldBeNil)
		})

		Convey("manifest with empty layers should not error", func() {
			manifest := ispec.Manifest{
				Config: ispec.Descriptor{
					MediaType: ispec.MediaTypeImageConfig,
					Digest:    cdigest,
					Size:      int64(len(cblob)),
				},
				Layers: []ispec.Descriptor{},

				SchemaVersion: 2,
			}

			body, err := json.Marshal(manifest)
			So(err, ShouldBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(), "test", "1.0", ispec.MediaTypeImageManifest, body, nil)
			So(err, ShouldBeNil)
		})

		Convey("sparse image index with missing child is accepted", func() {
			manifest := ispec.Manifest{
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

			body, err := json.Marshal(manifest)
			So(err, ShouldBeNil)

			manDigest, _, err := imgStore.PutImageManifest(context.Background(), "test", "child",
				ispec.MediaTypeImageManifest, body, nil)
			So(err, ShouldBeNil)

			index := ispec.Index{
				MediaType: ispec.MediaTypeImageIndex,
				Manifests: []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    manDigest,
						Size:      int64(len(body)),
					},
					{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    godigest.FromString("missing-arch-child"),
						Size:      10,
					},
				},

				SchemaVersion: 2,
			}

			indexBody, err := json.Marshal(index)
			So(err, ShouldBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(), "test", "sparse",
				ispec.MediaTypeImageIndex, indexBody, nil)
			So(err, ShouldBeNil)
		})

		Convey("sparse docker manifest list with missing child is accepted", func() {
			compats := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}

			list := manifestlist.ManifestList{
				Manifests: []manifestlist.ManifestDescriptor{
					{
						MediaType: docker.MediaTypeManifest,
						Digest:    godigest.FromString("missing-docker-child"),
						Size:      10,
						Platform:  manifestlist.PlatformSpec{Architecture: "amd64", OS: "linux"},
					},
				},

				SchemaVersion: 2,
				MediaType:     manifestlist.MediaTypeManifestList,
			}

			listBody, err := json.Marshal(list)
			So(err, ShouldBeNil)

			err = common.ValidateManifest(imgStore, "test", "docker-sparse",
				manifestlist.MediaTypeManifestList, listBody, compats, log)
			So(err, ShouldBeNil)
		})

		Convey("docker image manifest with missing layer is rejected", func() {
			compats := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}

			man := docker.Manifest{
				Config: ispec.Descriptor{
					MediaType: docker.MediaTypeImageConfig,
					Digest:    cdigest,
					Size:      int64(len(cblob)),
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: docker.MediaTypeLayer,
						Digest:    godigest.FromString("missing-docker-layer"),
						Size:      10,
					},
				},

				SchemaVersion: 2,
				MediaType:     docker.MediaTypeManifest,
			}

			manBody, err := json.Marshal(man)
			So(err, ShouldBeNil)

			err = common.ValidateManifest(imgStore, "test", "docker-img",
				docker.MediaTypeManifest, manBody, compats, log)
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
		})

		Convey("docker image manifest skips non-distributable layer blob checks", func() {
			compats := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}

			man := docker.Manifest{
				Config: ispec.Descriptor{
					MediaType: docker.MediaTypeImageConfig,
					Digest:    cdigest,
					Size:      int64(len(cblob)),
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: docker.MediaTypeForeignLayer,
						Digest:    godigest.FromString("foreign-layer-absent"),
						Size:      10,
					},
				},

				SchemaVersion: 2,
				MediaType:     docker.MediaTypeManifest,
			}

			manBody, err := json.Marshal(man)
			So(err, ShouldBeNil)

			err = common.ValidateManifest(imgStore, "test", "docker-foreign",
				docker.MediaTypeManifest, manBody, compats, log)
			So(err, ShouldBeNil)
		})

		Convey("invalid docker manifest list body is rejected", func() {
			compats := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}

			err = common.ValidateManifest(imgStore, "test", "docker-list-bad",
				manifestlist.MediaTypeManifestList, []byte("{"), compats, log)
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
		})

		Convey("invalid OCI image index JSON is rejected", func() {
			err = common.ValidateManifest(imgStore, "test", "index-bad",
				ispec.MediaTypeImageIndex, []byte(`{"schemaVersion":2,"manifests":123}`), nil, log)
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
		})

		Convey("sparse OCI index with missing child is accepted", func() {
			index := ispec.Index{
				Manifests: []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    godigest.FromString("missing-child"),
						Size:      1,
					},
				},

				SchemaVersion: 2,
			}
			body, err := json.Marshal(index)
			So(err, ShouldBeNil)

			err = common.ValidateManifest(imgStore, "test", "sparse-oci",
				ispec.MediaTypeImageIndex, body, nil, log)
			So(err, ShouldBeNil)
		})
	})
}

func TestValidateManifestStorageErrorClasses(t *testing.T) {
	Convey("ValidateManifest distinguishes Missing from Transient/Permanent on StatBlob", t, func() {
		log := log.NewTestLogger()

		configDigest := godigest.FromString("config-blob")
		layerDigest := godigest.FromString("layer-blob")

		manifest := ispec.Manifest{
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    configDigest,
				Size:      1,
			},
			Layers: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageLayer,
					Digest:    layerDigest,
					Size:      1,
				},
			},
			SchemaVersion: 2,
			MediaType:     ispec.MediaTypeImageManifest,
		}
		body, err := json.Marshal(manifest)
		So(err, ShouldBeNil)

		Convey("ErrStorageMissing on config → ErrBadManifest", func() {
			imgStore := &mocks.MockedImageStore{
				StatBlobFn: func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
					return false, -1, time.Time{}, errclass.MarkMissing(errors.New("gone")) //nolint:err113 // test
				},
			}

			err := common.ValidateManifest(imgStore, "test", "1.0", ispec.MediaTypeImageManifest, body, nil, log)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		})

		Convey("ErrStorageTransient on config propagates unchanged", func() {
			transient := errclass.MarkTransient(errors.New("blip")) //nolint:err113 // test
			imgStore := &mocks.MockedImageStore{
				StatBlobFn: func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
					return false, -1, time.Time{}, transient
				},
			}

			err := common.ValidateManifest(imgStore, "test", "1.0", ispec.MediaTypeImageManifest, body, nil, log)
			So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeFalse)
		})

		Convey("ErrStoragePermanent on layer propagates unchanged", func() {
			permanent := errclass.MarkPermanent(errors.New("denied")) //nolint:err113 // test
			imgStore := &mocks.MockedImageStore{
				StatBlobFn: func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
					if digest == configDigest {
						return true, 1, time.Time{}, nil
					}

					return false, -1, time.Time{}, permanent
				},
			}

			err := common.ValidateManifest(imgStore, "test", "1.0", ispec.MediaTypeImageManifest, body, nil, log)
			So(errors.Is(err, zerr.ErrStoragePermanent), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeFalse)
		})

		Convey("StatBlob ok=false with nil err on config → ErrBadManifest", func() {
			imgStore := &mocks.MockedImageStore{
				StatBlobFn: func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
					return false, -1, time.Time{}, nil
				},
			}

			err := common.ValidateManifest(imgStore, "test", "1.0", ispec.MediaTypeImageManifest, body, nil, log)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		})

		Convey("StatBlob ok=false with nil err on layer → ErrBadManifest", func() {
			imgStore := &mocks.MockedImageStore{
				StatBlobFn: func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
					if digest == configDigest {
						return true, 1, time.Time{}, nil
					}

					return false, -1, time.Time{}, nil
				},
			}

			err := common.ValidateManifest(imgStore, "test", "1.0", ispec.MediaTypeImageManifest, body, nil, log)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		})

		Convey("ErrStorageMissing on docker descriptor → ErrBadManifest", func() {
			compats := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}
			man := docker.Manifest{
				Config: ispec.Descriptor{
					MediaType: docker.MediaTypeImageConfig,
					Digest:    configDigest,
					Size:      1,
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: docker.MediaTypeLayer,
						Digest:    layerDigest,
						Size:      1,
					},
				},
				SchemaVersion: 2,
				MediaType:     docker.MediaTypeManifest,
			}
			manBody, err := json.Marshal(man)
			So(err, ShouldBeNil)

			imgStore := &mocks.MockedImageStore{
				StatBlobFn: func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
					return false, -1, time.Time{}, errclass.MarkMissing(errors.New("gone")) //nolint:err113 // test
				},
			}

			err = common.ValidateManifest(imgStore, "test", "docker", docker.MediaTypeManifest, manBody, compats, log)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		})

		Convey("ErrStorageTransient on docker descriptor propagates unchanged", func() {
			compats := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}
			man := docker.Manifest{
				Config: ispec.Descriptor{
					MediaType: docker.MediaTypeImageConfig,
					Digest:    configDigest,
					Size:      1,
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: docker.MediaTypeLayer,
						Digest:    layerDigest,
						Size:      1,
					},
				},
				SchemaVersion: 2,
				MediaType:     docker.MediaTypeManifest,
			}
			manBody, err := json.Marshal(man)
			So(err, ShouldBeNil)

			transient := errclass.MarkTransient(errors.New("blip")) //nolint:err113 // test
			imgStore := &mocks.MockedImageStore{
				StatBlobFn: func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
					return false, -1, time.Time{}, transient
				},
			}

			err = common.ValidateManifest(imgStore, "test", "docker", docker.MediaTypeManifest, manBody, compats, log)
			So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeFalse)
		})

		Convey("StatBlob ok=false with nil err on docker descriptor → ErrBadManifest", func() {
			compats := []compat.MediaCompatibility{compat.DockerManifestV2SchemaV2}
			man := docker.Manifest{
				Config: ispec.Descriptor{
					MediaType: docker.MediaTypeImageConfig,
					Digest:    configDigest,
					Size:      1,
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: docker.MediaTypeLayer,
						Digest:    layerDigest,
						Size:      1,
					},
				},
				SchemaVersion: 2,
				MediaType:     docker.MediaTypeManifest,
			}
			manBody, err := json.Marshal(man)
			So(err, ShouldBeNil)

			imgStore := &mocks.MockedImageStore{
				StatBlobFn: func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
					return false, -1, time.Time{}, nil
				},
			}

			err = common.ValidateManifest(imgStore, "test", "docker", docker.MediaTypeManifest, manBody, compats, log)
			So(errors.Is(err, zerr.ErrBadManifest), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		})
	})
}

func TestGetReferrersErrors(t *testing.T) {
	Convey("make storage", t, func(c C) {
		dir := t.TempDir()

		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)

		imgStore := local.NewImageStore(dir, false, true, log, metrics, nil, cacheDriver, nil, nil)

		artifactType := "application/vnd.example.icecream.v1"
		validDigest := godigest.FromBytes([]byte("blob"))

		Convey("Trigger invalid digest error", func(c C) {
			_, err := common.GetReferrers(imgStore, "zot-test", "invalidDigest",
				[]string{artifactType}, log)
			So(err, ShouldNotBeNil)
		})

		Convey("repo not found returns empty index", func(c C) {
			idx, err := common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{artifactType}, log)
			So(err, ShouldBeNil)
			So(idx.Manifests, ShouldBeEmpty)
			So(idx.MediaType, ShouldEqual, ispec.MediaTypeImageIndex)
		})

		Convey("GetIndex Transient propagates (not empty 200)", func(c C) {
			transientStore := &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return nil, zerr.ErrStorageTransient
				},
			}

			idx, err := common.GetReferrers(transientStore, "zot-test", validDigest,
				[]string{artifactType}, log)
			So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrRepoNotFound), ShouldBeFalse)
			So(idx.Manifests, ShouldBeEmpty)
		})

		Convey("repo dir exists but index.json missing returns empty index", func(c C) {
			// E.g. a streaming sync still committing; this must not be an error.
			mockedStore := &mocks.MockedImageStore{
				DirExistsFn: func(d string) bool { return true },
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return nil, errclass.MarkMissing(driver.PathNotFoundError{})
				},
			}

			idx, err := common.GetReferrers(mockedStore, "zot-test", validDigest,
				[]string{artifactType}, log)
			So(err, ShouldBeNil)
			So(idx.Manifests, ShouldBeEmpty)
			So(idx.MediaType, ShouldEqual, ispec.MediaTypeImageIndex)
		})

		storageCtlr := storage.StoreController{DefaultStore: imgStore}
		err := WriteImageToFileSystem(CreateDefaultImage(), "zot-test", "0.0.1", storageCtlr)
		So(err, ShouldBeNil)

		digest := godigest.FromBytes([]byte("{}"))

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    digest,
				},
			},
		}

		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		Convey("Trigger GetBlobContent() not found", func(c C) {
			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return indexBuf, nil
				},
				GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
					return []byte{}, zerr.ErrBlobNotFound
				},
			}

			idx, err := common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{artifactType}, log)
			So(err, ShouldBeNil)
			So(idx.Manifests, ShouldBeEmpty)
		})

		Convey("GetReferrers skips missing blob and returns other referrers", func(c C) {
			missingDigest := godigest.FromString("missing-referrer")
			referrerDigest := godigest.FromBytes([]byte("referrer-manifest"))

			index = ispec.Index{
				Manifests: []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    missingDigest,
					},
					{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    referrerDigest,
					},
				},
			}

			indexBuf, err = json.Marshal(index)
			So(err, ShouldBeNil)

			referrerManifest := ispec.Manifest{
				Subject: &ispec.Descriptor{
					Digest: validDigest,
				},
			}
			referrerBuf, err := json.Marshal(referrerManifest)
			So(err, ShouldBeNil)

			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return indexBuf, nil
				},
				GetBlobContentFn: func(repo string, dig godigest.Digest) ([]byte, error) {
					if dig == missingDigest {
						return nil, zerr.ErrBlobNotFound
					}

					if dig == referrerDigest {
						return referrerBuf, nil
					}

					return nil, zerr.ErrBlobNotFound
				},
				BlobPathFn: func(repo string, digest godigest.Digest) string {
					return digest.String()
				},
			}

			idx, err := common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{}, log)
			So(err, ShouldBeNil)
			So(len(idx.Manifests), ShouldEqual, 1)
			So(idx.Manifests[0].Digest, ShouldEqual, referrerDigest)
		})

		Convey("A descriptor of another media type is not read and still claims its digest", func(c C) {
			referrerBuf, err := json.Marshal(ispec.Manifest{Subject: &ispec.Descriptor{Digest: validDigest}})
			So(err, ShouldBeNil)

			referrerDigest := godigest.FromBytes(referrerBuf)

			indexBuf, err = json.Marshal(ispec.Index{
				Manifests: []ispec.Descriptor{
					{
						MediaType: "application/vnd.example.invalid.v1",
						Digest:    referrerDigest,
					},
					{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    referrerDigest,
					},
				},
			})
			So(err, ShouldBeNil)

			reads := 0

			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return indexBuf, nil
				},
				GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
					reads++

					return referrerBuf, nil
				},
			}

			idx, err := common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{}, log)
			So(err, ShouldBeNil)
			So(idx.Manifests, ShouldBeEmpty)
			So(reads, ShouldEqual, 0)
		})

		Convey("Trigger GetBlobContent() generic error", func(c C) {
			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return indexBuf, nil
				},
				GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
					return []byte{}, zerr.ErrBadBlob
				},
			}

			_, err = common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{artifactType}, log)
			So(err, ShouldNotBeNil)
		})

		Convey("Trigger unmarshal error on manifest image mediaType", func(c C) {
			index = ispec.Index{
				Manifests: []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    digest,
					},
				},
			}

			indexBuf, err = json.Marshal(index)
			So(err, ShouldBeNil)

			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return indexBuf, nil
				},
				GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
					return []byte{}, nil
				},
			}

			_, err = common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{artifactType}, log)
			So(err, ShouldNotBeNil)
		})

		Convey("Trigger nil subject", func(c C) {
			index = ispec.Index{
				Manifests: []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageManifest,
						Digest:    digest,
					},
				},
			}

			indexBuf, err = json.Marshal(index)
			So(err, ShouldBeNil)

			ociManifest := ispec.Manifest{
				Subject: nil,
			}

			ociManifestBuf, err := json.Marshal(ociManifest)
			So(err, ShouldBeNil)

			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return indexBuf, nil
				},
				GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
					return ociManifestBuf, nil
				},
			}

			_, err = common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{artifactType}, log)
			So(err, ShouldBeNil)
		})

		Convey("Index bad blob", func() {
			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return []byte(`{
						"manifests": [{
							"digest": "` + digest.String() + `",
							"mediaType": "application/vnd.oci.image.index.v1+json"
						}]
					}`), nil
				},
				GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
					return []byte("bad blob"), nil
				},
			}

			_, err = common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{}, log)
			So(err, ShouldNotBeNil)
		})

		Convey("Index blob not found", func() {
			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return []byte(`{
						"manifests": [{
							"digest": "` + digest.String() + `",
							"mediaType": "application/vnd.oci.image.index.v1+json"
						}]
					}`), nil
				},
				GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
					return []byte{}, zerr.ErrBlobNotFound
				},
			}

			ref, err := common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{}, log)
			So(err, ShouldBeNil)
			So(len(ref.Manifests), ShouldEqual, 0)
		})

		Convey("Index bad artifac type", func() {
			imgStore = &mocks.MockedImageStore{
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return []byte(`{
						"manifests": [{
							"digest": "` + digest.String() + `",
							"mediaType": "application/vnd.oci.image.index.v1+json"
						}]
					}`), nil
				},
				GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
					return []byte(`{ 
						"subject": {"digest": "` + validDigest.String() + `"}
						}`), nil
				},
			}

			ref, err := common.GetReferrers(imgStore, "zot-test", validDigest,
				[]string{"art.type"}, log)
			So(err, ShouldBeNil)
			So(len(ref.Manifests), ShouldEqual, 0)
		})
	})
}

func TestGetReferrersDeduplication(t *testing.T) {
	Convey("Test GetReferrers deduplication", t, func(c C) {
		dir := t.TempDir()

		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)

		imgStore := local.NewImageStore(dir, false, true, log, metrics, nil, cacheDriver, nil, nil)
		storageCtlr := storage.StoreController{DefaultStore: imgStore}

		// Create subject image
		subjectImage := CreateDefaultImage()
		err := WriteImageToFileSystem(subjectImage, "test-repo", "subject-tag", storageCtlr)
		So(err, ShouldBeNil)

		subjectDigest := subjectImage.Digest()

		// Create referrer image using builder pattern
		referrerImage := CreateImageWith().
			DefaultLayers().
			DefaultConfig().
			Subject(subjectImage.DescriptorRef()).
			Annotations(map[string]string{
				"test": "referrer",
			}).
			Build()

		// Write referrer image to filesystem (this will add it to index once)
		err = WriteImageToFileSystem(referrerImage, "test-repo", referrerImage.DigestStr(), storageCtlr)
		So(err, ShouldBeNil)

		referrerDigest := referrerImage.Digest()

		// Add referrer manifest to index multiple times (simulating tagging)
		index, err := common.GetIndex(imgStore, "test-repo", log)
		So(err, ShouldBeNil)

		// Add same referrer with different tags (simulating duplicates)
		desc1 := ispec.Descriptor{
			MediaType: ispec.MediaTypeImageManifest,
			Digest:    referrerDigest,
			Size:      referrerImage.ManifestDescriptor.Size,
			Annotations: map[string]string{
				ispec.AnnotationRefName: "tag1",
			},
		}
		desc2 := ispec.Descriptor{
			MediaType: ispec.MediaTypeImageManifest,
			Digest:    referrerDigest,
			Size:      referrerImage.ManifestDescriptor.Size,
			Annotations: map[string]string{
				ispec.AnnotationRefName: "tag2",
			},
		}
		desc3 := ispec.Descriptor{
			MediaType: ispec.MediaTypeImageManifest,
			Digest:    referrerDigest,
			Size:      referrerImage.ManifestDescriptor.Size,
		}

		index.Manifests = append(index.Manifests, desc1, desc2, desc3)

		err = imgStore.PutIndexContent("test-repo", index)
		So(err, ShouldBeNil)

		// Get referrers - should return only one instance despite multiple entries
		referrers, err := common.GetReferrers(imgStore, "test-repo", subjectDigest, []string{}, log)
		So(err, ShouldBeNil)
		So(len(referrers.Manifests), ShouldEqual, 1)
		So(referrers.Manifests[0].Digest, ShouldEqual, referrerDigest)
	})
}

func TestUpdateIndexOnTagOverwriteRetainsOrphanedDigest(t *testing.T) {
	log := log.NewTestLogger()

	Convey("overwriting last tag retains untagged descriptor for previous digest", t, func() {
		oldDigest := godigest.FromBytes([]byte("old-manifest"))
		newDigest := godigest.FromBytes([]byte("new-manifest"))

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    oldDigest,
					Size:      10,
					Annotations: map[string]string{
						ispec.AnnotationRefName: "latest",
					},
				},
			},
		}

		desc := ispec.Descriptor{
			MediaType: ispec.MediaTypeImageManifest,
			Digest:    newDigest,
			Size:      11,
			Annotations: map[string]string{
				ispec.AnnotationRefName: "latest",
			},
		}

		update, oldDgst, err := common.UpdateIndexOnTagOverwrite(&index, &desc, log)
		So(err, ShouldBeNil)
		So(update, ShouldBeTrue)
		So(oldDgst, ShouldEqual, oldDigest)

		So(len(index.Manifests), ShouldEqual, 1)
		So(index.Manifests[0].Digest, ShouldEqual, oldDigest)
		_, hasTag := index.Manifests[0].Annotations[ispec.AnnotationRefName]
		So(hasTag, ShouldBeFalse)
	})

	Convey("overwriting one of several tags for same digest does not add untagged row", t, func() {
		oldDigest := godigest.FromBytes([]byte("shared-manifest"))
		newDigest := godigest.FromBytes([]byte("replacement"))

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    oldDigest,
					Size:      10,
					Annotations: map[string]string{
						ispec.AnnotationRefName: "a",
					},
				},
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    oldDigest,
					Size:      10,
					Annotations: map[string]string{
						ispec.AnnotationRefName: "b",
					},
				},
			},
		}

		desc := ispec.Descriptor{
			MediaType: ispec.MediaTypeImageManifest,
			Digest:    newDigest,
			Size:      11,
			Annotations: map[string]string{
				ispec.AnnotationRefName: "a",
			},
		}

		update, oldDgst, err := common.UpdateIndexOnTagOverwrite(&index, &desc, log)
		So(err, ShouldBeNil)
		So(update, ShouldBeTrue)
		So(oldDgst, ShouldEqual, oldDigest)

		So(len(index.Manifests), ShouldEqual, 1)
		So(index.Manifests[0].Digest, ShouldEqual, oldDigest)
		So(index.Manifests[0].Annotations[ispec.AnnotationRefName], ShouldEqual, "b")
	})
}

func TestGetImageIndexErrors(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Trigger invalid digest error", t, func(c C) {
		imgStore := &mocks.MockedImageStore{}

		_, err := common.GetImageIndex(imgStore, "zot-test", "invalidDigest", log)
		So(err, ShouldNotBeNil)
	})

	Convey("Trigger GetBlobContent error", t, func(c C) {
		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return []byte{}, zerr.ErrBlobNotFound
			},
		}

		validDigest := godigest.FromBytes([]byte("blob"))

		_, err := common.GetImageIndex(imgStore, "zot-test", validDigest, log)
		So(err, ShouldNotBeNil)
	})

	Convey("Trigger unmarshal error", t, func(c C) {
		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return []byte{}, nil
			},
		}

		validDigest := godigest.FromBytes([]byte("blob"))

		_, err := common.GetImageIndex(imgStore, "zot-test", validDigest, log)
		So(err, ShouldNotBeNil)
	})
}

func TestGetBlobDescriptorFromRepo(t *testing.T) {
	log := log.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()

	tdir := t.TempDir()
	cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
		RootDir:     tdir,
		Name:        "cache",
		UseRelPaths: true,
	}, log)

	driver := local.New(true)
	imgStore := imagestore.NewImageStore(tdir, tdir, true,
		true, log, metrics, nil, driver, cacheDriver, nil, nil)

	repoName := "zot-test"

	Convey("Test error paths", t, func() {
		storeController := storage.StoreController{DefaultStore: imgStore}

		image := CreateRandomMultiarch()

		tag := "index"

		err := WriteMultiArchImageToFileSystem(image, repoName, tag, storeController)
		So(err, ShouldBeNil)

		blob := image.Images[0].Layers[0]
		blobDigest := godigest.FromBytes(blob)
		blobSize := len(blob)

		desc, err := common.GetBlobDescriptorFromIndex(imgStore, ispec.Index{Manifests: []ispec.Descriptor{
			{
				Digest:    image.Digest(),
				MediaType: ispec.MediaTypeImageIndex,
			},
		}}, repoName, blobDigest, log)
		So(err, ShouldBeNil)
		So(desc.Digest, ShouldEqual, blobDigest)
		So(desc.Size, ShouldEqual, blobSize)

		desc, err = common.GetBlobDescriptorFromRepo(imgStore, repoName, blobDigest, log)
		So(err, ShouldBeNil)
		So(desc.Digest, ShouldEqual, blobDigest)
		So(desc.Size, ShouldEqual, blobSize)

		indexBlobPath := imgStore.BlobPath(repoName, image.Digest())
		err = os.Chmod(indexBlobPath, 0o000)
		So(err, ShouldBeNil)

		defer func() {
			err = os.Chmod(indexBlobPath, 0o644)
			So(err, ShouldBeNil)
		}()

		_, err = common.GetBlobDescriptorFromIndex(imgStore, ispec.Index{Manifests: []ispec.Descriptor{
			{
				Digest:    image.Digest(),
				MediaType: ispec.MediaTypeImageIndex,
			},
		}}, repoName, blobDigest, log)
		So(err, ShouldNotBeNil)

		manifestDigest := image.Images[0].Digest()
		manifestBlobPath := imgStore.BlobPath(repoName, manifestDigest)
		err = os.Chmod(manifestBlobPath, 0o000)
		So(err, ShouldBeNil)

		defer func() {
			err = os.Chmod(manifestBlobPath, 0o644)
			So(err, ShouldBeNil)
		}()

		_, err = common.GetBlobDescriptorFromRepo(imgStore, repoName, blobDigest, log)
		So(err, ShouldNotBeNil)

		_, err = common.GetBlobDescriptorFromRepo(imgStore, repoName, manifestDigest, log)
		So(err, ShouldBeNil)
	})
}

func TestIsSignature(t *testing.T) {
	Convey("Unknown media type", t, func(c C) {
		isSingature := common.IsSignature(ispec.Descriptor{
			MediaType: "unknown media type",
		})
		So(isSingature, ShouldBeFalse)
	})

	Convey("Legacy cosign signature tags must be well formed", t, func(c C) {
		isTagSignature := func(tag string) bool {
			return common.IsSignature(ispec.Descriptor{
				MediaType:   ispec.MediaTypeImageManifest,
				Annotations: map[string]string{ispec.AnnotationRefName: tag},
			})
		}

		So(isTagSignature("sha256-"+strings.Repeat("a", 64)+".sig"), ShouldBeTrue)

		// lookalikes are ordinary images and must still be linted
		So(isTagSignature("sha256-abc.sig"), ShouldBeFalse)
		So(isTagSignature("sha256-imagesig"), ShouldBeFalse)
		So(isTagSignature("sha256-"+strings.Repeat("a", 64)+"sig"), ShouldBeFalse)
	})
}

func TestDedupeGeneratorErrors(t *testing.T) {
	log := log.NewTestLogger()

	// Ideally this would be covered by the end-to-end test,
	// but the coverage for the error is unpredictable, prone to race conditions
	Convey("Blob listing errors", t, func(c C) {
		imgStore := &mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return []string{"repo1", "repo2"}, nil
			},
			GetAllBlobsFn: func(repo string) ([]godigest.Digest, error) {
				return nil, ErrTestError
			},
		}

		generator := &common.DedupeTaskGenerator{
			ImgStore: imgStore,
			Dedupe:   true,
			Log:      log,
		}

		task, err := generator.Next()
		So(err, ShouldNotBeNil)
		So(task, ShouldBeNil)
	})
}

func TestDedupeTaskGeneratorFailedRunIsRetried(t *testing.T) {
	testLog := log.NewTestLogger()

	Convey("A run with a failed task calls OnRunFailed, and a new pass can still complete", t, func() {
		digest := godigest.FromString("blob-failing-once")

		var failing atomic.Bool

		failing.Store(true)

		imgStore := &mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return []string{"repo1"}, nil
			},
			GetAllBlobsFn: func(repo string) ([]godigest.Digest, error) {
				return []godigest.Digest{digest}, nil
			},
			BlobPathFn: func(repo string, blobDigest godigest.Digest) string {
				return fmt.Sprintf("/%s/blobs/%s/%s", repo, blobDigest.Algorithm(), blobDigest.Encoded())
			},
			RunDedupeForDigestFn: func(ctx context.Context, digest godigest.Digest, dedupe bool,
				duplicateBlobs []string,
			) error {
				if failing.Load() {
					return ErrTestError
				}

				return nil
			},
		}

		completed := make(chan struct{}, 2)
		failed := make(chan struct{}, 2)

		generator := &common.DedupeTaskGenerator{
			ImgStore:      imgStore,
			Dedupe:        true,
			Log:           testLog,
			OnRunComplete: func() { completed <- struct{}{} },
			OnRunFailed:   func() { failed <- struct{}{} },
		}

		runPass := func() {
			task, err := generator.Next()
			So(err, ShouldBeNil)
			So(task, ShouldNotBeNil)

			// the scheduler reaches the end of the pass before the task has run
			last, err := generator.Next()
			So(err, ShouldBeNil)
			So(last, ShouldBeNil)
			So(generator.IsDone(), ShouldBeTrue)
			generator.Reset()

			_ = task.DoWork(context.Background())
		}

		// the first pass fails: OnRunFailed, not OnRunComplete
		runPass()

		select {
		case <-failed:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for OnRunFailed")
		}

		So(completed, ShouldHaveLength, 0)

		// the scheduler runs the generator again (RunGeneratorNow): a new run, which completes
		failing.Store(false)
		runPass()

		select {
		case <-completed:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for OnRunComplete after the retry")
		}

		So(failed, ShouldHaveLength, 0)
	})
}

func TestDedupeTaskGeneratorRestoreComplete(t *testing.T) {
	testLog := log.NewTestLogger()

	Convey("OnRunComplete fires once after all restore tasks finish successfully", t, func(c C) {
		digest := godigest.FromString("blob1")
		// two repositories hold the digest, so it has two paths to act on
		repos := []string{"repo1", "repo2"}

		listCalls := 0

		imgStore := &mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return repos, nil
			},
			GetAllBlobsFn: func(repo string) ([]godigest.Digest, error) {
				listCalls++

				return []godigest.Digest{digest}, nil
			},
			BlobPathFn: func(repo string, blobDigest godigest.Digest) string {
				return fmt.Sprintf("/%s/blobs/%s/%s", repo, blobDigest.Algorithm(), blobDigest.Encoded())
			},
			RunDedupeForDigestFn: func(ctx context.Context, digest godigest.Digest, dedupe bool,
				duplicateBlobs []string,
			) error {
				return nil
			},
		}

		var (
			callCountMutex sync.Mutex
			callCount      int
		)

		done := make(chan struct{})

		generator := &common.DedupeTaskGenerator{
			ImgStore: imgStore,
			Dedupe:   false,
			Log:      testLog,
			OnRunComplete: func() {
				callCountMutex.Lock()
				callCount++
				callCountMutex.Unlock()
				close(done)
			},
		}

		// first Next(): generates the restore task, pendingTaskCount becomes 1
		task, err := generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldNotBeNil)
		So(generator.IsDone(), ShouldBeFalse)

		// running the task triggers onDone(), bringing pendingTaskCount back to 0;
		// the run isn't marked done yet so this is a no-op for checkCompletion
		err = task.DoWork(context.Background())
		So(err, ShouldBeNil)

		// second Next(): no more digests, marks the run as done and triggers checkCompletion
		task, err = generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldBeNil)
		So(generator.IsDone(), ShouldBeTrue)

		// OnRunComplete is dispatched asynchronously
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for OnRunComplete")
		}

		callCountMutex.Lock()
		So(callCount, ShouldEqual, 1)
		callCountMutex.Unlock()

		// Reset() starts a fresh run since this one completed with no pending tasks
		generator.Reset()
		So(generator.IsDone(), ShouldBeFalse)
	})

	Convey("OnRunComplete fires once after all dedupe tasks finish successfully", t, func(c C) {
		digest := godigest.FromString("blob-dedupe")
		// two repositories hold the digest, so it has two paths to act on
		repos := []string{"repo1", "repo2"}

		listCalls := 0

		imgStore := &mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return repos, nil
			},
			GetAllBlobsFn: func(repo string) ([]godigest.Digest, error) {
				listCalls++

				return []godigest.Digest{digest}, nil
			},
			BlobPathFn: func(repo string, blobDigest godigest.Digest) string {
				return fmt.Sprintf("/%s/blobs/%s/%s", repo, blobDigest.Algorithm(), blobDigest.Encoded())
			},
			RunDedupeForDigestFn: func(ctx context.Context, digest godigest.Digest, dedupe bool,
				duplicateBlobs []string,
			) error {
				return nil
			},
		}

		var (
			callCountMutex sync.Mutex
			callCount      int
		)

		done := make(chan struct{})

		generator := &common.DedupeTaskGenerator{
			ImgStore: imgStore,
			Dedupe:   true,
			Log:      testLog,
			OnRunComplete: func() {
				callCountMutex.Lock()
				callCount++
				callCountMutex.Unlock()
				close(done)
			},
		}

		task, err := generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldNotBeNil)
		So(generator.IsDone(), ShouldBeFalse)

		err = task.DoWork(context.Background())
		So(err, ShouldBeNil)

		task, err = generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldBeNil)
		So(generator.IsDone(), ShouldBeTrue)

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for OnRunComplete")
		}

		callCountMutex.Lock()
		So(callCount, ShouldEqual, 1)
		callCountMutex.Unlock()
	})

	Convey("Reset keeps the same run while a restore task is in-flight", t, func(c C) {
		digest := godigest.FromString("blob2")
		// two repositories hold the digest, so it has two paths to act on
		repos := []string{"repo1", "repo2"}

		listCalls := 0

		imgStore := &mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return repos, nil
			},
			GetAllBlobsFn: func(repo string) ([]godigest.Digest, error) {
				listCalls++

				return []godigest.Digest{digest}, nil
			},
			BlobPathFn: func(repo string, blobDigest godigest.Digest) string {
				return fmt.Sprintf("/%s/blobs/%s/%s", repo, blobDigest.Algorithm(), blobDigest.Encoded())
			},
			RunDedupeForDigestFn: func(ctx context.Context, digest godigest.Digest, dedupe bool,
				duplicateBlobs []string,
			) error {
				return nil
			},
		}

		var (
			callCountMutex sync.Mutex
			callCount      int
		)

		done := make(chan struct{})

		generator := &common.DedupeTaskGenerator{
			ImgStore: imgStore,
			Dedupe:   false,
			Log:      testLog,
			OnRunComplete: func() {
				callCountMutex.Lock()
				callCount++
				callCountMutex.Unlock()
				close(done)
			},
		}

		// first Next(): generates the restore task, pendingTaskCount becomes 1, task not run yet
		task, err := generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldNotBeNil)

		// second Next(): no more digests, marks the run as done; checkCompletion is a no-op
		// because the task above hasn't finished yet (pendingTaskCount == 1)
		_, err = generator.Next()
		So(err, ShouldBeNil)
		So(generator.IsDone(), ShouldBeTrue)

		// Reset() must keep the same run state, since OnRunComplete hasn't fired yet
		generator.Reset()
		So(generator.IsDone(), ShouldBeTrue)

		// finishing the in-flight task now drives checkCompletion to fire OnRunComplete
		err = task.DoWork(context.Background())
		So(err, ShouldBeNil)

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for OnRunComplete")
		}

		callCountMutex.Lock()
		So(callCount, ShouldEqual, 1)
		callCountMutex.Unlock()
	})

	Convey("checkCompletion recovers if OnRunComplete panics", t, func(c C) {
		digest := godigest.FromString("blob3")
		// two repositories hold the digest, so it has two paths to act on
		repos := []string{"repo1", "repo2"}

		listCalls := 0

		imgStore := &mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return repos, nil
			},
			GetAllBlobsFn: func(repo string) ([]godigest.Digest, error) {
				listCalls++

				return []godigest.Digest{digest}, nil
			},
			BlobPathFn: func(repo string, blobDigest godigest.Digest) string {
				return fmt.Sprintf("/%s/blobs/%s/%s", repo, blobDigest.Algorithm(), blobDigest.Encoded())
			},
			RunDedupeForDigestFn: func(ctx context.Context, digest godigest.Digest, dedupe bool,
				duplicateBlobs []string,
			) error {
				return nil
			},
		}

		logBuf := tcommon.NewThreadSafeLogBuffer()

		panicLog := log.NewLoggerWithWriter("debug", logBuf)

		done := make(chan struct{})

		generator := &common.DedupeTaskGenerator{
			ImgStore: imgStore,
			Dedupe:   false,
			Log:      panicLog,
			OnRunComplete: func() {
				defer close(done)
				panic("boom")
			},
		}

		task, err := generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldNotBeNil)

		err = task.DoWork(context.Background())
		So(err, ShouldBeNil)

		_, err = generator.Next()
		So(err, ShouldBeNil)
		So(generator.IsDone(), ShouldBeTrue)

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for OnRunComplete")
		}

		for range 100 {
			if strings.Contains(logBuf.String(), "panic in OnRunComplete") {
				break
			}

			time.Sleep(10 * time.Millisecond)
		}

		So(logBuf.String(), ShouldContainSubstring, "panic in OnRunComplete")
	})

	Convey("getRun is safe when the first call races across goroutines", t, func(c C) {
		generator := &common.DedupeTaskGenerator{
			Log: log.NewTestLogger(),
		}

		const numGoroutines = 50

		var wg sync.WaitGroup

		start := make(chan struct{})

		for range numGoroutines {
			wg.Go(func() {
				<-start
				generator.IsDone()
			})
		}

		close(start)
		wg.Wait()

		So(generator.IsDone(), ShouldBeFalse)
	})
}

func TestPruneImageManifestsFromIndexMissingIndex(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Missing nested index blob is skipped gracefully", t, func(c C) {
		// Create a main index
		mainIndexDigest := godigest.FromString("main-index")
		manifest1Digest := godigest.FromString("manifest1")
		mainIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    manifest1Digest,
				},
			},
		}
		mainIndexBlob, err := json.Marshal(mainIndex)
		So(err, ShouldBeNil)

		// Create other indexes list with one missing index
		// The missing index would have referenced manifest1, but since it's missing,
		// manifest1 should still be pruned (removed) if it has no tag
		otherImgIndexes := []ispec.Descriptor{
			{
				MediaType: ispec.MediaTypeImageIndex,
				Digest:    godigest.FromString("missing-index"),
				Size:      100,
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == mainIndexDigest {
					return mainIndexBlob, nil
				}
				// Return ErrBlobNotFound for the missing nested index
				return nil, zerr.ErrBlobNotFound
			},
		}

		// PruneImageManifestsFromIndex should skip the missing nested index and continue
		// outIndex contains a manifest without a tag, so it should be pruned
		outIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    manifest1Digest,
					// No tag annotation, so it will be pruned
				},
			},
		}

		prunedManifests, err := common.PruneImageManifestsFromIndex(
			imgStore, "repo", mainIndexDigest, outIndex, otherImgIndexes, log)
		So(err, ShouldBeNil)
		// The manifest should be pruned (removed) since it has no tag and the missing index
		// couldn't be checked to see if it references this manifest
		// The important thing is that the function succeeded (didn't error) despite the missing index
		So(len(prunedManifests), ShouldEqual, 0)
	})
}

func TestIsBlobReferencedInImageManifestMissingManifest(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Missing manifest blob is treated as not referenced", t, func(c C) {
		blobDigest := godigest.FromString("blob-digest")
		missingManifestDigest := godigest.FromString("missing-manifest")

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				// Return ErrBlobNotFound for the missing manifest
				return nil, zerr.ErrBlobNotFound
			},
		}

		// Create an index with a manifest descriptor pointing to a missing manifest
		// IsBlobReferencedInImageIndex will call isBlobReferencedInImageManifest internally
		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    missingManifestDigest,
					Size:      100,
				},
			},
		}

		// isBlobReferencedInImageManifest should treat missing manifest as not referenced
		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", blobDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeFalse)
	})
}

func TestIsBlobReferencedInImageIndexNonMissingError(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Non-missing error when reading nested index returns error", t, func(c C) {
		blobDigest := godigest.FromString("blob-digest")
		nestedIndexDigest := godigest.FromString("nested-index")

		// Create an index with a nested index descriptor
		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    nestedIndexDigest,
					Size:      100,
				},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				// Return a non-missing error (not ErrBlobNotFound or PathNotFoundError)
				return nil, ErrTestError
			},
		}

		// IsBlobReferencedInImageIndex should return the error (not skip it)
		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", blobDigest, index, log)
		So(err, ShouldNotBeNil)
		So(err, ShouldEqual, ErrTestError)
		So(referenced, ShouldBeFalse)
	})
}

func TestIsBlobReferencedInImageIndexNestedRecursionError(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Non-missing error in nested recursion (:586) propagates", t, func(c C) {
		blobDigest := godigest.FromString("blob-digest")
		outerIndexDigest := godigest.FromString("outer-index")
		innerIndexDigest := godigest.FromString("inner-index")

		outerIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    innerIndexDigest,
					Size:      100,
				},
			},
		}
		outerIndexBlob, err := json.Marshal(outerIndex)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == outerIndexDigest {
					return outerIndexBlob, nil
				}
				// inner index read fails with a non-not-found error
				return nil, ErrTestError
			},
		}

		// Top-level index whose only entry is the outer nested index, which reads OK,
		// but recurses into the inner index whose read fails with a non-not-found error.
		topIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    outerIndexDigest,
					Size:      100,
				},
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", blobDigest, topIndex, log)
		So(err, ShouldNotBeNil)
		So(err, ShouldEqual, ErrTestError)
		So(referenced, ShouldBeFalse)
	})
}

func TestIsBlobReferencedInImageIndexManifestReadError(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Non-missing error reading image manifest (:588) propagates", t, func(c C) {
		blobDigest := godigest.FromString("blob-digest")
		manifestDigest := godigest.FromString("manifest-digest")

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    manifestDigest,
					Size:      100,
				},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				// manifest read fails with a non-not-found error
				return nil, ErrTestError
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", blobDigest, index, log)
		So(err, ShouldNotBeNil)
		So(err, ShouldEqual, ErrTestError)
		So(referenced, ShouldBeFalse)
	})
}

func TestGetBlobDescriptorFromIndexMissingNestedIndex(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Missing nested index blob is skipped gracefully", t, func(c C) {
		blobDigest := godigest.FromString("blob-digest")
		missingIndexDigest := godigest.FromString("missing-nested-index")

		// Create an index that contains a nested index (which will be missing)
		topLevelIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageIndex,
					Digest:    missingIndexDigest,
					Size:      100,
				},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				// Return ErrBlobNotFound for the missing nested index
				return nil, zerr.ErrBlobNotFound
			},
		}

		// GetBlobDescriptorFromIndex should skip the missing nested index and continue
		// Since the blob is not found, it should return ErrBlobNotFound
		_, err := common.GetBlobDescriptorFromIndex(imgStore, topLevelIndex, "repo", blobDigest, log)
		So(err, ShouldNotBeNil)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
	})
}

func TestGetReferencedBlobsSkipsMissing(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A missing manifest blob is skipped, healthy manifests are still collected", t, func(c C) {
		missingDigest := godigest.FromString("missing-manifest")

		healthyConfigDigest := godigest.FromString("healthy-config")
		healthyLayerDigest := godigest.FromString("healthy-layer")
		healthyManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: healthyConfigDigest},
			Layers: []ispec.Descriptor{{Digest: healthyLayerDigest}},
		}
		healthyManifestBuf, err := json.Marshal(healthyManifest)
		So(err, ShouldBeNil)
		healthyDigest := godigest.FromBytes(healthyManifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: missingDigest},
				{MediaType: ispec.MediaTypeImageManifest, Digest: healthyDigest},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == missingDigest {
					return nil, zerr.ErrBlobNotFound
				}

				return healthyManifestBuf, nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldBeNil)
		So(referenced, ShouldNotBeNil)

		_, ok := referenced[healthyConfigDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[healthyLayerDigest]
		So(ok, ShouldBeTrue)
	})
}

func TestGetReferencedBlobsPropagatesCorruptManifestError(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A corrupt manifest blob (non-not-found error) is propagated", t, func(c C) {
		corruptDigest := godigest.FromString("corrupt-manifest")

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: corruptDigest},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return []byte("not valid json"), nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldNotBeNil)
		So(referenced, ShouldBeNil)
	})
}

func TestGetReferencedBlobsPropagatesCorruptIndexError(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A corrupt nested index blob (non-not-found error) is propagated", t, func(c C) {
		indexDigest := godigest.FromString("corrupt-index")

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: manifestlist.MediaTypeManifestList, Digest: indexDigest},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return []byte("not valid json"), nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldNotBeNil)
		So(referenced, ShouldBeNil)
	})
}

func TestGetReferencedBlobsPropagatesCorruptManifestUnderNestedIndex(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A corrupt manifest under a valid nested index is propagated from recursion", t, func(c C) {
		corruptManifestDigest := godigest.FromString("corrupt-nested-manifest")

		nestedIndex := ispec.Index{
			SchemaVersion: 2,
			MediaType:     ispec.MediaTypeImageIndex,
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: corruptManifestDigest},
			},
		}
		nestedIndexBuf, err := json.Marshal(nestedIndex)
		So(err, ShouldBeNil)
		nestedIndexDigest := godigest.FromBytes(nestedIndexBuf)

		rootIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: nestedIndexDigest},
			},
		}
		rootIndexBuf, err := json.Marshal(rootIndex)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return rootIndexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == nestedIndexDigest {
					return nestedIndexBuf, nil
				}

				return []byte("not valid json"), nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldNotBeNil)
		So(referenced, ShouldBeNil)
	})
}

func TestGetReferencedBlobsSkipsMissingIndex(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A missing nested index blob is skipped, healthy manifests are still collected", t, func(c C) {
		missingIndexDigest := godigest.FromString("missing-index")

		healthyConfigDigest := godigest.FromString("healthy-index-sibling-config")
		healthyLayerDigest := godigest.FromString("healthy-index-sibling-layer")
		healthyManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: healthyConfigDigest},
			Layers: []ispec.Descriptor{{Digest: healthyLayerDigest}},
		}
		healthyManifestBuf, err := json.Marshal(healthyManifest)
		So(err, ShouldBeNil)
		healthyDigest := godigest.FromBytes(healthyManifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: manifestlist.MediaTypeManifestList, Digest: missingIndexDigest},
				{MediaType: ispec.MediaTypeImageManifest, Digest: healthyDigest},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == missingIndexDigest {
					return nil, zerr.ErrBlobNotFound
				}

				return healthyManifestBuf, nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldBeNil)
		So(referenced, ShouldNotBeNil)

		_, ok := referenced[missingIndexDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[healthyConfigDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[healthyLayerDigest]
		So(ok, ShouldBeTrue)
	})
}

func TestGetReferencedBlobsSkipsMissingIndexStorageMissing(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A nested index blob missing on disk (ErrStorageMissing) is skipped, "+
		"healthy manifests are still collected", t, func(c C) {
		missingIndexDigest := godigest.FromString("missing-index-path-not-found")

		healthyConfigDigest := godigest.FromString("healthy-index-sibling-config-2")
		healthyLayerDigest := godigest.FromString("healthy-index-sibling-layer-2")
		healthyManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: healthyConfigDigest},
			Layers: []ispec.Descriptor{{Digest: healthyLayerDigest}},
		}
		healthyManifestBuf, err := json.Marshal(healthyManifest)
		So(err, ShouldBeNil)
		healthyDigest := godigest.FromBytes(healthyManifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: manifestlist.MediaTypeManifestList, Digest: missingIndexDigest},
				{MediaType: ispec.MediaTypeImageManifest, Digest: healthyDigest},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == missingIndexDigest {
					return nil, errclass.MarkMissing(driver.PathNotFoundError{})
				}

				return healthyManifestBuf, nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldBeNil)
		So(referenced, ShouldNotBeNil)

		_, ok := referenced[missingIndexDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[healthyConfigDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[healthyLayerDigest]
		So(ok, ShouldBeTrue)
	})
}

func TestGetReferencedBlobsDockerCompatManifest(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A docker schema2 manifest's config+layers are collected, not just its own digest", t, func(c C) {
		configDigest := godigest.FromString("docker-config")
		layerDigest := godigest.FromString("docker-layer")

		dockerManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		dockerManifestBuf, err := json.Marshal(dockerManifest)
		So(err, ShouldBeNil)
		dockerManifestDigest := godigest.FromBytes(dockerManifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: dockerManifestDigest},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return dockerManifestBuf, nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldBeNil)

		_, ok := referenced[dockerManifestDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[configDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[layerDigest]
		So(ok, ShouldBeTrue)
	})
}

func TestIsBlobReferencedInImageIndexDockerCompat(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A docker manifest-list's nested manifest config+layers are reported referenced", t, func(c C) {
		configDigest := godigest.FromString("compat-config")
		layerDigest := godigest.FromString("compat-layer")
		unrelatedDigest := godigest.FromString("unrelated-blob")

		dockerManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		dockerManifestBuf, err := json.Marshal(dockerManifest)
		So(err, ShouldBeNil)
		dockerManifestDigest := godigest.FromBytes(dockerManifestBuf)

		dockerList := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: dockerManifestDigest},
			},
		}
		dockerListBuf, err := json.Marshal(dockerList)
		So(err, ShouldBeNil)
		dockerListDigest := godigest.FromBytes(dockerListBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: manifestlist.MediaTypeManifestList, Digest: dockerListDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == dockerListDigest {
					return dockerListBuf, nil
				}

				return dockerManifestBuf, nil
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "zot-test", configDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)

		referenced, err = common.IsBlobReferencedInImageIndex(imgStore, "zot-test", layerDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)

		referenced, err = common.IsBlobReferencedInImageIndex(imgStore, "zot-test", unrelatedDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeFalse)
	})

	Convey("A single docker manifest's config+layers are reported referenced", t, func(c C) {
		configDigest := godigest.FromString("single-compat-config")
		layerDigest := godigest.FromString("single-compat-layer")

		dockerManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		dockerManifestBuf, err := json.Marshal(dockerManifest)
		So(err, ShouldBeNil)
		dockerManifestDigest := godigest.FromBytes(dockerManifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: dockerManifestDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return dockerManifestBuf, nil
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "zot-test", configDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)
	})

	Convey("A truly unknown media type still only matches by its own digest", t, func(c C) {
		unknownDigest := godigest.FromString("unknown-mediatype-digest")
		otherDigest := godigest.FromString("some-other-digest")

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: "application/vnd.example.unknown+json", Digest: unknownDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "zot-test", unknownDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)

		referenced, err = common.IsBlobReferencedInImageIndex(imgStore, "zot-test", otherDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeFalse)
	})
}

func TestUpdateIndexWithPrunedImageManifestsDockerCompat(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Deleting a tagged docker manifest-list triggers pruning of its own children", t, func(c C) {
		childDigest := godigest.FromString("docker-child-manifest")
		deletedIndexDigest := godigest.FromString("docker-deleted-index")

		deletedIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: childDigest},
			},
		}
		deletedIndexBlob, err := json.Marshal(deletedIndex)
		So(err, ShouldBeNil)

		getBlobContentCalls := 0

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				getBlobContentCalls++

				return deletedIndexBlob, nil
			},
		}

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: childDigest},
			},
		}

		desc := ispec.Descriptor{MediaType: manifestlist.MediaTypeManifestList, Digest: deletedIndexDigest}

		err = common.UpdateIndexWithPrunedImageManifests(imgStore, &index, "repo", desc, deletedIndexDigest, log)
		So(err, ShouldBeNil)
		// PruneImageManifestsFromIndex must have run (fetched the deleted docker manifest-list's
		// own content to compute in-use counts) - before the fix, desc.MediaType being a docker
		// type meant this whole block was skipped and index.Manifests was left untouched.
		So(getBlobContentCalls, ShouldBeGreaterThan, 0)
	})
}

func TestPruneImageManifestsFromIndexDockerCompat(t *testing.T) {
	log := log.NewTestLogger()

	Convey("An untagged docker manifest with no other referrer is pruned", t, func(c C) {
		mainIndexDigest := godigest.FromString("docker-main-index")
		manifest1Digest := godigest.FromString("docker-manifest1")
		mainIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: manifest1Digest},
			},
		}
		mainIndexBlob, err := json.Marshal(mainIndex)
		So(err, ShouldBeNil)

		// one other index in the repo, missing on disk - gracefully skipped, so it
		// contributes nothing to the in-use count.
		otherImgIndexes := []ispec.Descriptor{
			{
				MediaType: manifestlist.MediaTypeManifestList,
				Digest:    godigest.FromString("missing-docker-index"),
				Size:      100,
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == mainIndexDigest {
					return mainIndexBlob, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		outIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: docker.MediaTypeManifest,
					Digest:    manifest1Digest,
					// no tag annotation, and referenced nowhere else, so it should be pruned
				},
			},
		}

		prunedManifests, err := common.PruneImageManifestsFromIndex(
			imgStore, "repo", mainIndexDigest, outIndex, otherImgIndexes, log)
		So(err, ShouldBeNil)
		So(len(prunedManifests), ShouldEqual, 0)
	})

	Convey("A tagged docker manifest is preserved regardless of use count", t, func(c C) {
		mainIndexDigest := godigest.FromString("docker-main-index-2")
		manifest1Digest := godigest.FromString("docker-manifest2")
		mainIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: manifest1Digest},
			},
		}
		mainIndexBlob, err := json.Marshal(mainIndex)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return mainIndexBlob, nil
			},
		}

		outIndex := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType:   docker.MediaTypeManifest,
					Digest:      manifest1Digest,
					Annotations: map[string]string{ispec.AnnotationRefName: "v1"},
				},
			},
		}

		prunedManifests, err := common.PruneImageManifestsFromIndex(
			imgStore, "repo", mainIndexDigest, outIndex, nil, log)
		So(err, ShouldBeNil)
		So(len(prunedManifests), ShouldEqual, 1)
	})
}

func TestGetReferencedBlobsDockerCompatManifestList(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A docker manifest-list's nested manifest config+layers are collected via recursion", t, func(c C) {
		configDigest := godigest.FromString("docker-list-config")
		layerDigest := godigest.FromString("docker-list-layer")

		dockerManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		dockerManifestBuf, err := json.Marshal(dockerManifest)
		So(err, ShouldBeNil)
		dockerManifestDigest := godigest.FromBytes(dockerManifestBuf)

		dockerList := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: dockerManifestDigest},
			},
		}
		dockerListBuf, err := json.Marshal(dockerList)
		So(err, ShouldBeNil)
		dockerListDigest := godigest.FromBytes(dockerListBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: manifestlist.MediaTypeManifestList, Digest: dockerListDigest},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == dockerListDigest {
					return dockerListBuf, nil
				}

				return dockerManifestBuf, nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldBeNil)

		_, ok := referenced[dockerListDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[dockerManifestDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[configDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[layerDigest]
		So(ok, ShouldBeTrue)
	})
}

func TestGetReferencedBlobsReadsSharedManifestOnce(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A manifest digest referenced by two index.json descriptors is read exactly once", t, func(c C) {
		configDigest := godigest.FromString("shared-config")
		layerDigest := godigest.FromString("shared-layer")

		sharedManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		sharedManifestBuf, err := json.Marshal(sharedManifest)
		So(err, ShouldBeNil)
		sharedDigest := godigest.FromBytes(sharedManifestBuf)

		// two tags/descriptors pointing at the same manifest digest (e.g. two tags for one image)
		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType:   ispec.MediaTypeImageManifest,
					Digest:      sharedDigest,
					Annotations: map[string]string{ispec.AnnotationRefName: "v1"},
				},
				{
					MediaType:   ispec.MediaTypeImageManifest,
					Digest:      sharedDigest,
					Annotations: map[string]string{ispec.AnnotationRefName: "v2"},
				},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		readCount := 0

		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == sharedDigest {
					readCount++
				}

				return sharedManifestBuf, nil
			},
		}

		referenced, err := common.GetReferencedBlobs(imgStore, "zot-test", log)
		So(err, ShouldBeNil)

		So(readCount, ShouldEqual, 1)

		_, ok := referenced[sharedDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[configDigest]
		So(ok, ShouldBeTrue)
		_, ok = referenced[layerDigest]
		So(ok, ShouldBeTrue)
	})
}

func TestIsBlobReferencedInImageIndexReadsSharedNestedIndexOnce(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A nested index digest referenced twice is fetched exactly once", t, func(c C) {
		configDigest := godigest.FromString("leaf-config")
		layerDigest := godigest.FromString("leaf-layer")
		targetDigest := godigest.FromString("unrelated-target")

		leafManifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		leafBuf, err := json.Marshal(leafManifest)
		So(err, ShouldBeNil)
		leafDigest := godigest.FromBytes(leafBuf)

		sharedNested := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: leafDigest},
			},
		}
		sharedNestedBuf, err := json.Marshal(sharedNested)
		So(err, ShouldBeNil)
		sharedNestedDigest := godigest.FromBytes(sharedNestedBuf)

		// Diamond: root points at the same nested index twice (duplicate siblings).
		root := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: sharedNestedDigest},
				{MediaType: ispec.MediaTypeImageIndex, Digest: sharedNestedDigest},
			},
		}

		nestedReadCount := 0
		leafReadCount := 0

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				switch digest {
				case sharedNestedDigest:
					nestedReadCount++

					return sharedNestedBuf, nil
				case leafDigest:
					leafReadCount++

					return leafBuf, nil
				default:
					return nil, zerr.ErrBlobNotFound
				}
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", targetDigest, root, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeFalse)
		So(nestedReadCount, ShouldEqual, 1)
		So(leafReadCount, ShouldEqual, 1)

		referenced, err = common.IsBlobReferencedInImageIndex(imgStore, "repo", layerDigest, root, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)
	})
}

func TestIsBlobReferencedUsesMemoizedWalker(t *testing.T) {
	log := log.NewTestLogger()

	Convey("IsBlobReferenced finds nested config and stops without needing a full blob set", t, func(c C) {
		configDigest := godigest.FromString("cfg")
		layerDigest := godigest.FromString("lyr")
		manifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
			},
		}
		indexBuf, err := json.Marshal(index)
		So(err, ShouldBeNil)

		imgStore := &mocks.MockedImageStore{
			DirExistsFn: func(d string) bool { return true },
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return indexBuf, nil
			},
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == manifestDigest {
					return manifestBuf, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		ok, err := common.IsBlobReferenced(imgStore, "repo", configDigest, log)
		So(err, ShouldBeNil)
		So(ok, ShouldBeTrue)

		ok, err = common.IsBlobReferenced(imgStore, "repo", godigest.FromString("missing"), log)
		So(err, ShouldBeNil)
		So(ok, ShouldBeFalse)
	})

	Convey("IsBlobReferenced returns ErrRepoNotFound when index is Missing", t, func(c C) {
		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return nil, errclass.MarkMissing(zerr.ErrRepoNotFound)
			},
		}

		ok, err := common.IsBlobReferenced(imgStore, "missing-repo", godigest.FromString("x"), log)
		So(errors.Is(err, zerr.ErrRepoNotFound), ShouldBeTrue)
		So(ok, ShouldBeFalse)
	})

	Convey("IsBlobReferenced propagates Transient from GetIndexContent", t, func(c C) {
		imgStore := &mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return nil, zerr.ErrStorageTransient
			},
		}

		ok, err := common.IsBlobReferenced(imgStore, "repo", godigest.FromString("x"), log)
		So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrRepoNotFound), ShouldBeFalse)
		So(ok, ShouldBeFalse)
	})
}

func TestGetBlobDescriptorFromIndexReadsSharedNestedIndexOnce(t *testing.T) {
	log := log.NewTestLogger()

	Convey("A nested index digest referenced twice is fetched exactly once", t, func(c C) {
		configDigest := godigest.FromString("cfg-for-desc")
		layerDigest := godigest.FromString("lyr-for-desc")

		leafManifest := ispec.Manifest{
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    configDigest,
				Size:      1,
			},
			Layers: []ispec.Descriptor{{
				MediaType: ispec.MediaTypeImageLayer,
				Digest:    layerDigest,
				Size:      1,
			}},
		}
		leafBuf, err := json.Marshal(leafManifest)
		So(err, ShouldBeNil)
		leafDigest := godigest.FromBytes(leafBuf)

		sharedNested := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: leafDigest, Size: int64(len(leafBuf))},
			},
		}
		sharedNestedBuf, err := json.Marshal(sharedNested)
		So(err, ShouldBeNil)
		sharedNestedDigest := godigest.FromBytes(sharedNestedBuf)

		root := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: sharedNestedDigest},
				{MediaType: ispec.MediaTypeImageIndex, Digest: sharedNestedDigest},
			},
		}

		nestedReadCount := 0

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				switch digest {
				case sharedNestedDigest:
					nestedReadCount++

					return sharedNestedBuf, nil
				case leafDigest:
					return leafBuf, nil
				default:
					return nil, zerr.ErrBlobNotFound
				}
			},
		}

		desc, err := common.GetBlobDescriptorFromIndex(imgStore, root, "repo", layerDigest, log)
		So(err, ShouldBeNil)
		So(desc.Digest, ShouldEqual, layerDigest)
		So(nestedReadCount, ShouldEqual, 1)
	})
}

func TestIsBlobReferencedInImageIndexExactDescriptorMatch(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Exact match on an index descriptor digest does not fetch the index blob", t, func(c C) {
		indexDigest := godigest.FromString("exact-index")
		fetched := false

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: indexDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				fetched = true

				return nil, zerr.ErrBlobNotFound
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", indexDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)
		So(fetched, ShouldBeFalse)
	})

	Convey("Exact match on a manifest descriptor digest does not fetch the manifest blob", t, func(c C) {
		manifestDigest := godigest.FromString("exact-manifest")
		fetched := false

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				fetched = true

				return nil, zerr.ErrBlobNotFound
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", manifestDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)
		So(fetched, ShouldBeFalse)
	})
}

func TestIsBlobReferencedInImageIndexSeenStillMatchesDescriptorDigest(t *testing.T) {
	log := log.NewTestLogger()

	Convey("After walking a shared manifest for its config, a second tag still matches the manifest digest", t, func(c C) {
		configDigest := godigest.FromString("shared-cfg")
		layerDigest := godigest.FromString("shared-lyr")

		manifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)

		// Parent index lists the same child digest twice (duplicate siblings).
		parent := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
			},
		}
		parentBuf, err := json.Marshal(parent)
		So(err, ShouldBeNil)
		parentDigest := godigest.FromBytes(parentBuf)

		root := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: parentDigest},
			},
		}

		readCount := 0
		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				switch digest {
				case parentDigest:
					return parentBuf, nil
				case manifestDigest:
					readCount++

					return manifestBuf, nil
				default:
					return nil, zerr.ErrBlobNotFound
				}
			},
		}

		// Walk marks manifestDigest seen while searching for config.
		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", configDigest, root, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)
		So(readCount, ShouldEqual, 1)

		// Searching for the manifest digest itself must hit digest==desc before seen-skip.
		referenced, err = common.IsBlobReferencedInImageIndex(imgStore, "repo", manifestDigest, root, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)
	})
}

func TestIsBlobReferencedInImageIndexSkipsMissingNestedFindsSibling(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Missing nested index is skipped; blob referenced via a sibling manifest is found", t, func(c C) {
		configDigest := godigest.FromString("sib-cfg")
		layerDigest := godigest.FromString("sib-lyr")
		missingIndexDigest := godigest.FromString("missing-nested")

		manifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: layerDigest}},
		}
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: missingIndexDigest},
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == missingIndexDigest {
					return nil, zerr.ErrBlobNotFound
				}
				if digest == manifestDigest {
					return manifestBuf, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", layerDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)
	})

	Convey("PathNotFound for a nested index is also skipped", t, func(c C) {
		configDigest := godigest.FromString("pnf-cfg")
		manifest := ispec.Manifest{
			Config: ispec.Descriptor{Digest: configDigest},
			Layers: []ispec.Descriptor{{Digest: godigest.FromString("pnf-lyr")}},
		}
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)
		missingIndexDigest := godigest.FromString("missing-pnf-index")

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: missingIndexDigest},
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == missingIndexDigest {
					return nil, errclass.MarkMissing(driver.PathNotFoundError{Path: "blobs/sha256/missing"})
				}
				if digest == manifestDigest {
					return manifestBuf, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		referenced, err := common.IsBlobReferencedInImageIndex(imgStore, "repo", configDigest, index, log)
		So(err, ShouldBeNil)
		So(referenced, ShouldBeTrue)
	})
}

func TestGetBlobDescriptorFromIndexCoverage(t *testing.T) {
	log := log.NewTestLogger()

	Convey("Exact match returns the root descriptor without fetching children", t, func(c C) {
		manifestDigest := godigest.FromString("root-manifest-desc")
		fetched := false

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    manifestDigest,
					Size:      42,
				},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				fetched = true

				return nil, zerr.ErrBlobNotFound
			},
		}

		desc, err := common.GetBlobDescriptorFromIndex(imgStore, index, "repo", manifestDigest, log)
		So(err, ShouldBeNil)
		So(desc.Digest, ShouldEqual, manifestDigest)
		So(desc.Size, ShouldEqual, 42)
		So(fetched, ShouldBeFalse)
	})

	Convey("Config digest is returned from an image manifest", t, func(c C) {
		configDigest := godigest.FromString("cfg-desc")
		layerDigest := godigest.FromString("lyr-desc")
		manifest := ispec.Manifest{
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    configDigest,
				Size:      7,
			},
			Layers: []ispec.Descriptor{{
				MediaType: ispec.MediaTypeImageLayer,
				Digest:    layerDigest,
				Size:      9,
			}},
		}
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == manifestDigest {
					return manifestBuf, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		desc, err := common.GetBlobDescriptorFromIndex(imgStore, index, "repo", configDigest, log)
		So(err, ShouldBeNil)
		So(desc.Digest, ShouldEqual, configDigest)
		So(desc.Size, ShouldEqual, 7)
	})

	Convey("Docker manifest-list children are searched (compat media types)", t, func(c C) {
		configDigest := godigest.FromString("docker-cfg-desc")
		layerDigest := godigest.FromString("docker-lyr-desc")

		dockerManifest := ispec.Manifest{
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    configDigest,
				Size:      3,
			},
			Layers: []ispec.Descriptor{{
				MediaType: ispec.MediaTypeImageLayer,
				Digest:    layerDigest,
				Size:      4,
			}},
		}
		dockerManifestBuf, err := json.Marshal(dockerManifest)
		So(err, ShouldBeNil)
		dockerManifestDigest := godigest.FromBytes(dockerManifestBuf)

		dockerList := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: docker.MediaTypeManifest, Digest: dockerManifestDigest},
			},
		}
		dockerListBuf, err := json.Marshal(dockerList)
		So(err, ShouldBeNil)
		dockerListDigest := godigest.FromBytes(dockerListBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: manifestlist.MediaTypeManifestList, Digest: dockerListDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == dockerListDigest {
					return dockerListBuf, nil
				}
				if digest == dockerManifestDigest {
					return dockerManifestBuf, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		desc, err := common.GetBlobDescriptorFromIndex(imgStore, index, "repo", layerDigest, log)
		So(err, ShouldBeNil)
		So(desc.Digest, ShouldEqual, layerDigest)
	})

	Convey("Hard error reading a nested index propagates", t, func(c C) {
		nestedDigest := godigest.FromString("hard-fail-index")
		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: nestedDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return nil, ErrTestError
			},
		}

		_, err := common.GetBlobDescriptorFromIndex(imgStore, index, "repo", godigest.FromString("x"), log)
		So(err, ShouldEqual, ErrTestError)
	})

	Convey("Transient reading an image manifest propagates (not ErrBlobNotFound)", t, func(c C) {
		manifestDigest := godigest.FromString("transient-manifest-for-desc")
		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return nil, zerr.ErrStorageTransient
			},
		}

		_, err := common.GetBlobDescriptorFromIndex(imgStore, index, "repo", godigest.FromString("x"), log)
		So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeFalse)
	})

	Convey("Transient from nested index search propagates (not ErrBlobNotFound)", t, func(c C) {
		nestedIndexDigest := godigest.FromString("nested-index-for-desc")
		nestedManifestDigest := godigest.FromString("nested-manifest-for-desc")
		transient := errclass.MarkTransient(errors.New("nested blip")) //nolint:err113 // test

		nestedIndexBuf, err := json.Marshal(ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageManifest, Digest: nestedManifestDigest},
			},
		})
		So(err, ShouldBeNil)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: nestedIndexDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == nestedIndexDigest {
					return nestedIndexBuf, nil
				}

				if digest == nestedManifestDigest {
					return nil, transient
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		_, err = common.GetBlobDescriptorFromIndex(imgStore, index, "repo", godigest.FromString("x"), log)
		So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeFalse)
	})

	Convey("Missing nested index is skipped; sibling manifest supplies the descriptor", t, func(c C) {
		layerDigest := godigest.FromString("after-missing-lyr")
		missingIndexDigest := godigest.FromString("missing-for-desc")

		manifest := ispec.Manifest{
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    godigest.FromString("after-missing-cfg"),
				Size:      1,
			},
			Layers: []ispec.Descriptor{{
				MediaType: ispec.MediaTypeImageLayer,
				Digest:    layerDigest,
				Size:      2,
			}},
		}
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{MediaType: ispec.MediaTypeImageIndex, Digest: missingIndexDigest},
				{MediaType: ispec.MediaTypeImageManifest, Digest: manifestDigest},
			},
		}

		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == missingIndexDigest {
					return nil, zerr.ErrBlobNotFound
				}
				if digest == manifestDigest {
					return manifestBuf, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		desc, err := common.GetBlobDescriptorFromIndex(imgStore, index, "repo", layerDigest, log)
		So(err, ShouldBeNil)
		So(desc.Digest, ShouldEqual, layerDigest)
	})

	Convey("Shared manifest digest across two root descriptors is read once", t, func(c C) {
		layerDigest := godigest.FromString("shared-desc-lyr")
		manifest := ispec.Manifest{
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    godigest.FromString("shared-desc-cfg"),
				Size:      1,
			},
			Layers: []ispec.Descriptor{{
				MediaType: ispec.MediaTypeImageLayer,
				Digest:    layerDigest,
				Size:      2,
			}},
		}
		manifestBuf, err := json.Marshal(manifest)
		So(err, ShouldBeNil)
		manifestDigest := godigest.FromBytes(manifestBuf)

		index := ispec.Index{
			Manifests: []ispec.Descriptor{
				{
					MediaType:   ispec.MediaTypeImageManifest,
					Digest:      manifestDigest,
					Annotations: map[string]string{ispec.AnnotationRefName: "v1"},
				},
				{
					MediaType:   ispec.MediaTypeImageManifest,
					Digest:      manifestDigest,
					Annotations: map[string]string{ispec.AnnotationRefName: "v2"},
				},
			},
		}

		readCount := 0
		imgStore := &mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				if digest == manifestDigest {
					readCount++

					return manifestBuf, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		}

		desc, err := common.GetBlobDescriptorFromIndex(imgStore, index, "repo", layerDigest, log)
		So(err, ShouldBeNil)
		So(desc.Digest, ShouldEqual, layerDigest)
		So(readCount, ShouldEqual, 1)
	})
}

func TestDedupeTaskGeneratorListsStorageOncePerRun(t *testing.T) {
	testLog := log.NewTestLogger()

	Convey("The generator lists storage once per run, not once per digest", t, func(c C) {
		repos := []string{"repo1", "repo2"}

		digests := []godigest.Digest{
			godigest.FromString("blob1"),
			godigest.FromString("blob2"),
			godigest.FromString("blob3"),
		}

		listCalls := 0

		imgStore := &mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return repos, nil
			},
			GetAllBlobsFn: func(repo string) ([]godigest.Digest, error) {
				listCalls++

				return digests, nil
			},
			BlobPathFn: func(repo string, blobDigest godigest.Digest) string {
				return fmt.Sprintf("/%s/blobs/%s/%s", repo, blobDigest.Algorithm(), blobDigest.Encoded())
			},
			RunDedupeForDigestFn: func(ctx context.Context, digest godigest.Digest, dedupe bool,
				duplicateBlobs []string,
			) error {
				return nil
			},
		}

		generator := &common.DedupeTaskGenerator{
			ImgStore: imgStore,
			Dedupe:   true,
			Log:      testLog,
		}

		for range digests {
			task, err := generator.Next()
			So(err, ShouldBeNil)
			So(task, ShouldNotBeNil)
		}

		task, err := generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldBeNil)
		So(generator.IsDone(), ShouldBeTrue)

		// the point of the change: one listing per repository for the whole run, rather
		// than a fresh enumeration for every digest
		So(listCalls, ShouldEqual, len(repos))

		// a fresh run must list again, since storage may have changed
		generator.Reset()

		task, err = generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldNotBeNil)
		So(listCalls, ShouldEqual, 2*len(repos))
	})
}

func TestDedupeTaskGeneratorDiscardsPartialEnumeration(t *testing.T) {
	testLog := log.NewTestLogger()

	Convey("A failed listing must not leave a partial snapshot behind", t, func(c C) {
		repos := []string{"repo1", "repo2"}

		first := godigest.FromString("blob1")
		second := godigest.FromString("blob2")

		attempts := 0

		var (
			processedMutex sync.Mutex
			processed      []godigest.Digest
		)

		var completions atomic.Int32

		imgStore := &mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return repos, nil
			},
			// the first attempt lists repo1 and then fails on repo2, so the caller is
			// offered a snapshot covering only part of storage
			GetAllBlobsFn: func(repo string) ([]godigest.Digest, error) {
				if repo == "repo1" {
					return []godigest.Digest{first}, nil
				}

				attempts++
				if attempts == 1 {
					return nil, ErrTestError
				}

				return []godigest.Digest{second}, nil
			},
			BlobPathFn: func(repo string, blobDigest godigest.Digest) string {
				return fmt.Sprintf("/%s/blobs/%s/%s", repo, blobDigest.Algorithm(), blobDigest.Encoded())
			},
			RunDedupeForDigestFn: func(ctx context.Context, digest godigest.Digest, dedupe bool,
				duplicateBlobs []string,
			) error {
				processedMutex.Lock()

				processed = append(processed, digest)

				processedMutex.Unlock()

				return nil
			},
		}

		generator := &common.DedupeTaskGenerator{
			ImgStore: imgStore,
			Dedupe:   false,
			Log:      testLog,
			OnRunComplete: func() {
				completions.Add(1)
			},
		}

		// the failed listing surfaces the error and generates no task
		task, err := generator.Next()
		So(err, ShouldNotBeNil)
		So(task, ShouldBeNil)
		So(generator.IsDone(), ShouldBeFalse)

		// the scheduler retries: the listing must run again rather than resuming the
		// partial snapshot, so the digest from the repo that failed is not skipped
		for range 2 {
			task, err = generator.Next()
			So(err, ShouldBeNil)
			So(task, ShouldNotBeNil)
			So(task.DoWork(context.Background()), ShouldBeNil)
		}

		task, err = generator.Next()
		So(err, ShouldBeNil)
		So(task, ShouldBeNil)
		So(generator.IsDone(), ShouldBeTrue)

		processedMutex.Lock()
		So(processed, ShouldResemble, []godigest.Digest{first, second})
		processedMutex.Unlock()

		// completion must reflect the full run, not the one that errored
		So(func() int32 {
			for range 50 {
				if completions.Load() > 0 {
					break
				}

				time.Sleep(100 * time.Millisecond)
			}

			return completions.Load()
		}(), ShouldEqual, 1)
	})
}

func TestSyncedContentContext(t *testing.T) {
	Convey("Synced content is marked on the context", t, func() {
		So(common.IsSyncedContent(context.Background()), ShouldBeFalse)
		So(common.IsSyncedContent(common.WithSyncedContent(context.Background())), ShouldBeTrue)

		var nilCtx context.Context

		So(common.IsSyncedContent(nilCtx), ShouldBeFalse)
	})
}
