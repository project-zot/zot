package meta_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	dockerList "github.com/distribution/distribution/v3/manifest/manifestlist"
	docker "github.com/distribution/distribution/v3/manifest/schema2"
	guuid "github.com/gofrs/uuid"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	rediscfg "zotregistry.dev/zot/v2/pkg/api/config/redis"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/meta"
	"zotregistry.dev/zot/v2/pkg/meta/boltdb"
	"zotregistry.dev/zot/v2/pkg/meta/dynamodb"
	"zotregistry.dev/zot/v2/pkg/meta/redis"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/gc"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	tcommon "zotregistry.dev/zot/v2/pkg/test/common"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
	ociutils "zotregistry.dev/zot/v2/pkg/test/oci-utils"
	"zotregistry.dev/zot/v2/pkg/test/signature"
	tskip "zotregistry.dev/zot/v2/pkg/test/skip"
)

const repo = "repo"

// errMetaTestInjected is returned from mocks in this file to assert error paths in ParseStorage and related tests.
var errMetaTestInjected = errors.New("injected error for parse_test mocks")

func TestParseStorageErrors(t *testing.T) {
	ctx := context.Background()

	Convey("ParseStorage", t, func() {
		imageStore := mocks.MockedImageStore{
			GetIndexContentFn: func(repo string) ([]byte, error) {
				return nil, errMetaTestInjected
			},
			GetRepositoriesFn: func() ([]string, error) {
				return []string{"repo1", "repo2"}, nil
			},
		}
		storeController := storage.StoreController{DefaultStore: imageStore}
		metaDB := mocks.MetaDBMock{}

		// sync repo fail
		err := meta.ParseStorage(metaDB, storeController, log.NewTestLogger())
		So(err, ShouldBeNil)

		Convey("getAllRepos errors", func() {
			imageStore1 := mocks.MockedImageStore{
				GetRepositoriesFn: func() ([]string, error) {
					return []string{"repo1", "repo2"}, nil
				},
			}
			imageStore2 := mocks.MockedImageStore{
				GetRepositoriesFn: func() ([]string, error) {
					return nil, errMetaTestInjected
				},
			}
			storeController := storage.StoreController{
				DefaultStore: imageStore1,
				SubStore: map[string]storageTypes.ImageStore{
					"a": imageStore2,
				},
			}

			err := meta.ParseStorage(metaDB, storeController, log.NewTestLogger())
			So(err, ShouldNotBeNil)
		})

		Convey("metaDB.GetAllRepoNames errors", func() {
			metaDB.GetAllRepoNamesFn = func() ([]string, error) { return nil, errMetaTestInjected }

			err := meta.ParseStorage(metaDB, storeController, log.NewTestLogger())
			So(err, ShouldNotBeNil)
		})

		Convey("metaDB.DeleteRepoMeta errors", func() {
			imageStore1 := mocks.MockedImageStore{
				GetRepositoriesFn: func() ([]string, error) { return []string{"repo1", "repo2"}, nil },
			}
			storeController := storage.StoreController{DefaultStore: imageStore1}

			metaDB.GetAllRepoNamesFn = func() ([]string, error) { return []string{"deleted"}, nil }
			metaDB.DeleteRepoMetaFn = func(repo string) error { return errMetaTestInjected }

			err := meta.ParseStorage(metaDB, storeController, log.NewTestLogger())
			So(err, ShouldNotBeNil)
		})

		Convey("StatIndex errors", func() {
			imageStore1 := mocks.MockedImageStore{
				GetRepositoriesFn: func() ([]string, error) { return []string{"repo1", "repo2"}, nil },
			}
			imageStore1.StatIndexFn = func(repo string) (bool, int64, time.Time, error) {
				return false, 0, time.Time{}, errMetaTestInjected
			}

			storeController := storage.StoreController{DefaultStore: imageStore1}

			err := meta.ParseStorage(metaDB, storeController, log.NewTestLogger())
			So(err, ShouldBeNil)
		})
	})

	Convey("Parse Repo", t, func() {
		imageStore := mocks.MockedImageStore{}
		storeController := storage.StoreController{DefaultStore: &imageStore}
		metaDB := mocks.MetaDBMock{}
		log := log.NewTestLogger()

		Convey("imageStore.GetIndexContent errors", func() {
			imageStore.GetIndexContentFn = func(repo string) ([]byte, error) {
				return nil, errMetaTestInjected
			}

			err := meta.ParseRepo("repo", metaDB, storeController, log)
			So(err, ShouldNotBeNil)
		})

		Convey("json.Unmarshal errors", func() {
			imageStore.GetIndexContentFn = func(repo string) ([]byte, error) {
				return []byte("Invalid JSON"), nil
			}

			err := meta.ParseRepo("repo", metaDB, storeController, log)
			So(err, ShouldNotBeNil)
		})

		Convey("resetRepoReferences errors", func() {
			imageStore.GetIndexContentFn = func(repo string) ([]byte, error) {
				return []byte("{}"), nil
			}
			metaDB.ResetRepoReferencesFn = func(repo string, tagsToKeep map[string]bool) error { return errMetaTestInjected }
			err := meta.ParseRepo("repo", metaDB, storeController, log)
			So(err, ShouldNotBeNil)
		})

		Convey("an image tagged with its own digest is recorded like any other tag", func() {
			manifestDigest := godigest.FromString("digest")
			referrersTag := "sha256-" + manifestDigest.Encoded()
			manifestBlob, err := json.Marshal(ispec.Manifest{
				SchemaVersion: 2,
				MediaType:     ispec.MediaTypeImageManifest,
				Config: ispec.Descriptor{
					MediaType: "application/vnd.example.config",
					Digest:    godigest.FromString("config"),
					Size:      1,
				},
			})
			So(err, ShouldBeNil)

			var recorded string
			imageStore.GetIndexContentFn = func(repo string) ([]byte, error) {
				return getIndexBlob(ispec.Index{
					Manifests: []ispec.Descriptor{
						{
							MediaType: ispec.MediaTypeImageManifest,
							Digest:    manifestDigest,
							Annotations: map[string]string{
								ispec.AnnotationRefName: referrersTag,
							},
						},
					},
				}), nil
			}
			imageStore.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
				return manifestBlob, nil
			}
			metaDB.SetRepoReferenceFn = func(ctx context.Context, repo, reference string, imageMeta mTypes.ImageMeta) error {
				recorded = reference

				return nil
			}

			err = meta.ParseRepo("repo", metaDB, storeController, log)
			So(err, ShouldBeNil)
			So(recorded, ShouldEqual, referrersTag)
		})

		Convey("imageStore.GetBlobContent non-missing error", func() {
			manifestDigest := godigest.FromString("digest")
			imageStore.GetIndexContentFn = func(repo string) ([]byte, error) {
				return getIndexBlob(ispec.Index{
					Manifests: []ispec.Descriptor{
						{
							MediaType: ispec.MediaTypeImageManifest,
							Digest:    manifestDigest,
							Annotations: map[string]string{
								ispec.AnnotationRefName: "tag",
							},
						},
					},
				}), nil
			}
			imageStore.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
				// Return a non-missing error (not ErrBlobNotFound or PathNotFoundError)
				return nil, errMetaTestInjected
			}
			err := meta.ParseRepo("repo", metaDB, storeController, log)
			So(err, ShouldNotBeNil)
			So(err, ShouldEqual, errMetaTestInjected)
		})

		Convey("imageStore.GetImageManifest missing blob - graceful handling", func() {
			digest1 := godigest.FromString("digest1")
			digest2 := godigest.FromString("digest2")
			imageStore.GetIndexContentFn = func(repo string) ([]byte, error) {
				return getIndexBlob(ispec.Index{
					Manifests: []ispec.Descriptor{
						{
							MediaType: ispec.MediaTypeImageManifest,
							Digest:    digest1,
							Annotations: map[string]string{
								ispec.AnnotationRefName: "tag1",
							},
						},
						{
							MediaType: ispec.MediaTypeImageManifest,
							Digest:    digest2,
							Annotations: map[string]string{
								ispec.AnnotationRefName: "tag2",
							},
						},
					},
				}), nil
			}
			callCount := 0
			setRepoRefCount := 0
			// Create a valid image for the second manifest
			validImage := CreateRandomImage()
			manifestBlob, _ := json.Marshal(validImage.Manifest)
			configBlob, _ := json.Marshal(validImage.Config)
			imageStore.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
				callCount++
				// First manifest is missing, second one succeeds
				if digest == digest1 {
					return nil, zerr.ErrBlobNotFound
				}

				if digest == digest2 {
					// Return valid manifest for second one
					return manifestBlob, nil
				}
				// Return config blob when requested
				if digest == validImage.ConfigDescriptor.Digest {
					return configBlob, nil
				}

				return nil, zerr.ErrBlobNotFound
			}
			metaDB.SetRepoReferenceFn = func(ctx context.Context, repo, reference string, imageMeta mTypes.ImageMeta) error {
				setRepoRefCount++
				// Verify it's only called for tag2 (the second manifest)
				So(reference, ShouldEqual, "tag2")

				return nil
			}
			err := meta.ParseRepo("repo", metaDB, storeController, log)
			So(err, ShouldBeNil)
			// Should have called GetBlobContent for both manifests (and config)
			So(callCount, ShouldEqual, 3)
			// Should have called SetRepoReference only once for the second manifest (first was skipped)
			So(setRepoRefCount, ShouldEqual, 1)
		})

		Convey("manifestMetaIsPresent true", func() {
			indexContent := ispec.Index{
				Manifests: []ispec.Descriptor{
					{
						Digest:    godigest.FromString("manifest1"),
						MediaType: ispec.MediaTypeImageManifest,
						Annotations: map[string]string{
							ispec.AnnotationRefName: "tag1",
						},
					},
				},
			}
			indexBlob, err := json.Marshal(indexContent)
			So(err, ShouldBeNil)

			imageStore.GetIndexContentFn = func(repo string) ([]byte, error) {
				return indexBlob, nil
			}

			Convey("metaDB.SetRepoReference", func() {
				metaDB.SetRepoReferenceFn = func(ctx context.Context, repo, reference string, imageMeta mTypes.ImageMeta) error {
					return errMetaTestInjected
				}

				err = meta.ParseRepo("repo", metaDB, storeController, log)
				So(err, ShouldNotBeNil)
			})
		})
	})

	image := CreateRandomImage()

	Convey("SetImageMetaFromInput errors", t, func() {
		mockImageStore := mocks.MockedImageStore{}
		mockedMetaDB := mocks.MetaDBMock{}
		log := log.NewTestLogger()

		Convey("Image Manifest errors", func() {
			Convey("Get Config blob error", func() {
				mockImageStore.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
					return []byte{}, errMetaTestInjected
				}

				_, err := meta.SetImageMetaFromInput(ctx, "repo", "tag", ispec.MediaTypeImageManifest, image.Digest(),
					image.ManifestDescriptor.Data, mockImageStore, mockedMetaDB, log)
				So(err, ShouldNotBeNil)
			})
			Convey("Unmarshal config blob error", func() {
				mockImageStore.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
					return []byte("bad-blob"), nil
				}

				_, err := meta.SetImageMetaFromInput(ctx, "repo", "tag", ispec.MediaTypeImageManifest, image.Digest(),
					image.ManifestDescriptor.Data, mockImageStore, mockedMetaDB, log)
				So(err, ShouldNotBeNil)
			})
			Convey("Is Signature", func() {
				image := CreateDefaultImage()
				mediaType := ispec.MediaTypeImageManifest
				// it has more than 1 layer
				badNotationSignature := CreateImageWith().RandomLayers(2, 10).EmptyConfig().Subject(image.DescriptorRef()).
					ArtifactType(zcommon.ArtifactTypeNotation).Build()
				goodNotationSignature := CreateMockNotationSignature(image.DescriptorRef())

				Convey("GetSignatureLayersInfo errors", func() {
					_, err := meta.SetImageMetaFromInput(ctx, "repo", "tag", mediaType, badNotationSignature.Digest(),
						badNotationSignature.ManifestDescriptor.Data, mockImageStore, mockedMetaDB, log)
					So(err, ShouldNotBeNil)
				})
				Convey("records a signature without verifying it", func() {
					signed, err := meta.SetImageMetaFromInput(ctx, "repo", "tag", mediaType, goodNotationSignature.Digest(),
						goodNotationSignature.ManifestDescriptor.Data, mockImageStore, mockedMetaDB, log)
					So(err, ShouldBeNil)
					So(signed, ShouldEqual, image.Digest())
				})
			})
		})
		Convey("Image Index errors", func() {
			Convey("Unmarshal error", func() {
				_, err := meta.SetImageMetaFromInput(ctx, "repo", "tag", ispec.MediaTypeImageIndex, "",
					[]byte("bad-json"), mockImageStore, mockedMetaDB, log)
				So(err, ShouldNotBeNil)
			})
		})
	})
}

func TestSetImageMetaFromInputPreservesDescriptorMediaType(t *testing.T) {
	ctx := context.Background()
	logger := log.NewTestLogger()

	Convey("Docker manifest media type", t, func() {
		image := CreateRandomImage().AsDockerImage()
		configBlob, err := json.Marshal(image.Config)
		So(err, ShouldBeNil)

		var storedImageMeta mTypes.ImageMeta

		imageStore := mocks.MockedImageStore{
			GetBlobContentFn: func(string, godigest.Digest) ([]byte, error) {
				return configBlob, nil
			},
		}
		metaDB := mocks.MetaDBMock{
			SetRepoReferenceFn: func(_ context.Context, _, _ string, imageMeta mTypes.ImageMeta) error {
				storedImageMeta = imageMeta

				return nil
			},
		}

		_, err = meta.SetImageMetaFromInput(ctx, "repo", "tag", docker.MediaTypeManifest, image.Digest(),
			image.ManifestDescriptor.Data, imageStore, metaDB, logger)
		So(err, ShouldBeNil)
		So(storedImageMeta.MediaType, ShouldEqual, docker.MediaTypeManifest)
	})

	Convey("Docker manifest-list media type", t, func() {
		multiarch := CreateRandomMultiarch().AsDockerImage()

		var storedImageMeta mTypes.ImageMeta

		metaDB := mocks.MetaDBMock{
			SetRepoReferenceFn: func(_ context.Context, _, _ string, imageMeta mTypes.ImageMeta) error {
				storedImageMeta = imageMeta

				return nil
			},
		}

		_, err := meta.SetImageMetaFromInput(ctx, "repo", "tag", dockerList.MediaTypeManifestList,
			multiarch.Digest(), multiarch.IndexDescriptor.Data, mocks.MockedImageStore{}, metaDB, logger)
		So(err, ShouldBeNil)
		So(storedImageMeta.MediaType, ShouldEqual, dockerList.MediaTypeManifestList)
		So(storedImageMeta.Index.MediaType, ShouldEqual, dockerList.MediaTypeManifestList)
	})
}

type refreshTrustStore struct{}

func (refreshTrustStore) VerifySignatureLayer(
	_ string, _ godigest.Digest, _ string, _ godigest.Digest, _ mTypes.ImageMeta, _ string,
) (mTypes.Author, mTypes.ExpiryDate, mTypes.Validity, error) {
	return "signer", time.Time{}, true, nil
}

func TestRefreshSignaturesValidity(t *testing.T) {
	digest := godigest.FromString("image")

	Convey("RefreshSignaturesValidity", t, func() {
		Convey("nil trust store leaves the database alone", func() {
			called := false
			metaDB := mocks.MetaDBMock{
				SetSignaturesValidityFn: func(context.Context, string, godigest.Digest, []mTypes.SignatureLayerValidity) error {
					called = true

					return nil
				},
			}

			err := meta.RefreshSignaturesValidity(context.Background(), metaDB, repo, digest, log.NewTestLogger())
			So(err, ShouldBeNil)
			So(called, ShouldBeFalse)
		})

		Convey("a missing image is a no-op", func() {
			metaDB := mocks.MetaDBMock{
				ImageTrustStoreFn: func() mTypes.ImageTrustStore { return refreshTrustStore{} },
				GetUnexpandedImageMetaFn: func(godigest.Digest) (mTypes.ImageMeta, error) {
					return mTypes.ImageMeta{}, zerr.ErrImageMetaNotFound
				},
			}

			err := meta.RefreshSignaturesValidity(context.Background(), metaDB, repo, digest, log.NewTestLogger())
			So(err, ShouldBeNil)
		})

		Convey("a write error is returned", func() {
			metaDB := mocks.MetaDBMock{
				ImageTrustStoreFn: func() mTypes.ImageTrustStore { return refreshTrustStore{} },
				GetUnexpandedImageMetaFn: func(godigest.Digest) (mTypes.ImageMeta, error) {
					return mTypes.ImageMeta{Digest: digest}, nil
				},
				GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
					return mTypes.RepoMeta{
						Signatures: map[mTypes.ImageDigest]mTypes.ManifestSignatures{
							digest.String(): {
								"cosign": {{
									SignatureManifestDigest: "sig",
									LayersInfo:              []mTypes.LayerInfo{{LayerDigest: "layer"}},
								}},
							},
						},
					}, nil
				},
				SetSignaturesValidityFn: func(context.Context, string, godigest.Digest, []mTypes.SignatureLayerValidity) error {
					return errMetaTestInjected
				},
			}

			err := meta.RefreshSignaturesValidity(context.Background(), metaDB, repo, digest, log.NewTestLogger())
			So(err, ShouldEqual, errMetaTestInjected)
		})
	})
}

func getIndexBlob(index ispec.Index) []byte {
	index.MediaType = ispec.MediaTypeImageIndex

	blob, err := json.Marshal(index)
	if err != nil {
		panic("image index should always be marshable")
	}

	return blob
}

func TestParseStorageWithBoltDB(t *testing.T) {
	Convey("Boltdb", t, func() {
		rootDir := t.TempDir()
		log := log.NewLogger("debug", "/dev/null")

		boltDB, err := boltdb.GetBoltDriver(boltdb.DBParameters{
			RootDir: rootDir,
		})
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDB, log)
		So(err, ShouldBeNil)

		RunParseStorageTests(rootDir, metaDB, log)
	})
}

func TestParseStorageWithRedisDB(t *testing.T) {
	Convey("Redis", t, func() {
		miniRedis := miniredis.RunT(t)

		rootDir := t.TempDir()
		log := log.NewTestLogger()

		params := redis.DBDriverParameters{KeyPrefix: "zot"}
		driverConfig := map[string]any{"url": "redis://" + miniRedis.Addr()}

		redisDriver, err := rediscfg.GetRedisClient(driverConfig, log)
		So(err, ShouldBeNil)

		metaDB, err := redis.New(redisDriver, params, log)
		So(metaDB, ShouldNotBeNil)
		So(err, ShouldBeNil)

		RunParseStorageTests(rootDir, metaDB, log)
	})
}

func TestParseStoragePullRetention(t *testing.T) {
	Convey("pulledWithin retains an old tag after Redis loses its pull history", t, func() {
		ctx := context.Background()
		miniRedis := miniredis.RunT(t)
		logger := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		imageStore := local.NewImageStore(t.TempDir(), false, false, logger, metrics, nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imageStore}
		client, err := rediscfg.GetRedisClient(map[string]any{"url": "redis://" + miniRedis.Addr()}, logger)
		So(err, ShouldBeNil)
		metaDB, err := redis.New(client, redis.DBDriverParameters{KeyPrefix: "zot"}, logger)
		So(err, ShouldBeNil)

		const tag = "old"
		image := CreateRandomImage()
		So(WriteImageToFileSystem(image, repo, tag, storeController), ShouldBeNil)
		body, digest, mediaType, err := imageStore.GetImageManifest(repo, tag)
		So(err, ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, repo, tag, mediaType, digest, body, storeController, metaDB, logger), ShouldBeNil)
		repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		unpulled := repoMeta.Statistics[digest.String()]
		So(unpulled.LastPullTimestamp.Equal(time.Unix(0, 0)), ShouldBeTrue)
		So(meta.ParseRepo(repo, metaDB, storeController, logger), ShouldBeNil)
		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(repoMeta.Statistics[digest.String()], ShouldResemble, unpulled)

		pulledWithin := 7 * 24 * time.Hour
		pushedAt := time.Now().Add(-2 * pulledWithin)
		So(os.Chtimes(imageStore.BlobPath(repo, digest), pushedAt, pushedAt), ShouldBeNil)
		So(meta.OnGetManifest(repo, tag, mediaType, body, storeController, metaDB, logger), ShouldBeNil)
		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(repoMeta.Statistics[digest.String()].DownloadCount, ShouldEqual, 1)

		miniRedis.FlushAll()
		_, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldEqual, zerr.ErrRepoMetaNotFound)
		parseStarted := time.Now()
		So(meta.MaybeParseStorage(metaDB, storeController, true, "v1", logger), ShouldBeNil)
		parseFinished := time.Now()
		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		recovered := repoMeta.Statistics[digest.String()]
		So(recovered.PushTimestamp, ShouldHappenWithin, time.Minute, pushedAt)
		So(recovered.DownloadCount, ShouldEqual, 0)
		So(repoMeta.DownloadCount, ShouldEqual, 0)

		collector := gc.NewGarbageCollect(imageStore, metaDB, gc.Options{
			ImageRetention: config.ImageRetention{
				Policies: []config.RetentionPolicy{{
					Repositories: []string{repo},
					KeepTags:     []config.KeepTagsPolicy{{Patterns: []string{".*"}, PulledWithin: &pulledWithin}},
				}},
			},
		}, &logger, logger, metrics)
		So(collector.CleanRepo(ctx, repo), ShouldBeNil)
		_, retainedDigest, _, err := imageStore.GetImageManifest(repo, tag)
		So(err, ShouldBeNil)
		So(retainedDigest, ShouldEqual, digest)
		So(recovered.LastPullTimestamp.Before(parseStarted), ShouldBeFalse)
		So(recovered.LastPullTimestamp.After(parseFinished), ShouldBeFalse)

		So(meta.ParseRepo(repo, metaDB, storeController, logger), ShouldBeNil)
		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(repoMeta.Statistics[digest.String()], ShouldResemble, recovered)

		So(meta.OnGetManifest(repo, tag, mediaType, body, storeController, metaDB, logger), ShouldBeNil)
		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		pulled := repoMeta.Statistics[digest.String()]
		So(pulled.DownloadCount, ShouldEqual, 1)
		So(pulled.LastPullTimestamp, ShouldHappenAfter, recovered.LastPullTimestamp)
		So(meta.ParseRepo(repo, metaDB, storeController, logger), ShouldBeNil)
		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(repoMeta.Statistics[digest.String()], ShouldResemble, pulled)
	})
}

func TestParseStorageDynamoWrapper(t *testing.T) {
	tskip.SkipDynamo(t)

	// Unique table names once per test: ResetTable deletes tables; shared fixed names race
	// with other packages (e.g. pkg/api TestObjectStorageController) under `go test ./...`.
	// Keep the UUID outside the outer Convey so GoConvey re-runs for nested cases in
	// RunParseStorageTests reuse one table set instead of creating a new one each time.
	tableSuffix, err := guuid.NewV4()
	if err != nil {
		panic(err)
	}

	Convey("Dynamodb", t, func() {
		rootDir := t.TempDir()
		log := log.NewLogger("debug", "/dev/null")

		params := dynamodb.DBDriverParameters{
			Endpoint:               os.Getenv("DYNAMODBMOCK_ENDPOINT"),
			Region:                 "us-east-2",
			RepoMetaTablename:      "RepoMetadataTable" + tableSuffix.String(),
			RepoBlobsInfoTablename: "RepoBlobsInfoTablename" + tableSuffix.String(),
			ImageMetaTablename:     "ImageMetaTablename" + tableSuffix.String(),
			UserDataTablename:      "UserDataTable" + tableSuffix.String(),
			APIKeyTablename:        "ApiKeyTable" + tableSuffix.String(),
			VersionTablename:       "Version" + tableSuffix.String(),
		}

		dynamoClient, err := dynamodb.GetDynamoClient(params)
		So(err, ShouldBeNil)

		dynamoWrapper, err := dynamodb.New(dynamoClient, params, log)
		So(err, ShouldBeNil)

		err = dynamoWrapper.ResetTable(dynamoWrapper.RepoMetaTablename)
		So(err, ShouldBeNil)

		err = dynamoWrapper.ResetTable(dynamoWrapper.RepoBlobsTablename)
		So(err, ShouldBeNil)

		err = dynamoWrapper.ResetTable(dynamoWrapper.ImageMetaTablename)
		So(err, ShouldBeNil)

		RunParseStorageTests(rootDir, dynamoWrapper, log)
	})
}

func RunParseStorageTests(rootDir string, metaDB mTypes.MetaDB, log log.Logger) {
	ctx := context.Background()

	Convey("Push timestamp falls back to the manifest blob storage mod time", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}

		image := CreateRandomImage() //nolint:staticcheck

		err := WriteImageToFileSystem(image, repo, "tag1", storeController)
		So(err, ShouldBeNil)

		// Backdate the manifest blob: after a metaDB loss the real push time is gone,
		// so the storage mod time is the only remaining record of when it was pushed.
		manifestDigest := image.ManifestDescriptor.Digest
		blobPath := imageStore.BlobPath(repo, manifestDigest)
		pushedAt := time.Now().Add(-72 * time.Hour)

		err = os.Chtimes(blobPath, pushedAt, pushedAt)
		So(err, ShouldBeNil)

		parseStarted := time.Now()
		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)

		stats, ok := repoMeta.Statistics[manifestDigest.String()]
		So(ok, ShouldBeTrue)
		So(stats.PushTimestamp, ShouldHappenWithin, time.Minute, pushedAt)
		So(stats.LastPullTimestamp, ShouldHappenWithin, time.Minute, parseStarted)
		So(stats.DownloadCount, ShouldEqual, 0)
		So(repoMeta.Tags["tag1"].TaggedTimestamp.IsZero(), ShouldBeTrue)
	})

	Convey("Test with simple case", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}
		manifests := []ispec.Manifest{}

		for i := range 3 {
			image := CreateRandomImage() //nolint:staticcheck

			manifests = append(manifests, image.Manifest)

			err := WriteImageToFileSystem(
				image, repo, fmt.Sprintf("tag%d", i), storeController)
			So(err, ShouldBeNil)
		}

		// add fake signature for tag1
		signatureTag, err := signature.GetCosignSignatureTagForManifest(manifests[1])
		So(err, ShouldBeNil)

		manifestBlob, err := json.Marshal(manifests[1])
		So(err, ShouldBeNil)

		signedManifestDigest := godigest.FromBytes(manifestBlob)

		image := CreateRandomImage()

		err = WriteImageToFileSystem(image, repo, signatureTag, storeController)
		So(err, ShouldBeNil)

		// remove tag2 from index.json
		indexPath := path.Join(rootDir, repo, "index.json")
		indexFile, err := os.Open(indexPath)
		So(err, ShouldBeNil)
		buf, err := io.ReadAll(indexFile)
		So(err, ShouldBeNil)

		var index ispec.Index
		if err = json.Unmarshal(buf, &index); err == nil {
			for _, manifest := range index.Manifests {
				if val, ok := manifest.Annotations[ispec.AnnotationRefName]; ok && val == "tag2" {
					delete(manifest.Annotations, ispec.AnnotationRefName)

					break
				}
			}
		}

		buf, err = json.Marshal(index)
		So(err, ShouldBeNil)

		err = os.WriteFile(indexPath, buf, 0o600)
		So(err, ShouldBeNil)

		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repos, err := metaDB.GetMultipleRepoMeta(ctx,
			func(repoMeta mTypes.RepoMeta) bool { return true })
		So(err, ShouldBeNil)

		So(len(repos), ShouldEqual, 1)
		So(len(repos[0].Tags), ShouldEqual, 2)

		for tag, descriptor := range repos[0].Tags {
			imageManifestData, err := metaDB.GetFullImageMeta(ctx, repo, tag)
			So(err, ShouldBeNil)

			if descriptor.Digest == signedManifestDigest.String() {
				So(imageManifestData.Signatures, ShouldNotBeEmpty)
			}
		}
	})

	Convey("Accept orphan signatures", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}

		// add an image
		image := CreateRandomImage()

		err := WriteImageToFileSystem(image, repo, "tag1", storeController)
		So(err, ShouldBeNil)

		// add mock cosign signature without pushing the signed image
		image = CreateRandomImage()

		So(err, ShouldBeNil)

		signatureTag, err := signature.GetCosignSignatureTagForManifest(image.Manifest)
		So(err, ShouldBeNil)

		missingImageDigest := image.ManifestDescriptor.Digest

		// get the body of the signature
		signature := CreateRandomImage()

		err = WriteImageToFileSystem(signature, repo, signatureTag, storeController)
		So(err, ShouldBeNil)

		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repos, err := metaDB.GetMultipleRepoMeta(ctx,
			func(repoMeta mTypes.RepoMeta) bool { return true })
		So(err, ShouldBeNil)

		for _, desc := range repos[0].Tags {
			So(desc.Digest, ShouldNotResemble, missingImageDigest.String())
		}

		So(len(repos), ShouldEqual, 1)
		So(repos[0].Tags, ShouldContainKey, "tag1")
		So(repos[0].Tags, ShouldNotContainKey, signatureTag)
		So(repos[0].Signatures, ShouldContainKey, missingImageDigest.String())
	})

	Convey("Detect cosign bundle signatures by artifact type and subject", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}

		signedImage := CreateRandomImage()
		err := WriteImageToFileSystem(signedImage, repo, "signed", storeController)
		So(err, ShouldBeNil)

		bundleSig := CreateMockCosignBundleSignature(signedImage.DescriptorRef())
		err = WriteImageToFileSystem(bundleSig, repo, "bundle-sig", storeController)
		So(err, ShouldBeNil)

		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repos, err := metaDB.GetMultipleRepoMeta(ctx,
			func(repoMeta mTypes.RepoMeta) bool { return true })
		So(err, ShouldBeNil)
		So(repos, ShouldNotBeEmpty)

		repoMeta := repos[0]
		subjectDigest := signedImage.DigestStr()
		So(repoMeta.Signatures, ShouldContainKey, subjectDigest)
		So(repoMeta.Signatures[subjectDigest], ShouldContainKey, zcommon.CosignSignature)
		So(len(repoMeta.Signatures[subjectDigest][zcommon.CosignSignature]), ShouldBeGreaterThan, 0)
	})

	Convey("Index cosign bundle attestations as referrers, not signatures", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}

		signedImage := CreateRandomImage()
		err := WriteImageToFileSystem(signedImage, repo, "signed", storeController)
		So(err, ShouldBeNil)

		bundleSig := CreateMockCosignBundleSignature(signedImage.DescriptorRef())
		err = WriteImageToFileSystem(bundleSig, repo, bundleSig.DigestStr(), storeController)
		So(err, ShouldBeNil)

		attestation := CreateMockCosignBundleAttestation(signedImage.DescriptorRef(), "https://spdx.dev/Document")
		err = WriteImageToFileSystem(attestation, repo, attestation.DigestStr(), storeController)
		So(err, ShouldBeNil)

		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)

		subjectDigest := signedImage.DigestStr()

		// slot 0 of the list is reserved for a legacy .sig signature and stays empty here
		signatureDigests := []string{}

		for _, sigInfo := range repoMeta.Signatures[subjectDigest][zcommon.CosignSignature] {
			if sigInfo.SignatureManifestDigest != "" {
				signatureDigests = append(signatureDigests, sigInfo.SignatureManifestDigest)
			}
		}

		So(signatureDigests, ShouldResemble, []string{bundleSig.DigestStr()})

		So(repoMeta.Referrers[subjectDigest], ShouldHaveLength, 1)
		referrer := repoMeta.Referrers[subjectDigest][0]
		So(referrer.Digest, ShouldEqual, attestation.DigestStr())
		So(referrer.ArtifactType, ShouldEqual, zcommon.ArtifactTypeCosignBundle)
		So(referrer.Annotations[zcommon.CosignBundlePredicateTypeAnnotation], ShouldEqual, "https://spdx.dev/Document")
	})

	Convey("Check statistics after load", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}
		// add an image
		image := CreateRandomImage() //nolint:staticcheck

		err := WriteImageToFileSystem(image, repo, "tag", storeController)
		So(err, ShouldBeNil)

		err = metaDB.SetRepoReference(ctx, repo, "tag", image.AsImageMeta())
		So(err, ShouldBeNil)

		err = metaDB.IncrementRepoStars(repo)
		So(err, ShouldBeNil)
		err = metaDB.UpdateStatsOnDownload(repo, "tag")
		So(err, ShouldBeNil)
		err = metaDB.UpdateStatsOnDownload(repo, "tag")
		So(err, ShouldBeNil)
		err = metaDB.UpdateStatsOnDownload(repo, "tag")
		So(err, ShouldBeNil)

		repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)

		So(repoMeta.Statistics[image.DigestStr()].DownloadCount, ShouldEqual, 3)
		So(repoMeta.StarCount, ShouldEqual, 1)
		So(time.Now(), ShouldHappenAfter, repoMeta.Statistics[image.DigestStr()].LastPullTimestamp)

		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)

		So(repoMeta.Statistics[image.DigestStr()].DownloadCount, ShouldEqual, 3)
		So(repoMeta.StarCount, ShouldEqual, 1)
	})

	Convey("preserve TaggedTimestamp during ParseRepo", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}

		// Create images with tags
		for i := range 2 {
			image := CreateRandomImage() //nolint:staticcheck

			err := WriteImageToFileSystem(
				image, repo, fmt.Sprintf("tag%d", i), storeController)
			So(err, ShouldBeNil)

			// a tag first seen by a re-parse has no TaggedTimestamp, so record a live push
			err = metaDB.SetRepoReference(ctx, repo, fmt.Sprintf("tag%d", i), image.AsImageMeta())
			So(err, ShouldBeNil)
		}

		// Initial parse to set up metadata
		err := meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		// Get initial TaggedTimestamp values
		repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(repoMeta.Tags, ShouldContainKey, "tag0")
		So(repoMeta.Tags, ShouldContainKey, "tag1")

		tag0Timestamp := repoMeta.Tags["tag0"].TaggedTimestamp
		tag1Timestamp := repoMeta.Tags["tag1"].TaggedTimestamp

		// Verify timestamps are not zero
		So(tag0Timestamp.IsZero(), ShouldBeFalse)
		So(tag1Timestamp.IsZero(), ShouldBeFalse)

		// Re-parse the storage (simulating service restart)
		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		// Verify TaggedTimestamp values are preserved
		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(repoMeta.Tags, ShouldContainKey, "tag0")
		So(repoMeta.Tags, ShouldContainKey, "tag1")
		So(repoMeta.Tags["tag0"].TaggedTimestamp, ShouldEqual, tag0Timestamp)
		So(repoMeta.Tags["tag1"].TaggedTimestamp, ShouldEqual, tag1Timestamp)
	})

	// make sure pushTimestamp is always populated to not interfere with retention logic
	Convey("Always update pushTimestamp if its value is 0(time.Time{})", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}
		// add an image
		image := CreateRandomImage() //nolint:staticcheck

		err := WriteImageToFileSystem(image, repo, "tag", storeController)
		So(err, ShouldBeNil)

		err = metaDB.SetRepoReference(ctx, repo, "tag", image.AsImageMeta())
		So(err, ShouldBeNil)

		err = metaDB.UpdateStatsOnDownload(repo, "tag")
		So(err, ShouldBeNil)

		repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)

		So(repoMeta.Statistics[image.DigestStr()].DownloadCount, ShouldEqual, 1)
		So(time.Now(), ShouldHappenAfter, repoMeta.Statistics[image.DigestStr()].LastPullTimestamp)
		So(time.Now(), ShouldHappenAfter, repoMeta.Statistics[image.DigestStr()].PushTimestamp)

		// update statistics (simulate that a metaDB has statistics, but pushTimestamp is 0)
		stats := repoMeta.Statistics[image.DigestStr()]
		oldPushTimestamp := stats.PushTimestamp
		stats.PushTimestamp = time.Time{}
		repoMeta.Statistics[image.DigestStr()] = stats

		err = metaDB.SetRepoMeta(repo, repoMeta)
		So(err, ShouldBeNil)

		// metaDB should detect that pushTimestamp is 0 and repopulate it
		// (from the manifest blob's storage mod time, so close to the original push).
		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)

		So(repoMeta.Statistics[image.DigestStr()].DownloadCount, ShouldEqual, 1)
		So(repoMeta.DownloadCount, ShouldEqual, 1)
		So(repoMeta.Statistics[image.DigestStr()].PushTimestamp, ShouldHappenWithin, time.Minute, oldPushTimestamp)
	})

	Convey("Parse 2 times and check correct update of the metaDB for modified and deleted repos", func() {
		storeController := ociutils.GetDefaultStoreController(rootDir, log)

		notModifiedRepo := "not-modified-repo"
		modifiedAddImageRepo := "modified-add-image-repo"
		modifiedRemoveImageRepo := "modified-remove-image-repo"
		deletedRepo := "deleted-repo"
		addedRepo := "added-repo"
		tag := "tag"
		tag2 := "tag2"
		newTag := "newTag"

		image := CreateRandomImage()

		err := WriteImageToFileSystem(image, notModifiedRepo, tag, storeController)
		So(err, ShouldBeNil)
		err = WriteImageToFileSystem(image, modifiedAddImageRepo, tag, storeController)
		So(err, ShouldBeNil)

		err = WriteImageToFileSystem(image, modifiedRemoveImageRepo, tag, storeController)
		So(err, ShouldBeNil)
		err = WriteImageToFileSystem(image, modifiedRemoveImageRepo, tag2, storeController)
		So(err, ShouldBeNil)

		err = WriteImageToFileSystem(image, deletedRepo, tag, storeController)
		So(err, ShouldBeNil)

		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repoMetaList, err := metaDB.SearchRepos(ctx, "")
		So(err, ShouldBeNil)
		So(len(repoMetaList), ShouldEqual, 4)

		repoNames := tcommon.AccumulateField(repoMetaList, func(rm mTypes.RepoMeta) string { return rm.Name })
		So(repoNames, ShouldContain, notModifiedRepo)
		So(repoNames, ShouldContain, modifiedAddImageRepo)
		So(repoNames, ShouldContain, modifiedRemoveImageRepo)
		So(repoNames, ShouldContain, deletedRepo)

		time.Sleep(time.Second)

		// Update the storage

		err = WriteImageToFileSystem(image, modifiedAddImageRepo, newTag, storeController)
		So(err, ShouldBeNil)

		err = storeController.GetDefaultImageStore().DeleteImageManifest(
			context.Background(), modifiedRemoveImageRepo, tag2, false)
		So(err, ShouldBeNil)

		err = os.RemoveAll(filepath.Join(rootDir, deletedRepo))
		So(err, ShouldBeNil)

		err = WriteImageToFileSystem(image, addedRepo, tag, storeController)
		So(err, ShouldBeNil)

		// Parse again
		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		repoMetaList, err = metaDB.SearchRepos(ctx, "")
		So(err, ShouldBeNil)
		So(len(repoMetaList), ShouldEqual, 4)

		repoNames = tcommon.AccumulateField(repoMetaList, func(rm mTypes.RepoMeta) string { return rm.Name })
		So(repoNames, ShouldContain, notModifiedRepo)
		So(repoNames, ShouldContain, modifiedAddImageRepo)
		So(repoNames, ShouldContain, modifiedRemoveImageRepo)
		So(repoNames, ShouldNotContain, deletedRepo)
		So(repoNames, ShouldContain, addedRepo)

		repoMeta, err := metaDB.GetRepoMeta(ctx, modifiedAddImageRepo)
		So(err, ShouldBeNil)

		So(repoMeta.Tags, ShouldContainKey, tag)
		So(repoMeta.Tags, ShouldContainKey, newTag)

		repoMeta, err = metaDB.GetRepoMeta(ctx, modifiedRemoveImageRepo)
		So(err, ShouldBeNil)

		So(repoMeta.Tags, ShouldContainKey, tag)
		So(repoMeta.Tags, ShouldNotContainKey, tag2)
	})

	Convey("Test no duplicate repos with substores and nested repo names", func() {
		// Create nested directories - substore is a subdirectory of default store
		defaultStoreDir := rootDir
		substoreDir := filepath.Join(rootDir, "a")

		defaultStore := local.NewImageStore(defaultStoreDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)
		substore := local.NewImageStore(substoreDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{
			DefaultStore: defaultStore,
			SubStore: map[string]storageTypes.ImageStore{
				"/a": substore,
			},
		}

		// Create a repo in default store (regular repo name, no route prefix)
		defaultRepo := "repo-in-default"
		image1 := CreateRandomImage()
		err := WriteImageToFileSystem(image1, defaultRepo, "tag1", storeController)
		So(err, ShouldBeNil)

		// Create repos in substore (these will be returned by substore.GetRepositories())
		// Repos in substore should have the "a" prefix to match the substore route
		substoreRepo1 := "a/repo-in-substore-1"
		substoreRepo2 := "a/repo-in-substore-2"
		image2 := CreateRandomImage()
		err = WriteImageToFileSystem(image2, substoreRepo1, "tag1", storeController)
		So(err, ShouldBeNil)
		image3 := CreateRandomImage()
		err = WriteImageToFileSystem(image3, substoreRepo2, "tag1", storeController)
		So(err, ShouldBeNil)

		// Parse storage
		err = meta.ParseStorage(metaDB, storeController, log)
		So(err, ShouldBeNil)

		// Get all repos from metaDB
		repoMetaList, err := metaDB.SearchRepos(ctx, "")
		So(err, ShouldBeNil)

		// Collect all repo names and count occurrences
		repoNames := make(map[string]int)
		for _, repoMeta := range repoMetaList {
			repoNames[repoMeta.Name]++
		}

		// Verify expected repos are present
		// Substore repos are processed first (with "a/" prefix), then default store repos
		expectedRepos := []string{substoreRepo1, substoreRepo2, defaultRepo}
		for _, expectedRepo := range expectedRepos {
			So(repoNames, ShouldContainKey, expectedRepo)
		}

		// Verify no duplicates - each repo should appear exactly once
		for _, count := range repoNames {
			So(count, ShouldEqual, 1)
		}

		// Verify total count - should be 3 repos:
		// - substoreRepo1, substoreRepo2 (from substore with "a/" prefix)
		// - defaultRepo (from default store, no prefix)
		So(len(repoMetaList), ShouldEqual, 3)
	})

	Convey("ParseStorage repairs incomplete metadata even when it is newer than the index", func() {
		repoName := "incomplete-meta"
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imageStore}
		missing := CreateRandomImage()
		untagged := CreateRandomImage()
		present := CreateRandomImage()
		signatureImage := CreateRandomImage()
		referrer := CreateRandomImage()
		signatureTag, err := signature.GetCosignSignatureTagForManifest(present.Manifest)
		So(err, ShouldBeNil)

		referrerTag := "sha256-" + referrer.Digest().Encoded()

		So(WriteImageToFileSystem(missing, repoName, "missing", storeController), ShouldBeNil)
		So(WriteImageToFileSystem(untagged, repoName, untagged.DigestStr(), storeController), ShouldBeNil)
		So(WriteImageToFileSystem(present, repoName, "present", storeController), ShouldBeNil)
		So(WriteImageToFileSystem(signatureImage, repoName, signatureTag, storeController), ShouldBeNil)
		So(WriteImageToFileSystem(referrer, repoName, referrerTag, storeController), ShouldBeNil)

		// Backdate the index so the timestamp comparison does not depend on filesystem precision.
		indexPath := filepath.Join(rootDir, repoName, ispec.ImageIndexFile)
		oldTime := time.Now().Add(-time.Hour)
		So(os.Chtimes(indexPath, oldTime, oldTime), ShouldBeNil)

		// Only the last push reached the metaDB. It still has a newer timestamp than storage.
		So(metaDB.SetRepoReference(ctx, repoName, "present", present.AsImageMeta()), ShouldBeNil)
		So(metaDB.UpdateStatsOnDownload(repoName, "present"), ShouldBeNil)
		_, _, indexTime, err := imageStore.StatIndex(repoName)
		So(err, ShouldBeNil)
		So(metaDB.GetRepoLastUpdated(repoName), ShouldHappenAfter, indexTime)

		So(meta.ParseStorage(metaDB, storeController, log), ShouldBeNil) //nolint: contextcheck

		repoMeta, err := metaDB.GetRepoMeta(ctx, repoName)
		So(err, ShouldBeNil)
		So(repoMeta.Tags["missing"].Digest, ShouldEqual, missing.DigestStr())
		So(repoMeta.Statistics, ShouldContainKey, missing.DigestStr())
		So(repoMeta.Statistics, ShouldContainKey, untagged.DigestStr())
		So(repoMeta.Statistics[present.DigestStr()].DownloadCount, ShouldEqual, 1)
		So(repoMeta.Signatures[present.DigestStr()][meta.CosignType], ShouldHaveLength, 1)
		So(repoMeta.Tags[referrerTag].Digest, ShouldEqual, referrer.DigestStr())

		// Once the metadata covers the index, the next walk leaves it alone.
		lastUpdated := metaDB.GetRepoLastUpdated(repoName)
		So(meta.ParseStorage(metaDB, storeController, log), ShouldBeNil) //nolint: contextcheck
		So(metaDB.GetRepoLastUpdated(repoName), ShouldEqual, lastUpdated)
	})

	Convey("ParseStorage restores an ordinary tag of a legacy cosign blob", func() {
		repoName := "legacy-alias"
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imageStore}
		present := CreateRandomImage()
		signatureImage := CreateRandomImage()
		signatureTag, err := signature.GetCosignSignatureTagForManifest(present.Manifest)
		So(err, ShouldBeNil)

		So(WriteImageToFileSystem(present, repoName, "present", storeController), ShouldBeNil)
		So(WriteImageToFileSystem(signatureImage, repoName, signatureTag, storeController), ShouldBeNil)
		So(WriteImageToFileSystem(signatureImage, repoName, "alias", storeController), ShouldBeNil)

		indexPath := filepath.Join(rootDir, repoName, ispec.ImageIndexFile)
		oldTime := time.Now().Add(-time.Hour)
		So(os.Chtimes(indexPath, oldTime, oldTime), ShouldBeNil)

		// The .sig entry was recorded and the ordinary alias of the same blob was not.
		So(metaDB.SetRepoReference(ctx, repoName, "present", present.AsImageMeta()), ShouldBeNil)
		So(metaDB.AddManifestSignature(repoName, present.Digest(), mTypes.SignatureMetadata{
			SignatureType:   meta.CosignType,
			SignatureDigest: signatureImage.DigestStr(),
			SignatureTag:    signatureTag,
		}), ShouldBeNil)

		So(meta.ParseStorage(metaDB, storeController, log), ShouldBeNil) //nolint: contextcheck

		repoMeta, err := metaDB.GetRepoMeta(ctx, repoName)
		So(err, ShouldBeNil)
		So(repoMeta.Tags["alias"].Digest, ShouldEqual, signatureImage.DigestStr())
		So(repoMeta.Statistics, ShouldContainKey, signatureImage.DigestStr())
		So(repoMeta.Tags["present"].Digest, ShouldEqual, present.DigestStr())

		lastUpdated := metaDB.GetRepoLastUpdated(repoName)
		So(meta.ParseStorage(metaDB, storeController, log), ShouldBeNil) //nolint: contextcheck
		So(metaDB.GetRepoLastUpdated(repoName), ShouldEqual, lastUpdated)
	})

	Convey("ParseStorage leaves a subject-based signature that has no statistics", func() {
		repoName := "subject-signature"
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imageStore}
		app := CreateRandomImage()
		sig := CreateRandomImage()

		So(WriteImageToFileSystem(app, repoName, "app", storeController), ShouldBeNil)
		So(WriteImageToFileSystem(sig, repoName, "notation", storeController), ShouldBeNil)

		indexPath := filepath.Join(rootDir, repoName, ispec.ImageIndexFile)
		oldTime := time.Now().Add(-time.Hour)
		So(os.Chtimes(indexPath, oldTime, oldTime), ShouldBeNil)

		So(metaDB.SetRepoReference(ctx, repoName, "app", app.AsImageMeta()), ShouldBeNil)
		So(metaDB.AddManifestSignature(repoName, app.Digest(), mTypes.SignatureMetadata{
			SignatureType:   meta.NotationType,
			SignatureDigest: sig.DigestStr(),
			SignatureTag:    "notation",
		}), ShouldBeNil)

		lastUpdated := metaDB.GetRepoLastUpdated(repoName)
		So(meta.ParseStorage(metaDB, storeController, log), ShouldBeNil) //nolint: contextcheck
		So(metaDB.GetRepoLastUpdated(repoName), ShouldEqual, lastUpdated)

		repoMeta, err := metaDB.GetRepoMeta(ctx, repoName)
		So(err, ShouldBeNil)
		So(repoMeta.Tags["app"].Digest, ShouldEqual, app.DigestStr())
		So(repoMeta.Tags, ShouldNotContainKey, "notation")
		So(repoMeta.Statistics, ShouldNotContainKey, sig.DigestStr())
	})

	Convey("ParseStorage does not rewrite a repo whose only gap is a missing manifest blob", func() {
		repoName := "missing-blob"
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imageStore}
		kept := CreateRandomImage()
		gone := CreateRandomImage()

		So(WriteImageToFileSystem(kept, repoName, "kept", storeController), ShouldBeNil)
		So(WriteImageToFileSystem(gone, repoName, "gone", storeController), ShouldBeNil)

		blobPath := imageStore.BlobPath(repoName, gone.ManifestDescriptor.Digest)
		blob, err := os.ReadFile(blobPath)
		So(err, ShouldBeNil)
		So(os.Remove(blobPath), ShouldBeNil)

		indexPath := filepath.Join(rootDir, repoName, ispec.ImageIndexFile)
		oldTime := time.Now().Add(-time.Hour)
		So(os.Chtimes(indexPath, oldTime, oldTime), ShouldBeNil)

		So(metaDB.SetRepoReference(ctx, repoName, "kept", kept.AsImageMeta()), ShouldBeNil)
		_, _, indexTime, err := imageStore.StatIndex(repoName)
		So(err, ShouldBeNil)
		So(metaDB.GetRepoLastUpdated(repoName), ShouldHappenAfter, indexTime)

		lastUpdated := metaDB.GetRepoLastUpdated(repoName)
		So(meta.ParseStorage(metaDB, storeController, log), ShouldBeNil) //nolint: contextcheck
		So(meta.ParseStorage(metaDB, storeController, log), ShouldBeNil) //nolint: contextcheck
		So(metaDB.GetRepoLastUpdated(repoName), ShouldEqual, lastUpdated)

		repoMeta, err := metaDB.GetRepoMeta(ctx, repoName)
		So(err, ShouldBeNil)
		So(repoMeta.Tags["kept"].Digest, ShouldEqual, kept.DigestStr())
		So(repoMeta.Statistics, ShouldNotContainKey, gone.DigestStr())

		// The blob is visible again on the next walk, so the missing tag is recovered.
		_, _, err = imageStore.FullBlobUpload(ctx, repoName, bytes.NewReader(blob), gone.ManifestDescriptor.Digest)
		So(err, ShouldBeNil)
		So(meta.ParseStorage(metaDB, storeController, log), ShouldBeNil) //nolint: contextcheck

		repoMeta, err = metaDB.GetRepoMeta(ctx, repoName)
		So(err, ShouldBeNil)
		So(repoMeta.Tags["gone"].Digest, ShouldEqual, gone.DigestStr())
		So(repoMeta.Statistics, ShouldContainKey, gone.DigestStr())
	})

	Convey("ParseStorage should parse repos without metadata", func() {
		imageStore := local.NewImageStore(rootDir, false, false,
			log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		storeController := storage.StoreController{DefaultStore: imageStore}

		// Create a repo in storage
		testRepo := "repo-without-metadata"

		// Ensure repo doesn't exist in metadata (clean up from previous test runs if needed)
		err := metaDB.DeleteRepoMeta(testRepo)
		So(err, ShouldBeNil)

		// Verify GetRepoLastUpdated returns zero (repo doesn't exist in metadata)
		metaLastUpdated := metaDB.GetRepoLastUpdated(testRepo)
		So(metaLastUpdated.IsZero(), ShouldBeTrue)

		image := CreateRandomImage()

		err = WriteImageToFileSystem(image, testRepo, "tag1", storeController)
		So(err, ShouldBeNil)

		// Verify repo still doesn't exist in metadata (GetRepoMeta should return ErrRepoMetaNotFound)
		_, err = metaDB.GetRepoMeta(ctx, testRepo)
		So(err, ShouldNotBeNil)
		So(errors.Is(err, zerr.ErrRepoMetaNotFound), ShouldBeTrue)

		// Verify GetRepoLastUpdated still returns zero
		metaLastUpdated = metaDB.GetRepoLastUpdated(testRepo)
		So(metaLastUpdated.IsZero(), ShouldBeTrue)

		// Parse storage - repos without metadata (zero time) are always parsed
		// Note: This behavior is the same with or without the !metaLastUpdated.IsZero() guard
		// because storageLastUpdated.Before(time.Time{}) is always false for valid timestamps
		err = meta.ParseStorage(metaDB, storeController, log) //nolint: contextcheck
		So(err, ShouldBeNil)

		// Verify repo metadata was created
		repoMeta, err := metaDB.GetRepoMeta(ctx, testRepo)
		So(err, ShouldBeNil)
		So(repoMeta.Name, ShouldEqual, testRepo)
		So(repoMeta.Tags, ShouldContainKey, "tag1")

		// Verify GetRepoLastUpdated now returns a non-zero time
		metaLastUpdated = metaDB.GetRepoLastUpdated(testRepo)
		So(metaLastUpdated.IsZero(), ShouldBeFalse)
	})
}

func TestGetSignatureLayersInfo(t *testing.T) {
	Convey("wrong signature type", t, func() {
		layers, err := meta.GetSignatureLayersInfo("repo", "tag", "123", "wrong signature type", []byte{},
			mocks.MockedImageStore{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(layers, ShouldBeEmpty)
	})

	Convey("notation index", t, func() {
		notationIndex := ispec.Index{
			MediaType: ispec.MediaTypeImageIndex,
		}

		notationIndexBlob, err := json.Marshal(notationIndex)
		So(err, ShouldBeNil)
		layers, err := meta.GetSignatureLayersInfo("repo", "tag", "123", zcommon.NotationSignature, notationIndexBlob,
			mocks.MockedImageStore{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(layers, ShouldBeEmpty)
	})

	Convey("signature layer missing from storage", t, func() {
		mockImageStore := mocks.MockedImageStore{}
		mockImageStore.StatBlobFn = func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
			return false, -1, time.Time{}, errMetaTestInjected
		}
		image := CreateRandomImage()

		layers, err := meta.GetSignatureLayersInfo("repo", "tag", "123", zcommon.CosignSignature,
			image.ManifestDescriptor.Data, mockImageStore, log.NewTestLogger())
		So(err, ShouldNotBeNil)
		So(layers, ShouldBeEmpty)
	})

	Convey("notation len(manifestContent.Layers) != 1", t, func() {
		mockImageStore := mocks.MockedImageStore{}
		image := CreateImageWith().RandomLayers(3, 10).RandomConfig().Build()

		layers, err := meta.GetSignatureLayersInfo("repo", "tag", "123", zcommon.NotationSignature,
			image.ManifestDescriptor.Data, mockImageStore, log.NewTestLogger())
		So(err, ShouldNotBeNil)
		So(layers, ShouldBeEmpty)
	})

	Convey("notation signature layer missing from storage", t, func() {
		mockImageStore := mocks.MockedImageStore{}
		mockImageStore.StatBlobFn = func(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
			return false, -1, time.Time{}, errMetaTestInjected
		}
		image := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()

		layers, err := meta.GetSignatureLayersInfo("repo", "tag", "123", zcommon.NotationSignature,
			image.ManifestDescriptor.Data, mockImageStore, log.NewTestLogger())
		So(err, ShouldNotBeNil)
		So(layers, ShouldBeEmpty)
	})

	Convey("signature layers are recorded by digest, their content stays in storage", t, func() {
		mockImageStore := mocks.MockedImageStore{
			GetBlobContentFn: func(repo string, digest godigest.Digest) ([]byte, error) {
				return nil, errMetaTestInjected
			},
		}
		image := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()

		layers, err := meta.GetSignatureLayersInfo("repo", "tag", "123", zcommon.CosignSignature,
			image.ManifestDescriptor.Data, mockImageStore, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(layers, ShouldHaveLength, 1)
		So(layers[0].LayerDigest, ShouldEqual, image.Manifest.Layers[0].Digest.String())
	})

	Convey("error while unmarshaling manifest content", t, func() {
		_, err := meta.GetSignatureLayersInfo("repo", "tag", "123", zcommon.CosignSignature, []byte("bad manifest"),
			mocks.MockedImageStore{}, log.NewTestLogger())
		So(err, ShouldNotBeNil)

		_, err = meta.GetSignatureLayersInfo("repo", "tag", "123", zcommon.NotationSignature, []byte("bad manifest"),
			mocks.MockedImageStore{}, log.NewTestLogger())
		So(err, ShouldNotBeNil)
	})
}
