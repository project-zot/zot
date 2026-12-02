package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	testimage "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

var errParseInternal = errors.New("parse internal test error")

func indexBlobFor(digest godigest.Digest, tag string) []byte {
	blob, err := json.Marshal(ispec.Index{
		MediaType: ispec.MediaTypeImageIndex,
		Manifests: []ispec.Descriptor{{
			MediaType:   ispec.MediaTypeImageManifest,
			Digest:      digest,
			Annotations: map[string]string{ispec.AnnotationRefName: tag},
		}},
	})
	if err != nil {
		panic("image index should always be marshable")
	}

	return blob
}

func TestParseStatsComplete(t *testing.T) {
	Convey("parseStats.complete is true only with no failed or partial repos", t, func() {
		So(parseStats{}.complete(), ShouldBeTrue)
		So(parseStats{failedRepos: 1}.complete(), ShouldBeFalse)
		So(parseStats{partialRepos: 1}.complete(), ShouldBeFalse)
		So(parseStats{failedRepos: 2, partialRepos: 3}.complete(), ShouldBeFalse)
	})
}

func TestFastRestartStamp(t *testing.T) {
	Convey("FastRestartStamp joins the binary version and storage fingerprint", t, func() {
		So(FastRestartStamp("v2.3.4+abc123", "deadbeef"), ShouldEqual, "v2.3.4+abc123|deadbeef")
	})

	Convey("FastRestartStamp returns empty when the binary version is empty", t, func() {
		So(FastRestartStamp("", "deadbeef"), ShouldEqual, "")
	})

	Convey("FastRestartStamp returns empty when the storage fingerprint is empty", t, func() {
		So(FastRestartStamp("v2.3.4+abc123", ""), ShouldEqual, "")
	})
}

func TestIsSignatureCosignTag(t *testing.T) {
	Convey("isSignature handles cosign-style tags safely", t, func() {
		manifest := ispec.Manifest{}

		Convey("a short tag matching the cosign regex does not panic and is not a signature", func() {
			ok, sigType, digest := isSignature("sha256-abc.sig", manifest)
			So(ok, ShouldBeFalse)
			So(sigType, ShouldBeEmpty)
			So(digest, ShouldBeEmpty)
		})

		Convey("a tag with a non-hex digest of the right length is not a signature", func() {
			nonHex := ""
			for range 64 {
				nonHex += "z"
			}
			ok, _, _ := isSignature("sha256-"+nonHex+".sig", manifest)
			So(ok, ShouldBeFalse)
		})

		Convey("a well-formed cosign tag is recognized as a signature", func() {
			signed := godigest.FromString("signed-image")
			tag := "sha256-" + signed.Encoded() + ".sig"
			ok, sigType, digest := isSignature(tag, manifest)
			So(ok, ShouldBeTrue)
			So(sigType, ShouldEqual, CosignType)
			So(digest, ShouldEqual, signed)
		})
	})
}

func TestParseStorageStats(t *testing.T) {
	logger := log.NewTestLogger()

	// A valid image whose manifest + config blobs parse cleanly through ParseRepo.
	validImage := testimage.CreateRandomImage()

	manifestBlob, err := json.Marshal(validImage.Manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	configBlob, err := json.Marshal(validImage.Config)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	goodDigest := godigest.FromString("good-manifest")
	missingDigest := godigest.FromString("missing-manifest")

	// blobFor maps the descriptor digests our mocked index references back to the
	// valid image blobs, anything else is reported as a missing blob.
	blobFor := func(_ string, digest godigest.Digest) ([]byte, error) {
		switch digest {
		case goodDigest:
			return manifestBlob, nil
		case validImage.ConfigDescriptor.Digest:
			return configBlob, nil
		default:
			return nil, zerr.ErrBlobNotFound
		}
	}

	metaDB := mocks.MetaDBMock{
		SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error { return nil },
	}

	Convey("a fully-parsed repo yields a complete parseStats", t, func() {
		store := storage.StoreController{DefaultStore: mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) { return []string{"goodrepo"}, nil },
			GetIndexContentFn: func(string) ([]byte, error) { return indexBlobFor(goodDigest, "gtag"), nil },
			GetBlobContentFn:  blobFor,
		}}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.failedRepos, ShouldEqual, 0)
		So(stats.partialRepos, ShouldEqual, 0)
		So(stats.complete(), ShouldBeTrue)
	})

	Convey("failed and partial repos are counted independently", t, func() {
		store := storage.StoreController{DefaultStore: mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) {
				return []string{"failrepo", "partialrepo", "goodrepo"}, nil
			},
			StatIndexFn: func(repo string) (bool, int64, time.Time, error) {
				if repo == "failrepo" {
					return false, 0, time.Time{}, errParseInternal
				}

				return true, 0, time.Time{}, nil
			},
			GetIndexContentFn: func(repo string) ([]byte, error) {
				if repo == "partialrepo" {
					return indexBlobFor(missingDigest, "ptag"), nil
				}

				return indexBlobFor(goodDigest, "gtag"), nil
			},
			GetBlobContentFn: blobFor,
		}}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.failedRepos, ShouldEqual, 1)
		So(stats.partialRepos, ShouldEqual, 1)
		So(stats.complete(), ShouldBeFalse)
	})
}

func TestParseStorageParallel(t *testing.T) {
	logger := log.NewTestLogger()

	validImage := testimage.CreateRandomImage()

	manifestBlob, err := json.Marshal(validImage.Manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	configBlob, err := json.Marshal(validImage.Config)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	manifestDigest := godigest.FromString("manifest")

	blobFor := func(_ string, digest godigest.Digest) ([]byte, error) {
		switch digest {
		case manifestDigest:
			return manifestBlob, nil
		case validImage.ConfigDescriptor.Digest:
			return configBlob, nil
		default:
			return nil, zerr.ErrBlobNotFound
		}
	}

	reposNamed := func(count int) []string {
		repos := make([]string, 0, count)
		for i := range count {
			repos = append(repos, fmt.Sprintf("repo%d", i))
		}

		return repos
	}

	// recordingMetaDB stores the name of every repo it gets an image for in parsedRepos.
	recordingMetaDB := func(parsedRepos *sync.Map) mocks.MetaDBMock {
		return mocks.MetaDBMock{
			SetRepoReferenceFn: func(_ context.Context, repo string, _ string, _ mTypes.ImageMeta) error {
				parsedRepos.Store(repo, struct{}{})

				return nil
			},
		}
	}

	Convey("repos are parsed concurrently", t, func() {
		repos := reposNamed(parseStorageWorkers)

		var parsedRepos sync.Map

		metaDB := recordingMetaDB(&parsedRepos)

		// Every StatIndex call waits until all repos have reached StatIndex, which only
		// happens when they are parsed concurrently. A serial walk times out on each repo.
		var arrived sync.WaitGroup

		arrived.Add(len(repos))

		allArrived := make(chan struct{})

		go func() {
			arrived.Wait()
			close(allArrived)
		}()

		store := storage.StoreController{DefaultStore: mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) { return repos, nil },
			StatIndexFn: func(string) (bool, int64, time.Time, error) {
				arrived.Done()

				select {
				case <-allArrived:
					return true, 0, time.Time{}, nil
				case <-time.After(5 * time.Second):
					return false, 0, time.Time{}, errParseInternal
				}
			},
			GetIndexContentFn: func(string) ([]byte, error) { return indexBlobFor(manifestDigest, "tag"), nil },
			GetBlobContentFn:  blobFor,
		}}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.complete(), ShouldBeTrue)

		for _, repo := range repos {
			_, ok := parsedRepos.Load(repo)
			So(ok, ShouldBeTrue)
		}
	})

	Convey("no more than parseStorageWorkers repos are parsed at once", t, func() {
		repos := reposNamed(3 * parseStorageWorkers)

		var parsedRepos sync.Map

		metaDB := recordingMetaDB(&parsedRepos)

		var inFlight, maxInFlight atomic.Int32

		store := storage.StoreController{DefaultStore: mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) { return repos, nil },
			StatIndexFn: func(string) (bool, int64, time.Time, error) {
				current := inFlight.Add(1)
				defer inFlight.Add(-1)

				for {
					seen := maxInFlight.Load()
					if current <= seen || maxInFlight.CompareAndSwap(seen, current) {
						break
					}
				}

				time.Sleep(10 * time.Millisecond)

				return true, 0, time.Time{}, nil
			},
			GetIndexContentFn: func(string) ([]byte, error) { return indexBlobFor(manifestDigest, "tag"), nil },
			GetBlobContentFn:  blobFor,
		}}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.complete(), ShouldBeTrue)
		So(maxInFlight.Load(), ShouldBeGreaterThan, 1)
		So(maxInFlight.Load(), ShouldBeLessThanOrEqualTo, parseStorageWorkers)

		for _, repo := range repos {
			_, ok := parsedRepos.Load(repo)
			So(ok, ShouldBeTrue)
		}
	})
}

func TestMetadataCoverageCheck(t *testing.T) {
	logger := log.NewTestLogger()
	indexTime := time.Now().Add(-time.Hour)
	present := godigest.FromString("present")
	referrerDigest := godigest.FromString("referrer")
	referrerTag := "sha256-" + referrerDigest.Encoded()

	manifests := []ispec.Descriptor{
		{
			MediaType:   ispec.MediaTypeImageManifest,
			Digest:      present,
			Annotations: map[string]string{ispec.AnnotationRefName: "present"},
		},
		{
			MediaType:   ispec.MediaTypeImageManifest,
			Digest:      referrerDigest,
			Annotations: map[string]string{ispec.AnnotationRefName: referrerTag},
		},
		{
			MediaType:   "application/vnd.example.widget",
			Digest:      godigest.FromString("widget"),
			Annotations: map[string]string{ispec.AnnotationRefName: "widget"},
		},
	}

	indexBlob, err := json.Marshal(ispec.Index{MediaType: ispec.MediaTypeImageIndex, Manifests: manifests})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	coveredMeta := mTypes.RepoMeta{
		Tags: map[mTypes.Tag]mTypes.Descriptor{
			"present":   {Digest: present.String()},
			referrerTag: {Digest: referrerDigest.String()},
		},
		Statistics: map[mTypes.ImageDigest]mTypes.DescriptorStatistics{
			present.String():        {DownloadCount: 1},
			referrerDigest.String(): {DownloadCount: 0},
		},
	}

	newerStore := func(statBlob func(string, godigest.Digest) (bool, int64, time.Time, error)) mocks.MockedImageStore {
		return mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) { return []string{"repo"}, nil },
			StatIndexFn: func(string) (bool, int64, time.Time, error) {
				return true, 0, indexTime, nil
			},
			GetIndexContentFn: func(string) ([]byte, error) { return indexBlob, nil },
			GetBlobContentFn: func(string, godigest.Digest) ([]byte, error) {
				return json.Marshal(ispec.Manifest{
					SchemaVersion: 2,
					MediaType:     ispec.MediaTypeImageManifest,
					Config: ispec.Descriptor{
						MediaType: "application/vnd.example.config",
						Digest:    godigest.FromString("config"),
						Size:      1,
					},
				})
			},
			StatBlobFn: statBlob,
		}
	}

	Convey("a covered repo is not rewritten when a digest-named tag and a non-image descriptor are present", t, func() {
		reset := false
		store := storage.StoreController{DefaultStore: newerStore(func(string, godigest.Digest) (bool, int64, time.Time, error) {
			return true, 0, time.Time{}, nil
		})}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return coveredMeta, nil
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.complete(), ShouldBeTrue)
		So(reset, ShouldBeFalse)
	})

	Convey("GetRepoMeta errors other than not-found leave the repo unparsed", t, func() {
		reset := false
		store := storage.StoreController{DefaultStore: newerStore(nil)}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, errParseInternal
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
			SetFastRestartStampFn: func(string) error {
				t.Fatal("must not stamp when reading repo metadata fails")

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.failedRepos, ShouldEqual, 1)
		So(stats.partialRepos, ShouldEqual, 0)
		So(reset, ShouldBeFalse)

		err = MaybeParseStorage(metaDB, store, false, "stamp", logger)
		So(err, ShouldBeNil)
	})

	Convey("a missing manifest blob does not rewrite a newer repo and stays partial", t, func() {
		reset := false
		store := storage.StoreController{DefaultStore: newerStore(func(string, godigest.Digest) (bool, int64, time.Time, error) {
			return false, 0, time.Time{}, zerr.ErrBlobNotFound
		})}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, nil
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
			SetFastRestartStampFn: func(string) error {
				t.Fatal("must not stamp when a manifest blob is missing")

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.failedRepos, ShouldEqual, 0)
		So(stats.partialRepos, ShouldEqual, 1)
		So(reset, ShouldBeFalse)

		err = MaybeParseStorage(metaDB, store, false, "stamp", logger)
		So(err, ShouldBeNil)
	})

	Convey("a blob stat error other than not-found parses the repo", t, func() {
		reset := false
		imageStore := newerStore(func(string, godigest.Digest) (bool, int64, time.Time, error) {
			return false, 0, time.Time{}, errParseInternal
		})
		imageStore.GetBlobContentFn = func(string, godigest.Digest) ([]byte, error) {
			return nil, zerr.ErrBlobNotFound
		}
		store := storage.StoreController{DefaultStore: imageStore}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, nil
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(reset, ShouldBeTrue)
		So(stats.partialRepos, ShouldEqual, 1)
	})

	Convey("an empty signature digest placeholder does not change coverage", t, func() {
		reset := false
		metaWithPlaceholder := coveredMeta
		metaWithPlaceholder.Signatures = map[mTypes.ImageDigest]mTypes.ManifestSignatures{
			"signed-image": {
				CosignType: []mTypes.SignatureInfo{
					{SignatureManifestDigest: ""},
					{SignatureManifestDigest: godigest.FromString("sig").String()},
				},
			},
		}
		store := storage.StoreController{DefaultStore: newerStore(nil)}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return metaWithPlaceholder, nil
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.complete(), ShouldBeTrue)
		So(reset, ShouldBeFalse)
	})

	Convey("a tag that points at a different digest is parsed again", t, func() {
		reset := false
		stale := coveredMeta
		stale.Tags = map[mTypes.Tag]mTypes.Descriptor{
			"present": {Digest: godigest.FromString("older").String()},
		}
		imageStore := newerStore(func(string, godigest.Digest) (bool, int64, time.Time, error) {
			return true, 0, time.Time{}, nil
		})
		imageStore.GetBlobContentFn = func(string, godigest.Digest) ([]byte, error) {
			return nil, zerr.ErrBlobNotFound
		}
		store := storage.StoreController{DefaultStore: imageStore}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return stale, nil
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(reset, ShouldBeTrue)
		So(stats.partialRepos, ShouldEqual, 1)
	})

	Convey("an image index with statistics is already covered", t, func() {
		reset := false
		indexDigest := godigest.FromString("index")
		indexBlob, err := json.Marshal(ispec.Index{
			MediaType: ispec.MediaTypeImageIndex,
			Manifests: []ispec.Descriptor{{
				MediaType:   ispec.MediaTypeImageIndex,
				Digest:      indexDigest,
				Annotations: map[string]string{ispec.AnnotationRefName: "latest"},
			}},
		})
		So(err, ShouldBeNil)
		store := storage.StoreController{DefaultStore: mocks.MockedImageStore{
			GetRepositoriesFn: func() ([]string, error) { return []string{"repo"}, nil },
			StatIndexFn: func(string) (bool, int64, time.Time, error) {
				return true, 0, indexTime, nil
			},
			GetIndexContentFn: func(string) ([]byte, error) { return indexBlob, nil },
		}}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{
					Tags:       map[mTypes.Tag]mTypes.Descriptor{"latest": {Digest: indexDigest.String()}},
					Statistics: map[mTypes.ImageDigest]mTypes.DescriptorStatistics{indexDigest.String(): {}},
				}, nil
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(stats.complete(), ShouldBeTrue)
		So(reset, ShouldBeFalse)
	})

	Convey("repo metadata that disappeared is parsed", t, func() {
		reset := false
		imageStore := newerStore(nil)
		imageStore.GetBlobContentFn = func(string, godigest.Digest) ([]byte, error) {
			return nil, zerr.ErrBlobNotFound
		}
		store := storage.StoreController{DefaultStore: imageStore}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, zerr.ErrRepoMetaNotFound
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(reset, ShouldBeTrue)
		So(stats.partialRepos, ShouldEqual, 1)
		So(stats.failedRepos, ShouldEqual, 0)
	})

	Convey("a path-not-found stat is a missing blob", t, func() {
		reset := false
		store := storage.StoreController{DefaultStore: newerStore(func(string, godigest.Digest) (bool, int64, time.Time, error) {
			return false, 0, time.Time{}, driver.PathNotFoundError{Path: "blobs/missing"}
		})}
		metaDB := mocks.MetaDBMock{
			GetRepoLastUpdatedFn: func(string) time.Time { return time.Now() },
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, nil
			},
			ResetRepoReferencesFn: func(string, map[string]bool) error {
				reset = true

				return nil
			},
		}

		stats, err := parseStorage(metaDB, store, logger)
		So(err, ShouldBeNil)
		So(reset, ShouldBeFalse)
		So(stats.partialRepos, ShouldEqual, 1)
		So(stats.failedRepos, ShouldEqual, 0)
	})
}
