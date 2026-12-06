package meta_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	syncConstants "zotregistry.dev/zot/v2/pkg/extensions/sync/constants"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/meta"
	"zotregistry.dev/zot/v2/pkg/meta/boltdb"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	stypes "zotregistry.dev/zot/v2/pkg/storage/types"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

var (
	errDeleteAfterMetaHookTest        = errors.New("delete manifest after meta failure hook test")
	errDigestTagsSetRepoReferenceFail = errors.New("injected SetRepoReference failure for digest-tags rollback tests")
	errGetRepoMetaForDigestTags       = errors.New("get repo meta failed for digest tags test")
	errRetagAfterMetaHookTest         = errors.New("retag after meta failure hook test")
	errSetRepoRefForHookTest          = errors.New("set repo reference failed for hook test")
	errRemoveRepoRefForHookTest       = errors.New("remove repo reference failed for hook test")
	errGetRepoMetaForHookTest         = errors.New("get repo meta failed for hook test")
)

// setRepoRefFailMetaDB delegates to an inner MetaDB but fails SetRepoReference for one tag (used to
// exercise multi-tag digest rollback after a partial OnUpdateManifest success).
type setRepoRefFailMetaDB struct {
	mTypes.MetaDB

	failRef string
}

func (w *setRepoRefFailMetaDB) SetRepoReference(
	ctx context.Context, repo, ref string, imageMeta mTypes.ImageMeta, opts ...mTypes.SetRepoReferenceOption,
) error {
	if ref == w.failRef {
		return errDigestTagsSetRepoReferenceFail
	}

	return w.MetaDB.SetRepoReference(ctx, repo, ref, imageMeta, opts...)
}

// failDeleteImageStore delegates to an inner ImageStore but forces DeleteImageManifest to return deleteErr.
type failDeleteImageStore struct {
	stypes.ImageStore

	deleteErr error
}

func (f *failDeleteImageStore) DeleteImageManifest(ctx context.Context, repo, reference string,
	detectCollision bool,
) error {
	return f.deleteErr
}

// failRetagImageStore delegates to an inner ImageStore but forces RetagManifest to return retagErr.
type failRetagImageStore struct {
	stypes.ImageStore

	retagErr error
}

func (f *failRetagImageStore) RetagManifest(ctx context.Context, repo, reference string, digest godigest.Digest,
) error {
	return f.retagErr
}

func TestOnUpdateManifestDigestTags_emptyTags(t *testing.T) {
	Convey("OnUpdateManifestDigestTags with no tags is a no-op (nil MetaDB: no GetRepoMeta/SetRepoReference path)",
		t, func() {
			log := log.NewTestLogger()

			err := meta.OnUpdateManifestDigestTags(context.Background(), "repo", nil, ispec.MediaTypeImageManifest,
				godigest.Digest(""), nil, storage.StoreController{}, nil, log)
			So(err, ShouldBeNil)
		})
}

func TestOnUpdateManifestDigestTags_snapshotsRepoMetaOnce(t *testing.T) {
	Convey("OnUpdateManifestDigestTags does not re-GetRepoMeta for each tag after the bulk snapshot", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		image := CreateDefaultImage()
		mediaType := image.ManifestDescriptor.MediaType
		if mediaType == "" {
			mediaType = ispec.MediaTypeImageManifest
		}

		So(WriteImageToFileSystem(image, "repo", image.DigestStr(), storeController), ShouldBeNil)

		getRepoMetaCalls := 0
		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				getRepoMetaCalls++

				return mTypes.RepoMeta{
					Name: "repo",
					Tags: map[string]mTypes.Descriptor{
						"old": {Digest: image.DigestStr(), MediaType: mediaType},
					},
				}, nil
			},
			SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error {
				return nil
			},
		}

		err := meta.OnUpdateManifestDigestTags(context.Background(), "repo",
			[]string{"ta", "tb", "old"}, mediaType, image.Digest(), image.ManifestDescriptor.Data,
			storeController, metaDB, log)
		So(err, ShouldBeNil)
		So(getRepoMetaCalls, ShouldEqual, 1)
	})
}

func TestOnUpdateManifestDigestTags_success(t *testing.T) {
	Convey("OnUpdateManifestDigestTags updates metadb for each digest query tag", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		image := CreateDefaultImage()
		mediaType := image.ManifestDescriptor.MediaType
		if mediaType == "" {
			mediaType = ispec.MediaTypeImageManifest
		}

		manifestBody := image.ManifestDescriptor.Data
		manifestDigest := image.Digest()

		err = WriteImageToFileSystem(image, "repo", "seed", storeController)
		So(err, ShouldBeNil)

		err = meta.OnUpdateManifest(context.Background(), "repo", "seed", mediaType, manifestDigest, manifestBody,
			storeController, metaDB, log)
		So(err, ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		_, _, err = imgStore.PutImageManifest(context.Background(), "repo", manifestDigest.String(), mediaType, manifestBody,
			[]string{"ta", "tb"})
		So(err, ShouldBeNil)

		err = meta.OnUpdateManifestDigestTags(context.Background(), "repo", []string{"ta", "tb"}, mediaType,
			manifestDigest, manifestBody, storeController, metaDB, log)
		So(err, ShouldBeNil)

		wantDigest := manifestDigest.String()

		repoMeta, err := metaDB.GetRepoMeta(context.Background(), "repo")
		So(err, ShouldBeNil)
		So(repoMeta.Tags, ShouldContainKey, "ta")
		So(repoMeta.Tags, ShouldContainKey, "tb")
		So(repoMeta.Tags, ShouldContainKey, "seed")
		So(repoMeta.Tags["ta"].Digest, ShouldEqual, wantDigest)
		So(repoMeta.Tags["tb"].Digest, ShouldEqual, wantDigest)
		So(repoMeta.Tags["seed"].Digest, ShouldEqual, wantDigest)
	})
}

func TestOnUpdateManifestDigestTags_rollbackPartialMeta(t *testing.T) {
	Convey("OnUpdateManifestDigestTags rollback deletes all new index tags; meta rollback only for applied tags",
		t, func() {
			rootDir := t.TempDir()
			storeController := storage.StoreController{}
			log := log.NewTestLogger()
			metrics := monitoring.NewNopMetricServer()

			storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

			params := boltdb.DBParameters{RootDir: rootDir}
			boltDriver, err := boltdb.GetBoltDriver(params)
			So(err, ShouldBeNil)

			metaDB, err := boltdb.New(boltDriver, log)
			So(err, ShouldBeNil)

			image := CreateDefaultImage()
			mediaType := image.ManifestDescriptor.MediaType
			if mediaType == "" {
				mediaType = ispec.MediaTypeImageManifest
			}

			manifestBody := image.ManifestDescriptor.Data
			manifestDigest := image.Digest()

			err = WriteImageToFileSystem(image, "repo", "seed", storeController)
			So(err, ShouldBeNil)

			err = meta.OnUpdateManifest(context.Background(), "repo", "seed", mediaType, manifestDigest, manifestBody,
				storeController, metaDB, log)
			So(err, ShouldBeNil)

			imgStore := storeController.GetImageStore("repo")
			_, _, err = imgStore.PutImageManifest(context.Background(), "repo", manifestDigest.String(), mediaType, manifestBody,
				[]string{"ta", "tb"})
			So(err, ShouldBeNil)

			repoMetaBefore, err := metaDB.GetRepoMeta(context.Background(), "repo")
			So(err, ShouldBeNil)
			seedDigestBefore := repoMetaBefore.Tags["seed"].Digest
			So(seedDigestBefore, ShouldEqual, manifestDigest.String())

			wrapped := &setRepoRefFailMetaDB{MetaDB: metaDB, failRef: "tb"}

			err = meta.OnUpdateManifestDigestTags(context.Background(), "repo", []string{"ta", "tb"}, mediaType,
				manifestDigest, manifestBody, storeController, wrapped, log)
			So(err, ShouldEqual, errDigestTagsSetRepoReferenceFail)

			_, _, _, err = imgStore.GetImageManifest("repo", "ta")
			So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)
			_, _, _, err = imgStore.GetImageManifest("repo", "tb")
			So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)

			seedBody, _, _, err := imgStore.GetImageManifest("repo", "seed")
			So(err, ShouldBeNil)
			So(godigest.FromBytes(seedBody).String(), ShouldEqual, manifestDigest.String())

			repoMeta, err := metaDB.GetRepoMeta(context.Background(), "repo")
			So(err, ShouldBeNil)
			So(repoMeta.Tags, ShouldNotContainKey, "ta")
			So(repoMeta.Tags, ShouldNotContainKey, "tb")
			So(repoMeta.Tags, ShouldContainKey, "seed")
			So(repoMeta.Tags["seed"].Digest, ShouldEqual, seedDigestBefore)
		})
}

func TestOnUpdateManifestDigestTags_rollbackRestoresMovedTag(t *testing.T) {
	Convey("rollback restores a tag moved from digest A to digest B back to digest A when MetaDB fails later",
		t, func() {
			rootDir := t.TempDir()
			storeController := storage.StoreController{}
			log := log.NewTestLogger()
			metrics := monitoring.NewNopMetricServer()

			storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

			params := boltdb.DBParameters{RootDir: rootDir}
			boltDriver, err := boltdb.GetBoltDriver(params)
			So(err, ShouldBeNil)

			metaDB, err := boltdb.New(boltDriver, log)
			So(err, ShouldBeNil)

			imageA := CreateDefaultImage()
			imageB := CreateRandomImage()
			So(imageA.Digest(), ShouldNotEqual, imageB.Digest())

			mediaTypeA := imageA.ManifestDescriptor.MediaType
			if mediaTypeA == "" {
				mediaTypeA = ispec.MediaTypeImageManifest
			}

			mediaTypeB := imageB.ManifestDescriptor.MediaType
			if mediaTypeB == "" {
				mediaTypeB = ispec.MediaTypeImageManifest
			}

			bodyA := imageA.ManifestDescriptor.Data
			digestA := imageA.Digest()
			bodyB := imageB.ManifestDescriptor.Data
			digestB := imageB.Digest()

			err = WriteImageToFileSystem(imageA, "repo", "movable", storeController)
			So(err, ShouldBeNil)

			err = meta.OnUpdateManifest(context.Background(), "repo", "movable", mediaTypeA, digestA, bodyA,
				storeController, metaDB, log)
			So(err, ShouldBeNil)

			err = WriteImageToFileSystem(imageB, "repo", "yardB", storeController)
			So(err, ShouldBeNil)

			err = meta.OnUpdateManifest(context.Background(), "repo", "yardB", mediaTypeB, digestB, bodyB,
				storeController, metaDB, log)
			So(err, ShouldBeNil)

			imgStore := storeController.GetImageStore("repo")

			_, _, err = imgStore.PutImageManifest(context.Background(), "repo", digestB.String(), mediaTypeB, bodyB,
				[]string{"movable", "onlyB"})
			So(err, ShouldBeNil)

			wrapped := &setRepoRefFailMetaDB{MetaDB: metaDB, failRef: "onlyB"}

			err = meta.OnUpdateManifestDigestTags(context.Background(), "repo", []string{"movable", "onlyB"}, mediaTypeB,
				digestB, bodyB, storeController, wrapped, log)
			So(err, ShouldEqual, errDigestTagsSetRepoReferenceFail)

			movableBody, movableD, _, err := imgStore.GetImageManifest("repo", "movable")
			So(err, ShouldBeNil)
			So(movableD.String(), ShouldEqual, digestA.String())
			So(godigest.FromBytes(movableBody).String(), ShouldEqual, digestA.String())

			_, _, _, err = imgStore.GetImageManifest("repo", "onlyB")
			So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)

			repoMeta, err := metaDB.GetRepoMeta(context.Background(), "repo")
			So(err, ShouldBeNil)
			So(repoMeta.Tags["movable"].Digest, ShouldEqual, digestA.String())
			So(repoMeta.Tags["yardB"].Digest, ShouldEqual, digestB.String())
			So(repoMeta.Tags, ShouldNotContainKey, "onlyB")
		})
}

func TestOnUpdateManifestDigestTags_getRepoMetaError(t *testing.T) {
	Convey("OnUpdateManifestDigestTags returns when GetRepoMeta fails with a non-ErrRepoMetaNotFound error", t, func() {
		log := log.NewTestLogger()
		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, errGetRepoMetaForDigestTags
			},
		}

		d := godigest.FromString("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

		err := meta.OnUpdateManifestDigestTags(context.Background(), "repo", []string{"a"}, ispec.MediaTypeImageManifest,
			d, []byte("{}"), storage.StoreController{}, metaDB, log)
		So(errors.Is(err, errGetRepoMetaForDigestTags), ShouldBeTrue)
	})
}

func TestOnUpdateManifestDigestTags_whenRepoMetaMissing(t *testing.T) {
	Convey("ErrRepoMetaNotFound during snapshot still allows digest query tag meta updates", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		image := CreateDefaultImage()
		mediaType := image.ManifestDescriptor.MediaType
		if mediaType == "" {
			mediaType = ispec.MediaTypeImageManifest
		}

		manifestBody := image.ManifestDescriptor.Data
		manifestDigest := image.Digest()

		err = WriteImageToFileSystem(image, "repo", "seed", storeController)
		So(err, ShouldBeNil)

		_, err = metaDB.GetRepoMeta(context.Background(), "repo")
		So(errors.Is(err, zerr.ErrRepoMetaNotFound), ShouldBeTrue)

		imgStore := storeController.GetImageStore("repo")
		_, _, err = imgStore.PutImageManifest(context.Background(), "repo", manifestDigest.String(), mediaType, manifestBody,
			[]string{"ta", "tb"})
		So(err, ShouldBeNil)

		err = meta.OnUpdateManifestDigestTags(context.Background(), "repo", []string{"ta", "tb"}, mediaType,
			manifestDigest, manifestBody, storeController, metaDB, log)
		So(err, ShouldBeNil)

		wantDigest := manifestDigest.String()

		repoMeta, err := metaDB.GetRepoMeta(context.Background(), "repo")
		So(err, ShouldBeNil)
		So(repoMeta.Tags, ShouldContainKey, "ta")
		So(repoMeta.Tags, ShouldContainKey, "tb")
		So(repoMeta.Tags, ShouldNotContainKey, "seed")
		So(repoMeta.Tags["ta"].Digest, ShouldEqual, wantDigest)
		So(repoMeta.Tags["tb"].Digest, ShouldEqual, wantDigest)
	})
}

func TestOnUpdateManifest_setRepoReferenceFailsRemovesManifest(t *testing.T) {
	Convey("OnUpdateManifest deletes the manifest from the store when SetRepoReference fails", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		metaDB := mocks.MetaDBMock{
			SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error {
				return errSetRepoRefForHookTest
			},
		}

		image := CreateDefaultImage()
		mediaType := image.ManifestDescriptor.MediaType
		if mediaType == "" {
			mediaType = ispec.MediaTypeImageManifest
		}

		err := WriteImageToFileSystem(image, "repo", "tag1", storeController)
		So(err, ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")

		err = meta.OnUpdateManifest(context.Background(), "repo", "tag1", mediaType, image.Digest(),
			image.ManifestDescriptor.Data, storeController, metaDB, log)
		So(errors.Is(err, errSetRepoRefForHookTest), ShouldBeTrue)

		_, _, _, err = imgStore.GetImageManifest("repo", "tag1")
		So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)
	})
}

func TestOnUpdateManifest_metaFailureRestoresPreviousTag(t *testing.T) {
	Convey("OnUpdateManifest restores the previous tag when MetaDB rejects an overwrite", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		boltDriver, err := boltdb.GetBoltDriver(boltdb.DBParameters{RootDir: t.TempDir()})
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		first := CreateRandomImage()
		second := CreateRandomImage()

		So(WriteImageToFileSystem(first, "repo", "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			first.Digest(), first.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		So(WriteImageToFileSystem(second, "repo", second.DigestStr(), storeController), ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		_, _, err = imgStore.PutImageManifest(context.Background(), "repo", "latest",
			ispec.MediaTypeImageManifest, second.ManifestDescriptor.Data, nil)
		So(err, ShouldBeNil)

		failingMeta := &setRepoRefFailMetaDB{MetaDB: metaDB, failRef: "latest"}
		err = meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			second.Digest(), second.ManifestDescriptor.Data, storeController, failingMeta, log)
		So(errors.Is(err, errDigestTagsSetRepoReferenceFail), ShouldBeTrue)

		_, storedDigest, _, err := imgStore.GetImageManifest("repo", "latest")
		So(err, ShouldBeNil)
		So(storedDigest, ShouldEqual, first.Digest())

		repoMeta, err := metaDB.GetRepoMeta(context.Background(), "repo")
		So(err, ShouldBeNil)
		So(repoMeta.Tags["latest"].Digest, ShouldEqual, first.DigestStr())
	})
}

func TestOnUpdateManifest_retagsAfterManifestCleanupError(t *testing.T) {
	Convey("OnUpdateManifest restores the previous tag when manifest blob cleanup fails", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		baseStore := local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)
		cleanupErr := fmt.Errorf("%w: %w", zerr.ErrManifestBlobCleanup, errDeleteAfterMetaHookTest)
		storeController.DefaultStore = &failDeleteImageStore{
			ImageStore: baseStore,
			deleteErr:  cleanupErr,
		}

		boltDriver, err := boltdb.GetBoltDriver(boltdb.DBParameters{RootDir: t.TempDir()})
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		first := CreateRandomImage()
		second := CreateRandomImage()

		So(WriteImageToFileSystem(first, "repo", "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			first.Digest(), first.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		So(WriteImageToFileSystem(second, "repo", second.DigestStr(), storeController), ShouldBeNil)
		_, _, err = baseStore.PutImageManifest(context.Background(), "repo", "latest",
			ispec.MediaTypeImageManifest, second.ManifestDescriptor.Data, nil)
		So(err, ShouldBeNil)

		failingMeta := &setRepoRefFailMetaDB{MetaDB: metaDB, failRef: "latest"}
		err = meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			second.Digest(), second.ManifestDescriptor.Data, storeController, failingMeta, log)
		So(errors.Is(err, errDigestTagsSetRepoReferenceFail), ShouldBeTrue)

		_, storedDigest, _, err := baseStore.GetImageManifest("repo", "latest")
		So(err, ShouldBeNil)
		So(storedDigest, ShouldEqual, first.Digest())
	})
}

func TestOnUpdateManifest_metaFailureRestoresSameDigest(t *testing.T) {
	Convey("OnUpdateManifest restores the tag when MetaDB fails on an idempotent same-digest push", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		boltDriver, err := boltdb.GetBoltDriver(boltdb.DBParameters{RootDir: t.TempDir()})
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		image := CreateRandomImage()

		So(WriteImageToFileSystem(image, "repo", "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			image.Digest(), image.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		_, _, err = imgStore.PutImageManifest(context.Background(), "repo", "latest",
			ispec.MediaTypeImageManifest, image.ManifestDescriptor.Data, nil)
		So(err, ShouldBeNil)

		failingMeta := &setRepoRefFailMetaDB{MetaDB: metaDB, failRef: "latest"}
		err = meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			image.Digest(), image.ManifestDescriptor.Data, storeController, failingMeta, log)
		So(errors.Is(err, errDigestTagsSetRepoReferenceFail), ShouldBeTrue)

		_, storedDigest, _, err := imgStore.GetImageManifest("repo", "latest")
		So(err, ShouldBeNil)
		So(storedDigest, ShouldEqual, image.Digest())

		repoMeta, err := metaDB.GetRepoMeta(context.Background(), "repo")
		So(err, ShouldBeNil)
		So(repoMeta.Tags["latest"].Digest, ShouldEqual, image.DigestStr())
	})
}

func TestOnUpdateManifest_snapshotFailureStillDeletesOnMetaError(t *testing.T) {
	Convey("OnUpdateManifest warns and falls back to delete-only cleanup when the prior snapshot fails", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		image := CreateRandomImage()
		So(WriteImageToFileSystem(image, "repo", "latest", storeController), ShouldBeNil)

		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, errGetRepoMetaForDigestTags
			},
			SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error {
				return errSetRepoRefForHookTest
			},
		}

		err := meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			image.Digest(), image.ManifestDescriptor.Data, storeController, metaDB, log)
		So(errors.Is(err, errSetRepoRefForHookTest), ShouldBeTrue)

		imgStore := storeController.GetImageStore("repo")
		_, _, _, err = imgStore.GetImageManifest("repo", "latest")
		So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)
	})
}

func TestOnUpdateManifest_retagFailureIsBestEffort(t *testing.T) {
	Convey("OnUpdateManifest still returns the MetaDB error when RetagManifest fails after delete", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		baseStore := local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)
		storeController.DefaultStore = &failRetagImageStore{
			ImageStore: baseStore,
			retagErr:   errRetagAfterMetaHookTest,
		}

		boltDriver, err := boltdb.GetBoltDriver(boltdb.DBParameters{RootDir: t.TempDir()})
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		first := CreateRandomImage()
		second := CreateRandomImage()

		So(WriteImageToFileSystem(first, "repo", "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			first.Digest(), first.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		So(WriteImageToFileSystem(second, "repo", second.DigestStr(), storeController), ShouldBeNil)
		_, _, err = baseStore.PutImageManifest(context.Background(), "repo", "latest",
			ispec.MediaTypeImageManifest, second.ManifestDescriptor.Data, nil)
		So(err, ShouldBeNil)

		failingMeta := &setRepoRefFailMetaDB{MetaDB: metaDB, failRef: "latest"}
		err = meta.OnUpdateManifest(context.Background(), "repo", "latest", ispec.MediaTypeImageManifest,
			second.Digest(), second.ManifestDescriptor.Data, storeController, failingMeta, log)
		So(errors.Is(err, errDigestTagsSetRepoReferenceFail), ShouldBeTrue)
	})
}

func TestOnUpdateManifest_whenDeleteAfterMetaFailureFails(t *testing.T) {
	Convey("OnUpdateManifest returns the delete error when meta fails and store cleanup fails", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		baseStore := local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)
		storeController.DefaultStore = &failDeleteImageStore{
			ImageStore: baseStore,
			deleteErr:  errDeleteAfterMetaHookTest,
		}

		metaDB := mocks.MetaDBMock{
			SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error {
				return errSetRepoRefForHookTest
			},
		}

		image := CreateDefaultImage()
		mediaType := image.ManifestDescriptor.MediaType
		if mediaType == "" {
			mediaType = ispec.MediaTypeImageManifest
		}

		err := WriteImageToFileSystem(image, "repo", "tag1", storeController)
		So(err, ShouldBeNil)

		err = meta.OnUpdateManifest(context.Background(), "repo", "tag1", mediaType, image.Digest(),
			image.ManifestDescriptor.Data, storeController, metaDB, log)
		So(errors.Is(err, errDeleteAfterMetaHookTest), ShouldBeTrue)
	})
}

func TestOnUpdateManifest(t *testing.T) {
	Convey("On UpdateManifest", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{
			RootDir: rootDir,
		}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		image := CreateDefaultImage()

		err = WriteImageToFileSystem(CreateDefaultImage(), "repo", "tag1", storeController)
		So(err, ShouldBeNil)

		err = meta.OnUpdateManifest(context.Background(), "repo", "tag1", ispec.MediaTypeImageManifest, image.Digest(),
			image.ManifestDescriptor.Data, storeController, metaDB, log)
		So(err, ShouldBeNil)

		repoMeta, err := metaDB.GetRepoMeta(context.Background(), "repo")
		So(err, ShouldBeNil)

		So(repoMeta.Tags, ShouldContainKey, "tag1")
	})
}

func TestOnUpdateManifest_TagOverwriteKeepsPriorDigestStats(t *testing.T) {
	Convey("Tag overwrite leaves prior digest Statistics in MetaDB until GC", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		ctx := context.Background()
		first := CreateRandomImage()
		second := CreateRandomImage()

		So(WriteImageToFileSystem(first, "repo", "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, "repo", "latest", ispec.MediaTypeImageManifest, first.Digest(),
			first.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		So(metaDB.UpdateStatsOnDownload("repo", "latest"), ShouldBeNil)

		repoMeta, err := metaDB.GetRepoMeta(ctx, "repo")
		So(err, ShouldBeNil)
		So(repoMeta.Statistics[first.Digest().String()].DownloadCount, ShouldEqual, 1)

		So(WriteImageToFileSystem(second, "repo", "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, "repo", "latest", ispec.MediaTypeImageManifest, second.Digest(),
			second.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		repoMeta, err = metaDB.GetRepoMeta(ctx, "repo")
		So(err, ShouldBeNil)
		So(repoMeta.Tags["latest"].Digest, ShouldEqual, second.Digest().String())

		stats, ok := repoMeta.Statistics[first.Digest().String()]
		So(ok, ShouldBeTrue)
		So(stats.DownloadCount, ShouldEqual, 1)

		_, ok = repoMeta.Statistics[second.Digest().String()]
		So(ok, ShouldBeTrue)
	})
}

func TestDigestNamedTagFollowsNormalTagPath(t *testing.T) {
	Convey("An image tagged with its own digest is indexed and deleted like any other tag", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		ctx := context.Background()
		repo := "repo"
		image := CreateDefaultImage()
		digest := image.Digest()
		body := image.ManifestDescriptor.Data
		tag := "sha256-" + digest.Encoded()

		So(WriteImageToFileSystem(image, repo, tag, storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, repo, tag, ispec.MediaTypeImageManifest, digest, body,
			storeController, metaDB, log), ShouldBeNil)

		repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(repoMeta.Tags[tag].Digest, ShouldEqual, digest.String())
		So(repoMeta.Statistics, ShouldContainKey, digest.String())

		So(meta.OnDeleteManifest(repo, tag, ispec.MediaTypeImageManifest, digest, body,
			storeController, metaDB, log), ShouldBeNil)
		repoMeta, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(repoMeta.Tags, ShouldNotContainKey, tag)
	})
}

// TestOnDeleteManifest_EmptiedRepoStopsCountingTowardsQuota verifies that deleting the last manifest in
// a repo removes the repo itself, layout and meta together, so it stops counting towards maxRepos.
func TestOnDeleteManifest_EmptiedRepoStopsCountingTowardsQuota(t *testing.T) {
	Convey("Deleting the last manifest in a repo removes its layout and its meta", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		ctx := context.Background()

		image := CreateDefaultImage()
		digest := image.Digest()
		body := image.ManifestDescriptor.Data

		So(WriteImageToFileSystem(image, "repo", "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, "repo", "latest", ispec.MediaTypeImageManifest, digest, body,
			storeController, metaDB, log), ShouldBeNil)

		count, err := metaDB.CountRepos(ctx)
		So(err, ShouldBeNil)
		So(count, ShouldEqual, 1)

		So(imgStore.DeleteImageManifest(ctx, "repo", digest.String(), false), ShouldBeNil)
		So(meta.OnDeleteManifest("repo", digest.String(), ispec.MediaTypeImageManifest, digest, body,
			storeController, metaDB, log), ShouldBeNil)

		_, err = metaDB.GetRepoMeta(ctx, "repo")
		So(err, ShouldEqual, zerr.ErrRepoMetaNotFound)

		count, err = metaDB.CountRepos(ctx)
		So(err, ShouldBeNil)
		So(count, ShouldEqual, 0)
	})

	Convey("A repo still holding another tagged manifest keeps its meta", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		ctx := context.Background()

		first := CreateRandomImage()
		second := CreateRandomImage()

		So(WriteImageToFileSystem(first, "repo", "first", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, "repo", "first", ispec.MediaTypeImageManifest, first.Digest(),
			first.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		So(WriteImageToFileSystem(second, "repo", "second", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, "repo", "second", ispec.MediaTypeImageManifest, second.Digest(),
			second.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		So(imgStore.DeleteImageManifest(ctx, "repo", first.Digest().String(), false), ShouldBeNil)
		So(meta.OnDeleteManifest("repo", first.Digest().String(), ispec.MediaTypeImageManifest, first.Digest(),
			first.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		_, err = metaDB.GetRepoMeta(ctx, "repo")
		So(err, ShouldBeNil)

		count, err := metaDB.CountRepos(ctx)
		So(err, ShouldBeNil)
		So(count, ShouldEqual, 1)

		repos, err := imgStore.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldContain, "repo")
	})

	Convey("A repo holding only an untagged manifest keeps its meta", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		ctx := context.Background()

		tagged := CreateRandomImage()
		untagged := CreateRandomImage()

		So(WriteImageToFileSystem(tagged, "repo", "v1", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, "repo", "v1", ispec.MediaTypeImageManifest, tagged.Digest(),
			tagged.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		// Referenced by digest, so it carries no tag, which is how a signature
		// referrer or an attached artifact sits in a repo.
		So(WriteImageToFileSystem(untagged, "repo", untagged.Digest().String(), storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, "repo", untagged.Digest().String(), ispec.MediaTypeImageManifest,
			untagged.Digest(), untagged.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		So(imgStore.DeleteImageManifest(ctx, "repo", tagged.Digest().String(), false), ShouldBeNil)
		So(meta.OnDeleteManifest("repo", tagged.Digest().String(), ispec.MediaTypeImageManifest, tagged.Digest(),
			tagged.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		// No tag is left, but the untagged manifest still holds the repo, so its
		// meta must survive and keep counting towards maxRepos.
		repoMeta, err := metaDB.GetRepoMeta(ctx, "repo")
		So(err, ShouldBeNil)

		for tag := range repoMeta.Tags {
			So(tag, ShouldBeEmpty)
		}

		count, err := metaDB.CountRepos(ctx)
		So(err, ShouldBeNil)
		So(count, ShouldEqual, 1)

		repos, err := imgStore.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldContain, "repo")
	})
}

// TestOnDeleteManifest_OrphanedSignatureReferrerReleasesRepo verifies that deleting a signature
// referrer whose subject manifest was already untagged is not treated as a failure: the signature
// meta is already gone (an expected miss), and since the delete emptied the repo, the layout and
// the meta record are released so the repo stops counting towards maxRepos.
func TestOnDeleteManifest_OrphanedSignatureReferrerReleasesRepo(t *testing.T) {
	Convey("Deleting the last leftover signature referrer releases the emptied repo",
		t, func() {
			rootDir := t.TempDir()
			storeController := storage.StoreController{}
			log := log.NewTestLogger()
			metrics := monitoring.NewNopMetricServer()

			storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

			params := boltdb.DBParameters{RootDir: rootDir}
			boltDriver, err := boltdb.GetBoltDriver(params)
			So(err, ShouldBeNil)

			metaDB, err := boltdb.New(boltDriver, log)
			So(err, ShouldBeNil)

			imgStore := storeController.GetImageStore("repo")
			ctx := context.Background()

			// Push and register the subject image.
			image := CreateDefaultImage()
			subjectDigest := image.Digest()
			subjectBody := image.ManifestDescriptor.Data

			So(WriteImageToFileSystem(image, "repo", "latest", storeController), ShouldBeNil)
			So(meta.OnUpdateManifest(ctx, "repo", "latest", ispec.MediaTypeImageManifest, subjectDigest, subjectBody,
				storeController, metaDB, log), ShouldBeNil)

			// Push and register a sigstore-bundle referrer signing it.
			emptyConfig := []byte("{}")
			emptyConfigDigest := godigest.FromBytes(emptyConfig)
			_, _, err = imgStore.FullBlobUpload(ctx, "repo", bytes.NewReader(emptyConfig), emptyConfigDigest)
			So(err, ShouldBeNil)

			referrer := ispec.Manifest{
				SchemaVersion: 2,
				MediaType:     ispec.MediaTypeImageManifest,
				ArtifactType:  zcommon.ArtifactTypeCosignBundle,
				Config: ispec.Descriptor{
					MediaType: "application/vnd.oci.empty.v1+json",
					Digest:    emptyConfigDigest,
					Size:      int64(len(emptyConfig)),
				},
				Layers: []ispec.Descriptor{},
				Subject: &ispec.Descriptor{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    subjectDigest,
					Size:      int64(len(subjectBody)),
				},
			}

			referrerBody, err := json.Marshal(referrer)
			So(err, ShouldBeNil)
			referrerDigest := godigest.FromBytes(referrerBody)

			_, _, err = imgStore.PutImageManifest(ctx, "repo", referrerDigest.String(), ispec.MediaTypeImageManifest,
				referrerBody, nil)
			So(err, ShouldBeNil)
			So(meta.OnUpdateManifest(ctx, "repo", referrerDigest.String(), ispec.MediaTypeImageManifest, referrerDigest,
				referrerBody, storeController, metaDB, log), ShouldBeNil)

			repoMeta, err := metaDB.GetRepoMeta(ctx, "repo")
			So(err, ShouldBeNil)
			So(repoMeta.Signatures, ShouldContainKey, subjectDigest.String())

			// Delete the subject by digest, so only the signature referrer is left in the index.
			So(imgStore.DeleteImageManifest(ctx, "repo", subjectDigest.String(), false), ShouldBeNil)
			So(meta.OnDeleteManifest("repo", subjectDigest.String(), ispec.MediaTypeImageManifest, subjectDigest,
				subjectBody, storeController, metaDB, log), ShouldBeNil)

			repoMeta, err = metaDB.GetRepoMeta(ctx, "repo")
			So(err, ShouldBeNil)
			So(repoMeta.Signatures, ShouldNotContainKey, subjectDigest.String())

			// The referrer is still present in the image store; deleting it finds its signature
			// meta already gone, which is expected and must not surface as an error. The repo is
			// now empty, so both the layout and the meta record are released.
			So(imgStore.DeleteImageManifest(ctx, "repo", referrerDigest.String(), false), ShouldBeNil)
			So(meta.OnDeleteManifest("repo", referrerDigest.String(), ispec.MediaTypeImageManifest, referrerDigest,
				referrerBody, storeController, metaDB, log), ShouldBeNil)

			So(imgStore.DirExists(path.Join(rootDir, "repo")), ShouldBeFalse)

			_, err = metaDB.GetRepoMeta(ctx, "repo")
			So(errors.Is(err, zerr.ErrRepoMetaNotFound), ShouldBeTrue)

			count, err := metaDB.CountRepos(ctx)
			So(err, ShouldBeNil)
			So(count, ShouldEqual, 0)
		})
}

// Removing the last tag of a manifest with a subject leaves it in storage as a referrer GC keeps, so
// MetaDB must keep it: as a signature when the manifest itself says it is one, as a plain referrer
// when only its "sha256-<digest>.sig" tag made it a signature.
func TestOnDeleteManifest_tagDeleteKeepsReferrerRecorded(t *testing.T) {
	cases := []struct {
		name         string
		artifactType string
		tag          func(subject godigest.Digest) string
		asSignature  bool
	}{
		{"plain referrer", "application/vnd.example.sbom", func(godigest.Digest) string { return "sbom" }, false},
		{"notation signature", zcommon.ArtifactTypeNotation, func(godigest.Digest) string { return "sig" }, true},
		{"referrer under a cosign signature tag", "", func(subject godigest.Digest) string {
			return "sha256-" + subject.Encoded() + ".sig"
		}, false},
	}

	for _, testCase := range cases {
		Convey("Deleting the tag of a "+testCase.name+" keeps it recorded on its subject", t, func() {
			rootDir := t.TempDir()
			log := log.NewTestLogger()
			storeController := storage.StoreController{DefaultStore: local.NewImageStore(rootDir, true, true, log,
				monitoring.NewNopMetricServer(), nil, nil, nil, nil)}

			boltDriver, err := boltdb.GetBoltDriver(boltdb.DBParameters{RootDir: rootDir})
			So(err, ShouldBeNil)

			metaDB, err := boltdb.New(boltDriver, log)
			So(err, ShouldBeNil)

			imgStore := storeController.GetImageStore("repo")
			ctx := context.Background()

			image := CreateDefaultImage()
			subjectDigest := image.Digest()

			So(WriteImageToFileSystem(image, "repo", "latest", storeController), ShouldBeNil)
			So(meta.OnUpdateManifest(ctx, "repo", "latest", ispec.MediaTypeImageManifest, subjectDigest,
				image.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

			attachment := CreateImageWith().RandomLayers(1, 64).EmptyConfig().ArtifactType(testCase.artifactType).
				Subject(image.DescriptorRef()).Build()
			tag := testCase.tag(subjectDigest)

			// WriteImageToFileSystem does not write an empty config blob.
			emptyConfig := []byte("{}")
			_, _, err = imgStore.FullBlobUpload(ctx, "repo", bytes.NewReader(emptyConfig), godigest.FromBytes(emptyConfig))
			So(err, ShouldBeNil)

			So(WriteImageToFileSystem(attachment, "repo", tag, storeController), ShouldBeNil)
			So(meta.OnUpdateManifest(ctx, "repo", tag, ispec.MediaTypeImageManifest, attachment.Digest(),
				attachment.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

			So(imgStore.DeleteImageManifest(ctx, "repo", tag, false), ShouldBeNil)
			So(meta.OnDeleteManifest("repo", tag, ispec.MediaTypeImageManifest, attachment.Digest(),
				attachment.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

			repoMeta, err := metaDB.GetRepoMeta(ctx, "repo")
			So(err, ShouldBeNil)

			referrers := []string{}

			for _, referrer := range repoMeta.Referrers[subjectDigest.String()] {
				referrers = append(referrers, referrer.Digest)
			}

			signatures := []string{}

			for _, sigs := range repoMeta.Signatures[subjectDigest.String()] {
				for _, sig := range sigs {
					signatures = append(signatures, sig.SignatureManifestDigest)
				}
			}

			if testCase.asSignature {
				So(signatures, ShouldContain, attachment.DigestStr())
			} else {
				So(signatures, ShouldNotContain, attachment.DigestStr())
				So(referrers, ShouldContain, attachment.DigestStr())
			}

			So(repoMeta.Size, ShouldEqual, int64(image.Size())+int64(attachment.Size()))
		})
	}
}

// A cosign referrer signature pushed under the legacy .sig tag sits in slot 0 of the cosign list. Once
// that tag is deleted storage keeps it, so it must leave slot 0 before another .sig signature
// replaces whatever is there.
func TestOnDeleteManifest_legacyTagDeleteKeepsSignatureOutOfSlotZero(t *testing.T) {
	Convey("Deleting the .sig tag of a cosign referrer signature, then pushing another .sig", t, func() {
		rootDir := t.TempDir()
		log := log.NewTestLogger()
		storeController := storage.StoreController{DefaultStore: local.NewImageStore(rootDir, true, true, log,
			monitoring.NewNopMetricServer(), nil, nil, nil, nil)}

		boltDriver, err := boltdb.GetBoltDriver(boltdb.DBParameters{RootDir: rootDir})
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		ctx := context.Background()

		image := CreateDefaultImage()
		So(WriteImageToFileSystem(image, "repo", "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, "repo", "latest", ispec.MediaTypeImageManifest, image.Digest(),
			image.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		emptyConfig := []byte("{}")
		_, _, err = imgStore.FullBlobUpload(ctx, "repo", bytes.NewReader(emptyConfig), godigest.FromBytes(emptyConfig))
		So(err, ShouldBeNil)

		legacyTag := "sha256-" + image.Digest().Encoded() + ".sig"
		push := func() Image {
			signature := CreateImageWith().RandomLayers(1, 64).EmptyConfig().
				ArtifactType(zcommon.ArtifactTypeCosign).Subject(image.DescriptorRef()).Build()

			So(WriteImageToFileSystem(signature, "repo", legacyTag, storeController), ShouldBeNil)
			So(meta.OnUpdateManifest(ctx, "repo", legacyTag, ispec.MediaTypeImageManifest, signature.Digest(),
				signature.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

			return signature
		}

		retained := push()

		So(imgStore.DeleteImageManifest(ctx, "repo", legacyTag, false), ShouldBeNil)
		So(meta.OnDeleteManifest("repo", legacyTag, ispec.MediaTypeImageManifest, retained.Digest(),
			retained.ManifestDescriptor.Data, storeController, metaDB, log), ShouldBeNil)

		replacement := push()

		repoMeta, err := metaDB.GetRepoMeta(ctx, "repo")
		So(err, ShouldBeNil)

		signatures := []string{}

		for _, sig := range repoMeta.Signatures[image.DigestStr()][zcommon.CosignSignature] {
			signatures = append(signatures, sig.SignatureManifestDigest)
		}

		So(signatures, ShouldContain, retained.DigestStr())
		So(signatures, ShouldContain, replacement.DigestStr())
		So(repoMeta.Size, ShouldEqual,
			int64(image.Size()+retained.Size()+replacement.Size())-retained.ConfigDescriptor.Size)
	})
}

// A delete by digest of a tag-form signature finds it among the recorded signatures. That lookup must
// read consistently: an eventually consistent snapshot taken just after the signature was pushed may
// not list it yet, and the delete would leave it recorded and charged.
func TestOnDeleteManifest_signatureLookupReadsConsistently(t *testing.T) {
	Convey("A digest delete of a just-pushed tag-form signature", t, func() {
		subject := CreateRandomImage()
		signature := CreateRandomImage()

		signed := mTypes.RepoMeta{Signatures: map[string]mTypes.ManifestSignatures{
			subject.DigestStr(): {zcommon.CosignSignature: []mTypes.SignatureInfo{
				{SignatureManifestDigest: signature.DigestStr()},
			}},
		}}

		var deleted []mTypes.SignatureMetadata

		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: func(ctx context.Context, repo string) (mTypes.RepoMeta, error) {
				if !mTypes.ConsistentReadRequested(ctx) {
					return mTypes.RepoMeta{}, nil // stale: the signature is not listed yet
				}

				return signed, nil
			},
			DeleteSignatureFn: func(repo string, signedManifestDigest godigest.Digest,
				sigMeta mTypes.SignatureMetadata,
			) error {
				deleted = append(deleted, sigMeta)

				return nil
			},
		}

		err := meta.OnDeleteManifest("repo", signature.DigestStr(), ispec.MediaTypeImageManifest, signature.Digest(),
			signature.ManifestDescriptor.Data, storage.StoreController{DefaultStore: mocks.MockedImageStore{}},
			metaDB, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(deleted, ShouldHaveLength, 1)
		So(deleted[0].SignatureDigest, ShouldEqual, signature.DigestStr())
	})
}

func TestOnDeleteManifest_syncStagingBlocksRepoRemoval(t *testing.T) {
	Convey("OnDeleteManifest does not remove a repo while a sync staging session is active", t, func() {
		rootDir := t.TempDir()
		storeController := storage.StoreController{}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		ctx := context.Background()
		repo := "repo"

		image := CreateDefaultImage()
		digest := image.Digest()
		body := image.ManifestDescriptor.Data

		So(WriteImageToFileSystem(image, repo, "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, repo, "latest", ispec.MediaTypeImageManifest, digest, body,
			storeController, metaDB, log), ShouldBeNil)

		So(imgStore.DeleteImageManifest(ctx, repo, digest.String(), false), ShouldBeNil)

		session := path.Join(rootDir, repo, syncConstants.SyncBlobUploadDir, "session-uuid")
		So(os.MkdirAll(session, 0o755), ShouldBeNil)

		So(meta.OnDeleteManifest(repo, digest.String(), ispec.MediaTypeImageManifest, digest, body,
			storeController, metaDB, log), ShouldBeNil)

		repos, err := imgStore.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldContain, repo)

		_, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
	})

	Convey("OnDeleteManifest blocks removal when staging lives only under SyncDownloadDir", t, func() {
		rootDir := t.TempDir()
		downloadDir := t.TempDir()
		storeController := storage.StoreController{SyncDownloadDir: downloadDir}
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		storeController.DefaultStore = local.NewImageStore(rootDir, true, true, log, metrics, nil, nil, nil, nil)

		params := boltdb.DBParameters{RootDir: rootDir}
		boltDriver, err := boltdb.GetBoltDriver(params)
		So(err, ShouldBeNil)

		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		imgStore := storeController.GetImageStore("repo")
		ctx := context.Background()
		repo := "repo"

		image := CreateDefaultImage()
		digest := image.Digest()
		body := image.ManifestDescriptor.Data

		So(WriteImageToFileSystem(image, repo, "latest", storeController), ShouldBeNil)
		So(meta.OnUpdateManifest(ctx, repo, "latest", ispec.MediaTypeImageManifest, digest, body,
			storeController, metaDB, log), ShouldBeNil)

		So(imgStore.DeleteImageManifest(ctx, repo, digest.String(), false), ShouldBeNil)

		session := path.Join(downloadDir, repo, syncConstants.SyncBlobUploadDir, "session-uuid")
		So(os.MkdirAll(session, 0o755), ShouldBeNil)

		So(meta.OnDeleteManifest(repo, digest.String(), ispec.MediaTypeImageManifest, digest, body,
			storeController, metaDB, log), ShouldBeNil)

		repos, err := imgStore.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldContain, repo)
	})
}

func TestOnDeleteManifestCosignBundles(t *testing.T) {
	Convey("deleting cosign bundle referrers", t, func() {
		image := CreateRandomImage()
		storeController := storage.StoreController{DefaultStore: &mocks.MockedImageStore{}}

		var (
			deletedSignatures  []godigest.Digest
			removedReferences  []godigest.Digest
			deleteSignatureErr error
		)

		metaDB := mocks.MetaDBMock{
			DeleteSignatureFn: func(repo string, signedManifestDigest godigest.Digest, sm mTypes.SignatureMetadata) error {
				deletedSignatures = append(deletedSignatures, signedManifestDigest)

				return deleteSignatureErr
			},
			RemoveRepoReferenceFn: func(repo, reference string, manifestDigest godigest.Digest) error {
				removedReferences = append(removedReferences, manifestDigest)

				return nil
			},
		}

		Convey("a cosign sign bundle is deleted as a signature of its subject", func() {
			signature := CreateMockCosignBundleSignature(image.DescriptorRef())

			err := meta.OnDeleteManifest("repo", signature.DigestStr(), ispec.MediaTypeImageManifest, signature.Digest(),
				signature.ManifestDescriptor.Data, storeController, metaDB, log.NewTestLogger())
			So(err, ShouldBeNil)
			So(deletedSignatures, ShouldResemble, []godigest.Digest{image.Digest()})
			So(removedReferences, ShouldBeEmpty)
		})

		Convey("a cosign attest bundle is deleted as a referrer, not as a signature", func() {
			attestation := CreateMockCosignBundleAttestation(image.DescriptorRef(), "https://spdx.dev/Document")

			err := meta.OnDeleteManifest("repo", attestation.DigestStr(), ispec.MediaTypeImageManifest,
				attestation.Digest(), attestation.ManifestDescriptor.Data, storeController, metaDB, log.NewTestLogger())
			So(err, ShouldBeNil)
			So(deletedSignatures, ShouldBeEmpty)
			So(removedReferences, ShouldResemble, []godigest.Digest{attestation.Digest()})
		})
	})
}

// A tag-form cosign signature deleted by digest is found among the recorded signatures, and its
// own tags are dropped before the signature is detached from its subject. If dropping the tags
// fails, the manifest is restored in the store, so the signature must still be recorded then.
func TestOnDeleteManifest_recordedSignatureCleanupOrder(t *testing.T) {
	Convey("deleting a recorded tag-form signature by digest", t, func() {
		subject := CreateRandomImage()
		signature := CreateRandomImage()
		repo := "repo"

		var (
			calls              []string
			removeRefErr       error
			restoredReferences []string
		)

		imgStore := &mocks.MockedImageStore{
			PutImageManifestFn: func(ctx context.Context, repo, reference, mediaType string, body []byte,
				extraTags []string,
			) (godigest.Digest, godigest.Digest, error) {
				restoredReferences = append(restoredReferences, reference)

				return signature.Digest(), "", nil
			},
		}
		storeController := storage.StoreController{DefaultStore: imgStore}

		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: func(ctx context.Context, repo string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{
					Name: repo,
					Signatures: map[mTypes.ImageDigest]mTypes.ManifestSignatures{
						subject.DigestStr(): {
							zcommon.CosignSignature: {{SignatureManifestDigest: signature.DigestStr()}},
						},
					},
				}, nil
			},
			RemoveRepoReferenceFn: func(repo, reference string, manifestDigest godigest.Digest) error {
				calls = append(calls, "RemoveRepoReference")

				return removeRefErr
			},
			DeleteSignatureFn: func(repo string, signedManifestDigest godigest.Digest, sm mTypes.SignatureMetadata) error {
				calls = append(calls, "DeleteSignature")
				So(signedManifestDigest, ShouldEqual, subject.Digest())
				So(sm.SignatureType, ShouldEqual, zcommon.CosignSignature)

				return nil
			},
		}

		deleteSignature := func() error {
			return meta.OnDeleteManifest(repo, signature.DigestStr(), ispec.MediaTypeImageManifest, signature.Digest(),
				signature.ManifestDescriptor.Data, storeController, metaDB, log.NewTestLogger())
		}

		Convey("tags are dropped before the signature is detached", func() {
			So(deleteSignature(), ShouldBeNil)
			So(calls, ShouldResemble, []string{"RemoveRepoReference", "DeleteSignature"})
			So(restoredReferences, ShouldBeEmpty)
		})

		Convey("a failure to drop the tags restores the manifest and keeps the signature recorded", func() {
			removeRefErr = errRemoveRepoRefForHookTest

			err := deleteSignature()
			So(errors.Is(err, zerr.ErrManifestRestoreAttempted), ShouldBeTrue)
			So(errors.Is(err, errRemoveRepoRefForHookTest), ShouldBeTrue)
			So(restoredReferences, ShouldResemble, []string{signature.DigestStr()})
			So(calls, ShouldResemble, []string{"RemoveRepoReference"})
		})

		Convey("a failure to look up recorded signatures restores the manifest and touches no metadata", func() {
			metaDB.GetRepoMetaFn = func(ctx context.Context, repo string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, errGetRepoMetaForHookTest
			}

			err := deleteSignature()
			So(errors.Is(err, zerr.ErrManifestRestoreAttempted), ShouldBeTrue)
			So(errors.Is(err, errGetRepoMetaForHookTest), ShouldBeTrue)
			So(restoredReferences, ShouldResemble, []string{signature.DigestStr()})
			So(calls, ShouldBeEmpty)
		})

		Convey("a repo without metadata records no signature: the digest is removed as an ordinary reference", func() {
			metaDB.GetRepoMetaFn = func(ctx context.Context, repo string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, zerr.ErrRepoMetaNotFound
			}

			So(deleteSignature(), ShouldBeNil)
			So(calls, ShouldResemble, []string{"RemoveRepoReference"})
			So(restoredReferences, ShouldBeEmpty)
		})
	})
}
