package imagestore_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"sync/atomic"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	image "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

// newRemoteDedupeStoreAt returns a store over dir that takes the remote lifecycle, with dedupe on
// and a BoltDB cache recording absolute paths, as remote storage does.
func newRemoteDedupeStoreAt(dir string) (storageTypes.ImageStore, storageTypes.Cache) {
	log := zlog.NewTestLogger()

	cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
		RootDir: dir,
		Name:    "cache",
	}, log)
	So(err, ShouldBeNil)

	return imagestore.NewImageStore(dir, dir, true, true, log, monitoring.NewNopMetricServer(), nil,
		&remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil), cacheDriver
}

func TestRemoteGlobalBlobstore(t *testing.T) {
	content := []byte("remote-global-blobstore-content")
	digest := godigest.FromBytes(content)

	fileSize := func(blobPath string) int64 {
		info, err := os.Stat(blobPath)
		So(err, ShouldBeNil)

		return info.Size()
	}

	Convey("A remote store keeps a pushed payload once, in the global blobstore", t, func() {
		dir := t.TempDir()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)
		ctx := context.Background()

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		repoA := imgStore.BlobPath("repo-a", digest)

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		Convey("the first push moves the content there, and the repo gets a placeholder", func() {
			data, err := os.ReadFile(globalBlobPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
			So(fileSize(repoA), ShouldEqual, 0)

			origin, err := cacheDriver.GetBlob(digest)
			So(err, ShouldBeNil)
			So(origin, ShouldEqual, globalBlobPath)
		})

		Convey("the repo owns the payload, so no sweep can claim it", func() {
			refs, err := cacheDriver.GetReferences(digest)
			So(err, ShouldBeNil)
			So(refs, ShouldResemble, []string{repoA})

			_, err = cacheDriver.ClaimReclaim(digest)
			So(errors.Is(err, zerr.ErrDigestReferenced), ShouldBeTrue)
		})

		Convey("later pushes and mounts own the same payload through placeholders", func() {
			_, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			found, _, err := imgStore.CheckBlob(ctx, "repo-c", digest)
			So(err, ShouldBeNil)
			So(found, ShouldBeTrue)

			for _, repo := range []string{"repo-b", "repo-c"} {
				So(fileSize(imgStore.BlobPath(repo, digest)), ShouldEqual, 0)

				reader, _, err := imgStore.GetBlob(repo, digest, "application/octet-stream")
				So(err, ShouldBeNil)

				data, err := io.ReadAll(reader)
				So(err, ShouldBeNil)
				So(reader.Close(), ShouldBeNil)
				So(data, ShouldResemble, content)
			}

			refs, err := cacheDriver.GetReferences(digest)
			So(err, ShouldBeNil)
			So(refs, ShouldHaveLength, 3)
		})

		Convey("a push over wrong content repairs the payload every placeholder reads", func() {
			So(os.WriteFile(globalBlobPath, []byte("x"), storageConstants.DefaultFilePerms), ShouldBeNil)

			_, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			data, err := os.ReadFile(globalBlobPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		})
	})

	Convey("A push waits for a reclaim sweep's claim on its digest to clear", t, func() {
		dir := t.TempDir()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)
		imagestore.SetLinkerClaimWait(imgStore, 300*time.Millisecond)
		ctx := context.Background()

		// a sweep has claimed an unowned payload for deletion
		So(cacheDriver.RecordGlobal(digest), ShouldBeNil)

		claim, err := cacheDriver.ClaimReclaim(digest)
		So(err, ShouldBeNil)

		Convey("and fails transiently while the claim is held", func() {
			_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
			So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrDigestClaimed), ShouldBeTrue)

			_, err = cacheDriver.GetReferences(digest)
			So(err, ShouldBeNil)

			// the sweep gives up, and the next push owns the payload
			So(cacheDriver.AbandonReclaim(claim), ShouldBeNil)

			_, _, err = imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)
		})

		Convey("and proceeds once the sweep finishes, promoting its own upload", func() {
			imagestore.SetLinkerClaimWait(imgStore, 5*time.Second)

			finished := make(chan error, 1)

			go func() {
				time.Sleep(300 * time.Millisecond)

				finished <- cacheDriver.FinishReclaim(claim)
			}()

			_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)
			So(<-finished, ShouldBeNil)

			data, err := os.ReadFile(imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest))
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)

			refs, err := cacheDriver.GetReferences(digest)
			So(err, ShouldBeNil)
			So(refs, ShouldResemble, []string{imgStore.BlobPath("repo-a", digest)})
		})
	})

	Convey("Deleting a remote repo copy drops its ownership, and never deletes the payload inline", t, func() {
		dir := t.TempDir()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)
		ctx := context.Background()

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		markerPath := path.Join(dir, storageConstants.GlobalBlobsRepo, "_reclaim", digest.Algorithm().String(),
			digest.Encoded())

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := imgStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)
		}

		So(imgStore.DeleteBlob("repo-a", digest), ShouldBeNil)

		refs, err := cacheDriver.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldResemble, []string{imgStore.BlobPath("repo-b", digest)})

		_, err = os.Stat(markerPath)
		So(os.IsNotExist(err), ShouldBeTrue)

		Convey("the last delete leaves the payload, marked for the reclaim sweep", func() {
			So(imgStore.DeleteBlob("repo-b", digest), ShouldBeNil)

			data, err := os.ReadFile(globalBlobPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)

			marker, err := os.ReadFile(markerPath)
			So(err, ShouldBeNil)
			So(string(marker), ShouldContainSubstring, "markedAt")

			// unowned with a recorded payload, so the sweep may claim it
			claim, err := cacheDriver.ClaimReclaim(digest)
			So(err, ShouldBeNil)
			So(cacheDriver.AbandonReclaim(claim), ShouldBeNil)

			Convey("and a re-push meanwhile owns it again, without moving the marker", func() {
				_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
				So(err, ShouldBeNil)

				_, err = cacheDriver.ClaimReclaim(digest)
				So(errors.Is(err, zerr.ErrDigestReferenced), ShouldBeTrue)

				So(imgStore.DeleteBlob("repo-a", digest), ShouldBeNil)

				again, err := os.ReadFile(markerPath)
				So(err, ShouldBeNil)
				So(again, ShouldResemble, marker)
			})
		})
	})

	Convey("After the cache is lost, the dedupe walk gives every repo copy its ownership back", t, func() {
		dir := t.TempDir()
		imgStore, _ := newRemoteDedupeStoreAt(dir)
		ctx := context.Background()

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := imgStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)
		}

		// the same bucket, with a cache that knows nothing, as after a fresh local root
		freshCache := newBoltCacheAbs(t.TempDir())
		imgStore = imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: local.New(true)}, freshCache, nil, nil)

		repoA := imgStore.BlobPath("repo-a", digest)
		repoB := imgStore.BlobPath("repo-b", digest)
		repoC := imgStore.BlobPath("repo-c", digest)

		// a push before the walk takes the first-copy path, which records the payload
		_, _, err := imgStore.FullBlobUpload(ctx, "repo-c", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		So(imgStore.RunDedupeForDigest(ctx, digest, true, []string{repoA, repoB, repoC}), ShouldBeNil)

		refs, err := freshCache.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldContain, repoA)
		So(refs, ShouldContain, repoB)

		// with repo-c gone, the placeholders of repo-a and repo-b still own the payload
		So(imgStore.DeleteBlob("repo-c", digest), ShouldBeNil)

		_, err = freshCache.ClaimReclaim(digest)
		So(errors.Is(err, zerr.ErrDigestReferenced), ShouldBeTrue)

		reader, _, err := imgStore.GetBlob("repo-a", digest, "application/octet-stream")
		So(err, ShouldBeNil)

		data, err := io.ReadAll(reader)
		So(err, ShouldBeNil)
		So(reader.Close(), ShouldBeNil)
		So(data, ShouldResemble, content)
	})

	Convey("After the cache is lost, the dedupe walk lets the sweep reclaim the payload once its repos let go", t,
		func() {
			dir := t.TempDir()
			imgStore, _ := newRemoteDedupeStoreAt(dir)
			ctx := context.Background()

			for _, repo := range []string{"repo-a", "repo-b"} {
				_, _, err := imgStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
				So(err, ShouldBeNil)
			}

			// no push before the walk: only the walk can record the payload in the fresh cache
			freshCache := newBoltCacheAbs(t.TempDir())
			imgStore = imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
				monitoring.NewNopMetricServer(), nil, &remoteNamedDriver{Driver: local.New(true)}, freshCache, nil, nil)

			repoA := imgStore.BlobPath("repo-a", digest)
			repoB := imgStore.BlobPath("repo-b", digest)
			globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

			So(imgStore.RunDedupeForDigest(ctx, digest, true, []string{repoA, repoB}), ShouldBeNil)
			imagestore.FinishDedupeWalk(imgStore)

			So(imgStore.DeleteBlob("repo-a", digest), ShouldBeNil)
			So(imgStore.DeleteBlob("repo-b", digest), ShouldBeNil)

			So(sweep(imgStore, 0), ShouldBeNil)

			_, err := os.Stat(globalBlobPath)
			So(os.IsNotExist(err), ShouldBeTrue)
		})

	Convey("Failing to drop a remote repo copy's ownership does not fail its delete", t, func() {
		dir := t.TempDir()
		boltCache := newBoltCacheAbs(dir)
		cacheDriver := &failingRemoveReferenceCache{Cache: boltCache}
		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		ctx := context.Background()

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		So(imgStore.DeleteBlob("repo-a", digest), ShouldBeNil)

		_, err = os.Stat(imgStore.BlobPath("repo-a", digest))
		So(os.IsNotExist(err), ShouldBeTrue)

		// the reference stays, which keeps the payload, never loses it
		refs, err := boltCache.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldResemble, []string{imgStore.BlobPath("repo-a", digest)})
	})
}

func TestRemoteDedupeWalkPromotesRepoOrigin(t *testing.T) {
	Convey("The dedupe walk moves a manifest pushed after the upgrade into the global blobstore", t, func() {
		dir := t.TempDir()
		ctx := context.Background()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)

		// the same image in two repos: its manifest is written to each repo, never to the blobstore
		img := image.CreateRandomImage()
		for _, repo := range []string{"repo-a", "repo-b"} {
			So(image.WriteImageToFileSystem(img, repo, "tag", storage.StoreController{DefaultStore: imgStore}),
				ShouldBeNil)
		}

		manifestDigest := img.Digest()
		repoA := imgStore.BlobPath("repo-a", manifestDigest)
		repoB := imgStore.BlobPath("repo-b", manifestDigest)
		globalManifestPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, manifestDigest)

		body, err := os.ReadFile(repoA)
		So(err, ShouldBeNil)

		// the walk a restart runs
		So(imgStore.RunDedupeForDigest(ctx, manifestDigest, true, []string{repoA, repoB}), ShouldBeNil)

		data, err := os.ReadFile(globalManifestPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, body)

		origin, err := cacheDriver.GetBlob(manifestDigest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalManifestPath)

		for _, repoPath := range []string{repoA, repoB} {
			info, err := os.Stat(repoPath)
			So(err, ShouldBeNil)
			So(info.Size(), ShouldEqual, 0)
		}

		// deleting the copy that held the content leaves the other repo's manifest readable; by
		// digest, so that no index entry keeps the manifest blob
		So(imgStore.DeleteImageManifest(ctx, "repo-a", manifestDigest.String(), false), ShouldBeNil)

		_, err = os.Stat(repoA)
		So(os.IsNotExist(err), ShouldBeTrue)

		So(sweep(imgStore, 0), ShouldBeNil)

		got, _, _, err := imgStore.GetImageManifest("repo-b", "tag")
		So(err, ShouldBeNil)
		So(got, ShouldResemble, body)
	})
}

func TestRemoteFirstPushRecordsPayloadBeforeOrigin(t *testing.T) {
	Convey("A first push whose payload record fails publishes no origin, so the retry records it", t, func() {
		content := []byte("remote-record-before-origin")
		digest := godigest.FromBytes(content)
		dir := t.TempDir()
		ctx := context.Background()

		cacheDriver := &failingRecordGlobalCache{Cache: newBoltCacheAbs(dir), failures: 1}
		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		So(imgStore, ShouldNotBeNil)

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		_, _, err := imgStore.FullBlobUpload(ctx, "repo", bytes.NewReader(content), digest)
		So(errors.Is(err, errInjectedFault), ShouldBeTrue)

		_, err = cacheDriver.GetBlob(digest)
		So(errors.Is(err, zerr.ErrCacheMiss), ShouldBeTrue)

		// the retry finds the payload the first push moved, and records it before linking to it
		_, _, err = imgStore.FullBlobUpload(ctx, "repo", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		origin, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)

		// recorded, the payload is reclaimed once its last owner is gone instead of leaking
		So(imgStore.DeleteBlob("repo", digest), ShouldBeNil)
		So(sweep(imgStore, 0), ShouldBeNil)

		_, err = os.Stat(globalBlobPath)
		So(os.IsNotExist(err), ShouldBeTrue)
	})
}

// failingRecordGlobalCache fails the first failures calls to RecordGlobal, then delegates.
type failingRecordGlobalCache struct {
	storageTypes.Cache

	failures int
}

func (c *failingRecordGlobalCache) RecordGlobal(digest godigest.Digest) error {
	if c.failures > 0 {
		c.failures--

		return errInjectedFault
	}

	return c.Cache.RecordGlobal(digest)
}

// A manifest delete whose repo copy survives must keep that copy's ownership of the payload: a
// re-push finds the placeholder intact and writes nothing, so it would not record it again, and
// the sweep would then delete the payload the placeholder stands for.
func TestRemoteManifestDeleteFailureKeepsOwnership(t *testing.T) {
	Convey("A migrated manifest whose delete fails keeps its payload through a re-push and a sweep", t, func() {
		dir := t.TempDir()
		ctx := context.Background()

		oldStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, &remoteNamedDriver{Driver: local.New(true)}, nil, nil, nil)

		img := image.CreateRandomImage()
		So(image.WriteImageToFileSystem(img, "repo", "tag", storage.StoreController{DefaultStore: oldStore}),
			ShouldBeNil)

		// the upgrade moves the manifest into the global blobstore and leaves the repo a placeholder
		storeDriver := &faultyDriver{Driver: &remoteNamedDriver{Driver: local.New(true)}}
		cacheDriver := newBoltCacheAbs(dir)
		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, storeDriver, cacheDriver, nil, nil)
		So(imgStore, ShouldNotBeNil)

		manifestDigest := img.Digest()
		repoManifestPath := imgStore.BlobPath("repo", manifestDigest)
		globalManifestPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, manifestDigest)

		info, err := os.Stat(repoManifestPath)
		So(err, ShouldBeNil)
		So(info.Size(), ShouldEqual, 0)

		body, err := os.ReadFile(globalManifestPath)
		So(err, ShouldBeNil)

		storeDriver.fail = func(op, p string) bool { return op == "Delete" && p == repoManifestPath }

		// by digest, so that no index entry keeps the manifest blob
		err = imgStore.DeleteImageManifest(ctx, "repo", manifestDigest.String(), false)
		So(errors.Is(err, zerr.ErrManifestBlobCleanup), ShouldBeTrue)

		storeDriver.fail = nil

		// the placeholder survived, and still owns the payload
		refs, err := cacheDriver.GetReferences(manifestDigest)
		So(err, ShouldBeNil)
		So(refs, ShouldContain, repoManifestPath)

		_, _, err = imgStore.PutImageManifest(ctx, "repo", "tag", ispec.MediaTypeImageManifest, body, nil)
		So(err, ShouldBeNil)

		So(sweep(imgStore, 0), ShouldBeNil)

		data, err := os.ReadFile(globalManifestPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, body)

		got, _, _, err := imgStore.GetImageManifest("repo", "tag")
		So(err, ShouldBeNil)
		So(got, ShouldResemble, body)
	})
}

// failingRemoveReferenceCache is a cache whose RemoveReference always fails.
type failingRemoveReferenceCache struct {
	storageTypes.Cache
}

func (c *failingRemoveReferenceCache) RemoveReference(godigest.Digest, string) (bool, error) {
	return false, errInjectedFault
}

// newBoltCacheAbs returns a BoltDB cache recording absolute paths, as remote storage does.
func newBoltCacheAbs(dir string) storageTypes.Cache {
	cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{RootDir: dir, Name: "cache"},
		zlog.NewTestLogger())
	So(err, ShouldBeNil)

	return cacheDriver
}

// TestRemoteLostPayloadRecovery covers a remote global blobstore payload that storage lost while
// the cache still names it as the origin: a push rebuilds it from its verified upload rather than
// promoting a repo copy to origin, and a read restoring it from a repo copy with content waits for
// a reclaim sweep's claim on the digest instead of bringing back a payload being reclaimed.
func TestRemoteLostPayloadRecovery(t *testing.T) {
	content := []byte("remote-lost-payload")
	digest := godigest.FromBytes(content)

	Convey("A push rebuilds a lost payload from its upload, and placeholders read through it", t, func() {
		dir := t.TempDir()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)
		ctx := context.Background()

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)
		So(os.Remove(globalBlobPath), ShouldBeNil)

		_, _, err = imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		data, err := os.ReadFile(globalBlobPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		origin, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)

		for _, repo := range []string{"repo-a", "repo-b"} {
			info, err := os.Stat(imgStore.BlobPath(repo, digest))
			So(err, ShouldBeNil)
			So(info.Size(), ShouldEqual, 0)

			data, err := imgStore.GetBlobContent(repo, digest)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}
	})

	Convey("A read restoring a lost payload waits for a sweep's claim on the digest", t, func() {
		dir := t.TempDir()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)
		imagestore.SetLinkerClaimWait(imgStore, 300*time.Millisecond)
		ctx := context.Background()

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		// repo-b holds the content itself, as a copy an interrupted upgrade left
		repoB := imgStore.BlobPath("repo-b", digest)
		So(os.MkdirAll(path.Dir(repoB), 0o755), ShouldBeNil)
		So(os.WriteFile(repoB, content, 0o600), ShouldBeNil)
		So(cacheDriver.PutDuplicate(digest, repoB), ShouldBeNil)

		// the last owner went, a sweep claimed the payload, and storage lost it meanwhile
		So(imgStore.DeleteBlob("repo-a", digest), ShouldBeNil)

		claim, err := cacheDriver.ClaimReclaim(digest)
		So(err, ShouldBeNil)
		So(os.Remove(globalBlobPath), ShouldBeNil)

		found, _, err := imgStore.CheckBlob(ctx, "repo-c", digest)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		So(found, ShouldBeFalse)

		// not rebuilt under the claim, and still the origin
		_, err = os.Stat(globalBlobPath)
		So(os.IsNotExist(err), ShouldBeTrue)

		origin, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)

		// the sweep gives up, and the next read restores the payload, owned by repo-b
		So(cacheDriver.AbandonReclaim(claim), ShouldBeNil)

		found, size, err := imgStore.CheckBlob(ctx, "repo-c", digest)
		So(err, ShouldBeNil)
		So(found, ShouldBeTrue)
		So(size, ShouldEqual, len(content))

		data, err := os.ReadFile(globalBlobPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		refs, err := cacheDriver.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldContain, repoB)
	})

	Convey("A read of a lost payload only placeholders share keeps it the origin for a re-push", t, func() {
		dir := t.TempDir()
		ctx := context.Background()

		oldStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, &remoteNamedDriver{Driver: local.New(true)}, nil, nil, nil)

		img := image.CreateRandomImage()
		for _, repo := range []string{"repo-a", "repo-b"} {
			So(image.WriteImageToFileSystem(img, repo, "tag", storage.StoreController{DefaultStore: oldStore}),
				ShouldBeNil)
		}

		// the upgrade moves the manifest into the global blobstore and leaves each repo a placeholder
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)

		manifestDigest := img.Digest()
		globalManifestPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, manifestDigest)

		body, err := os.ReadFile(globalManifestPath)
		So(err, ShouldBeNil)

		for _, repo := range []string{"repo-a", "repo-b"} {
			info, err := os.Stat(imgStore.BlobPath(repo, manifestDigest))
			So(err, ShouldBeNil)
			So(info.Size(), ShouldEqual, 0)
		}

		// storage loses the payload: no copy left holds the content
		So(os.Remove(globalManifestPath), ShouldBeNil)

		found, _, err := imgStore.CheckBlob(ctx, "repo-c", manifestDigest)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		So(found, ShouldBeFalse)

		// a placeholder is not promoted: the payload stays the origin
		origin, err := cacheDriver.GetBlob(manifestDigest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalManifestPath)

		// a re-push rebuilds the payload, and leaves the repo a placeholder
		_, _, err = imgStore.PutImageManifest(ctx, "repo-a", "tag", ispec.MediaTypeImageManifest, body, nil)
		So(err, ShouldBeNil)

		data, err := os.ReadFile(globalManifestPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, body)

		info, err := os.Stat(imgStore.BlobPath("repo-a", manifestDigest))
		So(err, ShouldBeNil)
		So(info.Size(), ShouldEqual, 0)

		// deleting the re-pushing repo's manifest leaves the other copy whole
		So(imgStore.DeleteImageManifest(ctx, "repo-a", manifestDigest.String(), false), ShouldBeNil)

		got, _, _, err := imgStore.GetImageManifest("repo-b", "tag")
		So(err, ShouldBeNil)
		So(got, ShouldResemble, body)
	})

	Convey("Deleting a repo copy with content rebuilds a lost payload instead of promoting a placeholder", t, func() {
		dir := t.TempDir()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)
		ctx := context.Background()

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		// repo-b holds the content itself, as a copy an interrupted upgrade left
		So(imgStore.InitRepo(ctx, "repo-b"), ShouldBeNil)

		repoB := imgStore.BlobPath("repo-b", digest)
		So(os.MkdirAll(path.Dir(repoB), 0o755), ShouldBeNil)
		So(os.WriteFile(repoB, content, 0o600), ShouldBeNil)
		So(cacheDriver.PutDuplicate(digest, repoB), ShouldBeNil)

		So(os.Remove(globalBlobPath), ShouldBeNil)

		So(imgStore.DeleteBlob("repo-b", digest), ShouldBeNil)

		_, err = os.Stat(repoB)
		So(os.IsNotExist(err), ShouldBeTrue)

		// the payload is the origin again, and repo-a is still a placeholder reading through it
		origin, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)

		info, err := os.Stat(imgStore.BlobPath("repo-a", digest))
		So(err, ShouldBeNil)
		So(info.Size(), ShouldEqual, 0)

		data, err := imgStore.GetBlobContent("repo-a", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	})
}

func TestDedupeWalkPublishesOnlyAVerifiedPayload(t *testing.T) {
	content := []byte("walk-promotion-fails-content")
	digest := godigest.FromBytes(content)

	Convey("A walk whose promotion fails leaves no repo copy recorded as the origin", t, func() {
		dir := t.TempDir()
		cacheDriver := newBoltCacheAbs(dir)
		ctx := context.Background()

		globalBlobPath := path.Join(dir, storageConstants.GlobalBlobsRepo, "blobs", digest.Algorithm().String(),
			digest.Encoded())

		var failPromotion atomic.Bool

		failPromotion.Store(true)

		storeDriver := &faultyDriver{Driver: local.New(true), fail: func(op, p string) bool {
			return failPromotion.Load() && op == "Move" && p == globalBlobPath
		}}

		store := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: storeDriver}, cacheDriver, nil, nil)
		So(store, ShouldNotBeNil)

		// a copy with content the cache does not know, as a lost cache leaves
		repoCopy := store.BlobPath("repo-a", digest)
		So(os.MkdirAll(path.Dir(repoCopy), 0o755), ShouldBeNil)
		So(os.WriteFile(repoCopy, content, 0o600), ShouldBeNil)

		So(store.RunDedupeForDigest(ctx, digest, true, []string{repoCopy}), ShouldNotBeNil)

		// not the repo copy: a push would link its placeholder to it
		origin, err := cacheDriver.GetBlob(digest)
		So(origin, ShouldNotEqual, repoCopy)

		if err == nil {
			So(origin, ShouldEqual, globalBlobPath)
		}

		// the next walk promotes it, and only then is the payload the origin
		failPromotion.Store(false)
		So(store.RunDedupeForDigest(ctx, digest, true, []string{repoCopy}), ShouldBeNil)

		origin, err = cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)

		data, err := store.GetBlobContent("repo-a", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	})
}

func TestDedupeWalkRechecksPayloadOnceOwned(t *testing.T) {
	content := []byte("walk-peer-sweep-content")
	digest := godigest.FromBytes(content)

	Convey("A walk rebuilds a payload a peer's sweep deleted before the walk owned it", t, func() {
		dir := t.TempDir()
		cacheDriver := newBoltCacheAbs(dir)
		ctx := context.Background()

		seedStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		So(seedStore, ShouldNotBeNil)

		_, _, err := seedStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		globalBlobPath := seedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		// repo-b holds the content itself, as a copy from a time dedupe was off, and owns nothing
		repoB := seedStore.BlobPath("repo-b", digest)
		So(os.MkdirAll(path.Dir(repoB), 0o755), ShouldBeNil)
		So(os.WriteFile(repoB, content, 0o600), ShouldBeNil)

		// repo-a's copy goes: the payload is unowned, and waits for the sweep
		So(seedStore.DeleteBlob("repo-a", digest), ShouldBeNil)

		peer := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		So(peer, ShouldNotBeNil)
		imagestore.FinishDedupeWalk(peer)

		// the peer sweeps after the walk found the payload, before the walk owns it
		var swept atomic.Bool

		storeDriver := &faultyDriver{Driver: local.New(true), fail: func(op, p string) bool {
			if op == "Stat" && p == repoB && swept.CompareAndSwap(false, true) {
				So(sweep(peer, 0), ShouldBeNil)

				_, err := os.Stat(globalBlobPath)
				So(os.IsNotExist(err), ShouldBeTrue)
			}

			return false
		}}

		store := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: storeDriver}, cacheDriver, nil, nil)
		So(store, ShouldNotBeNil)

		So(store.RunDedupeForDigest(ctx, digest, true, []string{repoB}), ShouldBeNil)
		So(swept.Load(), ShouldBeTrue)

		// repo-b is a placeholder of a payload that holds the content
		data, err := os.ReadFile(globalBlobPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		data, err = store.GetBlobContent("repo-b", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		// owned now, so the peer's next sweep keeps it
		So(sweep(peer, 0), ShouldBeNil)

		data, err = store.GetBlobContent("repo-b", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	})
}

// sweepOnOwn runs a peer's sweep just before the store records path as an owner of a digest, so
// after whatever the store checked first.
type sweepOnOwn struct {
	storageTypes.Cache

	path  string
	swept atomic.Bool
	sweep func()
}

func (c *sweepOnOwn) AddReference(digest godigest.Digest, blobPath string) error {
	if blobPath == c.path && c.swept.CompareAndSwap(false, true) {
		c.sweep()
	}

	return c.Cache.AddReference(digest, blobPath)
}

func TestMountRechecksPayloadOnceOwned(t *testing.T) {
	content := []byte("mount-peer-sweep-content")
	digest := godigest.FromBytes(content)

	Convey("A mount links no placeholder to a payload a peer's sweep deleted before it was owned", t, func() {
		dir := t.TempDir()
		cacheDriver := newBoltCacheAbs(dir)
		ctx := context.Background()

		seedStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		So(seedStore, ShouldNotBeNil)

		_, _, err := seedStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		// repo-a's copy goes: the payload is unowned, and waits for the sweep
		So(seedStore.DeleteBlob("repo-a", digest), ShouldBeNil)

		peer := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		So(peer, ShouldNotBeNil)
		imagestore.FinishDedupeWalk(peer)

		globalBlobPath := seedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		repoC := seedStore.BlobPath("repo-c", digest)

		// the mount has checked the payload, and the peer's sweep runs before repo-c owns it
		ownHook := &sweepOnOwn{Cache: cacheDriver, path: repoC, sweep: func() {
			So(sweep(peer, 0), ShouldBeNil)

			_, err := os.Stat(globalBlobPath)
			So(os.IsNotExist(err), ShouldBeTrue)
		}}

		store := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: local.New(true)}, ownHook, nil, nil)
		So(store, ShouldNotBeNil)

		found, _, err := store.CheckBlob(ctx, "repo-c", digest)
		So(ownHook.swept.Load(), ShouldBeTrue)
		So(found, ShouldBeFalse)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)

		// no placeholder of nothing in repo-c
		_, err = os.Stat(repoC)
		So(os.IsNotExist(err), ShouldBeTrue)
	})
}

// TestRemoteLostPayloadCorruptCopies covers a lost remote payload whose first surviving copy with
// content does not match the digest: the restore passes it over for another copy, and with none
// left a push rebuilds the payload from its verified upload, rather than failing on every retry.
func TestRemoteLostPayloadCorruptCopies(t *testing.T) {
	content := []byte("remote-lost-payload-corrupt-copies")
	digest := godigest.FromBytes(content)

	corrupt := bytes.Repeat([]byte("x"), len(content))

	// setup pushes repo-a, gives each of copies the content it maps to, as copies an
	// interrupted upgrade left, then loses the payload
	setup := func(copies map[string][]byte) (storageTypes.ImageStore, storageTypes.Cache, string) {
		dir := t.TempDir()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(dir)
		ctx := context.Background()

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		for repo, data := range copies {
			So(imgStore.InitRepo(ctx, repo), ShouldBeNil)

			repoPath := imgStore.BlobPath(repo, digest)
			So(os.MkdirAll(path.Dir(repoPath), 0o755), ShouldBeNil)
			So(os.WriteFile(repoPath, data, 0o600), ShouldBeNil)
			So(cacheDriver.PutDuplicate(digest, repoPath), ShouldBeNil)
		}

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		So(os.Remove(globalBlobPath), ShouldBeNil)

		return imgStore, cacheDriver, globalBlobPath
	}

	payloadRestored := func(imgStore storageTypes.ImageStore, cacheDriver storageTypes.Cache, globalBlobPath string) {
		data, err := os.ReadFile(globalBlobPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		origin, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)

		data, err = imgStore.GetBlobContent("repo-a", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	}

	Convey("A push rebuilds the payload from its upload when the only copy is corrupt", t, func() {
		imgStore, cacheDriver, globalBlobPath := setup(map[string][]byte{"repo-b": corrupt})

		_, _, err := imgStore.FullBlobUpload(context.Background(), "repo-c", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		payloadRestored(imgStore, cacheDriver, globalBlobPath)
	})

	Convey("A read restores the payload from a copy after a corrupt one", t, func() {
		// repo-b sorts before repo-c, so it is tried first
		imgStore, cacheDriver, globalBlobPath := setup(map[string][]byte{"repo-b": corrupt, "repo-c": content})

		found, size, err := imgStore.CheckBlob(context.Background(), "repo-d", digest)
		So(err, ShouldBeNil)
		So(found, ShouldBeTrue)
		So(size, ShouldEqual, len(content))

		payloadRestored(imgStore, cacheDriver, globalBlobPath)
	})
}
