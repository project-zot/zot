package imagestore_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"sync/atomic"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

func TestRestoreRemoteGlobalBlobstore(t *testing.T) {
	content := []byte("remote-restore-content")
	digest := godigest.FromBytes(content)

	openStore := func(dir string, dedupe bool, cacheDriver storageTypes.Cache) storageTypes.ImageStore {
		return imagestore.NewImageStore(dir, dir, dedupe, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
			nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
	}

	markerPath := func(dir string) string {
		return path.Join(dir, storageConstants.GlobalBlobsRepo, "_reclaim", digest.Algorithm().String(),
			digest.Encoded())
	}

	exists := func(blobPath string) bool {
		_, err := os.Stat(blobPath)

		return err == nil
	}

	Convey("Turning dedupe off restores remote repo copies and leaves the payload to the sweep", t, func() {
		dir := t.TempDir()
		cacheDriver := newBoltCacheAbs(dir)
		ctx := context.Background()

		dedupedStore := openStore(dir, true, cacheDriver)
		So(dedupedStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
		}

		globalBlobPath := dedupedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		// what the restore walk runs for the digest, once the store is opened with dedupe off
		store := openStore(dir, false, cacheDriver)
		So(store, ShouldNotBeNil)
		So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)

		for _, repoPath := range repoPaths {
			data, err := os.ReadFile(repoPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}

		// no repo owns the payload any more, so it is marked, and the sweep may claim it
		refs, err := cacheDriver.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldBeEmpty)
		So(exists(markerPath(dir)), ShouldBeTrue)

		// the sweep waits for the walk this test runs one digest of
		So(sweep(store, 0), ShouldBeNil)
		So(exists(globalBlobPath), ShouldBeTrue)

		imagestore.FinishDedupeWalk(store)

		So(sweep(store, 0), ShouldBeNil)
		So(exists(globalBlobPath), ShouldBeFalse)

		for _, repo := range []string{"repo-a", "repo-b"} {
			data, err := store.GetBlobContent(repo, digest)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}

		Convey("and a second pass, over copies already restored, changes nothing", func() {
			So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)

			_, err := cacheDriver.GetReferences(digest)
			So(errors.Is(err, zerr.ErrCacheMiss), ShouldBeTrue)
		})
	})

	Convey("A copy deleted and mounted again while the restore walk drops its ownership keeps the payload", t,
		func() {
			dir := t.TempDir()
			boltCache := newBoltCacheAbs(dir)
			ctx := context.Background()

			dedupedStore := openStore(dir, true, boltCache)
			So(dedupedStore, ShouldNotBeNil)

			repoPaths := []string{}

			for _, repo := range []string{"repo-a", "repo-b"} {
				_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
				So(err, ShouldBeNil)

				repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
			}

			globalBlobPath := dedupedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

			// When the walk drops repo-b's ownership, repo-b's copy is deleted and mounted again.
			// The walk holds the lock that delete and mount take, so the mount waits for it and owns
			// the payload after.
			var store storageTypes.ImageStore

			mounted := make(chan error, 1)
			cacheDriver := &interleavingCache{Cache: boltCache, path: repoPaths[1], during: func() {
				go func() {
					if err := store.DeleteBlob("repo-b", digest); err != nil {
						mounted <- err

						return
					}

					_, _, err := store.CheckBlob(ctx, "repo-b", digest)
					mounted <- err
				}()

				select {
				case err := <-mounted:
					mounted <- err
				case <-time.After(200 * time.Millisecond):
				}
			}}

			store = openStore(dir, false, cacheDriver)
			So(store, ShouldNotBeNil)
			So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)
			So(<-mounted, ShouldBeNil)

			refs, err := boltCache.GetReferences(digest)
			So(err, ShouldBeNil)
			So(refs, ShouldResemble, []string{repoPaths[1]})

			imagestore.FinishDedupeWalk(store)
			So(sweep(store, 0), ShouldBeNil)
			So(exists(globalBlobPath), ShouldBeTrue)

			data, err := store.GetBlobContent("repo-b", digest)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		})

	Convey("Deleting a copy a remote store holds with dedupe off leaves nothing for the sweep", t, func() {
		dir := t.TempDir()
		cacheDriver := newBoltCacheAbs(dir)
		ctx := context.Background()

		store := openStore(dir, false, cacheDriver)
		So(store, ShouldNotBeNil)

		_, _, err := store.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		So(store.DeleteBlob("repo-a", digest), ShouldBeNil)
		So(exists(markerPath(dir)), ShouldBeFalse)
	})
}

func TestReenablingDedupeUpgradesAgain(t *testing.T) {
	content := []byte("reenable-dedupe-content")
	digest := godigest.FromBytes(content)

	for _, backend := range []struct {
		name      string
		newDriver func() storageTypes.Driver
	}{
		{"local", func() storageTypes.Driver { return local.New(true) }},
		{"remote", func() storageTypes.Driver { return &remoteNamedDriver{Driver: local.New(true)} }},
	} {
		Convey("Turning dedupe off, then on again, brings back the "+backend.name+" global blobstore", t, func() {
			dir := t.TempDir()
			cacheDriver := newBoltCacheAbs(dir)
			ctx := context.Background()

			openStore := func(dedupe bool) storageTypes.ImageStore {
				return imagestore.NewImageStore(dir, dir, dedupe, true, zlog.NewTestLogger(),
					monitoring.NewNopMetricServer(), nil, backend.newDriver(), cacheDriver, nil, nil)
			}

			dedupedStore := openStore(true)
			So(dedupedStore, ShouldNotBeNil)

			repoPaths := []string{}

			for _, repo := range []string{"repo-a", "repo-b"} {
				_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
				So(err, ShouldBeNil)

				repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
			}

			globalBlobPath := dedupedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

			// with dedupe off the copies get their content back, and a remote payload is reclaimed
			store := openStore(false)
			So(store, ShouldNotBeNil)
			So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)
			imagestore.FinishDedupeWalk(store)
			So(sweep(store, 0), ShouldBeNil)

			_, err := os.Stat(path.Join(dir, storageConstants.BlobstoreMigratedMarker))
			So(errors.Is(err, os.ErrNotExist), ShouldBeTrue)

			// with dedupe on again the upgrade runs, rather than the walk picking a repo copy as origin
			store = openStore(true)
			So(store, ShouldNotBeNil)
			So(store.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)

			data, err := os.ReadFile(globalBlobPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)

			origin, err := cacheDriver.GetBlob(digest)
			So(err, ShouldBeNil)
			So(origin, ShouldEqual, globalBlobPath)

			for _, repo := range []string{"repo-a", "repo-b"} {
				data, err := store.GetBlobContent(repo, digest)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)
			}
		})
	}

	for _, backend := range []struct {
		name      string
		newDriver func() storageTypes.Driver
	}{
		{"local", func() storageTypes.Driver { return local.New(true) }},
		{"remote", func() storageTypes.Driver { return &remoteNamedDriver{Driver: local.New(true)} }},
	} {
		// The restore walk of an empty store has nothing to restore; turning dedupe off must still
		// make the next start with dedupe on upgrade what was pushed meanwhile.
		Convey("An empty "+backend.name+" store pushed to with dedupe off is upgraded when it is turned on", t,
			func() {
				dir := t.TempDir()
				cacheDriver := newBoltCacheAbs(dir)
				ctx := context.Background()
				marker := path.Join(dir, storageConstants.BlobstoreMigratedMarker)

				openStore := func(dedupe bool) storageTypes.ImageStore {
					return imagestore.NewImageStore(dir, dir, dedupe, true, zlog.NewTestLogger(),
						monitoring.NewNopMetricServer(), nil, backend.newDriver(), cacheDriver, nil, nil)
				}

				So(openStore(true), ShouldNotBeNil)

				_, err := os.Stat(marker)
				So(err, ShouldBeNil)

				store := openStore(false)
				So(store, ShouldNotBeNil)

				_, err = os.Stat(marker)
				So(errors.Is(err, os.ErrNotExist), ShouldBeTrue)

				_, _, err = store.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
				So(err, ShouldBeNil)

				store = openStore(true)
				So(store, ShouldNotBeNil)

				globalBlobPath := store.BlobPath(storageConstants.GlobalBlobsRepo, digest)

				origin, err := cacheDriver.GetBlob(digest)
				So(err, ShouldBeNil)
				So(origin, ShouldEqual, globalBlobPath)

				data, err := os.ReadFile(globalBlobPath)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)

				data, err = store.GetBlobContent("repo-a", digest)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)
			})
	}

	Convey("A store opened with dedupe off that cannot remove the migration marker writes no plain copy", t, func() {
		dir := t.TempDir()
		cacheDriver := newBoltCacheAbs(dir)
		ctx := context.Background()

		dedupedStore := newRemoteStore(dir, true, cacheDriver, local.New(true))
		So(dedupedStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
		}

		markerPath := path.Join(dir, storageConstants.BlobstoreMigratedMarker)

		var markerStuck atomic.Bool

		markerStuck.Store(true)

		storeDriver := &faultyDriver{Driver: local.New(true), fail: func(op, p string) bool {
			return markerStuck.Load() && op == "Delete" && path.Base(p) == storageConstants.BlobstoreMigratedMarker
		}}

		// storage a store without dedupe cannot change is no reason to refuse to start
		store := newRemoteStore(dir, false, cacheDriver, storeDriver)
		So(store, ShouldNotBeNil)

		otherContent := []byte("plain-copy-content")
		otherDigest := godigest.FromBytes(otherContent)

		So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldNotBeNil)

		_, _, err := store.FullBlobUpload(ctx, "repo-c", bytes.NewReader(otherContent), otherDigest)
		So(err, ShouldNotBeNil)

		// nothing was restored or written, no ownership dropped, and the marker is still there
		for _, repoPath := range repoPaths {
			binfo, err := os.Stat(repoPath)
			So(err, ShouldBeNil)
			So(binfo.Size(), ShouldEqual, 0)
		}

		_, err = os.Stat(store.BlobPath("repo-c", otherDigest))
		So(errors.Is(err, os.ErrNotExist), ShouldBeTrue)

		refs, err := cacheDriver.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldHaveLength, 2)

		_, err = os.Stat(markerPath)
		So(err, ShouldBeNil)

		// once the marker can be removed, the first write removes it and goes ahead
		markerStuck.Store(false)

		_, _, err = store.FullBlobUpload(ctx, "repo-c", bytes.NewReader(otherContent), otherDigest)
		So(err, ShouldBeNil)

		_, err = os.Stat(markerPath)
		So(errors.Is(err, os.ErrNotExist), ShouldBeTrue)

		So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)

		for _, repoPath := range repoPaths {
			data, err := os.ReadFile(repoPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}
	})
}

func TestRestoreInterruptedWriteKeepsOwnership(t *testing.T) {
	content := []byte("remote-restore-interrupted-content")
	digest := godigest.FromBytes(content)

	Convey("A restore interrupted mid-write leaves the placeholder, and its ownership, for the next pass", t, func() {
		dir := t.TempDir()
		cacheDriver := newBoltCacheAbs(dir)
		ctx := context.Background()

		dedupedStore := newRemoteStore(dir, true, cacheDriver, local.New(true))
		So(dedupedStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
		}

		globalBlobPath := dedupedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		// a write of content that stops halfway, as an Azure write appending in chunks can
		var interrupt atomic.Bool

		interrupt.Store(true)

		storeDriver := &partialWriteDriver{Driver: local.New(true), interrupt: func(_ string, data []byte) bool {
			return interrupt.Load() && bytes.Equal(data, content)
		}}

		store := newRemoteStore(dir, false, cacheDriver, storeDriver)
		So(store, ShouldNotBeNil)

		So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldNotBeNil)

		// the live copy is still the placeholder, still owning the payload
		binfo, err := os.Stat(repoPaths[0])
		So(err, ShouldBeNil)
		So(binfo.Size(), ShouldEqual, 0)

		refs, err := cacheDriver.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldContain, repoPaths[0])

		// the next pass, after a restart, restores every copy whole
		interrupt.Store(false)

		So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)

		for _, repoPath := range repoPaths {
			data, err := os.ReadFile(repoPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}

		// the payload is the sweep's to delete only now that every copy holds the content
		_, err = os.Stat(globalBlobPath)
		So(err, ShouldBeNil)
	})
}

// partialWriteDriver writes only the first half of content to the paths interrupt selects, then fails,
// as a write that appends in chunks and is interrupted does.
type partialWriteDriver struct {
	storageTypes.Driver

	interrupt func(path string, content []byte) bool
}

func (d *partialWriteDriver) WriteFile(filePath string, content []byte) (int, error) {
	if len(content) > 1 && d.interrupt != nil && d.interrupt(filePath, content) {
		n, err := d.Driver.WriteFile(filePath, content[:len(content)/2])
		if err != nil {
			return n, err
		}

		return n, errInjectedFault
	}

	return d.Driver.WriteFile(filePath, content)
}

func TestReupgradeOwnsPayloadBeforePromotion(t *testing.T) {
	content := []byte("reupgrade-peer-sweep-content")
	digest := godigest.FromBytes(content)

	Convey("Re-enabling dedupe keeps a left-behind payload from a peer's sweep before the copies give up content",
		t, func() {
			dir := t.TempDir()
			cacheDriver := newBoltCacheAbs(dir)
			ctx := context.Background()

			dedupedStore := newRemoteStore(dir, true, cacheDriver, local.New(true))
			So(dedupedStore, ShouldNotBeNil)

			repoPaths := []string{}

			for _, repo := range []string{"repo-a", "repo-b"} {
				_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
				So(err, ShouldBeNil)

				repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
			}

			globalBlobPath := dedupedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

			// with dedupe off the copies get their content back, and the payload waits for the sweep
			peer := newRemoteStore(dir, false, cacheDriver, local.New(true))
			So(peer, ShouldNotBeNil)
			So(peer.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)
			imagestore.FinishDedupeWalk(peer)

			_, err := os.Stat(globalBlobPath)
			So(err, ShouldBeNil)

			// dedupe on again: the peer, still running, sweeps while the upgrade records the copies
			var swept atomic.Bool

			hookedCache := &blobstoreFaultyCache{Cache: cacheDriver, fail: func(op, p string) bool {
				if op == "PutBlob" && p == repoPaths[0] && swept.CompareAndSwap(false, true) {
					So(sweep(peer, 0), ShouldBeNil)
				}

				return false
			}}

			store := newRemoteStore(dir, true, hookedCache, local.New(true))
			So(store, ShouldNotBeNil)
			So(swept.Load(), ShouldBeTrue)

			// the payload was owned before the sweep ran, so the placeholders still read the content
			data, err := os.ReadFile(globalBlobPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)

			for i, repo := range []string{"repo-a", "repo-b"} {
				binfo, err := os.Stat(repoPaths[i])
				So(err, ShouldBeNil)
				So(binfo.Size(), ShouldEqual, 0)

				data, err := store.GetBlobContent(repo, digest)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)
			}
		})
}

func newRemoteStore(dir string, dedupe bool, cacheDriver storageTypes.Cache,
	storeDriver storageTypes.Driver,
) storageTypes.ImageStore {
	return imagestore.NewImageStore(dir, dir, dedupe, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
		nil, &remoteNamedDriver{Driver: storeDriver}, cacheDriver, nil, nil)
}

// interleavingCache runs during once, when the first RemoveReference for path is about to happen.
// Later calls, including ones during makes, do not wait for it.
type interleavingCache struct {
	storageTypes.Cache

	path   string
	during func()
	ran    atomic.Bool
}

func (c *interleavingCache) RemoveReference(digest godigest.Digest, path string) (bool, error) {
	if path == c.path && c.ran.CompareAndSwap(false, true) {
		c.during()
	}

	return c.Cache.RemoveReference(digest, path)
}
