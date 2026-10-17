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
