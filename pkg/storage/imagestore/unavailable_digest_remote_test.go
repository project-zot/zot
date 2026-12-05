package imagestore_test

import (
	"bytes"
	"context"
	"os"
	"path"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
)

/*
TestUnavailableDigestDoesNotBlockReclaim covers a digest whose payload is lost and whose repo
copies are all placeholders: no walk can recover it, which must not keep the sweep from reclaiming
other digests' payloads. A push of the blob makes the placeholders readable again.
*/
func TestUnavailableDigestDoesNotBlockReclaim(t *testing.T) {
	lost := []byte("unavailable-digest-lost")
	lostDigest := godigest.FromBytes(lost)
	unused := []byte("unavailable-digest-unused")
	unusedDigest := godigest.FromBytes(unused)

	for name, state := range map[string]struct{ dedupe, keepCache bool }{
		"dedupe walk":                      {true, true},
		"dedupe walk after a lost cache":   {true, false},
		"restore walk, dedupe turned off,": {false, true},
	} {
		Convey("The "+name+" lets the sweep run", t, func() {
			dir := t.TempDir()
			ctx := context.Background()
			cacheDriver := newBoltCacheAbs(dir)

			seed := newRemoteStore(dir, true, cacheDriver, local.New(true))
			So(seed, ShouldNotBeNil)

			for _, repo := range []string{"repo-a", "repo-b"} {
				_, _, err := seed.FullBlobUpload(ctx, repo, bytes.NewReader(lost), lostDigest)
				So(err, ShouldBeNil)
			}

			lostPayload := seed.BlobPath(storageConstants.GlobalBlobsRepo, lostDigest)
			So(os.Remove(lostPayload), ShouldBeNil)

			if !state.keepCache {
				cacheDriver = newBoltCacheAbs(t.TempDir())
				seed = newRemoteStore(dir, true, cacheDriver, local.New(true))
				So(seed, ShouldNotBeNil)
			}

			_, _, err := seed.FullBlobUpload(ctx, "repo-c", bytes.NewReader(unused), unusedDigest)
			So(err, ShouldBeNil)
			So(seed.DeleteBlob("repo-c", unusedDigest), ShouldBeNil)

			unusedPayload := seed.BlobPath(storageConstants.GlobalBlobsRepo, unusedDigest)

			// a restart, on a store upgraded already: only the walk opens the sweep's gate
			store := newRemoteStore(dir, state.dedupe, cacheDriver, local.New(true))
			So(store, ShouldNotBeNil)
			So(imagestore.BlobRefsRebuilt(store), ShouldBeFalse)

			// no retry during the test: the first walk must be enough
			imagestore.SetDedupeWalkRetry(store, time.Hour, time.Hour)

			taskScheduler := scheduler.NewScheduler(config.New(), monitoring.NewNopMetricServer(), zlog.NewTestLogger())
			taskScheduler.RateLimit = 10 * time.Millisecond
			taskScheduler.RunScheduler()

			defer taskScheduler.Shutdown()

			store.RunDedupeBlobs(0, taskScheduler)
			So(waitFor(10*time.Second, func() bool { return imagestore.BlobRefsRebuilt(store) }), ShouldBeTrue)

			So(sweep(store, 0), ShouldBeNil)

			_, err = os.Stat(unusedPayload)
			So(os.IsNotExist(err), ShouldBeTrue)

			// every placeholder owns the digest, whatever the cache knew before
			refs, err := cacheDriver.GetReferences(lostDigest)
			So(err, ShouldBeNil)
			So(refs, ShouldContain, store.BlobPath("repo-a", lostDigest))
			So(refs, ShouldContain, store.BlobPath("repo-b", lostDigest))

			if !state.dedupe {
				// placeholders remain, so a later start must still scan for them
				_, err = os.Stat(path.Join(dir, storageConstants.DedupeRestoreCompleteMarker))
				So(os.IsNotExist(err), ShouldBeTrue)

				return
			}

			// the push publishes the payload, which its owners keep once the push's own copy goes
			_, _, err = store.FullBlobUpload(ctx, "repo-d", bytes.NewReader(lost), lostDigest)
			So(err, ShouldBeNil)
			So(store.DeleteBlob("repo-d", lostDigest), ShouldBeNil)
			So(sweep(store, 0), ShouldBeNil)

			payload, err := os.ReadFile(lostPayload)
			So(err, ShouldBeNil)
			So(payload, ShouldResemble, lost)

			for _, repo := range []string{"repo-a", "repo-b"} {
				data, err := store.GetBlobContent(repo, lostDigest)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, lost)
			}
		})
	}
}

/*
TestRestoreWalkReleasesRebuiltPayload covers a read, with dedupe off, rebuilding a lost payload from
a copy the restore walk has passed already: the walk does not come back to drop that copy's
ownership, so the rebuild must not leave it behind, or the payload would never be reclaimed.
*/
func TestRestoreWalkReleasesRebuiltPayload(t *testing.T) {
	content := []byte("restore-walk-releases-rebuilt-payload")
	digest := godigest.FromBytes(content)

	Convey("A payload rebuilt from a restored copy is reclaimed once the walk is done", t, func() {
		dir := t.TempDir()
		ctx := context.Background()
		cacheDriver := newBoltCacheAbs(dir)

		seed := newRemoteStore(dir, true, cacheDriver, local.New(true))
		So(seed, ShouldNotBeNil)

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := seed.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)
		}

		store := newRemoteStore(dir, false, cacheDriver, local.New(true))
		So(store, ShouldNotBeNil)

		payload := store.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		repoA, repoB := store.BlobPath("repo-a", digest), store.BlobPath("repo-b", digest)

		// the walk has restored repo-a, and not yet repo-b, when the payload is lost
		So(store.RunDedupeForDigest(ctx, digest, false, []string{repoA}), ShouldBeNil)
		So(os.Remove(payload), ShouldBeNil)

		data, err := store.GetBlobContent("repo-b", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		_, err = os.Stat(payload)
		So(err, ShouldBeNil)

		// only the placeholder needs the payload
		refs, err := cacheDriver.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldResemble, []string{repoB})

		So(store.RunDedupeForDigest(ctx, digest, false, []string{repoB}), ShouldBeNil)
		imagestore.FinishDedupeWalk(store)
		So(sweep(store, 0), ShouldBeNil)

		_, err = os.Stat(payload)
		So(os.IsNotExist(err), ShouldBeTrue)

		for _, repo := range []string{"repo-a", "repo-b"} {
			data, err := store.GetBlobContent(repo, digest)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}
	})
}
