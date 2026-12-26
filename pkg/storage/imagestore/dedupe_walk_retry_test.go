package imagestore_test

import (
	"bytes"
	"context"
	"os"
	"sync/atomic"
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

func TestDedupeWalkRetryDelay(t *testing.T) {
	Convey("A failed dedupe walk waits longer after each failure, up to the maximum", t, func() {
		store := newRemoteStore(t.TempDir(), true, newBoltCacheAbs(t.TempDir()), local.New(true))
		So(store, ShouldNotBeNil)

		So(imagestore.DedupeWalkRetryDelay(store, 1), ShouldEqual, time.Minute)
		So(imagestore.DedupeWalkRetryDelay(store, 2), ShouldEqual, 2*time.Minute)
		So(imagestore.DedupeWalkRetryDelay(store, 3), ShouldEqual, 4*time.Minute)
		So(imagestore.DedupeWalkRetryDelay(store, 7), ShouldEqual, time.Hour)
		So(imagestore.DedupeWalkRetryDelay(store, 1000), ShouldEqual, time.Hour)
	})
}

func TestFailedDedupeWalkIsRetried(t *testing.T) {
	unused := []byte("dedupe-walk-retry-unused")
	unusedDigest := godigest.FromBytes(unused)
	kept := []byte("dedupe-walk-retry-kept")
	keptDigest := godigest.FromBytes(kept)

	Convey("A restart's dedupe walk that fails runs again, and the sweep reclaims only after it succeeds", t, func() {
		dir := t.TempDir()
		cacheDriver := newBoltCacheAbs(dir)
		ctx := context.Background()

		firstStore := newRemoteStore(dir, true, cacheDriver, local.New(true))
		So(firstStore, ShouldNotBeNil)

		_, _, err := firstStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(unused), unusedDigest)
		So(err, ShouldBeNil)

		_, _, err = firstStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(kept), keptDigest)
		So(err, ShouldBeNil)

		// no repo uses the payload any more: the sweep's to delete
		So(firstStore.DeleteBlob("repo-a", unusedDigest), ShouldBeNil)

		unusedPayload := firstStore.BlobPath(storageConstants.GlobalBlobsRepo, unusedDigest)
		keptRepoCopy := firstStore.BlobPath("repo-b", keptDigest)

		// a restart: the store is upgraded already, so only the dedupe walk opens the sweep's gate
		var failNext atomic.Bool

		storeDriver := &faultyDriver{Driver: local.New(true), fail: func(op, p string) bool {
			return op == "Stat" && p == keptRepoCopy && failNext.CompareAndSwap(true, false)
		}}

		store := newRemoteStore(dir, true, cacheDriver, storeDriver)
		So(store, ShouldNotBeNil)
		So(imagestore.BlobRefsRebuilt(store), ShouldBeFalse)

		imagestore.SetDedupeWalkRetry(store, time.Second, time.Second)

		log := zlog.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		taskScheduler := scheduler.NewScheduler(config.New(), metrics, log)
		taskScheduler.RateLimit = 10 * time.Millisecond
		taskScheduler.RunScheduler()

		defer taskScheduler.Shutdown()

		// the first walk fails for the kept digest
		failNext.Store(true)
		store.RunDedupeBlobs(0, taskScheduler)

		So(waitFor(10*time.Second, func() bool { return !failNext.Load() }), ShouldBeTrue)

		// the failed walk left the gate closed: the sweep deletes nothing
		time.Sleep(200 * time.Millisecond)
		So(imagestore.BlobRefsRebuilt(store), ShouldBeFalse)
		So(sweep(store, 0), ShouldBeNil)

		_, err = os.Stat(unusedPayload)
		So(err, ShouldBeNil)

		// the walk runs again, succeeds, and the sweep reclaims the unused payload
		So(waitFor(10*time.Second, func() bool { return imagestore.BlobRefsRebuilt(store) }), ShouldBeTrue)
		So(sweep(store, 0), ShouldBeNil)

		_, err = os.Stat(unusedPayload)
		So(os.IsNotExist(err), ShouldBeTrue)

		data, err := store.GetBlobContent("repo-b", keptDigest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, kept)
	})
}

// waitFor polls cond until it holds or timeout passes, and reports whether it held.
func waitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		if cond() {
			return true
		}

		time.Sleep(20 * time.Millisecond)
	}

	return cond()
}
