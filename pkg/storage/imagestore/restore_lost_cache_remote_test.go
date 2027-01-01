package imagestore_test

import (
	"bytes"
	"context"
	"os"
	"path"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// openRemoteTestStore opens a store over dir that takes the remote lifecycle, on storeDriver.
func openRemoteTestStore(dir string, dedupe bool, cacheDriver storageTypes.Cache,
	storeDriver storageTypes.Driver,
) storageTypes.ImageStore {
	return imagestore.NewImageStore(dir, dir, dedupe, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
		nil, &remoteNamedDriver{Driver: storeDriver}, cacheDriver, nil, nil)
}

// statHookDriver calls afterStat once each Stat has returned, with the path it was given.
type statHookDriver struct {
	storageTypes.Driver

	afterStat func(path string)
}

func (d *statHookDriver) Stat(path string) (driver.FileInfo, error) {
	binfo, err := d.Driver.Stat(path)

	if d.afterStat != nil {
		d.afterStat(path)
	}

	return binfo, err
}

// calledFrom reports whether a function whose name ends in funcSuffix is on the caller's stack.
func calledFrom(funcSuffix string) bool {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])

	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, funcSuffix) {
			return true
		}

		if !more {
			return false
		}
	}
}

func TestRestoreWithLostCacheReclaimsPayload(t *testing.T) {
	content := []byte("remote-restore-lost-cache-content")
	digest := godigest.FromBytes(content)

	Convey("Turning dedupe off with a new cache restores the copies and leaves the payload to the sweep", t, func() {
		dir := t.TempDir()
		ctx := context.Background()

		dedupedStore := openRemoteTestStore(dir, true, newBoltCacheAbs(dir), local.New(true))
		So(dedupedStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
		}

		globalBlobPath := dedupedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		markerPath := path.Join(dir, storageConstants.GlobalBlobsRepo, "_reclaim", digest.Algorithm().String(),
			digest.Encoded())

		// the new cache records neither the payload nor its owners
		store := openRemoteTestStore(dir, false, newBoltCacheAbs(t.TempDir()), local.New(true))
		So(store, ShouldNotBeNil)
		So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)

		for _, repoPath := range repoPaths {
			data, err := os.ReadFile(repoPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}

		// the restore recorded what it dropped, so the last owner going marked the payload
		_, err := os.Stat(markerPath)
		So(err, ShouldBeNil)

		imagestore.FinishDedupeWalk(store)
		So(sweep(store, 0), ShouldBeNil)

		_, err = os.Stat(globalBlobPath)
		So(os.IsNotExist(err), ShouldBeTrue)
	})

	Convey("A restore resumed with a new cache records the payload it does not read from", t, func() {
		dir := t.TempDir()
		ctx := context.Background()

		dedupedStore := openRemoteTestStore(dir, true, newBoltCacheAbs(dir), local.New(true))
		So(dedupedStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
		}

		// an earlier pass restored repo-a before the restart, and repo-b is still a placeholder
		So(os.WriteFile(repoPaths[0], content, 0o600), ShouldBeNil)

		globalBlobPath := dedupedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		markerPath := path.Join(dir, storageConstants.GlobalBlobsRepo, "_reclaim", digest.Algorithm().String(),
			digest.Encoded())

		store := openRemoteTestStore(dir, false, newBoltCacheAbs(t.TempDir()), local.New(true))
		So(store, ShouldNotBeNil)
		So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)

		for _, repoPath := range repoPaths {
			data, err := os.ReadFile(repoPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}

		_, err := os.Stat(markerPath)
		So(err, ShouldBeNil)

		imagestore.FinishDedupeWalk(store)
		So(sweep(store, 0), ShouldBeNil)

		_, err = os.Stat(globalBlobPath)
		So(os.IsNotExist(err), ShouldBeTrue)
	})

	/* A delete of a placeholder between the restore finding it and recording its ownership would
	drop the ownership first, and the record made after would back no copy: no restore or delete
	drops it then, and the payload is never reclaimed. The delete is started right after the
	restore's Stat of the placeholder, and must wait for the record. */
	Convey("A placeholder deleted while the restore records owners leaves no owner behind", t, func() {
		dir := t.TempDir()
		ctx := context.Background()

		cacheDriver := newBoltCacheAbs(dir)

		dedupedStore := openRemoteTestStore(dir, true, cacheDriver, local.New(true))
		So(dedupedStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := dedupedStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, dedupedStore.BlobPath(repo, digest))
		}

		repoB := repoPaths[1]
		hookDriver := &statHookDriver{Driver: local.New(true)}

		store := openRemoteTestStore(dir, false, cacheDriver, hookDriver)
		So(store, ShouldNotBeNil)

		deleted := make(chan error, 1)
		started := false

		hookDriver.afterStat = func(statPath string) {
			if started || statPath != repoB || !calledFrom(".recordRestoredPayload") {
				return
			}

			started = true

			go func() { deleted <- store.DeleteBlob("repo-b", digest) }()

			// long enough for an unblocked delete to finish; with the repo locked it must not
			select {
			case err := <-deleted:
				deleted <- err
			case <-time.After(300 * time.Millisecond):
			}
		}

		So(store.RunDedupeForDigest(ctx, digest, false, repoPaths), ShouldBeNil)
		So(started, ShouldBeTrue)
		So(<-deleted, ShouldBeNil)

		_, err := os.Stat(repoB)
		So(os.IsNotExist(err), ShouldBeTrue)

		data, err := os.ReadFile(repoPaths[0])
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		refs, err := cacheDriver.GetReferences(digest)
		if err == nil {
			So(refs, ShouldNotContain, repoB)
		}

		// with no owner left, the sweep reclaims the payload
		imagestore.FinishDedupeWalk(store)
		So(sweep(store, 0), ShouldBeNil)

		_, err = os.Stat(dedupedStore.BlobPath(storageConstants.GlobalBlobsRepo, digest))
		So(os.IsNotExist(err), ShouldBeTrue)
	})
}
