package imagestore_test

import (
	"bytes"
	"context"
	"os"
	"path"
	"testing"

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
}
