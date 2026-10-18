package imagestore_test

import (
	"context"
	"os"
	"testing"
	"time"

	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	image "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

/*
TestManifestRepairExcludesLinks covers a local repair of a stored manifest whose content is wrong
and whose file is the cache origin but no other repo's link yet: a mount of it in another repo,
which links the origin under the blobstore's read lock, must not come between the check that the
file is not shared and the rename of the repaired content over it, or the mount would keep the
wrong content. The mount is started right before that rename, and must wait for it.
*/
func TestManifestRepairExcludesLinks(t *testing.T) {
	Convey("A mount during a local manifest repair links the repaired content", t, func() {
		dir := t.TempDir()
		ctx := context.Background()

		storeDriver := &faultyDriver{Driver: local.New(true)}
		cacheDriver := newBoltCacheAbs(dir)

		imgStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, storeDriver, cacheDriver, nil, nil)
		So(imgStore, ShouldNotBeNil)

		img := image.CreateRandomImage()
		So(image.WriteImageToFileSystem(img, "repo-a", "tag",
			storage.StoreController{DefaultStore: imgStore}), ShouldBeNil)

		digest := img.Digest()
		manifestPath := imgStore.BlobPath("repo-a", digest)

		body, err := os.ReadFile(manifestPath)
		So(err, ShouldBeNil)

		// the origin a mount links, holding wrong content of the right size
		So(cacheDriver.PutBlob(digest, manifestPath), ShouldBeNil)

		corrupt := make([]byte, len(body))
		copy(corrupt, body)
		corrupt[len(corrupt)-2] ^= 0xff
		//nolint:gosec // test path is tempdir-scoped
		So(os.WriteFile(manifestPath, corrupt, 0o600), ShouldBeNil)

		mounted := make(chan error, 1)
		started := false

		storeDriver.fail = func(op, path string) bool {
			if op != "Move" || path != manifestPath || started {
				return false
			}

			started = true

			go func() {
				_, _, err := imgStore.CheckBlob(ctx, "repo-b", digest)
				mounted <- err
			}()

			// long enough for an unblocked mount to link; with the links excluded it must not
			select {
			case err := <-mounted:
				mounted <- err
			case <-time.After(300 * time.Millisecond):
			}

			return false
		}

		_, _, err = imgStore.PutImageManifest(ctx, "repo-a", "tag", ispec.MediaTypeImageManifest, body, nil)
		So(err, ShouldBeNil)
		So(started, ShouldBeTrue)
		So(<-mounted, ShouldBeNil)

		for _, repo := range []string{"repo-a", "repo-b"} {
			data, err := os.ReadFile(imgStore.BlobPath(repo, digest))
			So(err, ShouldBeNil)
			So(data, ShouldResemble, body)
		}
	})
}
