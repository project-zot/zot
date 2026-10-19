package imagestore_test

import (
	"bytes"
	"context"
	"os"
	"path"
	"sync/atomic"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// moveHookDriver runs before once, when a Move to destPath is about to happen.
type moveHookDriver struct {
	storageTypes.Driver

	destPath string
	before   func()
	ran      atomic.Bool
}

func (d *moveHookDriver) Move(sourcePath, destPath string) error {
	if destPath == d.destPath && d.ran.CompareAndSwap(false, true) {
		d.before()
	}

	return d.Driver.Move(sourcePath, destPath)
}

// writeRepoCopy writes content as repo's own copy of digest, as a store with dedupe off does.
func writeRepoCopy(imgStore storageTypes.ImageStore, repo string, digest godigest.Digest, content []byte) string {
	So(imgStore.InitRepo(context.Background(), repo), ShouldBeNil)

	blobPath := imgStore.BlobPath(repo, digest)
	So(os.MkdirAll(path.Dir(blobPath), 0o755), ShouldBeNil)
	So(os.WriteFile(blobPath, content, 0o600), ShouldBeNil)

	return blobPath
}

func TestRemoteDedupeWalkOwnership(t *testing.T) {
	content := []byte("remote-walk-ownership-content")
	digest := godigest.FromBytes(content)

	Convey("A walk promoting a repo copy owns it before a peer's sweep, on an old marker, can drop the payload record",
		t, func() {
			dir := t.TempDir()
			cacheDriver := newBoltCacheAbs(dir)
			ctx := context.Background()

			seed := openRemoteTestStore(dir, true, cacheDriver, local.New(true))
			So(seed, ShouldNotBeNil)

			globalBlobPath := seed.BlobPath(storageConstants.GlobalBlobsRepo, digest)
			markerPath := path.Join(dir, storageConstants.GlobalBlobsRepo, "_reclaim", digest.Algorithm().String(),
				digest.Encoded())

			// the digest's last owner went, which left a marker; a peer's sweep then deleted the
			// payload, but has yet to drop its record
			_, _, err := seed.FullBlobUpload(ctx, "repo-old", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)
			So(seed.DeleteBlob("repo-old", digest), ShouldBeNil)

			_, err = os.Stat(markerPath)
			So(err, ShouldBeNil)
			So(os.Remove(globalBlobPath), ShouldBeNil)

			// copies written with dedupe off, which the walk promotes from
			repoPaths := []string{
				writeRepoCopy(seed, "repo-b", digest, content),
				writeRepoCopy(seed, "repo-c", digest, content),
			}

			peer := openRemoteTestStore(dir, true, cacheDriver, local.New(true))
			So(peer, ShouldNotBeNil)
			imagestore.FinishDedupeWalk(peer)

			// the peer's sweep finishes while the walk's copy is staged, before it is published
			hookDriver := &moveHookDriver{Driver: local.New(true), destPath: globalBlobPath, before: func() {
				So(sweep(peer, 0), ShouldBeNil)
			}}

			store := openRemoteTestStore(dir, true, cacheDriver, hookDriver)
			So(store, ShouldNotBeNil)
			So(store.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)
			So(hookDriver.ran.Load(), ShouldBeTrue)

			data, err := os.ReadFile(globalBlobPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)

			// the payload kept its record, so it is reclaimed once its owners are gone instead of leaking
			imagestore.FinishDedupeWalk(store)

			for _, repo := range []string{"repo-b", "repo-c"} {
				So(store.DeleteBlob(repo, digest), ShouldBeNil)
			}

			So(sweep(store, 0), ShouldBeNil)

			_, err = os.Stat(globalBlobPath)
			So(os.IsNotExist(err), ShouldBeTrue)
		})

	Convey("A walk that verifies no copy still owns a placeholder among them, which a later push serves", t, func() {
		dir := t.TempDir()
		ctx := context.Background()

		seed := openRemoteTestStore(dir, true, newBoltCacheAbs(dir), local.New(true))
		So(seed, ShouldNotBeNil)

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := seed.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)
		}

		globalBlobPath := seed.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		// the payload and the cache are lost, and repo-b's copy holds bytes of the right size but
		// the wrong content: no copy verifies, and repo-a's placeholder needs a push to be served
		So(os.Remove(globalBlobPath), ShouldBeNil)

		corrupt := bytes.Repeat([]byte{'x'}, len(content))
		repoPaths := []string{
			seed.BlobPath("repo-a", digest),
			writeRepoCopy(seed, "repo-b", digest, corrupt),
		}

		store := openRemoteTestStore(dir, true, newBoltCacheAbs(t.TempDir()), local.New(true))
		So(store, ShouldNotBeNil)
		So(store.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)
		imagestore.FinishDedupeWalk(store)

		// a push of the right content publishes the payload again
		_, _, err := store.FullBlobUpload(ctx, "repo-c", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		// the corrupt copy and the push's copy go: repo-a's placeholder still owns the payload
		for _, repo := range []string{"repo-b", "repo-c"} {
			So(store.DeleteBlob(repo, digest), ShouldBeNil)
		}

		So(sweep(store, 0), ShouldBeNil)

		data, err := store.GetBlobContent("repo-a", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	})
}
