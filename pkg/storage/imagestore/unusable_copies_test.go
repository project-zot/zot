package imagestore_test

import (
	"bytes"
	"context"
	"os"
	"path"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

/*
TestDedupeWalkSkipsDirectories covers a digest-shaped directory under blobs/<alg>/, which
GetAllBlobs lists: the walk takes it for a copy that is not there, neither promoting it, which
fails locally, nor, remotely, taking its zero size for a placeholder. Failing its digest would
keep the walk from ever completing.
*/
func TestDedupeWalkSkipsDirectories(t *testing.T) {
	content := []byte("dedupe-walk-skips-directories")
	digest := godigest.FromBytes(content)
	ctx := context.Background()

	stores := map[string]func(dir string) (storageTypes.ImageStore, storageTypes.Cache){
		"Locally": func(dir string) (storageTypes.ImageStore, storageTypes.Cache) {
			return newLocalDedupeStoreAt(dir, local.New(true))
		},
		"Remotely": newRemoteDedupeStoreAt,
	}

	for name, open := range stores {
		Convey(name, t, func() {
			imgStore, cacheDriver := open(t.TempDir())
			So(imgStore, ShouldNotBeNil)
			So(imgStore.InitRepo(ctx, "repo-a"), ShouldBeNil)

			dirPath := imgStore.BlobPath("repo-a", digest)
			nested := path.Join(dirPath, "nested")
			So(os.MkdirAll(nested, 0o755), ShouldBeNil)

			for _, dedupe := range []bool{true, false} {
				So(imgStore.RunDedupeForDigest(ctx, digest, dedupe, []string{dirPath}), ShouldBeNil)
				So(cacheDriver.HasBlob(digest, dirPath), ShouldBeFalse)
			}

			// beside a real copy, only that one is used
			copyPath := writeRepoCopy(imgStore, "repo-b", digest, content)

			for _, dedupe := range []bool{true, false} {
				So(imgStore.RunDedupeForDigest(ctx, digest, dedupe, []string{dirPath, copyPath}), ShouldBeNil)
				So(cacheDriver.HasBlob(digest, dirPath), ShouldBeFalse)

				data, err := imgStore.GetBlobContent("repo-b", digest)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)
			}

			info, err := os.Stat(nested)
			So(err, ShouldBeNil)
			So(info.IsDir(), ShouldBeTrue)
		})
	}
}

// TestDedupeWalkDropsRejectedOrigin covers a cached origin whose bytes do not match the digest: the
// walk drops its record, so a push of the right content publishes it instead of linking to it.
func TestDedupeWalkDropsRejectedOrigin(t *testing.T) {
	content := []byte("dedupe-walk-drops-rejected-origin")
	digest := godigest.FromBytes(content)
	corrupt := bytes.Repeat([]byte("x"), len(content))

	// locally a walk links its copies unread, so only remotely does it reject one
	Convey("Remotely, a push after the walk serves its own content", t, func() {
		ctx := context.Background()
		imgStore, cacheDriver := newRemoteDedupeStoreAt(t.TempDir())
		So(imgStore, ShouldNotBeNil)

		copyPath := writeRepoCopy(imgStore, "repo-a", digest, corrupt)
		So(cacheDriver.PutBlob(digest, copyPath), ShouldBeNil)

		So(imgStore.RunDedupeForDigest(ctx, digest, true, []string{copyPath}), ShouldBeNil)

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		data, err := imgStore.GetBlobContent("repo-b", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	})
}
