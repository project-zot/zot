package redis

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/alicebob/miniredis/v2"
	godigest "github.com/opencontainers/go-digest"
	"github.com/redis/go-redis/v9"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

func Test(t *testing.T) {
	Convey("Test redis metadb key generation", t, func() {
		miniRedis := miniredis.RunT(t)

		log := log.NewTestLogger()
		So(log, ShouldNotBeNil)

		opts, err := redis.ParseURL("redis://" + miniRedis.Addr())
		So(err, ShouldBeNil)

		client := redis.NewClient(opts)

		params := DBDriverParameters{KeyPrefix: "zot"}

		metaDB, err := New(client, params, log)
		So(err, ShouldBeNil)
		So(metaDB.ImageMetaKey, ShouldEqual, "zot:ImageMeta")
		So(metaDB.RepoMetaKey, ShouldEqual, "zot:RepoMeta")
		So(metaDB.RepoLastUpdatedKey, ShouldEqual, "zot:RepoLastUpdated")
		So(metaDB.RepoBlobsKey, ShouldEqual, "zot:RepoBlobsMeta")
		So(metaDB.UserDataKey, ShouldEqual, "zot:UserData")
		So(metaDB.UserAPIKeysKey, ShouldEqual, "zot:UserAPIKeys")
		So(metaDB.VersionKey, ShouldEqual, "zot:Version")
		So(metaDB.FastRestartStampKey, ShouldEqual, "zot:FastRestartStamp")
		So(metaDB.LocksKey, ShouldEqual, "zot:Locks")

		So(metaDB.getUserLockKey("user1"), ShouldEqual, "zot:Locks:User:user1")
		So(metaDB.getRepoLockKey("repo1"), ShouldEqual, "zot:Locks:Repo:repo1")
		So(metaDB.getImageLockKey("image1"), ShouldEqual, "zot:Locks:Image:image1")
		So(metaDB.getVersionLockKey(), ShouldEqual, "zot:Locks:Version")

		params = DBDriverParameters{KeyPrefix: "someprefix"}

		metaDB, err = New(client, params, log)
		So(err, ShouldBeNil)
		So(metaDB.ImageMetaKey, ShouldEqual, "someprefix:ImageMeta")
		So(metaDB.RepoMetaKey, ShouldEqual, "someprefix:RepoMeta")
		So(metaDB.RepoLastUpdatedKey, ShouldEqual, "someprefix:RepoLastUpdated")
		So(metaDB.RepoBlobsKey, ShouldEqual, "someprefix:RepoBlobsMeta")
		So(metaDB.UserDataKey, ShouldEqual, "someprefix:UserData")
		So(metaDB.UserAPIKeysKey, ShouldEqual, "someprefix:UserAPIKeys")
		So(metaDB.VersionKey, ShouldEqual, "someprefix:Version")
		So(metaDB.FastRestartStampKey, ShouldEqual, "someprefix:FastRestartStamp")
		So(metaDB.LocksKey, ShouldEqual, "someprefix:Locks")

		So(metaDB.getUserLockKey("user1"), ShouldEqual, "someprefix:Locks:User:user1")
		So(metaDB.getRepoLockKey("repo1"), ShouldEqual, "someprefix:Locks:Repo:repo1")
		So(metaDB.getImageLockKey("image1"), ShouldEqual, "someprefix:Locks:Image:image1")
		So(metaDB.getVersionLockKey(), ShouldEqual, "someprefix:Locks:Version")
	})
}

func TestRemoveRepoReferences(t *testing.T) {
	ctx := context.Background()

	Convey("Redis RemoveRepoReferences commits atomically and skips writes on strict error", t, func() {
		miniRedis := miniredis.RunT(t)
		opts, err := redis.ParseURL("redis://" + miniRedis.Addr())
		So(err, ShouldBeNil)

		metaDB, err := New(redis.NewClient(opts), DBDriverParameters{KeyPrefix: "zot"}, log.NewTestLogger())
		So(err, ShouldBeNil)

		repo := "redis-batch"
		img1 := CreateRandomImage()
		img2 := CreateRandomImage()
		img3 := CreateRandomImage()

		for tag, img := range map[string]Image{"v1": img1, "v2": img2, "v3": img3} {
			So(metaDB.SetRepoReference(ctx, repo, tag, img.AsImageMeta()), ShouldBeNil)
		}

		savedV2, err := metaDB.Client.HGet(ctx, metaDB.ImageMetaKey, img2.Digest().String()).Bytes()
		So(err, ShouldBeNil)
		beforeUpdated := metaDB.GetRepoLastUpdated(repo)

		So(metaDB.RemoveRepoReferences(repo, nil), ShouldBeNil)
		So(metaDB.RemoveRepoReferences("missing", []mTypes.RepoMetaRemoval{
			{Reference: "v1", ManifestDigest: img1.Digest()},
		}), ShouldBeNil)
		So(metaDB.GetRepoLastUpdated(repo), ShouldEqual, beforeUpdated)

		So(metaDB.Client.HSet(ctx, metaDB.ImageMetaKey, img2.Digest().String(), []byte("not-a-protobuf")).Err(), ShouldBeNil)

		err = metaDB.RemoveRepoReferences(repo, []mTypes.RepoMetaRemoval{
			{Reference: "v1", ManifestDigest: img1.Digest()},
			{Reference: "v2", ManifestDigest: img2.Digest()},
		})
		So(err, ShouldNotBeNil)

		metaAfter, err := metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(slices.Sorted(maps.Keys(metaAfter.Tags)), ShouldResemble, []string{"v1", "v2", "v3"})
		So(metaDB.GetRepoLastUpdated(repo), ShouldEqual, beforeUpdated)

		// BestEffort error on v2 skips v2 and commits v1.
		So(metaDB.RemoveRepoReferences(repo, []mTypes.RepoMetaRemoval{
			{Reference: "v2", ManifestDigest: img2.Digest(), BestEffort: true},
			{Reference: "v1", ManifestDigest: img1.Digest()},
		}), ShouldBeNil)

		metaAfter, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(slices.Sorted(maps.Keys(metaAfter.Tags)), ShouldResemble, []string{"v2", "v3"})

		So(metaDB.Client.HSet(ctx, metaDB.ImageMetaKey, img2.Digest().String(), savedV2).Err(), ShouldBeNil)
		So(metaDB.RemoveRepoReferences(repo, []mTypes.RepoMetaRemoval{
			{Reference: "v2", ManifestDigest: godigest.Digest(img2.Digest().String())},
		}), ShouldBeNil)

		metaAfter, err = metaDB.GetRepoMeta(ctx, repo)
		So(err, ShouldBeNil)
		So(slices.Sorted(maps.Keys(metaAfter.Tags)), ShouldResemble, []string{"v3"})
	})
}
