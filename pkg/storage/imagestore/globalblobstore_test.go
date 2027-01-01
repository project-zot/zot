package imagestore_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	image "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

// The global blobstore lives next to the repositories under the store root, but it is never
// one: no walk may list it as a repository or return its blobs as a repository's.
func TestWalksSkipGlobalBlobstore(t *testing.T) {
	Convey("Repository and digest walks never treat the global blobstore as a repository", t, func() {
		dir := t.TempDir()
		log := zlog.NewTestLogger()

		imgStore := imagestore.NewImageStore(dir, dir, false, true, log, monitoring.NewNopMetricServer(), nil,
			local.New(true), nil, nil, nil)

		img := image.CreateRandomImage()
		So(image.WriteImageToFileSystem(img, "repo", "tag", storage.StoreController{DefaultStore: imgStore}),
			ShouldBeNil)

		digest := godigest.FromBytes(img.Layers[0])

		// make the blobstore look as much like a repository as possible
		blobstore := path.Join(dir, storageConstants.GlobalBlobsRepo)
		blobPath := path.Join(blobstore, ispec.ImageBlobsDir, digest.Algorithm().String(), digest.Encoded())
		So(os.MkdirAll(path.Dir(blobPath), storageConstants.DefaultDirPerms), ShouldBeNil)
		So(os.WriteFile(blobPath, img.Layers[0], storageConstants.DefaultFilePerms), ShouldBeNil)

		for _, name := range []string{ispec.ImageLayoutFile, ispec.ImageIndexFile} {
			content, err := os.ReadFile(path.Join(dir, "repo", name))
			So(err, ShouldBeNil)
			//nolint:gosec // test path is tempdir-scoped
			So(os.WriteFile(path.Join(blobstore, name), content, storageConstants.DefaultFilePerms), ShouldBeNil)
		}

		repos, err := imgStore.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldResemble, []string{"repo"})

		page, _, err := imgStore.GetNextRepositories("", 100, func(string) (bool, error) { return true, nil })
		So(err, ShouldBeNil)
		So(page, ShouldResemble, []string{"repo"})

		processed := map[string]struct{}{}

		for {
			repo, err := imgStore.GetNextRepository(processed)
			So(err, ShouldBeNil)

			if repo == "" {
				break
			}

			So(repo, ShouldNotEqual, storageConstants.GlobalBlobsRepo)

			processed[repo] = struct{}{}
		}

		So(processed, ShouldContainKey, "repo")

		var lastDigests []godigest.Digest

		for {
			next, blobPaths, err := imgStore.GetNextDigestWithBlobPaths(repos, lastDigests)
			So(err, ShouldBeNil)

			if next == "" {
				break
			}

			for _, blobPath := range blobPaths {
				So(strings.Contains(blobPath, storageConstants.GlobalBlobsRepo), ShouldBeFalse)
			}

			lastDigests = append(lastDigests, next)
		}

		So(lastDigests, ShouldContain, digest)
	})
}

func TestLocalGlobalBlobstore(t *testing.T) {
	content := []byte("global-blobstore-content")
	digest := godigest.FromBytes(content)

	// recordPath turns a cache record, relative on local storage, into a store path
	recordPath := func(dir, record string) string { return path.Join(dir, record) }

	sameFile := func(path1, path2 string) bool {
		info1, err := os.Stat(path1)
		So(err, ShouldBeNil)

		info2, err := os.Stat(path2)
		So(err, ShouldBeNil)

		return os.SameFile(info1, info2)
	}

	Convey("A local store keeps deduped content once, in the global blobstore", t, func() {
		dir := t.TempDir()
		imgStore, cacheDriver := newLocalDedupeStoreAt(dir, local.New(true))
		ctx := context.Background()

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		repoA := imgStore.BlobPath("repo-a", digest)
		repoB := imgStore.BlobPath("repo-b", digest)

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		Convey("the first push puts the content in the blobstore, recorded as the origin", func() {
			data, err := os.ReadFile(globalBlobPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
			So(sameFile(globalBlobPath, repoA), ShouldBeTrue)

			record, err := cacheDriver.GetBlob(digest)
			So(err, ShouldBeNil)
			So(recordPath(dir, record), ShouldEqual, globalBlobPath)
			So(cacheDriver.HasBlob(digest, repoA), ShouldBeTrue)
		})

		Convey("a second repo shares the same inode", func() {
			_, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)
			So(sameFile(globalBlobPath, repoB), ShouldBeTrue)

			repos, err := imgStore.GetAllDedupeReposCandidates(digest)
			So(err, ShouldBeNil)
			So(repos, ShouldHaveLength, 2)
			So(repos, ShouldContain, "repo-a")
			So(repos, ShouldContain, "repo-b")
		})

		Convey("the blobstore copy is deleted with the last repo copy, and not before", func() {
			_, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			So(imgStore.DeleteBlob("repo-a", digest), ShouldBeNil)

			data, err := os.ReadFile(repoB)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)

			_, err = os.Stat(globalBlobPath)
			So(err, ShouldBeNil)

			So(imgStore.DeleteBlob("repo-b", digest), ShouldBeNil)

			_, err = os.Stat(globalBlobPath)
			So(os.IsNotExist(err), ShouldBeTrue)

			_, err = cacheDriver.GetBlob(digest)
			So(errors.Is(err, zerr.ErrCacheMiss), ShouldBeTrue)
		})

		Convey("a push over wrong shared content repairs it through the blobstore", func() {
			_, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			So(os.Truncate(globalBlobPath, 3), ShouldBeNil)

			_, _, err = imgStore.FullBlobUpload(ctx, "repo-c", bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			for _, blobPath := range []string{globalBlobPath, repoA, repoB, imgStore.BlobPath("repo-c", digest)} {
				data, err := os.ReadFile(blobPath)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)
			}
		})
	})

	/* The first copy of a digest is moved from the upload into the global blobstore, then recorded
	and linked into the repo. A failure after the move leaves the payload in place and the upload
	session consumed: retrying that session fails, and the client's fresh upload must recover,
	linking to the recorded origin or moving onto the payload left there. */
	for _, failure := range []struct {
		name    string
		wantErr error
		store   func(dir string) (storageTypes.ImageStore, storageTypes.Cache)
	}{
		{"linking the repo copy", errDriverFailed, func(dir string) (storageTypes.ImageStore, storageTypes.Cache) {
			// the first Link is the one making the repo copy
			return newLocalDedupeStoreAt(dir, &failingLinkDriver{Driver: local.New(true), failures: 1})
		}},
		{"recording the origin", errPutBlobFailed, func(dir string) (storageTypes.ImageStore, storageTypes.Cache) {
			cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
				RootDir: dir, Name: "cache", UseRelPaths: true,
			}, zlog.NewTestLogger())
			So(err, ShouldBeNil)

			// an empty store opens without recording anything, so the push meets the failure
			return imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(), monitoring.NewNopMetricServer(),
				nil, local.New(true), &failingPutBlobCache{Cache: cacheDriver, failures: 1}, nil, nil), cacheDriver
		}},
	} {
		Convey("A first push that fails "+failure.name+" after the blobstore copy is made can be pushed again", t,
			func() {
				dir := t.TempDir()
				imgStore, cacheDriver := failure.store(dir)
				ctx := context.Background()

				So(imgStore.InitRepo(ctx, "repo-a"), ShouldBeNil)

				globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
				repoBlobPath := imgStore.BlobPath("repo-a", digest)

				uuid, err := imgStore.NewBlobUpload(ctx, "repo-a", godigest.Canonical)
				So(err, ShouldBeNil)

				_, err = imgStore.PutBlobChunkStreamed(ctx, "repo-a", uuid, bytes.NewReader(content))
				So(err, ShouldBeNil)

				err = imgStore.FinishBlobUpload("repo-a", uuid, bytes.NewReader(nil), digest)
				So(errors.Is(err, failure.wantErr), ShouldBeTrue)

				// the payload was made, the repo copy was not
				data, err := os.ReadFile(globalBlobPath)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)

				_, err = os.Stat(repoBlobPath)
				So(os.IsNotExist(err), ShouldBeTrue)

				// the move consumed the upload, so its session cannot be finished again
				err = imgStore.FinishBlobUpload("repo-a", uuid, bytes.NewReader(nil), digest)
				So(errors.Is(err, zerr.ErrUploadNotFound), ShouldBeTrue)

				// a new upload of the same content completes the push
				uuid, err = imgStore.NewBlobUpload(ctx, "repo-a", godigest.Canonical)
				So(err, ShouldBeNil)

				_, err = imgStore.PutBlobChunkStreamed(ctx, "repo-a", uuid, bytes.NewReader(content))
				So(err, ShouldBeNil)

				So(imgStore.FinishBlobUpload("repo-a", uuid, bytes.NewReader(nil), digest), ShouldBeNil)

				So(sameFile(globalBlobPath, repoBlobPath), ShouldBeTrue)

				data, err = imgStore.GetBlobContent("repo-a", digest)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)

				record, err := cacheDriver.GetBlob(digest)
				So(err, ShouldBeNil)
				So(recordPath(dir, record), ShouldEqual, globalBlobPath)
			})
	}

	Convey("A push after the cache is lost links to the payload already in the global blobstore", t, func() {
		dir := t.TempDir()
		imgStore, _ := newLocalDedupeStoreAt(dir, local.New(true))
		ctx := context.Background()

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		repoA := imgStore.BlobPath("repo-a", digest)
		repoB := imgStore.BlobPath("repo-b", digest)

		_, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		// a new cache, and no dedupe walk yet: the upgrade marker is there, so nothing is recorded
		So(os.Remove(path.Join(dir, "cache.db")), ShouldBeNil)

		imgStore, cacheDriver := newLocalDedupeStoreAt(dir, local.New(true))

		_, _, err = imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		// the payload kept its inode, which both repo copies share
		So(sameFile(globalBlobPath, repoA), ShouldBeTrue)
		So(sameFile(globalBlobPath, repoB), ShouldBeTrue)

		record, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(recordPath(dir, record), ShouldEqual, globalBlobPath)

		// repo-a still uses the digest, so deleting repo-b's copy keeps the payload
		So(imgStore.DeleteBlob("repo-b", digest), ShouldBeNil)

		data, err := os.ReadFile(globalBlobPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	})

	Convey("A local store with dedupe off stores each copy in its repo, never in the global blobstore", t, func() {
		dir := t.TempDir()
		imgStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), nil, nil, nil)

		_, _, err := imgStore.FullBlobUpload(context.Background(), "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		_, err = os.Stat(path.Join(dir, storageConstants.GlobalBlobsRepo))
		So(os.IsNotExist(err), ShouldBeTrue)
	})
}

func TestUpgradeLocalStoreToGlobalBlobstore(t *testing.T) {
	content := []byte("legacy-dedupe-content")
	digest := godigest.FromBytes(content)

	// legacyStore lays out what an earlier release left with dedupe on: two repos sharing an
	// inode, the first one recorded in the cache as the origin, and no migration marker
	legacyStore := func(dir string, cacheDriver storageTypes.Cache) (string, string) {
		repoA := path.Join(dir, "repo-a", ispec.ImageBlobsDir, digest.Algorithm().String(), digest.Encoded())
		repoB := path.Join(dir, "repo-b", ispec.ImageBlobsDir, digest.Algorithm().String(), digest.Encoded())

		oldStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), nil, nil, nil)

		for _, repo := range []string{"repo-a", "repo-b"} {
			So(oldStore.InitRepo(context.Background(), repo), ShouldBeNil)
		}

		So(os.MkdirAll(path.Dir(repoA), storageConstants.DefaultDirPerms), ShouldBeNil)
		So(os.MkdirAll(path.Dir(repoB), storageConstants.DefaultDirPerms), ShouldBeNil)
		So(os.WriteFile(repoA, content, storageConstants.DefaultFilePerms), ShouldBeNil)
		So(os.Link(repoA, repoB), ShouldBeNil)
		So(cacheDriver.PutBlob(digest, repoA), ShouldBeNil)
		So(cacheDriver.PutBlob(digest, repoB), ShouldBeNil)

		return repoA, repoB
	}

	newCache := func(dir string) storageTypes.Cache {
		cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, zlog.NewTestLogger())
		So(err, ShouldBeNil)

		return cacheDriver
	}

	openStore := func(dir string, cacheDriver storageTypes.Cache) storageTypes.ImageStore {
		return imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), cacheDriver, nil, nil)
	}

	Convey("The upgrade makes the global blobstore copy the origin an earlier release recorded", t, func() {
		dir := t.TempDir()
		cacheDriver := newCache(dir)
		repoA, repoB := legacyStore(dir, cacheDriver)

		So(openStore(dir, cacheDriver), ShouldNotBeNil)

		globalBlobPath := path.Join(dir, storageConstants.GlobalBlobsRepo, ispec.ImageBlobsDir,
			digest.Algorithm().String(), digest.Encoded())

		record, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(path.Join(dir, record), ShouldEqual, globalBlobPath)
		So(cacheDriver.HasBlob(digest, repoA), ShouldBeTrue)
		So(cacheDriver.HasBlob(digest, repoB), ShouldBeTrue)

		_, err = os.Stat(path.Join(dir, storageConstants.BlobstoreMigratedMarker))
		So(err, ShouldBeNil)
	})

	Convey("The upgrade links copies written with dedupe off, so deleting one keeps the payload", t, func() {
		dir := t.TempDir()

		// with dedupe off each repo holds its own copy, on its own inode
		oldStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), nil, nil, nil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := oldStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, oldStore.BlobPath(repo, digest))
		}

		cacheDriver := newCache(dir)
		imgStore := openStore(dir, cacheDriver)
		So(imgStore, ShouldNotBeNil)

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)
		globalInfo, err := os.Stat(globalBlobPath)
		So(err, ShouldBeNil)

		for _, repoPath := range repoPaths {
			repoInfo, err := os.Stat(repoPath)
			So(err, ShouldBeNil)
			So(os.SameFile(globalInfo, repoInfo), ShouldBeTrue)
		}

		// no temp link is left in an upload dir
		for _, repo := range []string{"repo-a", "repo-b"} {
			entries, err := os.ReadDir(path.Join(dir, repo, storageConstants.BlobUploadDir))
			So(err, ShouldBeNil)
			So(entries, ShouldBeEmpty)
		}

		// before any dedupe walk, repo-b's copy still keeps the payload
		So(imgStore.DeleteBlob("repo-a", digest), ShouldBeNil)

		data, err := os.ReadFile(globalBlobPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		So(imgStore.RunDedupeForDigest(context.Background(), digest, true, repoPaths[1:]), ShouldBeNil)

		record, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(path.Join(dir, record), ShouldEqual, globalBlobPath)

		data, err = imgStore.GetBlobContent("repo-b", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	})

	Convey("An upgrade that fails is not marked done, and the next start completes it", t, func() {
		dir := t.TempDir()
		boltCache := newCache(dir)
		legacyStore(dir, boltCache)

		So(openStore(dir, &failingSetOriginCache{Cache: boltCache, failures: 1}), ShouldBeNil)

		_, err := os.Stat(path.Join(dir, storageConstants.BlobstoreMigratedMarker))
		So(os.IsNotExist(err), ShouldBeTrue)

		So(openStore(dir, boltCache), ShouldNotBeNil)

		_, err = os.Stat(path.Join(dir, storageConstants.BlobstoreMigratedMarker))
		So(err, ShouldBeNil)
	})

	Convey("Deleting a migrated manifest reclaims its global blobstore copy", t, func() {
		dir := t.TempDir()

		oldStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), nil, nil, nil)

		img := image.CreateRandomImage()
		So(image.WriteImageToFileSystem(img, "repo", "tag", storage.StoreController{DefaultStore: oldStore}),
			ShouldBeNil)

		imgStore := openStore(dir, newCache(dir))
		So(imgStore, ShouldNotBeNil)

		manifestDigest := img.Digest()
		globalManifestPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, manifestDigest)

		_, err := os.Stat(globalManifestPath)
		So(err, ShouldBeNil)

		// by digest, so that no index entry keeps the manifest blob
		So(imgStore.DeleteImageManifest(context.Background(), "repo", manifestDigest.String(), false), ShouldBeNil)

		_, err = os.Stat(imgStore.BlobPath("repo", manifestDigest))
		So(os.IsNotExist(err), ShouldBeTrue)

		_, err = os.Stat(globalManifestPath)
		So(os.IsNotExist(err), ShouldBeTrue)
	})
}

func TestDedupeWalkKeepsGlobalBlobstoreOrigin(t *testing.T) {
	Convey("The local dedupe walk keeps the global blobstore copy as the origin", t, func() {
		content := []byte("dedupe-walk-origin")
		digest := godigest.FromBytes(content)
		dir := t.TempDir()
		ctx := context.Background()

		cacheDriver := newBoltCacheAbs(dir)
		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), cacheDriver, nil, nil)
		So(imgStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := imgStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, imgStore.BlobPath(repo, digest))
		}

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		// every repo copy is a hardlink with content, which the walk once took for an origin
		So(imgStore.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)

		origin, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)
	})

	Convey("The walk leaves an origin a relative-path cache already records alone", t, func() {
		content := []byte("dedupe-walk-relative-origin")
		digest := godigest.FromBytes(content)
		dir := t.TempDir()
		ctx := context.Background()

		relCache, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir: dir, Name: "cache", UseRelPaths: true,
		}, zlog.NewTestLogger())
		So(err, ShouldBeNil)

		// any change of origin fails the walk: the record is already the payload's
		cacheDriver := &failingSetOriginCache{Cache: relCache, failures: 1}
		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), cacheDriver, nil, nil)
		So(imgStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := imgStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, imgStore.BlobPath(repo, digest))
		}

		So(imgStore.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)
		So(cacheDriver.failures, ShouldEqual, 1)

		origin, err := relCache.GetBlob(digest)
		So(err, ShouldBeNil)
		So(path.Join(dir, origin), ShouldEqual, imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest))
	})
}

func TestSharedManifestRepairReplacesTheInode(t *testing.T) {
	Convey("A push over a corrupt shared manifest replaces it for every repo, not in place", t, func() {
		dir := t.TempDir()
		ctx := context.Background()
		moveDriver := &failingMoveDriver{Driver: local.New(true)}
		imgStore, _ := newLocalDedupeStoreAt(dir, moveDriver)
		storeController := storage.StoreController{DefaultStore: imgStore}

		img := image.CreateRandomImage()
		for _, repo := range []string{"repo-a", "repo-b"} {
			So(image.WriteImageToFileSystem(img, repo, "tag", storeController), ShouldBeNil)
		}

		body, manifestDigest, mediaType, err := imgStore.GetImageManifest("repo-a", "tag")
		So(err, ShouldBeNil)

		repoA := imgStore.BlobPath("repo-a", manifestDigest)
		repoB := imgStore.BlobPath("repo-b", manifestDigest)
		payload := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, manifestDigest)

		// both repo copies and the payload as links of one inode, as the dedupe walk leaves them;
		// made by hand, so the cache records none of them and only the repair's scan finds repo-b
		So(os.MkdirAll(path.Dir(payload), 0o755), ShouldBeNil)
		So(os.Link(repoA, payload), ShouldBeNil)
		So(os.Remove(repoB), ShouldBeNil)
		So(os.Link(repoA, repoB), ShouldBeNil)

		// corrupt in place, same size: every repo's copy reads the corruption
		corrupt := bytes.Clone(body)
		corrupt[len(corrupt)-2] ^= 0xff
		So(os.WriteFile(payload, corrupt, 0o600), ShouldBeNil)

		// a reader of repo-b's copy, open across the repair
		reader, err := os.Open(repoB)
		So(err, ShouldBeNil)

		defer reader.Close()

		/* A repair that fails after relinking repo-a's copy: the payload is the canonical copy and
		is replaced last, so it still reads wrong, and repo-a's copy is rolled back onto its inode.
		Had the payload been replaced first, it would read right while repo-b's copy read wrong. */
		moveDriver.skip, moveDriver.failures = 1, 1

		_, _, err = imgStore.PutImageManifest(ctx, "repo-a", "tag", mediaType, body, nil)
		So(err, ShouldNotBeNil)

		oldInfo, err := os.Stat(payload)
		So(err, ShouldBeNil)

		for _, repoPath := range []string{repoA, repoB, payload} {
			data, err := os.ReadFile(repoPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, corrupt)

			info, err := os.Stat(repoPath)
			So(err, ShouldBeNil)
			So(os.SameFile(info, oldInfo), ShouldBeTrue)
		}

		// the repair needs the blobstore's write lock: it waits while a reader holds the read lock
		held, release, released := make(chan struct{}), make(chan struct{}), make(chan struct{})

		go func() {
			defer close(released)

			_ = imgStore.WithBlobstoreReadLock(func() error {
				close(held)
				<-release

				return nil
			})
		}()

		<-held

		done := make(chan error, 1)
		moveDriver.moved = nil

		go func() {
			_, _, err := imgStore.PutImageManifest(ctx, "repo-a", "tag", mediaType, body, nil)
			done <- err
		}()

		select {
		case err := <-done:
			close(release)
			<-released
			So(err, ShouldBeNil)
			So("the repair did not wait for the blobstore write lock", ShouldBeEmpty)
		case <-time.After(200 * time.Millisecond):
		}

		close(release)
		<-released

		select {
		case err := <-done:
			So(err, ShouldBeNil)
		case <-time.After(10 * time.Second):
			So("the repair did not finish", ShouldBeEmpty)
		}

		// the canonical copy is replaced last, once every other copy reads the repair
		So(moveDriver.moved, ShouldNotBeEmpty)
		So(moveDriver.moved[len(moveDriver.moved)-1], ShouldEqual, payload)

		// the old inode was left whole for the reader that had it open
		data, err := io.ReadAll(reader)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, corrupt)

		payloadInfo, err := os.Stat(payload)
		So(err, ShouldBeNil)

		for _, repoPath := range []string{repoA, repoB, payload} {
			data, err := os.ReadFile(repoPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, body)

			info, err := os.Stat(repoPath)
			So(err, ShouldBeNil)
			So(os.SameFile(info, payloadInfo), ShouldBeTrue)
		}

		got, _, _, err := imgStore.GetImageManifest("repo-b", "tag")
		So(err, ShouldBeNil)
		So(got, ShouldResemble, body)
	})
}

var errPutBlobFailed = errors.New("put blob failed") //nolint: gochecknoglobals

// failingPutBlobCache fails the first failures calls to PutBlob, then delegates.
type failingPutBlobCache struct {
	storageTypes.Cache

	failures int
}

func (c *failingPutBlobCache) PutBlob(digest godigest.Digest, path string) error {
	if c.failures > 0 {
		c.failures--

		return errPutBlobFailed
	}

	return c.Cache.PutBlob(digest, path)
}

func TestDedupeWalkPromotesRepoCopies(t *testing.T) {
	content := []byte("dedupe-walk-promote")
	digest := godigest.FromBytes(content)

	for _, testCase := range []struct {
		name      string
		newDriver func() storageTypes.Driver
		remote    bool
	}{
		{"local", func() storageTypes.Driver { return local.New(true) }, false},
		{"remote", func() storageTypes.Driver { return &remoteNamedDriver{Driver: local.New(true)} }, true},
	} {
		Convey("The "+testCase.name+" dedupe walk promotes a digest the global blobstore has no copy of", t, func() {
			dir := t.TempDir()
			ctx := context.Background()
			cacheDriver := newBoltCacheAbs(dir)

			imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
				monitoring.NewNopMetricServer(), nil, testCase.newDriver(), cacheDriver, nil, nil)
			So(imgStore, ShouldNotBeNil)

			// full copies in two repos the cache does not know, as a manifest written to its repo is
			repoPaths := []string{imgStore.BlobPath("repo-a", digest), imgStore.BlobPath("repo-b", digest)}

			for _, repoPath := range repoPaths {
				So(os.MkdirAll(path.Dir(repoPath), storageConstants.DefaultDirPerms), ShouldBeNil)
				So(os.WriteFile(repoPath, content, storageConstants.DefaultFilePerms), ShouldBeNil)
			}

			globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

			So(imgStore.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)

			data, err := os.ReadFile(globalBlobPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)

			origin, err := cacheDriver.GetBlob(digest)
			So(err, ShouldBeNil)
			So(origin, ShouldEqual, globalBlobPath)

			globalInfo, err := os.Stat(globalBlobPath)
			So(err, ShouldBeNil)

			for _, repoPath := range repoPaths {
				repoInfo, err := os.Stat(repoPath)
				So(err, ShouldBeNil)

				if testCase.remote {
					// a placeholder of the payload, which its repo owns
					So(repoInfo.Size(), ShouldEqual, 0)
				} else {
					So(os.SameFile(globalInfo, repoInfo), ShouldBeTrue)
				}
			}

			if testCase.remote {
				refs, err := cacheDriver.GetReferences(digest)
				So(err, ShouldBeNil)

				for _, repoPath := range repoPaths {
					So(refs, ShouldContain, repoPath)
				}
			}

			for _, repo := range []string{"repo-a", "repo-b"} {
				data, err := imgStore.GetBlobContent(repo, digest)
				So(err, ShouldBeNil)
				So(data, ShouldResemble, content)
			}
		})
	}
}

func TestDedupeWalkPassesOverACorruptCopy(t *testing.T) {
	Convey("The remote dedupe walk promotes the first copy that matches its digest", t, func() {
		content := []byte("dedupe-walk-corrupt")
		digest := godigest.FromBytes(content)
		dir := t.TempDir()
		ctx := context.Background()
		cacheDriver := newBoltCacheAbs(dir)

		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		So(imgStore, ShouldNotBeNil)

		// repo-a's copy has the size of the content but not its bytes
		corrupt := bytes.Repeat([]byte("x"), len(content))
		repoPaths := []string{imgStore.BlobPath("repo-a", digest), imgStore.BlobPath("repo-b", digest)}

		for i, blob := range [][]byte{corrupt, content} {
			So(os.MkdirAll(path.Dir(repoPaths[i]), storageConstants.DefaultDirPerms), ShouldBeNil)
			So(os.WriteFile(repoPaths[i], blob, storageConstants.DefaultFilePerms), ShouldBeNil)
		}

		So(imgStore.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		data, err := os.ReadFile(globalBlobPath)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)

		origin, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)

		// the corrupt copy is now a placeholder of the verified payload
		for _, repo := range []string{"repo-a", "repo-b"} {
			data, err := imgStore.GetBlobContent(repo, digest)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}
	})
}

func TestDedupeWalkRecordsNoCorruptOrigin(t *testing.T) {
	Convey("The remote dedupe walk leaves a digest alone when no copy matches it", t, func() {
		content := []byte("dedupe-walk-all-corrupt")
		digest := godigest.FromBytes(content)
		dir := t.TempDir()
		ctx := context.Background()
		cacheDriver := newBoltCacheAbs(dir)

		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		So(imgStore, ShouldNotBeNil)

		// both copies have the size of the content but not its bytes
		corrupt := [][]byte{bytes.Repeat([]byte("x"), len(content)), bytes.Repeat([]byte("y"), len(content))}
		repoPaths := []string{imgStore.BlobPath("repo-a", digest), imgStore.BlobPath("repo-b", digest)}

		for i, blob := range corrupt {
			So(os.MkdirAll(path.Dir(repoPaths[i]), storageConstants.DefaultDirPerms), ShouldBeNil)
			So(os.WriteFile(repoPaths[i], blob, storageConstants.DefaultFilePerms), ShouldBeNil)
		}

		// the walk completes, the digest's copies untouched and none of them recorded as the origin
		So(imgStore.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)

		_, err := cacheDriver.GetBlob(digest)
		So(errors.Is(err, zerr.ErrCacheMiss), ShouldBeTrue)

		for i, repoPath := range repoPaths {
			data, err := os.ReadFile(repoPath)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, corrupt[i])
		}

		// so a push of the right content still publishes it, rather than linking to a corrupt copy
		_, _, err = imgStore.FullBlobUpload(ctx, "repo-c", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		data, err := imgStore.GetBlobContent("repo-c", digest)
		So(err, ShouldBeNil)
		So(data, ShouldResemble, content)
	})
}

func TestDedupeWalkRecordsAPayloadAfterCacheLoss(t *testing.T) {
	Convey("A payload the remote walk rebuilds after cache loss is reclaimed once no repo owns it", t, func() {
		content := []byte("dedupe-walk-cache-loss")
		digest := godigest.FromBytes(content)
		dir := t.TempDir()
		ctx := context.Background()

		openStore := func(cacheDriver storageTypes.Cache) storageTypes.ImageStore {
			return imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
				monitoring.NewNopMetricServer(), nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
		}

		firstStore := openStore(newBoltCacheAbs(t.TempDir()))
		So(firstStore, ShouldNotBeNil)

		repoPaths := []string{}

		for _, repo := range []string{"repo-a", "repo-b"} {
			_, _, err := firstStore.FullBlobUpload(ctx, repo, bytes.NewReader(content), digest)
			So(err, ShouldBeNil)

			repoPaths = append(repoPaths, firstStore.BlobPath(repo, digest))
		}

		// the cache is lost, and the walk rebuilds it from the store
		cacheDriver := newBoltCacheAbs(t.TempDir())
		imgStore := openStore(cacheDriver)
		So(imgStore, ShouldNotBeNil)
		So(imgStore.RunDedupeForDigest(ctx, digest, true, repoPaths), ShouldBeNil)
		imagestore.FinishDedupeWalk(imgStore)

		globalBlobPath := imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		origin, err := cacheDriver.GetBlob(digest)
		So(err, ShouldBeNil)
		So(origin, ShouldEqual, globalBlobPath)

		// with no push in between, deleting every copy leaves the payload to the sweep
		for _, repo := range []string{"repo-a", "repo-b"} {
			So(imgStore.DeleteBlob(repo, digest), ShouldBeNil)
		}

		So(sweep(imgStore, 0), ShouldBeNil)

		_, err = os.Stat(globalBlobPath)
		So(os.IsNotExist(err), ShouldBeTrue)
	})
}

// countingBatchCache counts the writes the store makes through a batch of its cache, and those
// it makes outside one.
type countingBatchCache struct {
	storageTypes.Cache

	batches, batched, direct *int
}

func (c countingBatchCache) PutBlob(digest godigest.Digest, blobPath string) error {
	*c.direct++

	return c.Cache.PutBlob(digest, blobPath)
}

func (c countingBatchCache) SetOrigin(digest godigest.Digest, blobPath string) error {
	*c.direct++

	return c.Cache.SetOrigin(digest, blobPath)
}

func (c countingBatchCache) WriteBatch(write func(batch storageTypes.Cache) error) error {
	*c.batches++

	batcher, _ := c.Cache.(storageTypes.CacheBatchWriter)

	return batcher.WriteBatch(func(batch storageTypes.Cache) error {
		return write(countingBatch{Cache: batch, batched: c.batched})
	})
}

type countingBatch struct {
	storageTypes.Cache

	batched *int
}

func (c countingBatch) PutBlob(digest godigest.Digest, blobPath string) error {
	*c.batched++

	return c.Cache.PutBlob(digest, blobPath)
}

func (c countingBatch) SetOrigin(digest godigest.Digest, blobPath string) error {
	*c.batched++

	return c.Cache.SetOrigin(digest, blobPath)
}

func TestUpgradeWritesTheCacheInOneBatch(t *testing.T) {
	Convey("The upgrade records a small store in one cache batch, not one commit per record", t, func() {
		dir := t.TempDir()

		oldStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), nil, nil, nil)

		img := image.CreateRandomImage()
		for _, repo := range []string{"repo-a", "repo-b"} {
			So(image.WriteImageToFileSystem(img, repo, "tag", storage.StoreController{DefaultStore: oldStore}),
				ShouldBeNil)
		}

		var batches, batched, direct int

		cacheDriver := countingBatchCache{
			Cache: newBoltCacheAbs(dir), batches: &batches, batched: &batched,
			direct: &direct,
		}

		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), cacheDriver, nil, nil)
		So(imgStore, ShouldNotBeNil)

		So(batches, ShouldEqual, 1)
		So(direct, ShouldEqual, 0)
		// for each of the layers, config and manifest: its origin, and a record per repo copy
		So(batched, ShouldEqual, 3*(len(img.Layers)+2))

		for _, digest := range []godigest.Digest{img.ConfigDescriptor.Digest, img.ManifestDescriptor.Digest} {
			origin, err := cacheDriver.GetBlob(digest)
			So(err, ShouldBeNil)
			So(origin, ShouldEqual, imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest))
		}
	})
}
