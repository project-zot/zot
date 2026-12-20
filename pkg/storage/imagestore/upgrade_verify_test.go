package imagestore_test

import (
	"bytes"
	"context"
	"os"
	"path"
	"testing"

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

/*
TestUpgradeVerifiesCandidates covers an upgrade whose first copy of a digest with content has the
wrong bytes while another repo's copy, on its own inode or object, has them right: the upgrade
promotes the right one, and does not relink every copy to the wrong one, which would destroy the
only good copy. With no copy right, the copies are left as they are.
*/
func TestUpgradeVerifiesCandidates(t *testing.T) {
	content := []byte("upgrade-verifies-candidates")
	digest := godigest.FromBytes(content)
	corrupt := bytes.Repeat([]byte("x"), len(content))

	// layout writes each repo's copy, each a file of its own, as a store written with dedupe off
	layout := func(dir string, copies map[string][]byte) {
		oldStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), nil, nil, nil)

		for repo, data := range copies {
			So(oldStore.InitRepo(context.Background(), repo), ShouldBeNil)

			repoPath := oldStore.BlobPath(repo, digest)
			So(os.MkdirAll(path.Dir(repoPath), storageConstants.DefaultDirPerms), ShouldBeNil)
			So(os.WriteFile(repoPath, data, storageConstants.DefaultFilePerms), ShouldBeNil)
		}
	}

	read := func(dir, repo string) []byte {
		data, err := os.ReadFile(path.Join(dir, repo, "blobs", digest.Algorithm().String(), digest.Encoded()))
		So(err, ShouldBeNil)

		return data
	}

	Convey("Locally, a corrupt first copy is passed over for one on another inode", t, func() {
		dir := t.TempDir()
		// repo-a is listed first
		layout(dir, map[string][]byte{"repo-a": corrupt, "repo-b": content})

		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), newBoltCache(dir), nil, nil)
		So(imgStore, ShouldNotBeNil)

		So(read(dir, storageConstants.GlobalBlobsRepo), ShouldResemble, content)

		for _, repo := range []string{"repo-a", "repo-b"} {
			So(read(dir, repo), ShouldResemble, content)
		}
	})

	Convey("Locally, with no copy right, every copy keeps its content", t, func() {
		dir := t.TempDir()
		otherCorrupt := bytes.Repeat([]byte("y"), len(content))
		layout(dir, map[string][]byte{"repo-a": corrupt, "repo-b": otherCorrupt})

		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), newBoltCache(dir), nil, nil)
		So(imgStore, ShouldNotBeNil)

		So(read(dir, "repo-a"), ShouldResemble, corrupt)
		So(read(dir, "repo-b"), ShouldResemble, otherCorrupt)

		_, err := os.Stat(imgStore.BlobPath(storageConstants.GlobalBlobsRepo, digest))
		So(os.IsNotExist(err), ShouldBeTrue)
	})

	// upgradeOver runs the upgrade over a payload an interrupted pass left, on repo-a's inode if link
	upgradeOver := func(copies map[string][]byte, payload []byte, link bool) (string, func(string) []byte) {
		dir := t.TempDir()
		layout(dir, copies)

		blobPath := func(repo string) string {
			return path.Join(dir, repo, "blobs", digest.Algorithm().String(), digest.Encoded())
		}

		globalBlobPath := blobPath(storageConstants.GlobalBlobsRepo)
		So(os.MkdirAll(path.Dir(globalBlobPath), storageConstants.DefaultDirPerms), ShouldBeNil)

		if link {
			So(os.Link(blobPath("repo-a"), globalBlobPath), ShouldBeNil)
		} else {
			So(os.WriteFile(globalBlobPath, payload, storageConstants.DefaultFilePerms), ShouldBeNil)
		}

		imgStore := imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, local.New(true), newBoltCache(dir), nil, nil)
		So(imgStore, ShouldNotBeNil)

		return dir, func(repo string) []byte { return read(dir, repo) }
	}

	Convey("Locally, a resumed upgrade", t, func() {
		Convey("replaces a corrupt payload sharing a corrupt copy's inode with the right copy", func() {
			_, got := upgradeOver(map[string][]byte{"repo-a": corrupt, "repo-b": content}, nil, true)

			for _, repo := range []string{storageConstants.GlobalBlobsRepo, "repo-a", "repo-b"} {
				So(got(repo), ShouldResemble, content)
			}
		})

		Convey("replaces a corrupt payload on its own inode with the only copy", func() {
			dir, got := upgradeOver(map[string][]byte{"repo-a": content}, corrupt, false)

			for _, repo := range []string{storageConstants.GlobalBlobsRepo, "repo-a"} {
				So(got(repo), ShouldResemble, content)
			}

			So(local.New(true).SameFile(
				path.Join(dir, "repo-a", "blobs", digest.Algorithm().String(), digest.Encoded()),
				path.Join(dir, storageConstants.GlobalBlobsRepo, "blobs", digest.Algorithm().String(), digest.Encoded()),
			), ShouldBeTrue)
		})

		Convey("does not replace a payload that is right with a truncated copy", func() {
			_, got := upgradeOver(map[string][]byte{"repo-a": content[:3]}, content, false)

			So(got(storageConstants.GlobalBlobsRepo), ShouldResemble, content)
		})

		Convey("removes the payload, and leaves the copy, when neither is right", func() {
			otherCorrupt := bytes.Repeat([]byte("y"), len(content))
			dir, got := upgradeOver(map[string][]byte{"repo-a": otherCorrupt}, corrupt, false)

			_, err := os.Stat(path.Join(dir, storageConstants.GlobalBlobsRepo, "blobs", digest.Algorithm().String(),
				digest.Encoded()))
			So(os.IsNotExist(err), ShouldBeTrue)
			So(got("repo-a"), ShouldResemble, otherCorrupt)
		})

		Convey("keeps a payload that is right when no copy is, and links the copies to it", func() {
			otherCorrupt := bytes.Repeat([]byte("y"), len(content))
			_, got := upgradeOver(map[string][]byte{"repo-a": corrupt, "repo-b": otherCorrupt}, content, false)

			for _, repo := range []string{storageConstants.GlobalBlobsRepo, "repo-a", "repo-b"} {
				So(got(repo), ShouldResemble, content)
			}
		})
	})

	// a push of the right content, of the same size, must not be linked to what the upgrade rejected
	Convey("After an upgrade that verified no copy, a push serves its own content", t, func() {
		otherCorrupt := bytes.Repeat([]byte("y"), len(content))

		for name, remote := range map[string]bool{"locally": false, "remotely": true} {
			for state, recorded := range map[string]bool{"an empty cache": false, "a rejected copy as origin": true} {
				Convey(name+" with "+state, func() {
					dir := t.TempDir()
					layout(dir, map[string][]byte{"repo-a": corrupt, "repo-b": otherCorrupt})

					var cacheDriver storageTypes.Cache
					if remote {
						cacheDriver = newBoltCacheAbs(dir)
					} else {
						cacheDriver = newBoltCache(dir)
					}

					if recorded {
						for _, repo := range []string{"repo-a", "repo-b"} {
							So(cacheDriver.PutBlob(digest, path.Join(dir, repo, "blobs", digest.Algorithm().String(),
								digest.Encoded())), ShouldBeNil)
						}
					}

					var imgStore storageTypes.ImageStore
					if remote {
						imgStore = openRemoteTestStore(dir, true, cacheDriver, local.New(true))
					} else {
						imgStore = imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
							monitoring.NewNopMetricServer(), nil, local.New(true), cacheDriver, nil, nil)
					}

					So(imgStore, ShouldNotBeNil)

					// rejected, they are no origin for the push
					_, err := cacheDriver.GetBlob(digest)
					So(err, ShouldEqual, zerr.ErrCacheMiss)

					_, _, err = imgStore.FullBlobUpload(context.Background(), "repo-c", bytes.NewReader(content), digest)
					So(err, ShouldBeNil)

					data, err := imgStore.GetBlobContent("repo-c", digest)
					So(err, ShouldBeNil)
					So(data, ShouldResemble, content)
				})
			}
		}
	})

	Convey("A digest-shaped directory is not a copy to upgrade", t, func() {
		for name, remote := range map[string]bool{"locally": false, "remotely": true} {
			Convey(name, func() {
				dir := t.TempDir()
				layout(dir, map[string][]byte{"repo-b": content})

				dirOnly := godigest.FromString("directory-only")

				// one beside a real copy in another repo, one alone
				for _, dirDigest := range []godigest.Digest{digest, dirOnly} {
					So(os.MkdirAll(path.Join(dir, "repo-a", "blobs", "sha256", dirDigest.Encoded(), "nested"),
						storageConstants.DefaultDirPerms), ShouldBeNil)
				}

				// repo-a is a repo of its own, so that it is listed
				So(os.WriteFile(path.Join(dir, "repo-a", "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`),
					storageConstants.DefaultFilePerms), ShouldBeNil)
				So(os.WriteFile(path.Join(dir, "repo-a", "index.json"), []byte(`{"schemaVersion":2,"manifests":[]}`),
					storageConstants.DefaultFilePerms), ShouldBeNil)

				var imgStore storageTypes.ImageStore
				if remote {
					imgStore, _ = newRemoteDedupeStoreAt(dir)
				} else {
					imgStore = imagestore.NewImageStore(dir, dir, true, true, zlog.NewTestLogger(),
						monitoring.NewNopMetricServer(), nil, local.New(true), newBoltCache(dir), nil, nil)
				}

				So(imgStore, ShouldNotBeNil)

				repos, err := imgStore.GetRepositories()
				So(err, ShouldBeNil)
				So(repos, ShouldContain, "repo-a")

				So(read(dir, storageConstants.GlobalBlobsRepo), ShouldResemble, content)

				_, err = os.Stat(imgStore.BlobPath(storageConstants.GlobalBlobsRepo, dirOnly))
				So(os.IsNotExist(err), ShouldBeTrue)

				info, err := os.Stat(path.Join(dir, "repo-a", "blobs", "sha256", digest.Encoded(), "nested"))
				So(err, ShouldBeNil)
				So(info.IsDir(), ShouldBeTrue)
			})
		}
	})

	Convey("Remotely, a corrupt first copy is passed over, and the upgrade completes", t, func() {
		dir := t.TempDir()
		layout(dir, map[string][]byte{"repo-a": corrupt, "repo-b": content})

		imgStore, _ := newRemoteDedupeStoreAt(dir)
		So(imgStore, ShouldNotBeNil)

		So(read(dir, storageConstants.GlobalBlobsRepo), ShouldResemble, content)

		for _, repo := range []string{"repo-a", "repo-b"} {
			data, err := imgStore.GetBlobContent(repo, digest)
			So(err, ShouldBeNil)
			So(data, ShouldResemble, content)
		}
	})
}
