package imagestore_test

import (
	"bytes"
	"context"
	"os"
	"path"
	"sync"
	"testing"
	"time"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// candidateHookDriver runs afterStat once, after the nth Stat of path returned, and beforeDelete,
// when set, before each Delete of path.
type candidateHookDriver struct {
	storageTypes.Driver

	path         string
	nth          int
	afterStat    func()
	beforeDelete func()

	lock  sync.Mutex
	stats int
}

func (d *candidateHookDriver) Stat(p string) (driver.FileInfo, error) {
	info, err := d.Driver.Stat(p)

	if p == d.path {
		d.lock.Lock()
		d.stats++
		run := d.stats == d.nth
		d.lock.Unlock()

		if run {
			d.afterStat()
		}
	}

	return info, err
}

func (d *candidateHookDriver) Delete(p string) error {
	if p == d.path && d.beforeDelete != nil {
		d.beforeDelete()
	}

	return d.Driver.Delete(p)
}

// ownHookCache runs before once, when path is about to be recorded as an owner.
type ownHookCache struct {
	storageTypes.Cache

	path   string
	before func()
	once   sync.Once
}

func (c *ownHookCache) AddReference(digest godigest.Digest, blobPath string) error {
	if blobPath == c.path && c.before != nil {
		c.once.Do(c.before)
	}

	return c.Cache.AddReference(digest, blobPath)
}

/*
TestRestoreCandidateDeletedMeanwhile covers a read that restores a lost payload from another repo's
copy while that copy is deleted: the read holds no lock on that repo, and must not record the copy
as an owner after its delete dropped the ownership, since nothing would ever drop it again and the
payload would never be reclaimed.
*/
func TestRestoreCandidateDeletedMeanwhile(t *testing.T) {
	content := []byte("restore-candidate-deleted")
	digest := godigest.FromBytes(content)
	ctx := context.Background()

	// replaceMissingOrigin stats the candidate twice before it restores from it
	const candidateStats = 2

	// setup has repo-a push the blob and repo-b hold data as its own copy, then loses the payload
	setup := func(data []byte) (storageTypes.ImageStore, *candidateHookDriver, *ownHookCache, string) {
		dir := t.TempDir()
		repoB := path.Join(dir, "repo-b", "blobs", digest.Algorithm().String(), digest.Encoded())
		storeDriver := &candidateHookDriver{Driver: local.New(true), path: repoB}
		cacheDriver := &ownHookCache{Cache: newBoltCacheAbs(dir), path: repoB}

		store := newRemoteStore(dir, true, cacheDriver, storeDriver)
		So(store, ShouldNotBeNil)
		imagestore.FinishDedupeWalk(store)

		_, _, err := store.FullBlobUpload(ctx, "repo-a", bytes.NewReader(content), digest)
		So(err, ShouldBeNil)

		So(store.InitRepo(ctx, "repo-b"), ShouldBeNil)
		So(os.MkdirAll(path.Dir(repoB), 0o755), ShouldBeNil)
		So(os.WriteFile(repoB, data, 0o600), ShouldBeNil)
		So(cacheDriver.PutDuplicate(digest, repoB), ShouldBeNil)

		So(os.Remove(store.BlobPath(storageConstants.GlobalBlobsRepo, digest)), ShouldBeNil)

		return store, storeDriver, cacheDriver, repoB
	}

	Convey("A copy deleted after the read chose it is not recorded, and the payload can go", t, func() {
		store, storeDriver, cacheDriver, repoB := setup(content)

		var deleteErr error

		deleted := false
		storeDriver.afterStat = func() {
			deleted = true
			deleteErr = store.DeleteBlob("repo-b", digest)
		}
		storeDriver.nth = candidateStats

		// repo-b's delete rebuilt the payload, so the read finds it
		blob, size, err := store.GetBlob("repo-a", digest, "")
		So(deleted, ShouldBeTrue)
		So(deleteErr, ShouldBeNil)
		So(err, ShouldBeNil)
		So(size, ShouldEqual, len(content))
		So(blob.Close(), ShouldBeNil)

		refs, err := cacheDriver.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldNotContain, repoB)

		// once the real owner goes, so does the payload
		So(store.DeleteBlob("repo-a", digest), ShouldBeNil)
		So(sweep(store, 0), ShouldBeNil)

		_, err = os.Stat(store.BlobPath(storageConstants.GlobalBlobsRepo, digest))
		So(os.IsNotExist(err), ShouldBeTrue)
	})

	Convey("A delete finishing while the read records the copy still drops its ownership", t, func() {
		// corrupt, so that the delete does not rebuild the payload, which would end the read's restore
		store, storeDriver, cacheDriver, repoB := setup(bytes.Repeat([]byte("x"), len(content)))

		deleting, proceed, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)

		storeDriver.beforeDelete = func() {
			close(deleting)
			<-proceed
		}

		// the read has checked the copy: the delete removes it, and has time to finish if it can
		var deleteErr error

		finished := false
		finishDelete := func() {
			close(proceed)

			select {
			case deleteErr = <-done:
				finished = true
			case <-time.After(500 * time.Millisecond):
			}
		}

		// The delete gets as far as removing the copy, then waits. Its own restore attempt records the
		// copy too, so the hook is set only after that.
		storeDriver.afterStat = func() {
			go func() { done <- store.DeleteBlob("repo-b", digest) }()
			<-deleting

			cacheDriver.before = finishDelete
		}
		storeDriver.nth = candidateStats

		_, _, err := store.GetBlob("repo-a", digest, "")
		So(err, ShouldNotBeNil)

		if !finished {
			deleteErr = <-done
		}

		So(deleteErr, ShouldBeNil)

		_, err = os.Stat(repoB)
		So(os.IsNotExist(err), ShouldBeTrue)

		refs, err := cacheDriver.GetReferences(digest)
		So(err, ShouldBeNil)
		So(refs, ShouldNotContain, repoB)
	})
}
