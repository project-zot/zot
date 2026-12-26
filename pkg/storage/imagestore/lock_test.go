package imagestore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// These tests target the blobstore-lock-before-repo-lock ordering of the store's two lock
// domains. An earlier per-repo locking attempt was abandoned after it deadlocked in cluster
// testing; these tests reproduce the shapes of concurrent access that would deadlock if the
// ordering were violated, so they must always be run with -race and rely on withDeadline to
// fail fast (with a full goroutine dump) instead of hanging CI.

// newDedupeStoreForLockTests builds a filesystem-backed, dedupe-enabled image store
// with a real BoltDB cache (not a mock), so DedupeBlob/CheckBlob exercise their
// actual global-blobstore linking logic under concurrent access.
func newDedupeStoreForLockTests(t *testing.T) storageTypes.ImageStore {
	t.Helper()

	rootDir := t.TempDir()
	cacheDir := t.TempDir()
	log := zlog.NewTestLogger()
	metrics := monitoring.NewMetricsServer(false, log)
	t.Cleanup(metrics.Stop)

	cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{
		RootDir:     cacheDir,
		Name:        "cache",
		UseRelPaths: true,
	}, log)
	if err != nil {
		t.Fatalf("create cache driver: %v", err)
	}

	storeDriver := local.New(true)

	return imagestore.NewImageStore(rootDir, cacheDir, true, true, log, metrics, nil,
		storeDriver, cacheDriver, nil, nil)
}

// withDeadline runs work in a goroutine and fails the test - dumping every
// goroutine's stack - if it hasn't finished within timeout. A lock-ordering
// deadlock would otherwise just hang the test run until CI's own timeout kills
// it with far less diagnostic information.
func withDeadline(t *testing.T, timeout time.Duration, work func()) {
	t.Helper()

	done := make(chan struct{})

	go func() {
		defer close(done)
		work()
	}()

	select {
	case <-done:
	case <-time.After(timeout):
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		t.Fatalf("workload did not complete within %s, possible deadlock:\n%s", timeout, buf[:n])
	}
}

// TestLockOrderFuzz throws many goroutines at a small, fixed pool of repos and
// digests, mixing FullBlobUpload (dedupe write path: blobstore+repo lock),
// CheckBlob (dedupe read path: blobstore-read+repo lock) and DeleteBlob
// (blobstore+repo lock) so most calls need both lock domains at once. Errors
// from individual calls are expected under this much concurrency (e.g. a
// delete racing an upload of the same digest) and are not asserted on; what
// this test actually checks is the absence of a deadlock (via withDeadline)
// and the absence of data races (via -race).
func TestLockOrderFuzz(t *testing.T) {
	t.Parallel()

	imgStore := newDedupeStoreForLockTests(t)

	const (
		numGoroutines = 40
		numIterations = 25
	)

	repos := []string{"repo0", "repo1", "repo2", "repo3", "repo4"}

	contents := [][]byte{[]byte("blob-fuzz-a"), []byte("blob-fuzz-b"), []byte("blob-fuzz-c")}

	digests := make([]godigest.Digest, len(contents))
	for i, content := range contents {
		digests[i] = godigest.FromBytes(content)
	}

	withDeadline(t, 60*time.Second, func() {
		var wg sync.WaitGroup

		for goroutineIdx := range numGoroutines {
			wg.Add(1)

			go func(seed int) {
				defer wg.Done()

				for i := range numIterations {
					repo := repos[(seed+i)%len(repos)]
					idx := (seed*7 + i) % len(contents)
					digest := digests[idx]
					content := contents[idx]

					switch (seed + i) % 3 {
					case 0:
						_, _, _ = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(content), digest)
					case 1:
						_, _, _ = imgStore.CheckBlob(context.Background(), repo, digest)
					case 2:
						_ = imgStore.DeleteBlob(repo, digest)
					}
				}
			}(goroutineIdx)
		}

		wg.Wait()
	})
}

// TestLockOrderReversedRolesDedupe is the literal scenario the two-tier design
// exists to make safe: one goroutine pushes digest A to repo, then digest B to
// repo B; a second goroutine does the same two pushes in the opposite order,
// concurrently and repeatedly. Under the old design (or the alphabetical-sort
// ordering tried on the abandoned `blobstore` branch), two arbitrary repo locks
// held in opposite orders by two goroutines is a textbook AB-BA deadlock. Here
// every call that needs both locks always takes blobstore-then-repo (never
// repo-then-repo), so no ordering conflict is possible regardless of which
// repo/digest pairing either goroutine starts with.
func TestLockOrderReversedRolesDedupe(t *testing.T) {
	t.Parallel()

	imgStore := newDedupeStoreForLockTests(t)
	ctx := context.Background()

	contentA := []byte("blob-reversed-a")
	contentB := []byte("blob-reversed-b")
	digestA := godigest.FromBytes(contentA)
	digestB := godigest.FromBytes(contentB)

	const iterations = 200

	withDeadline(t, 60*time.Second, func() {
		var wg sync.WaitGroup

		wg.Add(2)

		go func() {
			defer wg.Done()

			for range iterations {
				if _, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(contentA), digestA); err != nil {
					t.Errorf("upload to repo-a: %v", err)
				}

				if _, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(contentB), digestB); err != nil {
					t.Errorf("upload to repo-b: %v", err)
				}
			}
		}()

		go func() {
			defer wg.Done()

			for range iterations {
				if _, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(contentB), digestB); err != nil {
					t.Errorf("upload to repo-b: %v", err)
				}

				if _, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(contentA), digestA); err != nil {
					t.Errorf("upload to repo-a: %v", err)
				}
			}
		}()

		wg.Wait()
	})
}

// TestLockOrderDedupeRebuildStress emulates the topology behind the production deadlock that
// ended the earlier per-repo locking attempt: many repos sharing a small set of digests (base
// image layers), with a dedupe-rebuild walk (RunDedupeBlobs, which drives
// dedupeBlobs/restoreDedupedBlobs per-digest) running concurrently against
// ongoing push/check/delete traffic across those same repos and digests.
func TestLockOrderDedupeRebuildStress(t *testing.T) {
	t.Parallel()

	imgStore := newDedupeStoreForLockTests(t)

	const (
		numRepos    = 50
		numDigests  = 5
		numWorkers  = 10
		numRebuilds = 5
	)

	contents := make([][]byte, numDigests)
	digests := make([]godigest.Digest, numDigests)

	for i := range contents {
		contents[i] = fmt.Appendf(nil, "blob-stress-%d", i)
		digests[i] = godigest.FromBytes(contents[i])
	}

	repos := make([]string, numRepos)
	for i := range repos {
		repos[i] = fmt.Sprintf("stress-repo-%d", i)
	}

	// Seed every repo with every digest up front so the rebuild walk has real
	// cross-repo duplicate sets to process, not just single-copy blobs.
	for _, repo := range repos {
		for i, digest := range digests {
			reader := bytes.NewReader(contents[i])

			if _, _, err := imgStore.FullBlobUpload(context.Background(), repo, reader, digest); err != nil {
				t.Fatalf("seed upload: %v", err)
			}
		}
	}

	log := zlog.NewTestLogger()
	metrics := monitoring.NewMetricsServer(false, log)
	t.Cleanup(metrics.Stop)

	taskScheduler := scheduler.NewScheduler(config.New(), metrics, log)
	taskScheduler.RateLimit = 10 * time.Millisecond
	taskScheduler.RunScheduler()
	t.Cleanup(taskScheduler.Shutdown)

	var stop atomic.Bool

	withDeadline(t, 90*time.Second, func() {
		var wg sync.WaitGroup

		for workerIdx := range numWorkers {
			wg.Add(1)

			go func(seed int) {
				defer wg.Done()

				i := 0
				for !stop.Load() {
					repo := repos[(seed+i)%numRepos]
					idx := (seed + i) % numDigests
					digest := digests[idx]
					content := contents[idx]

					switch i % 3 {
					case 0:
						_, _, _ = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(content), digest)
					case 1:
						_, _, _ = imgStore.CheckBlob(context.Background(), repo, digest)
					case 2:
						_ = imgStore.DeleteBlob(repo, digest)
					}

					i++
				}
			}(workerIdx)
		}

		// Drive several rebuild passes, mirroring what RunDedupeBlobs's scheduled
		// generator does over time, while traffic keeps running concurrently.
		for range numRebuilds {
			imgStore.RunDedupeBlobs(0, taskScheduler)
			time.Sleep(50 * time.Millisecond)
		}

		stop.Store(true)
		wg.Wait()
	})
}

// TestLockOrderFuzzRemote is TestLockOrderFuzz on remote storage, with reclaim sweeps running
// throughout: pushes, checks and deletes take the store's locks while the sweep takes none and
// relies on claims in the cache. Besides deadlocks and races, it checks what the claims rest on:
// once everything has settled, every repo that still has a blob owns it in the reference index,
// and can read it.
func TestLockOrderFuzzRemote(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	log := zlog.NewTestLogger()

	cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{RootDir: dir, Name: "cache"}, log)
	if err != nil {
		t.Fatalf("create cache driver: %v", err)
	}

	imgStore := imagestore.NewImageStore(dir, dir, true, true, log, monitoring.NewNopMetricServer(), nil,
		&remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)
	imagestore.SetLinkerClaimWait(imgStore, 50*time.Millisecond)

	sweeper, ok := imgStore.(interface {
		ReclaimGlobalBlobs(ctx context.Context, delay time.Duration) error
	})
	if !ok {
		t.Fatal("store has no reclaim sweep")
	}

	repos := []string{"repo0", "repo1", "repo2"}
	contents := [][]byte{[]byte("remote-fuzz-a"), []byte("remote-fuzz-b")}

	withDeadline(t, 60*time.Second, func() {
		var (
			workers sync.WaitGroup
			sweeps  sync.WaitGroup
			stop    atomic.Bool
		)

		sweeps.Go(func() {
			for !stop.Load() {
				_ = sweeper.ReclaimGlobalBlobs(context.Background(), 0)
			}
		})

		for seed := range 20 {
			workers.Go(func() {
				for i := range 25 {
					repo := repos[(seed+i)%len(repos)]
					content := contents[(seed*7+i)%len(contents)]
					digest := godigest.FromBytes(content)

					switch (seed + i) % 3 {
					case 0:
						_, _, _ = imgStore.FullBlobUpload(context.Background(), repo, bytes.NewReader(content), digest)
					case 1:
						_, _, _ = imgStore.CheckBlob(context.Background(), repo, digest)
					default:
						_ = imgStore.DeleteBlob(repo, digest)
					}
				}
			})
		}

		workers.Wait()
		stop.Store(true)
		sweeps.Wait()
	})

	// one last sweep, as the scheduler would run, must not take a payload a repo still reads
	if err := sweeper.ReclaimGlobalBlobs(context.Background(), 0); err != nil {
		t.Fatalf("final sweep: %v", err)
	}

	for _, repo := range repos {
		for _, content := range contents {
			digest := godigest.FromBytes(content)

			found, _, _, err := imgStore.StatBlobEntry(repo, digest)
			if err != nil || !found {
				continue
			}

			// a copy that is still there is owned, so no sweep can take its payload
			refs, err := cacheDriver.GetReferences(digest)
			if err != nil || !slices.Contains(refs, imgStore.BlobPath(repo, digest)) {
				t.Fatalf("%s holds %s, which the reference index does not record: %v", repo, digest, err)
			}

			data, err := imgStore.GetBlobContent(repo, digest)
			if err != nil || !bytes.Equal(data, content) {
				t.Fatalf("%s holds %s but cannot read it: %v", repo, digest, err)
			}
		}
	}
}

/*
With dedupe off and a cache, a placeholder left from dedupe can resolve to another repo's copy,
which a delete hands off, under the blobstore's write lock only, into a copy it does not lock. So
every read of a repo's blobs, and a mount, waits for that lock to be released; with dedupe on,
reads resolve to the global blobstore payload their copy owns, and do not wait.
*/
func TestReadsWaitForTheBlobstoreLockWithDedupeOff(t *testing.T) {
	t.Parallel()

	content := []byte("content read while a delete may hand off its origin")
	digest := godigest.FromBytes(content)
	ctx := context.Background()

	reads := map[string]func(storageTypes.ImageStore) error{
		"GetBlob": func(imgStore storageTypes.ImageStore) error {
			reader, _, err := imgStore.GetBlob("repo", digest, "application/octet-stream")
			if err == nil {
				err = reader.Close()
			}

			return err
		},
		"GetBlobPartial": func(imgStore storageTypes.ImageStore) error {
			reader, _, _, err := imgStore.GetBlobPartial("repo", digest, "application/octet-stream", 0, 3)
			if err == nil {
				err = reader.Close()
			}

			return err
		},
		"WithRepoReadLock": func(imgStore storageTypes.ImageStore) error {
			return imgStore.WithRepoReadLock("repo", func() error {
				_, _, _, err := imgStore.StatBlob("repo", digest)

				return err
			})
		},
		"CheckBlob": func(imgStore storageTypes.ImageStore) error {
			_, _, err := imgStore.CheckBlob(ctx, "repo", digest)

			return err
		},
		// validating the manifest stats its blobs, which may resolve to another repo's origin
		"PutImageManifest": func(imgStore storageTypes.ImageStore) error {
			manifest := ispec.Manifest{
				SchemaVersion: 2,
				MediaType:     ispec.MediaTypeImageManifest,
				Config:        ispec.DescriptorEmptyJSON,
				Layers: []ispec.Descriptor{
					{MediaType: ispec.MediaTypeImageLayer, Digest: digest, Size: int64(len(content))},
				},
			}
			body, err := json.Marshal(manifest)
			if err != nil {
				return err
			}

			_, _, err = imgStore.PutImageManifest(ctx, "repo", "tag", ispec.MediaTypeImageManifest, body, nil)

			return err
		},
	}

	newStore := func(dedupe bool) storageTypes.ImageStore {
		dir := t.TempDir()

		cacheDriver, err := storage.Create("boltdb", cache.BoltDBDriverParameters{RootDir: dir, Name: "cache"},
			zlog.NewTestLogger())
		if err != nil {
			t.Fatalf("cache: %v", err)
		}

		imgStore := imagestore.NewImageStore(dir, dir, dedupe, true, zlog.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, &remoteNamedDriver{Driver: local.New(true)}, cacheDriver, nil, nil)

		if _, _, err := imgStore.FullBlobUpload(ctx, "repo", bytes.NewReader(content), digest); err != nil {
			t.Fatalf("push: %v", err)
		}

		emptyConfig := ispec.DescriptorEmptyJSON
		if _, _, err := imgStore.FullBlobUpload(ctx, "repo", bytes.NewReader(emptyConfig.Data),
			emptyConfig.Digest); err != nil {
			t.Fatalf("push config: %v", err)
		}

		return imgStore
	}

	// holdBlobstoreLock holds the blobstore's write lock, as a delete does, until release is called
	holdBlobstoreLock := func(imgStore storageTypes.ImageStore) func() {
		held, release, released := make(chan struct{}), make(chan struct{}), make(chan struct{})

		go func() {
			defer close(released)

			_ = imgStore.WithBlobstoreLock(func() error {
				close(held)
				<-release

				return nil
			})
		}()

		<-held

		return func() {
			close(release)
			<-released
		}
	}

	for name, read := range reads {
		t.Run(name+" with dedupe off", func(t *testing.T) {
			t.Parallel()

			imgStore := newStore(false)
			release := holdBlobstoreLock(imgStore)

			done := make(chan error, 1)

			go func() { done <- read(imgStore) }()

			select {
			case err := <-done:
				release()
				t.Fatalf("read finished under a delete's blobstore lock: %v", err)
			case <-time.After(200 * time.Millisecond):
			}

			release()

			withDeadline(t, 10*time.Second, func() {
				if err := <-done; err != nil {
					t.Errorf("read: %v", err)
				}
			})
		})
	}

	t.Run("reads with dedupe on", func(t *testing.T) {
		t.Parallel()

		imgStore := newStore(true)
		release := holdBlobstoreLock(imgStore)

		defer release()

		withDeadline(t, 10*time.Second, func() {
			for name, read := range reads {
				// a mount may link from the payload, and a manifest push may rewrite a placeholder
				// from it, so both wait whatever the dedupe setting
				if name == "CheckBlob" || name == "PutImageManifest" {
					continue
				}

				if err := read(imgStore); err != nil {
					t.Errorf("%s: %v", name, err)
				}
			}
		})
	})
}

// listHookDriver runs onList after each List, with what it listed.
type listHookDriver struct {
	storageTypes.Driver

	onList func(listed string, entries []string)
}

func (d *listHookDriver) List(fullpath string) ([]string, error) {
	entries, err := d.Driver.List(fullpath)
	if err == nil && d.onList != nil {
		d.onList(fullpath, entries)
	}

	return entries, err
}

/*
TestRepoCleanupKeepsANestedRepoCreatedMeanwhile creates parent/child after the cleanup of parent
has listed parent's directory as empty, and before it removes it. The cleanup holds parent's lock
and the blobstore's write lock; the child's InitRepo takes only the child's lock, so it goes ahead,
and with dedupe off so does its manifest push. Removing parent's directory recursively would erase
the child that was just published.
*/
func TestRepoCleanupKeepsANestedRepoCreatedMeanwhile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	hookDriver := &listHookDriver{Driver: local.New(true)}
	imgStore := imagestore.NewImageStore(dir, dir, false, true, zlog.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, hookDriver, nil, nil, nil)

	if err := imgStore.InitRepo(ctx, "parent"); err != nil {
		t.Fatalf("init parent: %v", err)
	}

	parentDir := path.Join(dir, "parent")
	created := false

	var initErr error

	hookDriver.onList = func(listed string, entries []string) {
		if listed != parentDir || len(entries) != 0 || created {
			return
		}

		created = true
		initErr = imgStore.InitRepo(ctx, "parent/child")
	}

	withDeadline(t, 10*time.Second, func() {
		err := imgStore.WithRepoCleanupLock("parent", func() error {
			_, err := imgStore.RemoveIdleRepository("parent", 0)

			return err
		})
		if err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})

	if !created || initErr != nil {
		t.Fatalf("the child was not created in the cleanup's window: created %v, err %v", created, initErr)
	}

	if _, err := os.Stat(path.Join(parentDir, "child", ispec.ImageIndexFile)); err != nil {
		t.Fatalf("the cleanup of parent erased parent/child: %v", err)
	}
}

// TestDedupeFastPathNeedsOnlyTheBlobstoreReadLock holds the blobstore's read lock and pushes:
// content the store already holds is linked under that read lock and completes, while the first
// copy of new content needs the write lock and waits until the read lock is released.
func TestDedupeFastPathNeedsOnlyTheBlobstoreReadLock(t *testing.T) {
	t.Parallel()

	imgStore := newDedupeStoreForLockTests(t)
	ctx := context.Background()

	known := []byte("content the store already holds")
	knownDigest := godigest.FromBytes(known)

	if _, _, err := imgStore.FullBlobUpload(ctx, "repo-a", bytes.NewReader(known), knownDigest); err != nil {
		t.Fatalf("first push: %v", err)
	}

	held, release := make(chan struct{}), make(chan struct{})

	go func() {
		_ = imgStore.WithBlobstoreReadLock(func() error {
			close(held)
			<-release

			return nil
		})
	}()

	<-held

	withDeadline(t, 10*time.Second, func() {
		if _, _, err := imgStore.FullBlobUpload(ctx, "repo-b", bytes.NewReader(known), knownDigest); err != nil {
			t.Errorf("full upload of known content: %v", err)
		}

		uuid, err := imgStore.NewBlobUpload(ctx, "repo-c", godigest.Canonical)
		if err != nil {
			t.Errorf("new upload: %v", err)

			return
		}

		if _, err := imgStore.PutBlobChunkStreamed(ctx, "repo-c", uuid, bytes.NewReader(known)); err != nil {
			t.Errorf("upload chunk: %v", err)

			return
		}

		if err := imgStore.FinishBlobUpload("repo-c", uuid, bytes.NewReader(nil), knownDigest); err != nil {
			t.Errorf("finish upload of known content: %v", err)
		}
	})

	fresh := []byte("content the store has never seen")
	freshDigest := godigest.FromBytes(fresh)
	pushed := make(chan error, 1)

	go func() {
		_, _, err := imgStore.FullBlobUpload(ctx, "repo-d", bytes.NewReader(fresh), freshDigest)
		pushed <- err
	}()

	select {
	case err := <-pushed:
		t.Fatalf("first copy of new content finished under another holder's read lock: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(release)

	withDeadline(t, 10*time.Second, func() {
		if err := <-pushed; err != nil {
			t.Errorf("first copy of new content: %v", err)
		}
	})

	for _, repo := range []string{"repo-a", "repo-b", "repo-c"} {
		reader, _, err := imgStore.GetBlob(repo, knownDigest, "application/octet-stream")
		if err != nil {
			t.Fatalf("read %s: %v", repo, err)
		}

		data, err := io.ReadAll(reader)
		_ = reader.Close()

		if err != nil || !bytes.Equal(data, known) {
			t.Fatalf("read %s: got %q, %v", repo, data, err)
		}
	}
}
