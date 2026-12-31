package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

// concurrentPrefetchStore is ConcurrentReadSafe and records how many GetBlobContent
// calls overlap so Prefetch's semaphore can be checked without wall-clock timing.
type concurrentPrefetchStore struct {
	mocks.MockedImageStore

	inFlight    atomic.Int64
	maxInFlight atomic.Int64
	release     chan struct{}
}

func (s *concurrentPrefetchStore) ConcurrentReadSafe() bool {
	return true
}

func TestPrefetchRespectsParallelismBound(t *testing.T) {
	const (
		parallelism = 2
		descs       = 6
	)

	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	store := &concurrentPrefetchStore{release: make(chan struct{})}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		cur := store.inFlight.Add(1)

		for {
			old := store.maxInFlight.Load()
			if cur <= old || store.maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}

		<-store.release

		store.inFlight.Add(-1)

		return emptyIndex, nil
	}

	descriptors := make([]ispec.Descriptor, 0, descs)
	for i := range descs {
		descriptors = append(descriptors, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    godigest.FromString(fmt.Sprintf("prefetch-idx-%d", i)),
		})
	}

	memo := NewWalkMemo()
	memo.prefetchParallelism = parallelism
	log := zlog.NewTestLogger()

	var wg sync.WaitGroup

	wg.Go(func() {
		memo.Prefetch(context.Background(), store, "repo", descriptors, log)
	})

	deadline := time.Now().Add(2 * time.Second)
	for store.maxInFlight.Load() < int64(parallelism) {
		if time.Now().After(deadline) {
			close(store.release)
			wg.Wait()
			t.Fatalf("timed out waiting for %d in-flight reads; max=%d", parallelism, store.maxInFlight.Load())
		}

		time.Sleep(time.Millisecond)
	}

	// Hold the gate so a broken (unbounded) Prefetch would push maxInFlight above
	// parallelism, then release.
	time.Sleep(20 * time.Millisecond)

	if got := store.maxInFlight.Load(); got != int64(parallelism) {
		close(store.release)
		wg.Wait()
		t.Fatalf("max in-flight reads = %d, want %d", got, parallelism)
	}

	close(store.release)
	wg.Wait()

	if got := store.maxInFlight.Load(); got != int64(parallelism) {
		t.Fatalf("after Prefetch, max in-flight reads = %d, want %d", got, parallelism)
	}
}

func TestPrefetchDedupesDuplicatesDoesNotStarveUniques(t *testing.T) {
	const (
		parallelism = 2
		dupes       = 8
		uniques     = 4
	)

	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	var calls atomic.Int64

	store := &concurrentPrefetchStore{release: make(chan struct{})}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		calls.Add(1)

		cur := store.inFlight.Add(1)

		for {
			old := store.maxInFlight.Load()
			if cur <= old || store.maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}

		<-store.release

		store.inFlight.Add(-1)

		return emptyIndex, nil
	}

	shared := godigest.FromString("shared-alias")
	descriptors := make([]ispec.Descriptor, 0, dupes+uniques)

	for range dupes {
		descriptors = append(descriptors, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    shared,
		})
	}

	for i := range uniques {
		descriptors = append(descriptors, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    godigest.FromString(fmt.Sprintf("unique-idx-%d", i)),
		})
	}

	memo := NewWalkMemo()
	memo.prefetchParallelism = parallelism
	log := zlog.NewTestLogger()

	var wg sync.WaitGroup

	wg.Go(func() {
		memo.Prefetch(context.Background(), store, "repo", descriptors, log)
	})

	// Without per-digest reservation, the duplicate aliases would occupy every
	// semaphore slot and maxInFlight would stay at 1 (singleflight) until the
	// shared read finishes. With reservation, a unique digest can take the
	// second slot and overlap.
	deadline := time.Now().Add(2 * time.Second)
	for store.maxInFlight.Load() < int64(parallelism) {
		if time.Now().After(deadline) {
			close(store.release)
			wg.Wait()
			t.Fatalf("timed out waiting for %d overlapping reads with mixed duplicates; max=%d",
				parallelism, store.maxInFlight.Load())
		}

		time.Sleep(time.Millisecond)
	}

	time.Sleep(20 * time.Millisecond)

	if got := store.maxInFlight.Load(); got != int64(parallelism) {
		close(store.release)
		wg.Wait()
		t.Fatalf("max in-flight reads = %d, want %d", got, parallelism)
	}

	close(store.release)
	wg.Wait()

	wantCalls := int64(1 + uniques) // shared once + each unique
	if got := calls.Load(); got != wantCalls {
		t.Fatalf("GetBlobContent calls = %d, want %d (duplicates must schedule once)", got, wantCalls)
	}
}

func TestPrefetchParallelismOneIsSerial(t *testing.T) {
	const descs = 4

	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	store := &concurrentPrefetchStore{}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		cur := store.inFlight.Add(1)

		for {
			old := store.maxInFlight.Load()
			if cur <= old || store.maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}

		store.inFlight.Add(-1)

		return emptyIndex, nil
	}

	descriptors := make([]ispec.Descriptor, 0, descs)
	for i := range descs {
		descriptors = append(descriptors, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    godigest.FromString(fmt.Sprintf("serial-idx-%d", i)),
		})
	}

	memo := NewWalkMemo()
	memo.prefetchParallelism = 1
	memo.Prefetch(context.Background(), store, "repo", descriptors, zlog.NewTestLogger())

	if got := store.maxInFlight.Load(); got != 1 {
		t.Fatalf("max in-flight reads = %d, want 1 (serial Prefetch)", got)
	}
}

func TestPrefetchStopsAfterNonMissingError(t *testing.T) {
	const (
		descs       = 20
		parallelism = 2
	)

	failDigest := godigest.FromString("abort-idx-0")
	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	var (
		calls    atomic.Int64
		failOnce atomic.Bool
	)

	store := &concurrentPrefetchStore{}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		calls.Add(1)

		if digest == failDigest && failOnce.CompareAndSwap(false, true) {
			return nil, errclass.MarkTransient(errors.New("backend outage"))
		}

		// Slow success so a non-cancelling Prefetch would keep scheduling.
		time.Sleep(5 * time.Millisecond)

		return emptyIndex, nil
	}

	descriptors := make([]ispec.Descriptor, 0, descs)
	for i := range descs {
		descriptors = append(descriptors, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    godigest.FromString(fmt.Sprintf("abort-idx-%d", i)),
		})
	}

	memo := NewWalkMemo()
	memo.prefetchParallelism = parallelism
	memo.Prefetch(context.Background(), store, "repo", descriptors, zlog.NewTestLogger())

	got := calls.Load()
	// First failure sets stop; at most a small batch already in flight may finish.
	if got >= int64(descs) {
		t.Fatalf("Prefetch issued %d reads for %d descriptors after a Transient; expected early stop", got, descs)
	}

	if got > int64(parallelism*2) {
		t.Fatalf("Prefetch issued %d reads after Transient; want at most ~%d in-flight leftovers", got, parallelism*2)
	}

	// Fail-closed: Transient must not be memoized; the sequential walk re-reads.
	beforeRetry := calls.Load()
	if _, err := memo.GetIndex(store, "repo", failDigest, zlog.NewTestLogger()); err != nil {
		t.Fatalf("GetIndex after Transient Prefetch: %v", err)
	}

	if calls.Load() != beforeRetry+1 {
		t.Fatalf("GetIndex storage reads = %d, want %d (one retry after uncached Transient)",
			calls.Load()-beforeRetry, 1)
	}
}

func TestPrefetchRemembersAMissForThePass(t *testing.T) {
	missingDigest := godigest.FromString("missing-idx")

	var calls atomic.Int64

	store := &concurrentPrefetchStore{}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		calls.Add(1)

		return nil, errclass.MarkMissing(errors.New("gone"))
	}

	desc := []ispec.Descriptor{{MediaType: ispec.MediaTypeImageIndex, Digest: missingDigest}}
	memo := NewWalkMemo()
	memo.Prefetch(context.Background(), store, "repo", desc, zlog.NewTestLogger())

	if got := calls.Load(); got != 1 {
		t.Fatalf("Prefetch issued %d reads, want 1", got)
	}

	if _, err := memo.GetIndex(store, "repo", missingDigest, zlog.NewTestLogger()); !errclass.IsBlobUnavailable(err) {
		t.Fatalf("GetIndex after a missing Prefetch = %v, want the missing error", err)
	}

	memo.Prefetch(context.Background(), store, "repo", desc, zlog.NewTestLogger())

	if got := calls.Load(); got != 1 {
		t.Fatalf("storage reads after GetIndex and a second Prefetch = %d, want 1 (the miss is remembered)", got)
	}
}

func TestPrefetchReadsATransientErrorAgain(t *testing.T) {
	flakyDigest := godigest.FromString("flaky-idx")
	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	var (
		calls     atomic.Int64
		failedOne atomic.Bool
	)

	store := &concurrentPrefetchStore{}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		calls.Add(1)

		if failedOne.CompareAndSwap(false, true) {
			return nil, errors.New("connection reset")
		}

		return emptyIndex, nil
	}

	memo := NewWalkMemo()
	memo.Prefetch(context.Background(), store, "repo", []ispec.Descriptor{{
		MediaType: ispec.MediaTypeImageIndex,
		Digest:    flakyDigest,
	}}, zlog.NewTestLogger())

	if _, err := memo.GetIndex(store, "repo", flakyDigest, zlog.NewTestLogger()); err != nil {
		t.Fatalf("GetIndex after a transient Prefetch error: %v", err)
	}

	if got := calls.Load(); got != 2 {
		t.Fatalf("storage reads = %d, want 2 (a transient error is read again)", got)
	}
}

func TestPrefetchStopsOnContextCancel(t *testing.T) {
	const (
		descs       = 20
		parallelism = 2
	)

	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	var calls atomic.Int64

	store := &concurrentPrefetchStore{release: make(chan struct{})}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		calls.Add(1)

		cur := store.inFlight.Add(1)
		for {
			old := store.maxInFlight.Load()
			if cur <= old || store.maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}

		<-store.release
		store.inFlight.Add(-1)

		return emptyIndex, nil
	}

	descriptors := make([]ispec.Descriptor, 0, descs)
	for i := range descs {
		descriptors = append(descriptors, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    godigest.FromString(fmt.Sprintf("cancel-idx-%d", i)),
		})
	}

	ctx, cancel := context.WithCancel(context.Background())

	memo := NewWalkMemo()
	memo.prefetchParallelism = parallelism

	var wg sync.WaitGroup

	wg.Go(func() {
		memo.Prefetch(ctx, store, "repo", descriptors, zlog.NewTestLogger())
	})

	deadline := time.Now().Add(2 * time.Second)
	for store.maxInFlight.Load() < int64(parallelism) {
		if time.Now().After(deadline) {
			cancel()
			close(store.release)
			wg.Wait()
			t.Fatalf("timed out waiting for in-flight Prefetch workers")
		}

		time.Sleep(time.Millisecond)
	}

	cancel()
	// Hold briefly so a non-cancelling Prefetch would keep filling the pool.
	time.Sleep(20 * time.Millisecond)
	close(store.release)
	wg.Wait()

	got := calls.Load()
	if got >= int64(descs) {
		t.Fatalf("Prefetch issued %d reads for %d descriptors after cancel; expected early stop", got, descs)
	}

	if got > int64(parallelism*2) {
		t.Fatalf("Prefetch issued %d reads after cancel; want at most ~%d in-flight leftovers", got, parallelism*2)
	}
}

func TestGetIndexCoalescesConcurrentDuplicateDigests(t *testing.T) {
	const callers = 8

	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	var calls atomic.Int64

	release := make(chan struct{})
	entered := make(chan struct{})

	store := &concurrentPrefetchStore{}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}

		<-release

		return emptyIndex, nil
	}

	memo := NewWalkMemo()
	digest := godigest.FromString("shared-index")
	log := zlog.NewTestLogger()

	var wg sync.WaitGroup

	errs := make(chan error, callers)

	for range callers {
		wg.Go(func() {
			_, err := memo.GetIndex(store, "repo", digest, log)
			errs <- err
		})
	}

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		wg.Wait()
		t.Fatal("timed out waiting for GetBlobContent")
	}

	// Hold the gate so every concurrent GetIndex joins the same singleflight.
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("GetIndex: %v", err)
		}
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("GetBlobContent calls = %d, want 1 (singleflight must coalesce duplicate digests)", got)
	}
}

func TestPrefetchContinuesOnMissing(t *testing.T) {
	const descs = 8

	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	var (
		calls   atomic.Int64
		missing = godigest.FromString("missing-idx")
	)

	store := &concurrentPrefetchStore{}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		calls.Add(1)

		if digest == missing {
			return nil, errclass.MarkMissing(errors.New("gone"))
		}

		return emptyIndex, nil
	}

	descriptors := make([]ispec.Descriptor, 0, descs)
	for i := range descs {
		dgst := godigest.FromString(fmt.Sprintf("ok-idx-%d", i))
		if i == 2 {
			dgst = missing
		}

		descriptors = append(descriptors, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    dgst,
		})
	}

	memo := NewWalkMemo()
	memo.prefetchParallelism = 2
	memo.Prefetch(context.Background(), store, "repo", descriptors, zlog.NewTestLogger())

	if got := calls.Load(); got != int64(descs) {
		t.Fatalf("Prefetch issued %d reads, want %d (Missing must not abort the batch)", got, descs)
	}
}

func TestPrefetchUsesDefaultParallelismWhenUnset(t *testing.T) {
	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	var calls atomic.Int64

	store := &concurrentPrefetchStore{}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		calls.Add(1)

		return emptyIndex, nil
	}

	descriptors := []ispec.Descriptor{{
		MediaType: ispec.MediaTypeImageIndex,
		Digest:    godigest.FromString("default-parallelism-idx"),
	}}

	memo := NewWalkMemo()
	memo.prefetchParallelism = 0 // force the default walkReadParallelism branch
	memo.Prefetch(context.Background(), store, "repo", descriptors, zlog.NewTestLogger())

	if got := calls.Load(); got != 1 {
		t.Fatalf("Prefetch issued %d reads, want 1", got)
	}
}

func TestUnseenDescriptors(t *testing.T) {
	d1 := godigest.FromString("d1")
	d2 := godigest.FromString("d2")
	descs := []ispec.Descriptor{
		{Digest: d1, MediaType: ispec.MediaTypeImageIndex},
		{Digest: d2, MediaType: ispec.MediaTypeImageIndex},
	}

	if got := UnseenDescriptors(descs, nil); len(got) != 2 {
		t.Fatalf("nil seen: got %d, want 2", len(got))
	}

	filtered := UnseenDescriptors(descs, map[godigest.Digest]struct{}{d1: {}})
	if len(filtered) != 1 || filtered[0].Digest != d2 {
		t.Fatalf("filtered = %#v, want only d2", filtered)
	}
}

func TestCollectReferencedBlobsPrefetchSkipsSeenMissingChild(t *testing.T) {
	// Two parent indexes share one Missing child. Without UnseenDescriptors,
	// Prefetch would re-read the child under each parent.
	missingChild := godigest.FromString("shared-missing-child")
	parentA := godigest.FromString("parent-a")
	parentB := godigest.FromString("parent-b")

	parentIndex, err := json.Marshal(ispec.Index{
		SchemaVersion: 2,
		Manifests: []ispec.Descriptor{{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    missingChild,
		}},
	})
	if err != nil {
		t.Fatalf("marshal parent index: %v", err)
	}

	rootIndex, err := json.Marshal(ispec.Index{
		SchemaVersion: 2,
		Manifests: []ispec.Descriptor{
			{MediaType: ispec.MediaTypeImageIndex, Digest: parentA},
			{MediaType: ispec.MediaTypeImageIndex, Digest: parentB},
		},
	})
	if err != nil {
		t.Fatalf("marshal root index: %v", err)
	}

	var missingReads atomic.Int64

	store := &concurrentPrefetchStore{}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetIndexContentFn = func(repo string) ([]byte, error) {
		return rootIndex, nil
	}
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		switch digest {
		case parentA, parentB:
			return parentIndex, nil
		case missingChild:
			missingReads.Add(1)

			return nil, errclass.MarkMissing(errors.New("gone"))
		default:
			return nil, errclass.MarkMissing(errors.New("unexpected digest"))
		}
	}

	memo := NewWalkMemo()
	if _, err := GetReferencedBlobsWithMemo(context.Background(), memo, store, "repo", zlog.NewTestLogger()); err != nil {
		t.Fatalf("GetReferencedBlobsWithMemo: %v", err)
	}

	// First parent: Prefetch reads the child and records the miss.
	// Second parent must not Prefetch again once seen.
	if got := missingReads.Load(); got != 1 {
		t.Fatalf("Missing child storage reads = %d, want 1 (Prefetch's; no re-read, no re-Prefetch)", got)
	}
}

func TestGetReferencedBlobsWithMemoReturnsCanceledAfterPrefetch(t *testing.T) {
	const (
		descs       = 8
		parallelism = 2
	)

	emptyIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	rootManifests := make([]ispec.Descriptor, 0, descs)
	for i := range descs {
		rootManifests = append(rootManifests, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageIndex,
			Digest:    godigest.FromString(fmt.Sprintf("refblobs-cancel-%d", i)),
		})
	}

	rootIndex, err := json.Marshal(ispec.Index{SchemaVersion: 2, Manifests: rootManifests})
	if err != nil {
		t.Fatalf("marshal root index: %v", err)
	}

	store := &concurrentPrefetchStore{release: make(chan struct{})}
	store.RootDirFn = func() string { return "/tmp" }
	store.GetIndexContentFn = func(repo string) ([]byte, error) {
		return rootIndex, nil
	}
	store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
		cur := store.inFlight.Add(1)
		for {
			old := store.maxInFlight.Load()
			if cur <= old || store.maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}

		<-store.release
		store.inFlight.Add(-1)

		return emptyIndex, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	memo := NewWalkMemo()
	memo.prefetchParallelism = parallelism

	errCh := make(chan error, 1)

	go func() {
		_, err := GetReferencedBlobsWithMemo(ctx, memo, store, "repo", zlog.NewTestLogger())
		errCh <- err
	}()

	deadline := time.Now().Add(2 * time.Second)
	for store.maxInFlight.Load() < int64(parallelism) {
		if time.Now().After(deadline) {
			cancel()
			close(store.release)
			<-errCh
			t.Fatalf("timed out waiting for Prefetch workers")
		}

		time.Sleep(time.Millisecond)
	}

	cancel()
	close(store.release)

	err = <-errCh
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("GetReferencedBlobsWithMemo error = %v, want context.Canceled", err)
	}
}

// referrersRepo is a repository as GetReferrers reads it: an index.json of
// image manifests of which only the last refers to subject.
type referrersRepo struct {
	digests  []godigest.Digest
	index    []byte
	plain    []byte
	referrer []byte
}

func newReferrersRepo(t *testing.T, subject godigest.Digest, manifests int) referrersRepo {
	t.Helper()

	repo := referrersRepo{digests: make([]godigest.Digest, 0, manifests)}
	index := ispec.Index{MediaType: ispec.MediaTypeImageIndex}
	index.SchemaVersion = 2

	for i := range manifests {
		digest := godigest.FromString(fmt.Sprintf("referrers-walk-%d", i))
		repo.digests = append(repo.digests, digest)
		index.Manifests = append(index.Manifests, ispec.Descriptor{
			MediaType: ispec.MediaTypeImageManifest,
			Digest:    digest,
		})
	}

	manifest := ispec.Manifest{MediaType: ispec.MediaTypeImageManifest}
	manifest.SchemaVersion = 2

	var err error

	if repo.index, err = json.Marshal(index); err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	if repo.plain, err = json.Marshal(manifest); err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	manifest.Subject = &ispec.Descriptor{MediaType: ispec.MediaTypeImageManifest, Digest: subject}

	if repo.referrer, err = json.Marshal(manifest); err != nil {
		t.Fatalf("marshal referrer: %v", err)
	}

	return repo
}

func (repo referrersRepo) blob(digest godigest.Digest) []byte {
	if digest == repo.digests[len(repo.digests)-1] {
		return repo.referrer
	}

	return repo.plain
}

func TestGetReferrersWarmsOneWindowAtATime(t *testing.T) {
	const manifests = 2*walkReadParallelism + 1

	subject := godigest.FromString("referrers-walk-subject")
	repo := newReferrersRepo(t, subject, manifests)
	firstWindow := repo.digests[:walkReadParallelism]

	var (
		reads atomic.Int64
		early atomic.Int64
		held  atomic.Bool
	)

	held.Store(true)

	started := make(chan struct{}, manifests)
	release := make(chan struct{})

	store := &concurrentPrefetchStore{}
	store.GetIndexContentFn = func(string) ([]byte, error) {
		return repo.index, nil
	}
	store.GetBlobContentFn = func(_ string, digest godigest.Digest) ([]byte, error) {
		reads.Add(1)

		if !slices.Contains(firstWindow, digest) {
			if held.Load() {
				early.Add(1)
			}

			return repo.blob(digest), nil
		}

		started <- struct{}{}

		// The first read stays in flight, so the first window cannot end.
		if digest == firstWindow[0] {
			<-release
		}

		return repo.blob(digest), nil
	}

	type listing struct {
		index ispec.Index
		err   error
	}

	done := make(chan listing, 1)

	go func() {
		index, err := GetReferrers(store, "repo", subject, nil, zlog.NewTestLogger())
		done <- listing{index, err}
	}()

	for range firstWindow {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			close(release)
			<-done
			t.Fatalf("timed out waiting for the reads of the first window")
		}
	}

	// A walk that warmed the whole repository at once would go on reading here.
	time.Sleep(50 * time.Millisecond)

	if got := early.Load(); got != 0 {
		t.Errorf("%d manifests past the first window were read while it was in flight, want 0", got)
	}

	held.Store(false)
	close(release)

	got := <-done
	if got.err != nil {
		t.Fatalf("GetReferrers: %v", got.err)
	}

	if len(got.index.Manifests) != 1 || got.index.Manifests[0].Digest != repo.digests[manifests-1] {
		t.Fatalf("GetReferrers returned %v, want the last manifest only", got.index.Manifests)
	}

	if got := reads.Load(); got != manifests {
		t.Fatalf("GetReferrers read %d manifests, want one read for each of the %d", got, manifests)
	}
}

func TestGetReferrersWarmsEachWindowAfresh(t *testing.T) {
	const manifests = walkReadParallelism + 1

	subject := godigest.FromString("referrers-walk-subject")
	repo := newReferrersRepo(t, subject, manifests)
	first, last := repo.digests[0], repo.digests[manifests-1]

	// newStore fails the first failures reads of first and the first read of last.
	newStore := func(failures int) (*concurrentPrefetchStore, func(godigest.Digest) int) {
		var mu sync.Mutex

		reads := map[godigest.Digest]int{}

		store := &concurrentPrefetchStore{}
		store.GetIndexContentFn = func(string) ([]byte, error) {
			return repo.index, nil
		}
		store.GetBlobContentFn = func(_ string, digest godigest.Digest) ([]byte, error) {
			mu.Lock()
			reads[digest]++
			count := reads[digest]
			mu.Unlock()

			if (digest == first && count <= failures) || (digest == last && count == 1) {
				return nil, errclass.MarkTransient(errors.New("backend outage"))
			}

			// Slow success, so that the failed read is the first to end.
			time.Sleep(5 * time.Millisecond)

			return repo.blob(digest), nil
		}

		return store, func(digest godigest.Digest) int {
			mu.Lock()
			defer mu.Unlock()

			return reads[digest]
		}
	}

	t.Run("an error the walk recovers from", func(t *testing.T) {
		store, reads := newStore(1)

		index, err := GetReferrers(store, "repo", subject, nil, zlog.NewTestLogger())
		if err != nil {
			t.Fatalf("GetReferrers: %v", err)
		}

		if len(index.Manifests) != 1 || index.Manifests[0].Digest != last {
			t.Fatalf("GetReferrers returned %v, want the last manifest only", index.Manifests)
		}

		// The second window is warmed although the first met an error, so
		// its manifest is read again by the walk like those of the first.
		for _, digest := range repo.digests {
			want := 1
			if digest == first || digest == last {
				want = 2
			}

			if got := reads(digest); got != want {
				t.Fatalf("manifest %s was read %d times, want %d", digest, got, want)
			}
		}
	})

	t.Run("an error the walk stops on", func(t *testing.T) {
		store, reads := newStore(2)

		_, err := GetReferrers(store, "repo", subject, nil, zlog.NewTestLogger())
		if !errors.Is(err, zerr.ErrStorageTransient) {
			t.Fatalf("GetReferrers error = %v, want the transient error of the first manifest", err)
		}

		if got := reads(last); got != 0 {
			t.Fatalf("the second window was read %d times after the walk stopped, want 0", got)
		}
	})
}
