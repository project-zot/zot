package imagestore_test

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/gc"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	testImage "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

const testRepo = "ci-repo"

// countingDriver counts storage reads and tracks how many overlap. On remote
// storage every read is a network round-trip, so the count and max concurrency
// of those reads, not wall-clock duration, are what predict latency.
type countingDriver struct {
	storageTypes.Driver

	reads       atomic.Int64
	inFlight    atomic.Int64
	maxInFlight atomic.Int64
	readDelay   time.Duration
}

func (d *countingDriver) ReadFile(path string) ([]byte, error) {
	d.reads.Add(1)

	cur := d.inFlight.Add(1)

	for {
		old := d.maxInFlight.Load()
		if cur <= old || d.maxInFlight.CompareAndSwap(old, cur) {
			break
		}
	}

	if d.readDelay > 0 {
		time.Sleep(d.readDelay)
	}

	d.inFlight.Add(-1)

	return d.Driver.ReadFile(path)
}

func newCountingStore(t *testing.T, readDelay time.Duration) (storageTypes.ImageStore, *countingDriver,
	storage.StoreController,
) {
	t.Helper()

	counter := &countingDriver{Driver: local.New(true), readDelay: readDelay}
	store := imagestore.NewImageStore(t.TempDir(), "", false, false,
		zlog.NewTestLogger(), monitoring.NewNopMetricServer(), nil, counter, nil, nil, nil)

	return store, counter, storage.StoreController{DefaultStore: store}
}

func sortedTags(t *testing.T, store storageTypes.ImageStore) []string {
	t.Helper()

	tags, err := store.GetImageTags(testRepo)
	if err != nil {
		t.Fatalf("tags: %v", err)
	}

	sort.Strings(tags)

	return tags
}

// seedMultiarchBuilds writes count multi-arch builds and returns how many
// distinct manifests and indexes that put in the repository.
func seedMultiarchBuilds(t *testing.T, ctrl storage.StoreController, count int) int {
	t.Helper()

	distinct := 0

	for i := range count {
		mi := testImage.CreateRandomMultiarch()
		if err := testImage.WriteMultiArchImageToFileSystem(mi, testRepo, fmt.Sprintf("build-%d", i), ctrl); err != nil {
			t.Fatalf("seeding build %d: %v", i, err)
		}

		distinct += 1 + len(mi.Images)
	}

	return distinct
}

// Overwriting a multi-arch tag reads every other image index in the repository
// to decide what the old index's constituents are still referenced by. Those
// reads are independent, so they must not run one round-trip at a time: on a
// repository with thousands of tagged builds a serial walk is minutes per push.
func TestOverwritingMultiarchTagReadsOtherIndexesConcurrently(t *testing.T) {
	const (
		existingIndexes = 64
		readDelay       = 20 * time.Millisecond
	)

	store, counter, ctrl := newCountingStore(t, 0)

	_ = seedMultiarchBuilds(t, ctrl, existingIndexes)

	latest := testImage.CreateRandomMultiarch()
	if err := testImage.WriteMultiArchImageToFileSystem(latest, testRepo, "latest", ctrl); err != nil {
		t.Fatalf("seeding latest: %v", err)
	}

	tagsBefore := sortedTags(t, store)

	next := testImage.CreateRandomMultiarch()
	for _, img := range next.Images {
		if err := testImage.WriteImageToFileSystem(img, testRepo, img.DigestStr(), ctrl); err != nil {
			t.Fatalf("writing constituent: %v", err)
		}
	}

	// From here every read costs readDelay so overlapping Prefetch calls show up
	// in maxInFlight (assert concurrency without comparing wall-clock totals).
	counter.readDelay = readDelay
	counter.reads.Store(0)
	counter.maxInFlight.Store(0)

	if _, _, err := store.PutImageManifest(context.Background(), testRepo, "latest",
		next.IndexDescriptor.MediaType, next.IndexDescriptor.Data, nil); err != nil {
		t.Fatalf("overwrite: %v", err)
	}

	reads := counter.reads.Load()
	maxInFlight := counter.maxInFlight.Load()

	t.Logf("indexes=%d reads=%d maxInFlight=%d", existingIndexes, reads, maxInFlight)

	if reads < existingIndexes {
		t.Fatalf("expected at least one read per other index, got %d", reads)
	}

	if maxInFlight < 2 {
		t.Fatalf("expected concurrent Prefetch reads, maxInFlight=%d", maxInFlight)
	}

	if !slices.Equal(tagsBefore, sortedTags(t, store)) {
		t.Fatal("tag set changed across an overwrite of an unrelated tag")
	}
}

// Listing the referrers of a digest reads every other manifest and index in
// the repository to find the ones whose subject it is. Those reads are
// independent, so they must not run one round-trip at a time: every referrers
// request on a repository with thousands of manifests would pay for all of them
// in sequence.
func TestGetReferrersReadsManifestsConcurrently(t *testing.T) {
	const (
		otherImages = 64
		referrers   = 3
		readDelay   = 5 * time.Millisecond
	)

	// Every read costs readDelay so overlapping Prefetch calls show up in
	// maxInFlight (assert concurrency without comparing wall-clock totals).
	store, counter, ctrl := newCountingStore(t, readDelay)

	subject := testImage.CreateRandomImage()
	if err := testImage.WriteImageToFileSystem(subject, testRepo, "subject", ctrl); err != nil {
		t.Fatalf("seeding subject: %v", err)
	}

	var lastOther testImage.Image

	for i := range otherImages {
		lastOther = testImage.CreateRandomImage()
		if err := testImage.WriteImageToFileSystem(lastOther, testRepo, fmt.Sprintf("other-%d", i), ctrl); err != nil {
			t.Fatalf("seeding image %d: %v", i, err)
		}
	}

	want := make([]string, 0, referrers)

	for i := range referrers {
		ref := testImage.CreateRandomImageWith().Subject(subject.DescriptorRef()).Build()
		if err := testImage.WriteImageToFileSystem(ref, testRepo, ref.DigestStr(), ctrl); err != nil {
			t.Fatalf("seeding referrer %d: %v", i, err)
		}

		want = append(want, ref.DigestStr())
	}

	sort.Strings(want)

	counter.reads.Store(0)
	counter.maxInFlight.Store(0)

	index, err := store.GetReferrers(testRepo, subject.Digest(), nil)
	if err != nil {
		t.Fatalf("referrers: %v", err)
	}

	reads := counter.reads.Load()
	maxInFlight := counter.maxInFlight.Load()

	t.Logf("manifests=%d reads=%d maxInFlight=%d", 1+otherImages+referrers, reads, maxInFlight)

	listed := func(index ispec.Index) []string {
		digests := make([]string, 0, len(index.Manifests))
		for _, desc := range index.Manifests {
			digests = append(digests, desc.Digest.String())
		}

		sort.Strings(digests)

		return digests
	}

	if got := listed(index); !slices.Equal(want, got) {
		t.Fatalf("expected referrers %v, got %v", want, got)
	}

	if reads != 1+otherImages+referrers {
		t.Fatalf("expected one read of index.json and one per other manifest, got %d", reads)
	}

	if maxInFlight < 2 {
		t.Fatalf("expected concurrent Prefetch reads, maxInFlight=%d", maxInFlight)
	}

	// A manifest whose blob is gone is skipped, with Prefetch as without it. The store
	// above remembers that this manifest has no subject and would not read it, so the
	// listing is made by a store that has read nothing yet.
	if err := os.Remove(store.BlobPath(testRepo, lastOther.Digest())); err != nil {
		t.Fatalf("removing a manifest blob: %v", err)
	}

	store = imagestore.NewImageStore(store.RootDir(), "", false, false,
		zlog.NewTestLogger(), monitoring.NewNopMetricServer(), nil, counter, nil, nil, nil)

	counter.reads.Store(0)

	index, err = store.GetReferrers(testRepo, subject.Digest(), nil)
	if err != nil {
		t.Fatalf("referrers with a missing manifest: %v", err)
	}

	if got := listed(index); !slices.Equal(want, got) {
		t.Fatalf("expected referrers %v with a missing manifest, got %v", want, got)
	}

	if reads = counter.reads.Load(); reads != otherImages+referrers {
		t.Fatalf("expected one read of index.json and one per manifest that is still there, got %d", reads)
	}
}

// A digest names its content, so the subject of a manifest that a listing has
// read cannot change. The next listings read index.json and the referrers they
// return, not every manifest of the repository again.
func TestGetReferrersReadsOtherManifestsOnce(t *testing.T) {
	const (
		otherImages = 40
		referrers   = 3
	)

	store, counter, ctrl := newCountingStore(t, 0)

	subject := testImage.CreateRandomImage()
	if err := testImage.WriteImageToFileSystem(subject, testRepo, "subject", ctrl); err != nil {
		t.Fatalf("seeding subject: %v", err)
	}

	var lastOther testImage.Image

	for i := range otherImages {
		lastOther = testImage.CreateRandomImage()
		if err := testImage.WriteImageToFileSystem(lastOther, testRepo, fmt.Sprintf("other-%d", i), ctrl); err != nil {
			t.Fatalf("seeding image %d: %v", i, err)
		}
	}

	want := make([]string, 0, referrers+1)

	addReferrer := func() {
		t.Helper()

		ref := testImage.CreateRandomImageWith().Subject(subject.DescriptorRef()).Build()
		if err := testImage.WriteImageToFileSystem(ref, testRepo, ref.DigestStr(), ctrl); err != nil {
			t.Fatalf("seeding a referrer: %v", err)
		}

		want = append(want, ref.DigestStr())
		sort.Strings(want)
	}

	for range referrers {
		addReferrer()
	}

	// list returns the referrers of digest and how many reads listing them took.
	list := func(digest godigest.Digest, artifactTypes []string) ([]string, int64) {
		t.Helper()

		before := counter.reads.Load()

		index, err := store.GetReferrers(testRepo, digest, artifactTypes)
		if err != nil {
			t.Fatalf("referrers: %v", err)
		}

		digests := make([]string, 0, len(index.Manifests))
		for _, desc := range index.Manifests {
			digests = append(digests, desc.Digest.String())
		}

		sort.Strings(digests)

		return digests, counter.reads.Load() - before
	}

	got, reads := list(subject.Digest(), nil)
	if !slices.Equal(want, got) {
		t.Fatalf("expected referrers %v, got %v", want, got)
	}

	if reads != 1+otherImages+referrers {
		t.Fatalf("expected one read of index.json and one per other manifest, got %d", reads)
	}

	got, reads = list(subject.Digest(), nil)
	if !slices.Equal(want, got) {
		t.Fatalf("expected referrers %v on the second listing, got %v", want, got)
	}

	if reads != 1+referrers {
		t.Fatalf("expected one read of index.json and one per referrer on the second listing, got %d", reads)
	}

	// A referrer is read again even when its type is filtered out: the type is in the manifest.
	got, reads = list(subject.Digest(), []string{"application/vnd.example.absent"})
	if len(got) != 0 || reads != 1+referrers {
		t.Fatalf("expected no referrer of an absent type and %d reads, got %v and %d reads", 1+referrers, got, reads)
	}

	// A manifest pushed since the last listing is the only one the store has not read yet.
	addReferrer()

	got, reads = list(subject.Digest(), nil)
	if !slices.Equal(want, got) {
		t.Fatalf("expected referrers %v after a push, got %v", want, got)
	}

	if reads != 1+referrers+1 {
		t.Fatalf("expected one read of index.json and one per referrer after a push, got %d", reads)
	}

	if err := store.DeleteImageManifest(context.Background(), testRepo, want[0], false); err != nil {
		t.Fatalf("deleting a referrer: %v", err)
	}

	want = want[1:]

	got, reads = list(subject.Digest(), nil)
	if !slices.Equal(want, got) {
		t.Fatalf("expected referrers %v after a delete, got %v", want, got)
	}

	if reads != 1+referrers {
		t.Fatalf("expected one read of index.json and one per referrer after a delete, got %d", reads)
	}

	// What was learnt listing one digest serves the others. The first subject is the
	// one manifest its own listings never had to read.
	got, reads = list(lastOther.Digest(), nil)
	if len(got) != 0 || reads != 2 {
		t.Fatalf("expected no referrer of another image and 2 reads, got %v and %d reads", got, reads)
	}
}

// A GC pass reads every manifest and index in the repository in more than one
// place: to find what is referenced, to compute the live blob set, and per
// retention checks. Within a pass each blob must be read once, not once per
// walk, and the pass must still collect exactly what it did before.
func TestGCPassReadsEachManifestOnce(t *testing.T) {
	const builds = 40

	store, counter, ctrl := newCountingStore(t, 0)
	log := zlog.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()

	distinct := int64(seedMultiarchBuilds(t, ctrl, builds)) + 1 // + the orphan

	orphan := testImage.CreateRandomImage()
	if err := testImage.WriteImageToFileSystem(orphan, testRepo, orphan.DigestStr(), ctrl); err != nil {
		t.Fatalf("seeding orphan: %v", err)
	}

	// Explicit DeleteReferrers + DeleteUntagged so the pass runs the referrer
	// walk, the untagged identify walk, and GetReferencedBlobsWithMemo — the
	// cross-phase reuse this test is meant to prove.
	deleteUntagged := true
	collector := gc.NewGarbageCollect(store, mocks.MetaDBMock{}, gc.Options{
		Delay: 0,
		ImageRetention: config.ImageRetention{
			Delay: 0,
			Policies: []config.RetentionPolicy{
				{
					Repositories:    []string{testRepo},
					DeleteReferrers: true,
					DeleteUntagged:  &deleteUntagged,
				},
			},
		},
	}, nil, log, metrics)

	tagsBefore := sortedTags(t, store)

	counter.reads.Store(0)

	if err := collector.CleanRepo(context.Background(), testRepo); err != nil {
		t.Fatalf("gc: %v", err)
	}

	reads := counter.reads.Load()

	// Allow index.json and a small constant on top of one read per blob.
	t.Logf("builds=%d distinct manifests+indexes=%d gc reads=%d", builds, distinct, reads)

	if reads > distinct+8 {
		t.Fatalf("gc read %d blobs for %d distinct manifests and indexes; the pass is re-reading", reads, distinct)
	}

	if !slices.Equal(tagsBefore, sortedTags(t, store)) {
		t.Fatal("gc changed the tag set")
	}
}

// When DeleteReferrers and DeleteUntagged are both off, no policy walk Prefetches.
// cleanRepo's root Prefetch must still warm descriptors so later stale / referenced
// walks are concurrent rather than one round-trip each.
func TestGCPassPrefetchesWhenDeletePoliciesDisabled(t *testing.T) {
	const (
		builds    = 40
		readDelay = 20 * time.Millisecond
	)

	store, counter, ctrl := newCountingStore(t, 0)
	log := zlog.NewTestLogger()
	metrics := monitoring.NewNopMetricServer()

	_ = seedMultiarchBuilds(t, ctrl, builds)

	deleteUntagged := false
	collector := gc.NewGarbageCollect(store, mocks.MetaDBMock{}, gc.Options{
		Delay: 0,
		ImageRetention: config.ImageRetention{
			Delay: 0,
			Policies: []config.RetentionPolicy{
				{
					Repositories:    []string{testRepo},
					DeleteReferrers: false,
					DeleteUntagged:  &deleteUntagged,
				},
			},
		},
	}, nil, log, metrics)

	tagsBefore := sortedTags(t, store)

	counter.readDelay = readDelay
	counter.reads.Store(0)
	counter.maxInFlight.Store(0)

	if err := collector.CleanRepo(context.Background(), testRepo); err != nil {
		t.Fatalf("gc: %v", err)
	}

	maxInFlight := counter.maxInFlight.Load()
	t.Logf("builds=%d reads=%d maxInFlight=%d", builds, counter.reads.Load(), maxInFlight)

	if maxInFlight < 2 {
		t.Fatalf("expected concurrent Prefetch reads with delete policies off, maxInFlight=%d", maxInFlight)
	}

	if !slices.Equal(tagsBefore, sortedTags(t, store)) {
		t.Fatal("gc changed the tag set")
	}
}
