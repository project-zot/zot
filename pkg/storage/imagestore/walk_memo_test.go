package imagestore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/distribution/distribution/v3/registry/storage/driver"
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
	watched     string
	watchReads  atomic.Int64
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

func (d *countingDriver) Stat(path string) (driver.FileInfo, error) {
	if path == d.watched {
		d.watchReads.Add(1)
	}

	return d.Driver.Stat(path)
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

	// A manifest whose blob is gone is skipped, with Prefetch as without it.
	if err := os.Remove(store.BlobPath(testRepo, lastOther.Digest())); err != nil {
		t.Fatalf("removing a manifest blob: %v", err)
	}

	index, err = store.GetReferrers(testRepo, subject.Digest(), nil)
	if err != nil {
		t.Fatalf("referrers with a missing manifest: %v", err)
	}

	if got := listed(index); !slices.Equal(want, got) {
		t.Fatalf("expected referrers %v with a missing manifest, got %v", want, got)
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

func TestGCPassSharesMissingChildAcrossWalks(t *testing.T) {
	children := map[string]any{
		ispec.MediaTypeImageManifest: testImage.CreateRandomImage().Manifest,
		ispec.MediaTypeImageIndex: ispec.Index{
			SchemaVersion: 2,
			MediaType:     ispec.MediaTypeImageIndex,
			Manifests:     []ispec.Descriptor{},
		},
	}

	for mediaType, child := range children {
		t.Run(mediaType, func(t *testing.T) {
			store, counter, ctrl := newCountingStore(t, 0)

			body, err := json.Marshal(child)
			if err != nil {
				t.Fatalf("marshal child: %v", err)
			}

			digest := godigest.FromBytes(body)
			if _, _, err := store.FullBlobUpload(context.Background(), testRepo, bytes.NewReader(body), digest); err != nil {
				t.Fatalf("seeding child: %v", err)
			}

			present := testImage.CreateRandomImage()
			if err := testImage.WriteImageToFileSystem(present, testRepo, present.DigestStr(), ctrl); err != nil {
				t.Fatalf("seeding present child: %v", err)
			}

			parent, err := json.Marshal(ispec.Index{
				SchemaVersion: 2,
				MediaType:     ispec.MediaTypeImageIndex,
				Manifests: []ispec.Descriptor{
					present.Descriptor(),
					{MediaType: mediaType, Digest: digest, Size: int64(len(body))},
				},
			})
			if err != nil {
				t.Fatalf("marshal parent: %v", err)
			}

			if _, _, err := store.PutImageManifest(context.Background(), testRepo, "sparse",
				ispec.MediaTypeImageIndex, parent, nil); err != nil {
				t.Fatalf("seeding parent: %v", err)
			}

			if err := os.Remove(store.BlobPath(testRepo, digest)); err != nil {
				t.Fatalf("removing child: %v", err)
			}

			deleteUntagged := true
			collector := gc.NewGarbageCollect(store, mocks.MetaDBMock{}, gc.Options{
				ImageRetention: config.ImageRetention{
					Policies: []config.RetentionPolicy{
						{Repositories: []string{testRepo}, DeleteUntagged: &deleteUntagged},
					},
				},
			}, nil, zlog.NewTestLogger(), monitoring.NewNopMetricServer())

			counter.watched = store.BlobPath(testRepo, digest)

			for pass := 1; pass <= 2; pass++ {
				counter.watchReads.Store(0)

				if err := collector.CleanRepo(context.Background(), testRepo); err != nil {
					t.Fatalf("gc: %v", err)
				}

				if reads := counter.watchReads.Load(); reads != 1 {
					t.Fatalf("pass %d read the absent child %d times, want 1 (Prefetch's, shared by every walk)", pass, reads)
				}
			}

			if _, _, _, err := store.GetImageManifest(testRepo, present.DigestStr()); err != nil {
				t.Fatalf("gc removed the present child: %v", err)
			}

			if got := sortedTags(t, store); !slices.Equal([]string{"sparse"}, got) {
				t.Fatalf("gc changed the tag set: %v", got)
			}
		})
	}
}
