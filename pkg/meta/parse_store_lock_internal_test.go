package meta

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	testimage "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

// parseLockFixture is a repo whose index.json the test can swap mid-parse, served
// by a store with the real store's lock (rwLockStore).
type parseLockFixture struct {
	store rwLockStore
	lock  *sync.RWMutex

	mu    sync.Mutex
	index []byte
	// indexReads counts GetIndexContent calls; onIndexRead, when set, may
	// replace the index served from that read on.
	indexReads  int
	onIndexRead func(read int) []byte
}

// parseLockImage is one image of the fixture: its manifest digest and the blobs
// the parse reads for it.
type parseLockImage struct {
	digest godigest.Digest
	blobs  map[godigest.Digest][]byte
}

func newParseLockImage(t *testing.T) parseLockImage {
	t.Helper()

	image := testimage.CreateRandomImage()

	manifestBlob, err := json.Marshal(image.Manifest)
	require.NoError(t, err)

	configBlob, err := json.Marshal(image.Config)
	require.NoError(t, err)

	digest := godigest.FromBytes(manifestBlob)

	return parseLockImage{
		digest: digest,
		blobs: map[godigest.Digest][]byte{
			digest:                        manifestBlob,
			image.ConfigDescriptor.Digest: configBlob,
		},
	}
}

func newParseLockFixture(t *testing.T, images ...parseLockImage) *parseLockFixture {
	t.Helper()

	blobs := map[godigest.Digest][]byte{}

	for _, image := range images {
		for digest, blob := range image.blobs {
			blobs[digest] = blob
		}
	}

	fixture := &parseLockFixture{lock: &sync.RWMutex{}}

	fixture.store = rwLockStore{
		MockedImageStore: mocks.MockedImageStore{
			StatIndexFn: func(string) (bool, int64, time.Time, error) {
				return true, 0, time.Now().Add(-time.Hour), nil
			},
			GetIndexContentFn: func(string) ([]byte, error) {
				fixture.mu.Lock()
				defer fixture.mu.Unlock()

				fixture.indexReads++
				if fixture.onIndexRead != nil {
					if next := fixture.onIndexRead(fixture.indexReads); next != nil {
						fixture.index = next
					}
				}

				if fixture.index == nil {
					return nil, zerr.ErrRepoNotFound
				}

				return fixture.index, nil
			},
			GetBlobContentFn: func(_ string, digest godigest.Digest) ([]byte, error) {
				if blob, ok := blobs[digest]; ok {
					return blob, nil
				}

				return nil, zerr.ErrBlobNotFound
			},
		},
		lock:         fixture.lock,
		once:         &sync.Once{},
		onFirstRLock: func() {},
	}

	return fixture
}

func (f *parseLockFixture) setIndex(index []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.index = index
}

func (f *parseLockFixture) controller() storage.StoreController {
	return storage.StoreController{DefaultStore: f.store}
}

// writerCanLock reports whether a store writer could take the lock right now, i.e.
// no reader holds it.
func (f *parseLockFixture) writerCanLock() bool {
	if !f.lock.TryLock() {
		return false
	}

	f.lock.Unlock()

	return true
}

// tagRecorder is the RepoMeta tag state of one repo, so repairTags sees the tags
// the parse wrote. Tests wrap set to observe or interfere with each write.
type tagRecorder struct {
	mu   sync.Mutex
	tags map[string]mTypes.Descriptor
}

func (r *tagRecorder) set(reference string, imageMeta mTypes.ImageMeta) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.tags == nil {
		r.tags = map[string]mTypes.Descriptor{}
	}

	r.tags[reference] = mTypes.Descriptor{Digest: imageMeta.Digest.String(), MediaType: imageMeta.MediaType}
}

func (r *tagRecorder) get(_ context.Context, repo string) (mTypes.RepoMeta, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	tags := make(map[string]mTypes.Descriptor, len(r.tags))
	for tag, desc := range r.tags {
		tags[tag] = desc
	}

	return mTypes.RepoMeta{Name: repo, Tags: tags}, nil
}

var backgroundParse = parseOptions{background: true} //nolint: gochecknoglobals

// TestBackgroundParseDoesNotHoldStoreLockAcrossMetaDBWrites: the store read lock is
// store-wide and a queued writer blocks every later reader, so a background parse
// that held it across a repo's metaDB writes (seconds for a large repo on DynamoDB)
// stalled every request on the instance. The metaDB writes must run with the lock
// free.
func TestBackgroundParseDoesNotHoldStoreLockAcrossMetaDBWrites(t *testing.T) {
	image := newParseLockImage(t)
	fixture := newParseLockFixture(t, image)
	fixture.setIndex(indexBlobFor(image.digest, "v1"))

	var (
		recorder                   tagRecorder
		writes, writesWithLockFree int
	)

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: recorder.get,
		SetRepoReferenceFn: func(_ context.Context, _, reference string, imageMeta mTypes.ImageMeta) error {
			writes++

			if fixture.writerCanLock() {
				writesWithLockFree++
			}

			recorder.set(reference, imageMeta)

			return nil
		},
	}

	partial, err := parseRepoWith(context.Background(), "repo", metaDB, fixture.controller(), log.NewTestLogger(),
		false, backgroundParse)
	require.NoError(t, err)
	require.False(t, partial)
	require.Equal(t, 1, writes)
	require.Equal(t, writes, writesWithLockFree, "the store lock must not be held across a metaDB write")
	require.True(t, fixture.writerCanLock(), "the parse must release every read lock it took")
}

// TestBackgroundParseQueuedWriterDoesNotWaitForMetaDBWrite: a writer that queues on
// the store lock while a metaDB write is in flight must get the lock without waiting
// for the write to finish.
func TestBackgroundParseQueuedWriterDoesNotWaitForMetaDBWrite(t *testing.T) {
	image := newParseLockImage(t)
	fixture := newParseLockFixture(t, image)
	fixture.setIndex(indexBlobFor(image.digest, "v1"))

	var (
		recorder tagRecorder
		once     sync.Once
	)

	writerLocked := make(chan struct{})

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: recorder.get,
		SetRepoReferenceFn: func(_ context.Context, _, reference string, imageMeta mTypes.ImageMeta) error {
			once.Do(func() {
				go func() {
					_ = fixture.store.WithRepoLock("repo", func() error { return nil })
					close(writerLocked)
				}()

				select {
				case <-writerLocked:
				case <-time.After(5 * time.Second):
					t.Error("a writer queued during a metaDB write did not get the store lock")
				}
			})

			recorder.set(reference, imageMeta)

			return nil
		},
	}

	_, err := parseRepoWith(context.Background(), "repo", metaDB, fixture.controller(), log.NewTestLogger(),
		false, backgroundParse)
	require.NoError(t, err)
}

// TestBackgroundParseReappliesIndexChangedDuringParse: without the whole-repo read
// lock a push can move a tag while the parse runs, and its metaDB hook can land
// before the parse's write puts the old digest back. The parse must notice that
// index.json changed and re-apply the new snapshot in full.
func TestBackgroundParseReappliesIndexChangedDuringParse(t *testing.T) {
	oldImage := newParseLockImage(t)
	newImage := newParseLockImage(t)
	fixture := newParseLockFixture(t, oldImage, newImage)
	fixture.setIndex(indexBlobFor(oldImage.digest, "v1"))

	var (
		recorder tagRecorder
		resets   int
		changed  bool
	)

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: recorder.get,
		ResetRepoReferencesFn: func(string, map[string]bool) error {
			resets++

			return nil
		},
		SetRepoReferenceFn: func(_ context.Context, _, reference string, imageMeta mTypes.ImageMeta) error {
			recorder.set(reference, imageMeta)

			// The push lands right after the parse's first write: v1 now points
			// at newImage in storage.
			if !changed {
				changed = true

				fixture.setIndex(indexBlobFor(newImage.digest, "v1"))
			}

			return nil
		},
	}

	partial, err := parseRepoWith(context.Background(), "repo", metaDB, fixture.controller(), log.NewTestLogger(),
		false, backgroundParse)
	require.NoError(t, err)
	require.False(t, partial)

	repoMeta, err := recorder.get(context.Background(), "repo")
	require.NoError(t, err)
	require.Equal(t, newImage.digest.String(), repoMeta.Tags["v1"].Digest,
		"the metaDB must end on the digest storage holds")
	require.Equal(t, 2, resets, "the changed snapshot must be re-applied in full")
}

// TestBackgroundParseFallsBackToReadLockWhenIndexKeepsChanging: a repo whose
// index.json changes under every optimistic attempt is parsed under the whole-repo
// read lock, which freezes it, so the parse still converges on what storage holds.
func TestBackgroundParseFallsBackToReadLockWhenIndexKeepsChanging(t *testing.T) {
	images := []parseLockImage{newParseLockImage(t), newParseLockImage(t)}
	fixture := newParseLockFixture(t, images...)
	fixture.setIndex(indexBlobFor(images[0].digest, "v1"))

	// Every re-check read sees the tag moved again; the locked fallback's read
	// (after parseRepoOptimisticAttempts snapshot and re-check pairs) is stable.
	fixture.onIndexRead = func(read int) []byte {
		if read%2 == 0 && read <= 2*parseRepoOptimisticAttempts {
			return indexBlobFor(images[(read/2)%2].digest, "v1")
		}

		return nil
	}

	var (
		recorder                tagRecorder
		writes, writesUnderLock int
	)

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: recorder.get,
		SetRepoReferenceFn: func(_ context.Context, _, reference string, imageMeta mTypes.ImageMeta) error {
			writes++

			if !fixture.writerCanLock() {
				writesUnderLock++
			}

			recorder.set(reference, imageMeta)

			return nil
		},
	}

	_, err := parseRepoWith(context.Background(), "repo", metaDB, fixture.controller(), log.NewTestLogger(),
		false, backgroundParse)
	require.NoError(t, err)
	require.Equal(t, parseRepoOptimisticAttempts+1, writes)
	require.Equal(t, 1, writesUnderLock, "only the fallback may write under the store read lock")

	fixture.mu.Lock()
	final := fixture.index
	fixture.mu.Unlock()

	var finalIndex struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}

	require.NoError(t, json.Unmarshal(final, &finalIndex))

	repoMeta, err := recorder.get(context.Background(), "repo")
	require.NoError(t, err)
	require.Equal(t, finalIndex.Manifests[0].Digest, repoMeta.Tags["v1"].Digest,
		"the fallback must write what storage holds")
	require.True(t, fixture.writerCanLock(), "the fallback must release the read lock")
}

// TestBackgroundParseDeletedDuringParseRemovesRepoMeta: a repo deleted while it was
// parsed may have had its RepoMeta removed by the delete hook before the parse wrote
// it back. The re-check finds index.json gone and removes the RepoMeta again.
func TestBackgroundParseDeletedDuringParseRemovesRepoMeta(t *testing.T) {
	image := newParseLockImage(t)
	fixture := newParseLockFixture(t, image)
	fixture.setIndex(indexBlobFor(image.digest, "v1"))

	var (
		recorder tagRecorder
		deletes  int
	)

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: recorder.get,
		SetRepoReferenceFn: func(_ context.Context, _, reference string, imageMeta mTypes.ImageMeta) error {
			recorder.set(reference, imageMeta)
			fixture.setIndex(nil) // the repo is deleted right after our write

			return nil
		},
		DeleteRepoMetaFn: func(string) error {
			deletes++

			return nil
		},
	}

	_, err := parseRepoWith(context.Background(), "repo", metaDB, fixture.controller(), log.NewTestLogger(),
		false, backgroundParse)
	require.NoError(t, err)
	require.Equal(t, 1, deletes)
}

// TestBlockingParseHoldsReadLockForWholeRepo: the blocking startup parse runs before
// the server listens, so it keeps the whole-repo read lock.
func TestBlockingParseHoldsReadLockForWholeRepo(t *testing.T) {
	image := newParseLockImage(t)
	fixture := newParseLockFixture(t, image)
	fixture.setIndex(indexBlobFor(image.digest, "v1"))

	var writesUnderLock int

	metaDB := mocks.MetaDBMock{
		SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error {
			if !fixture.writerCanLock() {
				writesUnderLock++
			}

			return nil
		},
	}

	_, err := parseRepoWith(context.Background(), "repo", metaDB, fixture.controller(), log.NewTestLogger(),
		false, parseOptions{})
	require.NoError(t, err)
	require.Equal(t, 1, writesUnderLock)
	require.Equal(t, 1, fixture.indexReads, "the blocking parse reads index.json once")
}
