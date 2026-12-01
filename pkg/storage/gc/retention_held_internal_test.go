package gc

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

func heldRetentionGC(t *testing.T, metaDB mTypes.MetaDB, store *mocks.MockedImageStore, ready *atomic.Bool,
	policy config.RetentionPolicy,
) GarbageCollect {
	t.Helper()

	opts := Options{
		Delay:          time.Millisecond,
		ImageRetention: config.ImageRetention{Delay: time.Millisecond, Policies: []config.RetentionPolicy{policy}},
		MetaDBReady:    ready.Load,
	}

	return NewGarbageCollect(store, metaDB, opts, nil, log.NewTestLogger(), monitoring.NewNopMetricServer())
}

// untaggedIndexStore serves an old untagged manifest, so delay-based removal would take it.
func untaggedIndexStore() (*mocks.MockedImageStore, ispec.Index) {
	untagged := godigest.FromString("untagged-manifest")

	store := &mocks.MockedImageStore{
		StatBlobEntryFn: func(string, godigest.Digest) (bool, int64, time.Time, error) {
			return true, 1, time.Now().Add(-24 * time.Hour), nil
		},
	}

	return store, ispec.Index{Manifests: []ispec.Descriptor{{
		MediaType: ispec.MediaTypeImageManifest,
		Digest:    untagged,
	}}}
}

// While a background startup parse is still filling the metaDB, a repo not parsed yet has no (or
// partial) RepoMeta: tag retention would remove every tag it cannot see. It must keep them all,
// without touching the metaDB, and without the on-demand parse racing the background walk.
func TestTagRetentionHeldUntilMetaDBReady(t *testing.T) {
	var (
		ready         atomic.Bool
		getRepoMetaFn atomic.Int32
	)

	tagged := ispec.Descriptor{
		MediaType:   ispec.MediaTypeImageManifest,
		Digest:      godigest.FromString("tagged-manifest"),
		Annotations: map[string]string{ispec.AnnotationRefName: "v1"},
	}

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: func(_ context.Context, repo string) (mTypes.RepoMeta, error) {
			getRepoMetaFn.Add(1)

			// Pushed a day ago: not retained by the pushedWithin rule below.
			return mTypes.RepoMeta{
				Name: repo,
				Tags: map[mTypes.Tag]mTypes.Descriptor{
					"v1": {Digest: tagged.Digest.String(), MediaType: tagged.MediaType},
				},
				Statistics: map[mTypes.ImageDigest]mTypes.DescriptorStatistics{
					tagged.Digest.String(): {PushTimestamp: time.Now().Add(-24 * time.Hour)},
				},
			}, nil
		},
	}

	removed := 0
	store := &mocks.MockedImageStore{}

	within := time.Hour
	gc := heldRetentionGC(t, countRemovals(metaDB, &removed), store, &ready, config.RetentionPolicy{
		Repositories: []string{"**"},
		KeepTags:     []config.KeepTagsPolicy{{Patterns: []string{"**"}, PushedWithin: &within}},
	})

	index := ispec.Index{Manifests: []ispec.Descriptor{tagged}}

	require.NoError(t, gc.removeTagsPerRetentionPolicy(context.Background(), "repo", &index))
	require.Len(t, index.Manifests, 1)
	require.Zero(t, getRepoMetaFn.Load(), "held retention must not consult the metaDB")
	require.Zero(t, removed)

	ready.Store(true)

	require.NoError(t, gc.removeTagsPerRetentionPolicy(context.Background(), "repo", &index))
	require.Equal(t, int32(1), getRepoMetaFn.Load())
	require.Equal(t, 1, removed, "after the parse completes retention applies again")
}

func TestKeepUntaggedRetentionHeldUntilMetaDBReady(t *testing.T) {
	var ready atomic.Bool

	store, index := untaggedIndexStore()
	untagged := index.Manifests[0].Digest.String()

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: func(_ context.Context, repo string) (mTypes.RepoMeta, error) {
			// Pushed a day ago: not retained by the keepUntagged pushedWithin rule below.
			return mTypes.RepoMeta{
				Name: repo,
				Statistics: map[mTypes.ImageDigest]mTypes.DescriptorStatistics{
					untagged: {PushTimestamp: time.Now().Add(-24 * time.Hour)},
				},
			}, nil
		},
	}

	removed := 0
	within := time.Hour
	gc := heldRetentionGC(t, countRemovals(metaDB, &removed), store, &ready, config.RetentionPolicy{
		Repositories:   []string{"**"},
		DeleteUntagged: boolPtr(true),
		KeepUntagged:   &config.KeepUntaggedPolicy{PushedWithin: &within},
	})

	gced, err := gc.removeUntaggedManifests(context.Background(), "repo", &index, map[godigest.Digest]bool{})
	require.NoError(t, err)
	require.False(t, gced)
	require.Len(t, index.Manifests, 1)

	ready.Store(true)

	gced, err = gc.removeUntaggedManifests(context.Background(), "repo", &index, map[godigest.Digest]bool{})
	require.NoError(t, err)
	require.True(t, gced)
	require.Empty(t, index.Manifests)
}

// Without keepUntagged rules, untagged cleanup is delay-based and does not need the metaDB: it
// keeps working during the background parse.
func TestDelayUntaggedCleanupRunsDuringBackgroundParse(t *testing.T) {
	var ready atomic.Bool // never ready

	store, index := untaggedIndexStore()

	removed := 0
	gc := heldRetentionGC(t, countRemovals(mocks.MetaDBMock{}, &removed), store, &ready, config.RetentionPolicy{
		Repositories:   []string{"**"},
		DeleteUntagged: boolPtr(true),
	})

	gced, err := gc.removeUntaggedManifests(context.Background(), "repo", &index, map[godigest.Digest]bool{})
	require.NoError(t, err)
	require.True(t, gced)
	require.Empty(t, index.Manifests)
	require.Equal(t, 1, removed)
}

func TestRetentionHeldLogsOncePerSweep(t *testing.T) {
	var ready atomic.Bool

	gc := heldRetentionGC(t, mocks.MetaDBMock{}, &mocks.MockedImageStore{}, &ready, config.RetentionPolicy{})

	require.True(t, gc.retentionHeld())
	require.True(t, gc.retentionHeldLogged.Load())

	copied := gc // GC is passed by value into tasks; copies share the flag.
	require.True(t, copied.retentionHeld())

	gen := &GCTaskGenerator{gc: gc}
	gen.Reset()
	require.False(t, gc.retentionHeldLogged.Load())

	ready.Store(true)
	require.False(t, gc.retentionHeld())

	// No MetaDBReady (blocking startup) or no metaDB: never held.
	gc.opts.MetaDBReady = nil
	require.False(t, gc.retentionHeld())
}

// countRemovals counts the metaDB reference removals GC makes.
func countRemovals(metaDB mocks.MetaDBMock, removed *int) mocks.MetaDBMock {
	metaDB.RemoveRepoReferenceFn = func(string, string, godigest.Digest) error {
		*removed++

		return nil
	}

	return metaDB
}

func boolPtr(b bool) *bool { return &b }
