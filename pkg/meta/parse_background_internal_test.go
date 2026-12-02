package meta

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/log"
	mdynamodb "zotregistry.dev/zot/v2/pkg/meta/dynamodb"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	testimage "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

// rwLockStore gives the mock store the real store's lock: a sync.RWMutex, which blocks new
// readers once a writer is waiting. onFirstRLock runs once, right after the first read lock is
// acquired.
type rwLockStore struct {
	mocks.MockedImageStore

	lock         *sync.RWMutex
	once         *sync.Once
	onFirstRLock func()
}

func (s rwLockStore) WithRepoReadLock(_ string, wrappedFunc func() error) error {
	s.lock.RLock()
	defer s.lock.RUnlock()

	s.once.Do(s.onFirstRLock)

	return wrappedFunc()
}

func (s rwLockStore) WithRepoLock(_ string, wrappedFunc func() error) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	return wrappedFunc()
}

// cosignSignedRepoStore serves an index.json whose only entry is a Cosign signature tagged
// sha256-<digest>.sig, so the parse goes through the signature-layer helper that takes the read
// lock on its own.
func cosignSignedRepoStore(t *testing.T) mocks.MockedImageStore {
	t.Helper()

	signed := godigest.FromString("signed-manifest")
	sigTag := "sha256-" + signed.Encoded() + ".sig"
	sigManifest := ispec.Manifest{
		MediaType: ispec.MediaTypeImageManifest,
		Config: ispec.Descriptor{
			MediaType: ispec.MediaTypeImageConfig,
			Digest:    godigest.FromString("sig-config"),
		},
	}
	sigManifest.SchemaVersion = 2

	sigBlob, err := json.Marshal(sigManifest)
	require.NoError(t, err)

	configBlob, err := json.Marshal(ispec.Image{})
	require.NoError(t, err)

	sigDigest := godigest.FromBytes(sigBlob)

	return mocks.MockedImageStore{
		GetRepositoriesFn: func() ([]string, error) { return []string{"repo"}, nil },
		StatIndexFn: func(string) (bool, int64, time.Time, error) {
			return true, 0, time.Now().Add(-time.Hour), nil
		},
		GetIndexContentFn: func(string) ([]byte, error) {
			return json.Marshal(ispec.Index{
				MediaType: ispec.MediaTypeImageIndex,
				Manifests: []ispec.Descriptor{{
					MediaType:   ispec.MediaTypeImageManifest,
					Digest:      sigDigest,
					Size:        int64(len(sigBlob)),
					Annotations: map[string]string{ispec.AnnotationRefName: sigTag},
				}},
			})
		},
		GetBlobContentFn: func(_ string, digest godigest.Digest) ([]byte, error) {
			switch digest {
			case sigDigest:
				return sigBlob, nil
			case sigManifest.Config.Digest:
				return configBlob, nil
			default:
				return nil, zerr.ErrBlobNotFound
			}
		},
	}
}

// TestBackgroundParseDoesNotDeadlockQueuedWriter: with the server live, a push can queue a writer
// on the repo lock while a repo parse holds the read lock. Parsing a Cosign-signed repo used to
// take the read lock a second time in the signature-layer helper, and with image trust enabled
// the trust store's signature verification takes it again through GetBlob; Go's RWMutex blocks
// new readers behind a waiting writer, so that second acquisition waited on the writer, which
// itself waited on the first read lock forever.
func TestBackgroundParseDoesNotDeadlockQueuedWriter(t *testing.T) {
	for _, test := range []struct {
		name       string
		imageTrust bool
	}{
		{"signature layer helpers", false},
		{"image trust verification", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			writerDone := make(chan struct{})

			store := rwLockStore{
				MockedImageStore: cosignSignedRepoStore(t),
				lock:             &sync.RWMutex{},
				once:             &sync.Once{},
			}
			store.onFirstRLock = func() {
				go func() {
					_ = store.WithRepoLock("repo", func() error { return nil })
					close(writerDone)
				}()
				// Let the writer reach Acquire so it is queued before the parse continues.
				time.Sleep(100 * time.Millisecond)
			}

			var signatures, verified atomic.Int32

			metaDB := mocks.MetaDBMock{
				AddManifestSignatureFn: func(string, godigest.Digest, mTypes.SignatureMetadata) error {
					signatures.Add(1)

					return nil
				},
			}

			if test.imageTrust {
				// The trust store reads the signature layer through GetBlob, which takes the
				// repo read lock on its own.
				metaDB.UpdateSignaturesValidityFn = func(_ context.Context, repo string, _ godigest.Digest) error {
					return store.WithRepoReadLock(repo, func() error {
						verified.Add(1)

						return nil
					})
				}
			}

			status := StartBackgroundParseStorage(context.Background(), metaDB,
				storage.StoreController{DefaultStore: store}, false, "", log.NewTestLogger(), nil)

			select {
			case <-status.Done():
				require.NoError(t, status.Err())
			case <-time.After(10 * time.Second):
				t.Fatal("background parse deadlocked with a writer queued on the store lock")
			}

			select {
			case <-writerDone:
			case <-time.After(10 * time.Second):
				t.Fatal("queued writer never acquired the store lock")
			}

			require.Equal(t, int32(1), signatures.Load())

			if test.imageTrust {
				require.Equal(t, int32(1), verified.Load())
			}
		})
	}
}

// imageRepoStore serves repos each holding one tagged image; statIndex lets tests block or fail
// the per-repo work.
func imageRepoStore(t *testing.T, repos []string, statIndex func(string) (bool, int64, time.Time, error),
) (mocks.MockedImageStore, godigest.Digest) {
	t.Helper()

	image := testimage.CreateRandomImage()

	manifestBlob, err := json.Marshal(image.Manifest)
	require.NoError(t, err)

	configBlob, err := json.Marshal(image.Config)
	require.NoError(t, err)

	manifestDigest := godigest.FromBytes(manifestBlob)

	if statIndex == nil {
		statIndex = func(string) (bool, int64, time.Time, error) {
			return true, 0, time.Now().Add(-time.Hour), nil
		}
	}

	return mocks.MockedImageStore{
		GetRepositoriesFn: func() ([]string, error) { return repos, nil },
		StatIndexFn:       statIndex,
		GetIndexContentFn: func(string) ([]byte, error) { return indexBlobFor(manifestDigest, "tag1"), nil },
		GetBlobContentFn: func(_ string, digest godigest.Digest) ([]byte, error) {
			switch digest {
			case manifestDigest:
				return manifestBlob, nil
			case image.ConfigDescriptor.Digest:
				return configBlob, nil
			default:
				return nil, zerr.ErrBlobNotFound
			}
		},
	}, manifestDigest
}

func TestStartBackgroundParseReturnsBeforeParseAndStampsOnCompletion(t *testing.T) {
	gate := make(chan struct{})

	store, digest := imageRepoStore(t, []string{"repo"}, func(string) (bool, int64, time.Time, error) {
		<-gate

		return true, 0, time.Now().Add(-time.Hour), nil
	})

	var stamped atomic.Value

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: func(_ context.Context, repo string) (mTypes.RepoMeta, error) {
			return mTypes.RepoMeta{Name: repo, Tags: map[mTypes.Tag]mTypes.Descriptor{
				"tag1": {Digest: digest.String()},
			}}, nil
		},
		SetFastRestartStampFn: func(v string) error {
			stamped.Store(v)

			return nil
		},
	}

	returned := make(chan *StorageParseStatus, 1)

	go func() {
		returned <- StartBackgroundParseStorage(context.Background(), metaDB,
			storage.StoreController{DefaultStore: store}, false, "v1", log.NewTestLogger(), nil)
	}()

	var status *StorageParseStatus

	select {
	case status = <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("StartBackgroundParseStorage blocked on the storage walk")
	}

	// The walk is parked on the gate: not ready, not done, not stamped.
	require.False(t, status.Ready())
	require.NoError(t, status.Err())
	select {
	case <-status.Done():
		t.Fatal("parse reported done while the walk was still blocked")
	case <-time.After(50 * time.Millisecond):
	}
	require.Nil(t, stamped.Load())

	close(gate)

	select {
	case <-status.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("background parse never finished")
	}

	require.NoError(t, status.Err())
	require.True(t, status.Ready())
	require.Equal(t, "v1", stamped.Load())
}

func TestStartBackgroundParseIncompleteDoesNotStamp(t *testing.T) {
	store, _ := imageRepoStore(t, []string{"repo"}, func(string) (bool, int64, time.Time, error) {
		return false, 0, time.Time{}, errParseInternal
	})

	metaDB := mocks.MetaDBMock{
		SetFastRestartStampFn: func(string) error {
			t.Error("an incomplete walk must not stamp")

			return nil
		},
	}

	status := StartBackgroundParseStorage(context.Background(), metaDB,
		storage.StoreController{DefaultStore: store}, false, "v1", log.NewTestLogger(), nil)
	<-status.Done()

	// A failed repo may still map a tag to an older digest in RepoMeta, so an
	// incomplete background walk is an error and retention stays held.
	require.ErrorIs(t, status.Err(), errStorageParseIncomplete)
	require.False(t, status.Ready())
}

func TestStartBackgroundParseStopsOnCancel(t *testing.T) {
	gate := make(chan struct{})

	var statted atomic.Int32

	repos := make([]string, 50)
	for i := range repos {
		repos[i] = "repo" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}

	store, _ := imageRepoStore(t, repos, func(string) (bool, int64, time.Time, error) {
		statted.Add(1)
		<-gate

		return true, 0, time.Now().Add(-time.Hour), nil
	})

	metaDB := mocks.MetaDBMock{
		SetFastRestartStampFn: func(string) error {
			t.Error("a cancelled walk must not stamp")

			return nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())

	status := StartBackgroundParseStorage(ctx, metaDB, storage.StoreController{DefaultStore: store},
		false, "v1", log.NewTestLogger(), nil)

	require.Eventually(t, func() bool { return statted.Load() > 0 }, 5*time.Second, time.Millisecond)

	cancel()
	close(gate)

	select {
	case <-status.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("cancelled background parse never finished")
	}

	require.ErrorIs(t, status.Err(), context.Canceled)
	require.False(t, status.Ready())
	// Only the repos already in flight when ctx was cancelled were touched.
	require.Less(t, int(statted.Load()), len(repos))
}

func TestParseStorageStopsStaleCleanupOnCancel(t *testing.T) {
	stale := []string{"gone1", "gone2", "gone3", "gone4"}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var deleted atomic.Int32

	metaDB := mocks.MetaDBMock{
		GetAllRepoNamesFn: func() ([]string, error) { return stale, nil },
		DeleteRepoMetaFn: func(string) error {
			deleted.Add(1)
			cancel()

			return nil
		},
	}

	store := mocks.MockedImageStore{GetRepositoriesFn: func() ([]string, error) { return nil, nil }}

	_, err := parseStorageWith(ctx, metaDB, storage.StoreController{DefaultStore: store},
		log.NewTestLogger(), nil, parseOptions{})
	require.ErrorIs(t, err, context.Canceled)
	// Cancellation is checked before each stale repo, so only the first is deleted.
	require.Equal(t, int32(1), deleted.Load())
}

func TestStartBackgroundParseRecoversPanic(t *testing.T) {
	metaDB := mocks.MetaDBMock{
		GetAllRepoNamesFn: func() ([]string, error) { panic("boom") },
	}

	status := StartBackgroundParseStorage(context.Background(), metaDB,
		storage.StoreController{DefaultStore: mocks.MockedImageStore{}}, false, "v1", log.NewTestLogger(), nil)

	select {
	case <-status.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("panicking parse never finished")
	}

	require.ErrorIs(t, status.Err(), errStorageParsePanic)
	require.False(t, status.Ready())
}

func TestNilStorageParseStatusIsComplete(t *testing.T) {
	var status *StorageParseStatus

	require.True(t, status.Ready())
	require.NoError(t, status.Err())
	<-status.Done()

	completed := CompletedStorageParseStatus()
	require.True(t, completed.Ready())
	<-completed.Done()
}

func TestBackgroundParseSkipsRepoDeletedDuringWalk(t *testing.T) {
	store, _ := imageRepoStore(t, []string{"repo"}, func(string) (bool, int64, time.Time, error) {
		return false, 0, time.Time{}, zerr.ErrRepoNotFound
	})

	_, err := parseStorageRepo(context.Background(), "repo", mocks.MetaDBMock{},
		storage.StoreController{DefaultStore: store}, log.NewTestLogger(), parseOptions{background: true})
	require.NoError(t, err)

	_, err = parseStorageRepo(context.Background(), "repo", mocks.MetaDBMock{},
		storage.StoreController{DefaultStore: store}, log.NewTestLogger(), parseOptions{})
	require.ErrorIs(t, err, zerr.ErrRepoNotFound)
}

// A concurrent RepoMeta read-modify-write (pull stats on DynamoDB) that read before our
// SetRepoReference and wrote after it drops the parsed tag; the background parse re-applies it.
func TestBackgroundParseRepairsTagOverwrittenByConcurrentWriter(t *testing.T) {
	store, digest := imageRepoStore(t, []string{"repo"}, nil)

	for _, test := range []struct {
		name        string
		lostReads   int // GetRepoMeta calls that return the clobbered RepoMeta
		wantSets    int32
		wantPartial bool
	}{
		{"intact tag needs no repair", 0, 1, false},
		{"lost tag is re-applied", 1, 2, false},
		{"tag that keeps getting lost marks the repo partial", 100, 1 + repairTagsRounds, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var (
				sets  atomic.Int32
				reads atomic.Int32
			)

			metaDB := mocks.MetaDBMock{
				SetRepoReferenceFn: func(_ context.Context, _, reference string, _ mTypes.ImageMeta) error {
					require.Equal(t, "tag1", reference)
					sets.Add(1)

					return nil
				},
				GetRepoMetaFn: func(_ context.Context, repo string) (mTypes.RepoMeta, error) {
					if int(reads.Add(1)) <= test.lostReads {
						// Statistics survived, our tag did not.
						return mTypes.RepoMeta{Name: repo, Tags: map[mTypes.Tag]mTypes.Descriptor{}}, nil
					}

					return mTypes.RepoMeta{Name: repo, Tags: map[mTypes.Tag]mTypes.Descriptor{
						"tag1": {Digest: digest.String()},
					}}, nil
				},
			}

			partial, err := parseRepoWith(context.Background(), "repo", metaDB,
				storage.StoreController{DefaultStore: store}, log.NewTestLogger(), false,
				parseOptions{background: true})
			require.NoError(t, err)
			require.Equal(t, test.wantPartial, partial)
			require.Equal(t, test.wantSets, sets.Load())
		})
	}

	t.Run("blocking parse does not re-read RepoMeta", func(t *testing.T) {
		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				t.Error("blocking parse must not verify tags")

				return mTypes.RepoMeta{}, nil
			},
		}

		_, err := parseRepoWith(context.Background(), "repo", metaDB, storage.StoreController{DefaultStore: store},
			log.NewTestLogger(), false, parseOptions{})
		require.NoError(t, err)
	})
}

// recordingMetrics counts force-sent metrics, whatever the build's metric payload type.
type recordingMetrics struct {
	forceSent atomic.Int32
}

func (m *recordingMetrics) SendMetric(any)      {}
func (m *recordingMetrics) ForceSendMetric(any) { m.forceSent.Add(1) }
func (m *recordingMetrics) ReceiveMetrics() any { return nil }
func (m *recordingMetrics) IsEnabled() bool     { return false }
func (m *recordingMetrics) Stop()               {}

// parseProgressMeasures is the number of zot_meta_parse_progress measures one progress update sends.
const parseProgressMeasures = 4

func TestBackgroundParsePublishesProgress(t *testing.T) {
	t.Run("a full walk publishes start, per-repo and final progress", func(t *testing.T) {
		store, digest := imageRepoStore(t, []string{"repo"}, nil)

		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: func(_ context.Context, repo string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{Name: repo, Tags: map[mTypes.Tag]mTypes.Descriptor{
					"tag1": {Digest: digest.String()},
				}}, nil
			},
		}

		metrics := &recordingMetrics{}

		status := StartBackgroundParseStorage(context.Background(), metaDB,
			storage.StoreController{DefaultStore: store}, false, "", log.NewTestLogger(), metrics)
		<-status.Done()
		require.NoError(t, status.Err())

		// Background start, walk start, the last repo and completion.
		require.Equal(t, int32(4*parseProgressMeasures), metrics.forceSent.Load())
	})

	t.Run("a matching fast-restart stamp only marks the parse complete", func(t *testing.T) {
		metaDB := mocks.MetaDBMock{
			GetFastRestartStampFn: func() (string, error) { return "v1", nil },
			GetAllRepoNamesFn: func() ([]string, error) {
				t.Error("a matching stamp must skip the walk")

				return nil, nil
			},
		}

		metrics := &recordingMetrics{}

		status := StartBackgroundParseStorage(context.Background(), metaDB,
			storage.StoreController{DefaultStore: mocks.MockedImageStore{}}, true, "v1", log.NewTestLogger(), metrics)
		<-status.Done()
		require.NoError(t, status.Err())
		require.True(t, status.Ready())

		// Background start, then the single "complete" measure.
		require.Equal(t, int32(parseProgressMeasures+1), metrics.forceSent.Load())
	})
}

func TestHeldRepoReadLockStoreDoesNotRelock(t *testing.T) {
	lock := &sync.RWMutex{}
	lock.Lock() // any real lock acquisition would now block

	defer lock.Unlock()

	store := heldRepoReadLockStore{ImageStore: rwLockStore{
		MockedImageStore: mocks.MockedImageStore{},
		lock:             lock,
		once:             &sync.Once{},
		onFirstRLock:     func() {},
	}}

	var calls int

	run := func() error {
		calls++

		return errParseInternal
	}

	require.ErrorIs(t, store.WithRepoReadLock("repo", run), errParseInternal)
	require.ErrorIs(t, store.WithBlobstoreReadLock(run), errParseInternal)
	store.RLock(nil)
	store.RUnlock(nil)
	require.Equal(t, 2, calls)
}

// repairTags gives up, marking the repo partial, when it cannot re-read RepoMeta or re-apply a lost tag.
func TestBackgroundParseRepairTagsFailures(t *testing.T) {
	lostTagMeta := func(_ context.Context, repo string) (mTypes.RepoMeta, error) {
		return mTypes.RepoMeta{Name: repo, Tags: map[mTypes.Tag]mTypes.Descriptor{}}, nil
	}

	t.Run("RepoMeta cannot be re-read", func(t *testing.T) {
		store, _ := imageRepoStore(t, []string{"repo"}, nil)

		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{}, errParseInternal
			},
		}

		partial, err := parseRepoWith(context.Background(), "repo", metaDB,
			storage.StoreController{DefaultStore: store}, log.NewTestLogger(), false, parseOptions{background: true})
		require.NoError(t, err)
		require.True(t, partial)
	})

	t.Run("manifest blob cannot be re-read", func(t *testing.T) {
		store, digest := imageRepoStore(t, []string{"repo"}, nil)

		var manifestReads atomic.Int32

		getBlob := store.GetBlobContentFn
		store.GetBlobContentFn = func(repo string, blobDigest godigest.Digest) ([]byte, error) {
			if blobDigest == digest && manifestReads.Add(1) > 1 {
				return nil, errParseInternal
			}

			return getBlob(repo, blobDigest)
		}

		partial, err := parseRepoWith(context.Background(), "repo", mocks.MetaDBMock{GetRepoMetaFn: lostTagMeta},
			storage.StoreController{DefaultStore: store}, log.NewTestLogger(), false, parseOptions{background: true})
		require.NoError(t, err)
		require.True(t, partial)
		require.Equal(t, int32(2), manifestReads.Load())
	})

	t.Run("lost tag cannot be re-applied", func(t *testing.T) {
		store, _ := imageRepoStore(t, []string{"repo"}, nil)

		var sets atomic.Int32

		metaDB := mocks.MetaDBMock{
			GetRepoMetaFn: lostTagMeta,
			SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error {
				if sets.Add(1) > 1 {
					return errParseInternal
				}

				return nil
			},
		}

		partial, err := parseRepoWith(context.Background(), "repo", metaDB,
			storage.StoreController{DefaultStore: store}, log.NewTestLogger(), false, parseOptions{background: true})
		require.NoError(t, err)
		require.True(t, partial)
		require.Equal(t, int32(2), sets.Load())
	})
}

func TestSetImageMetaFromInputRecorded(t *testing.T) {
	t.Run("unsupported media type is not recorded", func(t *testing.T) {
		recorded, err := setImageMetaFromInput(context.Background(), "repo", "tag", "application/vnd.unknown",
			godigest.FromString("blob"), []byte("{}"), mocks.MockedImageStore{}, mocks.MetaDBMock{},
			log.NewTestLogger(), nil)
		require.NoError(t, err)
		require.False(t, recorded)
	})

	t.Run("signature meta write failure is returned", func(t *testing.T) {
		metaDB := mocks.MetaDBMock{
			AddManifestSignatureFn: func(string, godigest.Digest, mTypes.SignatureMetadata) error {
				return errParseInternal
			},
		}

		_, err := parseRepoWith(context.Background(), "repo", metaDB,
			storage.StoreController{DefaultStore: cosignSignedRepoStore(t)}, log.NewTestLogger(), false,
			parseOptions{background: true})
		require.ErrorIs(t, err, errParseInternal)
	})
}

func TestBackgroundParseVerifiesSignaturesAfterReleasingLock(t *testing.T) {
	t.Run("verification failure fails the repo", func(t *testing.T) {
		metaDB := mocks.MetaDBMock{
			UpdateSignaturesValidityFn: func(context.Context, string, godigest.Digest) error {
				return errParseInternal
			},
		}

		_, err := parseRepoWith(context.Background(), "repo", metaDB,
			storage.StoreController{DefaultStore: cosignSignedRepoStore(t)}, log.NewTestLogger(), false,
			parseOptions{background: true})
		require.ErrorIs(t, err, errParseInternal)
	})

	t.Run("push and sync callers still verify synchronously", func(t *testing.T) {
		var verified atomic.Int32

		metaDB := mocks.MetaDBMock{
			UpdateSignaturesValidityFn: func(context.Context, string, godigest.Digest) error {
				verified.Add(1)

				return nil
			},
		}

		store := cosignSignedRepoStore(t)
		index, err := store.GetIndexContent("repo")
		require.NoError(t, err)

		var indexContent ispec.Index
		require.NoError(t, json.Unmarshal(index, &indexContent))

		desc := indexContent.Manifests[0]
		blob, err := store.GetBlobContent("repo", desc.Digest)
		require.NoError(t, err)

		err = SetImageMetaFromInput(context.Background(), "repo", desc.Annotations[ispec.AnnotationRefName],
			desc.MediaType, desc.Digest, blob, store, metaDB, log.NewTestLogger())
		require.NoError(t, err)
		require.Equal(t, int32(1), verified.Load())
	})
}

func TestBackgroundParseDeletesStaleRepoMetaOnlyWhileAbsent(t *testing.T) {
	statIndex := func(repo string) (bool, int64, time.Time, error) {
		switch repo {
		case "gone":
			return false, 0, time.Time{}, zerr.ErrRepoNotFound
		case "broken":
			return false, 0, time.Time{}, errParseInternal
		default: // "back" was pushed again after the storage listing
			return true, 0, time.Now().Add(-time.Hour), nil
		}
	}

	t.Run("a recreated repo is parsed, not deleted", func(t *testing.T) {
		// The storage listing predates the push that recreated "back".
		store, digest := imageRepoStore(t, nil, statIndex)

		var (
			mu      sync.Mutex
			deleted []string
			parsed  []string
		)

		metaDB := mocks.MetaDBMock{
			GetAllRepoNamesFn: func() ([]string, error) { return []string{"gone", "back"}, nil },
			DeleteRepoMetaFn: func(repo string) error {
				mu.Lock()
				defer mu.Unlock()

				deleted = append(deleted, repo)

				return nil
			},
			SetRepoReferenceFn: func(_ context.Context, repo, _ string, _ mTypes.ImageMeta) error {
				mu.Lock()
				defer mu.Unlock()

				parsed = append(parsed, repo)

				return nil
			},
			GetRepoMetaFn: func(_ context.Context, repo string) (mTypes.RepoMeta, error) {
				return mTypes.RepoMeta{Name: repo, Tags: map[mTypes.Tag]mTypes.Descriptor{
					"tag1": {Digest: digest.String()},
				}}, nil
			},
		}

		stats, err := parseStorageWith(context.Background(), metaDB, storage.StoreController{DefaultStore: store},
			log.NewTestLogger(), nil, parseOptions{background: true})
		require.NoError(t, err)
		require.True(t, stats.complete())
		require.Equal(t, []string{"gone"}, deleted)
		require.Equal(t, []string{"back"}, parsed)
	})

	t.Run("other storage errors abort the walk", func(t *testing.T) {
		store, _ := imageRepoStore(t, nil, statIndex)

		metaDB := mocks.MetaDBMock{
			GetAllRepoNamesFn: func() ([]string, error) { return []string{"broken"}, nil },
			DeleteRepoMetaFn: func(string) error {
				t.Error("RepoMeta must not be deleted when storage cannot be checked")

				return nil
			},
		}

		_, err := parseStorageWith(context.Background(), metaDB, storage.StoreController{DefaultStore: store},
			log.NewTestLogger(), nil, parseOptions{background: true})
		require.ErrorIs(t, err, errParseInternal)
	})

	t.Run("the blocking walk deletes without re-checking storage", func(t *testing.T) {
		store, _ := imageRepoStore(t, nil, func(string) (bool, int64, time.Time, error) {
			t.Error("the blocking walk has no concurrent pushes to re-check for")

			return false, 0, time.Time{}, zerr.ErrRepoNotFound
		})

		var deleted atomic.Int32

		metaDB := mocks.MetaDBMock{
			GetAllRepoNamesFn: func() ([]string, error) { return []string{"gone"}, nil },
			DeleteRepoMetaFn: func(string) error {
				deleted.Add(1)

				return nil
			},
		}

		_, err := parseStorageWith(context.Background(), metaDB, storage.StoreController{DefaultStore: store},
			log.NewTestLogger(), nil, parseOptions{})
		require.NoError(t, err)
		require.Equal(t, int32(1), deleted.Load())
	})
}

func TestBackgroundParseSkipsRepoDeletedAfterStat(t *testing.T) {
	store, _ := imageRepoStore(t, []string{"repo"}, nil)
	// The stat saw the repo; the delete completed before the parse took the read lock.
	store.GetIndexContentFn = func(string) ([]byte, error) { return nil, zerr.ErrRepoNotFound }

	partial, err := parseStorageRepo(context.Background(), "repo", mocks.MetaDBMock{},
		storage.StoreController{DefaultStore: store}, log.NewTestLogger(), parseOptions{background: true})
	require.NoError(t, err)
	require.False(t, partial)

	_, err = parseStorageRepo(context.Background(), "repo", mocks.MetaDBMock{},
		storage.StoreController{DefaultStore: store}, log.NewTestLogger(), parseOptions{})
	require.ErrorIs(t, err, zerr.ErrRepoNotFound)
}

func TestBackgroundParseRecoversWorkerPanic(t *testing.T) {
	store, _ := imageRepoStore(t, []string{"good", "bad"}, func(repo string) (bool, int64, time.Time, error) {
		if repo == "bad" {
			panic("boom")
		}

		return true, 0, time.Now().Add(-time.Hour), nil
	})

	metaDB := mocks.MetaDBMock{
		SetFastRestartStampFn: func(string) error {
			t.Error("a walk with a panicked repo must not stamp")

			return nil
		},
	}

	stats, err := parseStorageWith(context.Background(), metaDB, storage.StoreController{DefaultStore: store},
		log.NewTestLogger(), nil, parseOptions{})
	require.ErrorIs(t, err, errStorageParsePanic)
	require.Equal(t, 1, stats.failedRepos)

	status := StartBackgroundParseStorage(context.Background(), metaDB,
		storage.StoreController{DefaultStore: store}, false, "v1", log.NewTestLogger(), nil)

	select {
	case <-status.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("background parse with a panicking repo never finished")
	}

	require.ErrorIs(t, status.Err(), errStorageParsePanic)
	require.False(t, status.Ready())
}

func TestBackgroundParseRepairSettle(t *testing.T) {
	require.Equal(t, repairTagsSettle, repairSettleFor(&mdynamodb.DynamoDB{}))
	require.Zero(t, repairSettleFor(mocks.MetaDBMock{}))

	const settle = 50 * time.Millisecond

	t.Run("tags are verified only after the settle period", func(t *testing.T) {
		store, digest := imageRepoStore(t, []string{"repo"}, nil)

		var lastWrite, firstRead atomic.Int64

		metaDB := mocks.MetaDBMock{
			SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error {
				lastWrite.Store(time.Now().UnixNano())

				return nil
			},
			GetRepoMetaFn: func(_ context.Context, repo string) (mTypes.RepoMeta, error) {
				firstRead.CompareAndSwap(0, time.Now().UnixNano())

				return mTypes.RepoMeta{Name: repo, Tags: map[mTypes.Tag]mTypes.Descriptor{
					"tag1": {Digest: digest.String()},
				}}, nil
			},
		}

		partial, err := parseRepoWith(context.Background(), "repo", metaDB,
			storage.StoreController{DefaultStore: store}, log.NewTestLogger(), false,
			parseOptions{background: true, repairSettle: settle})
		require.NoError(t, err)
		require.False(t, partial)
		require.GreaterOrEqual(t, time.Duration(firstRead.Load()-lastWrite.Load()), settle)
	})

	t.Run("cancelling during the settle period marks the repo partial", func(t *testing.T) {
		store, _ := imageRepoStore(t, []string{"repo"}, nil)

		ctx, cancel := context.WithCancel(context.Background())

		metaDB := mocks.MetaDBMock{
			SetRepoReferenceFn: func(context.Context, string, string, mTypes.ImageMeta) error {
				cancel()

				return nil
			},
			GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
				t.Error("tags must not be verified after cancellation")

				return mTypes.RepoMeta{}, nil
			},
		}

		partial, err := parseRepoWith(ctx, "repo", metaDB, storage.StoreController{DefaultStore: store},
			log.NewTestLogger(), false, parseOptions{background: true, repairSettle: time.Hour})
		require.NoError(t, err)
		require.True(t, partial)
	})

	t.Run("no settle still honours cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		require.False(t, sleepCtx(ctx, 0))
		require.True(t, sleepCtx(context.Background(), 0))
	})
}
