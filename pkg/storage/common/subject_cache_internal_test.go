package storage

import (
	"errors"
	"strings"
	"sync"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
)

// subjectCachingStore keeps a SubjectCache between referrers listings, as the image store does.
type subjectCachingStore struct {
	concurrentPrefetchStore

	subjects *SubjectCache
}

func (s *subjectCachingStore) SubjectCache() *SubjectCache {
	return s.subjects
}

func TestSubjectCache(t *testing.T) {
	first, second, third := godigest.FromString("first"), godigest.FromString("second"), godigest.FromString("third")
	subject := godigest.FromString("subject")

	t.Run("a nil cache remembers nothing", func(t *testing.T) {
		var subjects *SubjectCache

		subjects.Put(first, nil)

		if _, known := subjects.Get(first); known {
			t.Fatalf("a nil cache knows a subject")
		}

		if NewSubjectCache(0) != nil {
			t.Fatalf("NewSubjectCache(0) is not nil")
		}
	})

	t.Run("a manifest without a subject is remembered as such", func(t *testing.T) {
		subjects := NewSubjectCache(2)

		subjects.Put(first, nil)
		subjects.Put(second, &ispec.Descriptor{Digest: subject})

		if got, known := subjects.Get(first); !known || got != "" {
			t.Fatalf("Get(first) = %q, %v, want an empty subject that is known", got, known)
		}

		if got, known := subjects.Get(second); !known || got != subject {
			t.Fatalf("Get(second) = %q, %v, want %q", got, known, subject)
		}

		if _, known := subjects.Get(third); known {
			t.Fatalf("Get(third) knows a subject that was never put")
		}
	})

	t.Run("a subject that is not a valid digest is remembered as empty", func(t *testing.T) {
		subjects := NewSubjectCache(3)

		subjects.Put(first, &ispec.Descriptor{Digest: subject})
		subjects.Put(first, &ispec.Descriptor{Digest: godigest.Digest("sha256:" + strings.Repeat("a", 1<<20))})
		subjects.Put(second, &ispec.Descriptor{Digest: "unknown:abc"})
		subjects.Put(third, &ispec.Descriptor{})

		for _, digest := range []godigest.Digest{first, second, third} {
			if got, known := subjects.Get(digest); !known || got != "" {
				t.Fatalf("Get(%s) = %.20q, %v, want an empty subject that is known", digest, got, known)
			}
		}
	})

	t.Run("the least recently used entry goes first", func(t *testing.T) {
		subjects := NewSubjectCache(2)

		subjects.Put(first, nil)
		subjects.Put(second, nil)
		subjects.Get(first)
		subjects.Put(third, nil)

		if _, known := subjects.Get(second); known {
			t.Fatalf("second is still known after two more recent entries filled the cache")
		}

		for _, digest := range []godigest.Digest{first, third} {
			if _, known := subjects.Get(digest); !known {
				t.Fatalf("%s is not known", digest)
			}
		}
	})
}

func TestGetReferrersSubjectCache(t *testing.T) {
	const manifests = walkReadParallelism + 3

	subject := godigest.FromString("referrers-cache-subject")
	repo := newReferrersRepo(t, subject, manifests)
	referrer := repo.digests[manifests-1]

	// newStore returns a store whose first failures reads of the referrer find no blob,
	// and a function that returns the reads made since it was last called.
	newStore := func(subjects *SubjectCache, failures int) (*subjectCachingStore, func() map[godigest.Digest]int) {
		var mu sync.Mutex

		reads, total := map[godigest.Digest]int{}, map[godigest.Digest]int{}

		store := &subjectCachingStore{subjects: subjects}
		store.GetIndexContentFn = func(string) ([]byte, error) {
			return repo.index, nil
		}
		store.GetBlobContentFn = func(_ string, digest godigest.Digest) ([]byte, error) {
			mu.Lock()
			reads[digest]++
			total[digest]++
			count := total[digest]
			mu.Unlock()

			if digest == referrer && count <= failures {
				return nil, errclass.MarkMissing(errors.New("gone"))
			}

			return repo.blob(digest), nil
		}

		return store, func() map[godigest.Digest]int {
			mu.Lock()
			defer mu.Unlock()

			taken := reads
			reads = map[godigest.Digest]int{}

			return taken
		}
	}

	list := func(t *testing.T, store *subjectCachingStore, of godigest.Digest) []godigest.Digest {
		t.Helper()

		index, err := GetReferrers(store, "repo", of, nil, zlog.NewTestLogger())
		if err != nil {
			t.Fatalf("GetReferrers: %v", err)
		}

		digests := make([]godigest.Digest, 0, len(index.Manifests))
		for _, descriptor := range index.Manifests {
			digests = append(digests, descriptor.Digest)
		}

		return digests
	}

	wantReads := func(t *testing.T, got map[godigest.Digest]int, want ...godigest.Digest) {
		t.Helper()

		if len(got) != len(want) {
			t.Fatalf("%d manifests were read, want %d", len(got), len(want))
		}

		for _, digest := range want {
			if got[digest] != 1 {
				t.Fatalf("manifest %s was read %d times, want 1", digest, got[digest])
			}
		}
	}

	wantReferrers := func(t *testing.T, got []godigest.Digest, want ...godigest.Digest) {
		t.Helper()

		if len(got) != len(want) {
			t.Fatalf("GetReferrers returned %v, want %v", got, want)
		}

		for pos, digest := range want {
			if got[pos] != digest {
				t.Fatalf("GetReferrers returned %v, want %v", got, want)
			}
		}
	}

	t.Run("a store without a cache reads every manifest each time", func(t *testing.T) {
		store, reads := newStore(nil, 0)

		for range 2 {
			wantReferrers(t, list(t, store, subject), referrer)
			wantReads(t, reads(), repo.digests...)
		}
	})

	t.Run("a manifest that could not be read is read again", func(t *testing.T) {
		// the prefetch and the walk both find the referrer missing
		store, reads := newStore(NewSubjectCache(manifests), 2)

		wantReferrers(t, list(t, store, subject))

		if got := reads()[referrer]; got != 2 {
			t.Fatalf("the missing referrer was read %d times, want 2", got)
		}

		wantReferrers(t, list(t, store, subject), referrer)
		wantReads(t, reads(), referrer)
	})

	t.Run("a cache smaller than the repository still lists the referrers", func(t *testing.T) {
		store, reads := newStore(NewSubjectCache(1), 0)

		for range 2 {
			wantReferrers(t, list(t, store, subject), referrer)

			if got := len(reads()); got < manifests-1 {
				t.Fatalf("%d manifests were read, want at least the %d the cache has no room for", got, manifests-1)
			}
		}
	})

	t.Run("a referrer is read on every listing, so a failed read of it still shows", func(t *testing.T) {
		store, _ := newStore(NewSubjectCache(manifests), 0)

		wantReferrers(t, list(t, store, subject), referrer)

		readBlob := store.GetBlobContentFn
		failure := errclass.MarkMissing(errors.New("gone"))
		store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
			if digest == referrer {
				return nil, failure
			}

			return readBlob(repo, digest)
		}

		wantReferrers(t, list(t, store, subject))

		failure = errclass.MarkTransient(errors.New("not now"))

		if _, err := GetReferrers(store, "repo", subject, nil, zlog.NewTestLogger()); !errors.Is(err, failure) {
			t.Fatalf("GetReferrers returned %v, want the error of the read", err)
		}
	})

	t.Run("a listing of the remembered subject reads the manifest again", func(t *testing.T) {
		store, _ := newStore(NewSubjectCache(manifests), 0)
		other := godigest.FromString("referrers-cache-other-subject")

		wantReferrers(t, list(t, store, subject), referrer)

		// the bytes under the digest of the referrer now refer to other
		moved := newReferrersRepo(t, other, manifests).referrer
		readBlob := store.GetBlobContentFn
		store.GetBlobContentFn = func(repo string, digest godigest.Digest) ([]byte, error) {
			if digest == referrer {
				return moved, nil
			}

			return readBlob(repo, digest)
		}

		wantReferrers(t, list(t, store, subject))
		wantReferrers(t, list(t, store, other), referrer)
	})

	t.Run("listings made at the same time share the cache", func(t *testing.T) {
		store, _ := newStore(NewSubjectCache(manifests), 0)

		var listings sync.WaitGroup

		for range 8 {
			listings.Go(func() {
				for range 4 {
					index, err := GetReferrers(store, "repo", subject, nil, zlog.NewTestLogger())
					if err != nil || len(index.Manifests) != 1 || index.Manifests[0].Digest != referrer {
						t.Errorf("GetReferrers returned %v and %v, want %s", index.Manifests, err, referrer)
					}
				}
			})
		}

		listings.Wait()
	})
}
