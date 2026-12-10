package storage

import (
	lru "github.com/hashicorp/golang-lru/v2"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// SubjectCacheSize is how many manifests the SubjectCache of an image store remembers.
const SubjectCacheSize = 100000

// SubjectCache remembers the subject of the manifests and indexes a referrers listing has
// read, so the next listing reads only those that refer to the digest it is asked about.
// Entries assume that the content stored under a digest does not change. The least recently
// used entries go first when the cache is full. A nil *SubjectCache remembers nothing.
type SubjectCache struct {
	subjects *lru.Cache[godigest.Digest, godigest.Digest]
}

// NewSubjectCache returns a cache of at most size entries, or nil when size is not positive.
func NewSubjectCache(size int) *SubjectCache {
	subjects, err := lru.New[godigest.Digest, godigest.Digest](size)
	if err != nil {
		return nil
	}

	return &SubjectCache{subjects: subjects}
}

// Get returns the subject remembered for the manifest or index stored under digest. The
// subject is empty when it has none, or when it is not a valid digest.
func (sc *SubjectCache) Get(digest godigest.Digest) (godigest.Digest, bool) {
	if sc == nil {
		return "", false
	}

	return sc.subjects.Get(digest)
}

// Put remembers subject, which may be nil, for the manifest or index stored under digest. A
// subject that is not a valid digest is remembered as empty: nothing bounds its length, and
// like no subject it matches no digest a listing is asked about.
func (sc *SubjectCache) Put(digest godigest.Digest, subject *ispec.Descriptor) {
	if sc == nil {
		return
	}

	if subject == nil || subject.Digest.Validate() != nil {
		sc.subjects.Add(digest, "")

		return
	}

	sc.subjects.Add(digest, subject.Digest)
}

// subjectCacher is implemented by stores that keep a SubjectCache between referrers
// listings. Listing the referrers of any other store reads every manifest each time.
type subjectCacher interface {
	SubjectCache() *SubjectCache
}
