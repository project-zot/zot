package imagestore

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	guuid "github.com/gofrs/uuid"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	"zotregistry.dev/zot/v2/pkg/extensions/events"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	syncConstants "zotregistry.dev/zot/v2/pkg/extensions/sync/constants"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	zreg "zotregistry.dev/zot/v2/pkg/regexp"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	common "zotregistry.dev/zot/v2/pkg/storage/common"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	"zotregistry.dev/zot/v2/pkg/test/inject"
)

const (
	cosignSignatureTagSuffix      = "sig"
	SBOMTagSuffix                 = "sbom"
	maxStoragePathComponentLength = 255
	maxLocalStoragePathLength     = 4095
	maxObjectStoragePathLength    = 1024
)

// ImageStore provides the image storage operations.
type ImageStore struct {
	rootDir     string
	storeDriver storageTypes.Driver
	// blobstoreLock and repoLocks: see "Locking" below
	blobstoreLock *sync.RWMutex
	repoLocks     repoLockMap
	log           zlog.Logger
	metrics       monitoring.MetricServer
	events        events.Recorder
	cache         storageTypes.Cache
	lifecycle     blobLifecycle
	dedupe        bool
	linter        common.Lint
	commit        bool
	compat        []compat.MediaCompatibility
	uploads       uploadSessionRegistry
	// dedupeRebuildDone is set once RunDedupeBlobs has walked all blobs, i.e. the
	// cache accounts for every pre-existing blob; see deleteBlob.
	dedupeRebuildDone atomic.Bool
	// blobRefsRebuilt is set once this process has seen every repo copy recorded in the
	// reference index: by a full upgrade pass, or by the startup dedupe walk. Until then the
	// reclaim sweep does nothing; see ReclaimGlobalBlobs.
	blobRefsRebuilt atomic.Bool
	// restoreRefsIncomplete is set when the current restore walk failed for a digest in a way that
	// may leave a placeholder of it unrecorded in the reference index; see RunDedupeBlobs.
	restoreRefsIncomplete atomic.Bool
	// upgradeInvalidated is set once a store that does not dedupe into the global blobstore has
	// removed the migration marker, or found none; see ensureUpgradeInvalidated.
	upgradeInvalidated atomic.Bool
	// restoreLock serializes restoreGlobalBlob, which a read may run holding only its own repo's
	// lock; taken after the blobstore and repo locks, with only candidateRefLock taken under it.
	restoreLock sync.Mutex
	// candidateRefLock keeps a delete from dropping a repo copy's ownership while a restore, which
	// does not hold that repo's lock, checks the copy and records it as an owner: the restore
	// takes it exclusively, deletes share it. A leaf lock; see ownRestoreCandidate.
	candidateRefLock sync.RWMutex
	// dedupeWalkRetryBase and dedupeWalkRetryMax bound how long a failed dedupe walk waits
	// before running again; see dedupeWalkRetryDelay.
	dedupeWalkRetryBase time.Duration
	dedupeWalkRetryMax  time.Duration
}

// isCacheNil reports whether is.cache is unusable: either the interface itself is nil,
// or it wraps a nil concrete pointer - e.g. a failed cache.NewBoltDBCache/NewDynamoDBCache/
// NewRedisCache construction returns a typed-nil driver through storage.Create, which
// passes a plain `is.cache != nil` check but panics on any method call.
func (is *ImageStore) isCacheNil() bool {
	return fmt.Sprintf("%v", is.cache) == fmt.Sprintf("%v", nil)
}

func (is *ImageStore) Name() string {
	return is.storeDriver.Name()
}

func (is *ImageStore) RootDir() string {
	return is.rootDir
}

func (is *ImageStore) DirExists(d string) bool {
	return is.storeDriver.DirExists(d)
}

// NewImageStore returns a new image store backed by cloud storages.
// see https://github.com/docker/docker.github.io/tree/master/registry/storage-drivers
// Use the last argument to properly set a cache database, or it will default to boltDB local storage.
func NewImageStore(rootDir string, cacheDir string, dedupe, commit bool, log zlog.Logger,
	metrics monitoring.MetricServer, linter common.Lint, storeDriver storageTypes.Driver,
	cacheDriver storageTypes.Cache, compat []compat.MediaCompatibility, recorder events.Recorder,
) storageTypes.ImageStore {
	if err := storeDriver.EnsureDir(rootDir); err != nil {
		log.Error().Err(err).Str("rootDir", rootDir).Msg("failed to create root dir")

		return nil
	}

	imgStore := &ImageStore{
		rootDir:       rootDir,
		storeDriver:   storeDriver,
		blobstoreLock: &sync.RWMutex{},
		log:           log,
		metrics:       metrics,
		dedupe:        dedupe,
		linter:        linter,
		commit:        commit,
		cache:         cacheDriver,
		compat:        compat,
		events:        recorder,
		uploads:       newUploadSessionRegistry(),

		dedupeWalkRetryBase: defaultDedupeWalkRetryBase,
		dedupeWalkRetryMax:  defaultDedupeWalkRetryMax,
	}

	lifecycleDeps := blobLifecycleDeps{storeDriver: storeDriver, rootDir: rootDir, metrics: metrics, log: log}
	if !imgStore.isCacheNil() {
		lifecycleDeps.refs = cacheDriver
	}

	imgStore.lifecycle = newBlobLifecycle(lifecycleDeps)

	// Deletes are only gated while a dedupe/restore walk is pending; see RunDedupeBlobs.
	imgStore.dedupeRebuildDone.Store(true)

	// Upgrade a store written by an earlier release before anything is served from it. A failed
	// upgrade fails the store, rather than serving a half-moved layout; the next start resumes it.
	if dedupe && !imgStore.isCacheNil() {
		if err := imgStore.upgradeToGlobalBlobstore(); err != nil {
			log.Error().Err(err).Str("rootDir", rootDir).Msg("failed to upgrade to global blobstore")

			return nil
		}
	} else if err := imgStore.ensureUpgradeInvalidated(); err != nil {
		// Not fatal: storage may be unreachable at startup, which a store without dedupe never
		// required. The first write of a plain repo copy retries, and fails while it cannot.
		log.Warn().Err(err).Str("rootDir", rootDir).
			Msg("failed to invalidate global blobstore upgrade, retrying before the first write")
	}

	return imgStore
}

// ConcurrentReadSafe reports that this store's reads may be issued from many
// goroutines at once, which lets repository-wide walks prefetch in parallel.
func (is *ImageStore) ConcurrentReadSafe() bool {
	return true
}

// Locking. Two domains: the global blobstore, one lock for the store, and each repository, a
// lock per repo. An operation that only reads or writes one repo's own files takes that repo's
// lock. One that also writes, links from, or reclaims a global blobstore payload takes the
// blobstore lock first, then the repo's: always in that order, and never two repos' locks at
// once, so no two operations wait for each other in a cycle. The With*Lock wrappers are how
// callers outside the store take them; inside, the lock* helpers return their unlock function.

// repoLockMap hands out one RWMutex per repository name. Entries are reference counted and
// removed when the last holder or waiter releases them, so the map is bounded by in-flight
// operations rather than by every name ever asked for: CheckBlob locks repositories that may
// not exist (mount, hydrate-on-read), and a request can name any repository it likes.
type repoLockMap struct {
	mu    sync.Mutex
	locks map[string]*repoLockEntry
}

type repoLockEntry struct {
	sync.RWMutex

	// users counts holders and waiters; guarded by repoLockMap.mu.
	users int
}

// acquire returns repo's lock entry with its user count raised. The count is taken before
// the caller blocks on the lock itself, so an entry someone is waiting on is never dropped
// and two goroutines can never end up with different mutexes for the same repo.
func (locks *repoLockMap) acquire(repo string) *repoLockEntry {
	locks.mu.Lock()
	defer locks.mu.Unlock()

	if locks.locks == nil {
		locks.locks = map[string]*repoLockEntry{}
	}

	entry, ok := locks.locks[repo]
	if !ok {
		entry = &repoLockEntry{}
		locks.locks[repo] = entry
	}

	entry.users++

	return entry
}

// release must be called after the caller has unlocked entry.
func (locks *repoLockMap) release(repo string, entry *repoLockEntry) {
	locks.mu.Lock()
	defer locks.mu.Unlock()

	entry.users--
	if entry.users == 0 {
		delete(locks.locks, repo)
	}
}

// observeLock returns the function that releases a lock taken at start with release, recording
// how long it was waited for and held under label.
func (is *ImageStore) observeLock(start time.Time, release func(), label string) func() {
	return func() {
		release()

		monitoring.ObserveStorageLockLatency(is.metrics, time.Since(start), is.RootDir(), label)
	}
}

// lockRepo, rlockRepo, lockBlobstore and rlockBlobstore each take one lock and return what releases it.
func (is *ImageStore) lockRepo(repo string) func() {
	start, entry := time.Now(), is.repoLocks.acquire(repo)
	entry.Lock()

	return is.observeLock(start, func() {
		entry.Unlock()
		is.repoLocks.release(repo, entry)
	}, storageConstants.RepoRWLock)
}

func (is *ImageStore) rlockRepo(repo string) func() {
	start, entry := time.Now(), is.repoLocks.acquire(repo)
	entry.RLock()

	return is.observeLock(start, func() {
		entry.RUnlock()
		is.repoLocks.release(repo, entry)
	}, storageConstants.RepoRLock)
}

func (is *ImageStore) lockBlobstore() func() {
	start := time.Now()
	is.blobstoreLock.Lock()

	return is.observeLock(start, is.blobstoreLock.Unlock, storageConstants.BlobstoreRWLock)
}

func (is *ImageStore) rlockBlobstore() func() {
	start := time.Now()
	is.blobstoreLock.RLock()

	return is.observeLock(start, is.blobstoreLock.RUnlock, storageConstants.BlobstoreRLock)
}

// lockBlobstoreAndRepo takes the blobstore's write lock, then repo's, and returns what releases both.
func (is *ImageStore) lockBlobstoreAndRepo(repo string) func() {
	unlockBlobstore := is.lockBlobstore()
	unlockRepo := is.lockRepo(repo)

	return func() {
		unlockRepo()
		unlockBlobstore()
	}
}

// rlockBlobstoreAndLockRepo takes the blobstore's read lock, then repo's write lock, and returns
// what releases both.
func (is *ImageStore) rlockBlobstoreAndLockRepo(repo string) func() {
	unlockBlobstore := is.rlockBlobstore()
	unlockRepo := is.lockRepo(repo)

	return func() {
		unlockRepo()
		unlockBlobstore()
	}
}

/*
readsNeedBlobstoreLock reports whether reading a repo's blobs must also hold the blobstore's read
lock. With dedupe off and a cache, placeholders written while dedupe was on can remain until the
restore walk has given each repo its content back, and the cache can name another repo's copy as
their origin. A delete in that repo hands the origin's content off to a copy it does not lock, under
the blobstore's write lock only: without the read lock, a read could resolve the origin, then find
it gone, or a mount could link it over the copy the content was just handed to. With dedupe on,
placeholders resolve to the global blobstore payload, which a repo copy keeps owned.
*/
func (is *ImageStore) readsNeedBlobstoreLock() bool {
	return !is.dedupe && !is.isCacheNil()
}

// rlockRepoForRead takes repo's read lock for reading its blobs, after the blobstore's read lock
// when readsNeedBlobstoreLock says so, and returns what releases them.
func (is *ImageStore) rlockRepoForRead(repo string) func() {
	if !is.readsNeedBlobstoreLock() {
		return is.rlockRepo(repo)
	}

	unlockBlobstore := is.rlockBlobstore()
	unlockRepo := is.rlockRepo(repo)

	return func() {
		unlockRepo()
		unlockBlobstore()
	}
}

// repoOfBlobPath returns the repo of a blob path the store built, <rootDir>/<repo>/blobs/<algorithm>/<digest>.
func (is *ImageStore) repoOfBlobPath(blobPath string) string {
	repoDir := path.Dir(path.Dir(path.Dir(blobPath)))

	rel, err := filepath.Rel(is.rootDir, repoDir)
	if err != nil {
		return repoDir
	}

	return filepath.ToSlash(rel)
}

// WithRepoLock runs wrappedFunc while holding repo's write lock. It must not take another
// repo's lock, nor the blobstore's, inside: use WithBlobstoreAndRepoLock for both.
func (is *ImageStore) WithRepoLock(repo string, wrappedFunc func() error) error {
	defer is.lockRepo(repo)()

	return wrappedFunc()
}

// WithRepoReadLock is WithRepoLock's read-lock counterpart.
// Callers read blobs inside it (StatBlob, GetBlobContent), so it is rlockRepoForRead's lock.
func (is *ImageStore) WithRepoReadLock(repo string, wrappedFunc func() error) error {
	defer is.rlockRepoForRead(repo)()

	return wrappedFunc()
}

// WithBlobstoreLock runs wrappedFunc while holding the global blobstore's write lock.
func (is *ImageStore) WithBlobstoreLock(wrappedFunc func() error) error {
	defer is.lockBlobstore()()

	return wrappedFunc()
}

// WithBlobstoreReadLock is WithBlobstoreLock's read-lock counterpart.
func (is *ImageStore) WithBlobstoreReadLock(wrappedFunc func() error) error {
	defer is.rlockBlobstore()()

	return wrappedFunc()
}

// WithBlobstoreAndRepoLock takes the blobstore's write lock, then repo's: the only way to hold
// both, in the order every operation takes them.
func (is *ImageStore) WithBlobstoreAndRepoLock(repo string, wrappedFunc func() error) error {
	defer is.lockBlobstoreAndRepo(repo)()

	return wrappedFunc()
}

// WithBlobstoreReadAndRepoLock takes the blobstore's read lock, then repo's write lock: for
// work in repo that relies on a global blobstore payload staying put without changing it.
func (is *ImageStore) WithBlobstoreReadAndRepoLock(repo string, wrappedFunc func() error) error {
	defer is.rlockBlobstoreAndLockRepo(repo)()

	return wrappedFunc()
}

// WithRepoCleanupLock covers the global blobstore as well as repo: deleting repo's blobs can
// reclaim their payloads.
func (is *ImageStore) WithRepoCleanupLock(repo string, wrappedFunc func() error) error {
	return is.WithBlobstoreAndRepoLock(repo, wrappedFunc)
}

// isReservedLayoutComponent reports whether component is an OCI layout sidecar
// name. Those collide with blobs/, index.json, and oci-layout under a parent
// repository and are rejected at create time in any path segment (not only the
// leaf), so names such as parent/blobs/child cannot land inside blob storage.
func isReservedLayoutComponent(component string) bool {
	switch component {
	case ispec.ImageBlobsDir, ispec.ImageIndexFile, ispec.ImageLayoutFile:
		return true
	default:
		return false
	}
}

// hasReservedLayoutComponent reports whether any slash-separated component of
// name is a reserved layout sidecar name. Ordinary nesting such as image/cache
// remains allowed.
func hasReservedLayoutComponent(name string) bool {
	return slices.ContainsFunc(strings.Split(name, "/"), isReservedLayoutComponent)
}

func (is *ImageStore) validateRepoName(name string) error {
	if !utf8.ValidString(name) {
		is.log.Error().Msg("invalid UTF-8 input")

		return zerr.ErrInvalidRepositoryName
	}

	if !zreg.FullNameRegexp.MatchString(name) {
		is.log.Error().Str("repository", name).Msg("invalid repository name")

		return zerr.ErrInvalidRepositoryName
	}

	if hasReservedLayoutComponent(name) {
		is.log.Error().Str("repository", name).Msg("failed to validate repository name: reserved layout component")

		return zerr.ErrInvalidRepositoryName
	}

	return nil
}

func (is *ImageStore) initRepo(ctx context.Context, name string) error {
	repoDir := path.Join(is.rootDir, name)

	if err := is.validateRepoName(name); err != nil {
		return err
	}

	// create "blobs" subdir
	err := is.storeDriver.EnsureDir(path.Join(repoDir, ispec.ImageBlobsDir))
	if err != nil {
		is.log.Error().Err(err).Str("repository", name).Str("dir", repoDir).Msg("failed to create blobs subdir")

		return err
	}
	// create BlobUploadDir subdir
	err = is.storeDriver.EnsureDir(path.Join(repoDir, storageConstants.BlobUploadDir))
	if err != nil {
		is.log.Error().Err(err).Msg("failed to create blob upload subdir")

		return err
	}

	// "oci-layout" file - create if it doesn't exist
	ilPath := path.Join(repoDir, ispec.ImageLayoutFile)
	if _, err := is.storeDriver.Stat(ilPath); err != nil {
		// Only a missing object means the repo is new. Any other error (a 503 or a
		// timeout from remote storage) must not be taken as "absent".
		if !errclass.IsStorageObjectMissing(err) {
			is.log.Error().Err(err).Str("file", ilPath).Msg("failed to stat file")

			return err
		}

		il := ispec.ImageLayout{Version: ispec.ImageLayoutVersion}

		buf, err := json.Marshal(il)
		if err != nil {
			is.log.Error().Err(err).Msg("failed to marshal JSON")

			return err
		}

		if _, err := is.storeDriver.WriteFile(ilPath, buf); err != nil {
			is.log.Error().Err(err).Str("file", ilPath).Msg("failed to write file")

			return err
		}
	}

	// "index.json" file - create if it doesn't exist
	indexPath := path.Join(repoDir, ispec.ImageIndexFile)
	if _, err := is.storeDriver.Stat(indexPath); err != nil {
		// Writing an empty index over an existing one drops every tag and manifest
		// in the repo, so only do it when the index is really missing.
		if !errclass.IsStorageObjectMissing(err) {
			is.log.Error().Err(err).Str("file", indexPath).Msg("failed to stat file")

			return err
		}

		index := ispec.Index{SchemaVersion: 2}

		buf, err := json.Marshal(index)
		if err != nil {
			is.log.Error().Err(err).Msg("failed to marshal JSON")

			return err
		}

		if _, err := is.storeDriver.WriteFile(indexPath, buf); err != nil {
			is.log.Error().Err(err).Str("file", ilPath).Msg("failed to write file")

			return err
		}

		if is.events != nil {
			is.events.RepositoryCreated(name, events.EventContextFromContext(ctx))
		}
	}

	return nil
}

// InitRepo creates an image repository under this store.
func (is *ImageStore) InitRepo(ctx context.Context, name string) error {
	defer is.lockRepo(name)()

	return is.initRepo(ctx, name)
}

// ValidateRepo validates that the repository layout is complaint with the OCI repo layout.
func (is *ImageStore) ValidateRepo(name string) (bool, error) {
	if !zreg.FullNameRegexp.MatchString(name) {
		return false, zerr.ErrInvalidRepositoryName
	}

	// https://github.com/opencontainers/image-spec/blob/master/image-layout.md#content
	// at least, expect at least 3 entries - ["blobs", "oci-layout", "index.json"]
	// and an additional/optional BlobUploadDir in each image store
	// blobs/ may legitimately be absent (see blobLifecycle.ValidateBlobsDir), so we check
	// only against index.json and oci-layout
	dir := path.Join(is.rootDir, name)

	files, err := is.storeDriver.List(dir)
	if err != nil {
		is.log.Error().Err(err).Str("dir", dir).Msg("failed to read directory")

		if errclass.IsStorageObjectMissing(err) {
			return false, errclass.Wrap(zerr.ErrRepoNotFound, err)
		}

		if errors.Is(err, zerr.ErrStorageTransient) || errors.Is(err, zerr.ErrStoragePermanent) {
			return false, err
		}

		return false, errclass.MarkTransient(err)
	}

	//nolint:mnd
	if len(files) < 2 {
		return false, zerr.ErrRepoBadVersion
	}

	found := map[string]bool{
		ispec.ImageLayoutFile: false,
		ispec.ImageIndexFile:  false,
	}

	for _, file := range files {
		if path.Base(file) == ispec.ImageIndexFile {
			found[ispec.ImageIndexFile] = true
		}

		if strings.HasSuffix(file, ispec.ImageLayoutFile) {
			found[ispec.ImageLayoutFile] = true
		}
	}

	if ok, err := is.lifecycle.ValidateBlobsDir(dir); !ok || err != nil {
		return false, err
	}

	for _, v := range found {
		if !v {
			return false, nil
		}
	}

	return true, nil
}

// catalogLastExists reports whether the catalog "last" cursor still names a live
// OCI repo. Probe with Stat, not DirExists: DirExists collapses Transient/Permanent
// into false. Missing stays quiet (no ValidateRepo List error log for a deleted
// cursor). Outages fall back to lexical missing-last mode with Warn.
func (is *ImageStore) catalogLastExists(lastRepo string) bool {
	if lastRepo == "" || !zreg.FullNameRegexp.MatchString(lastRepo) {
		return false
	}

	lastPath := path.Join(is.rootDir, lastRepo)

	lastInfo, err := is.storeDriver.Stat(lastPath)
	switch {
	case err == nil && lastInfo.IsDir():
		ok, vErr := is.ValidateRepo(lastRepo)
		if vErr != nil {
			if errors.Is(vErr, zerr.ErrStorageTransient) || errors.Is(vErr, zerr.ErrStoragePermanent) {
				is.log.Warn().Err(vErr).Str("repository", lastRepo).
					Msg("failed to validate catalog last repository; treating as missing")
			}

			return false
		}

		return ok
	case err != nil && !errclass.IsStorageObjectMissing(err):
		is.log.Warn().Err(err).Str("repository", lastRepo).
			Msg("failed to probe catalog last repository; treating as missing")
	}

	return false
}

// isUploadDir reports whether name is a directory holding a repository's blob uploads or
// sync staging. Both names start with a dot, so no repository path component matches them.
func isUploadDir(name string) bool {
	return name == storageConstants.BlobUploadDir || name == syncConstants.SyncBlobUploadDir
}

// isRepoContentDir reports whether the directory at rel, relative to the store root, holds
// the content of a repository instead of repositories: an upload directory, or the blobs
// directory of one of repos. A blobs directory that is not inside a repository can be a
// repository itself, such as "org/blobs", as can a name only ending in blobs or .sync.
func isRepoContentDir(rel string, repos map[string]struct{}) bool {
	name := path.Base(rel)
	if isUploadDir(name) {
		return true
	}

	if name != ispec.ImageBlobsDir {
		return false
	}

	_, ok := repos[path.Dir(rel)]

	return ok
}

func (is *ImageStore) GetNextRepositories(lastRepo string, maxEntries int, filterFn storageTypes.FilterRepoFunc,
) ([]string, bool, error) {
	// no lock: a listing of every repo cannot be atomic across repos
	dir := is.rootDir

	stores := make([]string, 0)
	repos := make(map[string]struct{})

	moreEntries := false
	entries := 0
	found := false

	lastExists := is.catalogLastExists(lastRepo)

	err := is.storeDriver.Walk(dir, func(fileInfo driver.FileInfo) error {
		if !fileInfo.IsDir() {
			return nil
		}

		rel, err := filepath.Rel(is.rootDir, fileInfo.Path())
		if err != nil {
			return nil //nolint:nilerr // ignore paths that are not under root dir
		}

		rel = filepath.ToSlash(rel)

		// skip the uploads, sync staging and blobs of a repository, no need to validate them
		if isRepoContentDir(rel, repos) {
			return driver.ErrSkipDir
		}

		ok, err := is.ValidateRepo(rel)
		if errors.Is(err, zerr.ErrInvalidRepositoryName) {
			// Names that can never be repos (e.g. lost+found): do not descend —
			// listing unreadable FS dirs would fail the whole walk.
			return driver.ErrSkipDir
		}

		if err != nil {
			// Per-path List/Validate outages: keep a partial catalog rather than
			// failing the whole Walk. Transient/Permanent are logged; Missing and
			// other cases stay quiet (same as !ok below).
			if errors.Is(err, zerr.ErrStorageTransient) || errors.Is(err, zerr.ErrStoragePermanent) {
				is.log.Warn().Err(err).Str("repository", rel).
					Msg("skipping repository candidate after storage failure during validate")
			}

			return nil //nolint:nilerr
		}

		if !ok {
			// Not an OCI layout yet, but the name is valid — keep walking children
			// so nested repos (path "org" → "org/team") are still discovered.
			return nil
		}

		repos[rel] = struct{}{}

		if lastRepo == rel {
			found = true

			return nil
		}

		// A missing last is placed by name, since the walk is not in lexical order.
		afterLast := found || lastRepo == "" || (!lastExists && rel > lastRepo)

		ok, err = filterFn(rel)
		if err != nil {
			return err
		}

		if afterLast && ok {
			if entries == maxEntries {
				moreEntries = true

				return io.EOF
			}

			entries++

			stores = append(stores, rel)
		}

		return nil
	})

	driverErr := &driver.Error{}

	if errclass.IsStorageObjectMissing(err) {
		if walkErr := is.confirmEmptyStore(err); walkErr != nil {
			is.log.Error().Err(walkErr).Str("root-dir", dir).Msg("failed to complete repository walk")

			return []string{}, false, walkErr
		}

		is.log.Debug().Msg("empty rootDir")

		return stores, false, nil
	}

	if errors.Is(err, io.EOF) ||
		(errors.As(err, driverErr) && errors.Is(driverErr.Detail, io.EOF)) {
		return stores, moreEntries, nil
	}

	if err != nil {
		// Walk-level failure (not per-path soft-skip): do not return a truncated page
		// alongside the error. Soft-skip paths return nil from the Walk callback and
		// finish with err == nil, so a partial 200 catalog is unchanged.
		return []string{}, false, err
	}

	return stores, moreEntries, nil
}

// GetRepositories returns a list of all the repositories under this store.
// Transient/Permanent ValidateRepo failures abort (inventory fail-closed for dedupe / scrub).
// HTTP catalog soft-skips per-path outages via GetNextRepositories.
// GetRepositories takes no lock: a listing of every repo cannot be atomic across repos, and
// reading a directory that is being changed is safe.
func (is *ImageStore) GetRepositories() ([]string, error) {
	// no lock: only the scan is timed, as in GetNextRepository
	timing := operationTiming{operation: storageConstants.StorageOpGetRepositories}
	defer timing.publish(is.metrics)

	defer timing.observe(storageConstants.StoragePartScan, time.Now())

	return is.getRepositories()
}

// getRepositories is GetRepositories' listing, which the global blobstore upgrade also runs
// before the store is in use.
func (is *ImageStore) getRepositories() ([]string, error) {
	dir := is.rootDir

	stores := make([]string, 0)
	repos := make(map[string]struct{})

	err := is.storeDriver.Walk(dir, func(fileInfo driver.FileInfo) error {
		if !fileInfo.IsDir() {
			return nil
		}

		rel, err := filepath.Rel(is.rootDir, fileInfo.Path())
		if err != nil {
			return nil //nolint:nilerr // ignore paths that are not under root dir
		}

		rel = filepath.ToSlash(rel)

		// skip the uploads, sync staging and blobs of a repository, no need to validate them
		if isRepoContentDir(rel, repos) {
			return driver.ErrSkipDir
		}

		ok, err := is.ValidateRepo(rel)
		if errors.Is(err, zerr.ErrInvalidRepositoryName) {
			// Names that can never be repos (e.g. lost+found): do not descend —
			// listing unreadable FS dirs would fail the whole walk.
			return driver.ErrSkipDir
		}

		if err != nil {
			// Inventory callers (GC, dedupe, scrub) must fail closed on outages.
			// HTTP catalog soft-skips via GetNextRepositories instead.
			if errors.Is(err, zerr.ErrStorageTransient) || errors.Is(err, zerr.ErrStoragePermanent) {
				is.log.Error().Err(err).Str("repository", rel).
					Msg("storage failure validating repository candidate")

				return err
			}

			return nil //nolint:nilerr
		}

		if !ok {
			// Not an OCI layout yet, but the name is valid — keep walking children
			// so nested repos (path "org" → "org/team") are still discovered.
			return nil
		}

		stores = append(stores, rel)
		repos[rel] = struct{}{}

		return nil
	})

	if errclass.IsStorageObjectMissing(err) {
		if walkErr := is.confirmEmptyStore(err); walkErr != nil {
			is.log.Error().Err(walkErr).Str("root-dir", dir).Msg("failed to complete repository walk")

			return nil, walkErr
		}

		return stores, nil
	}

	if err != nil {
		// Do not hand callers a partial inventory with the error: DedupeTaskGenerator
		// (and similar) cache the slice before checking err and would finish a sweep
		// from an incomplete listing on retry. Catalog soft-skip stays on
		// GetNextRepositories, which returns a partial page only with a nil error.
		return nil, err
	}

	return stores, nil
}

// confirmEmptyStore returns nil if a Missing root Walk means an empty store, else
// the error to report. Local and GCS/Azure (WalkFallback) walks also fail with
// Missing when a nested directory vanishes mid-walk; S3 does not. Only an absent
// or empty root is an empty store; anything else is an incomplete listing.
func (is *ImageStore) confirmEmptyStore(walkErr error) error {
	entries, err := is.storeDriver.List(is.rootDir)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return nil
		}

		return err
	}

	if len(entries) == 0 {
		return nil
	}

	return incompleteListingErr("walking", is.rootDir, walkErr)
}

// incompleteListingErr reports a nested Missing that makes a listing incomplete
// as Transient. The cause is stringified (no %w) so IsStorageObjectMissing no
// longer matches and callers cannot soft-empty a partial result.
func incompleteListingErr(op, dir string, cause error) error {
	return fmt.Errorf("%w: %s %s: %s", zerr.ErrStorageTransient, op, dir, cause.Error())
}

// GetNextRepository returns next repository under this store.
// Transient/Permanent ValidateRepo failures abort (inventory fail-closed for GC / metrics).
// HTTP catalog soft-skips per-path outages via GetNextRepositories.
func (is *ImageStore) GetNextRepository(processedRepos map[string]struct{}) (string, error) {
	// no lock: a listing of every repo cannot be atomic across repos, so only the scan is timed
	timing := operationTiming{operation: storageConstants.StorageOpGetNextRepository}
	defer timing.publish(is.metrics)

	defer timing.observe(storageConstants.StoragePartScan, time.Now())

	dir := is.rootDir

	_, err := is.storeDriver.List(dir)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			is.log.Debug().Msg("empty rootDir")

			return "", nil
		}

		is.log.Error().Err(err).Str("root-dir", dir).Msg("failed to walk storage root-dir")

		return "", err
	}

	store := ""
	err = is.storeDriver.Walk(dir, func(fileInfo driver.FileInfo) error {
		if !fileInfo.IsDir() {
			return nil
		}

		rel, err := filepath.Rel(is.rootDir, fileInfo.Path())
		if err != nil {
			return nil //nolint:nilerr // ignore paths not relative to root dir
		}

		rel = filepath.ToSlash(rel)

		// skip the uploads, sync staging and blobs of a repository, no need to validate them.
		// The walk stops at the first repository not processed yet, so a repository whose
		// content it reaches is always processed.
		if isRepoContentDir(rel, processedRepos) {
			return driver.ErrSkipDir
		}

		if _, ok := processedRepos[rel]; ok {
			return nil // repo already processed
		}

		ok, err := is.ValidateRepo(rel)
		if errors.Is(err, zerr.ErrInvalidRepositoryName) {
			// Names that can never be repos (e.g. lost+found): do not descend —
			// listing unreadable FS dirs would fail the whole walk.
			return driver.ErrSkipDir
		}

		if err != nil {
			// Inventory fail-closed: do not omit live repos and report the sweep done.
			// HTTP catalog soft-skips via GetNextRepositories.
			if errors.Is(err, zerr.ErrStorageTransient) || errors.Is(err, zerr.ErrStoragePermanent) {
				is.log.Error().Err(err).Str("repository", rel).
					Msg("storage failure validating repository candidate")

				return err
			}

			return nil //nolint:nilerr
		}

		if !ok {
			// Not an OCI layout yet, but the name is valid — keep walking children
			// so nested repos (path "org" → "org/team") are still discovered.
			return nil
		}

		store = rel

		return io.EOF
	})

	driverErr := &driver.Error{}

	// some s3 implementations (eg, digitalocean spaces) will return pathnotfounderror for walk but not list
	// therefore, we must also catch that error here.
	if errclass.IsStorageObjectMissing(err) {
		if walkErr := is.confirmEmptyStore(err); walkErr != nil {
			is.log.Error().Err(walkErr).Str("root-dir", dir).Msg("failed to complete repository walk")

			return "", walkErr
		}

		is.log.Debug().Msg("empty rootDir")

		return "", nil
	}

	if errors.Is(err, io.EOF) ||
		(errors.As(err, driverErr) && errors.Is(driverErr.Detail, io.EOF)) {
		return store, nil
	}

	return store, err
}

// GetImageTags returns a list of image tags available in the specified repository.
func (is *ImageStore) GetImageTags(repo string) ([]string, error) {
	if err := is.statRepoDir(repo); err != nil {
		return nil, err
	}

	defer is.rlockRepo(repo)()

	index, err := common.GetIndex(is, repo, is.log)
	if err != nil {
		return nil, err
	}

	return common.GetTagsByIndex(index), nil
}

// GetImageManifest returns the image manifest of an image in the specific repository.
func (is *ImageStore) GetImageManifest(repo, reference string) ([]byte, godigest.Digest, string, error) {
	if err := is.statRepoDir(repo); err != nil {
		return nil, "", "", err
	}

	var err error

	unlock := is.rlockRepoForRead(repo)
	defer func() {
		unlock()

		if err == nil {
			monitoring.IncDownloadCounter(is.metrics, repo)
		}
	}()

	index, err := common.GetIndex(is, repo, is.log)
	if err != nil {
		return nil, "", "", err
	}

	manifestDesc, found := common.GetManifestDescByReference(index, reference)
	if !found {
		return nil, "", "", zerr.ErrManifestNotFound
	}

	buf, err := is.GetBlobContent(repo, manifestDesc.Digest)
	if err != nil {
		if errors.Is(err, zerr.ErrBlobNotFound) {
			return nil, "", "", zerr.ErrManifestNotFound
		}

		return nil, "", "", err
	}

	var manifest ispec.Manifest
	if err := json.Unmarshal(buf, &manifest); err != nil {
		is.log.Error().Err(err).Str("dir", path.Join(is.rootDir, repo)).Msg("invalid JSON")

		return nil, "", "", err
	}

	return buf, manifestDesc.Digest, manifestDesc.MediaType, nil
}

// PutImageManifest adds an image manifest to the repository.
// When extraTags is non-empty, the reference must be a digest; each entry becomes an
// org.opencontainers.image.ref.name on a separate index descriptor (distribution-spec
// digest push with tag query params).
func (is *ImageStore) PutImageManifest(ctx context.Context, repo, reference, mediaType string,
	body []byte, extraTags []string,
) (godigest.Digest, godigest.Digest, error) {
	mDigest, subjectDigest, err := is.putImageManifest(ctx, repo, reference, mediaType, body, extraTags, false)
	if !errors.Is(err, errSharedManifestRepair) {
		return mDigest, subjectDigest, err
	}

	/* Rare: the stored manifest is wrong and its file is shared with other repos, or locally could
	become shared before the repair. Nothing was changed yet; the push runs again under the
	blobstore's write lock, which the repair needs to relink the other repos' copies, or to replace
	the file, with no link or delete in between. */
	is.log.Info().Str("repository", repo).Str("reference", reference).Str("component", "dedupe").
		Msg("repairing a shared manifest under the blobstore write lock")

	return is.putImageManifest(ctx, repo, reference, mediaType, body, extraTags, true)
}

// errSharedManifestRepair asks PutImageManifest to run the push again under the blobstore's write
// lock: putImageManifest returns it, before changing anything, when it has to repair a manifest
// whose file other repos share, or locally could link, and holds only the blobstore's read lock.
var errSharedManifestRepair = errors.New("shared manifest repair needs the blobstore write lock")

// errNoVerifiedCopy is the dedupe walk's promotion finding copies with content, none of which
// matches the digest: the walk leaves the digest alone (see dedupeBlobs).
var errNoVerifiedCopy = errors.New("no copy with content matches the digest")

// errNoContentCopy is a walk finding that neither the global blobstore nor any copy it was given
// holds a digest's content: the blob is unavailable until it is pushed again, and no retry of the
// walk before that can help.
var errNoContentCopy = errors.New("no copy holds the content of the digest")

// noOriginErr returns the error for a walk that found no origin for digest, with errNoContentCopy
// in it when there is none to find, as opposed to a failure to look.
func noOriginErr(digest godigest.Digest, err error) error {
	rebuildErr := errclass.Wrap(zerr.ErrDedupeRebuild, err)

	if errors.Is(err, zerr.ErrBlobNotFound) && digest.Validate() == nil {
		return fmt.Errorf("%w: %w", errNoContentCopy, rebuildErr)
	}

	return rebuildErr
}

// putImageManifest is PutImageManifest. blobstoreWrite takes the blobstore's write lock instead of
// its read lock (or none), for a repair of shared content.
func (is *ImageStore) putImageManifest(ctx context.Context, repo, reference, mediaType string, //nolint: gocyclo,cyclop
	body []byte, extraTags []string, blobstoreWrite bool,
) (godigest.Digest, godigest.Digest, error) {
	if err := is.InitRepo(ctx, repo); err != nil {
		is.log.Debug().Err(err).Msg("init repo")

		return "", "", err
	}

	var err error

	// With dedupe, a manifest copy may be a placeholder whose content is a global blobstore
	// payload, which a mismatch below rewrites: the payload must stay put meanwhile. With dedupe
	// off and a cache, ValidateManifest's StatBlob can resolve a layer to another repo's origin,
	// which a delete there may hand off: the same read lock as other blob reads keeps it put.
	unlock := is.lockRepo
	if is.dedupe || is.readsNeedBlobstoreLock() {
		unlock = is.rlockBlobstoreAndLockRepo
	}

	if blobstoreWrite {
		unlock = is.lockBlobstoreAndRepo
	}

	unlockRepo := unlock(repo)
	defer func() {
		unlockRepo()

		if err == nil {
			is.lifecycle.UpdateStorageUsage(repo)

			monitoring.IncUploadCounter(is.metrics, repo)
		}
	}()

	refIsDigest := true

	mDigest, err := common.GetAndValidateRequestDigest(body, reference, is.log)
	if err != nil {
		if errors.Is(err, zerr.ErrBadManifest) {
			return mDigest, "", err
		}

		// Tag query parameters apply only to digest-addressed pushes (?tag= on PUT .../manifests/<digest>).
		// If the path reference is not a digest, extraTags must be empty; otherwise the request is invalid.
		if len(extraTags) > 0 {
			return "", "", zerr.ErrBadManifest
		}

		refIsDigest = false
	}

	err = common.ValidateManifest(is, repo, reference, mediaType, body, is.compat, is.log)
	if err != nil {
		return mDigest, "", err
	}

	index, err := common.GetIndex(is, repo, is.log)
	if err != nil {
		return "", "", err
	}

	// create a new descriptor
	desc := ispec.Descriptor{
		MediaType: mediaType, Size: int64(len(body)), Digest: mDigest,
	}

	if !refIsDigest {
		desc.Annotations = map[string]string{ispec.AnnotationRefName: reference}
	}

	var subjectDigest godigest.Digest

	artifactType := ""

	if compat.IsImageManifestMediaType(mediaType) {
		var manifest ispec.Manifest

		err := json.Unmarshal(body, &manifest)
		if err != nil {
			return "", "", err
		}

		if manifest.Subject != nil {
			subjectDigest = manifest.Subject.Digest
		}

		artifactType = zcommon.GetManifestArtifactType(manifest)
	} else if compat.IsImageIndexMediaType(mediaType) {
		var imgIndex ispec.Index

		err := json.Unmarshal(body, &imgIndex)
		if err != nil {
			return "", "", err
		}

		if imgIndex.Subject != nil {
			subjectDigest = imgIndex.Subject.Digest
		}

		artifactType = zcommon.GetIndexArtifactType(imgIndex)
	}

	// write manifest to "blobs"
	dir := path.Join(is.rootDir, repo, ispec.ImageBlobsDir, mDigest.Algorithm().String())
	manifestPath := path.Join(dir, mDigest.Encoded())

	contentPath := manifestPath
	binfo, statErr := is.storeDriver.Stat(manifestPath)
	if statErr == nil && is.dedupe && is.lifecycle.IsPlaceholder(mDigest, binfo) {
		contentPath, err = is.getCachedBlobPath(mDigest)
		if err != nil {
			err = fmt.Errorf("%w: %w", zerr.ErrManifestCacheLookup, err)
			is.log.Error().Err(err).Str("file", manifestPath).Str("digest", mDigest.String()).
				Msg("failed to resolve dedupe origin for manifest")

			return "", "", err
		}

		// Keep the cache record intact when the origin object is missing: the
		// re-upload below can recreate the object at the same backing path.
		binfo, statErr = is.storeDriver.Stat(contentPath)
	}

	needsWrite := statErr != nil
	if !needsWrite {
		needsWrite = binfo.Size() != desc.Size
	}

	if !needsWrite {
		// body is already digest-validated; compare to on-disk bytes instead of
		// re-hashing (manifests are small / API-capped at MaxManifestBodySize).
		// Hashing would add compute overhead.
		stored, readErr := is.storeDriver.ReadFile(contentPath)
		if readErr != nil || !slices.Equal(stored, body) {
			if readErr != nil {
				is.log.Warn().Err(readErr).Str("file", contentPath).
					Msg("failed to read existing manifest; rewriting")
			} else {
				is.log.Warn().Str("file", contentPath).
					Msg("manifest blob content mismatch; rewriting")
			}

			needsWrite = true
		}
	}

	if needsWrite {
		if !is.dedupe || is.isCacheNil() {
			if err = is.ensureUpgradeInvalidated(); err != nil {
				return "", "", err
			}
		}

		// a file other repos share is never rewritten in place: their readers do not hold this
		// repo's lock, and would see it truncated or half-written (see RepairSharedContent)
		shared := false
		if statErr == nil {
			if shared, err = is.lifecycle.SharesContent(contentPath); err != nil {
				is.log.Error().Err(err).Str("file", contentPath).Msg("failed to check whether the manifest is shared")

				return "", "", err
			}
		}

		/* Locally, a file that is not shared yet can become shared before the repair renames over
		it: with a cache, a mount in another repo links the cache origin, and a read restoring a lost
		payload links a repo copy into the blobstore, both under the blobstore's read lock only. The
		new link would keep the wrong content after the repair. Under the write lock, which excludes
		them, the push runs again and checks the sharing anew. Remotely nothing links a file's
		content, and without a cache nothing links at all. */
		linkable := statErr == nil && !is.isCacheNil() &&
			is.storeDriver.Name() == storageConstants.LocalStorageDriverName

		switch {
		case (shared || linkable) && !blobstoreWrite:
			// before any change: the caller runs the push again under the blobstore's write lock
			err = errSharedManifestRepair

			return "", "", err
		case shared:
			if err = is.repairSharedManifest(repo, mDigest, contentPath, body); err != nil {
				return "", "", err
			}
		default:
			// A file of this repo's own, or an object remotely, which may be a migrated manifest's
			// global blobstore payload that other repos' readers open without this repo's lock.
			// Stage the complete body and move it into place: some drivers' WriteFile is not
			// atomic (Azure's deletes the object, then appends to a new one), and a direct write
			// would show those readers a missing or partial manifest.
			if err = is.writeFileViaStaging(repo, contentPath, body); err != nil {
				is.log.Error().Err(err).Str("file", contentPath).Msg("failed to write manifest")

				return "", "", err
			}
		}
	}

	var (
		lintDesc    ispec.Descriptor
		changedTags []string
	)

	if len(extraTags) > 0 {
		for midx := 0; midx < len(index.Manifests); {
			manifest := index.Manifests[midx]
			_, hasTag := manifest.Annotations[ispec.AnnotationRefName]
			if !hasTag && manifest.Digest.String() == mDigest.String() {
				index.Manifests = append(index.Manifests[:midx], index.Manifests[midx+1:]...)

				continue
			}

			midx++
		}

		anyIndexChange := false

		changedTags = make([]string, 0, len(extraTags))

		var (
			updateIndex bool
			oldDgst     godigest.Digest
		)

		for _, tag := range extraTags {
			descLocal := ispec.Descriptor{
				MediaType: mediaType,
				Size:      desc.Size,
				Digest:    mDigest,
				Annotations: map[string]string{
					ispec.AnnotationRefName: tag,
				},
			}

			updateIndex, oldDgst, err = common.UpdateIndexOnTagOverwrite(&index, &descLocal, is.log)
			if err != nil {
				return "", "", err
			}

			if !updateIndex {
				continue
			}

			anyIndexChange = true

			if err = common.UpdateIndexWithPrunedImageManifests(is, &index, repo, descLocal, oldDgst, is.log); err != nil {
				return "", "", err
			}

			index.Manifests = append(index.Manifests, descLocal)
			changedTags = append(changedTags, tag)
		}

		if !anyIndexChange {
			return mDigest, subjectDigest, nil
		}

		lintDesc = ispec.Descriptor{
			MediaType:    mediaType,
			Size:         desc.Size,
			Digest:       mDigest,
			ArtifactType: artifactType,
			Annotations: map[string]string{
				ispec.AnnotationRefName: changedTags[0],
			},
		}
	} else {
		updateIndex, oldDgst, err := common.UpdateIndexOnTagOverwrite(&index, &desc, is.log)
		if err != nil {
			return "", "", err
		}

		if !updateIndex {
			return mDigest, subjectDigest, nil
		}

		err = common.UpdateIndexWithPrunedImageManifests(is, &index, repo, desc, oldDgst, is.log)
		if err != nil {
			return "", "", err
		}

		// now update "index.json"
		for midx := 0; midx < len(index.Manifests); {
			manifest := index.Manifests[midx]
			_, ok := manifest.Annotations[ispec.AnnotationRefName]
			if !ok && manifest.Digest.String() == desc.Digest.String() {
				// matching descriptor does not have a tag, we need to remove it and add the new descriptor
				index.Manifests = append(index.Manifests[:midx], index.Manifests[midx+1:]...)

				continue
			}

			midx++
		}

		index.Manifests = append(index.Manifests, desc)

		// update the descriptors artifact type in order to check for signatures when applying the linter
		desc.ArtifactType = artifactType

		lintDesc = desc
		changedTags = []string{reference}
	}

	pass, err := common.ApplyLinter(ctx, is, is.linter, repo, lintDesc)
	if !pass {
		is.log.Error().Err(err).Str("repository", repo).Str("reference", reference).
			Msg("linter didn't pass")

		if is.events != nil {
			// lint is a property of the manifest, not of the tag(s) it is applied under,
			// so a single event is emitted per manifest regardless of how many tags changed.
			is.events.ImageLintFailed(repo, changedTags[0], mDigest.String(), mediaType, string(body),
				events.EventContextFromContext(ctx))
		}

		return "", "", err
	}

	if err := is.PutIndexContent(repo, index); err != nil {
		return "", "", err
	}

	if is.events != nil {
		evCtx := events.EventContextFromContext(ctx)
		for _, ref := range changedTags {
			is.events.ImageUpdated(repo, ref, mDigest.String(), mediaType, string(body), evCtx)
		}
	}

	return mDigest, subjectDigest, nil
}

// DeleteImageManifest deletes the image manifest from the repository.
func (is *ImageStore) DeleteImageManifest(ctx context.Context, repo, reference string, detectCollisions bool) error {
	if err := is.statRepoDir(repo); err != nil {
		return err
	}

	// deleting a manifest can reclaim its global blobstore copy
	defer is.lockBlobstoreAndRepo(repo)()

	err := is.deleteImageManifest(ctx, repo, reference, detectCollisions)
	if err != nil {
		return err
	}

	return nil
}

// RetagManifest attaches reference to an existing digest in the repository index.
// Used to restore a tag after a failed MetaDB update that followed a tag overwrite.
func (is *ImageStore) RetagManifest(_ context.Context, repo, reference string, digest godigest.Digest) error {
	if err := is.statRepoDir(repo); err != nil {
		return err
	}

	if reference == "" || digest == "" {
		return zerr.ErrBadManifest
	}

	// only rewrites this repo's index; no blob is linked or reclaimed
	defer is.lockRepo(repo)()

	index, err := common.GetIndex(is, repo, is.log)
	if err != nil {
		return err
	}

	// Pick an index row for digest to clone as the restored tag.
	// Prefer an untagged row (the usual leftover after a tag overwrite) so we do not
	// copy annotations from another tag that already points at the same digest.
	var (
		found         ispec.Descriptor // first matching row; used if no untagged row exists
		foundUntagged ispec.Descriptor // untagged matching row, when present
		haveMatch     bool             // any row with this digest
		haveUntagged  bool             // specifically an untagged row with this digest
	)

	for _, manifest := range index.Manifests {
		if manifest.Digest != digest {
			continue
		}

		if !haveMatch {
			found = manifest
			haveMatch = true
		}

		_, hasTag := manifest.Annotations[ispec.AnnotationRefName]
		if !hasTag {
			foundUntagged = manifest
			haveUntagged = true

			break
		}
	}

	if haveUntagged {
		found = foundUntagged
	}

	if !haveMatch {
		return zerr.ErrManifestNotFound
	}

	// Drop any current descriptor that already owns this tag name.
	for midx := 0; midx < len(index.Manifests); {
		manifest := index.Manifests[midx]
		if tag, ok := manifest.Annotations[ispec.AnnotationRefName]; ok && tag == reference {
			index.Manifests = append(index.Manifests[:midx], index.Manifests[midx+1:]...)

			continue
		}

		midx++
	}

	// Drop untagged rows for this digest so the index matches a normal tagged push.
	for midx := 0; midx < len(index.Manifests); {
		manifest := index.Manifests[midx]
		_, hasTag := manifest.Annotations[ispec.AnnotationRefName]
		if !hasTag && manifest.Digest == digest {
			index.Manifests = append(index.Manifests[:midx], index.Manifests[midx+1:]...)

			continue
		}

		midx++
	}

	tagged := found
	if tagged.Annotations == nil {
		tagged.Annotations = map[string]string{}
	} else {
		tagged.Annotations = maps.Clone(tagged.Annotations)
	}

	tagged.Annotations[ispec.AnnotationRefName] = reference
	index.Manifests = append(index.Manifests, tagged)

	return is.PutIndexContent(repo, index)
}

func (is *ImageStore) deleteImageManifest(ctx context.Context, repo, reference string, detectCollisions bool) error {
	defer func() {
		is.lifecycle.UpdateStorageUsage(repo)
	}()

	index, err := common.GetIndex(is, repo, is.log)
	if err != nil {
		return err
	}

	manifestDesc, err := common.RemoveManifestDescByReference(&index, reference, detectCollisions)
	if err != nil {
		return err
	}

	/* check if manifest is referenced in image indexes, do not allow index images manipulations
	(ie. remove manifest being part of an image index)	*/
	if zcommon.IsDigest(reference) &&
		(compat.IsImageManifestMediaType(manifestDesc.MediaType) || compat.IsImageIndexMediaType(manifestDesc.MediaType)) {
		for _, mDesc := range index.Manifests {
			if compat.IsImageIndexMediaType(mDesc.MediaType) {
				ok, err := common.IsBlobReferencedInImageIndex(is, repo, manifestDesc.Digest, ispec.Index{
					Manifests: []ispec.Descriptor{mDesc},
				}, is.log)
				if err != nil {
					return err
				}

				if ok {
					return zerr.ErrManifestReferenced
				}
			}
		}
	}

	err = common.UpdateIndexWithPrunedImageManifests(is, &index, repo, manifestDesc, manifestDesc.Digest, is.log)
	if err != nil {
		return err
	}

	// now update "index.json"
	dir := path.Join(is.rootDir, repo)
	file := path.Join(dir, ispec.ImageIndexFile)

	buf, err := json.Marshal(index)
	if err != nil {
		return err
	}

	// Staged, then moved into place, as PutIndexContent does: on drivers whose overwrite is not
	// atomic, such as Azure's delete-then-append, a failed write would otherwise leave index.json
	// truncated or gone, losing every tag of the repo rather than just this delete.
	if err := is.writeFileViaStaging(repo, file, buf); err != nil {
		is.log.Debug().Err(err).Str("reference", reference).Str("repository", repo).
			Msg("failed to update index.json")

		return err
	}

	// Delete blob only when blob digest not present in manifest entry.
	// e.g. 1.0.1 & 1.0.2 have same blob digest so if we delete 1.0.1, blob should not be removed.
	toDelete := true

	for _, manifest := range index.Manifests {
		if manifestDesc.Digest.String() == manifest.Digest.String() {
			toDelete = false

			break
		}
	}

	var cleanupErr error

	if toDelete {
		manifestPath := path.Join(dir, ispec.ImageBlobsDir, manifestDesc.Digest.Algorithm().String(),
			manifestDesc.Digest.Encoded())

		// The repo copy is gone only when Delete succeeds or finds nothing; only then may its
		// ownership of the deduped content be dropped below.
		copyGone := true

		err = is.storeDriver.Delete(manifestPath)
		if err != nil {
			if errclass.IsStorageObjectMissing(err) {
				is.log.Warn().Str("reference", reference).Str("repository", repo).
					Str("digest", manifestDesc.Digest.String()).
					Msg("unreferenced manifest blob was already removed")
			} else {
				// index.json is the logical deletion commit. Preserve the cleanup
				// error so callers can distinguish it from a pre-commit failure;
				// any remaining blob is an orphan that GC can retry later.
				is.log.Error().Err(err).Str("reference", reference).Str("repository", repo).
					Str("digest", manifestDesc.Digest.String()).
					Msg("failed to delete unreferenced manifest blob; leaving it for garbage collection")

				cleanupErr = fmt.Errorf("%w: %w", zerr.ErrManifestBlobCleanup, err)
				copyGone = false
			}
		}

		// Manifests are deduped too (the dedupe walk and the global blobstore upgrade link
		// them), so forget this copy and reclaim the blobstore copy, as a blob delete does.
		// A copy that survived a failed delete keeps its cache record and ownership: a re-push
		// finds the placeholder intact and writes nothing, so it would not record them again,
		// and the payload behind that placeholder could then be reclaimed. GC retries the
		// orphan through deleteBlob, which does this cleanup once the copy is really gone.
		if copyGone {
			if !is.isCacheNil() && is.cache.HasBlob(manifestDesc.Digest, manifestPath) {
				if err := is.cache.DeleteBlob(manifestDesc.Digest, manifestPath); err != nil {
					is.log.Error().Err(err).Str("blobPath", manifestPath).
						Msg("failed to remove manifest path from cache")
				}
			}

			is.reclaimGlobalBlob(manifestDesc.Digest, manifestPath)
		}
	}

	if is.events != nil {
		is.events.ImageDeleted(repo, reference, manifestDesc.Digest.String(), manifestDesc.MediaType,
			events.EventContextFromContext(ctx))
	}

	return cleanupErr
}

// BlobUploadPath returns the upload path for a blob in this store.
func (is *ImageStore) BlobUploadPath(repo, uuid string) string {
	dir := path.Join(is.rootDir, repo)
	blobUploadPath := path.Join(dir, storageConstants.BlobUploadDir, uuid)

	return blobUploadPath
}

func (is *ImageStore) validateUploadPath(repo, uuid string) error {
	if err := validateUploadSessionID(uuid); err != nil {
		return err
	}

	for component := range strings.SplitSeq(repo, "/") {
		if len(component) > maxStoragePathComponentLength {
			return zerr.ErrUploadNotFound
		}
	}

	pathLengthLimit := maxObjectStoragePathLength
	if is.storeDriver.Name() == storageConstants.LocalStorageDriverName {
		pathLengthLimit = maxLocalStoragePathLength
	}
	if len(is.BlobUploadPath(repo, uuid)) > pathLengthLimit {
		return zerr.ErrUploadNotFound
	}

	return nil
}

/*
ListBlobUploads returns all blob uploads present in the repository. The caller function MUST lock from outside.
*/
func (is *ImageStore) ListBlobUploads(repo string) ([]string, error) {
	blobUploadPaths, err := is.storeDriver.List(path.Join(is.RootDir(), repo, storageConstants.BlobUploadDir))
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			// blobs uploads folder does not exist
			return []string{}, nil
		}

		is.log.Debug().Str("repository", repo).Msg("failed to list .uploads/ dir")
	}

	blobUploads := []string{}
	for _, blobUploadPath := range blobUploadPaths {
		blobUploads = append(blobUploads, path.Base(blobUploadPath))
	}

	return blobUploads, err
}

// StatBlobUpload verifies if a blob upload is present inside a repository. The caller function MUST lock from outside.
func (is *ImageStore) StatBlobUpload(repo, uuid string) (bool, int64, time.Time, error) {
	blobUploadPath := is.BlobUploadPath(repo, uuid)

	binfo, err := is.storeDriver.Stat(blobUploadPath)
	if err != nil {
		is.log.Error().Err(err).Str("blobUpload", blobUploadPath).Msg("failed to stat blob upload")

		return false, -1, time.Time{}, err
	}

	return true, binfo.Size(), binfo.ModTime(), nil
}

// NewBlobUpload returns the unique ID for an upload in progress and records
// algorithm on the session for hash-while-write. An empty algorithm means
// Canonical for hashing only; FinishBlobUpload does not require the PUT digest
// to match unless the client passed a concrete algorithm (POST digest-algorithm).
func (is *ImageStore) NewBlobUpload(ctx context.Context, repo string, algorithm godigest.Algorithm) (string, error) {
	enforce := algorithm != ""
	if algorithm == "" {
		algorithm = godigest.Canonical
	} else if !algorithm.Available() {
		return "", zerr.ErrBadBlobDigest
	}

	if err := is.InitRepo(ctx, repo); err != nil {
		is.log.Error().Err(err).Msg("failed to initialize repo")

		return "", err
	}

	uuid, err := guuid.NewV4()
	if err != nil {
		return "", err
	}

	uid := uuid.String()

	blobUploadPath := is.BlobUploadPath(repo, uid)

	// create multipart upload (append false)
	writer, err := is.storeDriver.Writer(blobUploadPath, false)
	if err != nil {
		is.log.Debug().Err(err).Str("blob", blobUploadPath).Msg("failed to start multipart writer")

		if errclass.IsStorageObjectMissing(err) {
			return "", zerr.ErrRepoNotFound
		}

		return "", err
	}

	defer writer.Close()

	is.uploads.create(blobUploadPath, algorithm, enforce)

	return uid, nil
}

// GetBlobUpload returns the current size of a blob upload.
func (is *ImageStore) GetBlobUpload(repo, uuid string) (int64, error) {
	if err := is.validateUploadPath(repo, uuid); err != nil {
		return -1, err
	}

	blobUploadPath := is.BlobUploadPath(repo, uuid)
	if !utf8.ValidString(blobUploadPath) {
		is.log.Error().Msg("invalid UTF-8 input")

		return -1, zerr.ErrInvalidRepositoryName
	}

	writer, err := is.storeDriver.Writer(blobUploadPath, true)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return -1, zerr.ErrUploadNotFound
		}

		return -1, err
	}

	defer writer.Close()

	return writer.Size(), nil
}

func (is *ImageStore) prepareBlobUploadDir(ctx context.Context, repo string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := is.validateRepoName(repo); err != nil {
		return err
	}

	if err := is.storeDriver.EnsureDir(path.Join(is.rootDir, repo, storageConstants.BlobUploadDir)); err != nil {
		is.log.Error().Err(err).Msg("failed to create blob upload subdir")

		return err
	}

	return nil
}

func (is *ImageStore) openBlobUploadWriter(ctx context.Context, repo, uuid string) (driver.FileWriter, error) {
	// NewBlobUpload already created the repo. Avoid InitRepo: it takes the store write
	// lock before the request body is read, which races http.Server.ReadTimeout.
	// FinishBlobUpload and FullBlobUpload restore oci-layout/index.json under the lock after the copy.
	if err := is.prepareBlobUploadDir(ctx, repo); err != nil {
		return nil, err
	}

	file, err := is.storeDriver.Writer(is.BlobUploadPath(repo, uuid), true)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return nil, zerr.ErrUploadNotFound
		}

		is.log.Error().Err(err).Msg("failed to continue multipart upload")

		return nil, err
	}

	return file, nil
}

// closeAfterWrite closes w after a write. Prefer writeErr when set so a capacity
// error from Copy is not replaced by a successful Close; otherwise return Close's
// error (e.g. buffered Flush ENOSPC/EDQUOT after Write succeeded).
func closeAfterWrite(w driver.FileWriter, writeErr error) error {
	closeErr := w.Close()
	if writeErr != nil {
		return writeErr
	}

	return closeErr
}

func (is *ImageStore) cleanupUploadSessionIfMissing(src string, session *uploadSession) {
	if session.isSealing() {
		return
	}

	if _, err := is.storeDriver.Stat(src); err != nil && errclass.IsStorageObjectMissing(err) {
		is.uploads.delete(src, session)
	}
}

// PutBlobChunkStreamed appends another chunk of data to the specified blob. It returns
// the number of actual bytes to the blob.
func (is *ImageStore) PutBlobChunkStreamed(ctx context.Context, repo, uuid string, body io.Reader) (int64, error) {
	if err := is.validateUploadPath(repo, uuid); err != nil {
		return -1, err
	}

	src := is.BlobUploadPath(repo, uuid)
	if err := is.uploads.startInProgress(src); err != nil {
		return -1, err
	}
	defer is.uploads.finishInProgress(src)

	session := is.uploads.get(src)
	total := int64(-1)

	err := session.withOpen(func() error {
		// Validates the repo name and ensures .uploads exists without InitRepo's store lock.
		file, err := is.openBlobUploadWriter(ctx, repo, uuid)
		if err != nil {
			return err
		}

		fsize := file.Size()
		n, copyErr := io.Copy(session.hashingWriter(file, fsize), body)
		total = n + fsize

		err = closeAfterWrite(file, copyErr)
		if err != nil {
			session.dropHash()
		}

		return err
	})
	if errors.Is(err, zerr.ErrUploadNotFound) {
		is.cleanupUploadSessionIfMissing(src, session)
	}

	return total, err
}

// PutBlobChunk writes another chunk of data to the specified blob. It returns
// the number of actual bytes to the blob.
func (is *ImageStore) PutBlobChunk(ctx context.Context, repo, uuid string, from, to int64,
	body io.Reader,
) (int64, error) {
	if err := is.validateUploadPath(repo, uuid); err != nil {
		return -1, err
	}

	src := is.BlobUploadPath(repo, uuid)
	if err := is.uploads.startInProgress(src); err != nil {
		return -1, err
	}
	defer is.uploads.finishInProgress(src)

	session := is.uploads.get(src)
	total := int64(-1)

	err := session.withOpen(func() error {
		// Validates the repo name and ensures .uploads exists without InitRepo's store lock.
		file, err := is.openBlobUploadWriter(ctx, repo, uuid)
		if err != nil {
			return err
		}

		fsize := file.Size()

		if from != fsize {
			_ = file.Close()
			is.log.Error().Int64("expected", from).Int64("actual", file.Size()).
				Msg("invalid range start for blob upload")

			return zerr.ErrBadUploadRange
		}

		n, copyErr := io.Copy(session.hashingWriter(file, fsize), body)
		total = n + fsize

		err = closeAfterWrite(file, copyErr)
		if err != nil {
			session.dropHash()
		}

		return err
	})
	if errors.Is(err, zerr.ErrUploadNotFound) {
		is.cleanupUploadSessionIfMissing(src, session)
	}

	return total, err
}

// BlobUploadInfo returns the current blob size in bytes.
func (is *ImageStore) BlobUploadInfo(repo, uuid string) (int64, error) {
	if err := is.validateUploadPath(repo, uuid); err != nil {
		return -1, err
	}

	blobUploadPath := is.BlobUploadPath(repo, uuid)
	writer, err := is.storeDriver.Writer(blobUploadPath, true)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return -1, zerr.ErrUploadNotFound
		}

		return -1, err
	}

	defer writer.Close()

	return writer.Size(), nil
}

// FinishBlobUpload finalizes the blob upload and moves blob the repository.
func (is *ImageStore) FinishBlobUpload(repo, uuid string, body io.Reader, dstDigest godigest.Digest) error {
	return is.FinishBlobUploadWithSize(repo, uuid, body, dstDigest, nil)
}

func (is *ImageStore) FinishBlobUploadWithSize(repo, uuid string, body io.Reader, dstDigest godigest.Digest,
	accept func(size int64) error,
) error {
	if err := dstDigest.Validate(); err != nil {
		return err
	}
	if err := is.validateUploadPath(repo, uuid); err != nil {
		return err
	}

	src := is.BlobUploadPath(repo, uuid)
	if err := is.uploads.startInProgress(src); err != nil {
		return err
	}
	defer is.uploads.finishInProgress(src)

	session := is.uploads.get(src)

	// When the client sent POST digest-algorithm, PUT must use that algorithm.
	// A defaulted Canonical session hash is only an optimization; a different
	// PUT algorithm falls through to getBlobDigest inside finishBlobUpload.
	if session.digestAlgorithmMismatch(dstDigest.Algorithm()) {
		is.log.Error().Str("sessionAlgorithm", session.digestAlgorithm.String()).
			Str("dstDigest", dstDigest.String()).Msg("upload digest algorithm does not match session")

		return zerr.ErrBadBlobDigest
	}

	// A caller that checks the size holds the repository lock (see FinishBlobUploadWithSize in
	// storage types), so it must not wait for a writer that may stall: it does not seal a busy session.
	finalize := session.finalize
	if accept != nil {
		finalize = session.finalizeIfIdle
	}

	err := finalize(func() error {
		return is.finishBlobUpload(repo, src, dstDigest, session, accept)
	})
	if err == nil || errors.Is(err, zerr.ErrUploadNotFound) {
		is.cleanupUploadSessionIfMissing(src, session)
	}

	return err
}

func (is *ImageStore) finishBlobUpload(repo, src string, dstDigest godigest.Digest, session *uploadSession,
	accept func(size int64) error,
) error {
	// complete multiUploadPart
	fileWriter, err := is.storeDriver.Writer(src, true)
	if err != nil {
		is.log.Error().Err(err).Str("blob", src).Msg("failed to open blob")

		if errclass.IsStorageObjectMissing(err) {
			return zerr.ErrUploadNotFound
		}

		return err
	}

	uploadSize := fileWriter.Size()

	// The session is sealed, so this is its final size: the caller decides from it, and this same
	// writer is committed (one append open, which on S3 lists the multipart upload and its parts).
	// Closing without committing keeps the upload resumable; finalize reopens the session.
	if accept != nil {
		if err := accept(uploadSize); err != nil {
			if closeErr := fileWriter.Close(); closeErr != nil {
				is.log.Error().Err(closeErr).Msg("failed to close file")
			}

			return err
		}
	}

	if err := fileWriter.Commit(context.Background()); err != nil {
		is.log.Error().Err(err).Msg("failed to commit file")

		if closeErr := fileWriter.Close(); closeErr != nil {
			is.log.Error().Err(closeErr).Msg("failed to close file after commit error")
		}

		return err
	}

	if err := fileWriter.Close(); err != nil {
		is.log.Error().Err(err).Msg("failed to close file")

		return err
	}

	// Use the digest of the bytes this instance wrote when it covers the whole
	// upload with the PUT digest algorithm; otherwise read the upload back.
	srcDigest, ok := session.writtenDigest(uploadSize, dstDigest.Algorithm())
	if !ok {
		srcDigest, err = getBlobDigest(is, src, dstDigest.Algorithm())
		if err != nil {
			is.log.Error().Err(err).Str("blob", src).Msg("failed to open blob")

			return err
		}
	}

	if srcDigest != dstDigest {
		is.log.Error().Str("srcDigest", srcDigest.String()).
			Str("dstDigest", dstDigest.String()).Msg("actual digest not equal to expected digest")

		return zerr.ErrBadBlobDigest
	}

	dst := is.BlobPath(repo, dstDigest)

	if is.dedupe && !is.isCacheNil() {
		if handled, err := is.dedupeBlobFastPath(context.Background(), src, dstDigest, repo, dst); handled || err != nil {
			return err
		}
	}

	// with dedupe, the upload may become, link to or repair a global blobstore payload
	if is.dedupe && !is.isCacheNil() {
		defer is.lockBlobstoreAndRepo(repo)()
	} else {
		defer is.lockRepo(repo)()
	}

	// Chunk PUT/PATCH no longer call InitRepo (that lock stalled unread bodies vs GC).
	// Recreate the OCI layout here, while we already hold the store lock for the move,
	// so a blob finished after GC deleted the repo is still a walkable repository.
	// Use initRepo, not InitRepo: InitRepo takes this same lock and would deadlock.
	if err := is.initRepo(context.Background(), repo); err != nil {
		return err
	}

	dir := path.Join(is.rootDir, repo, ispec.ImageBlobsDir, dstDigest.Algorithm().String())

	err = is.storeDriver.EnsureDir(dir)
	if err != nil {
		is.log.Error().Str("directory", dir).Err(err).Msg("failed to create dir")

		return err
	}

	if is.dedupe && !is.isCacheNil() {
		err = is.DedupeBlob(src, dstDigest, repo, dst)
		if err := inject.Error(err); err != nil {
			is.log.Error().Err(err).Str("src", src).Str("dstDigest", dstDigest.String()).
				Str("dst", dst).Msg("failed to dedupe blob")

			return err
		}
	} else {
		if err := is.ensureUpgradeInvalidated(); err != nil {
			return err
		}

		if err := is.storeDriver.Move(src, dst); err != nil {
			is.log.Error().Err(err).Str("src", src).Str("dstDigest", dstDigest.String()).
				Str("dst", dst).Msg("failed to finish blob")

			return err
		}
	}

	return nil
}

// FullBlobUpload handles a full blob upload, and no partial session is created.
func (is *ImageStore) FullBlobUpload(ctx context.Context, repo string, body io.Reader,
	dstDigest godigest.Digest,
) (string, int64, error) {
	if err := dstDigest.Validate(); err != nil {
		return "", -1, err
	}

	u, err := guuid.NewV4()
	if err != nil {
		return "", -1, err
	}

	uuid := u.String()
	src := is.BlobUploadPath(repo, uuid)

	// No partial session exists for a monolithic upload. Hold the in-progress mark
	// from before the body read through the move, so an unlisted multipart keeps
	// the repository until the bytes are in the blob store.
	if err := is.uploads.startInProgress(src); err != nil {
		return "", -1, err
	}
	defer is.uploads.finishInProgress(src)

	// Do not InitRepo before reading the body: that store write lock races GC vs ReadTimeout.
	// Create .uploads without the lock; initRepo runs after the copy, under the move lock.
	if err := is.prepareBlobUploadDir(ctx, repo); err != nil {
		return "", -1, err
	}

	dstDigestAlgorithm := dstDigest.Algorithm()

	digester := dstDigestAlgorithm.Hash()

	blobFile, err := is.storeDriver.Writer(src, false)
	if err != nil {
		is.log.Error().Err(err).Str("blob", src).Msg("failed to open blob")

		if errclass.IsStorageObjectMissing(err) {
			return "", -1, zerr.ErrUploadNotFound
		}

		return "", -1, err
	}

	// Remove the staging object on any failure before a successful Move. Monolithic
	// uploads have no session the HTTP layer can DeleteBlobUpload.
	cleanupStaging := true
	defer func() {
		if !cleanupStaging {
			return
		}

		if delErr := is.storeDriver.Delete(src); delErr != nil && !errclass.IsStorageObjectMissing(delErr) {
			is.log.Error().Err(delErr).Str("blob", src).Msg("failed to remove staging blob upload")
		}
	}()

	mw := io.MultiWriter(blobFile, digester)

	nbytes, err := io.Copy(mw, body)
	if err != nil {
		_ = blobFile.Close()

		is.log.Error().Err(err).Str("blob", src).Msg("failed to write blob")

		return "", -1, err
	}

	if err := blobFile.Commit(context.Background()); err != nil {
		_ = blobFile.Close()

		is.log.Error().Err(err).Str("blob", src).Msg("failed to commit blob")

		return "", -1, err
	}

	// Close explicitly before returning so the subsequent move/rename can succeed on Windows.
	// - Windows does not allow renaming/moving a file while there is any open handle to it.
	// - If we relied on a deferred close, the handle would be released only when the function returns,
	// which would prevent the move/rename operation from succeeding on Windows.
	if err := blobFile.Close(); err != nil {
		is.log.Error().Err(err).Msg("failed to close blob")

		return "", -1, err
	}

	srcDigest := godigest.NewDigestFromEncoded(dstDigestAlgorithm, hex.EncodeToString(digester.Sum(nil)))
	if srcDigest != dstDigest {
		is.log.Error().Str("srcDigest", srcDigest.String()).
			Str("dstDigest", dstDigest.String()).Msg("actual digest not equal to expected digest")

		return "", -1, zerr.ErrBadBlobDigest
	}

	dst := is.BlobPath(repo, dstDigest)

	if is.dedupe && !is.isCacheNil() {
		handled, err := is.dedupeBlobFastPath(ctx, src, dstDigest, repo, dst)
		if err != nil {
			return "", -1, err
		}

		if handled {
			cleanupStaging = false

			return uuid, nbytes, nil
		}
	}

	// with dedupe, the upload may become, link to or repair a global blobstore payload
	if is.dedupe && !is.isCacheNil() {
		defer is.lockBlobstoreAndRepo(repo)()
	} else {
		defer is.lockRepo(repo)()
	}

	if err := is.initRepo(ctx, repo); err != nil {
		return "", -1, err
	}

	dir := path.Join(is.rootDir, repo, ispec.ImageBlobsDir, dstDigestAlgorithm.String())
	if err := is.storeDriver.EnsureDir(dir); err != nil {
		is.log.Error().Str("directory", dir).Err(err).Msg("failed to create dir")

		return "", -1, err
	}

	if is.dedupe && !is.isCacheNil() {
		if err := is.DedupeBlob(src, dstDigest, repo, dst); err != nil {
			is.log.Error().Err(err).Str("src", src).Str("dstDigest", dstDigest.String()).
				Str("dst", dst).Msg("failed to dedupe blob")

			return "", -1, err
		}
	} else {
		if err := is.ensureUpgradeInvalidated(); err != nil {
			return "", -1, err
		}

		if err := is.storeDriver.Move(src, dst); err != nil {
			is.log.Error().Err(err).Str("src", src).Str("dstDigest", dstDigest.String()).
				Str("dst", dst).Msg("failed to finish blob")

			return "", -1, err
		}
	}

	cleanupStaging = false

	return uuid, nbytes, nil
}

// dedupeBlobFastPath links the verified upload at src into repo when the store already holds
// its content: the cache names a payload that exists and has the upload's size. That only reads
// the payload, so it needs the blobstore's read lock, not its write lock, and pushes of known
// content to different repos run side by side. It reports handled=false, having changed nothing
// but possibly repo's layout and its ownership of digest, whenever DedupeBlob's write-locked path
// is needed instead: a first copy, a stale cache record, or a payload to repair.
func (is *ImageStore) dedupeBlobFastPath(ctx context.Context, src string, digest godigest.Digest, repo, dst string,
) (bool, error) {
	defer is.rlockBlobstoreAndLockRepo(repo)()

	// repo-local, so the repo's write lock covers it, as on the write-locked path
	if err := is.initRepo(ctx, repo); err != nil {
		return false, err
	}

	if err := is.storeDriver.EnsureDir(path.Dir(dst)); err != nil {
		is.log.Error().Str("directory", path.Dir(dst)).Err(err).Msg("failed to create dir")

		return false, err
	}

	record, err := is.cache.GetBlob(digest)
	if err != nil {
		if errors.Is(err, zerr.ErrCacheMiss) {
			return false, nil
		}

		return false, err
	}

	// owned before it is relied on, as in DedupeBlob; a sweep's claim makes this wait
	if err := is.lifecycle.PutBlobRef(digest, dst); err != nil {
		return false, err
	}

	record = is.cacheRecordPath(record)

	recordInfo, err := is.storeDriver.Stat(record)
	if err != nil {
		// a stale record is healed on the write-locked path
		return false, nil //nolint:nilerr
	}

	uploadInfo, err := is.storeDriver.Stat(src)
	if err != nil {
		return false, mapStorageErr(err)
	}

	// Wrong shared content is repaired on the write-locked path. Only sizes are compared:
	// checking the digest would read the whole payload on every push of known content.
	if recordInfo.Size() != uploadInfo.Size() {
		return false, nil
	}

	if !is.storeDriver.SameFile(dst, record) {
		if err := is.lifecycle.LinkBlob(record, dst); err != nil {
			is.log.Error().Err(err).Str("blobPath", record).Str("component", "dedupe").Msg("failed to link blobs")

			return false, err
		}

		// a copy, never the origin: if the record is gone since it was read, the write-locked path
		// makes the upload the origin
		if err := is.cache.PutDuplicate(digest, dst); err != nil {
			if errors.Is(err, zerr.ErrCacheMiss) {
				return false, nil
			}

			is.log.Error().Err(err).Str("blobPath", dst).Str("component", "dedupe").Msg("failed to insert blob record")

			return false, err
		}
	}

	if err := is.storeDriver.Delete(src); err != nil {
		is.log.Error().Err(err).Str("src", src).Str("component", "dedupe").Msg("failed to remove blob")

		return false, err
	}

	return true, nil
}

// DedupeBlob's repo argument is unused: the shared content is checked against the verified
// upload, not against the repo's blob descriptor. It stays because ImageStore declares it.
func (is *ImageStore) DedupeBlob(src string, dstDigest godigest.Digest, _ string, dst string) error {
	// Record dst as an owner of the payload before relying on it. A failure after this leaves the reference behind,
	// never removed here: dst may have owned the digest before this push, and a leftover
	// reference only keeps a payload, it never loses one.
	if err := is.lifecycle.PutBlobRef(dstDigest, dst); err != nil {
		is.log.Error().Err(err).Str("blobPath", dst).Str("component", "dedupe").Msg("failed to own blob")

		return err
	}

	// set once an existing global blobstore payload has been recorded, so that a record lost again
	// right after falls back to the move instead of looping
	adopted := false

	for {
		is.log.Debug().Str("src", src).Str("dstDigest", dstDigest.String()).Str("dst", dst).Msg("dedupe begin")

		dstRecord, err := is.cache.GetBlob(dstDigest)
		if err := inject.Error(err); err != nil && !errors.Is(err, zerr.ErrCacheMiss) {
			is.log.Error().Err(err).Str("blobPath", dst).Str("component", "dedupe").Msg("failed to lookup blob record")

			return err
		}

		if dstRecord == "" && !adopted {
			/* No record, but the payload may be there: after a lost cache, until the dedupe walk
			has run, or after a first push that failed once it was moved. Moving the upload over
			it would give the global path a new inode, and the repo copies still linked to the
			old one would no longer count towards its hardlinks: deleting this copy would reclaim
			the payload while they use the digest, and a repair would miss them. Record it as the
			origin instead, and link to it like any recorded origin below, which repairs it with
			verified content when its size is wrong. */
			adopted, err = is.adoptGlobalBlob(dstDigest)
			if err != nil {
				return err
			}

			if adopted {
				continue
			}
		}

		// the first copy of a digest: its content goes to the global blobstore
		if dstRecord == "" {
			return is.dedupeFirstCopyToGlobalBlobstore(src, dstDigest, dst)
		}

		// cache record exists, but due to GC and upgrades from older versions,
		// disk content and cache records may go out of sync
		dstRecord = is.cacheRecordPath(dstRecord)

		blobInfo, err := is.storeDriver.Stat(dstRecord)
		if err != nil {
			is.log.Error().Err(err).Str("blobPath", dstRecord).Str("component", "dedupe").Msg("failed to stat")

			// Only sync the cache when the origin is actually gone. Transient/Permanent
			// must not DeleteBlob (which can race a live origin after a flaky Stat).
			if !errclass.IsStorageObjectMissing(err) {
				return mapStorageErr(err)
			}

			done, err := is.healMissingOrigin(src, dstDigest, dst, dstRecord)
			if err != nil || done {
				return err
			}

			continue
		}

		// The upload's digest has been verified, so its size is what the origin's content must be.
		uploadInfo, err := is.storeDriver.Stat(src)
		if err != nil {
			is.log.Error().Err(err).Str("src", src).Str("component", "dedupe").Msg("failed to stat upload")

			return mapStorageErr(err)
		}

		// prevent overwrite original blob; when dst already is the origin's content (the same file
		// remotely, a hardlink of it locally), there is nothing to link, and the size check below
		// still repairs wrong content
		if !is.storeDriver.SameFile(dst, dstRecord) {
			if err := is.lifecycle.LinkBlob(dstRecord, dst); err != nil {
				is.log.Error().Err(err).Str("blobPath", dstRecord).Str("component", "dedupe").
					Msg("failed to link blobs")

				return err
			}

			if err := is.cache.PutDuplicate(dstDigest, dst); err != nil {
				// the record was removed since it was read: start over, so that the upload becomes
				// the origin instead of the copy just linked
				if errors.Is(err, zerr.ErrCacheMiss) {
					continue
				}

				is.log.Error().Err(err).Str("blobPath", dst).Str("component", "dedupe").
					Msg("failed to insert blob record")

				return err
			}
		}

		/* An origin whose size differs from the upload's holds wrong content: empty, truncated,
		or left by an earlier repair that failed. Every copy shares it, dst included now, so
		repair it, which repairs them all; this path holds the blobstore's write lock, so no
		copy is linked or deleted meanwhile. The upload was verified before this lock was taken,
		and an upload can still be appended to without it, so the repair uses a snapshot verified
		here instead: unverified bytes must never reach shared content. This comes last, so that
		until it succeeds the upload stays in place for the client to retry, and a retry after a
		partial repair sees the wrong size again. */
		if blobInfo.Size() != uploadInfo.Size() {
			is.log.Warn().Str("origin", dstRecord).Int64("originSize", blobInfo.Size()).
				Int64("uploadSize", uploadInfo.Size()).Str("component", "dedupe").
				Msg("dedupe origin does not match the upload, repairing it")

			snapshot, err := is.verifiedSnapshot(src, dstDigest, uploadInfo.Size())
			if err != nil {
				is.log.Error().Err(err).Str("src", src).Str("component", "dedupe").
					Msg("failed to take a verified snapshot of the upload")

				return err
			}

			recorded, err := is.recordedCopies(dstDigest, dst)
			if err != nil {
				if derr := is.storeDriver.Delete(snapshot); derr != nil && !errclass.IsStorageObjectMissing(derr) {
					is.log.Error().Err(derr).Str("snapshot", snapshot).Msg("failed to remove upload snapshot")
				}

				return err
			}

			if err := is.lifecycle.RepairSharedContent(snapshot, dstRecord, recorded,
				func() ([]string, error) { return is.repoCopyPaths(dstDigest) }); err != nil {
				is.log.Error().Err(err).Str("src", snapshot).Str("origin", dstRecord).Str("component", "dedupe").
					Msg("failed to repair shared blob content")

				// the upload stays for the retry, which takes a new snapshot
				if derr := is.storeDriver.Delete(snapshot); derr != nil && !errclass.IsStorageObjectMissing(derr) {
					is.log.Error().Err(derr).Str("snapshot", snapshot).Msg("failed to remove upload snapshot")
				}

				return err
			}

			// the repair consumed the snapshot only: the upload is removed below, as after a link
		}

		// remove temp blobupload
		if err := is.storeDriver.Delete(src); err != nil {
			is.log.Error().Err(err).Str("src", src).Str("component", "dedupe").
				Msg("failed to remove blob")

			return err
		}

		is.log.Debug().Str("src", src).Str("component", "dedupe").Msg("remove")

		return nil
	}
}

/*
healMissingOrigin is DedupeBlob's way back from an origin, dstRecord, that the cache records but
storage lost. It reports done once it has deduped the upload into dst itself; otherwise DedupeBlob
starts over with the record as it is now.

A lost global blobstore payload keeps its record: dropping it would promote a repo copy to
origin, which reads with dedupe on rely on staying put (see replaceMissingOrigin). The payload is
rebuilt from a copy that holds the content, which locally is a hardlink of the lost payload, so
that the copies on it still count towards its links. With no such copy, it is rebuilt from the
verified upload, as for a first copy, and placeholders resolve to it through the record. Any
other origin is dropped from the record, which promotes another copy or leaves none.
*/
func (is *ImageStore) healMissingOrigin(src string, digest godigest.Digest, dst, dstRecord string,
) (bool, error) {
	if path.Clean(dstRecord) != path.Clean(is.BlobPath(storageConstants.GlobalBlobsRepo, digest)) {
		err := is.cache.DeleteBlob(digest, dstRecord)
		if err = inject.Error(err); err != nil {
			// Another node may have already cleared the stale origin (common
			// with Redis DeleteBlob under concurrent healers). Retry as miss.
			if errors.Is(err, zerr.ErrCacheMiss) {
				is.log.Debug().Err(err).Str("dstDigest", digest.String()).Str("dst", dst).
					Str("component", "dedupe").Msg("blob record already removed")

				return false, nil
			}

			is.log.Error().Err(err).Str("dstDigest", digest.String()).Str("dst", dst).
				Str("component", "dedupe").Msg("failed to delete blob record")

			return false, err
		}

		return false, nil
	}

	globalBlobPath := dstRecord

	restored, err := is.restoreGlobalBlobFromCopies(digest, globalBlobPath)

	switch {
	case restored:
		return false, nil
	case errors.Is(err, errPayloadNotOrigin):
		// a sweep finished reclaiming it meanwhile: the loop reads the record again
		return false, nil
	case err != nil:
		// logged; the client retries the push, which retries the restore
		return false, fmt.Errorf("%w: failed to restore the global blobstore copy of %s: %w",
			zerr.ErrStorageTransient, digest, err)
	}

	/* No copy holds content that matches the digest, all of them gone, empty or rejected: the
	upload is verified, so it rebuilds the payload, as for a first copy, which owns the digest
	first and so still waits out a sweep's claim. */
	is.log.Warn().Str("digest", digest.String()).Str("src", src).Str("component", "dedupe").
		Msg("rebuilding a missing global blobstore copy from the upload")

	return true, is.dedupeFirstCopyToGlobalBlobstore(src, digest, dst)
}

// adoptGlobalBlob records digest's global blobstore payload, when storage has one, as the origin
// the cache lost. It reports whether there was a payload to record. The payload is not read: this
// runs in a push, under the blobstore's write lock. DedupeBlob repairs one of the wrong size; one
// corrupt at the right size is for scrub to find, as for any stored blob.
func (is *ImageStore) adoptGlobalBlob(digest godigest.Digest) (bool, error) {
	if digest.Validate() != nil {
		return false, nil //nolint:nilerr // no blobstore path; dedupeFirstCopyToGlobalBlobstore rejects it
	}

	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

	if _, err := is.storeDriver.Stat(globalBlobPath); err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return false, nil
		}

		is.log.Error().Err(err).Str("blobPath", globalBlobPath).Str("component", "dedupe").
			Msg("failed to stat the global blobstore copy")

		return false, mapStorageErr(err)
	}

	// owned before the origin is published, as for a first copy below
	if err := is.lifecycle.PutBlobRef(digest, globalBlobPath); err != nil {
		is.log.Error().Err(err).Str("blobPath", globalBlobPath).Str("component", "dedupe").
			Msg("failed to record the global blobstore copy")

		return false, err
	}

	if err := is.cache.PutBlob(digest, globalBlobPath); err != nil {
		is.log.Error().Err(err).Str("blobPath", globalBlobPath).Str("component", "dedupe").
			Msg("failed to insert blob record")

		return false, err
	}

	is.log.Info().Str("blobPath", globalBlobPath).Str("component", "dedupe").
		Msg("recorded an existing global blobstore copy the cache did not know")

	return true, nil
}

// dedupeFirstCopyToGlobalBlobstore stores the first copy of a digest: the upload is moved to the
// global blobstore, which the cache records as the origin, and dst is linked to it like any later
// copy (a hardlink locally, a placeholder remotely). A failure after the move leaves the content
// there for a retry, which uploads again and records the payload it finds (see adoptGlobalBlob),
// or finds the origin recorded, and links dst to it.
func (is *ImageStore) dedupeFirstCopyToGlobalBlobstore(src string, digest godigest.Digest, dst string) error {
	// the blobstore path is built from the digest, which must not be malformed
	if dst == "" {
		return zerr.ErrEmptyValue
	}

	if err := digest.Validate(); err != nil {
		return err
	}

	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

	if err := is.storeDriver.EnsureDir(path.Dir(globalBlobPath)); err != nil {
		is.log.Error().Err(err).Str("directory", path.Dir(globalBlobPath)).Msg("failed to create dir")

		return err
	}

	if err := is.storeDriver.Move(src, globalBlobPath); err != nil {
		is.log.Error().Err(err).Str("src", src).Str("dst", globalBlobPath).Str("component", "dedupe").
			Msg("failed to move blob to the global blobstore")

		return err
	}

	/* A sweep only claims a digest whose payload is recorded, so it never deletes one it cannot
	know exists. Recorded before the origin is published: a retry that finds the origin takes the
	fast path, which never records the payload, so a failure here must leave no origin behind. */
	if err := is.lifecycle.PutBlobRef(digest, globalBlobPath); err != nil {
		is.log.Error().Err(err).Str("blobPath", globalBlobPath).Str("component", "dedupe").
			Msg("failed to record the global blobstore copy")

		return err
	}

	// recorded before dst is linked, so that a retry after a failed link links to it
	if err := is.cache.PutBlob(digest, globalBlobPath); err != nil {
		is.log.Error().Err(err).Str("blobPath", globalBlobPath).Str("component", "dedupe").
			Msg("failed to insert blob record")

		return err
	}

	if err := is.lifecycle.LinkBlob(globalBlobPath, dst); err != nil {
		is.log.Error().Err(err).Str("src", globalBlobPath).Str("dst", dst).Str("component", "dedupe").
			Msg("failed to link blob")

		return err
	}

	// a copy of the origin just recorded, never an origin itself
	if err := is.cache.PutDuplicate(digest, dst); err != nil {
		// dst is a working repo copy already; failing the upload would report an error for a
		// blob that exists. The next dedupe walk records it.
		is.log.Error().Err(err).Str("blobPath", dst).Str("component", "dedupe").
			Msg("failed to insert blob record after move; leaving blob committed")
	}

	return nil
}

// verifiedSnapshot copies the upload at src to a path only this call writes, hashing the copy
// on the way, and returns that path once the copy matches digest. The upload itself can still
// change under a concurrent chunk upload; the snapshot cannot. Its name is random: it sits next
// to uploads, and the upload endpoints accept any session ID, so a name derived from src could
// be written through them. At most size bytes are copied: a local read follows a file that is
// still being appended to, so an unbounded copy could be kept from ever ending while the store
// lock is held. On a mismatch, the snapshot is removed and ErrBadBlobDigest is returned.
func (is *ImageStore) verifiedSnapshot(src string, digest godigest.Digest, size int64) (string, error) {
	snapshotID, err := guuid.NewV4()
	if err != nil {
		return "", err
	}

	snapshot := src + "." + snapshotID.String() + ".verified"

	err = func() error {
		reader, err := is.storeDriver.Reader(src, 0)
		if err != nil {
			return mapStorageErr(err)
		}

		defer reader.Close()

		writer, err := is.storeDriver.Writer(snapshot, false)
		if err != nil {
			return mapStorageErr(err)
		}

		digester := digest.Algorithm().Hash()

		if _, err := io.Copy(io.MultiWriter(writer, digester), io.LimitReader(reader, size)); err != nil {
			_ = writer.Close()

			return err
		}

		if err := writer.Commit(context.Background()); err != nil {
			_ = writer.Close()

			return err
		}

		if err := writer.Close(); err != nil {
			return err
		}

		if godigest.NewDigest(digest.Algorithm(), digester) != digest {
			return zerr.ErrBadBlobDigest
		}

		return nil
	}()
	if err != nil {
		if derr := is.storeDriver.Delete(snapshot); derr != nil && !errclass.IsStorageObjectMissing(derr) {
			is.log.Error().Err(derr).Str("snapshot", snapshot).Msg("failed to remove upload snapshot")
		}

		return "", err
	}

	return snapshot, nil
}

// DeleteBlobUpload deletes an existing blob upload that is currently in progress.
func (is *ImageStore) DeleteBlobUpload(repo, uuid string) error {
	_, err := is.deleteBlobUpload(repo, uuid, true)

	return err
}

// DeleteBlobUploadIfIdle removes a stale upload without waiting for an active
// writer. It is intended for garbage collection, which already holds the
// store-wide cleanup lock and must not wait on an upload request body.
func (is *ImageStore) DeleteBlobUploadIfIdle(repo, uuid string) (bool, error) {
	return is.deleteBlobUpload(repo, uuid, false)
}

func (is *ImageStore) deleteBlobUpload(repo, uuid string, wait bool) (bool, error) {
	if err := is.validateUploadPath(repo, uuid); err != nil {
		if !wait && errors.Is(err, zerr.ErrUploadNotFound) {
			return false, nil
		}

		return false, err
	}

	blobUploadPath := is.BlobUploadPath(repo, uuid)
	session := is.uploads.get(blobUploadPath)

	removeUpload := func() error {
		err := is.storeDriver.Delete(blobUploadPath)
		if errclass.IsStorageObjectMissing(err) {
			return zerr.ErrUploadNotFound
		}

		return err
	}

	if !wait {
		completed, err := session.tryFinalize(removeUpload)
		if !completed && session.isSealed() {
			completed, err = session.tryCleanupSealed(removeUpload)
		}
		if !completed {
			return false, nil
		}
		if errors.Is(err, zerr.ErrUploadNotFound) {
			is.cleanupUploadSessionIfMissing(blobUploadPath, session)

			return false, nil
		}
		if err != nil {
			return false, err
		}
		is.cleanupUploadSessionIfMissing(blobUploadPath, session)

		return true, nil
	}

	err := session.finalize(removeUpload)
	if errors.Is(err, zerr.ErrUploadNotFound) && session.isSealed() {
		err = session.cleanupSealed(removeUpload)
	}
	if err == nil || errors.Is(err, zerr.ErrUploadNotFound) {
		is.cleanupUploadSessionIfMissing(blobUploadPath, session)
	}

	return err == nil, err
}

// BlobPath returns the repository path of a blob.
func (is *ImageStore) BlobPath(repo string, digest godigest.Digest) string {
	return path.Join(is.rootDir, repo, ispec.ImageBlobsDir, digest.Algorithm().String(), digest.Encoded())
}

func (is *ImageStore) GetAllDedupeReposCandidates(digest godigest.Digest) ([]string, error) {
	if err := digest.Validate(); err != nil {
		return nil, err
	}

	if is.cache == nil {
		return nil, nil //nolint:nilnil
	}

	// no lock: the cache is the only thing read

	blobsPaths, err := is.cache.GetAllBlobs(digest)
	if err != nil {
		// A cache miss means the digest is not present in the cache yet, so there
		// are simply no dedupe/mount candidates for it — that is the normal case
		// for a not-yet-cached blob, not a failure. Treat it like the nil-cache
		// case above and return no candidates rather than propagating the error
		// (which callers log as an "unexpected error", spamming the logs on every
		// fresh blob during pushes/cross-repo mount checks).
		if errors.Is(err, zerr.ErrCacheMiss) {
			return nil, nil //nolint:nilnil
		}

		return nil, err
	}

	repos := []string{}

	for _, blobPath := range blobsPaths {
		// these can be both full paths or relative paths depending on the cache options
		if !is.cache.UsesRelativePaths() && path.IsAbs(blobPath) {
			blobPath, _ = filepath.Rel(is.rootDir, blobPath)
		}

		blobPath = filepath.ToSlash(blobPath)
		blobsDirIndex := strings.LastIndex(blobPath, "/blobs/")
		if blobsDirIndex < 0 {
			is.log.Warn().Str("blobPath", blobPath).Str("digest", digest.String()).
				Str("component", "dedupe").Msg("skipping invalid dedupe cache path")

			continue
		}

		repo := blobPath[:blobsDirIndex]
		if !is.lifecycle.IncludeRepoInMountCandidates(repo) {
			continue
		}

		repos = append(repos, repo)
	}

	return repos, nil
}

// CheckBlob verifies a blob and returns true if the blob is correct.
// If the blob is not found but it's found in cache then it will be copied over.
func (is *ImageStore) CheckBlob(ctx context.Context, repo string, digest godigest.Digest) (bool, int64, error) {
	return is.checkBlob(ctx, repo, digest, -1)
}

// CheckBlobWithSize is CheckBlob for callers that already know the size of the blob, e.g. from the
// descriptor referencing it. A present blob is compared against that size instead of the size found
// by looking up its descriptor in the manifests of the repository, which reads every manifest in the
// worst case. Content found through the dedupe cache is compared against that size as well. A negative
// size means the size is unknown, same as CheckBlob.
func (is *ImageStore) CheckBlobWithSize(ctx context.Context, repo string, digest godigest.Digest, size int64,
) (bool, int64, error) {
	return is.checkBlob(ctx, repo, digest, size)
}

// operationTiming collects the timed parts of one storage operation while its lock is held.
// The minimal metrics server hands each observation to a worker over an unbuffered channel,
// so the parts are published only once the lock has been released.
type operationTiming struct {
	operation string
	parts     []operationPart
}

type operationPart struct {
	name     string
	duration time.Duration
}

func (timing *operationTiming) observe(part string, start time.Time) {
	timing.parts = append(timing.parts, operationPart{name: part, duration: time.Since(start)})
}

func (timing *operationTiming) publish(metrics monitoring.MetricServer) {
	for _, part := range timing.parts {
		monitoring.ObserveStorageOperationTime(metrics, part.duration, timing.operation, part.name)
	}
}

// checkBlob implements CheckBlob and CheckBlobWithSize, a negative expectedSize means unknown.
func (is *ImageStore) checkBlob(ctx context.Context, repo string, digest godigest.Digest, expectedSize int64,
) (bool, int64, error) {
	if err := digest.Validate(); err != nil {
		return false, -1, err
	}

	blobPath := is.BlobPath(repo, digest)

	timing := operationTiming{operation: storageConstants.StorageOpCheckBlob}
	defer timing.publish(is.metrics)

	lockStart := time.Now()

	/* With a cache, a copy missing from repo, or a placeholder in it, may be linked from the
	origin the cache records, which must stay put meanwhile: a global blobstore payload with dedupe
	on, or, with dedupe off, another repo's copy that a delete could hand off into this repo (see
	readsNeedBlobstoreLock). The link writes into repo, so its write lock is taken. */
	if !is.isCacheNil() {
		defer is.rlockBlobstoreAndLockRepo(repo)()
	} else {
		defer is.rlockRepo(repo)()
	}

	lockAcquired := time.Now()
	timing.observe(storageConstants.StoragePartLockWait, lockStart)

	defer timing.observe(storageConstants.StoragePartLockHold, lockAcquired)

	statStart := time.Now()
	binfo, err := is.storeDriver.Stat(blobPath)
	timing.observe(storageConstants.StoragePartStat, statStart)

	if err != nil {
		// Only fall back to the cache when Stat classified Missing. Transient/
		// Permanent must not trigger copyBlob/Link (a placeholder link can
		// overwrite a live content copy after a flaky Stat).
		if !errclass.IsStorageObjectMissing(err) {
			return false, -1, mapStorageErr(err)
		}

		statErr := err

		cacheStart := time.Now()
		dstRecord, err := is.checkCacheBlob(digest)
		timing.observe(storageConstants.StoragePartCacheLookup, cacheStart)

		if err != nil {
			if errclass.IsBlobUnavailable(err) {
				is.log.Debug().Err(err).Str("digest", digest.String()).Msg("cache miss for blob")

				// Stat was Missing; cache also unavailable → BlobNotFound-shaped miss.
				return false, -1, mapStorageErr(statErr)
			}

			is.log.Warn().Err(err).Str("digest", digest.String()).Msg("failed to lookup blob in cache")

			return false, -1, mapStorageErr(err)
		}

		if err := is.checkDedupeOrigin(digest, dstRecord, expectedSize); err != nil {
			return false, -1, err
		}

		copyStart := time.Now()
		blobSize, err := is.copyBlob(ctx, repo, digest, blobPath, dstRecord, expectedSize)
		timing.observe(storageConstants.StoragePartCopy, copyStart)

		if err != nil {
			return false, -1, mapStorageErr(err)
		}

		if lacksContent(digest, blobSize) {
			is.log.Debug().Str("digest", digest.String()).Str("dstRecord", dstRecord).
				Msg("dedupe origin is empty for non-empty digest")

			return false, -1, zerr.ErrBlobNotFound
		}

		if expectedSize >= 0 && blobSize != expectedSize {
			is.log.Debug().Str("digest", digest.String()).Str("dstRecord", dstRecord).
				Int64("size", blobSize).Int64("expectedSize", expectedSize).
				Msg("dedupe origin size does not match the expected size")

			return false, -1, zerr.ErrBlobNotFound
		}

		// put deduped blob in cache
		putStart := time.Now()
		err = is.cache.PutDuplicate(digest, blobPath)
		timing.observe(storageConstants.StoragePartCacheUpdate, putStart)

		if err != nil {
			is.log.Error().Err(err).Str("blobPath", blobPath).Str("component", "dedupe").Msg("failed to insert blob record")

			return false, -1, mapStorageErr(err)
		}

		return true, blobSize, nil
	}

	if binfo.Size() > 0 {
		if expectedSize < 0 {
			// try to find blob size in blob descriptors, if blob can not be found
			descriptorStart := time.Now()
			desc, err := common.GetBlobDescriptorFromRepo(is, repo, digest, is.log)
			timing.observe(storageConstants.StoragePartDescriptorLookup, descriptorStart)

			if err != nil {
				// blob not found in descriptors, can not compare, just return
				is.log.Debug().Str("blob path", blobPath).Msg("blob path found")

				return true, binfo.Size(), nil //nolint: nilerr
			}

			expectedSize = desc.Size
		}

		if expectedSize == binfo.Size() {
			is.log.Debug().Str("blob path", blobPath).Msg("blob path found")

			return true, binfo.Size(), nil
		}

		is.log.Debug().Str("blob path", blobPath).Msg("blob path found, but it's corrupted")

		return false, -1, zerr.ErrBlobNotFound
	}

	// Size == 0: a genuine empty blob, a dedupe placeholder, or a corrupt copy.
	// A genuine empty blob is the algorithm's hash of zero bytes (cheap
	// single-pass hash over 0 bytes).
	if isEmptyContentDigest(digest) {
		// Genuine empty blob (e.g. sha256:e3b0c44... or sha512:cf83e13...).
		is.log.Debug().Str("blob path", blobPath).Msg("empty blob found")

		return true, 0, nil
	}

	// Fail closed: a zero-size copy of a non-empty digest is never served, and only a
	// placeholder has content to find elsewhere.
	if !is.lifecycle.IsPlaceholder(digest, binfo) {
		is.log.Debug().Str("blob path", blobPath).Str("digest", digest.String()).
			Msg("zero-size copy of non-empty digest is not a placeholder")

		return false, -1, zerr.ErrBlobNotFound
	}

	// Placeholder: the content copy is at the path the cache records.
	cacheStart := time.Now()
	dstRecord, err := is.checkCacheBlob(digest)
	timing.observe(storageConstants.StoragePartCacheLookup, cacheStart)

	if err != nil {
		// Cache miss / not-found is a normal condition when the blob truly doesn't exist.
		if errclass.IsBlobUnavailable(err) {
			is.log.Debug().Err(err).Str("digest", digest.String()).Msg("cache miss for blob")
		} else {
			is.log.Warn().Err(err).Str("digest", digest.String()).Msg("failed to lookup blob in cache")
		}

		return false, -1, mapStorageErr(err)
	}

	if err := is.checkDedupeOrigin(digest, dstRecord, expectedSize); err != nil {
		return false, -1, err
	}

	copyStart := time.Now()
	blobSize, err := is.copyBlob(ctx, repo, digest, blobPath, dstRecord, expectedSize)
	timing.observe(storageConstants.StoragePartCopy, copyStart)

	if err != nil {
		return false, -1, mapStorageErr(err)
	}

	// Fail closed whether or not dedupe is enabled: never treat a zero-size
	// cache origin as readable content for a non-empty digest (would be HTTP 200
	// with a body that does not hash to the requested digest).
	if blobSize == 0 {
		is.log.Debug().Str("digest", digest.String()).Str("dstRecord", dstRecord).
			Msg("dedupe origin is empty for non-empty digest")

		return false, -1, zerr.ErrBlobNotFound
	}

	if expectedSize >= 0 && blobSize != expectedSize {
		is.log.Debug().Str("digest", digest.String()).Str("dstRecord", dstRecord).
			Int64("size", blobSize).Int64("expectedSize", expectedSize).
			Msg("dedupe origin size does not match the expected size")

		return false, -1, zerr.ErrBlobNotFound
	}

	// put deduped blob in cache
	putStart := time.Now()
	err = is.cache.PutDuplicate(digest, blobPath)
	timing.observe(storageConstants.StoragePartCacheUpdate, putStart)

	if err != nil {
		is.log.Error().Err(err).Str("blobPath", blobPath).Str("component", "dedupe").Msg("failed to insert blob record")

		return false, -1, mapStorageErr(err)
	}

	return true, blobSize, nil
}

// StatBlob verifies if a blob is present inside a repository. The caller function MUST lock from outside.
// For remote dedupe placeholders it returns the content original's size and modtime (via
// originalBlobInfo). Callers that need the per-repo object's own age must use StatBlobEntry.
func (is *ImageStore) StatBlob(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
	if err := digest.Validate(); err != nil {
		return false, -1, time.Time{}, err
	}

	binfo, err := is.originalBlobInfo(repo, digest)
	if err != nil {
		return false, -1, time.Time{}, err
	}

	return true, binfo.Size(), binfo.ModTime(), nil
}

// StatBlobEntry stats the blob object at BlobPath(repo, digest) without resolving through the
// dedupe cache. GC delay and idle-repo reclaim use this so a freshly written remote placeholder
// is younger than gcDelay even when the shared content original is weeks old.
// The caller function MUST lock from outside.
func (is *ImageStore) StatBlobEntry(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
	if err := digest.Validate(); err != nil {
		return false, -1, time.Time{}, err
	}

	blobPath := is.BlobPath(repo, digest)

	binfo, err := is.storeDriver.Stat(blobPath)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			is.log.Debug().Err(err).Str("blob", blobPath).Str("digest", digest.String()).Msg("blob not found")
		} else {
			is.log.Error().Err(err).Str("blob", blobPath).Msg("failed to stat blob")
		}

		return false, -1, time.Time{}, mapStorageErr(err)
	}

	// A nested path can land under blobs/<alg>/<digest>/. GetAllBlobs may still
	// name that path from List+Validate; callers must not treat it as a blob.
	if binfo.IsDir() {
		is.log.Warn().Str("blob", blobPath).Str("digest", digest.String()).
			Msg("blob path is a directory, not a blob")

		return false, -1, time.Time{}, zerr.ErrBadBlob
	}

	return true, binfo.Size(), binfo.ModTime(), nil
}

func (is *ImageStore) checkCacheBlob(digest godigest.Digest) (string, error) {
	if err := digest.Validate(); err != nil {
		return "", err
	}

	dstRecord, err := is.getCachedBlobPath(digest)
	if err != nil {
		return "", err
	}

	if _, err := is.storeDriver.Stat(dstRecord); err != nil {
		is.log.Error().Err(err).Str("blob", dstRecord).Msg("failed to stat blob")

		// Only sync the cache when the blob is actually gone. A transient Stat
		// failure must not change the origin or be reported as a miss that rebuild
		// then "repairs" with another path.
		if !errclass.IsStorageObjectMissing(err) {
			return "", mapStorageErr(err)
		}

		origin, repairErr := is.replaceMissingOrigin(digest, dstRecord)
		if repairErr != nil {
			is.log.Error().Err(repairErr).Str("digest", digest.String()).Str("blobPath", dstRecord).
				Msg("failed to remove blob path from cache")

			return "", repairErr
		}

		if origin == "" {
			return "", mapStorageErr(err)
		}

		dstRecord = origin
	}

	is.log.Debug().Str("digest", digest.String()).Str("dstRecord", dstRecord).Str("component", "cache").
		Msg("found dedupe record")

	return dstRecord, nil
}

// replaceMissingOrigin makes a copy that holds digest's content the origin, in place of
// missingOrigin, which is gone from storage, and returns that copy. The cache drivers promote an
// arbitrary tracked path when an origin is deleted, which on remote storage can be an empty
// placeholder, and reads through such an origin fail while another copy holds the content. The
// origin is changed only if it is still missingOrigin; if another writer changed it meanwhile,
// or no tracked copy holds the content, missingOrigin is dropped from the record as before and
// "" is returned. A missing global blobstore payload is rebuilt from the copy instead, and stays
// the origin (see restoreGlobalBlob).
func (is *ImageStore) replaceMissingOrigin(digest godigest.Digest, missingOrigin string) (string, error) {
	candidate, _, err := is.contentCopy(digest, missingOrigin, nil)
	if err != nil {
		return "", err
	}

	missingPayload := path.Clean(missingOrigin) == path.Clean(is.BlobPath(storageConstants.GlobalBlobsRepo, digest))

	if candidate == "" {
		/* With dedupe on, the copies left are placeholders, which only the payload's record
		resolves: dropping it would promote one of them, and a later push would write the content
		to that repo's path instead of rebuilding the payload, which a delete of that repo then
		takes from the others. Keep the record naming the payload, as when a restore fails below:
		the read is a miss, and a push rebuilds the payload through it. */
		if is.dedupe && missingPayload {
			is.log.Warn().Str("digest", digest.String()).Str("component", "dedupe").
				Msg("global blobstore copy is missing and no copy holds the content, the blob is unavailable")

			return "", nil
		}

		return "", is.cache.DeleteBlob(digest, missingOrigin)
	}

	// The missing origin is the global blobstore payload: rebuild it from this copy, so that the
	// origin, and the content, stay in the blobstore.
	if missingPayload {
		// from the first copy whose content the restore accepts
		if restored, _ := is.restoreGlobalBlobFromCopies(digest, missingOrigin); restored {
			return missingOrigin, nil
		}

		/* With dedupe on, a read resolving an origin holds no lock on the origin's repo, only on
		its own, since the origin is always the payload: a repo copy made the origin could be
		deleted, with its repo, under a surviving repo's read. The record keeps naming the payload,
		and the read is a miss: a client pushes the blob again, which rebuilds the payload, and the
		next read retries the restore. With dedupe off, reads take the blobstore read lock that
		repo deletes exclude (readsNeedBlobstoreLock), so the copy becomes the origin below and
		still serves the content. */
		if is.dedupe {
			is.log.Warn().Str("digest", digest.String()).Str("src", candidate).Str("component", "dedupe").
				Msg("global blobstore copy is missing and could not be restored, the blob is unavailable")

			return "", nil
		}
	}

	if err := is.cache.ReplaceBlob(digest, missingOrigin, candidate); err != nil {
		if errors.Is(err, zerr.ErrCacheConflict) {
			return "", nil
		}

		return "", err
	}

	// missingOrigin is a duplicate now, and still gone from storage
	if err := is.cache.DeleteBlob(digest, missingOrigin); err != nil {
		return "", err
	}

	return candidate, nil
}

// contentCopy returns a tracked copy of digest other than missingOrigin, and not in skip, that
// holds the content, and its size, or "" when there is none. Only its size is checked; a restore
// from it verifies the bytes (see PromoteCandidate).
func (is *ImageStore) contentCopy(digest godigest.Digest, missingOrigin string, skip map[string]bool,
) (string, int64, error) {
	records, err := is.cache.GetAllBlobs(digest)
	if err != nil && !errors.Is(err, zerr.ErrCacheMiss) {
		return "", 0, err
	}

	for _, record := range records {
		candidate := is.cacheRecordPath(record)
		if candidate == "" || path.Clean(candidate) == path.Clean(missingOrigin) || skip[path.Clean(candidate)] {
			continue
		}

		binfo, err := is.storeDriver.Stat(candidate)
		if err != nil {
			if errclass.IsStorageObjectMissing(err) {
				continue
			}

			return "", 0, mapStorageErr(err)
		}

		if lacksContent(digest, binfo.Size()) {
			continue
		}

		return candidate, binfo.Size(), nil
	}

	return "", 0, nil
}

// errPayloadNotOrigin is a restore finding that the cache no longer names the global blobstore
// payload as the origin: a sweep reclaimed it meanwhile, and it is not brought back.
var errPayloadNotOrigin = errors.New("global blobstore copy is no longer the origin")

// errCandidateGone is a restore finding that the repo copy it was to restore from was deleted, or
// emptied, since it was chosen.
var errCandidateGone = errors.New("repo copy to restore the global blobstore copy from is gone")

/*
restoreGlobalBlobFromCopies rebuilds digest's lost global blobstore payload at globalBlobPath from
the first tracked copy whose content the restore accepts, and reports whether it did. A copy the
restore rejects, whose bytes do not match the digest (see PromoteCandidate), is passed over for
the next one: one corrupt copy must not keep the payload from being rebuilt from another, or from
a push's verified upload. So is a copy deleted since it was found. It is false with no error when
no copy is left to try.
*/
func (is *ImageStore) restoreGlobalBlobFromCopies(digest godigest.Digest, globalBlobPath string) (bool, error) {
	rejected := map[string]bool{}

	for {
		candidate, size, err := is.contentCopy(digest, globalBlobPath, rejected)
		if err != nil || candidate == "" {
			return false, err
		}

		err = is.restoreGlobalBlob(digest, globalBlobPath, candidate, size)
		if errors.Is(err, zerr.ErrBadBlob) || errors.Is(err, errCandidateGone) {
			rejected[path.Clean(candidate)] = true

			continue
		}

		return err == nil, err
	}
}

// restoreGlobalBlob rebuilds digest's global blobstore payload at globalBlobPath, which the cache
// still names as the origin but storage has lost, from candidate, a repo copy of size bytes that
// holds the content (locally, a hardlink of the lost payload). It returns nil once the payload is
// back, whole; errPayloadNotOrigin when the cache no longer names the payload; ErrBadBlob when
// candidate's content is rejected; errCandidateGone when candidate no longer holds any; any other
// failure as it is. Each failure is logged.
func (is *ImageStore) restoreGlobalBlob(digest godigest.Digest, globalBlobPath, candidate string, size int64,
) error {
	/* Reads of different repos can find the payload missing at once, under only the blobstore
	read lock. One at a time, a later restore finds the payload an earlier one rebuilt and keeps
	it (see PromoteCandidate), rather than replacing it while that read links a copy from it. */
	is.restoreLock.Lock()
	defer is.restoreLock.Unlock()

	logFailure := func(err error, msg string) error {
		is.log.Error().Err(err).Str("digest", digest.String()).Str("src", candidate).
			Str("dst", globalBlobPath).Str("component", "dedupe").Msg(msg)

		return err
	}

	/* Another restore rebuilt the payload since the caller found it lost: there is nothing left to
	restore, whatever became of candidate. The delete of candidate itself does so, before it removes
	the copy (see restorePayloadBeforeDelete). */
	if restored, err := holdsWholeCopy(is.storeDriver, globalBlobPath, size); err != nil {
		return logFailure(err, "failed to stat the global blobstore copy to restore")
	} else if restored {
		return nil
	}

	/* The candidate's repo uses the digest: recorded as an owner first, which waits for a sweep's
	claim on the digest, while recording the payload below does not. A sweep that finished
	meanwhile deleted the payload's origin record, and the payload is then not brought back. */
	if err := is.ownRestoreCandidate(digest, candidate); err != nil {
		return logFailure(err, "failed to record the repo copy to restore the global blobstore copy from")
	}

	/* With dedupe off, that ownership only fences the restore: no full copy owns the payload then, and
	the restore walk, which drops ownerships, may have passed this copy already. Kept, it would hold
	the payload for good. Released on every way out, a failed restore's too. With dedupe on, the
	copy does own the payload, and its delete drops the ownership. */
	if !is.dedupe {
		defer is.releaseRestoreCandidate(digest, candidate)
	}

	origin, err := is.cache.GetBlob(digest)
	if err != nil && !errors.Is(err, zerr.ErrCacheMiss) {
		return logFailure(err, "failed to look up the origin to restore the global blobstore copy")
	}

	if is.cacheRecordPath(origin) != globalBlobPath {
		is.log.Info().Str("digest", digest.String()).Str("component", "dedupe").
			Msg("global blobstore copy is no longer the origin, not restoring it")

		return errPayloadNotOrigin
	}

	// recorded as present before it is rebuilt: a sweep only ever claims a payload the index records
	if err := is.lifecycle.PutBlobRef(digest, globalBlobPath); err != nil {
		return logFailure(err, "failed to record the global blobstore copy to restore")
	}

	if err := is.storeDriver.EnsureDir(path.Dir(globalBlobPath)); err != nil {
		return logFailure(err, "failed to create the global blobstore directory to restore")
	}

	if err := is.lifecycle.PromoteCandidate(candidate, globalBlobPath, size); err != nil {
		return logFailure(err, "failed to restore the global blobstore copy")
	}

	// the origin must hold all the content, or reads through it would serve a truncated blob
	binfo, err := is.storeDriver.Stat(globalBlobPath)
	if err != nil {
		return logFailure(err, "failed to stat the restored global blobstore copy")
	}

	if binfo.Size() != size {
		return logFailure(zerr.ErrBadBlob, "restored global blobstore copy has the wrong size")
	}

	is.log.Warn().Str("digest", digest.String()).Str("src", candidate).Str("component", "dedupe").
		Msg("restored a missing global blobstore copy from a repo copy")

	return nil
}

/*
ownRestoreCandidate records candidate, if it still holds content, as an owner of digest's payload,
and returns errCandidateGone if it does not. A restore holds only the lock of the repo it serves, not
candidate's, and taking that one too could deadlock with another restore. A delete of candidate
drops its ownership after its copy is gone, under candidateRefLock (see reclaimGlobalBlob). With the
check and the record under one exclusive hold of it, either the copy is found gone and nothing is
recorded, or the drop comes after the record. An owner recorded after the drop would have no copy
left to delete, so nothing would ever drop it, and the payload would never be reclaimed. Recording
first and undoing it if the copy is gone would not do: a push to candidate's repo meanwhile may have
come to rely on that same record.
*/
func (is *ImageStore) ownRestoreCandidate(digest godigest.Digest, candidate string) error {
	is.candidateRefLock.Lock()
	defer is.candidateRefLock.Unlock()

	binfo, err := is.storeDriver.Stat(candidate)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return errCandidateGone
		}

		return mapStorageErr(err)
	}

	// pushed again meanwhile, as a placeholder, which owns the digest already
	if lacksContent(digest, binfo.Size()) {
		return errCandidateGone
	}

	return is.lifecycle.PutBlobRef(digest, candidate)
}

/*
releaseRestoreCandidate drops the ownership ownRestoreCandidate recorded for candidate, if the copy
still holds its own content. The check and the drop are under one exclusive hold of
candidateRefLock: a delete of the copy cannot finish meanwhile (see reclaimGlobalBlob), so no mount
can have put a placeholder, which needs its ownership, in its place. A copy found gone is left to
its delete, and a placeholder keeps its ownership. A failure only keeps the payload longer, so it is
logged and does not fail the read.
*/
func (is *ImageStore) releaseRestoreCandidate(digest godigest.Digest, candidate string) {
	is.candidateRefLock.Lock()
	defer is.candidateRefLock.Unlock()

	binfo, err := is.storeDriver.Stat(candidate)
	if err == nil && !lacksContent(digest, binfo.Size()) {
		err = is.lifecycle.DeleteBlobRef(digest, candidate)
	}

	if err != nil && !errclass.IsStorageObjectMissing(err) {
		is.log.Error().Err(err).Str("digest", digest.String()).Str("path", candidate).Str("component", "dedupe").
			Msg("failed to drop ownership of the restored global blobstore copy")
	}
}

func (is *ImageStore) getCachedBlobPath(digest godigest.Digest) (string, error) {
	if is.isCacheNil() {
		// No cache configured — not a cache-index miss.
		return "", zerr.ErrBlobNotFound
	}

	dstRecord, err := is.cache.GetBlob(digest)
	if err != nil {
		return "", err
	}
	if dstRecord == "" {
		return "", zerr.ErrBlobNotFound
	}

	return is.cacheRecordPath(dstRecord), nil
}

// cacheRecordPath returns the store path for a cache record, which is relative to the root
// directory when the cache stores relative paths. Such a record comes from filepath.Rel, with
// the OS separator, while store paths always use slashes; on Windows the two would otherwise
// never compare equal.
func (is *ImageStore) cacheRecordPath(record string) string {
	if record != "" && is.cache.UsesRelativePaths() {
		return path.Join(is.rootDir, filepath.ToSlash(record))
	}

	return record
}

/*
repairSharedManifest replaces the content of the manifest file at contentPath, which other repos'
copies share, with body: written to a new file in repo's upload dir, then put in place of every
copy by RepairSharedContent. When the global blobstore payload shares the file, it is the repair's
origin and contentPath one of the copies: the origin is replaced last, so that a failure leaves the
payload wrong and the next push repairs every copy again. The caller holds the blobstore's write
lock.
*/
func (is *ImageStore) repairSharedManifest(repo string, digest godigest.Digest, contentPath string, body []byte) error {
	is.log.Warn().Str("file", contentPath).Str("digest", digest.String()).Str("component", "dedupe").
		Msg("repairing a manifest other repos share")

	uploadDir := path.Join(is.rootDir, repo, storageConstants.BlobUploadDir)
	if err := is.storeDriver.EnsureDir(uploadDir); err != nil {
		return err
	}

	tempID, err := guuid.NewV4()
	if err != nil {
		return err
	}

	tempPath := path.Join(uploadDir, tempID.String())

	// the new content is complete before any copy is pointed at it
	nbytes, err := is.storeDriver.WriteFile(tempPath, body)
	if err == nil && nbytes != len(body) {
		err = io.ErrShortWrite
	}

	if err == nil {
		// the payload is canonical: replaced before the other copies, it would read right while they
		// still read wrong, and a push of the digest as a blob, which checks only the payload, would
		// skip the repair
		origin, copies := contentPath, []string{is.BlobPath(storageConstants.GlobalBlobsRepo, digest)}
		if is.storeDriver.SameFile(copies[0], contentPath) {
			origin, copies = copies[0], []string{contentPath}
		}

		if !is.isCacheNil() {
			var cached []string

			cached, err = is.recordedCopies(digest)
			copies = append(copies, cached...)
		}

		if err == nil {
			is.log.Info().Str("origin", origin).Str("digest", digest.String()).Str("component", "dedupe").
				Msg("replacing a shared manifest through its canonical copy")

			err = is.lifecycle.RepairSharedContent(tempPath, origin, copies,
				func() ([]string, error) { return is.repoCopyPaths(digest) })
		}
	}

	if err != nil {
		is.log.Error().Err(err).Str("file", contentPath).Str("component", "dedupe").
			Msg("failed to repair a shared manifest")

		// RepairSharedContent consumes the temp file only once it succeeds
		if derr := is.storeDriver.Delete(tempPath); derr != nil && !errclass.IsStorageObjectMissing(derr) {
			is.log.Error().Err(derr).Str("path", tempPath).Msg("failed to remove a manifest repair temp file")
		}

		return err
	}

	return nil
}

// recordedCopies returns the paths the cache records for digest, which a repair relinks, with
// extra, a copy that may not be recorded yet, added.
func (is *ImageStore) recordedCopies(digest godigest.Digest, extra ...string) ([]string, error) {
	records, err := is.cache.GetAllBlobs(digest)
	if err != nil && !errors.Is(err, zerr.ErrCacheMiss) {
		is.log.Error().Err(err).Str("digest", digest.String()).Str("component", "dedupe").
			Msg("failed to list the copies to repair")

		return nil, err
	}

	copies := make([]string, 0, len(records)+len(extra))
	for _, record := range records {
		copies = append(copies, is.cacheRecordPath(record))
	}

	return append(copies, extra...), nil
}

// repoCopyPaths returns the path digest's copy would have in each repo, for a repair to find
// the copies the cache does not record. A repo holds a digest only at that one path.
func (is *ImageStore) repoCopyPaths(digest godigest.Digest) ([]string, error) {
	repos, err := is.getRepositories()
	if err != nil {
		is.log.Error().Err(err).Str("digest", digest.String()).Str("component", "dedupe").
			Msg("failed to list the repos to look for unrecorded copies in")

		return nil, err
	}

	is.log.Info().Str("digest", digest.String()).Int("repos", len(repos)).Str("component", "dedupe").
		Msg("looking in every repo for copies of shared content the cache does not record")

	paths := make([]string, 0, len(repos))
	for _, repo := range repos {
		paths = append(paths, is.BlobPath(repo, digest))
	}

	return paths, nil
}

// checkDedupeOrigin rejects a dedupe origin before it is linked into a repository: one that is
// empty for a non-empty digest, or, when expectedSize is known (not negative), one of another size.
// copyBlob links first, so checking only its result would leave the rejected content in the
// repository, where a later stat finds it (e.g. a refused mount charged at a smaller recorded size).
// The caller holds the blobstore read lock, and a digest's origin changes only under its write lock,
// so the origin cannot change between this check and the link; the checks after copyBlob stay as a
// guard against a racing writer on a shared backend.
func (is *ImageStore) checkDedupeOrigin(digest godigest.Digest, dstRecord string, expectedSize int64) error {
	binfo, err := is.storeDriver.Stat(dstRecord)
	if err != nil {
		return mapStorageErr(err)
	}

	if lacksContent(digest, binfo.Size()) {
		is.log.Debug().Str("digest", digest.String()).Str("dstRecord", dstRecord).
			Msg("dedupe origin is empty for non-empty digest")

		return zerr.ErrBlobNotFound
	}

	if expectedSize >= 0 && binfo.Size() != expectedSize {
		is.log.Debug().Str("digest", digest.String()).Str("dstRecord", dstRecord).
			Int64("size", binfo.Size()).Int64("expectedSize", expectedSize).
			Msg("dedupe origin size does not match the expected size")

		return zerr.ErrBlobNotFound
	}

	return nil
}

// copyBlob makes blobPath, in repo, a copy of digest linked to dstRecord, the copy holding its
// content, which must still be whole, of expectedSize bytes unless that is negative, once repo
// owns the digest.
func (is *ImageStore) copyBlob(ctx context.Context, repo string, digest godigest.Digest, blobPath, dstRecord string,
	expectedSize int64,
) (int64, error) {
	if err := is.initRepo(ctx, repo); err != nil {
		is.log.Error().Err(err).Str("repository", repo).Msg("failed to initialize an empty repo")

		return -1, err
	}

	// a mount owns the payload before linking to it, as a push does (see DedupeBlob)
	if err := is.lifecycle.PutBlobRef(digest, blobPath); err != nil {
		is.log.Error().Err(err).Str("blobPath", blobPath).Str("component", "dedupe").Msg("failed to own blob")

		return -1, mapStorageErr(err)
	}

	/* Checked again now that repo owns the digest: the caller's check came before, and another
	instance's sweep may have deleted the payload in between. Linked anyway, blobPath would be a
	placeholder of nothing. From here on a sweep keeps the payload. */
	if err := is.checkDedupeOrigin(digest, dstRecord, expectedSize); err != nil {
		return -1, err
	}

	_ = is.storeDriver.EnsureDir(filepath.Dir(blobPath))

	// LinkBlob skips a self-link, which could replace the content copy with a placeholder
	if err := is.lifecycle.LinkBlob(dstRecord, blobPath); err != nil {
		is.log.Error().Err(err).Str("blobPath", blobPath).Str("link", dstRecord).Str("component", "dedupe").
			Msg("failed to link blob")

		return -1, mapStorageErr(err)
	}

	// return original blob with content instead of the deduped one (blobPath)
	binfo, err := is.storeDriver.Stat(dstRecord)
	if err == nil {
		return binfo.Size(), nil
	}

	return -1, mapStorageErr(err)
}

// GetBlobPartial returns a partial stream to read the blob.
// blob selector instead of directly downloading the blob.
func (is *ImageStore) GetBlobPartial(repo string, digest godigest.Digest, mediaType string, from, to int64,
) (io.ReadCloser, int64, int64, error) {
	if err := digest.Validate(); err != nil {
		return nil, -1, -1, err
	}

	defer is.rlockRepoForRead(repo)()

	binfo, err := is.originalBlobInfo(repo, digest)
	if err != nil {
		return nil, -1, -1, err
	}

	end := to

	if to < 0 || to >= binfo.Size() {
		end = binfo.Size() - 1
	}

	blobHandle, err := is.storeDriver.Reader(binfo.Path(), from)
	if err != nil {
		is.log.Error().Err(err).Str("blob", binfo.Path()).Msg("failed to open blob")

		return nil, -1, -1, mapStorageErr(err)
	}

	blobReadCloser, err := newBlobStream(blobHandle, from, end)
	if err != nil {
		is.log.Error().Err(err).Str("blob", binfo.Path()).Msg("failed to open blob stream")

		return nil, -1, -1, err
	}

	// The caller function is responsible for calling Close()
	return blobReadCloser, end - from + 1, binfo.Size(), nil
}

/*
originalBlobInfo returns the FileInfo of the copy holding the blob's content. Where dedupe
leaves placeholders (see blobLifecycle.IsPlaceholder), the cache records which copy holds
the content, and a placeholder is resolved to it.

Unlike CheckBlob, a failed Stat here does not fall back to the cache: Transient
Stat must not be masked by a cache miss. Cache resolution runs only for placeholders;
content copies are expected at blobPath.
*/
func (is *ImageStore) originalBlobInfo(repo string, digest godigest.Digest) (driver.FileInfo, error) {
	blobPath := is.BlobPath(repo, digest)

	binfo, err := is.storeDriver.Stat(blobPath)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			is.log.Debug().Err(err).Str("blob", blobPath).Str("digest", digest.String()).Msg("blob not found")
		} else {
			is.log.Error().Err(err).Str("blob", blobPath).Msg("failed to stat blob")
		}

		return nil, mapStorageErr(err)
	}

	contentPath := blobPath

	if is.lifecycle.IsPlaceholder(digest, binfo) {
		contentPath, err = is.checkCacheBlob(digest)
		if err != nil {
			is.log.Debug().Err(err).Str("digest", digest.String()).Msg("not found in cache")

			return nil, mapStorageErr(err)
		}

		binfo, err = is.storeDriver.Stat(contentPath)
		if err != nil {
			is.log.Error().Err(err).Str("blob", contentPath).Msg("failed to stat blob")

			return nil, mapStorageErr(err)
		}
	}

	// Fail closed whether or not dedupe is enabled: a zero-size copy, or a cache
	// origin that is itself empty, cannot be served for a non-empty digest (HTTP 200
	// with a body that does not match the digest). Prefer ErrBlobNotFound (not
	// MarkMissing — storage found a path) so clients can fall back.
	if lacksContent(digest, binfo.Size()) {
		is.log.Debug().Str("digest", digest.String()).Str("blob", contentPath).
			Msg("content copy is empty for non-empty digest")

		return nil, zerr.ErrBlobNotFound
	}

	return binfo, nil
}

// GetBlob returns a stream to read the blob.
// blob selector instead of directly downloading the blob.
func (is *ImageStore) GetBlob(repo string, digest godigest.Digest, mediaType string) (io.ReadCloser, int64, error) {
	if err := digest.Validate(); err != nil {
		return nil, -1, err
	}

	defer is.rlockRepoForRead(repo)()

	binfo, err := is.originalBlobInfo(repo, digest)
	if err != nil {
		return nil, -1, err
	}

	blobReadCloser, err := is.storeDriver.Reader(binfo.Path(), 0)
	if err != nil {
		is.log.Error().Err(err).Str("blob", binfo.Path()).Msg("failed to open blob")

		return nil, -1, mapStorageErr(err)
	}

	// The caller function is responsible for calling Close()
	return blobReadCloser, binfo.Size(), nil
}

func (is *ImageStore) GetBlobRedirectURL(r *http.Request, repo string, digest godigest.Digest) (string, error) {
	if err := digest.Validate(); err != nil {
		return "", zerr.ErrBadBlobDigest
	}

	return is.lifecycle.RedirectURL(r, func() (string, error) {
		defer is.rlockRepoForRead(repo)()

		binfo, err := is.originalBlobInfo(repo, digest)
		if err != nil {
			return "", err
		}

		return binfo.Path(), nil
	})
}

// GetBlobContent returns blob contents, the caller function MUST lock from outside.
// Should be used for small files(manifests/config blobs).
func (is *ImageStore) GetBlobContent(repo string, digest godigest.Digest) ([]byte, error) {
	if err := digest.Validate(); err != nil {
		return []byte{}, err
	}

	binfo, err := is.originalBlobInfo(repo, digest)
	if err != nil {
		return nil, err
	}

	blobBuf, err := is.storeDriver.ReadFile(binfo.Path())
	if err != nil {
		is.log.Error().Err(err).Str("blob", binfo.Path()).Msg("failed to open blob")

		return nil, mapStorageErr(err)
	}

	return blobBuf, nil
}

// VerifyBlobDigestValue verifies that the blob which is addressed by given digest has a equivalent computed digest.
func (is *ImageStore) VerifyBlobDigestValue(repo string, digest godigest.Digest) error {
	if err := digest.Validate(); err != nil {
		return err
	}

	binfo, err := is.originalBlobInfo(repo, digest)
	if err != nil {
		return err
	}

	blobReadCloser, err := is.storeDriver.Reader(binfo.Path(), 0)
	if err != nil {
		return mapStorageErr(err)
	}

	defer blobReadCloser.Close()

	// compute its real digest
	computedDigest, err := godigest.FromReader(blobReadCloser)
	if err != nil {
		return err
	}

	// if the computed digest is different than the blob name(its initial digest) then the blob has been corrupted.
	if computedDigest != digest {
		return zerr.ErrBadBlobDigest
	}

	return nil
}

func (is *ImageStore) GetReferrers(repo string, gdigest godigest.Digest, artifactTypes []string,
) (ispec.Index, error) {
	defer is.rlockRepoForRead(repo)()

	return common.GetReferrers(is, repo, gdigest, artifactTypes, is.log)
}

// GetIndexContent returns index.json contents, the caller function MUST lock from outside.
func (is *ImageStore) GetIndexContent(repo string) ([]byte, error) {
	dir := path.Join(is.rootDir, repo)

	buf, err := is.storeDriver.ReadFile(path.Join(dir, ispec.ImageIndexFile))
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			is.log.Error().Err(err).Str("dir", dir).Msg("failed to read index.json")

			return []byte{}, errclass.Wrap(zerr.ErrRepoNotFound, err)
		}

		is.log.Error().Err(err).Str("dir", dir).Msg("failed to read index.json")

		return []byte{}, err
	}

	return buf, nil
}

func (is *ImageStore) StatIndex(repo string) (bool, int64, time.Time, error) {
	repoIndexPath := path.Join(is.rootDir, repo, ispec.ImageIndexFile)

	fileInfo, err := is.storeDriver.Stat(repoIndexPath)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			is.log.Error().Err(err).Str("indexFile", repoIndexPath).Msg("failed to stat index.json")

			return false, 0, time.Time{}, zerr.ErrRepoNotFound
		}

		is.log.Error().Err(err).Str("indexFile", repoIndexPath).Msg("failed to read index.json")

		return false, 0, time.Time{}, err
	}

	return true, fileInfo.Size(), fileInfo.ModTime(), nil
}

func (is *ImageStore) PutIndexContent(repo string, index ispec.Index) error {
	dir := path.Join(is.rootDir, repo)

	indexPath := path.Join(dir, ispec.ImageIndexFile)

	buf, err := json.Marshal(index)
	if err != nil {
		is.log.Error().Err(err).Str("file", indexPath).Msg("failed to marshal JSON")

		return err
	}

	// Write to a unique file under .uploads, then move it into place. Stale files
	// are picked up by the same blob-upload GC path as ordinary uploads.
	if err := is.writeFileViaStaging(repo, indexPath, buf); err != nil {
		is.log.Error().Err(err).Str("file", indexPath).Msg("failed to replace index.json")

		return err
	}

	return nil
}

// writeFileViaStaging writes content to a unique upload path before moving it
// into place. This prevents a failed replacement from truncating the existing
// destination and cleans up the temporary object on every failure path.
func (is *ImageStore) writeFileViaStaging(repo, destination string, content []byte) error {
	stagingUUID, err := guuid.NewV4()
	if err != nil {
		return err
	}

	stagingPath := is.BlobUploadPath(repo, stagingUUID.String())
	cleanup := true
	defer func() {
		if cleanup {
			_ = is.storeDriver.Delete(stagingPath)
		}
	}()

	nbytes, err := is.storeDriver.WriteFile(stagingPath, content)
	if err != nil {
		return err
	}

	if nbytes != len(content) {
		return io.ErrShortWrite
	}

	moveErr := is.storeDriver.Move(stagingPath, destination)
	if moveErr != nil {
		// A move that landed but could not be made durable is not complete: reading
		// the destination back would confirm the bytes while the rename is still in
		// the page cache, and the acknowledged write would be lost on a crash.
		if errclass.IsStorageNotDurable(moveErr) {
			return moveErr
		}

		// Object-store drivers may implement Move as copy-then-delete. If the
		// copy succeeded but deleting the staging object failed, the destination
		// already contains the requested content and the write is complete.
		storedContent, readErr := is.storeDriver.ReadFile(destination)
		if readErr == nil && slices.Equal(storedContent, content) {
			is.log.Warn().Err(moveErr).Str("file", destination).
				Msg("staged write committed despite move error")

			return nil
		}

		return moveErr
	}

	cleanup = false

	return nil
}

// DeleteBlob removes the blob from the repository.
func (is *ImageStore) DeleteBlob(repo string, digest godigest.Digest) error {
	if err := digest.Validate(); err != nil {
		return err
	}

	// deleting a blob can reclaim its global blobstore copy
	defer is.lockBlobstoreAndRepo(repo)()

	return is.deleteBlob(repo, digest)
}

/*
CleanupRepo removes blobs from the repository. Repository-level removal lives in
RemoveIdleRepository, so that every path that deletes a repo directory goes through
the same idle checks.
The caller function MUST lock from outside.
*/
func (is *ImageStore) CleanupRepo(repo string, blobs []godigest.Digest) (int, error) {
	count := 0

	for _, digest := range blobs {
		is.log.Debug().Str("repository", repo).
			Str("digest", digest.String()).Msg("perform GC on blob")

		// unconditional delete: GC has already filtered blobs down to known orphans (it computed the
		// referenced set and re-derives it under this repo's write lock), so no re-check is needed here.
		err := is.deleteBlobChecked(repo, digest, func() (bool, error) { return false, nil })
		if err == nil {
			count++

			continue
		}

		switch {
		case errors.Is(err, zerr.ErrBlobNotFound):
			is.log.Info().Str("repository", repo).Str("digest", digest.String()).
				Msg("blob already absent during GC, skipping")

			count++
		default:
			is.log.Error().Err(err).Str("repository", repo).Str("digest", digest.String()).Msg("failed to delete blob")

			return count, err
		}
	}

	// finally update metrics
	is.lifecycle.UpdateStorageUsage(repo)

	return count, nil
}

/*
RemoveIdleRepository removes a repository's layout once the repository holds no manifests and no
blob upload is in progress. Any blobs still present are unreferenced by definition (the index is
empty), so those older than maxBlobAge are deleted first; the layout is removed only if no blobs
remain afterwards. A zero maxBlobAge reclaims a repo emptied by manifest deletes immediately,
while GC passes its configured delay so recently uploaded blobs keep their grace period.

Only the layout is touched here: callers that also track the repository elsewhere (such as a meta
record counting towards storage.maxRepos) are expected to drop that state themselves when this
returns true, so the repo stops existing everywhere at once.

The caller function MUST lock from outside.

Returns true when the layout was removed.
*/
func (is *ImageStore) RemoveIdleRepository(repo string, maxBlobAge time.Duration) (bool, error) {
	dir := path.Join(is.rootDir, repo)

	// Do not gate on DirExists: it collapses Transient/Permanent Stat into a silent
	// skip. GetIndex maps Missing → ErrRepoNotFound and preserves outages.
	index, err := common.GetIndex(is, repo, is.log)
	if err != nil {
		if errors.Is(err, zerr.ErrRepoNotFound) {
			return is.finishInterruptedLayoutPrune(repo, dir)
		}

		return false, err
	}

	if len(index.Manifests) > 0 {
		return false, nil
	}

	blobUploads, err := is.ListBlobUploads(repo)
	if err != nil {
		return false, err
	}

	if len(blobUploads) > 0 {
		return false, nil
	}

	blobs, err := is.GetAllBlobs(repo)
	if err != nil {
		return false, err
	}

	for _, digest := range blobs {
		if maxBlobAge > 0 {
			_, _, modtime, err := is.StatBlobEntry(repo, digest)
			if errors.Is(err, zerr.ErrBadBlob) {
				// Directory under blobs/<alg>/, not a blob file.
				continue
			}

			if err != nil {
				return false, err
			}

			if modtime.Add(maxBlobAge).After(time.Now()) {
				// too young: leave the blob and the repo in place
				continue
			}
		}

		// unconditional delete: the index is empty, so no blob is referenced
		if err := is.deleteBlobChecked(repo, digest, func() (bool, error) { return false, nil }); err != nil {
			return false, err
		}
	}

	// fail closed on partial sweeps and eventually-consistent listings. GetAllBlobs
	// is List+Validate only, so digest-shaped directories may still appear; count only
	// real blob files (Stat is limited to this idle-removal path).
	blobs, err = is.GetAllBlobs(repo)
	if err != nil {
		return false, err
	}

	remaining, err := is.countBlobFiles(repo, blobs)
	if err != nil {
		return false, err
	}

	if remaining > 0 {
		return false, nil
	}

	// Chunk copies and commits are in progress before the bytes are a listed
	// object. Drivers that keep an open multipart upload off the object listing
	// report no uploads for that whole window. Layout removal may still delete
	// the directory when it is empty, and blockIfIdle also covers nested paths
	// whose uploads would previously have been wiped by a recursive delete.
	release, idle := is.uploads.blockIfIdle(dir)
	if !idle {
		return false, nil
	}
	defer release()

	// A commit can finish and clear its in-progress count after the list above
	// without taking the store lock. The object is listed now.
	blobUploads, err = is.ListBlobUploads(repo)
	if err != nil {
		return false, err
	}

	if len(blobUploads) > 0 {
		return false, nil
	}

	is.log.Info().Str("repository", repo).Msg("removing idle repo")

	if err := is.pruneRepositoryLayout(repo); err != nil {
		is.log.Error().Err(err).Str("repository", repo).Msg("failed to remove repo")

		return false, err
	}

	// finally update metrics
	is.lifecycle.UpdateStorageUsage(repo)

	return true, nil
}

// listMissingAsEmpty lists dir. A missing path is an empty listing, not an error.
func (is *ImageStore) listMissingAsEmpty(dir string) ([]string, error) {
	entries, err := is.storeDriver.List(dir)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return nil, nil
		}

		return nil, err
	}

	return entries, nil
}

// deletePathIfPresent deletes path and treats a missing object as success.
// Use only for paths that cannot be nested repositories (empty dirs, .uploads, .sync).
func (is *ImageStore) deletePathIfPresent(pathName string) error {
	err := is.storeDriver.Delete(pathName)
	if err != nil && !errclass.IsStorageObjectMissing(err) {
		return err
	}

	return nil
}

// deleteFileIfPresent deletes path when it is a regular object. A directory is left
// alone so a legacy nested tree at a layout path is not wiped by RemoveAll.
func (is *ImageStore) deleteFileIfPresent(pathName string) error {
	fileInfo, err := is.storeDriver.Stat(pathName)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return nil
		}

		return err
	}

	if fileInfo.IsDir() {
		is.log.Info().Str("path", pathName).
			Msg("left directory at layout path")

		return nil
	}

	return is.deletePathIfPresent(pathName)
}

// countBlobFiles counts digests whose BlobPath is a regular object. Digest-shaped
// directories under blobs/<alg>/ are ignored. Used on the idle-removal path only.
func (is *ImageStore) countBlobFiles(repo string, digests []godigest.Digest) (int, error) {
	remaining := 0

	for _, digest := range digests {
		_, _, _, err := is.StatBlobEntry(repo, digest)
		if err == nil {
			remaining++

			continue
		}

		if errors.Is(err, zerr.ErrBadBlob) || errors.Is(err, zerr.ErrBlobNotFound) ||
			errclass.IsStorageObjectMissing(err) {
			continue
		}

		return 0, err
	}

	return remaining, nil
}

// pruneEmptyBlobDirs removes empty blobs/<alg>/ directories after blob files have been
// deleted. Only algorithm names are considered (same filter as GetAllBlobs). A
// non-empty algorithm directory is left in place so Delete cannot wipe nested paths.
func (is *ImageStore) pruneEmptyBlobDirs(repo string) error {
	blobsDir := path.Join(is.rootDir, repo, ispec.ImageBlobsDir)

	entries, err := is.listMissingAsEmpty(blobsDir)
	if err != nil {
		return err
	}

	for _, algorithmPath := range entries {
		algorithm := godigest.Algorithm(path.Base(algorithmPath))
		if !algorithm.Available() {
			continue
		}

		digestPaths, err := is.listMissingAsEmpty(algorithmPath)
		if err != nil {
			return err
		}

		if len(digestPaths) > 0 {
			continue
		}

		if err := is.deletePathIfPresent(algorithmPath); err != nil {
			return err
		}
	}

	entries, err = is.listMissingAsEmpty(blobsDir)
	if err != nil {
		return err
	}

	if len(entries) == 0 {
		return is.deletePathIfPresent(blobsDir)
	}

	return nil
}

// pruneRepositoryLayout deletes this repository's OCI layout entries without removing
// nested repositories that share the same directory tree. The repository directory is
// removed only when it is empty afterwards.
//
// Sidecar layout files are deleted last (oci-layout, then index.json) so ValidateRepo
// can still discover the repo during blob/upload cleanup. index.json is last so a
// mid-flight failure remains retryable via GetIndex. If both markers are already gone,
// finishInterruptedLayoutPrune resumes this cleanup so DeleteRepoMeta can still run.
func (is *ImageStore) pruneRepositoryLayout(repo string) error {
	dir := path.Join(is.rootDir, repo)

	if err := is.pruneEmptyBlobDirs(repo); err != nil {
		return err
	}

	// .uploads and .sync cannot be repository name components (a component cannot
	// start with '.'), so deleting them cannot wipe a nested repository.
	for _, name := range []string{storageConstants.BlobUploadDir, syncConstants.SyncBlobUploadDir} {
		if err := is.deletePathIfPresent(path.Join(dir, name)); err != nil {
			return err
		}
	}

	if err := is.deleteFileIfPresent(path.Join(dir, ispec.ImageLayoutFile)); err != nil {
		return err
	}

	if err := is.deleteFileIfPresent(path.Join(dir, ispec.ImageIndexFile)); err != nil {
		return err
	}

	entries, err := is.listMissingAsEmpty(dir)
	if err != nil {
		return err
	}

	/* not a recursive delete: a nested repo's InitRepo, and with dedupe off its manifest push,
	take neither this repo's lock nor the blobstore's write lock that the cleanup holds, so the
	nested repo can be created and published after the listing above, and a recursive delete
	would erase it. RemoveEmptyDir leaves a directory that is no longer empty alone, and remote
	drivers have no directory objects to remove. */
	if len(entries) == 0 {
		return is.storeDriver.RemoveEmptyDir(dir)
	}

	is.log.Info().Str("repository", repo).Int("remaining", len(entries)).
		Msg("left repository directory in place for nested repositories")

	return nil
}

// PruneEmptyNamespaces removes empty namespace directories below the store root at startup.
// pruneRepositoryLayout removes an emptied repository directory but leaves its parent
// namespace directory (for user/foo it leaves user/), and this pass removes those empty
// parents.
func (is *ImageStore) PruneEmptyNamespaces() {
	is.pruneEmptyNamespaceDir(filepath.Clean(is.rootDir), true)
}

// pruneEmptyNamespaceDir visits children before attempting to remove their parent.
func (is *ImageStore) pruneEmptyNamespaceDir(dir string, preserveRoot bool) {
	children, err := is.storeDriver.ListSubDirs(dir)
	if err != nil {
		if !errclass.IsStorageObjectMissing(err) {
			is.log.Error().Err(err).Str("dir", dir).Msg("failed to list namespace directories")
		}

		return
	}

	for _, child := range children {
		name := filepath.Base(child)
		if !isReservedLayoutComponent(name) && zreg.FullNameRegexp.MatchString(name) {
			is.pruneEmptyNamespaceDir(child, false)
		}
	}

	if preserveRoot {
		return
	}

	if err := is.storeDriver.RemoveEmptyDir(dir); err != nil {
		is.log.Error().Err(err).Str("dir", dir).Msg("failed to remove empty namespace directory")
	}
}

// finishInterruptedLayoutPrune resumes pruneRepositoryLayout after a mid-flight
// failure that already removed index.json. Both oci-layout and index.json must be
// gone (the intentional end of prune) and the repository directory must still
// exist; otherwise this is a no-op like a never-created repo.
//
// FullBlobUpload stages under .uploads before creating layout markers, so this
// path uses the same idle gates as RemoveIdleRepository and must not delete an
// in-flight monolithic upload.
func (is *ImageStore) finishInterruptedLayoutPrune(repo, dir string) (bool, error) {
	_, dirErr := is.storeDriver.Stat(dir)
	if errclass.IsStorageObjectMissing(dirErr) {
		return false, nil
	}

	if dirErr != nil {
		return false, dirErr
	}

	_, layoutErr := is.storeDriver.Stat(path.Join(dir, ispec.ImageLayoutFile))
	if layoutErr == nil {
		// Index missing but oci-layout still present: not the post-marker prune
		// window (for example an accidental index-only loss). Keep the historical
		// no-op so we do not strip layout from a still-marked tree.
		return false, nil
	}

	if !errclass.IsStorageObjectMissing(layoutErr) {
		return false, layoutErr
	}

	release, idle := is.uploads.blockIfIdle(dir)
	if !idle {
		return false, nil
	}
	defer release()

	blobUploads, err := is.ListBlobUploads(repo)
	if err != nil {
		return false, err
	}

	if len(blobUploads) > 0 {
		return false, nil
	}

	if err := is.pruneRepositoryLayout(repo); err != nil {
		return false, err
	}

	return true, nil
}

func (is *ImageStore) deleteBlob(repo string, digest godigest.Digest) error {
	return is.deleteBlobChecked(repo, digest, func() (bool, error) {
		return common.IsBlobReferenced(is, repo, digest, is.log)
	})
}

// deleteBlobChecked removes the blob unless isReferenced reports it as still in use; the batch-delete
// caller (GC's CleanupRepo) passes an always-false predicate since it has already filtered to known
// orphans, while the single-blob DeleteBlob path passes its own IsBlobReferenced check. A non-nil error
// from isReferenced aborts the delete (fail closed) rather than treating the blob as unreferenced.
func (is *ImageStore) deleteBlobChecked(repo string, digest godigest.Digest, isReferenced func() (bool, error),
) (deleteErr error) {
	// once repo's copy is gone, the global blobstore copy may be too
	defer func() {
		if deleteErr == nil {
			is.reclaimGlobalBlob(digest, is.BlobPath(repo, digest))
		}
	}()

	blobPath := is.BlobPath(repo, digest)

	binfo, err := is.storeDriver.Stat(blobPath)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			// A copy that has gone may still be the cache origin, after a hand-off that moved its
			// content but could not publish the new origin. checkCacheBlob replaces such an origin
			// with a copy that holds the content.
			if !is.isCacheNil() {
				_, _ = is.checkCacheBlob(digest)
			}

			return mapStorageErr(err)
		}

		is.log.Error().Err(err).Str("blob", blobPath).Msg("failed to stat blob")

		return mapStorageErr(err)
	}

	// Never Delete a directory: local Delete is RemoveAll and would wipe nested
	// content under blobs/<alg>/<digest>/.
	if binfo.IsDir() {
		is.log.Warn().Str("repository", repo).Str("digest", digest.String()).Str("blobPath", blobPath).
			Msg("skipping delete of directory at blob path")

		return nil
	}

	// first check if this blob is not currently in use
	referenced, err := isReferenced()
	if err != nil {
		return err
	}

	if referenced {
		return zerr.ErrBlobReferenced
	}

	if !is.isCacheNil() {
		dstRecord, err := is.cache.GetBlob(digest)
		if err != nil && !errors.Is(err, zerr.ErrCacheMiss) {
			is.log.Error().Err(err).Str("blobPath", dstRecord).Str("component", "dedupe").
				Msg("failed to lookup blob record")

			return err
		}

		// Cache miss: this blob may be the only content copy backing placeholders
		// elsewhere. Defer until the startup walk has rebuilt the cache; GC retries later.
		if dstRecord == "" && is.deleteMustWaitForWalk(binfo) {
			is.log.Warn().Str("digest", digest.String()).Str("blobPath", blobPath).Str("component", "dedupe").
				Msg("no cache record for content blob while dedupe rebuild is still running, deferring delete")

			return zerr.ErrDedupeRebuildInProgress
		}

		removedFrom := false

		payloadOrigin, err := is.restorePayloadBeforeDelete(digest, dstRecord, blobPath, binfo)
		if err != nil {
			return err
		}

		holdsOrigin := is.cacheRecordPath(dstRecord) == blobPath
		if !holdsOrigin && !payloadOrigin && dstRecord != "" && binfo.Size() > 0 {
			/* The cache names another copy as the origin. If that copy has lost the content, for
			instance after a hand-off whose cache update failed, this copy may be the only one
			holding it, and deleting it as a duplicate would lose the content for good. */
			holdsOrigin, err = is.originLostContent(digest, is.cacheRecordPath(dstRecord))
			if err != nil {
				return err
			}
		}

		if holdsOrigin {
			/* This copy holds the origin's content. Hand it to another copy and make that copy
			the origin before forgetting this one: in that order, a failure at any step leaves the
			cache naming a copy that holds the content, so a retry starts over rather than deleting
			the only content copy as an ordinary duplicate. */
			removedFrom, err = is.handOffOrigin(digest, blobPath, binfo)
			if err != nil {
				is.log.Error().Err(err).Str("blobPath", blobPath).Str("component", "dedupe").
					Msg("failed to hand off blob content to another copy")

				return err
			}
		}

		if ok := is.cache.HasBlob(digest, blobPath); ok {
			if err := is.cache.DeleteBlob(digest, blobPath); err != nil {
				is.log.Error().Err(err).Str("digest", digest.String()).Str("blobPath", blobPath).
					Msg("failed to remove blob path from cache")

				return err
			}
		}

		// a copy the hand-off did not remove is deleted below
		if removedFrom {
			return nil
		}
	}

	// No cache (dedupe off): leftover placeholders are refilled by the restore
	// walk; until it completes this blob may be their only content copy.
	if is.isCacheNil() && is.deleteMustWaitForWalk(binfo) {
		is.log.Warn().Str("digest", digest.String()).Str("blobPath", blobPath).Str("component", "dedupe").
			Msg("content blob delete requested before dedupe restore walk finished, deferring delete")

		return zerr.ErrDedupeRebuildInProgress
	}

	if err := is.storeDriver.Delete(blobPath); err != nil {
		if errclass.IsStorageObjectMissing(err) {
			is.log.Warn().Str("repository", repo).Str("digest", digest.String()).
				Str("blobPath", blobPath).Msg("blob already removed from storage, skipping")

			return nil
		}

		is.log.Error().Err(err).Str("blobPath", blobPath).Msg("failed to remove blob path")

		return err
	}

	return nil
}

/*
restorePayloadBeforeDelete reports whether dstRecord, the origin the cache names for digest, is
the global blobstore payload with dedupe on, and when it is, makes sure the payload holds the
content before blobPath's copy, described by binfo, is deleted. Reads of other repos rely on the
payload staying the origin without locking the origin's repo (see replaceMissingOrigin). If it has
lost the content while this copy holds it, the delete's hand-off would drop the payload's record
and make a repo copy the origin. The payload is rebuilt from this copy instead, which leaves the
copy an ordinary duplicate; if that fails, the delete is deferred with a transient error, and a
later one retries. With dedupe off, reads take the blobstore read lock that repo deletes exclude,
so there the hand-off still serves.
*/
func (is *ImageStore) restorePayloadBeforeDelete(digest godigest.Digest, dstRecord, blobPath string,
	binfo driver.FileInfo,
) (bool, error) {
	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

	if !is.dedupe || dstRecord == "" || path.Clean(is.cacheRecordPath(dstRecord)) != path.Clean(globalBlobPath) ||
		path.Clean(blobPath) == path.Clean(globalBlobPath) {
		return false, nil
	}

	// a copy without content has nothing to rebuild the payload from, and nothing to lose
	if lacksContent(digest, binfo.Size()) {
		return true, nil
	}

	lost, err := is.originLostContent(digest, globalBlobPath)
	if err != nil {
		return true, err
	}

	if !lost {
		return true, nil
	}

	err = is.restoreGlobalBlob(digest, globalBlobPath, blobPath, binfo.Size())

	// content that does not match the digest is no copy of it: deleting it loses nothing
	if errors.Is(err, zerr.ErrBadBlob) {
		is.log.Warn().Str("digest", digest.String()).Str("blobPath", blobPath).Str("component", "dedupe").
			Msg("copy to delete does not match its digest, deleting it without restoring the global blobstore copy")

		return true, nil
	}

	if err != nil {
		is.log.Warn().Err(err).Str("digest", digest.String()).Str("blobPath", blobPath).Str("component", "dedupe").
			Msg("global blobstore copy is missing and could not be restored, deferring delete of a copy holding the content")

		return true, fmt.Errorf("%w: failed to restore the global blobstore copy of %s before deleting %s: %w",
			zerr.ErrStorageTransient, digest, blobPath, err)
	}

	return true, nil
}

// reclaimGlobalBlob runs once repoPath's copy of digest is gone: it drops that copy's ownership
// of the global blobstore payload, and deletes the payload, with its cache record, if it is to go
// now (see blobLifecycle.DeleteBlobRef and ShouldDeleteGlobalBlob; remotely the reclaim sweep deletes
// it later). The repo copy is gone either way, so a failure here is logged rather than failing
// that delete: the payload stays, unused, until a later push links it again or a later delete
// or sweep reclaims it.
func (is *ImageStore) reclaimGlobalBlob(digest godigest.Digest, repoPath string) {
	// not while a restore is recording this copy as an owner (see ownRestoreCandidate)
	is.candidateRefLock.RLock()
	err := is.lifecycle.DeleteBlobRef(digest, repoPath)
	is.candidateRefLock.RUnlock()

	// a reference left behind on failure only keeps the payload, it never loses one
	if err != nil {
		is.log.Error().Err(err).Str("blobPath", repoPath).Str("component", "dedupe").
			Msg("failed to drop ownership of the global blobstore copy")

		return
	}

	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

	unused, err := is.lifecycle.ShouldDeleteGlobalBlob(globalBlobPath, digest, func(digest godigest.Digest) (bool, error) {
		return is.globalBlobReferencedInCache(digest, globalBlobPath)
	})
	if err != nil {
		is.log.Error().Err(err).Str("blobPath", globalBlobPath).Str("component", "dedupe").
			Msg("failed to check whether the global blobstore copy is still used")

		return
	}

	if !unused {
		return
	}

	// the file first: a record left behind names a missing origin, which the write paths heal
	if err := is.storeDriver.Delete(globalBlobPath); err != nil && !errclass.IsStorageObjectMissing(err) {
		is.log.Error().Err(err).Str("blobPath", globalBlobPath).Str("component", "dedupe").
			Msg("failed to delete unused global blobstore copy")

		return
	}

	if !is.isCacheNil() {
		if err := is.cache.DeleteBlob(digest, globalBlobPath); err != nil {
			is.log.Error().Err(err).Str("blobPath", globalBlobPath).Str("component", "dedupe").
				Msg("failed to remove the global blobstore copy from the cache")
		}
	}
}

/*
ReclaimGlobalBlobs deletes the global blobstore payloads no repo has owned for at least delay.
Only remote stores defer that to this sweep; see blobLifecycle.ReclaimGlobalBlobs.

It waits for the reference index to be rebuilt. The migration marker lives in storage and
outlives the cache, so after the cache is lost or replaced the upgrade pass is skipped and the
index knows only what has been pushed since. A push of a digest older placeholders still read
would record just its own repo, and once that copy was deleted, a sweep would delete the
payload from under them. The dedupe walk records every placeholder, after which the index is
whole again.

The gate is per process: it does not cover a cache that is flushed or replaced while instances
sharing it keep running, since an instance whose walk finished before then would go on
sweeping. Follow-up: keep the readiness in the cache itself, as an epoch the walk takes when it
starts and marks rebuilt when it finishes, unless the epoch changed meanwhile, so that losing
the cache stops every instance's sweep at once. That would also spare an ordinary restart the
wait for the walk.
*/
func (is *ImageStore) ReclaimGlobalBlobs(ctx context.Context, delay time.Duration) error {
	if !is.blobRefsRebuilt.Load() {
		is.log.Debug().Msg("skipping global blob reclaim until the dedupe walk has rebuilt the reference index")

		return nil
	}

	return is.lifecycle.ReclaimGlobalBlobs(ctx, delay)
}

// globalBlobReferencedInCache reports whether the cache records any copy of digest other than
// the global blobstore's own. Without a cache nothing can be known, so it reports a use, and
// the copy is kept.
func (is *ImageStore) globalBlobReferencedInCache(digest godigest.Digest, globalBlobPath string) (bool, error) {
	if is.isCacheNil() {
		return true, nil
	}

	records, err := is.cache.GetAllBlobs(digest)
	if err != nil {
		if errors.Is(err, zerr.ErrCacheMiss) {
			return false, nil
		}

		return false, err
	}

	for _, record := range records {
		if is.cacheRecordPath(record) != globalBlobPath {
			return true, nil
		}
	}

	return false, nil
}

// lacksContent reports whether a copy of digest that is size bytes long cannot hold its content:
// it is empty, and the digest is not the empty one. Whatever the driver, such a copy is never
// served and never used as a dedupe origin.
func lacksContent(digest godigest.Digest, size int64) bool {
	return size == 0 && !isEmptyContentDigest(digest)
}

// originLostContent reports whether originPath, the copy the cache names as the origin, no
// longer holds the content: it is missing, or zero-size for a digest that is not the empty one.
func (is *ImageStore) originLostContent(digest godigest.Digest, originPath string) (bool, error) {
	binfo, err := is.storeDriver.Stat(originPath)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return true, nil
		}

		return false, err
	}

	return lacksContent(digest, binfo.Size()), nil
}

// handOffOrigin hands the content of fromPath, which holds the origin's content and is about to
// be deleted, to another copy the cache records, and makes that copy the origin. A copy storage confirms is
// missing is dropped from the cache and the next one tried, so that one lost copy cannot block
// the delete for good. It reports whether the hand-off removed fromPath; with no other copy, it
// did not. The origin is changed only if it is still the one just read; if another writer changed
// it in between, ErrCacheConflict is returned and the caller starts over, unless the hand-off
// has already moved the content: then toPath is the only copy of it this node knows of, and it
// is recorded in the cache whatever the record says now.
func (is *ImageStore) handOffOrigin(digest godigest.Digest, fromPath string, fromInfo driver.FileInfo,
) (bool, error) {
	records, err := is.cache.GetAllBlobs(digest)
	if err != nil && !errors.Is(err, zerr.ErrCacheMiss) {
		return false, err
	}

	for _, record := range records {
		toPath := is.cacheRecordPath(record)
		if toPath == "" || path.Clean(toPath) == path.Clean(fromPath) {
			continue
		}

		removedFrom, err := is.lifecycle.HandOffContent(digest, fromPath, fromInfo.Size(), toPath)
		if err != nil {
			if !errclass.IsStorageObjectMissing(err) {
				return false, err
			}

			is.log.Warn().Str("candidate", toPath).Str("component", "dedupe").
				Msg("copy missing from storage, dropping it from the cache")

			if err := is.cache.DeleteBlob(digest, toPath); err != nil {
				return false, err
			}

			continue
		}

		// toPath now holds the content, so a failure from here on cannot lose it
		err = is.moveOrigin(digest, toPath)
		if errors.Is(err, zerr.ErrCacheConflict) && removedFrom {
			is.log.Warn().Str("from", fromPath).Str("to", toPath).Str("component", "dedupe").
				Msg("blob record changed during the hand-off, recording the copy that holds the content")

			err = is.recordContentCopy(digest, toPath)
		}

		return removedFrom, err
	}

	return false, nil
}

// recordContentCopy makes sure the cache leads to blobPath, which holds digest's content, after
// another writer changed the record while this node moved the content there: typically a delete
// of blobPath's previous, empty copy on another node, which dropped blobPath from the record.
// If the record still names a copy that holds content, blobPath is added as a copy of it; if it
// names a copy without content, or there is no record, blobPath becomes the origin.
func (is *ImageStore) recordContentCopy(digest godigest.Digest, blobPath string) error {
	record, err := is.cache.GetBlob(digest)
	if err != nil && !errors.Is(err, zerr.ErrCacheMiss) {
		return err
	}

	if record != "" {
		lost, err := is.originLostContent(digest, is.cacheRecordPath(record))
		if err != nil {
			return err
		}

		if !lost {
			err := is.cache.PutDuplicate(digest, blobPath)
			if err == nil || !errors.Is(err, zerr.ErrCacheMiss) {
				return err
			}
		}
	}

	return is.cache.SetOrigin(digest, blobPath)
}

// moveOrigin makes toPath the cache origin of digest, replacing the origin read from the cache
// now. Only a write that finds the origin unchanged goes through.
func (is *ImageStore) moveOrigin(digest godigest.Digest, toPath string) error {
	record, err := is.cache.GetBlob(digest)
	if err != nil {
		if errors.Is(err, zerr.ErrCacheMiss) {
			return zerr.ErrCacheConflict
		}

		return err
	}

	origin := is.cacheRecordPath(record)
	if path.Clean(origin) == path.Clean(toPath) {
		return nil
	}

	return is.cache.ReplaceBlob(digest, origin, toPath)
}

// deleteMustWaitForWalk reports whether deleting the content copy described by binfo has to
// wait for the dedupe walk: on storage where a delete can destroy content other copies still
// rely on, until the walk has recorded every blob, the cache cannot tell whether it does.
func (is *ImageStore) deleteMustWaitForWalk(binfo driver.FileInfo) bool {
	return is.lifecycle.DeletesCanDestroySharedContent() && binfo.Size() > 0 && !is.dedupeRebuildDone.Load()
}

func getBlobDigest(imgStore *ImageStore, path string, digestAlgorithm godigest.Algorithm,
) (godigest.Digest, error) {
	fileReader, err := imgStore.storeDriver.Reader(path, 0)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return "", zerr.ErrUploadNotFound
		}

		return "", mapStorageErr(err)
	}

	defer fileReader.Close()

	digest, err := digestAlgorithm.FromReader(fileReader)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return "", zerr.ErrUploadNotFound
		}

		return "", mapStorageErr(err)
	}

	return digest, nil
}

func (is *ImageStore) GetAllBlobs(repo string) ([]godigest.Digest, error) {
	blobsDir := path.Join(is.rootDir, repo, ispec.ImageBlobsDir)

	ret := []godigest.Digest{}

	algorithmPaths, err := is.storeDriver.List(blobsDir)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			is.log.Debug().Str("directory", blobsDir).Msg("empty blobs directory")

			return ret, nil
		}

		return ret, err
	}

	for _, algorithmPath := range algorithmPaths {
		algorithm := godigest.Algorithm(path.Base(algorithmPath))

		if !algorithm.Available() {
			continue
		}

		digestPaths, err := is.storeDriver.List(algorithmPath)
		if err != nil {
			// Parent List already returned this algorithm directory. A nested miss is
			// not an empty blob store: on remote backends (S3/GCS/Azure) an empty or
			// concurrently emptied prefix often surfaces as PathNotFound/Missing; a
			// local TOCTOU delete between the two Lists can too. GC treats GetAllBlobs
			// Missing as empty inventory and would prune live index rows. Fail closed
			// as Transient without re-listing blobs/: unlike confirmEmptyStore, an
			// emptied parent here must not become an empty inventory.
			if errclass.IsStorageObjectMissing(err) {
				return []godigest.Digest{}, incompleteListingErr("listing", algorithmPath, err)
			}

			return []godigest.Digest{}, err
		}

		for _, file := range digestPaths {
			// List+Validate only: no per-entry Stat (remote GC inventories are hot).
			// Digest-shaped directories under blobs/<alg>/ may still appear; StatBlobEntry
			// and deleteBlobChecked refuse to treat them as blob files.
			digest := godigest.NewDigestFromEncoded(algorithm, filepath.Base(file))
			if err := digest.Validate(); err != nil {
				is.log.Warn().Err(err).Str("repository", repo).Str("path", file).
					Msg("skipping non-digest entry under blobs directory")

				continue
			}

			ret = append(ret, digest)
		}
	}

	if len(ret) == 0 {
		is.log.Debug().Str("directory", blobsDir).Msg("empty blobs directory")
	}

	return ret, nil
}

func (is *ImageStore) GetNextDigestWithBlobPaths(repos []string, lastDigests []godigest.Digest,
) (godigest.Digest, []string, error) {
	dir := is.rootDir

	// no lock: a walk of every repo cannot be atomic across repos

	var duplicateBlobs []string

	var digest godigest.Digest

	err := is.storeDriver.Walk(dir, func(fileInfo driver.FileInfo) error {
		// skip blobs under .sync and .uploads
		if isUploadDir(path.Base(fileInfo.Path())) {
			return driver.ErrSkipDir
		}

		if fileInfo.IsDir() {
			// Descend into this directory only if it lies on the path to some
			// repo's blobs: it is the repo itself, an ancestor of a repo
			// (e.g. "org" for "org/team"), or inside a repo (blobs/algorithm dir).
			rel, relErr := filepath.Rel(is.rootDir, fileInfo.Path())
			if relErr != nil {
				return nil //nolint:nilerr // ignore paths that are not under root dir
			}

			rel = filepath.ToSlash(rel)

			descend := false

			for _, r := range repos {
				if rel == r || strings.HasPrefix(r, rel+"/") || strings.HasPrefix(rel, r+"/") {
					descend = true

					break
				}
			}

			if !descend {
				return driver.ErrSkipDir
			}

			return nil
		}

		baseName := path.Base(fileInfo.Path())

		skippedFiles := []string{ispec.ImageLayoutFile, ispec.ImageIndexFile, "meta.db", "cache.db"}
		if slices.Contains(skippedFiles, baseName) {
			return nil
		}

		// Verify path structure follows standard OCI: rootDir/repo/blobs/algorithm/digest
		parentDir := path.Clean(path.Dir(fileInfo.Path()))
		grandparentDir := path.Clean(path.Dir(parentDir))

		// Require grandparent directory to be ImageBlobsDir (standard OCI structure)
		if path.Base(grandparentDir) != ispec.ImageBlobsDir {
			return nil
		}

		// Verify parent directory is a valid digest algorithm (e.g., sha256, sha512)
		digestAlgorithm := godigest.Algorithm(path.Base(parentDir))
		if !digestAlgorithm.Available() {
			return nil
		}

		digestHash := baseName

		blobDigest := godigest.NewDigestFromEncoded(digestAlgorithm, digestHash)
		if err := blobDigest.Validate(); err != nil { //nolint: nilerr
			is.log.Debug().Str("path", fileInfo.Path()).Str("digestHash", digestHash).
				Str("digestAlgorithm", digestAlgorithm.String()).
				Msg("digest validation failed when walking blob paths")

			return nil //nolint: nilerr // ignore files which are not blobs
		}

		if digest == "" && !slices.Contains(lastDigests, blobDigest) {
			digest = blobDigest
		}

		if blobDigest == digest {
			duplicateBlobs = append(duplicateBlobs, fileInfo.Path())
		}

		return nil
	})

	// if the root directory is not yet created
	if errclass.IsStorageObjectMissing(err) {
		return digest, duplicateBlobs, nil
	}

	return digest, duplicateBlobs, err
}

// statRepoCopy stats the repo copy at blobPath for the dedupe walk, which gets its paths from
// GetAllBlobs: a digest-shaped directory is listed there too, and is reported as a missing copy.
func (is *ImageStore) statRepoCopy(blobPath string) (driver.FileInfo, error) {
	binfo, err := is.storeDriver.Stat(blobPath)
	if err != nil {
		return nil, err
	}

	if binfo != nil && binfo.IsDir() {
		return nil, fmt.Errorf("%w: %s is a directory, not a blob", zerr.ErrStorageMissing, blobPath)
	}

	return binfo, nil
}

func (is *ImageStore) getOriginalBlobFromDisk(digest godigest.Digest, duplicateBlobs []string) (string, error) {
	for _, blobPath := range duplicateBlobs {
		binfo, err := is.statRepoCopy(blobPath)
		if err != nil {
			// The paths come from a listing taken earlier in the run, so a blob may have
			// been deleted since. Keep looking: another copy may still hold the content.
			if errclass.IsStorageObjectMissing(err) {
				is.log.Debug().Str("path", blobPath).Str("component", "storage").
					Msg("blob deleted since it was listed, skipping")

				continue
			}

			is.log.Error().Err(err).Str("path", blobPath).Str("component", "storage").Msg("failed to stat blob")

			return "", mapStorageErr(err)
		}

		if !lacksContent(digest, binfo.Size()) {
			return blobPath, nil
		}
	}

	// Repo copies may all be placeholders of a global blobstore payload, which no repo walk
	// lists. The cache would name it, but it may be gone or replaced, as when dedupe is
	// switched off with a new cache.
	if digest.Validate() != nil {
		return "", zerr.ErrBlobNotFound
	}

	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

	binfo, err := is.storeDriver.Stat(globalBlobPath)
	if err == nil && !lacksContent(digest, binfo.Size()) {
		return globalBlobPath, nil
	}

	if err != nil && !errclass.IsStorageObjectMissing(err) {
		return "", mapStorageErr(err)
	}

	return "", zerr.ErrBlobNotFound
}

func (is *ImageStore) getOriginalBlob(digest godigest.Digest, duplicateBlobs []string) (string, error) {
	originalBlob, err := is.selectOriginalBlob(digest, duplicateBlobs)
	if err != nil {
		return originalBlob, err
	}

	// PutBlob never replaces an existing origin entry. After rejecting an empty copy
	// (or recovering via disk search), point the cache at the validated content path.
	if !is.isCacheNil() {
		if err := is.cache.SetOrigin(digest, originalBlob); err != nil {
			return originalBlob, err
		}
	}

	is.log.Info().Str("originalBlob", originalBlob).Str("component", "dedupe").Msg("found original blob")

	return originalBlob, nil
}

// selectOriginalBlob returns the copy of digest that holds its content and getOriginalBlob makes
// the origin, without recording it as the origin.
func (is *ImageStore) selectOriginalBlob(digest godigest.Digest, duplicateBlobs []string) (string, error) {
	var originalBlob string

	var err error

	originalBlob, err = is.checkCacheBlob(digest)
	if err != nil && !errclass.IsBlobUnavailable(err) {
		is.log.Error().Err(err).Str("component", "dedupe").Msg("failed to find blob in cache")

		return originalBlob, err
	}

	// A stale cache entry that points at a zero-size copy (a placeholder, or a corrupt
	// copy) must not be treated as the content-bearing original, or the walk would
	// Link over real copies and empty them. Genuine empty digests are size 0 by
	// definition and remain valid origins.
	if originalBlob != "" {
		binfo, serr := is.storeDriver.Stat(originalBlob)
		if serr != nil {
			// Only missing paths are safe to abandon: a transient Stat failure must not
			// re-point the cache at another copy and later Link over the real origin.
			if !errclass.IsStorageObjectMissing(serr) {
				is.log.Error().Err(serr).Str("path", originalBlob).Str("component", "dedupe").
					Msg("failed to stat cached original blob")

				return "", serr
			}

			is.log.Warn().Err(serr).Str("path", originalBlob).Str("component", "dedupe").
				Msg("cached original blob missing, searching storage")

			originalBlob = ""
		} else if lacksContent(digest, binfo.Size()) {
			is.log.Warn().Str("path", originalBlob).Str("component", "dedupe").
				Msg("cached original blob has no content, searching storage")

			originalBlob = ""
		}
	}

	// if we still don't have, search it
	if originalBlob == "" {
		is.log.Warn().Str("component", "dedupe").Msg("failed to find blob in cache, searching it in storage...")
		// a rebuild dedupe was attempted in the past
		// get original blob, should be found otherwise exit with error

		originalBlob, err = is.getOriginalBlobFromDisk(digest, duplicateBlobs)
		if err != nil {
			return originalBlob, err
		}
	}

	return originalBlob, nil
}

// globalBlobstoreOrigin returns the global blobstore copy of digest when it has content, recorded
// as the digest's origin and in the reference index, or "" when there is none. That copy is the
// origin every repo copy is linked to. The walk lists repo copies only, so without this the first
// one with content would be made the origin instead, as in earlier releases: on local storage,
// where every copy is a hardlink with content, that happened on each walk. The empty digest, whose
// copies are all zero-size, keeps the old selection.
func (is *ImageStore) globalBlobstoreOrigin(digest godigest.Digest) (string, error) {
	if digest.Validate() != nil {
		return "", nil //nolint:nilerr // an invalid digest has no global blobstore copy to link to
	}

	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

	binfo, err := is.storeDriver.Stat(globalBlobPath)
	if errclass.IsStorageObjectMissing(err) {
		return "", nil
	}

	if err != nil {
		return "", err
	}

	if binfo.Size() == 0 {
		return "", nil
	}

	// a local cache records paths relative to the root: compare the path it names
	if origin, err := is.cache.GetBlob(digest); err != nil || is.cacheRecordPath(origin) != globalBlobPath {
		if err := is.cache.SetOrigin(digest, globalBlobPath); err != nil {
			return "", err
		}
	}

	// After a lost cache the payload is known to the reference index only through this walk:
	// without the record, deleting its last repo copy leaves no reclaim marker and the sweep never
	// deletes it.
	if err := is.lifecycle.PutBlobRef(digest, globalBlobPath); err != nil {
		return "", err
	}

	return globalBlobPath, nil
}

/*
promoteToGlobalBlobstore copies a copy of digest that holds its content into the global blobstore,
records that payload as the origin and in the reference index, and returns its path, or "" when no
copy holds the content. The walk then links every repo copy to it. Content that never went through
the blobstore, such as a manifest pushed after the upgrade, which is written to its repo, would
otherwise get a repo copy as its origin and the other repos' copies as placeholders of it. Deleting
that manifest removes the origin without a hand-off, and remotely the placeholders lose their
content. The empty digest, whose copies are all zero-size, keeps the old selection.
*/
func (is *ImageStore) promoteToGlobalBlobstore(digest godigest.Digest, duplicateBlobs []string) (string, error) {
	// an invalid digest has no blobstore path, and the empty digest keeps the old selection
	if digest.Validate() != nil || isEmptyContentDigest(digest) {
		return "", nil //nolint:nilerr // not an error: there is nothing to promote
	}

	/* Selected, not recorded as the origin: only the payload, once promoted and verified, is.
	Recorded before a promotion that then failed, a repo copy would stay the origin, a later push
	would link its placeholder to it, and deleting that copy would leave the placeholder without
	content. */
	candidate, err := is.selectOriginalBlob(digest, duplicateBlobs)
	if err != nil {
		if errors.Is(err, zerr.ErrBlobNotFound) {
			// every copy is a placeholder: the walk looks for their origin as before
			return "", nil
		}

		return "", err
	}

	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)
	if path.Clean(candidate) == path.Clean(globalBlobPath) {
		return globalBlobPath, is.cache.SetOrigin(digest, globalBlobPath)
	}

	/* The candidate's repo owns the digest before the payload is recorded as present, which waits
	out a sweep's claim on it: recording the payload alone does not keep a sweep away. A peer's sweep
	acting on an old reclaim marker could otherwise finish while the copy is staged, dropping the
	digest's record; the payload published after would then have owners but no record of being
	present, and deleting the last owner would leave no reclaim marker, so it would never go. */
	if err := is.lifecycle.PutBlobRef(digest, candidate); err != nil {
		return "", err
	}

	// recorded as present before it is published: a sweep only ever claims a payload the index records
	if err := is.lifecycle.PutBlobRef(digest, globalBlobPath); err != nil {
		return "", err
	}

	if err := is.storeDriver.EnsureDir(path.Dir(globalBlobPath)); err != nil {
		return "", err
	}

	/* The selected copy first, then every other copy with content. One whose bytes do not match
	the digest is passed over for the next: failing instead would fail the digest, and with it the
	walk's completion, for one corrupt copy. Should none match, errNoVerifiedCopy: the walk must
	not record a copy it could not verify as the origin either. */
	rejected := false

	for _, copyPath := range append([]string{candidate}, duplicateBlobs...) {
		if copyPath != candidate && path.Clean(copyPath) == path.Clean(candidate) {
			continue
		}

		promoted, err := is.promoteRepoCopy(digest, copyPath, globalBlobPath)
		if errors.Is(err, zerr.ErrBadBlob) {
			is.log.Warn().Str("digest", digest.String()).Str("path", copyPath).Str("component", "dedupe").
				Msg("repo copy does not match its digest, not promoting it")

			rejected = true

			continue
		}

		if err != nil || promoted {
			if err != nil {
				return "", err
			}

			return globalBlobPath, nil
		}
	}

	if rejected {
		return "", errNoVerifiedCopy
	}

	return "", nil
}

// promoteRepoCopy makes the repo copy at copyPath the global blobstore payload at globalBlobPath,
// verified, and records it as the origin. It reports false when the copy has gone or holds no
// content, and ErrBadBlob when its bytes do not match digest.
func (is *ImageStore) promoteRepoCopy(digest godigest.Digest, copyPath, globalBlobPath string) (bool, error) {
	copyInfo, err := is.statRepoCopy(copyPath)
	if err != nil {
		// deleted since it was listed, as in the loop of dedupeBlobs
		if errclass.IsStorageObjectMissing(err) {
			return false, nil
		}

		return false, mapStorageErr(err)
	}

	if lacksContent(digest, copyInfo.Size()) {
		return false, nil
	}

	// a copy (a hardlink locally): the repo copy stays readable until the walk links it
	if err := is.lifecycle.PromoteCandidate(copyPath, globalBlobPath, copyInfo.Size()); err != nil {
		return false, err
	}

	// every copy is about to be linked to the payload, which must hold all the content first
	globalInfo, err := is.storeDriver.Stat(globalBlobPath)
	if err != nil {
		return false, mapStorageErr(err)
	}

	if globalInfo.Size() != copyInfo.Size() {
		is.log.Error().Str("src", copyPath).Str("dst", globalBlobPath).Int64("size", globalInfo.Size()).
			Int64("expectedSize", copyInfo.Size()).Str("component", "dedupe").
			Msg("global blobstore copy has the wrong size")

		return false, zerr.ErrBadBlob
	}

	if err := is.cache.SetOrigin(digest, globalBlobPath); err != nil {
		return false, err
	}

	is.log.Info().Str("digest", digest.String()).Str("src", copyPath).Str("component", "dedupe").
		Msg("copied a repo origin into the global blobstore")

	return true, nil
}

/*
ownedPayload checks, once a repo copy owns digest, that originalBlob, when it is the global
blobstore payload, still holds the content, rebuilds it if it went, and returns the origin to link
copies to. The walk finds the payload before any copy owns it: another instance's sweep could
delete it meanwhile, and recording the ownership would still succeed once that sweep's claim is
gone. Once a copy owns the payload no sweep takes it, so one check, after the first ownership is
recorded and before any copy is linked to it, is enough.
*/
func (is *ImageStore) ownedPayload(digest godigest.Digest, originalBlob string, duplicateBlobs []string,
) (string, error) {
	if digest.Validate() != nil {
		return originalBlob, nil //nolint:nilerr // an invalid digest has no global blobstore copy
	}

	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)
	if path.Clean(originalBlob) != path.Clean(globalBlobPath) {
		return originalBlob, nil
	}

	binfo, err := is.storeDriver.Stat(globalBlobPath)
	if err == nil && !lacksContent(digest, binfo.Size()) {
		return originalBlob, nil
	}

	if err != nil && !errclass.IsStorageObjectMissing(err) {
		return "", mapStorageErr(err)
	}

	is.log.Warn().Str("digest", digest.String()).Str("component", "dedupe").
		Msg("global blobstore copy went before the walk owned it, rebuilding it")

	rebuilt, err := is.promoteToGlobalBlobstore(digest, duplicateBlobs)
	if err != nil {
		return "", err
	}

	if rebuilt == "" {
		// no copy holds the content: nothing may be linked to the payload
		return "", noOriginErr(digest, zerr.ErrBlobNotFound)
	}

	return rebuilt, nil
}

/*
dedupeBlobs links every copy of digest in duplicateBlobs to its global blobstore payload, which it
promotes from a copy first if needed. When copies hold content but none matches the digest, the
digest is left as it is: made the origin, a corrupt copy would have every copy linked to it, and
a later push of the right content would take its size for a match and link to it too, rather than
publish its own. A digest none of whose copies holds content, its payload lost, is left the same way.
*/
func (is *ImageStore) dedupeBlobs(ctx context.Context, digest godigest.Digest, duplicateBlobs []string) error {
	err := is.dedupeDigestCopies(ctx, digest, duplicateBlobs)

	/* Neither case fails the walk: no retry can help before the blob is pushed again, and a walk
	that never completes would keep the sweep from reclaiming any payload, for one lost digest. */
	if errors.Is(err, errNoVerifiedCopy) || errors.Is(err, errNoContentCopy) {
		is.log.Error().Err(err).Str("digest", digest.String()).Strs("paths", duplicateBlobs).Str("component", "dedupe").
			Msg("no usable copy of the digest, leaving its copies as they are until the blob is pushed again")

		/* Left as they are, but owned as the walk owns every copy: it rebuilds the reference index,
		and the sweep runs once it is done. A placeholder among the copies needs the payload a
		push of the right content publishes again, and unowned, it would lose it to the sweep
		once that push's copy is deleted. */
		if err := is.ownExistingCopies(digest, duplicateBlobs); err != nil {
			return err
		}

		/* One of them may be the recorded origin, which that push would be linked to when the
		sizes match, instead of publishing its own content. A record naming the payload stays: a push
		rebuilds the payload through it (see healMissingOrigin). */
		for _, blobPath := range duplicateBlobs {
			if err := dropCacheRecord(is.cache, digest, blobPath); err != nil {
				is.log.Error().Err(err).Str("path", blobPath).Str("component", "dedupe").
					Msg("failed to drop the record of a rejected copy")

				return err
			}
		}

		return nil
	}

	return err
}

// dropCacheRecord removes path from the copies cacheDriver tracks for digest, if it is there.
func dropCacheRecord(cacheDriver storageTypes.Cache, digest godigest.Digest, path string) error {
	if err := cacheDriver.DeleteBlob(digest, path); err != nil && !errors.Is(err, zerr.ErrCacheMiss) {
		return err
	}

	return nil
}

// ownExistingCopies records each of blobPaths that still exists as an owner of digest.
func (is *ImageStore) ownExistingCopies(digest godigest.Digest, blobPaths []string) error {
	for _, blobPath := range blobPaths {
		if _, err := is.statRepoCopy(blobPath); err != nil {
			// deleted since it was listed: its delete dropped any ownership
			if errclass.IsStorageObjectMissing(err) {
				continue
			}

			return mapStorageErr(err)
		}

		if err := is.lifecycle.PutBlobRef(digest, blobPath); err != nil {
			is.log.Error().Err(err).Str("path", blobPath).Str("component", "dedupe").Msg("failed to own blob")

			return err
		}
	}

	return nil
}

func (is *ImageStore) dedupeDigestCopies(ctx context.Context, digest godigest.Digest, duplicateBlobs []string,
) error {
	if is.isCacheNil() {
		is.log.Error().Err(zerr.ErrDedupeRebuild).Msg("failed to dedupe blobs, no cache driver found")

		return zerr.ErrDedupeRebuild
	}

	is.log.Info().Str("digest", digest.String()).Str("component", "dedupe").Msg("deduping blobs for digest")

	originalBlob, err := is.globalBlobstoreOrigin(digest)
	if err != nil {
		return err
	}

	if originalBlob == "" {
		originalBlob, err = is.promoteToGlobalBlobstore(digest, duplicateBlobs)
		if err != nil {
			is.log.Error().Err(err).Str("digest", digest.String()).Str("component", "dedupe").
				Msg("failed to copy a repo origin into the global blobstore")

			return err
		}
	}

	// the payload is checked once, after the first ownership below (see ownedPayload)
	payloadChecked := false

	// rebuild from dedupe false to true
	for _, blobPath := range duplicateBlobs {
		if zcommon.IsContextDone(ctx) {
			return ctx.Err()
		}

		binfo, err := is.statRepoCopy(blobPath)
		if err != nil {
			/* duplicateBlobs comes from a listing taken once at the start of the run, so a
			blob may have been deleted since. Skipping keeps the run progressing: failing the
			task instead leaves its completion callback unrun, so OnRunComplete never fires
			and the restore marker or the deferred-delete gate stays stuck. */
			if errclass.IsStorageObjectMissing(err) {
				is.log.Debug().Str("path", blobPath).Str("component", "dedupe").
					Msg("blob deleted since it was listed, skipping")

				continue
			}

			is.log.Error().Err(err).Str("path", blobPath).Str("component", "dedupe").Msg("failed to stat blob")

			return err
		}

		switch {
		// A placeholder is recorded and left alone. So is a zero-size copy of the empty digest,
		// which already holds all its content: never link over it.
		case is.lifecycle.IsPlaceholder(digest, binfo) || (binfo.Size() == 0 && isEmptyContentDigest(digest)):
			is.log.Warn().Str("component", "dedupe").Msg("found file without content, trying to find the original blob")
			// a rebuild dedupe was attempted in the past
			// get original blob, should be found otherwise exit with error
			if originalBlob == "" {
				originalBlob, err = is.getOriginalBlob(digest, duplicateBlobs)
				if err != nil {
					is.log.Error().Err(err).Str("component", "dedupe").Msg("failed to find original blob")

					return noOriginErr(digest, err)
				}
			}

			// cache dedupe blob
			if ok := is.cache.HasBlob(digest, blobPath); !ok {
				if err := is.cache.PutBlob(digest, blobPath); err != nil {
					return err
				}
			}

			// A lost cache leaves placeholders nothing owns. A push of the digest since then
			// records its payload, and once that push's own copy goes, a sweep would delete the
			// payload these placeholders still read.
			if err := is.lifecycle.PutBlobRef(digest, blobPath); err != nil {
				return err
			}

			if !payloadChecked {
				payloadChecked = true

				if originalBlob, err = is.ownedPayload(digest, originalBlob, duplicateBlobs); err != nil {
					return err
				}
			}

		// A copy without content that is not a placeholder is corrupt: it can be neither the
		// origin nor skipped, so find the origin, then link it over the copy to repair it.
		case lacksContent(digest, binfo.Size()):
			is.log.Warn().Str("path", blobPath).Str("component", "dedupe").
				Msg("found corrupt zero-size blob, repairing it from the original blob")

			if originalBlob == "" {
				originalBlob, err = is.getOriginalBlob(digest, duplicateBlobs)
				if err != nil {
					is.log.Error().Err(err).Str("component", "dedupe").Msg("failed to find original blob")

					return noOriginErr(digest, err)
				}
			}

			fallthrough

		// A content copy becomes the origin, or has the origin linked over it.
		default:
			// if we have an original blob cached then we can safely dedupe the rest of them
			// (LinkBlob skips the original itself)
			// owned before the copy gives up its content, as for a placeholder above
			if err := is.lifecycle.PutBlobRef(digest, blobPath); err != nil {
				return err
			}

			if !payloadChecked {
				payloadChecked = true

				if originalBlob, err = is.ownedPayload(digest, originalBlob, duplicateBlobs); err != nil {
					return err
				}
			}

			if originalBlob != "" {
				unlockRepo := is.lockRepo(is.repoOfBlobPath(blobPath))
				err := is.lifecycle.LinkBlob(originalBlob, blobPath)

				unlockRepo()

				if err != nil {
					is.log.Error().Err(err).Str("path", blobPath).Str("component", "dedupe").Msg("failed to dedupe blob")

					return err
				}
			} else {
				// First content-bearing path is the preserved origin. Do not reassign
				// after linking a later full copy: that would point originalBlob at a
				// path we just emptied and empty the real origin on the next iteration.
				originalBlob = blobPath

				// Repair even when no placeholder was seen first: PutBlob alone cannot replace
				// a stale empty origin left in the cache.
				if err := is.cache.SetOrigin(digest, originalBlob); err != nil {
					return err
				}
			}

			// cache it
			if ok := is.cache.HasBlob(digest, blobPath); !ok {
				if err := is.cache.PutBlob(digest, blobPath); err != nil {
					return err
				}
			}
		}
	}

	is.log.Info().Str("digest", digest.String()).Str("component", "dedupe").
		Msg("deduping blobs for digest finished successfully")

	return nil
}

// anyBlobExists reports whether any of these paths is still present. A path that has gone
// counts as absent; anything else, such as a permission error, counts as present so that a
// real I/O problem is not mistaken for a deleted blob.
func (is *ImageStore) anyBlobExists(blobPaths []string) bool {
	for _, blobPath := range blobPaths {
		if _, err := is.statRepoCopy(blobPath); err != nil {
			if errclass.IsStorageObjectMissing(err) {
				continue
			}
		}

		return true
	}

	return false
}

func (is *ImageStore) restoreDedupedBlobs(ctx context.Context, digest godigest.Digest, duplicateBlobs []string) error {
	is.log.Info().Str("digest", digest.String()).Str("component", "dedupe").Msg("restoring deduped blobs for digest")

	// first we need to find the original blob, either in cache or by checking each blob size
	originalBlob, err := is.getOriginalBlob(digest, duplicateBlobs)
	if err != nil {
		/* Every path in the listing may have been deleted since it was taken, for instance
		because the repository was removed. There is then nothing left to restore, and failing
		would stop the run reporting completion, so treat it as a no-op. A placeholder that
		still exists with no content source anywhere is a different matter and must fail,
		otherwise it would be left zero-size and the restore-complete marker would suppress
		the scan that would notice. */
		if !is.anyBlobExists(duplicateBlobs) {
			is.log.Debug().Str("digest", digest.String()).Str("component", "dedupe").
				Msg("all blobs for digest deleted since they were listed, nothing to restore")

			return nil
		}

		is.log.Error().Err(err).Str("component", "dedupe").Msg("failed to find original blob")

		err = noOriginErr(digest, err)

		/* The digest still fails, unlike in dedupeBlobs: with dedupe off, only another pass gives
		its placeholders the content once the blob is pushed again. They are owned first, so that
		this failure need not hold up the sweep (see OnRunFailed in RunDedupeBlobs). */
		if errors.Is(err, errNoContentCopy) {
			for _, blobPath := range duplicateBlobs {
				if ownErr := is.ownPlaceholder(digest, blobPath); ownErr != nil {
					return ownErr
				}
			}
		}

		return err
	}

	if err := is.recordRestoredPayload(digest, originalBlob, duplicateBlobs); err != nil {
		return err
	}

	for _, blobPath := range duplicateBlobs {
		if zcommon.IsContextDone(ctx) {
			return ctx.Err()
		}

		binfo, err := is.statRepoCopy(blobPath)
		if err != nil {
			/* duplicateBlobs comes from a listing taken once at the start of the run, so a
			blob may have been deleted since. Skipping keeps the run progressing: failing the
			task instead leaves its completion callback unrun, so OnRunComplete never fires
			and the restore marker or the deferred-delete gate stays stuck. */
			if errclass.IsStorageObjectMissing(err) {
				is.log.Debug().Str("path", blobPath).Str("component", "dedupe").
					Msg("blob deleted since it was listed, skipping")

				continue
			}

			is.log.Error().Err(err).Str("path", blobPath).Str("component", "dedupe").Msg("failed to stat blob")

			return err
		}

		// A placeholder gets the original's content. The read is done before the lock is taken: it
		// can be large, and must not stall pushes to the repo.
		// Note: this buffers the whole blob in memory, which can spike memory usage for large
		// layers when many restore tasks run concurrently. Consider streaming the copy instead in
		// a follow-up; that refactor is heavier and riskier than this fix.
		var buf []byte

		if is.lifecycle.IsPlaceholder(digest, binfo) {
			if buf, err = is.storeDriver.ReadFile(originalBlob); err != nil {
				is.log.Error().Err(err).Str("path", originalBlob).Str("component", "dedupe").
					Msg("failed to get original blob content")

				return err
			}
		}

		if err := is.restoreRepoCopy(digest, originalBlob, blobPath, buf); err != nil {
			return err
		}
	}

	is.log.Info().Str("digest", digest.String()).
		Str("component", "dedupe").Msg("restoring deduped blobs for digest finished successfully")

	return nil
}

/*
recordRestoredPayload records, when originalBlob is the global blobstore payload, each placeholder
of duplicateBlobs as its owner, then the payload as present, before the restore drops those owners
one by one. The index can lack them, as after the cache was lost: the last owner dropped would then
find no record of the payload, leave no reclaim marker, and the payload, unused, would stay for good.
The owners go first, so that no sweep claims the payload while a placeholder still needs it.
*/
func (is *ImageStore) recordRestoredPayload(digest godigest.Digest, originalBlob string, duplicateBlobs []string,
) error {
	globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

	/* The payload is recorded whatever copy the restore reads from. A restore resumed with an
	empty cache reads from a copy an earlier pass already restored, which the scan of repo copies
	finds first, while the payload is still there: unrecorded, it would never be reclaimed. */
	if path.Clean(originalBlob) != path.Clean(globalBlobPath) {
		if _, err := is.storeDriver.Stat(globalBlobPath); err != nil {
			if errclass.IsStorageObjectMissing(err) {
				return nil
			}

			return mapStorageErr(err)
		}
	}

	for _, blobPath := range duplicateBlobs {
		if err := is.ownPlaceholder(digest, blobPath); err != nil {
			return err
		}
	}

	return is.lifecycle.PutBlobRef(digest, globalBlobPath)
}

/*
ownPlaceholder records the copy at blobPath, if it is still there and a placeholder, as an owner of
digest's payload. The check and the record are done under one hold of the repo lock, as in
restoreRepoCopy: a delete of the copy in between would drop its ownership first, and the record
made after would then be an owner no copy backs, which no restore or delete ever drops, so the
payload would never be reclaimed.
*/
func (is *ImageStore) ownPlaceholder(digest godigest.Digest, blobPath string) error {
	defer is.rlockBlobstoreAndLockRepo(is.repoOfBlobPath(blobPath))()

	binfo, err := is.statRepoCopy(blobPath)
	if err != nil {
		// deleted since it was listed, as in the loop of restoreDedupedBlobs
		if errclass.IsStorageObjectMissing(err) {
			return nil
		}

		return mapStorageErr(err)
	}

	if !is.lifecycle.IsPlaceholder(digest, binfo) {
		return nil
	}

	if err := is.lifecycle.PutBlobRef(digest, blobPath); err != nil {
		is.log.Error().Err(err).Str("path", blobPath).Str("component", "dedupe").
			Msg("failed to record a placeholder's ownership before restoring it")

		return err
	}

	return nil
}

/*
restoreRepoCopy gives the repo copy at blobPath its own content, buf when the caller read it,
then drops the repo's ownership of the global blobstore payload. The check, the write and the
drop are done under one hold of the repo lock: in between, a delete of this copy followed by a
mount (CheckBlob) to the same path writes a placeholder and owns the payload again, and dropping
that ownership would let the reclaim sweep delete the payload the placeholder needs. A copy found
a placeholder that was not one when the caller looked, recreated by such a mount, has its content
read here, under the lock. A failure to drop the ownership only leaves the payload around longer.
*/
func (is *ImageStore) restoreRepoCopy(digest godigest.Digest, originalBlob, blobPath string, buf []byte) error {
	// both the write and the dropped ownership leave the upgraded layout
	if err := is.ensureUpgradeInvalidated(); err != nil {
		return err
	}

	// the payload read from must stay put while this copy is written
	defer is.rlockBlobstoreAndLockRepo(is.repoOfBlobPath(blobPath))()

	binfo, err := is.statRepoCopy(blobPath)
	if err != nil {
		// deleted since it was listed: its delete dropped the ownership
		if errclass.IsStorageObjectMissing(err) {
			return nil
		}

		return err
	}

	if is.lifecycle.IsPlaceholder(digest, binfo) {
		if buf == nil {
			if buf, err = is.storeDriver.ReadFile(originalBlob); err != nil {
				is.log.Error().Err(err).Str("path", originalBlob).Str("component", "dedupe").
					Msg("failed to get original blob content")

				return err
			}
		}

		/* Staged, then moved into place: some drivers' WriteFile is not atomic (Azure's deletes
		the object, then appends to a new one), and an interrupted write would leave a partial copy
		that is no longer a placeholder. The next pass would take it for a restored copy and drop
		its ownership, and the sweep would then delete the payload that holds the only whole copy. */
		if err := is.writeFileViaStaging(is.repoOfBlobPath(blobPath), blobPath, buf); err != nil {
			return err
		}
	}

	// The copy holds its own content now, so the repo no longer owns the global blobstore payload;
	// once no repo does, the reclaim sweep deletes it. This also covers a copy an earlier pass restored.
	if err := is.lifecycle.DeleteBlobRef(digest, blobPath); err != nil {
		is.log.Error().Err(err).Str("path", blobPath).Str("component", "dedupe").
			Msg("failed to drop ownership of the global blobstore copy after restoring")
	}

	return nil
}

func (is *ImageStore) RunDedupeForDigest(ctx context.Context, digest godigest.Digest, dedupe bool,
	duplicateBlobs []string,
) error {
	if dedupe {
		// the walk may make a copy the payload's origin, or link copies in several repos to it;
		// each copy it changes also takes its repo's lock (see dedupeBlobs)
		defer is.lockBlobstore()()

		return is.dedupeBlobs(ctx, digest, duplicateBlobs)
	}

	// set unless the digest is done with, so that a panic counts as a failure too
	refsIncomplete := true

	defer func() {
		if refsIncomplete {
			is.restoreRefsIncomplete.Store(true)
		}
	}()

	err := is.restoreDedupedBlobs(ctx, digest, duplicateBlobs)
	refsIncomplete = err != nil && !errors.Is(err, errNoContentCopy)

	return err
}

func (is *ImageStore) RunDedupeBlobs(interval time.Duration, sch *scheduler.Scheduler) {
	markerPath := path.Join(is.rootDir, storageConstants.DedupeRestoreCompleteMarker)

	// Gate deletes of cache-unknown blobs until the walk completes (see deleteBlob), on
	// storage where such a delete can remove content other repos still use.
	if is.lifecycle.DeletesCanDestroySharedContent() {
		is.dedupeRebuildDone.Store(false)
	}

	if is.dedupe {
		// Dedupe is active: remove the restore-complete marker so that a future dedupe→false
		// transition knows it must run restore again.
		if err := is.storeDriver.Delete(markerPath); err != nil {
			if !errclass.IsStorageObjectMissing(err) {
				is.log.Warn().Err(err).Str("component", "dedupe").
					Msg("failed to remove restore-complete marker")

				// Overwrite with invalid content so future dedupe=false startups won't skip restore.
				if _, werr := is.storeDriver.WriteFile(markerPath,
					[]byte(storageConstants.DedupeRestoreMarkerInvalid)); werr != nil {
					is.log.Error().Err(werr).Str("component", "dedupe").
						Msg("failed to invalidate restore-complete marker; stale marker may cause incorrect skip on next startup")
				}
			}
		}
	} else {
		// Dedupe is disabled: skip the restore scan if a previous pass already completed.
		// The marker is absent on first run or after dedupe was re-enabled, in which case
		// we must run restore to handle any zero-size blobs left by prior deduplication.
		if data, err := is.storeDriver.ReadFile(markerPath); err == nil {
			content := strings.TrimSpace(string(data))

			if content == storageConstants.DedupeRestoreMarkerComplete {
				is.log.Info().Str("component", "dedupe").
					Msg("restore-complete marker present, skipping dedupe restore scan")

				// storage holds no deduped blobs, so deletes are safe without a walk, and there
				// are no placeholders for the reference index to miss
				is.dedupeRebuildDone.Store(true)
				is.blobRefsRebuilt.Store(true)

				return
			}

			is.log.Debug().Str("component", "dedupe").Str("content", content).
				Msg("restore-complete marker present but not complete, continuing with dedupe restore scan")
		} else if !errclass.IsStorageObjectMissing(err) {
			is.log.Warn().Err(err).Str("component", "dedupe").
				Msg("failed to check restore-complete marker; continuing with dedupe restore scan")
		}
	}

	generator := &common.DedupeTaskGenerator{
		ImgStore: is,
		Dedupe:   is.dedupe,
		Log:      is.log,
	}

	generator.OnRunComplete = func() {
		// walk finished: deferred blob deletes may proceed (see deleteBlob), and so may the
		// reclaim sweep (see ReclaimGlobalBlobs)
		is.dedupeRebuildDone.Store(true)
		is.blobRefsRebuilt.Store(true)

		if is.dedupe {
			return
		}

		if _, err := is.storeDriver.WriteFile(markerPath,
			[]byte(storageConstants.DedupeRestoreMarkerComplete)); err != nil {
			is.log.Error().Err(err).Str("component", "dedupe").
				Msg("failed to write restore-complete marker")
		} else {
			is.log.Info().Str("component", "dedupe").
				Msg("restore-complete marker written; future startups will skip the restore scan")
		}
	}

	/* A failed task leaves the run incomplete, and the gates above closed: for a one-shot walk,
	for the life of the process, so even payloads no repo uses would never be reclaimed. Run the
	walk again, a new run with its own completion tracking, backing off while it keeps failing.
	The gates still open only once a whole walk succeeds. */
	var failedRuns atomic.Int64

	generator.OnRunFailed = func() {
		/* A restore walk that failed only for digests with no content anywhere has still recorded
		every placeholder, which is all the sweep waits for: one lost blob must not stop every other
		payload from being reclaimed. The restore-complete marker is not written, and deletes of
		blobs the cache does not know stay deferred, since those placeholders are still there. */
		if !is.dedupe && !is.restoreRefsIncomplete.Swap(false) {
			is.blobRefsRebuilt.Store(true)
		}

		delay := is.dedupeWalkRetryDelay(failedRuns.Add(1))

		is.log.Warn().Str("component", "dedupe").Dur("retryIn", delay).
			Msg("dedupe walk failed for some digests, running it again")

		time.AfterFunc(delay, func() {
			if !sch.RunGeneratorNow(generator) {
				is.log.Info().Str("component", "dedupe").
					Msg("dedupe walk not run again, the scheduler is shutting down")
			}
		})
	}

	sch.SubmitGenerator(generator, interval, scheduler.MediumPriority)
}

// How long a failed dedupe walk waits before running again, at first and at most.
const (
	defaultDedupeWalkRetryBase = time.Minute
	defaultDedupeWalkRetryMax  = time.Hour
)

// dedupeWalkRetryDelay returns how long to wait before running the dedupe walk again after its
// failedRuns-th failed run in a row: the delay doubles with each failed run, up to the maximum.
func (is *ImageStore) dedupeWalkRetryDelay(failedRuns int64) time.Duration {
	delay := is.dedupeWalkRetryBase

	for range failedRuns - 1 {
		if delay >= is.dedupeWalkRetryMax/2 { //nolint:mnd
			return is.dedupeWalkRetryMax
		}

		delay *= 2 //nolint:mnd
	}

	return min(delay, is.dedupeWalkRetryMax)
}

func (is *ImageStore) PopulateStorageMetrics(interval time.Duration, sch *scheduler.Scheduler) {
	generator := common.NewStorageMetricsInitGenerator(is, is.metrics, is.log)

	sch.SubmitGenerator(generator, interval, scheduler.HighPriority)
}

type blobStream struct {
	reader io.Reader
	closer io.Closer
}

func newBlobStream(readCloser io.ReadCloser, from, to int64) (io.ReadCloser, error) {
	if from < 0 || to < from {
		return nil, zerr.ErrBadRange
	}

	return &blobStream{reader: io.LimitReader(readCloser, to-from+1), closer: readCloser}, nil
}

func (bs *blobStream) Read(buf []byte) (int, error) {
	return bs.reader.Read(buf)
}

// WriteTo lets net/http see the bounded source instead of the blobStream wrapper.
// net.TCPConn.ReadFrom unwraps only one LimitedReader to find the file descriptor.
func (bs *blobStream) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, bs.reader)
}

func (bs *blobStream) Close() error {
	return bs.closer.Close()
}

// statRepoDir confirms the repository layout directory exists.
// Missing wraps ErrRepoNotFound (HTTP NAME_UNKNOWN) while keeping the Missing
// cause. Transient/Permanent Stat failures are returned unchanged. A path that
// exists but is not a directory is Permanent layout corruption, not absence.
// Unclassified Stat errors become Transient — never invent Missing/RepoNotFound.
// Drivers' formatErr must already have classified PathNotFound as Missing.
func (is *ImageStore) statRepoDir(repo string) error {
	dir := path.Join(is.rootDir, repo)

	fileInfo, err := is.storeDriver.Stat(dir)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return errclass.Wrap(zerr.ErrRepoNotFound, err)
		}

		if errors.Is(err, zerr.ErrStorageTransient) || errors.Is(err, zerr.ErrStoragePermanent) {
			return err
		}

		return errclass.MarkTransient(err)
	}

	if !fileInfo.IsDir() {
		return errclass.MarkPermanent(zerr.ErrRepoBadLayout)
	}

	return nil
}

// mapStorageErr preserves ErrStorage* / ErrCacheMiss through ImageStore blob APIs.
// Absence also wraps ErrBlobNotFound for HTTP callers. Transient/Permanent are
// never wrapped with ErrBlobNotFound. Drivers' formatErr must already have
// classified PathNotFound as ErrStorageMissing before errors reach here.
// See pkg/storage/README.md.
func mapStorageErr(err error) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, zerr.ErrBlobNotFound) {
		return err
	}

	if errors.Is(err, zerr.ErrCacheMiss) {
		return errclass.Wrap(zerr.ErrBlobNotFound, err)
	}

	if errors.Is(err, zerr.ErrStorageMissing) {
		return errclass.Wrap(zerr.ErrBlobNotFound, err)
	}

	if errors.Is(err, zerr.ErrStorageTransient) || errors.Is(err, zerr.ErrStoragePermanent) {
		return err
	}

	// Should not be reached in production: drivers' formatErr must classify
	// every I/O error before it reaches ImageStore. Unclassified input is
	// treated as Transient — never invent Missing.
	return errclass.MarkTransient(err)
}
