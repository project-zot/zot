package meta

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/meta/convert"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	stypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

const (
	CosignType   = "cosign"
	NotationType = "notation"

	// parseStorageWorkers bounds how many repos the storage walk parses at once. Parsing a repo
	// is a chain of storage round trips, which a remote storage driver serves slowly but
	// independently, so parsing repos in parallel keeps the walk from paying them one at a time.
	parseStorageWorkers = 8
)

// parseStats tracks per-repo outcomes of a storage walk.
type parseStats struct {
	failedRepos  int // skipped on a StatIndex or ParseRepo error
	partialRepos int // parsed, but a manifest blob was missing
}

// complete reports whether the walk fully populated the metaDB.
func (s parseStats) complete() bool {
	return s.failedRepos == 0 && s.partialRepos == 0
}

// ParseStorage will sync all repos found in the rootdirectory of the oci layout that zot was deployed on with the
// ParseStorage database.
func ParseStorage(metaDB mTypes.MetaDB, storeController stypes.StoreController, log log.Logger) error {
	_, err := parseStorage(metaDB, storeController, log)

	return err
}

// parseOptions selects how a storage walk behaves around concurrent writers.
type parseOptions struct {
	// background is set when the walk runs while the server is already serving
	// (storage.metaDBStartupParse: background). Pushes, deletes, syncs and pull
	// stats then write RepoMeta concurrently with the walk, so the walk:
	//   - treats a repo deleted mid-walk as gone rather than failed;
	//   - re-reads RepoMeta after each repo parse and re-applies any tag a
	//     concurrent read-modify-write overwrote (see repairTags);
	//   - re-checks, under the repo read lock, that a repo missing from the
	//     storage listing is still absent before deleting its RepoMeta;
	//   - takes the store read lock per storage read rather than across a repo's
	//     metaDB writes, and re-parses a repo whose index.json changed meanwhile
	//     (see parseRepoWith).
	background bool

	// repairSettle is how long repairTags waits after a repo's last RepoMeta
	// write before verifying its tags (see repairTagsSettle).
	repairSettle time.Duration
}

func parseStorage(metaDB mTypes.MetaDB, storeController stypes.StoreController, log log.Logger) (parseStats, error) {
	return parseStorageWith(context.Background(), metaDB, storeController, log, nil, parseOptions{})
}

// parseStorageWith runs the storage walk, returning per-repo outcomes in parseStats.
// Repos are parsed in parallel, at most parseStorageWorkers at a time.
// Per-repo failures are logged and skipped. Only enumeration or deletion errors
// abort the walk and return a non-nil error.
//
// ctx cancels the walk between repos (repos already being parsed finish); a
// cancelled walk returns ctx.Err(). metrics may be nil.
func parseStorageWith(ctx context.Context, metaDB mTypes.MetaDB, storeController stypes.StoreController,
	log log.Logger, metrics monitoring.MetricServer, opts parseOptions,
) (parseStats, error) {
	log.Info().Str("component", "metadb").Bool("background", opts.background).
		Msg("parsing storage and initializing")

	var stats parseStats

	// List metaDB before storage: a repo first pushed between the two listings
	// is then absent from the metaDB list and cannot be mistaken for one
	// deleted from storage. Without concurrent writers the order is irrelevant.
	allMetaDBRepos, err := metaDB.GetAllRepoNames()
	if err != nil {
		rootDir := storeController.GetDefaultImageStore().RootDir()
		log.Error().Err(err).Str("component", "metadb").Str("rootDir", rootDir).
			Msg("failed to get all repo names present under rootDir")

		return parseStats{}, err
	}

	allStorageRepos, err := getAllRepos(storeController, log)
	if err != nil {
		return parseStats{}, err
	}

	for _, repo := range getReposToBeDeleted(allStorageRepos, allMetaDBRepos) {
		if err := ctx.Err(); err != nil {
			log.Warn().Err(err).Str("component", "metadb").Msg("storage parse cancelled")

			return parseStats{}, err
		}

		recreated, err := deleteStaleRepoMeta(repo, metaDB, storeController, log, opts)
		if err != nil {
			log.Error().Err(err).Str("rootDir", storeController.GetImageStore(repo).RootDir()).Str("component", "metadb").
				Str("repo", repo).Msg("failed to delete repo meta")

			return parseStats{}, err
		}

		if recreated {
			allStorageRepos = append(allStorageRepos, repo)
		}
	}

	var (
		statsMu  sync.Mutex
		wg       sync.WaitGroup
		panicErr error // first per-repo panic, guarded by statsMu
	)

	progress := newParseProgress(metrics, len(allStorageRepos))

	// Take a slot before spawning, so that at most parseStorageWorkers goroutines exist at a time.
	sem := make(chan struct{}, parseStorageWorkers)

	for i, repo := range allStorageRepos {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}

		if ctx.Err() != nil {
			break
		}

		wg.Go(func() {
			defer func() { <-sem }()

			log.Info().Int("total", len(allStorageRepos)).Int("progress", i).Str("current-repo", repo).
				Msgf("parsing next repo '%s'", repo)

			partial, err := parseStorageRepoRecovered(ctx, repo, metaDB, storeController, log, opts)

			progress.repoDone(err != nil)

			statsMu.Lock()
			defer statsMu.Unlock()

			if errors.Is(err, errStorageParsePanic) && panicErr == nil {
				panicErr = err
			}

			if err != nil {
				stats.failedRepos++
			} else if partial {
				stats.partialRepos++
			}
		})
	}

	wg.Wait()

	if panicErr != nil {
		return stats, panicErr
	}

	if err := ctx.Err(); err != nil {
		log.Warn().Err(err).Str("component", "metadb").Msg("storage parse cancelled")

		return stats, err
	}

	progress.finish()

	log.Info().Str("component", "metadb").Msg("successfully initialized")

	return stats, nil
}

// deleteStaleRepoMeta deletes the RepoMeta of repo, a name the metaDB has but the
// storage listing lacks. In background mode a push can recreate repo after the
// listing, so storage is re-checked under the repo read lock first (a push writes
// index.json under the repo write lock): the RepoMeta is deleted only while the
// repo is still absent, and recreated reports a repo that came back and must be
// parsed. Storage errors other than not-found are returned.
func deleteStaleRepoMeta(repo string, metaDB mTypes.MetaDB, storeController stypes.StoreController,
	log log.Logger, opts parseOptions,
) (bool, error) {
	if !opts.background {
		return false, metaDB.DeleteRepoMeta(repo)
	}

	imgStore := storeController.GetImageStore(repo)

	var recreated bool

	err := imgStore.WithRepoReadLock(repo, func() error {
		_, _, _, err := imgStore.StatIndex(repo)

		switch {
		case err == nil:
			log.Info().Str("component", "metadb").Str("repo", repo).
				Msg("repo was recreated during the background storage parse, parsing it instead of deleting its meta")

			recreated = true

			return nil
		case errors.Is(err, zerr.ErrRepoNotFound):
			return metaDB.DeleteRepoMeta(repo)
		default:
			return err
		}
	})

	return recreated, err
}

// parseStorageRepoRecovered is parseStorageRepo, reporting a panic as an
// errStorageParsePanic error instead of crashing the process.
func parseStorageRepoRecovered(ctx context.Context, repo string, metaDB mTypes.MetaDB,
	storeController stypes.StoreController, log log.Logger, opts parseOptions,
) (bool, error) {
	var (
		partial bool
		err     error
	)

	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%w: repo %s: %v", errStorageParsePanic, repo, r)

				log.Error().Err(err).Str("component", "metadb").Str("repo", repo).Msg("failed to sync repo")
			}
		}()

		partial, err = parseStorageRepo(ctx, repo, metaDB, storeController, log, opts)
	}()

	return partial, err
}

// parseStorageRepo parses repo into the metaDB unless its metadata is newer than its
// index.json and already records every descriptor a full parse would write.
// Errors are logged here, and partial is reported the same way parseRepo does.
func parseStorageRepo(ctx context.Context, repo string, metaDB mTypes.MetaDB, storeController stypes.StoreController,
	log log.Logger, opts parseOptions,
) (bool, error) {
	imgStore := storeController.GetImageStore(repo)

	_, _, storageLastUpdated, err := imgStore.StatIndex(repo)
	if err != nil {
		if opts.background && errors.Is(err, zerr.ErrRepoNotFound) {
			// Deleted through the API after the storage listing; the delete
			// path removes its RepoMeta.
			log.Info().Str("component", "metadb").Str("repo", repo).
				Msg("repo was deleted during the background storage parse, skipping it")

			return false, nil
		}

		log.Error().Err(err).Str("rootDir", imgStore.RootDir()).
			Str("repo", repo).Msg("failed to sync repo")

		return false, err
	}

	metaLastUpdated := metaDB.GetRepoLastUpdated(repo)
	// A zero meta time means the repo has no metadata yet, so it is always parsed.
	// A newer meta time only means a meta write happened after the index write.
	checkMetadata := !metaLastUpdated.IsZero() && storageLastUpdated.Before(metaLastUpdated)

	partial, err := parseRepoWith(ctx, repo, metaDB, storeController, log, checkMetadata, opts)
	if err != nil {
		if opts.background && errors.Is(err, zerr.ErrRepoNotFound) {
			// Deleted after the stat above but before the parse took the repo
			// read lock; the delete path removes its RepoMeta.
			log.Info().Str("component", "metadb").Str("repo", repo).
				Msg("repo was deleted during the background storage parse, skipping it")

			return false, nil
		}

		log.Error().Err(err).Str("repo", repo).Str("rootDir", imgStore.RootDir()).Msg("failed to sync repo")

		return false, err
	}

	return partial, nil
}

// FastRestartStamp combines this binary's identity (binaryVersion, from version.CurrentBinaryVersion)
// with a fingerprint of the storage config into the stamp used to gate a fast restart.
func FastRestartStamp(binaryVersion, storageFingerprint string) string {
	if binaryVersion == "" || storageFingerprint == "" {
		return ""
	}

	return binaryVersion + "|" + storageFingerprint
}

// MaybeParseStorage conditionally runs ParseStorage based on a fast-restart stamp stored in metaDB.
// When fastRestart is true and the metaDB carries a stamp matching this binary and storage config,
// the full walk is skipped under the assumption that metaDB is consistent with storage from the
// previous run.
func MaybeParseStorage(metaDB mTypes.MetaDB, storeController stypes.StoreController,
	fastRestart bool, fastRestartStamp string, log log.Logger,
) error {
	return maybeParseStorage(context.Background(), metaDB, storeController, fastRestart, fastRestartStamp, log, nil,
		parseOptions{})
}

func maybeParseStorage(ctx context.Context, metaDB mTypes.MetaDB, storeController stypes.StoreController,
	fastRestart bool, fastRestartStamp string, log log.Logger, metrics monitoring.MetricServer, opts parseOptions,
) error {
	if fastRestart {
		if fastRestartStamp == "" {
			log.Info().Str("component", "metadb").
				Msg("fast-restart enabled but no stamp is available; falling back to full parse")
		} else {
			storedStamp, err := metaDB.GetFastRestartStamp()
			switch {
			case err != nil:
				log.Warn().Err(err).Str("component", "metadb").
					Msg("failed to read fast-restart stamp, falling back to full parse")
			case storedStamp == fastRestartStamp:
				log.Info().Str("component", "metadb").Str("fastRestartStamp", storedStamp).
					Msg("metaDB fast-restart stamp matches, skipping full storage parse")

				setMetaParseComplete(metrics)

				return nil
			case storedStamp == "":
				log.Info().Str("component", "metadb").
					Msg("metaDB has no fast-restart stamp, running full parse")
			default:
				log.Info().Str("component", "metadb").
					Str("storedStamp", storedStamp).Str("currentStamp", fastRestartStamp).
					Msg("metaDB fast-restart stamp differs, running full parse")
			}
		}
	}

	stats, err := parseStorageWith(ctx, metaDB, storeController, log, metrics, opts)
	if err != nil {
		return err
	}

	// A background walk serves writers while it runs, so a failed or partial
	// repo may hold RepoMeta that maps a tag to an older digest. Report it as
	// an error so the parse never becomes Ready and retention stays held; the
	// blocking path keeps returning nil, as before.
	if opts.background && !stats.complete() {
		log.Warn().Str("component", "metadb").
			Int("failedRepos", stats.failedRepos).Int("partialRepos", stats.partialRepos).
			Msg("background storage parse incomplete; skipping fast-restart stamp so the next restart reparses")

		return fmt.Errorf("%w: %d failed, %d partial repos", errStorageParseIncomplete,
			stats.failedRepos, stats.partialRepos)
	}

	if fastRestartStamp == "" {
		// go run/go test builds have no stamp, so always reparse.
		return nil
	}

	// Leave the stamp untouched on an incomplete walk so the next restart
	// reparses and can recover.
	if !stats.complete() {
		log.Warn().Str("component", "metadb").
			Int("failedRepos", stats.failedRepos).Int("partialRepos", stats.partialRepos).
			Msg("storage parse incomplete; skipping fast-restart stamp so the next restart reparses")

		return nil
	}

	if err := metaDB.SetFastRestartStamp(fastRestartStamp); err != nil {
		log.Warn().Err(err).Str("component", "metadb").
			Msg("failed to write fast-restart stamp; next restart will reparse")
	}

	return nil
}

// getReposToBeDeleted will return all repos that are found in metaDB but not found in storage anymore.
func getReposToBeDeleted(allStorageRepos []string, allMetaDBRepos []string) []string {
	toBeDeleted := []string{}

	storageRepoNameSet := make(map[string]struct{}, len(allStorageRepos))

	for i := range allStorageRepos {
		storageRepoNameSet[allStorageRepos[i]] = struct{}{}
	}

	for _, metaDBRepo := range allMetaDBRepos {
		if _, found := storageRepoNameSet[metaDBRepo]; !found {
			toBeDeleted = append(toBeDeleted, metaDBRepo)
		}
	}

	return toBeDeleted
}

// ParseRepo reads the contents of a repo and syncs all images and signatures found.
func ParseRepo(repo string, metaDB mTypes.MetaDB, storeController stypes.StoreController, log log.Logger) error {
	_, err := parseRepo(repo, metaDB, storeController, log, false)

	return err
}

// parseRepo syncs images and signatures in a repo. With checkMetadata set, it skips the
// sync when the metaDB already records every descriptor a full parse would write.
// It returns partial=true when a manifest blob was missing, including when that blob
// was the only gap in an otherwise newer metaDB.
func parseRepo(repo string, metaDB mTypes.MetaDB, storeController stypes.StoreController, log log.Logger,
	checkMetadata bool,
) (bool, error) {
	return parseRepoWith(context.Background(), repo, metaDB, storeController, log, checkMetadata, parseOptions{})
}

// heldRepoReadLockStore is the view parseRepoWith parses through once it holds
// the repo read lock: taking a read lock again is a no-op, so the Cosign and
// Notation signature-layer helpers don't re-acquire it. Go's RWMutex blocks new
// readers once a writer is waiting, so with a writer queued behind the first
// read lock (any push, once the server is live) a second acquisition blocks
// behind the writer, and the writer waits on the first read lock forever.
// Every data method still runs against the real store.
type heldRepoReadLockStore struct {
	stypes.ImageStore
}

func (heldRepoReadLockStore) WithRepoReadLock(_ string, wrappedFunc func() error) error {
	return wrappedFunc()
}

func (heldRepoReadLockStore) WithBlobstoreReadLock(wrappedFunc func() error) error {
	return wrappedFunc()
}

func (heldRepoReadLockStore) RLock(*time.Time)   {}
func (heldRepoReadLockStore) RUnlock(*time.Time) {}

// perReadLockStore is the view the background walk parses through: each storage
// read takes the repo read lock for that read only, so a writer queued on the
// store lock waits for at most one read, never for the parse's metaDB writes.
// Taking a read lock through the view is a no-op, so the signature-layer helpers'
// WithRepoReadLock doesn't hold it across their reads either, and no read lock is
// ever taken while another is held (see heldRepoReadLockStore).
type perReadLockStore struct {
	stypes.ImageStore
}

func (perReadLockStore) WithRepoReadLock(_ string, wrappedFunc func() error) error {
	return wrappedFunc()
}

func (perReadLockStore) WithBlobstoreReadLock(wrappedFunc func() error) error {
	return wrappedFunc()
}

func (perReadLockStore) RLock(*time.Time)   {}
func (perReadLockStore) RUnlock(*time.Time) {}

func (s perReadLockStore) GetIndexContent(repo string) ([]byte, error) {
	var (
		blob []byte
		err  error
	)

	_ = s.ImageStore.WithRepoReadLock(repo, func() error {
		blob, err = s.ImageStore.GetIndexContent(repo)

		return nil
	})

	return blob, err
}

func (s perReadLockStore) StatIndex(repo string) (bool, int64, time.Time, error) {
	var (
		found   bool
		size    int64
		modTime time.Time
		err     error
	)

	_ = s.ImageStore.WithRepoReadLock(repo, func() error {
		found, size, modTime, err = s.ImageStore.StatIndex(repo)

		return nil
	})

	return found, size, modTime, err
}

func (s perReadLockStore) GetBlobContent(repo string, digest godigest.Digest) ([]byte, error) {
	var (
		blob []byte
		err  error
	)

	_ = s.ImageStore.WithRepoReadLock(repo, func() error {
		blob, err = s.ImageStore.GetBlobContent(repo, digest)

		return nil
	})

	return blob, err
}

func (s perReadLockStore) StatBlob(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
	var (
		found   bool
		size    int64
		modTime time.Time
		err     error
	)

	_ = s.ImageStore.WithRepoReadLock(repo, func() error {
		found, size, modTime, err = s.ImageStore.StatBlob(repo, digest)

		return nil
	})

	return found, size, modTime, err
}

// taggedRef is a tag parseRepoWith recorded in RepoMeta, kept so the
// background walk can verify it survived concurrent RepoMeta writers.
type taggedRef struct {
	tag     string
	desc    ispec.Descriptor
	setOpts []mTypes.SetRepoReferenceOption
}

func parseRepoWith(ctx context.Context, repo string, metaDB mTypes.MetaDB, storeController stypes.StoreController,
	log log.Logger, checkMetadata bool, opts parseOptions,
) (bool, error) {
	store := storeController.GetImageStore(repo)

	if !opts.background {
		return parseRepoHoldingReadLock(ctx, repo, metaDB, store, log, checkMetadata, opts)
	}

	// The background walk runs while the server is live. The store read lock is
	// store-wide and a queued writer blocks every later reader, so holding it across
	// the repo's metaDB writes (seconds for a large repo on a remote metaDB) stalls
	// every request on the instance. Parse instead through a view that takes the read
	// lock per storage read, then re-read index.json: if it changed while we wrote,
	// a concurrent push or delete may have run its metaDB hook before our writes, so
	// the new index is parsed again in full.
	view := stypes.ImageStore(perReadLockStore{ImageStore: store})

	for attempt := 1; attempt <= parseRepoOptimisticAttempts; attempt++ {
		indexBlob, err := view.GetIndexContent(repo)
		if err != nil {
			log.Error().Err(err).Str("repository", repo).Msg("failed to read index.json for repo")

			return false, err
		}

		pendingSignatures := map[godigest.Digest]string{}

		partial, err := applyRepoIndex(ctx, repo, indexBlob, metaDB, view, log, checkMetadata, opts,
			pendingSignatures)
		if err != nil {
			return partial, err
		}

		state, err := recheckRepoIndex(repo, indexBlob, metaDB, store)
		if err != nil {
			return partial, err
		}

		switch state {
		case repoIndexDeleted:
			log.Info().Str("component", "metadb").Str("repository", repo).
				Msg("repo was deleted while it was parsed, removed its meta again")

			return partial, nil
		case repoIndexUnchanged:
			return partial, verifyPendingSignatures(ctx, repo, pendingSignatures, metaDB, log)
		case repoIndexChanged:
			log.Info().Str("component", "metadb").Str("repository", repo).Int("attempt", attempt).
				Msg("index.json changed while the repo was parsed, parsing it again")
		}
	}

	log.Warn().Str("component", "metadb").Str("repository", repo).
		Msg("index.json keeps changing during the parse, parsing it under the repo read lock")

	return parseRepoHoldingReadLock(ctx, repo, metaDB, store, log, checkMetadata, opts)
}

// parseRepoOptimisticAttempts bounds how often the background walk parses a repo
// without holding the read lock across it before falling back to
// parseRepoHoldingReadLock, which freezes index.json.
const parseRepoOptimisticAttempts = 3

// parseRepoHoldingReadLock parses the repo under one read lock held for the whole
// repo, which keeps index.json fixed: a push or delete of this repo waits until the
// parse is done, so its metaDB hook lands after our writes. The lock is taken
// exactly once and the parse goes through a view that never re-acquires it (see
// heldRepoReadLockStore).
func parseRepoHoldingReadLock(ctx context.Context, repo string, metaDB mTypes.MetaDB, store stypes.ImageStore,
	log log.Logger, checkMetadata bool, opts parseOptions,
) (bool, error) {
	var partial bool

	// Signed manifests whose validity is checked once the read lock is released.
	pendingSignatures := map[godigest.Digest]string{}

	err := store.WithRepoReadLock(repo, func() error {
		imageStore := stypes.ImageStore(heldRepoReadLockStore{ImageStore: store})

		indexBlob, err := imageStore.GetIndexContent(repo)
		if err != nil {
			log.Error().Err(err).Str("repository", repo).Msg("failed to read index.json for repo")

			return err
		}

		partial, err = applyRepoIndex(ctx, repo, indexBlob, metaDB, imageStore, log, checkMetadata, opts,
			pendingSignatures)

		return err
	})
	if err != nil {
		return partial, err
	}

	return partial, verifyPendingSignatures(ctx, repo, pendingSignatures, metaDB, log)
}

// verifyPendingSignatures checks signature validity for the signed manifests a
// parse recorded. The trust store opens signature blobs through GetBlob, which
// takes the repo read lock itself, so this runs with no lock held.
func verifyPendingSignatures(ctx context.Context, repo string, pendingSignatures map[godigest.Digest]string,
	metaDB mTypes.MetaDB, log log.Logger,
) error {
	for digest, reference := range pendingSignatures {
		if err := updateSignaturesValidity(ctx, repo, reference, digest, metaDB, log); err != nil {
			return err
		}
	}

	return nil
}

type repoIndexState int

const (
	repoIndexUnchanged repoIndexState = iota
	repoIndexChanged
	repoIndexDeleted
)

// recheckRepoIndex re-reads index.json under the repo read lock after a parse that
// did not hold it, and compares it with the bytes that were parsed. A repo deleted
// in the meantime may have had its RepoMeta removed by the delete hook before the
// parse wrote it back, so its RepoMeta is deleted again, still under the lock so a
// push that recreates the repo can't land in between.
func recheckRepoIndex(repo string, parsed []byte, metaDB mTypes.MetaDB, store stypes.ImageStore,
) (repoIndexState, error) {
	state := repoIndexUnchanged

	err := store.WithRepoReadLock(repo, func() error {
		current, err := store.GetIndexContent(repo)

		switch {
		case errors.Is(err, zerr.ErrRepoNotFound):
			state = repoIndexDeleted

			return metaDB.DeleteRepoMeta(repo)
		case err != nil:
			return err
		case !bytes.Equal(current, parsed):
			state = repoIndexChanged
		}

		return nil
	})

	return state, err
}

// applyRepoIndex writes the RepoMeta for one index.json snapshot of the repo. It
// reads storage only through imageStore, whose locking the caller chooses.
func applyRepoIndex(ctx context.Context, repo string, indexBlob []byte, metaDB mTypes.MetaDB,
	imageStore stypes.ImageStore, log log.Logger, checkMetadata bool, opts parseOptions,
	pendingSignatures map[godigest.Digest]string,
) (bool, error) {
	var partial bool

	var indexContent ispec.Index

	err := json.Unmarshal(indexBlob, &indexContent)
	if err != nil {
		log.Error().Err(err).Str("repository", repo).Msg("failed to unmarshal index.json for repo")

		return partial, err
	}

	if checkMetadata {
		repoMeta, err := metaDB.GetRepoMeta(context.Background(), repo)
		if err != nil && !errors.Is(err, zerr.ErrRepoMetaNotFound) {
			return partial, err
		}

		if err == nil {
			covered, blobMissing := checkRepoMetaCoverage(repo, repoMeta, indexContent.Manifests, imageStore)
			if covered {
				return blobMissing, nil
			}

			log.Info().Str("repository", repo).
				Msg("repository metadata is newer than the index and does not cover it, syncing")
		}
	}

	// Collect tags that exist in storage to preserve them
	tagsToKeep := make(map[string]bool)

	for _, manifest := range indexContent.Manifests {
		tag := manifest.Annotations[ispec.AnnotationRefName]
		if tag != "" && !zcommon.IsReferrersTag(tag) {
			tagsToKeep[tag] = true
		}
	}

	err = metaDB.ResetRepoReferences(repo, tagsToKeep)
	if err != nil && !errors.Is(err, zerr.ErrRepoMetaNotFound) {
		log.Error().Err(err).Str("repository", repo).Msg("failed to reset tag field in RepoMetadata for repo")

		return partial, err
	}

	// Storage has no pull history. Give newly recovered statistics one full
	// pull-retention window, using the same timestamp for every image in the repo.
	initialPullTimestamp := mTypes.WithInitialPullTimestamp(time.Now())

	var tagged []taggedRef

	for _, manifest := range indexContent.Manifests {
		tag := manifest.Annotations[ispec.AnnotationRefName]

		if zcommon.IsReferrersTag(tag) {
			continue
		}

		manifestBlob, err := imageStore.GetBlobContent(repo, manifest.Digest)
		if err != nil {
			// Handle missing blobs gracefully - log warning and continue with other manifests
			var pathNotFoundErr driver.PathNotFoundError
			if errors.Is(err, zerr.ErrBlobNotFound) || errors.As(err, &pathNotFoundErr) {
				log.Warn().Err(err).Str("repository", repo).Str("digest", manifest.Digest.String()).
					Msg("skipping missing manifest blob, continuing repo parse")

				partial = true

				continue
			}

			log.Error().Err(err).Str("repository", repo).Str("digest", manifest.Digest.String()).
				Msg("failed to get blob for image")

			return partial, err
		}

		reference := tag

		if tag == "" {
			reference = manifest.Digest.String()
		}

		// The push time only lives in the metaDB; when it is lost, the manifest blob's storage
		// mod time is the closest remaining record of when the image was pushed. Pass it as a
		// hint so a metaDB rebuild doesn't stamp every image with the current time.
		setOpts := []mTypes.SetRepoReferenceOption{initialPullTimestamp}
		if found, _, modTime, err := imageStore.StatBlob(repo, manifest.Digest); err == nil && found {
			setOpts = append(setOpts, mTypes.WithPushTimestamp(modTime))
		}

		recorded, err := setImageMetaFromInput(ctx, repo, reference, manifest.MediaType, manifest.Digest,
			manifestBlob, imageStore, metaDB, log, pendingSignatures, setOpts...)
		if err != nil {
			log.Error().Err(err).Str("repository", repo).Str("tag", tag).
				Msg("failed to set metadata for image")

			return partial, err
		}

		if recorded && tag != "" {
			tagged = append(tagged, taggedRef{tag: tag, desc: manifest, setOpts: setOpts})
		}
	}

	if opts.background && len(tagged) > 0 &&
		!repairTags(ctx, repo, metaDB, imageStore, tagged, opts.repairSettle, log) {
		partial = true
	}

	return partial, nil
}

// repairTagsRounds bounds how often repairTags re-reads RepoMeta and re-applies
// overwritten tags before giving up and marking the repo partial.
const repairTagsRounds = 2

// repairTagsSettle is how long repairTags waits after the last RepoMeta write of
// a repo parse before each verification read, on metaDB drivers whose RepoMeta
// writes are not serialized (DynamoDB). See repairTags.
const repairTagsSettle = 500 * time.Millisecond

// repairTags re-reads RepoMeta after a background repo parse and re-applies any
// tag that is missing or points at another digest than the one parsed.
//
// The metaDB drivers update RepoMeta as a read-modify-write of the whole record.
// BoltDB serializes those in transactions and Redis under a per-repo lock, but
// DynamoDB does not, so a pull-stats update (UpdateStatsOnDownload) or a
// push/sync hook that read RepoMeta before one of our SetRepoReference writes
// and wrote after it puts back a copy without our tag. The tags parsed are the
// truth for the index.json snapshot being applied (parseRepoWith re-parses the
// repo if index.json changed meanwhile): whatever a concurrent writer added on
// top (stats, signatures, its own tags) is kept and only our tags are re-applied. A lost download-count increment from
// the same race is not recovered; that race exists between any two concurrent
// RepoMeta writers on DynamoDB, with or without the walk.
//
// A writer that read RepoMeta before our last write can land its stale copy
// after a verification read, so each read first waits settle after our last
// write (parseOptions.repairSettle; zero on BoltDB and Redis, which serialize
// RepoMeta writes). That bounds, but does not close, the race: a stale
// read-modify-write whose write lands more than settle after our last write
// still drops the tag, unnoticed until the next full parse. Closing it needs
// conditional (versioned) RepoMeta writes in the DynamoDB driver.
//
// Returns false when tags are still wrong after repairTagsRounds, so the walk
// counts the repo as partial and skips the fast-restart stamp.
func repairTags(ctx context.Context, repo string, metaDB mTypes.MetaDB, imageStore stypes.ImageStore,
	tagged []taggedRef, settle time.Duration, log log.Logger,
) bool {
	for round := 0; ; round++ {
		if !sleepCtx(ctx, settle) {
			return false
		}

		repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
		if err != nil {
			log.Warn().Err(err).Str("component", "metadb").Str("repository", repo).
				Msg("failed to re-read repo meta after background parse")

			return false
		}

		var lost []taggedRef

		for _, ref := range tagged {
			if desc, ok := repoMeta.Tags[ref.tag]; !ok || desc.Digest != ref.desc.Digest.String() {
				lost = append(lost, ref)
			}
		}

		if len(lost) == 0 {
			return true
		}

		if round >= repairTagsRounds {
			log.Warn().Str("component", "metadb").Str("repository", repo).Int("tags", len(lost)).
				Msg("tags keep getting overwritten by concurrent metaDB writers; the next parse retries")

			return false
		}

		log.Warn().Str("component", "metadb").Str("repository", repo).Int("tags", len(lost)).
			Msg("a concurrent metaDB write overwrote parsed tags, re-applying them")

		for _, ref := range lost {
			blob, err := imageStore.GetBlobContent(repo, ref.desc.Digest)
			if err != nil {
				return false
			}

			if _, err := setImageMetaFromInput(ctx, repo, ref.tag, ref.desc.MediaType, ref.desc.Digest, blob,
				imageStore, metaDB, log, nil, ref.setOpts...); err != nil {
				return false
			}
		}
	}
}

// sleepCtx waits for d, returning false if ctx is cancelled first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}

	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// checkRepoMetaCoverage decides whether the startup walk can skip this repo.
// A newer RepoLastUpdated only means some meta write happened after index.json was
// written. One later push refreshes that timestamp while older tags, untagged
// manifests, and signatures are still missing, and those missing rows are what
// search and retention then ignore. Skip only when every index descriptor a full
// parse would record is already in repoMeta.
//
// The second result is true when a descriptor's manifest blob is gone. The parse
// body logs that and writes nothing, so the gap must not send the repo through
// ResetRepoReferences on every start. imageStore takes the repo read lock that
// StatBlob requires, either for the whole parse or per read.
func checkRepoMetaCoverage(repo string, repoMeta mTypes.RepoMeta, manifests []ispec.Descriptor,
	imageStore stypes.ImageStore,
) (bool, bool) {
	signatures := collectSignatureManifestDigests(repoMeta)
	legacyCosign := collectLegacyCosignDigests(manifests)

	var missingBlob bool

	for _, manifest := range manifests {
		if parseSkipsDescriptor(manifest) {
			continue
		}

		digest := manifest.Digest.String()
		tag := manifest.Annotations[ispec.AnnotationRefName]

		if _, signed := signatures[digest]; signed && isSignatureRecord(tag, digest, legacyCosign) {
			continue
		}

		if descriptorIsIndexed(repoMeta, tag, digest) {
			continue
		}

		absent, statFailed := statManifestBlob(imageStore, repo, manifest.Digest)
		if statFailed {
			return false, false
		}

		if absent {
			missingBlob = true

			continue
		}

		return false, false
	}

	return true, missingBlob
}

// collectSignatureManifestDigests collects signature-manifest digests already stored for
// the repo. AddManifestSignature records them under the signed image, not as tags
// or statistics, so a coverage check that only looked at Tags and Statistics would
// treat every signature as missing and reparse signed repositories on every start.
// Empty digests are placeholders that reserve the legacy cosign slot. They are not
// manifests in the index.
func collectSignatureManifestDigests(repoMeta mTypes.RepoMeta) map[string]struct{} {
	signatures := make(map[string]struct{})

	for _, byType := range repoMeta.Signatures {
		for _, entries := range byType {
			for _, signature := range entries {
				if signature.SignatureManifestDigest == "" {
					continue
				}

				signatures[signature.SignatureManifestDigest] = struct{}{}
			}
		}
	}

	return signatures
}

// collectLegacyCosignDigests collects index digests that appear under a
// sha256-<hex>.sig tag. That tag is the only reference isSignature treats as a
// legacy cosign signature. The same blob can also be pushed under an ordinary tag,
// and that alias is stored as an image, with a tag and statistics. The set exists
// so the .sig entry can be ignored once it is in Signatures, while the alias still
// has to be present.
func collectLegacyCosignDigests(manifests []ispec.Descriptor) map[string]struct{} {
	digests := make(map[string]struct{})

	for _, manifest := range manifests {
		tag := manifest.Annotations[ispec.AnnotationRefName]
		if zcommon.IsCosignSignature(tag) {
			digests[manifest.Digest.String()] = struct{}{}
		}
	}

	return digests
}

// parseSkipsDescriptor reports whether a full parse skips this index entry.
// Referrers tags are not image tags, and SetImageMetaFromInput returns without
// writing anything for a media type that is neither an image manifest nor an index.
// Counting either as missing would reparse the repo on every start.
func parseSkipsDescriptor(manifest ispec.Descriptor) bool {
	tag := manifest.Annotations[ispec.AnnotationRefName]
	if zcommon.IsReferrersTag(tag) {
		return true
	}

	return !compat.IsImageManifestMediaType(manifest.MediaType) && !compat.IsImageIndexMediaType(manifest.MediaType)
}

// isSignatureRecord reports whether this descriptor is the signature record itself.
// AddManifestSignature stores that record and returns before SetRepoReference, so the
// descriptor never gets a tag mapping or statistics. Requiring either would make the
// repo look incomplete forever.
//
// The sha256-<hex>.sig tag is that record for a legacy cosign blob. Any other tag of
// a digest that also appears in legacyCosign is an ordinary alias of the same blob.
// isSignature does not treat the alias as a signature, so the alias still needs a tag
// and statistics. A digest that has no .sig tag is a subject-based signature, such as
// notation or cosign with a subject. Those have no statistics either, and they stay
// exempt so a signed repository is not reparsed on every start.
func isSignatureRecord(tag, digest string, legacyCosign map[string]struct{}) bool {
	if zcommon.IsCosignSignature(tag) {
		return true
	}

	_, legacy := legacyCosign[digest]

	return !legacy
}

// descriptorIsIndexed reports whether this image descriptor is already indexed.
// An untagged manifest only needs a statistics row, because the parse stores it
// under the digest rather than a tag. A tagged manifest also needs Tags[tag] to
// point at this digest. A lost tag, or a tag that still names an older digest,
// has to be parsed again or search keeps listing the wrong image.
func descriptorIsIndexed(repoMeta mTypes.RepoMeta, tag, digest string) bool {
	if _, hasStats := repoMeta.Statistics[digest]; !hasStats {
		return false
	}

	if tag == "" {
		return true
	}

	return repoMeta.Tags[tag].Digest == digest
}

// statManifestBlob looks up a manifest whose meta row is missing. It is called only
// for those descriptors, so a repo that is already covered does not stat every blob.
//
// The first result is true when the blob is gone. The parse body writes nothing in
// that case, so the descriptor is not a reason to sync. The second result is true
// for any other stat failure. The caller then parses, because a storage error is
// not proof that the blob is absent.
func statManifestBlob(imageStore stypes.ImageStore, repo string, digest godigest.Digest) (bool, bool) {
	found, _, _, err := imageStore.StatBlob(repo, digest)
	if found && err == nil {
		return false, false
	}

	var pathNotFoundErr driver.PathNotFoundError
	if !found && (errors.Is(err, zerr.ErrBlobNotFound) || errors.As(err, &pathNotFoundErr)) {
		return true, false
	}

	return false, true
}

func getAllRepos(storeController stypes.StoreController, log log.Logger) ([]string, error) {
	allRepos := make([]string, 0)
	repoSet := make(map[string]struct{})

	// Process substores first
	if storeController.GetImageSubStores() != nil {
		for _, store := range storeController.GetImageSubStores() {
			substoreRepos, err := store.GetRepositories()
			if err != nil {
				log.Error().Err(err).Str("rootDir", store.RootDir()).
					Msg("failed to get all repo names present under rootDir")

				return nil, err
			}

			for _, repo := range substoreRepos {
				if _, exists := repoSet[repo]; !exists {
					allRepos = append(allRepos, repo)
					repoSet[repo] = struct{}{}
				}
			}
		}
	}

	// Process default store, skipping repos already in the set
	defaultRepos, err := storeController.GetDefaultImageStore().GetRepositories()
	if err != nil {
		log.Error().Err(err).Str("rootDir", storeController.GetDefaultImageStore().RootDir()).
			Msg("failed to get all repo names present under rootDir")

		return nil, err
	}

	for _, repo := range defaultRepos {
		if _, exists := repoSet[repo]; !exists {
			allRepos = append(allRepos, repo)
			repoSet[repo] = struct{}{}
		}
	}

	return allRepos, nil
}

func GetSignatureLayersInfo(repo, tag, manifestDigest, signatureType string, manifestBlob []byte,
	imageStore stypes.ImageStore, log log.Logger,
) ([]mTypes.LayerInfo, error) {
	switch signatureType {
	case zcommon.CosignSignature:
		return getCosignSignatureLayersInfo(repo, tag, manifestDigest, manifestBlob, imageStore, log)
	case zcommon.NotationSignature:
		return getNotationSignatureLayersInfo(repo, manifestDigest, manifestBlob, imageStore, log)
	default:
		return []mTypes.LayerInfo{}, nil
	}
}

func getCosignSignatureLayersInfo(
	repo, tag, manifestDigest string, manifestBlob []byte, imageStore stypes.ImageStore, log log.Logger,
) ([]mTypes.LayerInfo, error) {
	layers := []mTypes.LayerInfo{}

	var manifestContent ispec.Manifest
	if err := json.Unmarshal(manifestBlob, &manifestContent); err != nil {
		log.Error().Err(err).Str("repository", repo).Str("reference", tag).Str("digest", manifestDigest).Msg(
			"failed to marshal blob index")

		return layers, err
	}

	err := imageStore.WithRepoReadLock(repo, func() error {
		for _, layer := range manifestContent.Layers {
			// the layer is loaded from storage when the signature is verified, it only has to be there
			if _, _, _, err := imageStore.StatBlob(repo, layer.Digest); err != nil {
				log.Error().Err(err).Str("repository", repo).Str("reference", tag).Str("layerDigest", layer.Digest.String()).Msg(
					"failed to get cosign signature layer")

				return err
			}

			// The legacy cosign annotation is absent on sigstore-bundle referrers (and any other
			// non-legacy cosign format) by design. SignatureKey is simply left
			// empty below in that case.
			layerSigKey, ok := layer.Annotations[zcommon.CosignSigKey]
			if !ok {
				log.Debug().Str("repository", repo).Str("reference", tag).Str("layerDigest", layer.Digest.String()).Msg(
					"cosign signature layer has no legacy signature-key annotation")
			}

			layers = append(layers, mTypes.LayerInfo{
				LayerDigest:  layer.Digest.String(),
				SignatureKey: layerSigKey,
			})
		}

		return nil
	})

	return layers, err
}

func getNotationSignatureLayersInfo(
	repo, manifestDigest string, manifestBlob []byte, imageStore stypes.ImageStore, log log.Logger,
) ([]mTypes.LayerInfo, error) {
	layers := []mTypes.LayerInfo{}

	var manifestContent ispec.Manifest
	if err := json.Unmarshal(manifestBlob, &manifestContent); err != nil {
		log.Error().Err(err).Str("repository", repo).Str("reference", manifestDigest).Msg(
			"failed to marshal blob index")

		return layers, err
	}

	// skip if is a notation index
	if manifestContent.MediaType == ispec.MediaTypeImageIndex {
		return []mTypes.LayerInfo{}, nil
	}

	if len(manifestContent.Layers) != 1 {
		log.Error().Err(zerr.ErrBadManifest).Str("repository", repo).Str("reference", manifestDigest).
			Msg("notation signature manifest requires exactly one layer but it does not")

		return layers, zerr.ErrBadManifest
	}

	layer := manifestContent.Layers[0].Digest

	err := imageStore.WithRepoReadLock(repo, func() error {
		// the layer is loaded from storage when the signature is verified, it only has to be there
		if _, _, _, err := imageStore.StatBlob(repo, layer); err != nil {
			log.Error().Err(err).Str("repository", repo).Str("reference", manifestDigest).Str("layerDigest", layer.String()).Msg(
				"failed to get notation signature blob")

			return err
		}

		layerSigKey := manifestContent.Layers[0].MediaType

		layers = append(layers, mTypes.LayerInfo{
			LayerDigest:  layer.String(),
			SignatureKey: layerSigKey,
		})

		return nil
	})

	return layers, err
}

// SetImageMetaFromInput tries to set manifest metadata and update repo metadata by adding the current tag
// (in case the reference is a tag). The function expects image manifests and indexes (multi arch images).
func SetImageMetaFromInput(ctx context.Context, repo, reference, mediaType string, digest godigest.Digest, blob []byte,
	imageStore stypes.ImageStore, metaDB mTypes.MetaDB, log log.Logger, setOpts ...mTypes.SetRepoReferenceOption,
) error {
	_, err := setImageMetaFromInput(ctx, repo, reference, mediaType, digest, blob, imageStore, metaDB, log, nil,
		setOpts...)

	return err
}

// setImageMetaFromInput is SetImageMetaFromInput, also reporting whether the
// reference was recorded through SetRepoReference (false for signatures, which
// are stored as signature meta, and for unsupported media types).
//
// A non-nil pendingSignatures means the caller holds the repo read lock: signature
// validity is not checked here but the signed manifest is recorded in it, and the
// caller verifies it after releasing the lock (the trust store reads signature
// blobs through GetBlob, which takes the read lock again). Other callers (push,
// sync) verify signatures immediately.
func setImageMetaFromInput(ctx context.Context, repo, reference, mediaType string, digest godigest.Digest,
	blob []byte, imageStore stypes.ImageStore, metaDB mTypes.MetaDB, log log.Logger,
	pendingSignatures map[godigest.Digest]string, setOpts ...mTypes.SetRepoReferenceOption,
) (bool, error) {
	var imageMeta mTypes.ImageMeta

	if compat.IsImageManifestMediaType(mediaType) { //nolint:gocritic // not converting to switch-case
		manifestContent := ispec.Manifest{}
		configContent := ispec.Image{}

		err := json.Unmarshal(blob, &manifestContent)
		if err != nil {
			log.Error().Err(err).Str("component", "metadb").Msg("failed to unmarshal image manifest")

			return false, err
		}

		if manifestContent.Config.MediaType == ispec.MediaTypeImageConfig ||
			compat.IsCompatibleConfigMediaType(manifestContent.Config.MediaType) {
			configBlob, err := imageStore.GetBlobContent(repo, manifestContent.Config.Digest)
			if err != nil {
				return false, err
			}

			err = json.Unmarshal(configBlob, &configContent)
			if err != nil {
				return false, err
			}
		}

		if isSig, sigType, signedManifestDigest := isSignature(reference, manifestContent); isSig {
			layers, err := GetSignatureLayersInfo(repo, reference, digest.String(), sigType,
				blob, imageStore, log)
			if err != nil {
				return false, err
			}

			err = metaDB.AddManifestSignature(repo, signedManifestDigest,
				mTypes.SignatureMetadata{
					SignatureType:   sigType,
					SignatureDigest: digest.String(),
					SignatureTag:    reference,
					LayersInfo:      layers,
				})
			if err != nil {
				log.Error().Err(err).Str("repository", repo).Str("tag", reference).
					Str("manifestDigest", signedManifestDigest.String()).
					Msg("failed set signature meta for signed image")

				return false, err
			}

			if pendingSignatures != nil {
				pendingSignatures[signedManifestDigest] = reference

				return false, nil
			}

			return false, updateSignaturesValidity(ctx, repo, reference, signedManifestDigest, metaDB, log)
		}

		imageMeta = convert.GetImageManifestMeta(manifestContent, configContent, int64(len(blob)), digest, mediaType)
	} else if compat.IsImageIndexMediaType(mediaType) {
		indexContent := ispec.Index{}

		err := json.Unmarshal(blob, &indexContent)
		if err != nil {
			return false, err
		}

		imageMeta = convert.GetImageIndexMeta(indexContent, int64(len(blob)), digest, mediaType)
	} else {
		return false, nil
	}

	err := metaDB.SetRepoReference(ctx, repo, reference, imageMeta, setOpts...)
	if err != nil {
		log.Error().Err(err).Str("component", "metadb").Msg("failed to set repo meta")

		return false, err
	}

	return true, nil
}

func updateSignaturesValidity(ctx context.Context, repo, reference string, digest godigest.Digest,
	metaDB mTypes.MetaDB, log log.Logger,
) error {
	err := metaDB.UpdateSignaturesValidity(ctx, repo, digest)
	if err != nil {
		log.Error().Err(err).Str("repository", repo).Str("reference", reference).Str("digest", digest.String()).
			Msg("failed to verify signature validity for signed image")
	}

	return err
}

func isSignature(reference string, manifestContent ispec.Manifest) (bool, string, godigest.Digest) {
	manifestArtifactType := zcommon.GetManifestArtifactType(manifestContent)

	// check notation signature
	if manifestArtifactType == zcommon.ArtifactTypeNotation && manifestContent.Subject != nil {
		return true, NotationType, manifestContent.Subject.Digest
	}

	// check cosign signature
	if zcommon.IsCosignSignatureArtifact(manifestArtifactType, manifestContent.Annotations) &&
		manifestContent.Subject != nil {
		return true, CosignType, manifestContent.Subject.Digest
	}

	if tag := reference; zcommon.IsCosignSignature(reference) {
		// IsCosignSignature matches only "sha256-<64 hex>.sig", so the slice below is in bounds and valid.
		prefixLen := len("sha256-")
		digestLen := 64

		signedImageManifestDigestEncoded := tag[prefixLen : prefixLen+digestLen]

		signedImageManifestDigest := godigest.NewDigestFromEncoded(godigest.SHA256,
			signedImageManifestDigestEncoded)

		return true, CosignType, signedImageManifestDigest
	}

	return false, "", ""
}
