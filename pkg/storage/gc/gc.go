package gc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/cluster"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/retention"
	rTypes "zotregistry.dev/zot/v2/pkg/retention/types"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	"zotregistry.dev/zot/v2/pkg/storage"
	common "zotregistry.dev/zot/v2/pkg/storage/common"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/types"
)

const (
	cosignSignatureTagSuffix = "sig"
	SBOMTagSuffix            = "sbom"
)

type Options struct {
	// will garbage collect blobs older than Delay
	Delay time.Duration

	// MaxSchedulerDelay is the maximum random delay for GC task scheduling
	// Defaults to 30 seconds if not specified
	MaxSchedulerDelay time.Duration

	// TimeWindow restricts when a new periodic GC sweep over all repositories may start
	// to a daily time-of-day window. A sweep that starts inside the window is allowed to
	// run to completion even past the window's end, so GC work stays amortized and
	// orphaned blobs don't outpace a narrow window. The zero value means no restriction.
	TimeWindow config.GCTimeWindow

	ImageRetention config.ImageRetention

	// StagingRoot is the local filesystem root whose <repo>/.sync/<uuid> trees block
	// idle-repository removal during GC for this image store. Populated by RunGCTasks.
	StagingRoot string

	// Cluster is the scale-out configuration. When set, a periodic GC sweep only runs on
	// the repositories the local member owns by the cluster hash, the same member that
	// serves and writes them, so members sharing storage don't collect a repository at
	// the same time. Populated by RunGCTasks.
	Cluster *config.ClusterConfig
}

type GarbageCollect struct {
	imgStore  types.ImageStore
	opts      Options
	metaDB    mTypes.MetaDB
	metaPlan  *gcMetaDBPlan
	policyMgr rTypes.PolicyManager
	auditLog  *zlog.Logger
	log       zlog.Logger
	metrics   monitoring.MetricServer
	// memos holds one WalkMemo per repository for the duration of its pass, so
	// every read of a manifest or index during that pass hits storage once.
	// Passes over one repository never overlap (the repository is locked), and
	// the map is shared by the value-receiver copies of this struct.
	memos *sync.Map
	// scan and recorder are set on the copy of GarbageCollect that plans a repository without
	// the write lock: scan collects the decisions the commit must re-check, recorder defers
	// metaDB writes to the commit.
	scan     *scanRecorder
	recorder *metaRecorder
}

// gcMetaDBPlan delays metadata changes until the pruned index has been committed.
// The plan is scoped to one cleanRepoLocked call and is intentionally not part of
// the MetaDB interface: it protects the storage/index commit boundary without
// changing MetaDB implementations.
type gcMetaDBPlan struct {
	operations []func() error
}

func (gc GarbageCollect) runOrDeferMetaDBOperation(operation func() error) error {
	if gc.metaPlan == nil {
		return operation()
	}

	gc.metaPlan.operations = append(gc.metaPlan.operations, operation)

	return nil
}

func (gc GarbageCollect) commitMetaDBPlan() error {
	if gc.metaPlan == nil {
		return nil
	}

	for _, operation := range gc.metaPlan.operations {
		if err := operation(); err != nil {
			gc.metaPlan.operations = nil

			return err
		}
	}

	gc.metaPlan.operations = nil

	return nil
}

func NewGarbageCollect(imgStore types.ImageStore, metaDB mTypes.MetaDB, opts Options,
	auditLog *zlog.Logger, log zlog.Logger, metrics monitoring.MetricServer,
) GarbageCollect {
	return GarbageCollect{
		memos:     &sync.Map{},
		imgStore:  imgStore,
		metaDB:    metaDB,
		opts:      opts,
		policyMgr: retention.NewPolicyManager(opts.ImageRetention, log, auditLog),
		auditLog:  auditLog,
		log:       log,
		metrics:   metrics,
	}
}

/*
CleanImageStorePeriodically runs a periodic garbage collect on the ImageStore provided in constructor,
given an interval and a Scheduler.
*/
// CleanImageStorePeriodically submits a periodic GC sweep of the image store to the scheduler,
// and returns an OnDemand for running GC before the next periodic sweep is due.
func (gc GarbageCollect) CleanImageStorePeriodically(interval time.Duration, sch *scheduler.Scheduler) *OnDemand {
	maxDelay := gc.opts.MaxSchedulerDelay
	if maxDelay <= 0 {
		maxDelay = 30 * time.Second // default value
	}

	generator := &GCTaskGenerator{
		imgStore:   gc.imgStore,
		gc:         gc,
		maxDelay:   maxDelay,
		timeWindow: gc.opts.TimeWindow,
	}

	sch.SubmitGenerator(generator, interval, scheduler.MediumPriority)

	return newOnDemand(gc, sch, generator)
}

/*
CleanRepo executes a garbage collection of any blob found in storage which is not referenced
in any manifests referenced in repo's index.json
It also gc referrers with missing subject if the Referrer Option is enabled
It also gc untagged manifests.
*/
func (gc GarbageCollect) CleanRepo(ctx context.Context, repo string) error {
	return gc.runCleanRepo(ctx, repo, false)
}

// runCleanRepo is CleanRepo. With skipDeleted, a repository whose directory no longer exists is
// skipped instead of being reported as a failed run: a sweep lists repositories ahead of handing
// out their tasks, and one of them can be deleted before its task runs.
func (gc GarbageCollect) runCleanRepo(ctx context.Context, repo string, skipDeleted bool) error {
	gc.log.Info().Str("module", "gc").
		Msg("executing gc of orphaned blobs for " + path.Join(gc.imgStore.RootDir(), repo))

	start := time.Now()

	if err := gc.cleanRepo(ctx, repo); err != nil {
		if skipDeleted && errors.Is(err, zerr.ErrRepoNotFound) && common.IsRepoDirMissing(gc.imgStore, repo) {
			gc.log.Info().Str("module", "gc").
				Msg("skipping gc of " + path.Join(gc.imgStore.RootDir(), repo) + ", the repository no longer exists")

			return nil
		}

		monitoring.ObserveGCDuration(gc.metrics, time.Since(start))
		monitoring.IncGCRuns(gc.metrics, true)

		errMessage := "failed to run GC for " + path.Join(gc.imgStore.RootDir(), repo)
		gc.log.Error().Err(err).Str("module", "gc").Msg(errMessage)
		gc.log.Info().Str("module", "gc").
			Msg("gc unsuccessfully completed for " + path.Join(gc.imgStore.RootDir(), repo))

		return err
	}

	monitoring.ObserveGCDuration(gc.metrics, time.Since(start))
	monitoring.IncGCRuns(gc.metrics, false)

	gc.log.Info().Str("module", "gc").
		Msg("gc successfully completed for " + path.Join(gc.imgStore.RootDir(), repo))

	return nil
}

// memo returns the WalkMemo for a repository's in-progress pass, or nil (read-
// through) when called outside one.
func (gc GarbageCollect) memo(repo string) *common.WalkMemo {
	if gc.memos == nil {
		return nil
	}

	if v, ok := gc.memos.Load(repo); ok {
		if memo, ok := v.(*common.WalkMemo); ok {
			return memo
		}
	}

	return nil
}

// maxOptimisticGCAttempts bounds how many times a repository scan is redone when storage changes
// underneath it before GC falls back to scanning under the repository cleanup lock.
const maxOptimisticGCAttempts = 3

// errScanConflict reports that the unlocked scan observed storage changing underneath it.
var errScanConflict = errors.New("gc scan conflicted with a concurrent write")

// cleanRepo scans the repository without holding the cleanup lock and applies the outcome in a
// short locked commit. The commit applies nothing when storage no longer matches what the scan
// saw; the scan is then redone.
func (gc GarbageCollect) cleanRepo(ctx context.Context, repo string) error {
	for attempt := 1; attempt <= maxOptimisticGCAttempts; attempt++ {
		plan, err := gc.planRepo(ctx, repo)
		if errors.Is(err, errScanConflict) {
			gc.log.Info().Str("module", "gc").Str("repository", repo).Int("attempt", attempt).
				Msg("storage changed during gc scan, rescanning")

			continue
		}

		if errors.Is(err, errBlobDigestMismatch) {
			gc.log.Warn().Err(err).Str("module", "gc").Str("repository", repo).
				Msg("gc scan read a corrupt blob, scanning under the repository lock")

			return gc.cleanRepoUnderLock(ctx, repo)
		}

		if err != nil {
			return err
		}

		if gc.opts.ImageRetention.DryRun {
			plan.audit.publish(ctx, gc.auditLog)

			return nil
		}

		var committed bool

		err = gc.withCleanupLock(repo, func() error {
			var commitErr error

			committed, commitErr = gc.commitRepo(ctx, repo, plan)

			return commitErr
		})
		if err != nil {
			return err
		}

		if committed {
			return nil
		}

		gc.log.Info().Str("module", "gc").Str("repository", repo).Int("attempt", attempt).
			Msg("storage changed during gc scan, rescanning")
	}

	gc.log.Warn().Str("module", "gc").Str("repository", repo).Int("attempts", maxOptimisticGCAttempts).
		Msg("gc scan kept conflicting with concurrent writes, scanning under the repository lock")

	return gc.cleanRepoUnderLock(ctx, repo)
}

func (gc GarbageCollect) cleanRepoUnderLock(ctx context.Context, repo string) error {
	return gc.withCleanupLock(repo, func() error {
		return gc.cleanRepoLocked(ctx, repo)
	})
}

// withCleanupLock runs wrappedFunc under the repository cleanup lock and records how long the
// lock was waited for and held, once it has been released. Blob deletes happen under this lock:
// with dedupe each delete may move or remove content other repositories link to, and the store
// knows what that takes.
func (gc GarbageCollect) withCleanupLock(repo string, wrappedFunc func() error) error {
	lockStart := time.Now()

	var lockAcquired time.Time

	var lockHold time.Duration

	err := gc.imgStore.WithRepoCleanupLock(repo, func() error {
		lockAcquired = time.Now()
		defer func() { lockHold = time.Since(lockAcquired) }()

		return wrappedFunc()
	})

	if !lockAcquired.IsZero() {
		monitoring.ObserveStorageOperationTime(gc.metrics, lockAcquired.Sub(lockStart),
			storageConstants.StorageOpCleanRepo, storageConstants.StoragePartLockWait)
		monitoring.ObserveStorageOperationTime(gc.metrics, lockHold,
			storageConstants.StorageOpCleanRepo, storageConstants.StoragePartLockHold)
	}

	return err
}

func (gc GarbageCollect) cleanRepoLocked(ctx context.Context, repo string) error {
	// One memo for this pass: the referenced-set and orphan-blob walks each read
	// every manifest and index in the repository, and did so from storage every
	// time, one round-trip per entry. Storage is authoritative again once the
	// pass ends. The cleanup lock is held by cleanRepo via WithRepoCleanupLock.
	if gc.memos != nil {
		gc.memos.Store(repo, common.NewWalkMemo())
		defer gc.memos.Delete(repo)
	}

	if gc.metaDB != nil && !gc.opts.ImageRetention.DryRun {
		gc.metaPlan = &gcMetaDBPlan{}
	}

	/* this index (which represents the index.json of this repo) is the root point from which we
	search for dangling manifests/blobs
	so this index is passed by reference in all functions that modifies it

	Instead of removing manifests one by one with storage APIs we just remove manifests descriptors
	from index.Manifests[] list and update repo's index.json afterwards.

	After updating repo's index.json we clean all unreferenced blobs (manifests included).

	Do not gate on DirExists: it is bool-only and collapses Transient/Permanent Stat into
	ErrRepoNotFound. GetIndex maps Missing → ErrRepoNotFound and preserves outages.
	*/
	index, err := common.GetIndex(gc.imgStore, repo, gc.log)
	if err != nil {
		gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).Msg("failed to read index.json in repo")

		return err
	}

	indexBefore := cloneGCIndex(index)

	// One root Prefetch for the pass so referrer, untagged-identify, stale, and
	// referenced-blob walks do not each pay serial GetIndex/GetManifest on
	// index.json rows. Nested Prefetch stays at recursive walk sites for child
	// descriptors that are not listed at the root.
	gc.memo(repo).Prefetch(ctx, gc.imgStore, repo, index.Manifests, gc.log)
	if zcommon.IsContextDone(ctx) {
		return ctx.Err()
	}

	manifestsBefore := len(index.Manifests)

	// apply tags retention
	if err := gc.removeTagsPerRetentionPolicy(ctx, repo, &index); err != nil {
		return err
	}

	// gc referrers manifests with missing subject and untagged manifests
	if err := gc.removeManifestsPerRepoPolicy(ctx, repo, &index); err != nil {
		return err
	}

	// prune manifest/index descriptors with an unsupported/unknown media type: nothing else
	// in GC ever removes these, and leaving them referenced would orphan (and unchecked-delete)
	// their config/layers while the dangling index.json entry survives.
	if err := gc.removeUnknownMediaTypeManifestEntries(repo, &index); err != nil {
		gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).
			Msg("failed to prune unknown media type manifest entries")

		return err
	}

	// prune manifest/index descriptors whose blobs no longer exist in storage
	if err := gc.removeStaleManifestEntries(repo, &index); err != nil {
		gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).
			Msg("failed to prune stale manifest entries")

		return err
	}

	manifestsDeleted := manifestsBefore - len(index.Manifests)

	var blobsDeleted, uploadsDeleted int

	// DryRun must be a non-destructive simulation: index.json was left untouched above, and blob GC
	// must not delete anything either - it re-reads the on-disk index.json, so running it here would
	// delete blobs for real (e.g. orphaned by manifest-pass edits) while their index entries survive.
	if !gc.opts.ImageRetention.DryRun {
		// Free stale uploads before rewriting index.json. PutIndexContent stages under
		// .uploads/ and needs free space; a leftover failed upload can be what filled the
		// volume. Uploads younger than the GC delay are kept, so RemoveIdleRepository below
		// still sees in-progress sessions.
		uploadsDeleted, err = gc.deleteBlobUploads(repo, gc.opts.Delay)
		if err != nil {
			return err
		}

		// GC removes descriptors or their tag annotations without modifying other descriptor fields.
		indexChanged := gcIndexChanged(indexBefore, index)

		if indexChanged {
			if err := gc.imgStore.PutIndexContent(repo, index); err != nil {
				if rollbackErr := gc.imgStore.PutIndexContent(repo, indexBefore); rollbackErr != nil {
					return errors.Join(err, fmt.Errorf("failed to restore index after index commit failure: %w", rollbackErr))
				}

				return err
			}
		}

		// Apply the MetaDB plan after any required index write succeeds.
		if err := gc.commitMetaDBPlan(); err != nil {
			if indexChanged {
				if rollbackErr := gc.imgStore.PutIndexContent(repo, indexBefore); rollbackErr != nil {
					return errors.Join(err, fmt.Errorf("failed to restore index after MetaDB commit failure: %w", rollbackErr))
				}
			}

			return err
		}

		// delete unreferenced blobs from storage
		blobsDeleted, err = gc.deleteUnreferencedBlobs(ctx, repo, gc.opts.Delay, gc.log)
		if err != nil {
			return err
		}

		if err := gc.removeIdleRepository(repo); err != nil {
			return err
		}
	}

	if !gc.opts.ImageRetention.DryRun {
		monitoring.IncGCDeleted(gc.metrics, "manifest", manifestsDeleted)
		monitoring.IncGCDeleted(gc.metrics, "blob", blobsDeleted)
		monitoring.IncGCDeleted(gc.metrics, "upload", uploadsDeleted)
	}

	return nil
}

// gcIndexChanged reports whether GC altered the index. GC removes descriptors or their tag
// annotations without modifying other descriptor fields.
func gcIndexChanged(before, after ispec.Index) bool {
	return !slices.EqualFunc(before.Manifests, after.Manifests, func(b, a ispec.Descriptor) bool {
		return b.Digest == a.Digest && maps.Equal(b.Annotations, a.Annotations)
	})
}

func cloneGCIndex(index ispec.Index) ispec.Index {
	cloned := index
	cloned.Manifests = make([]ispec.Descriptor, len(index.Manifests))

	for i, desc := range index.Manifests {
		cloned.Manifests[i] = desc
		if desc.Annotations == nil {
			continue
		}

		cloned.Manifests[i].Annotations = maps.Clone(desc.Annotations)
	}

	return cloned
}

// removeIdleRepository removes the repo layout once nothing is left: no manifests, no blobs, no
// uploads. This is the repository-level analogue of the manifest pruning in cleanRepoLocked; the
// meta record is dropped right after, keeping metadb on the same lifetime as storage, so a reaped
// repo also stops counting towards storage.maxRepos. Blobs younger than the GC delay keep their
// grace period. Young uploads (not reaped by deleteBlobUploads) still count as in progress and keep
// the repo, as CleanupRepo's guard used to.
func (gc GarbageCollect) removeIdleRepository(repo string) error {
	if gc.opts.StagingRoot != "" && HasInProgressSessions(gc.opts.StagingRoot, repo, gc.log) {
		gc.log.Info().Str("module", "gc").Str("repository", repo).
			Msg("skipping repository removal: blocked by removal guard")

		return nil
	}

	removed, err := gc.imgStore.RemoveIdleRepository(repo, gc.opts.Delay)
	if err != nil {
		gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).
			Msg("failed to remove idle repo")

		return err
	}

	if removed && gc.metaDB != nil {
		if err := gc.metaDB.DeleteRepoMeta(repo); err != nil {
			/* log, don't fail: the layout is already gone, so aborting the rest of cleanRepo
			would not bring it back, and ParseStorage drops the stale record on next start */
			gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).
				Msg("removed repo layout but failed to delete its meta record")
		}
	}

	return nil
}

// removeUnknownMediaTypeManifestEntries prunes index.Manifests descriptors whose media type is not a
// known manifest/index (or compat) type. common.GetReferencedBlobs marks every index.json descriptor's
// own digest as referenced regardless of media type (mirroring IsBlobReferencedInImageIndex), so an
// unknown-media-type entry would otherwise never become an orphan and would never be pruned - while its
// config/layers still fall out as real orphans and get deleted, leaving a dangling index.json entry.
func (gc GarbageCollect) removeUnknownMediaTypeManifestEntries(repo string, index *ispec.Index) error {
	if gc.opts.ImageRetention.DryRun {
		return nil
	}

	kept := make([]ispec.Descriptor, 0, len(index.Manifests))

	for _, desc := range index.Manifests {
		if isKnownManifestMediaType(desc.MediaType) {
			kept = append(kept, desc)

			continue
		}

		if err := gc.syncManifestRemoval(repo, desc, "unknownMediaTypePrune",
			"pruned unknown media type manifest entry from index"); err != nil {
			return err
		}
	}

	// A tag reference keeps statistics. Descriptors dropped here are gone, so any
	// digest with no remaining row must be removed by digest or its statistics stay.
	gc.clearStatisticsForPrunedDigests(repo, index.Manifests, kept)

	if removed := len(index.Manifests) - len(kept); removed > 0 {
		gc.log.Info().Str("module", "gc").Str("repository", repo).
			Int("removed", removed).Int("kept", len(kept)).
			Msg("pruned unknown media type manifest entries from index")
	}

	index.Manifests = kept

	return nil
}

func isKnownManifestMediaType(mediaType string) bool {
	return compat.IsImageIndexMediaType(mediaType) || compat.IsImageManifestMediaType(mediaType)
}

func (gc GarbageCollect) removeStaleManifestEntries(repo string, index *ispec.Index) error {
	if gc.opts.ImageRetention.DryRun {
		return nil
	}

	allBlobs, err := gc.listBlobs(repo)
	if err != nil {
		return err
	}

	_, err = gc.removeStaleManifestEntriesFromBlobs(repo, index, allBlobs)

	return err
}

// removeStaleManifestEntriesFromBlobs prunes descriptors whose blobs are absent from allBlobs and
// returns the pruned descriptors.
func (gc GarbageCollect) removeStaleManifestEntriesFromBlobs(repo string, index *ispec.Index,
	allBlobs []godigest.Digest,
) ([]ispec.Descriptor, error) {
	if gc.opts.ImageRetention.DryRun {
		return nil, nil
	}

	existingBlobs := make(map[string]bool, len(allBlobs))
	for _, d := range allBlobs {
		existingBlobs[d.String()] = true
	}

	kept := make([]ispec.Descriptor, 0, len(index.Manifests))

	var pruned []ispec.Descriptor

	for _, desc := range index.Manifests {
		if !existingBlobs[desc.Digest.String()] {
			missing, err := gc.confirmBlobMissing(repo, desc.Digest)
			if err != nil {
				return nil, err
			}

			if missing {
				// syncManifestRemoval logs metaDB failures and always returns nil today.
				_ = gc.syncManifestRemoval(repo, desc, "staleManifestPrune",
					"pruned stale manifest entry from index")

				pruned = append(pruned, desc)

				continue
			}

			// Inventory missed a blob that Stat still sees (eventual consistency).
			// Keep the row; nested index checks below may still apply.
			gc.log.Warn().Str("module", "gc").Str("repository", repo).
				Str("digest", desc.Digest.String()).
				Msg("blob missing from inventory but present on Stat; keeping index entry")
		}

		if compat.IsImageIndexMediaType(desc.MediaType) {
			stale, err := gc.imageIndexHasStaleNestedManifests(repo, desc, existingBlobs)
			if err != nil {
				return nil, err
			}

			if stale {
				if err := gc.syncManifestRemoval(repo, desc, "staleManifestPrune",
					"pruned stale manifest entry from index"); err != nil {
					return nil, err
				}

				pruned = append(pruned, desc)

				continue
			}
		}

		kept = append(kept, desc)
	}

	// A tag reference keeps statistics. Descriptors dropped here are gone, so any
	// digest with no remaining row must be removed by digest or its statistics stay.
	gc.clearStatisticsForPrunedDigests(repo, index.Manifests, kept)

	if removed := len(index.Manifests) - len(kept); removed > 0 {
		gc.log.Info().Str("module", "gc").Str("repository", repo).
			Int("removed", removed).Int("kept", len(kept)).
			Msg("pruned stale manifest entries from index")
	}

	index.Manifests = kept

	return pruned, nil
}

// clearStatisticsForPrunedDigests removes statistics for digests whose descriptors were
// all dropped from the index. syncManifestRemoval passes a tag when the descriptor has
// one, and a tag reference keeps statistics because ordinary tag deletion leaves an
// untagged row. That row is not left here. A valid cosign tag is omitted: its metadata
// is removed by DeleteSignature, not RemoveRepoReference. Untagged descriptors already
// passed the digest.
func (gc GarbageCollect) clearStatisticsForPrunedDigests(repo string, original, kept []ispec.Descriptor) {
	if gc.metaDB == nil {
		return
	}

	keptDigests := make(map[godigest.Digest]struct{}, len(kept))
	for _, desc := range kept {
		keptDigests[desc.Digest] = struct{}{}
	}

	seen := make(map[godigest.Digest]struct{})

	for _, desc := range original {
		if _, stillKept := keptDigests[desc.Digest]; stillKept {
			continue
		}

		if _, done := seen[desc.Digest]; done {
			continue
		}

		if !tagReferenceKeepsStatistics(desc) {
			continue
		}

		seen[desc.Digest] = struct{}{}

		digest := desc.Digest
		_ = gc.runOrDeferMetaDBOperation(func() error {
			if err := gc.removeRepoReference(repo, digest.String(), digest, true); err != nil {
				gc.log.Error().Err(err).Str("module", "gc").Str("component", "metadb").
					Str("repository", repo).Str("digest", digest.String()).
					Msg("failed to drop statistics for a pruned manifest, continuing")
			}

			return nil
		})
	}
}

// tagReferenceKeepsStatistics reports whether syncManifestRemoval would remove this
// descriptor by tag. RemoveRepoReference keeps statistics for a tag reference.
func tagReferenceKeepsStatistics(desc ispec.Descriptor) bool {
	tag, ok := getDescriptorTag(desc)
	if !ok || tag == "" {
		return false
	}

	if zcommon.IsCosignSignature(tag) {
		if err := getSubjectFromCosignTag(tag).Validate(); err == nil {
			return false
		}
	}

	return true
}

// syncManifestRemoval best-effort syncs metaDB before a descriptor is removed from index.Manifests.
// During cleanRepo the operation is deferred until index.json is committed; direct callers execute it
// immediately. metaDB failures are logged but do not abort pruning — storage repair must not depend on
// secondary index consistency. The blob is typically already absent from storage; cosign signatures are
// cleaned up via tag annotation. reason/message identify which prune path (stale vs. unknown media type)
// triggered the removal, for log/audit consumers.
func (gc GarbageCollect) syncManifestRemoval(repo string, desc ispec.Descriptor, reason, message string) error {
	tag, hasTag := getDescriptorTag(desc)
	ref := tag
	if ref == "" {
		ref = desc.Digest.String()
	}

	var subjectDigest godigest.Digest

	isCosignSig := hasTag && zcommon.IsCosignSignature(tag)
	if isCosignSig {
		subjectDigest = getSubjectFromCosignTag(tag)
		if err := subjectDigest.Validate(); err != nil {
			gc.log.Warn().Err(err).Str("module", "gc").Str("repository", repo).
				Str("reference", ref).Str("digest", desc.Digest.String()).
				Msg("invalid cosign tag subject digest, falling back to RemoveRepoReference")

			isCosignSig = false
			subjectDigest = ""
		}
	}

	_ = gc.runOrDeferMetaDBOperation(func() error {
		gc.syncManifestRemovalMeta(repo, ref, desc, isCosignSig, subjectDigest)

		return nil
	})

	logEvent := gc.log.Info().Str("module", "gc").
		Str("repository", repo).
		Str("reference", ref).
		Str("digest", desc.Digest.String()).
		Str("decision", "delete").
		Str("reason", reason)

	if subjectDigest != "" {
		logEvent = logEvent.Str("subject", subjectDigest.String())
	}

	logEvent.Msg(message)

	if gc.auditLog != nil {
		auditEvent := gc.auditLog.Info().Str("module", "gc").
			Str("repository", repo).
			Str("reference", ref).
			Str("digest", desc.Digest.String()).
			Str("decision", "delete").
			Str("reason", reason)

		if subjectDigest != "" {
			auditEvent = auditEvent.Str("subject", subjectDigest.String())
		}

		auditEvent.Msg(message)
	}

	return nil
}

func (gc GarbageCollect) syncManifestRemovalMeta(repo, ref string, desc ispec.Descriptor,
	isCosignSig bool, subjectDigest godigest.Digest,
) {
	if gc.metaDB == nil {
		return
	}

	if isCosignSig {
		if err := gc.deleteSignature(repo, subjectDigest, mTypes.SignatureMetadata{
			SignatureDigest: desc.Digest.String(),
			SignatureType:   storage.CosignType,
		}, true); err != nil {
			gc.log.Error().Err(err).Str("module", "gc").Str("component", "metadb").
				Str("repository", repo).Str("digest", desc.Digest.String()).Str("reference", ref).
				Msg("failed to remove stale cosign signature from metaDB, continuing stale prune")
		}
	} else if err := gc.removeRepoReference(repo, ref, desc.Digest, true); err != nil {
		gc.log.Error().Err(err).Str("module", "gc").Str("component", "metadb").
			Str("repository", repo).Str("digest", desc.Digest.String()).Str("reference", ref).
			Msg("failed to remove stale manifest reference from metaDB, continuing stale prune")
	}
}

// confirmBlobMissing reports whether StatBlob shows the blob is gone. A successful
// Stat means the blob is still present (caller must keep it). Missing / unavailable
// means it is safe to treat as gone. Transient or Permanent aborts the GC step.
func (gc GarbageCollect) confirmBlobMissing(repo string, digest godigest.Digest) (bool, error) {
	exists, _, _, err := gc.imgStore.StatBlob(repo, digest)
	if err == nil {
		return !exists, nil
	}

	if errclass.IsBlobUnavailable(err) {
		return true, nil
	}

	return false, err
}

// imageIndexHasStaleNestedManifests reports whether the top-level image index descriptor
// should be dropped from index.json. The index blob itself is never rewritten.
// Sparse indexes are supported: if any nested manifest blob still exists, return false
// (not stale) so the tagged index entry is kept even when other nested manifests are missing.
// Return true only when every nested manifest blob is gone (or the index blob is missing).
// Empty manifest lists are valid OCI and are kept when the index blob still exists.
// Inventory misses are confirmed with StatBlob before a nested digest is treated as gone.
func (gc GarbageCollect) imageIndexHasStaleNestedManifests(repo string, desc ispec.Descriptor,
	existingBlobs map[string]bool,
) (bool, error) {
	indexImage, err := gc.memo(repo).GetIndex(gc.imgStore, repo, desc.Digest, gc.log)
	if err != nil {
		if errclass.IsBlobUnavailable(err) {
			// GetBlobContent already proved the index blob is gone; no second Stat.
			return true, nil
		}

		return false, err
	}

	if len(indexImage.Manifests) == 0 {
		return false, nil
	}

	for _, nested := range indexImage.Manifests {
		if existingBlobs[nested.Digest.String()] {
			// At least one nested manifest remains; keep this sparse index in index.json.
			// Early return (not continue): stale=false is decided as soon as one survivor exists.
			return false, nil
		}
	}

	// Every nested digest is absent from the inventory; confirm each with StatBlob so an
	// eventually consistent List cannot drop a live sparse index.
	for _, nested := range indexImage.Manifests {
		missing, err := gc.confirmBlobMissing(repo, nested.Digest)
		if err != nil {
			return false, err
		}

		if !missing {
			return false, nil
		}
	}

	// A sparse on-demand sync stores the index before any of its manifests, which follow only
	// when a client requests them, so a new index with none stored yet is not stale.
	return isBlobOlderThan(gc.imgStore, repo, desc.Digest, gc.opts.Delay, gc.log)
}

func (gc GarbageCollect) removeManifestsPerRepoPolicy(ctx context.Context, repo string, index *ispec.Index) error {
	var err error

	/* gc all manifests that have a missing subject, stop when neither gc(referrer and untagged)
	happened in a full loop over index.json. */
	var stop bool
	for !stop {
		if zcommon.IsContextDone(ctx) {
			return ctx.Err()
		}

		var gcedReferrer bool

		var gcedUntagged bool

		if gc.policyMgr.HasDeleteReferrer(repo) {
			gc.log.Debug().Str("module", "gc").Str("repository", repo).Msg("manifests with missing referrers")

			gcedReferrer, err = gc.removeReferrersWithMissingSubject(repo, index)
			if err != nil {
				return err
			}
		}

		if gc.policyMgr.HasDeleteUntagged(repo) {
			referenced := make(map[godigest.Digest]bool, 0)

			/* gather all manifests referenced in multiarch images/by other manifests
			so that we can skip them in cleanUntaggedManifests */
			if err := gc.identifyManifestsReferencedInIndex(ctx, *index, repo, referenced,
				map[godigest.Digest]struct{}{}); err != nil {
				return err
			}

			// apply image retention policy
			gcedUntagged, err = gc.removeUntaggedManifests(ctx, repo, index, referenced)
			if err != nil {
				return err
			}
		}

		/* if we gced any manifest then loop again and gc manifests with
		a subject pointing to the last ones which were gced. */
		stop = !gcedReferrer && !gcedUntagged
	}

	return nil
}

// removeReferrersWithMissingSubject walks root index.json and removes rows whose subject is no
// longer listed there. It does not delete blobs from storage.
//
// Flat iteration only: every root row is visited (multi-tag and cosign siblings share a digest but
// differ by ref annotation). missing skips re-fetch of absent blobs; indexes/manifests cache
// successful reads so duplicate digest siblings do not hit storage again (cleanRepo holds the lock).
func (gc GarbageCollect) removeReferrersWithMissingSubject(repo string, rootIndex *ispec.Index) (bool, error) {
	missing := make(map[godigest.Digest]struct{})
	indexes := make(map[godigest.Digest]ispec.Index)
	manifests := make(map[godigest.Digest]ispec.Manifest)

	var count int

	// Range captures the original Manifests slice; removals reassign rootIndex.Manifests.
	// Each original row is still visited. Rows re-added mid-pass (untagged leftovers from
	// last-tag delete) are handled by removeManifestsPerRepoPolicy's outer loop.
	for _, desc := range rootIndex.Manifests {
		var gced bool

		var err error

		switch {
		case compat.IsImageIndexMediaType(desc.MediaType):
			gced, err = gc.removeReferrerByIndexDesc(repo, rootIndex, desc, missing, indexes)
		case compat.IsImageManifestMediaType(desc.MediaType):
			gced, err = gc.removeReferrerByManifestDesc(repo, rootIndex, desc, missing, manifests)
		default:
			continue
		}

		if err != nil {
			return false, err
		}

		if gced {
			count++
		}
	}

	return count > 0, nil
}

// removeReferrerByIndexDesc handles one root index.json row whose media type is an image
// index: fetch/cache that index blob (or record it missing), then decide whether to remove
// the root index.json entry via removeReferrer. It does not mutate nested index blobs.
func (gc GarbageCollect) removeReferrerByIndexDesc(repo string, rootIndex *ispec.Index, desc ispec.Descriptor,
	missing map[godigest.Digest]struct{}, indexes map[godigest.Digest]ispec.Index,
) (bool, error) {
	if _, ok := missing[desc.Digest]; ok {
		return false, nil
	}

	indexImage, cached := indexes[desc.Digest]
	if !cached {
		var err error

		indexImage, err = gc.memo(repo).GetIndex(gc.imgStore, repo, desc.Digest, gc.log)
		if err != nil {
			if errclass.IsBlobUnavailable(err) {
				missing[desc.Digest] = struct{}{}
				gc.noteMissing(desc.Digest)
				gc.log.Warn().Err(err).Str("module", "gc").Str("repository", repo).Str("digest", desc.Digest.String()).
					Msg("skipping missing image index blob, continuing GC")

				return false, nil
			}

			// Transient/hard read failures: skip this row so cleanRepo can still run stale
			// prune and blob/upload cleanup for the rest of the repo.
			gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).Str("digest", desc.Digest.String()).
				Msg("failed to read multiarch(index) image, continuing GC")

			return false, nil
		}

		indexes[desc.Digest] = indexImage
	}

	return gc.removeReferrer(repo, rootIndex, desc, indexImage.Subject, indexImage.ArtifactType,
		indexImage.Annotations)
}

// removeReferrerByManifestDesc handles one root index.json row whose media type is an image
// manifest: fetch/cache that manifest blob (or record it missing), then decide whether to
// remove the root index.json entry via removeReferrer (including legacy cosign tags when
// the blob is absent). It does not mutate the manifest blob itself.
func (gc GarbageCollect) removeReferrerByManifestDesc(repo string, rootIndex *ispec.Index, desc ispec.Descriptor,
	missing map[godigest.Digest]struct{}, manifests map[godigest.Digest]ispec.Manifest,
) (bool, error) {
	if _, ok := missing[desc.Digest]; ok {
		return gc.removeReferrer(repo, rootIndex, desc, nil, "", nil)
	}

	image, cached := manifests[desc.Digest]
	if !cached {
		var err error

		image, err = gc.memo(repo).GetManifest(gc.imgStore, repo, desc.Digest, gc.log)
		if err != nil {
			if errclass.IsBlobUnavailable(err) {
				missing[desc.Digest] = struct{}{}
				gc.noteMissing(desc.Digest)
				gc.log.Warn().Err(err).Str("module", "gc").Str("repo", repo).Str("digest", desc.Digest.String()).
					Msg("skipping missing image manifest blob, continuing GC")

				return gc.removeReferrer(repo, rootIndex, desc, nil, "", nil)
			}

			// Transient/hard read failures: skip this row so cleanRepo can still run stale
			// prune and blob/upload cleanup for the rest of the repo.
			gc.log.Error().Err(err).Str("module", "gc").Str("repo", repo).Str("digest", desc.Digest.String()).
				Msg("failed to read manifest image, continuing GC")

			return false, nil
		}

		manifests[desc.Digest] = image
	}

	artifactType := zcommon.GetManifestArtifactType(image)

	return gc.removeReferrer(repo, rootIndex, desc, image.Subject, artifactType, image.Annotations)
}

func (gc GarbageCollect) removeReferrer(repo string, index *ispec.Index, manifestDesc ispec.Descriptor,
	subject *ispec.Descriptor, artifactType string, annotations map[string]string,
) (bool, error) {
	var gced bool

	var err error

	if subject != nil {
		// try to find subject in index.json
		referenced := isManifestReferencedInIndex(index, subject.Digest)

		var signatureType string
		// check if its notation or cosign signature
		if artifactType == zcommon.ArtifactTypeNotation {
			signatureType = storage.NotationType
		} else if zcommon.IsCosignSignatureArtifact(artifactType, annotations) {
			signatureType = storage.CosignType
		}

		if !referenced {
			gced, err = gc.removeManifestIfOlderThan(repo, index, manifestDesc, signatureType,
				subject.Digest, gc.opts.ImageRetention.Delay)
			if err != nil {
				return false, err
			}

			if gced {
				gc.log.Info().Str("module", "gc").
					Str("repository", repo).
					Str("reference", manifestDesc.Digest.String()).
					Str("subject", subject.Digest.String()).
					Str("decision", "delete").
					Str("reason", "deleteReferrers").Msg("removed manifest without reference")

				if gc.auditLog != nil {
					gc.auditLog.Info().Str("module", "gc").
						Str("repository", repo).
						Str("reference", manifestDesc.Digest.String()).
						Str("subject", subject.Digest.String()).
						Str("decision", "delete").
						Str("reason", "deleteReferrers").Msg("removed manifest without reference")
				}
			}
		}
	}

	// Legacy cosign tags (sha256-<digest>.sig / .sbom). Skip when the subject path above
	// already removed this descriptor — otherwise a second tag delete returns
	// ErrManifestNotFound and aborts GC after a partial metaDB update.
	if gced {
		return gced, nil
	}

	tag, ok := getDescriptorTag(manifestDesc)
	if ok {
		if zcommon.IsCosignTag(tag) {
			subjectDigest := getSubjectFromCosignTag(tag)
			if err := subjectDigest.Validate(); err != nil {
				gc.log.Warn().Err(err).Str("module", "gc").Str("repository", repo).
					Str("reference", tag).Str("digest", manifestDesc.Digest.String()).
					Msg("invalid cosign tag subject digest, skipping legacy cosign tag prune")

				return gced, nil
			}

			referenced := isManifestReferencedInIndex(index, subjectDigest)

			if !referenced {
				gced, err = gc.removeManifestIfOlderThan(repo, index, manifestDesc, storage.CosignType,
					subjectDigest, gc.opts.Delay)
				if err != nil {
					return false, err
				}

				if gced {
					gc.log.Info().Str("module", "gc").
						Bool("dry-run", gc.opts.ImageRetention.DryRun).
						Str("repository", repo).
						Str("reference", tag).
						Str("subject", subjectDigest.String()).
						Str("decision", "delete").
						Str("reason", "deleteReferrers").Msg("removed cosign manifest without reference")

					if gc.auditLog != nil {
						gc.auditLog.Info().Str("module", "gc").
							Bool("dry-run", gc.opts.ImageRetention.DryRun).
							Str("repository", repo).
							Str("reference", tag).
							Str("subject", subjectDigest.String()).
							Str("decision", "delete").
							Str("reason", "deleteReferrers").Msg("removed cosign manifest without reference")
					}
				}
			}
		}
	}

	return gced, nil
}

func (gc GarbageCollect) removeTagsPerRetentionPolicy(ctx context.Context, repo string, index *ispec.Index) error {
	if !gc.policyMgr.HasTagRetention(repo) {
		return nil
	}

	var retainTags []string

	if gc.metaDB == nil {
		retainTags = gc.policyMgr.GetRetainedTagsFromIndex(ctx, repo, *index)
	} else {
		repoMeta, err := gc.repoMeta(ctx, repo)
		if err != nil {
			if !errors.Is(err, zerr.ErrRepoMetaNotFound) {
				gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).
					Msg("failed to get repoMeta")

				return err
			}

			// Count and time rules need repository statistics. A missing record cannot
			// be evaluated, so keep every tag for this repo and continue GC. Index
			// patterns would still delete tags that miss those patterns.
			gc.log.Warn().Err(err).Str("module", "gc").Str("repository", repo).
				Msg("repo metadata not found, skipping tag retention deletes")

			return nil
		}

		retainTags = gc.policyMgr.GetRetainedTagsFromMetaDB(ctx, repoMeta, *index)

		if gc.scan != nil {
			gc.scan.retention.tags = append(gc.scan.retention.tags, retainedSet{
				retained: retainTags, index: cloneIndex(*index), applied: gc.deferredWrites(),
			})
		}
	}

	// remove
	for _, desc := range index.Manifests {
		if zcommon.IsContextDone(ctx) {
			return ctx.Err()
		}

		// check tag
		tag, ok := getDescriptorTag(desc)
		if ok && !slices.Contains(retainTags, tag) {
			// remove tags which should not be retained
			_, err := gc.removeManifest(repo, index, desc, tag, "", "")
			if err != nil && !errors.Is(err, zerr.ErrManifestNotFound) {
				return err
			}
		}
	}

	return nil
}

// removeManifestIfOlderThan removes a manifest reference from an index (and syncs metaDB) when
// the blob is older than delay. It does not delete the blob from storage.
func (gc GarbageCollect) removeManifestIfOlderThan(repo string, index *ispec.Index, desc ispec.Descriptor,
	signatureType string, subjectDigest godigest.Digest, delay time.Duration,
) (bool, error) {
	var gced bool

	canGC, err := isBlobOlderThan(gc.imgStore, repo, desc.Digest, delay, gc.log)
	if err != nil {
		// Do not abort CleanRepo: age checks fail closed on any StatBlobEntry error
		// (Missing, Transient, or Permanent). Skip this row and let
		// removeStaleManifestEntries (GetAllBlobs inventory) drop truly absent
		// descriptors later in the same CleanRepo pass.
		gc.log.Warn().Err(err).Str("module", "gc").Str("repository", repo).Str("digest", desc.Digest.String()).
			Str("delay", delay.String()).Msg("skipping age check after blob stat failure, continuing GC")

		return false, nil
	}

	if canGC {
		// Prefer tag when present so duplicate digest siblings (multi-tag, cosign .sig +
		// untagged) remove one index.json row. Digest-only removal hits ErrManifestConflict.
		// Last-tag delete re-adds an untagged row (RemoveManifestDescByReference API
		// semantics); removeManifestsPerRepoPolicy's outer loop clears it on a later pass.
		reference := desc.Digest.String()
		if tag, ok := getDescriptorTag(desc); ok {
			reference = tag
		}

		if gced, err = gc.removeManifest(repo, index, desc, reference, signatureType, subjectDigest); err != nil {
			return false, err
		}

		if gced && gc.scan != nil {
			gc.scan.ages = append(gc.scan.ages, ageDecision{digest: desc.Digest, delay: delay})
		}
	}

	return gced, nil
}

// removeManifest removes a manifest reference from an index and schedules its metaDB sync. During
// cleanRepo the sync is deferred until index.json is committed. It does not delete the blob from
// storage (orphan blobs are deleted later by deleteUnreferencedBlobs).
func (gc GarbageCollect) removeManifest(repo string, index *ispec.Index,
	desc ispec.Descriptor, reference string, signatureType string, subjectDigest godigest.Digest,
) (bool, error) {
	_, err := common.RemoveManifestDescByReference(index, reference, true)
	if err != nil {
		if errors.Is(err, zerr.ErrManifestConflict) || errors.Is(err, zerr.ErrManifestNotFound) {
			return false, nil
		}

		return false, err
	}

	if gc.opts.ImageRetention.DryRun {
		return true, nil
	}

	if err := gc.runOrDeferMetaDBOperation(func() error {
		return gc.removeManifestMeta(repo, desc, reference, signatureType, subjectDigest)
	}); err != nil {
		return false, err
	}

	return true, nil
}

func (gc GarbageCollect) removeManifestMeta(repo string, desc ispec.Descriptor, reference string,
	signatureType string, subjectDigest godigest.Digest,
) error {
	if gc.metaDB == nil {
		return nil
	}

	if signatureType != "" {
		err := gc.deleteSignature(repo, subjectDigest, mTypes.SignatureMetadata{
			SignatureDigest: desc.Digest.String(),
			SignatureType:   signatureType,
		}, false)
		switch {
		case errors.Is(err, zerr.ErrImageMetaNotFound), errors.Is(err, zerr.ErrRepoMetaNotFound):
			// Expected when signature metadata is already gone: RemoveRepoReference
			// deleted Signatures[subject], or the repository record itself is absent
			// (e.g. untagged subject GC after last-tag overwrite left the digest in
			// index.json, then a later referrer pass removes the signature).
			gc.log.Debug().Err(err).Str("module", "gc").Str("component", "metadb").
				Msg("signature meta already removed")

			return nil
		case err != nil:
			gc.log.Error().Err(err).Str("module", "gc").Str("component", "metadb").
				Msg("failed to remove signature in metaDB")

			return err
		default:
			return nil
		}
	}

	if err := gc.removeRepoReference(repo, reference, desc.Digest, false); err != nil {
		gc.log.Error().Err(err).Str("module", "gc").Str("component", "metadb").
			Msg("failed to remove repo reference in metaDB")

		return err
	}

	return nil
}

func (gc GarbageCollect) removeUntaggedManifests(ctx context.Context, repo string, index *ispec.Index,
	referenced map[godigest.Digest]bool,
) (bool, error) {
	var gced bool

	var err error

	gc.log.Debug().Str("module", "gc").Str("repository", repo).Msg("manifests without tags")

	retainUntagged := make(map[string]bool)
	if gc.policyMgr.HasUntaggedRetention(repo) {
		if gc.metaDB != nil {
			repoMeta, getErr := gc.repoMeta(ctx, repo)
			if getErr != nil {
				if !errors.Is(getErr, zerr.ErrRepoMetaNotFound) {
					gc.log.Error().Err(getErr).Str("module", "gc").Str("repository", repo).
						Msg("failed to get repoMeta for untagged retention")

					return false, getErr
				}

				// keepUntagged cannot be evaluated without the repo record. An empty
				// retain set would let delay-based cleanup delete manifests the policy
				// might have kept. Retain untagged manifests for this repo and continue GC.
				gc.log.Warn().Err(getErr).Str("module", "gc").Str("repository", repo).
					Msg("repo metadata not found, skipping untagged retention deletes")

				return false, nil
			}

			retained := gc.policyMgr.GetRetainedUntaggedFromMetaDB(ctx, repoMeta, *index)

			if gc.scan != nil {
				gc.scan.retention.untagged = append(gc.scan.retention.untagged, retainedSet{
					retained: retained, index: cloneIndex(*index), applied: gc.deferredWrites(),
				})
			}

			for _, digestStr := range retained {
				retainUntagged[digestStr] = true
			}
		} else {
			gc.log.Warn().Str("module", "gc").Str("repository", repo).
				Msg("keepUntagged policy requires metadata database;" +
					" ignoring keepUntagged rules and using delay-based untagged cleanup")
		}
	}

	for _, desc := range index.Manifests {
		// skip manifests referenced in image indexes
		if _, referenced := referenced[desc.Digest]; referenced {
			continue
		}

		// remove untagged images
		if isKnownManifestMediaType(desc.MediaType) {
			_, ok := getDescriptorTag(desc)
			if !ok {
				if retainUntagged[desc.Digest.String()] {
					continue
				}

				// Track this descriptor separately. A later ineligible manifest must not
				// clear progress, or removeManifestsPerRepoPolicy stops before orphaned
				// referrers of manifests removed earlier in this pass can be collected.
				var removed bool

				removed, err = gc.removeManifestIfOlderThan(repo, index, desc, "", "", gc.opts.ImageRetention.Delay)
				if err != nil {
					return false, err
				}

				if removed {
					gced = true

					gc.log.Info().Str("module", "gc").
						Bool("dry-run", gc.opts.ImageRetention.DryRun).
						Str("repository", repo).
						Str("reference", desc.Digest.String()).
						Str("decision", "delete").
						Str("reason", "deleteUntagged").Msg("removed untagged manifest")

					if gc.auditLog != nil {
						gc.auditLog.Info().Str("module", "gc").
							Bool("dry-run", gc.opts.ImageRetention.DryRun).
							Str("repository", repo).
							Str("reference", desc.Digest.String()).
							Str("decision", "delete").
							Str("reason", "deleteUntagged").Msg("removed untagged manifest")
					}
				}
			}
		}
	}

	return gced, nil
}

// Adds both referenced manifests and referrers from an index.
// seen ensures each digest is fetched and recursed into at most once per walk,
// so an index DAG with shared/duplicate child digests stays O(distinct objects).
func (gc GarbageCollect) identifyManifestsReferencedInIndex(ctx context.Context, index ispec.Index, repo string,
	referenced map[godigest.Digest]bool, seen map[godigest.Digest]struct{},
) error {
	if zcommon.IsContextDone(ctx) {
		return ctx.Err()
	}

	// Nested levels only need work here; root descriptors were Prefetched in cleanRepo.
	// Skip digests already in seen so Missing children shared by multiple parents
	// are not Prefetched again (Missing is not memoized).
	gc.memo(repo).Prefetch(ctx, gc.imgStore, repo, common.UnseenDescriptors(index.Manifests, seen), gc.log)
	if zcommon.IsContextDone(ctx) {
		return ctx.Err()
	}

	for _, desc := range index.Manifests {
		if zcommon.IsContextDone(ctx) {
			return ctx.Err()
		}

		if _, ok := seen[desc.Digest]; ok {
			continue
		}

		seen[desc.Digest] = struct{}{}

		if compat.IsImageIndexMediaType(desc.MediaType) {
			indexImage, err := gc.memo(repo).GetIndex(gc.imgStore, repo, desc.Digest, gc.log)
			if err != nil {
				if errclass.IsBlobUnavailable(err) {
					gc.noteMissing(desc.Digest)
					gc.log.Warn().Err(err).Str("module", "gc").Str("repository", repo).
						Str("digest", desc.Digest.String()).Msg("skipping missing image index blob, continuing GC")

					continue
				}

				// Fail closed: without this index's nested digests, removeUntaggedManifests
				// could delete platform/child manifests that are only "referenced" via this blob.
				gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).
					Str("digest", desc.Digest.String()).Msg("failed to read multiarch(index) image")

				return err
			}

			if indexImage.Subject != nil {
				referenced[desc.Digest] = true
			}

			for _, indexDesc := range indexImage.Manifests {
				referenced[indexDesc.Digest] = true
			}

			if err := gc.identifyManifestsReferencedInIndex(ctx, indexImage, repo, referenced, seen); err != nil {
				return err
			}
		} else if compat.IsImageManifestMediaType(desc.MediaType) {
			image, err := gc.memo(repo).GetManifest(gc.imgStore, repo, desc.Digest, gc.log)
			if err != nil {
				if errclass.IsBlobUnavailable(err) {
					gc.noteMissing(desc.Digest)
					gc.log.Warn().Err(err).Str("module", "gc").Str("repo", repo).
						Str("digest", desc.Digest.String()).Msg("skipping missing image manifest blob, continuing GC")

					continue
				}

				// Fail closed: subject-bearing untagged referrers are marked referenced only
				// after a successful read; skipping would allow removeUntaggedManifests to
				// drop them while their subject is still present.
				gc.log.Error().Err(err).Str("module", "gc").Str("repo", repo).
					Str("digest", desc.Digest.String()).Msg("failed to read manifest image")

				return err
			}

			if image.Subject != nil {
				referenced[desc.Digest] = true
			}
		}
	}

	return nil
}

// deleteBlobUploads deletes temporary blob uploads from storage that are past their gc delay.
func (gc GarbageCollect) deleteBlobUploads(repo string, delay time.Duration) (int, error) {
	gc.log.Debug().Str("module", "gc").Str("repository", repo).Msg("cleaning unclaimed blob uploads")

	// Do not gate on DirExists: it collapses Transient/Permanent Stat into a silent skip.
	// ListBlobUploads maps Missing → empty and propagates Transient/Permanent.
	blobUploads, err := gc.imgStore.ListBlobUploads(repo)
	if err != nil {
		gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).Msg("failed to get list of blob uploads")

		return 0, err
	}

	var aggregatedErr error

	deleted := 0

	for _, uuid := range blobUploads {
		_, size, modtime, err := gc.imgStore.StatBlobUpload(repo, uuid)
		if err != nil {
			gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).Str("blobUpload", uuid).
				Msg("failed to stat blob upload")

			aggregatedErr = errors.Join(aggregatedErr, err)

			continue
		}

		if modtime.Add(delay).After(time.Now()) {
			// Do not delete blob uploads which have been updated recently
			continue
		}

		var deletedUpload bool
		deletedUpload, err = gc.imgStore.DeleteBlobUploadIfIdle(repo, uuid)
		if err != nil {
			gc.log.Error().Err(err).Str("module", "gc").Str("repository", repo).Str("blobUpload", uuid).
				Str("size", strconv.FormatInt(size, 10)).Str("modified", modtime.String()).Msg("failed to delete blob upload")

			aggregatedErr = errors.Join(aggregatedErr, err)
		} else if deletedUpload {
			deleted++
		}
	}

	return deleted, aggregatedErr
}

// deleteUnreferencedBlobs deletes from storage all blobs not referenced by the repo's index.json
// (and nested manifests/indexes), when older than delay.
func (gc GarbageCollect) deleteUnreferencedBlobs(ctx context.Context, repo string, delay time.Duration, log zlog.Logger,
) (int, error) {
	gc.log.Debug().Str("module", "gc").Str("repository", repo).Msg("cleaning orphan blobs")

	refBlobs, err := common.GetReferencedBlobsWithMemo(ctx, gc.memo(repo), gc.imgStore, repo, gc.log)
	if err != nil {
		log.Error().Err(err).Str("module", "gc").Str("repository", repo).Msg("failed to get referenced blobs in repo")

		return 0, err
	}

	allBlobs, err := gc.imgStore.GetAllBlobs(repo)
	if err != nil {
		// /blobs/sha256/ may be empty in the case of s3, no need to return err, we want to skip
		if errclass.IsStorageObjectMissing(err) {
			return 0, nil
		}

		log.Error().Err(err).Str("module", "gc").Str("repository", repo).Msg("failed to get all blobs")

		return 0, err
	}

	gcBlobs := make([]godigest.Digest, 0)

	for _, digest := range allBlobs {
		if err = digest.Validate(); err != nil {
			// A stray non-digest entry must not abort orphan cleanup for the rest of
			// the repository (for example a nested path under blobs/<alg>/).
			log.Warn().Err(err).Str("module", "gc").Str("repository", repo).
				Str("digest", digest.String()).Msg("skipping invalid digest during blob GC")

			continue
		}

		if _, ok := refBlobs[digest]; !ok {
			canGC, err := isBlobOlderThan(gc.imgStore, repo, digest, delay, log)
			if err != nil {
				// Skip this candidate; do not abort orphan cleanup for the rest of the repo.
				log.Warn().Err(err).Str("module", "gc").Str("repository", repo).
					Str("digest", digest.String()).Msg("skipping orphan blob after StatBlobEntry failure, continuing GC")

				continue
			}

			if canGC {
				gcBlobs = append(gcBlobs, digest)
			}
		}
	}

	reaped, err := gc.imgStore.CleanupRepo(repo, gcBlobs)
	if err != nil {
		return 0, err
	}

	log.Info().Str("module", "gc").Str("repository", repo).Int("count", reaped).
		Msg("garbage collected blobs")

	return reaped, nil
}

func isManifestReferencedInIndex(index *ispec.Index, digest godigest.Digest) bool {
	for _, manifest := range index.Manifests {
		if manifest.Digest == digest {
			return true
		}
	}

	return false
}

func isBlobOlderThan(imgStore types.ImageStore, repo string,
	digest godigest.Digest, delay time.Duration, log zlog.Logger,
) (bool, error) {
	// Use the per-repo object age, not StatBlob: for remote dedupe placeholders
	// StatBlob returns the content original's mtime, which can be weeks old and
	// would bypass gcDelay for freshly linked layers.
	_, _, modtime, err := imgStore.StatBlobEntry(repo, digest)
	if err != nil {
		// Fail closed: do not treat Missing (or Transient/Permanent) as age-eligible —
		// that would risk deleting live index rows during storage blips.
		// StatBlobEntry preserves ErrStorage*; IsBlobUnavailable soft-skips use that
		// elsewhere. Stale prune can still remove truly absent blobs later when
		// CleanRepo inventory succeeds.
		log.Error().Err(err).Str("module", "gc").Str("repository", repo).Str("digest", digest.String()).
			Msg("failed to stat blob entry")

		return false, err
	}

	if modtime.Add(delay).After(time.Now()) {
		return false, nil
	}

	return true, nil
}

// getSubjectFromCosignTag parses a legacy cosign tag ("sha256-<digest>.sig"/".sbom") back into
// the subject digest it refers to. IsCosignTag only matches "sha256-<64 hex>" tags, so for its
// callers the result is always well formed; Validate() is kept as a cheap guard in case this is
// ever called on a tag that did not pass IsCosignTag.
func getSubjectFromCosignTag(tag string) godigest.Digest {
	alg, encoded, _ := strings.Cut(tag, "-")
	encoded = strings.TrimSuffix(encoded, "."+cosignSignatureTagSuffix)
	encoded = strings.TrimSuffix(encoded, "."+SBOMTagSuffix)

	return godigest.NewDigestFromEncoded(godigest.Algorithm(alg), encoded)
}

func getDescriptorTag(desc ispec.Descriptor) (string, bool) {
	tag, ok := desc.Annotations[ispec.AnnotationRefName]

	return tag, ok
}

// GCTaskGenerator takes all repositories found in the storage.imagestore
// and it will execute garbage collection for each repository by creating a task
// for each repository and pushing it to the task scheduler.
type GCTaskGenerator struct {
	imgStore          types.ImageStore
	gc                GarbageCollect
	nextRun           time.Time
	done              bool
	rand              *rand.Rand
	maxDelay          time.Duration
	timeWindow        config.GCTimeWindow
	loggedWindowDefer bool
	// repos are the repositories from the latest listing that this sweep has not handed out yet.
	repos []string
	// processedRepos tracks repositories already handed out during this sweep so later walks only
	// append newly created repositories and stop once a walk adds none.
	processedRepos map[string]struct{}
	// sweep tracks the status of the current or last sweep.
	sweep sweepState
	// forceSweep lets the next sweep start outside the time window, when requested on demand.
	forceSweep atomic.Bool
}

func (gen *GCTaskGenerator) getRandomDelay() time.Duration {
	maxDelay := gen.maxDelay
	if maxDelay <= 0 {
		maxDelay = 30 * time.Second // default fallback
	}

	// Generate random delay with nanosecond precision by working directly with
	// time.Duration's internal representation (nanoseconds as int64).
	// This supports sub-second delays (milliseconds, microseconds).
	return time.Duration(gen.rand.Int63n(int64(maxDelay)))
}

func (gen *GCTaskGenerator) Name() string {
	return "GCTaskGenerator"
}

func (gen *GCTaskGenerator) Next() (scheduler.Task, error) {
	if len(gen.processedRepos) == 0 && gen.nextRun.IsZero() {
		gen.rand = rand.New(rand.NewSource(time.Now().UTC().UnixNano())) //nolint: gosec
	}

	delay := gen.getRandomDelay()

	gen.nextRun = time.Now().Add(delay)

	if len(gen.repos) == 0 {
		gen.sweep.start()

		repos, err := gen.listOwnedRepositories()
		if err != nil {
			// the scheduler retries the generator later, so the sweep keeps running
			gen.sweep.setError(err)

			return nil, err
		}

		for _, repo := range repos {
			if _, ok := gen.processedRepos[repo]; !ok {
				gen.repos = append(gen.repos, repo)
			}
		}

		if len(gen.repos) == 0 {
			gen.done = true
			// a request which raced with this sweep's start is covered by this sweep
			gen.forceSweep.Store(false)
			gen.sweep.generationDone()

			return nil, nil //nolint:nilnil
		}
	}

	repo := gen.repos[0]
	gen.repos = gen.repos[1:]

	if gen.processedRepos == nil {
		gen.processedRepos = make(map[string]struct{})
	}

	gen.processedRepos[repo] = struct{}{}

	// after the last repository of this listing, the next walk doesn't wait for the delay
	if len(gen.repos) == 0 {
		gen.nextRun = time.Now()
	}

	gen.sweep.taskStarted()

	task := NewGCTask(gen.imgStore, gen.gc, repo)
	task.skipDeleted = true
	task.onDone = gen.sweep.taskDone

	return task, nil
}

// listOwnedRepositories returns the repositories of the store, without those another member
// owns by the cluster hash.
func (gen *GCTaskGenerator) listOwnedRepositories() ([]string, error) {
	repos, err := gen.imgStore.GetRepositories()
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(repos, func(repo string) bool {
		return !gen.gc.isRepoOwnedLocally(repo)
	}), nil
}

// isRepoOwnedLocally reports whether the local member owns repo by the cluster hash.
// Outside of a scale-out cluster every repository is owned locally.
func (gc GarbageCollect) isRepoOwnedLocally(repo string) bool {
	clusterConfig := gc.opts.Cluster

	// Proxy holds the local member's index; it is only set up by a running controller.
	if !clusterConfig.IsClustered() || clusterConfig.Proxy == nil {
		return true
	}

	targetIdx, targetMember := cluster.ComputeTargetMember(clusterConfig.HashKey, clusterConfig.Members, repo)
	if targetIdx == clusterConfig.Proxy.LocalMemberClusterSocketIndex {
		return true
	}

	gc.log.Debug().Str("module", "gc").Str("repository", repo).
		Str("targetMemberIndex", strconv.FormatUint(targetIdx, 10)).Str("targetMember", targetMember).
		Msg("skipping gc of repo not managed by local instance")

	return false
}

func (gen *GCTaskGenerator) IsDone() bool {
	return gen.done
}

func (gen *GCTaskGenerator) IsReady() bool {
	now := time.Now()

	if !now.After(gen.nextRun) {
		return false
	}

	// Only gate the start of a new sweep on the configured time window. Once a sweep
	// has begun, let it run to completion regardless of the window, so GC work stays
	// amortized instead of stalling mid-sweep until the window reopens the next day.
	startingNewSweep := len(gen.processedRepos) == 0 && gen.nextRun.IsZero()

	// Don't start a new sweep while tasks of the last one are still queued or running, so that
	// the status reports when each sweep finishes.
	if startingNewSweep && gen.sweep.hasPendingTasks() {
		return false
	}

	if startingNewSweep && !gen.forceSweep.Load() && !gen.timeWindow.Contains(now) {
		if !gen.loggedWindowDefer {
			if gen.gc.log.Logger != nil {
				gen.gc.log.Debug().Msg("gc sweep deferred, outside gcTimeWindow")
			}

			gen.loggedWindowDefer = true
		}

		return false
	}

	gen.loggedWindowDefer = false

	return true
}

func (gen *GCTaskGenerator) Reset() {
	gen.repos = nil
	gen.processedRepos = nil
	gen.done = false
	gen.nextRun = time.Time{}
}

type gcTask struct {
	imgStore types.ImageStore
	gc       GarbageCollect
	repo     string
	// skipDeleted is set on the tasks of a sweep, see runCleanRepo.
	skipDeleted bool
	// onDone, if set, is called with the result once the task has run.
	onDone func(err error)
}

func NewGCTask(imgStore types.ImageStore, gc GarbageCollect, repo string,
) *gcTask {
	return &gcTask{imgStore: imgStore, gc: gc, repo: repo}
}

func (gct *gcTask) DoWork(ctx context.Context) error {
	// run task
	err := gct.gc.runCleanRepo(ctx, gct.repo, gct.skipDeleted) //nolint: contextcheck

	if gct.onDone != nil {
		gct.onDone(err)
	}

	return err
}

func (gct *gcTask) String() string {
	return fmt.Sprintf("{Name: %s, repo: %s}",
		gct.Name(), gct.repo)
}

func (gct *gcTask) Name() string {
	return "GCTask"
}
