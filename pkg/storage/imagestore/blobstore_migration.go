package imagestore

// The one-time upgrade of a store from the per-repo blob layout of earlier releases to the
// global blobstore.
//
// The order of its steps matters:
//   - every repo copy owns its digest before the payload is checked or promoted, so that no sweep
//     takes the payload meanwhile;
//   - the payload is made the origin once it is in place;
//   - repo copies give up their content last, once their owners are durable.
//
// When no copy of a digest matches it, the copies keep their bytes and their ownership, but are left
// out of the cache on purpose, so that a later push publishes its own content.

import (
	"errors"
	"maps"
	"path"
	"slices"

	godigest "github.com/opencontainers/go-digest"

	zerr "zotregistry.dev/zot/v2/errors"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// blobCandidate is the repo copy of a digest chosen to become its global blobstore copy.
type blobCandidate struct {
	repoName string
	blobPath string
	size     int64
}

// repoBlobRef is one repo's copy of a digest, recorded in the cache once the digest is promoted.
type repoBlobRef struct {
	digest   godigest.Digest
	repoName string
	blobPath string
}

/*
upgradeToGlobalBlobstore promotes every digest found in a repo into the global blobstore and
makes the blobstore copy its cache origin, unless BlobstoreMigratedMarker shows a previous pass
completed. It runs while the store is created, before anything is served, so it takes no lock.

The marker is written only after a complete pass: when repos exist but none holds a blob, it
is left out and the next start runs the pass again, which is safe because every step repeats
harmlessly. A storage or cache failure, including a repo that cannot be listed, is returned,
and the store is not created. Local repo copies on separate inodes, from a time dedupe was off,
are linked to the blobstore copy here too, not left to the dedupe walk: until then the blobstore
copy's hardlink count would not count them, and a delete could remove the payload they still use.
*/
func (is *ImageStore) upgradeToGlobalBlobstore() error {
	markerPath := path.Join(is.rootDir, storageConstants.BlobstoreMigratedMarker)

	if _, err := is.storeDriver.Stat(markerPath); err == nil {
		return nil
	} else if !errclass.IsStorageObjectMissing(err) {
		return err
	}

	// unlocked: the store is still being created, and nothing else can use it yet
	repos, err := is.getRepositories()
	if err != nil {
		return err
	}

	if len(repos) == 0 {
		is.writeBlobstoreMigrationMarker(markerPath)
		is.blobRefsRebuilt.Store(true)

		return nil
	}

	is.log.Info().Int("repoCount", len(repos)).Msg("upgrading storage: populating global blobstore from existing repos")

	candidates := map[godigest.Digest]blobCandidate{}
	refsByDigest := map[godigest.Digest][]repoBlobRef{}

	for _, repoName := range repos {
		// A repo left out could hold the only copy with content, an earlier release's origin,
		// while the repos listed hold placeholders: the pass would then promote a placeholder and
		// record it as the origin, leaving the content unreachable until another start.
		repoBlobs, err := is.GetAllBlobs(repoName)
		if err != nil {
			is.log.Error().Err(err).Str("repo", repoName).Msg("failed to list blobs during upgrade")

			return err
		}

		for _, digest := range repoBlobs {
			repoBlobPath := is.BlobPath(repoName, digest)

			// A copy that cannot be checked must not be taken for an empty one: a placeholder
			// could then be promoted, and the copy holding the content replaced by it.
			binfo, err := is.storeDriver.Stat(repoBlobPath)
			if err != nil {
				// listed, then deleted: nothing to promote or record
				if errclass.IsStorageObjectMissing(err) {
					continue
				}

				return err
			}

			// GetAllBlobs lists a digest-shaped directory too, and that is no copy to promote
			if binfo.IsDir() {
				is.log.Warn().Str("path", repoBlobPath).Msg("skipping a directory at a blob path during upgrade")

				continue
			}

			candidate, found := candidates[digest]
			if !found {
				candidate = blobCandidate{repoName: repoName, blobPath: repoBlobPath}
			}

			// prefer a copy with content over an empty one
			if binfo.Size() > 0 && candidate.size == 0 {
				candidate = blobCandidate{repoName: repoName, blobPath: repoBlobPath, size: binfo.Size()}
			}

			candidates[digest] = candidate
			refsByDigest[digest] = append(refsByDigest[digest],
				repoBlobRef{digest: digest, repoName: repoName, blobPath: repoBlobPath})
		}
	}

	digests := slices.Sorted(maps.Keys(candidates))
	markerOnlyDigests := 0

	for start := 0; start < len(digests); start += upgradeBatchDigests {
		batch := digests[start:min(start+upgradeBatchDigests, len(digests))]

		markerOnly, err := is.upgradeDigests(batch, candidates, refsByDigest)
		markerOnlyDigests += markerOnly

		if err != nil {
			return err
		}
	}

	// every repo copy is recorded now, so the reclaim sweep need not wait for the dedupe walk
	is.blobRefsRebuilt.Store(true)

	return is.completeBlobstoreUpgrade(markerPath, len(candidates), markerOnlyDigests)
}

// upgradeBatchDigests is how many digests the upgrade promotes and records in one cache batch.
const upgradeBatchDigests = 512

/*
upgradeDigests promotes each of digests and records it and its repo copies in one cache batch,
then has the copies give up their content. A cache such as BoltDB syncs to disk on each write
it commits by itself, which on a slow disk made the upgrade of even a small store take seconds.
Only once the batch is committed do the copies give up their content, so a failure before
that leaves every copy as it was, and the next start runs the pass again over them. It returns
how many of digests had only empty copies.
*/
func (is *ImageStore) upgradeDigests(digests []godigest.Digest, candidates map[godigest.Digest]blobCandidate,
	refsByDigest map[godigest.Digest][]repoBlobRef,
) (int, error) {
	markerOnlyDigests := 0

	// digests no copy could be verified for: their copies keep their content (see promoteUpgradeDigest)
	unpromoted := map[godigest.Digest]bool{}

	err := is.withCacheBatch(func(cacheDriver storageTypes.Cache, lifecycle blobLifecycle) error {
		/* Every repo owns its digests before any payload is checked or promoted: a payload a
		dedupe off pass left behind, with no owner and waiting for the sweep, is kept by the
		promotion below, and another instance's sweep could otherwise delete it between that
		check and this pass making the repo copies placeholders of it. Recording an owner waits
		out a sweep's claim on the digest: a payload the sweep deleted meanwhile is then rebuilt
		by the promotion, from a copy with content. The owners only keep a payload longer if
		this pass fails: the next pass, or a dedupe off pass, settles them. A cache shared with
		other instances has no batch, so there each owner is recorded, and seen, at once. */
		for _, digest := range digests {
			for _, ref := range refsByDigest[digest] {
				if err := lifecycle.PutBlobRef(ref.digest, ref.blobPath); err != nil {
					is.log.Error().Err(err).Str("digest", ref.digest.String()).Str("repo", ref.repoName).
						Msg("failed to record repo blob ownership during upgrade")

					return err
				}
			}
		}

		for _, digest := range digests {
			candidate := candidates[digest]

			if lacksContent(digest, candidate.size) {
				markerOnlyDigests++

				is.log.Warn().Str("digest", digest.String()).Str("repo", candidate.repoName).
					Msg("upgrading digest with only empty copies found")
			}

			globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

			promoted, err := is.promoteUpgradeDigest(cacheDriver, lifecycle, digest, candidate,
				refsByDigest[digest], globalBlobPath)
			if err != nil {
				return err
			}

			if !promoted {
				unpromoted[digest] = true

				// owned still, but not recorded: see dropRejectedCopies
				if err := is.dropRejectedCopies(cacheDriver, digest, refsByDigest[digest]); err != nil {
					return err
				}

				continue
			}

			// duplicates only: the promotion above recorded the payload as the origin, which PutBlob keeps
			for _, ref := range refsByDigest[digest] {
				if err := cacheDriver.PutBlob(ref.digest, ref.blobPath); err != nil {
					is.log.Error().Err(err).Str("digest", ref.digest.String()).Str("repo", ref.repoName).
						Msg("failed to record repo blob during upgrade")

					return err
				}
			}
		}

		return nil
	})
	if err != nil {
		return markerOnlyDigests, err
	}

	// the batch is committed: every owner is durable before any copy gives up its content
	for _, digest := range digests {
		if unpromoted[digest] {
			continue
		}

		globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		for _, ref := range refsByDigest[digest] {
			if err := is.lifecycle.RemoveMigratedRepoBlob(globalBlobPath, ref.blobPath); err != nil {
				is.log.Error().Err(err).Str("digest", ref.digest.String()).Str("repo", ref.repoName).
					Str("repoBlobPath", ref.blobPath).Msg("failed to remove migrated repo blob")

				return markerOnlyDigests, err
			}
		}
	}

	return markerOnlyDigests, nil
}

/*
withCacheBatch runs record with the store's cache and blob lifecycle, both writing through one
batch of the cache where it offers one (see storageTypes.CacheBatchWriter). The batch holds
the cache's write lock until record returns, so it serves only the upgrade, which runs before
the store is in use.
*/
func (is *ImageStore) withCacheBatch(record func(cacheDriver storageTypes.Cache, lifecycle blobLifecycle) error,
) error {
	batcher, ok := is.cache.(storageTypes.CacheBatchWriter)
	if !ok {
		return record(is.cache, is.lifecycle)
	}

	return batcher.WriteBatch(func(batch storageTypes.Cache) error {
		return record(batch, is.lifecycle.withRefs(batch))
	})
}

/*
promoteUpgradeDigest promotes digest's payload from the first of its copies with content that
matches the digest, candidate first, and reports whether it did. Every repo copy is then given up
for the payload, so a candidate whose bytes are wrong must not be promoted while another copy has
them right. Remotely PromoteCandidate verifies the copy it publishes. Locally it links the copy,
unread: a candidate is read and checked only when another copy with content is on another inode,
whose content the relink would discard. A store deduped before has all its copies on one inode,
so its upgrade reads nothing. When no copy matches, a payload already there is used if it is right
(see settleRejectedPayload). Otherwise the copies are left as they are, with their content, and
false is returned: the dedupe walk passes over them the same way, until the blob is pushed again.
*/
func (is *ImageStore) promoteUpgradeDigest(cacheDriver storageTypes.Cache, lifecycle blobLifecycle,
	digest godigest.Digest, candidate blobCandidate, refs []repoBlobRef, globalBlobPath string,
) (bool, error) {
	if lacksContent(digest, candidate.size) {
		return true, is.promoteBlobCandidate(cacheDriver, lifecycle, candidate, digest, globalBlobPath)
	}

	copies, err := is.upgradeContentCopies(digest, candidate, refs)
	if err != nil {
		return false, err
	}

	for _, next := range copies {
		verified, err := is.upgradeCandidateMatches(digest, next, copies)
		if err != nil {
			return false, err
		}

		if !verified {
			is.log.Warn().Str("digest", digest.String()).Str("path", next.blobPath).Str("component", "dedupe").
				Msg("repo copy does not match its digest, not promoting it")

			continue
		}

		err = is.promoteBlobCandidate(cacheDriver, lifecycle, next, digest, globalBlobPath)
		if errors.Is(err, zerr.ErrBadBlob) {
			is.log.Warn().Str("digest", digest.String()).Str("path", next.blobPath).Str("component", "dedupe").
				Msg("repo copy was rejected for promotion, trying another")

			continue
		}

		return err == nil, err
	}

	kept, err := is.settleRejectedPayload(cacheDriver, lifecycle, digest, globalBlobPath)
	if err != nil || kept {
		return kept, err
	}

	is.log.Error().Str("digest", digest.String()).Str("component", "dedupe").
		Msg("no copy matches its digest, leaving them as they are until the blob is pushed again")

	return false, nil
}

/*
settleRejectedPayload decides on the payload an interrupted pass left for a digest none of whose
repo copies matches it, and reports whether that payload is right: it is then recorded as the
origin, for the copies to be linked to. A wrong one is removed, with its record: a push of the
right content would find it, take its size for a match, and serve it instead of the push's own.
On remote storage it is left there: another instance may publish the right content between the
check and the delete, which would then remove it.
*/
func (is *ImageStore) settleRejectedPayload(cacheDriver storageTypes.Cache, lifecycle blobLifecycle,
	digest godigest.Digest, globalBlobPath string,
) (bool, error) {
	binfo, err := is.storeDriver.Stat(globalBlobPath)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return false, nil
		}

		return false, err
	}

	// an empty payload is no match for a push, which repairs it
	if lacksContent(digest, binfo.Size()) {
		return false, nil
	}

	actual, err := getBlobDigest(is, globalBlobPath, digest.Algorithm())
	if err != nil {
		return false, err
	}

	if actual == digest {
		if err := cacheDriver.SetOrigin(digest, globalBlobPath); err != nil {
			return false, err
		}

		return true, lifecycle.PutBlobRef(digest, globalBlobPath)
	}

	if is.storeDriver.Name() != storageConstants.LocalStorageDriverName {
		is.log.Error().Str("digest", digest.String()).Str("path", globalBlobPath).Str("component", "dedupe").
			Msg("global blobstore copy does not match its digest")

		return false, nil
	}

	is.log.Warn().Str("digest", digest.String()).Str("path", globalBlobPath).Str("component", "dedupe").
		Msg("removing a global blobstore copy that does not match its digest")

	if err := is.storeDriver.Delete(globalBlobPath); err != nil && !errclass.IsStorageObjectMissing(err) {
		return false, err
	}

	return false, dropCacheRecord(cacheDriver, digest, globalBlobPath)
}

/*
dropRejectedCopies removes the cache records of digest's repo copies, none of which matches it.
The first one recorded in an empty cache, or one an earlier release recorded, would be the
digest's origin, and a push of the right content, of the same size, would be linked to it. With
no record, the push publishes its own content as the payload. The copies still own the digest in
the reference index, so the payload then outlives the push's copy for the placeholders among them.
*/
func (is *ImageStore) dropRejectedCopies(cacheDriver storageTypes.Cache, digest godigest.Digest, refs []repoBlobRef,
) error {
	for _, ref := range refs {
		if err := dropCacheRecord(cacheDriver, digest, ref.blobPath); err != nil {
			is.log.Error().Err(err).Str("digest", digest.String()).Str("repo", ref.repoName).
				Msg("failed to drop the record of a rejected repo blob during upgrade")

			return err
		}
	}

	return nil
}

// upgradeContentCopies returns candidate, then every other copy of refs with content.
func (is *ImageStore) upgradeContentCopies(digest godigest.Digest, candidate blobCandidate, refs []repoBlobRef,
) ([]blobCandidate, error) {
	copies := []blobCandidate{candidate}

	for _, ref := range refs {
		if path.Clean(ref.blobPath) == path.Clean(candidate.blobPath) {
			continue
		}

		binfo, err := is.storeDriver.Stat(ref.blobPath)
		if err != nil {
			// listed, then deleted
			if errclass.IsStorageObjectMissing(err) {
				continue
			}

			return nil, err
		}

		if lacksContent(digest, binfo.Size()) {
			continue
		}

		copies = append(copies, blobCandidate{repoName: ref.repoName, blobPath: ref.blobPath, size: binfo.Size()})
	}

	return copies, nil
}

// upgradeCandidateMatches reports whether candidate may be promoted for digest: remotely always,
// since PromoteCandidate verifies it, and locally unless one of copies is on another inode and
// candidate's bytes do not match the digest.
func (is *ImageStore) upgradeCandidateMatches(digest godigest.Digest, candidate blobCandidate,
	copies []blobCandidate,
) (bool, error) {
	if is.storeDriver.Name() != storageConstants.LocalStorageDriverName {
		return true, nil
	}

	discards := false

	for _, other := range copies {
		if path.Clean(other.blobPath) != path.Clean(candidate.blobPath) &&
			!is.storeDriver.SameFile(other.blobPath, candidate.blobPath) {
			discards = true

			break
		}
	}

	if !discards {
		return true, nil
	}

	actual, err := getBlobDigest(is, candidate.blobPath, digest.Algorithm())
	if err != nil {
		// deleted since it was listed
		if errors.Is(err, zerr.ErrUploadNotFound) {
			return false, nil
		}

		return false, err
	}

	return actual == digest, nil
}

// promoteBlobCandidate makes the global blobstore copy of digest from candidate and records it,
// through cacheDriver and lifecycle, as the digest's cache origin, replacing a repo copy
// recorded as origin by an earlier release.
func (is *ImageStore) promoteBlobCandidate(cacheDriver storageTypes.Cache, lifecycle blobLifecycle,
	candidate blobCandidate, digest godigest.Digest, globalBlobPath string,
) error {
	if lacksContent(digest, candidate.size) {
		// Resume safety: a pass that stopped part way may have promoted a copy with content
		// already, which an empty copy must not replace.
		binfo, err := is.storeDriver.Stat(globalBlobPath)
		if err == nil && binfo.Size() > 0 {
			is.log.Info().Str("digest", digest.String()).Str("repo", candidate.repoName).
				Msg("keeping the global blobstore copy, its repo copies are empty")

			if err := cacheDriver.SetOrigin(digest, globalBlobPath); err != nil {
				return err
			}

			return lifecycle.PutBlobRef(digest, globalBlobPath)
		}

		if err != nil && !errclass.IsStorageObjectMissing(err) {
			return err
		}
	}

	if err := is.storeDriver.EnsureDir(path.Dir(globalBlobPath)); err != nil {
		is.log.Error().Err(err).Str("dir", path.Dir(globalBlobPath)).Msg("failed to create algorithm dir")

		return err
	}

	if err := lifecycle.PromoteCandidate(candidate.blobPath, globalBlobPath, candidate.size); err != nil {
		is.log.Error().Err(err).Str("src", candidate.blobPath).Str("dst", globalBlobPath).
			Msg("failed to promote blob to global blobstore")

		return err
	}

	// Repo copies give up their content once the payload is there, so it must be whole: a
	// remote copy that stopped short would otherwise be all that is left of the content.
	if !lacksContent(digest, candidate.size) {
		binfo, err := is.storeDriver.Stat(globalBlobPath)
		if err != nil {
			return err
		}

		if binfo.Size() != candidate.size {
			is.log.Error().Str("digest", digest.String()).Int64("size", binfo.Size()).
				Int64("expected", candidate.size).Msg("promoted blob has the wrong size")

			return zerr.ErrBadBlob
		}
	}

	// PutBlob never replaces an origin, and an earlier release recorded a repo copy as one
	if err := cacheDriver.SetOrigin(digest, globalBlobPath); err != nil {
		is.log.Error().Err(err).Str("digest", digest.String()).
			Msg("failed to record the global blobstore copy as origin during upgrade")

		return err
	}

	// recorded as present: a sweep only ever claims a payload the index records
	if err := lifecycle.PutBlobRef(digest, globalBlobPath); err != nil {
		is.log.Error().Err(err).Str("digest", digest.String()).
			Msg("failed to record the global blobstore copy during upgrade")

		return err
	}

	is.log.Info().Str("digest", digest.String()).Str("repo", candidate.repoName).
		Msg("promoted blob to global blobstore")

	return nil
}

// completeBlobstoreUpgrade writes the migration marker once a pass has promoted at least one
// digest; otherwise the next start runs the pass again.
func (is *ImageStore) completeBlobstoreUpgrade(markerPath string, promotedDigests int, markerOnlyDigests int) error {
	is.log.Info().Int("blobCount", promotedDigests).Int("markerOnlyDigestCount", markerOnlyDigests).
		Msg("global blobstore upgrade completed")

	if promotedDigests == 0 {
		is.log.Warn().Msg("blobstore upgrade incomplete: migration marker not written because no digests were promoted")

		return nil
	}

	is.writeBlobstoreMigrationMarker(markerPath)

	return nil
}

/*
ensureUpgradeInvalidated removes the migration marker of a store that does not dedupe into the
global blobstore, before its first write of a plain repo copy: an upload or a manifest committed
to a repo, or a copy the restore walk gives its content back. With dedupe off the store leaves the
upgraded layout that way, and on remote storage the sweep then reclaims the payloads no repo owns
any more. Were the marker kept, turning dedupe back on would skip the upgrade, and the dedupe walk
would make a repo copy the origin of any digest with no global blobstore copy, the layout of
earlier releases. The store tries when it opens, and does not fail the open: a store without
dedupe never needed its storage reachable to start. Until a try succeeds, every such write tries
again first, and fails if the marker cannot be removed. Concurrent tries are harmless: each
looks, then deletes, and a marker already gone is success.
*/
func (is *ImageStore) ensureUpgradeInvalidated() error {
	if is.upgradeInvalidated.Load() {
		return nil
	}

	if err := is.invalidateBlobstoreUpgrade(); err != nil {
		is.log.Error().Err(err).Msg("failed to remove the global blobstore migration marker")

		return err
	}

	is.upgradeInvalidated.Store(true)

	return nil
}

// invalidateBlobstoreUpgrade removes the migration marker; see ensureUpgradeInvalidated.
func (is *ImageStore) invalidateBlobstoreUpgrade() error {
	markerPath := path.Join(is.rootDir, storageConstants.BlobstoreMigratedMarker)

	// Most stores never had a marker: look before deleting so opening one writes nothing. A failed
	// look still tries the delete, which then decides.
	if _, err := is.storeDriver.Stat(markerPath); errclass.IsStorageObjectMissing(err) {
		return nil
	}

	err := is.storeDriver.Delete(markerPath)
	if err != nil && !errclass.IsStorageObjectMissing(err) {
		return err
	}

	return nil
}

// writeBlobstoreMigrationMarker records a completed upgrade at the store root, so later starts
// skip the scan. Failing to write it only means the next start scans again.
func (is *ImageStore) writeBlobstoreMigrationMarker(markerPath string) {
	if _, err := is.storeDriver.WriteFile(markerPath, []byte("1")); err != nil {
		is.log.Warn().Err(err).Msg("failed to write blobstore migration marker")
	}
}
