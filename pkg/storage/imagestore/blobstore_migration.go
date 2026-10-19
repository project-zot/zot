package imagestore

// The one-time upgrade of a store from the per-repo blob layout of earlier releases to the
// global blobstore.

import (
	"path"

	godigest "github.com/opencontainers/go-digest"

	zerr "zotregistry.dev/zot/v2/errors"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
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
	repoBlobRefs := []repoBlobRef{}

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
			repoBlobRefs = append(repoBlobRefs, repoBlobRef{digest: digest, repoName: repoName, blobPath: repoBlobPath})
		}
	}

	/* Every repo owns its digests before any payload is checked or promoted: a payload a dedupe
	off pass left behind, with no owner and waiting for the sweep, is kept by the promotion below,
	and another instance's sweep could otherwise delete it between that check and this pass making
	the repo copies placeholders of it. Recording an owner waits out a sweep's claim on the digest:
	a payload the sweep deleted meanwhile is then rebuilt by the promotion, from a copy with content.
	The owners only keep a payload longer if this pass fails: the next pass, or a dedupe off pass,
	settles them. */
	for _, ref := range repoBlobRefs {
		if err := is.lifecycle.PutBlobRef(ref.digest, ref.blobPath); err != nil {
			is.log.Error().Err(err).Str("digest", ref.digest.String()).Str("repo", ref.repoName).
				Msg("failed to record repo blob ownership during upgrade")

			return err
		}
	}

	markerOnlyDigests := 0

	for digest, candidate := range candidates {
		if lacksContent(digest, candidate.size) {
			markerOnlyDigests++

			is.log.Warn().Str("digest", digest.String()).Str("repo", candidate.repoName).
				Msg("upgrading digest with only empty copies found")
		}

		globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, digest)

		if err := is.promoteBlobCandidate(candidate, digest, globalBlobPath); err != nil {
			return err
		}
	}

	for _, ref := range repoBlobRefs {
		if err := is.cache.PutBlob(ref.digest, ref.blobPath); err != nil {
			is.log.Error().Err(err).Str("digest", ref.digest.String()).Str("repo", ref.repoName).
				Msg("failed to record repo blob during upgrade")

			return err
		}

		// the repo owns the payload already (see above), before its copy gives up the content
		globalBlobPath := is.BlobPath(storageConstants.GlobalBlobsRepo, ref.digest)

		if err := is.lifecycle.RemoveMigratedRepoBlob(globalBlobPath, ref.blobPath); err != nil {
			is.log.Error().Err(err).Str("digest", ref.digest.String()).Str("repo", ref.repoName).
				Str("repoBlobPath", ref.blobPath).Msg("failed to remove migrated repo blob")

			return err
		}
	}

	// every repo copy is recorded now, so the reclaim sweep need not wait for the dedupe walk
	is.blobRefsRebuilt.Store(true)

	return is.completeBlobstoreUpgrade(markerPath, len(candidates), markerOnlyDigests)
}

// promoteBlobCandidate makes the global blobstore copy of digest from candidate and records it
// as the digest's cache origin, replacing a repo copy recorded as origin by an earlier release.
func (is *ImageStore) promoteBlobCandidate(candidate blobCandidate, digest godigest.Digest,
	globalBlobPath string,
) error {
	if lacksContent(digest, candidate.size) {
		// Resume safety: a pass that stopped part way may have promoted a copy with content
		// already, which an empty copy must not replace.
		binfo, err := is.storeDriver.Stat(globalBlobPath)
		if err == nil && binfo.Size() > 0 {
			is.log.Info().Str("digest", digest.String()).Str("repo", candidate.repoName).
				Msg("keeping the global blobstore copy, its repo copies are empty")

			if err := is.cache.SetOrigin(digest, globalBlobPath); err != nil {
				return err
			}

			return is.lifecycle.PutBlobRef(digest, globalBlobPath)
		}

		if err != nil && !errclass.IsStorageObjectMissing(err) {
			return err
		}
	}

	if err := is.storeDriver.EnsureDir(path.Dir(globalBlobPath)); err != nil {
		is.log.Error().Err(err).Str("dir", path.Dir(globalBlobPath)).Msg("failed to create algorithm dir")

		return err
	}

	if err := is.lifecycle.PromoteCandidate(candidate.blobPath, globalBlobPath, candidate.size); err != nil {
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
	if err := is.cache.SetOrigin(digest, globalBlobPath); err != nil {
		is.log.Error().Err(err).Str("digest", digest.String()).
			Msg("failed to record the global blobstore copy as origin during upgrade")

		return err
	}

	// recorded as present: a sweep only ever claims a payload the index records
	if err := is.lifecycle.PutBlobRef(digest, globalBlobPath); err != nil {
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
