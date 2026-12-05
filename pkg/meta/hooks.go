package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	godigest "github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/gc"
)

// priorTagManifest records where MetaDB believed each tag pointed before a digest PUT with tag=
// parameters could move it. Rollback loads manifest bytes from the blob store (GetBlobContent).
type priorTagManifest struct {
	digest    godigest.Digest
	mediaType string
}

// priorTagManifestsFromMetaDB returns digest and media type from RepoMeta for tags that already
// exist in metadb. Omitted tags are new or unknown to metadb. ErrRepoMetaNotFound yields an empty
// map. Rollback reads manifest blobs from storage via GetBlobContent(prior.digest).
// If a tag exists only in the image store and not in metadb, rollback cannot restore a moved tag
// (metadb and storage should stay in sync during normal operation).
func priorTagManifestsFromMetaDB(ctx context.Context, metaDB mTypes.MetaDB, repo string, tags []string,
) (map[string]priorTagManifest, error) {
	empty := map[string]priorTagManifest{}

	if len(tags) == 0 {
		return empty, nil
	}

	repoMeta, err := metaDB.GetRepoMeta(ctx, repo)
	if err != nil {
		if errors.Is(err, zerr.ErrRepoMetaNotFound) {
			return empty, nil
		}

		return nil, err
	}

	if len(repoMeta.Tags) == 0 {
		return empty, nil
	}

	out := make(map[string]priorTagManifest, len(tags))

	for _, tag := range tags {
		desc, ok := repoMeta.Tags[tag]
		if !ok || desc.Digest == "" {
			continue
		}

		dgst, parseErr := godigest.Parse(desc.Digest)
		if parseErr != nil {
			continue
		}

		descMediaType := desc.MediaType
		if descMediaType == "" {
			descMediaType = v1.MediaTypeImageManifest
		}

		out[tag] = priorTagManifest{
			digest:    dgst,
			mediaType: descMediaType,
		}
	}

	return out, nil
}

// rollbackDigestManifestTags deletes every tag in tags from the image store (this PUT added them to the
// index). It runs OnDeleteManifest only for tags in appliedMetaTags: those had a successful meta update for
// digest and must be reverted. Calling OnDeleteManifest for other tags is unsafe—RemoveRepoReference can
// drop a tag entry even when metadb still maps that tag to a different digest (e.g. meta not updated yet).
// When priorTagManifests has an entry for a tag, it re-applies that manifest so moved tags point at their
// original digest again.
func rollbackDigestManifestTags(ctx context.Context, repo string, tags, appliedMetaTags []string, mediaType string,
	digest godigest.Digest,
	body []byte, storeController storage.StoreController, metaDB mTypes.MetaDB, log log.Logger,
	priorTagManifests map[string]priorTagManifest,
) {
	imgStore := storeController.GetImageStore(repo)

	for i := range slices.Backward(tags) {
		refTag := tags[i]
		if delErr := imgStore.DeleteImageManifest(ctx, repo, refTag, false); delErr != nil &&
			!errors.Is(delErr, zerr.ErrManifestNotFound) {
			log.Error().Err(delErr).Str("repository", repo).Str("tag", refTag).
				Msg("multi-tag digest push: rollback DeleteImageManifest failed")
		}
	}

	for i := range slices.Backward(appliedMetaTags) {
		refTag := appliedMetaTags[i]

		metaDelErr := OnDeleteManifest(repo, refTag, mediaType, digest, body, storeController, metaDB, log)
		if metaDelErr != nil {
			log.Error().Err(metaDelErr).Str("repository", repo).Str("tag", refTag).
				Msg("multi-tag digest push: rollback OnDeleteManifest failed")
		}
	}

	if len(priorTagManifests) == 0 {
		return
	}

	for _, refTag := range tags {
		prior, ok := priorTagManifests[refTag]
		if !ok {
			continue
		}

		restoreBody, blobErr := imgStore.GetBlobContent(repo, prior.digest)
		if blobErr != nil {
			log.Error().Err(blobErr).Str("repository", repo).Str("tag", refTag).
				Msg("multi-tag digest push: rollback load prior manifest blob failed")

			continue
		}

		if _, _, putErr := imgStore.PutImageManifest(ctx, repo, prior.digest.String(), prior.mediaType,
			restoreBody, []string{refTag}); putErr != nil {
			log.Error().Err(putErr).Str("repository", repo).Str("tag", refTag).
				Msg("multi-tag digest push: rollback restore prior manifest in store failed")

			continue
		}

		if metaErr := OnUpdateManifest(ctx, repo, refTag, prior.mediaType, prior.digest, restoreBody,
			storeController, metaDB, log); metaErr != nil {
			log.Error().Err(metaErr).Str("repository", repo).Str("tag", refTag).
				Msg("multi-tag digest push: rollback restore prior metadb failed")
		}
	}
}

// OnUpdateManifest is called when a new manifest is added. It updates metadb according to the type
// of image pushed(normal images, signatures, etc.). In case of any errors, it makes sure to keep
// consistency between metadb and the image store.
//
// Tag overwrite leaves the previous digest as an untagged index.json row (see storage
// UpdateIndexOnTagOverwrite). MetaDB already keeps Statistics/Signatures for that digest until
// GC RemoveRepoReference clears them; no digest re-registration is required here.
//
// When MetaDB update fails after a tag overwrite, DeleteImageManifest would leave the previous
// digest untagged. The prior digest is read from MetaDB before the update (still the old mapping
// when SetRepoReference does not commit) and restored with RetagManifest.
func OnUpdateManifest(ctx context.Context, repo, reference, mediaType string, digest godigest.Digest, body []byte,
	storeController storage.StoreController, metaDB mTypes.MetaDB, log log.Logger,
) error {
	return onUpdateManifest(ctx, repo, reference, mediaType, digest, body, storeController, metaDB, log, nil)
}

// onUpdateManifest updates MetaDB for one tag/digest reference. When priorDigest is nil, the prior
// tag mapping is snapshotted from MetaDB (single-tag PUT path). When non-nil, that value is used
// as the restore target and GetRepoMeta is not called again — OnUpdateManifestDigestTags passes
// entries from its bulk priorTagManifestsFromMetaDB snapshot.
func onUpdateManifest(ctx context.Context, repo, reference, mediaType string, digest godigest.Digest, body []byte,
	storeController storage.StoreController, metaDB mTypes.MetaDB, log log.Logger, priorDigest *godigest.Digest,
) error {
	imgStore := storeController.GetImageStore(repo)

	var prior godigest.Digest

	if priorDigest != nil {
		prior = *priorDigest
	} else if metaDB != nil && !zcommon.IsDigest(reference) {
		priors, snapErr := priorTagManifestsFromMetaDB(ctx, metaDB, repo, []string{reference})
		if snapErr != nil {
			// Put already committed; without a prior digest restore cannot run and cleanup
			// matches main (delete the failed reference only). Log so the degraded path is visible.
			log.Warn().Err(snapErr).Str("repository", repo).Str("reference", reference).
				Msg("failed to snapshot prior tag from metadb; cannot restore tag if MetaDB update fails")
		} else if p, ok := priors[reference]; ok {
			prior = p.digest
		}
	}

	signedManifestDigest, err := SetImageMetaFromInput(ctx, repo, reference, mediaType, digest, body,
		imgStore, metaDB, log)
	if err == nil && signedManifestDigest != "" {
		err = RefreshSignaturesValidity(ctx, metaDB, repo, signedManifestDigest, log)
	}

	if err != nil {
		log.Info().Str("tag", reference).Str("repository", repo).Msg("uploading image meta was unsuccessful for tag in repo")

		if delErr := imgStore.DeleteImageManifest(ctx, repo, reference, false); delErr != nil &&
			!errors.Is(delErr, zerr.ErrManifestBlobCleanup) {
			log.Error().Err(delErr).Str("reference", reference).Str("repository", repo).
				Msg("failed to remove image manifest in repo")

			return delErr
		}

		// Restore any nonempty prior, including prior == digest: an idempotent re-push can
		// no-op in storage then still hit a MetaDB failure and delete the tag.
		if prior != "" {
			if restoreErr := imgStore.RetagManifest(ctx, repo, reference, prior); restoreErr != nil {
				log.Error().Err(restoreErr).Str("reference", reference).Str("repository", repo).
					Str("digest", prior.String()).
					Msg("failed to restore previous tag after MetaDB update failure")
			}
		}

		return err
	}

	return nil
}

// OnUpdateManifestDigestTags updates metadb for each tag from a digest-addressed manifest push that used
// repeated `tag=` query parameters. It snapshots each tag's prior digest and media type from MetaDB
// (GetRepoMeta) once, then updates each tag without re-reading RepoMeta; on the first failure it removes
// every tag in tags from the image store, reverts MetaDB only for tags that had already completed
// successfully, and restores moved tags using the snapshot (see rollbackDigestManifestTags).
func OnUpdateManifestDigestTags(ctx context.Context, repo string, tags []string, mediaType string,
	digest godigest.Digest, body []byte,
	storeController storage.StoreController, metaDB mTypes.MetaDB, log log.Logger,
) error {
	if len(tags) == 0 {
		return nil
	}

	priorTagManifests, err := priorTagManifestsFromMetaDB(ctx, metaDB, repo, tags)
	if err != nil {
		log.Error().Err(err).Str("repository", repo).
			Msg("multi-tag digest push: failed to snapshot prior tag state from metadb")

		return err
	}

	applied := make([]string, 0, len(tags))

	for _, tag := range tags {
		prior := godigest.Digest("")
		if p, ok := priorTagManifests[tag]; ok {
			prior = p.digest
		}

		if err := onUpdateManifest(ctx, repo, tag, mediaType, digest, body, storeController, metaDB, log,
			&prior); err != nil {
			log.Error().Err(err).Str("repository", repo).Str("tag", tag).
				Msg("multi-tag digest push: meta update failed; rolling back tag query additions")

			rollbackDigestManifestTags(ctx, repo, tags, applied, mediaType, digest, body, storeController, metaDB, log,
				priorTagManifests)

			return err
		}

		applied = append(applied, tag)
	}

	return nil
}

// recordedRepoMetaForDigestDelete reads what MetaDB records for repo before a delete by digest updates
// it. A repo without metadata yields an empty RepoMeta. The read is consistent: a signature or tag
// recorded just before the delete must be seen, or the delete takes the wrong path (leaving a
// signature recorded and charged) or a rollback drops the tag.
func recordedRepoMetaForDigestDelete(metaDB mTypes.MetaDB, repo string) (mTypes.RepoMeta, error) {
	repoMeta, err := metaDB.GetRepoMeta(mTypes.WithConsistentRead(context.Background()), repo)
	if errors.Is(err, zerr.ErrRepoMetaNotFound) {
		return mTypes.RepoMeta{}, nil
	}

	return repoMeta, err
}

// tagsRecordedForDigest returns the tags repoMeta maps to digest. A delete by digest snapshots them
// to restore the manifest under, the same way priorTagManifestsFromMetaDB snapshots a push. A tag
// only the index lists is not restored: the store then serves what MetaDB records.
func tagsRecordedForDigest(repoMeta mTypes.RepoMeta, digest godigest.Digest) []string {
	tags := []string{}

	for tag, descriptor := range repoMeta.Tags {
		if tag != "" && descriptor.Digest == digest.String() {
			tags = append(tags, tag)
		}
	}

	return tags
}

// findRecordedSignature returns the signed manifest and signature type of digest if repoMeta records
// it as a signature.
func findRecordedSignature(repoMeta mTypes.RepoMeta, digest godigest.Digest,
) (godigest.Digest, string, bool) {
	for signedDigest, manifestSignatures := range repoMeta.Signatures {
		for sigType, signatures := range manifestSignatures {
			for _, signature := range signatures {
				if signature.SignatureManifestDigest == digest.String() {
					return godigest.Digest(signedDigest), sigType, true
				}
			}
		}
	}

	return "", "", false
}

// OnDeleteManifest is called when a manifest is deleted. It updates metadb according to the type
// of image pushed(normal images, signatures, etc.). In case of any errors, it makes sure to keep
// consistency between metadb and the image store.
func OnDeleteManifest(repo, reference, mediaType string, digest godigest.Digest, manifestBlob []byte,
	storeController storage.StoreController, metaDB mTypes.MetaDB, log log.Logger,
) error {
	imgStore := storeController.GetImageStore(repo)

	// set below, for a delete by digest, to the tags MetaDB still maps to the manifest
	var restoreTags []string

	isSignature, signatureType, signedManifestDigest, err := storage.CheckIsImageSignature(repo, manifestBlob,
		reference)
	if err != nil {
		log.Error().Err(err).Msg("failed to check if image is a signature or not")

		return err
	}

	// restoreManifest puts the deleted manifest back in the image store after a MetaDB failure, so
	// the two stay consistent, and reports the delete as failed.
	restoreManifest := func(metaErr error) error {
		log.Info().Str("component", "metadb").Msg("restoring image store")

		// restore image store, with the tags MetaDB records for a delete by digest
		_, _, err := imgStore.PutImageManifest(context.Background(), repo, reference, mediaType, manifestBlob,
			restoreTags)
		if err != nil {
			log.Error().Err(err).Str("component", "metadb").
				Msg("failed to restore manifest to image store, database is not consistent")
		}

		log.Info().Str("tag", reference).Str("repository", repo).Str("component", "metadb").
			Msg("failed to delete image meta for tag in repo")

		return fmt.Errorf("%w: %w", zerr.ErrManifestRestoreAttempted, metaErr)
	}

	// removeReferences drops the tags of digest from MetaDB, restoring the manifest on failure.
	removeReferences := func() error {
		if metaErr := metaDB.RemoveRepoReference(repo, reference, digest); metaErr != nil {
			return restoreManifest(metaErr)
		}

		return nil
	}

	// recordedSignature is set when a delete by digest is found to be a tag-form signature.
	recordedSignature := false

	// A delete by digest removed the manifest from the store under every tag. RemoveRepoReference has
	// not run yet, so MetaDB still records them: snapshot them, so a restore after a MetaDB failure
	// puts them back (as OnUpdateManifestDigestTags does for a push). If MetaDB cannot be read, the
	// restore can only put the manifest back untagged.
	var recordedRepoMeta mTypes.RepoMeta

	if zcommon.IsDigest(reference) {
		recordedRepoMeta, err = recordedRepoMetaForDigestDelete(metaDB, repo)
		if err != nil {
			log.Error().Err(err).Str("repository", repo).Str("digest", digest.String()).
				Str("component", "metadb").Msg("failed to read repo meta for manifest delete")

			return restoreManifest(err)
		}

		restoreTags = tagsRecordedForDigest(recordedRepoMeta, digest)
	}

	if !isSignature && zcommon.IsDigest(reference) {
		// A tag-form cosign signature ("sha256-<digest>.sig") is only recognizable by its tag, which
		// a delete by digest does not carry. Its metadata has no ImageMeta record either, so
		// RemoveRepoReference would leave it behind, still listed and still counted toward
		// maxRepoBytes. Find it among the recorded signatures instead.
		if subject, sigType, found := findRecordedSignature(recordedRepoMeta, digest); found {
			isSignature, signatureType, signedManifestDigest = true, sigType, subject
			recordedSignature = true
		}
	}

	var metaErr error

	// Removing a tag leaves the manifest in storage (untagged when it was the last tag). One with a
	// subject is a referrer, and GC keeps it while the subject exists, so it must stay recorded,
	// and charged to maxRepoBytes, until it is deleted by digest. Tag-form cosign signatures have
	// no subject: once untagged they are no longer signatures and GC removes them, so they go.
	keepSignature := false

	if isSignature && !zcommon.IsDigest(reference) && manifestHasSubject(manifestBlob) {
		// Recognized from the manifest itself (notation, or cosign as a referrer), it stays a
		// signature without the tag.
		keepSignature, _, _, err = storage.CheckIsImageSignature(repo, manifestBlob, digest.String())
		if err != nil {
			return restoreManifest(err)
		}

		if !keepSignature {
			// A signature only by its "sha256-<digest>.sig" tag: without the tag it is a plain
			// referrer. Record it as one before dropping the signature below, so it is never left
			// uncharged; on failure MetaDB is unchanged and the store gets the tag back.
			if _, err := SetImageMetaFromInput(context.Background(), repo, digest.String(), mediaType, digest,
				manifestBlob, imgStore, metaDB, log); err != nil {
				return restoreManifest(err)
			}
		}
	}

	if keepSignature {
		// Kept under its legacy "sha256-<digest>.sig" tag, a cosign signature sits in slot 0, which
		// the next .sig push overwrites. Record it as a non-legacy signature: that moves it out of
		// slot 0 in one MetaDB update. On failure MetaDB is unchanged and the store gets the tag back.
		if signatureType == storage.CosignType && zcommon.IsCosignSignature(reference) {
			if err := metaDB.AddManifestSignature(repo, signedManifestDigest, mTypes.SignatureMetadata{
				SignatureType:   signatureType,
				SignatureDigest: digest.String(),
			}); err != nil {
				return restoreManifest(err)
			}
		}

		log.Debug().Str("repository", repo).Str("reference", reference).Str("component", "metadb").
			Msg("tag of a signature removed, keeping the signature recorded")
	} else if isSignature {
		// The same manifest may also be pushed under ordinary tags. The digest delete removed it
		// from the index under all of them, so drop those tags too or their blobs stay charged.
		// This must run before DeleteSignature: on failure removeReferences restores the manifest
		// in the store, and that restore is only consistent while the signature is still recorded
		// on its subject. The two touch different keys (the signature's own tags vs
		// Signatures[subject]), so the order does not change the end state on success.
		if recordedSignature {
			if err := removeReferences(); err != nil {
				return err
			}
		}

		metaErr = metaDB.DeleteSignature(repo, signedManifestDigest, mTypes.SignatureMetadata{
			SignatureDigest: digest.String(),
			SignatureType:   signatureType,
		})

		switch {
		case errors.Is(metaErr, zerr.ErrImageMetaNotFound):
			// Expected: RemoveRepoReference already deleted Signatures[signedManifestDigest]
			// when the last reference to the signed manifest was removed.
			log.Debug().Err(metaErr).Str("component", "metadb").
				Msg("signature meta already removed")

			metaErr = nil
		case metaErr != nil:
			log.Error().Err(metaErr).Str("tag", reference).Str("repository", repo).Str("component", "metadb").
				Msg("failed to delete signature meta")
		}
	} else if err := removeReferences(); err != nil {
		return err
	}

	// The store delete has already gone through even when signature meta cleanup failed, so the
	// index may be empty; always attempt idle release (a no-op while manifests or blobs remain).
	releaseIdleRepository(repo, storeController, metaDB, log)

	return metaErr
}

// releaseIdleRepository removes a repo left empty by a manifest delete: the storage layout goes
// first, and only once it is gone the meta record follows, so the repo stops counting towards
// maxRepos immediately without _catalog and the quota count diverging. A zero max blob age
// reclaims the orphan blobs the deletes left behind. Failures are logged, not returned: the
// manifest delete already succeeded, and ParseStorage corrects a stale record on next start.
func releaseIdleRepository(repo string, storeController storage.StoreController, metaDB mTypes.MetaDB, log log.Logger,
) {
	if gc.HasInProgressSessions(storeController.SyncStagingRootForRepo(repo), repo, log) {
		log.Info().Str("repository", repo).Str("component", "metadb").
			Msg("skipping repository removal: blocked by removal guard")

		return
	}

	imgStore := storeController.GetImageStore(repo)

	// Every failure is logged where it happens and none is returned to the caller, so the
	// closure always reports success to WithRepoCleanupLock. RemoveIdleRepository deletes
	// blobs one at a time: same locking as gc.go's cleanRepo, and for the same reason.
	_ = imgStore.WithRepoCleanupLock(repo, func() error {
		removed, err := imgStore.RemoveIdleRepository(repo, 0)
		if err != nil {
			log.Error().Err(err).Str("repository", repo).Str("component", "metadb").
				Msg("failed to remove repo emptied by manifest deletes")

			return nil
		}

		if !removed {
			return nil
		}

		if err := metaDB.DeleteRepoMeta(repo); err != nil {
			// the layout is already gone; ParseStorage drops the stale record on next start
			log.Error().Err(err).Str("repository", repo).Str("component", "metadb").
				Msg("removed repo layout but failed to delete its meta record")

			return nil
		}

		log.Debug().Str("repository", repo).Str("component", "metadb").
			Msg("removed repo emptied by manifest deletes")

		return nil
	})
}

// OnGetManifest is called when a manifest is downloaded. It increments the download counter on that manifest.
func OnGetManifest(name, reference, mediaType string, body []byte,
	storeController storage.StoreController, metaDB mTypes.MetaDB, log log.Logger,
) error {
	// check if image is a signature
	isSignature, _, _, err := storage.CheckIsImageSignature(name, body, reference)
	if err != nil {
		log.Error().Err(err).Msg("failed to check if manifest is a signature or not")

		return err
	}

	if isSignature {
		return nil
	}

	if !compat.IsImageManifestMediaType(mediaType) && !compat.IsImageIndexMediaType(mediaType) {
		return nil
	}

	err = metaDB.UpdateStatsOnDownload(name, reference)
	if err != nil {
		// Expected when meta lags the image store; keep quiet (caller already served the manifest).
		if errors.Is(err, zerr.ErrImageMetaNotFound) || errors.Is(err, zerr.ErrRepoMetaNotFound) {
			return err
		}

		// Best-effort bookkeeping: the caller serves the manifest regardless of this error
		// (e.g. a contended per-repo metaDB lock under a concurrent pull burst), so log at warn.
		log.Warn().Err(err).Str("repository", name).Str("reference", reference).
			Msg("failed to update stats on download image")

		return err
	}

	return nil
}

// manifestHasSubject reports whether manifestBlob is a manifest with a subject, i.e. a referrer.
func manifestHasSubject(manifestBlob []byte) bool {
	var manifest struct {
		Subject *v1.Descriptor `json:"subject,omitempty"`
	}

	if err := json.Unmarshal(manifestBlob, &manifest); err != nil {
		return false
	}

	return manifest.Subject != nil
}
