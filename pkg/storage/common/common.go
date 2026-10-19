package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dockerList "github.com/distribution/distribution/v3/manifest/manifestlist"
	docker "github.com/distribution/distribution/v3/manifest/schema2"
	godigest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/schema"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	jsonschemaV5 "github.com/santhosh-tekuri/jsonschema/v5"

	zerr "zotregistry.dev/zot/v2/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

const manifestWithEmptyLayersErrMsg = "layers/minItems: minimum 1 items required, but found 0 items"

func GetTagsByIndex(index ispec.Index) []string {
	tags := make([]string, 0)

	for _, manifest := range index.Manifests {
		v, ok := manifest.Annotations[ispec.AnnotationRefName]
		if ok {
			tags = append(tags, v)
		}
	}

	return tags
}

func GetManifestDescByReference(index ispec.Index, reference string) (ispec.Descriptor, bool) {
	var manifestDesc ispec.Descriptor

	for _, manifest := range index.Manifests {
		if reference == manifest.Digest.String() {
			return manifest, true
		}

		v, ok := manifest.Annotations[ispec.AnnotationRefName]
		if ok && v == reference {
			return manifest, true
		}
	}

	return manifestDesc, false
}

func ValidateManifest(imgStore storageTypes.ImageStore, repo, reference, mediaType string, body []byte,
	compats []compat.MediaCompatibility, log zlog.Logger,
) error {
	// validate the manifest
	if !IsSupportedMediaType(compats, mediaType) {
		log.Warn().Str("mediaType", mediaType).
			Msg("bad manifest media type")

		return zerr.NewError(zerr.ErrBadManifest).AddDetail("mediaType", mediaType)
	}

	if len(body) == 0 {
		log.Debug().Int("len", len(body)).Msg("invalid body length")

		return zerr.ErrBadManifest
	}

	switch mediaType {
	case ispec.MediaTypeImageManifest:
		var manifest ispec.Manifest

		// validate manifest
		if err := ValidateManifestSchema(body); err != nil {
			log.Error().Err(err).Msg("failed to validate OCIv1 image manifest schema")

			return zerr.NewError(zerr.ErrBadManifest).AddDetail("jsonSchemaValidation", err.Error())
		}

		if err := json.Unmarshal(body, &manifest); err != nil {
			log.Error().Err(err).Msg("failed to unmarshal JSON")

			return zerr.ErrBadManifest
		}

		// Blob presence is required only for known config media types; artifacts may reference
		// blobs stored elsewhere, and non-distributable layers are never required locally.
		requirePresent := manifest.Config.MediaType == ispec.MediaTypeImageConfig ||
			manifest.Config.MediaType == ispec.MediaTypeEmptyJSON

		if err := validateDescriptorBlob(imgStore, repo, manifest.Config, requirePresent, log); err != nil {
			return err
		}

		for _, layer := range manifest.Layers {
			required := requirePresent && !IsNonDistributable(layer.MediaType)
			if err := validateDescriptorBlob(imgStore, repo, layer, required, log); err != nil {
				return err
			}
		}
	case ispec.MediaTypeImageIndex:
		// validate manifest
		if err := ValidateImageIndexSchema(body); err != nil {
			log.Error().Err(err).Msg("failed to validate OCIv1 image index manifest schema")

			return zerr.NewError(zerr.ErrBadManifest).AddDetail("jsonSchemaValidation", err.Error())
		}

		// Sparse indexes are allowed: listed child manifests need not exist yet.
		// Config/layer presence is enforced when those children are pushed as images.
		if err := json.Unmarshal(body, new(ispec.Index)); err != nil {
			log.Error().Err(err).Msg("failed to unmarshal JSON")

			return zerr.ErrBadManifest
		}
	case docker.MediaTypeManifest:
		descriptors, err := compat.Validate(body, mediaType)
		if err != nil {
			log.Error().Err(err).Msg("failed to unmarshal JSON")

			return zerr.ErrBadManifest
		}

		for _, desc := range descriptors {
			if err := validateDescriptorBlob(imgStore, repo, desc, !IsNonDistributable(desc.MediaType),
				log); err != nil {
				return err
			}
		}
	case dockerList.MediaTypeManifestList:
		// Sparse lists may omit children (same policy as OCI indexes).
		if _, err := compat.Validate(body, mediaType); err != nil {
			log.Error().Err(err).Msg("failed to unmarshal JSON")

			return zerr.ErrBadManifest
		}
	default:
		// Media type already accepted by IsSupportedMediaType; no further checks.
	}

	return nil
}

// validateDescriptorBlob checks a manifest descriptor against the blob stored under its digest.
// A missing blob is an error only when required. A stored blob must have the size the descriptor
// declares, whatever its media type: the size is what metadata records and maxRepoBytes charges,
// so a descriptor understating it would keep a large blob referenced (and safe from GC) while it
// is charged almost nothing.
func validateDescriptorBlob(imgStore storageTypes.ImageStore, repo string, desc ispec.Descriptor, required bool,
	log zlog.Logger,
) error {
	present, size, _, err := imgStore.StatBlob(repo, desc.Digest)
	if err != nil {
		if !errclass.IsBlobUnavailable(err) {
			log.Error().Err(err).Str("digest", desc.Digest.String()).Msg("failed to stat manifest blob")

			return err
		}

		present = false
	}

	if !present {
		if !required {
			return nil
		}

		log.Error().Str("digest", desc.Digest.String()).Msg("failed to validate manifest due to missing blob")

		return missingBlobError(desc.Digest)
	}

	if size != desc.Size {
		log.Error().Str("digest", desc.Digest.String()).Int64("declared", desc.Size).Int64("actual", size).
			Msg("failed to validate manifest due to blob size mismatch")

		return zerr.NewError(zerr.ErrBadManifest).AddDetail("digest", desc.Digest.String()).
			AddDetail("reason", fmt.Sprintf("descriptor size %d does not match blob size %d", desc.Size, size))
	}

	return nil
}

func missingBlobError(digest godigest.Digest) error {
	return zerr.NewError(fmt.Errorf("%w: %w", zerr.ErrBadManifest, zerr.ErrBlobNotFound)).
		AddDetail("digest", digest.String())
}

// GetAndValidateRequestDigest returns the canonical digest or the digest provided by the reference if any.
// Per spec, the canonical digest would always be returned to the client in
// request headers, but that does not make sense if the client requested a different digest algorithm
// See https://github.com/opencontainers/distribution-spec/issues/494
func GetAndValidateRequestDigest(body []byte, reference string, log zlog.Logger) (
	godigest.Digest, error,
) {
	expectedDigest, err := godigest.Parse(reference)
	if err != nil {
		return godigest.Canonical.FromBytes(body), err
	}

	actualDigest := expectedDigest.Algorithm().FromBytes(body)

	if expectedDigest.String() != actualDigest.String() {
		log.Error().Str("actual", actualDigest.String()).Str("expected", expectedDigest.String()).
			Msg("failed to validate manifest digest")

		return actualDigest, zerr.ErrBadManifest
	}

	return actualDigest, nil
}

/*
UpdateIndexOnTagOverwrite decides whether putting desc requires an index.json change.

If desc carries a tag that already points at a different digest, the prior tag is
removed via RemoveManifestDescByReference (same last-tag → untagged retention as
delete-by-tag). The caller is responsible for appending desc afterward.

Returns whether the index must be written, and the previous digest when a tag was
retargeted (used for multi-arch prune).
*/
func UpdateIndexOnTagOverwrite(index *ispec.Index, desc *ispec.Descriptor,
	log zlog.Logger,
) (bool, godigest.Digest, error) {
	var oldDgst godigest.Digest

	var reference string

	tag, ok := desc.Annotations[ispec.AnnotationRefName]
	if ok {
		reference = tag
	} else {
		reference = desc.Digest.String()
	}

	updateIndex := true

	for _, manifest := range index.Manifests {
		if reference == manifest.Digest.String() {
			// nothing changed, so don't update
			updateIndex = false

			break
		}

		v, ok := manifest.Annotations[ispec.AnnotationRefName]
		if ok && v == reference {
			if manifest.Digest.String() == desc.Digest.String() {
				// nothing changed, so don't update
				updateIndex = false

				break
			}

			// Tag overwrite: drop the prior tag (and keep an untagged row when it was
			// the last reference), same policy as delete-by-tag.
			log.Info().
				Int64("old size", manifest.Size).
				Int64("new size", desc.Size).
				Str("old digest", manifest.Digest.String()).
				Str("new digest", desc.Digest.String()).
				Str("old mediaType", manifest.MediaType).
				Str("new mediaType", desc.MediaType).
				Msg("updating existing tag with new manifest contents")

			// changing media-type is disallowed!
			if manifest.MediaType != desc.MediaType {
				log.Info().
					Str("old mediaType", manifest.MediaType).
					Str("new mediaType", desc.MediaType).Msg("media-type changed")
			}

			removed, err := RemoveManifestDescByReference(index, reference, false)
			if err != nil {
				return false, "", err
			}

			oldDgst = removed.Digest

			break
		}
	}

	return updateIndex, oldDgst, nil
}

// IsRepoDirMissing reports whether storage answers that the directory of a repository does not
// exist. A probe which fails is not an answer, and neither is a directory without its index.json.
func IsRepoDirMissing(imgStore storageTypes.ImageStore, repo string) bool {
	_, err := imgStore.ValidateRepo(repo)

	return errors.Is(err, zerr.ErrRepoNotFound) && errclass.IsStorageObjectMissing(err)
}

// GetIndex returns the contents of index.json.
func GetIndex(imgStore storageTypes.ImageStore, repo string, log zlog.Logger) (ispec.Index, error) {
	var index ispec.Index

	buf, err := imgStore.GetIndexContent(repo)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return index, zerr.ErrRepoNotFound
		}

		return index, err
	}

	if err := json.Unmarshal(buf, &index); err != nil {
		log.Error().Err(err).Str("dir", path.Join(imgStore.RootDir(), repo)).Msg("invalid JSON")

		return index, zerr.ErrRepoBadVersion
	}

	return index, nil
}

// GetImageIndex returns a multiarch type image.
func GetImageIndex(imgStore storageTypes.ImageStore, repo string, digest godigest.Digest, log zlog.Logger,
) (ispec.Index, error) {
	var imageIndex ispec.Index

	if err := digest.Validate(); err != nil {
		return imageIndex, err
	}

	buf, err := imgStore.GetBlobContent(repo, digest)
	if err != nil {
		return imageIndex, err
	}

	indexPath := path.Join(imgStore.RootDir(), repo, "blobs",
		digest.Algorithm().String(), digest.Encoded())

	if err := json.Unmarshal(buf, &imageIndex); err != nil {
		log.Error().Err(err).Str("path", indexPath).Msg("invalid JSON")

		return imageIndex, err
	}

	return imageIndex, nil
}

func GetImageManifest(imgStore storageTypes.ImageStore, repo string, digest godigest.Digest, log zlog.Logger,
) (ispec.Manifest, error) {
	var manifestContent ispec.Manifest

	manifestBlob, err := imgStore.GetBlobContent(repo, digest)
	if err != nil {
		return manifestContent, err
	}

	manifestPath := path.Join(imgStore.RootDir(), repo, "blobs",
		digest.Algorithm().String(), digest.Encoded())

	if err := json.Unmarshal(manifestBlob, &manifestContent); err != nil {
		log.Error().Err(err).Str("path", manifestPath).Msg("invalid JSON")

		return manifestContent, err
	}

	return manifestContent, nil
}

func RemoveManifestDescByReference(index *ispec.Index, reference string, detectCollisions bool,
) (ispec.Descriptor, error) {
	var removedManifest ispec.Descriptor

	var found, foundAsTag bool                        // keep track if the manifest was found by digest or by tag
	manifestDigestCounts := map[godigest.Digest]int{} // Keep track of the number of references for a specific digest

	foundCount := 0

	var outIndex ispec.Index

	for _, manifest := range index.Manifests {
		manifestDigestCounts[manifest.Digest]++

		tag, ok := manifest.Annotations[ispec.AnnotationRefName]
		if ok && tag == reference {
			removedManifest = manifest
			found = true
			foundAsTag = true
			foundCount++

			continue
		} else if reference == manifest.Digest.String() {
			removedManifest = manifest
			found = true
			foundCount++

			continue
		}

		outIndex.Manifests = append(outIndex.Manifests, manifest)
	}

	if foundCount > 1 && detectCollisions {
		return ispec.Descriptor{}, zerr.ErrManifestConflict
	} else if !found {
		return ispec.Descriptor{}, zerr.ErrManifestNotFound
	}

	// In case of delete by digest we remove the manifest right away from storage
	// but in case of delete by tag we want to only remove the tag
	// and handle the manifest based on retention rules later.
	// If there are more than one tags with the same digest we want to keep the others.
	// If and only if there are no other tags except the one we want to remove
	// we need to add a new descriptor without a tag name to keep track of
	// the manifest in index.json so it remains accessible by digest.
	if foundAsTag && manifestDigestCounts[removedManifest.Digest] == 1 {
		newManifest := removedManifest
		delete(newManifest.Annotations, ispec.AnnotationRefName)
		outIndex.Manifests = append(outIndex.Manifests, newManifest)
	}

	index.Manifests = outIndex.Manifests

	return removedManifest, nil
}

// UpdateIndexWithPrunedImageManifests unmarshals an image index and for all manifests in that
// index, ensures that they do not have a name or they are not in other
// manifest indexes else GC can never clean them.
func UpdateIndexWithPrunedImageManifests(imgStore storageTypes.ImageStore, index *ispec.Index, repo string,
	desc ispec.Descriptor, oldDgst godigest.Digest, log zlog.Logger,
) error {
	if compat.IsImageIndexMediaType(desc.MediaType) && (oldDgst != "") {
		otherImgIndexes := []ispec.Descriptor{}

		for _, manifest := range index.Manifests {
			if compat.IsImageIndexMediaType(manifest.MediaType) {
				otherImgIndexes = append(otherImgIndexes, manifest)
			}
		}

		otherImgIndexes = append(otherImgIndexes, desc)

		prunedManifests, err := PruneImageManifestsFromIndex(imgStore, repo, oldDgst, *index, otherImgIndexes, log)
		if err != nil {
			return err
		}

		index.Manifests = prunedManifests
	}

	return nil
}

// PruneImageManifestsFromIndex is a helper routine that prunes image manifests from an index.
// Before an image index manifest is pushed to a repo, its constituent manifests
// are pushed first, so when updating/removing this image index manifest, we also
// need to determine if there are other image index manifests which refer to the
// same constitutent manifests so that they can be garbage-collected correctly.
func PruneImageManifestsFromIndex(imgStore storageTypes.ImageStore, repo string, digest godigest.Digest, //nolint:gocyclo,lll
	outIndex ispec.Index, otherImgIndexes []ispec.Descriptor, log zlog.Logger,
) ([]ispec.Descriptor, error) {
	// One memo for this prune walk: load the old index through it first so that
	// when tag overwrite leaves that digest in otherImgIndexes (untagged), Prefetch
	// and the loop below do not read it from storage a second time.
	memo := NewWalkMemo()

	imgIndex, err := memo.GetIndex(imgStore, repo, digest, log)
	if err != nil {
		return nil, err
	}

	inUse := map[string]uint{}

	for _, manifest := range imgIndex.Manifests {
		inUse[manifest.Digest.Encoded()]++
	}

	// Every other image index in the repository is read to learn which of the
	// old index's constituents it still references: one read per index, and on a
	// repository that overwrites a multi-arch tag per build the count only grows.
	memo.Prefetch(context.Background(), imgStore, repo, otherImgIndexes, log)

	for _, otherIndex := range otherImgIndexes {
		oindex, err := memo.GetIndex(imgStore, repo, otherIndex.Digest, log)
		if err != nil {
			// Handle missing blobs gracefully - log warning and continue with other indexes
			if errclass.IsBlobUnavailable(err) {
				log.Warn().Err(err).Str("repository", repo).Str("digest", otherIndex.Digest.String()).
					Msg("skipping missing image index blob, continuing with other indexes")

				continue
			}

			return nil, err
		}

		for _, omanifest := range oindex.Manifests {
			_, ok := inUse[omanifest.Digest.Encoded()]
			if ok {
				inUse[omanifest.Digest.Encoded()]++
			}
		}
	}

	prunedManifests := []ispec.Descriptor{}

	// for all manifests in the index, skip those that either have a tag or
	// are used in other imgIndexes
	for _, outManifest := range outIndex.Manifests {
		if !compat.IsImageManifestMediaType(outManifest.MediaType) {
			prunedManifests = append(prunedManifests, outManifest)

			continue
		}

		_, ok := outManifest.Annotations[ispec.AnnotationRefName]
		if ok {
			prunedManifests = append(prunedManifests, outManifest)

			continue
		}

		count, ok := inUse[outManifest.Digest.Encoded()]
		if !ok {
			prunedManifests = append(prunedManifests, outManifest)

			continue
		}

		if count != 1 {
			// this manifest is in use in other image indexes
			prunedManifests = append(prunedManifests, outManifest)

			continue
		}
	}

	return prunedManifests, nil
}

func isBlobReferencedInImageManifest(imgStore storageTypes.ImageStore, repo string,
	bdigest, mdigest godigest.Digest, log zlog.Logger,
) (bool, error) {
	if bdigest == mdigest {
		return true, nil
	}

	manifestContent, err := GetImageManifest(imgStore, repo, mdigest, log)
	if err != nil {
		// Handle missing blobs gracefully - treat as not referenced and continue
		if errclass.IsBlobUnavailable(err) {
			log.Warn().Err(err).Str("repo", repo).Str("digest", mdigest.String()).Str("component", "gc").
				Msg("skipping missing manifest blob, treating as not referenced")

			return false, nil
		}

		log.Error().Err(err).Str("repo", repo).Str("digest", mdigest.String()).Str("component", "gc").
			Msg("failed to read manifest image")

		return false, err
	}

	if bdigest == manifestContent.Config.Digest {
		return true, nil
	}

	for _, layer := range manifestContent.Layers {
		if bdigest == layer.Digest {
			return true, nil
		}
	}

	return false, nil
}

// IsBlobReferencedInImageIndex reports whether digest is referenced by index (including nested
// indexes and image-manifest config/layers). Each distinct digest is fetched and walked at most
// once so a DAG with shared/duplicate child digests stays O(distinct objects).
func IsBlobReferencedInImageIndex(imgStore storageTypes.ImageStore, repo string,
	digest godigest.Digest, index ispec.Index, log zlog.Logger,
) (bool, error) {
	return isBlobReferencedInImageIndex(imgStore, repo, digest, index, map[godigest.Digest]struct{}{}, log)
}

func isBlobReferencedInImageIndex(imgStore storageTypes.ImageStore, repo string,
	digest godigest.Digest, index ispec.Index, seen map[godigest.Digest]struct{}, log zlog.Logger,
) (bool, error) {
	for _, desc := range index.Manifests {
		if digest == desc.Digest {
			if !compat.IsImageIndexMediaType(desc.MediaType) && !compat.IsImageManifestMediaType(desc.MediaType) {
				log.Debug().Str("mediatype", desc.MediaType).Str("digest", digest.String()).
					Msg("unexpected media-type found in image index manifest list")
			}

			return true, nil
		}

		if _, ok := seen[desc.Digest]; ok {
			continue
		}

		var found bool

		switch {
		case compat.IsImageIndexMediaType(desc.MediaType):
			seen[desc.Digest] = struct{}{}

			indexImage, err := GetImageIndex(imgStore, repo, desc.Digest, log)
			if err != nil {
				// Handle missing blobs gracefully - treat as not referenced and continue
				if errclass.IsBlobUnavailable(err) {
					log.Warn().Err(err).Str("repository", repo).Str("digest", desc.Digest.String()).
						Msg("skipping missing image index blob, treating as not referenced")

					continue
				}

				log.Error().Err(err).Str("repository", repo).Str("digest", desc.Digest.String()).
					Msg("failed to read multiarch(index) image")

				return false, err
			}

			found, err = isBlobReferencedInImageIndex(imgStore, repo, digest, indexImage, seen, log)
			if err != nil {
				return false, err
			}
		case compat.IsImageManifestMediaType(desc.MediaType):
			seen[desc.Digest] = struct{}{}

			var err error

			found, err = isBlobReferencedInImageManifest(imgStore, repo, digest, desc.Digest, log)
			if err != nil {
				return false, err
			}
		default:
			// Unknown media type: only the descriptor digest itself can match (handled above).
		}

		if found {
			return true, nil
		}
	}

	return false, nil
}

// IsBlobReferenced reports whether digest is referenced by the repo's index.json graph
// (manifests, nested indexes, configs, layers). Uses the memoized index walker so a
// crafted DAG stays O(distinct objects), and returns as soon as a match is found.
func IsBlobReferenced(imgStore storageTypes.ImageStore, repo string,
	digest godigest.Digest, log zlog.Logger,
) (bool, error) {
	// Do not use DirExists: it is bool-only and collapses Transient Stat to
	// ErrRepoNotFound. GetIndex maps Missing → ErrRepoNotFound and preserves
	// Transient/Permanent.
	index, err := GetIndex(imgStore, repo, log)
	if err != nil {
		return false, err
	}

	return IsBlobReferencedInImageIndex(imgStore, repo, digest, index, log)
}

/*
GetReferencedBlobs returns the set of all blob digests referenced by the repo's index.json:
manifest digests themselves plus the config and layer digests of every (possibly nested) manifest.

It mirrors the traversal of IsBlobReferencedInImageIndex, but reads each manifest only once,
so callers checking many digests (e.g. GC) avoid re-reading every manifest per digest.
Missing manifests (errclass.IsBlobUnavailable) are skipped; any other read/unmarshal error
is returned to the caller.
*/
func GetReferencedBlobs(imgStore storageTypes.ImageStore, repo string, log zlog.Logger,
) (map[godigest.Digest]struct{}, error) {
	return GetReferencedBlobsWithMemo(context.Background(), nil, imgStore, repo, log)
}

// GetReferencedBlobsWithMemo is GetReferencedBlobs reading through memo, so a GC
// pass that has already parsed the repository's manifests does not read them
// again to compute the blob set.
func GetReferencedBlobsWithMemo(ctx context.Context, memo *WalkMemo, imgStore storageTypes.ImageStore, repo string,
	log zlog.Logger,
) (map[godigest.Digest]struct{}, error) {
	// Do not use DirExists: it is bool-only and collapses Transient Stat to
	// ErrRepoNotFound. GetIndex maps Missing → ErrRepoNotFound and preserves
	// Transient/Permanent.
	index, err := GetIndex(imgStore, repo, log)
	if err != nil {
		return nil, err
	}

	referenced := map[godigest.Digest]struct{}{}
	seen := map[godigest.Digest]struct{}{}

	if err := collectReferencedBlobs(ctx, memo, imgStore, repo, index, referenced, seen, log); err != nil {
		return nil, err
	}

	return referenced, nil
}

func collectReferencedBlobs(ctx context.Context, memo *WalkMemo, imgStore storageTypes.ImageStore, repo string,
	index ispec.Index, referenced map[godigest.Digest]struct{}, seen map[godigest.Digest]struct{}, log zlog.Logger,
) error {
	if zcommon.IsContextDone(ctx) {
		return ctx.Err()
	}

	memo.Prefetch(ctx, imgStore, repo, UnseenDescriptors(index.Manifests, seen), log)
	if zcommon.IsContextDone(ctx) {
		return ctx.Err()
	}

	for _, desc := range index.Manifests {
		if zcommon.IsContextDone(ctx) {
			return ctx.Err()
		}

		referenced[desc.Digest] = struct{}{}

		if _, ok := seen[desc.Digest]; ok {
			continue
		}

		seen[desc.Digest] = struct{}{}

		switch {
		case compat.IsImageIndexMediaType(desc.MediaType):
			indexImage, err := memo.GetIndex(imgStore, repo, desc.Digest, log)
			if err != nil {
				if errclass.IsBlobUnavailable(err) {
					log.Warn().Err(err).Str("repository", repo).Str("digest", desc.Digest.String()).
						Msg("skipping missing image index blob while collecting referenced blobs")

					continue
				}

				log.Error().Err(err).Str("repository", repo).Str("digest", desc.Digest.String()).
					Msg("failed to read multiarch(index) image while collecting referenced blobs")

				return err
			}

			if err := collectReferencedBlobs(ctx, memo, imgStore, repo, indexImage, referenced, seen, log); err != nil {
				return err
			}
		case compat.IsImageManifestMediaType(desc.MediaType):
			manifestContent, err := memo.GetManifest(imgStore, repo, desc.Digest, log)
			if err != nil {
				if errclass.IsBlobUnavailable(err) {
					log.Warn().Err(err).Str("repository", repo).Str("digest", desc.Digest.String()).
						Msg("skipping missing manifest blob while collecting referenced blobs")

					continue
				}

				log.Error().Err(err).Str("repository", repo).Str("digest", desc.Digest.String()).
					Msg("failed to read manifest image while collecting referenced blobs")

				return err
			}

			referenced[manifestContent.Config.Digest] = struct{}{}

			for _, layer := range manifestContent.Layers {
				referenced[layer.Digest] = struct{}{}
			}
		default:
			// unknown media-types only match by their own digest, already recorded above
		}
	}

	return nil
}

func ApplyLinter(ctx context.Context, imgStore storageTypes.ImageStore, linter Lint, repo string,
	descriptor ispec.Descriptor,
) (bool, error) {
	pass := true

	// we'll skip anything that's not a image manifest
	if descriptor.MediaType != ispec.MediaTypeImageManifest {
		return pass, nil
	}

	if linter != nil && !IsSignature(descriptor) {
		// lint new index with new manifest before writing to disk
		pass, err := linter.Lint(ctx, repo, descriptor.Digest, imgStore)
		if err != nil {
			return false, err
		}

		if !pass {
			return false, zerr.ErrImageLintAnnotations
		}
	}

	return pass, nil
}

// IsSignature reports whether a manifest descriptor is a signature, so that ApplyLinter does not lint it as an
// image. It deliberately counts every cosign sigstore bundle as a signature, attestations (SBOMs, vulnerability
// reports) included: they are not images either and cannot carry the mandatory image annotations. The descriptor
// only has the ref-name annotation, not the manifest annotations, so zcommon.IsCosignSignatureArtifact cannot be
// used here. Anything that has to tell a signature from an attestation must use that function instead.
func IsSignature(descriptor ispec.Descriptor) bool {
	tag := descriptor.Annotations[ispec.AnnotationRefName]

	switch descriptor.MediaType {
	case ispec.MediaTypeImageManifest:
		// is legacy cosign signature tag; malformed lookalikes such as "sha256-abc.sig" are linted as images
		if zcommon.IsCosignSignature(tag) {
			return true
		}

		// is cosign signature or attestation (OCI 1.1 support), see the function comment
		if zcommon.IsArtifactTypeCosign(descriptor.ArtifactType) {
			return true
		}

		// is notation signature
		if descriptor.ArtifactType == zcommon.ArtifactTypeNotation {
			return true
		}
	default:
		return false
	}

	return false
}

func GetReferrers(imgStore storageTypes.ImageStore, repo string, gdigest godigest.Digest, artifactTypes []string,
	log zlog.Logger,
) (ispec.Index, error) {
	nilIndex := ispec.Index{}

	if err := gdigest.Validate(); err != nil {
		return nilIndex, err
	}

	// Do not use DirExists: it is bool-only and collapses Transient Stat into
	// empty 200. GetIndex maps Missing → ErrRepoNotFound (empty referrers) and
	// preserves Transient/Permanent for callers (HTTP → 503/500).
	index, err := GetIndex(imgStore, repo, log)
	if err != nil {
		if errors.Is(err, zerr.ErrRepoNotFound) {
			return newEmptyReferrersIndex(), nil
		}

		return nilIndex, err
	}

	result := []ispec.Descriptor{}
	seenDigests := make(map[godigest.Digest]struct{})

	// A subject is looked for in image manifests and image indexes only, so
	// nothing else is read.
	candidates := make([]ispec.Descriptor, 0, len(index.Manifests))

	for _, descriptor := range index.Manifests {
		if descriptor.Digest == gdigest {
			continue
		}

		// Skip if we've already processed this digest
		if _, seen := seenDigests[descriptor.Digest]; seen {
			continue
		}

		// Mark as seen early to avoid processing duplicates
		seenDigests[descriptor.Digest] = struct{}{}

		if descriptor.MediaType == ispec.MediaTypeImageManifest || descriptor.MediaType == ispec.MediaTypeImageIndex {
			candidates = append(candidates, descriptor)
		}
	}

	// skipUnreadable logs a blob that could not be read and reports whether the
	// listing goes on without it, which it does when the blob is missing.
	skipUnreadable := func(descriptor ispec.Descriptor, err error) bool {
		if errclass.IsBlobUnavailable(err) {
			log.Warn().Err(err).Str("blob", imgStore.BlobPath(repo, descriptor.Digest)).
				Msg("skipping missing blob while listing referrers")

			return true
		}

		log.Error().Err(err).Str("blob", imgStore.BlobPath(repo, descriptor.Digest)).Msg("failed to read manifest")

		return false
	}

	// Each candidate has to be read to learn its subject and the reads are independent, so
	// warm them concurrently; the walk reads again what failed there. A parsed manifest is
	// only needed until its subject has been compared, so the memo holds one window at a
	// time, not the repository.
	var memo *WalkMemo

	for pos, descriptor := range candidates {
		if pos%walkReadParallelism == 0 {
			window := candidates[pos:min(pos+walkReadParallelism, len(candidates))]

			memo = NewWalkMemo()
			memo.Prefetch(context.Background(), imgStore, repo, window, log)
		}

		switch descriptor.MediaType {
		case ispec.MediaTypeImageManifest:
			manifestContent, err := memo.GetManifest(imgStore, repo, descriptor.Digest, log)
			if err != nil {
				if skipUnreadable(descriptor, err) {
					continue
				}

				return nilIndex, err
			}

			if manifestContent.Subject == nil || manifestContent.Subject.Digest != gdigest {
				continue
			}

			// filter by artifact type
			manifestArtifactType := zcommon.GetManifestArtifactType(manifestContent)

			if len(artifactTypes) > 0 && !slices.Contains(artifactTypes, manifestArtifactType) {
				continue
			}

			result = append(result, ispec.Descriptor{
				MediaType:    descriptor.MediaType,
				ArtifactType: manifestArtifactType,
				Size:         descriptor.Size,
				Digest:       descriptor.Digest,
				Annotations:  manifestContent.Annotations,
			})
		case ispec.MediaTypeImageIndex:
			indexContent, err := memo.GetIndex(imgStore, repo, descriptor.Digest, log)
			if err != nil {
				if skipUnreadable(descriptor, err) {
					continue
				}

				return nilIndex, err
			}

			if indexContent.Subject == nil || indexContent.Subject.Digest != gdigest {
				continue
			}

			indexArtifactType := zcommon.GetIndexArtifactType(indexContent)

			if len(artifactTypes) > 0 && !slices.Contains(artifactTypes, indexArtifactType) {
				continue
			}

			result = append(result, ispec.Descriptor{
				MediaType:    descriptor.MediaType,
				ArtifactType: indexArtifactType,
				Size:         descriptor.Size,
				Digest:       descriptor.Digest,
				Annotations:  indexContent.Annotations,
			})
		}
	}

	return ispec.Index{
		SchemaVersion: storageConstants.SchemaVersion,
		MediaType:     ispec.MediaTypeImageIndex,
		Manifests:     result,
		Annotations:   map[string]string{},
	}, nil
}

func newEmptyReferrersIndex() ispec.Index {
	return ispec.Index{
		SchemaVersion: storageConstants.SchemaVersion,
		MediaType:     ispec.MediaTypeImageIndex,
		Manifests:     []ispec.Descriptor{},
		Annotations:   map[string]string{},
	}
}

// GetBlobDescriptorFromRepo gets blob descriptor from it's manifest contents,
// if blob can not be found it will return error.
func GetBlobDescriptorFromRepo(imgStore storageTypes.ImageStore, repo string, blobDigest godigest.Digest,
	log zlog.Logger,
) (ispec.Descriptor, error) {
	index, err := GetIndex(imgStore, repo, log)
	if err != nil {
		return ispec.Descriptor{}, err
	}

	return GetBlobDescriptorFromIndex(imgStore, index, repo, blobDigest, log)
}

// GetBlobDescriptorFromIndex finds a descriptor for blobDigest in index (including nested
// indexes and image-manifest config/layers). Each distinct digest is fetched and walked at
// most once so a DAG with shared/duplicate child digests stays O(distinct objects).
func GetBlobDescriptorFromIndex(imgStore storageTypes.ImageStore, index ispec.Index, repo string,
	blobDigest godigest.Digest, log zlog.Logger,
) (ispec.Descriptor, error) {
	return getBlobDescriptorFromIndex(imgStore, index, repo, blobDigest, map[godigest.Digest]struct{}{}, log)
}

func getBlobDescriptorFromIndex(imgStore storageTypes.ImageStore, index ispec.Index, repo string,
	blobDigest godigest.Digest, seen map[godigest.Digest]struct{}, log zlog.Logger,
) (ispec.Descriptor, error) {
	for _, desc := range index.Manifests {
		if desc.Digest == blobDigest {
			return desc, nil
		}

		if _, ok := seen[desc.Digest]; ok {
			continue
		}

		switch {
		case compat.IsImageManifestMediaType(desc.MediaType):
			seen[desc.Digest] = struct{}{}

			foundDescriptor, err := getBlobDescriptorFromManifest(imgStore, repo, blobDigest, desc, log)
			if err == nil {
				return foundDescriptor, nil
			}

			// Soft-skip only absence; Transient/Permanent must not collapse to ErrBlobNotFound.
			if errclass.IsBlobUnavailable(err) {
				continue
			}

			return ispec.Descriptor{}, err
		case compat.IsImageIndexMediaType(desc.MediaType):
			seen[desc.Digest] = struct{}{}

			indexImage, err := GetImageIndex(imgStore, repo, desc.Digest, log)
			if err != nil {
				// Handle missing blobs gracefully - skip this index and continue searching
				if errclass.IsBlobUnavailable(err) {
					log.Warn().Err(err).Str("repository", repo).Str("digest", desc.Digest.String()).
						Msg("skipping missing image index blob, continuing search for blob descriptor")

					continue
				}

				return ispec.Descriptor{}, err
			}

			foundDescriptor, err := getBlobDescriptorFromIndex(imgStore, indexImage, repo, blobDigest, seen, log)
			if err == nil {
				return foundDescriptor, nil
			}

			if errclass.IsBlobUnavailable(err) {
				continue
			}

			return ispec.Descriptor{}, err
		}
	}

	return ispec.Descriptor{}, zerr.ErrBlobNotFound
}

func getBlobDescriptorFromManifest(imgStore storageTypes.ImageStore, repo string, blobDigest godigest.Digest,
	desc ispec.Descriptor, log zlog.Logger,
) (ispec.Descriptor, error) {
	manifest, err := GetImageManifest(imgStore, repo, desc.Digest, log)
	if err != nil {
		return ispec.Descriptor{}, err
	}

	if manifest.Config.Digest == blobDigest {
		return manifest.Config, nil
	}

	for _, layer := range manifest.Layers {
		if layer.Digest == blobDigest {
			return layer, nil
		}
	}

	return ispec.Descriptor{}, zerr.ErrBlobNotFound
}

func IsSupportedMediaType(compats []compat.MediaCompatibility, mediaType string) bool {
	// check for some supported legacy formats if configured
	for _, comp := range compats {
		if comp == compat.DockerManifestV2SchemaV2 &&
			(mediaType == docker.MediaTypeManifest || mediaType == dockerList.MediaTypeManifestList) {
			return true
		}
	}

	return mediaType == ispec.MediaTypeImageIndex ||
		mediaType == ispec.MediaTypeImageManifest
}

func IsNonDistributable(mediaType string) bool {
	return mediaType == ispec.MediaTypeImageLayerNonDistributable || //nolint:staticcheck
		mediaType == ispec.MediaTypeImageLayerNonDistributableGzip || //nolint:staticcheck
		mediaType == ispec.MediaTypeImageLayerNonDistributableZstd || //nolint:staticcheck
		mediaType == docker.MediaTypeForeignLayer
}

func ValidateManifestSchema(buf []byte) error {
	if err := schema.ValidatorMediaTypeManifest.Validate(bytes.NewBuffer(buf)); err != nil {
		if !IsEmptyLayersError(err) {
			return err
		}
	}

	return nil
}

func ValidateImageIndexSchema(buf []byte) error {
	if err := schema.ValidatorMediaTypeImageIndex.Validate(bytes.NewBuffer(buf)); err != nil {
		return err
	}

	return nil
}

func IsEmptyLayersError(err error) bool {
	var validationErr *jsonschemaV5.ValidationError
	if !errors.As(err, &validationErr) {
		return false
	}

	return len(validationErr.Causes) == 1 && strings.Contains(validationErr.Error(), manifestWithEmptyLayersErrMsg)
}

// restoreRunState holds the completion-tracking state for a single restore run.
// Reset() replaces DedupeTaskGenerator.run with a brand new instance once the current
// run has no in-flight tasks left, rather than mutating it in place, so onDone closures
// captured during a previous run keep operating on their own isolated state and can
// never affect a new run's counters or completion callback. While tasks are still
// in-flight, Reset() keeps the same instance so their onDone callbacks can still drive
// checkCompletion for this run.
type restoreRunState struct {
	// pendingTaskCount counts tasks generated for this run that have not finished yet. It is
	// incremented when a task is generated and decremented by onDone, which a task calls
	// whether it succeeds or fails (see dedupeTask.DoWork).
	pendingTaskCount atomic.Int64
	// failed is set when a task of this run fails: once every task has finished, the run
	// calls OnRunFailed instead of OnRunComplete.
	failed atomic.Bool
	// completeOnce ensures OnRunComplete, or OnRunFailed, is called at most once for this run.
	completeOnce sync.Once
	// done is set to true once all tasks for this run have been generated. It is read
	// both by IsDone() on the scheduler goroutine and by checkCompletion() from onDone
	// callbacks running on task executor goroutines, hence atomic.
	done atomic.Bool
}

// DedupeTaskGenerator takes all blobs paths found in the storage.imagestore and groups them by digest.
// For each digest and based on the dedupe value it will dedupe or restore deduped blobs
// to the original state(undeduped) by creating a task for each digest and pushing it to the task scheduler.
type DedupeTaskGenerator struct {
	ImgStore storageTypes.ImageStore
	// storage dedupe value
	Dedupe bool
	// store blobs paths grouped by digest
	digest         godigest.Digest
	duplicateBlobs []string
	/* every blob path in storage grouped by digest, listed once per run. Enumerating
	storage costs one listing per repository, which is slow on a remote driver, so the
	generator must not redo it for each digest. */
	digests   []godigest.Digest
	blobPaths map[godigest.Digest][]string
	nextIndex int
	repos     []string // list of repos on which we run dedupe
	Log       zlog.Logger
	// OnRunComplete is called exactly once after all tasks of a run have
	// succeeded, whether the run dedupes blobs (Dedupe=true) or restores them
	// (Dedupe=false). Restore runs use it to write the restore-complete marker;
	// both kinds use it to signal the image store that blob deletes may proceed
	// (see ImageStore.deleteBlob).
	OnRunComplete func()
	// OnRunFailed is called exactly once after all tasks of a run have finished, at least one
	// of them having failed. OnRunComplete is not called for such a run; the caller can run
	// the generator again (see scheduler.RunGeneratorNow), which starts a new run.
	OnRunFailed func()
	// run holds the completion-tracking state for the current run. onDone closures
	// capture the *restoreRunState pointer directly and operate on it independently
	// of any later Reset(). It is an atomic.Pointer because checkCompletion() compares
	// a captured run against the current one from task executor goroutines, while
	// Next()/Reset() update it from the scheduler goroutine.
	run atomic.Pointer[restoreRunState]
}

func (gen *DedupeTaskGenerator) Name() string {
	return "DedupeTaskGenerator"
}

// getRun returns the state for the current run, lazily creating it on first use.
func (gen *DedupeTaskGenerator) getRun() *restoreRunState {
	if run := gen.run.Load(); run != nil {
		return run
	}

	run := &restoreRunState{}
	if !gen.run.CompareAndSwap(nil, run) {
		run = gen.run.Load()
	}

	return run
}

// All restore tasks for this run have been generated AND all of them have completed successfully.
func (gen *DedupeTaskGenerator) checkCompletion(run *restoreRunState) {
	if !gen.tracksCompletion() || !run.done.Load() || run.pendingTaskCount.Load() != 0 {
		return
	}

	callback, name := gen.OnRunComplete, "OnRunComplete"
	if run.failed.Load() {
		callback, name = gen.OnRunFailed, "OnRunFailed"
	}

	// Dispatch asynchronously so the executor goroutine that triggered completion
	// isn't blocked on the marker write, which may be a slow S3 PUT.
	run.completeOnce.Do(func() {
		if callback == nil {
			return
		}

		go func() {
			defer func() {
				if r := recover(); r != nil {
					gen.Log.Error().Interface("panic", r).Str("component", "dedupe").
						Msg("panic in " + name)
				}
			}()

			callback()
		}()
	})
}

// tracksCompletion reports whether the generator counts its tasks to tell when a run ends.
func (gen *DedupeTaskGenerator) tracksCompletion() bool {
	return gen.OnRunComplete != nil || gen.OnRunFailed != nil
}

// BlobPathsByDigest groups every blob path in the given repositories by digest, using one
// blobs-directory listing per repository. Digests come back in first-seen order so callers
// process them deterministically.
//
// This deliberately does not walk the storage root. On a remote driver that is a full
// prefix listing which then discards everything that is not a blob, and drivers such as
// GCS report an empty or concurrently removed nested prefix as PathNotFoundError, which
// aborts the walk after some repositories have already been collected (see
// pkg/storage/gcs/nextrepo_walk_abort_test.go). GetAllBlobs treats a missing blobs
// directory as empty for that one repository, so it cannot curtail the whole result.
//
// A path may be a digest-shaped directory, as GetAllBlobs does not Stat: RunDedupeForDigest, which
// stats each path anyway, skips those.
func BlobPathsByDigest(imgStore storageTypes.ImageStore, repos []string, log zlog.Logger,
) ([]godigest.Digest, map[godigest.Digest][]string, error) {
	digests := []godigest.Digest{}
	blobPaths := map[godigest.Digest][]string{}

	for _, repo := range repos {
		blobs, err := imgStore.GetAllBlobs(repo)
		if err != nil {
			return nil, nil, err
		}

		for _, digest := range blobs {
			/* GetAllBlobs validates basenames from List but does not Stat, so keep this
			check so a stray or alternate inventory cannot enqueue a task that can never
			succeed: it fails in checkCacheBlob, and a failed task never runs its completion
			callback, leaving OnRunComplete unfired. */
			if err := digest.Validate(); err != nil {
				log.Debug().Str("repository", repo).Str("digest", digest.String()).
					Str("component", "dedupe").Msg("skipping blob with an invalid digest")

				continue
			}

			if _, seen := blobPaths[digest]; !seen {
				digests = append(digests, digest)
			}

			blobPaths[digest] = append(blobPaths[digest], imgStore.BlobPath(repo, digest))
		}
	}

	return digests, blobPaths, nil
}

func (gen *DedupeTaskGenerator) Next() (scheduler.Task, error) {
	var err error

	run := gen.getRun()

	/* The scheduler calls Next again only for a new pass, a periodic rerun or RunGeneratorNow,
	once a run has generated all its tasks: start that pass with its own completion state. Tasks
	of the old run still in flight report to the state they captured, and a failed run's state
	is never reused, so its failure cannot keep the new pass from completing. */
	if run.done.Load() {
		run = &restoreRunState{}
		gen.run.Store(run)
	}

	/* at first run get from storage currently found repositories so that we skip the ones that gets synced/uploaded
	while this generator runs, there are deduped/restored inline, no need to run dedupe/restore again */
	if len(gen.repos) == 0 {
		gen.repos, err = gen.ImgStore.GetRepositories()
		if err != nil {
			//nolint: dupword
			gen.Log.Error().Err(err).Str("component", "dedupe").Msg("failed to get list of repositories")

			return nil, err
		}

		// if still no repos
		if len(gen.repos) == 0 {
			gen.Log.Info().Str("component", "dedupe").Msg("no repositories found in storage, finished.")

			// no repositories in storage, no need to continue
			run.done.Store(true)
			gen.checkCompletion(run)

			return nil, nil //nolint:nilnil
		}
	}

	// group every blob path by digest, once per run rather than once per digest
	if gen.blobPaths == nil {
		digests, blobPaths, listErr := BlobPathsByDigest(gen.ImgStore, gen.repos, gen.Log)
		if listErr != nil {
			gen.Log.Error().Err(listErr).Str("component", "dedupe").Msg("failed to get blob paths by digest")

			return nil, listErr
		}

		/* assign only once the listing has completed: keeping a partial snapshot would make
		the scheduler's next call treat it as the whole of storage, so the run would report
		itself complete having skipped digests. For a restore run that writes the
		restore-complete marker, permanently suppressing later restore scans; for a dedupe run
		it lets deferred blob deletes proceed against an incomplete cache. */
		gen.digests, gen.blobPaths = digests, blobPaths
	}

	gen.digest = ""
	gen.duplicateBlobs = []string{}

	if gen.nextIndex < len(gen.digests) {
		gen.digest = gen.digests[gen.nextIndex]
		gen.duplicateBlobs = gen.blobPaths[gen.digest]
		gen.nextIndex++
	}

	// if no digests left, then mark the task generator as done
	if gen.digest == "" {
		gen.Log.Info().Str("component", "dedupe").Msg("no digests left, finished")

		run.done.Store(true)
		gen.checkCompletion(run)

		return nil, nil //nolint:nilnil
	}

	// Track each task so completion fires only after all of them finish.
	var onDone func(succeeded bool)

	if gen.tracksCompletion() {
		run.pendingTaskCount.Add(1)

		onDone = func(succeeded bool) {
			if !succeeded {
				run.failed.Store(true)
			}

			if run.pendingTaskCount.Add(-1) == 0 {
				gen.checkCompletion(run)
			}
		}
	}

	// generate rebuild dedupe task for this digest
	return newDedupeTask(gen.ImgStore, gen.digest, gen.Dedupe, gen.duplicateBlobs, gen.Log, onDone), nil
}

func (gen *DedupeTaskGenerator) IsDone() bool {
	return gen.getRun().done.Load()
}

func (gen *DedupeTaskGenerator) IsReady() bool {
	return true
}

func (gen *DedupeTaskGenerator) Reset() {
	run := gen.getRun()

	// Only start a fresh run if the current one has no in-flight tasks (or completion
	// isn't tracked at all). If tasks are still executing, keep the same run state so
	// their onDone callbacks can still drive checkCompletion to fire OnRunComplete
	// once they finish; replacing gen.run here would otherwise make that run's
	// completion unobservable forever.
	if !gen.tracksCompletion() || (run.done.Load() && run.pendingTaskCount.Load() == 0) {
		gen.run.Store(&restoreRunState{})
	}

	gen.duplicateBlobs = []string{}
	gen.repos = []string{}
	gen.digest = ""
	gen.digests = nil
	gen.blobPaths = nil
	gen.nextIndex = 0
}

type dedupeTask struct {
	imgStore storageTypes.ImageStore
	// digest of duplicateBLobs
	digest godigest.Digest
	// blobs paths with the same digest ^
	duplicateBlobs []string
	dedupe         bool
	log            zlog.Logger
	// onDone is called when this task finishes, with whether it succeeded; nil when completion
	// isn't tracked.
	onDone func(succeeded bool)
}

func newDedupeTask(imgStore storageTypes.ImageStore, digest godigest.Digest, dedupe bool,
	duplicateBlobs []string, log zlog.Logger, onDone func(succeeded bool),
) *dedupeTask {
	return &dedupeTask{
		imgStore:       imgStore,
		digest:         digest,
		duplicateBlobs: duplicateBlobs,
		dedupe:         dedupe,
		log:            log,
		onDone:         onDone,
	}
}

func (dt *dedupeTask) DoWork(ctx context.Context) error {
	succeeded := false

	// Signal that the task finished, also on a failure or a panic, so the generator can tell
	// when the run is over and whether every task succeeded.
	if dt.onDone != nil {
		defer func() { dt.onDone(succeeded) }()
	}

	// run task
	err := dt.imgStore.RunDedupeForDigest(ctx, dt.digest, dt.dedupe, dt.duplicateBlobs) //nolint: contextcheck
	if err != nil {
		// log it
		dt.log.Error().Err(err).Str("digest", dt.digest.String()).Str("component", "dedupe").
			Msg("failed to rebuild digest")

		return err
	}

	succeeded = true

	return nil
}

func (dt *dedupeTask) String() string {
	return fmt.Sprintf("{Name: %s, digest: %s, dedupe: %t}",
		dt.Name(), dt.digest, dt.dedupe)
}

func (dt *dedupeTask) Name() string {
	return "DedupeTask"
}

func NewStorageMetricsInitGenerator(imgStore storageTypes.ImageStore, metrics monitoring.MetricServer, log zlog.Logger,
) *StorageMetricsInitGenerator {
	processedRepos := make(map[string]struct{})

	return &StorageMetricsInitGenerator{
		ImgStore:       imgStore,
		Metrics:        metrics,
		Log:            log,
		processedRepos: processedRepos,
		MaxDelay:       15, //nolint:mnd
	}
}

type StorageMetricsInitGenerator struct {
	ImgStore       storageTypes.ImageStore
	done           bool
	Metrics        monitoring.MetricServer
	processedRepos map[string]struct{}
	nextRun        time.Time
	rand           *rand.Rand
	Log            zlog.Logger
	MaxDelay       int
}

func (gen *StorageMetricsInitGenerator) Name() string {
	return "StorageMetricsInitGenerator"
}

func (gen *StorageMetricsInitGenerator) Next() (scheduler.Task, error) {
	if len(gen.processedRepos) == 0 && gen.nextRun.IsZero() {
		gen.rand = rand.New(rand.NewSource(time.Now().UTC().UnixNano())) //nolint: gosec
	}

	delay := gen.rand.Intn(gen.MaxDelay)

	gen.nextRun = time.Now().Add(time.Duration(delay) * time.Second)

	repo, err := gen.ImgStore.GetNextRepository(gen.processedRepos)
	if err != nil {
		return nil, err
	}

	gen.Log.Debug().Str("repo", repo).Int("randomDelay", delay).Msg("generate task for storage metrics")

	if repo == "" {
		gen.done = true

		return nil, nil //nolint:nilnil
	}

	gen.processedRepos[repo] = struct{}{}

	return NewStorageMetricsTask(gen.ImgStore, gen.Metrics, repo, gen.Log), nil
}

func (gen *StorageMetricsInitGenerator) IsDone() bool {
	return gen.done
}

func (gen *StorageMetricsInitGenerator) IsReady() bool {
	return time.Now().After(gen.nextRun)
}

func (gen *StorageMetricsInitGenerator) Reset() {
	gen.processedRepos = make(map[string]struct{})
	gen.done = false
	gen.nextRun = time.Time{}
}

type smTask struct {
	imgStore storageTypes.ImageStore
	metrics  monitoring.MetricServer
	repo     string
	log      zlog.Logger
}

func NewStorageMetricsTask(imgStore storageTypes.ImageStore, metrics monitoring.MetricServer, repo string,
	log zlog.Logger,
) *smTask {
	return &smTask{imgStore, metrics, repo, log}
}

func (smt *smTask) DoWork(ctx context.Context) error {
	// run task
	monitoring.SetStorageUsage(smt.metrics, smt.imgStore.RootDir(), smt.repo)
	smt.log.Debug().Str("component", "monitoring").Msg("computed storage usage for repo " + smt.repo)

	return nil
}

func (smt *smTask) String() string {
	return fmt.Sprintf("{Name: \"%s\", repo: \"%s\"}",
		smt.Name(), smt.repo)
}

func (smt *smTask) Name() string {
	return "StorageMetricsTask"
}
