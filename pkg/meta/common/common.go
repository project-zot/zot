package common

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	mConvert "zotregistry.dev/zot/v2/pkg/meta/convert"
	proto_go "zotregistry.dev/zot/v2/pkg/meta/proto/gen"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
)

// SameUserGroups reports whether two lists hold the same group names, in any order.
// A name listed twice counts twice.
func SameUserGroups(stored, groups []string) bool {
	if len(stored) != len(groups) {
		return false
	}

	return slices.Equal(slices.Sorted(slices.Values(stored)), slices.Sorted(slices.Values(groups)))
}

// EnforceByteQuota rejects a size increase that would exceed limit. Writes that do not grow the
// repository remain allowed so operators can recover after lowering a quota below current usage.
func EnforceByteQuota(currentSize, projectedSize, limit int64) error {
	if limit <= 0 || projectedSize <= limit || projectedSize <= currentSize {
		return nil
	}

	return zerr.NewError(zerr.ErrRepoByteQuotaExceeded).
		AddDetail("current", strconv.FormatInt(currentSize, 10)).
		AddDetail("projected", strconv.FormatInt(projectedSize, 10)).
		AddDetail("limit", strconv.FormatInt(limit, 10))
}

// RecordedBlobSize returns the size repoBlobs records for digest, as declared by the descriptors
// that reference it, and whether digest is recorded at all.
func RecordedBlobSize(repoBlobs *proto_go.RepoBlobs, digest godigest.Digest) (int64, bool) {
	if repoBlobs == nil || repoBlobs.Blobs == nil {
		return 0, false
	}

	info, exists := repoBlobs.Blobs[digest.String()]
	if !exists {
		return 0, false
	}

	return info.GetSize(), true
}

// ProjectRepoSizeWithBlob returns the stored Size and the projected Size if digest were added
// to the repository. A digest already present in repoBlobs is reuse (projected == current), but
// only at the size recorded for it: a digest fixes its content, so a different size means the
// manifest that recorded it understated (or overstated) the blob. Such a manifest can be pushed
// before its blob when the blob may be missing (artifacts, non-distributable layers), and
// accepting the real blob afterwards would keep it charged at the declared size. That is
// rejected with ErrRecordedBlobSizeMismatch.
func ProjectRepoSizeWithBlob(currentSize int64, repoBlobs *proto_go.RepoBlobs, digest godigest.Digest, size int64,
) (int64, int64, error) {
	if currentSize < 0 {
		return currentSize, math.MaxInt64, fmt.Errorf("%w: stored size is negative", zerr.ErrInvalidRepoSize)
	}

	if size < 0 {
		return currentSize, math.MaxInt64, fmt.Errorf("%w: blob size is negative", zerr.ErrInvalidRepoSizeCandidate)
	}

	if recordedSize, recorded := RecordedBlobSize(repoBlobs, digest); recorded {
		if recordedSize != size {
			return currentSize, math.MaxInt64, zerr.NewError(zerr.ErrRecordedBlobSizeMismatch).
				AddDetail("digest", digest.String()).
				AddDetail("recorded", strconv.FormatInt(recordedSize, 10)).
				AddDetail("actual", strconv.FormatInt(size, 10))
		}

		return currentSize, currentSize, nil
	}

	if size > 0 && currentSize > math.MaxInt64-size {
		return currentSize, math.MaxInt64, fmt.Errorf("%w: aggregate size overflow", zerr.ErrInvalidRepoSize)
	}

	return currentSize, currentSize + size, nil
}

func SignatureAlreadyExists(signatureSlice []mTypes.SignatureInfo, sm mTypes.SignatureMetadata) bool {
	return slices.ContainsFunc(signatureSlice, func(sigInfo mTypes.SignatureInfo) bool {
		return sm.SignatureDigest == sigInfo.SignatureManifestDigest
	})
}

func ProtoSignatureAlreadyExists(signatureSlice []*proto_go.SignatureInfo, sm mTypes.SignatureMetadata) bool {
	return slices.ContainsFunc(signatureSlice, func(sigInfo *proto_go.SignatureInfo) bool {
		return sm.SignatureDigest == sigInfo.SignatureManifestDigest
	})
}

func ReferenceIsDigest(reference string) bool {
	_, err := godigest.Parse(reference)

	return err == nil
}

func ReferenceIsTag(reference string) bool {
	return !ReferenceIsDigest(reference)
}

func ValidateRepoReferenceInput(repo, reference string, manifestDigest godigest.Digest) error {
	if repo == "" {
		return zerr.ErrEmptyRepoName
	}

	if reference == "" {
		return zerr.ErrEmptyTag
	}

	if manifestDigest == "" {
		return zerr.ErrEmptyDigest
	}

	return nil
}

// These constants are meant used to describe how high or low in rank a match is.
// Note that the "higher rank" relates to a lower number so ranks are sorted in a
// ascending order.
const (
	lowPriority          = 100
	mediumPriority       = 10
	highPriority         = 1
	perfectMatchPriority = 0
)

// RankRepoName associates a rank to a given repoName given a searchText.
// The importance of the value grows inversely proportional to the int value it has.
// For example: rank(1) > rank(10) > rank(100)...
func RankRepoName(searchText string, repoName string) int {
	searchText = strings.Trim(searchText, "/")
	searchTextSlice := strings.Split(searchText, "/")
	repoNameSlice := strings.Split(repoName, "/")

	if len(searchTextSlice) > len(repoNameSlice) {
		return -1
	}

	if searchText == repoName {
		return perfectMatchPriority
	}

	// searchText contains just 1 directory name
	if len(searchTextSlice) == 1 {
		lastNameInRepoPath := repoNameSlice[len(repoNameSlice)-1]

		// searchText: "bar" | repoName: "foo/bar" lastNameInRepoPath: "bar"
		if index := strings.Index(lastNameInRepoPath, searchText); index != -1 {
			return (index + 1) * highPriority
		}

		firstNameInRepoPath := repoNameSlice[0]

		// searchText: "foo" | repoName: "foo/bar" firstNameInRepoPath: "foo"
		if index := strings.Index(firstNameInRepoPath, searchText); index != -1 {
			return (index + 1) * mediumPriority
		}
	}

	foundPrefixInRepoName := true

	// searchText: "foo/bar/rep"  | repoName: "foo/bar/baz/repo" foundPrefixInRepoName: true
	// searchText: "foo/baz/rep"  | repoName: "foo/bar/baz/repo" foundPrefixInRepoName: false
	for i := 0; i < len(searchTextSlice)-1; i++ {
		if searchTextSlice[i] != repoNameSlice[i] {
			foundPrefixInRepoName = false

			break
		}
	}

	if foundPrefixInRepoName {
		lastNameInRepoPath := repoNameSlice[len(repoNameSlice)-1]
		lastNameInSearchText := searchTextSlice[len(searchTextSlice)-1]

		// searchText: "foo/bar/epo"  | repoName: "foo/bar/baz/repo" -> Index(repo, epo) = 1
		if index := strings.Index(lastNameInRepoPath, lastNameInSearchText); index != -1 {
			return (index + 1) * highPriority
		}
	}

	// searchText: "foo/bar/b"  | repoName: "foo/bar/baz/repo"
	if strings.HasPrefix(repoName, searchText) {
		return mediumPriority
	}

	// searchText: "bar/ba"  | repoName: "foo/bar/baz/repo"
	if index := strings.Index(repoName, searchText); index != -1 {
		return (index + 1) * lowPriority
	}

	// no match
	return -1
}

func GetRepoTag(searchText string) (string, string, error) {
	const repoTagCount = 2

	splitSlice := strings.Split(searchText, ":")

	if len(splitSlice) != repoTagCount {
		return "", "", zerr.ErrInvalidRepoRefFormat
	}

	repo := strings.TrimSpace(splitSlice[0])
	tag := strings.TrimSpace(splitSlice[1])

	return repo, tag, nil
}

// HasTagPrefix reports whether the tag starts with the searched text. The case is ignored:
// tags may contain upper case letters, but the search query is converted to lower case.
func HasTagPrefix(tag, searchedTag string) bool {
	return strings.HasPrefix(strings.ToLower(tag), strings.ToLower(searchedTag))
}

func MatchesArtifactTypes(descriptorMediaType string, artifactTypes []string) bool {
	if len(artifactTypes) == 0 {
		return true
	}

	return slices.ContainsFunc(artifactTypes, func(artifactType string) bool {
		return artifactType == "" || descriptorMediaType == artifactType
	})
}

// CheckImageLastUpdated check if the given image is updated earlier than the current repoLastUpdated value
//
// It returns updated values for: repoLastUpdated, noImageChecked, isSigned.
func CheckImageLastUpdated(repoLastUpdated time.Time, isSigned bool, noImageChecked bool,
	manifestFilterData mTypes.FilterData,
) (time.Time, bool, bool) {
	if noImageChecked || repoLastUpdated.Before(manifestFilterData.LastUpdated) {
		repoLastUpdated = manifestFilterData.LastUpdated
		noImageChecked = false

		isSigned = manifestFilterData.IsSigned
	}

	return repoLastUpdated, noImageChecked, isSigned
}

// setReferencedBlobSize records the size of a blob a manifest references (its config or a layer).
// The digest may already have a record of its own: a manifest of this repository can be listed as
// another manifest's layer. Only Size is updated then, so the record keeps its SubBlobs; replacing
// it would drop that manifest's config and layers from the repository size (maxRepoBytes).
func setReferencedBlobSize(repoBlobs *proto_go.RepoBlobs, digest godigest.Digest, size int64) {
	if blobInfo := repoBlobs.Blobs[digest.String()]; blobInfo != nil {
		blobInfo.Size = size

		return
	}

	repoBlobs.Blobs[digest.String()] = &proto_go.BlobInfo{Size: size}
}

func AddImageMetaToRepoMeta(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs, reference string,
	imageMeta mTypes.ImageMeta,
) (*proto_go.RepoMeta, *proto_go.RepoBlobs) {
	switch {
	case compat.IsImageManifestMediaType(imageMeta.MediaType):
		if len(imageMeta.Manifests) == 0 {
			// Empty manifests is an invalid state for ImageManifest, but we still add basic blob info
			// to avoid skipping all metadata processing (e.g., LastUpdatedImage update)
			setReferencedBlobSize(repoBlobs, imageMeta.Digest, imageMeta.Size)

			break
		}

		manifestData := imageMeta.Manifests[0]

		vendor := GetVendor(manifestData.Manifest.Annotations)
		if vendor == "" {
			vendor = GetVendor(manifestData.Manifest.Annotations)
		}

		vendors := []string{}
		if vendor != "" {
			vendors = append(vendors, vendor)
		}

		platforms := []*proto_go.Platform{GetProtoPlatform(&manifestData.Config.Platform)}
		if platforms[0].OS == "" && platforms[0].Architecture == "" {
			platforms = []*proto_go.Platform{}
		}

		subBlobs := []string{manifestData.Manifest.Config.Digest.String()}
		setReferencedBlobSize(repoBlobs, manifestData.Manifest.Config.Digest, manifestData.Manifest.Config.Size)

		for _, layer := range manifestData.Manifest.Layers {
			subBlobs = append(subBlobs, layer.Digest.String())
			setReferencedBlobSize(repoBlobs, layer.Digest, layer.Size)
		}

		lastUpdated := zcommon.GetManifestLastUpdated(manifestData.Manifest, manifestData.Config)

		repoBlobs.Blobs[imageMeta.Digest.String()] = &proto_go.BlobInfo{
			Size:        imageMeta.Size,
			Vendors:     vendors,
			Platforms:   platforms,
			SubBlobs:    subBlobs,
			LastUpdated: mConvert.GetProtoTime(&lastUpdated),
		}
	case compat.IsImageIndexMediaType(imageMeta.MediaType):
		subBlobs := []string{}
		lastUpdated := time.Time{}

		for _, manifest := range imageMeta.Index.Manifests {
			subBlobs = append(subBlobs, manifest.Digest.String())

			blobInfo := repoBlobs.Blobs[manifest.Digest.String()]

			if blobInfo != nil && blobInfo.LastUpdated != nil {
				if lastUpdated.Before(blobInfo.LastUpdated.AsTime()) {
					lastUpdated = blobInfo.LastUpdated.AsTime()
				}
			}
		}

		repoBlobs.Blobs[imageMeta.Digest.String()] = &proto_go.BlobInfo{
			Size:        imageMeta.Size,
			SubBlobs:    subBlobs,
			LastUpdated: mConvert.GetProtoTime(&lastUpdated),
		}
	}

	// a manifest added by digest changes the repo info only when it belongs to an index which was
	// added before it, e.g. sparse on-demand sync stores the index before its manifests
	if zcommon.IsDigest(reference) {
		updatedIndexes := updateParentIndexesLastUpdated(repoBlobs, imageMeta.Digest.String())

		// Recalculate even without a parent index: a referrer or signature pushed by digest is
		// counted in Size once its subject is reachable from a tag.
		size, platforms, vendors := recalculateAggregateFields(repoMeta, repoBlobs)
		repoMeta.Vendors = vendors
		repoMeta.Platforms = platforms
		repoMeta.Size = size

		for tag, descriptor := range repoMeta.Tags {
			if _, found := updatedIndexes[descriptor.Digest]; !found {
				continue
			}

			repoMeta.LastUpdatedImage = mConvert.GetProtoEarlierUpdatedImage(repoMeta.LastUpdatedImage,
				&proto_go.RepoLastUpdatedImage{
					LastUpdated: repoBlobs.Blobs[descriptor.Digest].LastUpdated,
					MediaType:   descriptor.MediaType,
					Digest:      descriptor.Digest,
					Tag:         tag,
				})
		}

		return repoMeta, repoBlobs
	}

	size, platforms, vendors := recalculateAggregateFields(repoMeta, repoBlobs)
	repoMeta.Vendors = vendors
	repoMeta.Platforms = platforms
	repoMeta.Size = size

	imageBlobInfo := repoBlobs.Blobs[imageMeta.Digest.String()]

	// The tag of the current last updated image now points somewhere else, e.g. it was moved back to an
	// older image, so that image may not be the newest tagged one anymore. Rebuild it from all tags.
	if last := repoMeta.LastUpdatedImage; last != nil && last.Tag == reference &&
		last.Digest != imageMeta.Digest.String() {
		repoMeta.LastUpdatedImage = lastUpdatedImageFromTags(repoMeta, repoBlobs)

		return repoMeta, repoBlobs
	}

	repoMeta.LastUpdatedImage = mConvert.GetProtoEarlierUpdatedImage(repoMeta.LastUpdatedImage,
		&proto_go.RepoLastUpdatedImage{
			LastUpdated: imageBlobInfo.LastUpdated,
			MediaType:   imageMeta.MediaType,
			Digest:      imageMeta.Digest.String(),
			Tag:         reference,
		})

	return repoMeta, repoBlobs
}

// lastUpdatedImageFromTags returns the most recently updated image among the repo's tags.
func lastUpdatedImageFromTags(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs,
) *proto_go.RepoLastUpdatedImage {
	var lastUpdatedImage *proto_go.RepoLastUpdatedImage

	for tag, descriptor := range repoMeta.Tags {
		blobInfo := repoBlobs.Blobs[descriptor.Digest]
		if descriptor.Digest == "" || blobInfo == nil {
			continue
		}

		lastUpdatedImage = mConvert.GetProtoEarlierUpdatedImage(lastUpdatedImage, &proto_go.RepoLastUpdatedImage{
			LastUpdated: blobInfo.LastUpdated,
			MediaType:   descriptor.MediaType,
			Digest:      descriptor.Digest,
			Tag:         tag,
		})
	}

	return lastUpdatedImage
}

// ProjectRepoSize applies an image candidate to already-loaded repository metadata and returns
// the stored size and the projected size. The supplied metadata is intentionally mutated in
// memory; callers must provide data which is not shared with the database state.
//
// subject, when set, is the manifest the candidate signs or refers to. The candidate is attached
// to it the way a pushed signature or referrer is, so it counts once subject is reachable from a tag.
func ProjectRepoSize(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs, references []string,
	subject godigest.Digest, imageMeta mTypes.ImageMeta,
) (int64, int64, error) {
	currentSize := repoMeta.Size
	if currentSize < 0 {
		return currentSize, math.MaxInt64, fmt.Errorf("%w: stored size is negative", zerr.ErrInvalidRepoSize)
	}

	if err := validateCandidateRepoSize(repoBlobs, imageMeta); err != nil {
		return currentSize, math.MaxInt64, err
	}

	if compat.IsImageManifestMediaType(imageMeta.MediaType) {
		reconcileExistingImageManifestBlobSizes(repoBlobs, imageMeta)

		var err error
		currentSize, err = recalculateAggregateSize(repoMeta, repoBlobs)
		if err != nil {
			return 0, math.MaxInt64, err
		}
	}

	// A legacy cosign signature tag (sha256-<digest>.sig) on an image manifest is not stored as a
	// tag: the signature is recorded under its subject instead, see projectSubjectAttachment. An
	// index pushed under such a tag is an ordinary tag.
	reference := imageMeta.Digest.String()
	cosignTag := false
	isManifest := compat.IsImageManifestMediaType(imageMeta.MediaType)

	for _, ref := range references {
		if isManifest && subject != "" && zcommon.IsCosignSignature(ref) {
			cosignTag = true

			continue
		}

		repoMeta.Tags[ref] = &proto_go.TagDescriptor{
			Digest:    imageMeta.Digest.String(),
			MediaType: imageMeta.MediaType,
		}

		if reference == imageMeta.Digest.String() {
			reference = ref
		}
	}

	if subject != "" {
		projectSubjectAttachment(repoMeta, subject, cosignTag, imageMeta)
	}

	AddImageMetaToRepoMeta(repoMeta, repoBlobs, reference, imageMeta)

	projectedSize, err := recalculateAggregateSize(repoMeta, repoBlobs)
	if err != nil {
		return currentSize, math.MaxInt64, err
	}

	return currentSize, projectedSize, nil
}

// projectSubjectAttachment attaches the candidate to subject the way the push would record it.
// A legacy cosign signature tag overwrites the signature already stored under that tag (slot 0
// of the subject's cosign list, as AddManifestSignature does), so the old signature stops
// counting. Anything else is added; signatures and referrers are walked the same way when
// sizing, so a referrer entry is enough for the projection.
func projectSubjectAttachment(repoMeta *proto_go.RepoMeta, subject godigest.Digest, cosignTag bool,
	imageMeta mTypes.ImageMeta,
) {
	if cosignTag {
		if info := repoMeta.GetSignatures()[subject.String()].GetMap()[zcommon.CosignSignature]; info != nil &&
			len(info.List) > 0 && info.List[0] != nil && info.List[0].SignatureManifestDigest != "" {
			info.List[0].SignatureManifestDigest = imageMeta.Digest.String()

			return
		}
	}

	if repoMeta.Referrers == nil {
		repoMeta.Referrers = map[string]*proto_go.ReferrersInfo{}
	}

	refInfo := repoMeta.Referrers[subject.String()]
	if refInfo == nil {
		refInfo = &proto_go.ReferrersInfo{}
		repoMeta.Referrers[subject.String()] = refInfo
	}

	refInfo.List = append(refInfo.List, &proto_go.ReferrerInfo{
		Digest:    imageMeta.Digest.String(),
		MediaType: imageMeta.MediaType,
		Size:      imageMeta.Size,
	})
}

func validateCandidateRepoSize(repoBlobs *proto_go.RepoBlobs, imageMeta mTypes.ImageMeta) error {
	if imageMeta.Size < 0 {
		return fmt.Errorf("%w: manifest size is negative", zerr.ErrInvalidRepoSizeCandidate)
	}

	candidateBlobSizes := map[string]int64{}

	validateBlobSize := func(digest godigest.Digest, size int64) error {
		if size < 0 {
			return fmt.Errorf("%w: blob %s size is negative", zerr.ErrInvalidRepoSizeCandidate, digest)
		}

		if candidateSize, ok := candidateBlobSizes[digest.String()]; ok && candidateSize != size {
			return fmt.Errorf("%w: candidate blob %s size changed", zerr.ErrInvalidRepoSizeCandidate, digest)
		}

		if !compat.IsImageManifestMediaType(imageMeta.MediaType) {
			if blobInfo, ok := repoBlobs.Blobs[digest.String()]; ok && blobInfo != nil && blobInfo.Size != size {
				return fmt.Errorf("%w: blob %s size changed", zerr.ErrInvalidRepoSizeCandidate, digest)
			}
		}

		candidateBlobSizes[digest.String()] = size

		return nil
	}

	switch {
	case compat.IsImageManifestMediaType(imageMeta.MediaType):
		if len(imageMeta.Manifests) == 0 {
			return validateBlobSize(imageMeta.Digest, imageMeta.Size)
		}

		manifestData := imageMeta.Manifests[0]
		if err := validateBlobSize(manifestData.Digest, manifestData.Size); err != nil {
			return err
		}
		if err := validateBlobSize(manifestData.Manifest.Config.Digest, manifestData.Manifest.Config.Size); err != nil {
			return err
		}

		for _, layer := range manifestData.Manifest.Layers {
			if err := validateBlobSize(layer.Digest, layer.Size); err != nil {
				return err
			}
		}
	case compat.IsImageIndexMediaType(imageMeta.MediaType):
		if imageMeta.Index == nil {
			return fmt.Errorf("%w: image index is missing", zerr.ErrInvalidRepoSizeCandidate)
		}

		if err := validateBlobSize(imageMeta.Digest, imageMeta.Size); err != nil {
			return err
		}

		for _, manifest := range imageMeta.Index.Manifests {
			if err := validateBlobSize(manifest.Digest, manifest.Size); err != nil {
				return err
			}
		}
	}

	return nil
}

func reconcileExistingImageManifestBlobSizes(repoBlobs *proto_go.RepoBlobs, imageMeta mTypes.ImageMeta) {
	if len(imageMeta.Manifests) == 0 {
		return
	}

	setExistingSize := func(digest godigest.Digest, size int64) {
		if blobInfo, ok := repoBlobs.Blobs[digest.String()]; ok && blobInfo != nil {
			blobInfo.Size = size
		}
	}

	manifestData := imageMeta.Manifests[0]
	setExistingSize(manifestData.Digest, manifestData.Size)
	setExistingSize(manifestData.Manifest.Config.Digest, manifestData.Manifest.Config.Size)

	for _, layer := range manifestData.Manifest.Layers {
		setExistingSize(layer.Digest, layer.Size)
	}
}

func recalculateAggregateSize(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs) (int64, error) {
	size := int64(0)

	imageBlobs, attachedBlobs := collectRepoBlobs(repoMeta, repoBlobs, taggedDigests(repoMeta))
	for _, blobs := range [][]string{imageBlobs, attachedBlobs} {
		for _, digest := range blobs {
			blobInfo := repoBlobs.Blobs[digest]
			if blobInfo.Size < 0 || size > math.MaxInt64-blobInfo.Size {
				return 0, fmt.Errorf("%w: aggregate size overflow", zerr.ErrInvalidRepoSize)
			}

			size += blobInfo.Size
		}
	}

	return size, nil
}

// taggedDigests returns the digests the repository tags point to.
func taggedDigests(repoMeta *proto_go.RepoMeta) []string {
	digests := make([]string, 0, len(repoMeta.Tags))

	for _, descriptor := range repoMeta.Tags {
		if descriptor == nil || descriptor.Digest == "" {
			continue
		}

		digests = append(digests, descriptor.Digest)
	}

	return digests
}

// attachedDigests returns the signature and referrer manifests recorded for subject.
func attachedDigests(repoMeta *proto_go.RepoMeta, subject string) []string {
	digests := []string{}

	if referrers := repoMeta.Referrers[subject]; referrers != nil {
		for _, referrer := range referrers.List {
			if referrer != nil && referrer.Digest != "" {
				digests = append(digests, referrer.Digest)
			}
		}
	}

	if signatures := repoMeta.Signatures[subject]; signatures != nil {
		for _, signaturesInfo := range signatures.Map {
			if signaturesInfo == nil {
				continue
			}

			for _, signature := range signaturesInfo.List {
				if signature != nil && signature.SignatureManifestDigest != "" {
					digests = append(digests, signature.SignatureManifestDigest)
				}
			}
		}
	}

	return digests
}

// collectRepoBlobs walks repoBlobs from roots and returns each known blob once. imageBlobs are the
// blobs the roots reference, directly or through indexes. attachedBlobs are the signatures and
// referrers of any manifest reached so far, the blobs those reference, and in turn their own
// signatures and referrers. Signatures and referrers are kept by GC as long as their subject is, so
// they count toward the repository size; without this a signature or referrer layer of any size
// would be stored without being charged to maxRepoBytes.
//
// The image closure is completed first so a blob reachable both ways is always an image blob,
// whatever the map iteration order; callers take vendors and platforms from imageBlobs only.
func collectRepoBlobs(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs, roots []string,
) ([]string, []string) {
	seen := map[string]struct{}{}

	walk := func(queue []string, followAttachments bool) []string {
		visited := []string{}

		for len(queue) > 0 {
			current := queue[0]
			queue = queue[1:]

			if _, found := seen[current]; found {
				continue
			}

			blobInfo := repoBlobs.Blobs[current]
			if blobInfo == nil {
				continue
			}

			seen[current] = struct{}{}
			visited = append(visited, current)
			queue = append(queue, blobInfo.SubBlobs...)

			if followAttachments {
				queue = append(queue, attachedDigests(repoMeta, current)...)
			}
		}

		return visited
	}

	imageBlobs := walk(slices.Clone(roots), false)

	attachments := []string{}
	for _, digest := range imageBlobs {
		attachments = append(attachments, attachedDigests(repoMeta, digest)...)
	}

	attachedBlobs := walk(attachments, true)

	return imageBlobs, attachedBlobs
}

// RemoveAttachmentsOfRemovedReference drops the signatures and referrers recorded for manifestDigest
// once RemoveRepoReference has removed reference, unless the manifest is still kept.
//
// A delete by digest removes the manifest from storage, so they go (with its statistics) unless a
// tag still points at it. Removing a tag leaves the manifest in storage while a tagged index lists
// it, and GC keeps its attachments as long as the manifest, so they stay recorded while it is
// reachable from a remaining tag: they are part of the repository size (maxRepoBytes) and of its
// signature info. A manifest that is itself a recorded referrer or signature keeps them too: it stays
// in storage untagged while its subject exists, and is reached through it. repoBlobs must still hold
// the records of the removed reference.
func RemoveAttachmentsOfRemovedReference(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs,
	reference string, manifestDigest godigest.Digest,
) {
	digest := manifestDigest.String()

	for _, descriptor := range repoMeta.Tags {
		if descriptor != nil && descriptor.Digest == digest {
			return
		}
	}

	switch {
	case ReferenceIsDigest(reference):
		delete(repoMeta.Statistics, digest)
	case isRecordedAttachment(repoMeta, digest):
		// A referrer or signature of a subject stays in storage without its tags (GC keeps it while
		// the subject exists, see RemoveReferrerOfRemovedReference), and so do its own attachments.
		// They are reached through the subject, which may be tagged again later, so they stay.
		return
	case repoBlobs != nil:
		imageBlobs, attachedBlobs := collectRepoBlobs(repoMeta, repoBlobs, taggedDigests(repoMeta))
		if slices.Contains(imageBlobs, digest) || slices.Contains(attachedBlobs, digest) {
			return
		}
	}

	delete(repoMeta.Signatures, digest)
	delete(repoMeta.Referrers, digest)
}

// isRecordedAttachment reports whether digest is recorded as a referrer or signature of any subject.
func isRecordedAttachment(repoMeta *proto_go.RepoMeta, digest string) bool {
	for subject := range repoMeta.Referrers {
		if slices.Contains(attachedDigests(repoMeta, subject), digest) {
			return true
		}
	}

	for subject := range repoMeta.Signatures {
		if slices.Contains(attachedDigests(repoMeta, subject), digest) {
			return true
		}
	}

	return false
}

// RemoveReferrerOfRemovedReference updates the referrer entry of manifestDigest under subject once
// RemoveRepoReference has removed reference. A delete by digest removes the referrer from storage,
// so its entry goes. Removing a tag leaves it in storage (as an untagged index entry when it was the
// last tag) and GC keeps it while its subject exists, so the entry stays, keeping its blobs charged
// to maxRepoBytes, until the referrer itself is deleted by digest (by a client, or by GC).
func RemoveReferrerOfRemovedReference(repoMeta *proto_go.RepoMeta, subject string, reference string,
	manifestDigest godigest.Digest,
) {
	refInfo := repoMeta.Referrers[subject]
	if refInfo == nil {
		return
	}

	for i, referrer := range refInfo.List {
		if referrer == nil || referrer.Digest != manifestDigest.String() {
			continue
		}

		if ReferenceIsDigest(reference) {
			refInfo.List = append(refInfo.List[:i], refInfo.List[i+1:]...)
		} else if referrer.Count > 0 {
			referrer.Count--
		}

		return
	}
}

// RecalculateRepoAggregates updates Size, Vendors and Platforms after signatures or referrers of
// the repository changed.
func RecalculateRepoAggregates(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs) {
	repoMeta.Size, repoMeta.Platforms, repoMeta.Vendors = recalculateAggregateFields(repoMeta, repoBlobs)
}

// NewSignatureRepoMeta returns the RepoMeta of a repository whose first record is a signature, for
// AddSignatureToRepoMeta to add it to.
func NewSignatureRepoMeta(repo string) *proto_go.RepoMeta {
	return &proto_go.RepoMeta{
		Name:       repo,
		Tags:       map[string]*proto_go.TagDescriptor{"": {}},
		Signatures: map[string]*proto_go.ManifestSignatures{},
		Referrers:  map[string]*proto_go.ReferrersInfo{"": {}},
		Statistics: map[string]*proto_go.DescriptorStatistics{"": {}},
	}
}

// AddSignatureToRepoMeta records sigMeta as a signature of signedManifestDigest. Slot 0 of the cosign
// list is reserved for the legacy "sha256-<digest>.sig" signature, which a later one replaces, so a
// cosign signature without that tag (an OCI referrer) never goes there, even as the first signature
// of a new repository: a later .sig push would overwrite it, and it would no longer be listed or
// charged to maxRepoBytes while storage keeps it.
func AddSignatureToRepoMeta(repoMeta *proto_go.RepoMeta, signedManifestDigest godigest.Digest,
	sigMeta mTypes.SignatureMetadata,
) {
	if repoMeta.Signatures == nil {
		repoMeta.Signatures = map[string]*proto_go.ManifestSignatures{}
	}

	manifestSignatures, found := repoMeta.Signatures[signedManifestDigest.String()]
	if !found {
		manifestSignatures = &proto_go.ManifestSignatures{Map: map[string]*proto_go.SignaturesInfo{"": {}}}
	}

	signatureSlice := &proto_go.SignaturesInfo{List: []*proto_go.SignatureInfo{}}
	if sigSlice, found := manifestSignatures.Map[sigMeta.SignatureType]; found {
		signatureSlice = sigSlice
	}

	// A cosign signature in slot 0 that is added again without the legacy tag is (also) a referrer of
	// its subject: storage keeps it once the .sig tag is deleted or moved to another signature. Move
	// it, with its layers, out of slot 0, so replacing the legacy signature does not drop it.
	if sigMeta.SignatureType == zcommon.CosignSignature && !zcommon.IsCosignSignature(sigMeta.SignatureTag) &&
		len(signatureSlice.List) > 0 && signatureSlice.List[0].SignatureManifestDigest == sigMeta.SignatureDigest {
		retained := signatureSlice.List[0]
		signatureSlice.List[0] = &proto_go.SignatureInfo{
			SignatureManifestDigest: "",
			LayersInfo:              []*proto_go.LayersInfo{},
		}
		signatureSlice.List = append(signatureSlice.List, retained)
	}

	if !ProtoSignatureAlreadyExists(signatureSlice.List, sigMeta) {
		newSig := &proto_go.SignatureInfo{
			SignatureManifestDigest: sigMeta.SignatureDigest,
			LayersInfo:              mConvert.GetProtoLayersInfo(sigMeta.LayersInfo),
		}

		switch sigMeta.SignatureType {
		case zcommon.NotationSignature:
			signatureSlice.List = append(signatureSlice.List, newSig)
		case zcommon.CosignSignature:
			if zcommon.IsCosignSignature(sigMeta.SignatureTag) {
				// the entry for "sha256-{digest}.sig" signatures should be overwritten if
				// it exists or added on the first position if it doesn't exist
				if len(signatureSlice.GetList()) == 0 {
					signatureSlice.List = []*proto_go.SignatureInfo{newSig}
				} else {
					signatureSlice.List[0] = newSig
				}
			} else {
				// the first position should be reserved for "sha256-{digest}.sig" signatures
				if len(signatureSlice.GetList()) == 0 {
					signatureSlice.List = []*proto_go.SignatureInfo{{
						SignatureManifestDigest: "",
						LayersInfo:              []*proto_go.LayersInfo{},
					}}
				}

				signatureSlice.List = append(signatureSlice.List, newSig)
			}
		}
	}

	manifestSignatures.Map[sigMeta.SignatureType] = signatureSlice
	repoMeta.Signatures[signedManifestDigest.String()] = manifestSignatures
}

// AddSignatureToRepoBlobs records the blobs of a signature manifest so the signature counts toward
// the repository size once the manifest it signs is reachable from a tag, then recalculates the
// aggregates. Signatures are not tags, so the image is added by digest.
func AddSignatureToRepoBlobs(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs,
	imageMeta *mTypes.ImageMeta,
) {
	if imageMeta == nil || imageMeta.Digest == "" {
		RecalculateRepoAggregates(repoMeta, repoBlobs)

		return
	}

	AddImageMetaToRepoMeta(repoMeta, repoBlobs, imageMeta.Digest.String(), *imageMeta)
}

func RemoveImageFromRepoMeta(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs, ref string,
) (*proto_go.RepoMeta, *proto_go.RepoBlobs) {
	var updatedLastImage *proto_go.RepoLastUpdatedImage

	updatedBlobs := map[string]*proto_go.BlobInfo{}

	for tag, descriptor := range repoMeta.Tags {
		if descriptor.Digest == "" {
			continue
		}

		// Check if blob info exists before accessing it to prevent nil pointer dereference.
		// When a tag is skipped due to nil blob info, that tag remains in repoMeta.Tags but
		// won't have any associated blobs in the result, creating metadata inconsistency.
		// This is acceptable in GC/cleanup scenarios where data may already be inconsistent
		// due to partial deletions or corruption.
		descriptorBlobInfo := repoBlobs.Blobs[descriptor.Digest]
		if descriptorBlobInfo == nil {
			continue
		}

		updatedLastImage = mConvert.GetProtoEarlierUpdatedImage(updatedLastImage, &proto_go.RepoLastUpdatedImage{
			LastUpdated: descriptorBlobInfo.LastUpdated,
			MediaType:   descriptor.MediaType,
			Digest:      descriptor.Digest,
			Tag:         tag,
		})
	}

	updatedSize, updatedPlatforms, updatedVendors := recalculateAggregateFields(repoMeta, repoBlobs)

	// Keep the blobs of every signature and referrer still recorded, not only those reachable from
	// a tag: when their subject is tagged later its push must find them, or they would never be
	// counted in Size. They are dropped here once GC or a delete removes the signature or referrer.
	roots := taggedDigests(repoMeta)
	for subject := range repoMeta.Referrers {
		roots = append(roots, attachedDigests(repoMeta, subject)...)
	}

	for subject := range repoMeta.Signatures {
		roots = append(roots, attachedDigests(repoMeta, subject)...)
	}

	imageBlobs, attachedBlobs := collectRepoBlobs(repoMeta, repoBlobs, roots)
	for _, blobs := range [][]string{imageBlobs, attachedBlobs} {
		for _, digest := range blobs {
			updatedBlobs[digest] = repoBlobs.Blobs[digest]
		}
	}

	repoMeta.Size = updatedSize
	repoMeta.Vendors = updatedVendors
	repoMeta.Platforms = updatedPlatforms
	repoMeta.LastUpdatedImage = updatedLastImage

	repoBlobs.Blobs = updatedBlobs

	return repoMeta, repoBlobs
}

// updateParentIndexesLastUpdated recalculates the last updated time of the indexes referencing
// the given digest, directly or through nested indexes, and returns the digests of those indexes.
func updateParentIndexesLastUpdated(repoBlobs *proto_go.RepoBlobs, digest string) map[string]struct{} {
	updatedIndexes := map[string]struct{}{}
	queue := []string{digest}

	for len(queue) > 0 {
		child := queue[0]
		queue = queue[1:]

		for parentDigest, parentInfo := range repoBlobs.Blobs {
			if _, found := updatedIndexes[parentDigest]; found || !slices.Contains(parentInfo.GetSubBlobs(), child) {
				continue
			}

			lastUpdated := time.Time{}

			for _, subBlob := range parentInfo.SubBlobs {
				blobInfo := repoBlobs.Blobs[subBlob]

				if blobInfo != nil && blobInfo.LastUpdated != nil && lastUpdated.Before(blobInfo.LastUpdated.AsTime()) {
					lastUpdated = blobInfo.LastUpdated.AsTime()
				}
			}

			parentInfo.LastUpdated = mConvert.GetProtoTime(&lastUpdated)
			updatedIndexes[parentDigest] = struct{}{}
			queue = append(queue, parentDigest)
		}
	}

	return updatedIndexes
}

func recalculateAggregateFields(repoMeta *proto_go.RepoMeta, repoBlobs *proto_go.RepoBlobs,
) (int64, []*proto_go.Platform, []string) {
	size := int64(0)
	platforms := []*proto_go.Platform{}
	vendors := []string{}

	imageBlobs, attachedBlobs := collectRepoBlobs(repoMeta, repoBlobs, taggedDigests(repoMeta))

	for _, digest := range imageBlobs {
		blobInfo := repoBlobs.Blobs[digest]
		size += blobInfo.Size
		vendors = mConvert.AddVendors(vendors, blobInfo.Vendors)
		platforms = mConvert.AddProtoPlatforms(platforms, blobInfo.Platforms)
	}

	// Signatures and referrers take up space but do not describe the image.
	for _, digest := range attachedBlobs {
		size += repoBlobs.Blobs[digest].Size
	}

	return size, platforms, vendors
}

func GetProtoPlatform(platform *ispec.Platform) *proto_go.Platform {
	if platform == nil {
		return nil
	}

	return &proto_go.Platform{
		Architecture: getArch(platform.Architecture, platform.Variant),
		OS:           platform.OS,
	}
}

func getArch(arch string, variant string) string {
	if variant != "" {
		arch = arch + "/" + variant
	}

	return arch
}

func GetVendor(annotations map[string]string) string {
	return GetAnnotationValue(annotations, ispec.AnnotationVendor, "org.label-schema.vendor")
}

func GetAnnotationValue(annotations map[string]string, annotationKey, labelKey string) string {
	value, ok := annotations[annotationKey]
	if !ok || value == "" {
		value, ok = annotations[labelKey]
		if !ok {
			value = ""
		}
	}

	return value
}

func GetPartialImageMeta(imageIndexMeta mTypes.ImageMeta, imageMeta mTypes.ImageMeta) mTypes.ImageMeta {
	partialImageMeta := imageIndexMeta
	partialImageMeta.Manifests = imageMeta.Manifests

	partialIndex := deref(imageIndexMeta.Index, ispec.Index{})
	partialIndex.Manifests = getPartialManifestList(partialIndex.Manifests, imageMeta.Digest.String())

	partialImageMeta.Index = &partialIndex

	return partialImageMeta
}

func getPartialManifestList(descriptors []ispec.Descriptor, manifestDigest string) []ispec.Descriptor {
	result := []ispec.Descriptor{}

	for i := range descriptors {
		if descriptors[i].Digest.String() == manifestDigest {
			result = append(result, descriptors[i])
		}
	}

	return result
}

func deref[T any](pointer *T, defaultVal T) T {
	if pointer != nil {
		return *pointer
	}

	return defaultVal
}

// ApplyRepoMetaRemovals applies removals to repoMeta and lazily loaded repoBlobs in order.
// Errors from non-BestEffort removals abort without committing; BestEffort errors are passed to
// onBestEffortErr (when non-nil) and skipped. Missing repo/image/signature metadata is treated as
// already removed.
func ApplyRepoMetaRemovals(
	repoMeta *proto_go.RepoMeta,
	removals []mTypes.RepoMetaRemoval,
	getImageMeta func(digest godigest.Digest) (*proto_go.ImageMeta, error),
	loadRepoBlobs func() (*proto_go.RepoBlobs, error),
	onBestEffortErr func(removal mTypes.RepoMetaRemoval, err error),
) (*proto_go.RepoMeta, *proto_go.RepoBlobs, bool, bool, error) {
	var (
		repoBlobs   *proto_go.RepoBlobs
		blobsLoaded bool
		metaDirty   bool
		blobsDirty  bool
	)

	getBlobs := func() (*proto_go.RepoBlobs, error) {
		if blobsLoaded {
			return repoBlobs, nil
		}

		loaded, err := loadRepoBlobs()
		if err != nil {
			return nil, err
		}

		repoBlobs = loaded
		blobsLoaded = true

		return repoBlobs, nil
	}

	for _, removal := range removals {
		if removal.SignatureType != "" {
			changed, err := applyDeleteSignature(repoMeta, removal, getBlobs)
			if err != nil {
				if removal.BestEffort {
					if onBestEffortErr != nil {
						onBestEffortErr(removal, err)
					}

					continue
				}

				return nil, nil, false, false, err
			}

			if changed {
				metaDirty = true
			}

			continue
		}

		imageMeta, err := getImageMeta(removal.ManifestDigest)
		if err != nil {
			if errors.Is(err, zerr.ErrImageMetaNotFound) {
				continue
			}

			if removal.BestEffort {
				if onBestEffortErr != nil {
					onBestEffortErr(removal, err)
				}

				continue
			}

			return nil, nil, false, false, err
		}

		blobs, err := getBlobs()
		if err != nil {
			if removal.BestEffort {
				if onBestEffortErr != nil {
					onBestEffortErr(removal, err)
				}

				continue
			}

			return nil, nil, false, false, err
		}

		repoMeta, repoBlobs = applyRemoveRepoReference(repoMeta, blobs, imageMeta,
			removal.Reference, removal.ManifestDigest)
		metaDirty = true
		blobsDirty = true
	}

	return repoMeta, repoBlobs, metaDirty, blobsDirty, nil
}

func applyDeleteSignature(
	repoMeta *proto_go.RepoMeta,
	removal mTypes.RepoMetaRemoval,
	getBlobs func() (*proto_go.RepoBlobs, error),
) (bool, error) {
	manifestSignatures, found := repoMeta.Signatures[removal.SubjectDigest.String()]
	if !found || manifestSignatures == nil {
		return false, nil
	}

	signatureSlice, found := manifestSignatures.Map[removal.SignatureType]
	if !found || signatureSlice == nil {
		return false, nil
	}

	sigDigest := removal.ManifestDigest.String()
	newSignatureSlice := make([]*proto_go.SignatureInfo, 0, len(signatureSlice.List))

	for _, sigInfo := range signatureSlice.List {
		if sigInfo != nil && sigInfo.SignatureManifestDigest != sigDigest {
			newSignatureSlice = append(newSignatureSlice, sigInfo)
		}
	}

	if len(newSignatureSlice) == len(signatureSlice.List) {
		return false, nil
	}

	repoBlobs, err := getBlobs()
	if err != nil {
		return false, err
	}

	manifestSignatures.Map[removal.SignatureType] = &proto_go.SignaturesInfo{List: newSignatureSlice}
	repoMeta.Signatures[removal.SubjectDigest.String()] = manifestSignatures
	RecalculateRepoAggregates(repoMeta, repoBlobs)

	return true, nil
}

func applyRemoveRepoReference(
	repoMeta *proto_go.RepoMeta,
	repoBlobs *proto_go.RepoBlobs,
	imageMeta *proto_go.ImageMeta,
	reference string,
	manifestDigest godigest.Digest,
) (*proto_go.RepoMeta, *proto_go.RepoBlobs) {
	if subject := mConvert.GetImageSubject(imageMeta); subject != nil {
		RemoveReferrerOfRemovedReference(repoMeta, subject.Digest.String(), reference, manifestDigest)
	}

	if !ReferenceIsDigest(reference) {
		delete(repoMeta.Tags, reference)
	} else {
		for tag, desc := range repoMeta.Tags {
			if desc != nil && desc.Digest == reference {
				delete(repoMeta.Tags, tag)
			}
		}
	}

	RemoveAttachmentsOfRemovedReference(repoMeta, repoBlobs, reference, manifestDigest)

	return RemoveImageFromRepoMeta(repoMeta, repoBlobs, reference)
}
