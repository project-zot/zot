package retention

import (
	"time"

	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/retention/types"
)

func GetCandidates(repoMeta mTypes.RepoMeta) []*types.Candidate {
	candidates := make([]*types.Candidate, 0)

	// collect all statistic of repo's manifests
	for tag, desc := range repoMeta.Tags {
		if zcommon.IsCosignTag(tag) {
			continue
		}

		// Check if statistics exist for this digest to prevent using zero-value statistics.
		// When statistics are missing for a tag's digest, we skip creating a candidate for it.
		// This prevents incorrect retention decisions based on zero-value timestamps (epoch time).
		// The retention policy manager handles tags without statistics separately by keeping them
		// (see GetRetainedTagsFromMetaDB in retention.go which explicitly retains tags not found
		// in candidates list).
		stats, hasStatistics := repoMeta.Statistics[desc.Digest]
		if !hasStatistics {
			continue
		}

		candidate := &types.Candidate{
			MediaType:     desc.MediaType,
			DigestStr:     desc.Digest,
			Tag:           tag,
			PushTimestamp: tagPushTimestamp(desc, stats),
			PullTimestamp: stats.LastPullTimestamp,
		}

		candidates = append(candidates, candidate)
	}

	return candidates
}

// tagPushTimestamp returns when the tag was pushed. The statistics hold the first push of the
// digest, so a tag pushed later for the same digest is younger than its statistics say.
func tagPushTimestamp(desc mTypes.Descriptor, stats mTypes.DescriptorStatistics) time.Time {
	if desc.TaggedTimestamp.After(stats.PushTimestamp) {
		return desc.TaggedTimestamp
	}

	return stats.PushTimestamp
}

func GetUntaggedCandidates(repoMeta mTypes.RepoMeta, index ispec.Index) []*types.Candidate {
	candidates := make([]*types.Candidate, 0)

	for _, manifest := range index.Manifests {
		if !isUntaggedRetentionDescriptor(manifest) {
			continue
		}

		digestStr := manifest.Digest.String()

		stats, hasStatistics := repoMeta.Statistics[digestStr]
		if !hasStatistics {
			continue
		}

		candidate := &types.Candidate{
			MediaType:     manifest.MediaType,
			DigestStr:     digestStr,
			PushTimestamp: stats.PushTimestamp,
			PullTimestamp: stats.LastPullTimestamp,
		}

		candidates = append(candidates, candidate)
	}

	return candidates
}

func getIndexUntaggedDigests(index ispec.Index) []string {
	digests := make([]string, 0)

	for _, manifest := range index.Manifests {
		if isUntaggedRetentionDescriptor(manifest) {
			digests = append(digests, manifest.Digest.String())
		}
	}

	return digests
}

func isUntaggedRetentionDescriptor(manifest ispec.Descriptor) bool {
	if _, ok := manifest.Annotations[ispec.AnnotationRefName]; ok {
		return false
	}

	return compat.IsImageManifestMediaType(manifest.MediaType) || compat.IsImageIndexMediaType(manifest.MediaType)
}

func GetCandidatesFromIndex(index ispec.Index) []*types.Candidate {
	candidates := make([]*types.Candidate, 0)

	// collect all manifests in the repo
	for _, manifest := range index.Manifests {
		tag, ok := manifest.Annotations[ispec.AnnotationRefName]
		if !ok || zcommon.IsCosignTag(tag) {
			continue
		}

		candidate := &types.Candidate{
			MediaType: manifest.MediaType,
			DigestStr: string(manifest.Digest),
			Tag:       tag,
		}

		candidates = append(candidates, candidate)
	}

	return candidates
}
