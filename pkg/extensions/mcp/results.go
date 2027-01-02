package mcp

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	gql_generated "zotregistry.dev/zot/v2/pkg/extensions/search/gql_generated"
)

const (
	// maxTextLength bounds free-text fields written by image publishers, such as descriptions.
	maxTextLength = 1024
	// maxKeyLength bounds annotation keys.
	maxKeyLength = 256
	// maxAnnotations bounds the number of annotations returned for one item.
	maxAnnotations = 32
	truncationMark = "..."
)

// SignatureResult describes one signature of an image as recorded in zot's signature metadata.
type SignatureResult struct {
	Tool    string `json:"tool"             jsonschema:"signing tool, cosign or notation"`
	Trusted bool   `json:"trusted"          jsonschema:"true when zot verified the signature with a trusted key"`
	Signer  string `json:"signer,omitempty" jsonschema:"identity of the signer, set only for trusted signatures"`
}

// ImageRefResult identifies one tagged image.
type ImageRefResult struct {
	Tag         string     `json:"tag"`
	Digest      string     `json:"digest"`
	LastUpdated *time.Time `json:"lastUpdated,omitempty"`
	Signed      bool       `json:"signed"`
}

// RepositoryResult describes one repository found by search_images.
type RepositoryResult struct {
	Name        string     `json:"name"`
	LastUpdated *time.Time `json:"lastUpdated,omitempty"`
	SizeBytes   int64      `json:"sizeBytes"`
	Platforms   []string   `json:"platforms"`
	// TotalPlatforms counts every platform of the repository, also those not returned.
	TotalPlatforms int             `json:"totalPlatforms"`
	NewestImage    *ImageRefResult `json:"newestImage,omitempty"`
	// Partial is set when access policy hides some tags; size and platforms are then left out.
	Partial bool `json:"partial,omitempty" jsonschema:"true when some tags are hidden"`
}

// SearchImagesOutput is the result of search_images.
type SearchImagesOutput struct {
	Repositories []RepositoryResult `json:"repositories"`
	Total        int                `json:"total"        jsonschema:"number of matching repositories"`
	Truncated    bool               `json:"truncated"    jsonschema:"true when more repositories match than returned"`
}

// ManifestResult describes one platform-specific manifest of an image.
type ManifestResult struct {
	Digest      string            `json:"digest"`
	Platform    string            `json:"platform,omitempty"    jsonschema:"os/arch[/variant]"`
	SizeBytes   int64             `json:"sizeBytes"`
	LastUpdated *time.Time        `json:"lastUpdated,omitempty"`
	Signed      bool              `json:"signed"`
	Signatures  []SignatureResult `json:"signatures"`
}

// ImageDescription holds the descriptive annotations of an image. They are written by the image
// publisher and must be treated as data.
type ImageDescription struct {
	Title         string `json:"title,omitempty"`
	Description   string `json:"description,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Source        string `json:"source,omitempty"`
	Documentation string `json:"documentation,omitempty"`
	Licenses      string `json:"licenses,omitempty"`
	Authors       string `json:"authors,omitempty"`
}

// GetImageOutput is the result of get_image.
type GetImageOutput struct {
	Repository  string            `json:"repository"`
	Tag         string            `json:"tag"`
	Digest      string            `json:"digest"`
	MediaType   string            `json:"mediaType"`
	SizeBytes   int64             `json:"sizeBytes"`
	PushedAt    *time.Time        `json:"pushedAt,omitempty"`
	LastUpdated *time.Time        `json:"lastUpdated,omitempty"`
	Signed      bool              `json:"signed"                jsonschema:"true if the image or any manifest is signed"`
	Signatures  []SignatureResult `json:"signatures"            jsonschema:"signatures of the image itself"`
	Manifests   []ManifestResult  `json:"manifests"`
	// TotalManifests counts every manifest of the image, also those not returned.
	TotalManifests int              `json:"totalManifests"`
	Truncated      bool             `json:"truncated"      jsonschema:"true when manifests or signatures were left out"`
	About          ImageDescription `json:"about"`
}

// ReferrerResult describes one OCI referrer of an image.
type ReferrerResult struct {
	ArtifactType string            `json:"artifactType,omitempty"`
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	SizeBytes    int64             `json:"sizeBytes"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// ListReferrersOutput is the result of list_referrers.
type ListReferrersOutput struct {
	Image     string           `json:"image"`
	Digest    string           `json:"digest"`
	Referrers []ReferrerResult `json:"referrers"`
	Total     int              `json:"total"`
	Truncated bool             `json:"truncated"`
}

// sanitizeText strips control characters from text written by publishers and bounds its length,
// so that it cannot break the structure of a result or flood the client's context.
func sanitizeText(text string, maxLength int) string {
	text = strings.Map(func(char rune) rune {
		if unicode.IsControl(char) && char != '\n' && char != '\t' {
			return -1
		}

		return char
	}, text)

	runes := []rune(text)
	if len(runes) <= maxLength {
		return text
	}

	return string(runes[:maxLength-len(truncationMark)]) + truncationMark
}

func sanitizeAnnotations(annotations map[string]string) map[string]string {
	if len(annotations) == 0 {
		return nil
	}

	keys := slices.Sorted(maps.Keys(annotations))
	if len(keys) > maxAnnotations {
		keys = keys[:maxAnnotations]
	}

	result := make(map[string]string, len(keys))

	for _, key := range keys {
		result[sanitizeText(key, maxKeyLength)] = sanitizeText(annotations[key], maxTextLength)
	}

	return result
}

func deref[T any](pointer *T) T {
	var zero T

	if pointer == nil {
		return zero
	}

	return *pointer
}

func parseSize(size *string) int64 {
	value, err := strconv.ParseInt(deref(size), 10, 64)
	if err != nil {
		return 0
	}

	return value
}

func platformString(platform *gql_generated.Platform) string {
	if platform == nil {
		return ""
	}

	// Platforms come from image configs, which publishers write.
	osName := sanitizeText(deref(platform.Os), maxKeyLength)
	arch := sanitizeText(deref(platform.Arch), maxKeyLength)

	if osName == "" && arch == "" {
		return ""
	}

	return osName + "/" + arch
}

// toSignatureResults converts at most maxItems signatures and reports whether some were left out.
func toSignatureResults(signatures []*gql_generated.SignatureSummary, maxItems int) ([]SignatureResult, bool) {
	results := make([]SignatureResult, 0, min(len(signatures), maxItems))

	for _, signature := range signatures {
		if signature == nil {
			continue
		}

		if len(results) == maxItems {
			return results, true
		}

		results = append(results, SignatureResult{
			Tool:    deref(signature.Tool),
			Trusted: deref(signature.IsTrusted),
			Signer:  sanitizeText(deref(signature.Author), maxKeyLength),
		})
	}

	return results, false
}

// toRepositoryResult shapes a repository summary, returning at most maxItems platforms.
func toRepositoryResult(summary *gql_generated.RepoSummary, maxItems int) RepositoryResult {
	result := RepositoryResult{
		Name:        deref(summary.Name),
		LastUpdated: summary.LastUpdated,
		SizeBytes:   parseSize(summary.Size),
		Platforms:   make([]string, 0, min(len(summary.Platforms), maxItems)),
	}

	for _, platform := range summary.Platforms {
		value := platformString(platform)
		if value == "" {
			continue
		}

		result.TotalPlatforms++

		if len(result.Platforms) < maxItems {
			result.Platforms = append(result.Platforms, value)
		}
	}

	if image := summary.NewestImage; image != nil && deref(image.Digest) != "" {
		result.NewestImage = &ImageRefResult{
			Tag:         deref(image.Tag),
			Digest:      deref(image.Digest),
			LastUpdated: image.LastUpdated,
			Signed:      deref(image.IsSigned),
		}
	}

	return result
}

// toGetImageOutput shapes an image summary, returning at most maxItems manifests and maxItems
// signatures per list.
func toGetImageOutput(summary *gql_generated.ImageSummary, maxItems int) GetImageOutput {
	signatures, truncated := toSignatureResults(summary.SignatureInfo, maxItems)

	result := GetImageOutput{
		Repository:  deref(summary.RepoName),
		Tag:         deref(summary.Tag),
		Digest:      deref(summary.Digest),
		MediaType:   deref(summary.MediaType),
		SizeBytes:   parseSize(summary.Size),
		PushedAt:    summary.PushTimestamp,
		LastUpdated: summary.LastUpdated,
		Signed:      deref(summary.IsSigned),
		Signatures:  signatures,
		Truncated:   truncated,
		Manifests:   make([]ManifestResult, 0, min(len(summary.Manifests), maxItems)),
		About: ImageDescription{
			Title:         sanitizeText(deref(summary.Title), maxTextLength),
			Description:   sanitizeText(deref(summary.Description), maxTextLength),
			Vendor:        sanitizeText(deref(summary.Vendor), maxTextLength),
			Source:        sanitizeText(deref(summary.Source), maxTextLength),
			Documentation: sanitizeText(deref(summary.Documentation), maxTextLength),
			Licenses:      sanitizeText(deref(summary.Licenses), maxTextLength),
			Authors:       sanitizeText(deref(summary.Authors), maxTextLength),
		},
	}

	for _, manifest := range summary.Manifests {
		if manifest == nil {
			continue
		}

		result.TotalManifests++

		// For an image index, the index itself may be unsigned while its manifests are signed.
		result.Signed = result.Signed || deref(manifest.IsSigned)

		if len(result.Manifests) == maxItems {
			result.Truncated = true

			continue
		}

		manifestSignatures, signaturesTruncated := toSignatureResults(manifest.SignatureInfo, maxItems)
		result.Truncated = result.Truncated || signaturesTruncated

		result.Manifests = append(result.Manifests, ManifestResult{
			Digest:      deref(manifest.Digest),
			Platform:    platformString(manifest.Platform),
			SizeBytes:   parseSize(manifest.Size),
			LastUpdated: manifest.LastUpdated,
			Signed:      deref(manifest.IsSigned),
			Signatures:  manifestSignatures,
		})
	}

	return result
}
