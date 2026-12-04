package common

import (
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
)

func GetImageDirAndTag(imageName string) (string, string) {
	var imageDir string

	var imageTag string

	if strings.Contains(imageName, ":") {
		imageDir, imageTag, _ = strings.Cut(imageName, ":")
	} else {
		imageDir = imageName
	}

	return imageDir, imageTag
}

func GetImageDirAndDigest(imageName string) (string, string) {
	var imageDir string

	var imageDigest string

	if strings.Contains(imageName, "@") {
		imageDir, imageDigest, _ = strings.Cut(imageName, "@")
	} else {
		imageDir = imageName
	}

	return imageDir, imageDigest
}

// GetImageDirAndReference returns the repo, digest and isTag.
func GetImageDirAndReference(imageName string) (string, string, bool) {
	if strings.Contains(imageName, "@") {
		repo, digest := GetImageDirAndDigest(imageName)

		return repo, digest, false
	}

	repo, tag := GetImageDirAndTag(imageName)

	return repo, tag, true
}

func GetManifestArtifactType(manifestContent ispec.Manifest) string {
	if manifestContent.ArtifactType != "" {
		return manifestContent.ArtifactType
	}

	return manifestContent.Config.MediaType
}

func GetIndexArtifactType(indexContent ispec.Index) string {
	return indexContent.ArtifactType
}

// GetImageLastUpdated This method will return last updated timestamp.
// The Created timestamp is used, but if it is missing, look at the
// history field and, if provided, return the timestamp of last entry in history.
func GetImageLastUpdated(imageInfo ispec.Image) time.Time {
	timeStamp := imageInfo.Created

	if timeStamp != nil && !timeStamp.IsZero() {
		return *timeStamp
	}

	if len(imageInfo.History) > 0 {
		timeStamp = imageInfo.History[len(imageInfo.History)-1].Created
	}

	if timeStamp == nil {
		timeStamp = &time.Time{}
	}

	return *timeStamp
}

// GetManifestLastUpdated returns the last updated timestamp of an image manifest.
// The timestamp of the image config is used (see GetImageLastUpdated), but if it is missing,
// e.g. the config of an artifact such as a Helm chart is not an image config and is not parsed,
// fall back to the org.opencontainers.image.created annotation of the manifest.
func GetManifestLastUpdated(manifest ispec.Manifest, config ispec.Image) time.Time {
	if lastUpdated := GetImageLastUpdated(config); !lastUpdated.IsZero() {
		return lastUpdated
	}

	created, err := time.Parse(time.RFC3339, manifest.Annotations[ispec.AnnotationCreated])
	if err != nil {
		return time.Time{}
	}

	return created
}

// GetRepoReference returns the components of a repoName:tag or repoName@digest string. If the format is wrong
// an error is returned.
// The returned values have the following meaning:
//
// - string: repo name
//
// - string: reference (tag or digest)
//
// - bool: value for the statement: "the reference is a tag"
//
// - error: error value.
func GetRepoReference(repo string) (string, string, bool, error) {
	repoName, digest, found := strings.Cut(repo, "@")

	if !found {
		repoName, tag, found := strings.Cut(repo, ":")

		if !found {
			return "", "", false, zerr.ErrInvalidRepoRefFormat
		}

		return repoName, tag, true, nil
	}

	return repoName, digest, false, nil
}

// GetFullImageName returns the formatted string for the given repo/tag or repo/digest.
func GetFullImageName(repo, ref string) string {
	if IsTag(ref) {
		return repo + ":" + ref
	}

	return repo + "@" + ref
}

func IsDigest(ref string) bool {
	_, err := digest.Parse(ref)

	return err == nil
}

// LooksLikeDigestReference reports whether ref uses digest syntax (algorithm:encoded) but
// fails digest.Parse, e.g. sha256:baddigeststring.
func LooksLikeDigestReference(ref string) bool {
	if IsDigest(ref) {
		return false
	}

	algo, encoded, ok := strings.Cut(ref, ":")
	if !ok || algo == "" || encoded == "" {
		return false
	}

	if !digest.Algorithm(algo).Available() {
		return false
	}

	return true
}

func IsTag(ref string) bool {
	return !IsDigest(ref)
}

func CheckIsCorrectRepoNameFormat(repo string) bool {
	return !strings.ContainsAny(repo, ":@")
}
