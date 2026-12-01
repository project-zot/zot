package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/gorilla/mux"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	apiErr "zotregistry.dev/zot/v2/pkg/api/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/meta/common"
	"zotregistry.dev/zot/v2/pkg/meta/convert"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	storageCommon "zotregistry.dev/zot/v2/pkg/storage/common"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
)

type repoMutationLock struct {
	mu         sync.Mutex
	references int
}

type repoMutationLockSet struct {
	mu    sync.Mutex
	locks map[string]*repoMutationLock
}

func (locks *repoMutationLockSet) acquire(repo string) func() {
	locks.mu.Lock()

	if locks.locks == nil {
		locks.locks = map[string]*repoMutationLock{}
	}

	lock := locks.locks[repo]
	if lock == nil {
		lock = &repoMutationLock{}
		locks.locks[repo] = lock
	}

	lock.references++
	locks.mu.Unlock()

	lock.mu.Lock()

	return func() {
		lock.mu.Unlock()

		locks.mu.Lock()
		lock.references--
		if lock.references == 0 {
			delete(locks.locks, repo)
		}
		locks.mu.Unlock()
	}
}

// repoQuotaMiddleware serializes new-repository checks for maxRepos. Repository mutation locking runs in
// UpdateManifest after the request body has been read, and in DeleteManifest before the manifest lookup.
func repoQuotaMiddleware(conf *config.Config, metaDB mTypes.MetaDB, log log.Logger) mux.MiddlewareFunc {
	var repoCountMu sync.Mutex

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			vars := mux.Vars(r)

			if !mayCreateRepo(r, vars) {
				next.ServeHTTP(w, r)

				return
			}

			repoName := vars["name"]
			if repoName == "" {
				next.ServeHTTP(w, r)

				return
			}

			_, err := metaDB.GetRepoMeta(r.Context(), repoName)
			repoExists := err == nil
			if err != nil && !errors.Is(err, zerr.ErrRepoMetaNotFound) {
				log.Error().Err(err).Str("repo", repoName).
					Msg("failed to check repo existence for quota, allowing push")
				next.ServeHTTP(w, r)

				return
			}

			needsRepoCountGate := !repoExists && conf.Storage.MaxRepos > 0

			if !needsRepoCountGate {
				next.ServeHTTP(w, r)

				return
			}

			repoCountMu.Lock()

			// A manifest push creates the MetaDB record CountRepos counts, so it keeps the lock
			// until it is committed and the next new-repo check sees it. A blob upload POST
			// creates no record: it only needs the admission check, and must not hold the
			// registry-wide lock while its body streams.
			if r.Method == http.MethodPost {
				admitted := admitNewRepo(w, r, repoName, conf, metaDB, log)
				repoCountMu.Unlock()

				if admitted {
					next.ServeHTTP(w, r)
				}

				return
			}

			defer repoCountMu.Unlock()

			if admitNewRepo(w, r, repoName, conf, metaDB, log) {
				next.ServeHTTP(w, r)
			}
		})
	}
}

// admitNewRepo runs the maxRepos check for a request that may create repoName. It must run under
// the repository count lock. It returns false when the response has been written.
func admitNewRepo(w http.ResponseWriter, r *http.Request, repoName string, conf *config.Config,
	metaDB mTypes.MetaDB, log log.Logger,
) bool {
	// Re-check after acquiring the lock: another request may have created this
	// repository while this request was waiting.
	_, err := metaDB.GetRepoMeta(r.Context(), repoName)
	if err == nil {
		return true
	}

	if !errors.Is(err, zerr.ErrRepoMetaNotFound) {
		log.Error().Err(err).Str("repo", repoName).
			Msg("failed to re-check repo existence for quota, allowing push")

		return true
	}

	count, countErr := metaDB.CountRepos(r.Context())
	if countErr != nil {
		log.Error().Err(countErr).Msg("failed to count repos for quota, allowing push")

		return true
	}

	if count >= conf.Storage.MaxRepos {
		log.Warn().Str("repo", repoName).Int("current", count).
			Int("limit", conf.Storage.MaxRepos).
			Msg("repository quota limit reached, rejecting push")

		writeQuotaExceeded(w, int64(count), int64(count+1), int64(conf.Storage.MaxRepos))

		return false
	}

	return true
}

// mayCreateRepo reports whether r can create a repository that does not exist yet: a manifest
// push, or the POST that starts a blob upload (session, monolithic or cross-repo mount), which
// lays the repository out on disk before any manifest arrives. The PATCH/PUT requests that
// continue an upload session need no gate: their session could only be opened by that POST.
//
// Such a blob-only repository has no MetaDB record, so it is not counted by CountRepos; GC
// removes it once its blobs pass the GC delay. Below the limit it is therefore allowed, as
// every first push starts this way; at the limit the POST is rejected, since the manifest
// push that follows would be rejected anyway.
func mayCreateRepo(r *http.Request, vars map[string]string) bool {
	switch r.Method {
	case http.MethodPut:
		// "reference" is only set on /v2/{name}/manifests/{reference} routes.
		_, ok := vars["reference"]

		return ok
	case http.MethodPost:
		return strings.HasSuffix(r.URL.Path, "/blobs/uploads/")
	default:
		return false
	}
}

func writeQuotaExceeded(response http.ResponseWriter, current, projected, limit int64) {
	detail := map[string]string{
		"current":   strconv.FormatInt(current, 10),
		"projected": strconv.FormatInt(projected, 10),
		"limit":     strconv.FormatInt(limit, 10),
	}
	zcommon.WriteJSON(response, http.StatusRequestEntityTooLarge,
		apiErr.NewErrorList(apiErr.NewError(apiErr.DENIED).AddDetail(detail)))
}

func writeInvalidRepoSize(response http.ResponseWriter) {
	detail := map[string]string{"reason": "manifest descriptor digest or size is invalid"}
	zcommon.WriteJSON(response, http.StatusBadRequest,
		apiErr.NewErrorList(apiErr.NewError(apiErr.MANIFEST_INVALID).AddDetail(detail)))
}

func writeQuotaUnavailable(response http.ResponseWriter) {
	detail := map[string]string{"reason": "quota accounting unavailable; retry later"}
	zcommon.WriteJSON(response, http.StatusServiceUnavailable,
		apiErr.NewErrorList(apiErr.NewError(apiErr.DENIED).AddDetail(detail)))
}

func writeQuotaMetadataInvalid(response http.ResponseWriter) {
	detail := map[string]string{"reason": "repository size metadata is invalid"}
	zcommon.WriteJSON(response, http.StatusInternalServerError,
		apiErr.NewErrorList(apiErr.NewError(apiErr.DENIED).AddDetail(detail)))
}

func writeManifestBlobUnknown(response http.ResponseWriter, digest string) {
	detail := map[string]string{}
	if digest != "" {
		detail["digest"] = digest
	}

	zcommon.WriteJSON(response, http.StatusBadRequest,
		apiErr.NewErrorList(apiErr.NewError(apiErr.MANIFEST_BLOB_UNKNOWN).AddDetail(detail)))
}

// checkRepoByteQuota checks the projected RepoMeta.Size (tagged images plus their signatures and
// referrers) before the manifest is written.
// It returns true when the request was rejected.
func (rh *RouteHandler) checkRepoByteQuota(response http.ResponseWriter, request *http.Request,
	repo, reference, mediaType string,
	body []byte, extraTags []string,
) bool {
	storePath := rh.c.StoreController.GetStorePath(repo)
	limit := rh.c.Config.MaxRepoBytesForStore(storePath)
	if limit <= 0 || rh.c.MetaDB == nil {
		return false
	}

	imageMeta, ok := quotaImageMeta(reference, mediaType, body)
	if !ok {
		// Let the normal manifest validation report malformed input.
		return false
	}

	references, subject, ok := quotaReferences(repo, reference, mediaType, body, extraTags)
	if !ok {
		return false
	}

	if err := rh.normalizeQuotaImageMeta(repo, &imageMeta); err != nil {
		if errors.Is(err, zerr.ErrInvalidRepoSizeCandidate) {
			rh.c.Log.Warn().Err(err).Str("repo", repo).
				Msg("manifest descriptor size is invalid, rejecting push")
			writeInvalidRepoSize(response)

			return true
		}

		if errors.Is(err, zerr.ErrBlobNotFound) {
			rh.c.Log.Warn().Err(err).Str("repo", repo).
				Msg("manifest references an unavailable blob, rejecting push")
			writeManifestBlobUnknown(response, zerr.GetDetails(err)["digest"])

			return true
		}

		rh.c.Log.Error().Err(err).Str("repo", repo).
			Msg("failed to resolve manifest blobs for quota, rejecting push")
		writeQuotaUnavailable(response)

		return true
	}

	current, projected, err := rh.c.MetaDB.GetRepoSizeWithCandidate(request.Context(), repo, references, subject,
		imageMeta)
	if err != nil {
		return rh.writeRepoByteQuotaMetaError(response, repo, limit, err, "failed to project repository size for quota")
	}

	if err := common.EnforceByteQuota(current, projected, limit); err != nil {
		return rh.writeRepoByteQuotaMetaError(response, repo, limit, err, "repository byte quota limit reached")
	}

	return false
}

// checkRepoBlobQuota rejects a new blob that would push Size over the repo limit.
// Known digests in RepoBlobs are reuse (no charge). Returns (rejected, deleteUpload):
// deleteUpload is true only on a hard quota exceed so MetaDB failures keep the upload session.
// Holds the repo mutation lock for the projection, same as manifest put/delete.
func (rh *RouteHandler) checkRepoBlobQuota(response http.ResponseWriter, request *http.Request,
	repo string, digest godigest.Digest, size int64,
) (bool, bool) {
	storePath := rh.c.StoreController.GetStorePath(repo)
	limit := rh.c.Config.MaxRepoBytesForStore(storePath)
	if limit <= 0 || rh.c.MetaDB == nil {
		return false, false
	}

	releaseRepoMutationLock := rh.acquireRepoMutationLock(repo)
	defer releaseRepoMutationLock()

	current, projected, err := rh.c.MetaDB.GetRepoSizeWithBlobCandidate(request.Context(), repo, digest, size)
	if err != nil {
		_ = rh.writeRepoByteQuotaMetaError(response, repo, limit, err, "failed to project blob size for quota")

		return true, errors.Is(err, zerr.ErrRepoByteQuotaExceeded)
	}

	if err := common.EnforceByteQuota(current, projected, limit); err != nil {
		_ = rh.writeRepoByteQuotaMetaError(response, repo, limit, err, "repository byte quota limit reached")

		return true, true
	}

	return false, false
}

// writeRepoByteQuotaMetaError maps MetaDB/enforce quota errors to HTTP. Returns true (rejected).
func (rh *RouteHandler) writeRepoByteQuotaMetaError(response http.ResponseWriter, repo string, limit int64,
	err error, unavailableMsg string,
) bool {
	if errors.Is(err, zerr.ErrRepoByteQuotaExceeded) {
		details := zerr.GetDetails(err)
		current, _ := strconv.ParseInt(details["current"], 10, 64)
		projected, _ := strconv.ParseInt(details["projected"], 10, 64)
		exceededLimit, _ := strconv.ParseInt(details["limit"], 10, 64)
		if exceededLimit == 0 {
			exceededLimit = limit
		}

		rh.c.Log.Warn().Err(err).Str("repo", repo).Int64("current", current).
			Int64("projected", projected).Int64("limit", exceededLimit).
			Msg("repository byte quota limit reached, rejecting push")
		writeQuotaExceeded(response, current, projected, exceededLimit)

		return true
	}

	if errors.Is(err, zerr.ErrInvalidRepoSizeCandidate) {
		rh.c.Log.Warn().Err(err).Str("repo", repo).
			Msg("manifest descriptor size is invalid, rejecting push")
		writeInvalidRepoSize(response)

		return true
	}

	if errors.Is(err, zerr.ErrInvalidRepoSize) {
		rh.c.Log.Error().Err(err).Str("repo", repo).
			Msg("repository size metadata is invalid, rejecting push")
		writeQuotaMetadataInvalid(response)

		return true
	}

	rh.c.Log.Error().Err(err).Str("repo", repo).Msg(unavailableMsg + ", rejecting push")
	writeQuotaUnavailable(response)

	return true
}

func (rh *RouteHandler) normalizeQuotaImageMeta(repo string, imageMeta *mTypes.ImageMeta) error {
	if !compat.IsImageManifestMediaType(imageMeta.MediaType) || len(imageMeta.Manifests) == 0 {
		return nil
	}

	imgStore := rh.c.StoreController.GetImageStore(repo)
	manifest := &imageMeta.Manifests[0].Manifest
	descriptors := make([]*ispec.Descriptor, 0, len(manifest.Layers)+1)

	descriptors = append(descriptors, &manifest.Config)
	for index := range manifest.Layers {
		descriptors = append(descriptors, &manifest.Layers[index])
	}

	requirePresent := map[godigest.Digest]bool{}

	for _, descriptor := range descriptors {
		if descriptor.Digest == "" {
			return fmt.Errorf("%w: blob digest is empty", zerr.ErrInvalidRepoSizeCandidate)
		}
		if err := descriptor.Digest.Validate(); err != nil {
			return fmt.Errorf("%w: blob %s digest is invalid", zerr.ErrInvalidRepoSizeCandidate, descriptor.Digest)
		}
		if descriptor.Size < 0 {
			return fmt.Errorf("%w: blob %s size is negative", zerr.ErrInvalidRepoSizeCandidate, descriptor.Digest)
		}
		if !storageCommon.IsNonDistributable(descriptor.MediaType) {
			requirePresent[descriptor.Digest] = true
		}
	}

	checked := map[godigest.Digest]struct{}{}

	for _, descriptor := range descriptors {
		if _, ok := checked[descriptor.Digest]; ok {
			continue
		}
		checked[descriptor.Digest] = struct{}{}

		// StatBlob verifies reachability; logical accounting remains based on the
		// descriptor sizes supplied in the manifest.
		var present bool
		err := imgStore.WithRepoReadLock(repo, func() error {
			var statErr error
			present, _, _, statErr = imgStore.StatBlob(repo, descriptor.Digest)

			return statErr
		})
		if err != nil {
			if errclass.IsBlobUnavailable(err) {
				if requirePresent[descriptor.Digest] {
					return zerr.NewError(zerr.ErrBlobNotFound).AddDetail("digest", descriptor.Digest.String())
				}

				continue
			}

			return fmt.Errorf("failed to stat quota blob %s: %w", descriptor.Digest, err)
		}
		if !present {
			if requirePresent[descriptor.Digest] {
				return zerr.NewError(zerr.ErrBlobNotFound).AddDetail("digest", descriptor.Digest.String())
			}

			continue
		}
	}

	return nil
}

func quotaImageMeta(reference, mediaType string, body []byte) (mTypes.ImageMeta, bool) {
	digest := godigest.FromBytes(body)
	if zcommon.IsDigest(reference) {
		requestedDigest, err := godigest.Parse(reference)
		if err != nil || requestedDigest.Algorithm().FromBytes(body) != requestedDigest {
			return mTypes.ImageMeta{}, false
		}

		digest = requestedDigest
	}

	switch {
	case compat.IsImageManifestMediaType(mediaType):
		var manifest ispec.Manifest
		if err := json.Unmarshal(body, &manifest); err != nil {
			return mTypes.ImageMeta{}, false
		}

		return convert.GetImageManifestMeta(manifest, ispec.Image{}, int64(len(body)), digest, mediaType), true
	case compat.IsImageIndexMediaType(mediaType):
		var index ispec.Index
		if err := json.Unmarshal(body, &index); err != nil {
			return mTypes.ImageMeta{}, false
		}

		return convert.GetImageIndexMeta(index, int64(len(body)), digest, mediaType), true
	default:
		return mTypes.ImageMeta{}, false
	}
}

// quotaReferences returns the tags the candidate will be stored under and the manifest it signs or
// refers to (subject). A legacy cosign signature tag is returned too, though it is not stored as a
// tag, so the projection can replace the signature it overwrites. Signatures and referrers are not
// tag roots, but GC keeps them as long as their subject, so they are charged through subject:
// otherwise a signature or referrer layer of any size would bypass maxRepoBytes.
func quotaReferences(repo, reference, mediaType string, body []byte, extraTags []string,
) ([]string, godigest.Digest, bool) {
	subject := quotaSubject(mediaType, body)

	if len(extraTags) > 0 {
		references := make([]string, 0, len(extraTags))
		for _, tag := range extraTags {
			isSignature, sigType, signedDigest, err := quotaIsImageSignature(repo, mediaType, body, tag)
			if err != nil {
				return nil, "", false
			}

			if isSignature {
				subject = signedDigest

				// A cosign signature under a legacy cosign tag (sha256-<digest>.sig) replaces the
				// previous one stored under it, so ProjectRepoSize needs the tag to apply the same
				// replacement. A notation signature under that tag is appended, as AddManifestSignature
				// does, so the tag is left out.
				if replacesCosignTagSignature(sigType, tag) {
					references = append(references, tag)
				}

				continue
			}

			references = append(references, tag)
		}

		return references, subject, true
	}

	isSignature, sigType, signedDigest, err := quotaIsImageSignature(repo, mediaType, body, reference)
	if err != nil {
		return nil, "", false
	}

	if isSignature {
		if replacesCosignTagSignature(sigType, reference) {
			return []string{reference}, signedDigest, true
		}

		return nil, signedDigest, true
	}

	if zcommon.IsDigest(reference) {
		return nil, subject, true
	}

	return []string{reference}, subject, true
}

// quotaSubject returns the subject digest of a manifest or index, if it has a valid one.
func quotaSubject(mediaType string, body []byte) godigest.Digest {
	if !compat.IsImageManifestMediaType(mediaType) && !compat.IsImageIndexMediaType(mediaType) {
		return ""
	}

	var content struct {
		Subject *ispec.Descriptor `json:"subject,omitempty"`
	}

	if err := json.Unmarshal(body, &content); err != nil || content.Subject == nil {
		return ""
	}

	if content.Subject.Digest.Validate() != nil {
		return ""
	}

	return content.Subject.Digest
}

func quotaIsImageSignature(repo, mediaType string, body []byte, reference string,
) (bool, string, godigest.Digest, error) {
	if !compat.IsImageManifestMediaType(mediaType) {
		return false, "", "", nil
	}

	return storage.CheckIsImageSignature(repo, body, reference)
}

// replacesCosignTagSignature reports whether a signature of sigType pushed under tag overwrites the
// one stored under that tag. It mirrors AddManifestSignature: only a cosign signature under a
// legacy cosign tag does. CheckIsImageSignature classifies a notation signature by its artifact
// type before looking at the tag, so one pushed under such a tag is appended to the notation list.
func replacesCosignTagSignature(sigType, tag string) bool {
	return sigType == storage.CosignType && zcommon.IsCosignSignature(tag)
}

func setupQuotaMiddleware(
	conf *config.Config,
	router *mux.Router,
	metaDB mTypes.MetaDB,
	log log.Logger,
) {
	if !conf.IsQuotaEnabled() {
		return
	}

	if metaDB == nil {
		log.Warn().Msg("metaDB is not initialized, repository quota enforcement disabled")

		return
	}

	log.Info().Int("maxRepos", conf.Storage.MaxRepos).
		Int64("maxRepoBytes", conf.Storage.MaxRepoBytes).
		Msg("repository quota enforcement enabled")
	if conf.Storage.MaxRepos > 0 {
		router.Use(repoQuotaMiddleware(conf, metaDB, log))
	}
}

// acquireRepoMutationLock keeps storage mutations and their MetaDB hooks (including
// rollback) ordered for the whole repository, even when byte quotas are disabled.
func (rh *RouteHandler) acquireRepoMutationLock(repo string) func() {
	if rh == nil || rh.c == nil || rh.c.MetaDB == nil {
		return func() {}
	}

	return rh.c.repoMutationLocks.acquire(repo)
}
