package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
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

// repoByteQuotaEnabled reports whether maxRepoBytes applies to repo, as checkRepoBlobQuota checks.
func (rh *RouteHandler) repoByteQuotaEnabled(repo string) bool {
	return rh.c.MetaDB != nil && rh.c.Config.MaxRepoBytesForStore(rh.c.StoreController.GetStorePath(repo)) > 0
}

func writeRecordedBlobSizeMismatch(response http.ResponseWriter, err error) {
	zcommon.WriteJSON(response, http.StatusBadRequest,
		apiErr.NewErrorList(apiErr.NewError(apiErr.SIZE_INVALID).AddDetail(zerr.GetDetails(err))))
}

// blobLinkExpectedSize is the size a blob linked into repo from the dedupe cache (mount, or
// HEAD/GET with hydrateBlobOnRead) must have, for CheckBlobWithSize: the size repo's manifests
// declare for digest, or -1 when none is recorded or maxRepoBytes is off. Linking skips the
// upload quota check, so without it a blob that a manifest pushed before it understated would
// be kept at the understated charge. ok is false when the recorded size cannot be read: the
// caller must then not link and take its no-link path (a fresh upload, or a repo-local stat).
func (rh *RouteHandler) blobLinkExpectedSize(ctx context.Context, repo string, digest godigest.Digest,
) (int64, bool) {
	if !rh.repoByteQuotaEnabled(repo) {
		return -1, true
	}

	size, recorded, err := rh.c.MetaDB.GetRecordedBlobSize(ctx, repo, digest)
	if err != nil {
		rh.c.Log.Error().Err(err).Str("repo", repo).Str("digest", digest.String()).
			Msg("failed to read recorded blob size for quota, not linking blob")

		return -1, false
	}

	if !recorded {
		return -1, true
	}

	return size, true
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
// Known digests in RepoBlobs are reuse (no charge) at their recorded size; a blob of another
// size is rejected with SIZE_INVALID. Returns (rejected, deleteUpload):
// deleteUpload is true only on a hard quota exceed so MetaDB failures keep the upload session.
// Holds the repo mutation lock for the projection, same as manifest put/delete.
func (rh *RouteHandler) checkRepoBlobQuota(response http.ResponseWriter, request *http.Request,
	repo string, digest godigest.Digest, size int64,
) (bool, bool) {
	if !rh.repoByteQuotaEnabled(repo) {
		return false, false
	}

	releaseRepoMutationLock := rh.acquireRepoMutationLock(repo)
	defer releaseRepoMutationLock()

	return rh.checkRepoBlobQuotaLocked(response, request, repo, digest, size)
}

// checkRepoBlobQuotaLocked is checkRepoBlobQuota for a caller that already holds the repo
// mutation lock (see lockRepoForBlobCommit).
func (rh *RouteHandler) checkRepoBlobQuotaLocked(response http.ResponseWriter, request *http.Request,
	repo string, digest godigest.Digest, size int64,
) (bool, bool) {
	storePath := rh.c.StoreController.GetStorePath(repo)
	limit := rh.c.Config.MaxRepoBytesForStore(storePath)
	if limit <= 0 || rh.c.MetaDB == nil {
		return false, false
	}

	current, projected, err := rh.c.MetaDB.GetRepoSizeWithBlobCandidate(request.Context(), repo, digest, size)
	if errors.Is(err, zerr.ErrRecordedBlobSizeMismatch) {
		rh.c.Log.Warn().Err(err).Str("repo", repo).Str("digest", digest.String()).
			Msg("blob size differs from the size its manifest declared, rejecting upload")
		writeRecordedBlobSizeMismatch(response, err)

		return true, true
	}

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

// rejectBlobUploadByQuota runs checkRepoBlobQuota for an upload session and, on a hard reject,
// removes the session so its bytes are not kept. Returns true when the request was answered.
func (rh *RouteHandler) rejectBlobUploadByQuota(response http.ResponseWriter, request *http.Request,
	imgStore storageTypes.ImageStore, repo, sessionID string, digest godigest.Digest, size int64,
) bool {
	rejected, deleteUpload := rh.checkRepoBlobQuota(response, request, repo, digest, size)
	if rejected && deleteUpload {
		rh.deleteRejectedBlobUpload(imgStore, repo, sessionID)
	}

	return rejected
}

func (rh *RouteHandler) deleteRejectedBlobUpload(imgStore storageTypes.ImageStore, repo, sessionID string) {
	if err := imgStore.DeleteBlobUpload(repo, sessionID); err != nil {
		rh.c.Log.Error().Err(err).Str("blobUpload", sessionID).Str("repository", repo).
			Msg("failed to remove blobUpload after quota reject")
	}
}

// rejectSessionBlobByQuota checks size, the size of the sealed upload the caller is about to commit
// (FinishBlobUploadWithSize passes it to accept, and commits that same writer). The caller holds the
// repo mutation lock (see lockRepoForBlobCommit). rejected is true when the request was answered.
//
// dropSession reports that the caller must delete the session (deleteRejectedBlobUpload) once it has
// released the repo mutation lock: DeleteBlobUpload waits for a PATCH still writing to the session,
// and a stalled one must not hold up every other quota-gated mutation of the repo.
//
// appendedBody reports that this request already appended bytes to the session (a chunk or a
// streamed final chunk). A session cannot be rolled back to its previous offset, so retrying such a
// request after a transient failure (503) would append the chunk twice and fail with DIGEST_INVALID.
// The session is dropped instead, and the retry gets BLOB_UPLOAD_UNKNOWN, which tells the client to
// restart the upload. A finish without a body appended nothing and keeps its session, so it can be
// retried.
func (rh *RouteHandler) rejectSessionBlobByQuota(response http.ResponseWriter, request *http.Request,
	repo string, digest godigest.Digest, size int64, appendedBody bool,
) (bool, bool) {
	if !rh.repoByteQuotaEnabled(repo) {
		return false, false
	}

	rejected, deleteUpload := rh.checkRepoBlobQuotaLocked(response, request, repo, digest, size)

	return rejected, rejected && (deleteUpload || appendedBody)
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

		// StatBlob verifies reachability here. Accounting uses the descriptor sizes supplied in the
		// manifest, which storage manifest validation checks against the stored blobs before the
		// manifest is written, so they cannot understate what is kept.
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

// lockRepoForBlobCommit takes the repo mutation lock when maxRepoBytes applies to repo, and returns
// its release. A blob must be checked against the size the repo's manifests record for its digest
// and committed (finish, monolithic upload, mount or hydrating link) under the same lock that a
// manifest PUT holds from its own checks through its MetaDB update. Otherwise a manifest that
// understates a still-missing blob can be recorded between the check and the commit, and the blob
// stays charged at the understated size. The lock is not held while a body is read.
func (rh *RouteHandler) lockRepoForBlobCommit(repo string) func() {
	if !rh.repoByteQuotaEnabled(repo) {
		return func() {}
	}

	return rh.acquireRepoMutationLock(repo)
}

// linkBlobWithRecordedSize links digest into repo from the dedupe cache (CheckBlobWithSize) if it
// has the size repo's manifests record for it, with the lookup and the link under one lock. linked
// is false when the recorded size could not be read, and nothing was linked.
func (rh *RouteHandler) linkBlobWithRecordedSize(ctx context.Context, imgStore storageTypes.ImageStore,
	repo string, digest godigest.Digest,
) (bool, bool, int64, error) {
	release := rh.lockRepoForBlobCommit(repo)
	defer release()

	expectedSize, linkAllowed := rh.blobLinkExpectedSize(ctx, repo, digest)
	if !linkAllowed {
		return false, false, -1, nil
	}

	found, size, err := imgStore.CheckBlobWithSize(ctx, repo, digest, expectedSize)

	return true, found, size, err
}

// errBlobCommitRejected aborts a monolithic upload, or an upload finish (its accept callback), whose
// final quota check rejected the blob; the response has already been written.
var errBlobCommitRejected = errors.New("blob rejected before commit")

// blobCommitGate runs onEOF once the whole body has been read, before the upload that reads it is
// committed. An error from onEOF is returned in place of io.EOF, so the upload is abandoned.
type blobCommitGate struct {
	reader io.Reader
	onEOF  func() error
	err    error
	done   bool
}

func (g *blobCommitGate) Read(buf []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}

	n, err := g.reader.Read(buf)
	if errors.Is(err, io.EOF) && !g.done {
		g.done = true

		if hookErr := g.onEOF(); hookErr != nil {
			g.err = hookErr

			return n, hookErr
		}
	}

	return n, err
}

// countingReader counts the bytes read through it.
type countingReader struct {
	reader io.Reader
	count  int64
}

func (r *countingReader) Read(buf []byte) (int, error) {
	n, err := r.reader.Read(buf)
	r.count += int64(n)

	return n, err
}
