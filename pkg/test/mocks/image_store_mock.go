package mocks

import (
	"context"
	"io"
	"net/http"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	"zotregistry.dev/zot/v2/pkg/scheduler"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

type MockedImageStore struct {
	NameFn                func() string
	DirExistsFn           func(d string) bool
	RootDirFn             func() string
	InitRepoFn            func(ctx context.Context, name string) error
	ValidateRepoFn        func(name string) (bool, error)
	GetRepositoriesFn     func() ([]string, error)
	GetNextRepositoryFn   func(processedRepos map[string]struct{}) (string, error)
	GetNextRepositoriesFn func(lastRepo string, maxEntries int, fn storageTypes.FilterRepoFunc) ([]string, bool, error)
	GetImageTagsFn        func(repo string) ([]string, error)
	GetImageManifestFn    func(repo string, reference string) ([]byte, godigest.Digest, string, error)
	PutImageManifestFn    func(ctx context.Context, repo string, reference string, mediaType string, body []byte,
		extraTags []string) (godigest.Digest, godigest.Digest, error)
	DeleteImageManifestFn  func(ctx context.Context, repo string, reference string, detectCollision bool) error
	RetagManifestFn        func(ctx context.Context, repo, reference string, digest godigest.Digest) error
	BlobUploadPathFn       func(repo string, uuid string) string
	StatBlobUploadFn       func(repo string, uuid string) (bool, int64, time.Time, error)
	ListBlobUploadsFn      func(repo string) ([]string, error)
	NewBlobUploadFn        func(ctx context.Context, repo string, algorithm godigest.Algorithm) (string, error)
	GetBlobUploadFn        func(repo string, uuid string) (int64, error)
	BlobUploadInfoFn       func(repo string, uuid string) (int64, error)
	PutBlobChunkStreamedFn func(ctx context.Context, repo string, uuid string, body io.Reader) (int64, error)
	PutBlobChunkFn         func(ctx context.Context, repo string, uuid string, from int64, to int64,
		body io.Reader) (int64, error)
	FinishBlobUploadFn         func(repo string, uuid string, body io.Reader, digest godigest.Digest) error
	FinishBlobUploadWithSizeFn func(repo string, uuid string, body io.Reader, digest godigest.Digest,
		accept func(size int64) error) error
	FullBlobUploadFn func(ctx context.Context, repo string, body io.Reader,
		digest godigest.Digest) (string, int64, error)
	DedupeBlobFn             func(src string, dstDigest godigest.Digest, dstRepo, dst string) error
	DeleteBlobUploadFn       func(repo string, uuid string) error
	DeleteBlobUploadIfIdleFn func(repo string, uuid string) (bool, error)
	BlobPathFn               func(repo string, digest godigest.Digest) string
	CheckBlobFn              func(ctx context.Context, repo string, digest godigest.Digest) (bool, int64, error)
	CheckBlobWithSizeFn      func(ctx context.Context, repo string, digest godigest.Digest,
		size int64) (bool, int64, error)
	StatBlobFn       func(repo string, digest godigest.Digest) (bool, int64, time.Time, error)
	StatBlobEntryFn  func(repo string, digest godigest.Digest) (bool, int64, time.Time, error)
	GetBlobPartialFn func(repo string, digest godigest.Digest, mediaType string, from, to int64,
	) (io.ReadCloser, int64, int64, error)
	GetBlobFn            func(repo string, digest godigest.Digest, mediaType string) (io.ReadCloser, int64, error)
	DeleteBlobFn         func(repo string, digest godigest.Digest) error
	GetIndexContentFn    func(repo string) ([]byte, error)
	GetBlobContentFn     func(repo string, digest godigest.Digest) ([]byte, error)
	GetReferrersFn       func(repo string, digest godigest.Digest, artifactTypes []string) (ispec.Index, error)
	URLForPathFn         func(path string) (string, error)
	RunGCRepoFn          func(repo string) error
	RunGCPeriodicallyFn  func(interval time.Duration, sch *scheduler.Scheduler)
	RunDedupeBlobsFn     func(interval time.Duration, sch *scheduler.Scheduler)
	RunDedupeForDigestFn func(ctx context.Context, digest godigest.Digest, dedupe bool,
		duplicateBlobs []string) error
	GetNextDigestWithBlobPathsFn  func(repos []string, lastDigests []godigest.Digest) (godigest.Digest, []string, error)
	GetAllBlobsFn                 func(repo string) ([]godigest.Digest, error)
	CleanupRepoFn                 func(repo string, blobs []godigest.Digest) (int, error)
	RemoveIdleRepositoryFn        func(repo string, maxBlobAge time.Duration) (bool, error)
	PutIndexContentFn             func(repo string, index ispec.Index) error
	PopulateStorageMetricsFn      func(interval time.Duration, sch *scheduler.Scheduler)
	StatIndexFn                   func(repo string) (bool, int64, time.Time, error)
	VerifyBlobDigestValueFn       func(repo string, digest godigest.Digest) error
	GetAllDedupeReposCandidatesFn func(digest godigest.Digest) ([]string, error)
	GetBlobRedirectURLFn          func(r *http.Request, repo string, digest godigest.Digest) (string, error)

	PruneEmptyNamespacesFn func()
}

func (is MockedImageStore) StatIndex(repo string) (bool, int64, time.Time, error) {
	if is.StatIndexFn != nil {
		return is.StatIndexFn(repo)
	}

	return true, 0, time.Time{}, nil
}

func (is MockedImageStore) WithRepoLock(repo string, wrappedFunc func() error) error {
	return wrappedFunc()
}

func (is MockedImageStore) WithRepoReadLock(repo string, wrappedFunc func() error) error {
	return wrappedFunc()
}

func (is MockedImageStore) WithBlobstoreLock(wrappedFunc func() error) error {
	return wrappedFunc()
}

func (is MockedImageStore) WithBlobstoreReadLock(wrappedFunc func() error) error {
	return wrappedFunc()
}

func (is MockedImageStore) WithBlobstoreAndRepoLock(repo string, wrappedFunc func() error) error {
	return wrappedFunc()
}

func (is MockedImageStore) WithBlobstoreReadAndRepoLock(repo string, wrappedFunc func() error) error {
	return wrappedFunc()
}

func (is MockedImageStore) WithRepoCleanupLock(repo string, wrappedFunc func() error) error {
	return wrappedFunc()
}

func (is MockedImageStore) Name() string {
	if is.NameFn != nil {
		return is.NameFn()
	}

	return ""
}

func (is MockedImageStore) DirExists(d string) bool {
	if is.DirExistsFn != nil {
		return is.DirExistsFn(d)
	}

	return true
}

// PruneEmptyNamespaces invokes the configured startup cleanup, if present.
func (is MockedImageStore) PruneEmptyNamespaces() {
	if is.PruneEmptyNamespacesFn != nil {
		is.PruneEmptyNamespacesFn()
	}
}

func (is MockedImageStore) RootDir() string {
	if is.RootDirFn != nil {
		return is.RootDirFn()
	}

	return ""
}

func (is MockedImageStore) InitRepo(ctx context.Context, name string) error {
	if is.InitRepoFn != nil {
		return is.InitRepoFn(ctx, name)
	}

	return nil
}

func (is MockedImageStore) ValidateRepo(name string) (bool, error) {
	if is.ValidateRepoFn != nil {
		return is.ValidateRepoFn(name)
	}

	return true, nil
}

func (is MockedImageStore) GetRepositories() ([]string, error) {
	if is.GetRepositoriesFn != nil {
		return is.GetRepositoriesFn()
	}

	return []string{}, nil
}

func (is MockedImageStore) GetNextRepository(processedRepos map[string]struct{}) (string, error) {
	if is.GetNextRepositoryFn != nil {
		return is.GetNextRepositoryFn(processedRepos)
	}

	return "", nil
}

func (is MockedImageStore) GetNextRepositories(lastRepo string, maxEntries int,
	fn storageTypes.FilterRepoFunc,
) ([]string, bool, error) {
	if is.GetNextRepositoriesFn != nil {
		return is.GetNextRepositoriesFn(lastRepo, maxEntries, fn)
	}

	return []string{}, false, nil
}

func (is MockedImageStore) GetImageManifest(repo string, reference string) ([]byte, godigest.Digest, string, error) {
	if is.GetImageManifestFn != nil {
		return is.GetImageManifestFn(repo, reference)
	}

	return []byte{}, "", "", nil
}

func (is MockedImageStore) PutImageManifest(
	ctx context.Context,
	repo string,
	reference string,
	mediaType string,
	body []byte,
	extraTags []string,
) (godigest.Digest, godigest.Digest, error) {
	if is.PutImageManifestFn != nil {
		return is.PutImageManifestFn(ctx, repo, reference, mediaType, body, extraTags)
	}

	return "", "", nil
}

func (is MockedImageStore) GetImageTags(name string) ([]string, error) {
	if is.GetImageTagsFn != nil {
		return is.GetImageTagsFn(name)
	}

	return []string{}, nil
}

func (is MockedImageStore) GetAllBlobs(repo string) ([]godigest.Digest, error) {
	if is.GetAllBlobsFn != nil {
		return is.GetAllBlobsFn(repo)
	}

	return []godigest.Digest{}, nil
}

func (is MockedImageStore) DeleteImageManifest(ctx context.Context, name string, reference string,
	detectCollision bool,
) error {
	if is.DeleteImageManifestFn != nil {
		return is.DeleteImageManifestFn(ctx, name, reference, detectCollision)
	}

	return nil
}

func (is MockedImageStore) RetagManifest(ctx context.Context, repo, reference string, digest godigest.Digest) error {
	if is.RetagManifestFn != nil {
		return is.RetagManifestFn(ctx, repo, reference, digest)
	}

	return nil
}

func (is MockedImageStore) ListBlobUploads(repo string) ([]string, error) {
	if is.ListBlobUploadsFn != nil {
		return is.ListBlobUploadsFn(repo)
	}

	return []string{}, nil
}

func (is MockedImageStore) StatBlobUpload(repo string, uuid string) (bool, int64, time.Time, error) {
	if is.StatBlobUploadFn != nil {
		return is.StatBlobUploadFn(repo, uuid)
	}

	return true, 0, time.Time{}, nil
}

func (is MockedImageStore) NewBlobUpload(
	ctx context.Context, repo string, algorithm godigest.Algorithm,
) (string, error) {
	if is.NewBlobUploadFn != nil {
		return is.NewBlobUploadFn(ctx, repo, algorithm)
	}

	return "", nil
}

func (is MockedImageStore) GetBlobUpload(repo string, uuid string) (int64, error) {
	if is.GetBlobUploadFn != nil {
		return is.GetBlobUploadFn(repo, uuid)
	}

	return 0, nil
}

func (is MockedImageStore) BlobUploadInfo(repo string, uuid string) (int64, error) {
	if is.BlobUploadInfoFn != nil {
		return is.BlobUploadInfoFn(repo, uuid)
	}

	return 0, nil
}

func (is MockedImageStore) BlobUploadPath(repo string, uuid string) string {
	if is.BlobUploadPathFn != nil {
		return is.BlobUploadPathFn(repo, uuid)
	}

	return ""
}

func (is MockedImageStore) PutBlobChunkStreamed(ctx context.Context, repo string, uuid string,
	body io.Reader,
) (int64, error) {
	if is.PutBlobChunkStreamedFn != nil {
		return is.PutBlobChunkStreamedFn(ctx, repo, uuid, body)
	}

	return 0, nil
}

func (is MockedImageStore) PutBlobChunk(
	ctx context.Context,
	repo string,
	uuid string,
	from int64,
	to int64,
	body io.Reader,
) (int64, error) {
	if is.PutBlobChunkFn != nil {
		return is.PutBlobChunkFn(ctx, repo, uuid, from, to, body)
	}

	return 0, nil
}

func (is MockedImageStore) FinishBlobUpload(repo string, uuid string, body io.Reader, digest godigest.Digest) error {
	if is.FinishBlobUploadFn != nil {
		return is.FinishBlobUploadFn(repo, uuid, body, digest)
	}

	return nil
}

// FinishBlobUploadWithSize falls back to the real store's steps: the upload size (GetBlobUpload),
// accept, then FinishBlobUpload.
func (is MockedImageStore) FinishBlobUploadWithSize(repo string, uuid string, body io.Reader,
	digest godigest.Digest, accept func(size int64) error,
) error {
	if is.FinishBlobUploadWithSizeFn != nil {
		return is.FinishBlobUploadWithSizeFn(repo, uuid, body, digest, accept)
	}

	if accept != nil {
		size, err := is.GetBlobUpload(repo, uuid)
		if err != nil {
			return err
		}

		if err := accept(size); err != nil {
			return err
		}
	}

	return is.FinishBlobUpload(repo, uuid, body, digest)
}

func (is MockedImageStore) FullBlobUpload(ctx context.Context, repo string, body io.Reader,
	digest godigest.Digest,
) (string, int64, error) {
	if is.FullBlobUploadFn != nil {
		return is.FullBlobUploadFn(ctx, repo, body, digest)
	}

	return "", 0, nil
}

func (is MockedImageStore) DedupeBlob(src string, dstDigest godigest.Digest, dstRepo, dst string) error {
	if is.DedupeBlobFn != nil {
		return is.DedupeBlobFn(src, dstDigest, dstRepo, dst)
	}

	return nil
}

func (is MockedImageStore) DeleteBlob(repo string, digest godigest.Digest) error {
	if is.DeleteBlobFn != nil {
		return is.DeleteBlobFn(repo, digest)
	}

	return nil
}

func (is MockedImageStore) BlobPath(repo string, digest godigest.Digest) string {
	if is.BlobPathFn != nil {
		return is.BlobPathFn(repo, digest)
	}

	return ""
}

func (is MockedImageStore) CheckBlob(ctx context.Context, repo string, digest godigest.Digest) (bool, int64, error) {
	if is.CheckBlobFn != nil {
		return is.CheckBlobFn(ctx, repo, digest)
	}

	return true, 0, nil
}

func (is MockedImageStore) CheckBlobWithSize(ctx context.Context, repo string, digest godigest.Digest, size int64,
) (bool, int64, error) {
	if is.CheckBlobWithSizeFn != nil {
		return is.CheckBlobWithSizeFn(ctx, repo, digest, size)
	}

	// Like the real store, CheckBlob is CheckBlobWithSize with an unknown size, so a test that
	// mocks only CheckBlob still drives callers that pass a size.
	if is.CheckBlobFn != nil {
		return is.CheckBlobFn(ctx, repo, digest)
	}

	return true, 0, nil
}

func (is MockedImageStore) StatBlob(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
	if is.StatBlobFn != nil {
		return is.StatBlobFn(repo, digest)
	}

	return true, 0, time.Time{}, nil
}

func (is MockedImageStore) StatBlobEntry(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
	if is.StatBlobEntryFn != nil {
		return is.StatBlobEntryFn(repo, digest)
	}

	// Age-check tests historically mocked StatBlob; fall back so they keep working
	// until callers assert entry-local timing separately.
	if is.StatBlobFn != nil {
		return is.StatBlobFn(repo, digest)
	}

	return true, 0, time.Time{}, nil
}

func (is MockedImageStore) GetBlobPartial(repo string, digest godigest.Digest, mediaType string, from, to int64,
) (io.ReadCloser, int64, int64, error) {
	if is.GetBlobPartialFn != nil {
		return is.GetBlobPartialFn(repo, digest, mediaType, from, to)
	}

	return io.NopCloser(&io.LimitedReader{}), 0, 0, nil
}

func (is MockedImageStore) GetBlob(repo string, digest godigest.Digest, mediaType string,
) (io.ReadCloser, int64, error) {
	if is.GetBlobFn != nil {
		return is.GetBlobFn(repo, digest, mediaType)
	}

	return io.NopCloser(&io.LimitedReader{}), 0, nil
}

func (is MockedImageStore) GetBlobRedirectURL(
	r *http.Request, repo string, digest godigest.Digest,
) (string, error) {
	if is.GetBlobRedirectURLFn != nil {
		return is.GetBlobRedirectURLFn(r, repo, digest)
	}

	return "", nil
}

func (is MockedImageStore) DeleteBlobUpload(repo string, uuid string) error {
	if is.DeleteBlobUploadFn != nil {
		return is.DeleteBlobUploadFn(repo, uuid)
	}

	return nil
}

func (is MockedImageStore) DeleteBlobUploadIfIdle(repo string, uuid string) (bool, error) {
	if is.DeleteBlobUploadIfIdleFn != nil {
		return is.DeleteBlobUploadIfIdleFn(repo, uuid)
	}

	return true, nil
}

func (is MockedImageStore) GetIndexContent(repo string) ([]byte, error) {
	if is.GetIndexContentFn != nil {
		return is.GetIndexContentFn(repo)
	}

	return []byte{}, nil
}

func (is MockedImageStore) GetBlobContent(repo string, digest godigest.Digest) ([]byte, error) {
	if is.GetBlobContentFn != nil {
		return is.GetBlobContentFn(repo, digest)
	}

	return []byte{}, nil
}

func (is MockedImageStore) GetReferrers(
	repo string, digest godigest.Digest,
	artifactTypes []string,
) (ispec.Index, error) {
	if is.GetReferrersFn != nil {
		return is.GetReferrersFn(repo, digest, artifactTypes)
	}

	return ispec.Index{}, nil
}

func (is MockedImageStore) URLForPath(path string) (string, error) {
	if is.URLForPathFn != nil {
		return is.URLForPathFn(path)
	}

	return "", nil
}

func (is MockedImageStore) RunGCRepo(repo string) error {
	if is.RunGCRepoFn != nil {
		return is.RunGCRepoFn(repo)
	}

	return nil
}

func (is MockedImageStore) RunGCPeriodically(interval time.Duration, sch *scheduler.Scheduler) {
	if is.RunGCPeriodicallyFn != nil {
		is.RunGCPeriodicallyFn(interval, sch)
	}
}

func (is MockedImageStore) RunDedupeBlobs(interval time.Duration, sch *scheduler.Scheduler) {
	if is.RunDedupeBlobsFn != nil {
		is.RunDedupeBlobsFn(interval, sch)
	}
}

func (is MockedImageStore) RunDedupeForDigest(ctx context.Context, digest godigest.Digest, dedupe bool,
	duplicateBlobs []string,
) error {
	if is.RunDedupeForDigestFn != nil {
		return is.RunDedupeForDigestFn(ctx, digest, dedupe, duplicateBlobs)
	}

	return nil
}

func (is MockedImageStore) GetNextDigestWithBlobPaths(repos []string, lastDigests []godigest.Digest,
) (godigest.Digest, []string, error) {
	if is.GetNextDigestWithBlobPathsFn != nil {
		return is.GetNextDigestWithBlobPathsFn(repos, lastDigests)
	}

	return "", []string{}, nil
}

func (is MockedImageStore) CleanupRepo(repo string, blobs []godigest.Digest) (int, error) {
	if is.CleanupRepoFn != nil {
		return is.CleanupRepoFn(repo, blobs)
	}

	return 0, nil
}

func (is MockedImageStore) RemoveIdleRepository(repo string, maxBlobAge time.Duration) (bool, error) {
	if is.RemoveIdleRepositoryFn != nil {
		return is.RemoveIdleRepositoryFn(repo, maxBlobAge)
	}

	return false, nil
}

func (is MockedImageStore) PutIndexContent(repo string, index ispec.Index) error {
	if is.PutIndexContentFn != nil {
		return is.PutIndexContentFn(repo, index)
	}

	return nil
}

func (is MockedImageStore) PopulateStorageMetrics(interval time.Duration, sch *scheduler.Scheduler) {
	if is.PopulateStorageMetricsFn != nil {
		is.PopulateStorageMetricsFn(interval, sch)
	}
}

func (is MockedImageStore) VerifyBlobDigestValue(repo string, digest godigest.Digest) error {
	if is.VerifyBlobDigestValueFn != nil {
		return is.VerifyBlobDigestValueFn(repo, digest)
	}

	return nil
}

func (is MockedImageStore) GetAllDedupeReposCandidates(digest godigest.Digest) ([]string, error) {
	if is.GetAllDedupeReposCandidatesFn != nil {
		return is.GetAllDedupeReposCandidatesFn(digest)
	}

	return []string{}, nil
}
