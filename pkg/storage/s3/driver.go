package s3

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	gopath "path"
	"strings"

	"github.com/aws/aws-sdk-go/aws/awserr"
	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	_ "github.com/distribution/distribution/v3/registry/storage/driver/s3-aws" // register driver

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
)

// singlePutThreshold is the smallest chunk size the S3 driver accepts. Below it, a write
// through Writer is always a multipart upload of a single part.
const singlePutThreshold = 5 * 1024 * 1024

type Driver struct {
	store storagedriver.StorageDriver
}

func New(storeDriver storagedriver.StorageDriver) *Driver {
	return &Driver{store: storeDriver}
}

func (driver *Driver) Name() string {
	return storageConstants.S3StorageDriverName
}

func (driver *Driver) EnsureDir(path string) error {
	return nil
}

// ListSubDirs returns no directories because EnsureDir creates no objects.
func (driver *Driver) ListSubDirs(string) ([]string, error) {
	return nil, nil
}

// RemoveEmptyDir is a no-op because EnsureDir does not create directory objects.
func (driver *Driver) RemoveEmptyDir(string) error {
	return nil
}

func (driver *Driver) DirExists(path string) bool {
	if fi, err := driver.Stat(path); err == nil && fi.IsDir() {
		return true
	}

	return false
}

func (driver *Driver) Reader(path string, offset int64) (io.ReadCloser, error) {
	return driver.ReaderWithContext(context.Background(), path, offset)
}

func (driver *Driver) ReaderWithContext(ctx context.Context, path string, offset int64) (io.ReadCloser, error) {
	reader, err := driver.store.Reader(ctx, path, offset)
	if err != nil {
		return nil, driver.formatErr(err, path)
	}

	return errclass.WrapReadCloser(reader, func(err error) error {
		return driver.formatErr(err, path)
	}), nil
}

func (driver *Driver) ReadFile(path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storageConstants.StorageOperationTimeout)
	defer cancel()

	content, err := driver.store.GetContent(ctx, path)
	if err != nil {
		return nil, driver.formatErr(err, path)
	}

	return content, nil
}

func (driver *Driver) Delete(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), storageConstants.StorageOperationTimeout)
	defer cancel()

	// Not idempotent today: PathNotFound / Missing is returned to the caller
	// (unlike GCS/Azure). Making S3 Delete idempotent like those wrappers is a
	// planned follow-up; local stays non-idempotent.
	aborted := false

	if isBlobUploadPath(path) {
		var err error

		aborted, err = driver.abortExactMultipart(ctx, path)
		if err != nil {
			return err
		}
	}

	err := driver.formatErr(driver.store.Delete(ctx, path), path)
	if aborted && errclass.IsStorageObjectMissing(err) {
		return nil
	}

	return err
}

// isBlobUploadPath reports whether path names an upload session, the only kind
// of object that can also carry a live multipart upload at the same key.
func isBlobUploadPath(path string) bool {
	return gopath.Base(gopath.Dir(path)) == storageConstants.BlobUploadDir
}

// abortExactMultipart cancels an in-progress multipart upload stored at path itself.
// A directory is left alone: Delete removes the objects under that prefix.
// A failed multipart list is returned so the object is not deleted over it.
func (driver *Driver) abortExactMultipart(ctx context.Context, path string) (bool, error) {
	info, err := driver.store.Stat(ctx, path)
	if err != nil && !isPathNotFound(err) {
		return false, driver.formatErr(err, path)
	}

	if err == nil && info.IsDir() {
		return false, nil
	}

	writer, err := driver.store.Writer(ctx, path, true)
	if err != nil {
		if isPathNotFound(err) || isAppendUnsupported(err) {
			return false, nil
		}

		return false, driver.formatErr(err, path)
	}

	cancelErr := writer.Cancel(ctx)
	closeErr := writer.Close()

	if cancelErr != nil {
		return false, driver.formatErr(cancelErr, path)
	}

	if closeErr != nil {
		return false, driver.formatErr(closeErr, path)
	}

	return true, nil
}

func isPathNotFound(err error) bool {
	_, ok := errors.AsType[storagedriver.PathNotFoundError](err)

	return ok
}

func isAppendUnsupported(err error) bool {
	storageErr, ok := errors.AsType[storagedriver.Error](err)
	if !ok || storageErr.Detail == nil {
		return false
	}

	// The distribution S3 driver returns this, and only this, when the
	// multipart list is empty and the object size is greater than zero.
	return strings.Contains(storageErr.Detail.Error(), "append to zero-size path")
}

func (driver *Driver) Stat(path string) (storagedriver.FileInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storageConstants.StorageOperationTimeout)
	defer cancel()

	fileInfo, err := driver.store.Stat(ctx, path)
	if err != nil {
		return nil, driver.formatErr(err, path)
	}

	return fileInfo, nil
}

func (driver *Driver) Writer(filepath string, isAppend bool) (storagedriver.FileWriter, error) {
	return driver.WriterWithContext(context.Background(), filepath, isAppend)
}

func (driver *Driver) WriterWithContext(ctx context.Context, filepath string, isAppend bool,
) (storagedriver.FileWriter, error) {
	writer, err := driver.store.Writer(ctx, filepath, isAppend)
	if err != nil {
		return nil, driver.formatErr(err, filepath)
	}

	return errclass.WrapFileWriter(writer, func(err error) error {
		return driver.formatErr(err, filepath)
	}), nil
}

func (driver *Driver) WriteFile(filepath string, content []byte) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storageConstants.StorageOperationTimeout)
	defer cancel()

	if len(content) < singlePutThreshold {
		if err := driver.store.PutContent(ctx, filepath, content); err != nil {
			return -1, driver.formatErr(err, filepath)
		}

		return len(content), nil
	}

	stwr, err := driver.WriterWithContext(ctx, filepath, false)
	if err != nil {
		return -1, err
	}

	n, err := stwr.Write(content)
	if err != nil {
		_ = stwr.Close()

		return -1, err
	}

	if err := stwr.Commit(ctx); err != nil {
		_ = stwr.Close()

		return -1, err
	}

	if err := stwr.Close(); err != nil {
		return n, err
	}

	return n, nil
}

func (driver *Driver) Walk(path string, f storagedriver.WalkFn) error {
	var callbackErr error

	err := driver.store.Walk(context.Background(), path, func(fileInfo storagedriver.FileInfo) error {
		walkErr := f(fileInfo)
		if walkErr == nil {
			return nil
		}

		// Keep Walk control signals for the store; capture real application errors.
		if errors.Is(walkErr, io.EOF) ||
			errors.Is(walkErr, storagedriver.ErrSkipDir) ||
			errors.Is(walkErr, storagedriver.ErrFilledBuffer) {
			return walkErr
		}

		callbackErr = walkErr

		return walkErr
	})

	// io.EOF is used by callers (e.g. GetNextRepository) as a stop signal, not an error.
	if isEOF(err) {
		return io.EOF
	}

	// Application WalkFn errors must not be stamped Transient via formatErr.
	if callbackErr != nil {
		return callbackErr
	}

	return driver.formatErr(err, path)
}

// isEOF reports whether err is bare io.EOF or io.EOF wrapped in storagedriver.Error.Detail.
func isEOF(err error) bool {
	if errors.Is(err, io.EOF) {
		return true
	}

	if storageErr, ok := errors.AsType[storagedriver.Error](err); ok {
		return errors.Is(storageErr.Detail, io.EOF)
	}

	return false
}

func (driver *Driver) List(fullpath string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storageConstants.StorageOperationTimeout)
	defer cancel()

	list, err := driver.store.List(ctx, fullpath)
	if err != nil {
		return nil, driver.formatErr(err, fullpath)
	}

	return list, nil
}

func (driver *Driver) Move(sourcePath string, destPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), storageConstants.StorageOperationTimeout)
	defer cancel()

	return driver.formatErr(driver.store.Move(ctx, sourcePath, destPath), sourcePath)
}

func (driver *Driver) SameFile(path1, path2 string) bool {
	fi1, _ := driver.Stat(path1)

	fi2, _ := driver.Stat(path2)

	if fi1 != nil && fi2 != nil {
		if fi1.IsDir() == fi2.IsDir() &&
			fi1.ModTime() == fi2.ModTime() &&
			fi1.Path() == fi2.Path() &&
			fi1.Size() == fi2.Size() {
			return true
		}
	}

	return false
}

// Link puts an empty file that will act like a link between the original file and deduped one.
// Because S3 doesn't support symlinks, wherever the storage encounters an empty file it will
// get the original one from cache.
func (driver *Driver) Link(src, dest string) error {
	// PutContent ignores src; writing an empty object onto the origin would destroy content.
	if src == dest {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), storageConstants.StorageOperationTimeout)
	defer cancel()

	return driver.formatErr(driver.store.PutContent(ctx, dest, []byte{}), dest)
}

func (driver *Driver) RedirectURL(r *http.Request, path string) (string, error) {
	redirectURL, err := driver.store.RedirectURL(r, path)

	return redirectURL, driver.formatErr(err, path)
}

// formatErr maps S3 / distribution errors onto PathNotFound / Invalid* and zot
// storage sentinels (Missing / Transient / Permanent). Distribution often already
// returns PathNotFound; awserr codes are classified here. Unclassified errors
// become Transient (never invent Missing).
func (driver *Driver) formatErr(err error, path string) error {
	if err == nil {
		return nil
	}

	if errclass.IsWriterLifecycleError(err) {
		return err
	}

	if pathNotFound, ok := errors.AsType[storagedriver.PathNotFoundError](err); ok {
		pathNotFound.DriverName = driver.Name()
		if pathNotFound.Path == "" && path != "" {
			pathNotFound.Path = path
		}

		// Mark the stamped value only — Wrap(stamped, err) would stack two typed
		// values that differ only by DriverName/Path (no Is on distribution types).
		return errclass.MarkMissing(pathNotFound)
	}

	if invalidPath, ok := errors.AsType[storagedriver.InvalidPathError](err); ok {
		invalidPath.DriverName = driver.Name()

		return errclass.MarkPermanent(invalidPath)
	}

	if invalidOffset, ok := errors.AsType[storagedriver.InvalidOffsetError](err); ok {
		invalidOffset.DriverName = driver.Name()

		return errclass.MarkPermanent(invalidOffset)
	}

	if unsupported, ok := errors.AsType[storagedriver.ErrUnsupportedMethod](err); ok {
		unsupported.DriverName = driver.Name()

		return errclass.MarkPermanent(unsupported)
	}

	detail := err

	if storageErr, ok := errors.AsType[storagedriver.Error](err); ok && storageErr.Detail != nil {
		detail = storageErr.Detail
	}

	// Error does not Unwrap Detail — keep detail reachable for errors.Is/As.
	inner := err
	if !errors.Is(err, detail) {
		inner = errclass.Wrap(err, detail)
	}

	if isS3NotFound(detail) {
		return errclass.MarkMissing(errclass.Wrap(storagedriver.PathNotFoundError{
			DriverName: driver.Name(),
			Path:       path,
		}, inner))
	}

	wrapped := storagedriver.Error{
		DriverName: driver.Name(),
		Detail:     detail,
	}

	// Order matches matrix: Permanent (auth) before Transient (throttle/5xx).
	if isS3Permanent(detail) {
		return errclass.MarkPermanent(errclass.Wrap(wrapped, inner))
	}

	if isS3Transient(detail) {
		return errclass.MarkTransient(errclass.Wrap(wrapped, inner))
	}

	// Unsure → Transient (do not invent Missing).
	return errclass.MarkTransient(errclass.Wrap(wrapped, inner))
}

func isS3NotFound(err error) bool {
	if awsErr, ok := errors.AsType[awserr.Error](err); ok {
		switch awsErr.Code() {
		case "NoSuchKey", "NotFound":
			return true
		}
	}

	return false
}

func isS3Transient(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}

	if awsErr, ok := errors.AsType[awserr.Error](err); ok {
		switch awsErr.Code() {
		case "RequestTimeout", "RequestCanceled", "PriorRequestNotComplete",
			"Throttling", "ThrottlingException", "ProvisionedThroughputExceededException",
			"SlowDown", "ServiceUnavailable", "InternalError", "RequestLimitExceeded":
			return true
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}

	msg := strings.ToLower(err.Error())

	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "status code: 503") ||
		strings.Contains(msg, "status code: 429")
}

func isS3Permanent(err error) bool {
	if awsErr, ok := errors.AsType[awserr.Error](err); ok {
		switch awsErr.Code() {
		case "AccessDenied", "InvalidAccessKeyId", "SignatureDoesNotMatch",
			"InvalidBucketName", "NoSuchBucket", "PermanentRedirect",
			"AuthorizationHeaderMalformed":
			return true
		}
	}

	return false
}
