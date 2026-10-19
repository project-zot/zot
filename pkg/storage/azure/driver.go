package azure

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
)

type Driver struct {
	store storagedriver.StorageDriver
}

func New(storeDriver storagedriver.StorageDriver) *Driver {
	return &Driver{store: storeDriver}
}

func (driver *Driver) Name() string {
	return storageConstants.AzureStorageDriverName
}

func (driver *Driver) EnsureDir(path string) error {
	return nil
}

// ListSubDirs returns no directories because EnsureDir creates no objects.
func (driver *Driver) ListSubDirs(string) ([]string, error) {
	return nil, nil
}

// RemoveEmptyDir is a no-op because EnsureDir does not create directory objects.
// The configured image store RootDir is "/".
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
	reader, err := driver.store.Reader(context.Background(), path, offset)
	if err != nil {
		return nil, driver.formatErr(err, path)
	}

	return errclass.WrapReadCloser(reader, func(err error) error {
		return driver.formatErr(err, path)
	}), nil
}

func (driver *Driver) ReadFile(path string) ([]byte, error) {
	content, err := driver.store.GetContent(context.Background(), path)
	if err != nil {
		return nil, driver.formatErr(err, path)
	}

	return content, nil
}

func (driver *Driver) Delete(path string) error {
	return driver.DeleteContext(context.Background(), path)
}

// DeleteContext is Delete bounded by ctx, for callers that must not have a delete (or the
// SDK's retries of one) land after a deadline.
func (driver *Driver) DeleteContext(ctx context.Context, path string) error {
	// Upstream returns PathNotFound (never zot ErrStorageMissing). formatErr may also
	// synthesize PathNotFound from typed/string not-found fallbacks, then MarkMissing.
	err := driver.store.Delete(ctx, path)
	if err == nil {
		return nil
	}

	formattedErr := driver.formatErr(err, path)

	// Idempotent delete: PathNotFound after formatErr is a no-op. In Azure Blob,
	// directories are just blob-name prefixes, so once all blobs under a prefix are
	// gone the "directory" no longer exists. Mirrors the GCS driver.
	if _, ok := errors.AsType[storagedriver.PathNotFoundError](formattedErr); ok {
		return nil
	}

	return formattedErr
}

func (driver *Driver) Stat(path string) (storagedriver.FileInfo, error) {
	fileInfo, err := driver.store.Stat(context.Background(), path)
	if err != nil {
		return nil, driver.formatErr(err, path)
	}

	return fileInfo, nil
}

func (driver *Driver) Writer(filepath string, isAppend bool) (storagedriver.FileWriter, error) {
	writer, err := driver.store.Writer(context.Background(), filepath, isAppend)
	if err != nil {
		return nil, driver.formatErr(err, filepath)
	}

	return errclass.WrapFileWriter(writer, func(err error) error {
		return driver.formatErr(err, filepath)
	}), nil
}

func (driver *Driver) WriteFile(filepath string, content []byte) (int, error) {
	stwr, err := driver.Writer(filepath, false)
	if err != nil {
		return -1, err
	}

	n, err := stwr.Write(content)
	if err != nil {
		_ = stwr.Close()

		return -1, err
	}

	if err := stwr.Commit(context.Background()); err != nil {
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

	// io.EOF is used by callers (e.g. GetNextRepository) as a stop signal, not an error, so return directly.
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
	list, err := driver.store.List(context.Background(), fullpath)
	if err != nil {
		return nil, driver.formatErr(err, fullpath)
	}

	return list, nil
}

/*
Move moves sourcePath over destPath. Azure's Copy Blob only replaces an existing destination of
the source's blob type, and the types differ by how a blob was written: placeholders are
BlockBlobs (Link is PutContent), while WriteFile and Writer create AppendBlobs. Moving staged or
uploaded content onto a placeholder, as a dedupe-off restore or a hand-off does, would then always
fail. A destination of another type is deleted first, then the move retried, but only when it is
zero-length: a placeholder holds no content to lose, while a destination with content is left as
it is and the error returned. Between the delete and the move the destination is missing; the
callers hold the zot lock that covers it, so only other instances can see that. Should the retry
fail and leave it missing, the placeholder is put back: a copy gone from its repo would be skipped
by a later restore pass, which lists only the copies there, and the repo's image would stay
unpullable while the content it needs still exists.
*/
func (driver *Driver) Move(sourcePath string, destPath string) error {
	ctx := context.Background()

	err := driver.moveOnce(ctx, sourcePath, destPath)
	if err != nil && bloberror.HasCode(err, bloberror.InvalidBlobType) {
		if destInfo, statErr := driver.store.Stat(ctx, destPath); statErr == nil && !destInfo.IsDir() &&
			destInfo.Size() == 0 {
			if delErr := driver.store.Delete(ctx, destPath); delErr != nil {
				if _, ok := errors.AsType[storagedriver.PathNotFoundError](delErr); !ok {
					return driver.formatErr(delErr, destPath)
				}
			}

			err = driver.moveOnce(ctx, sourcePath, destPath)
			if err != nil {
				driver.restorePlaceholder(ctx, destPath)
			}
		}
	}

	return driver.formatErr(err, sourcePath)
}

// errMoveAborted is a move that returned with its copy aborted: the destination is empty.
var errMoveAborted = errors.New("azure move returned with its copy aborted")

/*
moveOnce moves sourcePath over destPath, and fails a move that returned without copying. The
upstream driver deletes the source last, once its copy is complete, but with maxretries -1 it
aborts a copy still pending and returns no error, the source left in place and the destination an
empty blob: callers would take content for published that nothing can read. A source still there
after the move is that case. A source that cannot be checked is taken for moved, as the move said:
failing it would have the caller retry a move whose source is gone.
*/
func (driver *Driver) moveOnce(ctx context.Context, sourcePath, destPath string) error {
	if err := driver.store.Move(ctx, sourcePath, destPath); err != nil {
		return err
	}

	if _, err := driver.store.Stat(ctx, sourcePath); err == nil {
		return fmt.Errorf("%w: %s to %s", errMoveAborted, sourcePath, destPath)
	}

	return nil
}

// restorePlaceholder puts the zero-length placeholder Move deleted back at destPath, after a retried
// move failed, unless destPath is there again: Azure's Move can fail after the copy completed, when
// it deletes the source, and the destination then holds the content. Recreating it is best effort,
// since the move's own error is what the caller gets.
func (driver *Driver) restorePlaceholder(ctx context.Context, destPath string) {
	if _, err := driver.store.Stat(ctx, destPath); err == nil {
		return
	} else if _, ok := errors.AsType[storagedriver.PathNotFoundError](err); !ok {
		return
	}

	_ = driver.store.PutContent(ctx, destPath, []byte{})
}

func (driver *Driver) SameFile(path1, path2 string) bool {
	fi1, _ := driver.store.Stat(context.Background(), path1)

	fi2, _ := driver.store.Stat(context.Background(), path2)

	if fi1 != nil && fi2 != nil {
		// Compare modification times with Equal, not ==: time.Time values parsed from
		// Azure's LastModified header carry differing monotonic/location data, so == reports
		// two stats of the same blob as unequal. That would make dedupe Link a blob onto
		// itself and overwrite it with an empty placeholder.
		if fi1.IsDir() == fi2.IsDir() &&
			fi1.ModTime().Equal(fi2.ModTime()) &&
			fi1.Path() == fi2.Path() &&
			fi1.Size() == fi2.Size() {
			return true
		}
	}

	return false
}

// Link puts an empty file that will act like a link between the original file and deduped one.
// Because Azure Blob doesn't support symlinks, wherever the storage encounters an empty file it
// will get the original one from cache.
func (driver *Driver) Link(src, dest string) error {
	// PutContent ignores src; writing an empty object onto the origin would destroy content.
	if src == dest {
		return nil
	}

	return driver.formatErr(driver.store.PutContent(context.Background(), dest, []byte{}), dest)
}

func (driver *Driver) RedirectURL(r *http.Request, path string) (string, error) {
	redirectURL, err := driver.store.RedirectURL(r, path)

	return redirectURL, driver.formatErr(err, path)
}

// formatErr maps Azure / distribution errors onto PathNotFound / Invalid* and zot
// storage sentinels (Missing / Transient / Permanent). Upstream usually already
// returns PathNotFound for misses; typed bloberror codes and narrow string
// fallbacks are defensive. Unclassified errors become Transient (never invent Missing).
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

	if isAzureNotFound(detail) {
		return errclass.MarkMissing(errclass.Wrap(storagedriver.PathNotFoundError{
			DriverName: driver.Name(),
			Path:       path,
		}, inner))
	}

	wrapped := storagedriver.Error{
		DriverName: driver.Name(),
		Detail:     detail,
	}

	if isAzurePermanent(detail) {
		return errclass.MarkPermanent(errclass.Wrap(wrapped, inner))
	}

	if isAzureTransient(detail) {
		return errclass.MarkTransient(errclass.Wrap(wrapped, inner))
	}

	// Unsure → Transient (do not invent Missing).
	return errclass.MarkTransient(errclass.Wrap(wrapped, inner))
}

func isAzureNotFound(err error) bool {
	if bloberror.HasCode(err,
		bloberror.BlobNotFound,
		bloberror.ContainerNotFound,
		bloberror.ResourceNotFound,
		bloberror.CannotVerifyCopySource,
	) {
		return true
	}

	// Narrow string fallback when typed codes are not present.
	// Avoid broad "does not exist" (over-classifies timeouts).
	msg := err.Error()

	return strings.Contains(msg, "BlobNotFound") ||
		strings.Contains(msg, "ResourceNotFound") ||
		strings.Contains(msg, "Error 404") ||
		strings.Contains(msg, "404 The specified blob does not exist")
}

func isAzureTransient(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}

	if bloberror.HasCode(err,
		bloberror.ServerBusy,
		bloberror.InternalError,
		bloberror.OperationTimedOut,
	) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}

	msg := strings.ToLower(err.Error())

	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "serviceunavailable") ||
		strings.Contains(msg, "toomanyrequests") ||
		strings.Contains(msg, "i/o timeout")
}

func isAzurePermanent(err error) bool {
	// HTTP 401/403 cover the auth family even when ErrorCode is unfamiliar.
	if respErr, ok := errors.AsType[*azcore.ResponseError](err); ok {
		if respErr.StatusCode == http.StatusUnauthorized ||
			respErr.StatusCode == http.StatusForbidden {
			return true
		}
	}

	if bloberror.HasCode(err,
		bloberror.AuthorizationFailure,
		bloberror.AuthorizationPermissionMismatch,
		bloberror.AuthorizationProtocolMismatch,
		bloberror.AuthorizationResourceTypeMismatch,
		bloberror.AuthorizationServiceMismatch,
		bloberror.AuthorizationSourceIPMismatch,
		bloberror.AuthenticationFailed,
		bloberror.InsufficientAccountPermissions,
		bloberror.InvalidAuthenticationInfo,
		bloberror.NoAuthenticationInformation,
		bloberror.AccountIsDisabled,
		bloberror.InvalidURI,
		bloberror.InvalidResourceName,
	) {
		return true
	}

	// Distribution formats some Azure failures with %v (Reader/PutContent),
	// which drops *azcore.ResponseError. Match service codes in the text.
	msg := err.Error()

	return strings.Contains(msg, string(bloberror.AuthorizationFailure)) ||
		strings.Contains(msg, string(bloberror.AuthorizationPermissionMismatch)) ||
		strings.Contains(msg, string(bloberror.AuthorizationProtocolMismatch)) ||
		strings.Contains(msg, string(bloberror.AuthorizationResourceTypeMismatch)) ||
		strings.Contains(msg, string(bloberror.AuthorizationServiceMismatch)) ||
		strings.Contains(msg, string(bloberror.AuthorizationSourceIPMismatch)) ||
		strings.Contains(msg, string(bloberror.AuthenticationFailed)) ||
		strings.Contains(msg, string(bloberror.InsufficientAccountPermissions)) ||
		strings.Contains(msg, string(bloberror.InvalidAuthenticationInfo)) ||
		strings.Contains(msg, string(bloberror.NoAuthenticationInformation)) ||
		strings.Contains(msg, string(bloberror.AccountIsDisabled)) ||
		strings.Contains(msg, string(bloberror.InvalidURI)) ||
		strings.Contains(msg, string(bloberror.InvalidResourceName))
}
