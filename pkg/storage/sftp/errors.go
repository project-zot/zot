package sftp

import (
	"errors"
	"io/fs"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
)

// mapError converts an SFTP-layer error into the typed, errclass-marked errors
// the distribution contract and zot's imagestore branch on, mirroring the gcs
// driver's formatErr.
//
// Connection failures must never map to PathNotFoundError: garbage collection
// treats "not found" as proof a blob is gone and will prune live data.
//
//nolint:unparam // path is used by PathNotFoundError; tests always pass "/x" but production varies.
func mapError(path string, err error) error {
	if err == nil {
		return nil
	}

	if errclass.IsWriterLifecycleError(err) {
		return err
	}

	driverErr := storagedriver.Error{DriverName: storageConstants.SFTPStorageDriverName, Detail: err}

	if isConnectionError(err) {
		return errclass.MarkTransient(errclass.Wrap(driverErr, err))
	}

	if pathNotFound, ok := errors.AsType[storagedriver.PathNotFoundError](err); ok {
		return errclass.MarkMissing(pathNotFound)
	}

	if errors.Is(err, fs.ErrNotExist) {
		return errclass.MarkMissing(storagedriver.PathNotFoundError{
			Path:       path,
			DriverName: storageConstants.SFTPStorageDriverName,
		})
	}

	if invalidPath, ok := errors.AsType[storagedriver.InvalidPathError](err); ok {
		return errclass.MarkPermanent(invalidPath)
	}

	if invalidOffset, ok := errors.AsType[storagedriver.InvalidOffsetError](err); ok {
		return errclass.MarkPermanent(invalidOffset)
	}

	// A rejected handshake (auth, host key) will not succeed on a retry.
	if _, ok := errors.AsType[*permanentDialError](err); ok {
		return errclass.MarkPermanent(errclass.Wrap(driverErr, err))
	}

	if errors.Is(err, fs.ErrPermission) {
		return errclass.MarkPermanent(errclass.Wrap(driverErr, err))
	}

	// Unsure → Transient (do not invent Missing), as the gcs driver does.
	return errclass.MarkTransient(errclass.Wrap(driverErr, err))
}
