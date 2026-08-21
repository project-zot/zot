package sftp

import (
	"errors"
	"io/fs"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	gosftp "github.com/pkg/sftp"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
)

// mapError converts an SFTP-layer error into the typed errors the distribution
// contract and zot's imagestore branch on.
//
// Connection failures must never map to PathNotFoundError: garbage collection
// treats "not found" as proof a blob is gone and will prune live data.
//
//nolint:unparam // path is used by PathNotFoundError; tests always pass "/x" but production varies.
func mapError(path string, err error) error {
	if err == nil {
		return nil
	}

	if isConnectionError(err) {
		return storagedriver.Error{
			DriverName: storageConstants.SFTPStorageDriverName,
			Detail:     err,
		}
	}

	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, gosftp.ErrSSHFxNoSuchFile) {
		return storagedriver.PathNotFoundError{
			Path:       path,
			DriverName: storageConstants.SFTPStorageDriverName,
		}
	}

	var (
		pathNotFound  storagedriver.PathNotFoundError
		invalidPath   storagedriver.InvalidPathError
		invalidOffset storagedriver.InvalidOffsetError
	)

	switch {
	case errors.As(err, &pathNotFound):
		return err
	case errors.As(err, &invalidPath):
		return err
	case errors.As(err, &invalidOffset):
		return err
	}

	return storagedriver.Error{
		DriverName: storageConstants.SFTPStorageDriverName,
		Detail:     err,
	}
}
