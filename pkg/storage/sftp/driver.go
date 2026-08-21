package sftp

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	gosftp "github.com/pkg/sftp"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
)

// Driver is a distribution storage driver backed by a remote SFTP host.
type Driver struct {
	pool          *pool
	rootDirectory string
}

// asserts Driver implements the distribution storage driver contract.
var _ storagedriver.StorageDriver = (*Driver)(nil)

func newDriver(cfg Config, rootDirectory string) (*Driver, error) {
	connPool, err := newPool(cfg)
	if err != nil {
		return nil, err
	}

	return &Driver{pool: connPool, rootDirectory: path.Clean(rootDirectory)}, nil
}

func (d *Driver) Name() string {
	return storageConstants.SFTPStorageDriverName
}

// fullPath prefixes a registry-relative path with the configured root, the
// same way the GCS and Azure drivers do.
func (d *Driver) fullPath(subPath string) string {
	return path.Join(d.rootDirectory, subPath)
}

func (d *Driver) GetContent(ctx context.Context, subPath string) ([]byte, error) {
	reader, err := d.Reader(ctx, subPath, 0)
	if err != nil {
		return nil, err
	}

	defer reader.Close()

	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, mapError(subPath, err)
	}

	return content, nil
}

// readCloser holds a pooled connection for the life of a stream. Close
// releases the connection back to the pool exactly once, using the error
// from the underlying close rather than anything observed from Read: an
// ordinary end-of-stream io.EOF from Read must never reach release, which
// treats io.EOF as proof the transport died.
type readCloser struct {
	io.ReadCloser

	pool   *pool
	pooled *conn
	closed bool
}

func (rc *readCloser) Close() error {
	if rc.closed {
		return nil
	}

	rc.closed = true

	err := rc.ReadCloser.Close()

	rc.pool.release(rc.pooled, err)

	return err
}

func (d *Driver) Reader(ctx context.Context, subPath string, offset int64) (io.ReadCloser, error) {
	if offset < 0 {
		return nil, storagedriver.InvalidOffsetError{
			Path:       subPath,
			Offset:     offset,
			DriverName: storageConstants.SFTPStorageDriverName,
		}
	}

	pooled, err := d.pool.acquire(ctx)
	if err != nil {
		return nil, mapError(subPath, err)
	}

	file, err := pooled.sftpClient.Open(d.fullPath(subPath))
	if err != nil {
		d.pool.release(pooled, err)

		return nil, mapError(subPath, err)
	}

	if offset > 0 {
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			_ = file.Close()
			d.pool.release(pooled, err)

			return nil, mapError(subPath, err)
		}
	}

	return &readCloser{ReadCloser: file, pool: d.pool, pooled: pooled}, nil
}

// fileInfo adapts os.FileInfo to storagedriver.FileInfo, which additionally
// exposes the registry-relative path.
type fileInfo struct {
	os.FileInfo

	path string
}

func (fi fileInfo) Path() string { return fi.path }

func (fi fileInfo) Size() int64 {
	if fi.IsDir() {
		return 0
	}

	return fi.FileInfo.Size()
}

func (d *Driver) Stat(ctx context.Context, subPath string) (storagedriver.FileInfo, error) {
	var info os.FileInfo

	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		stat, statErr := client.Stat(d.fullPath(subPath))
		if statErr != nil {
			return statErr
		}

		info = stat

		return nil
	})
	if err != nil {
		return nil, mapError(subPath, err)
	}

	return fileInfo{FileInfo: info, path: subPath}, nil
}

// relativePath converts an absolute remote path back to the registry-relative
// form the distribution contract expects.
func (d *Driver) relativePath(absolute string) string {
	trimmed := strings.TrimPrefix(absolute, d.rootDirectory)
	if trimmed == "" {
		return "/"
	}

	if !strings.HasPrefix(trimmed, "/") {
		return "/" + trimmed
	}

	return trimmed
}

func (d *Driver) List(ctx context.Context, subPath string) ([]string, error) {
	var entries []os.FileInfo

	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		listed, readErr := client.ReadDir(d.fullPath(subPath))
		if readErr != nil {
			return readErr
		}

		entries = listed

		return nil
	})
	if err != nil {
		return nil, mapError(subPath, err)
	}

	children := make([]string, 0, len(entries))
	for _, entry := range entries {
		children = append(children, d.relativePath(path.Join(d.fullPath(subPath), entry.Name())))
	}

	return children, nil
}

func (d *Driver) PutContent(ctx context.Context, subPath string, content []byte) error {
	writer, err := d.Writer(ctx, subPath, false)
	if err != nil {
		return err
	}

	if _, err := writer.Write(content); err != nil {
		_ = writer.Cancel(ctx)

		return mapError(subPath, err)
	}

	if err := writer.Commit(ctx); err != nil {
		_ = writer.Cancel(ctx)

		return err
	}

	return writer.Close()
}

func (d *Driver) Writer(ctx context.Context, subPath string, isAppend bool) (storagedriver.FileWriter, error) {
	fullPath := d.fullPath(subPath)

	pooled, err := d.pool.acquire(ctx)
	if err != nil {
		return nil, mapError(subPath, err)
	}

	// SFTP creates no intermediate directories, unlike the object stores the
	// other remote drivers target.
	if err := pooled.sftpClient.MkdirAll(path.Dir(fullPath)); err != nil {
		d.pool.release(pooled, err)

		return nil, mapError(subPath, err)
	}

	flags := os.O_WRONLY | os.O_CREATE
	if !isAppend {
		flags |= os.O_TRUNC
	}

	file, err := pooled.sftpClient.OpenFile(fullPath, flags)
	if err != nil {
		d.pool.release(pooled, err)

		return nil, mapError(subPath, err)
	}

	var offset int64

	if isAppend {
		end, err := file.Seek(0, io.SeekEnd)
		if err != nil {
			_ = file.Close()
			d.pool.release(pooled, err)

			return nil, mapError(subPath, err)
		}

		offset = end
	}

	return newFileWriter(file, d.pool, pooled, fullPath, subPath, isAppend, offset), nil
}

const posixRenameExtension = "posix-rename@openssh.com"

// moveFallback emulates replace-on-rename for servers lacking
// posix-rename@openssh.com. It is not atomic: the destination is absent if
// anything interrupts the gap between the delete and the rename — a crash,
// but equally a Rename that itself fails after the Remove already succeeded.
func (d *Driver) moveFallback(ctx context.Context, sourcePath, destPath string) error {
	return d.pool.withClient(ctx, func(client *gosftp.Client) error {
		// Only a missing destination is acceptable here. Any other failure —
		// permissions above all — must surface rather than be masked by the
		// rename that follows. pkg/sftp's client operations normalise a
		// missing-file status into fs.ErrNotExist (see normaliseError in
		// client.go), so that is the only check needed.
		if err := client.Remove(d.fullPath(destPath)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}

		return client.Rename(d.fullPath(sourcePath), d.fullPath(destPath))
	})
}

// Move relocates sourcePath to destPath, replacing destPath if it already
// exists — zot moves a completed upload onto its final digest path, which
// already exists whenever the same layer is pushed twice. Standard SFTP
// rename fails when the destination exists, so this prefers the
// posix-rename@openssh.com extension and falls back only when the server
// lacks it.
func (d *Driver) Move(ctx context.Context, sourcePath, destPath string) error {
	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		return client.MkdirAll(path.Dir(d.fullPath(destPath)))
	})
	if err != nil {
		return mapError(destPath, err)
	}

	if d.pool.hasExtension(posixRenameExtension) {
		err = d.pool.withClient(ctx, func(client *gosftp.Client) error {
			return client.PosixRename(d.fullPath(sourcePath), d.fullPath(destPath))
		})
	} else {
		err = d.moveFallback(ctx, sourcePath, destPath)
	}

	if err != nil {
		return mapError(sourcePath, err)
	}

	return nil
}

func (d *Driver) Delete(ctx context.Context, subPath string) error {
	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		if _, statErr := client.Stat(d.fullPath(subPath)); statErr != nil {
			return statErr
		}

		// Concurrent garbage collection may remove entries between the listing
		// and the delete inside RemoveAll. RemoveAll aborts at its first
		// error, so a vanished grandchild can leave the rest of the subtree —
		// including subPath itself — undeleted; only tolerate the error once
		// a Stat confirms subPath itself is really gone, retrying otherwise.
		if removeErr := client.RemoveAll(d.fullPath(subPath)); removeErr != nil &&
			!errors.Is(removeErr, fs.ErrNotExist) {
			return removeErr
		} else if removeErr != nil {
			if _, statErr := client.Stat(d.fullPath(subPath)); statErr == nil {
				return client.RemoveAll(d.fullPath(subPath))
			} else if !errors.Is(statErr, fs.ErrNotExist) {
				return statErr
			}
		}

		return nil
	})

	return mapError(subPath, err)
}

// Walk traverses the tree rooted at subPath, calling walkFn once per entry.
// It lists directories with ReadDir, which returns a full os.FileInfo per
// entry in one round trip, rather than storagedriver.WalkFallback's
// approach of a Stat per child — over SFTP that is one network round trip
// per file in the entire registry. WalkOptions are accepted for interface
// compliance but otherwise discarded: WithStartAfterHint has no effect here,
// so a paginated-catalog caller relying on it will walk from the beginning
// every time.
func (d *Driver) Walk(
	ctx context.Context, subPath string, walkFn storagedriver.WalkFn, _ ...func(*storagedriver.WalkOptions),
) error {
	err := d.walk(ctx, subPath, walkFn)
	if errors.Is(err, storagedriver.ErrFilledBuffer) {
		return nil
	}

	return err
}

// walk is Walk's recursive step. ErrFilledBuffer is propagated like any
// other error so that no sibling anywhere in the tree — not just within the
// directory it was returned from — is visited after it; Walk is the only
// place that translates it back into a nil, once recursion has fully
// unwound.
func (d *Driver) walk(ctx context.Context, subPath string, walkFn storagedriver.WalkFn) error {
	var entries []os.FileInfo

	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		listed, readErr := client.ReadDir(d.fullPath(subPath))
		if readErr != nil {
			return readErr
		}

		entries = listed

		return nil
	})
	if err != nil {
		return mapError(subPath, err)
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, entry := range entries {
		childPath := path.Join(subPath, entry.Name())
		info := fileInfo{FileInfo: entry, path: childPath}

		walkErr := walkFn(info)
		if walkErr != nil {
			if errors.Is(walkErr, storagedriver.ErrSkipDir) {
				// A directory is simply not entered; a file has no children,
				// so skipping it is a no-op either way — both continue to the
				// next sibling, matching distribution's own WalkFallback and
				// its S3/GCS/Azure driver peers.
				continue
			}

			return walkErr
		}

		if info.IsDir() {
			// A directory this ReadDir just listed can vanish before its own
			// ReadDir runs — concurrent GC racing this walk, exactly as
			// distribution's WalkFallback tolerates ("repository was removed
			// in between listing and enumeration. Ignore it."). Any other
			// error still aborts the walk.
			var notFound storagedriver.PathNotFoundError

			if err := d.walk(ctx, childPath, walkFn); err != nil && !errors.As(err, &notFound) {
				return err
			}
		}
	}

	return nil
}

// RedirectURL always returns an empty string: SFTP has no signed-URL
// equivalent, so blobs are proxied through zot.
func (d *Driver) RedirectURL(_ *http.Request, _ string) (string, error) {
	return "", nil
}
