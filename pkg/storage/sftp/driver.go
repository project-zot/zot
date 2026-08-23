package sftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"sort"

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

// readCloser holds a pooled connection for the life of a stream. It embeds
// the concrete *gosftp.File rather than the io.ReadCloser interface so that
// File's WriteTo — pkg/sftp's pipelined reader, issuing up to 64 concurrent
// read packets instead of one packet per io.Copy buffer — is promoted and
// reachable by io.Copy's io.WriterTo fast path. Close releases the
// connection back to the pool exactly once, using the error from the
// underlying close rather than anything observed from Read: an ordinary
// end-of-stream io.EOF from Read must never reach release, which treats
// io.EOF as proof the transport died.
type readCloser struct {
	*gosftp.File

	pool   *pool
	pooled *conn
	closed bool
}

// asserts the embed above actually promotes WriteTo, so io.Copy's fast path
// keeps reaching it even if a future edit reintroduces an interface field.
var _ io.WriterTo = (*readCloser)(nil)

func (rc *readCloser) Close() error {
	if rc.closed {
		return nil
	}

	rc.closed = true

	err := rc.File.Close()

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

	return &readCloser{File: file, pool: d.pool, pooled: pooled}, nil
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

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	children := make([]string, 0, len(entries))
	for _, entry := range entries {
		children = append(children, path.Join(subPath, entry.Name()))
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

	if isAppend {
		// An append Writer must fail when the path does not exist: every
		// imagestore caller of Writer(isAppend=true) turns PathNotFoundError
		// into ErrUploadNotFound, and O_CREATE alone would instead resurrect
		// an unknown or already-finished upload as a zero-length file — a 204
		// or a digest-mismatch 400 where the registry owes a 404. zot's local
		// driver stats for the same reason (pkg/storage/local/driver.go).
		// Stating rather than dropping O_CREATE keeps the outcome independent
		// of whether a given server answers a create-less open on a missing
		// file with NO_SUCH_FILE or with a generic FAILURE.
		if _, err := pooled.sftpClient.Stat(fullPath); err != nil {
			d.pool.release(pooled, err)

			return nil, mapError(subPath, err)
		}
	} else if err := pooled.sftpClient.MkdirAll(path.Dir(fullPath)); err != nil {
		// SFTP creates no intermediate directories, unlike the object stores
		// the other remote drivers target. Only the non-append case needs
		// this: an appendable file's parent already exists, and creating it
		// here would litter the remote with empty directories on every
		// unknown-upload request.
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
		return d.moveFallbackOn(client, sourcePath, destPath)
	})
}

func (d *Driver) moveFallbackOn(client *gosftp.Client, sourcePath, destPath string) error {
	// Only a missing destination is acceptable here. Any other failure —
	// permissions above all — must surface rather than be masked by the
	// rename that follows. pkg/sftp's client operations normalise a
	// missing-file status into fs.ErrNotExist (see normaliseError in
	// client.go), so that is the only check needed.
	if err := client.Remove(d.fullPath(destPath)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	return client.Rename(d.fullPath(sourcePath), d.fullPath(destPath))
}

// isOpUnsupported reports whether err is the server rejecting a request with
// SSH_FX_OP_UNSUPPORTED — the status a server that advertises
// posix-rename@openssh.com but does not actually honour it would send back.
// pkg/sftp's normaliseError (client.go) only rewrites a handful of status
// codes into sentinels; anything else, including this one, comes back as a
// raw *gosftp.StatusError.
func isOpUnsupported(err error) bool {
	var statusErr *gosftp.StatusError

	return errors.As(err, &statusErr) && statusErr.FxCode() == gosftp.ErrSSHFxOpUnsupported
}

// Move relocates sourcePath to destPath, replacing destPath if it already
// exists — zot moves a completed upload onto its final digest path, which
// already exists whenever the same layer is pushed twice. Standard SFTP
// rename fails when the destination exists, so this prefers the
// posix-rename@openssh.com extension and falls back when the server lacks
// it, or when it advertises the extension but rejects the packet anyway —
// the one live residual risk of trusting that advertisement. Falling back
// there trades a slightly less atomic move for a push that succeeds.
//
// All three steps run on one pooled connection: taking a fresh checkout per
// step would make the hottest write path in the driver wait on the pool up to
// three times under load, and could abandon a just-created destination
// directory when the next checkout times out. The operation returns raw
// errors — mapError runs outside withClient, since a mapped error hides the
// transport failure release() needs to see to evict a dead connection.
func (d *Driver) Move(ctx context.Context, sourcePath, destPath string) error {
	failedPath := sourcePath

	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		if mkdirErr := client.MkdirAll(path.Dir(d.fullPath(destPath))); mkdirErr != nil {
			failedPath = destPath

			return mkdirErr
		}

		useFallback := !d.pool.hasExtension(posixRenameExtension)

		var renameErr error

		if !useFallback {
			renameErr = client.PosixRename(d.fullPath(sourcePath), d.fullPath(destPath))
			useFallback = isOpUnsupported(renameErr)
		}

		if useFallback {
			renameErr = d.moveFallbackOn(client, sourcePath, destPath)
		}

		return renameErr
	})

	return mapError(failedPath, err)
}

// deleteAttempts bounds Delete's retry against concurrent garbage collection
// racing RemoveAll. Each attempt is a fresh RemoveAll over whatever is left
// of the subtree, so this tolerates a few concurrent GC passes without
// looping forever against something that keeps removing entries out from
// under this call.
const deleteAttempts = 3

// errDeleteIncomplete replaces the last attempt's fs.ErrNotExist once a Stat
// has proved subPath is still there. Returning that raw error would map to
// PathNotFoundError, telling garbage collection the subtree is gone while it
// still exists — the one translation errors.go exists to prevent.
var errDeleteIncomplete = errors.New("sftp: delete left part of the subtree behind")

func (d *Driver) Delete(ctx context.Context, subPath string) error {
	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		if _, statErr := client.Stat(d.fullPath(subPath)); statErr != nil {
			return statErr
		}

		var removeErr error

		for range deleteAttempts {
			removeErr = client.RemoveAll(d.fullPath(subPath))
			if removeErr == nil {
				return nil
			}

			if !errors.Is(removeErr, fs.ErrNotExist) {
				return removeErr
			}

			// Concurrent garbage collection may remove entries between the
			// listing and the delete inside RemoveAll. RemoveAll aborts at its
			// first error, so a vanished grandchild can leave the rest of the
			// subtree — including subPath itself — undeleted; only tolerate
			// the error once a Stat confirms subPath itself is really gone,
			// retrying otherwise.
			if _, statErr := client.Stat(d.fullPath(subPath)); statErr != nil {
				if errors.Is(statErr, fs.ErrNotExist) {
					return nil
				}

				return statErr
			}
		}

		//nolint:errorlint // deliberately not %w: wrapping fs.ErrNotExist here would map back to PathNotFoundError
		return fmt.Errorf("%w after %d attempts: %v", errDeleteIncomplete, deleteAttempts, removeErr)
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
