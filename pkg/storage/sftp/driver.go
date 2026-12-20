package sftp

import (
	"context"
	"crypto/rand"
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

	driver := &Driver{pool: connPool, rootDirectory: path.Clean(rootDirectory)}

	if err := driver.protectRoot(); err != nil {
		_ = connPool.Close()

		return nil, err
	}

	return driver, nil
}

// protectRoot makes the root directory owner-only before anything is written.
// pkg/sftp opens files without a mode, so the server creates them with its
// default (0644 under a 022 umask), and a later Chmod would leave a window
// where another host user could open them. A 0700 root closes the path to them.
// A refused Chmod is fine when the root is already closed to group and others,
// as when an administrator prepared it for an account that does not own it.
func (d *Driver) protectRoot() error {
	err := d.pool.withClient(context.Background(), func(client *gosftp.Client) error {
		if mkdirErr := client.MkdirAll(d.rootDirectory); mkdirErr != nil {
			return mkdirErr
		}

		chmodErr := client.Chmod(d.rootDirectory, storageConstants.DefaultDirPerms)
		if chmodErr == nil {
			return nil
		}

		if info, statErr := client.Stat(d.rootDirectory); statErr == nil && info.Mode().Perm()&0o077 == 0 {
			return nil
		}

		return chmodErr
	})
	if err != nil {
		return fmt.Errorf("sftp: make root directory %s owner-only (or point rootdirectory at a "+
			"directory the SFTP account owns, or one with no group or other access): %w", d.rootDirectory, err)
	}

	return nil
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
	reader, err := d.reader(ctx, subPath, 0, false)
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

// readCloser holds a lease on a shared connection for the life of a stream. Read and
// WriteTo both classify source errors through mapError; WriteTo delegates to
// File's pipelined WriteTo so io.Copy keeps its fast path. Close reports the
// underlying close error, never an end-of-stream io.EOF, which release reads
// as a dead transport.
type readCloser struct {
	*gosftp.File

	pool    *pool
	held    *lease
	subPath string
	closed  bool
}

// asserts io.Copy takes readCloser's own WriteTo, not File's raw one.
var _ io.WriterTo = (*readCloser)(nil)

func (rc *readCloser) Read(buf []byte) (int, error) {
	read, err := rc.File.Read(buf)
	if err == nil || errors.Is(err, io.EOF) {
		return read, err
	}

	return read, mapError(rc.subPath, err)
}

// WriteTo maps errors from the remote file like Read does, but passes errors
// from dst through untouched: those are the caller's, not the storage's.
func (rc *readCloser) WriteTo(dst io.Writer) (int64, error) {
	tracked := &errTrackingWriter{Writer: dst}

	written, err := rc.File.WriteTo(tracked)
	if err == nil || tracked.err != nil {
		return written, err
	}

	return written, mapError(rc.subPath, err)
}

// errTrackingWriter remembers the last error its Writer returned, so WriteTo
// can tell a destination failure from a source one.
type errTrackingWriter struct {
	io.Writer

	err error
}

func (tw *errTrackingWriter) Write(buf []byte) (int, error) {
	written, err := tw.Writer.Write(buf)
	if err != nil {
		tw.err = err
	}

	return written, err
}

func (rc *readCloser) Close() error {
	if rc.closed {
		return nil
	}

	rc.closed = true

	err := rc.File.Close()

	rc.pool.release(rc.held, err)

	return mapError(rc.subPath, err)
}

// Reader takes a stream lease: imagestore may hold it for a whole HTTP
// request, so it counts against the per-connection stream cap.
func (d *Driver) Reader(ctx context.Context, subPath string, offset int64) (io.ReadCloser, error) {
	return d.reader(ctx, subPath, offset, true)
}

// reader with stream false takes a short lease, for reads the driver opens and
// closes within one call, so they never wait behind stalled streams.
func (d *Driver) reader(ctx context.Context, subPath string, offset int64, stream bool) (io.ReadCloser, error) {
	if offset < 0 {
		return nil, mapError(subPath, storagedriver.InvalidOffsetError{
			Path:       subPath,
			Offset:     offset,
			DriverName: storageConstants.SFTPStorageDriverName,
		})
	}

	held, err := d.pool.acquire(ctx, stream)
	if err != nil {
		return nil, mapError(subPath, err)
	}

	file, err := held.client().Open(d.fullPath(subPath))
	if err != nil {
		d.pool.release(held, err)

		return nil, mapError(subPath, err)
	}

	if offset > 0 {
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			_ = file.Close()
			d.pool.release(held, err)

			return nil, mapError(subPath, err)
		}
	}

	return &readCloser{File: file, pool: d.pool, held: held, subPath: subPath}, nil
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
		var statErr error

		info, statErr = client.Stat(d.fullPath(subPath))

		return statErr
	})
	if err != nil {
		return nil, mapError(subPath, err)
	}

	return fileInfo{FileInfo: info, path: subPath}, nil
}

// readDirSorted lists subPath in one round trip, sorted by name.
func (d *Driver) readDirSorted(ctx context.Context, subPath string) ([]os.FileInfo, error) {
	var entries []os.FileInfo

	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		var readErr error

		entries, readErr = client.ReadDir(d.fullPath(subPath))

		return readErr
	})
	if err != nil {
		return nil, mapError(subPath, err)
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	return entries, nil
}

func (d *Driver) List(ctx context.Context, subPath string) ([]string, error) {
	entries, err := d.readDirSorted(ctx, subPath)
	if err != nil {
		return nil, err
	}

	children := make([]string, 0, len(entries))
	for _, entry := range entries {
		children = append(children, path.Join(subPath, entry.Name()))
	}

	return children, nil
}

// PutContent writes to a staging file beside subPath and moves it into place,
// so a failed write or commit never truncates or removes the existing content,
// such as a repository's live index.json.
func (d *Driver) PutContent(ctx context.Context, subPath string, content []byte) error {
	stagingPath := subPath + ".tmp-" + rand.Text()

	if err := d.writeContent(ctx, stagingPath, content); err != nil {
		return err
	}

	if err := d.Move(ctx, stagingPath, subPath); err != nil {
		_ = d.Delete(ctx, stagingPath)

		return err
	}

	return nil
}

func (d *Driver) writeContent(ctx context.Context, subPath string, content []byte) error {
	writer, err := d.writer(ctx, subPath, false, false)
	if err != nil {
		return err
	}

	if _, err := writer.Write(content); err != nil {
		_ = writer.Cancel(ctx)

		return err
	}

	if err := writer.Commit(ctx); err != nil {
		_ = writer.Cancel(ctx)

		return err
	}

	return writer.Close()
}

// Writer takes a stream lease, like Reader.
func (d *Driver) Writer(ctx context.Context, subPath string, isAppend bool) (storagedriver.FileWriter, error) {
	return d.writer(ctx, subPath, isAppend, true)
}

// writer with stream false takes a short lease, for PutContent's write.
func (d *Driver) writer(
	ctx context.Context, subPath string, isAppend, stream bool,
) (storagedriver.FileWriter, error) {
	fullPath := d.fullPath(subPath)

	held, err := d.pool.acquire(ctx, stream)
	if err != nil {
		return nil, mapError(subPath, err)
	}

	if isAppend {
		// An append Writer must 404 on a missing path: imagestore turns
		// PathNotFoundError into ErrUploadNotFound, and O_CREATE alone would
		// resurrect an unknown upload as a zero-length file. Stat rather than
		// dropping O_CREATE, the way the local driver does, so the outcome
		// does not depend on how a server answers a create-less open.
		if _, err := held.client().Stat(fullPath); err != nil {
			d.pool.release(held, err)

			return nil, mapError(subPath, err)
		}
	} else if err := held.client().MkdirAll(path.Dir(fullPath)); err != nil {
		// SFTP creates no intermediate directories. Only the non-append case
		// needs this: an appendable file's parent already exists, and creating
		// it here littered the remote on every unknown-upload request.
		d.pool.release(held, err)

		return nil, mapError(subPath, err)
	}

	flags := os.O_WRONLY | os.O_CREATE
	if !isAppend {
		flags |= os.O_TRUNC
	}

	file, err := held.client().OpenFile(fullPath, flags)
	if err != nil {
		d.pool.release(held, err)

		return nil, mapError(subPath, err)
	}

	var offset int64

	if isAppend {
		if offset, err = file.Seek(0, io.SeekEnd); err != nil {
			_ = file.Close()
			d.pool.release(held, err)

			return nil, mapError(subPath, err)
		}
	}

	return newFileWriter(file, d.pool, held, fullPath, subPath, isAppend, offset), nil
}

const posixRenameExtension = "posix-rename@openssh.com"

// moveFallback emulates replace-on-rename for servers lacking
// posix-rename@openssh.com. It is not atomic: a crash between its two renames
// leaves the destination absent, but the old content survives beside it under
// a ".replaced-" name rather than being deleted.
func (d *Driver) moveFallback(ctx context.Context, sourcePath, destPath string) error {
	return d.pool.withClient(ctx, func(client *gosftp.Client) error {
		return d.moveFallbackOn(client, sourcePath, destPath)
	})
}

func (d *Driver) moveFallbackOn(client *gosftp.Client, sourcePath, destPath string) error {
	// Removing the destination first would lose it when the source is missing,
	// or is the destination itself.
	if _, err := client.Stat(d.fullPath(sourcePath)); err != nil {
		return err
	}

	if d.fullPath(sourcePath) == d.fullPath(destPath) {
		return nil
	}

	source, dest := d.fullPath(sourcePath), d.fullPath(destPath)

	destInfo, err := client.Lstat(dest)
	if errors.Is(err, fs.ErrNotExist) {
		return client.Rename(source, dest)
	}

	if err != nil {
		return err
	}

	// A directory is never data worth keeping: remove it, which fails on a
	// non-empty one, rather than renaming a whole subtree aside.
	if destInfo.IsDir() {
		if err := client.Remove(dest); err != nil {
			return err
		}

		return client.Rename(source, dest)
	}

	// Rename the old file aside instead of deleting it, so a failed or
	// interrupted swap never destroys the only copy (index.json, a repaired
	// blob). Plain SFTP rename refuses to overwrite, hence the aside step.
	aside := dest + ".replaced-" + rand.Text()

	if err := client.Rename(dest, aside); err != nil {
		return err
	}

	if err := client.Rename(source, dest); err != nil {
		if restoreErr := client.Rename(aside, dest); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}

		return err
	}

	// The move already succeeded; a leftover aside file costs space, not data.
	_ = client.Remove(aside)

	return nil
}

// isOpUnsupported reports whether the server answered SSH_FX_OP_UNSUPPORTED,
// what a server advertising posix-rename@openssh.com without honouring it
// sends back. pkg/sftp leaves this status as a raw *gosftp.StatusError.
func isOpUnsupported(err error) bool {
	var statusErr *gosftp.StatusError

	return errors.As(err, &statusErr) && statusErr.FxCode() == gosftp.ErrSSHFxOpUnsupported
}

// Move replaces destPath if it exists, which zot needs when the same layer is
// pushed twice. Standard SFTP rename refuses that, so this prefers
// posix-rename@openssh.com and falls back when the server lacks it or rejects
// the packet despite advertising it.
//
// All three steps share one lease: a lease per step would make the driver's
// hottest write path go through acquire three times, and could abandon a
// just-created directory when a later acquire fails. mapError runs
// outside withClient because a mapped error hides the transport failure
// release needs to evict a dead connection.
func (d *Driver) Move(ctx context.Context, sourcePath, destPath string) error {
	failedPath := sourcePath

	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		if mkdirErr := client.MkdirAll(path.Dir(d.fullPath(destPath))); mkdirErr != nil {
			failedPath = destPath

			return mkdirErr
		}

		if d.pool.hasExtension(posixRenameExtension) {
			renameErr := client.PosixRename(d.fullPath(sourcePath), d.fullPath(destPath))
			if !isOpUnsupported(renameErr) {
				return renameErr
			}
		}

		return d.moveFallbackOn(client, sourcePath, destPath)
	})

	return mapError(failedPath, err)
}

// deleteAttempts bounds Delete's retry against GC racing RemoveAll: enough to
// tolerate a few concurrent passes without looping forever.
const deleteAttempts = 3

// errDeleteIncomplete replaces the last attempt's fs.ErrNotExist once a Stat
// proves subPath is still there. The raw error would map to PathNotFoundError,
// telling GC the subtree is gone while it still exists.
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

			// RemoveAll aborts at its first error, so a grandchild GC removed
			// mid-listing can leave the rest of the subtree behind. Only
			// tolerate that once a Stat confirms subPath is really gone.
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
// It uses ReadDir, one round trip per directory, rather than
// storagedriver.WalkFallback's Stat per child, which over SFTP is a round trip
// per file in the registry. WalkOptions are accepted for interface compliance
// and discarded, so WithStartAfterHint has no effect.
func (d *Driver) Walk(
	ctx context.Context, subPath string, walkFn storagedriver.WalkFn, _ ...func(*storagedriver.WalkOptions),
) error {
	err := d.walk(ctx, subPath, walkFn, false)
	if errors.Is(err, storagedriver.ErrFilledBuffer) {
		return nil
	}

	return err
}

// walk is Walk's recursive step. ErrFilledBuffer propagates like any other
// error so no sibling anywhere in the tree is visited after it; only Walk
// translates it back to nil, once recursion has unwound.
//
// mayVanish is set for a directory the parent just listed, which GC can remove
// before its own ReadDir runs. Only that ReadDir's PathNotFound is tolerated;
// any walkFn error other than ErrSkipDir, at any depth, aborts the walk.
func (d *Driver) walk(ctx context.Context, subPath string, walkFn storagedriver.WalkFn, mayVanish bool) error {
	entries, err := d.readDirSorted(ctx, subPath)
	if err != nil {
		if _, notFound := errors.AsType[storagedriver.PathNotFoundError](err); notFound && mayVanish {
			return nil
		}

		return err
	}

	for _, entry := range entries {
		childPath := path.Join(subPath, entry.Name())
		info := fileInfo{FileInfo: entry, path: childPath}

		walkErr := walkFn(info)
		if walkErr != nil {
			if errors.Is(walkErr, storagedriver.ErrSkipDir) {
				// Skipping a file is a no-op and a directory is just not
				// entered, matching distribution's WalkFallback.
				continue
			}

			return walkErr
		}

		if info.IsDir() {
			if err := d.walk(ctx, childPath, walkFn, true); err != nil {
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
