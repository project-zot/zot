package sftp

import (
	"bufio"
	"context"
	"errors"

	gosftp "github.com/pkg/sftp"

	zerr "zotregistry.dev/zot/v2/errors"
)

// fileWriter implements storagedriver.FileWriter over an open SFTP file. The
// connection is held for the writer's lifetime and released on Close or Cancel.
type fileWriter struct {
	file      *gosftp.File
	pool      *pool
	pooled    *conn
	buffered  *bufio.Writer
	path      string
	size      int64
	closed    bool
	committed bool
	cancelled bool
}

func newFileWriter(file *gosftp.File, connPool *pool, pooled *conn, remotePath string, size int64) *fileWriter {
	return &fileWriter{
		file:     file,
		pool:     connPool,
		pooled:   pooled,
		buffered: bufio.NewWriter(file),
		path:     remotePath,
		size:     size,
	}
}

func (fw *fileWriter) Write(buf []byte) (int, error) {
	switch {
	case fw.closed:
		return 0, zerr.ErrFileAlreadyClosed
	case fw.committed:
		return 0, zerr.ErrFileAlreadyCommitted
	case fw.cancelled:
		return 0, zerr.ErrFileAlreadyCancelled
	}

	written, err := fw.buffered.Write(buf)
	fw.size += int64(written)

	return written, err
}

func (fw *fileWriter) Size() int64 {
	return fw.size
}

// Close flushes any buffered content, closes the underlying file, and
// releases the pooled connection exactly once. Cancel also sets closed, so a
// Cancel followed by Close returns ErrFileAlreadyClosed here without
// releasing a second time.
func (fw *fileWriter) Close() error {
	if fw.closed {
		return zerr.ErrFileAlreadyClosed
	}

	err := fw.buffered.Flush()

	closeErr := fw.file.Close()
	if err == nil {
		err = closeErr
	}

	fw.closed = true

	fw.pool.release(fw.pooled, err)

	return err
}

// Cancel discards the partial upload: it closes the file, removes it from
// the remote host, and releases the pooled connection exactly once. A file
// that never made it to the remote (e.g. because Write never flushed) is not
// an error — ErrSSHFxNoSuchFile is swallowed.
func (fw *fileWriter) Cancel(_ context.Context) error {
	if fw.closed {
		return zerr.ErrFileAlreadyClosed
	}

	fw.cancelled = true
	fw.closed = true

	_ = fw.file.Close()

	err := fw.pooled.sftpClient.Remove(fw.path)

	fw.pool.release(fw.pooled, err)

	if err != nil && !errors.Is(err, gosftp.ErrSSHFxNoSuchFile) {
		return mapError(fw.path, err)
	}

	return nil
}

func (fw *fileWriter) Commit(_ context.Context) error {
	switch {
	case fw.closed:
		return zerr.ErrFileAlreadyClosed
	case fw.committed:
		return zerr.ErrFileAlreadyCommitted
	case fw.cancelled:
		return zerr.ErrFileAlreadyCancelled
	}

	if err := fw.buffered.Flush(); err != nil {
		return mapError(fw.path, err)
	}

	// fsync@openssh.com is optional. A server without it still persists the
	// write; treat an unsupported extension as success rather than failing an
	// otherwise complete upload.
	if fw.pool.hasExtension("fsync@openssh.com") {
		if err := fw.file.Sync(); err != nil {
			return mapError(fw.path, err)
		}
	}

	fw.committed = true

	return nil
}
