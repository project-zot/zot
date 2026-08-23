package sftp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"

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
	subPath   string
	isAppend  bool
	size      int64
	closed    bool
	committed bool
	cancelled bool
}

// asserts fileWriter's ReadFrom is reachable through io.Copy's io.ReaderFrom
// fast path, so a future edit cannot silently drop it.
var _ io.ReaderFrom = (*fileWriter)(nil)

// writeBufferSize matches pkg/sftp's maxPacket. bufio's 4 KiB default turned a
// client trickling data into eight write packets where one would do.
const writeBufferSize = 32 * 1024

func newFileWriter(
	file *gosftp.File, connPool *pool, pooled *conn, remotePath, subPath string, isAppend bool, size int64,
) *fileWriter {
	return &fileWriter{
		file:     file,
		pool:     connPool,
		pooled:   pooled,
		buffered: bufio.NewWriterSize(file, writeBufferSize),
		path:     remotePath,
		subPath:  subPath,
		isAppend: isAppend,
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

// ReadFrom delegates to bufio's ReadFrom so io.Copy's fast path reaches
// *gosftp.File.ReadFrom directly. That is the right shape for pipelining but
// no faster today: without gosftp.UseConcurrentWrites, File.ReadFrom stays
// sequential. Turning that on is a separate change, since pkg/sftp warns
// concurrent writes can reorder and leave gaps on error.
func (fw *fileWriter) ReadFrom(reader io.Reader) (int64, error) {
	switch {
	case fw.closed:
		return 0, zerr.ErrFileAlreadyClosed
	case fw.committed:
		return 0, zerr.ErrFileAlreadyCommitted
	case fw.cancelled:
		return 0, zerr.ErrFileAlreadyCancelled
	}

	written, err := fw.buffered.ReadFrom(reader)
	fw.size += written

	return written, err
}

func (fw *fileWriter) Size() int64 {
	return fw.size
}

// Close flushes, closes the file, and releases the connection exactly once.
// Cancel also sets closed, so a Cancel then Close cannot release twice.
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

	return mapError(fw.subPath, err)
}

// Cancel discards the partial upload and releases the connection exactly once.
// A file that never reached the remote is not an error. Test against
// fs.ErrNotExist, what pkg/sftp normalises a missing file to, and not
// gosftp.ErrSSHFxNoSuchFile, which has no Is/Unwrap and never matches.
func (fw *fileWriter) Cancel(_ context.Context) error {
	if fw.closed {
		return zerr.ErrFileAlreadyClosed
	}

	fw.cancelled = true
	fw.closed = true

	_ = fw.file.Close()

	err := fw.pooled.sftpClient.Remove(fw.path)

	fw.pool.release(fw.pooled, err)

	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return mapError(fw.subPath, err)
	}

	return nil
}

const fsyncExtension = "fsync@openssh.com"

// flushAndSync flushes and, where the server supports it, fsyncs. The
// extension is optional; a server without it still persists the write.
func (fw *fileWriter) flushAndSync() error {
	if err := fw.buffered.Flush(); err != nil {
		return err
	}

	if fw.pool.hasExtension(fsyncExtension) {
		return fw.file.Sync()
	}

	return nil
}

// Commit finalises the upload, releasing the connection on failure because
// callers like ImageStore.FinishBlobUpload abandon the writer without calling
// Close or Cancel. release is idempotent, so a caller that does call them
// anyway cannot double-release.
//
// A non-append failure also removes the destination, which this Writer created
// or truncated, so a partial write cannot sit at its final path looking
// complete. An append failure must not: it holds earlier chunks of a resumable
// upload, and DeleteBlobUpload's Cancel is what cleans those up.
func (fw *fileWriter) Commit(_ context.Context) error {
	switch {
	case fw.closed:
		return zerr.ErrFileAlreadyClosed
	case fw.committed:
		return zerr.ErrFileAlreadyCommitted
	case fw.cancelled:
		return zerr.ErrFileAlreadyCancelled
	}

	if err := fw.flushAndSync(); err != nil {
		_ = fw.file.Close()

		if !fw.isAppend {
			_ = fw.pooled.sftpClient.Remove(fw.path)
		}

		fw.closed = true

		fw.pool.release(fw.pooled, err)

		return mapError(fw.subPath, err)
	}

	fw.committed = true

	return nil
}
