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

// writeBufferSize is how much each flush hands pkg/sftp at once. With
// UseConcurrentWrites a 1 MiB flush goes out as 32 packets in flight together.
const writeBufferSize = 1 << 20

func newFileWriter(
	file *gosftp.File, connPool *pool, pooled *conn, remotePath, subPath string, isAppend bool, size int64,
) *fileWriter {
	return &fileWriter{
		file:     file,
		pool:     connPool,
		pooled:   pooled,
		path:     remotePath,
		subPath:  subPath,
		isAppend: isAppend,
		size:     size,
	}
}

// checkWritable rejects use after Close, Commit or Cancel.
func (fw *fileWriter) checkWritable() error {
	switch {
	case fw.closed:
		return zerr.ErrFileAlreadyClosed
	case fw.committed:
		return zerr.ErrFileAlreadyCommitted
	case fw.cancelled:
		return zerr.ErrFileAlreadyCancelled
	}

	return nil
}

func (fw *fileWriter) Write(buf []byte) (int, error) {
	if err := fw.checkWritable(); err != nil {
		return 0, err
	}

	// Allocated on first Write: a Writer opened only to read Size, as
	// BlobUploadInfo does, should not cost a 1 MiB buffer.
	if fw.buffered == nil {
		fw.buffered = bufio.NewWriterSize(fw.file, writeBufferSize)
	}

	sizeBefore := fw.size

	written, err := fw.buffered.Write(buf)
	fw.size += int64(written)

	if err != nil {
		fw.trimAfterFailedWrite()
		// Count only the bytes of buf that survived the trim.
		written = int(max(fw.size-sizeBefore, 0))
	}

	return written, mapError(fw.subPath, err)
}

func (fw *fileWriter) flush() error {
	if fw.buffered == nil {
		return nil
	}

	err := fw.buffered.Flush()
	if err != nil {
		fw.trimAfterFailedWrite()
	}

	return err
}

// trimAfterFailedWrite cuts the file back to the gap-free end pkg/sftp leaves
// as the offset, since a concurrent write can fail one packet while later ones
// land and an append Writer resumes at the file's end. The handle is closed
// first because CLOSE waits for writes still in flight, which could otherwise
// land after the truncate; the closed handle also makes later calls skip this.
// If the truncate fails, the digest check before the blob move still catches it.
func (fw *fileWriter) trimAfterFailedWrite() {
	end, err := fw.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return
	}

	fw.size = end
	_ = fw.file.Close()
	_ = fw.pooled.sftpClient.Truncate(fw.path, end)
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

	err := fw.flush()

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
	if err := fw.flush(); err != nil {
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
	if err := fw.checkWritable(); err != nil {
		return err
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
