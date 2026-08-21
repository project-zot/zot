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

// writeBufferSize matches pkg/sftp's default maxPacket. bufio's own 4 KiB
// default would turn a client trickling data — short reads from an HTTP body,
// each landing as a sub-packet Write — into eight SFTP write packets and eight
// round trips where one would do.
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

// ReadFrom delegates to the buffered writer's own ReadFrom so io.Copy's
// io.ReaderFrom fast path reaches it: when the buffer is empty — the normal
// case for a fresh Writer — bufio.Writer.ReadFrom hands reader straight to
// the underlying *gosftp.File's own ReadFrom. That is the correct shape to
// carry pipelining if it is ever turned on, but it is not a throughput win
// today: this client never sets gosftp.UseConcurrentWrites, so File.ReadFrom
// takes its sequential branch, chunking through writeChunkAt one maxPacket
// write and round trip at a time — the same shape Write already had.
// Enabling UseConcurrentWrites would change that, but it is a deliberate,
// separately-tested future change: pkg/sftp's own docs warn concurrent
// writes can reorder and leave gaps on error, unlike concurrent reads,
// which cannot corrupt anything and are already on by default.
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

	return mapError(fw.subPath, err)
}

// Cancel discards the partial upload: it closes the file, removes it from
// the remote host, and releases the pooled connection exactly once. A file
// that never made it to the remote (e.g. because Write never flushed) is not
// an error: pkg/sftp's Client.Remove normalises a missing-file status into
// fs.ErrNotExist (see normaliseError in client.go), never into the fxerr
// sentinel gosftp.ErrSSHFxNoSuchFile — that sentinel has no Is/Unwrap, so it
// never matches here and must not be used as the tolerance check.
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

// flushAndSync flushes buffered data and, when the server supports it,
// fsyncs the remote file. fsync@openssh.com is optional: a server without it
// still persists the write, so hasExtension being false is not itself a
// failure.
func (fw *fileWriter) flushAndSync() error {
	if err := fw.buffered.Flush(); err != nil {
		return err
	}

	if fw.pool.hasExtension(fsyncExtension) {
		return fw.file.Sync()
	}

	return nil
}

// Commit finalises the upload. On failure it closes the file and releases
// the pooled connection before returning: callers such as
// ImageStore.FinishBlobUpload abandon the writer on a Commit error without
// calling Close or Cancel, so Commit must not leave the writer holding its
// pool slot. pool.release is idempotent (guarded by conn.released's CAS), so
// this cannot double-release if a caller does go on to call Close or Cancel
// anyway.
//
// A non-append failure also removes the destination: it was either freshly
// created or truncated by this Writer, so a partial write left behind would
// sit at its final path looking like complete content. An append failure
// must NOT remove anything: it holds prior chunks of a resumable upload
// (zot's chunked blob upload calls Writer(isAppend=true) once per PATCH),
// and by the time Commit has released the connection, fw.pooled belongs to
// whoever checks it out next — touching it afterwards would be a
// use-after-release. The eventual cleanup for an abandoned append upload is
// ImageStore.DeleteBlobUpload's explicit Cancel, not this path.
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
