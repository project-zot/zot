package sftp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"testing"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	. "github.com/smartystreets/goconvey/convey"
	"golang.org/x/crypto/ssh"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/test/sftpd"
)

func TestDriverWrite(t *testing.T) {
	Convey("driver write operations", t, func() {
		driver, rootDir := newTestDriver(t)
		ctx := context.Background()

		Convey("PutContent creates missing parent directories", func() {
			err := driver.PutContent(ctx, "/deeply/nested/dir/blob", []byte("data"))
			So(err, ShouldBeNil)

			content, err := driver.GetContent(ctx, "/deeply/nested/dir/blob")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "data")
		})

		Convey("Writer streams and commits", func() {
			writer, err := driver.Writer(ctx, "/streamed", false)
			So(err, ShouldBeNil)

			written, err := writer.Write([]byte("chunk-one"))
			So(err, ShouldBeNil)
			So(written, ShouldEqual, 9)

			err = writer.Commit(ctx)
			So(err, ShouldBeNil)

			err = writer.Close()
			So(err, ShouldBeNil)

			content, err := driver.GetContent(ctx, "/streamed")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "chunk-one")
		})

		Convey("Writer appends to an existing upload", func() {
			writer, err := driver.Writer(ctx, "/appended", false)
			So(err, ShouldBeNil)

			_, err = writer.Write([]byte("first"))
			So(err, ShouldBeNil)
			So(writer.Commit(ctx), ShouldBeNil)
			So(writer.Close(), ShouldBeNil)

			appender, err := driver.Writer(ctx, "/appended", true)
			So(err, ShouldBeNil)
			So(appender.Size(), ShouldEqual, 5)

			_, err = appender.Write([]byte("-second"))
			So(err, ShouldBeNil)
			So(appender.Commit(ctx), ShouldBeNil)
			So(appender.Close(), ShouldBeNil)

			content, err := driver.GetContent(ctx, "/appended")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "first-second")
		})

		// Every imagestore caller of Writer(isAppend=true) turns
		// PathNotFoundError into ErrUploadNotFound, so an append Writer that
		// created the file instead would answer an unknown or already-finished
		// upload UUID with a resurrected zero-length upload — a 204 or a
		// digest-mismatch 400 where the registry owes a 404 — and leave a
		// stray file and directory nothing ever cleans up.
		Convey("Writer rejects appending to a path that does not exist", func() {
			_, err := driver.Writer(ctx, "/no/such/upload", true)
			So(err, ShouldNotBeNil)

			var notFound storagedriver.PathNotFoundError
			So(errors.As(err, &notFound), ShouldBeTrue)

			_, err = os.Stat(path.Join(rootDir, "no"))
			So(os.IsNotExist(err), ShouldBeTrue)
		})

		Convey("Cancel removes the partial file", func() {
			writer, err := driver.Writer(ctx, "/cancelled", false)
			So(err, ShouldBeNil)

			_, err = writer.Write([]byte("partial"))
			So(err, ShouldBeNil)

			So(writer.Cancel(ctx), ShouldBeNil)

			_, err = driver.GetContent(ctx, "/cancelled")
			So(err, ShouldNotBeNil)
		})

		// Regression for a review finding: gosftp's Client.Remove normalises a
		// missing-file status into fs.ErrNotExist, never into the fxerr
		// sentinel gosftp.ErrSSHFxNoSuchFile (that sentinel has no Is/Unwrap,
		// so errors.Is against it is always false). Removing the file out
		// from under a still-open writer, then Cancel-ing it, is what actually
		// drives Remove's own not-found path, unlike a second Cancel call
		// (which would short-circuit on the closed guard instead).
		Convey("Cancel on an already-removed file returns nil", func() {
			writer, err := driver.Writer(ctx, "/already-removed", false)
			So(err, ShouldBeNil)

			_, err = writer.Write([]byte("partial"))
			So(err, ShouldBeNil)

			err = os.Remove(path.Join(rootDir, "already-removed"))
			So(err, ShouldBeNil)

			So(writer.Cancel(ctx), ShouldBeNil)
		})

		// Regression for a review finding: a failed Commit must release its
		// lease itself, so a caller that never calls Close after the failure
		// cannot leak it. Closing the underlying file out
		// from under Commit forces flushAndSync to fail without needing the
		// server to reject an actual fsync.
		Convey("Commit failure still releases the lease", func() {
			writer, err := driver.Writer(ctx, "/commit-fails", false)
			So(err, ShouldBeNil)

			_, err = writer.Write([]byte("data"))
			So(err, ShouldBeNil)

			fw, ok := writer.(*fileWriter)
			So(ok, ShouldBeTrue)
			So(fw.file.Close(), ShouldBeNil)

			So(writer.Commit(ctx), ShouldNotBeNil)
			So(driver.pool.activeLeases(), ShouldEqual, 0)
			So(driver.pool.activeStreams(), ShouldEqual, 0)
		})

		// Regression for a review finding: the previous round's fix set
		// closed on a Commit failure, which made PutContent's own cleanup
		// call (writer.Cancel) short-circuit on the closed guard and skip
		// Remove — silently leaving a truncated blob at the destination
		// path. Commit itself must now remove a non-append destination on
		// failure. Flips the pool's cached fsync@openssh.com extension bit
		// so Commit's flushAndSync attempts a real Sync call the actual
		// server (and therefore the client's own extension cache) never
		// advertised, producing a genuine failure through the exact path
		// PutContent drives — no reaching into PutContent's internal writer
		// required.
		Convey("PutContent Commit failure releases the lease and keeps the existing destination", func() {
			So(driver.PutContent(ctx, "/putcontent-commit-fails", []byte("old")), ShouldBeNil)

			driver.pool.mutex.Lock()
			driver.pool.extensions["fsync@openssh.com"] = true
			driver.pool.mutex.Unlock()

			err := driver.PutContent(ctx, "/putcontent-commit-fails", []byte("new"))
			So(err, ShouldNotBeNil)

			So(driver.pool.activeLeases(), ShouldEqual, 0)
			So(driver.pool.activeStreams(), ShouldEqual, 0)

			content, err := os.ReadFile(path.Join(rootDir, "putcontent-commit-fails"))
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "old")

			matches, err := filepath.Glob(path.Join(rootDir, "putcontent-commit-fails.tmp-*"))
			So(err, ShouldBeNil)
			So(matches, ShouldBeEmpty)
		})

		// The opposite case: an append Commit failure must NOT remove
		// anything, since zot's chunked blob upload calls
		// Writer(isAppend=true) once per PATCH and a mid-upload Commit
		// failure must leave prior chunks intact for a retry or an eventual
		// DeleteBlobUpload. This is the assertion that stops someone
		// "simplifying" Commit's failure branch into an unconditional
		// Remove later.
		Convey("Append Commit failure preserves previously written content", func() {
			writer, err := driver.Writer(ctx, "/append-commit-fails", false)
			So(err, ShouldBeNil)
			_, err = writer.Write([]byte("first"))
			So(err, ShouldBeNil)
			So(writer.Commit(ctx), ShouldBeNil)
			So(writer.Close(), ShouldBeNil)

			appender, err := driver.Writer(ctx, "/append-commit-fails", true)
			So(err, ShouldBeNil)

			_, err = appender.Write([]byte("-second"))
			So(err, ShouldBeNil)

			driver.pool.mutex.Lock()
			driver.pool.extensions["fsync@openssh.com"] = true
			driver.pool.mutex.Unlock()

			So(appender.Commit(ctx), ShouldNotBeNil)
			So(driver.pool.activeLeases(), ShouldEqual, 0)
			So(driver.pool.activeStreams(), ShouldEqual, 0)

			content, err := driver.GetContent(ctx, "/append-commit-fails")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "first-second")
		})

		Convey("fileWriter idempotency", func() {
			closer, err := driver.Writer(ctx, "/idempotent-close", false)
			So(err, ShouldBeNil)
			_, err = closer.Write([]byte("data"))
			So(err, ShouldBeNil)
			So(closer.Commit(ctx), ShouldBeNil)
			So(closer.Close(), ShouldBeNil)
			So(closer.Close(), ShouldEqual, zerr.ErrFileAlreadyClosed)

			canceller, err := driver.Writer(ctx, "/idempotent-cancel", false)
			So(err, ShouldBeNil)
			_, err = canceller.Write([]byte("data"))
			So(err, ShouldBeNil)
			So(canceller.Cancel(ctx), ShouldBeNil)
			So(canceller.Close(), ShouldEqual, zerr.ErrFileAlreadyClosed)

			committer, err := driver.Writer(ctx, "/idempotent-commit", false)
			So(err, ShouldBeNil)
			_, err = committer.Write([]byte("data"))
			So(err, ShouldBeNil)
			So(committer.Commit(ctx), ShouldBeNil)
			So(committer.Commit(ctx), ShouldEqual, zerr.ErrFileAlreadyCommitted)
			So(committer.Close(), ShouldBeNil)

			closedFirst, err := driver.Writer(ctx, "/idempotent-commit-after-close", false)
			So(err, ShouldBeNil)
			_, err = closedFirst.Write([]byte("data"))
			So(err, ShouldBeNil)
			So(closedFirst.Close(), ShouldBeNil)
			So(closedFirst.Commit(ctx), ShouldEqual, zerr.ErrFileAlreadyClosed)
		})

		// Asserting no lease is held immediately after each loop catches a
		// leaked one on the spot; with shared connections a leak would
		// otherwise surface only once a connection's stream cap filled up.
		Convey("Writer releases its lease on success, cancel, and error", func() {
			for range 3 {
				writer, err := driver.Writer(ctx, "/lease-success", false)
				So(err, ShouldBeNil)

				_, err = writer.Write([]byte("data"))
				So(err, ShouldBeNil)
				So(writer.Commit(ctx), ShouldBeNil)
				So(writer.Close(), ShouldBeNil)
			}

			So(driver.pool.activeLeases(), ShouldEqual, 0)
			So(driver.pool.activeStreams(), ShouldEqual, 0)

			for range 3 {
				writer, err := driver.Writer(ctx, "/lease-cancel", false)
				So(err, ShouldBeNil)

				_, err = writer.Write([]byte("data"))
				So(err, ShouldBeNil)
				So(writer.Cancel(ctx), ShouldBeNil)
			}

			So(driver.pool.activeLeases(), ShouldEqual, 0)
			So(driver.pool.activeStreams(), ShouldEqual, 0)

			err := driver.PutContent(ctx, "/blocker", []byte("x"))
			So(err, ShouldBeNil)

			for range 3 {
				_, err := driver.Writer(ctx, "/blocker/child", false)
				So(err, ShouldNotBeNil)
			}

			So(driver.pool.activeLeases(), ShouldEqual, 0)
			So(driver.pool.activeStreams(), ShouldEqual, 0)

			err = os.Mkdir(path.Join(rootDir, "existing-dir"), 0o755)
			So(err, ShouldBeNil)

			for range 3 {
				_, err := driver.Writer(ctx, "/existing-dir", false)
				So(err, ShouldNotBeNil)
			}

			So(driver.pool.activeLeases(), ShouldEqual, 0)
			So(driver.pool.activeStreams(), ShouldEqual, 0)
		})
	})
}

// sftpPacketSize is pkg/sftp's default maxPacket.
const sftpPacketSize = 32 * 1024

// patternedPayload returns n bytes whose pattern does not repeat on packet
// boundaries, so a misplaced or missing packet shows up in a comparison.
func patternedPayload(n int) []byte {
	payload := make([]byte, n)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	return payload
}

// TestIOCopyRoundTrip drives io.Copy in both directions, as zot's imagestore
// does: into fileWriter's Write, and out through readCloser.WriteTo, which no
// other test in this package reaches. The payload is larger than pkg/sftp's 32KiB maxPacket so Reader's io.Copy
// takes File.WriteTo's size-dependent branch instead of its single-packet
// shortcut, which is what made the UseFstat(true) client option load-bearing:
// WriteTo sizes itself by stat'ing the file, and stat-by-path (the pre-fix
// default) fails once the file is unlinked even though this already-open
// handle survives the unlink.
func TestIOCopyRoundTrip(t *testing.T) {
	Convey("io.Copy round trip exceeds a single 32KiB packet in both directions", t, func() {
		driver, _ := newTestDriver(t)
		ctx := context.Background()

		payload := patternedPayload(3*sftpPacketSize + 17) // not aligned to a packet boundary

		writer, err := driver.Writer(ctx, "/copied", false)
		So(err, ShouldBeNil)

		// io.LimitReader strips *bytes.Reader's own WriteTo, as an HTTP body
		// has none, so io.Copy buffers through writer's Write.
		written, err := io.Copy(writer, io.LimitReader(bytes.NewReader(payload), int64(len(payload))))
		So(err, ShouldBeNil)
		So(written, ShouldEqual, int64(len(payload)))
		So(writer.Size(), ShouldEqual, int64(len(payload)))

		So(writer.Commit(ctx), ShouldBeNil)
		So(writer.Close(), ShouldBeNil)

		reader, err := driver.Reader(ctx, "/copied", 0)
		So(err, ShouldBeNil)

		var out bytes.Buffer

		copied, err := io.Copy(&out, reader)
		So(err, ShouldBeNil)
		So(copied, ShouldEqual, int64(len(payload)))
		So(reader.Close(), ShouldBeNil)

		So(out.Bytes(), ShouldResemble, payload)
	})
}

// TestResumeAfterFailedConcurrentWrite fails one packet in the middle of a
// concurrent write while the packets after it still land. Without the trim
// the file would end past a hole of zeros, and an append Writer resuming at
// the file's end would commit a corrupt upload.
func TestResumeAfterFailedConcurrentWrite(t *testing.T) {
	Convey("a failed concurrent write is trimmed so an append Writer resumes without a hole", t, func() {
		const failAt = 2 * sftpPacketSize

		driver, _ := newTestDriverWithOptions(t, sftpd.Options{
			WrapChannel: func(channel ssh.Channel) io.ReadWriteCloser {
				failer := &writeFailer{failAt: failAt}

				return &packetRewriteChannel{Channel: channel, rewrite: failer.corruptTargetWrite}
			},
		})
		ctx := context.Background()

		// Larger than the write buffer, so Write hands it to pkg/sftp in one
		// concurrent write instead of only buffering it.
		payload := patternedPayload(writeBufferSize + 17)

		writer, err := driver.Writer(ctx, "/upload", false)
		So(err, ShouldBeNil)

		_, err = writer.Write(payload)
		So(err, ShouldNotBeNil)
		So(writer.Size(), ShouldEqual, int64(failAt))
		So(writer.Close(), ShouldNotBeNil)

		info, err := driver.Stat(ctx, "/upload")
		So(err, ShouldBeNil)
		So(info.Size(), ShouldEqual, int64(failAt))

		resumed, err := driver.Writer(ctx, "/upload", true)
		So(err, ShouldBeNil)
		So(resumed.Size(), ShouldEqual, int64(failAt))

		_, err = resumed.Write(payload[failAt:])
		So(err, ShouldBeNil)
		So(resumed.Commit(ctx), ShouldBeNil)
		So(resumed.Close(), ShouldBeNil)

		content, err := driver.GetContent(ctx, "/upload")
		So(err, ShouldBeNil)
		So(bytes.Equal(content, payload), ShouldBeTrue)
	})
}

const sshFxpWrite = 6

// packetRewriteChannel frames the client's SFTP packets and passes each body
// through rewrite before the server reads it.
type packetRewriteChannel struct {
	ssh.Channel

	rewrite func(body []byte)
	pending []byte
}

func (c *packetRewriteChannel) Read(buf []byte) (int, error) {
	if len(c.pending) == 0 {
		var length [4]byte
		if _, err := io.ReadFull(c.Channel, length[:]); err != nil {
			return 0, err
		}

		body := make([]byte, binary.BigEndian.Uint32(length[:]))
		if _, err := io.ReadFull(c.Channel, body); err != nil {
			return 0, err
		}

		c.rewrite(body)
		c.pending = append(length[:], body...)
	}

	n := copy(buf, c.pending)
	c.pending = c.pending[n:]

	return n, nil
}

// writeFailer corrupts the handle of the first WRITE at failAt, so the server
// answers that packet with a bad-handle error and processes every other
// packet normally.
type writeFailer struct {
	failAt uint64
	failed bool
}

// corruptTargetWrite reads a WRITE body as type(1) id(4) handle-length(4)
// handle offset(8) data.
func (c *writeFailer) corruptTargetWrite(body []byte) {
	const handleStart = 9

	if c.failed || len(body) < handleStart || body[0] != sshFxpWrite {
		return
	}

	offsetStart := handleStart + int(binary.BigEndian.Uint32(body[5:handleStart]))
	if len(body) < offsetStart+8 || binary.BigEndian.Uint64(body[offsetStart:]) != c.failAt {
		return
	}

	c.failed = true

	for i := handleStart; i < offsetStart; i++ {
		body[i] = 'x'
	}
}

const sshFxpSetstat = 9

// failSetstat reads a SETSTAT body as type(1) id(4) path-length(4) path attrs
// and turns the path relative, so it names nothing and the server rejects the
// Chmod the way a server refusing SETSTAT on a foreign root would.
func failSetstat(body []byte) {
	const pathStart = 9

	if len(body) > pathStart && body[0] == sshFxpSetstat {
		body[pathStart] = 'x'
	}
}

func TestProtectRootRefusedChmod(t *testing.T) {
	Convey("newDriver when the server refuses to chmod the root", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{
			RootDir: rootDir,
			WrapChannel: func(channel ssh.Channel) io.ReadWriteCloser {
				return &packetRewriteChannel{Channel: channel, rewrite: failSetstat}
			},
		})

		Convey("starts when the root is already closed to group and others", func() {
			So(os.Chmod(rootDir, 0o700), ShouldBeNil)

			driver, err := newDriver(testConfig(server), rootDir)
			So(err, ShouldBeNil)
			So(driver.pool.Close(), ShouldBeNil)
		})

		Convey("fails when the root is readable by others", func() {
			So(os.Chmod(rootDir, 0o755), ShouldBeNil)

			_, err := newDriver(testConfig(server), rootDir)
			So(err, ShouldNotBeNil)
		})
	})
}
