package sftp //nolint:testpackage // white-box test: needs the unexported newTestDriver helper and driver.pool

import (
	"context"
	"os"
	"path"
	"testing"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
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

		// Regression for a review finding: a failed Commit must still release
		// the pooled connection, because ImageStore.FinishBlobUpload abandons
		// the writer on exactly that path (no Close, no Cancel). Closing the
		// underlying file out from under Commit forces flushAndSync to fail
		// without needing the server to reject an actual fsync.
		Convey("Commit failure still releases the pool slot", func() {
			writer, err := driver.Writer(ctx, "/commit-fails", false)
			So(err, ShouldBeNil)

			_, err = writer.Write([]byte("data"))
			So(err, ShouldBeNil)

			fw, ok := writer.(*fileWriter)
			So(ok, ShouldBeTrue)
			So(fw.file.Close(), ShouldBeNil)

			So(writer.Commit(ctx), ShouldNotBeNil)
			So(uint64(len(driver.pool.slots)), ShouldEqual, driver.pool.cfg.MaxThreads)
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

		// MaxThreads is 2 in testConfig (see pool_test.go). Asserting
		// len(driver.pool.slots) immediately after each loop, the way
		// pool_test.go's TestPoolCapsConcurrentConnections does, catches a
		// leaked slot on the spot instead of relying on a later acquire to
		// eventually time out.
		Convey("Writer releases its pool slot on success, cancel, and error", func() {
			maxThreads := driver.pool.cfg.MaxThreads

			for range 3 {
				writer, err := driver.Writer(ctx, "/slot-success", false)
				So(err, ShouldBeNil)

				_, err = writer.Write([]byte("data"))
				So(err, ShouldBeNil)
				So(writer.Commit(ctx), ShouldBeNil)
				So(writer.Close(), ShouldBeNil)
			}

			So(uint64(len(driver.pool.slots)), ShouldEqual, maxThreads)

			for range 3 {
				writer, err := driver.Writer(ctx, "/slot-cancel", false)
				So(err, ShouldBeNil)

				_, err = writer.Write([]byte("data"))
				So(err, ShouldBeNil)
				So(writer.Cancel(ctx), ShouldBeNil)
			}

			So(uint64(len(driver.pool.slots)), ShouldEqual, maxThreads)

			err := driver.PutContent(ctx, "/blocker", []byte("x"))
			So(err, ShouldBeNil)

			for range 3 {
				_, err := driver.Writer(ctx, "/blocker/child", false)
				So(err, ShouldNotBeNil)
			}

			So(uint64(len(driver.pool.slots)), ShouldEqual, maxThreads)

			err = os.Mkdir(path.Join(rootDir, "existing-dir"), 0o755)
			So(err, ShouldBeNil)

			for range 3 {
				_, err := driver.Writer(ctx, "/existing-dir", false)
				So(err, ShouldNotBeNil)
			}

			So(uint64(len(driver.pool.slots)), ShouldEqual, maxThreads)
		})
	})
}
