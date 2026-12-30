package sftp

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"testing"
	"time"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/test/sftpd"
)

func newTestDriver(t *testing.T) (*Driver, string) {
	t.Helper()

	return newTestDriverWithOptions(t, sftpd.Options{})
}

// newTestDriverWithOptions starts a test server with opts, rooted at a fresh
// temporary directory.
func newTestDriverWithOptions(t *testing.T, opts sftpd.Options) (*Driver, string) {
	t.Helper()

	rootDir := t.TempDir()
	opts.RootDir = rootDir
	server := sftpd.Start(t, opts)

	driver, err := newDriver(testConfig(server), rootDir)
	if err != nil {
		t.Fatalf("new driver: %v", err)
	}

	t.Cleanup(func() { _ = driver.pool.Close() })

	return driver, rootDir
}

func TestDriverRead(t *testing.T) {
	Convey("driver read operations", t, func() {
		driver, rootDir := newTestDriver(t)
		ctx := context.Background()

		err := os.WriteFile(path.Join(rootDir, "blob"), []byte("hello world"), 0o600)
		So(err, ShouldBeNil)

		Convey("newDriver makes the root directory owner-only", func() {
			info, err := os.Stat(rootDir)
			So(err, ShouldBeNil)
			So(info.Mode().Perm(), ShouldEqual, os.FileMode(0o700))
		})

		Convey("Name is sftp", func() {
			So(driver.Name(), ShouldEqual, "sftp")
		})

		Convey("GetContent returns bytes", func() {
			content, err := driver.GetContent(ctx, "/blob")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "hello world")
		})

		Convey("GetContent on missing path is PathNotFoundError", func() {
			_, err := driver.GetContent(ctx, "/nope")

			var notFound storagedriver.PathNotFoundError
			So(errors.As(err, &notFound), ShouldBeTrue)
		})

		Convey("Reader honours offset", func() {
			reader, err := driver.Reader(ctx, "/blob", 6)
			So(err, ShouldBeNil)

			defer reader.Close()

			rest, err := io.ReadAll(reader)
			So(err, ShouldBeNil)
			So(string(rest), ShouldEqual, "world")
		})

		Convey("Reader rejects a negative offset", func() {
			_, err := driver.Reader(ctx, "/blob", -1)

			var invalidOffset storagedriver.InvalidOffsetError
			So(errors.As(err, &invalidOffset), ShouldBeTrue)
		})

		// io.Copy reaches readCloser.WriteTo, not Read, so its source errors
		// must be classified there too, while destination errors pass through.
		Convey("io.Copy classifies source errors and passes destination errors through", func() {
			reader, err := driver.Reader(ctx, "/blob", 0)
			So(err, ShouldBeNil)

			wrapped, ok := reader.(*readCloser)
			So(ok, ShouldBeTrue)
			So(wrapped.File.Close(), ShouldBeNil)

			_, err = io.Copy(io.Discard, reader)

			var driverErr storagedriver.Error
			So(errors.As(err, &driverErr), ShouldBeTrue)

			_ = reader.Close()

			reader, err = driver.Reader(ctx, "/blob", 0)
			So(err, ShouldBeNil)

			defer reader.Close()

			_, err = io.Copy(failingWriter{}, reader)
			So(errors.Is(err, errDestinationFailed), ShouldBeTrue)
			So(errors.As(err, &driverErr), ShouldBeFalse)
		})

		Convey("Reader releases its lease on success and on failure", func() {
			for range 3 {
				reader, err := driver.Reader(ctx, "/blob", 0)
				So(err, ShouldBeNil)
				_, err = io.ReadAll(reader)
				So(err, ShouldBeNil)
				So(reader.Close(), ShouldBeNil)
			}

			for range 3 {
				_, err := driver.Reader(ctx, "/nope", 0)

				var notFound storagedriver.PathNotFoundError
				So(errors.As(err, &notFound), ShouldBeTrue)
			}

			reader, err := driver.Reader(ctx, "/blob", 0)
			So(err, ShouldBeNil)
			So(reader.Close(), ShouldBeNil)
			So(reader.Close(), ShouldBeNil)

			So(driver.pool.activeLeases(), ShouldEqual, 0)
			So(driver.pool.activeStreams(), ShouldEqual, 0)
		})

		Convey("Stat reports size and dir flag", func() {
			info, err := driver.Stat(ctx, "/blob")
			So(err, ShouldBeNil)
			So(info.Size(), ShouldEqual, 11)
			So(info.IsDir(), ShouldBeFalse)
			So(info.Path(), ShouldEqual, "/blob")
		})

		Convey("Stat on a directory reports zero size and the dir flag", func() {
			info, err := driver.Stat(ctx, "/")
			So(err, ShouldBeNil)
			So(info.Size(), ShouldEqual, 0)
			So(info.IsDir(), ShouldBeTrue)
		})

		Convey("List returns child paths", func() {
			children, err := driver.List(ctx, "/")
			So(err, ShouldBeNil)
			So(children, ShouldContain, "/blob")
		})
	})
}

var errDestinationFailed = errors.New("destination failed")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errDestinationFailed }

// newSingleConnDriver starts a driver limited to one SSH connection.
func newSingleConnDriver(t *testing.T) (*Driver, string) {
	t.Helper()

	rootDir := t.TempDir()
	server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

	cfg := testConfig(server)
	cfg.MaxThreads = 1

	driver, err := newDriver(cfg, rootDir)
	if err != nil {
		t.Fatalf("new driver: %v", err)
	}

	t.Cleanup(func() { _ = driver.pool.Close() })

	return driver, rootDir
}

// TestShortOpsBypassStreamCap proves the availability fix end to end: with
// every stream slot taken by a stalled Reader, metadata and manifest I/O still
// run, and only a new stream waits.
func TestShortOpsBypassStreamCap(t *testing.T) {
	Convey("a stalled stream does not block short operations", t, func() {
		driver, rootDir := newSingleConnDriver(t)
		driver.pool.maxStreams = 1
		ctx := context.Background()

		So(os.WriteFile(path.Join(rootDir, "blob"), []byte("hello world"), 0o600), ShouldBeNil)

		stalled, err := driver.Reader(ctx, "/blob", 0)
		So(err, ShouldBeNil)

		defer stalled.Close()

		_, err = driver.Stat(ctx, "/blob")
		So(err, ShouldBeNil)

		_, err = driver.List(ctx, "/")
		So(err, ShouldBeNil)

		_, err = driver.GetContent(ctx, "/blob")
		So(err, ShouldBeNil)

		So(driver.PutContent(ctx, "/manifest", []byte("{}")), ShouldBeNil)
		So(driver.Move(ctx, "/manifest", "/moved"), ShouldBeNil)
		So(driver.Delete(ctx, "/moved"), ShouldBeNil)

		shortCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()

		_, err = driver.Reader(shortCtx, "/blob", 0)
		So(errors.Is(err, errAcquireTimeout), ShouldBeTrue)
	})
}

// TestReaderThenWriterOnOneConnection proves maxthreads 1 serves
// ImageStore.verifiedSnapshot, which holds a Reader open while it opens a
// Writer: with exclusive checkouts that deadlocked until iotimeout.
func TestReaderThenWriterOnOneConnection(t *testing.T) {
	Convey("a Reader and a Writer open together on one connection", t, func() {
		driver, rootDir := newSingleConnDriver(t)
		ctx := context.Background()

		So(os.WriteFile(path.Join(rootDir, "origin"), []byte("origin"), 0o600), ShouldBeNil)

		reader, err := driver.Reader(ctx, "/origin", 0)
		So(err, ShouldBeNil)

		writer, err := driver.Writer(ctx, "/snapshot", false)
		So(err, ShouldBeNil)

		_, err = io.Copy(writer, reader)
		So(err, ShouldBeNil)
		So(writer.Commit(ctx), ShouldBeNil)
		So(writer.Close(), ShouldBeNil)
		So(reader.Close(), ShouldBeNil)

		content, err := driver.GetContent(ctx, "/snapshot")
		So(err, ShouldBeNil)
		So(string(content), ShouldEqual, "origin")
	})
}
