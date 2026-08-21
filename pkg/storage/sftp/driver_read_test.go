package sftp //nolint:testpackage // white-box tests for unexported newDriver and Driver fields

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"testing"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/test/sftpd"
)

func newTestDriver(t *testing.T) (*Driver, string) {
	t.Helper()

	rootDir := t.TempDir()
	server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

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

		Convey("Stat reports size and dir flag", func() {
			info, err := driver.Stat(ctx, "/blob")
			So(err, ShouldBeNil)
			So(info.Size(), ShouldEqual, 11)
			So(info.IsDir(), ShouldBeFalse)
			So(info.Path(), ShouldEqual, "/blob")
		})

		Convey("List returns child paths", func() {
			children, err := driver.List(ctx, "/")
			So(err, ShouldBeNil)
			So(children, ShouldContain, "/blob")
		})
	})
}
