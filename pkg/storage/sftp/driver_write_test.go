package sftp //nolint:testpackage // white-box tests for unexported newDriver and Driver fields

import (
	"context"
	"testing"

	. "github.com/smartystreets/goconvey/convey"
)

func TestDriverWrite(t *testing.T) {
	Convey("driver write operations", t, func() {
		driver, _ := newTestDriver(t)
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

		// MaxThreads is 2 in testConfig (see pool_test.go), so any leaked slot
		// turns the third cycle in each loop below into a hard IOTimeout
		// failure rather than a subtle resource leak.
		Convey("Writer releases its pool slot on success, cancel, and error", func() {
			for range 3 {
				writer, err := driver.Writer(ctx, "/slot-success", false)
				So(err, ShouldBeNil)

				_, err = writer.Write([]byte("data"))
				So(err, ShouldBeNil)
				So(writer.Commit(ctx), ShouldBeNil)
				So(writer.Close(), ShouldBeNil)
			}

			for range 3 {
				writer, err := driver.Writer(ctx, "/slot-cancel", false)
				So(err, ShouldBeNil)

				_, err = writer.Write([]byte("data"))
				So(err, ShouldBeNil)
				So(writer.Cancel(ctx), ShouldBeNil)
			}

			err := driver.PutContent(ctx, "/blocker", []byte("x"))
			So(err, ShouldBeNil)

			for range 3 {
				_, err := driver.Writer(ctx, "/blocker/child", false)
				So(err, ShouldNotBeNil)
			}

			writer, err := driver.Writer(ctx, "/slot-final", false)
			So(err, ShouldBeNil)
			So(writer.Close(), ShouldBeNil)
		})
	})
}
