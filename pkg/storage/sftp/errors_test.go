package sftp //nolint:testpackage // white-box tests for unexported mapError

import (
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"testing"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	gosftp "github.com/pkg/sftp"
	. "github.com/smartystreets/goconvey/convey"
)

var errReset = errors.New("reset")

func TestMapError(t *testing.T) {
	Convey("mapError", t, func() {
		Convey("nil stays nil", func() {
			So(mapError("/x", nil), ShouldBeNil)
		})

		Convey("not-exist becomes PathNotFoundError", func() {
			mapped := mapError("/x", &os.PathError{Op: "open", Path: "/x", Err: fs.ErrNotExist})

			var notFound storagedriver.PathNotFoundError
			So(errors.As(mapped, &notFound), ShouldBeTrue)
			So(notFound.Path, ShouldEqual, "/x")
			So(notFound.DriverName, ShouldEqual, "sftp")
		})

		Convey("sftp no-such-file becomes PathNotFoundError", func() {
			mapped := mapError("/x", gosftp.ErrSSHFxNoSuchFile)

			var notFound storagedriver.PathNotFoundError
			So(errors.As(mapped, &notFound), ShouldBeTrue)
		})

		Convey("connection loss never becomes PathNotFoundError", func() {
			mapped := mapError("/x", gosftp.ErrSSHFxConnectionLost)

			var notFound storagedriver.PathNotFoundError
			So(errors.As(mapped, &notFound), ShouldBeFalse)

			var driverErr storagedriver.Error
			So(errors.As(mapped, &driverErr), ShouldBeTrue)
		})

		Convey("network errors never become PathNotFoundError", func() {
			mapped := mapError("/x", &net.OpError{Op: "read", Err: errReset})

			var notFound storagedriver.PathNotFoundError
			So(errors.As(mapped, &notFound), ShouldBeFalse)
		})

		Convey("ordering guard: connection+notexist hybrid fails if checks are swapped", func() {
			// Synthetic error satisfying both isConnectionError (via io.EOF) and
			// fs.ErrNotExist. This test fails if isConnectionError check is ever
			// moved after the not-exist check, catching the bug at test time.
			hybrid := errors.Join(io.EOF, fs.ErrNotExist)
			mapped := mapError("/x", hybrid)

			var notFound storagedriver.PathNotFoundError
			So(errors.As(mapped, &notFound), ShouldBeFalse)

			var driverErr storagedriver.Error
			So(errors.As(mapped, &driverErr), ShouldBeTrue)
		})
	})
}
