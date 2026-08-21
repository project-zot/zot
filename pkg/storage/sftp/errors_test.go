package sftp

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"testing"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	gosftp "github.com/pkg/sftp"
	. "github.com/smartystreets/goconvey/convey"
)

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
			mapped := mapError("/x", &net.OpError{Op: "read", Err: errors.New("reset")})

			var notFound storagedriver.PathNotFoundError
			So(errors.As(mapped, &notFound), ShouldBeFalse)
		})
	})
}
