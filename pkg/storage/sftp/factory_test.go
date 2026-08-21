// This file is package sftp_test, unlike its five sibling _test.go files in
// this package: it only needs the exported factory.Create entry point, and
// the sibling files' package sftp declarations already keep the sftp
// package (and its init() registration) linked into this test binary.
package sftp_test

import (
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/distribution/distribution/v3/registry/storage/driver/factory"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/test/sftpd"
)

func TestFactory(t *testing.T) {
	Convey("factory", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		host, portStr, err := net.SplitHostPort(server.Addr)
		So(err, ShouldBeNil)

		port, err := strconv.Atoi(portStr)
		So(err, ShouldBeNil)

		params := map[string]any{
			"host":            host,
			"port":            port,
			"username":        server.Username,
			"password":        server.Password,
			"insecurehostkey": true,
			"rootdirectory":   rootDir,
			"maxthreads":      8,
		}

		Convey("creates a driver by name", func() {
			store, err := factory.Create(context.Background(), "sftp", params)
			So(err, ShouldBeNil)
			So(store.Name(), ShouldEqual, "sftp")
		})

		Convey("rejects a config with no host", func() {
			broken := map[string]any{"username": "x", "password": "y", "insecurehostkey": true}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(err, ShouldNotBeNil)
		})

		Convey("requires knownhosts unless insecure", func() {
			strict := map[string]any{
				"host": host, "port": port,
				"username": server.Username, "password": server.Password,
				"rootdirectory": rootDir,
			}

			_, err := factory.Create(context.Background(), "sftp", strict)
			So(err, ShouldNotBeNil)
		})

		Convey("rejects a config with no username", func() {
			broken := map[string]any{
				"host": host, "port": port,
				"password": server.Password, "insecurehostkey": true,
				"rootdirectory": rootDir,
			}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(err, ShouldNotBeNil)
		})

		Convey("rejects a config with no auth method", func() {
			broken := map[string]any{
				"host": host, "port": port,
				"username": server.Username, "insecurehostkey": true,
				"rootdirectory": rootDir,
			}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(err, ShouldNotBeNil)
		})

		Convey("rejects an unparseable port", func() {
			broken := map[string]any{
				"host": host, "port": "not-a-port",
				"username": server.Username, "password": server.Password,
				"insecurehostkey": true, "rootdirectory": rootDir,
			}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(err, ShouldNotBeNil)
		})

		Convey("rejects an unparseable iotimeout", func() {
			broken := map[string]any{
				"host": host, "port": port,
				"username": server.Username, "password": server.Password,
				"insecurehostkey": true, "rootdirectory": rootDir,
				"iotimeout": "not-a-duration",
			}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(err, ShouldNotBeNil)
		})
	})
}
