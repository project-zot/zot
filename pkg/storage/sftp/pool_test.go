package sftp //nolint:testpackage // white-box tests for unexported newPool and splitHostPort

import (
	"os"
	"path"
	"testing"
	"time"

	gosftp "github.com/pkg/sftp"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/test/sftpd"
)

func testConfig(server *sftpd.Server) Config {
	host, port := splitHostPort(server.Addr)

	return Config{
		Host:            host,
		Port:            port,
		Username:        server.Username,
		Password:        server.Password,
		InsecureHostKey: true,
		MaxThreads:      2,
		IOTimeout:       10 * time.Second,
	}
}

func TestPoolReusesAndRecovers(t *testing.T) {
	Convey("pool", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		err := os.WriteFile(path.Join(rootDir, "a.txt"), []byte("a"), 0o600)
		So(err, ShouldBeNil)

		pool, err := newPool(testConfig(server))
		So(err, ShouldBeNil)

		defer pool.Close()

		Convey("serves sequential operations", func() {
			for range 5 {
				err := pool.withClient(func(client *gosftp.Client) error {
					_, serr := client.Stat(path.Join(rootDir, "a.txt"))

					return serr
				})
				So(err, ShouldBeNil)
			}
		})

		Convey("reports extension support", func() {
			So(pool.hasExtension("posix-rename@openssh.com"), ShouldBeTrue)
		})

		// server.Stop() closes the listener permanently, so this asserts the
		// failure path, not reconnect-recovery. Genuine reconnect coverage
		// needs a server that comes back and is deferred to the real-host run.
		Convey("surfaces an error once the server is gone", func() {
			server.Stop()

			err := pool.withClient(func(client *gosftp.Client) error {
				_, serr := client.Stat(path.Join(rootDir, "a.txt"))

				return serr
			})
			So(err, ShouldNotBeNil)
		})
	})
}
