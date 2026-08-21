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

// TestPoolCapsConcurrentConnections proves the pool never hands out more
// than MaxThreads connections at once. Shared hosts that this driver targets
// cap concurrent SFTP sessions, so exceeding MaxThreads even transiently
// means real connection failures on the actual deployment target.
func TestPoolCapsConcurrentConnections(t *testing.T) {
	Convey("pool caps concurrent connections at MaxThreads", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		cfg := testConfig(server)
		cfg.MaxThreads = 2
		cfg.IOTimeout = 200 * time.Millisecond

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		first, err := pool.acquire()
		So(err, ShouldBeNil)

		second, err := pool.acquire()
		So(err, ShouldBeNil)

		Convey("a third acquire is bounded by IOTimeout and fails, not hangs", func() {
			start := time.Now()
			third, thirdErr := pool.acquire()
			elapsed := time.Since(start)

			So(third, ShouldBeNil)
			So(thirdErr, ShouldEqual, errAcquireTimeout)
			So(elapsed >= cfg.IOTimeout, ShouldBeTrue)

			pool.release(first, nil)
			pool.release(second, nil)
		})

		Convey("acquire succeeds again once a held connection is released", func() {
			pool.release(first, nil)

			third, err := pool.acquire()
			So(err, ShouldBeNil)

			pool.release(third, nil)
			pool.release(second, nil)
		})
	})
}
