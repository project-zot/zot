package sftp //nolint:testpackage // white-box tests for unexported factory error sentinels

import (
	"context"
	"errors"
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
		host, port := splitHostPort(server.Addr)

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

		Convey("accepts maxthreads decoded from JSON as float64", func() {
			params["maxthreads"] = float64(8)

			store, err := factory.Create(context.Background(), "sftp", params)
			So(err, ShouldBeNil)
			So(store.Name(), ShouldEqual, "sftp")
		})

		Convey("rejects a config with no host", func() {
			broken := map[string]any{"username": "x", "password": "y", "insecurehostkey": true}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(errors.Is(err, errHostRequired), ShouldBeTrue)
		})

		Convey("requires knownhosts unless insecure", func() {
			strict := map[string]any{
				"host": host, "port": port,
				"username": server.Username, "password": server.Password,
				"rootdirectory": rootDir,
			}

			_, err := factory.Create(context.Background(), "sftp", strict)
			So(errors.Is(err, errKnownHostsRequired), ShouldBeTrue)
		})

		Convey("rejects a config with no username", func() {
			broken := map[string]any{
				"host": host, "port": port,
				"password": server.Password, "insecurehostkey": true,
				"rootdirectory": rootDir,
			}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(errors.Is(err, errUsernameRequired), ShouldBeTrue)
		})

		Convey("rejects a config with no auth method", func() {
			broken := map[string]any{
				"host": host, "port": port,
				"username": server.Username, "insecurehostkey": true,
				"rootdirectory": rootDir,
			}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(errors.Is(err, errNoAuthMethod), ShouldBeTrue)
		})

		Convey("rejects an unparseable port", func() {
			broken := map[string]any{
				"host": host, "port": "not-a-port",
				"username": server.Username, "password": server.Password,
				"insecurehostkey": true, "rootdirectory": rootDir,
			}

			_, err := factory.Create(context.Background(), "sftp", broken)
			So(errors.Is(err, strconv.ErrSyntax), ShouldBeTrue)
		})

		// No sentinel exists for this path: time.ParseDuration returns a plain
		// error, not a typed/wrapped value errors.Is can match. ShouldNotBeNil
		// still discriminates, though: host/port/username/password are
		// otherwise valid here, so the dial would succeed within IOTimeout's
		// 60s default and removing this check would turn the case into a
		// false pass (nil error) rather than merely a different error.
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

		Convey("rejects a maxthreads value large enough to be an allocation bomb", func() {
			oversized := map[string]any{
				"host": host, "port": port,
				"username": server.Username, "password": server.Password,
				"insecurehostkey": true, "rootdirectory": rootDir,
				"maxthreads": 1000000000,
			}

			_, err := factory.Create(context.Background(), "sftp", oversized)
			So(errors.Is(err, errMaxThreadsTooLarge), ShouldBeTrue)
		})
	})
}
