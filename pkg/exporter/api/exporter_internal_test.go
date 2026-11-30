//go:build !metrics

package api

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
)

func TestExporterTimeoutSelection(t *testing.T) {
	Convey("exporter uses the provided default timeout when configured value is nil or non-positive", t, func() {
		positive := 10 * time.Second
		zero := time.Duration(0)
		negative := -5 * time.Second

		So(selectedTimeout(nil), ShouldEqual, defaultTimeout)
		So(selectedTimeout(&zero), ShouldEqual, defaultTimeout)
		So(selectedTimeout(&negative), ShouldEqual, defaultTimeout)
		So(selectedTimeout(&positive), ShouldEqual, positive)
	})
}

func TestReadServerCredentials(t *testing.T) {
	Convey("read zot server credentials from a file", t, func() {
		credsPath := filepath.Join(t.TempDir(), "credentials.json")

		Convey("valid file", func() {
			err := os.WriteFile(credsPath, []byte(`{"username": "metrics", "password": "secret"}`), 0o600)
			So(err, ShouldBeNil)

			creds, err := readServerCredentials(credsPath)
			So(err, ShouldBeNil)
			So(creds.Username, ShouldEqual, "metrics")
			So(creds.Password, ShouldEqual, "secret")
		})

		Convey("missing file", func() {
			_, err := readServerCredentials(credsPath)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("invalid json", func() {
			err := os.WriteFile(credsPath, []byte("metrics:secret"), 0o600)
			So(err, ShouldBeNil)

			_, err = readServerCredentials(credsPath)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("missing password", func() {
			err := os.WriteFile(credsPath, []byte(`{"username": "metrics"}`), 0o600)
			So(err, ShouldBeNil)

			_, err = readServerCredentials(credsPath)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("missing username", func() {
			err := os.WriteFile(credsPath, []byte(`{"password": "secret"}`), 0o600)
			So(err, ShouldBeNil)

			_, err = readServerCredentials(credsPath)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})
	})
}

func TestGetCollectorPlaintextCredentialsWarning(t *testing.T) {
	Convey("collector warns when credentials are sent over plain http", t, func() {
		tempDir := t.TempDir()
		credsPath := filepath.Join(tempDir, "credentials.json")
		logPath := filepath.Join(tempDir, "zxp.log")

		err := os.WriteFile(credsPath, []byte(`{"username": "metrics", "password": "secret"}`), 0o600)
		So(err, ShouldBeNil)

		config := DefaultConfig()
		config.Exporter.Log.Output = logPath
		config.Server.CredentialsFile = credsPath

		const warning = "zot server credentials are sent over plaintext HTTP"

		Convey("http", func() {
			config.Server.Protocol = "http"
			So(GetCollector(NewController(config)), ShouldNotBeNil)

			logs, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)
			So(string(logs), ShouldContainSubstring, warning)
		})

		Convey("https", func() {
			config.Server.Protocol = "https"
			So(GetCollector(NewController(config)), ShouldNotBeNil)

			logs, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)
			So(string(logs), ShouldNotContainSubstring, warning)
		})
	})
}

func TestGetCollectorBadCredentialsFile(t *testing.T) {
	Convey("collector panics when the credentials file cannot be loaded", t, func() {
		config := DefaultConfig()
		config.Server.CredentialsFile = filepath.Join(t.TempDir(), "credentials.json")

		So(func() { GetCollector(NewController(config)) }, ShouldPanicWith,
			"failed to load zot server credentials")
	})
}
