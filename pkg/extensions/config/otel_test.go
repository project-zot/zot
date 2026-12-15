package config_test

import (
	"errors"
	"testing"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/config"
)

func TestParseOTelEndpoint(t *testing.T) {
	Convey("ParseOTelEndpoint", t, func() {
		valid := map[string]config.OTelEndpoint{
			"c:4317":                 {HostPort: "c:4317"},
			"127.0.0.1:4318":         {HostPort: "127.0.0.1:4318"},
			"[::1]:4317":             {HostPort: "[::1]:4317"},
			"[fe80::1%eth0]:4317":    {HostPort: "[fe80::1%eth0]:4317"},
			"https://c:4318":         {Scheme: "https", HostPort: "c:4318"},
			"http://c:4318/otlp/":    {Scheme: "http", HostPort: "c:4318", Path: "/otlp/"},
			"HTTPS://c:4318":         {Scheme: "https", HostPort: "c:4318"},
			"Http://c:4318/base":     {Scheme: "http", HostPort: "c:4318", Path: "/base"},
			"https://collector.test": {Scheme: "https", HostPort: "collector.test"},
		}

		for endpoint, want := range valid {
			Convey("accepts "+endpoint, func() {
				got, err := config.ParseOTelEndpoint(endpoint)
				So(err, ShouldBeNil)
				So(got, ShouldResemble, want)
				So(got.IsURL(), ShouldEqual, want.Scheme != "")
			})
		}

		invalid := []string{
			"", "c", "c:notaport", "c:99999", "ftp://c:21", "https://", "https:///path",
			"https://user:s3cr3t@c:4318", "https://user@c:4318", "https://c:4318?token=s3cr3t",
			"https://c:4318/?", "https://c:4318#s3cr3t", "https://c:4318/#",
			"token@host:4317", "s3cr3t@host:4317", "ho st:4317", "host/path:4317", "host?x=1:4317", "host#f:4317",
			":4317", "host\t:4317", `ho\st:4317`,
		}

		for _, endpoint := range invalid {
			Convey("rejects "+endpoint, func() {
				_, err := config.ParseOTelEndpoint(endpoint)
				So(err, ShouldNotBeNil)
				So(errors.Is(err, zerr.ErrInvalidOTelEndpoint), ShouldBeTrue)
				So(err.Error(), ShouldNotContainSubstring, "s3cr3t")
				So(err.Error(), ShouldNotContainSubstring, "user")
			})
		}

		Convey("the error for credentials points to headers", func() {
			_, err := config.ParseOTelEndpoint("https://user:s3cr3t@c:4318")
			So(err.Error(), ShouldContainSubstring, "headers")
		})
	})
}
