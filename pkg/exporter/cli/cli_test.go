//go:build !metrics

package cli_test

import (
	_ "crypto/sha256"
	"io"
	"testing"

	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/exporter/cli"
)

func TestExporterCli(t *testing.T) {
	Convey("New", t, func(c C) {
		cl := cli.NewExporterCmd()
		So(cl, ShouldNotBeNil)

		So(cl.Execute(), ShouldBeNil)
	})

	Convey("config without a config file", t, func(c C) {
		cl := cli.NewExporterCmd()
		cl.SetArgs([]string{"config"})
		cl.SetOut(io.Discard)
		cl.SetErr(io.Discard)

		err := cl.Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "accepts 1 arg(s), received 0")
	})
}
