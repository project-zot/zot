package server_test

import (
	"testing"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	cli "zotregistry.dev/zot/v2/pkg/cli/server"
	. "zotregistry.dev/zot/v2/pkg/test/common"
)

func TestMetaDBStartupParseConfig(t *testing.T) {
	load := func(storage string) (*config.Config, error) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"` + storage + `},
			"http":{"address":"127.0.0.1","port":"8080"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		cfg := config.New()

		return cfg, cli.LoadConfiguration(cfg, tmpfile)
	}

	Convey("metaDBStartupParse defaults to blocking", t, func() {
		cfg, err := load("")
		So(err, ShouldBeNil)
		So(cfg.Storage.MetaDBStartupParse, ShouldEqual, "")
		So(cfg.IsMetaDBStartupParseBackground(), ShouldBeFalse)
	})

	Convey("metaDBStartupParse accepts blocking and background", t, func() {
		cfg, err := load(`,"metaDBStartupParse":"blocking"`)
		So(err, ShouldBeNil)
		So(cfg.IsMetaDBStartupParseBackground(), ShouldBeFalse)

		cfg, err = load(`,"metaDBStartupParse":"background"`)
		So(err, ShouldBeNil)
		So(cfg.Storage.MetaDBStartupParse, ShouldEqual, config.MetaDBStartupParseBackground)
		So(cfg.IsMetaDBStartupParseBackground(), ShouldBeTrue)
	})

	Convey("metaDBStartupParse rejects unknown modes", t, func() {
		_, err := load(`,"metaDBStartupParse":"lazy"`)
		So(err, ShouldWrap, zerr.ErrBadConfig)
		So(err.Error(), ShouldContainSubstring, "metaDBStartupParse")
	})

	Convey("metaDBStartupParse background is rejected together with storage quotas", t, func() {
		for _, quota := range []string{
			`,"maxRepos":10`,
			`,"maxRepoBytes":1048576`,
			`,"subPaths":{"/a":{"rootDirectory":"/tmp/zot-a","maxRepoBytes":1048576}}`,
		} {
			_, err := load(`,"metaDBStartupParse":"background"` + quota)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "quota")

			_, err = load(`,"metaDBStartupParse":"blocking"` + quota)
			So(err, ShouldBeNil)
		}
	})

	Convey("metaDBStartupParse does not change the storage fingerprint", t, func() {
		blocking, err := load("")
		So(err, ShouldBeNil)

		background, err := load(`,"metaDBStartupParse":"background"`)
		So(err, ShouldBeNil)
		So(background.StorageFingerprint(), ShouldEqual, blocking.StorageFingerprint())
	})
}
