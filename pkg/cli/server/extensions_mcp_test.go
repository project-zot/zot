//go:build search && mcp

package server_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	cli "zotregistry.dev/zot/v2/pkg/cli/server"
	. "zotregistry.dev/zot/v2/pkg/test/common"
)

func TestVerifyMCPExtensionConfig(t *testing.T) {
	const configTemplate = `{
		"storage": {"rootDirectory": "%s"},
		"http": {"address": "127.0.0.1", "port": "8080"},
		"extensions": {
			"search": {"enable": %t},
			"mcp": %s
		}
	}`

	loadConfiguration := func(searchEnabled bool, mcpConfig string) (*config.Config, error) {
		conf := config.New()
		content := fmt.Sprintf(configTemplate, t.TempDir(), searchEnabled, mcpConfig)

		return conf, cli.LoadConfiguration(conf, MakeTempFileWithContent(t, "zot-test.json", content))
	}

	Convey("Valid mcp configuration", t, func() {
		conf, err := loadConfiguration(true, `{
			"enable": true,
			"access": {"allowAnonymous": false, "allowedGroups": ["ai-agents"]},
			"tools": {"deny": ["list_referrers"]},
			"limits": {"maxResults": 25, "callTimeout": "10s"}
		}`)
		So(err, ShouldBeNil)

		mcpConfig := conf.CopyExtensionsConfig().GetMCPConfig()
		So(mcpConfig, ShouldNotBeNil)
		So(mcpConfig.Access.AllowedGroups, ShouldResemble, []string{"ai-agents"})
		So(mcpConfig.Tools.Deny, ShouldResemble, []string{"list_referrers"})
		So(mcpConfig.Limits.MaxResults, ShouldEqual, 25)
		So(mcpConfig.Limits.CallTimeout, ShouldEqual, 10*time.Second)
	})

	Convey("mcp requires the search extension", t, func() {
		_, err := loadConfiguration(false, `{"enable": true}`)
		So(errors.Is(err, zerr.ErrBadConfig), ShouldBeTrue)
	})

	Convey("Unknown tools are rejected", t, func() {
		_, err := loadConfiguration(true, `{"enable": true, "tools": {"allow": ["push_image"]}}`)
		So(errors.Is(err, zerr.ErrBadConfig), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrMCPUnknownTool), ShouldBeTrue)
	})

	Convey("Out of range limits are rejected", t, func() {
		_, err := loadConfiguration(true, `{"enable": true, "limits": {"maxResults": 1000}}`)
		So(errors.Is(err, zerr.ErrBadConfig), ShouldBeTrue)
	})

	Convey("A disabled mcp extension is not validated", t, func() {
		_, err := loadConfiguration(false, `{"enable": false, "tools": {"allow": ["push_image"]}}`)
		So(err, ShouldBeNil)
	})
}
