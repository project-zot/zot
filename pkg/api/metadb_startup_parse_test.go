package api_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/log"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	ociutils "zotregistry.dev/zot/v2/pkg/test/oci-utils"
)

// metaDBParseController builds a controller over a local store already holding repo:tag1, with
// a retention policy so the controller initializes a metaDB and parses storage at startup.
func metaDBParseController(t *testing.T, mode string) *api.Controller {
	t.Helper()

	dir := t.TempDir()

	storeController := ociutils.GetDefaultStoreController(dir, log.NewTestLogger())
	require.NoError(t, WriteImageToFileSystem(CreateRandomImage(), "repo", "tag1", storeController))

	conf := config.New()
	conf.HTTP.Port = test.GetFreePort()
	conf.Storage.RootDirectory = dir
	conf.Storage.MetaDBStartupParse = mode
	conf.Storage.Retention = config.ImageRetention{
		Policies: []config.RetentionPolicy{{
			Repositories: []string{"**"},
			KeepTags:     []config.KeepTagsPolicy{{Patterns: []string{".*"}, MostRecentlyPushedCount: 10}},
		}},
	}

	return api.NewController(conf)
}

func TestMetaDBStartupParseBlockingIsCompleteAfterInit(t *testing.T) {
	for _, mode := range []string{"", config.MetaDBStartupParseBlocking} {
		ctlr := metaDBParseController(t, mode)
		require.NoError(t, ctlr.Init())

		status := ctlr.MetaDBParseStatus()
		require.NotNil(t, status)
		require.True(t, status.Ready(), "blocking parse must be complete when Init returns")

		repoMeta, err := ctlr.MetaDB.GetRepoMeta(context.Background(), "repo")
		require.NoError(t, err)
		require.Contains(t, repoMeta.Tags, "tag1")

		ctlr.Shutdown()
	}
}

func TestMetaDBStartupParseBackgroundCompletes(t *testing.T) {
	ctlr := metaDBParseController(t, config.MetaDBStartupParseBackground)
	require.NoError(t, ctlr.Init())

	status := ctlr.MetaDBParseStatus()
	require.NotNil(t, status)
	require.NotNil(t, ctlr.MetaDB, "metaDB is usable while the parse runs")

	select {
	case <-status.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("background parse never finished")
	}

	require.NoError(t, status.Err())
	require.True(t, status.Ready())

	repoMeta, err := ctlr.MetaDB.GetRepoMeta(context.Background(), "repo")
	require.NoError(t, err)
	require.Contains(t, repoMeta.Tags, "tag1")

	ctlr.Shutdown()
}

func TestMetaDBStartupParseBackgroundServesAndShutsDown(t *testing.T) {
	ctlr := metaDBParseController(t, config.MetaDBStartupParseBackground)

	manager := test.NewControllerManager(ctlr)
	manager.StartAndWait()

	status := ctlr.MetaDBParseStatus()
	require.NotNil(t, status)

	// Shutdown cancels the walk and waits for it before closing the metaDB.
	manager.StopServer()

	select {
	case <-status.Done():
	default:
		t.Fatal("Shutdown returned before the background parse stopped")
	}
}
