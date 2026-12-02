package api

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	stypes "zotregistry.dev/zot/v2/pkg/storage/types"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	ociutils "zotregistry.dev/zot/v2/pkg/test/oci-utils"
)

// gatedStatStore holds every StatIndex until release is closed, so the
// background parse stays in flight.
type gatedStatStore struct {
	stypes.ImageStore

	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
}

func (s *gatedStatStore) StatIndex(repo string) (bool, int64, time.Time, error) {
	s.enteredOnce.Do(func() { close(s.entered) })
	<-s.release

	return s.ImageStore.StatIndex(repo)
}

func TestMetaDBStartupParseBackgroundServesWhileParsing(t *testing.T) {
	gate := &gatedStatStore{entered: make(chan struct{}), release: make(chan struct{})}

	var releaseOnce sync.Once

	releaseGate := func() { releaseOnce.Do(func() { close(gate.release) }) }
	t.Cleanup(releaseGate)

	origStore := backgroundParseStore
	backgroundParseStore = func(sc storage.StoreController) storage.StoreController {
		gate.ImageStore = sc.DefaultStore
		sc.DefaultStore = gate

		return sc
	}

	t.Cleanup(func() { backgroundParseStore = origStore })

	dir := t.TempDir()

	image := CreateRandomImage()
	storeController := ociutils.GetDefaultStoreController(dir, log.NewTestLogger())
	require.NoError(t, WriteImageToFileSystem(image, "repo", "tag1", storeController))

	conf := config.New()
	conf.HTTP.Port = "0"
	conf.Storage.RootDirectory = dir
	conf.Storage.MetaDBStartupParse = config.MetaDBStartupParseBackground
	conf.Storage.Retention = config.ImageRetention{
		Policies: []config.RetentionPolicy{{
			Repositories: []string{"**"},
			KeepTags:     []config.KeepTagsPolicy{{Patterns: []string{".*"}, MostRecentlyPushedCount: 10}},
		}},
	}

	ctlr := NewController(conf)
	manager := test.NewControllerManager(ctlr)
	baseURL := manager.StartAndWait()

	select {
	case <-gate.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("background parse never reached storage")
	}

	status := ctlr.MetaDBParseStatus()
	require.NotNil(t, status)
	require.False(t, status.Ready(), "parse is held in flight")

	// Requests are served while the walk is held.
	for _, path := range []string{"/v2/", "/v2/repo/manifests/tag1"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+path, nil)
		require.NoError(t, err)

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusOK, resp.StatusCode, path)
	}

	require.False(t, status.Ready(), "parse is still held in flight")

	// Shutdown cancels the walk but must wait for the held worker before it
	// closes the metaDB.
	shutdownDone := make(chan struct{})

	go func() {
		defer close(shutdownDone)

		manager.StopServer()
	}()

	select {
	case <-shutdownDone:
		t.Fatal("Shutdown returned while a parse worker was still running")
	case <-time.After(300 * time.Millisecond):
	}

	select {
	case <-status.Done():
		t.Fatal("parse finished while its worker was still held")
	default:
	}

	releaseGate()

	select {
	case <-shutdownDone:
	case <-time.After(30 * time.Second):
		t.Fatal("Shutdown never returned after the parse worker was released")
	}

	select {
	case <-status.Done():
	default:
		t.Fatal("Shutdown returned before the background parse stopped")
	}

	require.ErrorIs(t, status.Err(), context.Canceled)
	require.False(t, status.Ready())
}
