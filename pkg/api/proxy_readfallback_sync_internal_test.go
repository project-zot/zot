//go:build sync

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	godigest "github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	syncconf "zotregistry.dev/zot/v2/pkg/extensions/config/sync"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/extensions/sync"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/local"
)

type spyStreamManager struct {
	sync.StreamManager

	hasStreamsCalls int
}

func (s *spyStreamManager) HasStreamsForRepo(_ string) bool {
	s.hasStreamsCalls++

	return true
}

func TestClusterReadFallbackSkipsSyncAndStreams(t *testing.T) {
	Convey("Read fallback skips on-demand sync, referrer sync, and stream cache lookups", t, func() {
		dir := t.TempDir()
		log := zlog.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		imgStore := local.NewImageStore(dir, false, false, log, metrics, nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imgStore}

		deadMember := deadLoopbackMember(t)
		hashKey := "loremipsumdolors"
		members := []string{"127.0.0.1:9000", deadMember}
		repo := remoteOwnedRepoName(hashKey, members, 0)
		So(repo, ShouldNotBeEmpty)

		ctx := context.Background()

		configBytes := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
		configDigest := godigest.FromBytes(configBytes)
		_, _, err := imgStore.FullBlobUpload(ctx, repo, strings.NewReader(string(configBytes)), configDigest)
		So(err, ShouldBeNil)

		manifestObj := ispec.Manifest{
			Versioned: specs.Versioned{SchemaVersion: 2},
			MediaType: ispec.MediaTypeImageManifest,
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    configDigest,
				Size:      int64(len(configBytes)),
			},
			Layers: []ispec.Descriptor{},
		}
		manifestBytes, err := json.Marshal(manifestObj)
		So(err, ShouldBeNil)

		manifestDigest, _, err := imgStore.PutImageManifest(ctx, repo, "v1", ispec.MediaTypeImageManifest, manifestBytes, nil)
		So(err, ShouldBeNil)

		syncReferrersCalls := 0
		queueImageCalls := 0
		streamSpy := &spyStreamManager{}

		onDemand := &onDemandInBackgroundMock{
			streaming:     true,
			streamManager: streamSpy,
			queueImageFn: func(context.Context, string, string) {
				queueImageCalls++
			},
			syncReferrersFn: func(context.Context, string, string, []string) error {
				syncReferrersCalls++

				return nil
			},
		}

		syncEnabled := true
		conf := config.New()
		conf.HTTP.Port = "9000"
		conf.Storage.RootDirectory = dir
		conf.Extensions = &extconf.ExtensionConfig{
			Sync: &syncconf.Config{
				Enable: &syncEnabled,
			},
		}
		conf.Cluster = &config.ClusterConfig{
			Members:      members,
			HashKey:      hashKey,
			ReadFallback: true,
		}

		ctlr := NewController(conf)
		ctlr.Log = log
		ctlr.Metrics = metrics
		ctlr.StoreController = storeController
		ctlr.SyncOnDemand = onDemand
		ctlr.Router = mux.NewRouter()
		rh := NewRouteHandler(ctlr)
		rh.SetupRoutes()

		// Cached manifest GET/HEAD succeed locally without invoking SyncOnDemand.
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			req := httptest.NewRequestWithContext(context.Background(), method, "/v2/"+repo+"/manifests/v1", nil)
			resp := httptest.NewRecorder()
			ctlr.Router.ServeHTTP(resp, req)
			So(resp.Code, ShouldEqual, http.StatusOK)
		}

		// Missing manifest returns 404 without invoking SyncOnDemand or queuing a background sync.
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v2/"+repo+"/manifests/missing", nil)
		resp := httptest.NewRecorder()
		ctlr.Router.ServeHTTP(resp, req)
		So(resp.Code, ShouldEqual, http.StatusNotFound)

		// Referrers GET returns local referrers without calling SyncReferrers.
		req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v2/"+repo+"/referrers/"+manifestDigest.String(), nil)
		resp = httptest.NewRecorder()
		ctlr.Router.ServeHTTP(resp, req)
		So(resp.Code, ShouldEqual, http.StatusOK)

		// Cached blob HEAD and GET skip the stream manager.
		for _, method := range []string{http.MethodHead, http.MethodGet} {
			req = httptest.NewRequestWithContext(context.Background(), method, "/v2/"+repo+"/blobs/"+configDigest.String(), nil)
			resp = httptest.NewRecorder()
			ctlr.Router.ServeHTTP(resp, req)
			So(resp.Code, ShouldEqual, http.StatusOK)
		}

		// Missing blob HEAD and GET return 404 and skip the stream manager.
		missingDigest := godigest.FromString("not-in-store")
		for _, method := range []string{http.MethodHead, http.MethodGet} {
			req = httptest.NewRequestWithContext(context.Background(), method, "/v2/"+repo+"/blobs/"+missingDigest.String(), nil)
			resp = httptest.NewRecorder()
			ctlr.Router.ServeHTTP(resp, req)
			So(resp.Code, ShouldEqual, http.StatusNotFound)
		}

		So(onDemand.syncImageCalls, ShouldEqual, 0)
		So(onDemand.fetchForStreamCalls, ShouldEqual, 0)
		So(queueImageCalls, ShouldEqual, 0)
		So(syncReferrersCalls, ShouldEqual, 0)
		So(streamSpy.hasStreamsCalls, ShouldEqual, 0)
	})
}
