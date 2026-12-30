package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/gorilla/mux"
	godigest "github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	"zotregistry.dev/zot/v2/pkg/cluster"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/meta"
	"zotregistry.dev/zot/v2/pkg/meta/boltdb"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	"zotregistry.dev/zot/v2/pkg/storage/local"
)

type trackedReadCloser struct {
	io.Reader

	closed bool
}

func (t *trackedReadCloser) Close() error {
	t.closed = true

	return nil
}

func remoteOwnedRepoName(hashKey string, members []string, localIndex uint64) string {
	for i := range 256 {
		candidate := fmt.Sprintf("repo-%d", i)

		targetIdx, _ := cluster.ComputeTargetMember(hashKey, members, candidate)
		if targetIdx != localIndex {
			return candidate
		}
	}

	return ""
}

func deadLoopbackMember(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	So(err, ShouldBeNil)

	addr := listener.Addr().String()
	So(listener.Close(), ShouldBeNil)

	return addr
}

func TestClusterReadFallbackContext(t *testing.T) {
	Convey("isClusterReadFallback handles nil, unmarked, and marked contexts", t, func() {
		So(isClusterReadFallback(nil), ShouldBeFalse) //nolint:staticcheck // intentionally testing nil guard
		So(isClusterReadFallback(context.Background()), ShouldBeFalse)
		So(isClusterReadFallback(withClusterReadFallback(context.Background())), ShouldBeTrue)
	})
}

func TestClusterProxyOwnerNotServing(t *testing.T) {
	Convey("ownerNotServing classifies dial and DNS errors only while ctx is active", t, func() {
		ctx := context.Background()

		So(ownerNotServing(ctx, nil), ShouldBeFalse)

		dialErr := &url.Error{
			Op:  "Get",
			URL: "http://127.0.0.1:9999/v2/a/tags/list",
			Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
		}
		So(ownerNotServing(ctx, dialErr), ShouldBeTrue)

		dnsErr := &url.Error{
			Op:  "Get",
			URL: "http://zot-1.headless.svc:5000/v2/a/tags/list",
			Err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: &net.DNSError{Err: "no such host", Name: "zot-1.headless.svc", IsNotFound: true},
			},
		}
		So(ownerNotServing(ctx, dnsErr), ShouldBeTrue)

		bareDNS := &net.DNSError{Err: "no such host", Name: "zot-1.headless.svc", IsNotFound: true}
		So(ownerNotServing(ctx, bareDNS), ShouldBeTrue)

		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		So(ownerNotServing(canceledCtx, dialErr), ShouldBeFalse)
		So(ownerNotServing(canceledCtx, dnsErr), ShouldBeFalse)

		readErr := &url.Error{
			Op:  "Get",
			URL: "http://127.0.0.1:9999/v2/a/tags/list",
			Err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET},
		}
		So(ownerNotServing(ctx, readErr), ShouldBeFalse)

		eofErr := &url.Error{
			Op:  "Get",
			URL: "http://127.0.0.1:9999/v2/a/tags/list",
			Err: io.EOF,
		}
		So(ownerNotServing(ctx, eofErr), ShouldBeFalse)

		tlsErr := &url.Error{
			Op:  "Get",
			URL: "https://127.0.0.1:9999/v2/a/tags/list",
			Err: x509.UnknownAuthorityError{},
		}
		So(ownerNotServing(ctx, tlsErr), ShouldBeFalse)

		So(ownerNotServing(ctx, errors.New("generic failure")), ShouldBeFalse) //nolint:err113
	})
}

func TestClusterProxyIsReadFallbackEligible(t *testing.T) {
	Convey("isReadFallbackEligible permits only non-upload GET/HEAD dist-spec reads", t, func() {
		eligible := []struct {
			method string
			path   string
			name   string
		}{
			{http.MethodGet, "/v2/app/tags/list", "app"},
			{http.MethodHead, "/v2/app/manifests/v1", "app"},
			{http.MethodGet, "/v2/app/manifests/v1", "app"},
			{http.MethodHead, "/v2/app/blobs/sha256:abc", "app"},
			{http.MethodGet, "/v2/app/blobs/sha256:abc", "app"},
			{http.MethodGet, "/v2/app/referrers/sha256:abc", "app"},
			// A repository whose own name contains "blobs/uploads" is still eligible for non-upload routes.
			{http.MethodGet, "/v2/foo/blobs/uploads/tags/list", "foo/blobs/uploads"},
		}

		for _, tc := range eligible {
			req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil)
			So(isReadFallbackEligible(req, tc.name, map[string]string{"name": tc.name}), ShouldBeTrue)
		}

		ineligible := []struct {
			method string
			path   string
			name   string
			vars   map[string]string
		}{
			{http.MethodGet, "/v2/app/blobs/uploads/1234", "app", map[string]string{"name": "app", "session_id": "1234"}},
			{http.MethodGet, "/v2/app/blobs/uploads/1234", "app", map[string]string{"name": "app"}},
			{http.MethodOptions, "/v2/app/tags/list", "app", map[string]string{"name": "app"}},
			{http.MethodPut, "/v2/app/manifests/v1", "app", map[string]string{"name": "app"}},
			{http.MethodPost, "/v2/app/blobs/uploads/", "app", map[string]string{"name": "app"}},
			{http.MethodPatch, "/v2/app/blobs/uploads/1234", "app", map[string]string{"name": "app", "session_id": "1234"}},
			{http.MethodDelete, "/v2/app/manifests/v1", "app", map[string]string{"name": "app"}},
		}

		for _, tc := range ineligible {
			req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil)
			So(isReadFallbackEligible(req, tc.name, tc.vars), ShouldBeFalse)
		}
	})
}

func TestClusterProxyReadFallback(t *testing.T) {
	Convey("ClusterProxy readFallback behavior", t, func() {
		deadMember := deadLoopbackMember(t)
		hashKey := "loremipsumdolors"
		members := []string{"127.0.0.1:9000", deadMember}
		name := remoteOwnedRepoName(hashKey, members, 0)
		So(name, ShouldNotBeEmpty)

		newController := func(readFallback bool, targetMembers []string) *Controller {
			conf := config.New()
			conf.Cluster = &config.ClusterConfig{
				Members:      targetMembers,
				HashKey:      hashKey,
				ReadFallback: readFallback,
				Proxy: &config.ClusterRequestProxyConfig{
					LocalMemberClusterSocketIndex: 0,
				},
			}

			return &Controller{Config: conf, Log: zlog.NewTestLogger()}
		}

		Convey("falls back locally with fallback context marker on GET/HEAD when owner refuses connections", func() {
			ctrlr := newController(true, members)

			for _, tc := range []struct {
				method string
				path   string
			}{
				{http.MethodGet, "/v2/" + name + "/tags/list"},
				{http.MethodHead, "/v2/" + name + "/manifests/v1"},
				{http.MethodGet, "/v2/" + name + "/manifests/v1"},
				{http.MethodHead, "/v2/" + name + "/blobs/sha256:abc"},
				{http.MethodGet, "/v2/" + name + "/blobs/sha256:abc"},
				{http.MethodGet, "/v2/" + name + "/referrers/sha256:abc"},
			} {
				handlerCalled := false
				sawFallbackMarker := false

				handler := ClusterProxy(ctrlr)(func(response http.ResponseWriter, request *http.Request) {
					handlerCalled = true
					sawFallbackMarker = isClusterReadFallback(request.Context())
					response.WriteHeader(http.StatusOK)
				})

				req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil)
				req = mux.SetURLVars(req, map[string]string{"name": name})
				resp := httptest.NewRecorder()

				handler(resp, req)

				So(resp.Code, ShouldEqual, http.StatusOK)
				So(handlerCalled, ShouldBeTrue)
				So(sawFallbackMarker, ShouldBeTrue)
			}
		})

		Convey("preserves incoming GET and HEAD bodies, URL and headers on fallback", func() {
			ctrlr := newController(true, members)

			for _, method := range []string{http.MethodGet, http.MethodHead} {
				payload := "probe-body"
				body := &trackedReadCloser{Reader: strings.NewReader(payload)}

				var gotBody string
				var gotClosed bool
				var gotPath string
				var gotCustomHeader string

				handler := ClusterProxy(ctrlr)(func(response http.ResponseWriter, request *http.Request) {
					gotClosed = body.closed
					gotPath = request.URL.Path
					gotCustomHeader = request.Header.Get("X-Client-Check")

					data, err := io.ReadAll(request.Body)
					So(err, ShouldBeNil)

					gotBody = string(data)
					response.WriteHeader(http.StatusOK)
				})

				reqPath := "/v2/" + name + "/manifests/v1"
				req := httptest.NewRequestWithContext(context.Background(), method, reqPath, body)
				req.Header.Set("X-Client-Check", "keep")
				req = mux.SetURLVars(req, map[string]string{"name": name})
				resp := httptest.NewRecorder()

				handler(resp, req)

				So(resp.Code, ShouldEqual, http.StatusOK)
				So(gotClosed, ShouldBeFalse)
				So(gotBody, ShouldEqual, payload)
				So(gotPath, ShouldEqual, reqPath)
				So(gotCustomHeader, ShouldEqual, "keep")
			}
		})

		Convey("does not fall back for writes, OPTIONS, upload session GET, or looped requests", func() {
			ctrlr := newController(true, members)

			for _, tc := range []struct {
				method     string
				path       string
				vars       map[string]string
				hopHeader  string
				wantStatus int
			}{
				{http.MethodPut, "/v2/" + name + "/manifests/v1", map[string]string{"name": name}, "", http.StatusInternalServerError},
				{http.MethodPost, "/v2/" + name + "/blobs/uploads/", map[string]string{"name": name}, "", http.StatusInternalServerError},
				{http.MethodPatch, "/v2/" + name + "/blobs/uploads/u1", map[string]string{"name": name, "session_id": "u1"}, "", http.StatusInternalServerError},
				{http.MethodDelete, "/v2/" + name + "/manifests/v1", map[string]string{"name": name}, "", http.StatusInternalServerError},
				{http.MethodOptions, "/v2/" + name + "/tags/list", map[string]string{"name": name}, "", http.StatusInternalServerError},
				{http.MethodGet, "/v2/" + name + "/blobs/uploads/u1", map[string]string{"name": name, "session_id": "u1"}, "", http.StatusInternalServerError},
				{http.MethodGet, "/v2/" + name + "/tags/list", map[string]string{"name": name}, "1", http.StatusLoopDetected},
			} {
				handlerCalled := false
				handler := ClusterProxy(ctrlr)(func(response http.ResponseWriter, request *http.Request) {
					handlerCalled = true
					response.WriteHeader(http.StatusOK)
				})

				req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil)
				req = mux.SetURLVars(req, tc.vars)

				if tc.hopHeader != "" {
					req.Header.Set(constants.ScaleOutHopCountHeader, tc.hopHeader)
				}

				resp := httptest.NewRecorder()
				handler(resp, req)

				So(resp.Code, ShouldEqual, tc.wantStatus)
				So(handlerCalled, ShouldBeFalse)
			}
		})

		Convey("does not fall back when ReadFallback is false (default)", func() {
			ctrlr := newController(false, members)
			handlerCalled := false
			handler := ClusterProxy(ctrlr)(func(response http.ResponseWriter, request *http.Request) {
				handlerCalled = true
				response.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v2/"+name+"/tags/list", nil)
			req = mux.SetURLVars(req, map[string]string{"name": name})
			resp := httptest.NewRecorder()

			handler(resp, req)

			So(resp.Code, ShouldEqual, http.StatusInternalServerError)
			So(handlerCalled, ShouldBeFalse)
		})

		Convey("does not fall back when a live owner returns 503 or drops the connection after accepting", func() {
			Convey("live owner 503 is proxied as-is", func() {
				owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusServiceUnavailable)
				}))
				defer owner.Close()

				ownerURL, err := url.Parse(owner.URL)
				So(err, ShouldBeNil)

				liveMembers := []string{"127.0.0.1:9000", ownerURL.Host}
				liveRepo := remoteOwnedRepoName(hashKey, liveMembers, 0)
				So(liveRepo, ShouldNotBeEmpty)

				ctrlr := newController(true, liveMembers)
				handlerCalled := false
				handler := ClusterProxy(ctrlr)(func(response http.ResponseWriter, _ *http.Request) {
					handlerCalled = true
					response.WriteHeader(http.StatusOK)
				})

				req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v2/"+liveRepo+"/manifests/v1", nil)
				req = mux.SetURLVars(req, map[string]string{"name": liveRepo})
				resp := httptest.NewRecorder()

				handler(resp, req)

				So(resp.Code, ShouldEqual, http.StatusServiceUnavailable)
				So(handlerCalled, ShouldBeFalse)
			})

			Convey("live owner that accepts TCP and closes without writing returns 500 without fallback", func() {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				So(err, ShouldBeNil)
				defer listener.Close()

				go func() {
					conn, acceptErr := listener.Accept()
					if acceptErr == nil {
						_ = conn.Close()
					}
				}()

				liveMembers := []string{"127.0.0.1:9000", listener.Addr().String()}
				liveRepo := remoteOwnedRepoName(hashKey, liveMembers, 0)
				So(liveRepo, ShouldNotBeEmpty)

				ctrlr := newController(true, liveMembers)
				handlerCalled := false
				handler := ClusterProxy(ctrlr)(func(response http.ResponseWriter, _ *http.Request) {
					handlerCalled = true
					response.WriteHeader(http.StatusOK)
				})

				req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v2/"+liveRepo+"/manifests/v1", nil)
				req = mux.SetURLVars(req, map[string]string{"name": liveRepo})
				resp := httptest.NewRecorder()

				handler(resp, req)

				So(resp.Code, ShouldEqual, http.StatusInternalServerError)
				So(strings.TrimSpace(resp.Body.String()), ShouldEqual, "failed to proxy the request")
				So(handlerCalled, ShouldBeFalse)
			})

			Convey("live owner 302 and 307 redirects to an unreachable target return 500 without fallback", func() {
				for _, tc := range []struct {
					status int
					body   string
				}{
					{http.StatusFound, ""},
					{http.StatusTemporaryRedirect, ""},
					{http.StatusFound, "probe-body"},
				} {
					ownerHits := 0
					owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						ownerHits++
						_, _ = io.Copy(io.Discard, r.Body)
						http.Redirect(w, r, "http://"+deadMember+"/object", tc.status)
					}))

					ownerURL, err := url.Parse(owner.URL)
					So(err, ShouldBeNil)

					liveMembers := []string{"127.0.0.1:9000", ownerURL.Host}
					liveRepo := remoteOwnedRepoName(hashKey, liveMembers, 0)
					So(liveRepo, ShouldNotBeEmpty)

					ctrlr := newController(true, liveMembers)
					handlerCalled := false
					handler := ClusterProxy(ctrlr)(func(response http.ResponseWriter, _ *http.Request) {
						handlerCalled = true
						response.WriteHeader(http.StatusOK)
					})

					var reqBody io.Reader
					if tc.body != "" {
						reqBody = strings.NewReader(tc.body)
					}

					req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v2/"+liveRepo+"/blobs/sha256:abc", reqBody)
					req = mux.SetURLVars(req, map[string]string{"name": liveRepo})
					resp := httptest.NewRecorder()

					handler(resp, req)
					owner.Close()

					So(ownerHits, ShouldEqual, 1)
					So(resp.Code, ShouldEqual, http.StatusInternalServerError)
					So(strings.TrimSpace(resp.Body.String()), ShouldEqual, "failed to proxy the request")
					So(handlerCalled, ShouldBeFalse)
				}
			})
		})
	})
}

func TestClusterReadFallbackSkipsSideEffectsAndServesSharedStore(t *testing.T) {
	Convey("Read fallback serves dist-spec reads from shared storage without read-side writes", t, func() {
		dir := t.TempDir()
		log := zlog.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		cacheDriver, err := cache.NewBoltDBCache(cache.BoltDBDriverParameters{
			RootDir: dir,
			Name:    "cache",
		}, log)
		So(err, ShouldBeNil)

		imgStore := local.NewImageStore(dir, true, true, log, metrics, nil, cacheDriver, nil, nil)
		storeController := storage.StoreController{DefaultStore: imgStore}

		boltParams := boltdb.DBParameters{RootDir: dir}
		boltDriver, err := boltdb.GetBoltDriver(boltParams)
		So(err, ShouldBeNil)
		metaDB, err := boltdb.New(boltDriver, log)
		So(err, ShouldBeNil)

		deadMember := deadLoopbackMember(t)
		hashKey := "loremipsumdolors"
		members := []string{"127.0.0.1:9000", deadMember}
		repo := remoteOwnedRepoName(hashKey, members, 0)
		So(repo, ShouldNotBeEmpty)

		ctx := context.Background()

		// Push a valid image into shared storage under the remote-owned repo.
		configBytes := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
		configDigest := godigest.FromBytes(configBytes)
		_, _, err = imgStore.FullBlobUpload(ctx, repo, strings.NewReader(string(configBytes)), configDigest)
		So(err, ShouldBeNil)

		layerBytes := []byte("fallback-layer-payload-0123456789")
		layerDigest := godigest.FromBytes(layerBytes)
		_, _, err = imgStore.FullBlobUpload(ctx, repo, strings.NewReader(string(layerBytes)), layerDigest)
		So(err, ShouldBeNil)

		manifestObj := ispec.Manifest{
			Versioned: specs.Versioned{SchemaVersion: 2},
			MediaType: ispec.MediaTypeImageManifest,
			Config: ispec.Descriptor{
				MediaType: ispec.MediaTypeImageConfig,
				Digest:    configDigest,
				Size:      int64(len(configBytes)),
			},
			Layers: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageLayer,
					Digest:    layerDigest,
					Size:      int64(len(layerBytes)),
				},
			},
		}
		manifestBytes, err := json.Marshal(manifestObj)
		So(err, ShouldBeNil)

		manifestDigest, _, err := imgStore.PutImageManifest(ctx, repo, "v1", ispec.MediaTypeImageManifest, manifestBytes, nil)
		So(err, ShouldBeNil)

		// Seed MetaDB so download stats can be observed.
		err = meta.OnUpdateManifest(ctx, repo, "v1", ispec.MediaTypeImageManifest, manifestDigest,
			manifestBytes, storeController, metaDB, log)
		So(err, ShouldBeNil)

		// Push a second blob into a different repo so it is in the dedupe cache but NOT in `repo`.
		otherBlob := []byte("cached-only-in-other-repo")
		otherDigest := godigest.FromBytes(otherBlob)
		_, _, err = imgStore.FullBlobUpload(ctx, "other-repo", strings.NewReader(string(otherBlob)), otherDigest)
		So(err, ShouldBeNil)

		conf := config.New()
		conf.HTTP.Port = "9000"
		conf.Storage.RootDirectory = dir
		conf.Storage.Dedupe = true
		conf.Storage.HydrateBlobOnRead = true
		conf.Cluster = &config.ClusterConfig{
			Members:      members,
			HashKey:      hashKey,
			ReadFallback: true,
		}

		ctlr := NewController(conf)
		ctlr.Log = log
		ctlr.Metrics = metrics
		ctlr.StoreController = storeController
		ctlr.MetaDB = metaDB
		ctlr.Router = mux.NewRouter()
		rh := NewRouteHandler(ctlr)
		rh.SetupRoutes()

		// 1. GET manifest falls back and serves 200 without incrementing MetaDB download count.
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v2/"+repo+"/manifests/v1", nil)
		resp := httptest.NewRecorder()
		ctlr.Router.ServeHTTP(resp, req)
		So(resp.Code, ShouldEqual, http.StatusOK)
		So(resp.Header().Get(constants.DistContentDigestKey), ShouldEqual, manifestDigest.String())

		repoMeta, err := metaDB.GetRepoMeta(context.Background(), repo)
		So(err, ShouldBeNil)
		So(repoMeta.Statistics[manifestDigest.String()].DownloadCount, ShouldEqual, 0)

		// 2. HEAD manifest, GET tags, GET/HEAD blob, ranged GET blob, and GET referrers all succeed.
		for _, tc := range []struct {
			method string
			path   string
			hdr    map[string]string
			status int
		}{
			{http.MethodHead, "/v2/" + repo + "/manifests/v1", nil, http.StatusOK},
			{http.MethodGet, "/v2/" + repo + "/tags/list", nil, http.StatusOK},
			{http.MethodHead, "/v2/" + repo + "/blobs/" + layerDigest.String(), nil, http.StatusOK},
			{http.MethodGet, "/v2/" + repo + "/blobs/" + layerDigest.String(), nil, http.StatusOK},
			{http.MethodGet, "/v2/" + repo + "/blobs/" + layerDigest.String(), map[string]string{"Range": "bytes=0-7"}, http.StatusPartialContent},
			{http.MethodGet, "/v2/" + repo + "/referrers/" + manifestDigest.String(), nil, http.StatusOK},
		} {
			r := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil)
			for k, v := range tc.hdr {
				r.Header.Set(k, v)
			}

			w := httptest.NewRecorder()
			ctlr.Router.ServeHTTP(w, r)
			So(w.Code, ShouldEqual, tc.status)
		}

		// 3. HEAD blob for a digest cached only in another repo must NOT hydrate during fallback (404).
		req = httptest.NewRequestWithContext(context.Background(), http.MethodHead, "/v2/"+repo+"/blobs/"+otherDigest.String(), nil)
		resp = httptest.NewRecorder()
		ctlr.Router.ServeHTTP(resp, req)
		So(resp.Code, ShouldEqual, http.StatusNotFound)

		// Confirm the blob was not hard-linked into `repo`.
		ok, _, _, err := imgStore.StatBlob(repo, otherDigest)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeTrue)
		So(ok, ShouldBeFalse)

		// 4. Write routes still fail with 500 when the owner is unreachable.
		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodPut, "/v2/" + repo + "/manifests/v2"},
			{http.MethodPost, "/v2/" + repo + "/blobs/uploads/"},
			{http.MethodDelete, "/v2/" + repo + "/manifests/v1"},
		} {
			r := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil)
			w := httptest.NewRecorder()
			ctlr.Router.ServeHTTP(w, r)
			So(w.Code, ShouldEqual, http.StatusInternalServerError)
		}
	})
}
