//go:build sync

package sync

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/regclient/regclient"
	regconfig "github.com/regclient/regclient/config"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"
	. "github.com/smartystreets/goconvey/convey"
	"golang.org/x/sync/singleflight"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/extensions/config"
	syncconf "zotregistry.dev/zot/v2/pkg/extensions/config/sync"
	"zotregistry.dev/zot/v2/pkg/extensions/lint"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	syncConstants "zotregistry.dev/zot/v2/pkg/extensions/sync/constants"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

// basicAuthUpstream is a minimal registry behind HTTP basic auth, for tests. It answers
// /v2/ and /v2/_catalog to a single username and password, returns 404 for any other
// path, and records the credentials of every request. The password can be changed while
// the server is running.
type basicAuthUpstream struct {
	mu        sync.Mutex
	username  string
	password  string
	presented []string
	// catalog is the body returned for /v2/_catalog to a request with valid credentials.
	catalog string
	// anonymousCatalog is the body returned for /v2/_catalog to a request with other
	// credentials. When it is empty, the request is challenged like any other one that
	// does not authenticate.
	anonymousCatalog string
}

// newBasicAuthUpstream returns an upstream that accepts username and password and serves
// an empty catalog. Set the catalog fields before calling start.
func newBasicAuthUpstream(username, password string) *basicAuthUpstream {
	return &basicAuthUpstream{
		username: username,
		password: password,
		catalog:  `{"repositories":[]}`,
	}
}

// start serves the upstream on a new httptest server, which is closed when the test
// ends, and returns its host:port, which is also the key of its credentials file entry.
func (upstream *basicAuthUpstream) start(t *testing.T) string {
	t.Helper()

	server := httptest.NewServer(upstream)
	t.Cleanup(server.Close)

	return strings.TrimPrefix(server.URL, "http://")
}

// setPassword changes the only password the upstream accepts.
func (upstream *basicAuthUpstream) setPassword(password string) {
	upstream.mu.Lock()
	defer upstream.mu.Unlock()

	upstream.password = password
}

// lastPresented returns the "username:password" of the most recent request.
func (upstream *basicAuthUpstream) lastPresented() string {
	upstream.mu.Lock()
	defer upstream.mu.Unlock()

	if len(upstream.presented) == 0 {
		return ""
	}

	return upstream.presented[len(upstream.presented)-1]
}

func (upstream *basicAuthUpstream) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	username, password, _ := request.BasicAuth()

	upstream.mu.Lock()
	upstream.presented = append(upstream.presented, username+":"+password)
	authenticated := username == upstream.username && password == upstream.password
	catalog, anonymousCatalog := upstream.catalog, upstream.anonymousCatalog
	upstream.mu.Unlock()

	switch request.URL.Path {
	case "/v2/", "/v2":
		if authenticated {
			response.WriteHeader(http.StatusOK)

			return
		}
	case "/v2/_catalog":
		// A registry may answer unauthenticated requests with a catalog of its own.
		if authenticated || anonymousCatalog != "" {
			response.Header().Set("Content-Type", "application/json")

			if authenticated {
				_, _ = response.Write([]byte(catalog))
			} else {
				_, _ = response.Write([]byte(anonymousCatalog))
			}

			return
		}
	default:
		http.NotFound(response, request)

		return
	}

	response.Header().Set("WWW-Authenticate", `Basic realm="zot"`)
	http.Error(response, "authentication required", http.StatusUnauthorized)
}

func TestService(t *testing.T) {
	Convey("GetRepositories primes auth before listing the catalog", t, func() {
		const username = "sync-user"
		const password = "sync-pass"

		upstream := newBasicAuthUpstream(username, password)
		upstream.catalog = `{"repositories":["private/repo"]}`
		// A request without valid credentials is answered with a different catalog.
		upstream.anonymousCatalog = `{"repositories":["library/alpine"]}`
		host := upstream.start(t)

		credentials := syncconf.CredentialsFile{
			host: {
				Username: username,
				Password: password,
			},
		}
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://" + host},
		}

		client, hosts, err := newClient(conf, credentials, log.NewTestLogger())
		So(err, ShouldBeNil)

		remote := NewRemoteRegistry(client, hosts, log.NewTestLogger())
		repositories, err := remote.GetRepositories(context.Background())
		So(err, ShouldBeNil)
		So(repositories, ShouldResemble, []string{"private/repo"})
	})

	Convey("GetRepositories continues when the initial ping fails", t, func() {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/", "/v2":
				http.Error(w, "temporary ping failure", http.StatusInternalServerError)
			case "/v2/_catalog":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"repositories":["library/alpine"]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		conf := syncconf.RegistryConfig{
			URLs: []string{server.URL},
		}

		client, hosts, err := newClient(conf, nil, log.NewTestLogger())
		So(err, ShouldBeNil)

		remote := NewRemoteRegistry(client, hosts, log.NewTestLogger())
		repositories, err := remote.GetRepositories(context.Background())
		So(err, ShouldBeNil)
		So(repositories, ShouldResemble, []string{"library/alpine"})
	})

	Convey("GetRepositories returns host parsing errors", t, func() {
		remote := &RemoteRegistry{
			client: regclient.New(),
			hosts: []regconfig.Host{
				{
					Name:     "bad-host",
					Hostname: "http://bad host",
				},
			},
			primaryHost: "http://bad host",
			log:         log.NewTestLogger(),
		}

		repositories, err := remote.GetRepositories(context.Background())
		So(err, ShouldNotBeNil)
		So(repositories, ShouldBeEmpty)
	})

	Convey("trigger fetch tags error", t, func() {
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		err = service.SyncRepo(context.Background(), "repo")
		So(err, ShouldNotBeNil)
	})

	Convey("test context cancellation in SyncRepo without mock", t, func() {
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		// Create a context that's already cancelled
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Cancel immediately

		err = service.SyncRepo(ctx, "repo")
		So(err, ShouldNotBeNil)
		// This will fail at getTags before reaching the cancellation check
	})

	Convey("test context cancellation in SyncRepo with mock", t, func() {
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		// Create a mock remote that returns tags so we can reach the loop
		mockRemote := &mocks.SyncRemoteMock{
			GetTagsFn: func(ctx context.Context, repo string) ([]string, error) {
				return []string{"tag1", "tag2", "tag3"}, nil
			},
		}
		service.remote = mockRemote

		// Create a context that's already cancelled
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Cancel immediately

		err = service.SyncRepo(ctx, "repo")
		So(err, ShouldNotBeNil)
		So(errors.Is(err, context.Canceled), ShouldBeTrue)
	})

	Convey("test SyncReferrers ReferrerList error", t, func() {
		// SyncReferrers is the on-demand API; it calls syncReferrers(..., recursive=false)
		// so only direct referrers are synced (no referrers-of-referrers).
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		// Create a minimal mock remote that only returns tags
		mockRemote := &mocks.SyncRemoteMock{
			GetTagsFn: func(ctx context.Context, repo string) ([]string, error) {
				return []string{"tag1"}, nil
			},
		}
		service.remote = mockRemote

		// Set rc to nil to force a panic at ReferrerList call
		service.rc = nil

		// Use defer to catch the panic - this confirms we reached the ReferrerList call
		var panicOccurred bool
		defer func() {
			if r := recover(); r != nil {
				panicOccurred = true
				t.Logf("SyncReferrers panic (expected): %v", r)
			}
		}()

		ctx := context.Background()
		err = service.SyncReferrers(ctx, "repo", "tag1", []string{"signature"})

		// We expect a panic when rc is nil, which confirms we reached the ReferrerList call
		So(panicOccurred, ShouldBeTrue)
	})

	Convey("test syncImage commits when image already synced", t, func() {
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		digestRef := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

		mockRemote := &mocks.SyncRemoteMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New("mock-registry/" + repo + "@" + tag)
			},
			HeadManifestFn: func(ctx context.Context, repo, tag string) (godigest.Digest, string, error) {
				return godigest.Digest(digestRef), ispec.MediaTypeImageManifest, nil
			},
		}
		service.remote = mockRemote

		commitAllCalled := false

		// Mock destination returns CanSkipImage=true (already synced)
		mockDest := &mocks.SyncDestinationMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New("local/" + repo + "@" + tag)
			},
			CanSkipImageFn: func(repo string, tag string, digest godigest.Digest) (bool, error) {
				return true, nil
			},
			CommitAllFn: func(repo string, imageReference ref.Ref) error {
				commitAllCalled = true
				return nil
			},
			CleanupImageFn: func(imageReference ref.Ref, repo string) error {
				return nil
			},
		}
		service.destination = mockDest

		ctx := context.Background()
		err = service.syncImage(ctx, "localrepo", "remoterepo", digestRef, []string{}, syncImageOptions{
			WithReferrers: false,
			Strategy:      copySparseIndex,
		})

		So(err, ShouldBeNil)
		So(commitAllCalled, ShouldBeTrue)
	})

	Convey("test ensureImage flight key separates feeding and non-feeding syncs", t, func() {
		digest := godigest.FromString("child")
		opts := syncImageOptions{
			Strategy:         copySparseIndex,
			SkipOnlySigned:   true,
			TagContentDigest: digest,
		}
		feeding := opts
		feeding.FeedStreams = true

		// A stream sync must not join a non-feeding flight: nothing would feed its streams.
		So(imageFlightKey("repo", "repo", digest.String(), feeding), ShouldNotEqual,
			imageFlightKey("repo", "repo", digest.String(), opts))

		// MediaType only skips a HeadManifest and does not split flights.
		withMediaType := opts
		withMediaType.MediaType = ispec.MediaTypeImageManifest
		So(imageFlightKey("repo", "repo", digest.String(), withMediaType), ShouldEqual,
			imageFlightKey("repo", "repo", digest.String(), opts))
	})

	Convey("test syncImage rejects docker media without docker2s2", t, func() {
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		digestRef := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

		mockRemote := &mocks.SyncRemoteMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New("mock-registry/" + repo + "@" + tag)
			},
			HeadManifestFn: func(ctx context.Context, repo, tag string) (godigest.Digest, string, error) {
				return godigest.Digest(digestRef), "application/vnd.docker.distribution.manifest.v2+json", nil
			},
		}
		service.remote = mockRemote

		err = service.syncImage(context.Background(), "localrepo", "remoterepo", digestRef, nil, syncImageOptions{})
		So(err, ShouldNotBeNil)
		So(errors.Is(err, zerr.ErrSyncDockerCompatRequired), ShouldBeTrue)
	})

	Convey("test syncImage rejects unsupported root media types", t, func() {
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		digestRef := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

		mockRemote := &mocks.SyncRemoteMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New("mock-registry/" + repo + "@" + tag)
			},
			HeadManifestFn: func(ctx context.Context, repo, tag string) (godigest.Digest, string, error) {
				return godigest.Digest(digestRef), "application/vnd.oci.image.config.v1+json", nil
			},
		}
		service.remote = mockRemote

		err = service.syncImage(context.Background(), "localrepo", "remoterepo", digestRef, nil, syncImageOptions{})
		So(err, ShouldNotBeNil)
		So(errors.Is(err, zerr.ErrMediaTypeNotSupported), ShouldBeTrue)
	})

	Convey("test syncImage ReferrerList error with OnlySigned", t, func() {
		onlySigned := true
		conf := syncconf.RegistryConfig{
			URLs:       []string{"http://localhost"},
			OnlySigned: &onlySigned,
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		// Create a mock remote that returns an invalid reference to trigger ReferrerList error
		mockRemote := &mocks.SyncRemoteMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				// Return an invalid reference that will cause ReferrerList to fail with "ref is not set" error
				return ref.Ref{}, nil
			},
			HeadManifestFn: func(ctx context.Context, repo, tag string) (godigest.Digest, string, error) {
				return godigest.Digest("sha256:abc123"), ispec.MediaTypeImageManifest, nil
			},
		}
		service.remote = mockRemote

		// Create a mock destination
		mockDest := &mocks.SyncDestinationMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New("local/" + repo + ":" + tag)
			},
		}
		service.destination = mockDest

		ctx := context.Background()
		err = service.syncImage(ctx, "localrepo", "remoterepo", "tag1", []string{}, syncImageOptions{
			WithReferrers: true,
			Strategy:      copySparseIndex,
		})

		// We expect an error when ReferrerList fails with "ref is not set" error
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "ref is not set")
	})

	Convey("test SyncReferrers remote GetImageReference error", t, func() {
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		digestRef := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		remoteErr := errors.New("remote ref parse failed")

		service.remote = &mocks.SyncRemoteMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.Ref{}, remoteErr
			},
		}
		service.destination = &mocks.SyncDestinationMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New("local/" + repo + "@" + tag)
			},
		}

		err = service.SyncReferrers(context.Background(), "repo", digestRef, nil)
		So(err, ShouldEqual, remoteErr)
	})

	Convey("test syncImage OnlySigned getTagsUnlocked error with empty repoTags", t, func() {
		onlySigned := true
		conf := syncconf.RegistryConfig{
			URLs:       []string{"http://localhost"},
			OnlySigned: &onlySigned,
		}

		root := t.TempDir()
		imgStore := local.NewImageStore(root, true, true, log.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imgStore}

		image := CreateRandomImage()
		err := WriteImageToFileSystem(image, "repo", "latest", storeController)
		So(err, ShouldBeNil)

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		service.rc = regclient.New()

		tagsErr := errors.New("tags unavailable")
		layoutRef := fmt.Sprintf("ocidir://%s/repo", root)

		service.remote = &mocks.SyncRemoteMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New(layoutRef + ":" + tag)
			},
			HeadManifestFn: func(ctx context.Context, repo, tag string) (godigest.Digest, string, error) {
				return image.Digest(), ispec.MediaTypeImageManifest, nil
			},
			GetTagsFn: func(ctx context.Context, repo string) ([]string, error) {
				return nil, tagsErr
			},
		}
		service.destination = &mocks.SyncDestinationMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New("local/" + repo + ":" + tag)
			},
			CanSkipImageFn: func(repo string, tag string, digest godigest.Digest) (bool, error) {
				return true, nil
			},
			CommitAllFn: func(repo string, imageReference ref.Ref) error {
				return nil
			},
			CleanupImageFn: func(imageReference ref.Ref, repo string) error {
				return nil
			},
		}

		err = service.syncImage(context.Background(), "localrepo", "repo", "latest", nil, syncImageOptions{
			Strategy: copySparseIndex,
		})
		So(err, ShouldEqual, tagsErr)
	})

	Convey("test syncReferrers ReferrerList error", t, func() {
		conf := syncconf.RegistryConfig{
			URLs: []string{"http://localhost"},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		// Create a mock remote that returns valid references
		mockRemote := &mocks.SyncRemoteMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New(repo + ":" + tag)
			},
			HeadManifestFn: func(ctx context.Context, repo, tag string) (godigest.Digest, string, error) {
				return godigest.Digest("sha256:abc123"), ispec.MediaTypeImageManifest, nil
			},
		}
		service.remote = mockRemote

		// Create a mock destination
		mockDest := &mocks.SyncDestinationMock{
			GetImageReferenceFn: func(repo string, tag string) (ref.Ref, error) {
				return ref.New("local/" + repo + ":" + tag)
			},
		}
		service.destination = mockDest

		ctx := context.Background()
		localImageRef, err := ref.New("local/repo:tag")
		So(err, ShouldBeNil)

		// Create an invalid remote reference that will cause ReferrerList to fail with "ref is not set" error
		remoteImageRef := ref.Ref{}

		err = service.syncReferrers(ctx, []string{"tag"}, "localrepo", "remoterepo", localImageRef, remoteImageRef, false)

		// The error should be "ref is not set" as defined in regclient ReferrerList function
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "ref is not set")

		err = service.syncReferrers(ctx, []string{"tag"}, "localrepo", "remoterepo", localImageRef, remoteImageRef, true)

		// The error should be "ref is not set" as defined in regclient ReferrerList function
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "ref is not set")
	})

	Convey("test LoadOrStore continue path by pre-populating requestStore", t, func() {
		// Strategy: Pre-populate requestStore to force LoadOrStore to return true
		maxRetries := 2
		retryDelay := 100 * time.Millisecond
		conf := syncconf.RegistryConfig{
			URLs:       []string{"http://localhost:32768"}, // Invalid port to force errors
			MaxRetries: &maxRetries,
			RetryDelay: &retryDelay,
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(service)
		ctx := context.Background()

		// Step 1: Verify empty requestStore initially
		initialImageCount := 0
		onDemand.requestStore.Range(func(key, value any) bool {
			initialImageCount++
			return true
		})
		So(initialImageCount, ShouldEqual, 0)

		// Step 2: Pre-populate image background retry request
		duplicateImageReq := request{
			kind:         onDemandKindImage,
			repo:         "test-duplicate-repo",
			reference:    "test-duplicate-tag",
			isBackground: true,
		}
		onDemand.requestStore.Store(duplicateImageReq, struct{}{})

		// Step 3: Verify we now have 1 request
		preImageCount := 0
		onDemand.requestStore.Range(func(key, value any) bool {
			preImageCount++
			return true
		})
		So(preImageCount, ShouldEqual, 1) // Should be 1 after pre-population

		// Step 4: Trigger sync - should execute continue path
		err = onDemand.SyncImage(ctx, "test-duplicate-repo", "test-duplicate-tag")
		So(err, ShouldNotBeNil) // Should still error due to invalid registry

		// Step 5: Verify CONTINUE PATH EXECUTED - no new requests created
		postImageCount := 0
		onDemand.requestStore.Range(func(key, value any) bool {
			postImageCount++
			return true
		})
		So(postImageCount, ShouldEqual, preImageCount) // Count unchanged = continue executed

		// Step 6: Verify image request unchanged (proves no background goroutine started)
		value, exists := onDemand.requestStore.Load(duplicateImageReq)
		So(exists, ShouldBeTrue)
		So(value, ShouldEqual, struct{}{}) // Should still be pre-populated value

		// Step 7: Verify current state before referrer test - we should have 1 request
		initialReferrerCount := 0
		onDemand.requestStore.Range(func(key, value any) bool {
			initialReferrerCount++
			return true
		})
		So(initialReferrerCount, ShouldEqual, 1) // Should have 1 from image test

		// Step 8: Pre-populate referrer background retry request
		duplicateReferrerReq := request{
			kind:         onDemandKindReferrers,
			repo:         "test-duplicate-referrer-repo",
			reference:    "sha256:duplicate",
			isBackground: true,
		}
		onDemand.requestStore.Store(duplicateReferrerReq, struct{}{})

		// Step 9: Verify we now have 2 requests (image + referrer)
		preReferrerCount := 0
		onDemand.requestStore.Range(func(key, value any) bool {
			preReferrerCount++
			return true
		})
		So(preReferrerCount, ShouldEqual, 2) // Should have 2 after referrer pre-population

		// Step 10: Trigger referrer sync - should execute continue path
		err = onDemand.SyncReferrers(ctx, "test-duplicate-referrer-repo", "sha256:duplicate", []string{"signature"})
		So(err, ShouldNotBeNil) // Should still error due to invalid registry

		// Step 11: Verify CONTINUE PATH EXECUTED - no new referrer requests created
		postReferrerCount := 0
		onDemand.requestStore.Range(func(key, value any) bool {
			postReferrerCount++
			return true
		})
		So(postReferrerCount, ShouldEqual, preReferrerCount) // Count unchanged = continue executed

		// Step 12: Verify referrer request unchanged (proves no background goroutine started)
		value, exists = onDemand.requestStore.Load(duplicateReferrerReq)
		So(exists, ShouldBeTrue)
		So(value, ShouldEqual, struct{}{}) // Should still be pre-populated value

		// Step 13: Final verification - exactly 2 requests total (both pre-populated, none deleted)
		finalCount := 0
		onDemand.requestStore.Range(func(key, value any) bool {
			finalCount++
			return true
		})
		So(finalCount, ShouldEqual, 2)
	})

	Convey("test continue paths for specific error types in on-demand sync", t, func() {
		// Strategy: Create multiple services where one returns ErrSyncImageFilteredOut
		// This will trigger the continue path when looping through services
		ctx := context.Background()

		// Create first service with content filtering
		maxRetries := 2
		retryDelay := 100 * time.Millisecond

		conf1 := syncconf.RegistryConfig{
			URLs:       []string{"http://localhost:32768"}, // Invalid port to force errors
			MaxRetries: &maxRetries,
			RetryDelay: &retryDelay,
			Content: []syncconf.Content{{
				Prefix: "different-prefix", // Won't match our test repo
			}},
		}

		service1, err := New(conf1, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		// Create second service for normal processing
		conf2 := syncconf.RegistryConfig{
			URLs:       []string{"http://localhost:32768"}, // Invalid port to force errors
			MaxRetries: &maxRetries,
			RetryDelay: &retryDelay,
			Content: []syncconf.Content{{
				Prefix: "test-repo", // Will match our test repo
			}},
		}

		service2, err := New(conf2, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(service1) // First service will return ErrSyncImageFilteredOut
		onDemand.Add(service2) // Second service will process normally but error on network

		// Test ErrSyncImageFilteredOut continue path in SyncImage
		// The first service returns ErrSyncImageFilteredOut (causes continue), second service processes but errors
		err = onDemand.SyncImage(ctx, "test-filtered-repo", "test-tag")
		So(err, ShouldNotBeNil) // Should get error from second service (network error)

		// Test ErrSyncImageFilteredOut continue path in SyncReferrers
		err = onDemand.SyncReferrers(ctx, "test-filtered-referrer-repo", "sha256:test", []string{"signature"})
		So(err, ShouldNotBeNil) // Should get error from second service (network error)
	})

	Convey("test continue paths in both SyncImage and SyncReferrers", t, func() {
		// Helper function to create filter test scenario
		createFilteredService := func(prefix string) (*BaseService, *BaseOnDemand) {
			maxRetries := 2
			retryDelay := 100 * time.Millisecond

			conf := syncconf.RegistryConfig{
				URLs:       []string{"http://localhost:32768"}, // Invalid port to force errors
				MaxRetries: &maxRetries,
				RetryDelay: &retryDelay,
				Content: []syncconf.Content{{
					Prefix: prefix, // Won't match our test repo
				}},
			}

			service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
			So(err, ShouldBeNil)

			onDemand := NewOnDemand(log.NewTestLogger())
			onDemand.Add(service)
			return service, onDemand
		}

		ctx := context.Background()

		// Test SyncReferrers continue path
		Convey("SyncReferrers continue path", func() {
			_, onDemand := createFilteredService("different-referrer-prefix")
			err := onDemand.SyncReferrers(ctx, "test-unfiltered-referrer-repo", "sha256:test", []string{"signature"})
			So(err, ShouldNotBeNil) // Should get error from sync process (filtered out -> continue -> network error)
		})

		// Test SyncImage continue path
		Convey("SyncImage continue path", func() {
			_, onDemand := createFilteredService("different-image-prefix")
			err := onDemand.SyncImage(ctx, "test-unfiltered-image-repo", "test-tag")
			So(err, ShouldNotBeNil) // Should get error from sync process (filtered out -> continue -> network error)
		})
	})

	Convey("test background retry goroutines for both SyncImage and SyncReferrers", t, func() {
		// Helper function to create background retry test scenario
		createBackgroundRetryService := func(prefix string) (*BaseService, *BaseOnDemand, time.Duration) {
			maxRetries := 2
			retryDelay := 1 * time.Second

			conf := syncconf.RegistryConfig{
				URLs:       []string{"http://localhost:32768"}, // Invalid port to force errors
				MaxRetries: &maxRetries,                        // Enable retries so CanRetryOnError() returns true
				RetryDelay: &retryDelay,
				Content: []syncconf.Content{{
					Prefix: prefix, // Will match our repo
				}},
			}

			service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
			So(err, ShouldBeNil)

			onDemand := NewOnDemand(log.NewTestLogger())
			onDemand.Add(service)
			return service, onDemand, retryDelay
		}

		// Test SyncReferrers background retry
		Convey("SyncReferrers background retry", func() {
			_, onDemand, retryDelay := createBackgroundRetryService("test-background-retry")
			ctx := context.Background()

			// Verify initial requestStore is empty
			initialCount := 0
			onDemand.requestStore.Range(func(key, value any) bool {
				initialCount++
				return true
			})
			So(initialCount, ShouldEqual, 0)

			// Call SyncReferrers - should trigger background retry since:
			// 1. Network error (not a continue-path error)
			// 2. CanRetryOnError() returns true (maxRetries > 0)
			// 3. No existing background retry
			err := onDemand.SyncReferrers(ctx, "test-background-retry", "sha256:background", []string{"signature"})
			So(err, ShouldNotBeNil) // Should get original network error

			// Wait for background goroutine to start and store request
			time.Sleep(50 * time.Millisecond)

			// Verify background retry request was stored
			reqBackground := request{
				kind:         onDemandKindReferrers,
				repo:         "test-background-retry",
				reference:    "sha256:background",
				isBackground: true,
			}
			_, existsBackground := onDemand.requestStore.Load(reqBackground)
			So(existsBackground, ShouldBeTrue) // Background retry request should exist

			// Wait for background retry to complete and cleanup (3x retry delay)
			time.Sleep(3 * retryDelay)

			// Verify background retry request was cleaned up after completion
			_, existsAfterCleanup := onDemand.requestStore.Load(reqBackground)
			So(existsAfterCleanup, ShouldBeFalse) // Should be cleaned up by defer function after retry
		})

		// Test SyncImage background retry
		Convey("SyncImage background retry", func() {
			_, onDemand, retryDelay := createBackgroundRetryService("test-background-image-retry")
			ctx := context.Background()

			// Verify initial requestStore is empty
			initialCount := 0
			onDemand.requestStore.Range(func(key, value any) bool {
				initialCount++
				return true
			})
			So(initialCount, ShouldEqual, 0)

			// Call SyncImage - should trigger background retry since:
			// 1. Network error (not a continue-path error)
			// 2. CanRetryOnError() returns true (maxRetries > 0)
			// 3. No existing background retry
			err := onDemand.SyncImage(ctx, "test-background-image-retry", "background-image-tag")
			So(err, ShouldNotBeNil) // Should get original network error

			// Wait for background goroutine to start and store request
			time.Sleep(50 * time.Millisecond)

			// Verify background retry request was stored
			reqBackground := request{
				kind:         onDemandKindImage,
				repo:         "test-background-image-retry",
				reference:    "background-image-tag",
				isBackground: true,
			}
			_, existsBackground := onDemand.requestStore.Load(reqBackground)
			So(existsBackground, ShouldBeTrue) // Background retry request should exist

			// Wait for background retry to complete and cleanup (3x retry delay)
			time.Sleep(3 * retryDelay)

			// Verify background retry request was cleaned up after completion
			_, existsAfterCleanup := onDemand.requestStore.Load(reqBackground)
			So(existsAfterCleanup, ShouldBeFalse) // Should be cleaned up by defer function after retry
		})
	})

	Convey("test singleflight deduplicates concurrent on-demand sync calls", t, func() {
		runConcurrentDedup := func(
			t *testing.T,
			flight *singleflight.Group,
			key string,
			syncCalls *atomic.Int32,
			wantErr error,
			runLeader func(context.Context) error,
		) {
			t.Helper()

			// Buffer of one: only the singleflight leader should signal; a second signal
			// means dedup failed and must not block the test forever.
			entered := make(chan struct{}, 1)

			const numCallers = 4
			errCh := make(chan error, numCallers)

			var gate sync.WaitGroup
			gate.Add(numCallers)

			// joined counts callers registered with the group. DoChan registers before it
			// returns (unlike Do, which gives no signal), so a leader that waits on joined
			// cannot finish while a caller is still on its way in and would start a second call.
			var joined sync.WaitGroup
			joined.Add(numCallers)

			doCall := func() error {
				gate.Done()
				gate.Wait()

				resCh := flight.DoChan(key, func() (any, error) {
					syncCalls.Add(1)

					select {
					case entered <- struct{}{}:
					default:
					}

					joined.Wait()

					if wantErr != nil {
						return nil, wantErr
					}

					return nil, runLeader(context.Background())
				})
				joined.Done()

				return (<-resCh).Err
			}

			for range numCallers {
				go func() {
					errCh <- doCall()
				}()
			}

			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for in-flight sync to start")
			}

			for range numCallers {
				select {
				case err := <-errCh:
					if wantErr == nil {
						So(err, ShouldBeNil)
					} else {
						So(err, ShouldEqual, wantErr)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for concurrent on-demand sync")
				}
			}

			So(syncCalls.Load(), ShouldEqual, 1)
		}

		Convey("SyncImage success", func() {
			var syncCalls atomic.Int32
			onDemand := NewOnDemand(log.NewTestLogger())

			runConcurrentDedup(t, &onDemand.flight, onDemandKey(onDemandKindImage, "dedup-repo", "dedup-tag"), &syncCalls, nil,
				func(ctx context.Context) error {
					return onDemand.syncImage(ctx, "dedup-repo", "dedup-tag", -1, "", false)
				})
		})

		Convey("SyncReferrers success", func() {
			var syncCalls atomic.Int32
			onDemand := NewOnDemand(log.NewTestLogger())

			runConcurrentDedup(t, &onDemand.flight,
				onDemandKey(onDemandKindReferrers, "dedup-referrer-repo", "sha256:dedup"), &syncCalls, nil,
				func(ctx context.Context) error {
					return onDemand.syncReferrers(ctx, "dedup-referrer-repo", "sha256:dedup", nil, false)
				})
		})

		Convey("SyncImage shares leader error", func() {
			var syncCalls atomic.Int32
			wantErr := errors.New("sentinel sync image error")
			onDemand := NewOnDemand(log.NewTestLogger())

			runConcurrentDedup(t, &onDemand.flight, onDemandKey(onDemandKindImage, "dedup-repo-err", "dedup-tag"),
				&syncCalls, wantErr,
				func(ctx context.Context) error {
					return onDemand.syncImage(ctx, "dedup-repo-err", "dedup-tag", -1, "", false)
				})
		})

		Convey("SyncReferrers shares leader error", func() {
			var syncCalls atomic.Int32
			wantErr := errors.New("sentinel sync referrers error")
			onDemand := NewOnDemand(log.NewTestLogger())

			runConcurrentDedup(t, &onDemand.flight,
				onDemandKey(onDemandKindReferrers, "dedup-referrer-repo-err", "sha256:dedup"), &syncCalls, wantErr,
				func(ctx context.Context) error {
					return onDemand.syncReferrers(ctx, "dedup-referrer-repo-err", "sha256:dedup", nil, false)
				})
		})
	})
}

func writeKeyFile(t *testing.T, content string) string {
	t.Helper()

	keyFile := path.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(keyFile, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write key file: %v", err)
	}

	return keyFile
}

// writeOAuth2SigningFile writes a minimal RS256 signing config the oauth2 helper
// can use to mint assertions, and returns its path.
func writeOAuth2SigningFile(t *testing.T) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	privateKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	raw, err := json.Marshal(map[string]any{
		"privateKeyFile": writeKeyFile(t, string(privateKeyPEM)),
		"algorithm":      "RS256",
	})
	if err != nil {
		t.Fatalf("failed to marshal signing config: %v", err)
	}

	signingFile := path.Join(t.TempDir(), "signing-config.json")
	if err := os.WriteFile(signingFile, raw, 0o600); err != nil {
		t.Fatalf("failed to write signing config file: %v", err)
	}

	return signingFile
}

func TestEnforceOnlySignedRejectsDigestNamedTag(t *testing.T) {
	Convey("OnlySigned rejects an unsigned tag named with its own digest", t, func() {
		onlySigned := true
		conf := syncconf.RegistryConfig{
			URLs:       []string{"http://localhost"},
			OnlySigned: &onlySigned,
		}

		root := t.TempDir()
		imgStore := local.NewImageStore(root, true, true, log.NewTestLogger(),
			monitoring.NewNopMetricServer(), nil, nil, nil, nil)
		storeController := storage.StoreController{DefaultStore: imgStore}

		image := CreateRandomImage()
		tag := "sha256-" + image.Digest().Encoded()
		So(common.IsReferrersTag(tag), ShouldBeTrue)
		So(WriteImageToFileSystem(image, "repo", tag, storeController), ShouldBeNil)

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		service.rc = regclient.New()

		remoteRef, err := ref.New(fmt.Sprintf("ocidir://%s/repo:%s", root, tag))
		So(err, ShouldBeNil)

		err = service.enforceOnlySigned(context.Background(), "repo", tag, remoteRef,
			image.Digest(), []string{tag}, false)
		So(errors.Is(err, zerr.ErrSyncImageNotSigned), ShouldBeTrue)
	})
}

func TestServiceGCPCredentialHelper(t *testing.T) {
	Convey("New wires the gcp credential helper", t, func() {
		/* point the application default credentials at a file that is not there, so that the
		test neither depends on an ambient Google credential nor reaches the network */
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path.Join(t.TempDir(), "absent.json"))

		conf := syncconf.RegistryConfig{
			URLs:             []string{"https://us-central1-docker.pkg.dev"},
			CredentialHelper: "gcp",
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(service.credentialHelper, ShouldNotBeNil)

		/* the credentials could not be fetched, but the map must still be usable, because the
		refresh path writes into it without checking */
		So(service.credentials, ShouldNotBeNil)
		So(service.credentials, ShouldBeEmpty)

		// a refresh that cannot reach the credentials is swallowed rather than fatal
		So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
	})
}

func TestServiceOAuth2CredentialHelper(t *testing.T) {
	Convey("New wires the oauth2 credential helper", t, func() {
		tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"helper-token","token_type":"Bearer","expires_in":3600}`))
		}))
		defer tokenServer.Close()

		signingFile := writeOAuth2SigningFile(t)

		conf := syncconf.RegistryConfig{
			URLs:             []string{"http://localhost"},
			CredentialHelper: "oauth2",
			Oauth2CredentialHelper: map[string]any{
				"tokenURL":    tokenServer.URL,
				"signingFile": signingFile,
				"username":    "robot",
			},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(service.credentialHelper, ShouldNotBeNil)
		So(service.credentials["localhost"].Username, ShouldEqual, "robot")
		So(service.credentials["localhost"].Password, ShouldEqual, "helper-token")
	})

	Convey("New falls back gracefully when the oauth2 config is missing", t, func() {
		conf := syncconf.RegistryConfig{
			URLs:                   []string{"http://localhost"},
			CredentialHelper:       "oauth2",
			Oauth2CredentialHelper: nil,
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(service.credentialHelper, ShouldBeNil)
		So(service.config.CredentialHelper, ShouldEqual, "")
	})

	Convey("New falls back gracefully when the oauth2 config cannot be decoded", t, func() {
		conf := syncconf.RegistryConfig{
			URLs:             []string{"http://localhost"},
			CredentialHelper: "oauth2",
			Oauth2CredentialHelper: map[string]any{
				"tokenURL": map[string]any{"unexpected": "object"},
			},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(service.credentialHelper, ShouldBeNil)
		So(service.config.CredentialHelper, ShouldEqual, "")
	})

	Convey("New falls back gracefully on invalid oauth2 config", t, func() {
		conf := syncconf.RegistryConfig{
			URLs:             []string{"http://localhost"},
			CredentialHelper: "oauth2",
			Oauth2CredentialHelper: map[string]any{
				"signingFile": "/does/not/matter",
			},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(service.credentialHelper, ShouldBeNil)
		So(service.config.CredentialHelper, ShouldEqual, "")
	})

	Convey("New tolerates oauth2 credential retrieval failure", t, func() {
		signingFile := writeOAuth2SigningFile(t)

		conf := syncconf.RegistryConfig{
			URLs:             []string{"http://localhost"},
			CredentialHelper: "oauth2",
			Oauth2CredentialHelper: map[string]any{
				"tokenURL":    "http://127.0.0.1:1/token",
				"signingFile": signingFile,
			},
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(service.credentialHelper, ShouldNotBeNil)
	})

	Convey("New falls back gracefully on an unsupported credential helper", t, func() {
		conf := syncconf.RegistryConfig{
			URLs:             []string{"http://localhost"},
			CredentialHelper: "unsupported",
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(service.credentialHelper, ShouldBeNil)
		So(service.config.CredentialHelper, ShouldEqual, "")
	})
}

func TestOAuth2HelperConfigFromMap(t *testing.T) {
	Convey("nil dictionary decodes to nil config", t, func() {
		config, err := syncconf.OAuth2HelperConfigFromMap(nil)
		So(err, ShouldBeNil)
		So(config, ShouldBeNil)
	})

	Convey("generic dictionary is decoded into the typed OAuth2 helper config", t, func() {
		config, err := syncconf.OAuth2HelperConfigFromMap(map[string]any{
			"tokenURL":         "https://idp.example.com/token",
			"signingFile":      "/var/run/secrets/signing-config.json",
			"grantType":        "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"clientID":         "zot-sync",
			"clientSecretFile": "/etc/zot/secret",
			"scopes":           []any{"repository:pull", "repository:push"},
			"username":         "robot",
		})
		So(err, ShouldBeNil)
		So(config, ShouldNotBeNil)
		So(config.TokenURL, ShouldEqual, "https://idp.example.com/token")
		So(config.SigningFile, ShouldEqual, "/var/run/secrets/signing-config.json")
		So(config.GrantType, ShouldEqual, "urn:ietf:params:oauth:grant-type:jwt-bearer")
		So(config.ClientID, ShouldEqual, "zot-sync")
		So(config.ClientSecretFile, ShouldEqual, "/etc/zot/secret")
		So(config.Username, ShouldEqual, "robot")
		So(config.Scopes, ShouldResemble, []string{"repository:pull", "repository:push"})
	})

	Convey("an undecodable dictionary returns an error", t, func() {
		config, err := syncconf.OAuth2HelperConfigFromMap(map[string]any{
			"tokenURL": map[string]any{"unexpected": "object"},
		})
		So(err, ShouldNotBeNil)
		So(config, ShouldBeNil)
	})

	Convey("a misspelled key is rejected instead of silently dropped", t, func() {
		config, err := syncconf.OAuth2HelperConfigFromMap(map[string]any{
			"tokenURL":     "https://idp.example.com/token",
			"signingFile":  "/run/secrets/signing-config.json",
			"clientSecret": "misspelled-clientSecretFile",
		})
		So(err, ShouldNotBeNil)
		So(config, ShouldBeNil)
	})
}

func TestOAuth2HelperConfigValidate(t *testing.T) {
	Convey("a nil config is invalid", t, func() {
		var config *syncconf.OAuth2HelperConfig
		So(config.Validate(), ShouldNotBeNil)
	})

	Convey("tokenURL is required", t, func() {
		config := &syncconf.OAuth2HelperConfig{SigningFile: "/run/secrets/signing-config.json"}
		So(config.Validate(), ShouldNotBeNil)
	})

	Convey("an assertion source is required", t, func() {
		config := &syncconf.OAuth2HelperConfig{TokenURL: "https://idp.example.com/token"}
		So(config.Validate(), ShouldNotBeNil)
	})

	Convey("assertionFile and signingFile are mutually exclusive", t, func() {
		config := &syncconf.OAuth2HelperConfig{
			TokenURL:      "https://idp.example.com/token",
			AssertionFile: "/run/secrets/assertion.jwt",
			SigningFile:   "/run/secrets/signing-config.json",
		}
		So(config.Validate(), ShouldNotBeNil)
	})

	Convey("a complete config is valid", t, func() {
		config := &syncconf.OAuth2HelperConfig{
			TokenURL:    "https://idp.example.com/token",
			SigningFile: "/run/secrets/signing-config.json",
		}
		So(config.Validate(), ShouldBeNil)
	})

	Convey("a blank value counts as unset", t, func() {
		Convey("for tokenURL", func() {
			config := &syncconf.OAuth2HelperConfig{
				TokenURL:    "   ",
				SigningFile: "/run/secrets/signing-config.json",
			}
			So(config.Validate(), ShouldNotBeNil)
		})

		Convey("for the assertion sources", func() {
			config := &syncconf.OAuth2HelperConfig{
				TokenURL:      "https://idp.example.com/token",
				AssertionFile: "  ",
				SigningFile:   "\t",
			}
			So(config.Validate(), ShouldNotBeNil)
		})

		Convey("for the token-exchange audience", func() {
			config := &syncconf.OAuth2HelperConfig{
				TokenURL:      "https://sts.googleapis.com/v1/token",
				AssertionFile: "/run/secrets/assertion.jwt",
				GrantType:     syncconf.TokenExchangeGrantType,
				Audience:      " ",
			}
			So(config.Validate(), ShouldNotBeNil)
		})
	})

	Convey("token types are checked for URI shape", t, func() {
		newConfig := func(subjectTokenType, requestedTokenType string) *syncconf.OAuth2HelperConfig {
			return &syncconf.OAuth2HelperConfig{
				TokenURL:           "https://sts.googleapis.com/v1/token",
				AssertionFile:      "/run/secrets/assertion.jwt",
				GrantType:          syncconf.TokenExchangeGrantType,
				Audience:           "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/v",
				SubjectTokenType:   subjectTokenType,
				RequestedTokenType: requestedTokenType,
			}
		}

		Convey("a bare word is rejected", func() {
			So(newConfig("jwt", "").Validate(), ShouldNotBeNil)
			So(newConfig("", "access_token").Validate(), ShouldNotBeNil)
		})

		Convey("the registered URNs are accepted", func() {
			config := newConfig("urn:ietf:params:oauth:token-type:jwt",
				"urn:ietf:params:oauth:token-type:access_token")
			So(config.Validate(), ShouldBeNil)
		})

		/* RFC 8693 section 3 permits token type identifiers outside the urn scheme, so the
		check must not insist on one. */
		Convey("a non-urn URI is accepted", func() {
			So(newConfig("https://schemas.example.com/legacy-token", "").Validate(), ShouldBeNil)
		})

		Convey("leaving them unset is fine, the defaults apply", func() {
			So(newConfig("", "").Validate(), ShouldBeNil)
		})

		/* The audience is a logical name, not a URI: the one Google expects has no scheme,
		so it must not be held to the same check. */
		Convey("the scheme-less audience Google expects stays valid", func() {
			So(newConfig("", "").Audience, ShouldStartWith, "//")
			So(newConfig("", "").Validate(), ShouldBeNil)
		})
	})
}

func TestSyncLegacyCosignTagsSyncReferrers(t *testing.T) {
	Convey("SyncLegacyCosignTags=false skips getTags and the digest-tag loop in SyncReferrers", t, func() {
		getTagsCallCount := 0
		syncLegacyFalse := false

		conf := syncconf.RegistryConfig{
			URLs:                 []string{"http://localhost"},
			SyncLegacyCosignTags: &syncLegacyFalse,
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		service.rc = regclient.New()

		mockRemote := &mocks.SyncRemoteMock{
			GetTagsFn: func(ctx context.Context, repo string) ([]string, error) {
				getTagsCallCount++
				return nil, errors.New("getTags must not be called when SyncLegacyCosignTags=false")
			},
			GetImageReferenceFn: func(repo, tag string) (ref.Ref, error) {
				return ref.New(repo + "@" + tag)
			},
			HeadManifestFn: func(ctx context.Context, repo, tag string) (godigest.Digest, string, error) {
				return godigest.Digest("sha256:" + strings.Repeat("a", 64)), ispec.MediaTypeImageManifest, nil
			},
		}
		service.remote = mockRemote

		mockDest := &mocks.SyncDestinationMock{
			GetImageReferenceFn: func(repo, tag string) (ref.Ref, error) {
				return ref.New("local/" + repo + "@" + tag)
			},
			CommitAllFn: func(repo string, imageReference ref.Ref) error {
				return nil
			},
		}
		service.destination = mockDest

		ctx := context.Background()
		digest := "sha256:" + strings.Repeat("a", 64)

		err = service.SyncReferrers(ctx, "repo", digest, nil)
		// We expect an error from rc.ReferrerList since it's not connected to a registry,
		// but what we really care about is that getTags was NOT called.
		So(getTagsCallCount, ShouldEqual, 0)
	})

	Convey("SyncLegacyCosignTags=true (default) calls getTags in SyncReferrers", t, func() {
		getTagsCallCount := 0
		syncLegacyTrue := true

		conf := syncconf.RegistryConfig{
			URLs:                 []string{"http://localhost"},
			SyncLegacyCosignTags: &syncLegacyTrue,
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		service.rc = regclient.New()

		mockRemote := &mocks.SyncRemoteMock{
			GetTagsFn: func(ctx context.Context, repo string) ([]string, error) {
				getTagsCallCount++
				return []string{"tag1"}, nil
			},
			GetImageReferenceFn: func(repo, tag string) (ref.Ref, error) {
				return ref.New(repo + "@" + tag)
			},
		}
		service.remote = mockRemote

		mockDest := &mocks.SyncDestinationMock{
			GetImageReferenceFn: func(repo, tag string) (ref.Ref, error) {
				return ref.New("local/" + repo + "@" + tag)
			},
		}
		service.destination = mockDest

		ctx := context.Background()
		digest := "sha256:" + strings.Repeat("a", 64)

		err = service.SyncReferrers(ctx, "repo", digest, nil)
		// We don't care if it fails, only that getTags was called.
		So(getTagsCallCount, ShouldEqual, 1)
	})
}

func TestSyncReferrersSkipsLegacyTagOnHeadError(t *testing.T) {
	Convey("A failed legacy tag lookup does not prevent syncing the next tag", t, func() {
		const repo = "repo"

		ctx := t.Context()
		logger := log.NewTestLogger()
		upstream := storage.StoreController{DefaultStore: getImageStore(t.TempDir(), logger)}
		downstream := getImageStore(t.TempDir(), logger)
		subject := CreateDefaultImage()
		signature := CreateMockCosignSignature(nil)
		prefix := strings.Replace(subject.DigestStr(), ":", "-", 1)
		failedTag, validTag := prefix+".sbom", prefix+".sig"

		So(WriteImageToFileSystem(subject, repo, "latest", upstream), ShouldBeNil)
		// Keep both manifests on disk so an accidental copy of the failed tag would succeed.
		So(WriteImageToFileSystem(CreateRandomImage(), repo, failedTag, upstream), ShouldBeNil)
		// The filesystem fixture helper writes the image config, not the empty artifact config.
		_, _, err := upstream.DefaultStore.FullBlobUpload(ctx, repo,
			bytes.NewReader(signature.ConfigDescriptor.Data), signature.ConfigDescriptor.Digest)
		So(err, ShouldBeNil)
		So(WriteImageToFileSystem(signature, repo, validTag, upstream), ShouldBeNil)

		remoteRef, err := ref.New("ocidir://" + path.Join(upstream.DefaultStore.RootDir(), repo) + "@" + subject.DigestStr())
		So(err, ShouldBeNil)
		localRef, err := ref.New("ocidir://" + path.Join(downstream.RootDir(), repo) + "@" + subject.DigestStr())
		So(err, ShouldBeNil)

		service := BaseService{
			log: logger,
			rc:  regclient.New(),
			remote: &mocks.SyncRemoteMock{
				HeadManifestRefFn: func(_ context.Context, imageRef ref.Ref) (godigest.Digest, string, error) {
					switch imageRef.Tag {
					case failedTag:
						return "", "", errors.New("legacy tag lookup failed")
					case validTag:
						return signature.Digest(), ispec.MediaTypeImageManifest, nil
					default:
						return "", "", fmt.Errorf("unexpected legacy tag %q", imageRef.Tag)
					}
				},
			},
			destination: &mocks.SyncDestinationMock{},
		}

		err = service.syncReferrers(ctx, []string{failedTag, validTag}, repo, repo, localRef, remoteRef, false)
		So(err, ShouldBeNil)
		_, digest, _, err := downstream.GetImageManifest(repo, validTag)
		So(err, ShouldBeNil)
		So(digest, ShouldEqual, signature.Digest())
		_, _, _, err = downstream.GetImageManifest(repo, failedTag)
		So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)
	})
}

func TestOnDemandSyncReferrersNonRecursive(t *testing.T) {
	Convey("SyncReferrers (on-demand) uses non-recursive sync", t, func() {
		// Verify that recursive calls are not made.
		// We use a non-nil regclient to avoid panics.
		syncLegacyFalse := false

		conf := syncconf.RegistryConfig{
			URLs:                 []string{"http://localhost"},
			SyncLegacyCosignTags: &syncLegacyFalse,
		}

		service, err := New(conf, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		service.rc = regclient.New()

		mockRemote := &mocks.SyncRemoteMock{
			GetImageReferenceFn: func(repo, tag string) (ref.Ref, error) {
				return ref.New(repo + "@" + tag)
			},
			HeadManifestFn: func(ctx context.Context, repo, tag string) (godigest.Digest, string, error) {
				return godigest.Digest("sha256:" + strings.Repeat("a", 64)), ispec.MediaTypeImageManifest, nil
			},
			GetTagsFn: func(ctx context.Context, repo string) ([]string, error) {
				return []string{}, nil
			},
		}
		service.remote = mockRemote

		mockDest := &mocks.SyncDestinationMock{
			GetImageReferenceFn: func(repo, tag string) (ref.Ref, error) {
				return ref.New("local/" + repo + "@" + tag)
			},
		}
		service.destination = mockDest

		ctx := context.Background()
		digest := "sha256:" + strings.Repeat("a", 64)

		err = service.SyncReferrers(ctx, "repo", digest, nil)
		// It will fail because rc is not connected, but it shouldn't panic.
		So(err, ShouldNotBeNil)
	})
}

func TestDestinationRegistry(t *testing.T) {
	Convey("make StoreController", t, func() {
		dir := t.TempDir()

		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()
		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)

		syncImgStore := local.NewImageStore(dir, true, true, log, metrics, nil, cacheDriver, nil, nil)
		repoName := "repo"

		storeController := storage.StoreController{DefaultStore: syncImgStore}
		registry := NewDestinationRegistry(storeController, storeController, nil, log)
		imageReference, err := registry.GetImageReference(repoName, "1.0")
		So(err, ShouldBeNil)
		So(imageReference, ShouldNotBeNil)

		imgStore, err := getImageStoreFromImageReference(repoName, imageReference, log)
		So(err, ShouldBeNil)

		// create a blob/layer
		upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
		So(err, ShouldBeNil)
		So(upload, ShouldNotBeEmpty)

		content := []byte("this is a blob1")
		buf := bytes.NewBuffer(content)
		buflen := buf.Len()
		digest := godigest.FromBytes(content)
		So(digest, ShouldNotBeNil)
		blob, err := imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)
		bdgst1 := digest
		bsize1 := len(content)

		err = imgStore.FinishBlobUpload(repoName, upload, buf, digest)
		So(err, ShouldBeNil)
		So(blob, ShouldEqual, buflen)

		// push index image
		var index ispec.Index
		index.SchemaVersion = 2
		index.MediaType = ispec.MediaTypeImageIndex

		for i := 0; i < 4; i++ {
			// upload image config blob
			upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			cblob, cdigest := GetRandomImageConfig()
			buf := bytes.NewBuffer(cblob)
			buflen := buf.Len()
			blob, err := imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			err = imgStore.FinishBlobUpload(repoName, upload, buf, cdigest)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			// create a manifest
			manifest := ispec.Manifest{
				Config: ispec.Descriptor{
					MediaType: ispec.MediaTypeImageConfig,
					Digest:    cdigest,
					Size:      int64(len(cblob)),
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageLayer,
						Digest:    bdgst1,
						Size:      int64(bsize1),
					},
				},

				SchemaVersion: 2}
			content, err = json.Marshal(manifest)
			So(err, ShouldBeNil)
			digest = godigest.FromBytes(content)
			So(digest, ShouldNotBeNil)

			_, _, err = imgStore.PutImageManifest(
				context.Background(), repoName, digest.String(), ispec.MediaTypeImageManifest, content, nil)
			So(err, ShouldBeNil)

			index.Manifests = append(index.Manifests, ispec.Descriptor{
				Digest:    digest,
				MediaType: ispec.MediaTypeImageManifest,
				Size:      int64(len(content)),
			})
		}

		// upload index image
		indexContent, err := json.Marshal(index)
		So(err, ShouldBeNil)
		indexDigest := godigest.FromBytes(indexContent)
		So(indexDigest, ShouldNotBeNil)

		_, _, err = imgStore.PutImageManifest(context.Background(), repoName, "1.0", ispec.MediaTypeImageIndex, indexContent, nil)
		So(err, ShouldBeNil)

		Convey("sync index image", func() {
			ok, err := registry.CanSkipImage(repoName, "1.0", indexDigest)
			So(ok, ShouldBeFalse)
			So(err, ShouldBeNil)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldBeNil)
		})

		Convey("CleanupImage()", func() {
			ok, err := registry.CanSkipImage(repoName, "1.0", indexDigest)
			So(ok, ShouldBeFalse)
			So(err, ShouldBeNil)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldBeNil)

			err = registry.CleanupImage(imageReference, repoName)
			So(err, ShouldBeNil)
		})

		Convey("trigger GetImageManifest error in CommitImage()", func() {
			err = os.Chmod(imgStore.BlobPath(repoName, indexDigest), 0o000)
			So(err, ShouldBeNil)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldNotBeNil)
		})

		Convey("trigger linter error in CommitImage()", func() {
			defaultVal := true
			linter := lint.NewLinter(&config.LintConfig{
				Enable:               &defaultVal,
				MandatoryAnnotations: []string{"annot1"},
			}, log)

			syncImgStore := local.NewImageStore(dir, true, true, log, metrics, linter, cacheDriver, nil, nil)
			repoName := "repo"

			storeController := storage.StoreController{DefaultStore: syncImgStore}
			registry := NewDestinationRegistry(storeController, storeController, nil, log)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldBeNil)
		})

		Convey("trigger GetBlobContent on manifest error in CommitImage()", func() {
			err = os.Chmod(imgStore.BlobPath(repoName, digest), 0o000)
			So(err, ShouldBeNil)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldNotBeNil)
		})

		Convey("trigger copyBlob() error in CommitImage()", func() {
			err = os.Chmod(imgStore.BlobPath(repoName, bdgst1), 0o000)
			So(err, ShouldBeNil)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldNotBeNil)
		})

		Convey("trigger PutImageManifest error on index manifest in CommitImage()", func() {
			err = os.MkdirAll(syncImgStore.BlobPath(repoName, indexDigest), storageConstants.DefaultDirPerms)
			So(err, ShouldBeNil)

			err = os.Chmod(syncImgStore.BlobPath(repoName, indexDigest), 0o000)
			So(err, ShouldBeNil)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldNotBeNil)
		})

		Convey("trigger metaDB error on index manifest in CommitImage()", func() {
			storeController := storage.StoreController{DefaultStore: syncImgStore}
			registry := NewDestinationRegistry(storeController, storeController, mocks.MetaDBMock{
				SetRepoReferenceFn: func(ctx context.Context, repo string, reference string, imageMeta mTypes.ImageMeta) error {
					if reference == "1.0" {
						return zerr.ErrRepoMetaNotFound
					}

					return nil
				},
			}, log)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldNotBeNil)
		})

		Convey("trigger metaDB error on image manifest in CommitImage()", func() {
			storeController := storage.StoreController{DefaultStore: syncImgStore}
			registry := NewDestinationRegistry(storeController, storeController, mocks.MetaDBMock{
				SetRepoReferenceFn: func(ctx context.Context, repo, reference string, imageMeta mTypes.ImageMeta) error {
					return zerr.ErrRepoMetaNotFound
				},
			}, log)

			err = registry.CommitAll(repoName, imageReference)
			So(err, ShouldNotBeNil)
		})

		Convey("trigger GetBlobContent missing child in image index in copyManifest()", func() {
			// Sparse indexes: GetBlobContent fails for a child manifest; copy continues and commits.

			// Create a destination registry using the existing syncImgStore as temp storage
			storeController := storage.StoreController{DefaultStore: syncImgStore}
			registry := NewDestinationRegistry(storeController, storeController, nil, log)

			// Get an image reference - this will create a temp session directory
			imageReference, err := registry.GetImageReference(repoName, "test-index")
			So(err, ShouldBeNil)

			// Get the temp image store from the image reference
			tempImgStore, err := getImageStoreFromImageReference(repoName, imageReference, log)
			So(err, ShouldBeNil)

			// Create an image index with multiple manifests
			var index ispec.Index
			index.SchemaVersion = 2
			index.MediaType = ispec.MediaTypeImageIndex

			// Create child manifests
			for i := 0; i < 2; i++ {
				// Create blob content
				content := []byte(fmt.Sprintf("this is blob %d", i))
				buf := bytes.NewBuffer(content)
				buflen := buf.Len()
				digest := godigest.FromBytes(content)
				So(digest, ShouldNotBeNil)

				// Upload blob
				upload, err := tempImgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
				So(err, ShouldBeNil)
				So(upload, ShouldNotBeEmpty)

				blob, err := tempImgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
				So(err, ShouldBeNil)
				So(blob, ShouldEqual, buflen)

				err = tempImgStore.FinishBlobUpload(repoName, upload, buf, digest)
				So(err, ShouldBeNil)

				// Create config blob
				cblob := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","config":{"User":"test%d"}}`, i))
				cdigest := godigest.FromBytes(cblob)
				So(cdigest, ShouldNotBeNil)

				upload, err = tempImgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
				So(err, ShouldBeNil)
				So(upload, ShouldNotBeEmpty)

				cbuf := bytes.NewBuffer(cblob)
				blob, err = tempImgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, cbuf)
				So(err, ShouldBeNil)
				So(blob, ShouldEqual, len(cblob))

				err = tempImgStore.FinishBlobUpload(repoName, upload, cbuf, cdigest)
				So(err, ShouldBeNil)

				// Create a manifest
				manifest := ispec.Manifest{
					Config: ispec.Descriptor{
						MediaType: ispec.MediaTypeImageConfig,
						Digest:    cdigest,
						Size:      int64(len(cblob)),
					},
					Layers: []ispec.Descriptor{
						{
							MediaType: ispec.MediaTypeImageLayer,
							Digest:    digest,
							Size:      int64(buflen),
						},
					},

					SchemaVersion: 2}

				manifestContent, err := json.Marshal(manifest)
				So(err, ShouldBeNil)
				manifestDigest := godigest.FromBytes(manifestContent)
				So(manifestDigest, ShouldNotBeNil)

				// Store the manifest in the temp image store

				_, _, err = tempImgStore.PutImageManifest(
					context.Background(), repoName, manifestDigest.String(), ispec.MediaTypeImageManifest, manifestContent, nil)
				So(err, ShouldBeNil)

				// Add to index
				index.Manifests = append(index.Manifests, ispec.Descriptor{
					Digest:    manifestDigest,
					MediaType: ispec.MediaTypeImageManifest,
					Size:      int64(len(manifestContent)),
				})
			}

			// Create the index manifest
			indexContent, err := json.Marshal(index)
			So(err, ShouldBeNil)
			indexDigest := godigest.FromBytes(indexContent)
			So(indexDigest, ShouldNotBeNil)

			// Store the index manifest in the temp image store

			_, _, err = tempImgStore.PutImageManifest(
				context.Background(), repoName, indexDigest.String(), ispec.MediaTypeImageIndex, indexContent, nil)
			So(err, ShouldBeNil)

			// Now remove one of the child manifest blobs to trigger the error
			childManifestDigest := index.Manifests[1].Digest
			err = os.Remove(tempImgStore.BlobPath(repoName, childManifestDigest))
			So(err, ShouldBeNil)

			// Create a descriptor for the index manifest
			desc := ispec.Descriptor{
				Digest:    indexDigest,
				MediaType: ispec.MediaTypeImageIndex,
				Size:      int64(len(indexContent)),
			}

			// Initialize the seen slice
			seen := &[]godigest.Digest{}

			// Call copyManifest directly with the index manifest - missing child blobs are
			// skipped so the sparse index can still be committed.
			err = registry.(*DestinationRegistry).copyManifest(repoName, desc, indexDigest.String(), tempImgStore, seen)

			So(err, ShouldBeNil)
		})

		Convey("push image", func() {
			imageReference, err := registry.GetImageReference(repoName, "2.0")
			So(err, ShouldBeNil)
			So(imageReference, ShouldNotBeNil)

			imgStore, err := getImageStoreFromImageReference(repoName, imageReference, log)
			So(err, ShouldBeNil)

			// upload image

			// create a blob/layer
			upload, err := imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			content := []byte("this is a blob1")
			buf := bytes.NewBuffer(content)
			buflen := buf.Len()
			digest := godigest.FromBytes(content)
			So(digest, ShouldNotBeNil)
			blob, err := imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)
			bdgst1 := digest
			bsize1 := len(content)

			err = imgStore.FinishBlobUpload(repoName, upload, buf, digest)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			// upload image config blob
			upload, err = imgStore.NewBlobUpload(context.Background(), repoName, godigest.Canonical)
			So(err, ShouldBeNil)
			So(upload, ShouldNotBeEmpty)

			cblob, cdigest := GetRandomImageConfig()
			buf = bytes.NewBuffer(cblob)
			buflen = buf.Len()
			blob, err = imgStore.PutBlobChunkStreamed(context.Background(), repoName, upload, buf)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			err = imgStore.FinishBlobUpload(repoName, upload, buf, cdigest)
			So(err, ShouldBeNil)
			So(blob, ShouldEqual, buflen)

			// create a manifest
			manifest := ispec.Manifest{
				Config: ispec.Descriptor{
					MediaType: ispec.MediaTypeImageConfig,
					Digest:    cdigest,
					Size:      int64(len(cblob)),
				},
				Layers: []ispec.Descriptor{
					{
						MediaType: ispec.MediaTypeImageLayer,
						Digest:    bdgst1,
						Size:      int64(bsize1),
					},
				},

				SchemaVersion: 2}
			content, err = json.Marshal(manifest)
			So(err, ShouldBeNil)
			digest = godigest.FromBytes(content)
			So(digest, ShouldNotBeNil)

			_, _, err = imgStore.PutImageManifest(context.Background(), repoName, "2.0", ispec.MediaTypeImageManifest, content, nil)
			So(err, ShouldBeNil)

			Convey("sync image", func() {
				ok, err := registry.CanSkipImage(repoName, "2.0", digest)
				So(ok, ShouldBeFalse)
				So(err, ShouldBeNil)

				err = registry.CommitAll(repoName, imageReference)
				So(err, ShouldBeNil)
			})
		})

		Convey("CommitAll with non-existent directory", func() {
			// Create a registry and get an image reference
			registry := NewDestinationRegistry(storeController, storeController, nil, log)
			imageReference, err := registry.GetImageReference("nonexistent-repo", "1.0")
			So(err, ShouldBeNil)

			// Remove the directory to simulate it not existing
			tempImageStore, err := getImageStoreFromImageReference("nonexistent-repo", imageReference, log)
			So(err, ShouldBeNil)
			repoDir := path.Join(tempImageStore.RootDir(), "nonexistent-repo")
			err = os.RemoveAll(repoDir)
			So(err, ShouldBeNil)

			// CommitAll should return nil when directory doesn't exist (image was skipped)
			err = registry.CommitAll("nonexistent-repo", imageReference)
			So(err, ShouldBeNil)
		})

		Convey("CommitAll with empty directory", func() {
			// Create a registry and get an image reference
			registry := NewDestinationRegistry(storeController, storeController, nil, log)
			imageReference, err := registry.GetImageReference("empty-repo", "1.0")
			So(err, ShouldBeNil)

			// Create an empty directory (no index.json, no blobs)
			tempImageStore, err := getImageStoreFromImageReference("empty-repo", imageReference, log)
			So(err, ShouldBeNil)
			repoDir := path.Join(tempImageStore.RootDir(), "empty-repo")
			err = os.MkdirAll(repoDir, 0o755)
			So(err, ShouldBeNil)

			// CommitAll should return nil when directory is empty (image was skipped)
			err = registry.CommitAll("empty-repo", imageReference)
			So(err, ShouldBeNil)
		})

		Convey("CommitAll with directory containing files but no index.json", func() {
			// Create a registry and get an image reference
			registry := NewDestinationRegistry(storeController, storeController, nil, log)
			imageReference, err := registry.GetImageReference("inconsistent-repo", "1.0")
			So(err, ShouldBeNil)

			// Create a directory with some files but no index.json (inconsistent state)
			tempImageStore, err := getImageStoreFromImageReference("inconsistent-repo", imageReference, log)
			So(err, ShouldBeNil)
			repoDir := path.Join(tempImageStore.RootDir(), "inconsistent-repo")
			err = os.MkdirAll(repoDir, 0o755)
			So(err, ShouldBeNil)

			// Create a dummy file to make directory non-empty
			dummyFile := path.Join(repoDir, "dummy.txt")
			err = os.WriteFile(dummyFile, []byte("dummy"), 0o644)
			So(err, ShouldBeNil)

			// CommitAll should return an error when directory is not empty but index.json is missing
			err = registry.CommitAll("inconsistent-repo", imageReference)
			So(err, ShouldNotBeNil)
			So(errors.Is(err, zerr.ErrRepoBadLayout), ShouldBeTrue)
			So(errors.Is(err, zerr.ErrRepoNotFound), ShouldBeTrue)
		})

		Convey("CommitAll with ReadDir error (non-ErrNotExist)", func() {
			// Create a registry and get an image reference
			registry := NewDestinationRegistry(storeController, storeController, nil, log)
			imageReference, err := registry.GetImageReference("error-repo", "1.0")
			So(err, ShouldBeNil)

			// Get the repo directory path
			tempImageStore, err := getImageStoreFromImageReference("error-repo", imageReference, log)
			So(err, ShouldBeNil)
			repoDir := path.Join(tempImageStore.RootDir(), "error-repo")

			// Create a file at the repoDir path instead of a directory
			// This will cause os.ReadDir to fail with an error that is NOT os.ErrNotExist
			err = os.MkdirAll(path.Dir(repoDir), 0o755)
			So(err, ShouldBeNil)

			err = os.WriteFile(repoDir, []byte("not a directory"), 0o644)
			So(err, ShouldBeNil)

			// CommitAll should return the ReadDir error (not ErrNotExist)
			err = registry.CommitAll("error-repo", imageReference)
			So(err, ShouldNotBeNil)
			So(errors.Is(err, os.ErrNotExist), ShouldBeFalse)
		})
	})
}

func TestSyncTempSessionRoot(t *testing.T) {
	Convey("syncTempSessionRoot resolves temp ocidir session directories", t, func() {
		repo := "zot-test"
		layoutPath := path.Join("/tmp", "dest", repo, ".sync", "session-id", repo)
		imageReference, err := ref.New(fmt.Sprintf("ocidir://%s:1.0", layoutPath))
		So(err, ShouldBeNil)

		sessionRoot, err := syncTempSessionRoot(repo, imageReference)
		So(err, ShouldBeNil)
		So(sessionRoot, ShouldEqual, path.Join("/tmp", "dest", repo, ".sync", "session-id"))

		Convey("reparses layout path from Reference when Path is empty", func() {
			cleared := imageReference
			cleared.Path = ""

			sessionRoot, err := syncTempSessionRoot(repo, cleared)
			So(err, ShouldBeNil)
			So(sessionRoot, ShouldEqual, path.Join("/tmp", "dest", repo, ".sync", "session-id"))
		})

		Convey("returns error when path cannot be resolved", func() {
			_, err := syncTempSessionRoot(repo, ref.Ref{})
			So(err, ShouldNotBeNil)

			_, err = syncTempSessionRoot("other-repo", imageReference)
			So(err, ShouldNotBeNil)

			_, err = syncTempSessionRoot(repo, ref.Ref{Path: repo})
			So(err, ShouldNotBeNil)
		})
	})
}

func TestSyncTempLayoutPathHelpers(t *testing.T) {
	Convey("ocidirLayoutPath and getImageStoreFromImageReference errors", t, func() {
		log := log.NewTestLogger()

		Convey("missing path and reference", func() {
			_, err := ocidirLayoutPath(ref.Ref{})
			So(errors.Is(err, errSyncTempImageReferenceNoPath), ShouldBeTrue)
		})

		Convey("invalid reference parse", func() {
			_, err := ocidirLayoutPath(ref.Ref{Reference: "://bad"})
			So(err, ShouldNotBeNil)
		})

		Convey("reparses layout path from reference", func() {
			parsed, err := ref.New("ocidir:///tmp/layout/repo:1.0")
			So(err, ShouldBeNil)

			cleared := parsed
			cleared.Path = ""

			path, err := ocidirLayoutPath(cleared)
			So(err, ShouldBeNil)
			So(path, ShouldEqual, "/tmp/layout/repo")
		})

		Convey("ocidir reference without layout path fails on reparsing", func() {
			_, err := ref.New("ocidir://")
			So(err, ShouldNotBeNil)

			_, err = ocidirLayoutPath(ref.Ref{Reference: "ocidir://"})
			So(err, ShouldNotBeNil)
			So(errors.Is(err, errSyncTempImageReferenceNoPath), ShouldBeFalse)
			// regclient rejects empty ocidir paths at parse time, before no-layout-path check
			So(errors.Is(err, errSyncTempImageReferenceNoLayoutPath), ShouldBeFalse)
		})

		Convey("session root is not a directory", func() {
			sessionFile := path.Join(t.TempDir(), "session")
			So(os.WriteFile(sessionFile, []byte("x"), 0o644), ShouldBeNil)

			layoutPath := path.Join(sessionFile, "repo")
			_, err := getImageStoreFromImageReference("repo", ref.Ref{Path: layoutPath}, log)
			So(errors.Is(err, errSyncTempImageStoreCreateFailed), ShouldBeTrue)
		})
	})
}

func TestDestinationRegistryCommitAllErrors(t *testing.T) {
	Convey("CommitAll and CleanupImage temp path errors", t, func() {
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		dir := t.TempDir()
		store := local.NewImageStore(dir, true, true, log, metrics, nil, nil, nil, nil)
		sc := storage.StoreController{DefaultStore: store}
		registry := NewDestinationRegistry(sc, sc, nil, log)

		Convey("CommitAll with unresolvable temp ref", func() {
			err := registry.CommitAll("repo", ref.Ref{})
			So(err, ShouldNotBeNil)
			So(errors.Is(err, errSyncTempImageReferenceNoPath), ShouldBeTrue)
		})

		Convey("CleanupImage with unresolvable temp ref returns nil", func() {
			err := registry.CleanupImage(ref.Ref{}, "repo")
			So(err, ShouldBeNil)
		})

		Convey("CleanupImage removes existing temp session", func() {
			repoName := "cleanup-repo"
			imageReference, err := registry.GetImageReference(repoName, "1.0")
			So(err, ShouldBeNil)

			sessionRoot, err := syncTempSessionRoot(repoName, imageReference)
			So(err, ShouldBeNil)
			So(os.MkdirAll(path.Join(sessionRoot, repoName), 0o755), ShouldBeNil)

			err = registry.CleanupImage(imageReference, repoName)
			So(err, ShouldBeNil)
			_, statErr := os.Stat(sessionRoot)
			So(os.IsNotExist(statErr), ShouldBeTrue)
		})
	})
}

func TestCopyManifestInvalidJSON(t *testing.T) {
	Convey("copyManifest rejects invalid manifest JSON", t, func() {
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		tempDir := t.TempDir()
		destDir := t.TempDir()
		tempStore := local.NewImageStore(tempDir, true, true, log, metrics, nil, nil, nil, nil)
		destStore := local.NewImageStore(destDir, true, true, log, metrics, nil, nil, nil, nil)
		destReg := NewDestinationRegistry(
			storage.StoreController{DefaultStore: destStore},
			storage.StoreController{DefaultStore: tempStore},
			nil,
			log,
		).(*DestinationRegistry)

		invalid := []byte("not-json")
		desc := ispec.Descriptor{
			MediaType: ispec.MediaTypeImageManifest,
			Digest:    godigest.FromBytes(invalid),
			Size:      int64(len(invalid)),
			Data:      invalid,
		}
		seen := &[]godigest.Digest{}

		err := destReg.copyManifest("repo", desc, "1.0", tempStore, seen)
		So(err, ShouldNotBeNil)
	})
}

func TestCopyManifestReferrersTag(t *testing.T) {
	Convey("referrers-shaped layout entries are not committed as tags", t, func() {
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		repoName := "repo"
		subjectImage := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		subjectDigest := subjectImage.Digest()
		referrersTag := "sha256-" + subjectDigest.Encoded()

		Convey("referrers-tagged manifest entry is skipped", func() {
			tempDir := t.TempDir()
			destDir := t.TempDir()
			tempStore := local.NewImageStore(tempDir, true, true, log, metrics, nil, nil, nil, nil)
			destStore := local.NewImageStore(destDir, true, true, log, metrics, nil, nil, nil, nil)
			tempController := storage.StoreController{DefaultStore: tempStore}
			destController := storage.StoreController{DefaultStore: destStore}
			destReg := NewDestinationRegistry(destController, tempController, nil, log).(*DestinationRegistry)

			referrerImage := CreateImageWith().RandomLayers(1, 10).RandomConfig().
				Subject(&ispec.Descriptor{
					Digest:    subjectDigest,
					MediaType: ispec.MediaTypeImageManifest,
				}).Build()
			referrerManifest, err := json.Marshal(referrerImage.Manifest)
			So(err, ShouldBeNil)
			referrerDigest := godigest.FromBytes(referrerManifest)

			err = WriteImageToFileSystem(referrerImage, repoName, referrersTag, tempController)
			So(err, ShouldBeNil)

			desc := ispec.Descriptor{
				Digest:    referrerDigest,
				MediaType: ispec.MediaTypeImageManifest,
				Size:      int64(len(referrerManifest)),
			}
			seen := &[]godigest.Digest{}

			err = destReg.copyManifest(repoName, desc, referrersTag, tempStore, seen)
			So(err, ShouldBeNil)

			_, _, _, err = destStore.GetImageManifest(repoName, referrerDigest.String())
			So(err, ShouldNotBeNil)
		})

		Convey("referrers-tagged index commits child manifests only", func() {
			tempDir := t.TempDir()
			destDir := t.TempDir()
			tempStore := local.NewImageStore(tempDir, true, true, log, metrics, nil, nil, nil, nil)
			destStore := local.NewImageStore(destDir, true, true, log, metrics, nil, nil, nil, nil)
			tempController := storage.StoreController{DefaultStore: tempStore}
			destController := storage.StoreController{DefaultStore: destStore}
			destReg := NewDestinationRegistry(destController, tempController, nil, log).(*DestinationRegistry)

			referrerImage := CreateImageWith().RandomLayers(1, 10).RandomConfig().
				Subject(&ispec.Descriptor{
					Digest:    subjectDigest,
					MediaType: ispec.MediaTypeImageManifest,
				}).Build()

			referrersIndex := CreateMultiarchWith().Images([]Image{referrerImage}).Build()
			referrersIndex.Index.Subject = &ispec.Descriptor{
				Digest:    subjectDigest,
				MediaType: ispec.MediaTypeImageManifest,
			}

			err := WriteMultiArchImageToFileSystem(referrersIndex, repoName, referrersTag, tempController)
			So(err, ShouldBeNil)

			desc := referrersIndex.IndexDescriptor
			seen := &[]godigest.Digest{}

			err = destReg.copyManifest(repoName, desc, referrersTag, tempStore, seen)
			So(err, ShouldBeNil)

			tags, err := destStore.GetImageTags(repoName)
			So(err, ShouldBeNil)
			for _, tag := range tags {
				So(common.IsReferrersTag(tag), ShouldBeFalse)
			}

			_, _, _, err = destStore.GetImageManifest(repoName, referrersIndex.Digest().String())
			So(err, ShouldNotBeNil)

			_, childDigest, _, err := destStore.GetImageManifest(repoName, referrerImage.Digest().String())
			So(err, ShouldBeNil)
			So(childDigest, ShouldEqual, referrerImage.Digest())
		})
	})
}

func TestCopyManifestBlobWithWrongSize(t *testing.T) {
	Convey("copyManifest replaces a destination blob whose size differs from its descriptor", t, func() {
		log := log.NewTestLogger()
		metrics := monitoring.NewNopMetricServer()

		repoName := "repo"
		tempDir := t.TempDir()
		destDir := t.TempDir()
		tempStore := local.NewImageStore(tempDir, true, true, log, metrics, nil, nil, nil, nil)
		destStore := local.NewImageStore(destDir, true, true, log, metrics, nil, nil, nil, nil)
		tempController := storage.StoreController{DefaultStore: tempStore}
		destController := storage.StoreController{DefaultStore: destStore}
		destReg := NewDestinationRegistry(destController, tempController, nil, log).(*DestinationRegistry)

		img := CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
		So(WriteImageToFileSystem(img, repoName, "1.0", tempController), ShouldBeNil)

		// the destination has the layer cut short, and no manifest referencing it
		layer := img.Layers[0]
		blobPath := destStore.BlobPath(repoName, img.Manifest.Layers[0].Digest)
		So(os.MkdirAll(path.Dir(blobPath), storageConstants.DefaultDirPerms), ShouldBeNil)
		So(os.WriteFile(blobPath, layer[:len(layer)-1], storageConstants.DefaultFilePerms), ShouldBeNil)

		seen := &[]godigest.Digest{}

		err := destReg.copyManifest(repoName, img.Descriptor(), "1.0", tempStore, seen)
		So(err, ShouldBeNil)

		blobContent, err := os.ReadFile(blobPath)
		So(err, ShouldBeNil)
		So(blobContent, ShouldResemble, layer)

		_, manifestDigest, _, err := destStore.GetImageManifest(repoName, "1.0")
		So(err, ShouldBeNil)
		So(manifestDigest, ShouldEqual, img.Digest())
	})
}

// TestNewClientTimeoutBehavior verifies that newClient creates a client that respects timeouts.
func TestNewClientTimeoutBehavior(t *testing.T) {
	Convey("Test newClient timeout behavior", t, func() {
		logger := log.NewTestLogger()
		zeroRetries := 0
		retryDelay := 1 * time.Millisecond

		Convey("Client respects ResponseHeaderTimeout from config", func() {
			// Server delay - must be longer than ResponseHeaderTimeout to trigger timeout
			serverDelay := 1 * time.Second

			// Create a test server that accepts connections but delays sending headers
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Sleep longer than the timeout to simulate a server that connects
				// but doesn't send headers quickly
				time.Sleep(serverDelay)
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			host := strings.TrimPrefix(server.URL, "http://")

			// Create sync config with short ResponseHeaderTimeout
			opts := syncconf.RegistryConfig{
				URLs:                  []string{server.URL},
				SyncTimeout:           syncConstants.DefaultSyncTimeout,
				ResponseHeaderTimeout: 10 * time.Millisecond,
				MaxRetries:            &zeroRetries,
				RetryDelay:            &retryDelay,
			}

			// Create the client using the actual production function
			client, _, err := newClient(opts, syncconf.CredentialsFile{}, logger)
			So(err, ShouldBeNil)

			// Create a reference to the test server
			r, err := ref.New(host + "/repo:tag")
			So(err, ShouldBeNil)

			// Make a request - it should timeout quickly due to ResponseHeaderTimeout
			start := time.Now()
			// Use ManifestHead as a lightweight operation to trigger the HTTP request
			_, err = client.ManifestHead(context.Background(), r)
			elapsed := time.Since(start)

			// Should timeout quickly (approx 10ms * retries + overhead)
			// With 1ms retry delay and 10ms timeout, retries add overhead but should still be < serverDelay
			So(err, ShouldNotBeNil)
			// Allow small tolerance for timing variability (5ms)
			So(elapsed, ShouldBeGreaterThanOrEqualTo, opts.ResponseHeaderTimeout-5*time.Millisecond)
			So(elapsed, ShouldBeLessThan, serverDelay)
		})

		Convey("Client respects SyncTimeout (overall) from config", func() {
			// Server delay - must be longer than SyncTimeout to trigger timeout
			serverDelay := 1 * time.Second

			// Create a test server that sends headers quickly but delays body transfer
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Send headers immediately with Content-Length to bypass ResponseHeaderTimeout
				// but indicate there's a body coming
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusOK)
				// Flush headers to ensure they're sent
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				// Delay sending body data - this will trigger SyncTimeout (overall client timeout)
				time.Sleep(serverDelay)
				// Write body data (client should timeout before this completes)
				w.Write(make([]byte, 100))
			}))
			defer server.Close()

			host := strings.TrimPrefix(server.URL, "http://")

			// Create sync config with short SyncTimeout
			opts := syncconf.RegistryConfig{
				URLs:                  []string{server.URL},
				SyncTimeout:           10 * time.Millisecond,
				ResponseHeaderTimeout: syncConstants.DefaultResponseHeaderTimeout,
				MaxRetries:            &zeroRetries,
				RetryDelay:            &retryDelay,
			}

			// Create the client using the actual production function
			client, _, err := newClient(opts, syncconf.CredentialsFile{}, logger)
			So(err, ShouldBeNil)

			r, err := ref.New(host + "/repo:tag")
			So(err, ShouldBeNil)

			// Make a request - it should timeout due to overall SyncTimeout
			// Use ManifestGet (not ManifestHead) to test body transfer timeout
			start := time.Now()
			_, err = client.ManifestGet(context.Background(), r)
			elapsed := time.Since(start)

			// Should timeout within the SyncTimeout period (+ retries)
			// Elapsed should be >= SyncTimeout (since that's when it times out) and < serverDelay
			So(err, ShouldNotBeNil)
			// Allow small tolerance for timing variability (5ms)
			So(elapsed, ShouldBeGreaterThanOrEqualTo, opts.SyncTimeout-5*time.Millisecond)
			So(elapsed, ShouldBeLessThan, serverDelay)
		})
	})
}

// TestNewClientReqConcurrentReqPerSec verifies that reqConcurrent/reqPerSec from the sync config
// override regclient's per-host defaults, and that configured mirrors inherit the same limits.
func TestNewClientReqConcurrentReqPerSec(t *testing.T) {
	Convey("Test newClient reqConcurrent/reqPerSec overrides", t, func() {
		logger := log.NewTestLogger()
		regclientDefaults := regconfig.HostNew()

		Convey("Unset keeps regclient defaults", func() {
			opts := syncconf.RegistryConfig{URLs: []string{"http://localhost:9000"}}

			_, hosts, err := newClient(opts, syncconf.CredentialsFile{}, logger)
			So(err, ShouldBeNil)
			So(hosts, ShouldNotBeEmpty)
			So(hosts[0].ReqConcurrent, ShouldEqual, regclientDefaults.ReqConcurrent)
			So(hosts[0].ReqPerSec, ShouldEqual, regclientDefaults.ReqPerSec)
		})

		Convey("Set values override the defaults on the main host", func() {
			reqConcurrent := 42
			reqPerSec := 100.0
			opts := syncconf.RegistryConfig{
				URLs:          []string{"http://localhost:9000"},
				ReqConcurrent: &reqConcurrent,
				ReqPerSec:     &reqPerSec,
			}

			_, hosts, err := newClient(opts, syncconf.CredentialsFile{}, logger)
			So(err, ShouldBeNil)
			So(hosts, ShouldNotBeEmpty)
			So(hosts[0].ReqConcurrent, ShouldEqual, int64(reqConcurrent))
			So(hosts[0].ReqPerSec, ShouldEqual, reqPerSec)
		})

		Convey("Mirrors inherit the configured limits", func() {
			reqConcurrent := 20
			reqPerSec := 50.0
			opts := syncconf.RegistryConfig{
				// first URL is the main host, the rest are mirrors
				URLs:          []string{"http://localhost:9000", "http://localhost:9001"},
				ReqConcurrent: &reqConcurrent,
				ReqPerSec:     &reqPerSec,
			}

			_, hosts, err := newClient(opts, syncconf.CredentialsFile{}, logger)
			So(err, ShouldBeNil)
			So(len(hosts), ShouldEqual, 2)
			for _, host := range hosts {
				So(host.ReqConcurrent, ShouldEqual, int64(reqConcurrent))
				So(host.ReqPerSec, ShouldEqual, reqPerSec)
			}
		})
	})
}

// drainNegotiatedProto discards any value left over from a previous request on the channel,
// so a subtest only ever observes the protocol of the request it is about to issue.
func drainNegotiatedProto(negotiatedProto chan string) {
	for {
		select {
		case <-negotiatedProto:
		default:
			return
		}
	}
}

// TestNewClientDisableHTTP2 verifies that DisableHTTP2 pins the upstream connection to
// HTTP/1.1 even against a server that supports and would otherwise negotiate HTTP/2.
func TestNewClientDisableHTTP2(t *testing.T) {
	Convey("Test newClient DisableHTTP2 behavior", t, func() {
		logger := log.NewTestLogger()

		// Buffered well past one: a HEAD request can hit the handler more than once (e.g. an
		// auth-challenge round trip before the real request), and the send below must never
		// block on a slow/absent reader or the handler goroutine hangs.
		negotiatedProto := make(chan string, 8)
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case negotiatedProto <- r.Proto:
			default:
			}
			w.WriteHeader(http.StatusOK)
		})

		server := httptest.NewUnstartedServer(handler)
		server.EnableHTTP2 = true // advertise "h2" via ALPN, like a real HTTP/2-capable registry
		server.StartTLS()
		defer server.Close()

		host := strings.TrimPrefix(server.URL, "https://")

		// httptest's TLS cert is self-signed, so skip verification to isolate this test
		// from cert trust; DisableHTTP2/ALPN pinning is orthogonal to cert validation.
		tlsVerifyOff := false
		tlsVerify := &tlsVerifyOff

		Convey("DisableHTTP2 forces HTTP/1.1 against an HTTP/2-capable server", func() {
			disableHTTP2 := true
			opts := syncconf.RegistryConfig{
				URLs:                  []string{server.URL},
				TLSVerify:             tlsVerify,
				SyncTimeout:           syncConstants.DefaultSyncTimeout,
				ResponseHeaderTimeout: syncConstants.DefaultResponseHeaderTimeout,
				DisableHTTP2:          &disableHTTP2,
			}

			client, _, err := newClient(opts, syncconf.CredentialsFile{}, logger)
			So(err, ShouldBeNil)

			r, err := ref.New(host + "/repo:tag")
			So(err, ShouldBeNil)

			drainNegotiatedProto(negotiatedProto)

			// The handler returns a bare 200 with no manifest body/headers, so regclient is
			// expected to fail parsing it as a manifest; only the transport-level protocol
			// the request actually reached the server on is under test here.
			_, err = client.ManifestHead(context.Background(), r)
			t.Logf("ManifestHead (expected to fail on the stub response): %v", err)

			select {
			case proto := <-negotiatedProto:
				So(proto, ShouldEqual, "HTTP/1.1")
			case <-time.After(5 * time.Second):
				t.Fatalf("server never received a request; ManifestHead error: %v", err)
			}
		})

		Convey("without DisableHTTP2, an HTTP/2-capable server negotiates HTTP/2", func() {
			opts := syncconf.RegistryConfig{
				URLs:                  []string{server.URL},
				TLSVerify:             tlsVerify,
				SyncTimeout:           syncConstants.DefaultSyncTimeout,
				ResponseHeaderTimeout: syncConstants.DefaultResponseHeaderTimeout,
			}

			client, _, err := newClient(opts, syncconf.CredentialsFile{}, logger)
			So(err, ShouldBeNil)

			r, err := ref.New(host + "/repo:tag")
			So(err, ShouldBeNil)

			drainNegotiatedProto(negotiatedProto)

			// See the comment in the sibling Convey above: the parse failure is expected.
			_, err = client.ManifestHead(context.Background(), r)
			t.Logf("ManifestHead (expected to fail on the stub response): %v", err)

			select {
			case proto := <-negotiatedProto:
				So(proto, ShouldEqual, "HTTP/2.0")
			case <-time.After(5 * time.Second):
				t.Fatalf("server never received a request; ManifestHead error: %v", err)
			}
		})
	})
}

func TestHTTPRetryDelayBounds(t *testing.T) {
	Convey("httpRetryDelayBounds maps sync config to regclient delay args", t, func() {
		retryDelay := 1 * time.Second
		maxRetryDelay := 30 * time.Second

		Convey("no retryDelay returns ok=false", func() {
			delayInit, delayMax, ok := httpRetryDelayBounds(syncconf.RegistryConfig{})
			So(ok, ShouldBeFalse)
			So(delayInit, ShouldEqual, time.Duration(0))
			So(delayMax, ShouldEqual, time.Duration(0))
		})

		Convey("retryDelay only defaults max to init (fixed interval)", func() {
			delayInit, delayMax, ok := httpRetryDelayBounds(syncconf.RegistryConfig{RetryDelay: &retryDelay})
			So(ok, ShouldBeTrue)
			So(delayInit, ShouldEqual, retryDelay)
			So(delayMax, ShouldEqual, retryDelay)
		})

		Convey("maxRetryDelay greater than retryDelay enables exponential backoff cap", func() {
			delayInit, delayMax, ok := httpRetryDelayBounds(syncconf.RegistryConfig{
				RetryDelay:    &retryDelay,
				MaxRetryDelay: &maxRetryDelay,
			})
			So(ok, ShouldBeTrue)
			So(delayInit, ShouldEqual, retryDelay)
			So(delayMax, ShouldEqual, maxRetryDelay)
		})
	})
}

// TestEffectiveMaxIdleConnsPerHost verifies that DisableHTTP2 without an explicit
// maxIdleConnsPerHost defaults the idle pool to reqConcurrent, so DisableHTTP2 alone is enough
// to keep concurrent HTTP/1.1 connections pooled instead of being closed at Go's default of 2.
func TestEffectiveMaxIdleConnsPerHost(t *testing.T) {
	Convey("effectiveMaxIdleConnsPerHost", t, func() {
		Convey("neither set leaves the Go default (0: caller doesn't override)", func() {
			got := effectiveMaxIdleConnsPerHost(syncconf.RegistryConfig{}, 3)
			So(got, ShouldEqual, 0)
		})

		Convey("DisableHTTP2 alone defaults to reqConcurrent", func() {
			disableHTTP2 := true
			got := effectiveMaxIdleConnsPerHost(syncconf.RegistryConfig{DisableHTTP2: &disableHTTP2}, 16)
			So(got, ShouldEqual, 16)
		})

		Convey("DisableHTTP2 false does not default", func() {
			disableHTTP2 := false
			got := effectiveMaxIdleConnsPerHost(syncconf.RegistryConfig{DisableHTTP2: &disableHTTP2}, 16)
			So(got, ShouldEqual, 0)
		})

		Convey("explicit maxIdleConnsPerHost always wins, with or without DisableHTTP2", func() {
			disableHTTP2 := true
			maxIdle := 42
			got := effectiveMaxIdleConnsPerHost(syncconf.RegistryConfig{
				DisableHTTP2:        &disableHTTP2,
				MaxIdleConnsPerHost: &maxIdle,
			}, 16)
			So(got, ShouldEqual, 42)

			got = effectiveMaxIdleConnsPerHost(syncconf.RegistryConfig{MaxIdleConnsPerHost: &maxIdle}, 16)
			So(got, ShouldEqual, 42)
		})
	})
}

// TestPinHTTP1ALPN covers the nil-TLSClientConfig branch directly: http.Transport.Clone() sets a
// non-nil TLSClientConfig in virtually every real build (Go's own lazy HTTP/2 auto-configuration
// runs on the source transport first), so that branch is unreachable through newClient in
// practice; this exercises it without depending on that net/http implementation detail.
func TestPinHTTP1ALPN(t *testing.T) {
	Convey("pinHTTP1ALPN", t, func() {
		Convey("nil input gets a fresh config with NextProtos pinned", func() {
			got := pinHTTP1ALPN(nil)
			So(got, ShouldNotBeNil)
			So(got.NextProtos, ShouldResemble, []string{"http/1.1"})
		})

		Convey("existing config is reused and NextProtos overwritten", func() {
			existing := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}} //nolint:gosec
			got := pinHTTP1ALPN(existing)
			So(got, ShouldEqual, existing) // same pointer: mutated in place, not replaced
			So(got.NextProtos, ShouldResemble, []string{"http/1.1"})
			So(got.InsecureSkipVerify, ShouldBeTrue) // untouched
		})
	})
}

// TestApplySyncTransportOptions verifies the exact DisableHTTP2 x MaxIdleConnsPerHost x
// ReqConcurrent combinations that determine the idle connection pool size on the real
// *http.Transport newClient builds (newClient itself doesn't expose the transport - it only
// returns a *regclient.RegClient - so this is what actually covers the assignment).
func TestApplySyncTransportOptions(t *testing.T) {
	Convey("applySyncTransportOptions", t, func() {
		Convey("DisableHTTP2 true, ReqConcurrent and MaxIdleConnsPerHost both unset: idle pool is regclient's default of 3", func() {
			disableHTTP2 := true
			transport := &http.Transport{}

			applySyncTransportOptions(transport, syncconf.RegistryConfig{DisableHTTP2: &disableHTTP2}, 3)

			So(transport.MaxIdleConnsPerHost, ShouldEqual, 3)
			So(transport.ForceAttemptHTTP2, ShouldBeFalse)
			So(transport.TLSNextProto, ShouldNotBeNil)
			So(transport.TLSNextProto, ShouldBeEmpty)
			So(transport.TLSClientConfig, ShouldNotBeNil)
			So(transport.TLSClientConfig.NextProtos, ShouldResemble, []string{"http/1.1"})
		})

		Convey("DisableHTTP2 true, ReqConcurrent 16, MaxIdleConnsPerHost unset: idle pool follows ReqConcurrent", func() {
			disableHTTP2 := true
			transport := &http.Transport{}

			applySyncTransportOptions(transport, syncconf.RegistryConfig{DisableHTTP2: &disableHTTP2}, 16)

			So(transport.MaxIdleConnsPerHost, ShouldEqual, 16)
		})

		Convey("explicit MaxIdleConnsPerHost wins over the ReqConcurrent-derived default", func() {
			disableHTTP2 := true
			maxIdle := 20
			transport := &http.Transport{}

			applySyncTransportOptions(transport, syncconf.RegistryConfig{
				DisableHTTP2:        &disableHTTP2,
				MaxIdleConnsPerHost: &maxIdle,
			}, 16)

			So(transport.MaxIdleConnsPerHost, ShouldEqual, 20)
		})

		Convey("DisableHTTP2 unset leaves HTTP/2 transport fields untouched", func() {
			transport := &http.Transport{ForceAttemptHTTP2: true}

			applySyncTransportOptions(transport, syncconf.RegistryConfig{}, 3)

			So(transport.ForceAttemptHTTP2, ShouldBeTrue)
			So(transport.TLSNextProto, ShouldBeNil)
			So(transport.TLSClientConfig, ShouldBeNil)
			So(transport.MaxIdleConnsPerHost, ShouldEqual, 0)
		})
	})
}

func TestRefreshRegistryTemporaryCredentialsConcurrent(t *testing.T) {
	Convey("Concurrent on-demand credential refresh must not race on the credentials map", t, func() {
		logger := log.NewTestLogger()

		service := &BaseService{
			config: syncconf.RegistryConfig{
				URLs: []string{
					"https://111111111111.dkr.ecr.us-east-1.amazonaws.com",
					"https://222222222222.dkr.ecr.us-east-1.amazonaws.com",
					"https://333333333333.dkr.ecr.us-east-1.amazonaws.com",
					"https://444444444444.dkr.ecr.us-east-1.amazonaws.com",
				},
				CredentialHelper: "ecr",
			},
			credentials:      syncconf.CredentialsFile{},
			credentialHelper: NewECRCredentialHelper(logger, GetMockECRCredentials),
			log:              logger,
		}

		So(service.init(), ShouldBeNil)
		So(len(service.hosts), ShouldEqual, len(service.config.URLs))

		var (
			wg          sync.WaitGroup
			errMu       sync.Mutex
			refreshErrs []error
		)

		for range 10 {
			wg.Add(1)

			go func() {
				defer wg.Done()

				for range 3 {
					if err := service.refreshRegistryTemporaryCredentials(); err != nil {
						errMu.Lock()
						refreshErrs = append(refreshErrs, err)
						errMu.Unlock()
					}
				}
			}()
		}

		wg.Wait()

		So(refreshErrs, ShouldBeEmpty)
		So(len(service.credentials), ShouldEqual, len(service.hosts))

		// Credentials are still valid after the concurrent refresh wave, so further
		// calls must be a no-op (no client reinit failure path, no map growth).
		So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
		So(len(service.credentials), ShouldEqual, len(service.hosts))
	})

	Convey("Nil credential helper is a no-op even when CredentialHelper is set", t, func() {
		service := &BaseService{
			config: syncconf.RegistryConfig{
				URLs:             []string{"https://111111111111.dkr.ecr.us-east-1.amazonaws.com"},
				CredentialHelper: "ecr",
			},
			credentials: syncconf.CredentialsFile{},
			log:         log.NewTestLogger(),
		}

		So(service.init(), ShouldBeNil)
		So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
		So(len(service.credentials), ShouldEqual, 0)
	})
}

// stubCredentialHelper is a test double for refreshRegistryTemporaryCredentials branches.
type stubCredentialHelper struct {
	validFn    func(url string) bool
	refreshErr error
	username   string
	password   string
}

func (helper *stubCredentialHelper) AreCredentialsValid(url string) bool {
	if helper.validFn != nil {
		return helper.validFn(url)
	}

	return false
}

func (helper *stubCredentialHelper) GetCredentials(urls []string) (syncconf.CredentialsFile, error) {
	return syncconf.CredentialsFile{}, nil
}

func (helper *stubCredentialHelper) RefreshCredentials(url string) (syncconf.Credentials, error) {
	if helper.refreshErr != nil {
		return syncconf.Credentials{}, helper.refreshErr
	}

	username := helper.username
	if username == "" {
		username = "user"
	}

	password := helper.password
	if password == "" {
		password = "token"
	}

	return syncconf.Credentials{Username: username, Password: password}, nil
}

func TestRefreshRegistryTemporaryCredentialsBranches(t *testing.T) {
	Convey("refreshRegistryTemporaryCredentials branch coverage", t, func() {
		newService := func(helper CredentialHelper) *BaseService {
			service := &BaseService{
				config: syncconf.RegistryConfig{
					URLs:             []string{"https://111111111111.dkr.ecr.us-east-1.amazonaws.com"},
					CredentialHelper: "ecr",
				},
				credentials:      syncconf.CredentialsFile{},
				credentialHelper: helper,
				log:              log.NewTestLogger(),
			}

			So(service.init(), ShouldBeNil)

			return service
		}

		Convey("Empty CredentialHelper name is a no-op even with a non-nil helper", func() {
			helper := &stubCredentialHelper{}
			service := newService(helper)
			service.config.CredentialHelper = ""

			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(len(service.credentials), ShouldEqual, 0)
		})

		Convey("A failed RefreshCredentials leaves the credentials map unchanged", func() {
			helper := &stubCredentialHelper{refreshErr: errors.New("refresh failed")}
			service := newService(helper)

			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(len(service.credentials), ShouldEqual, 0)
		})

		Convey("Credentials that become valid under the write lock skip reinit", func() {
			// First AreCredentialsValid (RLock fast path) is false so we take the write lock;
			// the re-check under the write lock is true, so nothing is updated and initClient
			// is skipped.
			var checks atomic.Int64
			helper := &stubCredentialHelper{
				validFn: func(string) bool {
					return checks.Add(1) > 1
				},
			}
			service := newService(helper)

			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(len(service.credentials), ShouldEqual, 0)
			So(checks.Load(), ShouldBeGreaterThanOrEqualTo, int64(2))
		})

		Convey("initClient failure after a successful refresh is returned to the caller", func() {
			brokenCertDir := path.Join(t.TempDir(), "certs")
			So(os.WriteFile(brokenCertDir, []byte("not a directory"), 0o600), ShouldBeNil)

			helper := &stubCredentialHelper{username: "user", password: "refreshed"}
			service := newService(helper)
			service.config.CertDir = brokenCertDir

			err := service.refreshRegistryTemporaryCredentials()
			So(err, ShouldNotBeNil)
			So(service.credentials[service.hosts[0].Hostname].Password, ShouldEqual, "refreshed")
		})
	})
}

func TestECRRefreshCredentialsPersistsExpiry(t *testing.T) {
	Convey("ECR RefreshCredentials stores expiry so credentials become valid", t, func() {
		remoteAddress := "111111111111.dkr.ecr.us-east-1.amazonaws.com"
		helper := NewECRCredentialHelper(log.NewTestLogger(), GetMockECRCredentials)

		So(helper.AreCredentialsValid(remoteAddress), ShouldBeFalse)

		creds, err := helper.RefreshCredentials(remoteAddress)
		So(err, ShouldBeNil)
		So(creds.Username, ShouldEqual, "mockUsername")
		So(helper.AreCredentialsValid(remoteAddress), ShouldBeTrue)

		// GetCredentials also populates the helper map under its mutex.
		file, err := helper.GetCredentials([]string{"https://" + remoteAddress})
		So(err, ShouldBeNil)
		So(file[remoteAddress].Username, ShouldEqual, "mockUsername")
		So(helper.AreCredentialsValid(remoteAddress), ShouldBeTrue)
	})

	Convey("ECR RefreshCredentials surfaces retrieval errors", t, func() {
		helper := NewECRCredentialHelper(log.NewTestLogger(), func(string) (ecrCredential, error) {
			return ecrCredential{}, errors.New("aws unavailable")
		})

		_, err := helper.RefreshCredentials("111111111111.dkr.ecr.us-east-1.amazonaws.com")
		So(err, ShouldNotBeNil)
		So(helper.AreCredentialsValid("111111111111.dkr.ecr.us-east-1.amazonaws.com"), ShouldBeFalse)
	})
}

// countingCredentialHelper records how often each CredentialHelper method is invoked so
// that tests can assert which sync entry points drive a credential refresh.
type countingCredentialHelper struct {
	valid        bool
	getCalls     atomic.Int64
	refreshCalls atomic.Int64
}

func (helper *countingCredentialHelper) GetCredentials(urls []string) (syncconf.CredentialsFile, error) {
	helper.getCalls.Add(1)

	credentials := make(syncconf.CredentialsFile)
	for _, url := range urls {
		credentials[StripRegistryTransport(url)] = syncconf.Credentials{Username: "user", Password: "initial"}
	}

	return credentials, nil
}

func (helper *countingCredentialHelper) AreCredentialsValid(_ string) bool {
	return helper.valid
}

func (helper *countingCredentialHelper) RefreshCredentials(_ string) (syncconf.Credentials, error) {
	helper.refreshCalls.Add(1)

	return syncconf.Credentials{Username: "user", Password: "refreshed"}, nil
}

func TestCredentialRefreshOnEverySyncEntryPoint(t *testing.T) {
	Convey("Expiring helper credentials are refreshed by every sync entry point", t, func() {
		// an unroutable upstream: the entry points fail fast, after the refresh has run
		newService := func(helper CredentialHelper, credentialHelperName string) *BaseService {
			logger := log.NewTestLogger()

			service := &BaseService{
				config: syncconf.RegistryConfig{
					URLs:             []string{"http://127.0.0.1:1"},
					CredentialHelper: credentialHelperName,
					SyncTimeout:      time.Second,
				},
				credentials:      syncconf.CredentialsFile{},
				credentialHelper: helper,
				contentManager:   NewContentManager(nil, logger),
				tagsCache:        newTagsCache(defaultExpireMinutes),
				log:              logger,
				// syncImage resolves the local temp ref before remote I/O; init() only
				// wires remote/rc, so supply a minimal destination like production New().
				destination: &mocks.SyncDestinationMock{
					GetImageReferenceFn: func(repo, tag string) (ref.Ref, error) {
						return ref.New("local/" + repo + ":" + tag)
					},
					CleanupImageFn: func(imageReference ref.Ref, repo string) error {
						return nil
					},
				},
			}

			So(service.init(), ShouldBeNil)

			return service
		}

		Convey("GetNextRepo refreshes them", func() {
			helper := &countingCredentialHelper{}
			service := newService(helper, "oauth2")

			_, _ = service.GetNextRepo("")
			So(helper.refreshCalls.Load(), ShouldBeGreaterThan, 0)
		})

		Convey("SyncRepo refreshes them", func() {
			helper := &countingCredentialHelper{}
			service := newService(helper, "oauth2")

			_ = service.SyncRepo(context.Background(), "some/repo")
			So(helper.refreshCalls.Load(), ShouldBeGreaterThan, 0)
		})

		Convey("SyncReferrers refreshes them", func() {
			helper := &countingCredentialHelper{}
			service := newService(helper, "oauth2")

			_ = service.SyncReferrers(context.Background(), "some/repo", godigest.FromString("s").String(), nil)
			So(helper.refreshCalls.Load(), ShouldBeGreaterThan, 0)
		})

		Convey("SyncImage keeps refreshing them", func() {
			helper := &countingCredentialHelper{}
			service := newService(helper, "oauth2")

			_ = service.SyncImage(context.Background(), "some/repo", "latest")
			So(helper.refreshCalls.Load(), ShouldBeGreaterThan, 0)
		})

		Convey("Credentials that are still valid are left alone", func() {
			helper := &countingCredentialHelper{valid: true}
			service := newService(helper, "oauth2")

			_ = service.SyncRepo(context.Background(), "some/repo")
			_, _ = service.GetNextRepo("")
			So(helper.refreshCalls.Load(), ShouldEqual, 0)
		})

		Convey("No refresh happens when no credential helper is configured", func() {
			helper := &countingCredentialHelper{}
			service := newService(helper, "")

			_ = service.SyncRepo(context.Background(), "some/repo")
			_, _ = service.GetNextRepo("")
			So(helper.refreshCalls.Load(), ShouldEqual, 0)
		})

		Convey("A refresh that fails is logged rather than returned to the caller", func() {
			/* a regular file where a certificate directory is expected makes the client
			reinitialization at the end of the refresh fail */
			brokenCertDir := path.Join(t.TempDir(), "certs")
			So(os.WriteFile(brokenCertDir, []byte("not a directory"), 0o600), ShouldBeNil)

			newBrokenService := func() (*BaseService, string) {
				service := newService(&countingCredentialHelper{}, "oauth2")
				service.config.CertDir = brokenCertDir

				refreshErr := service.refreshRegistryTemporaryCredentials()
				So(refreshErr, ShouldNotBeNil)

				return service, refreshErr.Error()
			}

			Convey("GetNextRepo goes on to query the upstream", func() {
				service, refreshErr := newBrokenService()

				_, err := service.GetNextRepo("")
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldNotEqual, refreshErr)
			})

			Convey("SyncRepo goes on to query the upstream", func() {
				service, refreshErr := newBrokenService()

				err := service.SyncRepo(context.Background(), "some/repo")
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldNotEqual, refreshErr)
			})

			Convey("SyncReferrers goes on to query the upstream", func() {
				service, refreshErr := newBrokenService()

				err := service.SyncReferrers(context.Background(), "some/repo",
					godigest.FromString("s").String(), nil)
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldNotEqual, refreshErr)
			})
		})
	})
}

// newRepoUpstream starts a basic auth upstream that serves the single repository repo/a
// to "user" with the given password, and challenges every other credential.
func newRepoUpstream(t *testing.T, password string) (*basicAuthUpstream, string) {
	t.Helper()

	upstream := newBasicAuthUpstream("user", password)
	upstream.catalog = `{"repositories":["repo/a"]}`
	host := upstream.start(t)

	return upstream, host
}

// bumpModTime moves the modification time of path one second ahead of what it is now, so
// that successive in-place rewrites are told apart on any filesystem.
func bumpModTime(t *testing.T, path string) {
	t.Helper()

	info, err := os.Stat(path)
	So(err, ShouldBeNil)

	modTime := info.ModTime().Add(time.Second)
	So(os.Chtimes(path, modTime, modTime), ShouldBeNil)
}

// writeCredentialsFile (re)writes a credentials file that authenticates to host as
// "user" with the given password.
func writeCredentialsFile(t *testing.T, path, host, password string) {
	t.Helper()

	content := fmt.Sprintf(`{"%s":{"username":"user","password":"%s"}}`, host, password)
	So(os.WriteFile(path, []byte(content), 0o600), ShouldBeNil)
	bumpModTime(t, path)
}

// newFileCredentialsService builds a sync service for upstreamURL with file-based
// credentials, the way New() does in production.
func newFileCredentialsService(t *testing.T, upstreamURL, credentialsFilepath string) (*BaseService, error) {
	t.Helper()

	conf := syncconf.RegistryConfig{
		URLs: []string{upstreamURL},
	}

	return New(conf, credentialsFilepath, nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{},
		log.NewTestLogger())
}

func TestFileCredentialsReload(t *testing.T) {
	Convey("File-based credentials are reloaded when the credentials file changes", t, func() {
		credentialsFilepath := path.Join(t.TempDir(), "credentials.json")

		Convey("An unchanged file leaves the client alone", func() {
			upstream, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			client := service.rc
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)

			So(service.rc == client, ShouldBeTrue)
			So(service.credentials[host].Password, ShouldEqual, "old")
			So(upstream.lastPresented(), ShouldEqual, "")
		})

		Convey("A file rewritten in place is reloaded and the client is rebuilt", func() {
			upstream, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			client := service.rc

			// the upstream rotates its password: the loaded one is rejected from now on
			upstream.setPassword("new")
			_, err = service.remote.GetRepositories(context.Background())
			So(err, ShouldNotBeNil)

			// same path and size, only the modification time tells the rewrite apart
			writeCredentialsFile(t, credentialsFilepath, host, "new")
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)

			So(service.rc == client, ShouldBeFalse)
			So(service.credentials[host].Password, ShouldEqual, "new")

			repositories, err := service.remote.GetRepositories(context.Background())
			So(err, ShouldBeNil)
			So(repositories, ShouldResemble, []string{"repo/a"})
			So(upstream.lastPresented(), ShouldEqual, "user:new")
		})

		Convey("A file replaced by an atomic rename is reloaded", func() {
			_, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			// write alongside and rename over, the way kubelet and config managers replace
			// a file; size and modification time are kept, so only the inode differs
			info, err := os.Stat(credentialsFilepath)
			So(err, ShouldBeNil)

			replacement := credentialsFilepath + ".tmp"
			replacementContent := fmt.Sprintf(`{"%s":{"username":"user","password":"new"}}`, host)
			So(os.WriteFile(replacement, []byte(replacementContent), 0o600), ShouldBeNil)
			So(os.Chtimes(replacement, info.ModTime(), info.ModTime()), ShouldBeNil)
			So(os.Rename(replacement, credentialsFilepath), ShouldBeNil)

			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(service.credentials[host].Password, ShouldEqual, "new")
		})

		Convey("An invalid file keeps the previous credentials and client", func() {
			_, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			client := service.rc

			// a write that was cut short, as a reader may see it mid-rewrite
			So(os.WriteFile(credentialsFilepath, []byte(`{"`), 0o600), ShouldBeNil)
			bumpModTime(t, credentialsFilepath)
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)

			So(service.rc == client, ShouldBeTrue)
			So(service.credentials[host].Password, ShouldEqual, "old")

			repositories, err := service.remote.GetRepositories(context.Background())
			So(err, ShouldBeNil)
			So(repositories, ShouldResemble, []string{"repo/a"})
		})

		Convey("An invalid file is only read again once it changes", func() {
			_, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			valid := []byte(fmt.Sprintf(`{"%s":{"username":"user","password":"new"}}`, host))
			invalid := append([]byte(nil), valid...)
			invalid[len(invalid)-1] = ']' // same size, no longer JSON

			So(os.WriteFile(credentialsFilepath, invalid, 0o600), ShouldBeNil)
			bumpModTime(t, credentialsFilepath)
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(service.credentials[host].Password, ShouldEqual, "old")

			// repairing the file without changing its fingerprint is not noticed
			info, err := os.Stat(credentialsFilepath)
			So(err, ShouldBeNil)

			So(os.WriteFile(credentialsFilepath, valid, 0o600), ShouldBeNil)
			So(os.Chtimes(credentialsFilepath, info.ModTime(), info.ModTime()), ShouldBeNil)
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(service.credentials[host].Password, ShouldEqual, "old")

			// the next change is
			bumpModTime(t, credentialsFilepath)
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(service.credentials[host].Password, ShouldEqual, "new")
		})

		Convey("A file missing at startup is loaded when it appears", func() {
			_, host := newRepoUpstream(t, "new")

			// New() logs the missing file and carries on without credentials
			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)
			So(service.credentialsFileInfo, ShouldBeNil)

			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(service.credentials, ShouldBeEmpty)

			writeCredentialsFile(t, credentialsFilepath, host, "new")
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(service.credentials[host].Password, ShouldEqual, "new")

			repositories, err := service.remote.GetRepositories(context.Background())
			So(err, ShouldBeNil)
			So(repositories, ShouldResemble, []string{"repo/a"})
		})

		Convey("A deleted file keeps the previous credentials", func() {
			_, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			client := service.rc

			So(os.Remove(credentialsFilepath), ShouldBeNil)
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)

			So(service.rc == client, ShouldBeTrue)
			So(service.credentials[host].Password, ShouldEqual, "old")
		})

		Convey("A sync entry point picks up a rotated credential", func() {
			upstream, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			upstream.setPassword("new")
			writeCredentialsFile(t, credentialsFilepath, host, "new")

			// GetNextRepo checks the credentials file before it queries the upstream catalog;
			// with the stale credentials the catalog request would be rejected
			_, err = service.GetNextRepo("")
			So(err, ShouldBeNil)
			So(upstream.lastPresented(), ShouldEqual, "user:new")
		})

		Convey("A rotation whose client rebuild fails is retried without another change", func() {
			upstream, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			client := service.rc

			upstream.setPassword("new")
			writeCredentialsFile(t, credentialsFilepath, host, "new")

			// a regular file where a certificate directory is expected makes newClient fail,
			// as a certificate that cannot be read for now does
			service.config.CertDir = path.Join(t.TempDir(), "certs")
			So(os.WriteFile(service.config.CertDir, []byte("not a directory"), 0o600), ShouldBeNil)

			So(service.refreshRegistryTemporaryCredentials(), ShouldNotBeNil)
			So(service.rc == client, ShouldBeTrue)

			// the cause goes away; the file does not change again
			service.config.CertDir = ""

			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(service.rc == client, ShouldBeFalse)
			So(service.credentials[host].Password, ShouldEqual, "new")

			repositories, err := service.remote.GetRepositories(context.Background())
			So(err, ShouldBeNil)
			So(repositories, ShouldResemble, []string{"repo/a"})
			So(upstream.lastPresented(), ShouldEqual, "user:new")
		})

		Convey("A failed rebuild leaves the previous clients in place when streaming", func() {
			upstream, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			stream := true

			service, err := New(
				syncconf.RegistryConfig{URLs: []string{"http://" + host}, Stream: &stream},
				credentialsFilepath, nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{},
				log.NewTestLogger(),
			)
			So(err, ShouldBeNil)
			So(service.priorityRC, ShouldNotBeNil)

			client, hosts, priorityClient := service.rc, service.hosts, service.priorityRC
			remote := service.remote

			// the next rebuild builds its main client, then fails on the priority client
			previous, builds := newClientFn, 0
			newClientFn = func(opts syncconf.RegistryConfig, credentials syncconf.CredentialsFile, logger log.Logger,
			) (*regclient.RegClient, []regconfig.Host, error) {
				builds++
				if builds == 2 {
					return nil, nil, errors.New("the priority client cannot be built")
				}

				return previous(opts, credentials, logger)
			}
			defer func() { newClientFn = previous }()

			upstream.setPassword("new")
			writeCredentialsFile(t, credentialsFilepath, host, "new")

			So(service.refreshRegistryTemporaryCredentials(), ShouldNotBeNil)
			So(builds, ShouldEqual, 2)

			// every client and the credentials are still the previous ones
			So(service.rc == client, ShouldBeTrue)
			So(service.hosts, ShouldResemble, hosts)
			So(service.priorityRC == priorityClient, ShouldBeTrue)
			So(service.remote == remote, ShouldBeTrue)
			So(service.credentials[host].Password, ShouldEqual, "old")
			So(service.credentialsFileInfo, ShouldBeNil)

			// the next builds succeed; the file does not change again
			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(builds, ShouldEqual, 4)

			So(service.rc == client, ShouldBeFalse)
			So(service.priorityRC == priorityClient, ShouldBeFalse)
			So(service.priorityRC, ShouldNotBeNil)
			So(service.remote == remote, ShouldBeFalse)
			So(service.credentials[host].Password, ShouldEqual, "new")

			repositories, err := service.remote.GetRepositories(context.Background())
			So(err, ShouldBeNil)
			So(repositories, ShouldResemble, []string{"repo/a"})
			So(upstream.lastPresented(), ShouldEqual, "user:new")
		})

		Convey("Concurrent refreshes after a rotation are safe", func() {
			upstream, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			upstream.setPassword("new")
			writeCredentialsFile(t, credentialsFilepath, host, "new")

			var (
				waitGroup sync.WaitGroup
				mutex     sync.Mutex
				errs      []error
			)

			for range 10 {
				waitGroup.Add(1)

				go func() {
					defer waitGroup.Done()

					for range 3 {
						if refreshErr := service.refreshRegistryTemporaryCredentials(); refreshErr != nil {
							mutex.Lock()
							errs = append(errs, refreshErr)
							mutex.Unlock()
						}
					}
				}()
			}

			waitGroup.Wait()

			So(errs, ShouldBeEmpty)
			So(service.credentials[host].Password, ShouldEqual, "new")

			repositories, err := service.remote.GetRepositories(context.Background())
			So(err, ShouldBeNil)
			So(repositories, ShouldResemble, []string{"repo/a"})
		})

		Convey("A change undone while the refresh waits for the write lock is not reloaded", func() {
			_, host := newRepoUpstream(t, "old")
			writeCredentialsFile(t, credentialsFilepath, host, "old")

			service, err := newFileCredentialsService(t, "http://"+host, credentialsFilepath)
			So(err, ShouldBeNil)

			client := service.rc
			loadedModTime := service.credentialsFileInfo.ModTime()

			writeCredentialsFile(t, credentialsFilepath, host, "new")

			// Held for reading, the lock lets the refresh see the change and then makes it
			// wait for writing; once it waits, TryRLock fails because a writer is pending.
			service.clientLock.RLock()

			done := make(chan error, 1)

			go func() { done <- service.reloadFileCredentials() }()

			deadline := time.Now().Add(10 * time.Second)

			for time.Now().Before(deadline) && service.clientLock.TryRLock() {
				service.clientLock.RUnlock()
				time.Sleep(time.Millisecond)
			}

			// the refresh waits for writing now
			So(service.clientLock.TryRLock(), ShouldBeFalse)

			// meanwhile the file is back to what the service loaded, fingerprint included
			writeCredentialsFile(t, credentialsFilepath, host, "old")
			So(os.Chtimes(credentialsFilepath, loadedModTime, loadedModTime), ShouldBeNil)

			service.clientLock.RUnlock()

			So(<-done, ShouldBeNil)
			So(service.rc == client, ShouldBeTrue)
			So(service.credentials[host].Password, ShouldEqual, "old")

			So(service.refreshRegistryTemporaryCredentials(), ShouldBeNil)
			So(service.rc == client, ShouldBeTrue)
		})
	})
}

// mockCheckService is a minimal Service implementation for exercising
// BaseOnDemand.ShouldCheckUpstreamManifest and on-demand-in-background helpers.
type mockCheckService struct {
	shouldCheckUpstreamFn           func(repo, reference string) bool
	syncImageFn                     func(ctx context.Context, repo, reference string) error
	isOnDemandInBackgroundForRepoFn func(repo string) bool
	syncImageCalls                  atomic.Int32
}

func (s *mockCheckService) GetNextRepo(_ string) (string, error) { return "", nil }

func (s *mockCheckService) SyncRepo(_ context.Context, _ string) error { return nil }

func (s *mockCheckService) SyncImage(ctx context.Context, repo, reference string) error {
	s.syncImageCalls.Add(1)

	if s.syncImageFn != nil {
		return s.syncImageFn(ctx, repo, reference)
	}

	return nil
}

func (s *mockCheckService) SyncReferrers(_ context.Context, _ string, _ string, _ []string) error {
	return nil
}

func (s *mockCheckService) ResetCatalog() {}

func (s *mockCheckService) CanRetryOnError() bool { return false }

func (s *mockCheckService) GetSyncTimeout() time.Duration { return time.Minute }

func (s *mockCheckService) ShouldCheckUpstream(repo, reference string) bool {
	if s.shouldCheckUpstreamFn != nil {
		return s.shouldCheckUpstreamFn(repo, reference)
	}

	return true
}

func (s *mockCheckService) IsOnDemandInBackgroundForRepo(repo string) bool {
	if s.isOnDemandInBackgroundForRepoFn != nil {
		return s.isOnDemandInBackgroundForRepoFn(repo)
	}

	return false
}

func TestOnDemandQueueImage(t *testing.T) {
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	finished := make(chan struct{})

	backgroundService := &mockCheckService{
		isOnDemandInBackgroundForRepoFn: func(repo string) bool {
			return repo == "library/test"
		},
		syncImageFn: func(ctx context.Context, _, _ string) error {
			started <- ctx
			<-release
			close(finished)

			return nil
		},
	}
	blockingService := &mockCheckService{
		isOnDemandInBackgroundForRepoFn: func(string) bool { return false },
		syncImageFn: func(context.Context, string, string) error {
			t.Fatal("blocking registry should not run for onDemandInBackground repo")

			return nil
		},
	}

	onDemand := NewOnDemand(log.NewTestLogger())
	onDemand.Add(blockingService)
	onDemand.Add(backgroundService)

	if !onDemand.ShouldQueueOnDemandSync("library/test") {
		t.Fatal("expected on-demand-in-background sync to be enabled for matching repo")
	}

	if onDemand.ShouldQueueOnDemandSync("library/other") {
		t.Fatal("expected on-demand-in-background sync to respect repository filter")
	}

	requestContext, cancel := context.WithCancel(context.Background())
	cancel()

	onDemand.QueueImage(requestContext, "library/test", "latest")

	var syncContext context.Context

	select {
	case syncContext = <-started:
	case <-time.After(time.Second):
		t.Fatal("background sync did not start")
	}

	if syncContext.Err() != nil {
		t.Fatalf("background sync inherited request cancellation: %v", syncContext.Err())
	}

	// Second queue while the first is in flight must not spawn another SyncImage.
	onDemand.QueueImage(requestContext, "library/test", "latest")

	select {
	case <-started:
		t.Fatal("expected spawn dedup; second background sync started")
	case <-time.After(50 * time.Millisecond):
	}

	if backgroundService.syncImageCalls.Load() != 1 {
		t.Fatalf("expected one background sync, got %d", backgroundService.syncImageCalls.Load())
	}

	if blockingService.syncImageCalls.Load() != 0 {
		t.Fatalf("expected blocking registry unused, got %d calls", blockingService.syncImageCalls.Load())
	}

	close(release)

	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("background sync did not finish")
	}
}

func TestOnDemandQueueImageLogsSyncError(t *testing.T) {
	finished := make(chan struct{})

	service := &mockCheckService{
		isOnDemandInBackgroundForRepoFn: func(string) bool { return true },
		syncImageFn: func(context.Context, string, string) error {
			defer close(finished)

			return zerr.ErrManifestNotFound
		},
	}
	onDemand := NewOnDemand(log.NewTestLogger())
	onDemand.Add(service)

	onDemand.QueueImage(context.Background(), "library/test", "latest")

	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("background sync did not finish")
	}
}

func TestOnDemandQueueImagePerRepoServices(t *testing.T) {
	finished := make(chan struct{})

	libraryService := &mockCheckService{
		isOnDemandInBackgroundForRepoFn: func(repo string) bool {
			return repo == "library/test"
		},
		syncImageFn: func(context.Context, string, string) error {
			close(finished)

			return nil
		},
	}
	otherService := &mockCheckService{
		isOnDemandInBackgroundForRepoFn: func(repo string) bool {
			return repo == "other/test"
		},
		syncImageFn: func(context.Context, string, string) error {
			t.Fatal("other registry should not sync library/test")

			return nil
		},
	}

	onDemand := NewOnDemand(log.NewTestLogger())
	onDemand.Add(otherService)
	onDemand.Add(libraryService)

	onDemand.QueueImage(context.Background(), "library/test", "latest")

	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("background sync did not finish")
	}

	if otherService.syncImageCalls.Load() != 0 {
		t.Fatalf("expected zero calls to other registry, got %d", otherService.syncImageCalls.Load())
	}

	if libraryService.syncImageCalls.Load() != 1 {
		t.Fatalf("expected one call to library registry, got %d", libraryService.syncImageCalls.Load())
	}
}

func TestBaseServiceIsOnDemandInBackgroundForRepo(t *testing.T) {
	enabled := true
	content := []syncconf.Content{{Prefix: "library/test"}}
	service := &BaseService{
		config: syncconf.RegistryConfig{
			OnDemand:             true,
			OnDemandInBackground: &enabled,
			Content:              content,
		},
		contentManager: NewContentManager(content, log.NewTestLogger()),
	}

	if !service.IsOnDemandInBackgroundForRepo("library/test") {
		t.Fatal("expected configured repository to use on-demand-in-background sync")
	}

	if service.IsOnDemandInBackgroundForRepo("library/other") {
		t.Fatal("expected content filtering to exclude repository")
	}

	service.config.Content = nil
	if !service.IsOnDemandInBackgroundForRepo("library/other") {
		t.Fatal("expected empty content rules to allow any repository")
	}

	enabled = false
	if service.IsOnDemandInBackgroundForRepo("library/test") {
		t.Fatal("expected disabled on-demand-in-background sync to reject repository")
	}

	enabled = true
	service.config.OnDemand = false
	if service.IsOnDemandInBackgroundForRepo("library/test") {
		t.Fatal("expected on-demand-in-background to require onDemand")
	}
}
func (s *mockCheckService) FetchManifest(_ context.Context, _, _ string) (manifest.Manifest, error) {
	return nil, nil
}

func (s *mockCheckService) IsStreamingForRepo(_ string) bool { return false }

func (s *mockCheckService) IsImageLocal(_, _ string, _ godigest.Digest) (bool, error) {
	return false, nil
}

func TestManifestCheckTracker(t *testing.T) {
	Convey("A reference that was never checked is due for an upstream check", t, func() {
		tracker := newManifestCheckTracker(time.Hour)

		So(tracker.ShouldCheckUpstream("repo", "latest"), ShouldBeTrue)
	})

	Convey("A reference checked within the interval is served locally", t, func() {
		tracker := newManifestCheckTracker(time.Hour)
		tracker.MarkChecked("repo", "latest")

		So(tracker.ShouldCheckUpstream("repo", "latest"), ShouldBeFalse)

		Convey("Only the marked reference is throttled", func() {
			So(tracker.ShouldCheckUpstream("repo", "v1"), ShouldBeTrue)
			So(tracker.ShouldCheckUpstream("other", "latest"), ShouldBeTrue)
		})
	})

	Convey("A reference checked before the interval elapsed is due again and dropped", t, func() {
		tracker := newManifestCheckTracker(time.Millisecond)
		tracker.MarkChecked("repo", "latest")

		time.Sleep(5 * time.Millisecond)

		So(tracker.ShouldCheckUpstream("repo", "latest"), ShouldBeTrue)
		So(tracker.store, ShouldNotContainKey, trackerKey("repo", "latest"))
	})

	Convey("Keys of different repo and reference pairs never collide", t, func() {
		tracker := newManifestCheckTracker(time.Hour)
		tracker.MarkChecked("a", "b/c")

		So(tracker.ShouldCheckUpstream("a/b", "c"), ShouldBeTrue)
	})

	Convey("The sweep period is never shorter than the minimum", t, func() {
		So(newManifestCheckTracker(time.Second).evictPeriod(), ShouldEqual, minEvictPeriod)
		So(newManifestCheckTracker(24*time.Hour).evictPeriod(), ShouldEqual, 24*time.Hour)
	})

	Convey("MarkChecked sweeps expired entries once the sweep period has passed", t, func() {
		tracker := newManifestCheckTracker(time.Millisecond)

		for i := range 100 {
			tracker.MarkChecked("repo", "tag"+strconv.Itoa(i))
		}

		So(len(tracker.store), ShouldEqual, 100)

		time.Sleep(5 * time.Millisecond)

		// force the sweep to be due, then mark one more reference
		tracker.lastEvict = time.Now().Add(-2 * minEvictPeriod)
		tracker.MarkChecked("repo", "fresh")

		So(len(tracker.store), ShouldEqual, 1)
		So(tracker.store, ShouldContainKey, trackerKey("repo", "fresh"))
	})

	Convey("Concurrent access is safe", t, func() {
		tracker := newManifestCheckTracker(time.Hour)

		var waitGroup sync.WaitGroup

		for i := range 50 {
			waitGroup.Add(2)

			go func(idx int) {
				defer waitGroup.Done()
				tracker.MarkChecked("repo", "tag"+strconv.Itoa(idx))
			}(i)

			go func(idx int) {
				defer waitGroup.Done()
				tracker.ShouldCheckUpstream("repo", "tag"+strconv.Itoa(idx))
			}(i)
		}

		waitGroup.Wait()

		So(len(tracker.store), ShouldEqual, 50)
	})
}

func TestBaseServiceShouldCheckUpstream(t *testing.T) {
	Convey("Without manifestCheckInterval every request checks upstream", t, func() {
		service := &BaseService{config: syncconf.RegistryConfig{}}

		So(service.checkTracker, ShouldBeNil)
		So(service.ShouldCheckUpstream("repo", "latest"), ShouldBeTrue)

		Convey("Marking a check is a no-op", func() {
			service.markUpstreamChecked("repo", "latest")
			So(service.ShouldCheckUpstream("repo", "latest"), ShouldBeTrue)
		})
	})

	Convey("With manifestCheckInterval a marked reference is throttled", t, func() {
		service := &BaseService{checkTracker: newManifestCheckTracker(time.Hour)}

		So(service.ShouldCheckUpstream("repo", "latest"), ShouldBeTrue)

		service.markUpstreamChecked("repo", "latest")
		So(service.ShouldCheckUpstream("repo", "latest"), ShouldBeFalse)
	})

	Convey("With a negative manifestCheckInterval no reference is checked upstream", t, func() {
		service, err := New(syncconf.RegistryConfig{
			URLs:                  []string{"http://localhost:9999"},
			OnDemand:              true,
			ManifestCheckInterval: -1,
		}, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(service.checkTracker, ShouldBeNil)
		So(service.ShouldCheckUpstream("repo", "latest"), ShouldBeFalse)
		So(service.ShouldCheckUpstream("repo", "v1.0.0"), ShouldBeFalse)
	})

	Convey("New wires the tracker only when the interval is configured", t, func() {
		withInterval, err := New(syncconf.RegistryConfig{
			URLs:                  []string{"http://localhost:9999"},
			ManifestCheckInterval: time.Hour,
		}, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(withInterval.checkTracker, ShouldNotBeNil)

		withoutInterval, err := New(syncconf.RegistryConfig{
			URLs: []string{"http://localhost:9999"},
		}, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)
		So(withoutInterval.checkTracker, ShouldBeNil)
	})
}

func TestBaseServiceIsStreamingForRepo(t *testing.T) {
	Convey("Streaming disabled means no repo streams, regardless of Content", t, func() {
		service := &BaseService{config: syncconf.RegistryConfig{}}
		So(service.IsStreamingForRepo("any/repo"), ShouldBeFalse)
	})

	stream := true

	Convey("Streaming enabled with no Content rules streams every repo", t, func() {
		service := &BaseService{config: syncconf.RegistryConfig{Stream: &stream}}
		So(service.IsStreamingForRepo("any/repo"), ShouldBeTrue)
	})

	Convey("Streaming enabled with Content rules is gated per repo", t, func() {
		content := []syncconf.Content{{Prefix: "streamed/**"}}
		service := &BaseService{
			config:         syncconf.RegistryConfig{Stream: &stream, Content: content},
			contentManager: NewContentManager(content, log.NewTestLogger()),
		}
		So(service.IsStreamingForRepo("streamed/foo"), ShouldBeTrue)
		So(service.IsStreamingForRepo("other/foo"), ShouldBeFalse)
	})
}

func TestBaseServiceExclude(t *testing.T) {
	stream := true
	inBackground := true

	Convey("Excluded repos are not synced from a registry without content rules", t, func() {
		service := &BaseService{
			config: syncconf.RegistryConfig{
				OnDemand:              true,
				OnDemandInBackground:  &inBackground,
				Stream:                &stream,
				ManifestCheckInterval: -1,
				Exclude:               []string{"private/**", "/internal/app/"},
			},
			contentManager: NewContentManager(nil, log.NewTestLogger()),
			log:            log.NewTestLogger(),
		}

		for _, repo := range []string{"private", "private/app", "private/team/app", "internal/app"} {
			So(service.getRemoteRepo(repo), ShouldEqual, "")
			So(service.IsStreamingForRepo(repo), ShouldBeFalse)
			So(service.IsOnDemandInBackgroundForRepo(repo), ShouldBeFalse)
			// a registry that doesn't serve repo can't skip the check for the ones that do
			So(service.ShouldCheckUpstream(repo, "latest"), ShouldBeTrue)
		}

		for _, repo := range []string{"library/alpine", "internal/app/sub", "privateapp"} {
			So(service.getRemoteRepo(repo), ShouldEqual, repo)
			So(service.IsStreamingForRepo(repo), ShouldBeTrue)
			So(service.IsOnDemandInBackgroundForRepo(repo), ShouldBeTrue)
			So(service.ShouldCheckUpstream(repo, "latest"), ShouldBeFalse)
		}
	})

	Convey("Exclude rules win over content rules and match the local repo name", t, func() {
		content := []syncconf.Content{{Prefix: "upstream/**", Destination: "/mirror", StripPrefix: true}}
		service := &BaseService{
			config: syncconf.RegistryConfig{
				OnDemand: true,
				Stream:   &stream,
				Content:  content,
				Exclude:  []string{"mirror/private/**"},
			},
			contentManager: NewContentManager(content, log.NewTestLogger()),
			log:            log.NewTestLogger(),
		}

		So(service.getRemoteRepo("mirror/private/app"), ShouldEqual, "")
		So(service.IsStreamingForRepo("mirror/private/app"), ShouldBeFalse)

		So(service.getRemoteRepo("mirror/public/app"), ShouldEqual, "upstream/public/app")
		So(service.IsStreamingForRepo("mirror/public/app"), ShouldBeTrue)

		Convey("GetNextRepo skips upstream repos whose local name is excluded", func() {
			service.repositories = []string{"upstream/private/app", "upstream/public/app", "upstream/private/db"}

			repo, err := service.GetNextRepo("")
			So(err, ShouldBeNil)
			So(repo, ShouldEqual, "upstream/public/app")

			repo, err = service.GetNextRepo(repo)
			So(err, ShouldBeNil)
			So(repo, ShouldEqual, "")
		})
	})

	Convey("On demand syncs of excluded repos fail before any upstream request", t, func() {
		var requests atomic.Int32

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()

		service, err := New(syncconf.RegistryConfig{
			URLs:     []string{server.URL},
			OnDemand: true,
			Exclude:  []string{"private/**"},
		}, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
		So(err, ShouldBeNil)

		ctx := context.Background()
		digest := godigest.FromString("manifest")

		_, err = service.FetchManifest(ctx, "private/app", "latest")
		So(err, ShouldWrap, zerr.ErrSyncImageFilteredOut)

		err = service.SyncImage(ctx, "private/app", "latest")
		So(err, ShouldWrap, zerr.ErrSyncImageFilteredOut)

		err = service.SyncImageForStream(ctx, "private/app", "latest", digest)
		So(err, ShouldWrap, zerr.ErrSyncImageFilteredOut)

		err = service.SyncReferrers(ctx, "private/app", digest.String(), nil)
		So(err, ShouldWrap, zerr.ErrSyncImageFilteredOut)

		So(requests.Load(), ShouldEqual, 0)
	})
}

func TestBaseServiceIsImageLocal(t *testing.T) {
	digest := godigest.FromString("manifest")

	Convey("Local only when the destination already holds repo:reference at digest", t, func() {
		for _, tc := range []struct {
			skip  bool
			err   error
			local bool
		}{
			{skip: true, local: true},
			{skip: false, local: false},
			// A storage error is returned, not treated as absence.
			{skip: false, err: zerr.ErrStoragePermanent, local: false},
		} {
			service := &BaseService{destination: mocks.SyncDestinationMock{
				CanSkipImageFn: func(repo, tag string, dig godigest.Digest) (bool, error) {
					So(repo, ShouldEqual, "repo")
					So(tag, ShouldEqual, "latest")
					So(dig, ShouldEqual, digest)

					return tc.skip, tc.err
				},
			}}
			local, err := service.IsImageLocal("repo", "latest", digest)
			So(err, ShouldEqual, tc.err)
			So(local, ShouldEqual, tc.local)
		}
	})
}

func TestOnDemandStreamAndBackgroundOnDifferentRegistries(t *testing.T) {
	Convey("A stream registry and an onDemandInBackground registry matching the same repo", t, func() {
		enabled := true
		content := []syncconf.Content{{Prefix: "library/**"}}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(&BaseService{
			config:         syncconf.RegistryConfig{OnDemand: true, Stream: &enabled, Content: content},
			contentManager: NewContentManager(content, log.NewTestLogger()),
		})
		onDemand.Add(&BaseService{
			config: syncconf.RegistryConfig{
				OnDemand: true, OnDemandInBackground: &enabled, Content: content,
			},
			contentManager: NewContentManager(content, log.NewTestLogger()),
		})

		// Both are true for the shared repo; getImageManifest checks the queue first, which is why
		// background mode wins.
		So(onDemand.ShouldQueueOnDemandSync("library/test"), ShouldBeTrue)
		So(onDemand.IsStreamingEnabledForRepo("library/test"), ShouldBeTrue)

		So(onDemand.ShouldQueueOnDemandSync("other/test"), ShouldBeFalse)
		So(onDemand.IsStreamingEnabledForRepo("other/test"), ShouldBeFalse)
	})
}

func TestBaseServiceGetSyncTimeout(t *testing.T) {
	Convey("An unset SyncTimeout falls back to the default", t, func() {
		service := &BaseService{config: syncconf.RegistryConfig{}}
		So(service.GetSyncTimeout(), ShouldEqual, syncConstants.DefaultSyncTimeout)
	})

	Convey("A configured SyncTimeout is used as-is", t, func() {
		service := &BaseService{config: syncconf.RegistryConfig{SyncTimeout: 5 * time.Minute}}
		So(service.GetSyncTimeout(), ShouldEqual, 5*time.Minute)
	})
}

func TestManifestCheckTimeout(t *testing.T) {
	Convey("manifestCheckTimeout bounds the upstream manifest request of on-demand sync", t, func() {
		// An upstream that answers the version check but never answers a manifest request.
		hung := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			if strings.Contains(request.URL.Path, "/manifests/") {
				select {
				case <-request.Context().Done():
				case <-hung:
				}

				return
			}

			response.WriteHeader(http.StatusOK)
		}))

		defer upstream.Close()
		defer close(hung)

		const manifestCheckTimeout = 200 * time.Millisecond

		// syncCtxTimeout stands in for the sync's own timeout (SyncTimeout); a request that
		// manifestCheckTimeout doesn't bound runs until it expires.
		const syncCtxTimeout = 2 * time.Second

		newService := func(timeout time.Duration) *BaseService {
			logger := log.NewTestLogger()

			service := &BaseService{
				config: syncconf.RegistryConfig{
					URLs:                 []string{upstream.URL},
					OnDemand:             true,
					ManifestCheckTimeout: timeout,
				},
				credentials:    syncconf.CredentialsFile{},
				contentManager: NewContentManager(nil, logger),
				log:            logger,
				destination: &mocks.SyncDestinationMock{
					GetImageReferenceFn: func(repo, tag string) (ref.Ref, error) {
						return ref.New("local/" + repo + ":" + tag)
					},
					CleanupImageFn: func(imageReference ref.Ref, repo string) error {
						return nil
					},
				},
			}

			So(service.init(), ShouldBeNil)

			return service
		}

		timed := func(syncFn func(ctx context.Context) error) (time.Duration, error) {
			ctx, cancel := context.WithTimeout(context.Background(), syncCtxTimeout)
			defer cancel()

			start := time.Now()
			err := syncFn(ctx)

			return time.Since(start), err
		}

		Convey("SyncImage fails once the timeout expires", func() {
			service := newService(manifestCheckTimeout)

			elapsed, err := timed(func(ctx context.Context) error {
				return service.SyncImage(ctx, "some/repo", "latest")
			})
			So(err, ShouldNotBeNil)
			So(isTransientRemoteConnectivityErr(err), ShouldBeTrue)
			So(elapsed, ShouldBeGreaterThanOrEqualTo, manifestCheckTimeout)
			So(elapsed, ShouldBeLessThan, syncCtxTimeout)
		})

		Convey("FetchManifest fails once the timeout expires", func() {
			service := newService(manifestCheckTimeout)

			elapsed, err := timed(func(ctx context.Context) error {
				_, err := service.FetchManifest(ctx, "some/repo", "latest")

				return err
			})
			So(err, ShouldNotBeNil)
			So(isTransientRemoteConnectivityErr(err), ShouldBeTrue)
			So(elapsed, ShouldBeGreaterThanOrEqualTo, manifestCheckTimeout)
			So(elapsed, ShouldBeLessThan, syncCtxTimeout)
		})

		Convey("Without it SyncImage waits for the sync's own timeout", func() {
			service := newService(0)

			elapsed, err := timed(func(ctx context.Context) error {
				return service.SyncImage(ctx, "some/repo", "latest")
			})
			So(err, ShouldNotBeNil)
			So(elapsed, ShouldBeGreaterThanOrEqualTo, syncCtxTimeout)
		})

		Convey("It does not bound the pinned sync that feeds streamed blobs", func() {
			service := newService(manifestCheckTimeout)

			elapsed, err := timed(func(ctx context.Context) error {
				return service.SyncImageForStream(ctx, "some/repo", "latest", godigest.FromString("manifest"))
			})
			So(err, ShouldNotBeNil)
			So(elapsed, ShouldBeGreaterThanOrEqualTo, syncCtxTimeout)
		})
	})
}

func TestOnDemandShouldCheckUpstreamManifest(t *testing.T) {
	Convey("With no services configured the check is due", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())

		So(onDemand.ShouldCheckUpstreamManifest("repo", "latest"), ShouldBeTrue)
	})

	Convey("A single service reporting a recent check is enough to serve locally", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(&mockCheckService{})
		onDemand.Add(&mockCheckService{
			shouldCheckUpstreamFn: func(_, _ string) bool { return false },
		})

		So(onDemand.ShouldCheckUpstreamManifest("repo", "latest"), ShouldBeFalse)
	})

	Convey("All services reporting a due check means upstream is contacted", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(&mockCheckService{})

		So(onDemand.ShouldCheckUpstreamManifest("repo", "latest"), ShouldBeTrue)
	})

	Convey("A negative interval only applies to the repos its registry's content rules match", t, func() {
		newService := func(prefix string, interval time.Duration) *BaseService {
			service, err := New(syncconf.RegistryConfig{
				URLs:                  []string{"http://localhost:9999"},
				OnDemand:              true,
				Content:               []syncconf.Content{{Prefix: prefix}},
				ManifestCheckInterval: interval,
			}, "", nil, t.TempDir(), storage.StoreController{}, nil, mocks.MetaDBMock{}, log.NewTestLogger())
			So(err, ShouldBeNil)

			return service
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(newService("immutable/**", -1))
		onDemand.Add(newService("mutable/**", 0))

		So(onDemand.ShouldCheckUpstreamManifest("immutable/app", "latest"), ShouldBeFalse)
		So(onDemand.ShouldCheckUpstreamManifest("mutable/app", "latest"), ShouldBeTrue)
	})
}

func TestGetRepoListPagination(t *testing.T) {
	Convey("getRepoList follows catalog pagination", t, func() {
		type page struct {
			repos []string
			link  string
		}

		// Pages are keyed by the `last` value they accept; anything else gets ECR's 405.
		listAll := func(pages map[string]page) ([]string, error) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v2/_catalog" {
					return // ping
				}

				page, ok := pages[r.URL.Query().Get("last")]
				if !ok {
					w.WriteHeader(http.StatusMethodNotAllowed)

					return
				}

				if page.link != "" {
					w.Header().Set("Link", page.link)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string][]string{"repositories": page.repos})
			}))
			defer server.Close()

			logger := log.NewTestLogger()

			client, hosts, err := newClient(syncconf.RegistryConfig{URLs: []string{server.URL}}, nil, logger)
			So(err, ShouldBeNil)

			return NewRemoteRegistry(client, hosts, logger).GetRepositories(context.Background())
		}

		Convey("opaque Link cursors (ECR)", func() {
			repos, err := listAll(map[string]page{
				"":      {[]string{"a", "b"}, `<https://ecr.example/v2/_catalog?n=2&last=tok%3D%3D>; rel=next`},
				"tok==": {[]string{}, `</v2/_catalog?last=x>; rel="prev", </v2/_catalog?last=tok2>; rel="next"`},
				"tok2":  {[]string{"c"}, ""},
			})
			So(err, ShouldBeNil)
			So(repos, ShouldResemble, []string{"a", "b", "c"})
		})

		Convey("RFC 8288 rel forms", func() {
			repos, err := listAll(map[string]page{
				"":   {[]string{"a"}, `</v2/_catalog?last=t1>; title="x" ; REL = "alternate next"`},
				"t1": {[]string{"b"}, `</v2/_catalog?last=t0>; type=x ,  </v2/_catalog?last=t2>;rel=Next`},
				"t2": {[]string{"c"}, `</v2/_catalog?last=t3>; title="1 < 2, x; rel=prev \" >"; rel="next"`},
				"t3": {[]string{"d"}, `</v2/_catalog?last=t0>; title="a, rel=next"; rel=prev; rel=next`},
			})
			So(err, ShouldBeNil)
			So(repos, ShouldResemble, []string{"a", "b", "c", "d"})
		})

		Convey("repository-name Link cursors (distribution)", func() {
			repos, err := listAll(map[string]page{
				"":  {[]string{"a", "b"}, `</v2/_catalog?last=b&n=2>; rel="next"`},
				"b": {[]string{"c"}, `</v2/_catalog?last=a>; rel="prev"`},
			})
			So(err, ShouldBeNil)
			So(repos, ShouldResemble, []string{"a", "b", "c"})
		})

		Convey("no Link headers", func() {
			repos, err := listAll(map[string]page{
				"":  {[]string{"a", "b"}, ""},
				"b": {[]string{"c"}, ""},
				"c": {[]string{}, ""},
			})
			So(err, ShouldBeNil)
			So(repos, ShouldResemble, []string{"a", "b", "c"})
		})

		Convey("cursor cycles terminate", func() {
			repos, err := listAll(map[string]page{
				"":   {[]string{"a"}, `</v2/_catalog?last=t1>; rel="next"`},
				"t1": {[]string{"b"}, `</v2/_catalog?last=t2>; rel="next"`},
				"t2": {[]string{"c"}, `</v2/_catalog?last=t1>; rel="next"`},
			})
			So(err, ShouldBeNil)
			So(repos, ShouldResemble, []string{"a", "b", "c"})
		})

		Convey("next links without a usable last stop with the repositories listed so far", func() {
			for _, link := range []string{`</v2/_catalog?next_page=x>; rel="next"`, `</v2/_catalog?last=%zz>; rel="next"`} {
				repos, err := listAll(map[string]page{
					"":   {[]string{"a"}, `</v2/_catalog?last=t1>; rel="next"`},
					"t1": {[]string{"b"}, link},
				})
				So(err, ShouldBeNil)
				So(repos, ShouldResemble, []string{"a", "b"})
			}
		})
	})
}

// fakeStreamManagerForOnDemand is a minimal StreamManager for testing FetchManifestForStream.
type fakeStreamManagerForOnDemand struct {
	mu       sync.Mutex
	staged   map[string]*StreamableManifest
	storeErr error
}

func newFakeStreamManagerForOnDemand() *fakeStreamManagerForOnDemand {
	return &fakeStreamManagerForOnDemand{staged: map[string]*StreamableManifest{}}
}

func (f *fakeStreamManagerForOnDemand) ConnectClient(_, _ string, _ io.Writer) (BlobCopier, error) {
	return nil, zerr.ErrBlobNotFoundInActiveStreams
}

func (f *fakeStreamManagerForOnDemand) DownloadStreamedBlobs(_ context.Context, _, _ string, _, _ BlobFetcher,
) map[godigest.Digest]string {
	return nil
}

// StoreImageForStreaming keeps the real "first stage wins" behavior: a second call for the same
// repo:reference gets the first manifest back.
func (f *fakeStreamManagerForOnDemand) StoreImageForStreaming(repo, reference string, m *StreamableManifest,
) (*StreamableManifest, error) {
	if f.storeErr != nil {
		return nil, f.storeErr
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	key := repo + ":" + reference
	if existing, ok := f.staged[key]; ok {
		existing.onSynced = append(existing.onSynced, m.onSynced...)

		return existing, nil
	}

	f.staged[key] = m

	return m, nil
}

func (f *fakeStreamManagerForOnDemand) StreamingImageManifest(repo, reference string) (*StreamableManifest, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.staged[repo+":"+reference]

	return m, ok
}

func (f *fakeStreamManagerForOnDemand) JoinStreamingImage(repo, reference string,
	onSynced func(manifest.Manifest),
) (*StreamableManifest, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	m, ok := f.staged[repo+":"+reference]
	if ok && onSynced != nil {
		m.onSynced = append(m.onSynced, onSynced)
	}

	return m, ok
}

func (f *fakeStreamManagerForOnDemand) RemoveStreamingImage(repo, reference string, synced bool) {
	f.mu.Lock()
	m, ok := f.staged[repo+":"+reference]
	delete(f.staged, repo+":"+reference)
	f.mu.Unlock()

	if ok && synced {
		for _, onSynced := range m.onSynced {
			onSynced(m.referenceManifest)
		}
	}

	// As the real one: a flight that joined m waits for this.
	if ok && m.done != nil {
		m.synced = synced
		close(m.done)
	}
}

func (f *fakeStreamManagerForOnDemand) HasStreamsForRepo(_ string) bool {
	return false
}

func (f *fakeStreamManagerForOnDemand) CachedBlobInfo(_, _ string) (int64, string, error) {
	return 0, "", zerr.ErrBlobNotFound
}

// fakeStreamService is a minimal Service for testing FetchManifestForStream with FetchManifest and
// the deduped SyncImage.
type fakeStreamService struct {
	fetchManifestFn func(ctx context.Context, repo, reference string) (manifest.Manifest, error)
	// syncImageCalls counts SyncImage calls; if syncImageBlock is set, each call waits on it,
	// holding the sync in flight.
	syncImageCalls int32
	syncImageBlock chan struct{}
	syncImageErr   error
	// localDigest, if set, is reported as already committed locally by IsImageLocal.
	localDigest godigest.Digest
	// localErr, if set, is returned by IsImageLocal as a storage failure.
	localErr error
	// notStreaming makes IsStreamingForRepo false, as after a reload that turned streaming off.
	notStreaming bool
}

func (s *fakeStreamService) GetNextRepo(_ string) (string, error) { return "", nil }

func (s *fakeStreamService) SyncRepo(_ context.Context, _ string) error { return nil }

func (s *fakeStreamService) SyncImage(_ context.Context, _, _ string) error {
	atomic.AddInt32(&s.syncImageCalls, 1)

	if s.syncImageBlock != nil {
		<-s.syncImageBlock
	}

	return s.syncImageErr
}

func (s *fakeStreamService) SyncReferrers(_ context.Context, _ string, _ string, _ []string) error {
	return nil
}

func (s *fakeStreamService) ResetCatalog() {}

func (s *fakeStreamService) CanRetryOnError() bool { return false }

func (s *fakeStreamService) GetSyncTimeout() time.Duration { return time.Minute }

func (s *fakeStreamService) ShouldCheckUpstream(_, _ string) bool { return true }

func (s *fakeStreamService) FetchManifest(ctx context.Context, repo, reference string,
) (manifest.Manifest, error) {
	if s.fetchManifestFn != nil {
		return s.fetchManifestFn(ctx, repo, reference)
	}

	return nil, nil
}

func (s *fakeStreamService) IsStreamingForRepo(_ string) bool { return !s.notStreaming }

func (s *fakeStreamService) IsImageLocal(_, _ string, digest godigest.Digest) (bool, error) {
	return s.localDigest != "" && s.localDigest == digest, s.localErr
}

func (s *fakeStreamService) IsOnDemandInBackgroundForRepo(_ string) bool { return false }

// newTestIndexForStream returns a real multi-arch index from a local OCI layout, for fakes to return.
func newTestIndexForStream(t *testing.T) manifest.Manifest {
	t.Helper()

	root, storeCtrl := newTestStore(t)
	writeOCIMultiPlatformIndex(t, storeCtrl, "stream-index-repo")

	regClient := regclient.New()
	srcRef := mustOCIDirRef(t, repoPath(root, "stream-index-repo"), predictTestTag)

	man, err := regClient.ManifestGet(context.Background(), srcRef)
	if err != nil {
		t.Fatalf("failed to fetch test index: %v", err)
	}

	t.Cleanup(func() { regClient.Close(context.Background(), man.GetRef()) })

	return man
}

// newTestManifestForStream returns a real manifest.Manifest from a local OCI layout, for fakes to
// return.
func newTestManifestForStream(t *testing.T) manifest.Manifest {
	t.Helper()

	root, storeCtrl := newTestStore(t)
	writeOCISingleManifest(t, storeCtrl, "stream-repo")

	regClient := regclient.New()
	srcRef := mustOCIDirRef(t, repoPath(root, "stream-repo"), predictTestTag)

	man, err := regClient.ManifestGet(context.Background(), srcRef)
	if err != nil {
		t.Fatalf("failed to fetch test manifest: %v", err)
	}

	t.Cleanup(func() { regClient.Close(context.Background(), man.GetRef()) })

	return man
}

// stageOnFirstJoinMiss misses its first JoinStreamingImage and stages manifest right after, as a
// leader staging (and releasing its slot) in between would.
type stageOnFirstJoinMiss struct {
	*fakeStreamManagerForOnDemand
	manifest manifest.Manifest
	missed   bool
}

func (f *stageOnFirstJoinMiss) JoinStreamingImage(repo, reference string,
	onSynced func(manifest.Manifest),
) (*StreamableManifest, bool) {
	if !f.missed {
		f.missed = true

		_, _ = f.StoreImageForStreaming(repo, reference, NewStreamableManifest(f.manifest))

		return nil, false
	}

	return f.fakeStreamManagerForOnDemand.JoinStreamingImage(repo, reference, onSynced)
}

func TestStagingSlotOwnership(t *testing.T) {
	Convey("A waiter of an ended plain flight does not drop a slot a new streaming leader adopted", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		key := onDemandKey(onDemandKindImage, "repo", "latest")

		// A streaming request joined a plain flight, which has since ended.
		waiterSlot := onDemand.acquireStaging(key)

		// Before that waiter handles its result, a new streaming request leads the next flight.
		leaderSlot := onDemand.acquireStaging(key)
		So(leaderSlot, ShouldEqual, waiterSlot)

		closeStaging := onDemand.adoptStaging(key)

		// The old waiter now handles its result.
		onDemand.releaseStaging(key, waiterSlot)

		// A request arriving before the leader stages still waits on the leader's channel.
		joiner := onDemand.acquireStaging(key)
		So(joiner, ShouldEqual, leaderSlot)

		closeStaging()

		select {
		case <-joiner.done:
		default:
			t.Fatal("joiner's staging channel was not closed by the leader")
		}

		onDemand.releaseStaging(key, joiner)
		onDemand.releaseStaging(key, leaderSlot)

		So(onDemand.staging, ShouldBeEmpty)
	})

	Convey("A leader staging between the first check and taking a slot is still joined", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		man := newTestManifestForStream(t)
		fakeSM := &stageOnFirstJoinMiss{
			fakeStreamManagerForOnDemand: newFakeStreamManagerForOnDemand(),
			manifest:                     man,
		}
		onDemand.SetStreamManager(fakeSM)

		service := &fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				return nil, zerr.ErrBlobNotFound
			},
		}
		onDemand.Add(service)

		result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(err, ShouldBeNil)
		So(result, ShouldEqual, man)
		// Joined the staged image instead of entering a flight.
		So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 0)
		So(onDemand.staging, ShouldBeEmpty)
	})

	Convey("A canceled request stops waiting while its flight goes on", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		fakeSM := newFakeStreamManagerForOnDemand()
		onDemand.SetStreamManager(fakeSM)

		man := newTestManifestForStream(t)
		fetching := make(chan struct{})
		release := make(chan struct{})
		onDemand.Add(&fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				close(fetching)
				<-release

				return man, nil
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)

		go func() {
			_, err := onDemand.FetchManifestForStream(ctx, "repo", "latest", nil)
			done <- err
		}()

		<-fetching
		cancel()

		select {
		case err := <-done:
			So(errors.Is(err, context.Canceled), ShouldBeTrue)
		case <-time.After(5 * time.Second):
			t.Fatal("FetchManifestForStream kept waiting after its context was canceled")
		}

		// The detached flight still stages and syncs, then cleans up after itself.
		close(release)

		for i := 0; i < 500; i++ {
			onDemand.stagingMu.Lock()
			pending := len(onDemand.staging)
			onDemand.stagingMu.Unlock()

			fakeSM.mu.Lock()
			pending += len(fakeSM.staged)
			fakeSM.mu.Unlock()

			if pending == 0 {
				break
			}

			time.Sleep(10 * time.Millisecond)
		}

		onDemand.stagingMu.Lock()
		So(onDemand.staging, ShouldBeEmpty)
		onDemand.stagingMu.Unlock()
	})

	Convey("A slot no leader adopted is dropped by the last request holding it", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		key := onDemandKey(onDemandKindImage, "repo", "latest")

		first := onDemand.acquireStaging(key)
		second := onDemand.acquireStaging(key)

		onDemand.releaseStaging(key, first)
		So(onDemand.staging, ShouldContainKey, key)

		onDemand.releaseStaging(key, second)
		So(onDemand.staging, ShouldBeEmpty)
	})
}

func TestFetchManifestForStream(t *testing.T) {
	Convey("A manifest already staged for streaming is served from cache without contacting any service", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		fakeSM := newFakeStreamManagerForOnDemand()
		onDemand.SetStreamManager(fakeSM)

		man := newTestManifestForStream(t)
		_, storeErr := fakeSM.StoreImageForStreaming("repo", "latest", NewStreamableManifest(man))
		So(storeErr, ShouldBeNil)

		called := false
		onDemand.Add(&fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				called = true

				return nil, nil
			},
		})

		result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(err, ShouldBeNil)
		So(result, ShouldEqual, man)
		So(called, ShouldBeFalse)
	})

	Convey("After a reload that stopped streaming the repo, a reference still staged is joined", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		fakeSM := newFakeStreamManagerForOnDemand()
		onDemand.SetStreamManager(fakeSM)

		man := newTestManifestForStream(t)
		_, storeErr := fakeSM.StoreImageForStreaming("repo", "latest", NewStreamableManifest(man))
		So(storeErr, ShouldBeNil)

		fetched := false
		service := &fakeStreamService{
			notStreaming: true,
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				fetched = true

				return nil, nil
			},
		}
		onDemand.Add(service)

		result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(err, ShouldBeNil)
		So(result, ShouldEqual, man)
		So(fetched, ShouldBeFalse)
		So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 0)
	})

	Convey("If that stream has just ended, the plain on-demand sync runs instead", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(newFakeStreamManagerForOnDemand())

		fetched := false
		service := &fakeStreamService{
			notStreaming: true,
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				fetched = true

				return nil, nil
			},
		}
		onDemand.Add(service)

		result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(err, ShouldEqual, zerr.ErrSyncNotStreamed)
		So(result, ShouldBeNil)
		So(fetched, ShouldBeFalse)
		So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 1)
	})

	Convey("An index is synced by the plain on-demand sync: nothing is staged", t, func() {
		fakeSM := newFakeStreamManagerForOnDemand()
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(fakeSM)

		index := newTestIndexForStream(t)
		service := &fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				return index, nil
			},
		}
		onDemand.Add(service)

		result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(err, ShouldEqual, zerr.ErrSyncNotStreamed)
		So(result, ShouldBeNil)

		fakeSM.mu.Lock()
		So(fakeSM.staged, ShouldBeEmpty)
		fakeSM.mu.Unlock()
		So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 1)
	})

	Convey("An image already local at the upstream digest is synced by the plain on-demand sync: nothing is staged",
		t, func() {
			fakeSM := newFakeStreamManagerForOnDemand()
			onDemand := NewOnDemand(log.NewTestLogger())
			onDemand.SetStreamManager(fakeSM)

			man := newTestManifestForStream(t)
			service := &fakeStreamService{
				fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
					return man, nil
				},
				localDigest: man.GetDescriptor().Digest,
			}
			onDemand.Add(service)

			result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
			So(err, ShouldEqual, zerr.ErrSyncNotStreamed)
			So(result, ShouldBeNil)

			fakeSM.mu.Lock()
			So(fakeSM.staged, ShouldBeEmpty)
			fakeSM.mu.Unlock()
			// The plain sync still runs: it skips the copy and records the upstream check.
			So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 1)
		})

	Convey("A storage error checking the local image is not streamed: the plain sync surfaces it", t, func() {
		fakeSM := newFakeStreamManagerForOnDemand()
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(fakeSM)

		man := newTestManifestForStream(t)
		service := &fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				return man, nil
			},
			localErr: zerr.ErrStorageTransient,
		}
		onDemand.Add(service)

		result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(errors.Is(err, zerr.ErrSyncNotStreamed), ShouldBeTrue)
		So(result, ShouldBeNil)

		fakeSM.mu.Lock()
		So(fakeSM.staged, ShouldBeEmpty)
		fakeSM.mu.Unlock()
		So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 1)
	})

	Convey("An image local at an older digest is still staged and streamed", t, func() {
		fakeSM := newFakeStreamManagerForOnDemand()
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(fakeSM)

		man := newTestManifestForStream(t)
		onDemand.Add(&fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				return man, nil
			},
			localDigest: godigest.FromString("an older manifest"),
		})

		result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(err, ShouldBeNil)
		So(result, ShouldEqual, man)
	})

	Convey("A request finding a plain sync in flight joins it instead of staging a second one", t, func() {
		fakeSM := newFakeStreamManagerForOnDemand()
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(fakeSM)

		var fetchCalls int32

		block := make(chan struct{})
		service := &fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				atomic.AddInt32(&fetchCalls, 1)

				return newTestManifestForStream(t), nil
			},
			syncImageBlock: block,
		}
		onDemand.Add(service)

		plainDone := make(chan error, 1)

		go func() { plainDone <- onDemand.SyncImage(context.Background(), "repo", "latest") }()

		for i := 0; i < 100 && atomic.LoadInt32(&service.syncImageCalls) < 1; i++ {
			time.Sleep(10 * time.Millisecond)
		}

		So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 1)

		streamDone := make(chan error, 1)

		go func() {
			_, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
			streamDone <- err
		}()

		// It waits on the plain sync rather than returning a staged manifest.
		select {
		case err := <-streamDone:
			t.Fatalf("returned before the in-flight sync ended: %v", err)
		case <-time.After(200 * time.Millisecond):
		}

		close(block)

		So(<-plainDone, ShouldBeNil)
		So(<-streamDone, ShouldEqual, zerr.ErrSyncNotStreamed)
		So(atomic.LoadInt32(&fetchCalls), ShouldEqual, 0)
		So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 1)

		fakeSM.mu.Lock()
		So(fakeSM.staged, ShouldBeEmpty)
		fakeSM.mu.Unlock()
	})

	Convey("A hard failure of the not-streamed sync reaches the caller as the opaque client error", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(newFakeStreamManagerForOnDemand())
		onDemand.Add(&fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				return newTestIndexForStream(t), nil
			},
			syncImageErr: zerr.ErrStoragePermanent,
		})

		_, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(errors.Is(err, zerr.ErrSyncNotStreamed), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrStoragePermanent), ShouldBeFalse)
	})

	Convey("A policy rejection is surfaced by the plain sync, not masked as ErrBlobNotFound", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(newFakeStreamManagerForOnDemand())
		onDemand.Add(&fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				return nil, zerr.ErrSyncImageNotSigned
			},
			syncImageErr: zerr.ErrSyncImageNotSigned,
		})

		_, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
		So(errors.Is(err, zerr.ErrSyncNotStreamed), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncImageNotSigned), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrBlobNotFound), ShouldBeFalse)
	})

	Convey("Concurrent calls for the same repo:reference trigger at most one background SyncImage", t, func(conv C) {
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(newFakeStreamManagerForOnDemand())

		man := newTestManifestForStream(t)
		block := make(chan struct{})
		service := &fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				return man, nil
			},
			syncImageBlock: block,
		}
		onDemand.Add(service)

		const numConcurrent = 5

		var wg sync.WaitGroup

		wg.Add(numConcurrent)

		for range numConcurrent {
			go func() {
				defer wg.Done()

				_, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
				conv.So(err, ShouldBeNil)
			}()
		}

		wg.Wait()

		// Every call has returned and started its background sync. Let them all reach the
		// singleflight before releasing the leader, so none becomes a second leader.
		for i := 0; i < 50 && atomic.LoadInt32(&service.syncImageCalls) < 1; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)

		close(block)

		// Let the leader finish and share its result.
		time.Sleep(200 * time.Millisecond)

		So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 1)
	})

	Convey("Requests arriving while the leader is still fetching wait for it to stage and join it", t, func(conv C) {
		onDemand := NewOnDemand(log.NewTestLogger())
		fakeSM := newFakeStreamManagerForOnDemand()
		onDemand.SetStreamManager(fakeSM)

		man := newTestManifestForStream(t)

		var fetchCalls int32

		release := make(chan struct{})

		service := &fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				atomic.AddInt32(&fetchCalls, 1)
				<-release

				return man, nil
			},
			// Hold the leader's sync, so the entry is still staged for the checks below.
			syncImageBlock: make(chan struct{}),
		}
		onDemand.Add(service)

		const numConcurrent = 4

		results := make([]manifest.Manifest, numConcurrent)

		var wg sync.WaitGroup

		wg.Add(numConcurrent)

		for i := range numConcurrent {
			go func(i int) {
				defer wg.Done()

				result, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest", nil)
				conv.So(err, ShouldBeNil)
				results[i] = result
			}(i)
		}

		// Let every request arrive while the leader's fetch is held.
		for i := 0; i < 100 && atomic.LoadInt32(&fetchCalls) < 1; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)

		close(release)
		wg.Wait()

		So(atomic.LoadInt32(&fetchCalls), ShouldEqual, 1)

		staged, ok := fakeSM.StreamingImageManifest("repo", "latest")
		So(ok, ShouldBeTrue)

		for i := range numConcurrent {
			So(results[i], ShouldEqual, staged.referenceManifest)
		}

		close(service.syncImageBlock)
	})
}

// TestFetchManifestForStreamJoinerOnSynced: a request that joins an already staged stream still
// gets its onSynced call once the stager's background sync commits.
func TestFetchManifestForStreamJoinerOnSynced(t *testing.T) {
	Convey("Both the stager's and a joiner's onSynced run after the background sync commits", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.SetStreamManager(newFakeStreamManagerForOnDemand())

		man := newTestManifestForStream(t)
		block := make(chan struct{})
		onDemand.Add(&fakeStreamService{
			fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
				return man, nil
			},
			syncImageBlock: block,
		})

		stagerSynced := make(chan manifest.Manifest, 1)
		joinerSynced := make(chan manifest.Manifest, 1)

		_, err := onDemand.FetchManifestForStream(context.Background(), "repo", "latest",
			func(m manifest.Manifest) { stagerSynced <- m })
		So(err, ShouldBeNil)

		// The background sync is blocked, so this call joins the staged entry.
		_, err = onDemand.FetchManifestForStream(context.Background(), "repo", "latest",
			func(m manifest.Manifest) { joinerSynced <- m })
		So(err, ShouldBeNil)

		close(block)

		for _, ch := range []chan manifest.Manifest{stagerSynced, joinerSynced} {
			var synced manifest.Manifest

			select {
			case synced = <-ch:
			case <-time.After(5 * time.Second):
			}

			So(synced, ShouldEqual, man)
		}
	})
}

// TestStageForStreamSourceUniqueAcrossReloads: a reload keeps the stream manager but builds a new
// BaseOnDemand, whose registry at index 0 may be a different upstream. Its streams must not share
// the pre-reload registry's in-flight downloads of the same digest.
func TestStageForStreamSourceUniqueAcrossReloads(t *testing.T) {
	Convey("Registries at the same index before and after a reload don't share streams", t, func() {
		_, storeCtrl := newTestStore(t)
		streamManager := newTestStreamManager(t, storeCtrl, 0)
		man := newTestManifestForStream(t)

		stage := func(repo string) *StreamableManifest {
			onDemand := NewOnDemand(log.NewTestLogger())
			onDemand.SetStreamManager(streamManager)
			onDemand.Add(&fakeStreamService{
				fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
					return man, nil
				},
			})

			staged, idx, joined, err := onDemand.stageForStream(context.Background(), repo, "latest", nil)
			So(err, ShouldBeNil)
			So(joined, ShouldBeFalse)
			So(idx, ShouldEqual, 0)

			t.Cleanup(func() { streamManager.RemoveStreamingImage(repo, "latest", false) })

			return staged
		}

		before := stage("repo-before-reload")
		after := stage("repo-after-reload")

		So(after.source, ShouldNotEqual, before.source)

		streamManager.streamLock.Lock()
		defer streamManager.streamLock.Unlock()

		So(before.streamKeys, ShouldNotBeEmpty)

		for key := range before.streamKeys {
			So(after.streamKeys, ShouldNotContainKey, key)
			So(streamManager.refCounts[key], ShouldEqual, 1)
		}
	})
}

// joinChecksMiss wraps a stream manager so that join checks miss, as if another flight staged the
// reference just after them.
type joinChecksMiss struct {
	*ChunkingStreamManager
}

func (*joinChecksMiss) JoinStreamingImage(_, _ string, _ func(manifest.Manifest)) (*StreamableManifest, bool) {
	return nil, false
}

// TestStreamOrSyncImageJoinsPreReloadStream: when a flight from before a reload stages the same
// reference between this flight's join check and its own staging, this flight serves that staged
// manifest and waits for its sync, instead of starting a second sync beside it.
func TestStreamOrSyncImageJoinsPreReloadStream(t *testing.T) {
	for _, synced := range []bool{true, false} {
		Convey(fmt.Sprintf("Joining a pre-reload stream whose sync succeeds=%t", synced), t, func() {
			_, storeCtrl := newTestStore(t)
			streamManager := newTestStreamManager(t, storeCtrl, 0)
			man := newTestManifestForStream(t)

			// The pre-reload flight's staged entry.
			_, err := streamManager.StoreImageForStreaming("repo", "latest", NewStreamableManifest(man))
			So(err, ShouldBeNil)

			onDemand := NewOnDemand(log.NewTestLogger())
			onDemand.SetStreamManager(&joinChecksMiss{ChunkingStreamManager: streamManager})

			service := &fakeStreamService{
				fetchManifestFn: func(_ context.Context, _, _ string) (manifest.Manifest, error) {
					return man, nil
				},
			}
			onDemand.Add(service)

			var onSyncedCalls atomic.Int32

			onSynced := func(manifest.Manifest) { onSyncedCalls.Add(1) }

			key := onDemandKey(onDemandKindImage, "repo", "latest")
			slot := onDemand.acquireStaging(key)

			defer onDemand.releaseStaging(key, slot)

			outcome := make(chan manifest.Manifest, 1)
			result := make(chan error, 1)

			go func() {
				result <- onDemand.streamOrSyncImage(context.Background(), "repo", "latest", onSynced, outcome)
			}()

			So(<-outcome, ShouldEqual, man)

			// It waits on the pre-reload sync rather than finishing or syncing itself.
			select {
			case err := <-result:
				t.Fatalf("flight ended (%v) before the joined sync did", err)
			case <-time.After(100 * time.Millisecond):
			}

			So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 0)

			// The pre-reload flight finishes and unstages its entry.
			streamManager.RemoveStreamingImage("repo", "latest", synced)

			select {
			case err := <-result:
				if synced {
					So(err, ShouldBeNil)
					So(onSyncedCalls.Load(), ShouldEqual, 1)
				} else {
					So(err, ShouldEqual, zerr.ErrSyncJoinedStreamFailed)
					So(onSyncedCalls.Load(), ShouldEqual, 0)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("flight must end once the joined sync is unstaged")
			}

			So(atomic.LoadInt32(&service.syncImageCalls), ShouldEqual, 0)
		})
	}
}
