//go:build sync

package sync

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	"github.com/regclient/regclient/types/errs"
	. "github.com/smartystreets/goconvey/convey"

	"github.com/regclient/regclient/types/manifest"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/log"
)

// stubOnDemandService is a synchronous Service stub for BaseOnDemand unit tests.
type stubOnDemandService struct {
	syncImageErr           error
	syncImageFn            func() error // overrides syncImageErr, for errors that change per call
	syncReferrersErr       error
	canRetry               bool
	maxRetries             int
	retryDelay             time.Duration
	timeout                time.Duration
	syncImageCalls         int
	onDemandInBackground   bool
	isOnDemandInBackground func(repo string) bool
}

func (s *stubOnDemandService) GetNextRepo(_ string) (string, error) { return "", nil }

func (s *stubOnDemandService) SyncRepo(_ context.Context, _ string) error { return nil }

func (s *stubOnDemandService) SyncImage(_ context.Context, _, _ string) error {
	s.syncImageCalls++

	if s.syncImageFn != nil {
		return s.syncImageFn()
	}

	return s.syncImageErr
}

func (s *stubOnDemandService) SyncReferrers(_ context.Context, _, _ string, _ []string) error {
	return s.syncReferrersErr
}

func (s *stubOnDemandService) ResetCatalog() {}

func (s *stubOnDemandService) CanRetryOnError() bool { return s.canRetry }

func (s *stubOnDemandService) GetRetryOptions() (int, time.Duration) {
	return s.maxRetries, s.retryDelay
}

func (s *stubOnDemandService) GetSyncTimeout() time.Duration {
	if s.timeout == 0 {
		return time.Minute
	}

	return s.timeout
}

func (s *stubOnDemandService) ShouldCheckUpstream(_, _ string) bool { return true }

func (s *stubOnDemandService) IsOnDemandInBackgroundForRepo(repo string) bool {
	if s.isOnDemandInBackground != nil {
		return s.isOnDemandInBackground(repo)
	}

	return s.onDemandInBackground
}

func (s *stubOnDemandService) FetchManifest(_ context.Context, _, _ string) (manifest.Manifest, error) {
	return nil, zerr.ErrManifestNotFound
}

func (s *stubOnDemandService) IsStreamingForRepo(_ string) bool { return false }

func (s *stubOnDemandService) IsImageLocal(_, _ string, _ godigest.Digest) (bool, error) {
	return false, nil
}

func TestOnDemandDockerCompatPreference(t *testing.T) {
	Convey("SyncImage prefers docker-compat over a later skippable miss", t, func() {
		dockerErr := fmt.Errorf("%w: docker list", zerr.ErrSyncDockerCompatRequired)
		first := &stubOnDemandService{syncImageErr: dockerErr, canRetry: false}
		second := &stubOnDemandService{syncImageErr: zerr.ErrSyncImageFilteredOut, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.SyncImage(context.Background(), "repo", "tag")
		// docker-compat is a hard config failure from the client's point of view.
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeTrue)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}

func TestOnDemandKeepsHardErrorOverLaterFilter(t *testing.T) {
	Convey("SyncImage keeps a hard failure when a later registry is filtered out", t, func() {
		hardErr := &os.PathError{Op: "write", Path: "/var/lib/registry/blob", Err: syscall.ENOSPC}
		first := &stubOnDemandService{syncImageErr: hardErr, canRetry: false}
		second := &stubOnDemandService{syncImageErr: zerr.ErrSyncImageFilteredOut, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.SyncImage(context.Background(), "docker-hub/app", "tag")
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncImageFilteredOut), ShouldBeFalse)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}

func TestOnDemandKeepsUnauthorizedOverLaterFilter(t *testing.T) {
	Convey("SyncImage keeps upstream auth failure when a later registry is filtered out", t, func() {
		first := &stubOnDemandService{syncImageErr: zerr.ErrUnauthorizedAccess, canRetry: false}
		second := &stubOnDemandService{syncImageErr: zerr.ErrSyncImageFilteredOut, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.SyncImage(context.Background(), "docker-hub/app", "tag")
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncImageFilteredOut), ShouldBeFalse)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}

func TestOnDemandPrefersSoftMissOverDialFailure(t *testing.T) {
	Convey("SyncImage prefers a soft miss over an earlier remote dial failure", t, func() {
		dialErr := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		first := &stubOnDemandService{syncImageErr: dialErr, canRetry: false}
		second := &stubOnDemandService{syncImageErr: zerr.ErrRepoNotFound, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.SyncImage(context.Background(), "missing/app", "tag")
		So(errors.Is(err, zerr.ErrRepoNotFound), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeFalse)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}

func TestOnDemandClientInvalidReferenceStaysSoft(t *testing.T) {
	Convey("SyncImage keeps client ErrInvalidReference as a soft miss (not opaque 503)", t, func() {
		// GetImageReference returns ErrInvalidReference for a bad client reference
		// when the configured host is usable; that must stay 404-shaped.
		svc := &stubOnDemandService{syncImageErr: errs.ErrInvalidReference, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(svc)

		err := onDemand.SyncImage(context.Background(), "repo", "BAD TAG")
		So(errors.Is(err, errs.ErrInvalidReference), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeFalse)
		So(svc.syncImageCalls, ShouldEqual, 1)
	})
}

func TestOnDemandPrefersAuthOverEarlierDialFailure(t *testing.T) {
	Convey("SyncImage prefers auth failure over an earlier remote dial failure", t, func() {
		dialErr := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		first := &stubOnDemandService{syncImageErr: dialErr, canRetry: false}
		second := &stubOnDemandService{syncImageErr: zerr.ErrUnauthorizedAccess, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.SyncImage(context.Background(), "docker-hub/app", "tag")
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeTrue)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}

func TestClassifyOnDemandClientError(t *testing.T) {
	Convey("classifyOnDemandClientError maps hard failures to ErrSyncInternal", t, func() {
		tlsErr := &url.Error{
			Op:  "GET",
			URL: "https://upstream.example/v2/repo/manifests/tag",
			Err: x509.UnknownAuthorityError{},
		}
		enospcErr := &os.PathError{Op: "write", Path: "/var/lib/registry/blob", Err: syscall.ENOSPC}

		So(errors.Is(classifyOnDemandClientError(tlsErr), zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(zerr.ErrUnauthorizedAccess), zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(context.DeadlineExceeded), zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(errs.ErrCanceled), zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(enospcErr), zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(&net.OpError{Op: "dial", Err: errors.New("connection refused")}),
			zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(errs.ErrHTTPStatus), zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(errs.ErrHTTPRateLimit), zerr.ErrSyncInternal), ShouldBeTrue)
		storageNetErr := fmt.Errorf("%w: %w", zerr.ErrStorageTransient,
			&net.OpError{Op: "dial", Err: errors.New("connection refused")})
		So(errors.Is(classifyOnDemandClientError(storageNetErr), zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(zerr.ErrSyncImageFilteredOut), zerr.ErrSyncImageFilteredOut),
			ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(zerr.ErrRepoNotFound), zerr.ErrRepoNotFound), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(errs.ErrInvalidReference), errs.ErrInvalidReference), ShouldBeTrue)
		// Non-empty sync staging without index.json: BadLayout wraps RepoNotFound → hard 503.
		stagingLayoutErr := fmt.Errorf("%w: %w", zerr.ErrRepoBadLayout, zerr.ErrRepoNotFound)
		So(isSoftOnDemandSyncErr(stagingLayoutErr), ShouldBeFalse)
		So(errors.Is(classifyOnDemandClientError(stagingLayoutErr), zerr.ErrSyncInternal), ShouldBeTrue)
		// Host-config stamp wraps regclient ErrInvalidReference; must stay weak → 503.
		hostParseErr := fmt.Errorf("%w: %w", zerr.ErrSyncParseRemoteRepo, errs.ErrInvalidReference)
		So(isSoftOnDemandSyncErr(hostParseErr), ShouldBeFalse)
		So(isTransientRemoteConnectivityErr(hostParseErr), ShouldBeTrue)
		So(errors.Is(classifyOnDemandClientError(hostParseErr), zerr.ErrSyncInternal), ShouldBeTrue)
		// Detached syncCtx: Canceled is an internal abort, not client disconnect → opaque 503.
		So(errors.Is(classifyOnDemandClientError(context.Canceled), zerr.ErrSyncInternal), ShouldBeTrue)
		So(classifyOnDemandClientError(nil), ShouldBeNil)
	})
}

func TestIsTransientRemoteConnectivityErr(t *testing.T) {
	Convey("isTransientRemoteConnectivityErr classifies unanswered remotes and excludes storage", t, func() {
		So(isTransientRemoteConnectivityErr(nil), ShouldBeFalse)
		So(isTransientRemoteConnectivityErr(zerr.ErrStorageMissing), ShouldBeFalse)
		So(isTransientRemoteConnectivityErr(zerr.ErrStoragePermanent), ShouldBeFalse)
		So(isTransientRemoteConnectivityErr(zerr.ErrStorageTransient), ShouldBeFalse)
		storageDial := fmt.Errorf("%w: %w", zerr.ErrStorageMissing,
			&net.OpError{Op: "dial", Err: errors.New("connection refused")})
		So(isTransientRemoteConnectivityErr(storageDial), ShouldBeFalse)
		storageTLS := fmt.Errorf("%w: %w", zerr.ErrStorageTransient,
			&url.Error{Op: "GET", URL: "https://s3.example/blob", Err: x509.UnknownAuthorityError{}})
		So(isTransientRemoteConnectivityErr(storageTLS), ShouldBeFalse)

		So(isTransientRemoteConnectivityErr(context.DeadlineExceeded), ShouldBeTrue)
		So(isTransientRemoteConnectivityErr(errs.ErrCanceled), ShouldBeTrue)
		So(isTransientRemoteConnectivityErr(zerr.ErrSyncPingRegistry), ShouldBeTrue)
		So(isTransientRemoteConnectivityErr(errs.ErrInvalidReference), ShouldBeFalse)
		So(isTransientRemoteConnectivityErr(zerr.ErrSyncParseRemoteRepo), ShouldBeTrue)
		So(isTransientRemoteConnectivityErr(&net.OpError{Op: "dial", Err: errors.New("connection refused")}),
			ShouldBeTrue)
		So(isTransientRemoteConnectivityErr(&net.DNSError{Err: "no such host", Name: "missing.invalid"}),
			ShouldBeTrue)
		tlsUnknownCA := &url.Error{
			Op:  "GET",
			URL: "https://upstream.example/v2/",
			Err: x509.UnknownAuthorityError{},
		}
		So(isTransientRemoteConnectivityErr(tlsUnknownCA), ShouldBeTrue)
		So(isTransientRemoteConnectivityErr(x509.HostnameError{Host: "upstream.example"}), ShouldBeTrue)
		// HTTPS client against plaintext HTTP: *url.Error with no net/x509 cause.
		httpsToHTTP := &url.Error{
			Op:  "Get",
			URL: "https://upstream.example/v2/",
			Err: errors.New("http: server gave HTTP response to HTTPS client"),
		}
		So(isTransientRemoteConnectivityErr(httpsToHTTP), ShouldBeTrue)
		So(isTransientRemoteConnectivityErr(zerr.ErrUnauthorizedAccess), ShouldBeFalse)
	})
}

func TestRankOnDemandErr(t *testing.T) {
	Convey("rankOnDemandErr covers soft/connectivity/docker-compat precedence", t, func() {
		dialErr := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		parseRepoErr := zerr.ErrSyncParseRemoteRepo
		tlsErr := &url.Error{
			Op:  "GET",
			URL: "https://upstream.example/v2/",
			Err: x509.UnknownAuthorityError{},
		}
		httpsToHTTP := &url.Error{
			Op:  "Get",
			URL: "https://upstream.example/v2/",
			Err: errors.New("http: server gave HTTP response to HTTPS client"),
		}
		soft := zerr.ErrRepoNotFound
		auth := zerr.ErrUnauthorizedAccess
		docker := zerr.ErrSyncDockerCompatRequired
		hard := errors.New("commit failed")

		So(rankOnDemandErr(soft, nil), ShouldEqual, soft)
		So(rankOnDemandErr(nil, soft), ShouldEqual, soft)

		// Soft first: connectivity from a dead sibling must not replace the soft miss.
		So(rankOnDemandErr(soft, dialErr), ShouldEqual, soft)
		So(rankOnDemandErr(soft, parseRepoErr), ShouldEqual, soft)
		So(rankOnDemandErr(soft, tlsErr), ShouldEqual, soft)
		So(rankOnDemandErr(soft, httpsToHTTP), ShouldEqual, soft)
		// Soft first: a later actionable hard failure wins.
		So(rankOnDemandErr(soft, auth), ShouldEqual, auth)

		// Hard first: soft miss must not mask auth/storage-style failures.
		So(rankOnDemandErr(auth, soft), ShouldEqual, auth)
		// Connectivity first: soft miss from a registry that answered wins.
		So(rankOnDemandErr(dialErr, soft), ShouldEqual, soft)
		So(rankOnDemandErr(parseRepoErr, soft), ShouldEqual, soft)
		So(rankOnDemandErr(tlsErr, soft), ShouldEqual, soft)
		So(rankOnDemandErr(httpsToHTTP, soft), ShouldEqual, soft)

		// Among hard errors, docker-compat is preferred either side.
		So(rankOnDemandErr(hard, docker), ShouldEqual, docker)
		So(rankOnDemandErr(docker, hard), ShouldEqual, docker)

		// Connectivity loses to a later non-connectivity hard failure.
		So(rankOnDemandErr(dialErr, auth), ShouldEqual, auth)
		So(rankOnDemandErr(parseRepoErr, auth), ShouldEqual, auth)
		So(rankOnDemandErr(tlsErr, auth), ShouldEqual, auth)
		So(rankOnDemandErr(httpsToHTTP, auth), ShouldEqual, auth)
		// Non-connectivity hard failure stays preferred over later connectivity.
		So(rankOnDemandErr(auth, dialErr), ShouldEqual, auth)
		So(rankOnDemandErr(auth, parseRepoErr), ShouldEqual, auth)
		So(rankOnDemandErr(auth, tlsErr), ShouldEqual, auth)
		So(rankOnDemandErr(auth, httpsToHTTP), ShouldEqual, auth)

		// Two ordinary hard failures: keep the first.
		So(rankOnDemandErr(auth, hard), ShouldEqual, auth)
	})
}

func TestOnDemandPrefersSoftMissOverParseRemoteRepo(t *testing.T) {
	Convey("SyncImage prefers a soft miss over an earlier ErrSyncParseRemoteRepo", t, func() {
		first := &stubOnDemandService{syncImageErr: zerr.ErrSyncParseRemoteRepo, canRetry: false}
		second := &stubOnDemandService{syncImageErr: zerr.ErrManifestNotFound, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.SyncImage(context.Background(), "missing/app", "tag")
		So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeFalse)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}

func TestOnDemandPrefersSoftMissOverTLSFailure(t *testing.T) {
	Convey("SyncImage prefers a soft miss over an earlier TLS verify failure", t, func() {
		tlsErr := &url.Error{
			Op:  "GET",
			URL: "https://upstream.example/v2/repo/manifests/tag",
			Err: x509.UnknownAuthorityError{},
		}
		first := &stubOnDemandService{syncImageErr: tlsErr, canRetry: false}
		second := &stubOnDemandService{syncImageErr: zerr.ErrManifestNotFound, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.SyncImage(context.Background(), "missing/app", "tag")
		So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeFalse)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}

func TestOnDemandPrefersSoftMissOverHTTPSToHTTP(t *testing.T) {
	Convey("SyncImage prefers a soft miss over HTTPS-to-plaintext HTTP transport failure", t, func() {
		httpsToHTTP := &url.Error{
			Op:  "Get",
			URL: "https://upstream.example/v2/repo/manifests/tag",
			Err: errors.New("http: server gave HTTP response to HTTPS client"),
		}
		first := &stubOnDemandService{syncImageErr: httpsToHTTP, canRetry: false}
		second := &stubOnDemandService{syncImageErr: zerr.ErrManifestNotFound, canRetry: false}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.SyncImage(context.Background(), "missing/app", "tag")
		So(errors.Is(err, zerr.ErrManifestNotFound), ShouldBeTrue)
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeFalse)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}

func TestSyncImageClassifiesSharedBackgroundFlight(t *testing.T) {
	Convey("SyncImage classifies a raw error shared from a background-style flight leader", t, func() {
		hardErr := &os.PathError{Op: "write", Path: "/var/lib/registry/blob", Err: syscall.ENOSPC}
		onDemand := NewOnDemand(log.NewTestLogger())

		started := make(chan struct{})
		release := make(chan struct{})
		key := onDemandKey(onDemandKindImage, "repo", "tag")

		// Mimic maybeRetryInBackground: same key, raw sync result, no classify in the closure.
		go func() {
			_ = onDemand.doOnDemandFlight(key, "repo", "tag",
				"image already demanded, on-demand sync result was shared",
				func() error {
					close(started)
					<-release

					return hardErr
				})
		}()

		<-started

		errCh := make(chan error, 1)

		go func() {
			errCh <- onDemand.SyncImage(context.Background(), "repo", "tag")
		}()

		// Let the SyncImage caller join the in-flight background leader before it finishes.
		time.Sleep(50 * time.Millisecond)
		close(release)

		err := <-errCh
		So(errors.Is(err, zerr.ErrSyncInternal), ShouldBeTrue)
		So(errors.Is(err, hardErr), ShouldBeFalse)
	})
}

func TestOnDemandNoBackgroundWhenCannotRetry(t *testing.T) {
	Convey("non-skippable error without retries does not schedule background work", t, func() {
		svc := &stubOnDemandService{
			syncImageErr: errors.New("upstream unavailable"),
			canRetry:     false,
		}
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(svc)

		err := onDemand.SyncImage(context.Background(), "repo", "tag")
		So(err, ShouldNotBeNil)

		count := 0
		onDemand.requestStore.Range(func(_, _ any) bool {
			count++

			return true
		})
		So(count, ShouldEqual, 0)
	})
}

func TestOnDemandBackgroundRetriesUntilUpstreamIsBack(t *testing.T) {
	Convey("the background routine retries maxRetries times, retryDelay apart", t, func() {
		unavailable := errors.New("upstream unavailable")

		var calls atomic.Int32

		svc := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 10 * time.Millisecond}
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(svc)

		// the routine is done once it gives up its requestStore slot
		waitForRoutine := func() {
			for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(5 * time.Millisecond) {
				pending := false

				onDemand.requestStore.Range(func(_, _ any) bool {
					pending = true

					return false
				})

				if !pending {
					return
				}
			}

			t.Fatal("background retry routine did not exit")
		}

		Convey("and syncs the image once the upstream answers again", func() {
			// the request and the routine's first attempt fail, its second succeeds
			svc.syncImageFn = func() error {
				if calls.Add(1) <= 2 {
					return unavailable
				}

				return nil
			}

			So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)
			waitForRoutine()
			So(calls.Load(), ShouldEqual, 3)
		})

		Convey("and gives up after maxRetries attempts", func() {
			svc.syncImageFn = func() error {
				calls.Add(1)

				return unavailable
			}

			So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)
			waitForRoutine()
			So(calls.Load(), ShouldEqual, 1+3)
		})

		Convey("and stops once the upstream says the image is not there", func() {
			svc.syncImageFn = func() error {
				if calls.Add(1) == 1 {
					return unavailable
				}

				return zerr.ErrManifestNotFound
			}

			So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)
			waitForRoutine()
			So(calls.Load(), ShouldEqual, 2)
		})
	})
}

// waitForRetryRoutines waits until no background retry routine holds a requestStore slot.
func waitForRetryRoutines(t *testing.T, onDemand *BaseOnDemand, timeout time.Duration) {
	t.Helper()

	for start := time.Now(); time.Since(start) < timeout; time.Sleep(5 * time.Millisecond) {
		pending := false

		onDemand.requestStore.Range(func(_, _ any) bool {
			pending = true

			return false
		})

		if !pending {
			return
		}
	}

	t.Fatal("background retry routine did not exit")
}

func TestOnDemandBackgroundRetryStopsOnceSynced(t *testing.T) {
	Convey("a sync that succeeds while the routine waits out its delay ends the routine", t, func() {
		unavailable := errors.New("upstream unavailable")

		var (
			calls atomic.Int32
			up    atomic.Bool
		)

		// a delay longer than the wait below: only the success can end the routine in time
		svc := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 30 * time.Second}
		svc.syncImageFn = func() error {
			// the request and the routine's first attempt fail whatever up says, so setting it
			// below cannot turn that attempt into the success
			if calls.Add(1) <= 2 {
				return unavailable
			}

			if up.Load() {
				return nil
			}

			return unavailable
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(svc)

		// the request fails and starts the routine, whose first attempt fails too
		So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)

		for start := time.Now(); calls.Load() < 2 && time.Since(start) < 10*time.Second; {
			time.Sleep(5 * time.Millisecond)
		}

		So(calls.Load(), ShouldEqual, 2)

		// The upstream is back for one request, then down again. Repeated, in case the request
		// joined the routine's failing attempt before it ended.
		up.Store(true)

		synced := false
		for range 100 {
			if onDemand.SyncImage(context.Background(), "repo", "tag") == nil {
				synced = true

				break
			}

			time.Sleep(5 * time.Millisecond)
		}

		So(synced, ShouldBeTrue)
		up.Store(false)

		waitForRetryRoutines(t, onDemand, 5*time.Second)
		So(calls.Load(), ShouldEqual, 3)
	})
}

func TestOnDemandBackgroundRetryIsNotEndedByAnEarlierSuccess(t *testing.T) {
	Convey("a success signals only the routines registered before its flight released the key", t, func() {
		unavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}

		var calls atomic.Int32

		// the first sync succeeds; the next, as for a tag moved upstream since, fails twice
		svc := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 10 * time.Millisecond}
		svc.syncImageFn = func() error {
			switch calls.Add(1) {
			case 1:
				return nil
			case 2, 3:
				return unavailable
			default:
				return nil
			}
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(svc)

		// Right after the first flight releases its key, a second request leads a flight of its
		// own that fails and starts the retry routine, before the first flight's leader returns.
		var raced atomic.Bool

		onDemand.flightReleased = func(_ string, err error) {
			if err == nil && raced.CompareAndSwap(false, true) {
				So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)
			}
		}

		So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldBeNil)
		So(raced.Load(), ShouldBeTrue)

		waitForRetryRoutines(t, onDemand, 10*time.Second)

		// the second request's routine was left running: it failed once, then synced the image
		So(calls.Load(), ShouldEqual, 4)
	})
}

func TestOnDemandBackgroundRetryOutlivesAnotherRegistrysNotFound(t *testing.T) {
	Convey("a registry that is down is retried though another says the image is not there", t, func() {
		// unreachable, which the client-facing ranking puts below the other registry's not found
		unavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}

		var downCalls, missingCalls atomic.Int32

		// down for the request and the routine's first attempt, then back
		down := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 10 * time.Millisecond}
		down.syncImageFn = func() error {
			if downCalls.Add(1) <= 2 {
				return unavailable
			}

			return nil
		}

		// the client is told not found, which outranks an unreachable upstream
		missing := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 10 * time.Millisecond}
		missing.syncImageFn = func() error {
			missingCalls.Add(1)

			return zerr.ErrManifestNotFound
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(down)
		onDemand.Add(missing)

		err := onDemand.SyncImage(context.Background(), "repo", "tag")
		So(err, ShouldNotBeNil)

		waitForRetryRoutines(t, onDemand, 10*time.Second)

		// synced on the routine's second attempt, which never asks the second registry
		So(downCalls.Load(), ShouldEqual, 3)
		So(missingCalls.Load(), ShouldEqual, 2)
	})
}

func TestOnDemandBackgroundRetryKeepsEachRegistrysBudget(t *testing.T) {
	Convey("a registry is retried up to its own maxRetries, whichever registry started the routine", t, func() {
		unavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}

		var shortCalls, longCalls atomic.Int32

		// fails first, which starts the routine, and allows one retry; then says not found
		short := &stubOnDemandService{canRetry: true, maxRetries: 1, retryDelay: 10 * time.Millisecond}
		short.syncImageFn = func() error {
			if shortCalls.Add(1) == 1 {
				return unavailable
			}

			return zerr.ErrManifestNotFound
		}

		// allows three: down for the request and the routine's first attempt, then back
		long := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 20 * time.Millisecond}
		long.syncImageFn = func() error {
			if longCalls.Add(1) <= 2 {
				return unavailable
			}

			return nil
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(short)
		onDemand.Add(long)

		So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)

		waitForRetryRoutines(t, onDemand, 10*time.Second)

		// synced on the routine's second attempt, past the first registry's budget of one, which
		// left it out of that attempt
		So(longCalls.Load(), ShouldEqual, 3)
		So(shortCalls.Load(), ShouldEqual, 2)
	})

	Convey("a registry whose budget is spent is left out of the attempts after", t, func() {
		unavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}

		var shortCalls, longCalls atomic.Int32

		// a delay longer than the wait below: only leaving the registry out lets the routine end
		short := &stubOnDemandService{canRetry: true, maxRetries: 1, retryDelay: time.Minute}
		short.syncImageFn = func() error {
			shortCalls.Add(1)

			return unavailable
		}

		long := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 10 * time.Millisecond}
		long.syncImageFn = func() error {
			longCalls.Add(1)

			return unavailable
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(short)
		onDemand.Add(long)

		So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)

		waitForRetryRoutines(t, onDemand, 10*time.Second)

		// the request tries both, then each registry takes part in its maxRetries attempts
		So(shortCalls.Load(), ShouldEqual, 1+1)
		So(longCalls.Load(), ShouldEqual, 1+3)
	})
}

func TestOnDemandBackgroundRetryIgnoresTerminalAnswers(t *testing.T) {
	Convey("a registry that answered not found neither is asked again nor holds up the retries", t, func() {
		unavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}

		var downCalls, missingCalls atomic.Int32

		down := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 10 * time.Millisecond}
		down.syncImageFn = func() error {
			downCalls.Add(1)

			return unavailable
		}

		// a delay longer than the wait below: were it waited, the routine would not end in time
		missing := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: time.Minute}
		missing.syncImageFn = func() error {
			missingCalls.Add(1)

			return zerr.ErrManifestNotFound
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(down)
		onDemand.Add(missing)

		So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)

		waitForRetryRoutines(t, onDemand, 10*time.Second)

		So(downCalls.Load(), ShouldEqual, 1+3)
		So(missingCalls.Load(), ShouldEqual, 1+1)
	})
}

func TestOnDemandRequestTriesRegistriesARetryLeftOut(t *testing.T) {
	Convey("a request joining a retry attempt that left registries out tries them before failing", t, func() {
		unavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}

		var shortCalls, longCalls atomic.Int32

		inAttempt := make(chan struct{})
		release := make(chan struct{})

		// down for the request and the routine's first attempt, which spend its budget; back after
		short := &stubOnDemandService{canRetry: true, maxRetries: 1, retryDelay: 10 * time.Millisecond}
		short.syncImageFn = func() error {
			if shortCalls.Add(1) <= 2 {
				return unavailable
			}

			return nil
		}

		// stays down; its call in the routine's second attempt, without short, waits for a request
		long := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 10 * time.Millisecond}
		long.syncImageFn = func() error {
			if longCalls.Add(1) == 3 {
				close(inAttempt)
				<-release
			}

			return unavailable
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(short)
		onDemand.Add(long)

		So(onDemand.SyncImage(context.Background(), "repo", "tag"), ShouldNotBeNil)

		select {
		case <-inAttempt:
		case <-time.After(10 * time.Second):
			t.Fatal("the routine did not reach its second attempt")
		}

		// the request joins that attempt, which fails without asking short
		result := make(chan error, 1)

		go func() {
			result <- onDemand.SyncImage(context.Background(), "repo", "tag")
		}()

		time.Sleep(100 * time.Millisecond)
		close(release)

		select {
		case err := <-result:
			So(err, ShouldBeNil)
		case <-time.After(10 * time.Second):
			t.Fatal("the request did not return")
		}

		So(shortCalls.Load(), ShouldEqual, 3)

		waitForRetryRoutines(t, onDemand, 10*time.Second)
	})
}

// releasedOn returns a flightReleased hook that closes the returned channel once a flight that
// failed with want has released its key, and the hook for later flights to chain to.
func releasedOn(want error, next func(key string, err error)) (func(key string, err error), <-chan struct{}) {
	released := make(chan struct{})

	var once sync.Once

	return func(key string, err error) {
		if errors.Is(err, want) {
			once.Do(func() { close(released) })
		}

		if next != nil {
			next(key, err)
		}
	}, released
}

/*
waitForRetryToJoinAFlight waits until a retry routine has joined a flight another goroutine leads:
singleflight gives no signal of a join, but a goroutine that joined waits for the leader in Do, on
the call's WaitGroup, while a leader runs the flight body instead.
*/
func waitForRetryToJoinAFlight(t *testing.T, timeout time.Duration) {
	t.Helper()

	buf := make([]byte, 1<<20)

	for start := time.Now(); time.Since(start) < timeout; time.Sleep(5 * time.Millisecond) {
		stacks := string(buf[:runtime.Stack(buf, true)])

		for _, stack := range strings.Split(stacks, "\n\n") {
			if strings.Contains(stack, "retryOnDemandFlight") &&
				strings.Contains(stack, "singleflight.(*Group).Do(") &&
				strings.Contains(stack, "sync.(*WaitGroup).Wait(") {
				return
			}
		}
	}

	t.Fatal("no retry routine joined a flight")
}

// waitFor fails t unless done closes within timeout.
func waitFor(t *testing.T, done <-chan struct{}, timeout time.Duration, msg string) {
	t.Helper()

	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatal(msg)
	}
}

func TestOnDemandRetryIsScheduledAgainRightAfterASuccess(t *testing.T) {
	Convey("a failure right after a success is retried, though the old routine has yet to exit", t, func() {
		unavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		// the routine's first attempt fails with an error of its own, to tell when it is over
		routineUnavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		ctx := context.Background()

		var calls atomic.Int32

		retried := make(chan struct{})

		/* The request fails, and so does its routine's first attempt; a request then syncs the image.
		The tag moves upstream, so the next request fails, and its routine's first attempt syncs it. */
		results := []error{unavailable, routineUnavailable, nil, unavailable, nil}

		service := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: time.Minute}
		service.syncImageFn = func() error {
			call := calls.Add(1)
			if call == int32(len(results)) {
				close(retried)
			}

			if int(call) <= len(results) {
				return results[call-1]
			}

			return nil
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(service)

		// the first routine, woken by the success, is held before its cleanup
		var held atomic.Bool

		release := make(chan struct{})
		onDemand.retryExiting = func(string) {
			if held.CompareAndSwap(false, true) {
				<-release
			}
		}

		// the next request must not join the routine's failing attempt, so wait for it to release
		var routineReleased <-chan struct{}

		onDemand.flightReleased, routineReleased = releasedOn(routineUnavailable, nil)

		So(onDemand.SyncImage(ctx, "repo", "tag"), ShouldNotBeNil)
		waitFor(t, routineReleased, 10*time.Second, "the routine's first attempt did not end")

		So(onDemand.SyncImage(ctx, "repo", "tag"), ShouldBeNil)
		So(onDemand.SyncImage(ctx, "repo", "tag"), ShouldNotBeNil)

		select {
		case <-retried:
		case <-time.After(10 * time.Second):
			t.Fatal("the failure after the success was not retried")
		}

		close(release)

		waitForRetryRoutines(t, onDemand, 10*time.Second)
		So(calls.Load(), ShouldEqual, len(results))
	})
}

func TestOnDemandRetryDoesNotSyncAgainAfterASuccess(t *testing.T) {
	Convey("a routine that shared a failed flight does not sync again once another flight synced the image", t, func() {
		unavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		routineUnavailable := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		ctx := context.Background()

		var calls atomic.Int32

		inFlight := make(chan struct{})
		release := make(chan struct{})

		service := &stubOnDemandService{canRetry: true, maxRetries: 3, retryDelay: 50 * time.Millisecond}
		service.syncImageFn = func() error {
			switch calls.Add(1) {
			case 1: // the request
				return unavailable
			case 2: // its routine's first attempt, with an error of its own to tell when it is over
				return routineUnavailable
			case 3: // a request the routine's second attempt joins
				close(inFlight)
				<-release

				return unavailable
			default: // a request after it syncs the image
				return nil
			}
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(service)

		// the request and the routine are both held as they leave the failed flight, until another
		// request has synced the image
		var left atomic.Int32

		synced := make(chan struct{})
		exited := make(chan struct{})

		onDemand.retryExiting = func(string) { close(exited) }
		/* The request below must lead a flight of its own, not join the routine's first attempt, so
		it waits for that attempt to release the key. The routine, in turn, is held there until the
		request leads that flight: otherwise, should the request start late, the routine's second
		attempt could lead it instead of joining. Not t.Fatal: this runs on the routine's goroutine,
		and the test fails on its own wait for inFlight. */
		var routineReleased <-chan struct{}

		onDemand.flightReleased, routineReleased = releasedOn(routineUnavailable, func(_ string, err error) {
			if errors.Is(err, routineUnavailable) {
				select {
				case <-inFlight:
				case <-time.After(10 * time.Second):
				}

				return
			}

			if err != nil && calls.Load() == 3 {
				left.Add(1)
				<-synced
			}
		})

		So(onDemand.SyncImage(ctx, "repo", "tag"), ShouldNotBeNil)
		waitFor(t, routineReleased, 10*time.Second, "the routine's first attempt did not end")

		go func() {
			_ = onDemand.SyncImage(ctx, "repo", "tag")
		}()

		waitFor(t, inFlight, 10*time.Second, "the request did not start")

		// the routine's delay runs out meanwhile, and its second attempt joins the request's flight
		waitForRetryToJoinAFlight(t, 10*time.Second)
		close(release)

		for start := time.Now(); left.Load() < 2; time.Sleep(5 * time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				t.Fatal("the request and the routine did not both leave the failed flight")
			}
		}

		So(onDemand.SyncImage(ctx, "repo", "tag"), ShouldBeNil)
		close(synced)

		// the success gave up the routine's slot already, so wait for the routine itself
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			t.Fatal("the routine did not exit")
		}

		So(calls.Load(), ShouldEqual, 4)
	})
}

func TestRetryPlan(t *testing.T) {
	Convey("retryPlan leaves out spent registries and waits the longest delay of the rest", t, func() {
		short := &stubOnDemandService{maxRetries: 3, retryDelay: time.Second}
		long := &stubOnDemandService{maxRetries: 2, retryDelay: time.Minute}
		none := &stubOnDemandService{maxRetries: 0, retryDelay: time.Hour}
		attempts := map[Service]int{}

		// a registry with no retries takes part in none
		services := retriedServices([]Service{short, long, none}, attempts)
		So(services, ShouldResemble, []Service{short, long})

		next, delay, retry := retryPlan(services, []Service{short, long}, attempts)
		So(retry, ShouldBeTrue)
		So(delay, ShouldEqual, time.Minute)
		So(next, ShouldResemble, []Service{short, long})

		// long's budget is spent: it is left out, and only short's delay counts
		next, delay, retry = retryPlan(next, []Service{short, long}, attempts)
		So(retry, ShouldBeTrue)
		So(delay, ShouldEqual, time.Second)
		So(next, ShouldResemble, []Service{short})

		next, _, retry = retryPlan(next, []Service{short}, attempts)
		So(retry, ShouldBeFalse)
		So(next, ShouldBeEmpty)

		// both with attempts left, but long's answer will not change: only short is asked again, and
		// long's delay does not hold it up
		attempts = map[Service]int{}
		long = &stubOnDemandService{maxRetries: 3, retryDelay: time.Minute}

		next, delay, retry = retryPlan([]Service{short, long}, []Service{short}, attempts)
		So(retry, ShouldBeTrue)
		So(delay, ShouldEqual, time.Second)
		So(next, ShouldResemble, []Service{short})

		// no registry failed in a way worth retrying
		_, _, retry = retryPlan([]Service{short, long}, []Service{}, map[Service]int{})
		So(retry, ShouldBeFalse)
	})
}

func TestQueueImageNoopWithoutBackgroundServices(t *testing.T) {
	Convey("QueueImage returns immediately when no registry uses onDemandInBackground", t, func() {
		svc := &stubOnDemandService{onDemandInBackground: false}
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(svc)

		So(onDemand.ShouldQueueOnDemandSync("repo"), ShouldBeFalse)
		So(func() { onDemand.QueueImage(context.Background(), "repo", "tag") }, ShouldNotPanic)
		So(svc.syncImageCalls, ShouldEqual, 0)
	})
}

func TestSyncImageInBackgroundEmptyServices(t *testing.T) {
	Convey("syncImageInBackground is a no-op without matching registries", t, func() {
		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(&stubOnDemandService{onDemandInBackground: false})

		So(onDemand.syncImageInBackground(context.Background(), "repo", "tag"), ShouldBeNil)
	})
}

func TestSyncImageInBackgroundDockerCompatPreference(t *testing.T) {
	Convey("syncImageInBackground prefers docker-compat over a later skippable miss", t, func() {
		dockerErr := fmt.Errorf("%w: docker list", zerr.ErrSyncDockerCompatRequired)
		first := &stubOnDemandService{
			syncImageErr:         dockerErr,
			onDemandInBackground: true,
		}
		second := &stubOnDemandService{
			syncImageErr:         zerr.ErrSyncImageFilteredOut,
			onDemandInBackground: true,
		}

		onDemand := NewOnDemand(log.NewTestLogger())
		onDemand.Add(first)
		onDemand.Add(second)

		err := onDemand.syncImageInBackground(context.Background(), "repo", "tag")
		So(errors.Is(err, zerr.ErrSyncDockerCompatRequired), ShouldBeTrue)
		So(first.syncImageCalls, ShouldEqual, 1)
		So(second.syncImageCalls, ShouldEqual, 1)
	})
}
