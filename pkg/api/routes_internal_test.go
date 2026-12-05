package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	reqCtx "zotregistry.dev/zot/v2/pkg/requestcontext"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

type finalizeReaderFaultDriver struct {
	storageTypes.Driver

	path    string
	openErr error
	readErr error
}

func (d *finalizeReaderFaultDriver) Reader(readPath string, offset int64) (io.ReadCloser, error) {
	if readPath != d.path {
		return d.Driver.Reader(readPath, offset)
	}

	if d.openErr != nil {
		return nil, d.openErr
	}

	reader, err := d.Driver.Reader(readPath, offset)
	if err != nil || d.readErr == nil {
		return reader, err
	}

	return &finalizeReadError{ReadCloser: reader, err: d.readErr}, nil
}

type finalizeReadError struct {
	io.ReadCloser
	err error
}

func (r *finalizeReadError) Read([]byte) (int, error) {
	return 0, r.err
}

func newFinalizeRouteHandler(t *testing.T, driver *finalizeReaderFaultDriver) (
	*RouteHandler, storageTypes.ImageStore, string, []byte, godigest.Digest,
) {
	t.Helper()

	root := t.TempDir()
	driver.Driver = local.New(true)
	store := imagestore.NewImageStore(root, "", false, true, log.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, driver, nil, nil, nil)
	require.NotNil(t, store)

	ctx := context.Background()
	repo := "repo"
	content := []byte("finalize-content")
	digest := godigest.FromBytes(content)
	uuid, err := store.NewBlobUpload(ctx, repo, godigest.Canonical)
	require.NoError(t, err)

	// Write through the driver so the session has no cached digest and finish
	// takes getBlobDigest (the path these storage-error cases exercise).
	uploadPath := store.BlobUploadPath(repo, uuid)
	writer, err := driver.Writer(uploadPath, true)
	require.NoError(t, err)
	_, err = writer.Write(content)
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	driver.path = uploadPath
	controller := &Controller{
		Config:          config.New(),
		Log:             log.NewTestLogger(),
		StoreController: storage.StoreController{DefaultStore: store},
	}

	return &RouteHandler{c: controller}, store, uuid, content, digest
}

func TestFinalizeStorageErrorMapping(t *testing.T) {
	transient := errclass.MarkTransient(errors.New("reader timeout")) //nolint:err113 // test
	permanent := errclass.MarkPermanent(errors.New("reader denied"))  //nolint:err113 // test
	missing := errclass.MarkMissing(errors.New("upload missing"))     //nolint:err113 // test

	tests := []struct {
		name       string
		openErr    error
		readErr    error
		mismatch   bool
		wantStatus int
		wantCode   string
	}{
		{name: "reader open transient", openErr: transient, wantStatus: http.StatusServiceUnavailable},
		{name: "reader open permanent", openErr: permanent, wantStatus: http.StatusInternalServerError},
		{name: "reader body transient", readErr: transient, wantStatus: http.StatusServiceUnavailable},
		{name: "reader body permanent", readErr: permanent, wantStatus: http.StatusInternalServerError},
		{
			name:       "missing upload remains not found",
			openErr:    missing,
			wantStatus: http.StatusNotFound,
			wantCode:   "BLOB_UPLOAD_UNKNOWN",
		},
		{
			name:       "complete read mismatch is digest invalid",
			mismatch:   true,
			wantStatus: http.StatusBadRequest,
			wantCode:   "DIGEST_INVALID",
		},
		{name: "complete read match succeeds", wantStatus: http.StatusCreated},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			driver := &finalizeReaderFaultDriver{}
			handler, _, sessionID, _, digest := newFinalizeRouteHandler(t, driver)
			driver.openErr = test.openErr
			driver.readErr = test.readErr
			if test.mismatch {
				digest = godigest.FromString("different-content")
			}

			request := httptest.NewRequest(http.MethodPut,
				"http://example.com/v2/repo/blobs/uploads/"+sessionID+"?digest="+digest.String(), http.NoBody)
			request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": sessionID})
			response := httptest.NewRecorder()

			handler.UpdateBlobUpload(response, request)

			require.Equal(t, test.wantStatus, response.Code)
			if test.wantCode != "" {
				require.Contains(t, response.Body.String(), test.wantCode)
			}
		})
	}
}

func TestParseRangeHeader(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		header  string
		size    int64
		want    []httpRange
		wantErr bool
	}{
		{
			name:   "open ended range",
			header: "bytes=0-",
			size:   10,
			want:   []httpRange{{start: 0, end: 9}},
		},
		{
			name:   "range end is capped to size",
			header: "bytes=0-100",
			size:   10,
			want:   []httpRange{{start: 0, end: 9}},
		},
		{
			name:   "suffix range",
			header: "bytes=-3",
			size:   10,
			want:   []httpRange{{start: 7, end: 9}},
		},
		{
			name:   "oversized suffix range returns whole blob",
			header: "bytes=-100",
			size:   10,
			want:   []httpRange{{start: 0, end: 9}},
		},
		{
			name:   "ranges are sorted",
			header: "bytes=7-8, 0-1",
			size:   10,
			want: []httpRange{
				{start: 0, end: 1},
				{start: 7, end: 8},
			},
		},
		{
			name:   "overlapping and adjacent ranges are coalesced",
			header: "bytes=0-2,3-4,6-8,7-9",
			size:   10,
			want: []httpRange{
				{start: 0, end: 4},
				{start: 6, end: 9},
			},
		},
		{
			name:   "unsatisfiable range in a set is skipped",
			header: "bytes=0-1,20-",
			size:   10,
			want:   []httpRange{{start: 0, end: 1}},
		},
		{name: "every range unsatisfiable", header: "bytes=10-,20-30", size: 10, wantErr: true},
		{name: "zero size", header: "bytes=0-", wantErr: true},
		{name: "wrong unit", header: "byte=0-1", size: 10, wantErr: true},
		{name: "empty range set", header: "bytes=", size: 10, wantErr: true},
		{name: "empty range spec", header: "bytes=0-1,", size: 10, wantErr: true},
		{name: "zero suffix", header: "bytes=-0", size: 10, wantErr: true},
		{name: "bad suffix", header: "bytes=-x", size: 10, wantErr: true},
		{name: "bad start", header: "bytes=x-1", size: 10, wantErr: true},
		{name: "bad end", header: "bytes=1-x", size: 10, wantErr: true},
		{name: "inverted range", header: "bytes=2-1", size: 10, wantErr: true},
		{name: "range starts at size", header: "bytes=10-", size: 10, wantErr: true},
		{name: "range without dash", header: "bytes=0", size: 10, wantErr: true},
		{
			name:    "too many ranges",
			header:  "bytes=" + strings.TrimSuffix(strings.Repeat("0-0,", maxRangeSpecCount+1), ","),
			size:    10,
			wantErr: true,
		},
	}

	for _, test := range tests {
		test := test

		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseRangeHeader(test.header, test.size)
			if test.wantErr {
				if err == nil {
					t.Fatal("expected parse error")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("expected ranges %v, got %v", test.want, got)
			}
		})
	}
}

func TestUpdateManifestQuotaProjectionFailureFailsClosed(t *testing.T) {
	projectionErr := errors.New("metadata projection unavailable")
	putCalled := false

	conf := config.New()
	conf.Storage.MaxRepoBytes = 1

	imageStore := mocks.MockedImageStore{
		PutImageManifestFn: func(context.Context, string, string, string, []byte, []string) (
			godigest.Digest, godigest.Digest, error,
		) {
			putCalled = true

			return "", "", nil
		},
	}

	controller := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetRepoSizeWithCandidateFn: func(context.Context, string, []string, godigest.Digest, mTypes.ImageMeta) (int64, int64, error) {
				return 0, 0, projectionErr
			},
		},
		StoreController: storage.StoreController{DefaultStore: imageStore},
	}
	handler := &RouteHandler{c: controller}

	request := httptest.NewRequest(http.MethodPut, "/v2/repo/manifests/v1", strings.NewReader(
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",`+
			`"config":{"mediaType":"application/vnd.oci.image.config.v1+json",`+
			`"digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",`+
			`"size":2},"layers":[]}`))
	request.Header.Set("Content-Type", ispec.MediaTypeImageManifest)
	request = mux.SetURLVars(request, map[string]string{"name": "repo", "reference": "v1"})
	response := httptest.NewRecorder()

	handler.UpdateManifest(response, request)

	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.Contains(t, response.Body.String(), "quota accounting unavailable; retry later")
	require.False(t, putCalled)
}

func TestCheckRepoByteQuotaInvalidMetadataFailsClosed(t *testing.T) {
	conf := config.New()
	conf.Storage.MaxRepoBytes = 1

	controller := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetRepoSizeWithCandidateFn: func(context.Context, string, []string, godigest.Digest, mTypes.ImageMeta) (int64, int64, error) {
				return 0, 0, zerr.ErrInvalidRepoSize
			},
		},
		StoreController: storage.StoreController{DefaultStore: mocks.MockedImageStore{}},
	}
	handler := &RouteHandler{c: controller}
	body := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",` +
		`"config":{"mediaType":"application/vnd.oci.image.config.v1+json",` +
		`"digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",` +
		`"size":2},"layers":[]}`)
	request := httptest.NewRequest(http.MethodPut, "/v2/repo/manifests/v1", nil)
	response := httptest.NewRecorder()

	rejected := handler.checkRepoByteQuota(response, request, "repo", "v1", ispec.MediaTypeImageManifest,
		body, nil)

	require.True(t, rejected)
	require.Equal(t, http.StatusInternalServerError, response.Code)
	require.Contains(t, response.Body.String(), "repository size metadata is invalid")
}

func TestCheckRepoByteQuotaExceededMapsTo413(t *testing.T) {
	conf := config.New()
	conf.Storage.MaxRepoBytes = 15

	controller := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetRepoSizeWithCandidateFn: func(context.Context, string, []string, godigest.Digest, mTypes.ImageMeta) (int64, int64, error) {
				return 10, 20, nil
			},
		},
		StoreController: storage.StoreController{DefaultStore: mocks.MockedImageStore{}},
	}
	handler := &RouteHandler{c: controller}
	body := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",` +
		`"config":{"mediaType":"application/vnd.oci.image.config.v1+json",` +
		`"digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",` +
		`"size":2},"layers":[]}`)
	request := httptest.NewRequest(http.MethodPut, "/v2/repo/manifests/v1", nil)
	response := httptest.NewRecorder()

	rejected := handler.checkRepoByteQuota(response, request, "repo", "v1", ispec.MediaTypeImageManifest,
		body, nil)

	require.True(t, rejected)
	require.Equal(t, http.StatusRequestEntityTooLarge, response.Code)
	require.Contains(t, response.Body.String(), `"current":"10"`)
	require.Contains(t, response.Body.String(), `"projected":"20"`)
	require.Contains(t, response.Body.String(), `"limit":"15"`)
}

func TestCheckRepoBlobQuotaRejectsGrowthAndAllowsReuse(t *testing.T) {
	conf := config.New()
	conf.Storage.MaxRepoBytes = 100
	digest := godigest.FromString("quota-blob")

	t.Run("rejects when size would exceed", func(t *testing.T) {
		controller := &Controller{
			Config: conf,
			Log:    log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(context.Context, string, godigest.Digest, int64) (
					int64, int64, error,
				) {
					return 90, 110, nil
				},
			},
			StoreController: storage.StoreController{DefaultStore: mocks.MockedImageStore{}},
		}
		handler := &RouteHandler{c: controller}
		request := httptest.NewRequest(http.MethodPost, "/v2/repo/blobs/uploads/?digest="+digest.String(), nil)
		response := httptest.NewRecorder()

		rejected, deleteUpload := handler.checkRepoBlobQuota(response, request, "repo", digest, 20)
		require.True(t, rejected)
		require.True(t, deleteUpload)
		require.Equal(t, http.StatusRequestEntityTooLarge, response.Code)
	})

	t.Run("allows when digest already known (projected equals current)", func(t *testing.T) {
		controller := &Controller{
			Config: conf,
			Log:    log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(context.Context, string, godigest.Digest, int64) (
					int64, int64, error,
				) {
					return 90, 90, nil
				},
			},
			StoreController: storage.StoreController{DefaultStore: mocks.MockedImageStore{}},
		}
		handler := &RouteHandler{c: controller}
		request := httptest.NewRequest(http.MethodPost, "/v2/repo/blobs/uploads/", nil)
		response := httptest.NewRecorder()

		rejected, deleteUpload := handler.checkRepoBlobQuota(response, request, "repo", digest, 1000)
		require.False(t, rejected)
		require.False(t, deleteUpload)
		require.Equal(t, http.StatusOK, response.Code)
	})

	t.Run("MetaDB error rejects without deleteUpload", func(t *testing.T) {
		controller := &Controller{
			Config: conf,
			Log:    log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(context.Context, string, godigest.Digest, int64) (
					int64, int64, error,
				) {
					return 0, 0, errors.New("metadb unavailable")
				},
			},
			StoreController: storage.StoreController{DefaultStore: mocks.MockedImageStore{}},
		}
		handler := &RouteHandler{c: controller}
		request := httptest.NewRequest(http.MethodPost, "/v2/repo/blobs/uploads/", nil)
		response := httptest.NewRecorder()

		rejected, deleteUpload := handler.checkRepoBlobQuota(response, request, "repo", digest, 20)
		require.True(t, rejected)
		require.False(t, deleteUpload)
		require.Equal(t, http.StatusServiceUnavailable, response.Code)
	})
}

func TestCheckRepoBlobQuotaHoldsRepoMutationLock(t *testing.T) {
	conf := config.New()
	conf.Storage.MaxRepoBytes = 100
	digest := godigest.FromString("quota-blob-lock")
	projectionStarted := make(chan struct{})

	controller := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetRepoSizeWithBlobCandidateFn: func(context.Context, string, godigest.Digest, int64) (
				int64, int64, error,
			) {
				close(projectionStarted)

				return 0, 0, nil
			},
		},
		StoreController: storage.StoreController{DefaultStore: mocks.MockedImageStore{}},
	}
	handler := &RouteHandler{c: controller}

	releaseRepoMutationLock := handler.acquireRepoMutationLock("repo")

	request := httptest.NewRequest(http.MethodPost, "/v2/repo/blobs/uploads/", nil)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		_, _ = handler.checkRepoBlobQuota(response, request, "repo", digest, 10)
		close(done)
	}()

	select {
	case <-projectionStarted:
		releaseRepoMutationLock()
		<-done
		t.Fatal("blob quota projection ran while mutation lock held")
	case <-time.After(200 * time.Millisecond):
	}

	releaseRepoMutationLock()
	<-done

	select {
	case <-projectionStarted:
	case <-time.After(time.Second):
		t.Fatal("blob quota projection did not run after lock released")
	}

	require.Equal(t, http.StatusOK, response.Code)
}

func TestBlobUploadHandlersEnforceAndSkipByteQuota(t *testing.T) {
	digest := godigest.FromString("handler-blob-quota")
	blob := []byte("0123456789") // 10 bytes

	t.Run("monolithic POST rejects before FullBlobUpload", func(t *testing.T) {
		var fullUploads atomic.Int32
		var projectedSize atomic.Int64

		controller := &Controller{
			Config: func() *config.Config {
				conf := config.New()
				conf.Storage.MaxRepoBytes = 5

				return conf
			}(),
			Log: log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(_ context.Context, _ string, _ godigest.Digest, size int64) (
					int64, int64, error,
				) {
					projectedSize.Store(size)

					return 0, size, nil
				},
			},
			StoreController: storage.StoreController{
				DefaultStore: mocks.MockedImageStore{
					FullBlobUploadFn: func(context.Context, string, io.Reader, godigest.Digest) (string, int64, error) {
						fullUploads.Add(1)

						return "session", int64(len(blob)), nil
					},
				},
			},
		}
		handler := &RouteHandler{c: controller}

		request := httptest.NewRequest(http.MethodPost, "/v2/repo/blobs/uploads/?digest="+digest.String(),
			bytes.NewReader(blob))
		request.Header.Set("Content-Type", constants.BinaryMediaType)
		request.ContentLength = int64(len(blob))
		request = mux.SetURLVars(request, map[string]string{"name": "repo"})
		response := httptest.NewRecorder()

		handler.CreateBlobUpload(response, request)

		require.Equal(t, http.StatusRequestEntityTooLarge, response.Code)
		require.Equal(t, int64(len(blob)), projectedSize.Load())
		require.Equal(t, int32(0), fullUploads.Load())
	})

	t.Run("finish PUT with Content-Range projects end+1 and deletes session on exceed", func(t *testing.T) {
		var (
			finishCalls   atomic.Int32
			deleteCalls   atomic.Int32
			putChunkCalls atomic.Int32
			projected     atomic.Int64
		)

		controller := &Controller{
			Config: func() *config.Config {
				conf := config.New()
				conf.Storage.MaxRepoBytes = 50

				return conf
			}(),
			Log: log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(_ context.Context, _ string, _ godigest.Digest, size int64) (
					int64, int64, error,
				) {
					projected.Store(size)

					return 0, size, nil
				},
			},
			StoreController: storage.StoreController{
				DefaultStore: mocks.MockedImageStore{
					PutBlobChunkFn: func(context.Context, string, string, int64, int64, io.Reader) (int64, error) {
						putChunkCalls.Add(1)

						return 100, nil
					},
					FinishBlobUploadFn: func(string, string, io.Reader, godigest.Digest) error {
						finishCalls.Add(1)

						return nil
					},
					DeleteBlobUploadFn: func(string, string) error {
						deleteCalls.Add(1)

						return nil
					},
				},
			},
		}
		handler := &RouteHandler{c: controller}

		// Prior chunks 0-89; this finish chunk is 90-99 (10 bytes). Quota size is to+1 == 100.
		body := make([]byte, 10)
		request := httptest.NewRequest(http.MethodPut,
			"/v2/repo/blobs/uploads/sess?digest="+digest.String(), bytes.NewReader(body))
		request.Header.Set("Content-Type", constants.BinaryMediaType)
		request.Header.Set("Content-Length", strconv.Itoa(len(body)))
		request.Header.Set("Content-Range", "90-99")
		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": "sess"})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		require.Equal(t, http.StatusRequestEntityTooLarge, response.Code)
		require.Equal(t, int64(100), projected.Load())
		require.Equal(t, int32(0), putChunkCalls.Load())
		require.Equal(t, int32(1), deleteCalls.Load())
		require.Equal(t, int32(0), finishCalls.Load())
	})

	t.Run("MetaDB error on finish preserves upload session", func(t *testing.T) {
		var (
			deleteCalls   atomic.Int32
			finishCalls   atomic.Int32
			putChunkCalls atomic.Int32
		)

		controller := &Controller{
			Config: func() *config.Config {
				conf := config.New()
				conf.Storage.MaxRepoBytes = 100

				return conf
			}(),
			Log: log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(context.Context, string, godigest.Digest, int64) (
					int64, int64, error,
				) {
					return 0, 0, errors.New("metadb unavailable")
				},
			},
			StoreController: storage.StoreController{
				DefaultStore: mocks.MockedImageStore{
					PutBlobChunkFn: func(context.Context, string, string, int64, int64, io.Reader) (int64, error) {
						putChunkCalls.Add(1)

						return 10, nil
					},
					FinishBlobUploadFn: func(string, string, io.Reader, godigest.Digest) error {
						finishCalls.Add(1)

						return nil
					},
					DeleteBlobUploadFn: func(string, string) error {
						deleteCalls.Add(1)

						return nil
					},
				},
			},
		}
		handler := &RouteHandler{c: controller}

		body := make([]byte, 10)
		request := httptest.NewRequest(http.MethodPut,
			"/v2/repo/blobs/uploads/sess?digest="+digest.String(), bytes.NewReader(body))
		request.Header.Set("Content-Type", constants.BinaryMediaType)
		request.Header.Set("Content-Length", strconv.Itoa(len(body)))
		request.Header.Set("Content-Range", "0-9")
		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": "sess"})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		require.Equal(t, http.StatusServiceUnavailable, response.Code)
		require.Equal(t, int32(0), putChunkCalls.Load())
		require.Equal(t, int32(0), deleteCalls.Load())
		require.Equal(t, int32(0), finishCalls.Load())
	})

	// With no size in the request, the finish checks the session size once all bytes are in.
	// streamedBody, when not nil, is sent as a streamed final chunk (a body without length headers).
	completeAfterPatch := func(t *testing.T, uploadSize int64, uploadErr, quotaErr error, streamedBody []byte,
	) (*httptest.ResponseRecorder, []int64, int32, int32) {
		t.Helper()

		var (
			quotaSizes  []int64
			finishCalls atomic.Int32
			deleteCalls atomic.Int32
		)

		controller := &Controller{
			Config: func() *config.Config {
				conf := config.New()
				conf.Storage.MaxRepoBytes = 1 << 20

				return conf
			}(),
			Log: log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(_ context.Context, _ string, _ godigest.Digest, size int64) (
					int64, int64, error,
				) {
					quotaSizes = append(quotaSizes, size)

					return 0, size, quotaErr
				},
			},
			StoreController: storage.StoreController{
				DefaultStore: mocks.MockedImageStore{
					GetBlobUploadFn: func(string, string) (int64, error) {
						return uploadSize, uploadErr
					},
					PutBlobChunkStreamedFn: func(_ context.Context, _, _ string, body io.Reader) (int64, error) {
						n, err := io.Copy(io.Discard, body)

						return n, err
					},
					FinishBlobUploadFn: func(string, string, io.Reader, godigest.Digest) error {
						finishCalls.Add(1)

						return nil
					},
					DeleteBlobUploadFn: func(string, string) error {
						deleteCalls.Add(1)

						return nil
					},
				},
			},
		}
		handler := &RouteHandler{c: controller}

		request := httptest.NewRequest(http.MethodPut,
			"/v2/repo/blobs/uploads/sess?digest="+digest.String(), http.NoBody)
		request.Header.Set("Content-Length", "0")
		request.ContentLength = 0

		if streamedBody != nil {
			request = httptest.NewRequest(http.MethodPut,
				"/v2/repo/blobs/uploads/sess?digest="+digest.String(), bytes.NewReader(streamedBody))
			request.ContentLength = -1
		}

		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": "sess"})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		return response, quotaSizes, finishCalls.Load(), deleteCalls.Load()
	}

	t.Run("complete-after-PATCH with Content-Length 0 checks the session size", func(t *testing.T) {
		response, quotaSizes, finishes, deletes := completeAfterPatch(t, 7, nil, nil, nil)

		require.Equal(t, http.StatusCreated, response.Code)
		require.Equal(t, []int64{7}, quotaSizes)
		require.Equal(t, int32(1), finishes)
		require.Equal(t, int32(0), deletes)
	})

	t.Run("complete-after-PATCH of a recorded digest at another size is rejected", func(t *testing.T) {
		mismatch := zerr.NewError(zerr.ErrRecordedBlobSizeMismatch).AddDetail("recorded", "1")
		response, _, finishes, deletes := completeAfterPatch(t, 7, nil, mismatch, nil)

		require.Equal(t, http.StatusBadRequest, response.Code)
		require.Contains(t, response.Body.String(), "SIZE_INVALID")
		require.Equal(t, int32(0), finishes)
		require.Equal(t, int32(1), deletes)
	})

	// The size comes from the writer the finish commits, so an upload that cannot be opened fails like
	// any finish: it is neither checked nor committed.
	t.Run("complete-after-PATCH does not commit an upload it cannot open", func(t *testing.T) {
		sessionErr := errors.New("session unavailable")
		response, quotaSizes, finishes, _ := completeAfterPatch(t, 0, sessionErr, nil, nil)

		require.Equal(t, http.StatusInternalServerError, response.Code)
		require.Empty(t, quotaSizes)
		require.Equal(t, int32(0), finishes)

		response, quotaSizes, finishes, _ = completeAfterPatch(t, 0, zerr.ErrUploadNotFound, nil, nil)

		require.Equal(t, http.StatusNotFound, response.Code)
		require.Empty(t, quotaSizes)
		require.Equal(t, int32(0), finishes)
	})

	t.Run("complete-after-PATCH keeps its session on a transient quota failure", func(t *testing.T) {
		// Nothing was appended, so the same request can be retried once MetaDB recovers.
		response, _, finishes, deletes := completeAfterPatch(t, 7, nil, errors.New("metadb unavailable"), nil)

		require.Equal(t, http.StatusServiceUnavailable, response.Code)
		require.Equal(t, int32(0), finishes)
		require.Equal(t, int32(0), deletes)
	})

	t.Run("streamed final chunk drops its session on a transient quota failure", func(t *testing.T) {
		// The chunk is already appended and cannot be taken back: a retry of the same PUT would
		// append it again, so the session goes and the retry gets BLOB_UPLOAD_UNKNOWN.
		chunk := []byte("final chunk")

		response, quotaSizes, finishes, deletes := completeAfterPatch(t, 7, nil, errors.New("metadb unavailable"),
			chunk)

		require.Equal(t, http.StatusServiceUnavailable, response.Code)
		require.Equal(t, []int64{7}, quotaSizes)
		require.Equal(t, int32(0), finishes)
		require.Equal(t, int32(1), deletes)
	})

	t.Run("empty streamed final chunk keeps its session on a transient quota failure", func(t *testing.T) {
		response, _, finishes, deletes := completeAfterPatch(t, 7, nil, errors.New("metadb unavailable"), []byte{})

		require.Equal(t, http.StatusServiceUnavailable, response.Code)
		require.Equal(t, int32(0), finishes)
		require.Equal(t, int32(0), deletes)
	})

	t.Run("streamed final chunk within quota finishes", func(t *testing.T) {
		response, quotaSizes, finishes, deletes := completeAfterPatch(t, 7, nil, nil, []byte("final chunk"))

		require.Equal(t, http.StatusCreated, response.Code)
		require.Equal(t, []int64{7}, quotaSizes)
		require.Equal(t, int32(1), finishes)
		require.Equal(t, int32(0), deletes)
	})

	t.Run("mount skips blob quota", func(t *testing.T) {
		var quotaCalls atomic.Int32
		mountDigest := godigest.FromString("mount-blob")

		controller := &Controller{
			Config: func() *config.Config {
				conf := config.New()
				conf.Storage.MaxRepoBytes = 1

				return conf
			}(),
			Log: log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(context.Context, string, godigest.Digest, int64) (
					int64, int64, error,
				) {
					quotaCalls.Add(1)

					return 0, 0, nil
				},
			},
			StoreController: storage.StoreController{
				DefaultStore: mocks.MockedImageStore{
					CheckBlobFn: func(context.Context, string, godigest.Digest) (bool, int64, error) {
						return true, 10, nil
					},
				},
			},
		}
		handler := &RouteHandler{c: controller}

		request := httptest.NewRequest(http.MethodPost,
			"/v2/repo/blobs/uploads/?mount="+mountDigest.String(), http.NoBody)
		request = mux.SetURLVars(request, map[string]string{"name": "repo"})
		userAc := reqCtx.NewUserAccessControl()
		userAc.SaveOnRequest(request)
		response := httptest.NewRecorder()

		handler.CreateBlobUpload(response, request)

		require.Equal(t, http.StatusCreated, response.Code)
		require.Equal(t, int32(0), quotaCalls.Load())
	})

	t.Run("monolithic POST rejects unknown Content-Length", func(t *testing.T) {
		var fullUploads atomic.Int32

		controller := &Controller{
			Config: config.New(),
			Log:    log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{},
			StoreController: storage.StoreController{
				DefaultStore: mocks.MockedImageStore{
					FullBlobUploadFn: func(context.Context, string, io.Reader, godigest.Digest) (string, int64, error) {
						fullUploads.Add(1)

						return "session", 0, nil
					},
				},
			},
		}
		controller.Config.Storage.MaxRepoBytes = 100
		handler := &RouteHandler{c: controller}

		request := httptest.NewRequest(http.MethodPost, "/v2/repo/blobs/uploads/?digest="+digest.String(),
			http.NoBody)
		request.Header.Set("Content-Type", constants.BinaryMediaType)
		request.ContentLength = -1
		request = mux.SetURLVars(request, map[string]string{"name": "repo"})
		response := httptest.NewRecorder()

		handler.CreateBlobUpload(response, request)

		require.Equal(t, http.StatusBadRequest, response.Code)
		require.Equal(t, int32(0), fullUploads.Load())
	})

	t.Run("monolithic POST maps FullBlobUpload failure to 500", func(t *testing.T) {
		controller := &Controller{
			Config: func() *config.Config {
				conf := config.New()
				conf.Storage.MaxRepoBytes = 100

				return conf
			}(),
			Log: log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(context.Context, string, godigest.Digest, int64) (
					int64, int64, error,
				) {
					return 0, 10, nil
				},
			},
			StoreController: storage.StoreController{
				DefaultStore: mocks.MockedImageStore{
					FullBlobUploadFn: func(context.Context, string, io.Reader, godigest.Digest) (string, int64, error) {
						return "", 0, errors.New("disk full")
					},
				},
			},
		}
		handler := &RouteHandler{c: controller}

		request := httptest.NewRequest(http.MethodPost, "/v2/repo/blobs/uploads/?digest="+digest.String(),
			bytes.NewReader(blob))
		request.Header.Set("Content-Type", constants.BinaryMediaType)
		request.ContentLength = int64(len(blob))
		request = mux.SetURLVars(request, map[string]string{"name": "repo"})
		response := httptest.NewRecorder()

		handler.CreateBlobUpload(response, request)

		require.Equal(t, http.StatusInternalServerError, response.Code)
	})

	t.Run("finish PUT still returns 413 when DeleteBlobUpload fails", func(t *testing.T) {
		var (
			finishCalls   atomic.Int32
			putChunkCalls atomic.Int32
		)

		controller := &Controller{
			Config: func() *config.Config {
				conf := config.New()
				conf.Storage.MaxRepoBytes = 50

				return conf
			}(),
			Log: log.NewTestLogger(),
			MetaDB: mocks.MetaDBMock{
				GetRepoSizeWithBlobCandidateFn: func(_ context.Context, _ string, _ godigest.Digest, size int64) (
					int64, int64, error,
				) {
					return 0, size, nil
				},
			},
			StoreController: storage.StoreController{
				DefaultStore: mocks.MockedImageStore{
					PutBlobChunkFn: func(context.Context, string, string, int64, int64, io.Reader) (int64, error) {
						putChunkCalls.Add(1)

						return 100, nil
					},
					FinishBlobUploadFn: func(string, string, io.Reader, godigest.Digest) error {
						finishCalls.Add(1)

						return nil
					},
					DeleteBlobUploadFn: func(string, string) error {
						return errors.New("cleanup failed")
					},
				},
			},
		}
		handler := &RouteHandler{c: controller}

		body := make([]byte, 10)
		request := httptest.NewRequest(http.MethodPut,
			"/v2/repo/blobs/uploads/sess?digest="+digest.String(), bytes.NewReader(body))
		request.Header.Set("Content-Type", constants.BinaryMediaType)
		request.Header.Set("Content-Length", strconv.Itoa(len(body)))
		request.Header.Set("Content-Range", "90-99")
		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": "sess"})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		require.Equal(t, http.StatusRequestEntityTooLarge, response.Code)
		require.Equal(t, int32(0), putChunkCalls.Load())
		require.Equal(t, int32(0), finishCalls.Load())
	})
}

func TestWriteRepoByteQuotaMetaErrorMappings(t *testing.T) {
	conf := config.New()
	conf.Storage.MaxRepoBytes = 10
	handler := &RouteHandler{c: &Controller{Config: conf, Log: log.NewTestLogger()}}

	t.Run("quota exceeded without limit detail falls back to configured limit", func(t *testing.T) {
		response := httptest.NewRecorder()
		err := zerr.NewError(zerr.ErrRepoByteQuotaExceeded).
			AddDetail("current", "8").
			AddDetail("projected", "12")

		require.True(t, handler.writeRepoByteQuotaMetaError(response, "repo", 10, err, "unused"))
		require.Equal(t, http.StatusRequestEntityTooLarge, response.Code)
		require.Contains(t, response.Body.String(), `"limit":"10"`)
	})

	t.Run("invalid candidate size", func(t *testing.T) {
		response := httptest.NewRecorder()
		require.True(t, handler.writeRepoByteQuotaMetaError(response, "repo", 10,
			zerr.ErrInvalidRepoSizeCandidate, "unused"))
		require.Equal(t, http.StatusBadRequest, response.Code)
	})

	t.Run("invalid stored size", func(t *testing.T) {
		response := httptest.NewRecorder()
		require.True(t, handler.writeRepoByteQuotaMetaError(response, "repo", 10,
			zerr.ErrInvalidRepoSize, "unused"))
		require.Equal(t, http.StatusInternalServerError, response.Code)
	})
}

func TestDeleteManifestHoldsRepoByteQuotaLock(t *testing.T) {
	conf := config.New()
	conf.Storage.MaxRepoBytes = 1

	manifestBody := []byte(`{"schemaVersion":2,"mediaType":"` + ispec.MediaTypeImageManifest + `",` +
		`"config":{"mediaType":"application/vnd.oci.empty.v1+json",` +
		`"digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",` +
		`"size":0},"layers":[]}`)
	manifestDigest := godigest.FromBytes(manifestBody)
	deleteStarted := make(chan struct{})
	allowDelete := make(chan struct{})
	projectionStarted := make(chan struct{})

	imageStore := mocks.MockedImageStore{
		GetImageManifestFn: func(string, string) ([]byte, godigest.Digest, string, error) {
			return manifestBody, manifestDigest, ispec.MediaTypeImageManifest, nil
		},
		PutImageManifestFn: func(context.Context, string, string, string, []byte, []string) (
			godigest.Digest, godigest.Digest, error,
		) {
			return manifestDigest, "", nil
		},
		DeleteImageManifestFn: func(context.Context, string, string, bool) error {
			close(deleteStarted)
			<-allowDelete

			return nil
		},
	}
	controller := &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetRepoSizeWithCandidateFn: func(context.Context, string, []string, godigest.Digest, mTypes.ImageMeta) (int64, int64, error) {
				close(projectionStarted)

				return 0, 0, nil
			},
		},
		StoreController: storage.StoreController{DefaultStore: imageStore},
	}
	handler := &RouteHandler{c: controller}

	deleteRequest := mux.SetURLVars(
		httptest.NewRequest(http.MethodDelete, "/v2/repo/manifests/referrer", nil),
		map[string]string{"name": "repo", "reference": "sha256-" + strings.Repeat("a", 64)},
	)
	deleteResponse := httptest.NewRecorder()
	deleteDone := make(chan struct{})
	go func() {
		handler.DeleteManifest(deleteResponse, deleteRequest)
		close(deleteDone)
	}()

	<-deleteStarted

	updateRequest := httptest.NewRequest(http.MethodPut, "/v2/repo/manifests/v1", strings.NewReader(string(manifestBody)))
	updateRequest.Header.Set("Content-Type", ispec.MediaTypeImageManifest)
	updateRequest = mux.SetURLVars(updateRequest, map[string]string{"name": "repo", "reference": "v1"})
	updateResponse := httptest.NewRecorder()
	updateDone := make(chan struct{})
	go func() {
		handler.UpdateManifest(updateResponse, updateRequest)
		close(updateDone)
	}()

	select {
	case <-projectionStarted:
		close(allowDelete)
		<-deleteDone
		<-updateDone
		t.Fatal("manifest update entered quota projection while delete was in progress")
	case <-time.After(200 * time.Millisecond):
	}

	close(allowDelete)
	<-deleteDone
	<-updateDone

	require.Equal(t, http.StatusAccepted, deleteResponse.Code)
	require.Equal(t, http.StatusCreated, updateResponse.Code)
}

func TestNormalizeBlobRedirectURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		rawURL  string
		wantURL string
		wantOK  bool
	}{
		{
			name:    "preserves signed url bytes unchanged",
			rawURL:  "HTTPS://storage.example.com/blob?X-Amz-Signature=a%2Fb%2Bc",
			wantURL: "HTTPS://storage.example.com/blob?X-Amz-Signature=a%2Fb%2Bc",
			wantOK:  true,
		},
		{
			name:    "allows http scheme",
			rawURL:  "http://storage.example.com/blob",
			wantURL: "http://storage.example.com/blob",
			wantOK:  true,
		},
		{
			name:   "rejects disallowed scheme",
			rawURL: "javascript:alert(1)",
			wantOK: false,
		},
		{
			name:   "rejects parse failure",
			rawURL: "https://storage.example.com/%zz",
			wantOK: false,
		},
		{
			name:   "rejects missing host",
			rawURL: "https:///blob",
			wantOK: false,
		},
		{
			name:   "rejects crlf injection",
			rawURL: "https://storage.example.com/blob?sig=abc\r\nX-Test: y",
			wantOK: false,
		},
	}

	for _, test := range tests {
		test := test

		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			gotURL, gotOK := normalizeBlobRedirectURL(test.rawURL)
			if gotOK != test.wantOK {
				t.Fatalf("expected ok=%v, got %v", test.wantOK, gotOK)
			}

			if gotURL != test.wantURL {
				t.Fatalf("expected url %q, got %q", test.wantURL, gotURL)
			}
		})
	}
}

func TestIsBlobRedirectEnabled(t *testing.T) {
	t.Parallel()

	routeHandler := &RouteHandler{
		c: &Controller{
			Config: &config.Config{
				Storage: config.GlobalStorageConfig{
					StorageConfig: config.StorageConfig{
						RedirectBlobURL: false,
					},
					SubPaths: map[string]config.StorageConfig{
						"/a": {
							RedirectBlobURL: true,
						},
					},
				},
			},
			StoreController: storage.StoreController{
				SubStore: map[string]storageTypes.ImageStore{
					"/a": nil,
				},
			},
		},
	}

	if !routeHandler.isBlobRedirectEnabled("a/repo") {
		t.Fatal("expected redirect to be enabled for /a subpath repo")
	}

	// Default storage remains disabled even when a specific subpath enables redirect.
	if routeHandler.isBlobRedirectEnabled("b/repo") {
		t.Fatal("expected redirect to be disabled for default storage")
	}
}

func TestCanMountTraditionalBearer(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.AccessControl = &config.AccessControlConfig{
		Repositories: config.Repositories{
			"**": config.PolicyGroup{
				Policies: []config.Policy{
					{
						Users: []string{"alice"},
						Actions: []string{
							constants.ReadPermission,
							constants.CreatePermission,
						},
					},
				},
			},
		},
	}

	imgStore := mocks.MockedImageStore{
		GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
			return []string{"src/repo"}, nil
		},
	}
	digest := godigest.FromString("bearer-mount-test")

	req := httptest.NewRequest(http.MethodPost, "/v2/dest/blobs/uploads/", nil)
	acCtrlr := NewAccessController(conf)

	configUser := reqCtx.NewUserAccessControl()
	configUser.SetUsername("alice")
	acCtrlr.updateUserAccessControl(req, configUser)
	acCtrlr.attachPermissionEvaluator(req, configUser)

	ok, err := canMount(configUser, imgStore, digest, "dest")
	require.NoError(t, err)
	require.True(t, ok)

	emptyConfigUser := reqCtx.NewUserAccessControl()
	acCtrlr.attachPermissionEvaluator(req, emptyConfigUser)

	ok, err = canMount(emptyConfigUser, imgStore, digest, "dest")
	require.NoError(t, err)
	require.False(t, ok)

	destOnlyBearer := UserAccessControlFromBearerAccess([]ResourceAccess{
		{Type: "repository", Name: "dest", Actions: []string{"push"}},
	})
	ok, err = canMount(destOnlyBearer, imgStore, digest, "dest")
	require.NoError(t, err)
	require.False(t, ok)

	authorizedBearer := UserAccessControlFromBearerAccess([]ResourceAccess{
		{Type: "repository", Name: "dest", Actions: []string{"push"}},
		{Type: "repository", Name: "src/repo", Actions: []string{"pull"}},
	})
	ok, err = canMount(authorizedBearer, imgStore, digest, "dest")
	require.NoError(t, err)
	require.True(t, ok)

	catalogBearer := UserAccessControlFromBearerAccess([]ResourceAccess{
		{Type: "repository", Name: "dest", Actions: []string{"push"}},
		{Type: "repository", Name: "", Actions: []string{"pull"}},
	})
	ok, err = canMount(catalogBearer, imgStore, digest, "dest")
	require.NoError(t, err)
	require.False(t, ok)

	wildcardBearer := UserAccessControlFromBearerAccess([]ResourceAccess{
		{Type: "repository", Name: "dest", Actions: []string{"push"}},
		{Type: "repository", Name: "**", Actions: []string{"pull"}},
	})
	ok, err = canMount(wildcardBearer, imgStore, digest, "dest")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestCanMountDedupeCandidatesError(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.AccessControl = &config.AccessControlConfig{
		Repositories: config.Repositories{
			"**": config.PolicyGroup{
				Policies: []config.Policy{
					{
						Users: []string{"alice"},
						Actions: []string{
							constants.ReadPermission,
							constants.CreatePermission,
						},
					},
				},
			},
		},
	}

	candidatesErr := errors.New("candidates failed")
	imgStore := mocks.MockedImageStore{
		GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
			return nil, candidatesErr
		},
	}

	userAc := reqCtx.NewUserAccessControl()
	userAc.SetUsername("alice")
	req := httptest.NewRequest(http.MethodPost, "/v2/dest/blobs/uploads/", nil)
	acCtrlr := NewAccessController(conf)
	acCtrlr.attachPermissionEvaluator(req, userAc)

	ok, err := canMount(userAc, imgStore, godigest.FromString("candidates-err"), "dest")
	require.ErrorIs(t, err, candidatesErr)
	require.False(t, ok)
}

func TestShouldCheckMountSourceAccess(t *testing.T) {
	t.Parallel()

	t.Run("config authz always checks regardless of scoped permissions", func(t *testing.T) {
		t.Parallel()

		require.True(t, shouldCheckMountSourceAccess(
			&config.AccessControlConfig{},
			reqCtx.NewUserAccessControl(),
		))
	})

	t.Run("no config authz: catalog-only bearer skips mount source check", func(t *testing.T) {
		t.Parallel()

		catalogOnly := UserAccessControlFromBearerAccess([]ResourceAccess{
			{Type: "repository", Name: "", Actions: []string{"pull"}},
		})
		require.False(t, catalogOnly.HasScopedPermissions())
		require.False(t, shouldCheckMountSourceAccess(nil, catalogOnly))
	})

	t.Run("no config authz: scoped bearer enables mount source check", func(t *testing.T) {
		t.Parallel()

		scoped := UserAccessControlFromBearerAccess([]ResourceAccess{
			{Type: "repository", Name: "dest", Actions: []string{"push"}},
		})
		require.True(t, scoped.HasScopedPermissions())
		require.True(t, shouldCheckMountSourceAccess(nil, scoped))
	})
}

func TestUserMayMountBlobGate(t *testing.T) {
	t.Parallel()

	digest := godigest.FromString("user-may-mount-gate")

	t.Run("catalog-only bearer skips canMount and allows remount", func(t *testing.T) {
		t.Parallel()

		// Traditional bearer without AccessControl: catalog-only tokens must not
		// install empty glob maps, so hydrate remount is not gated on source pull.
		conf := config.New()
		rh := &RouteHandler{c: &Controller{Config: conf, Log: log.NewTestLogger()}}

		userAc := UserAccessControlFromBearerAccess([]ResourceAccess{
			{Type: "repository", Name: "", Actions: []string{"pull"}},
		})
		req := httptest.NewRequest(http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)
		userAc.SaveOnRequest(req)

		candidatesCalled := false
		imgStore := mocks.MockedImageStore{
			GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
				candidatesCalled = true

				return nil, errors.New("should not be consulted")
			},
		}

		ok, err := rh.userMayMountBlob(req, imgStore, digest, "dest")
		require.NoError(t, err)
		require.True(t, ok)
		require.False(t, candidatesCalled)
	})

	t.Run("scoped bearer without source pull denies remount", func(t *testing.T) {
		t.Parallel()

		conf := config.New()
		rh := &RouteHandler{c: &Controller{Config: conf, Log: log.NewTestLogger()}}

		userAc := UserAccessControlFromBearerAccess([]ResourceAccess{
			{Type: "repository", Name: "dest", Actions: []string{"push"}},
		})
		req := httptest.NewRequest(http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)
		userAc.SaveOnRequest(req)

		candidatesCalled := false
		imgStore := mocks.MockedImageStore{
			GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
				candidatesCalled = true

				return []string{"src/repo"}, nil
			},
		}

		ok, err := rh.userMayMountBlob(req, imgStore, digest, "dest")
		require.NoError(t, err)
		require.False(t, ok)
		require.True(t, candidatesCalled)
	})

	t.Run("scoped bearer with dest pull only denies remount", func(t *testing.T) {
		t.Parallel()

		conf := config.New()
		rh := &RouteHandler{c: &Controller{Config: conf, Log: log.NewTestLogger()}}

		userAc := UserAccessControlFromBearerAccess([]ResourceAccess{
			{Type: "repository", Name: "dest", Actions: []string{"pull"}},
		})
		req := httptest.NewRequest(http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)
		userAc.SaveOnRequest(req)

		imgStore := mocks.MockedImageStore{
			GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
				return []string{"src/repo"}, nil
			},
		}

		ok, err := rh.userMayMountBlob(req, imgStore, digest, "dest")
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("scoped bearer with dest pull and push but no src pull denies remount", func(t *testing.T) {
		t.Parallel()

		conf := config.New()
		rh := &RouteHandler{c: &Controller{Config: conf, Log: log.NewTestLogger()}}

		userAc := UserAccessControlFromBearerAccess([]ResourceAccess{
			{Type: "repository", Name: "dest", Actions: []string{"pull", "push"}},
		})
		req := httptest.NewRequest(http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)
		userAc.SaveOnRequest(req)

		imgStore := mocks.MockedImageStore{
			GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
				return []string{"src/repo"}, nil
			},
		}

		ok, err := rh.userMayMountBlob(req, imgStore, digest, "dest")
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("scoped bearer with source pull allows remount", func(t *testing.T) {
		t.Parallel()

		conf := config.New()
		rh := &RouteHandler{c: &Controller{Config: conf, Log: log.NewTestLogger()}}

		userAc := UserAccessControlFromBearerAccess([]ResourceAccess{
			{Type: "repository", Name: "dest", Actions: []string{"push"}},
			{Type: "repository", Name: "src/repo", Actions: []string{"pull"}},
		})
		req := httptest.NewRequest(http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)
		userAc.SaveOnRequest(req)

		imgStore := mocks.MockedImageStore{
			GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
				return []string{"src/repo"}, nil
			},
		}

		ok, err := rh.userMayMountBlob(req, imgStore, digest, "dest")
		require.NoError(t, err)
		require.True(t, ok)
	})

	t.Run("config authz always consults canMount", func(t *testing.T) {
		t.Parallel()

		conf := config.New()
		conf.HTTP.AccessControl = &config.AccessControlConfig{
			Repositories: config.Repositories{
				"**": config.PolicyGroup{
					Policies: []config.Policy{
						{
							Users: []string{"alice"},
							Actions: []string{
								constants.ReadPermission,
								constants.CreatePermission,
							},
						},
					},
				},
			},
		}

		rh := &RouteHandler{c: &Controller{Config: conf, Log: log.NewTestLogger()}}
		req := httptest.NewRequest(http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)

		userAc := reqCtx.NewUserAccessControl()
		userAc.SetUsername("alice")
		acCtrlr := NewAccessController(conf)
		acCtrlr.updateUserAccessControl(req, userAc)
		acCtrlr.attachPermissionEvaluator(req, userAc)
		userAc.SaveOnRequest(req)

		candidatesCalled := false
		imgStore := mocks.MockedImageStore{
			GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
				candidatesCalled = true

				return []string{"src/repo"}, nil
			},
		}

		ok, err := rh.userMayMountBlob(req, imgStore, digest, "dest")
		require.NoError(t, err)
		require.True(t, ok)
		require.True(t, candidatesCalled)
	})
}

func TestUserMayMountBlobErrorPaths(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.HTTP.AccessControl = &config.AccessControlConfig{
		Repositories: config.Repositories{
			"**": config.PolicyGroup{
				Policies: []config.Policy{
					{
						Users: []string{"alice"},
						Actions: []string{
							constants.ReadPermission,
							constants.CreatePermission,
						},
					},
				},
			},
		},
	}

	rh := &RouteHandler{c: &Controller{Config: conf, Log: log.NewTestLogger()}}
	digest := godigest.FromString("user-may-mount-err")

	t.Run("bad user access control type", func(t *testing.T) {
		t.Parallel()

		ctx := context.WithValue(context.Background(), reqCtx.GetContextKey(), "not-a-user-ac")
		req := httptest.NewRequestWithContext(ctx, http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)

		ok, err := rh.userMayMountBlob(req, mocks.MockedImageStore{}, digest, "dest")
		require.Error(t, err)
		require.False(t, ok)
	})

	t.Run("canMount candidates error is denied", func(t *testing.T) {
		t.Parallel()

		userAc := reqCtx.NewUserAccessControl()
		userAc.SetUsername("alice")
		req := httptest.NewRequest(http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)
		userAc.SaveOnRequest(req)

		candidatesErr := errors.New("candidates failed")
		imgStore := mocks.MockedImageStore{
			GetAllDedupeReposCandidatesFn: func(_ godigest.Digest) ([]string, error) {
				return nil, candidatesErr
			},
		}

		ok, err := rh.userMayMountBlob(req, imgStore, digest, "dest")
		require.NoError(t, err)
		require.False(t, ok)
	})
}

func TestResolveBlobPresenceUserMayMountError(t *testing.T) {
	t.Parallel()

	conf := config.New()
	conf.Storage.HydrateBlobOnRead = true
	conf.HTTP.AccessControl = &config.AccessControlConfig{
		Repositories: config.Repositories{
			"**": config.PolicyGroup{
				Policies: []config.Policy{
					{
						Users: []string{"alice"},
						Actions: []string{
							constants.ReadPermission,
							constants.CreatePermission,
						},
					},
				},
			},
		},
	}

	rh := &RouteHandler{
		c: &Controller{
			Config:          conf,
			Log:             log.NewTestLogger(),
			StoreController: storage.StoreController{},
		},
	}

	digest := godigest.FromString("resolve-presence-err")
	ctx := context.WithValue(context.Background(), reqCtx.GetContextKey(), "not-a-user-ac")
	req := httptest.NewRequestWithContext(ctx, http.MethodHead, "/v2/dest/blobs/"+digest.String(), nil)

	ok, size, err := rh.resolveBlobPresence(req, mocks.MockedImageStore{}, "dest", digest)
	require.Error(t, err)
	require.False(t, ok)
	require.Equal(t, int64(-1), size)
}

// TestBlobCommitHoldsRepoMutationLock checks that a blob is committed (finish, monolithic upload,
// mount or hydrating link) under the repo mutation lock its quota check ran under, so a manifest
// PUT, which holds the same lock, cannot record a smaller size for the digest in between. The lock
// must not be held while a monolithic body is read.
func TestBlobCommitHoldsRepoMutationLock(t *testing.T) {
	digest := godigest.FromString("commit-under-lock")

	newHandler := func(store mocks.MockedImageStore, metaDB mocks.MetaDBMock) *RouteHandler {
		conf := config.New()
		conf.Storage.MaxRepoBytes = 1 << 20

		return &RouteHandler{c: &Controller{
			Config:          conf,
			Log:             log.NewTestLogger(),
			MetaDB:          metaDB,
			StoreController: storage.StoreController{DefaultStore: store},
		}}
	}

	// lockHeld reports whether another goroutine is kept from taking the repo mutation lock.
	lockHeld := func(handler *RouteHandler) bool {
		acquired := make(chan struct{})

		go func() {
			release := handler.acquireRepoMutationLock("repo")
			close(acquired)
			release()
		}()

		select {
		case <-acquired:
			return false
		case <-time.After(100 * time.Millisecond):
			return true
		}
	}

	quotaOK := mocks.MetaDBMock{
		GetRepoSizeWithBlobCandidateFn: func(_ context.Context, _ string, _ godigest.Digest, size int64) (
			int64, int64, error,
		) {
			return 0, size, nil
		},
		GetRecordedBlobSizeFn: func(context.Context, string, godigest.Digest) (int64, bool, error) {
			return 0, false, nil
		},
	}

	t.Run("upload finish", func(t *testing.T) {
		var handler *RouteHandler

		heldAtFinish := false
		handler = newHandler(mocks.MockedImageStore{
			GetBlobUploadFn: func(string, string) (int64, error) { return 7, nil },
			FinishBlobUploadFn: func(string, string, io.Reader, godigest.Digest) error {
				heldAtFinish = lockHeld(handler)

				return nil
			},
		}, quotaOK)

		request := httptest.NewRequest(http.MethodPut,
			"/v2/repo/blobs/uploads/sess?digest="+digest.String(), http.NoBody)
		request.Header.Set("Content-Length", "0")
		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": "sess"})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		require.Equal(t, http.StatusCreated, response.Code)
		require.True(t, heldAtFinish)
	})

	// Deleting the session waits for a PATCH still writing to it, so a failed finish does it only
	// after releasing the lock (and so does a quota rejection, below).
	t.Run("failed upload finish drops its session after releasing the lock", func(t *testing.T) {
		var handler *RouteHandler

		deleted, heldAtDelete := false, true
		handler = newHandler(mocks.MockedImageStore{
			GetBlobUploadFn: func(string, string) (int64, error) { return 7, nil },
			FinishBlobUploadFn: func(string, string, io.Reader, godigest.Digest) error {
				return errors.New("commit failed")
			},
			DeleteBlobUploadFn: func(string, string) error {
				deleted, heldAtDelete = true, lockHeld(handler)

				return nil
			},
		}, quotaOK)

		request := httptest.NewRequest(http.MethodPut,
			"/v2/repo/blobs/uploads/sess?digest="+digest.String(), http.NoBody)
		request.Header.Set("Content-Length", "0")
		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": "sess"})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		require.Equal(t, http.StatusInternalServerError, response.Code)
		require.True(t, deleted)
		require.False(t, heldAtDelete)
	})

	// The quota check runs on the sealed session, under the lock; a rejection that drops the session
	// does so after releasing it, since a PATCH may reopen the session and the delete waits for it.
	t.Run("quota-rejected upload finish drops its session after releasing the lock", func(t *testing.T) {
		var handler *RouteHandler

		heldAtCheck, deleted, heldAtDelete := false, false, true

		metaDB := quotaOK
		metaDB.GetRepoSizeWithBlobCandidateFn = func(context.Context, string, godigest.Digest, int64) (
			int64, int64, error,
		) {
			heldAtCheck = lockHeld(handler)

			return 0, 0, zerr.NewError(zerr.ErrRecordedBlobSizeMismatch).AddDetail("recorded", "1")
		}

		handler = newHandler(mocks.MockedImageStore{
			GetBlobUploadFn: func(string, string) (int64, error) { return 7, nil },
			FinishBlobUploadFn: func(string, string, io.Reader, godigest.Digest) error {
				t.Error("a rejected upload must not be committed")

				return nil
			},
			DeleteBlobUploadFn: func(string, string) error {
				deleted, heldAtDelete = true, lockHeld(handler)

				return nil
			},
		}, metaDB)

		request := httptest.NewRequest(http.MethodPut,
			"/v2/repo/blobs/uploads/sess?digest="+digest.String(), http.NoBody)
		request.Header.Set("Content-Length", "0")
		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": "sess"})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		require.Equal(t, http.StatusBadRequest, response.Code)
		require.True(t, heldAtCheck)
		require.True(t, deleted)
		require.False(t, heldAtDelete)
	})

	monolithic := func(t *testing.T, metaDB mocks.MetaDBMock) (*httptest.ResponseRecorder, bool, bool, error) {
		t.Helper()

		var (
			handler        *RouteHandler
			heldBeforeBody bool
			heldAfterBody  bool
			uploadErr      error
		)

		handler = newHandler(mocks.MockedImageStore{
			FullBlobUploadFn: func(_ context.Context, _ string, body io.Reader, _ godigest.Digest) (string, int64, error) {
				heldBeforeBody = lockHeld(handler)

				n, err := io.Copy(io.Discard, body)
				if err != nil {
					uploadErr = err

					return "", -1, err
				}

				heldAfterBody = lockHeld(handler)

				return "sess", n, nil
			},
		}, metaDB)

		content := []byte("monolithic")
		request := httptest.NewRequest(http.MethodPost,
			"/v2/repo/blobs/uploads/?digest="+digest.String(), bytes.NewReader(content))
		request.Header.Set("Content-Type", constants.BinaryMediaType)
		response := httptest.NewRecorder()

		handler.createFullBlobUpload(context.Background(), response, request, handler.c.StoreController.DefaultStore,
			"repo", []string{digest.String()}, "")

		return response, heldBeforeBody, heldAfterBody, uploadErr
	}

	t.Run("monolithic upload", func(t *testing.T) {
		response, heldBeforeBody, heldAfterBody, uploadErr := monolithic(t, quotaOK)

		require.Equal(t, http.StatusCreated, response.Code)
		require.NoError(t, uploadErr)
		require.False(t, heldBeforeBody)
		require.True(t, heldAfterBody)
	})

	t.Run("monolithic upload rejected by the check before commit", func(t *testing.T) {
		calls := 0
		metaDB := quotaOK
		metaDB.GetRepoSizeWithBlobCandidateFn = func(_ context.Context, _ string, _ godigest.Digest, size int64) (
			int64, int64, error,
		) {
			calls++
			if calls == 1 {
				return 0, size, nil
			}

			// a manifest recorded another size for the digest while the body was read
			return 0, 0, zerr.NewError(zerr.ErrRecordedBlobSizeMismatch).AddDetail("recorded", "1")
		}

		response, _, _, uploadErr := monolithic(t, metaDB)

		require.Equal(t, http.StatusBadRequest, response.Code)
		require.Contains(t, response.Body.String(), "SIZE_INVALID")
		require.ErrorIs(t, uploadErr, errBlobCommitRejected)
		require.Equal(t, 2, calls)
	})

	t.Run("dedupe link for mount and hydration", func(t *testing.T) {
		var handler *RouteHandler

		heldAtLink := false
		handler = newHandler(mocks.MockedImageStore{
			CheckBlobWithSizeFn: func(context.Context, string, godigest.Digest, int64) (bool, int64, error) {
				heldAtLink = lockHeld(handler)

				return true, 7, nil
			},
		}, quotaOK)

		linked, found, size, err := handler.linkBlobWithRecordedSize(context.Background(),
			handler.c.StoreController.DefaultStore, "repo", digest)

		require.NoError(t, err)
		require.True(t, linked)
		require.True(t, found)
		require.Equal(t, int64(7), size)
		require.True(t, heldAtLink)
	})
}

// TestUploadFinishRefusesChunkDuringQuotaCheck covers a PATCH to the same session arriving while the
// finish checks its quota: the repo mutation lock does not block it, but the check runs on the sealed
// session, so the PATCH is refused and the size checked is the size committed.
func TestUploadFinishRefusesChunkDuringQuotaCheck(t *testing.T) {
	ctx := context.Background()
	store := local.NewImageStore(t.TempDir(), false, false, log.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, nil, nil, nil)

	content := bytes.Repeat([]byte("p"), 4096)
	digest := godigest.FromBytes(content)

	sessionID, err := store.NewBlobUpload(ctx, "repo", godigest.Canonical)
	require.NoError(t, err)

	_, err = store.PutBlobChunk(ctx, "repo", sessionID, 0, int64(len(content))-1, bytes.NewReader(content))
	require.NoError(t, err)

	var (
		checkedSizes []int64
		patchErr     error
	)

	conf := config.New()
	conf.Storage.MaxRepoBytes = 1 << 20
	handler := &RouteHandler{c: &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetRepoSizeWithBlobCandidateFn: func(_ context.Context, _ string, _ godigest.Digest, size int64) (
				int64, int64, error,
			) {
				checkedSizes = append(checkedSizes, size)

				// a chunk arrives once the check has started
				_, patchErr = store.PutBlobChunk(ctx, "repo", sessionID, int64(len(content)), int64(len(content)),
					bytes.NewReader([]byte("x")))

				return 0, size, nil
			},
		},
		StoreController: storage.StoreController{DefaultStore: store},
	}}

	request := httptest.NewRequest(http.MethodPut,
		"/v2/repo/blobs/uploads/"+sessionID+"?digest="+digest.String(), http.NoBody)
	request.Header.Set("Content-Length", "0")
	request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": sessionID})
	response := httptest.NewRecorder()

	handler.UpdateBlobUpload(response, request)

	require.Equal(t, http.StatusCreated, response.Code)
	require.Equal(t, []int64{int64(len(content))}, checkedSizes)
	require.ErrorIs(t, patchErr, zerr.ErrUploadNotFound)

	found, size, _, err := store.StatBlob("repo", digest)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, int64(len(content)), size)
}

// stallingReader returns its first byte, signals started, then blocks until release is closed.
type stallingReader struct {
	content []byte
	offset  int
	started chan struct{}
	release chan struct{}
}

func (r *stallingReader) Read(buf []byte) (int, error) {
	if r.offset == 0 {
		close(r.started)
	} else {
		<-r.release
	}

	if r.offset >= len(r.content) {
		return 0, io.EOF
	}

	n := copy(buf[:1], r.content[r.offset:])
	if r.offset > 0 {
		n = copy(buf, r.content[r.offset:])
	}

	r.offset += n

	return n, nil
}

// TestUploadFinishDoesNotWaitForStalledPatchUnderRepoLock covers a quota-checked finish racing a PATCH
// to the same session that stalls mid-body. The finish holds the repo mutation lock, so it must not
// wait for that writer: it answers at once, leaving the session open, and frees the lock.
func TestUploadFinishDoesNotWaitForStalledPatchUnderRepoLock(t *testing.T) {
	ctx := context.Background()
	store := local.NewImageStore(t.TempDir(), false, false, log.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, nil, nil, nil)

	content := bytes.Repeat([]byte("s"), 4096)
	digest := godigest.FromBytes(content)

	sessionID, err := store.NewBlobUpload(ctx, "repo", godigest.Canonical)
	require.NoError(t, err)

	conf := config.New()
	conf.Storage.MaxRepoBytes = 1 << 20
	handler := &RouteHandler{c: &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetRepoSizeWithBlobCandidateFn: func(_ context.Context, _ string, _ godigest.Digest, size int64) (
				int64, int64, error,
			) {
				return 0, size, nil
			},
		},
		StoreController: storage.StoreController{DefaultStore: store},
	}}

	body := &stallingReader{content: content, started: make(chan struct{}), release: make(chan struct{})}
	patchDone := make(chan error, 1)

	go func() {
		_, err := store.PutBlobChunk(ctx, "repo", sessionID, 0, int64(len(content))-1, body)
		patchDone <- err
	}()

	<-body.started

	finish := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut,
			"/v2/repo/blobs/uploads/"+sessionID+"?digest="+digest.String(), http.NoBody)
		request.Header.Set("Content-Length", "0")
		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": sessionID})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		return response
	}

	finished := make(chan *httptest.ResponseRecorder, 1)

	go func() { finished <- finish() }()

	select {
	case response := <-finished:
		require.Equal(t, http.StatusRequestedRangeNotSatisfiable, response.Code)
		require.Contains(t, response.Body.String(), "BLOB_UPLOAD_INVALID")
	case <-time.After(5 * time.Second):
		close(body.release)
		t.Fatal("upload finish waited for the stalled PATCH")
	}

	// The repo lock is free while the PATCH is still stalled.
	release := handler.acquireRepoMutationLock("repo")
	release()

	close(body.release)
	require.NoError(t, <-patchDone)

	// The session was kept: once the PATCH is in, a retried finish commits it.
	response := finish()
	require.Equal(t, http.StatusCreated, response.Code)

	found, size, _, err := store.StatBlob("repo", digest)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, int64(len(content)), size)
}

// appendCountingDriver counts the append opens of upload files: on S3 each one lists the multipart
// upload and its parts.
type appendCountingDriver struct {
	*local.Driver

	appendOpens atomic.Int32
}

func (d *appendCountingDriver) Writer(path string, isAppend bool) (driver.FileWriter, error) {
	if isAppend {
		d.appendOpens.Add(1)
	}

	return d.Driver.Writer(path, isAppend)
}

// TestQuotaCheckedUploadFinishOpensTheUploadOnce covers a quota-checked finish: the check uses the
// size of the writer the finish commits, so the upload is opened for append once, not once to read
// its size and again to commit it.
func TestQuotaCheckedUploadFinishOpensTheUploadOnce(t *testing.T) {
	ctx := context.Background()
	backend := &appendCountingDriver{Driver: local.New(true)}
	rootDir := t.TempDir()
	store := imagestore.NewImageStore(rootDir, rootDir, false, false, log.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, backend, nil, nil, nil)

	content := []byte("checked once")
	digest := godigest.FromBytes(content)

	sessionID, err := store.NewBlobUpload(ctx, "repo", godigest.Canonical)
	require.NoError(t, err)

	_, err = store.PutBlobChunk(ctx, "repo", sessionID, 0, int64(len(content))-1, bytes.NewReader(content))
	require.NoError(t, err)

	var checkedSizes []int64

	conf := config.New()
	conf.Storage.MaxRepoBytes = 1 << 20
	handler := &RouteHandler{c: &Controller{
		Config: conf,
		Log:    log.NewTestLogger(),
		MetaDB: mocks.MetaDBMock{
			GetRepoSizeWithBlobCandidateFn: func(_ context.Context, _ string, _ godigest.Digest, size int64) (
				int64, int64, error,
			) {
				checkedSizes = append(checkedSizes, size)

				return 0, size, nil
			},
		},
		StoreController: storage.StoreController{DefaultStore: store},
	}}

	backend.appendOpens.Store(0)

	request := httptest.NewRequest(http.MethodPut,
		"/v2/repo/blobs/uploads/"+sessionID+"?digest="+digest.String(), http.NoBody)
	request.Header.Set("Content-Length", "0")
	request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": sessionID})
	response := httptest.NewRecorder()

	handler.UpdateBlobUpload(response, request)

	require.Equal(t, http.StatusCreated, response.Code)
	require.Equal(t, []int64{int64(len(content))}, checkedSizes)
	require.Equal(t, int32(1), backend.appendOpens.Load())
}

// TestDeleteManifestByDigestRollbackRestoresTags covers a delete by digest whose MetaDB update
// fails after the image store removed the manifest under every tag: the restore must put back the
// tags MetaDB still records, or tag pulls fail while MetaDB still lists them.
func TestDeleteManifestByDigestRollbackRestoresTags(t *testing.T) {
	errMetaDB := errors.New("metadb unavailable")

	for _, testCase := range []struct {
		name         string
		recordedTags []string // tags MetaDB maps to the deleted manifest
		readErr      error    // GetRepoMeta error
		wantTags     []string
		lostTags     []string
	}{
		{name: "reference removal fails", recordedTags: []string{"v1", "v2"}, wantTags: []string{"v1", "v2"}},
		// the store then serves what MetaDB records
		{
			name: "a tag only the index lists is not restored", recordedTags: []string{"v1"},
			wantTags: []string{"v1"}, lostTags: []string{"v2"},
		},
		// the tags are unknown, so only the manifest comes back
		{name: "metadb read fails", readErr: errMetaDB, lostTags: []string{"v1", "v2"}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := context.Background()
			store := local.NewImageStore(t.TempDir(), false, false, log.NewTestLogger(),
				monitoring.NewNopMetricServer(), nil, nil, nil, nil)

			configBlob := []byte("{}")
			layer := []byte("layer")

			for _, blob := range [][]byte{configBlob, layer} {
				_, _, err := store.FullBlobUpload(ctx, "repo", bytes.NewReader(blob), godigest.FromBytes(blob))
				require.NoError(t, err)
			}

			manifestBlob, err := json.Marshal(ispec.Manifest{
				Versioned: specs.Versioned{SchemaVersion: 2},
				MediaType: ispec.MediaTypeImageManifest,
				Config: ispec.Descriptor{
					MediaType: ispec.MediaTypeImageConfig, Digest: godigest.FromBytes(configBlob), Size: int64(len(configBlob)),
				},
				Layers: []ispec.Descriptor{{
					MediaType: ispec.MediaTypeImageLayer, Digest: godigest.FromBytes(layer), Size: int64(len(layer)),
				}},
			})
			require.NoError(t, err)

			manifestDigest := godigest.FromBytes(manifestBlob)

			for _, tag := range []string{"v1", "v2"} {
				_, _, err := store.PutImageManifest(ctx, "repo", tag, ispec.MediaTypeImageManifest, manifestBlob, nil)
				require.NoError(t, err)
			}

			conf := config.New()
			handler := &RouteHandler{c: &Controller{
				Config:          conf,
				Log:             log.NewTestLogger(),
				MetaDB: mocks.MetaDBMock{
					GetRepoMetaFn: func(context.Context, string) (mTypes.RepoMeta, error) {
						repoMeta := mTypes.RepoMeta{Name: "repo", Tags: map[mTypes.Tag]mTypes.Descriptor{}}
						for _, tag := range testCase.recordedTags {
							repoMeta.Tags[tag] = mTypes.Descriptor{Digest: manifestDigest.String()}
						}

						return repoMeta, testCase.readErr
					},
					RemoveRepoReferenceFn: func(string, string, godigest.Digest) error {
						return errMetaDB
					},
				},
				StoreController: storage.StoreController{DefaultStore: store},
			}}

			request := httptest.NewRequest(http.MethodDelete, "/v2/repo/manifests/"+manifestDigest.String(), nil)
			request = mux.SetURLVars(request, map[string]string{"name": "repo", "reference": manifestDigest.String()})
			response := httptest.NewRecorder()

			handler.DeleteManifest(response, request)

			require.Equal(t, http.StatusInternalServerError, response.Code)

			_, _, _, err = store.GetImageManifest("repo", manifestDigest.String())
			require.NoError(t, err)

			for _, tag := range testCase.wantTags {
				_, digest, _, err := store.GetImageManifest("repo", tag)
				require.NoError(t, err, tag)
				require.Equal(t, manifestDigest, digest)
			}

			for _, tag := range testCase.lostTags {
				_, _, _, err := store.GetImageManifest("repo", tag)
				require.ErrorIs(t, err, zerr.ErrManifestNotFound, tag)
			}
		})
	}
}
