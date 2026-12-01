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

	t.Run("complete-after-PATCH with Content-Length 0 skips blob quota", func(t *testing.T) {
		var (
			quotaCalls  atomic.Int32
			finishCalls atomic.Int32
		)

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
					FinishBlobUploadFn: func(string, string, io.Reader, godigest.Digest) error {
						finishCalls.Add(1)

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
		request = mux.SetURLVars(request, map[string]string{"name": "repo", "session_id": "sess"})
		response := httptest.NewRecorder()

		handler.UpdateBlobUpload(response, request)

		require.Equal(t, http.StatusCreated, response.Code)
		require.Equal(t, int32(0), quotaCalls.Load())
		require.Equal(t, int32(1), finishCalls.Load())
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
