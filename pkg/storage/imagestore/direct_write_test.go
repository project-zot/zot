package imagestore_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// remoteLikeDriver is the local driver presented as a remote store. It counts
// the moves and the writes to the staging area, and can fail the commit of a
// blob written to its final path.
type remoteLikeDriver struct {
	*local.Driver

	moves         atomic.Int64
	stagingWrites atomic.Int64
	failCommit    atomic.Bool
	cancels       atomic.Int64
}

var errCommit = errors.New("commit failed")

func (d *remoteLikeDriver) Name() string { return constants.S3StorageDriverName }

func (d *remoteLikeDriver) Move(src, dst string) error {
	d.moves.Add(1)

	return d.Driver.Move(src, dst)
}

func (d *remoteLikeDriver) Writer(path string, appendMode bool) (driver.FileWriter, error) {
	writer, err := d.Driver.Writer(path, appendMode)
	if err != nil {
		return writer, err
	}

	return &countingWriter{FileWriter: writer, d: d, staging: strings.Contains(path, "/.uploads/")}, nil
}

type countingWriter struct {
	driver.FileWriter

	d       *remoteLikeDriver
	staging bool
}

func (w *countingWriter) Write(p []byte) (int, error) {
	if w.staging && len(p) > 0 {
		w.d.stagingWrites.Add(1)
	}

	return w.FileWriter.Write(p)
}

func (w *countingWriter) Commit(ctx context.Context) error {
	if !w.staging && w.d.failCommit.Load() {
		return errCommit
	}

	return w.FileWriter.Commit(ctx)
}

func (w *countingWriter) Cancel(ctx context.Context) error {
	if !w.staging {
		w.d.cancels.Add(1)
	}

	return w.FileWriter.Cancel(ctx)
}

func newDirectWriteStore(t *testing.T) (storageTypes.ImageStore, *remoteLikeDriver) {
	t.Helper()

	log := zlog.NewTestLogger()
	drv := &remoteLikeDriver{Driver: local.New(true)}
	store := imagestore.NewImageStore(t.TempDir(), "", false, false, log,
		monitoring.NewMetricsServer(false, log), nil, drv, nil, nil, nil)

	return store, drv
}

func TestDirectWrite(t *testing.T) {
	content := bytes.Repeat([]byte("direct"), 1<<16)
	digest := godigest.FromBytes(content)

	t.Run("monolithic PUT on an empty session", func(t *testing.T) {
		store, drv := newDirectWriteStore(t)
		ctx := constants.WithUploadDigest(context.Background(), digest)

		uuid, err := store.NewBlobUpload(ctx, "repo", "")
		if err != nil {
			t.Fatal(err)
		}

		n, err := store.PutBlobChunk(ctx, "repo", uuid, 0, int64(len(content)), bytes.NewReader(content))
		if err != nil || n != int64(len(content)) {
			t.Fatalf("put: n=%d err=%v", n, err)
		}

		if err := store.FinishBlobUpload("repo", uuid, nil, digest); err != nil {
			t.Fatal(err)
		}

		if drv.moves.Load() != 0 || drv.stagingWrites.Load() != 0 {
			t.Fatalf("expected no staging: moves=%d stagingWrites=%d", drv.moves.Load(), drv.stagingWrites.Load())
		}

		if got := readRepoBlob(t, store, digest); !bytes.Equal(got, content) {
			t.Fatal("stored content differs")
		}

		if _, err := store.GetBlobUpload("repo", uuid); !errors.Is(err, zerr.ErrUploadNotFound) {
			t.Fatalf("staging upload left behind: %v", err)
		}
	})

	t.Run("single POST with digest", func(t *testing.T) {
		store, drv := newDirectWriteStore(t)
		ctx := context.Background()

		if err := store.InitRepo(ctx, "repo"); err != nil {
			t.Fatal(err)
		}

		if _, _, err := store.FullBlobUpload(ctx, "repo", bytes.NewReader(content), digest); err != nil {
			t.Fatal(err)
		}

		if drv.moves.Load() != 0 {
			t.Fatalf("expected no move, got %d", drv.moves.Load())
		}

		if got := readRepoBlob(t, store, digest); !bytes.Equal(got, content) {
			t.Fatal("stored content differs")
		}
	})

	t.Run("wrong digest stores nothing", func(t *testing.T) {
		store, _ := newDirectWriteStore(t)
		wrong := godigest.FromString("not the content")
		ctx := constants.WithUploadDigest(context.Background(), wrong)

		uuid, err := store.NewBlobUpload(ctx, "repo", "")
		if err != nil {
			t.Fatal(err)
		}

		_, err = store.PutBlobChunk(ctx, "repo", uuid, 0, int64(len(content)), bytes.NewReader(content))
		if !errors.Is(err, zerr.ErrBadBlobDigest) {
			t.Fatalf("expected ErrBadBlobDigest, got %v", err)
		}

		if _, _, err := store.FullBlobUpload(ctx, "repo", bytes.NewReader(content), wrong); !errors.Is(err,
			zerr.ErrBadBlobDigest) {
			t.Fatalf("expected ErrBadBlobDigest, got %v", err)
		}

		if ok, _, _ := store.CheckBlob(ctx, "repo", wrong); ok {
			t.Fatal("blob stored under a wrong digest")
		}
	})

	t.Run("chunked upload keeps the staged path", func(t *testing.T) {
		store, drv := newDirectWriteStore(t)
		ctx := context.Background()

		uuid, err := store.NewBlobUpload(ctx, "repo", "")
		if err != nil {
			t.Fatal(err)
		}

		if _, err := store.PutBlobChunkStreamed(ctx, "repo", uuid, bytes.NewReader(content[:1000])); err != nil {
			t.Fatal(err)
		}

		if _, err := store.PutBlobChunk(ctx, "repo", uuid, 1000, int64(len(content)),
			bytes.NewReader(content[1000:])); err != nil {
			t.Fatal(err)
		}

		if err := store.FinishBlobUpload("repo", uuid, nil, digest); err != nil {
			t.Fatal(err)
		}

		if drv.moves.Load() != 1 {
			t.Fatalf("expected one move, got %d", drv.moves.Load())
		}

		if got := readRepoBlob(t, store, digest); !bytes.Equal(got, content) {
			t.Fatal("stored content differs")
		}
	})
}

// TestDirectWriteFailures checks that a failed direct write leaves nothing at
// the final path and keeps the session, so the client can retry.
func TestDirectWriteFailures(t *testing.T) {
	content := bytes.Repeat([]byte("direct-failure"), 1<<12)
	digest := godigest.FromBytes(content)
	ctx := constants.WithUploadDigest(context.Background(), digest)

	t.Run("failed commit is aborted and can be retried", func(t *testing.T) {
		store, drv := newDirectWriteStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", "")
		require.NoError(t, err)

		drv.failCommit.Store(true)

		_, err = store.PutBlobChunk(ctx, "repo", uuid, 0, int64(len(content)), bytes.NewReader(content))
		require.ErrorIs(t, err, errCommit)
		require.EqualValues(t, 1, drv.cancels.Load())

		_, _, err = store.FullBlobUpload(ctx, "repo", bytes.NewReader(content), digest)
		require.ErrorIs(t, err, errCommit)
		require.EqualValues(t, 2, drv.cancels.Load())

		ok, _, _ := store.CheckBlob(ctx, "repo", digest)
		require.False(t, ok, "blob stored by a failed commit")

		drv.failCommit.Store(false)

		_, err = store.PutBlobChunk(ctx, "repo", uuid, 0, int64(len(content)), bytes.NewReader(content))
		require.NoError(t, err)
		require.NoError(t, store.FinishBlobUpload("repo", uuid, nil, digest))
		require.Equal(t, content, readRepoBlob(t, store, digest))
	})

	t.Run("a late chunk does not lose the stored upload", func(t *testing.T) {
		store, _ := newDirectWriteStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", "")
		require.NoError(t, err)

		_, err = store.PutBlobChunk(ctx, "repo", uuid, 0, int64(len(content)), bytes.NewReader(content))
		require.NoError(t, err)

		// The staging upload is gone, so this chunk is refused; it must not
		// drop the session that knows the blob is stored.
		_, err = store.PutBlobChunkStreamed(ctx, "repo", uuid, bytes.NewReader(content))
		require.ErrorIs(t, err, zerr.ErrUploadNotFound)

		// A finish with another digest is refused and can be retried.
		require.ErrorIs(t, store.FinishBlobUpload("repo", uuid, nil, godigest.FromString("other")),
			zerr.ErrBadBlobDigest)
		require.NoError(t, store.FinishBlobUpload("repo", uuid, nil, digest))
		require.Equal(t, content, readRepoBlob(t, store, digest))
	})

	t.Run("session digest algorithm is enforced", func(t *testing.T) {
		store, drv := newDirectWriteStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", godigest.SHA512)
		require.NoError(t, err)

		_, err = store.PutBlobChunk(ctx, "repo", uuid, 0, int64(len(content)), bytes.NewReader(content))
		require.NoError(t, err)
		require.NotZero(t, drv.stagingWrites.Load(), "a sha256 PUT on a sha512 session must stay staged")

		require.ErrorIs(t, store.FinishBlobUpload("repo", uuid, nil, digest), zerr.ErrBadBlobDigest)

		ok, _, _ := store.CheckBlob(ctx, "repo", digest)
		require.False(t, ok, "blob stored with a refused digest algorithm")
	})
}

// TestDirectWriteRecreatesLayout checks that a direct write still leaves a
// valid repository when its layout went missing meanwhile, as the move does.
func TestDirectWriteRecreatesLayout(t *testing.T) {
	content := bytes.Repeat([]byte("direct-layout"), 1<<12)
	digest := godigest.FromBytes(content)

	store, drv := newDirectWriteStore(t)
	ctx := constants.WithUploadDigest(context.Background(), digest)

	uuid, err := store.NewBlobUpload(ctx, "repo", "")
	if err != nil {
		t.Fatal(err)
	}

	if err := drv.Delete(store.RootDir() + "/repo/index.json"); err != nil {
		t.Fatal(err)
	}

	if _, err := store.PutBlobChunk(ctx, "repo", uuid, 0, int64(len(content)), bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}

	if err := store.FinishBlobUpload("repo", uuid, nil, digest); err != nil {
		t.Fatal(err)
	}

	if ok, err := store.ValidateRepo("repo"); err != nil || !ok {
		t.Fatalf("session direct write: layout not recreated: ok=%v err=%v", ok, err)
	}

	if err := drv.Delete(store.RootDir() + "/repo/oci-layout"); err != nil {
		t.Fatal(err)
	}

	if _, _, err := store.FullBlobUpload(context.Background(), "repo", bytes.NewReader(content), digest); err != nil {
		t.Fatal(err)
	}

	if ok, err := store.ValidateRepo("repo"); err != nil || !ok {
		t.Fatalf("monolithic direct write: layout not recreated: ok=%v err=%v", ok, err)
	}

	if got := readRepoBlob(t, store, digest); !bytes.Equal(got, content) {
		t.Fatal("stored content differs")
	}
}

func readRepoBlob(t *testing.T, store storageTypes.ImageStore, digest godigest.Digest) []byte {
	t.Helper()

	reader, _, err := store.GetBlob("repo", digest, "application/octet-stream")
	require.NoError(t, err)

	defer reader.Close()

	content, err := io.ReadAll(reader)
	require.NoError(t, err)

	return content
}
