package imagestore_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

var errBodyCut = errors.New("body cut")

// uploadReadCounter counts reads of blob uploads, which is what finalization
// does when it has to hash an upload from storage.
type uploadReadCounter struct {
	*local.Driver

	uploadReads atomic.Int64
}

func (d *uploadReadCounter) Reader(path string, offset int64) (io.ReadCloser, error) {
	if strings.Contains(path, "/.uploads/") {
		d.uploadReads.Add(1)
	}

	return d.Driver.Reader(path, offset)
}

type cutReader struct {
	data []byte
}

func (r *cutReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, errBodyCut
	}

	n := copy(p, r.data)
	r.data = r.data[n:]

	return n, nil
}

func newUploadDigestStore(t *testing.T) (storageTypes.ImageStore, *uploadReadCounter) {
	t.Helper()

	logger := log.NewTestLogger()
	driver := &uploadReadCounter{Driver: local.New(true)}
	store := imagestore.NewImageStore(t.TempDir(), "", false, false, logger,
		monitoring.NewNopMetricServer(), nil, driver, nil, nil, nil)

	return store, driver
}

func requireStoredBlob(t *testing.T, store storageTypes.ImageStore, digest godigest.Digest, want []byte) {
	t.Helper()

	reader, _, err := store.GetBlob("repo", digest, "application/octet-stream")
	require.NoError(t, err)

	defer reader.Close()

	got, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.True(t, bytes.Equal(want, got), "stored content differs")
}

func TestFinishBlobUploadUsesWrittenDigest(t *testing.T) {
	ctx := context.Background()
	content := bytes.Repeat([]byte("0123456789abcdef"), 1<<14)
	digest := godigest.FromBytes(content)
	third := len(content) / 3

	t.Run("one monolithic chunk", func(t *testing.T) {
		store, driver := newUploadDigestStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", godigest.Canonical)
		require.NoError(t, err)

		_, err = store.PutBlobChunk(ctx, "repo", uuid, 0, int64(len(content)), bytes.NewReader(content))
		require.NoError(t, err)
		require.NoError(t, store.FinishBlobUpload("repo", uuid, nil, digest))

		require.Zero(t, driver.uploadReads.Load(), "upload was read back from storage")
		requireStoredBlob(t, store, digest, content)
	})

	t.Run("sha512 session digest skips read-back", func(t *testing.T) {
		store, driver := newUploadDigestStore(t)
		sha512Digest := godigest.SHA512.FromBytes(content)

		uuid, err := store.NewBlobUpload(ctx, "repo", godigest.SHA512)
		require.NoError(t, err)

		_, err = store.PutBlobChunkStreamed(ctx, "repo", uuid, bytes.NewReader(content))
		require.NoError(t, err)
		require.NoError(t, store.FinishBlobUpload("repo", uuid, nil, sha512Digest))

		require.Zero(t, driver.uploadReads.Load(), "upload was read back from storage")
		requireStoredBlob(t, store, sha512Digest, content)
	})

	t.Run("defaulted canonical falls back for sha512 put", func(t *testing.T) {
		store, driver := newUploadDigestStore(t)
		sha512Digest := godigest.SHA512.FromBytes(content)

		// Empty algorithm matches POST without digest-algorithm (OCI conformance).
		uuid, err := store.NewBlobUpload(ctx, "repo", "")
		require.NoError(t, err)

		_, err = store.PutBlobChunkStreamed(ctx, "repo", uuid, bytes.NewReader(content))
		require.NoError(t, err)
		require.NoError(t, store.FinishBlobUpload("repo", uuid, nil, sha512Digest))
		require.Positive(t, driver.uploadReads.Load(), "sha512 put should read back after canonical hash")
		requireStoredBlob(t, store, sha512Digest, content)
	})

	t.Run("explicit session algorithm must match put", func(t *testing.T) {
		store, driver := newUploadDigestStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", godigest.SHA512)
		require.NoError(t, err)

		_, err = store.PutBlobChunkStreamed(ctx, "repo", uuid, bytes.NewReader(content))
		require.NoError(t, err)
		require.ErrorIs(t, store.FinishBlobUpload("repo", uuid, nil, digest), zerr.ErrBadBlobDigest)
		require.Zero(t, driver.uploadReads.Load(), "explicit mismatch must not fall back to read-back")
	})

	t.Run("ranged and streamed chunks", func(t *testing.T) {
		store, driver := newUploadDigestStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", godigest.Canonical)
		require.NoError(t, err)

		_, err = store.PutBlobChunk(ctx, "repo", uuid, 0, int64(third), bytes.NewReader(content[:third]))
		require.NoError(t, err)
		_, err = store.PutBlobChunkStreamed(ctx, "repo", uuid, bytes.NewReader(content[third:2*third]))
		require.NoError(t, err)
		_, err = store.PutBlobChunk(ctx, "repo", uuid, int64(2*third), int64(len(content)),
			bytes.NewReader(content[2*third:]))
		require.NoError(t, err)
		require.NoError(t, store.FinishBlobUpload("repo", uuid, nil, digest))

		require.Zero(t, driver.uploadReads.Load(), "upload was read back from storage")
		requireStoredBlob(t, store, digest, content)
	})

	t.Run("wrong digest is rejected", func(t *testing.T) {
		store, _ := newUploadDigestStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", godigest.Canonical)
		require.NoError(t, err)

		_, err = store.PutBlobChunkStreamed(ctx, "repo", uuid, bytes.NewReader(content))
		require.NoError(t, err)

		wrong := godigest.FromString("other content")
		require.ErrorIs(t, store.FinishBlobUpload("repo", uuid, nil, wrong), zerr.ErrBadBlobDigest)

		found, _, _ := store.CheckBlob(ctx, "repo", wrong)
		require.False(t, found, "blob stored under a digest that does not match its content")
	})

	t.Run("bytes written elsewhere fall back to reading the upload", func(t *testing.T) {
		store, driver := newUploadDigestStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", godigest.Canonical)
		require.NoError(t, err)

		_, err = store.PutBlobChunk(ctx, "repo", uuid, 0, int64(third), bytes.NewReader(content[:third]))
		require.NoError(t, err)

		// Another zot instance sharing the storage appends the rest.
		writer, err := driver.Writer(store.BlobUploadPath("repo", uuid), true)
		require.NoError(t, err)
		_, err = writer.Write(content[third:])
		require.NoError(t, err)
		require.NoError(t, writer.Close())

		require.NoError(t, store.FinishBlobUpload("repo", uuid, nil, digest))
		require.Positive(t, driver.uploadReads.Load(), "upload was not read back")
		requireStoredBlob(t, store, digest, content)
	})

	t.Run("a failed chunk falls back to reading the upload", func(t *testing.T) {
		store, driver := newUploadDigestStore(t)

		uuid, err := store.NewBlobUpload(ctx, "repo", godigest.Canonical)
		require.NoError(t, err)

		_, err = store.PutBlobChunkStreamed(ctx, "repo", uuid, &cutReader{data: content[:third]})
		require.ErrorIs(t, err, errBodyCut)

		size, err := store.GetBlobUpload("repo", uuid)
		require.NoError(t, err)

		_, err = store.PutBlobChunk(ctx, "repo", uuid, size, int64(len(content)), bytes.NewReader(content[size:]))
		require.NoError(t, err)
		require.NoError(t, store.FinishBlobUpload("repo", uuid, nil, digest))

		require.Positive(t, driver.uploadReads.Load(), "upload was not read back")
		requireStoredBlob(t, store, digest, content)
	})
}
