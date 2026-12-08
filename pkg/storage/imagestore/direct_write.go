package imagestore

// Write a blob straight to its final path when its digest is known before the
// body.
//
// Every blob is otherwise written to .uploads/<uuid> and then moved to its
// digest path. On S3 the move is a server-side copy plus a delete, so every
// byte is written twice. When the client sends the whole blob in one request
// with its digest (POST ?digest=, or a monolithic PUT on an empty session,
// which is what regctl, crane and containerd do for most layers), the blob can
// go straight to the digest path. On S3 the object only becomes visible when
// the multipart upload completes, which happens after the digest was verified;
// a wrong digest aborts the upload and leaves nothing behind.
//
// Only on S3 (a local file would be visible while being written) and only
// without dedupe (the dedupe cache records the staged source).
//
// The blob is published under the store lock, like the move, and the
// repository layout is recreated just before, so nothing is left to do once
// it is visible. The stored digest is kept in the upload session, and
// FinishBlobUpload only checks it.

import (
	"context"
	"encoding/hex"
	"io"
	"path"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
)

func (is *ImageStore) directWriteOK() bool {
	return is.storeDriver.Name() == storageConstants.S3StorageDriverName &&
		!(is.dedupe && !is.isCacheNil())
}

// writeBlobDirect streams body to the final path of dstDigest, verifies the
// digest and only then commits the object.
func (is *ImageStore) writeBlobDirect(repo string, dstDigest godigest.Digest, body io.Reader) (int64, error) {
	if err := dstDigest.Validate(); err != nil {
		return -1, err
	}

	alg := dstDigest.Algorithm()
	dst := is.BlobPath(repo, dstDigest)

	_ = is.storeDriver.EnsureDir(path.Join(is.rootDir, repo, ispec.ImageBlobsDir, alg.String()))

	blobFile, err := is.storeDriver.Writer(dst, false)
	if err != nil {
		is.log.Error().Err(err).Str("blob", dst).Msg("failed to open blob")

		return -1, err
	}

	digester := alg.Hash()

	nbytes, err := io.Copy(io.MultiWriter(blobFile, digester), body)
	if err != nil {
		_ = blobFile.Cancel(context.Background())
		_ = blobFile.Close()

		is.log.Error().Err(err).Str("blob", dst).Msg("failed to write blob")

		return -1, err
	}

	if got := godigest.NewDigestFromEncoded(alg, hex.EncodeToString(digester.Sum(nil))); got != dstDigest {
		_ = blobFile.Cancel(context.Background())
		_ = blobFile.Close()

		is.log.Error().Str("srcDigest", got.String()).Str("dstDigest", dstDigest.String()).
			Msg("actual digest not equal to expected digest")

		return -1, zerr.ErrBadBlobDigest
	}

	// Garbage collection picks and deletes orphan blobs under this lock, so it
	// cannot delete this digest after the commit replaced an old orphan.
	var lockLatency time.Time

	is.Lock(&lockLatency)
	defer is.Unlock(&lockLatency)

	// initRepo, not InitRepo, which takes the same lock.
	err = is.initRepo(context.Background(), repo)
	if err == nil {
		err = blobFile.Commit(context.Background())
	}

	if err != nil {
		// Close does not abort a multipart upload, Cancel does.
		_ = blobFile.Cancel(context.Background())
		_ = blobFile.Close()

		is.log.Error().Err(err).Str("blob", dst).Msg("failed to commit blob")

		return -1, err
	}

	if err := blobFile.Close(); err != nil {
		return -1, err
	}

	return nbytes, nil
}
