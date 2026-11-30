package meta_test

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/meta"
	"zotregistry.dev/zot/v2/pkg/meta/boltdb"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

// contendedParseStore uses a test-owned RWMutex so the test can observe a queued writer
// with TryRLock. Reads and metadata operations still use the local store and BoltDB.
type contendedParseStore struct {
	storageTypes.ImageStore
	lock       sync.RWMutex
	queueAt    godigest.Digest // empty queues on the index read, otherwise queue while statting this layer
	writerDone chan struct{}
}

type parseTrustStore func(string, godigest.Digest) (mTypes.Author, mTypes.ExpiryDate, mTypes.Validity, error)

func (verify parseTrustStore) VerifySignatureLayer(_ string, layer godigest.Digest, _ string, _ godigest.Digest,
	_ mTypes.ImageMeta, repo string,
) (mTypes.Author, mTypes.ExpiryDate, mTypes.Validity, error) {
	return verify(repo, layer)
}

func (s *contendedParseStore) WithRepoReadLock(repo string, fn func() error) error {
	s.lock.RLock()
	defer s.lock.RUnlock()

	return s.ImageStore.WithRepoReadLock(repo, fn)
}

func (s *contendedParseStore) queueWriter() {
	go func() {
		s.lock.Lock()
		defer close(s.writerDone)
		defer s.lock.Unlock()

		_ = s.ImageStore.WithRepoLock("another-repo", func() error { return nil })
	}()

	// The parse already holds a read lock, so TryRLock can only fail when the writer is pending.
	for s.lock.TryRLock() {
		s.lock.RUnlock()
		runtime.Gosched()
	}
}

func (s *contendedParseStore) GetIndexContent(repo string) ([]byte, error) {
	if s.queueAt == "" {
		s.queueWriter()
	}

	return s.ImageStore.GetIndexContent(repo)
}

func (s *contendedParseStore) StatBlob(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
	if digest == s.queueAt {
		s.queueWriter()
	}

	return s.ImageStore.StatBlob(repo, digest)
}

func (s *contendedParseStore) GetBlob(repo string, digest godigest.Digest, mediaType string,
) (io.ReadCloser, int64, error) {
	s.lock.RLock()
	defer s.lock.RUnlock()

	return s.ImageStore.GetBlob(repo, digest, mediaType)
}

func TestParseRepoRecursiveReadLock(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sigType string
		verify  bool
	}{
		{name: "unsigned"},
		{name: "cosign", sigType: meta.CosignType},
		{name: "notation", sigType: meta.NotationType},
		{name: "trust_verification", sigType: meta.CosignType, verify: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			logger := log.NewTestLogger()
			store := local.NewImageStore(t.TempDir(), false, false, logger,
				monitoring.NewNopMetricServer(), nil, nil, nil, nil)
			writer := storage.StoreController{DefaultStore: store}
			image := CreateRandomImage()
			require.NoError(t, WriteImageToFileSystem(image, repo, "tag", writer))

			var sig Image

			switch tc.sigType {
			case meta.CosignType:
				sig = CreateImageWith().RandomLayers(1, 10).RandomConfig().Build()
				require.NoError(t, WriteImageToFileSystem(sig, repo, "sha256-"+image.Digest().Encoded()+".sig", writer))
			case meta.NotationType:
				sig = CreateImageWith().RandomLayers(1, 10).RandomConfig().Subject(image.DescriptorRef()).
					ArtifactType(zcommon.ArtifactTypeNotation).Build()
				require.NoError(t, WriteImageToFileSystem(sig, repo, sig.DigestStr(), writer))
			}

			driver, err := boltdb.GetBoltDriver(boltdb.DBParameters{RootDir: t.TempDir()})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, driver.Close()) })
			db, err := boltdb.New(driver, logger)
			require.NoError(t, err)

			contended := &contendedParseStore{ImageStore: store, writerDone: make(chan struct{})}
			if tc.verify {
				// Let layer inspection succeed on base so only verification hits the recursive lock.
				contended.queueAt = sig.Manifest.Layers[0].Digest
				verify := func(repo string, layer godigest.Digest) (mTypes.Author, mTypes.ExpiryDate, mTypes.Validity, error) {
					blob, _, err := contended.GetBlob(repo, layer, "")
					if err != nil {
						return "", time.Time{}, false, err
					}
					defer blob.Close()

					content, err := io.ReadAll(blob)

					return "test signer", time.Time{}, bytes.Equal(content, sig.Layers[0]), err
				}
				db.SetImageTrustStore(parseTrustStore(verify))
			}

			done := make(chan error, 1)
			go func() {
				done <- meta.ParseStorage(db, storage.StoreController{DefaultStore: contended}, logger)
			}()

			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				stack := make([]byte, 1<<16)
				t.Fatalf("storage parse did not return with a queued writer:\n%s", stack[:runtime.Stack(stack, true)])
			}

			select {
			case <-contended.writerDone:
			case <-time.After(3 * time.Second):
				t.Fatal("queued writer did not complete after the parse released its lock")
			}

			metadata, err := db.GetRepoMeta(ctx, repo)
			require.NoError(t, err)
			require.Equal(t, image.DigestStr(), metadata.Tags["tag"].Digest)
			if tc.sigType == "" {
				require.Empty(t, metadata.Signatures[image.DigestStr()][meta.CosignType])
				require.Empty(t, metadata.Signatures[image.DigestStr()][meta.NotationType])

				return
			}

			signatures := metadata.Signatures[image.DigestStr()][tc.sigType]
			require.Len(t, signatures, 1)
			require.Equal(t, sig.DigestStr(), signatures[0].SignatureManifestDigest)
			require.Len(t, signatures[0].LayersInfo, 1)
			require.Equal(t, sig.Manifest.Layers[0].Digest.String(), signatures[0].LayersInfo[0].LayerDigest)
			if tc.verify {
				require.Equal(t, "test signer", signatures[0].LayersInfo[0].Signer)
			}
		})
	}
}
