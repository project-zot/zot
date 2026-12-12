package retryread_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"

	zerr "zotregistry.dev/zot/v2/errors"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	errclass "zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/retryread"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

func testPolicy(wait func(context.Context, time.Duration) error) retryread.Policy {
	return retryread.Policy{
		MaxAttempts:    3,
		InitialBackoff: time.Millisecond,
		MaxBackoff:     4 * time.Millisecond,
		Wait:           wait,
		Jitter:         func(time.Duration) time.Duration { return 0 },
	}
}

func TestDoRetriesTransientAndPreservesOutcome(t *testing.T) {
	var (
		attempts int
		delays   []time.Duration
		logBuf   bytes.Buffer
	)

	log := zlog.NewLoggerWithWriter("debug", &logBuf)
	transient := errclass.MarkTransient(errors.New("temporary read")) //nolint:err113

	value, err := retryread.DoWithPolicy(context.Background(), "test.read", log, testPolicy(
		func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)

			return nil
		}), func() (string, error) {
		attempts++
		if attempts < 3 {
			return "", transient
		}

		return "ok", nil
	})
	if err != nil {
		t.Fatalf("DoWithPolicy() error = %v", err)
	}

	if value != "ok" {
		t.Fatalf("DoWithPolicy() value = %q, want %q", value, "ok")
	}

	if attempts != 3 {
		t.Fatalf("read attempts = %d, want 3", attempts)
	}

	if len(delays) != 2 || delays[0] != time.Millisecond || delays[1] != 2*time.Millisecond {
		t.Fatalf("backoff delays = %v, want [1ms 2ms]", delays)
	}

	if !strings.Contains(logBuf.String(), `"retry_outcome":"retry_success"`) {
		t.Fatalf("retry success outcome missing from log: %s", logBuf.String())
	}
}

func TestDoDoesNotRetryNonTransientErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{name: "missing", err: errclass.MarkMissing(errors.New("gone"))},       //nolint:err113
		{name: "permanent", err: errclass.MarkPermanent(errors.New("denied"))}, //nolint:err113
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attempts := 0
			_, err := retryread.DoWithPolicy(context.Background(), "test.read", zlog.Logger{}, testPolicy(nil),
				func() (struct{}, error) {
					attempts++

					return struct{}{}, test.err
				})

			if !errors.Is(err, test.err) {
				t.Fatalf("error = %v, want %v", err, test.err)
			}

			if attempts != 1 {
				t.Fatalf("read attempts = %d, want 1", attempts)
			}
		})
	}
}

func TestDoExhaustionPreservesTransientClass(t *testing.T) {
	transient := errclass.MarkTransient(errors.New("backend unavailable")) //nolint:err113
	attempts := 0

	_, err := retryread.DoWithPolicy(context.Background(), "test.read", zlog.Logger{}, testPolicy(nil),
		func() (struct{}, error) {
			attempts++

			return struct{}{}, transient
		})

	if !errors.Is(err, transient) || !errors.Is(err, zerr.ErrStorageTransient) {
		t.Fatalf("error = %v, want original transient error", err)
	}

	if attempts != 3 {
		t.Fatalf("read attempts = %d, want 3", attempts)
	}
}

func TestDoStopsWhenContextIsCanceledDuringBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	attempts := 0
	_, err := retryread.DoWithPolicy(ctx, "test.read", zlog.Logger{}, testPolicy(
		func(ctx context.Context, _ time.Duration) error {
			cancel()

			return ctx.Err()
		}), func() (struct{}, error) {
		attempts++

		return struct{}{}, errclass.MarkTransient(errors.New("temporary")) //nolint:err113
	})

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}

	if attempts != 1 {
		t.Fatalf("read attempts = %d, want 1", attempts)
	}
}

func TestDoDoesNotRetryContextErrorMarkedTransient(t *testing.T) {
	ctxErr := errclass.MarkTransient(context.Canceled)
	attempts := 0

	_, err := retryread.DoWithPolicy(context.Background(), "test.read", zlog.Logger{}, testPolicy(nil),
		func() (struct{}, error) {
			attempts++

			return struct{}{}, ctxErr
		})

	if !errors.Is(err, context.Canceled) || !errors.Is(err, zerr.ErrStorageTransient) {
		t.Fatalf("error = %v, want transient context error", err)
	}

	if attempts != 1 {
		t.Fatalf("read attempts = %d, want 1", attempts)
	}
}

func TestDoUsesDefaultPolicyAndStopsOnCancellation(t *testing.T) {
	value, err := retryread.Do(context.Background(), "test.read", zlog.Logger{}, func() (string, error) {
		return "ok", nil
	})
	if err != nil || value != "ok" {
		t.Fatalf("Do() = %q, %v, want ok, nil", value, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempts := 0
	transient := errclass.MarkTransient(errors.New("temporary")) //nolint:err113

	_, err = retryread.Do(ctx, "test.read", zlog.Logger{}, func() (struct{}, error) {
		attempts++
		cancel()

		return struct{}{}, transient
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Do() error = %v, want context.Canceled", err)
	}

	if attempts != 1 {
		t.Fatalf("read attempts = %d, want 1", attempts)
	}

	if !retryread.IsTransient(transient) || retryread.IsTransient(context.Canceled) {
		t.Fatal("IsTransient() classified errors incorrectly")
	}
}

func TestDoWithPolicyRechecksContextAfterFinalTransientRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempts := 0
	transient := errclass.MarkTransient(errors.New("temporary")) //nolint:err113

	_, err := retryread.DoWithPolicy(ctx, "test.read", zlog.Logger{}, testPolicy(
		func(context.Context, time.Duration) error { return nil }), func() (struct{}, error) {
		attempts++
		if attempts == 3 {
			cancel()
		}

		return struct{}{}, transient
	})

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DoWithPolicy() error = %v, want context.Canceled", err)
	}

	if attempts != 3 {
		t.Fatalf("read attempts = %d, want 3", attempts)
	}
}

func TestDoWithPolicyNormalizesDefaults(t *testing.T) {
	_, err := retryread.DoWithPolicy(nil, "test.read", zlog.Logger{}, retryread.Policy{
		MaxAttempts:    0,
		InitialBackoff: -time.Second,
		MaxBackoff:     time.Nanosecond,
	}, func() (struct{}, error) {
		return struct{}{}, nil
	})
	if err != nil {
		t.Fatalf("DoWithPolicy() error = %v", err)
	}

	attempts := 0
	transient := errclass.MarkTransient(errors.New("temporary")) //nolint:err113
	_, err = retryread.DoWithPolicy(context.Background(), "test.read", zlog.Logger{}, retryread.Policy{
		MaxAttempts:    2,
		InitialBackoff: 0,
		MaxBackoff:     0,
	}, func() (struct{}, error) {
		attempts++
		if attempts == 1 {
			return struct{}{}, transient
		}

		return struct{}{}, nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("DoWithPolicy() = %v after %d attempts, want nil after 2 attempts", err, attempts)
	}
}

func TestDoWithPolicyCapsJitteredBackoff(t *testing.T) {
	var delays []time.Duration
	attempts := 0
	transient := errclass.MarkTransient(errors.New("temporary")) //nolint:err113

	_, err := retryread.DoWithPolicy(context.Background(), "test.read", zlog.Logger{}, retryread.Policy{
		MaxAttempts:    3,
		InitialBackoff: 3 * time.Nanosecond,
		MaxBackoff:     4 * time.Nanosecond,
		Wait: func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)

			return nil
		},
		Jitter: func(time.Duration) time.Duration { return 4 * time.Nanosecond },
	}, func() (struct{}, error) {
		attempts++
		if attempts < 3 {
			return struct{}{}, transient
		}

		return struct{}{}, nil
	})
	if err != nil {
		t.Fatalf("DoWithPolicy() error = %v", err)
	}

	if len(delays) != 2 || delays[0] != 4*time.Nanosecond || delays[1] != 4*time.Nanosecond {
		t.Fatalf("backoff delays = %v, want [4ns 4ns]", delays)
	}
}

func TestDoWithPolicyLogsExhaustedError(t *testing.T) {
	var logBuf bytes.Buffer
	log := zlog.NewLoggerWithWriter("debug", &logBuf)
	transient := errclass.MarkTransient(errors.New("backend unavailable")) //nolint:err113

	_, err := retryread.DoWithPolicy(context.Background(), "test.read", log, retryread.Policy{
		MaxAttempts:    1,
		InitialBackoff: time.Nanosecond,
		MaxBackoff:     time.Nanosecond,
		Wait:           func(context.Context, time.Duration) error { return nil },
		Jitter:         func(time.Duration) time.Duration { return 0 },
	}, func() (struct{}, error) {
		return struct{}{}, transient
	})
	if !errors.Is(err, transient) || !strings.Contains(logBuf.String(), `"retry_outcome":"exhausted_failure"`) {
		t.Fatalf("error/log = %v/%s, want exhausted transient outcome", err, logBuf.String())
	}
}

func TestReadStoreDoesNotWrapWrites(t *testing.T) {
	digest := godigest.FromString("blob")
	transient := errclass.MarkTransient(errors.New("temporary read")) //nolint:err113
	readAttempts := 0
	deleteCalls := 0

	base := mocks.MockedImageStore{
		GetBlobContentFn: func(string, godigest.Digest) ([]byte, error) {
			readAttempts++
			if readAttempts == 1 {
				return nil, transient
			}

			return []byte("content"), nil
		},
		DeleteBlobFn: func(string, godigest.Digest) error {
			deleteCalls++

			return nil
		},
	}
	store := retryread.NewStore(context.Background(), base, zlog.Logger{}, "test")

	content, err := store.GetBlobContent("repo", digest)
	if err != nil {
		t.Fatalf("GetBlobContent() error = %v", err)
	}

	if string(content) != "content" || readAttempts != 2 {
		t.Fatalf("read result = %q after %d attempts, want content after 2 attempts", content, readAttempts)
	}

	if err := store.DeleteBlob("repo", digest); err != nil {
		t.Fatalf("DeleteBlob() error = %v", err)
	}

	if deleteCalls != 1 {
		t.Fatalf("DeleteBlob() calls = %d, want 1", deleteCalls)
	}
}

func TestReadStoreRetriesValidateRepo(t *testing.T) {
	transient := errclass.MarkTransient(errors.New("temporary validation read")) //nolint:err113
	validationAttempts := 0

	base := mocks.MockedImageStore{
		ValidateRepoFn: func(string) (bool, error) {
			validationAttempts++
			if validationAttempts == 1 {
				return false, transient
			}

			return true, nil
		},
	}
	store := retryread.NewStore(context.Background(), base, zlog.Logger{}, "test")

	ok, err := store.ValidateRepo("repo")
	if err != nil {
		t.Fatalf("ValidateRepo() error = %v", err)
	}

	if !ok || validationAttempts != 2 {
		t.Fatalf("ValidateRepo() = %t after %d attempts, want true after 2 attempts", ok, validationAttempts)
	}
}

func TestReadStoreWrapsRepositoryReads(t *testing.T) {
	base := newReadMethodsStore(godigest.FromString("blob"), time.Unix(1, 0))
	store := retryread.NewStore(nil, base, zlog.Logger{}, "")

	if repos, err := store.GetRepositories(); err != nil || len(repos) != 1 {
		t.Fatalf("GetRepositories() = %v, %v", repos, err)
	}
	if ok, err := store.ValidateRepo("repo"); err != nil || !ok {
		t.Fatalf("ValidateRepo() = %t, %v", ok, err)
	}
	if repo, err := store.GetNextRepository(map[string]struct{}{}); err != nil || repo != "repo" {
		t.Fatalf("GetNextRepository() = %q, %v", repo, err)
	}
	if uploads, err := store.ListBlobUploads("repo"); err != nil || len(uploads) != 1 {
		t.Fatalf("ListBlobUploads() = %v, %v", uploads, err)
	}
}

func TestReadStoreWrapsBlobReads(t *testing.T) {
	digest := godigest.FromString("blob")
	modTime := time.Unix(1, 0)
	store := retryread.NewStore(context.Background(), newReadMethodsStore(digest, modTime), zlog.Logger{}, "test")

	found, size, gotTime, err := store.StatBlobUpload("repo", "upload")
	if err != nil || !found || size != 1 || !gotTime.Equal(modTime) {
		t.Fatalf("StatBlobUpload() = %t, %d, %v, %v", found, size, gotTime, err)
	}
	found, size, gotTime, err = store.StatBlob("repo", digest)
	if err != nil || !found || size != 2 || !gotTime.Equal(modTime) {
		t.Fatalf("StatBlob() = %t, %d, %v, %v", found, size, gotTime, err)
	}
	found, size, gotTime, err = store.StatBlobEntry("repo", digest)
	if err != nil || !found || size != 3 || !gotTime.Equal(modTime) {
		t.Fatalf("StatBlobEntry() = %t, %d, %v, %v", found, size, gotTime, err)
	}
	if content, err := store.GetBlobContent("repo", digest); err != nil || string(content) != "blob" {
		t.Fatalf("GetBlobContent() = %q, %v", content, err)
	}
	if err := store.VerifyBlobDigestValue("repo", digest); err != nil {
		t.Fatalf("VerifyBlobDigestValue() error = %v", err)
	}
	if blobs, err := store.GetAllBlobs("repo"); err != nil || len(blobs) != 1 || blobs[0] != digest {
		t.Fatalf("GetAllBlobs() = %v, %v", blobs, err)
	}
}

func TestReadStoreWrapsIndexReadsAndReadSafety(t *testing.T) {
	digest := godigest.FromString("blob")
	modTime := time.Unix(1, 0)
	base := newReadMethodsStore(digest, modTime)
	store := retryread.NewStore(context.Background(), base, zlog.Logger{}, "test")

	if content, err := store.GetIndexContent("repo"); err != nil || string(content) != "index" {
		t.Fatalf("GetIndexContent() = %q, %v", content, err)
	}
	if found, size, gotTime, err := store.StatIndex("repo"); err != nil || !found || size != 4 || !gotTime.Equal(modTime) {
		t.Fatalf("StatIndex() = %t, %d, %v, %v", found, size, gotTime, err)
	}
	if store.ConcurrentReadSafe() {
		t.Fatal("ConcurrentReadSafe() = true for a store without the capability")
	}
	safeStore := retryread.NewStore(context.Background(), concurrentReadSafeStore{ImageStore: base}, zlog.Logger{}, "test")
	if !safeStore.ConcurrentReadSafe() {
		t.Fatal("ConcurrentReadSafe() = false for a concurrent-read-safe store")
	}
}

func newReadMethodsStore(digest godigest.Digest, modTime time.Time) mocks.MockedImageStore {
	return mocks.MockedImageStore{
		GetRepositoriesFn: func() ([]string, error) { return []string{"repo"}, nil },
		ValidateRepoFn:    func(string) (bool, error) { return true, nil },
		GetNextRepositoryFn: func(map[string]struct{}) (string, error) {
			return "repo", nil
		},
		ListBlobUploadsFn: func(string) ([]string, error) { return []string{"upload"}, nil },
		StatBlobUploadFn:  func(string, string) (bool, int64, time.Time, error) { return true, 1, modTime, nil },
		StatBlobFn:        func(string, godigest.Digest) (bool, int64, time.Time, error) { return true, 2, modTime, nil },
		StatBlobEntryFn:   func(string, godigest.Digest) (bool, int64, time.Time, error) { return true, 3, modTime, nil },
		GetIndexContentFn: func(string) ([]byte, error) { return []byte("index"), nil },
		StatIndexFn:       func(string) (bool, int64, time.Time, error) { return true, 4, modTime, nil },
		GetBlobContentFn:  func(string, godigest.Digest) ([]byte, error) { return []byte("blob"), nil },
		VerifyBlobDigestValueFn: func(string, godigest.Digest) error {
			return nil
		},
		GetAllBlobsFn: func(string) ([]godigest.Digest, error) { return []godigest.Digest{digest}, nil },
	}
}

func TestReadStoreUsesBackgroundContextWhenUnset(t *testing.T) {
	store := &retryread.ReadStore{ImageStore: mocks.MockedImageStore{
		GetBlobContentFn: func(string, godigest.Digest) ([]byte, error) {
			return []byte("content"), nil
		},
	}}

	content, err := store.GetBlobContent("repo", godigest.FromString("blob"))
	if err != nil || string(content) != "content" {
		t.Fatalf("GetBlobContent() = %q, %v", content, err)
	}
}

type concurrentReadSafeStore struct {
	storageTypes.ImageStore
}

func (concurrentReadSafeStore) ConcurrentReadSafe() bool {
	return true
}
