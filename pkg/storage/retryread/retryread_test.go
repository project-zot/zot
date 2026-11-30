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
