// Package retryread provides bounded retries for storage reads owned by
// maintenance callers. It deliberately does not alter the ImageStore itself.
package retryread

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"time"

	godigest "github.com/opencontainers/go-digest"

	zerr "zotregistry.dev/zot/v2/errors"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

const (
	DefaultMaxAttempts    = 3
	DefaultInitialBackoff = 100 * time.Millisecond
	DefaultMaxBackoff     = time.Second
	ExhaustedCooldown     = time.Second
)

// Policy controls one bounded read retry sequence. Wait and Jitter are
// injectable so tests can exercise the state machine without sleeping.
type Policy struct {
	MaxAttempts    int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	Wait           func(context.Context, time.Duration) error
	Jitter         func(time.Duration) time.Duration
	Report         func(string, string, int, int, error)
}

func defaultPolicy() Policy {
	return Policy{
		MaxAttempts:    DefaultMaxAttempts,
		InitialBackoff: DefaultInitialBackoff,
		MaxBackoff:     DefaultMaxBackoff,
		Wait:           wait,
		Jitter:         jitter,
	}
}

// Do executes a read and retries only classified transient storage failures.
// The returned error is the original error from the final attempt, preserving
// its complete errors.Is/errors.As chain.
func Do[T any](ctx context.Context, operation string, log zlog.Logger, read func() (T, error),
) (T, error) {
	return DoWithPolicy(ctx, operation, log, defaultPolicy(), read)
}

// DoWithPolicy is Do with an explicit policy for deterministic tests.
func DoWithPolicy[T any](ctx context.Context, operation string, log zlog.Logger, policy Policy,
	read func() (T, error),
) (T, error) {
	var zero T

	if ctx == nil {
		ctx = context.Background()
	}

	policy = normalize(policy)
	report := func(outcome string, attempt int, err error) {
		if policy.Report != nil {
			policy.Report(operation, outcome, attempt, policy.MaxAttempts, err)

			return
		}

		logOutcome(log, operation, outcome, attempt, policy.MaxAttempts, err)
	}

	for attempt := 1; attempt <= policy.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			report("context_canceled", attempt, err)

			return zero, err
		}

		value, err := read()
		if err == nil {
			outcome := "first_success"
			if attempt > 1 {
				outcome = "retry_success"
			}

			report(outcome, attempt, nil)

			return value, nil
		}

		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			report("context_canceled", attempt, err)

			return zero, err
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			report("context_canceled", attempt, ctxErr)

			return zero, ctxErr
		}

		if !errors.Is(err, zerr.ErrStorageTransient) || attempt == policy.MaxAttempts {
			if errors.Is(err, zerr.ErrStorageTransient) {
				report("exhausted_failure", attempt, err)
			}

			return zero, err
		}

		delay := policy.InitialBackoff
		for shift := 1; shift < attempt; shift++ {
			if delay >= policy.MaxBackoff/2 {
				delay = policy.MaxBackoff

				break
			}

			delay *= 2
		}

		if delay > policy.MaxBackoff {
			delay = policy.MaxBackoff
		}

		delay += policy.Jitter(delay)
		if delay > policy.MaxBackoff {
			delay = policy.MaxBackoff
		}
		if err := policy.Wait(ctx, delay); err != nil {
			report("context_canceled", attempt, err)

			return zero, err
		}
	}

	return zero, nil // unreachable after normalize ensures MaxAttempts > 0
}

func normalize(policy Policy) Policy {
	defaults := defaultPolicy()

	if policy.MaxAttempts <= 0 {
		policy.MaxAttempts = defaults.MaxAttempts
	}

	if policy.InitialBackoff < 0 {
		policy.InitialBackoff = defaults.InitialBackoff
	}

	if policy.MaxBackoff <= 0 {
		policy.MaxBackoff = defaults.MaxBackoff
	}

	if policy.MaxBackoff < policy.InitialBackoff {
		policy.MaxBackoff = policy.InitialBackoff
	}

	if policy.Wait == nil {
		policy.Wait = defaults.Wait
	}

	if policy.Jitter == nil {
		policy.Jitter = defaults.Jitter
	}

	return policy
}

func wait(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func jitter(delay time.Duration) time.Duration {
	if delay <= 0 {
		return 0
	}

	return time.Duration(rand.Int63n(int64(delay/2) + 1)) //nolint:gosec // jitter is not security-sensitive
}

func logOutcome(log zlog.Logger, operation, outcome string, attempts, maxAttempts int, err error) {
	if log.Logger == nil {
		return
	}

	event := log.Debug().Str("component", "storage-retry").Str("operation", operation).
		Str("retry_outcome", outcome).Int("attempts", attempts).Int("maxAttempts", maxAttempts)
	if err != nil {
		event = event.Err(err)
	}

	event.Msg("storage read retry outcome")
}

// IsTransient reports whether an error is eligible for another read attempt.
func IsTransient(err error) bool {
	return err != nil && !errors.Is(err, context.Canceled) &&
		!errors.Is(err, context.DeadlineExceeded) && errors.Is(err, zerr.ErrStorageTransient)
}

// ReadStore overlays bounded retries on the read operations used by
// maintenance callers. All other ImageStore methods are promoted unchanged.
type ReadStore struct {
	storageTypes.ImageStore

	contextFn func() context.Context
	firstOnce sync.Once
	log       zlog.Logger
	component string
}

func NewStore(ctx context.Context, store storageTypes.ImageStore, log zlog.Logger, component string) *ReadStore {
	if ctx == nil {
		ctx = context.Background()
	}

	return &ReadStore{ImageStore: store, contextFn: func() context.Context { return ctx }, log: log, component: component}
}

func (store *ReadStore) context() context.Context {
	if store.contextFn == nil {
		return context.Background()
	}

	return store.contextFn()
}

func (store *ReadStore) ConcurrentReadSafe() bool {
	reader, ok := store.ImageStore.(interface{ ConcurrentReadSafe() bool })
	if !ok {
		return false
	}

	return reader.ConcurrentReadSafe()
}

func (store *ReadStore) operation(name string) string {
	if store.component == "" {
		return name
	}

	return store.component + "." + name
}

func (store *ReadStore) policy() Policy {
	policy := defaultPolicy()
	policy.Report = func(operation, outcome string, attempts, maxAttempts int, err error) {
		if outcome == "first_success" {
			store.firstOnce.Do(func() {
				logOutcome(store.log, operation, outcome, attempts, maxAttempts, err)
			})

			return
		}

		logOutcome(store.log, operation, outcome, attempts, maxAttempts, err)
	}

	return policy
}

func readStoreDo[T any](store *ReadStore, operation string, read func() (T, error)) (T, error) {
	return DoWithPolicy(store.context(), operation, store.log, store.policy(), read)
}

func (store *ReadStore) GetRepositories() ([]string, error) {
	return readStoreDo(store, store.operation("get-repositories"),
		store.ImageStore.GetRepositories)
}

func (store *ReadStore) ValidateRepo(repo string) (bool, error) {
	return readStoreDo(store, store.operation("validate-repository"),
		func() (bool, error) { return store.ImageStore.ValidateRepo(repo) })
}

func (store *ReadStore) GetNextRepository(processed map[string]struct{}) (string, error) {
	return readStoreDo(store, store.operation("get-next-repository"),
		func() (string, error) { return store.ImageStore.GetNextRepository(processed) })
}

func (store *ReadStore) ListBlobUploads(repo string) ([]string, error) {
	return readStoreDo(store, store.operation("list-blob-uploads"),
		func() ([]string, error) { return store.ImageStore.ListBlobUploads(repo) })
}

func (store *ReadStore) StatBlobUpload(repo, uuid string) (bool, int64, time.Time, error) {
	type result struct {
		found   bool
		size    int64
		modTime time.Time
	}

	value, err := readStoreDo(store, store.operation("stat-blob-upload"),
		func() (result, error) {
			found, size, modTime, err := store.ImageStore.StatBlobUpload(repo, uuid)

			return result{found: found, size: size, modTime: modTime}, err
		})

	return value.found, value.size, value.modTime, err
}

func (store *ReadStore) StatBlob(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
	type result struct {
		found   bool
		size    int64
		modTime time.Time
	}

	value, err := readStoreDo(store, store.operation("stat-blob"),
		func() (result, error) {
			found, size, modTime, err := store.ImageStore.StatBlob(repo, digest)

			return result{found: found, size: size, modTime: modTime}, err
		})

	return value.found, value.size, value.modTime, err
}

func (store *ReadStore) StatBlobEntry(repo string, digest godigest.Digest) (bool, int64, time.Time, error) {
	type result struct {
		found   bool
		size    int64
		modTime time.Time
	}

	value, err := readStoreDo(store, store.operation("stat-blob-entry"),
		func() (result, error) {
			found, size, modTime, err := store.ImageStore.StatBlobEntry(repo, digest)

			return result{found: found, size: size, modTime: modTime}, err
		})

	return value.found, value.size, value.modTime, err
}

func (store *ReadStore) GetIndexContent(repo string) ([]byte, error) {
	return readStoreDo(store, store.operation("get-index-content"),
		func() ([]byte, error) { return store.ImageStore.GetIndexContent(repo) })
}

func (store *ReadStore) StatIndex(repo string) (bool, int64, time.Time, error) {
	type result struct {
		found   bool
		size    int64
		modTime time.Time
	}

	value, err := readStoreDo(store, store.operation("stat-index"),
		func() (result, error) {
			found, size, modTime, err := store.ImageStore.StatIndex(repo)

			return result{found: found, size: size, modTime: modTime}, err
		})

	return value.found, value.size, value.modTime, err
}

func (store *ReadStore) GetBlobContent(repo string, digest godigest.Digest) ([]byte, error) {
	return readStoreDo(store, store.operation("get-blob-content"),
		func() ([]byte, error) { return store.ImageStore.GetBlobContent(repo, digest) })
}

func (store *ReadStore) VerifyBlobDigestValue(repo string, digest godigest.Digest) error {
	_, err := readStoreDo(store, store.operation("verify-blob-digest"),
		func() (struct{}, error) { return struct{}{}, store.ImageStore.VerifyBlobDigestValue(repo, digest) })

	return err
}

func (store *ReadStore) GetAllBlobs(repo string) ([]godigest.Digest, error) {
	return readStoreDo(store, store.operation("get-all-blobs"),
		func() ([]godigest.Digest, error) { return store.ImageStore.GetAllBlobs(repo) })
}
