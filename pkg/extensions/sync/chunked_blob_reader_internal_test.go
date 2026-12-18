//go:build sync

package sync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	"github.com/regclient/regclient/types/blob"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/log"
)

// readAllChunks drains cbr in small reads, like a real io.Copy, and returns the final error.
func readAllChunks(cbr *ChunkedBlobReader) error {
	buf := make([]byte, 4)

	for {
		_, err := cbr.Read(buf)
		if err != nil {
			return err
		}
	}
}

// newTestChunkedBlobReader returns a reader over content whose descriptor claims expectedDigest
// (which may deliberately not match).
func newTestChunkedBlobReader(t *testing.T, content []byte, expectedDigest godigest.Digest) *ChunkedBlobReader {
	t.Helper()

	onDiskPath := filepath.Join(t.TempDir(), "blob")

	cbr, err := NewChunkedBlobReader(onDiskPath, log.NewTestLogger())
	require.NoError(t, err)

	desc := descriptor.Descriptor{Digest: expectedDigest, Size: int64(len(content))}
	upstream := blob.NewReader(blob.WithDesc(desc), blob.WithReader(bytes.NewReader(content)))

	require.True(t, cbr.InitReader(upstream, desc))

	return cbr
}

func TestChunkedBlobReaderIntegrityFailures(t *testing.T) {
	content := []byte("hello streaming world, this is more than four bytes")

	t.Run("digest mismatch is never reported as a clean EOF", func(t *testing.T) {
		t.Parallel()

		wrongDigest := godigest.FromString("not-the-real-content")
		cbr := newTestChunkedBlobReader(t, content, wrongDigest)

		ch, _ := cbr.Subscribe()

		// Drain concurrently so announcements before the failure are consumed.
		lastOffset := int64(-1)
		drained := make(chan struct{})

		go func() {
			defer close(drained)
			for offset := range ch {
				lastOffset = offset
			}
		}()

		err := readAllChunks(cbr)
		<-drained

		require.Error(t, err)
		// regclient reports the mismatch only on Close, so the reader must verify before EOF.
		assert.True(t, errors.Is(err, errs.ErrDigestMismatch), "expected ErrDigestMismatch, got %v", err)

		// The client must see the stream fail, never an offset claiming the full blob arrived.
		assert.Less(t, lastOffset, int64(len(content)), "offset must never reach the full size on a failed stream")
	})

	t.Run("short read is never reported as a clean EOF", func(t *testing.T) {
		t.Parallel()

		// A descriptor larger than the content triggers ErrShortRead when upstream is closed.
		desc := descriptor.Descriptor{Digest: godigest.FromBytes(content), Size: int64(len(content) + 16)}

		onDiskPath := filepath.Join(t.TempDir(), "blob")
		cbr, err := NewChunkedBlobReader(onDiskPath, log.NewTestLogger())
		require.NoError(t, err)

		upstream := blob.NewReader(blob.WithDesc(desc), blob.WithReader(bytes.NewReader(content)))
		require.True(t, cbr.InitReader(upstream, desc))

		readErr := readAllChunks(cbr)
		require.Error(t, readErr)
		assert.True(t, errors.Is(readErr, errs.ErrShortRead), "expected ErrShortRead, got %v", readErr)
	})

	t.Run("normal completion still announces the final offset and closes the file", func(t *testing.T) {
		t.Parallel()

		cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

		err := readAllChunks(cbr)
		require.ErrorIs(t, err, io.EOF)
		assert.Equal(t, int64(len(content)), cbr.numBytesReadToDisk)
		assert.True(t, cbr.diskFileClosed)

		written, err := os.ReadFile(cbr.OnDiskPath())
		require.NoError(t, err)
		assert.Equal(t, content, written)
	})
}

// closableBody is an HTTP body that counts the bytes read from it and stops serving once closed.
type closableBody struct {
	reader    io.Reader
	bytesRead int
	closed    bool
}

func (b *closableBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, errors.New("read on closed body")
	}

	n, err := b.reader.Read(p)
	b.bytesRead += n

	return n, err
}

func (b *closableBody) Close() error {
	b.closed = true

	return nil
}

// TestCloseUpstreamDoesNotDrainBody: abandoning an upstream reader must not download the rest of
// the blob, which regclient's Close would otherwise do to verify it.
func TestCloseUpstreamDoesNotDrainBody(t *testing.T) {
	t.Parallel()

	content := bytes.Repeat([]byte("x"), 1<<20)
	body := &closableBody{reader: bytes.NewReader(content)}
	desc := descriptor.Descriptor{Digest: godigest.FromBytes(content), Size: int64(len(content))}
	upstream := blob.NewReader(blob.WithDesc(desc), blob.WithReader(body),
		blob.WithResp(&http.Response{Body: body}))

	_, err := upstream.Read(make([]byte, 16))
	require.NoError(t, err)

	closeUpstream(upstream)

	assert.True(t, body.closed)
	assert.Equal(t, 16, body.bytesRead)
}

func TestChunkedBlobReaderSubscribeUnsubscribe(t *testing.T) {
	t.Parallel()

	content := []byte("subscribe test content, more than four bytes long")
	cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

	ch1, id1 := cbr.Subscribe()
	ch2, id2 := cbr.Subscribe()

	done := make(chan error, 1)
	go func() { done <- readAllChunks(cbr) }()

	// Both clients must see the full size. A successful stream never closes their channels; only a
	// failure does.
	total := int64(len(content))
	drain := func(ch chan int64) int64 {
		last := int64(0)
		for last < total {
			offset, ok := <-ch
			if !ok {
				break
			}

			last = offset
		}

		return last
	}

	// Drain both concurrently, as two real clients would.
	results := make(chan int64, 2)
	go func() { results <- drain(ch1) }()
	go func() { results <- drain(ch2) }()

	last1 := <-results
	last2 := <-results

	assert.Equal(t, total, last1)
	assert.Equal(t, total, last2)
	require.ErrorIs(t, <-done, io.EOF)

	// Unsubscribing a still-open channel must not panic.
	cbr.Unsubscribe(id1)
	cbr.Unsubscribe(id2)
}

// TestChunkedBlobReaderReadNeverBlocksOnStalledClient: a client that never reads must not block
// Read; announcements coalesce to the latest offset.
func TestChunkedBlobReaderReadNeverBlocksOnStalledClient(t *testing.T) {
	t.Parallel()

	// Several small reads, so a stalled client's one-slot channel fills after the first.
	content := bytes.Repeat([]byte("x"), 64)
	cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

	// A stalled client: subscribed, never reads.
	_, _ = cbr.Subscribe()

	done := make(chan error, 1)
	go func() { done <- readAllChunks(cbr) }()

	select {
	case err := <-done:
		require.ErrorIs(t, err, io.EOF)
	case <-time.After(2 * time.Second):
		t.Fatal("Read blocked indefinitely notifying a stalled client's undrained channel")
	}
}

// signalingReader closes entered on its first Read, so a test knows the producer is blocked inside
// the upstream read.
type signalingReader struct {
	io.Reader
	entered chan struct{}
	once    sync.Once
}

func (sr *signalingReader) Read(p []byte) (int, error) {
	sr.once.Do(func() { close(sr.entered) })

	return sr.Reader.Read(p)
}

// TestChunkedBlobReaderStalledUpstreamDoesNotBlockLookups: while the producer is blocked reading a
// stalled upstream body, Descriptor, Err and Subscribe (which the stream manager calls under its
// manager-wide streamLock) still return promptly.
func TestChunkedBlobReaderStalledUpstreamDoesNotBlockLookups(t *testing.T) {
	t.Parallel()

	content := bytes.Repeat([]byte("x"), 64)
	pipeReader, pipeWriter := io.Pipe()

	cbr, err := NewChunkedBlobReader(filepath.Join(t.TempDir(), "blob"), log.NewTestLogger())
	require.NoError(t, err)

	desc := descriptor.Descriptor{Digest: godigest.FromBytes(content), Size: int64(len(content))}
	upstream := &signalingReader{Reader: pipeReader, entered: make(chan struct{})}
	require.True(t, cbr.InitReader(blob.NewReader(blob.WithDesc(desc), blob.WithReader(upstream)), desc))

	// The producer blocks in Read: the pipe has no data yet.
	done := make(chan error, 1)
	go func() { done <- readAllChunks(cbr) }()

	<-upstream.entered

	lookups := make(chan struct{})
	go func() {
		defer close(lookups)

		_, _ = cbr.Descriptor(context.Background())
		_ = cbr.Err()
		_, id := cbr.Subscribe()
		cbr.Unsubscribe(id)
	}()

	select {
	case <-lookups:
	case <-time.After(2 * time.Second):
		t.Fatal("a stalled upstream read blocked Descriptor/Err/Subscribe")
	}

	// Unblock the producer and let it finish cleanly.
	_, err = pipeWriter.Write(content)
	require.NoError(t, err)
	require.NoError(t, pipeWriter.Close())
	require.ErrorIs(t, <-done, io.EOF)
}

// TestChunkedBlobReaderDescriptorWaitsForTeardown: a download that never starts holds its waiters
// until teardown's Abort, however long the sync takes, then fails them.
func TestChunkedBlobReaderDescriptorWaitsForTeardown(t *testing.T) {
	t.Parallel()

	onDiskPath := filepath.Join(t.TempDir(), "blob")
	cbr, err := NewChunkedBlobReader(onDiskPath, log.NewTestLogger())
	require.NoError(t, err)

	descErr := make(chan error, 1)

	// InitReader deliberately never called.
	go func() {
		_, err := cbr.Descriptor(context.Background())
		descErr <- err
	}()

	select {
	case err := <-descErr:
		t.Fatalf("Descriptor returned %v before the download started or was aborted", err)
	case <-time.After(100 * time.Millisecond):
	}

	cbr.Abort()

	select {
	case err := <-descErr:
		assert.ErrorIs(t, err, zerr.ErrStreamNeverInitialized)
	case <-time.After(5 * time.Second):
		t.Fatal("Abort must release a waiting Descriptor")
	}
}

// TestChunkedBlobReaderDescriptorContextCanceled: a client that disconnects stops waiting right
// away, rather than holding its handler until teardown.
func TestChunkedBlobReaderDescriptorContextCanceled(t *testing.T) {
	t.Parallel()

	onDiskPath := filepath.Join(t.TempDir(), "blob")
	cbr, err := NewChunkedBlobReader(onDiskPath, log.NewTestLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)

	// InitReader deliberately never called.
	start := time.Now()
	_, descErr := cbr.Descriptor(ctx)

	assert.ErrorIs(t, descErr, context.Canceled)
	assert.Less(t, time.Since(start), 2*time.Second, "a canceled wait must return at once")
}

func TestChunkedBlobReaderDescriptorSucceedsOnceInitialized(t *testing.T) {
	t.Parallel()

	content := []byte("descriptor success test content")
	cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

	desc, err := cbr.Descriptor(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int64(len(content)), desc.Size)
}

func TestChunkedBlobReaderWaitForClientEmptyTimeout(t *testing.T) {
	t.Parallel()

	content := []byte("wait for client empty timeout test content")
	cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

	// A stalled client that never unsubscribes.
	_, _ = cbr.Subscribe()

	start := time.Now()
	cbr.WaitForClientEmpty(200 * time.Millisecond)
	elapsed := time.Since(start)

	assert.Less(t, elapsed, 2*time.Second, "WaitForClientEmpty must not block far past its timeout")

	cbr.clientMu.Lock()
	remaining := len(cbr.clients)
	cbr.clientMu.Unlock()

	assert.Equal(t, 0, remaining, "a stalled client must be force-unsubscribed once the timeout elapses")
}

func TestChunkedBlobReaderWaitForClientEmptyReturnsEarly(t *testing.T) {
	t.Parallel()

	content := []byte("returns early test content")
	cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

	_, id := cbr.Subscribe()

	go func() {
		time.Sleep(20 * time.Millisecond)
		cbr.Unsubscribe(id)
	}()

	start := time.Now()
	cbr.WaitForClientEmpty(5 * time.Second)
	elapsed := time.Since(start)

	assert.Less(t, elapsed, time.Second, "WaitForClientEmpty must return promptly once clients drain on their own")
}

// erroringAfterReader serves content, then returns err: an upstream failure partway through.
type erroringAfterReader struct {
	content []byte
	pos     int
	err     error
}

func (r *erroringAfterReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.content) {
		return 0, r.err
	}

	n := copy(p, r.content[r.pos:])
	r.pos += n

	return n, nil
}

// TestChunkedBlobReaderFailureClosesFileImmediatelyAndEndsRetriesForGood: a failed stream closes
// its temp file right away, and no later producer can claim the blob (see InitReader).
func TestChunkedBlobReaderFailureClosesFileImmediatelyAndEndsRetriesForGood(t *testing.T) {
	t.Parallel()

	content := []byte("this is more than four bytes of content")
	digest := godigest.FromBytes(content)

	onDiskPath := filepath.Join(t.TempDir(), "blob")
	cbr, err := NewChunkedBlobReader(onDiskPath, log.NewTestLogger())
	require.NoError(t, err)

	desc := descriptor.Descriptor{Digest: digest, Size: int64(len(content))}
	wantErr := errors.New("simulated upstream network failure")
	producer := blob.NewReader(blob.WithDesc(desc),
		blob.WithReader(&erroringAfterReader{content: []byte("this"), err: wantErr}))

	require.True(t, cbr.InitReader(producer, desc))

	readErr := readAllChunks(cbr)
	require.ErrorIs(t, readErr, wantErr)

	cbr.bytesMu.RLock()
	closedAfterFailure := cbr.diskFileClosed
	readerClosedAfterFailure := cbr.readerClosed
	cbr.bytesMu.RUnlock()

	assert.True(t, closedAfterFailure, "a failed stream must close its temp file immediately, not leak the descriptor")
	assert.True(t, readerClosedAfterFailure, "a failed digest must not accept a later producer - see InitReader's doc comment")

	_, writeErr := cbr.onDiskFile.Write([]byte("x"))
	assert.Error(t, writeErr, "the underlying file descriptor must actually be closed, not just flagged")

	// A second producer (e.g. another sync sharing this layer) is turned away.
	secondProducer := blob.NewReader(blob.WithDesc(desc), blob.WithReader(bytes.NewReader(content)))
	assert.False(t, cbr.InitReader(secondProducer, desc), "a second producer must not be able to claim a failed digest")
}

// TestChunkedBlobReaderLateSubscriberAfterFailure: a client arriving after the producer failed
// learns of it at once, instead of waiting for the forced drain.
func TestChunkedBlobReaderLateSubscriberAfterFailure(t *testing.T) {
	t.Parallel()

	content := []byte("this is more than four bytes of content")
	digest := godigest.FromBytes(content)

	cbr, err := NewChunkedBlobReader(filepath.Join(t.TempDir(), "blob"), log.NewTestLogger())
	require.NoError(t, err)

	desc := descriptor.Descriptor{Digest: digest, Size: int64(len(content))}
	wantErr := errors.New("simulated upstream network failure")
	producer := blob.NewReader(blob.WithDesc(desc),
		blob.WithReader(&erroringAfterReader{content: []byte("this"), err: wantErr}))

	require.True(t, cbr.InitReader(producer, desc))
	require.NoError(t, cbr.Err())
	require.ErrorIs(t, readAllChunks(cbr), wantErr)

	assert.ErrorIs(t, cbr.Err(), wantErr)

	_, descErr := cbr.Descriptor(context.Background())
	assert.ErrorIs(t, descErr, wantErr, "a failed stream must not report a usable descriptor")
	assert.ErrorIs(t, descErr, zerr.ErrSyncUpstreamDownloadFailed)

	ch, id := cbr.Subscribe()
	assert.Equal(t, -1, id)

	select {
	case _, ok := <-ch:
		assert.False(t, ok, "a late subscriber's channel must already be closed")
	case <-time.After(time.Second):
		t.Fatal("a late subscriber to a failed stream must not wait for an announcement")
	}

	cbr.clientMu.RLock()
	registered := len(cbr.clients)
	cbr.clientMu.RUnlock()
	assert.Zero(t, registered, "a late subscriber to a failed stream must not be registered")

	cbr.Unsubscribe(id) // must be a harmless no-op
}

// TestChunkedBlobReaderAbortClosesOnDiskFile: a blob whose download never started still has its
// temp file closed on teardown.
func TestChunkedBlobReaderAbortClosesOnDiskFile(t *testing.T) {
	t.Parallel()

	onDiskPath := filepath.Join(t.TempDir(), "blob")
	cbr, err := NewChunkedBlobReader(onDiskPath, log.NewTestLogger())
	require.NoError(t, err)

	// InitReader deliberately never called.
	cbr.Abort()

	cbr.bytesMu.RLock()
	closed := cbr.diskFileClosed
	cbr.bytesMu.RUnlock()

	assert.True(t, closed)

	_, writeErr := cbr.onDiskFile.Write([]byte("x"))
	assert.Error(t, writeErr, "the underlying file descriptor must actually be closed")
}

// TestChunkedBlobReaderAbortFailsIncompleteDownload: at teardown, a download the sync cut short is
// failed: its temp file is closed and attached clients are released now, not at the drain timeout.
func TestChunkedBlobReaderAbortFailsIncompleteDownload(t *testing.T) {
	t.Parallel()

	content := bytes.Repeat([]byte("x"), 64)
	cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

	// Part of the blob arrives, then the sync stops reading.
	_, err := cbr.Read(make([]byte, 8))
	require.NoError(t, err)

	announce, _ := cbr.Subscribe()

	cbr.Abort()

	require.ErrorIs(t, cbr.Err(), zerr.ErrStreamIncomplete)

	_, err = cbr.Descriptor(context.Background())
	require.ErrorIs(t, err, zerr.ErrStreamIncomplete)

	cbr.bytesMu.RLock()
	closed := cbr.diskFileClosed
	cbr.bytesMu.RUnlock()
	assert.True(t, closed)

	_, writeErr := cbr.onDiskFile.Write([]byte("x"))
	assert.Error(t, writeErr, "the underlying file descriptor must actually be closed")

	// The client's channel is closed (after any offset still buffered from Subscribe).
	deadline := time.After(2 * time.Second)

	for closedChan := false; !closedChan; {
		select {
		case _, ok := <-announce:
			closedChan = !ok
		case <-deadline:
			t.Fatal("an incomplete download's client was not released at teardown")
		}
	}

	// A late subscriber is turned away too.
	late, id := cbr.Subscribe()
	assert.Equal(t, -1, id)

	_, ok := <-late
	assert.False(t, ok)
}

// TestChunkedBlobReaderAbortLeavesCompleteDownload: a finished download stays readable at teardown
// so its clients can drain it.
func TestChunkedBlobReaderAbortLeavesCompleteDownload(t *testing.T) {
	t.Parallel()

	content := bytes.Repeat([]byte("x"), 64)
	cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

	require.ErrorIs(t, readAllChunks(cbr), io.EOF)

	announce, id := cbr.Subscribe()
	require.GreaterOrEqual(t, id, 0)

	cbr.Abort()

	require.NoError(t, cbr.Err())

	desc, err := cbr.Descriptor(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int64(len(content)), desc.Size)

	select {
	case offset, ok := <-announce:
		require.True(t, ok, "a complete download's client must not be disconnected")
		assert.Equal(t, int64(len(content)), offset)
	default:
		t.Fatal("subscriber should have been sent the final offset")
	}

	cbr.Unsubscribe(id)
}

// TestChunkedBlobReaderFillAndWait: Fill writes the verified blob, and Wait reports how the
// download ended to a sync that didn't run it.
func TestChunkedBlobReaderFillAndWait(t *testing.T) {
	content := []byte("hello streaming world, this is more than four bytes")

	t.Run("complete blob", func(t *testing.T) {
		cbr := newTestChunkedBlobReader(t, content, godigest.FromBytes(content))

		require.NoError(t, cbr.Fill())
		require.NoError(t, cbr.Wait(context.Background()))

		onDisk, err := os.ReadFile(cbr.OnDiskPath())
		require.NoError(t, err)
		assert.Equal(t, content, onDisk)
	})

	t.Run("digest mismatch", func(t *testing.T) {
		cbr := newTestChunkedBlobReader(t, content, godigest.FromString("something else"))

		require.ErrorIs(t, cbr.Fill(), errs.ErrDigestMismatch)
		require.ErrorIs(t, cbr.Wait(context.Background()), errs.ErrDigestMismatch)
	})

	t.Run("clean EOF short of the descriptor's size", func(t *testing.T) {
		cbr, err := NewChunkedBlobReader(filepath.Join(t.TempDir(), "blob"), log.NewTestLogger())
		require.NoError(t, err)

		// No descriptor on the reader, so nothing upstream checks the size.
		desc := descriptor.Descriptor{Digest: godigest.FromBytes(content), Size: int64(len(content)) + 1}
		require.True(t, cbr.InitReader(blob.NewReader(blob.WithReader(bytes.NewReader(content))), desc))

		require.ErrorIs(t, cbr.Fill(), zerr.ErrStreamIncomplete)
		require.ErrorIs(t, cbr.Wait(context.Background()), zerr.ErrStreamIncomplete)
	})

	t.Run("aborted before a start", func(t *testing.T) {
		cbr, err := NewChunkedBlobReader(filepath.Join(t.TempDir(), "blob"), log.NewTestLogger())
		require.NoError(t, err)

		cbr.Abort()
		require.ErrorIs(t, cbr.Wait(context.Background()), zerr.ErrStreamNeverInitialized)
	})

	t.Run("ctx ends first", func(t *testing.T) {
		cbr, err := NewChunkedBlobReader(filepath.Join(t.TempDir(), "blob"), log.NewTestLogger())
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		require.ErrorIs(t, cbr.Wait(ctx), context.Canceled)
		cbr.Abort()
	})
}

// TestChunkedBlobReaderClaimAndFailStart: only one sync claims a download; if it can't start, its
// clients fail at once and later ones are turned away.
func TestChunkedBlobReaderClaimAndFailStart(t *testing.T) {
	cbr, err := NewChunkedBlobReader(filepath.Join(t.TempDir(), "blob"), log.NewTestLogger())
	require.NoError(t, err)

	require.True(t, cbr.Claim())
	assert.False(t, cbr.Claim(), "a claimed download must not be claimed again")

	// A client waiting for the download to start.
	waiting, id := cbr.Subscribe()
	require.NotEqual(t, -1, id)

	descErr := make(chan error, 1)

	go func() {
		_, err := cbr.Descriptor(context.Background())
		descErr <- err
	}()

	wantErr := errors.New("simulated upstream refusing the blob")
	cbr.FailStart(wantErr)

	select {
	case err := <-descErr:
		require.ErrorIs(t, err, zerr.ErrSyncUpstreamDownloadFailed)
		require.ErrorIs(t, err, wantErr)
	case <-time.After(5 * time.Second):
		t.Fatal("a waiting client must fail as soon as the download can't start")
	}

	_, open := <-waiting
	assert.False(t, open, "the waiting client's channel must be closed")

	require.ErrorIs(t, cbr.Wait(context.Background()), wantErr)
	require.ErrorIs(t, cbr.Err(), wantErr)

	_, laterID := cbr.Subscribe()
	assert.Equal(t, -1, laterID, "a later client must be turned away")

	assert.False(t, cbr.InitReader(blob.NewReader(blob.WithReader(bytes.NewReader(nil))), descriptor.Descriptor{}))

	// A second FailStart, or an Abort at teardown, changes nothing.
	cbr.FailStart(errors.New("another error"))
	cbr.Abort()
	require.ErrorIs(t, cbr.Err(), wantErr)

	t.Run("an aborted stream can't be claimed", func(t *testing.T) {
		aborted, err := NewChunkedBlobReader(filepath.Join(t.TempDir(), "blob"), log.NewTestLogger())
		require.NoError(t, err)

		aborted.Abort()
		assert.False(t, aborted.Claim())
	})
}
