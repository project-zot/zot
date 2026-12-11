package imagestore

import (
	"hash"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	godigest "github.com/opencontainers/go-digest"

	zerr "zotregistry.dev/zot/v2/errors"
)

const (
	maxUploadSessionIDLength = 255
)

type uploadSessionState uint32

const (
	uploadSessionOpen uploadSessionState = iota
	uploadSessionSealing
	uploadSessionSealed
)

// uploadSession serializes operations on one partial upload while allowing a
// finalizer to reject new writers before waiting for an already active writer.
type uploadSession struct {
	state       atomic.Uint32
	operationMu sync.Mutex

	// digestAlgorithm is the algorithm used for digester. NewBlobUpload sets
	// Canonical when POST omits digest-algorithm. Empty only for a session
	// recreated after restart with no recorded hint; those fall back to read-back.
	digestAlgorithm godigest.Algorithm
	// enforceDigestAlgorithm is true when the client sent POST digest-algorithm.
	// Only then must FinishBlobUpload's digest use the same algorithm. A defaulted
	// Canonical hash is an optimization; a different PUT algorithm falls back to
	// reading the upload (OCI conformance sha512 session uploads omit the hint).
	enforceDigestAlgorithm bool
	// digester hashes the bytes this instance wrote to the upload, so that
	// finalization does not have to read them back from storage. hashed is
	// the number of bytes it covers. Both are only used while operationMu is
	// held; a nil digester means the hash is unknown.
	digester hash.Hash
	hashed   int64

	// directDigest is set when a monolithic PUT stored the blob straight at
	// its final path (direct_write.go), until the upload is finished.
	directDigest atomic.Pointer[godigest.Digest]
}

// digestAlgorithmMismatch is true when the client sent POST digest-algorithm
// and want (the PUT digest algorithm) is different. A defaulted Canonical hash
// does not mismatch.
func (session *uploadSession) digestAlgorithmMismatch(want godigest.Algorithm) bool {
	return session.enforceDigestAlgorithm && session.digestAlgorithm != want
}

// hashingWriter returns a writer that hashes what it writes to dst, when the
// session hash covers exactly the offset bytes already in the upload. A fresh
// upload (offset 0) starts a new hash when digestAlgorithm is set. Otherwise,
// e.g. another instance wrote part of the upload, the hash is dropped and dst
// is returned unchanged. The caller must hold operationMu (withOpen does).
func (session *uploadSession) hashingWriter(dst io.Writer, offset int64) io.Writer {
	if offset == 0 && session.digestAlgorithm != "" && session.digestAlgorithm.Available() {
		session.digester = session.digestAlgorithm.Hash()
		session.hashed = 0
	}

	if session.digester == nil || session.hashed != offset {
		session.dropHash()

		return dst
	}

	return &sessionHashWriter{w: dst, session: session}
}

// dropHash forgets the session hash, after a failed write or when it no longer
// matches what is stored. The digest algorithm is kept. The caller must hold
// operationMu.
func (session *uploadSession) dropHash() {
	session.digester = nil
	session.hashed = 0
}

// writtenDigest returns the digest of the upload when the session hash covers
// exactly size bytes and matches want. A different want (for example defaulted
// Canonical hashing with a sha512 PUT) returns false so the caller can read
// the upload back. The caller must hold operationMu (finalize does).
func (session *uploadSession) writtenDigest(size int64, want godigest.Algorithm) (godigest.Digest, bool) {
	if session.digester == nil || session.hashed != size || session.digestAlgorithm == "" ||
		want == "" || want != session.digestAlgorithm {
		return "", false
	}

	return godigest.NewDigest(session.digestAlgorithm, session.digester), true
}

type sessionHashWriter struct {
	w       io.Writer
	session *uploadSession
}

func (hw *sessionHashWriter) Write(p []byte) (int, error) {
	n, err := hw.w.Write(p)
	if n > 0 {
		hw.session.digester.Write(p[:n])
		hw.session.hashed += int64(n)
	}

	return n, err
}

func newUploadSession(algorithm godigest.Algorithm, enforce bool) *uploadSession {
	session := &uploadSession{
		digestAlgorithm:        algorithm,
		enforceDigestAlgorithm: enforce,
	}
	session.state.Store(uint32(uploadSessionOpen))

	return session
}

// withOpen runs callback as one upload operation. A writer that started before a
// finalizer seals the session may finish; writers that arrive after sealing do
// not consume their request bodies and receive the normal upload-not-found
// response.
func (session *uploadSession) withOpen(callback func() error) error {
	if uploadSessionState(session.state.Load()) != uploadSessionOpen {
		return zerr.ErrUploadNotFound
	}

	session.operationMu.Lock()
	defer session.operationMu.Unlock()

	if uploadSessionState(session.state.Load()) != uploadSessionOpen {
		return zerr.ErrUploadNotFound
	}

	return callback()
}

// finalize seals the session before waiting for an already active writer and
// while callback performs commit, digest verification, and move. Failed finalization
// reopens the session so existing retry behavior is preserved.
func (session *uploadSession) finalize(callback func() error) error {
	if !session.state.CompareAndSwap(uint32(uploadSessionOpen), uint32(uploadSessionSealing)) {
		return zerr.ErrUploadNotFound
	}

	session.operationMu.Lock()
	defer session.operationMu.Unlock()

	err := callback()
	if err == nil {
		session.state.Store(uint32(uploadSessionSealed))
	} else {
		session.state.Store(uint32(uploadSessionOpen))
	}

	return err
}

// finalizeIfIdle is finalize for a caller that must not wait for an active writer, because it holds
// a lock other requests need (the repository lock of a quota-checked finish). A session another
// request is writing to is left open and ErrUploadBusy is returned: its size is about to change, so
// the caller's check would not hold anyway, and the client can retry.
func (session *uploadSession) finalizeIfIdle(callback func() error) error {
	if !session.operationMu.TryLock() {
		if uploadSessionState(session.state.Load()) != uploadSessionOpen {
			return zerr.ErrUploadNotFound
		}

		return zerr.ErrUploadBusy
	}
	defer session.operationMu.Unlock()

	// Holding operationMu, no writer is active; sealing makes those waiting in withOpen give up.
	if !session.state.CompareAndSwap(uint32(uploadSessionOpen), uint32(uploadSessionSealing)) {
		return zerr.ErrUploadNotFound
	}

	err := callback()
	if err == nil {
		session.state.Store(uint32(uploadSessionSealed))
	} else {
		session.state.Store(uint32(uploadSessionOpen))
	}

	return err
}

// tryFinalize seals and finalizes an idle session without waiting for an active
// upload operation. It returns false when the session is busy or not open.
func (session *uploadSession) tryFinalize(callback func() error) (bool, error) {
	if !session.operationMu.TryLock() {
		return false, nil
	}
	defer session.operationMu.Unlock()

	if !session.state.CompareAndSwap(uint32(uploadSessionOpen), uint32(uploadSessionSealing)) {
		return false, nil
	}

	err := callback()
	if err == nil {
		session.state.Store(uint32(uploadSessionSealed))
	} else {
		session.state.Store(uint32(uploadSessionOpen))
	}

	return true, err
}

func (session *uploadSession) isSealing() bool {
	return uploadSessionState(session.state.Load()) == uploadSessionSealing
}

func (session *uploadSession) isSealed() bool {
	return uploadSessionState(session.state.Load()) == uploadSessionSealed
}

// cleanupSealed serializes cleanup of a source left behind after a successful
// move. It never reopens the upload session for normal writers.
func (session *uploadSession) cleanupSealed(callback func() error) error {
	if !session.isSealed() {
		return zerr.ErrUploadNotFound
	}

	session.operationMu.Lock()
	defer session.operationMu.Unlock()

	if !session.isSealed() {
		return zerr.ErrUploadNotFound
	}

	return callback()
}

// tryCleanupSealed removes a sealed upload without waiting for another cleanup
// operation. It returns false when the session is not sealed or is busy.
func (session *uploadSession) tryCleanupSealed(callback func() error) (bool, error) {
	if !session.isSealed() || !session.operationMu.TryLock() {
		return false, nil
	}
	defer session.operationMu.Unlock()

	if !session.isSealed() {
		return false, nil
	}

	return true, callback()
}

func validateUploadSessionID(uuid string) error {
	if uuid == "" || uuid == "." || uuid == ".." || len(uuid) > maxUploadSessionIDLength ||
		strings.ContainsAny(uuid, "/\\\x00") {
		return zerr.ErrUploadNotFound
	}

	return nil
}

type uploadSessionRegistry struct {
	lock     sync.Mutex
	sessions map[string]*uploadSession
	// inProgress counts chunk copies and commits, which run before the bytes
	// are a listed object. It changes only while lock is held.
	inProgress map[string]int
	// blocked prefixes refuse startInProgress until the matching repo delete
	// finishes. Same lock as inProgress, so a session cannot become in progress
	// between the idle check and the refusal.
	blocked map[string]struct{}
}

func newUploadSessionRegistry() uploadSessionRegistry {
	return uploadSessionRegistry{
		sessions:   make(map[string]*uploadSession),
		inProgress: make(map[string]int),
		blocked:    make(map[string]struct{}),
	}
}

func (registry *uploadSessionRegistry) get(key string) *uploadSession {
	registry.lock.Lock()
	defer registry.lock.Unlock()

	session, ok := registry.sessions[key]
	if !ok {
		// Empty algorithm: session recreated without the POST hint (e.g. after restart).
		session = newUploadSession("", false)
		registry.sessions[key] = session
	}

	return session
}

// create stores a new session for key with algorithm set at construction.
// NewBlobUpload uses this for a fresh upload UUID. enforce is true when the
// client sent POST digest-algorithm.
func (registry *uploadSessionRegistry) create(key string, algorithm godigest.Algorithm, enforce bool) {
	registry.lock.Lock()
	defer registry.lock.Unlock()

	registry.sessions[key] = newUploadSession(algorithm, enforce)
}

func (registry *uploadSessionRegistry) delete(key string, session *uploadSession) {
	registry.lock.Lock()
	defer registry.lock.Unlock()

	if registry.sessions[key] == session {
		delete(registry.sessions, key)
	}
}

// startInProgress marks key until finishInProgress. A prefix already blocked
// for deletion is refused, so the upload cannot start against a repo GC has
// decided to remove.
func (registry *uploadSessionRegistry) startInProgress(key string) error {
	registry.lock.Lock()
	defer registry.lock.Unlock()

	for prefix := range registry.blocked {
		if strings.HasPrefix(key, prefix) {
			return zerr.ErrUploadNotFound
		}
	}

	registry.inProgress[key]++

	return nil
}

func (registry *uploadSessionRegistry) finishInProgress(key string) {
	registry.lock.Lock()
	defer registry.lock.Unlock()

	registry.inProgress[key]--
	if registry.inProgress[key] <= 0 {
		delete(registry.inProgress, key)
	}
}

// blockIfIdle reports whether prefix has no in-progress upload. When it does
// not, startInProgress for that prefix fails until release runs. Both the
// observation and the refusal happen before this method returns the lock, so
// a session cannot become in progress while the caller is deciding to delete.
func (registry *uploadSessionRegistry) blockIfIdle(prefix string) (func(), bool) {
	registry.lock.Lock()
	defer registry.lock.Unlock()

	prefix = strings.TrimSuffix(prefix, "/") + "/"

	for key, count := range registry.inProgress {
		if count > 0 && strings.HasPrefix(key, prefix) {
			return nil, false
		}
	}

	registry.blocked[prefix] = struct{}{}

	return func() {
		registry.lock.Lock()
		delete(registry.blocked, prefix)
		registry.lock.Unlock()
	}, true
}
