package sftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	gosftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	defaultPort        = 22
	defaultMaxThreads  = uint64(8)
	defaultIOTimeout   = 60 * time.Second
	keepaliveInterval  = 60 * time.Second
	dialTimeout        = 30 * time.Second
	maxReconnectDelay  = 30 * time.Second
	baseReconnectDelay = 250 * time.Millisecond
	// dialAttempts bounds dialWithBackoff's retries of a transient dial failure.
	dialAttempts = 5
)

var (
	errNoAuthMethod       = errors.New("sftp: no authentication method configured")
	errKnownHostsRequired = errors.New("sftp: knownhosts is required unless insecurehostkey is set")
	errPoolClosed         = errors.New("sftp: pool is closed")

	// errAcquireTimeout is a plain driver error, not a not-found signal: it
	// means every connection slot was busy for the whole IOTimeout window
	// (or the caller's context was cancelled), not that a remote path was
	// missing. Callers must not map it through the not-found translation in
	// errors.go.
	errAcquireTimeout = errors.New("sftp: timed out waiting for an available connection")
)

// Config holds everything needed to reach the remote SFTP host.
type Config struct {
	Host                 string
	Port                 int
	Username             string
	Password             string
	PrivateKey           string
	PrivateKeyPassphrase string
	KnownHosts           string
	InsecureHostKey      bool
	MaxThreads           uint64
	IOTimeout            time.Duration
}

// permanentDialError marks a dial failure that will not be fixed by
// retrying: bad local configuration, or the server rejecting the handshake
// outright. dialWithBackoff stops retrying as soon as it sees one.
type permanentDialError struct {
	err error
}

func (e *permanentDialError) Error() string { return e.err.Error() }

func (e *permanentDialError) Unwrap() error { return e.err }

// conn pairs an SFTP client with the SSH connection carrying it, so a single
// failure evicts exactly one connection rather than a shared transport.
type conn struct {
	sshClient  *ssh.Client
	sftpClient *gosftp.Client
	stopKeep   chan struct{}

	// dead is set by keepalive once it observes the transport is gone.
	// checkoutConn and release consult it because a connection can die
	// between operations, with nothing else around to notice.
	dead atomic.Bool

	// released guards against release being called more than once for the
	// same checkout. checkoutConn resets it to false whenever the
	// connection is handed to a caller.
	released atomic.Bool
}

type pool struct {
	cfg Config

	// clientConfig is built once in newPool. Rebuilding it per dial would
	// re-read and re-parse the private key and known_hosts on every one of
	// dialWithBackoff's attempts, and would let a key file removed after
	// startup break reconnects that the running config had already validated.
	clientConfig *ssh.ClientConfig

	idle       chan *conn
	slots      chan struct{}
	mutex      sync.Mutex
	extensions map[string]bool
	closed     bool
}

func newPool(cfg Config) (*pool, error) {
	if cfg.Port == 0 {
		cfg.Port = defaultPort
	}

	if cfg.MaxThreads == 0 {
		cfg.MaxThreads = defaultMaxThreads
	}

	if cfg.IOTimeout == 0 {
		cfg.IOTimeout = defaultIOTimeout
	}

	newPool := &pool{
		cfg:   cfg,
		idle:  make(chan *conn, cfg.MaxThreads),
		slots: make(chan struct{}, cfg.MaxThreads),
	}

	for range cfg.MaxThreads {
		newPool.slots <- struct{}{}
	}

	methods, err := newPool.authMethods()
	if err != nil {
		return nil, err
	}

	callback, err := newPool.hostKeyCallback()
	if err != nil {
		return nil, err
	}

	newPool.clientConfig = &ssh.ClientConfig{
		User:            cfg.Username,
		Auth:            methods,
		HostKeyCallback: callback,
		Timeout:         dialTimeout,
	}

	// Dial once eagerly so configuration errors surface at startup rather than
	// on the first push. Bounded by IOTimeout, same as every later dial
	// through acquire: a host that accepts TCP and then stays silent must
	// fail startup with a clear error instead of hanging zot forever.
	probeCtx, cancel := context.WithTimeout(context.Background(), cfg.IOTimeout)
	defer cancel()

	probe, err := newPool.dial(probeCtx)
	if err != nil {
		return nil, err
	}

	newPool.recordExtensions(probe)
	newPool.idle <- probe

	return newPool, nil
}

// recordExtensions caches which optional server extensions are available so
// per-call probing is unnecessary.
func (p *pool) recordExtensions(probeConn *conn) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	p.extensions = map[string]bool{}

	for _, name := range []string{posixRenameExtension, fsyncExtension} {
		value, ok := probeConn.sftpClient.HasExtension(name)
		p.extensions[name] = ok && value == "1"
	}
}

// hasExtension reports whether the server advertised name among the fixed
// probe list recordExtensions checks. Any other name — one never probed for
// — always answers false; that is not authoritative evidence the server
// lacks it.
func (p *pool) hasExtension(name string) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return p.extensions[name]
}

func (p *pool) authMethods() ([]ssh.AuthMethod, error) {
	methods := []ssh.AuthMethod{}

	if p.cfg.PrivateKey != "" {
		keyBytes, err := os.ReadFile(p.cfg.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("read private key: %w", err)
		}

		var signer ssh.Signer

		if p.cfg.PrivateKeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(p.cfg.PrivateKeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}

		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}

		methods = append(methods, ssh.PublicKeys(signer))
	}

	if p.cfg.Password != "" {
		methods = append(methods, ssh.Password(p.cfg.Password))
	}

	if len(methods) == 0 {
		return nil, errNoAuthMethod
	}

	return methods, nil
}

func (p *pool) hostKeyCallback() (ssh.HostKeyCallback, error) {
	if p.cfg.InsecureHostKey {
		return ssh.InsecureIgnoreHostKey(), nil //nolint:gosec // explicit opt-out, documented in config
	}

	if p.cfg.KnownHosts == "" {
		return nil, errKnownHostsRequired
	}

	callback, err := knownhosts.New(p.cfg.KnownHosts)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts: %w", err)
	}

	return hintKeyTypeMismatch(callback), nil
}

// hintKeyTypeMismatch wraps a knownhosts callback so a key-mismatch failure
// carries a hint toward its most common cause here: known_hosts recording a
// different key type for this host than the one the server offered during
// this handshake — a config problem, not the MITM attack the bare error
// reads like. knownhosts.KeyError.Want is empty when the host has no
// known_hosts entry at all and non-empty when it does but none matched the
// offered key, so that field distinguishes "unrecorded host" from "recorded,
// wrong type" and the hint is only added for the latter. This intentionally
// does not attempt to pin ssh.ClientConfig.HostKeyAlgorithms, which would
// prevent the mismatch outright but needs real parsing of the recorded key
// types and is out of scope here.
func hintKeyTypeMismatch(callback ssh.HostKeyCallback) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := callback(hostname, remote, key)

		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) && len(keyErr.Want) > 0 {
			return fmt.Errorf("%w (the host may have offered a key type not recorded "+
				"in known_hosts for it; add that key type rather than setting insecurehostkey)", err)
		}

		return err
	}
}

// dial establishes one SSH+SFTP connection. Failures during the SSH handshake
// (rejected auth, host key mismatch, protocol mismatch) are wrapped in
// permanentDialError: retrying them with the same Config cannot succeed. Only
// the TCP connect step is treated as possibly transient. Bad local config
// cannot reach here at all — newPool builds p.clientConfig up front and fails
// startup instead.
func (p *pool) dial(ctx context.Context) (*conn, error) {
	addr := net.JoinHostPort(p.cfg.Host, strconv.Itoa(p.cfg.Port))

	netConn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("sftp: dial %s: %w", addr, err)
	}

	// The handshake and subsystem negotiation below share this TCP
	// connection and have no context-aware API of their own — golang.org/
	// x/crypto/ssh never reads ClientConfig.Timeout past the initial dial,
	// and neither it nor github.com/pkg/sftp ever calls SetDeadline
	// themselves. Without a deadline on the raw conn, a host that accepts
	// TCP and then stalls would block this goroutine, and the slot it
	// holds, forever. Cleared once the subsystem is up so normal transfers
	// aren't bound by it.
	if deadline, ok := ctx.Deadline(); ok {
		_ = netConn.SetDeadline(deadline)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(netConn, addr, p.clientConfig)
	if err != nil {
		// ssh.NewClientConn already closes netConn on failure.
		return nil, &permanentDialError{fmt.Errorf("sftp: handshake %s: %w", addr, err)}
	}

	sshClient := ssh.NewClient(sshConn, chans, reqs)

	// A missing sftp subsystem on the server (real misconfiguration, worth
	// failing startup over) and the server rejecting this session because it
	// is already at its concurrent-session cap (plausibly transient) both
	// surface here as the same opaque failure from starting the subsystem;
	// pkg/sftp gives no way to tell them apart. Classifying this as permanent
	// is a deliberate trade-off: it favours fast, clear failure on the common
	// misconfiguration case over retrying the rarer transient one.
	//
	// UseFstat: File.WriteTo (used by readCloser's io.Copy fast path) picks its
	// concurrency by stat'ing the file, and the default stat-by-path fails once
	// GC has unlinked the blob even though this handle, already open, survives
	// the unlink. Fstat operates on the handle instead, so a pull racing GC's
	// removal does not turn into a spurious PathNotFoundError on a read that
	// would otherwise have succeeded.
	sftpClient, err := gosftp.NewClient(sshClient, gosftp.UseFstat(true))
	if err != nil {
		_ = sshClient.Close()

		return nil, &permanentDialError{fmt.Errorf("sftp: start subsystem: %w", err)}
	}

	_ = netConn.SetDeadline(time.Time{})

	newConn := &conn{
		sshClient:  sshClient,
		sftpClient: sftpClient,
		stopKeep:   make(chan struct{}),
	}

	go newConn.keepalive()

	return newConn, nil
}

// keepalive defeats idle-connection timeouts on shared hosts. Once a
// keepalive request fails or hangs, it marks the connection dead and exits:
// the transport is presumed gone, and only checkoutConn/release ever look at
// dead again.
func (c *conn) keepalive() {
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopKeep:
			return
		case <-ticker.C:
			if !c.sendKeepalive() {
				return
			}
		}
	}
}

// keepaliveTimeout bounds how long one keepalive request may block. A closed
// connection fails SendRequest promptly, but a hung one — packets
// black-holed, no RST, the characteristic shared-host failure — blocks
// SendRequest forever with no error. Shorter than keepaliveInterval so a hang
// is caught before the next scheduled request would pile up behind it.
//
// The floor is set by healthy bulk transfers, not by hangs. The reply queues
// behind whatever blob data is already in flight, which x/crypto/ssh bounds at
// channelWindowSize = 2 MiB, so the timeout must exceed 2 MiB / link
// throughput or a slow-but-alive link is torn down mid-blob. 45s tolerates
// ~47 KiB/s; a registry on a link slower than that is unusable anyway.
const keepaliveTimeout = 45 * time.Second

// sendKeepalive issues one keepalive request and reports whether the
// connection is still alive. SendRequest runs in its own goroutine so a hang
// can be timed out rather than blocking this loop forever; on timeout it
// closes sshClient directly, which unblocks every in-flight operation on this
// connection with an error instead of leaving them wedged on a dead socket.
// The result channel is buffered so that goroutine can always deliver its
// outcome and exit, even after this call has already timed out and returned.
func (c *conn) sendKeepalive() bool {
	result := make(chan error, 1)

	go func() {
		_, _, err := c.sshClient.SendRequest("keepalive@openssh.com", true, nil)
		result <- err
	}()

	select {
	case err := <-result:
		if err != nil {
			c.dead.Store(true)

			return false
		}

		return true
	case <-time.After(keepaliveTimeout):
		c.dead.Store(true)
		_ = c.sshClient.Close()

		return false
	}
}

// close tears down the transport. sshClient is closed first: sftp.Client.Close
// waits for its receive goroutine to exit, which is blocked reading the SSH
// channel, and only closing the SSH connection first delivers that goroutine
// an immediate read error instead of a network round trip. Safe because every
// file handle is explicitly closed before release, and SFTP writes are
// per-packet acknowledged.
func (c *conn) close() {
	close(c.stopKeep)
	_ = c.sshClient.Close()
	_ = c.sftpClient.Close()
}

// isConnectionError reports whether the error means the connection is unusable
// and must be evicted rather than returned to the pool. Never treat these as
// "not found" — see errors.go.
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, gosftp.ErrSSHFxConnectionLost) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
		return true
	}

	var netErr net.Error

	return errors.As(err, &netErr)
}

// acquire checks out a connection, blocking until a slot frees up, ctx is
// cancelled, or Config.IOTimeout elapses — whichever comes first. On
// success the caller must eventually pass the returned connection to
// release exactly once — including callers outside withClient, such as a
// later task's streaming Reader/Writer — or the slot leaks and the pool
// permanently shrinks. On error, no slot is held; there is nothing for the
// caller to clean up.
func (p *pool) acquire(ctx context.Context) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.IOTimeout)
	defer cancel()

	if err := p.acquireSlot(ctx); err != nil {
		return nil, err
	}

	p.mutex.Lock()
	closed := p.closed
	p.mutex.Unlock()

	if closed {
		p.releaseSlot()

		return nil, errPoolClosed
	}

	pooled, err := p.checkoutConn(ctx)
	if err != nil {
		p.releaseSlot()

		return nil, err
	}

	return pooled, nil
}

// acquireSlot blocks until fewer than cfg.MaxThreads connections are checked
// out, or ctx is done. This is the hard cap on concurrent connections:
// shared hosts that run this driver cap concurrent SFTP sessions, and
// exceeding that cap fails real operations.
func (p *pool) acquireSlot(ctx context.Context) error {
	select {
	case <-p.slots:
		return nil
	case <-ctx.Done():
		return errAcquireTimeout
	}
}

func (p *pool) releaseSlot() {
	p.slots <- struct{}{}
}

// checkoutConn reuses a live idle connection if one is available, otherwise
// dials a new one. It discards any idle connection keepalive has marked
// dead rather than handing it out. The caller must already hold a slot.
func (p *pool) checkoutConn(ctx context.Context) (*conn, error) {
	for {
		select {
		case pooled := <-p.idle:
			if pooled.dead.Load() {
				pooled.close()

				continue
			}

			pooled.released.Store(false)

			return pooled, nil
		default:
		}

		return p.dialWithBackoff(ctx)
	}
}

// dialWithBackoff retries transient dial failures with jittered exponential
// backoff, bounded by ctx throughout — including the sleeps between
// attempts. It gives up immediately on a permanentDialError since retrying
// local config or a rejected handshake cannot change the outcome.
func (p *pool) dialWithBackoff(ctx context.Context) (*conn, error) {
	var lastErr error

	delay := baseReconnectDelay

	for attempt := range dialAttempts {
		dialed, err := p.dial(ctx)
		if err == nil {
			return dialed, nil
		}

		lastErr = err

		var permErr *permanentDialError
		if errors.As(err, &permErr) {
			break
		}

		if attempt == dialAttempts-1 {
			break
		}

		jitter := time.Duration(rand.Int64N(int64(delay))) //nolint:gosec // jitter, not security

		select {
		case <-ctx.Done():
			return nil, lastErr
		case <-time.After(delay + jitter):
		}

		delay *= 2
		if delay > maxReconnectDelay {
			delay = maxReconnectDelay
		}
	}

	return nil, lastErr
}

// release returns pooled's slot to the pool, either by making the
// connection available for reuse or by closing it if it is no longer
// usable. Must be called exactly once for every connection acquire
// returns — calling it again for the same checkout is a safe no-op, not a
// double free. Streaming callers ending a normal read or write must pass
// nil for opErr: forwarding io.EOF for a clean end-of-stream would be
// misread as a dead connection.
func (p *pool) release(pooled *conn, opErr error) {
	if !pooled.released.CompareAndSwap(false, true) {
		return
	}

	defer p.releaseSlot()

	if isConnectionError(opErr) || pooled.dead.Load() {
		pooled.close()

		return
	}

	// Decide pooled's fate under the lock — that's what keeps this
	// race-free against Close — but close it, if that's the verdict, after
	// unlocking. conn.close still does socket teardown and waits for the
	// SFTP client's receive goroutine to exit; holding p.mutex through that
	// would stall every concurrent acquire, release, and hasExtension behind
	// one connection's teardown for no reason.
	p.mutex.Lock()

	doClose := p.closed

	if !doClose {
		select {
		case p.idle <- pooled:
		default:
			doClose = true
		}
	}

	p.mutex.Unlock()

	if doClose {
		pooled.close()
	}
}

// withClient runs operation against a pooled client, evicting the
// connection if the operation revealed it to be dead. release always runs,
// even if operation panics, so a panicking driver method cannot leak a
// slot.
func (p *pool) withClient(ctx context.Context, operation func(*gosftp.Client) error) error {
	pooled, err := p.acquire(ctx)
	if err != nil {
		return err
	}

	var opErr error

	defer func() { p.release(pooled, opErr) }()

	opErr = operation(pooled.sftpClient)

	return opErr
}

// Close marks the pool closed under the same lock release uses to decide a
// connection's fate. That shared critical section is what makes this
// race-free against a connection acquired directly (outside withClient)
// and released later: if release runs first, the connection lands in idle
// before this drain sees it; if Close runs first, release observes closed
// and closes the connection itself instead of parking it somewhere nothing
// will ever drain again.
//
// Close is currently unreachable in production: neither distribution's
// StorageDriver interface nor zot's storageTypes.Driver interface exposes a
// Close method, and nothing in zot's storage wiring calls it. It exists for
// tests and a future caller; do not over-weight this path as evidence of how
// the driver actually gets torn down today.
//
// Close returning does not guarantee every socket is gone, though: an
// acquire that already passed its closed-check can still be dialing when
// Close finishes, and checkoutConn does not consult p.closed. That
// connection is not leaked — its eventual release observes closed and
// closes it — but it can briefly outlive this call.
func (p *pool) Close() error {
	p.mutex.Lock()

	if p.closed {
		p.mutex.Unlock()

		return nil
	}

	p.closed = true

	var toClose []*conn

drain:
	for {
		select {
		case pooled := <-p.idle:
			toClose = append(toClose, pooled)
		default:
			break drain
		}
	}

	p.mutex.Unlock()

	// Closed outside the lock for the same reason release() does: holding
	// p.mutex through up to MaxThreads teardowns serially would stall every
	// concurrent acquire, release, and hasExtension behind this call.
	for _, pooled := range toClose {
		pooled.close()
	}

	return nil
}
