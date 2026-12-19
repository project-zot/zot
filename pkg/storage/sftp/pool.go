package sftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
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
	dialAttempts       = 5
)

var (
	errNoAuthMethod       = errors.New("sftp: no authentication method configured")
	errKnownHostsRequired = errors.New("sftp: knownhosts is required unless insecurehostkey is set")
	errPoolClosed         = errors.New("sftp: pool is closed")

	// errAcquireTimeout means every slot was busy, not that a path was missing.
	// Callers must not map it through the not-found translation in errors.go.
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

// permanentDialError marks a dial failure retrying cannot fix, such as a
// rejected handshake. dialWithBackoff gives up as soon as it sees one.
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

	// dead is set once the connection is gone, by watchSession when the SFTP
	// session ends and by keepalive when the transport fails or hangs; a
	// connection can die between operations with nothing else around to notice.
	dead atomic.Bool

	// released makes a second release for the same checkout a no-op.
	released atomic.Bool
}

type pool struct {
	cfg Config

	// Built once so dialWithBackoff does not re-read the private key and
	// known_hosts on every attempt. A rotated host key needs a restart.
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

	// Dial eagerly so config errors surface at startup, not on the first
	// push. Bounded by IOTimeout so a silent host cannot hang startup.
	probeCtx, cancel := context.WithTimeout(context.Background(), cfg.IOTimeout)
	defer cancel()

	probe, err := newPool.dialWithBackoff(probeCtx)
	if err != nil {
		return nil, err
	}

	newPool.recordExtensions(probe)
	newPool.idle <- probe

	return newPool, nil
}

// recordExtensions caches which optional server extensions are available so
// per-call probing is unnecessary. newPool calls it before the pool is shared,
// and the map is read-only afterwards, so it needs no lock.
func (p *pool) recordExtensions(probeConn *conn) {
	p.extensions = map[string]bool{}

	for _, name := range []string{posixRenameExtension, fsyncExtension} {
		value, ok := probeConn.sftpClient.HasExtension(name)
		p.extensions[name] = ok && value == "1"
	}
}

// hasExtension reports whether the server advertised name. A name outside
// recordExtensions' probe list always answers false, which is not evidence
// the server lacks it.
func (p *pool) hasExtension(name string) bool {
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

// hintKeyTypeMismatch points a key mismatch at its usual cause, known_hosts
// holding a different key type than the server offered, rather than the MITM
// attack the bare error reads like. KeyError.Want is non-empty only when the
// host is recorded but no key matched. If one of those keys has the offered
// type, the key itself changed, which is what a MITM attack looks like, so
// that case gets no hint inviting the operator to add the new key.
func hintKeyTypeMismatch(callback ssh.HostKeyCallback) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := callback(hostname, remote, key)

		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) && len(keyErr.Want) > 0 && !recordsKeyType(keyErr.Want, key) {
			return fmt.Errorf("%w (the host may have offered a key type not recorded "+
				"in known_hosts for it; add that key type rather than setting insecurehostkey)", err)
		}

		return err
	}
}

func recordsKeyType(known []knownhosts.KnownKey, offered ssh.PublicKey) bool {
	return offered != nil && slices.ContainsFunc(known, func(knownKey knownhosts.KnownKey) bool {
		return knownKey.Key.Type() == offered.Type()
	})
}

// dial establishes one SSH+SFTP connection. Transport failures are transient,
// including a reset or EOF mid-handshake from a host shedding load (sshd's
// MaxStartups); a rejected handshake (auth, host key) cannot succeed on a
// retry with the same Config, so it is wrapped in permanentDialError.
func (p *pool) dial(ctx context.Context) (*conn, error) {
	addr := net.JoinHostPort(p.cfg.Host, strconv.Itoa(p.cfg.Port))

	netConn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("sftp: dial %s: %w", addr, err)
	}

	// Neither x/crypto/ssh nor pkg/sftp sets a deadline of its own past the
	// initial dial, so a host that accepts TCP and then stalls would block
	// this goroutine forever. Cleared once the subsystem is up.
	if deadline, ok := ctx.Deadline(); ok {
		_ = netConn.SetDeadline(deadline)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(netConn, addr, p.clientConfig)
	if err != nil {
		// ssh.NewClientConn already closes netConn on failure.
		err = fmt.Errorf("sftp: handshake %s: %w", addr, err)
		if isConnectionError(err) {
			return nil, err
		}

		return nil, &permanentDialError{err}
	}

	sshClient := ssh.NewClient(sshConn, chans, reqs)

	// A missing subsystem and a session-cap rejection are indistinguishable
	// here, so both count as permanent: fast failure on the common
	// misconfiguration beats retrying the rare transient case.
	//
	// UseFstat because File.WriteTo picks its concurrency by stat'ing, and
	// stat-by-path fails once GC unlinks a blob this handle still holds open.
	// UseConcurrentWrites so a write larger than one packet is pipelined
	// instead of waiting a round trip per 32 KiB; fileWriter trims the holes
	// a failed concurrent write can leave.
	sftpClient, err := gosftp.NewClient(sshClient, gosftp.UseFstat(true), gosftp.UseConcurrentWrites(true))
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
	go newConn.watchSession()

	return newConn, nil
}

// watchSession marks the connection dead as soon as its SFTP session ends,
// such as a server closing it while idle. keepalive would notice only at its
// next tick, or never if the server closed just the session channel and left
// the SSH transport up, and until then checkoutConn would hand the connection
// out to fail the next operation.
func (c *conn) watchSession() {
	_ = c.sftpClient.Wait()
	c.dead.Store(true)
}

// keepalive defeats idle-connection timeouts on shared hosts. A failed or
// hung request marks the connection dead and ends the loop.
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

// keepaliveTimeout catches a hung transport, which blocks SendRequest forever
// with no error. The floor is set by healthy transfers, not hangs: the reply
// queues behind up to channelWindowSize (2 MiB) of in-flight blob data, so 45s
// tolerates ~47 KiB/s. Must stay under keepaliveInterval so probes cannot pile
// up.
const keepaliveTimeout = 45 * time.Second

// sendKeepalive reports whether the connection is still alive. The request
// runs in its own goroutine so a hang can be timed out; closing sshClient on
// timeout unblocks every in-flight operation with an error. result is buffered
// so that goroutine can always exit.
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

// close tears down the transport, sshClient first: sftp.Client.Close waits on
// a receive goroutine blocked reading the SSH channel, which only closing the
// SSH connection unblocks immediately.
func (c *conn) close() {
	close(c.stopKeep)
	_ = c.sshClient.Close()
	_ = c.sftpClient.Close()
}

// isConnectionError reports whether the connection must be evicted rather than
// returned to the pool. Never treat these as "not found", see errors.go.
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
// cancelled, or IOTimeout elapses. On success the caller must pass the
// connection to release exactly once or the pool permanently shrinks. On
// error no slot is held.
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

// acquireSlot is the hard cap on concurrent connections. Shared hosts cap
// concurrent SFTP sessions, and exceeding that cap fails real operations.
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

// checkoutConn reuses a live idle connection or dials a new one, discarding
// any marked dead. The caller must already hold a slot.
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
// backoff, bounded by ctx including the sleeps between attempts.
func (p *pool) dialWithBackoff(ctx context.Context) (*conn, error) {
	var lastErr error

	delay := baseReconnectDelay

	for attempt := range dialAttempts {
		dialed, err := p.dial(ctx)
		if err == nil {
			return dialed, nil
		}

		lastErr = err

		if _, ok := errors.AsType[*permanentDialError](err); ok {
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

// release returns pooled's slot, parking the connection for reuse or closing
// it if it is no longer usable. Streaming callers ending a normal read or
// write must pass nil for opErr: a forwarded io.EOF would be misread as a
// dead connection.
func (p *pool) release(pooled *conn, opErr error) {
	if !pooled.released.CompareAndSwap(false, true) {
		return
	}

	defer p.releaseSlot()

	if isConnectionError(opErr) || pooled.dead.Load() {
		pooled.close()

		return
	}

	// Decide pooled's fate under the lock, which is what keeps this race-free
	// against Close, but close it after unlocking: teardown blocks on the
	// receive goroutine and would stall every concurrent acquire.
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

// withClient runs operation against a pooled client, evicting the connection
// if it turns out to be dead. release runs even if operation panics.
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

// Close marks the pool closed under the same lock release uses, so a
// connection released after this call gets closed rather than parked where
// nothing will drain it. A dial already in flight can still outlive the call;
// its release closes it. No interface zot implements exposes Close, so this
// runs only in tests today.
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

	// Outside the lock for the same reason release does: serial teardowns
	// would stall every concurrent acquire behind this call.
	for _, pooled := range toClose {
		pooled.close()
	}

	return nil
}
