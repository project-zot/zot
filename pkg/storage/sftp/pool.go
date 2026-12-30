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

	// maxStreamsPerConn caps stream leases per connection: open handles per
	// SFTP session (AWS Transfer allows 100) and read-ahead memory, since
	// File.WriteTo buffers up to 64 x 32 KiB per stream, matching the
	// connection's 2 MiB SSH window, so more streams would add no throughput.
	maxStreamsPerConn = 16

	// growDialTimeout bounds the one extra dial an acquire makes when a usable
	// connection already exists, so that caller waits at most this long.
	growDialTimeout = 5 * time.Second

	// growCooldown stops every acquire paying growDialTimeout against a host
	// that refuses more connections. Recovery dials are never cooled down.
	growCooldown = maxReconnectDelay

	// streamWaitTimeout bounds how long a stream waits at the stream cap.
	// imagestore holds its store lock across Reader, so a long wait there
	// would queue manifest writes, and the reads behind them, for iotimeout.
	streamWaitTimeout = 5 * time.Second
)

var (
	errNoAuthMethod       = errors.New("sftp: no authentication method configured")
	errKnownHostsRequired = errors.New("sftp: knownhosts is required unless insecurehostkey is set")
	errPoolClosed         = errors.New("sftp: pool is closed")

	// errConnClosedEarly means a connection died between its dial and its
	// first use, which acquire treats as a failed dial.
	errConnClosedEarly = errors.New("sftp: connection closed right after it was established")

	// errAcquireTimeout means no connection was free, not that a path was missing.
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

// conn pairs an SFTP client with the SSH connection carrying it. Any number of
// leases share one conn: pkg/sftp's Client is safe for concurrent use, and
// each request has its own reply channel, so a stalled stream cannot hold up
// other requests on the session.
type conn struct {
	sshClient  *ssh.Client
	sftpClient *gosftp.Client
	stopKeep   chan struct{}
	pool       *pool

	// dead is set by markDead, the one path every death goes through.
	dead      atomic.Bool
	closeOnce sync.Once

	// refs counts this conn's unreleased leases and streams the stream leases
	// among them. Both are guarded by pool.mutex.
	refs    int
	streams int
}

// lease is one acquire's claim on a shared conn. A stream lease backs a
// Reader or Writer handed to imagestore and may last as long as an HTTP
// request; a short one lasts one driver call.
type lease struct {
	conn     *conn
	stream   bool
	released atomic.Bool
}

func (l *lease) client() *gosftp.Client {
	return l.conn.sftpClient
}

type pool struct {
	cfg Config

	// Built once so dialWithBackoff does not re-read the private key and
	// known_hosts on every attempt. A rotated host key needs a restart.
	clientConfig *ssh.ClientConfig
	extensions   map[string]bool

	mutex sync.Mutex

	// conns holds live connections only: markDead removes a conn at once,
	// whatever its refs, so a dead conn never counts against MaxThreads.
	conns []*conn

	// dialing counts dials in flight, reserved against MaxThreads.
	dialing int

	// leases counts every unreleased lease, including those on removed conns.
	leases int

	noGrowUntil time.Time

	// replaceErr is the last failed recovery dial's error; replaceGen moves on
	// each, telling acquires parked behind that dial to return it.
	replaceErr error
	replaceGen uint64

	// changed is closed and replaced on every state change acquire waits on;
	// parked counts the acquires waiting on it.
	changed chan struct{}
	parked  int
	closed  bool

	// Fields, not constants, so tests can shrink them.
	maxStreams int
	streamWait time.Duration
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
		cfg:        cfg,
		changed:    make(chan struct{}),
		maxStreams: maxStreamsPerConn,
		streamWait: streamWaitTimeout,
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

	newPool.mutex.Lock()
	added := newPool.addConn(probe)
	newPool.mutex.Unlock()

	if !added {
		probe.close()

		return nil, errConnClosedEarly
	}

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
		pool:       p,
	}

	go newConn.keepalive()
	go newConn.watchSession()

	return newConn, nil
}

// watchSession marks the connection dead as soon as its SFTP session ends,
// such as a server closing it while idle, rather than at keepalive's next
// tick, or never if only the session channel closed and the transport stayed
// up.
func (c *conn) watchSession() {
	_ = c.sftpClient.Wait()
	c.markDead()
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
				c.markDead()

				return
			}
		}
	}
}

// keepaliveTimeout catches a hung transport, which blocks SendRequest forever
// with no error. The floor is set by healthy transfers, not hangs: the reply
// queues behind up to channelWindowSize (2 MiB) of in-flight data, however
// many leases share the connection, so 45s tolerates ~47 KiB/s. Must stay
// under keepaliveInterval so probes cannot pile up.
const keepaliveTimeout = 45 * time.Second

// sendKeepalive reports whether the connection is still alive. The request
// runs in its own goroutine so a hang can be timed out; result is buffered so
// that goroutine can always exit.
func (c *conn) sendKeepalive() bool {
	result := make(chan error, 1)

	go func() {
		_, _, err := c.sshClient.SendRequest("keepalive@openssh.com", true, nil)
		result <- err
	}()

	select {
	case err := <-result:
		return err == nil
	case <-time.After(keepaliveTimeout):
		return false
	}
}

// markDead is the single path for a connection's death, from watchSession,
// keepalive or release. Closing the transport first, a plain non-blocking
// net.Conn close, fails every lease's in-flight requests at once and frees
// the server's session before a replacement is dialed. The rest of close
// blocks on pkg/sftp's receive goroutine, so it runs after unlocking.
func (c *conn) markDead() {
	c.dead.Store(true)
	_ = c.sshClient.Close()

	c.pool.mutex.Lock()
	c.pool.removeConn(c)
	c.pool.broadcast()
	c.pool.mutex.Unlock()

	c.close()
}

// close tears down the transport, sshClient first: sftp.Client.Close waits on
// a receive goroutine blocked reading the SSH channel, which only closing the
// SSH connection unblocks immediately. Reachable from several paths, so once.
func (c *conn) close() {
	c.closeOnce.Do(func() {
		close(c.stopKeep)
		_ = c.sshClient.Close()
		_ = c.sftpClient.Close()
	})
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

// acquire leases a connection, sharing one when no dial is due. It waits
// only for a stream at the stream cap (at most streamWait), or while another
// acquire redials after every connection died, and is bounded by IOTimeout.
// It also blocks for up to growDialTimeout while it dials an extra connection,
// which it does whenever the least-loaded one is busy and there is room.
// Each acquire dials at most once. On success the caller must pass the lease
// to release exactly once; on error nothing is held.
func (p *pool) acquire(ctx context.Context, stream bool) (*lease, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.IOTimeout)
	defer cancel()

	var (
		dialErr        error
		parkedOnRedial bool
		parkedGen      uint64
		streamTimer    *time.Timer
	)

	defer func() {
		if streamTimer != nil {
			streamTimer.Stop()
		}
	}()

	for {
		// After a failed growth dial, one more pass may still share a live
		// connection even if that dial spent the rest of ctx.
		if ctx.Err() != nil && dialErr == nil {
			return nil, errAcquireTimeout
		}

		p.mutex.Lock()

		if p.closed {
			p.mutex.Unlock()

			return nil, errPoolClosed
		}

		best := p.leastLoaded(stream)

		var replacement, grow bool

		if len(p.conns) == 0 {
			switch {
			case dialErr != nil:
				p.mutex.Unlock()

				return nil, dialErr
			case parkedOnRedial && p.replaceGen != parkedGen && p.dialing == 0:
				err := p.replaceErr
				p.mutex.Unlock()

				return nil, err
			case p.dialing > 0:
				// Another acquire is redialing; its outcome wakes us.
				if !parkedOnRedial {
					parkedOnRedial, parkedGen = true, p.replaceGen
				}

				if err := p.park(ctx, nil); err != nil {
					return nil, err
				}

				continue
			default:
				replacement = true
			}
		} else {
			room := uint64(len(p.conns) + p.dialing) //nolint:gosec // sum of two non-negative counts
			grow = dialErr == nil &&
				room < p.cfg.MaxThreads &&
				!time.Now().Before(p.noGrowUntil) &&
				(best == nil || best.refs > 0)
		}

		if replacement || grow {
			acquired, retry, err := p.dialAndLease(ctx, stream, replacement)
			if !retry {
				return acquired, err
			}

			dialErr = err

			continue
		}

		if best != nil {
			acquired := p.take(best, stream)
			p.mutex.Unlock()

			return acquired, nil
		}

		// Every live connection is at the stream cap, or dying.
		if stream && streamTimer == nil {
			streamTimer = time.NewTimer(p.streamWait)
		}

		var streamDeadline <-chan time.Time
		if streamTimer != nil {
			streamDeadline = streamTimer.C
		}

		if err := p.park(ctx, streamDeadline); err != nil {
			return nil, err
		}
	}
}

// dialAndLease dials with a reservation counted against MaxThreads, entered
// with p.mutex held and returning with it released. A recovery dial
// (replacement) retries with backoff and is never cooled down; a growth dial
// is one attempt under growDialTimeout, since the caller could share instead.
// retry reports a failed growth dial, after which the caller shares or waits.
func (p *pool) dialAndLease(ctx context.Context, stream, replacement bool) (*lease, bool, error) {
	dialed, err := p.dialReserved(ctx, replacement)

	// dialReserved re-took the lock: everything below is one critical section,
	// so no other acquire can see the reservation gone before the conn lands.
	if err == nil && p.closed {
		p.mutex.Unlock()
		dialed.close()

		return nil, false, errPoolClosed
	}

	if err == nil && p.addConn(dialed) {
		acquired := p.take(dialed, stream)
		p.mutex.Unlock()

		return acquired, false, nil
	}

	var refused *conn
	if err == nil {
		refused, err = dialed, errConnClosedEarly
	}

	// A caller's own cancellation says nothing about the host: parked acquires
	// then redial themselves, and growth is not cooled down.
	callerCancelled := errors.Is(ctx.Err(), context.Canceled)

	switch {
	case replacement && !callerCancelled:
		p.replaceErr = err
		p.replaceGen++
	case !replacement && !callerCancelled:
		p.noGrowUntil = time.Now().Add(growCooldown)
	}

	p.mutex.Unlock()

	if refused != nil {
		refused.close()
	}

	return nil, !replacement, err
}

// dialReserved is entered and returns with p.mutex held, releasing it for
// the dial itself. The deferred undo runs only if the dial panics.
func (p *pool) dialReserved(ctx context.Context, replacement bool) (*conn, error) {
	p.dialing++
	p.mutex.Unlock()

	reserved := true

	defer func() {
		if reserved {
			p.mutex.Lock()
			p.dialing--
			p.broadcast()
			p.mutex.Unlock()
		}
	}()

	var (
		dialed *conn
		err    error
	)

	if replacement {
		dialed, err = p.dialWithBackoff(ctx)
	} else {
		growCtx, cancel := context.WithTimeout(ctx, growDialTimeout)
		dialed, err = p.dial(growCtx)

		cancel()
	}

	p.mutex.Lock()

	reserved = false
	p.dialing--
	p.broadcast()

	return dialed, err
}

// park is entered with p.mutex held and returns with it released. It waits
// for the next state change, or fails on ctx or deadline.
func (p *pool) park(ctx context.Context, deadline <-chan time.Time) error {
	changed := p.changed
	p.parked++
	p.mutex.Unlock()

	var err error

	select {
	case <-changed:
	case <-ctx.Done():
		err = errAcquireTimeout
	case <-deadline:
		err = errAcquireTimeout
	}

	p.mutex.Lock()
	p.parked--
	p.mutex.Unlock()

	return err
}

// leastLoaded returns the live conn with the fewest leases that can take
// another lease of this kind, or nil. Caller holds p.mutex.
func (p *pool) leastLoaded(stream bool) *conn {
	var best *conn

	for _, candidate := range p.conns {
		if candidate.dead.Load() || (stream && candidate.streams >= p.maxStreams) {
			continue
		}

		if best == nil || candidate.refs < best.refs {
			best = candidate
		}
	}

	return best
}

// take records a new lease on target. Caller holds p.mutex.
func (p *pool) take(target *conn, stream bool) *lease {
	target.refs++
	p.leases++

	if stream {
		target.streams++
	}

	return &lease{conn: target, stream: stream}
}

// addConn appends a freshly dialed conn unless it already died, which
// markDead records before taking the lock, so checking here leaves no gap.
// The caller holds p.mutex and closes a refused conn after unlocking.
func (p *pool) addConn(dialed *conn) bool {
	if dialed.dead.Load() {
		return false
	}

	p.conns = append(p.conns, dialed)
	p.broadcast()

	return true
}

// removeConn drops target from conns, reporting whether it was there.
// Caller holds p.mutex.
func (p *pool) removeConn(target *conn) bool {
	index := slices.Index(p.conns, target)
	if index < 0 {
		return false
	}

	p.conns = slices.Delete(p.conns, index, index+1)

	return true
}

// broadcast wakes every acquire waiting on a state change. Caller holds
// p.mutex.
func (p *pool) broadcast() {
	close(p.changed)
	p.changed = make(chan struct{})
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

// release ends a lease. A connection error kills the conn first, so it is
// never briefly the least-loaded choice. Streaming callers ending a normal
// read or write must pass nil for opErr: a forwarded io.EOF would be misread
// as a dead connection, and now ends every lease sharing it.
func (p *pool) release(held *lease, opErr error) {
	if !held.released.CompareAndSwap(false, true) {
		return
	}

	if isConnectionError(opErr) {
		held.conn.markDead()
	}

	p.mutex.Lock()

	held.conn.refs--
	p.leases--

	if held.stream {
		held.conn.streams--
	}

	var toClose *conn
	if p.closed && held.conn.refs == 0 && p.removeConn(held.conn) {
		toClose = held.conn
	}

	p.broadcast()
	p.mutex.Unlock()

	// Outside the lock: teardown blocks on pkg/sftp's receive goroutine.
	if toClose != nil {
		toClose.close()
	}
}

// withClient runs operation on a short lease, evicting the connection if it
// turns out to be dead. release runs even if operation panics.
func (p *pool) withClient(ctx context.Context, operation func(*gosftp.Client) error) error {
	held, err := p.acquire(ctx, false)
	if err != nil {
		return err
	}

	var opErr error

	defer func() { p.release(held, opErr) }()

	opErr = operation(held.client())

	return opErr
}

// Close closes every idle connection and wakes waiting acquires, which then
// fail with errPoolClosed. A leased connection closes on its last release,
// and a dial completing afterwards is closed by acquire. No interface zot
// implements exposes Close, so this runs only in tests today.
func (p *pool) Close() error {
	p.mutex.Lock()

	if p.closed {
		p.mutex.Unlock()

		return nil
	}

	p.closed = true

	var toClose []*conn

	p.conns = slices.DeleteFunc(p.conns, func(candidate *conn) bool {
		if candidate.refs == 0 {
			toClose = append(toClose, candidate)

			return true
		}

		return false
	})

	p.broadcast()
	p.mutex.Unlock()

	// Outside the lock for the same reason release does.
	for _, idle := range toClose {
		idle.close()
	}

	return nil
}
