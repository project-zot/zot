package sftp

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	gosftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	defaultPort        = 22
	defaultMaxThreads  = uint64(8)
	defaultIOTimeout   = 60 * time.Second
	keepaliveInterval  = 30 * time.Second
	dialTimeout        = 30 * time.Second
	maxReconnectDelay  = 30 * time.Second
	baseReconnectDelay = 250 * time.Millisecond
)

var (
	errNoAuthMethod       = errors.New("sftp: no authentication method configured")
	errKnownHostsRequired = errors.New("sftp: knownhosts is required unless insecurehostkey is set")
	errPoolClosed         = errors.New("sftp: pool is closed")

	// errAcquireTimeout is a plain driver error, not a not-found signal: it
	// means every connection slot was busy for the whole IOTimeout window,
	// not that a remote path was missing. Callers must not map it through
	// the not-found translation in errors.go.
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

// conn pairs an SFTP client with the SSH connection carrying it, so a single
// failure evicts exactly one connection rather than a shared transport.
type conn struct {
	sshClient  *ssh.Client
	sftpClient *gosftp.Client
	stopKeep   chan struct{}
}

type pool struct {
	cfg        Config
	idle       chan *conn
	slots      chan struct{}
	mutex      sync.Mutex
	extensions map[string]bool
	closed     bool
	inFlight   sync.WaitGroup
}

func splitHostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, defaultPort
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return host, defaultPort
	}

	return host, port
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

	// Dial once eagerly so configuration errors surface at startup rather than
	// on the first push.
	probe, err := newPool.dial()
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

	for _, name := range []string{"posix-rename@openssh.com", "fsync@openssh.com", "hardlink@openssh.com"} {
		_, ok := probeConn.sftpClient.HasExtension(name)
		p.extensions[name] = ok
	}
}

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

	return callback, nil
}

func (p *pool) dial() (*conn, error) {
	methods, err := p.authMethods()
	if err != nil {
		return nil, err
	}

	callback, err := p.hostKeyCallback()
	if err != nil {
		return nil, err
	}

	clientConfig := &ssh.ClientConfig{
		User:            p.cfg.Username,
		Auth:            methods,
		HostKeyCallback: callback,
		Timeout:         dialTimeout,
	}

	addr := net.JoinHostPort(p.cfg.Host, strconv.Itoa(p.cfg.Port))

	sshClient, err := ssh.Dial("tcp", addr, clientConfig)
	if err != nil {
		return nil, fmt.Errorf("sftp: dial %s: %w", addr, err)
	}

	sftpClient, err := gosftp.NewClient(sshClient)
	if err != nil {
		_ = sshClient.Close()

		return nil, fmt.Errorf("sftp: start subsystem: %w", err)
	}

	newConn := &conn{
		sshClient:  sshClient,
		sftpClient: sftpClient,
		stopKeep:   make(chan struct{}),
	}

	go newConn.keepalive()

	return newConn, nil
}

// keepalive defeats idle-connection timeouts on shared hosts.
func (c *conn) keepalive() {
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopKeep:
			return
		case <-ticker.C:
			if _, _, err := c.sshClient.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				return
			}
		}
	}
}

func (c *conn) close() {
	close(c.stopKeep)
	_ = c.sftpClient.Close()
	_ = c.sshClient.Close()
}

// isConnectionError reports whether the error means the connection is unusable
// and must be evicted rather than returned to the pool. Never treat these as
// "not found" — see errors.go.
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, gosftp.ErrSSHFxConnectionLost) || errors.Is(err, net.ErrClosed) {
		return true
	}

	var netErr net.Error

	return errors.As(err, &netErr)
}

// acquire checks out a connection, blocking until a slot frees up or
// Config.IOTimeout elapses. On success the caller must eventually pass the
// returned connection to release exactly once — including callers outside
// withClient, such as a later task's streaming Reader/Writer — or the slot
// leaks and the pool permanently shrinks. On error, no slot is held; there
// is nothing for the caller to clean up.
func (p *pool) acquire() (*conn, error) {
	if err := p.acquireSlot(); err != nil {
		return nil, err
	}

	pooled, err := p.checkoutConn()
	if err != nil {
		p.releaseSlot()

		return nil, err
	}

	return pooled, nil
}

// acquireSlot blocks until fewer than cfg.MaxThreads connections are checked
// out, or returns errAcquireTimeout once cfg.IOTimeout elapses. This is the
// hard cap on concurrent connections: shared hosts that run this driver cap
// concurrent SFTP sessions, and exceeding that cap fails real operations.
func (p *pool) acquireSlot() error {
	timer := time.NewTimer(p.cfg.IOTimeout)
	defer timer.Stop()

	select {
	case <-p.slots:
		return nil
	case <-timer.C:
		return errAcquireTimeout
	}
}

func (p *pool) releaseSlot() {
	p.slots <- struct{}{}
}

// checkoutConn reuses an idle connection if one is available, otherwise
// dials a new one. The caller must already hold a slot.
func (p *pool) checkoutConn() (*conn, error) {
	select {
	case pooled := <-p.idle:
		return pooled, nil
	default:
	}

	return p.dialWithBackoff()
}

func (p *pool) dialWithBackoff() (*conn, error) {
	var lastErr error

	delay := baseReconnectDelay

	for attempt := range 5 {
		dialed, err := p.dial()
		if err == nil {
			return dialed, nil
		}

		lastErr = err

		if attempt == 4 {
			break
		}

		jitter := time.Duration(rand.Int64N(int64(delay))) //nolint:gosec // jitter, not security
		time.Sleep(delay + jitter)

		delay *= 2
		if delay > maxReconnectDelay {
			delay = maxReconnectDelay
		}
	}

	return nil, lastErr
}

// release returns pooled's slot to the pool, either by making the
// connection available for reuse or by closing it if opErr shows it's no
// longer usable. Must be called exactly once for every connection acquire
// returns.
func (p *pool) release(pooled *conn, opErr error) {
	defer p.releaseSlot()

	if isConnectionError(opErr) {
		pooled.close()

		return
	}

	select {
	case p.idle <- pooled:
	default:
		pooled.close()
	}
}

// withClient runs operation against a pooled client, evicting the connection
// if the operation revealed it to be dead.
func (p *pool) withClient(operation func(*gosftp.Client) error) error {
	p.mutex.Lock()

	if p.closed {
		p.mutex.Unlock()

		return errPoolClosed
	}

	p.inFlight.Add(1)
	p.mutex.Unlock()

	defer p.inFlight.Done()

	pooled, err := p.acquire()
	if err != nil {
		return err
	}

	opErr := operation(pooled.sftpClient)

	p.release(pooled, opErr)

	return opErr
}

// Close marks the pool closed, waits for in-flight withClient calls to finish
// releasing their connections, then closes every idle connection. Waiting
// before draining matters: without it, a release from an in-flight call could
// land in p.idle after the drain loop exits, leaking that connection and its
// keepalive goroutine forever. A call blocked in acquireSlot is already
// counted in inFlight, so this wait is bounded by cfg.IOTimeout rather than
// risking a permanent deadlock against the slot semaphore.
func (p *pool) Close() error {
	p.mutex.Lock()

	if p.closed {
		p.mutex.Unlock()

		return nil
	}

	p.closed = true
	p.mutex.Unlock()

	p.inFlight.Wait()

	for {
		select {
		case pooled := <-p.idle:
			pooled.close()
		default:
			return nil
		}
	}
}
