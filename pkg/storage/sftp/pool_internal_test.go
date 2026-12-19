package sftp

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"path"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	gosftp "github.com/pkg/sftp"
	. "github.com/smartystreets/goconvey/convey"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"zotregistry.dev/zot/v2/pkg/test/sftpd"
)

// splitHostPort splits a "host:port" listener address into the two fields
// Config keeps separately, defaulting the port when the address has none.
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

func testConfig(server *sftpd.Server) Config {
	host, port := splitHostPort(server.Addr)

	return Config{
		Host:            host,
		Port:            port,
		Username:        server.Username,
		Password:        server.Password,
		InsecureHostKey: true,
		MaxThreads:      2,
		IOTimeout:       10 * time.Second,
	}
}

func TestPoolReusesAndRecovers(t *testing.T) {
	Convey("pool", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		err := os.WriteFile(path.Join(rootDir, "a.txt"), []byte("a"), 0o600)
		So(err, ShouldBeNil)

		pool, err := newPool(testConfig(server))
		So(err, ShouldBeNil)

		defer pool.Close()

		ctx := context.Background()

		Convey("serves sequential operations", func() {
			for range 5 {
				err := pool.withClient(ctx, func(client *gosftp.Client) error {
					_, serr := client.Stat(path.Join(rootDir, "a.txt"))

					return serr
				})
				So(err, ShouldBeNil)
			}
		})

		Convey("reports extension support", func() {
			So(pool.hasExtension("posix-rename@openssh.com"), ShouldBeTrue)
		})

		Convey("reports false for an extension it never probed for", func() {
			So(pool.hasExtension("not-a-real-extension@example.com"), ShouldBeFalse)
		})

		// server.Stop() closes the listener permanently, so this asserts the
		// failure path, not reconnect-recovery. Genuine reconnect coverage
		// needs a server that comes back and is deferred to the real-host run.
		Convey("surfaces an error once the server is gone", func() {
			server.Stop()

			err := pool.withClient(ctx, func(client *gosftp.Client) error {
				_, serr := client.Stat(path.Join(rootDir, "a.txt"))

				return serr
			})
			So(err, ShouldNotBeNil)
		})
	})
}

// TestPoolCapsConcurrentConnections proves the pool never hands out more
// than MaxThreads connections at once. Shared hosts that this driver targets
// cap concurrent SFTP sessions, so exceeding MaxThreads even transiently
// means real connection failures on the actual deployment target.
func TestPoolCapsConcurrentConnections(t *testing.T) {
	Convey("pool caps concurrent connections at MaxThreads", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		cfg := testConfig(server)
		cfg.MaxThreads = 2
		cfg.IOTimeout = 200 * time.Millisecond

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		ctx := context.Background()

		first, err := pool.acquire(ctx)
		So(err, ShouldBeNil)

		second, err := pool.acquire(ctx)
		So(err, ShouldBeNil)

		Convey("a third acquire is bounded by IOTimeout and fails, not hangs", func() {
			start := time.Now()
			third, thirdErr := pool.acquire(ctx)
			elapsed := time.Since(start)

			So(third, ShouldBeNil)
			So(thirdErr, ShouldEqual, errAcquireTimeout)
			So(elapsed >= cfg.IOTimeout, ShouldBeTrue)

			pool.release(first, nil)
			pool.release(second, nil)
		})

		Convey("acquire succeeds again once a held connection is released", func() {
			pool.release(first, nil)

			third, err := pool.acquire(ctx)
			So(err, ShouldBeNil)

			pool.release(third, nil)
			pool.release(second, nil)
		})
	})
}

// TestCloseDoesNotLeakDirectAcquire proves that a connection acquired
// directly (the pattern a streaming Reader/Writer uses, holding a
// connection across many calls instead of one withClient round trip) is
// never leaked when its release races Close. Before this fix, Close drained
// idle once and returned without ever checking it again, so a release that
// ran after the drain silently re-parked the connection in idle — a
// connection and its keepalive goroutine that nothing would ever close.
func TestCloseDoesNotLeakDirectAcquire(t *testing.T) {
	Convey("release after Close does not leak the connection or its keepalive goroutine", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		pool, err := newPool(testConfig(server))
		So(err, ShouldBeNil)

		ctx := context.Background()

		pooled, err := pool.acquire(ctx)
		So(err, ShouldBeNil)

		err = pool.Close()
		So(err, ShouldBeNil)

		// Simulates a streaming handle that acquired its connection before
		// Close ran and only releases it once the stream finishes.
		pool.release(pooled, nil)

		So(len(pool.idle), ShouldEqual, 0)

		select {
		case _, stillOpen := <-pooled.stopKeep:
			So(stillOpen, ShouldBeFalse)
		case <-time.After(2 * time.Second):
			t.Fatal("keepalive was never stopped: stopKeep was not closed")
		}
	})
}

// TestReleaseIsIdempotent proves that releasing the same checkout twice is a
// safe no-op rather than corrupting the pool. Before this fix, a second
// release for a healthy connection would push it into idle a second time
// (letting two callers hand out the same *conn concurrently) and send a
// second token into slots — which blocks forever once slots is already
// full, since a channel's capacity bounds tokens in the channel, not tokens
// in circulation.
func TestReleaseIsIdempotent(t *testing.T) {
	Convey("releasing the same connection twice does not corrupt the pool", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		cfg := testConfig(server)
		cfg.MaxThreads = 1

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		ctx := context.Background()

		pooled, err := pool.acquire(ctx)
		So(err, ShouldBeNil)

		pool.release(pooled, nil)

		done := make(chan struct{})

		go func() {
			pool.release(pooled, nil)
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("second release hung, likely blocked sending into a full slots channel")
		}

		So(len(pool.idle), ShouldEqual, 1)
		So(uint64(len(pool.slots)), ShouldEqual, cfg.MaxThreads)
	})
}

// TestFailedAcquireReleasesSlot proves the one line of leak-prevention in
// acquire has no gap: a checkoutConn failure (here, every dial failing
// because the server is gone) must still return the slot it took. If it
// didn't, repeating this MaxThreads+1 times would exhaust slots and the
// final acquire would block for the whole IOTimeout instead of failing
// immediately once its own dial attempts are cut short.
func TestFailedAcquireReleasesSlot(t *testing.T) {
	Convey("a failed acquire returns its slot", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		cfg := testConfig(server)
		cfg.MaxThreads = 2
		cfg.IOTimeout = 200 * time.Millisecond

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		<-pool.idle // discard the eager probe so every acquire below must dial

		server.Stop()

		ctx := context.Background()

		for range cfg.MaxThreads + 1 {
			start := time.Now()
			_, err := pool.acquire(ctx)
			elapsed := time.Since(start)

			So(err, ShouldNotBeNil)
			So(uint64(len(pool.slots)), ShouldEqual, cfg.MaxThreads)
			So(elapsed < 3*cfg.IOTimeout, ShouldBeTrue)
		}
	})
}

// TestServerClosedConnIsMarkedDead proves a connection the server closes while
// idle is marked dead right away, so checkoutConn discards it instead of
// handing it out until keepalive's next tick.
func TestServerClosedConnIsMarkedDead(t *testing.T) {
	Convey("an idle connection the server closes is marked dead without waiting for keepalive", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		pool, err := newPool(testConfig(server))
		So(err, ShouldBeNil)

		defer pool.Close()

		idleConn := <-pool.idle
		pool.idle <- idleConn

		server.Stop()

		deadline := time.Now().Add(5 * time.Second)
		for !idleConn.dead.Load() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}

		So(idleConn.dead.Load(), ShouldBeTrue)
	})
}

// TestCheckoutConnEvictsDeadIdleConn proves checkoutConn never hands out an
// idle connection keepalive has marked dead: it must discard it and dial a
// replacement instead.
func TestCheckoutConnEvictsDeadIdleConn(t *testing.T) {
	Convey("checkoutConn discards an idle connection marked dead", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		pool, err := newPool(testConfig(server))
		So(err, ShouldBeNil)

		defer pool.Close()

		deadConn := <-pool.idle
		deadConn.dead.Store(true)
		pool.idle <- deadConn

		fresh, err := pool.checkoutConn(context.Background())
		So(err, ShouldBeNil)

		// A plain pointer-identity comparison, not ShouldNotEqual: that
		// assertion deep-reflects into *conn, racing against the live
		// connection's own keepalive goroutine touching the same fields.
		So(fresh != deadConn, ShouldBeTrue)
	})
}

// TestNewPoolBoundsProbeDialByIOTimeout proves the eager probe dial in
// newPool cannot hang zot's startup forever against a host that accepts
// the TCP connection and then never speaks SSH. This has been the subject
// of three claims in a row about the same timeout, the first two wrong on
// inspection alone, so this one is evidence rather than another claim.
func TestNewPoolBoundsProbeDialByIOTimeout(t *testing.T) {
	Convey("a silent-after-accept host fails newPool within IOTimeout instead of hanging", t, func() {
		listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
		So(err, ShouldBeNil)

		defer listener.Close()

		cfg := Config{
			InsecureHostKey: true,
			Username:        "user",
			Password:        "pass",
			IOTimeout:       200 * time.Millisecond,
		}
		cfg.Host, cfg.Port = splitHostPort(listener.Addr().String())

		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()

			time.Sleep(3 * cfg.IOTimeout) // outlive the client's own deadline
		}()

		start := time.Now()
		_, err = newPool(cfg)
		elapsed := time.Since(start)

		So(err, ShouldNotBeNil)
		So(elapsed < 3*cfg.IOTimeout, ShouldBeTrue)
	})
}

// TestDialRetriesHandshakeEOF proves a host that drops connections before the
// SSH banner, as sshd does past MaxStartups, is retried like a failed TCP
// connect rather than given up on as a rejected handshake.
func TestDialRetriesHandshakeEOF(t *testing.T) {
	Convey("an EOF during the handshake is retried", t, func() {
		listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
		So(err, ShouldBeNil)

		defer listener.Close()

		var accepted atomic.Int32

		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}

				accepted.Add(1)
				_ = conn.Close()
			}
		}()

		cfg := Config{InsecureHostKey: true, Username: "user", Password: "pass", IOTimeout: time.Second}
		cfg.Host, cfg.Port = splitHostPort(listener.Addr().String())

		_, err = newPool(cfg)
		So(err, ShouldNotBeNil)
		So(accepted.Load() > 1, ShouldBeTrue)
	})
}

// TestHintKeyTypeMismatch covers the outcomes hintKeyTypeMismatch must
// distinguish: a real key-type mismatch (Want non-empty) gets the config
// hint, a changed key of a recorded type (a possible MITM attack) and an
// entirely unrecorded host (Want empty) are left as-is since the hint would
// not explain them, and success passes through untouched.
func TestHintKeyTypeMismatch(t *testing.T) {
	Convey("hintKeyTypeMismatch", t, func() {
		Convey("adds a hint when known_hosts recorded a different key type", func() {
			mismatch := &knownhosts.KeyError{Want: []knownhosts.KnownKey{{}}}
			wrapped := hintKeyTypeMismatch(func(string, net.Addr, ssh.PublicKey) error {
				return mismatch
			})

			err := wrapped("host", nil, nil)
			So(errors.Is(err, mismatch), ShouldBeTrue)
			So(err.Error(), ShouldContainSubstring, "known_hosts")
		})

		Convey("leaves a changed key of a recorded type alone", func() {
			changed := &knownhosts.KeyError{Want: []knownhosts.KnownKey{{Key: ed25519HostKey()}}}
			wrapped := hintKeyTypeMismatch(func(string, net.Addr, ssh.PublicKey) error {
				return changed
			})

			So(wrapped("host", nil, ed25519HostKey()), ShouldEqual, changed)
		})

		Convey("leaves an unrecorded-host error alone", func() {
			unknown := &knownhosts.KeyError{}
			wrapped := hintKeyTypeMismatch(func(string, net.Addr, ssh.PublicKey) error {
				return unknown
			})

			So(wrapped("host", nil, nil), ShouldEqual, unknown)
		})

		Convey("passes success through untouched", func() {
			wrapped := hintKeyTypeMismatch(func(string, net.Addr, ssh.PublicKey) error {
				return nil
			})

			So(wrapped("host", nil, nil), ShouldBeNil)
		})
	})
}

func ed25519HostKey() ssh.PublicKey {
	public, _, err := ed25519.GenerateKey(nil)
	So(err, ShouldBeNil)

	key, err := ssh.NewPublicKey(public)
	So(err, ShouldBeNil)

	return key
}
