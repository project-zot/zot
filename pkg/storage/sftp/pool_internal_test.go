package sftp

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path"
	"slices"
	"strconv"
	"sync"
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

			// Idle connections are reused, never grown past the probe.
			So(server.Accepted(), ShouldEqual, 1)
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

// activeLeases, activeStreams, dialingCount and checkInvariants read pool
// state under its lock, so -race accepts them alongside live goroutines.
func (p *pool) activeLeases() int {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return p.leases
}

func (p *pool) activeStreams() int {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	total := 0
	for _, live := range p.conns {
		total += live.streams
	}

	return total
}

func (p *pool) dialingCount() int {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return p.dialing
}

func (p *pool) parkedCount() int {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return p.parked
}

func (p *pool) liveConns() []*conn {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return slices.Clone(p.conns)
}

var errInvariant = errors.New("pool invariant broken")

func (p *pool) checkInvariants() error {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	if uint64(len(p.conns)+p.dialing) > p.cfg.MaxThreads {
		return fmt.Errorf("%w: %d conns + %d dialing > %d", errInvariant, len(p.conns), p.dialing, p.cfg.MaxThreads)
	}

	refs := 0

	for _, live := range p.conns {
		if live.streams < 0 || live.streams > live.refs {
			return fmt.Errorf("%w: streams %d, refs %d", errInvariant, live.streams, live.refs)
		}

		refs += live.refs
	}

	if p.leases < refs {
		return fmt.Errorf("%w: %d leases < %d refs on live conns", errInvariant, p.leases, refs)
	}

	return nil
}

// waitFor polls condition until it holds or two seconds pass.
func waitFor(condition func() bool) bool {
	deadline := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			return false
		}

		time.Sleep(5 * time.Millisecond)
	}

	return true
}

// gatedSessions returns a WrapChannel that lets the first session (newPool's
// probe) through and blocks every later one until gate is closed. With fail
// set, a gated session is closed instead, so that dial fails.
func gatedSessions(gate <-chan struct{}, fail *atomic.Bool) func(ssh.Channel) io.ReadWriteCloser {
	var sessions atomic.Int32

	return func(channel ssh.Channel) io.ReadWriteCloser {
		if sessions.Add(1) > 1 {
			<-gate

			if fail != nil && fail.Load() {
				_ = channel.Close()
			}
		}

		return channel
	}
}

// TestPoolSharesConnections proves leases share connections instead of
// queueing for them, and that sharing never dials past MaxThreads.
func TestPoolSharesConnections(t *testing.T) {
	Convey("more leases than MaxThreads all succeed on at most MaxThreads connections", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		cfg := testConfig(server)
		cfg.MaxThreads = 2

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		const leaseCount = 10

		held := make(chan *lease, leaseCount)
		errs := make(chan error, leaseCount)

		var acquired sync.WaitGroup

		for range leaseCount {
			acquired.Go(func() {
				got, acquireErr := pool.acquire(context.Background(), true)
				if acquireErr != nil {
					errs <- acquireErr

					return
				}

				held <- got
			})
		}

		acquired.Wait()
		close(errs)
		close(held)

		for acquireErr := range errs {
			So(acquireErr, ShouldBeNil)
		}

		So(pool.activeLeases(), ShouldEqual, leaseCount)
		So(server.PeakConns(), ShouldBeLessThanOrEqualTo, int(cfg.MaxThreads))
		So(pool.checkInvariants(), ShouldBeNil)

		for got := range held {
			pool.release(got, nil)
		}

		So(pool.activeLeases(), ShouldEqual, 0)
		So(pool.activeStreams(), ShouldEqual, 0)
	})
}

// TestStreamCap proves a stream at the per-connection cap waits for a stream
// to end, is bounded by both the caller's ctx and streamWait, and that short
// leases are never held back by the cap.
func TestStreamCap(t *testing.T) {
	Convey("with one connection allowing one stream", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		cfg := testConfig(server)
		cfg.MaxThreads = 1

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		pool.maxStreams = 1

		ctx := context.Background()

		first, err := pool.acquire(ctx, true)
		So(err, ShouldBeNil)

		Convey("a short lease is not held back", func() {
			short, err := pool.acquire(ctx, false)
			So(err, ShouldBeNil)
			So(short.conn == first.conn, ShouldBeTrue)

			pool.release(short, nil)
			pool.release(first, nil)
		})

		Convey("a second stream waits until the first ends", func() {
			type result struct {
				held *lease
				err  error
			}

			done := make(chan result, 1)

			go func() {
				got, acquireErr := pool.acquire(ctx, true)
				done <- result{got, acquireErr}
			}()

			So(waitFor(func() bool { return pool.parkedCount() == 1 }), ShouldBeTrue)

			select {
			case <-done:
				t.Fatal("second stream did not wait for the cap")
			default:
			}

			pool.release(first, nil)

			select {
			case got := <-done:
				So(got.err, ShouldBeNil)
				pool.release(got.held, nil)
			case <-time.After(2 * time.Second):
				t.Fatal("second stream was not woken by the release")
			}
		})

		Convey("a stream at the cap fails on the caller's ctx", func() {
			shortCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
			defer cancel()

			_, err := pool.acquire(shortCtx, true)
			So(errors.Is(err, errAcquireTimeout), ShouldBeTrue)

			pool.release(first, nil)
		})

		Convey("a stream at the cap fails after streamWait", func() {
			pool.streamWait = 100 * time.Millisecond

			start := time.Now()
			_, err := pool.acquire(ctx, true)

			So(errors.Is(err, errAcquireTimeout), ShouldBeTrue)
			So(time.Since(start), ShouldBeLessThan, 2*time.Second)

			pool.release(first, nil)
		})
	})
}

// TestCloseDoesNotLeakDirectAcquire proves a lease that outlives Close, as a
// streaming Reader or Writer can, closes its connection on release instead of
// leaving it and its keepalive goroutine behind.
func TestCloseDoesNotLeakDirectAcquire(t *testing.T) {
	Convey("release after Close does not leak the connection or its keepalive goroutine", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		pool, err := newPool(testConfig(server))
		So(err, ShouldBeNil)

		held, err := pool.acquire(context.Background(), true)
		So(err, ShouldBeNil)

		So(pool.Close(), ShouldBeNil)

		pool.release(held, nil)

		So(pool.liveConns(), ShouldBeEmpty)

		select {
		case _, stillOpen := <-held.conn.stopKeep:
			So(stillOpen, ShouldBeFalse)
		case <-time.After(2 * time.Second):
			t.Fatal("keepalive was never stopped: stopKeep was not closed")
		}
	})
}

// TestReleaseIsIdempotent proves a second release of one lease is a no-op and
// does not take another lease's count with it.
func TestReleaseIsIdempotent(t *testing.T) {
	Convey("releasing one lease twice leaves a lease sharing its connection counted", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		cfg := testConfig(server)
		cfg.MaxThreads = 1

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		ctx := context.Background()

		first, err := pool.acquire(ctx, false)
		So(err, ShouldBeNil)

		second, err := pool.acquire(ctx, false)
		So(err, ShouldBeNil)
		So(first.conn == second.conn, ShouldBeTrue)

		pool.release(first, nil)
		pool.release(first, nil)

		So(pool.activeLeases(), ShouldEqual, 1)
		So(pool.checkInvariants(), ShouldBeNil)

		pool.release(second, nil)

		So(pool.activeLeases(), ShouldEqual, 0)
	})
}

// TestFailedAcquireLeavesNoReservation proves a failed recovery dial returns
// its own error, not a timeout, and leaves no dial reservation or lease
// behind, so repeated failures cannot shrink the pool.
func TestFailedAcquireLeavesNoReservation(t *testing.T) {
	Convey("failed recovery dials return the dial error and leave nothing held", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		cfg := testConfig(server)
		cfg.MaxThreads = 2
		cfg.IOTimeout = time.Second

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		// markDead first, so no acquire can win a race with watchSession and
		// lease the probe after the server is gone.
		pool.liveConns()[0].markDead()
		server.Stop()

		for range cfg.MaxThreads + 1 {
			start := time.Now()
			_, err := pool.acquire(context.Background(), false)

			So(err, ShouldNotBeNil)
			So(errors.Is(err, errAcquireTimeout), ShouldBeFalse)
			So(time.Since(start), ShouldBeLessThan, 3*cfg.IOTimeout)
		}

		So(pool.dialingCount(), ShouldEqual, 0)
		So(pool.activeLeases(), ShouldEqual, 0)
	})
}

// TestServerClosedConnIsMarkedDead proves a connection the server closes while
// idle leaves the pool at once, rather than at keepalive's next tick.
func TestServerClosedConnIsMarkedDead(t *testing.T) {
	Convey("an idle connection the server closes is marked dead and removed", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		pool, err := newPool(testConfig(server))
		So(err, ShouldBeNil)

		defer pool.Close()

		idleConn := pool.liveConns()[0]

		server.Stop()

		So(waitFor(func() bool { return idleConn.dead.Load() && len(pool.liveConns()) == 0 }), ShouldBeTrue)
	})
}

// TestAcquireSkipsDeadConn proves a dead connection is never leased, and that
// one dying before it is added to the pool is refused.
func TestAcquireSkipsDeadConn(t *testing.T) {
	Convey("dead connections", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		pool, err := newPool(testConfig(server))
		So(err, ShouldBeNil)

		defer pool.Close()

		ctx := context.Background()

		Convey("are replaced, not leased", func() {
			deadConn := pool.liveConns()[0]
			deadConn.markDead()

			fresh, err := pool.acquire(ctx, false)
			So(err, ShouldBeNil)

			// Pointer identity, not ShouldNotEqual: that deep-reflects into
			// *conn, racing its keepalive goroutine.
			So(fresh.conn != deadConn, ShouldBeTrue)

			pool.release(fresh, nil)
		})

		Convey("are refused by addConn", func() {
			dialed, err := pool.dial(ctx)
			So(err, ShouldBeNil)

			dialed.markDead()

			pool.mutex.Lock()
			added := pool.addConn(dialed)
			pool.mutex.Unlock()

			So(added, ShouldBeFalse)
		})
	})
}

// TestDeadConnWithStalledLease proves a dead connection still held by a
// stalled stream does not count against MaxThreads: the outage the shared
// pool exists to prevent, reached through a death instead of a full pool.
func TestDeadConnWithStalledLease(t *testing.T) {
	Convey("a stalled lease on a dead connection does not block a replacement", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		cfg := testConfig(server)
		cfg.MaxThreads = 1

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		ctx := context.Background()

		stalled, err := pool.acquire(ctx, true)
		So(err, ShouldBeNil)

		stalled.conn.markDead()

		fresh, err := pool.acquire(ctx, true)
		So(err, ShouldBeNil)
		So(fresh.conn != stalled.conn, ShouldBeTrue)

		pool.release(stalled, nil)

		So(pool.activeLeases(), ShouldEqual, 1)
		So(pool.activeStreams(), ShouldEqual, 1)
		So(pool.checkInvariants(), ShouldBeNil)

		pool.release(fresh, nil)
	})
}

// TestGrowthDialCooldown proves a failed growth dial falls back to sharing,
// and that the cooldown stops the next acquire from dialing again.
func TestGrowthDialCooldown(t *testing.T) {
	Convey("a failed growth dial shares instead, then cools down", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		cfg := testConfig(server)
		cfg.MaxThreads = 2

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		ctx := context.Background()

		busy, err := pool.acquire(ctx, false)
		So(err, ShouldBeNil)

		pool.clientConfig.Auth = []ssh.AuthMethod{ssh.Password("wrong")}
		before := server.Accepted()

		shared, err := pool.acquire(ctx, false)
		So(err, ShouldBeNil)
		So(shared.conn == busy.conn, ShouldBeTrue)
		So(server.Accepted(), ShouldEqual, before+1)

		cooled, err := pool.acquire(ctx, false)
		So(err, ShouldBeNil)
		So(server.Accepted(), ShouldEqual, before+1)

		pool.release(cooled, nil)
		pool.release(shared, nil)
		pool.release(busy, nil)
	})
}

// TestGrowthDialSpendingCtxStillShares proves an acquire whose growth dial
// uses up its ctx still shares a live connection instead of timing out.
func TestGrowthDialSpendingCtxStillShares(t *testing.T) {
	Convey("a growth dial that outlasts the caller's ctx falls back to sharing", t, func() {
		gate := make(chan struct{})
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir(), WrapChannel: gatedSessions(gate, nil)})

		var gateOnce sync.Once

		openGate := func() { gateOnce.Do(func() { close(gate) }) }
		defer openGate()

		cfg := testConfig(server)
		cfg.MaxThreads = 2

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		busy, err := pool.acquire(context.Background(), false)
		So(err, ShouldBeNil)

		shortCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()

		shared, err := pool.acquire(shortCtx, false)
		So(err, ShouldBeNil)
		So(shared.conn == busy.conn, ShouldBeTrue)

		pool.release(shared, nil)
		pool.release(busy, nil)
	})
}

// TestRecoveryIsNotCooledDown proves a failed recovery dial never delays the
// next one: the first acquire after the host returns reconnects.
func TestRecoveryIsNotCooledDown(t *testing.T) {
	Convey("recovery dials right after a failed one", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		cfg := testConfig(server)
		cfg.MaxThreads = 1

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		goodAuth := pool.clientConfig.Auth
		pool.clientConfig.Auth = []ssh.AuthMethod{ssh.Password("wrong")}
		pool.liveConns()[0].markDead()

		_, err = pool.acquire(context.Background(), false)
		So(err, ShouldNotBeNil)
		So(errors.Is(err, errAcquireTimeout), ShouldBeFalse)

		pool.clientConfig.Auth = goodAuth

		recovered, err := pool.acquire(context.Background(), false)
		So(err, ShouldBeNil)

		pool.release(recovered, nil)
	})
}

// TestSingleRedialer proves that after every connection dies one acquire
// redials while the rest wait for it, and that a failed redial hands its error
// to every waiter instead of each running its own backoff loop.
func TestSingleRedialer(t *testing.T) {
	for _, failing := range []bool{false, true} {
		Convey("concurrent acquires after every connection died, redial failing: "+strconv.FormatBool(failing), t, func() {
			gate := make(chan struct{})
			fail := &atomic.Bool{}
			fail.Store(failing)

			server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir(), WrapChannel: gatedSessions(gate, fail)})

			var gateOnce sync.Once

			openGate := func() { gateOnce.Do(func() { close(gate) }) }
			defer openGate()

			cfg := testConfig(server)
			cfg.MaxThreads = 1

			pool, err := newPool(cfg)
			So(err, ShouldBeNil)

			defer pool.Close()

			pool.liveConns()[0].markDead()

			before := server.Accepted()

			const acquirers = 5

			errs := make(chan error, acquirers)

			for range acquirers {
				go func() {
					got, acquireErr := pool.acquire(context.Background(), false)
					if acquireErr == nil {
						pool.release(got, nil)
					}

					errs <- acquireErr
				}()
			}

			So(waitFor(func() bool { return server.Accepted() == before+1 }), ShouldBeTrue)
			So(waitFor(func() bool { return pool.parkedCount() == acquirers-1 }), ShouldBeTrue)
			openGate()

			for range acquirers {
				acquireErr := <-errs
				if failing {
					So(acquireErr, ShouldNotBeNil)
					So(errors.Is(acquireErr, errAcquireTimeout), ShouldBeFalse)
				} else {
					So(acquireErr, ShouldBeNil)
				}
			}

			So(server.Accepted(), ShouldEqual, before+1)
		})
	}
}

// TestCloseWakesWaiters proves Close wakes a parked acquire, and closes a
// dial that completes after it instead of leasing it out.
func TestCloseWakesWaiters(t *testing.T) {
	Convey("Close", t, func() {
		Convey("wakes an acquire parked at the stream cap", func() {
			server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

			cfg := testConfig(server)
			cfg.MaxThreads = 1

			pool, err := newPool(cfg)
			So(err, ShouldBeNil)

			pool.maxStreams = 1

			held, err := pool.acquire(context.Background(), true)
			So(err, ShouldBeNil)

			done := make(chan error, 1)

			go func() {
				_, acquireErr := pool.acquire(context.Background(), true)
				done <- acquireErr
			}()

			So(waitFor(func() bool { return pool.parkedCount() == 1 }), ShouldBeTrue)
			So(pool.Close(), ShouldBeNil)

			select {
			case acquireErr := <-done:
				So(errors.Is(acquireErr, errPoolClosed), ShouldBeTrue)
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not wake the parked acquire")
			}

			pool.release(held, nil)
		})

		Convey("closes a dial that completes after it", func() {
			gate := make(chan struct{})
			server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir(), WrapChannel: gatedSessions(gate, nil)})

			var gateOnce sync.Once

			openGate := func() { gateOnce.Do(func() { close(gate) }) }
			defer openGate()

			pool, err := newPool(testConfig(server))
			So(err, ShouldBeNil)

			pool.liveConns()[0].markDead()

			before := server.Accepted()
			done := make(chan error, 1)

			go func() {
				_, acquireErr := pool.acquire(context.Background(), false)
				done <- acquireErr
			}()

			So(waitFor(func() bool { return server.Accepted() == before+1 }), ShouldBeTrue)
			So(pool.Close(), ShouldBeNil)
			openGate()

			So(errors.Is(<-done, errPoolClosed), ShouldBeTrue)
			So(waitFor(func() bool { return server.Conns() == 0 }), ShouldBeTrue)
		})
	})
}

// TestPoolStress runs short and stream leases against connections dying at
// random under -race, checking the bookkeeping invariants on every lap and
// that nothing leaks once it settles.
func TestPoolStress(t *testing.T) {
	Convey("leases and deaths interleaved keep the pool consistent", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		cfg := testConfig(server)
		cfg.MaxThreads = 3

		pool, err := newPool(cfg)
		So(err, ShouldBeNil)

		defer pool.Close()

		pool.maxStreams = 2
		pool.streamWait = 200 * time.Millisecond

		var (
			workers   sync.WaitGroup
			broken    atomic.Value
			stopKills = make(chan struct{})
			killer    sync.WaitGroup
		)

		killer.Go(func() {
			for {
				select {
				case <-stopKills:
					return
				case <-time.After(5 * time.Millisecond):
				}

				if live := pool.liveConns(); len(live) > 0 {
					live[rand.IntN(len(live))].markDead() //nolint:gosec // test jitter
				}
			}
		})

		for worker := range 50 {
			workers.Go(func() {
				for lap := range 10 {
					held, acquireErr := pool.acquire(context.Background(), (worker+lap)%2 == 0)
					if acquireErr == nil {
						_, statErr := held.client().Stat(rootDir)
						pool.release(held, statErr)
					}

					if invariantErr := pool.checkInvariants(); invariantErr != nil {
						broken.Store(invariantErr)
					}
				}
			})
		}

		workers.Wait()
		close(stopKills)
		killer.Wait()

		So(broken.Load(), ShouldBeNil)
		So(pool.activeLeases(), ShouldEqual, 0)
		So(pool.activeStreams(), ShouldEqual, 0)
		So(pool.dialingCount(), ShouldEqual, 0)
		So(waitFor(func() bool { return server.Conns() == len(pool.liveConns()) }), ShouldBeTrue)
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
