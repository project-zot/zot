// Package sftpd provides an in-process SFTP server for tests. It serves the
// real filesystem, so callers address files by absolute path.
package sftpd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	testUsername = "zottest"
	testPassword = "zottest"
)

var errInvalidCredentials = errors.New("invalid credentials")

// Options configures the test server.
type Options struct {
	// RootDir is the server's working directory. Callers still address files
	// by absolute path.
	RootDir string

	// WrapChannel, if set, wraps each session channel before the SFTP server
	// reads from it, so a test can inject faults into the request stream.
	WrapChannel func(ssh.Channel) io.ReadWriteCloser
}

// Server is a running in-process SFTP server.
type Server struct {
	Addr     string
	Username string
	Password string

	listener  net.Listener
	waitGrp   sync.WaitGroup
	closeOnce sync.Once

	connsMu  sync.Mutex
	conns    map[net.Conn]struct{}
	stopped  bool
	accepted int
	peak     int
}

// Start launches an SFTP server on a random loopback port and registers
// cleanup with the test framework.
func Start(tb testing.TB, opts Options) *Server {
	tb.Helper()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("generate host key: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		tb.Fatalf("create signer: %v", err)
	}

	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if conn.User() == testUsername && string(password) == testPassword {
				return &ssh.Permissions{}, nil
			}

			return nil, errInvalidCredentials
		},
	}
	config.AddHostKey(signer)

	listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}

	server := &Server{
		Addr:     listener.Addr().String(),
		Username: testUsername,
		Password: testPassword,
		listener: listener,
		conns:    make(map[net.Conn]struct{}),
	}

	server.waitGrp.Add(1)

	go server.acceptLoop(config, opts)

	tb.Cleanup(server.Stop)

	return server
}

func (server *Server) acceptLoop(config *ssh.ServerConfig, opts Options) {
	defer server.waitGrp.Done()

	for {
		conn, err := server.listener.Accept()
		if err != nil {
			return
		}

		server.waitGrp.Go(func() {
			server.handleConn(conn, config, opts)
		})
	}
}

func (server *Server) handleConn(conn net.Conn, config *ssh.ServerConfig, opts Options) {
	defer conn.Close()

	// Tracked before the handshake, so Stop can also close a client that
	// connected but never sent its SSH banner.
	if !server.trackConn(conn) {
		return
	}

	defer server.untrackConn(conn)

	sshConn, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}

	defer sshConn.Close()

	server.waitGrp.Go(func() {
		ssh.DiscardRequests(requests)
	})

	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only sessions supported")

			continue
		}

		channel, chanRequests, err := newChannel.Accept()
		if err != nil {
			return
		}

		server.waitGrp.Go(func() {
			serveSubsystem(channel, chanRequests, opts)
		})
	}
}

// trackConn registers conn so Stop can close it. It returns false if the
// server has already been stopped, in which case the caller should abandon
// the connection instead of serving it.
func (server *Server) trackConn(conn net.Conn) bool {
	server.connsMu.Lock()
	defer server.connsMu.Unlock()

	if server.stopped {
		return false
	}

	server.conns[conn] = struct{}{}
	server.accepted++
	server.peak = max(server.peak, len(server.conns))

	return true
}

// Accepted reports how many connections the server has accepted in total,
// counted before the SSH handshake, so a dial the client abandons still counts.
func (server *Server) Accepted() int {
	server.connsMu.Lock()
	defer server.connsMu.Unlock()

	return server.accepted
}

// Conns reports how many connections are open now.
func (server *Server) Conns() int {
	server.connsMu.Lock()
	defer server.connsMu.Unlock()

	return len(server.conns)
}

// PeakConns reports the most connections that were ever open at once.
func (server *Server) PeakConns() int {
	server.connsMu.Lock()
	defer server.connsMu.Unlock()

	return server.peak
}

func (server *Server) untrackConn(conn net.Conn) {
	server.connsMu.Lock()
	defer server.connsMu.Unlock()

	delete(server.conns, conn)
}

func serveSubsystem(channel ssh.Channel, requests <-chan *ssh.Request, opts Options) {
	for request := range requests {
		if request.Type != "subsystem" || len(request.Payload) < 4 || string(request.Payload[4:]) != "sftp" {
			_ = request.Reply(false, nil)

			continue
		}

		_ = request.Reply(true, nil)

		serverOpts := []sftp.ServerOption{}
		if opts.RootDir != "" {
			serverOpts = append(serverOpts, sftp.WithServerWorkingDirectory(opts.RootDir))
		}

		var serverChannel io.ReadWriteCloser = channel
		if opts.WrapChannel != nil {
			serverChannel = opts.WrapChannel(channel)
		}

		sftpServer, err := sftp.NewServer(serverChannel, serverOpts...)
		if err != nil {
			return
		}

		// Serve returns io.EOF on a clean client disconnect and something else
		// on a broken one; either way the server has to be closed, or its
		// handles and the session channel behind them stay open.
		_ = sftpServer.Serve()
		_ = sftpServer.Close()

		return
	}
}

// Stop shuts the server down and waits for its goroutines to exit.
func (server *Server) Stop() {
	server.closeOnce.Do(func() {
		_ = server.listener.Close()

		server.connsMu.Lock()
		server.stopped = true

		for conn := range server.conns {
			_ = conn.Close()
		}

		server.connsMu.Unlock()
	})

	server.waitGrp.Wait()
}
