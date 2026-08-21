// Package sftpd provides an in-process SFTP server for tests. It serves the
// real filesystem, so callers address files by absolute path.
package sftpd

import (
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
}

// Server is a running in-process SFTP server.
type Server struct {
	Addr     string
	Username string
	Password string

	listener net.Listener
	waitGrp  sync.WaitGroup
	closeOne sync.Once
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
				return nil, nil //nolint:nilnil // no permissions to attach, matches ssh.PasswordCallback contract
			}

			return nil, errInvalidCredentials
		},
	}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0") //nolint: noctx
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}

	server := &Server{
		Addr:     listener.Addr().String(),
		Username: testUsername,
		Password: testPassword,
		listener: listener,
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

	sshConn, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}

	defer sshConn.Close()

	go ssh.DiscardRequests(requests)

	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only sessions supported")

			continue
		}

		channel, chanRequests, err := newChannel.Accept()
		if err != nil {
			return
		}

		go serveSubsystem(channel, chanRequests, opts)
	}
}

func serveSubsystem(channel ssh.Channel, requests <-chan *ssh.Request, opts Options) {
	for request := range requests {
		if request.Type != "subsystem" || string(request.Payload[4:]) != "sftp" {
			_ = request.Reply(false, nil)

			continue
		}

		_ = request.Reply(true, nil)

		serverOpts := []sftp.ServerOption{}
		if opts.RootDir != "" {
			serverOpts = append(serverOpts, sftp.WithServerWorkingDirectory(opts.RootDir))
		}

		sftpServer, err := sftp.NewServer(channel, serverOpts...)
		if err != nil {
			return
		}

		if err := sftpServer.Serve(); err != nil && !errors.Is(err, io.EOF) {
			return
		}

		_ = sftpServer.Close()

		return
	}
}

// Stop shuts the server down and waits for its goroutines to exit.
func (server *Server) Stop() {
	server.closeOne.Do(func() {
		_ = server.listener.Close()
	})

	server.waitGrp.Wait()
}
