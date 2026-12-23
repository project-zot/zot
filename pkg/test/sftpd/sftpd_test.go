package sftpd_test

import (
	"context"
	"io"
	"net"
	"os"
	"path"
	"testing"
	"time"

	"github.com/pkg/sftp"
	. "github.com/smartystreets/goconvey/convey"
	"golang.org/x/crypto/ssh"

	"zotregistry.dev/zot/v2/pkg/test/sftpd"
)

const stopTimeout = 3 * time.Second

func TestServerServesFiles(t *testing.T) {
	Convey("in-process sftp server", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		err := os.WriteFile(path.Join(rootDir, "hello.txt"), []byte("world"), 0o600)
		So(err, ShouldBeNil)

		config := &ssh.ClientConfig{
			User:            server.Username,
			Auth:            []ssh.AuthMethod{ssh.Password(server.Password)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // host key is generated fresh per test server
		}

		sshClient, err := ssh.Dial("tcp", server.Addr, config)
		So(err, ShouldBeNil)
		defer sshClient.Close()

		client, err := sftp.NewClient(sshClient)
		So(err, ShouldBeNil)
		defer client.Close()

		content, err := client.ReadDir(rootDir)
		So(err, ShouldBeNil)
		So(len(content), ShouldEqual, 1)
		So(content[0].Name(), ShouldEqual, "hello.txt")
	})
}

func TestServerStopWithOpenClient(t *testing.T) {
	Convey("Stop returns promptly even while a client stays connected", t, func() {
		rootDir := t.TempDir()
		server := sftpd.Start(t, sftpd.Options{RootDir: rootDir})

		config := &ssh.ClientConfig{
			User:            server.Username,
			Auth:            []ssh.AuthMethod{ssh.Password(server.Password)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // host key is generated fresh per test server
		}

		sshClient, err := ssh.Dial("tcp", server.Addr, config)
		So(err, ShouldBeNil)
		defer sshClient.Close()

		stopped := make(chan struct{})

		go func() {
			server.Stop()
			close(stopped)
		}()

		select {
		case <-stopped:
		case <-time.After(stopTimeout):
			t.Fatal("Stop() did not return within timeout while a client was still connected")
		}
	})
}

func TestServerStopWithIncompleteHandshake(t *testing.T) {
	Convey("Stop returns promptly while a client never sends its SSH banner", t, func() {
		server := sftpd.Start(t, sftpd.Options{RootDir: t.TempDir()})

		conn, err := new(net.Dialer).DialContext(context.Background(), "tcp", server.Addr)
		So(err, ShouldBeNil)
		defer conn.Close()

		// The server sends its banner first, so reading it proves the handler
		// is now blocked waiting for ours.
		banner := make([]byte, len("SSH-"))
		_, err = io.ReadFull(conn, banner)
		So(err, ShouldBeNil)

		stopped := make(chan struct{})

		go func() {
			server.Stop()
			close(stopped)
		}()

		select {
		case <-stopped:
		case <-time.After(stopTimeout):
			t.Fatal("Stop() did not return within timeout while a handshake was pending")
		}
	})
}
