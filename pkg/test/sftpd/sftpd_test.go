package sftpd_test

import (
	"os"
	"path"
	"testing"

	"github.com/pkg/sftp"
	. "github.com/smartystreets/goconvey/convey"
	"golang.org/x/crypto/ssh"

	"zotregistry.dev/zot/v2/pkg/test/sftpd"
)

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
