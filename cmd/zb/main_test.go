package main //nolint:testpackage // separate binary

import (
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
)

var (
	errSomethingElse     = errors.New("something else")
	errIOTimeout         = errors.New("i/o timeout")
	errDeadlineExceeded  = errors.New("context deadline exceeded")
	errClosedConn        = errors.New("write tcp: use of closed network connection")
	errUnexpectedEOFMsg  = errors.New("unexpected EOF")
	errUnexpectedStatus  = errors.New("unexpected status")
	errConnectionRefused = errors.New("connection refused")
)

func TestIntegration(t *testing.T) {
	Convey("Make a new controller", t, func() {
		conf := config.New()
		c := api.NewController(conf)
		So(c, ShouldNotBeNil)

		cl := NewPerfRootCmd()
		So(cl, ShouldNotBeNil)

		So(cl.Execute(), ShouldBeNil)
	})
}

func TestRootCmdArgs(t *testing.T) {
	Convey("--version exits without running the benchmark", t, func() {
		cl := NewPerfRootCmd()
		cl.SetArgs([]string{"--version", "http://127.0.0.1:1"})
		So(cl.Execute(), ShouldBeNil)
	})

	Convey("--list-tests lists the tests without a URL", t, func() {
		stdout, logOut, logFlags := os.Stdout, log.Writer(), log.Flags()
		reader, writer, err := os.Pipe()
		So(err, ShouldBeNil)

		defer func() {
			os.Stdout = stdout
			log.SetOutput(logOut)
			log.SetFlags(logFlags)
			_ = writer.Close()
		}()

		os.Stdout = writer

		cl := NewPerfRootCmd()
		cl.SetArgs([]string{"--list-tests", "--test-regex", "^Pull 1MB$"})
		cl.SetOut(io.Discard)
		execErr := cl.Execute()

		So(writer.Close(), ShouldBeNil)

		out, err := io.ReadAll(reader)
		So(err, ShouldBeNil)
		So(execErr, ShouldBeNil)
		So(strings.TrimSpace(string(out)), ShouldEqual, "Pull 1MB")
	})

	Convey("an unknown output format is rejected", t, func() {
		cl := NewPerfRootCmd()
		cl.SetArgs([]string{"--output-format", "json", "http://127.0.0.1:1"})
		So(func() { _ = cl.Execute() }, ShouldPanicWith, "output-format must be stdout or ci-cd")
	})

	Convey("src-ips and src-cidr can't be used together", t, func() {
		cl := NewPerfRootCmd()
		cl.SetArgs([]string{"--src-ips", "127.0.0.1", "--src-cidr", "127.0.0.0/30", "http://127.0.0.1:1"})
		cl.SetOut(io.Discard)
		cl.SetErr(io.Discard)
		So(cl.Execute(), ShouldNotBeNil)
	})

	Convey("a concurrency below 1 is rejected", t, func() {
		cl := NewPerfRootCmd()
		cl.SetArgs([]string{"--concurrency", "0", "http://127.0.0.1:1"})
		So(func() { _ = cl.Execute() }, ShouldPanicWith, "concurrency must be at least 1")
	})
}

func TestMaxTimeoutFailuresFlag(t *testing.T) {
	Convey("max-timeout-failures flag is registered with default 0", t, func() {
		cl := NewPerfRootCmd()
		flag := cl.Flags().Lookup("max-timeout-failures")
		So(flag, ShouldNotBeNil)
		So(flag.DefValue, ShouldEqual, "0")
	})
}

func TestCreateWorkDir(t *testing.T) {
	Convey("with an explicit base dir, blobs live in a zb-* subdir and only that subdir is removed", t, func() {
		baseDir := t.TempDir()
		userFile := filepath.Join(baseDir, "keep.txt")
		So(os.WriteFile(userFile, []byte("keep"), defaultFilePerms), ShouldBeNil)

		workDir, err := createWorkDir(baseDir)
		So(err, ShouldBeNil)
		So(filepath.Dir(workDir), ShouldEqual, baseDir)
		So(strings.HasPrefix(filepath.Base(workDir), "zb-"), ShouldBeTrue)

		So(setup(workDir, []int{smallBlob}), ShouldBeNil)
		_, err = os.Stat(filepath.Join(workDir, "1048576.blob"))
		So(err, ShouldBeNil)

		teardown(workDir)

		_, err = os.Stat(workDir)
		So(os.IsNotExist(err), ShouldBeTrue)
		// user-provided directory and its unrelated content are left untouched
		_, err = os.Stat(userFile)
		So(err, ShouldBeNil)
	})

	Convey("with no base dir, the zb-* subdir is created under the current working dir", t, func() {
		cwd := t.TempDir()
		t.Chdir(cwd)

		workDir, err := createWorkDir("")
		So(err, ShouldBeNil)

		realCwd, err := filepath.EvalSymlinks(cwd)
		So(err, ShouldBeNil)
		realWorkDir, err := filepath.EvalSymlinks(workDir)
		So(err, ShouldBeNil)
		So(filepath.Dir(realWorkDir), ShouldEqual, realCwd)
		So(strings.HasPrefix(filepath.Base(workDir), "zb-"), ShouldBeTrue)

		teardown(workDir)

		entries, err := os.ReadDir(cwd)
		So(err, ShouldBeNil)
		So(entries, ShouldBeEmpty)
	})

	Convey("a missing base dir is created", t, func() {
		baseDir := filepath.Join(t.TempDir(), "nested", "dir")

		workDir, err := createWorkDir(baseDir)
		So(err, ShouldBeNil)
		So(filepath.Dir(workDir), ShouldEqual, baseDir)

		teardown(workDir)
	})

	if os.Getuid() == 0 {
		// root ignores directory permission bits, so the read-only dir would not fail
		return
	}

	Convey("setup returns an error instead of exiting so the caller can clean up", t, func() {
		workDir, err := createWorkDir(t.TempDir())
		So(err, ShouldBeNil)

		// make the work dir read-only so blob creation fails
		So(os.Chmod(workDir, 0o500), ShouldBeNil)

		err = setup(workDir, []int{smallBlob})
		So(err, ShouldNotBeNil)

		So(os.Chmod(workDir, defaultDirPerms), ShouldBeNil)
		teardown(workDir)

		_, err = os.Stat(workDir)
		So(os.IsNotExist(err), ShouldBeTrue)
	})
}

func TestShouldFailRun(t *testing.T) {
	Convey("run fails on hard failures or timeout budget overrun", t, func() {
		So(shouldFailRun(0, 0, 0), ShouldBeFalse)
		So(shouldFailRun(0, 1, 0), ShouldBeTrue)
		So(shouldFailRun(0, 1, 1), ShouldBeFalse)
		So(shouldFailRun(0, 2, 1), ShouldBeTrue)
		So(shouldFailRun(1, 0, 5), ShouldBeTrue)
		So(shouldFailRun(1, 1, 1), ShouldBeTrue)
		So(shouldFailRun(0, 0, 5), ShouldBeFalse)
	})
}

func TestIsTimeoutError(t *testing.T) {
	Convey("timeout error classification", t, func() {
		So(isTimeoutError(nil), ShouldBeFalse)
		So(isTimeoutError(errSomethingElse), ShouldBeFalse)
		So(isTimeoutError(errIOTimeout), ShouldBeTrue)
		So(isTimeoutError(errDeadlineExceeded), ShouldBeTrue)
		So(isTimeoutError(errClosedConn), ShouldBeTrue)
		So(isTimeoutError(errUnexpectedEOFMsg), ShouldBeTrue)
		So(isTimeoutError(io.ErrUnexpectedEOF), ShouldBeTrue)
		So(isTimeoutError(&timeoutNetError{}), ShouldBeTrue)
	})
}

func TestRetryOnTimeoutError(t *testing.T) {
	Convey("succeeds without retry", t, func() {
		attempts := 0
		err := retryOnTimeoutError(0, func() error {
			attempts++

			return nil
		})
		So(err, ShouldBeNil)
		So(attempts, ShouldEqual, 1)
	})

	Convey("retries timeout-class errors then succeeds", t, func() {
		attempts := 0
		err := retryOnTimeoutError(0, func() error {
			attempts++
			if attempts < maxSeedPushAttempts {
				return errClosedConn
			}

			return nil
		})
		So(err, ShouldBeNil)
		So(attempts, ShouldEqual, maxSeedPushAttempts)
	})

	Convey("returns the last timeout error after exhausting attempts", t, func() {
		attempts := 0
		err := retryOnTimeoutError(0, func() error {
			attempts++

			return errIOTimeout
		})
		So(err, ShouldEqual, errIOTimeout)
		So(attempts, ShouldEqual, maxSeedPushAttempts)
	})

	Convey("does not retry non-timeout errors", t, func() {
		attempts := 0
		err := retryOnTimeoutError(0, func() error {
			attempts++

			return errSomethingElse
		})
		So(err, ShouldEqual, errSomethingElse)
		So(attempts, ShouldEqual, 1)
	})
}

type timeoutNetError struct{}

func (e *timeoutNetError) Error() string   { return "read tcp: i/o timeout" }
func (e *timeoutNetError) Timeout() bool   { return true }
func (e *timeoutNetError) Temporary() bool { return true }

var _ net.Error = (*timeoutNetError)(nil)

func TestUpdateStatsTimeoutCount(t *testing.T) {
	Convey("timeoutErrorCount increments only for timeout errors", t, func() {
		summary := newStatsSummary("test")

		updateStats(&summary, statsRecord{
			latency:    time.Second,
			isConnFail: true,
			err:        errIOTimeout,
		})
		updateStats(&summary, statsRecord{
			latency: time.Second,
			isErr:   true,
			err:     errUnexpectedStatus,
		})
		updateStats(&summary, statsRecord{
			latency:    time.Second,
			isConnFail: true,
			err:        errConnectionRefused,
		})

		So(summary.errorCount, ShouldEqual, 3)
		So(summary.timeoutErrorCount, ShouldEqual, 1)
	})
}

func TestGetRandomClientIPsAuthCreds(t *testing.T) {
	Convey("The password of the auth creds may contain colons", t, func() {
		client, err := getRandomClientIPs("user:pass:word", "http://127.0.0.1:8080", nil)
		So(err, ShouldBeNil)
		So(client.UserInfo, ShouldNotBeNil)
		So(client.UserInfo.Username, ShouldEqual, "user")
		So(client.UserInfo.Password, ShouldEqual, "pass:word")
	})

	Convey("Auth creds without a colon do not panic", t, func() {
		client, err := getRandomClientIPs("user", "http://127.0.0.1:8080", nil)
		So(err, ShouldBeNil)
		So(client.UserInfo, ShouldNotBeNil)
		So(client.UserInfo.Username, ShouldEqual, "user")
		So(client.UserInfo.Password, ShouldEqual, "")
	})
}

func TestGetIPsFromCIDR(t *testing.T) {
	Convey("The network and broadcast addresses are left out", t, func() {
		ips, err := getIPsFromCIDR("10.0.0.0/30", 1000)
		So(err, ShouldBeNil)
		So(ips, ShouldResemble, []string{"10.0.0.1", "10.0.0.2"})
	})

	Convey("A /31 range uses both of its addresses", t, func() {
		ips, err := getIPsFromCIDR("10.0.0.0/31", 1000)
		So(err, ShouldBeNil)
		So(ips, ShouldResemble, []string{"10.0.0.0", "10.0.0.1"})
	})

	Convey("A /32 range does not panic and uses its only address", t, func() {
		ips, err := getIPsFromCIDR("10.0.0.5/32", 1000)
		So(err, ShouldBeNil)
		So(ips, ShouldResemble, []string{"10.0.0.5"})
	})

	Convey("A /128 range does not panic and uses its only address", t, func() {
		ips, err := getIPsFromCIDR("::1/128", 1000)
		So(err, ShouldBeNil)
		So(ips, ShouldResemble, []string{"::1"})
	})

	Convey("The limit only counts usable addresses", t, func() {
		ips, err := getIPsFromCIDR("10.0.0.0/24", 5)
		So(err, ShouldBeNil)
		So(ips, ShouldResemble, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"})
	})

	Convey("The broadcast address is not returned when the limit is large", t, func() {
		ips, err := getIPsFromCIDR("10.0.0.0/24", 1000)
		So(err, ShouldBeNil)
		So(ips, ShouldHaveLength, 254)
		So(ips[len(ips)-1], ShouldEqual, "10.0.0.254")
	})

	Convey("An invalid cidr returns an error", t, func() {
		_, err := getIPsFromCIDR("not-a-cidr", 1000)
		So(err, ShouldNotBeNil)
	})
}

// The addresses returned by getIPsFromCIDR are bound as the source of the clients, IPv6 ones included.
func TestGetRandomClientIPsAcceptsIPv6(t *testing.T) {
	for _, cidr := range []string{"127.0.0.1/32", "::1/128"} {
		ips, err := getIPsFromCIDR(cidr, 10)
		if err != nil {
			t.Fatalf("getIPsFromCIDR(%q): %v", cidr, err)
		}

		client, err := getRandomClientIPs("", "http://127.0.0.1:8080", ips)
		if err != nil {
			t.Fatalf("getRandomClientIPs for %q: %v", cidr, err)
		}

		if client == nil {
			t.Fatalf("getRandomClientIPs for %q returned no client", cidr)
		}
	}
}
