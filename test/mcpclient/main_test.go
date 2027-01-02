package main //nolint:testpackage // separate binary

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	. "github.com/smartystreets/goconvey/convey"
)

const (
	testUser     = "agent"
	testPassword = "secret"
)

var errTestTool = errors.New("image not found")

type echoInput struct {
	Text string `json:"text,omitempty"`
}

type echoOutput struct {
	Text string `json:"text"`
}

// newTestServer serves an MCP endpoint with an echo tool and a tool that always fails, behind
// basic authentication.
func newTestServer() *httptest.Server {
	handler := gomcp.NewStreamableHTTPHandler(func(*http.Request) *gomcp.Server {
		server := gomcp.NewServer(&gomcp.Implementation{Name: "test"}, nil)

		gomcp.AddTool(server, &gomcp.Tool{Name: "echo"},
			func(ctx context.Context, _ *gomcp.CallToolRequest, input echoInput) (*gomcp.CallToolResult, echoOutput, error) {
				return nil, echoOutput(input), nil
			})
		gomcp.AddTool(server, &gomcp.Tool{Name: "fail"},
			func(ctx context.Context, _ *gomcp.CallToolRequest, input echoInput) (*gomcp.CallToolResult, echoOutput, error) {
				return nil, echoOutput{}, errTestTool
			})

		return server
	}, &gomcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})

	return httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if username, password, ok := request.BasicAuth(); !ok || username != testUser || password != testPassword {
			response.WriteHeader(http.StatusUnauthorized)

			return
		}

		handler.ServeHTTP(response, request)
	}))
}

func execute(args ...string) (string, error) {
	cmd := newRootCmd()
	output := &bytes.Buffer{}

	cmd.SetOut(output)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)

	err := cmd.Execute()

	return output.String(), err
}

func TestCommands(t *testing.T) {
	server := newTestServer()
	defer server.Close()

	auth := []string{"--url", server.URL, "--user", testUser, "--password", testPassword}

	Convey("tools lists the tools", t, func() {
		output, err := execute(append(auth, "tools")...)
		So(err, ShouldBeNil)
		So(output, ShouldEqual, "echo\nfail\n")
	})

	Convey("call prints the structured result", t, func() {
		output, err := execute(append(auth, "call", "echo", `{"text":"hello"}`)...)
		So(err, ShouldBeNil)

		result := echoOutput{}
		So(json.Unmarshal([]byte(output), &result), ShouldBeNil)
		So(result.Text, ShouldEqual, "hello")
	})

	Convey("A tool error has its own exit code", t, func() {
		_, err := execute(append(auth, "call", "fail")...)
		So(errors.Is(err, errToolFailed), ShouldBeTrue)
		So(err.Error(), ShouldContainSubstring, "image not found")
		So(exitCode(err), ShouldEqual, exitToolError)
	})

	Convey("Invalid arguments are rejected", t, func() {
		_, err := execute(append(auth, "call", "echo", "not json")...)
		So(errors.Is(err, errInvalidArguments), ShouldBeTrue)
		So(exitCode(err), ShouldEqual, exitFailure)

		_, err = execute("tools")
		So(errors.Is(err, errInvalidArguments), ShouldBeTrue)

		_, err = execute(append(auth, "load", "--concurrency", "0", "echo")...)
		So(errors.Is(err, errInvalidArguments), ShouldBeTrue)

		_, err = execute(append(auth, "load", "--duration=-1s", "--requests", "2", "echo")...)
		So(errors.Is(err, errInvalidArguments), ShouldBeTrue)

		_, err = execute(append(auth, "load", "echo", "[]")...)
		So(errors.Is(err, errInvalidArguments), ShouldBeTrue)

		_, err = parseToolCalls(nil)
		So(errors.Is(err, errInvalidArguments), ShouldBeTrue)
	})

	Convey("Bad credentials fail to connect", t, func() {
		_, err := execute("--url", server.URL, "--user", testUser, "--password", "wrong", "tools")
		So(err, ShouldNotBeNil)

		_, err = execute("--url", server.URL, "call", "echo")
		So(err, ShouldNotBeNil)
	})

	Convey("The password can come from the environment", t, func() {
		t.Setenv("MCP_PASSWORD", testPassword)

		_, err := execute("--url", server.URL, "--user", testUser, "tools")
		So(err, ShouldBeNil)
	})

	Convey("load reports statistics", t, func() {
		output, err := execute(append(auth, "load", "-c", "4", "-n", "40", "echo", `{"text":"a"}`)...)
		So(err, ShouldBeNil)

		summary := LoadSummary{}
		So(json.Unmarshal([]byte(output), &summary), ShouldBeNil)
		So(summary.Requests, ShouldEqual, 40)
		So(summary.Succeeded, ShouldEqual, 40)
		So(summary.ErrorRate, ShouldEqual, 0)
		So(summary.LatencyMs.Max, ShouldBeGreaterThanOrEqualTo, summary.LatencyMs.P50)

		output, err = execute(append(auth, "load", "-c", "2", "-d", "200ms", "echo", `{"text":"a"}`)...)
		So(err, ShouldBeNil)
		So(json.Unmarshal([]byte(output), &summary), ShouldBeNil)
		So(summary.Requests, ShouldBeGreaterThan, 0)
	})

	Convey("load fails when the error budget is exceeded", t, func() {
		output, err := execute(append(auth, "load", "-c", "2", "-n", "10", "echo", `{"text":"a"}`, "fail", "{}")...)
		So(errors.Is(err, errTooManyFailures), ShouldBeTrue)
		So(exitCode(err), ShouldEqual, exitLoadError)

		summary := LoadSummary{}
		So(json.Unmarshal([]byte(output), &summary), ShouldBeNil)
		So(summary.ToolErrors, ShouldEqual, 5)
		So(summary.ErrorRate, ShouldEqual, 0.5)

		_, err = execute(append(auth, "load", "-c", "2", "-n", "10", "--max-error-rate", "0.5",
			"echo", `{"text":"a"}`, "fail", "{}")...)
		So(err, ShouldBeNil)
	})

	Convey("Agents that cannot connect fail the run", t, func() {
		output, err := execute("--url", server.URL, "load", "-c", "2", "-n", "10", "echo")
		So(errors.Is(err, errTooManyFailures), ShouldBeTrue)

		summary := LoadSummary{}
		So(json.Unmarshal([]byte(output), &summary), ShouldBeNil)
		So(summary.ConnectErrors, ShouldEqual, 2)
	})

	Convey("Transport failures are counted", t, func() {
		// This server accepts the session, then fails every tool call with an HTTP error.
		failing := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			body, err := io.ReadAll(request.Body)
			if err != nil || strings.Contains(string(body), "tools/call") {
				response.WriteHeader(http.StatusInternalServerError)

				return
			}

			request.Body = io.NopCloser(bytes.NewReader(body))
			request.SetBasicAuth(testUser, testPassword)
			server.Config.Handler.ServeHTTP(response, request)
		}))
		defer failing.Close()

		output, err := execute("--url", failing.URL, "load", "-c", "2", "-n", "6", "echo")
		So(errors.Is(err, errTooManyFailures), ShouldBeTrue)

		summary := LoadSummary{}
		So(json.Unmarshal([]byte(output), &summary), ShouldBeNil)
		So(summary.TransportErrors, ShouldEqual, 6)
		So(summary.ConnectErrors, ShouldEqual, 0)
	})
}

func TestStatistics(t *testing.T) {
	Convey("Percentiles use the nearest rank", t, func() {
		latencies := []time.Duration{}
		for index := 1; index <= 100; index++ {
			latencies = append(latencies, time.Duration(index)*time.Millisecond)
		}

		So(percentile(latencies, 50), ShouldEqual, 50)
		So(percentile(latencies, 99), ShouldEqual, 99)
		So(percentile(latencies, 100), ShouldEqual, 100)
		So(percentile(nil, 50), ShouldEqual, 0)
		So(percentile(latencies[:1], 0), ShouldEqual, 1)
	})

	Convey("Summaries count every outcome", t, func() {
		summary := summarize([]workerResult{
			{latencies: []time.Duration{time.Millisecond}, toolErrors: 1},
			{transportErrors: 2},
			{connectFailed: true},
		}, 3, time.Second)
		So(summary.Requests, ShouldEqual, 4)
		So(summary.Succeeded, ShouldEqual, 1)
		So(summary.ErrorRate, ShouldEqual, 0.75)
		So(summary.ConnectErrors, ShouldEqual, 1)
		So(summary.RequestsPerSecond, ShouldEqual, 4)
		So(summary.failed(1), ShouldBeTrue)

		empty := summarize(nil, 1, 0)
		So(empty.failed(1), ShouldBeTrue)
		So(empty.RequestsPerSecond, ShouldEqual, 0)
	})
}
