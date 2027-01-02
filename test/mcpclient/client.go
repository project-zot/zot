package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const clientName = "zot-mcp-test-client"

var (
	errToolFailed       = errors.New("tool returned an error")
	errInvalidArguments = errors.New("invalid arguments")
)

// connection holds how to reach and authenticate to an MCP endpoint.
type connection struct {
	url      string
	username string
	password string
	timeout  time.Duration
}

// basicAuthTransport adds HTTP basic credentials to every request. zot accepts API keys as the
// password of basic credentials, so it covers both passwords and API keys.
type basicAuthTransport struct {
	username string
	password string
	base     http.RoundTripper
}

func (t *basicAuthTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request = request.Clone(request.Context())
	request.SetBasicAuth(t.username, t.password)

	return t.base.RoundTrip(request)
}

// connect opens an MCP client session. Every session uses its own HTTP client, so that load
// workers behave like independent agents.
func (conn connection) connect(ctx context.Context) (*gomcp.ClientSession, error) {
	httpClient := &http.Client{Timeout: conn.timeout, Transport: http.DefaultTransport}

	if transport, ok := http.DefaultTransport.(*http.Transport); ok {
		httpClient.Transport = transport.Clone()
	}

	if conn.username != "" {
		httpClient.Transport = &basicAuthTransport{
			username: conn.username,
			password: conn.password,
			base:     httpClient.Transport,
		}
	}

	client := gomcp.NewClient(&gomcp.Implementation{Name: clientName, Version: "v0"}, nil)

	return client.Connect(ctx, &gomcp.StreamableClientTransport{
		Endpoint:             conn.url,
		HTTPClient:           httpClient,
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
	}, nil)
}

// toolCall is one tool invocation: a tool name and its JSON arguments.
type toolCall struct {
	name      string
	arguments map[string]any
}

// parseToolCalls reads "tool [json]" pairs. The JSON arguments of a tool may be left out only
// for the last tool.
func parseToolCalls(args []string) ([]toolCall, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("%w: a tool name is required", errInvalidArguments)
	}

	calls := []toolCall{}

	for index := 0; index < len(args); index += 2 {
		call := toolCall{name: args[index], arguments: map[string]any{}}

		if index+1 < len(args) {
			if err := json.Unmarshal([]byte(args[index+1]), &call.arguments); err != nil {
				return nil, fmt.Errorf("%w: arguments of %s are not a JSON object: %w", errInvalidArguments, call.name, err)
			}
		}

		calls = append(calls, call)
	}

	return calls, nil
}

// callTool calls a tool and returns its structured result. A result flagged as a tool error is
// returned as errToolFailed, with the text the server gave.
func callTool(ctx context.Context, session *gomcp.ClientSession, call toolCall) (any, error) {
	result, err := session.CallTool(ctx, &gomcp.CallToolParams{Name: call.name, Arguments: call.arguments})
	if err != nil {
		return nil, err
	}

	if result.IsError {
		return nil, fmt.Errorf("%w: %s", errToolFailed, resultText(result))
	}

	return result.StructuredContent, nil
}

func resultText(result *gomcp.CallToolResult) string {
	texts := []string{}

	for _, content := range result.Content {
		if text, ok := content.(*gomcp.TextContent); ok {
			texts = append(texts, text.Text)
		}
	}

	return strings.Join(texts, "\n")
}
