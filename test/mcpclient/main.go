// Command mcpclient is a test client for zot's MCP endpoint, built on the official MCP Go SDK.
// It is used by test/blackbox/mcp.bats and for load tests; it is not shipped. See README.md.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"
)

// Exit codes let scripts tell a tool error, which is often the expected outcome of a test, from
// a client or connection failure.
const (
	exitFailure   = 1
	exitToolError = 2
	exitLoadError = 3

	defaultTimeout     = 30 * time.Second
	defaultConcurrency = 10
	defaultRequests    = 1000
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(exitCode(err))
	}
}

func exitCode(err error) int {
	switch {
	case errors.Is(err, errToolFailed):
		return exitToolError
	case errors.Is(err, errTooManyFailures):
		return exitLoadError
	default:
		return exitFailure
	}
}

func newRootCmd() *cobra.Command {
	conn := connection{}

	rootCmd := &cobra.Command{
		Use:           "mcpclient",
		Short:         "Test client for the zot MCP endpoint",
		SilenceUsage:  true,
		SilenceErrors: false,
	}

	flags := rootCmd.PersistentFlags()
	flags.StringVar(&conn.url, "url", "", "MCP endpoint, for example http://127.0.0.1:8080/v2/_zot/ext/mcp")
	flags.StringVarP(&conn.username, "user", "u", "", "username for basic authentication")
	flags.StringVarP(&conn.password, "password", "p", "",
		"password or API key; defaults to the MCP_PASSWORD environment variable")
	flags.DurationVar(&conn.timeout, "timeout", defaultTimeout, "timeout of one HTTP request")

	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if conn.url == "" {
			return fmt.Errorf("%w: --url is required", errInvalidArguments)
		}

		if conn.password == "" {
			conn.password = os.Getenv("MCP_PASSWORD")
		}

		return nil
	}

	rootCmd.AddCommand(newToolsCmd(&conn), newCallCmd(&conn), newLoadCmd(&conn))

	return rootCmd
}

func newToolsCmd(conn *connection) *cobra.Command {
	return &cobra.Command{
		Use:   "tools",
		Short: "List the tools the caller is offered, one per line",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			session, err := conn.connect(cmd.Context())
			if err != nil {
				return err
			}

			defer session.Close()

			result, err := session.ListTools(cmd.Context(), nil)
			if err != nil {
				return err
			}

			for _, tool := range result.Tools {
				fmt.Fprintln(cmd.OutOrStdout(), tool.Name)
			}

			return nil
		},
	}
}

func newCallCmd(conn *connection) *cobra.Command {
	return &cobra.Command{
		Use:   "call <tool> [json-arguments]",
		Short: "Call a tool and print its structured result as JSON",
		Long: "Call a tool and print its structured result as JSON. When the tool returns an error, " +
			"its message is printed and the exit code is 2.",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			calls, err := parseToolCalls(args)
			if err != nil {
				return err
			}

			session, err := conn.connect(cmd.Context())
			if err != nil {
				return err
			}

			defer session.Close()

			output, err := callTool(cmd.Context(), session, calls[0])
			if err != nil {
				return err
			}

			return writeJSON(cmd.OutOrStdout(), output)
		},
	}
}

func newLoadCmd(conn *connection) *cobra.Command {
	opts := loadOptions{}

	loadCmd := &cobra.Command{
		Use:   "load <tool> <json-arguments> [<tool> <json-arguments>...]",
		Short: "Call tools from concurrent agents and print latency and error statistics as JSON",
		Long: "Each of --concurrency agents opens its own MCP session and calls the given tools " +
			"round-robin, until --requests calls were made or, when set, --duration has passed. " +
			"The exit code is 3 when the error rate exceeds --max-error-rate.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.concurrency < 1 || opts.duration < 0 || (opts.duration == 0 && opts.requests < 1) {
				return fmt.Errorf("%w: --concurrency and --requests or --duration must be positive", errInvalidArguments)
			}

			calls, err := parseToolCalls(args)
			if err != nil {
				return err
			}

			summary := runLoad(cmd.Context(), *conn, calls, opts)

			if err := writeJSON(cmd.OutOrStdout(), summary); err != nil {
				return err
			}

			if summary.failed(opts.maxErrorRate) {
				return fmt.Errorf("%w: %.4f, %d agents could not connect",
					errTooManyFailures, summary.ErrorRate, summary.ConnectErrors)
			}

			return nil
		},
	}

	flags := loadCmd.Flags()
	flags.IntVarP(&opts.concurrency, "concurrency", "c", defaultConcurrency, "number of concurrent agents")
	flags.IntVarP(&opts.requests, "requests", "n", defaultRequests, "total number of calls, unless --duration is set")
	flags.DurationVarP(&opts.duration, "duration", "d", 0, "run for this long instead of a number of calls")
	flags.Float64Var(&opts.maxErrorRate, "max-error-rate", 0, "highest acceptable share of failed calls, 0 to 1")

	return loadCmd
}

func writeJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")

	return encoder.Encode(value)
}
