package main

import (
	"os"
	"regexp"

	distspec "github.com/opencontainers/distribution-spec/specs-go"
	"github.com/spf13/cobra"

	"zotregistry.dev/zot/v2/pkg/buildinfo"
	"zotregistry.dev/zot/v2/pkg/log"
)

// NewPerfRootCmd creates the root command for "zb" - performance benchmark and stress.
func NewPerfRootCmd() *cobra.Command {
	showVersion := false

	var auth, workdir, repo, outFmt, srcIPs, srcCIDR, testRegexStr, upstreamServerURL string

	var concurrency, requests, maxTimeoutFailures int

	var skipCleanup, listTests bool

	rootCmd := &cobra.Command{
		Use:   "zb <url>",
		Short: "`zb`",
		Long:  "`zb`",
		Run: func(cmd *cobra.Command, args []string) {
			if showVersion {
				logger := log.NewLogger("info", "")
				logger.Info().Str("distribution-spec", distspec.Version).Str("commit", buildinfo.Commit).
					Str("binary-type", buildinfo.BinaryType).Str("go version", buildinfo.GoVersion).Msg("version")

				return
			}

			var testRegex *regexp.Regexp

			if testRegexStr != "" {
				var err error

				testRegex, err = regexp.Compile(testRegexStr)
				if err != nil {
					panic("Test filter regex was invalid: " + err.Error())
				}
			}

			if listTests {
				ListTests(testRegex)

				return
			}

			if len(args) == 0 {
				_ = cmd.Usage()
				cmd.SilenceErrors = false

				return
			}

			url := args[0]

			if concurrency < 1 {
				panic("concurrency must be at least 1")
			}

			if requests < concurrency {
				panic("requests cannot be less than concurrency")
			}

			if maxTimeoutFailures < 0 {
				panic("max-timeout-failures cannot be negative")
			}

			if outFmt != "" && outFmt != "stdout" && outFmt != cicdFmt {
				panic("output-format must be stdout or ci-cd")
			}

			requests = concurrency * (requests / concurrency)

			Perf(
				workdir, url, auth, repo, concurrency, requests, outFmt,
				srcIPs, srcCIDR, skipCleanup, testRegex, upstreamServerURL, maxTimeoutFailures,
			)
		},
	}

	rootCmd.Flags().StringVarP(&auth, "auth-creds", "A", "",
		"Use colon-separated BASIC auth creds")
	rootCmd.Flags().StringVarP(&srcIPs, "src-ips", "i", "",
		"Use comma-separated ips to make requests from, src-ips and src-cidr are mutually exclusive")
	rootCmd.Flags().StringVarP(&srcCIDR, "src-cidr", "s", "",
		"Use specified cidr to obtain ips to make requests from, src-ips and src-cidr are mutually exclusive")
	rootCmd.Flags().StringVarP(&workdir, "working-dir", "d", "",
		"Use specified directory to store test data (a temporary zb-* subdirectory is created and removed on exit)")
	rootCmd.Flags().StringVarP(&repo, "repo", "r", "",
		"Use specified repo on remote registry for test data")
	rootCmd.Flags().IntVarP(&concurrency, "concurrency", "c", 1,
		"Number of multiple requests to make at a time")
	rootCmd.Flags().IntVarP(&requests, "requests", "n", 1,
		"Number of requests to perform")
	rootCmd.Flags().IntVar(&maxTimeoutFailures, "max-timeout-failures", 0,
		"Max timeout failures allowed across the run (default 0); non-timeout failures always fail")
	rootCmd.Flags().StringVarP(&outFmt, "output-format", "o", "",
		"Output format of test results: stdout (default), ci-cd")
	rootCmd.Flags().BoolVar(&skipCleanup, "skip-cleanup", false,
		"Skip clean up of pushed repos from remote registry after running benchmark (default false)")
	rootCmd.Flags().StringVarP(&testRegexStr, "test-regex", "t", "",
		"Optional regex for selectively running tests. If blank, all tests are run by default.")
	rootCmd.Flags().BoolVarP(&listTests, "list-tests", "l", false,
		"Print a list of all available tests. When used together with test regex, lists the tests that match the regex.")
	rootCmd.Flags().StringVarP(&upstreamServerURL, "upstream-server-url", "u", "",
		"Sets the upstream server URL for sync tests. Must be provided for sync tests.")

	rootCmd.MarkFlagsMutuallyExclusive("src-ips", "src-cidr")

	// "version"
	rootCmd.Flags().BoolVarP(&showVersion, "version", "v", false, "Show the version and exit")

	return rootCmd
}

func main() {
	if err := NewPerfRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}
