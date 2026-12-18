# Testing the MCP extension

This page describes how the MCP extension (`pkg/extensions/README_mcp.md`) is tested, and documents `mcpclient`, the
test client in this directory.

## Test layers

| Layer | Where | What it covers | Runs in |
| --- | --- | --- | --- |
| Unit | `pkg/extensions/mcp/*_test.go` | Access policy, tool catalog and limits, input validation, result shaping and sanitizing, error paths, CORS, configuration reloads, through an SDK client connected to the handler | `make test` |
| Integration | `pkg/extensions/extension_mcp_test.go`, `pkg/cli/server/extensions_mcp_test.go` | A real zot controller with htpasswd and access control, route setup, config validation | `make test` |
| Blackbox | `test/blackbox/mcp.bats` | The released `zot` binary, as an agent would use it: real authentication, groups and API keys, images pushed with `skopeo`, an SBOM attached with `oras`, CORS, and a short load run | `make run-blackbox-ci` (`registry` shard) |
| Scale | `mcpclient load`, by hand or in a scheduled job | Throughput, latency and errors under concurrent agents and large registries | Not in CI yet, see below |

The blackbox and scale layers use `mcpclient`, which is built on the official MCP Go SDK that zot already depends on.
They exercise the same protocol implementation as real agents, without adding a dependency to `go.mod`. `curl` is
used where the test is about HTTP rather than MCP: authentication status codes and CORS headers.

## mcpclient

```console
go build -o bin/mcpclient ./test/mcpclient
export MCP_PASSWORD=<password or API key>
URL=http://127.0.0.1:8080/v2/_zot/ext/mcp
```

| Command | What it does | Exit code |
| --- | --- | --- |
| `mcpclient --url $URL -u agent tools` | Lists the tools the caller is offered | 0, or 1 on failure |
| `mcpclient --url $URL -u agent call get_image '{"image":"app:1.0"}'` | Calls a tool and prints its structured result as JSON | 2 when the tool returns an error, such as an image that is missing or not readable |
| `mcpclient --url $URL -u agent load -c 20 -d 60s search_images '{"query":"app"}' get_image '{"image":"app:1.0"}'` | Runs concurrent agents that call the tools round-robin, then prints statistics as JSON | 3 when the error rate exceeds `--max-error-rate` (default 0) |

In a load run, each of the `--concurrency` agents opens its own MCP session over its own HTTP connections, like
independent agents. A run stops after `--requests` calls (default 1000) or, when set, after `--duration`. The output is:

```json
{
  "concurrency": 20,
  "requests": 41210,
  "succeeded": 41210,
  "toolErrors": 0,
  "transportErrors": 0,
  "connectErrors": 0,
  "errorRate": 0,
  "durationSeconds": 60.01,
  "requestsPerSecond": 686.7,
  "latencyMs": { "p50": 27.1, "p90": 41.9, "p99": 66.3, "max": 140.2 }
}
```

The numbers above only show the format; they are not a baseline.

## Scale testing

The cost of a call depends on the registry more than on the request:

- `search_images` scans every repository the caller can read and ranks the matches, then loads image metadata only for
  the returned page. Its cost grows with the number of repositories and is bounded by `limits.maxResults`.
- `get_image` and `list_referrers` look up one repository; their cost grows with the number of tags, manifests in an
  index, signatures and referrers, and is bounded by `limits.maxResults`.
- Every call is authorized against the caller's access policy, and conditions on the reference are evaluated per
  image.

A scale run therefore varies these dimensions, one at a time, against a baseline:

| Dimension | Values to try |
| --- | --- |
| Concurrent agents | 1, 10, 50, 200 |
| Repositories | 100, 1,000, 10,000 |
| Tags per repository | 1, 100 |
| Referrers per image | 0, 50 |
| Metadata backend | BoltDB, Redis, DynamoDB |
| Tool mix | search only, `get_image` only, the three tools mixed |
| `limits.maxResults` | 10, 100 |

For each run, record requests per second, p50, p99 and the maximum latency, the error rate, and zot's CPU and memory.
Compare with the same run on the previous release.

Copying one small image to many repositories is fast, since the blobs are shared:

```console
for i in $(seq 1 1000); do
  skopeo --insecure-policy copy --dest-creds admin:$ADMIN_PASS --dest-tls-verify=false \
    oci:busybox:1.36 docker://127.0.0.1:8080/scale/app-$i:1.0
done

mcpclient --url $URL -u agent load -c 50 -d 120s search_images '{"query":"app"}'
```

All agents of a run share one identity. To measure many identities, start one `mcpclient load` per identity in
parallel.

Next steps, to be agreed with the maintainers:

1. Add an MCP scenario to the scheduled benchmark jobs, with a seeded registry, so that latency regressions are
   tracked like those of `zb`.
2. Measure the effect of a call timeout on a large BoltDB registry, where the metadata lookups do not observe the
   deadline yet.
