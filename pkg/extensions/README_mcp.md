# `mcp`

> **Experimental.** Tool names, inputs, results and configuration may change.

`mcp` exposes a read-only [Model Context Protocol](https://modelcontextprotocol.io) endpoint at `/v2/_zot/ext/mcp`
so that AI assistants and agents can ask questions about the images in the registry. zot does not run or call any AI
model: it only answers tool calls from MCP clients. See the
[design proposal](https://github.com/project-zot/zot/pull/4832) for the full design and security model.

The endpoint uses the Streamable HTTP transport in stateless mode, so any zot instance can answer any request.

## Requirements

- zot built with the `mcp` build tag (included in the default `EXTENSIONS` of the `Makefile`).
- The `search` extension enabled.
- `extensions.mcp.enable` set to `true`.

## Security

- Authentication is required by default, even when the registry allows anonymous pulls.
- Every result is filtered by zot's repository access control: an agent never sees a repository its identity cannot
  read. A repository that does not exist and one the caller cannot read return the same error.
- `access.allowedUsers` and `access.allowedGroups` restrict who may use MCP at all.
- `get_image` and `list_referrers` check access against the requested tag or digest, so access policy conditions on
  `req.tag`, `req.digest` or `req.reference` apply as they do to a pull. `search_images` leaves out a newest image
  whose tag the caller cannot read.
- Cross-origin browser requests are rejected unless their origin is listed in `http.allowOrigin`. Listed origins
  receive CORS headers naming that origin only; a wildcard (`*`) trusts no origin.
- Disabling the extension, or changing its access policy, tools or limits, takes effect on a configuration reload.
- Repository names, tags, annotations and descriptions are written by image publishers. They are returned as data,
  stripped of control characters and length-limited. MCP clients must not treat them as instructions.

## Configuration

```json
"extensions": {
  "search": { "enable": true },
  "mcp": {
    "enable": true,
    "access": {
      "allowAnonymous": false,
      "allowedUsers": [],
      "allowedGroups": ["ai-agents"]
    },
    "tools": {
      "allow": [],
      "deny": ["list_referrers"]
    },
    "limits": {
      "maxResults": 50,
      "callTimeout": "30s"
    }
  }
}
```

| Field | Default | Description |
| --- | --- | --- |
| `enable` | `false` | Enables the endpoint |
| `access.allowAnonymous` | `false` | Admits unauthenticated callers |
| `access.allowedUsers` / `access.allowedGroups` | all authenticated users | Restricts who may use MCP |
| `tools.allow` | none | Enables tools that are off by default |
| `tools.deny` | none | Disables tools; takes precedence over `allow` |
| `limits.maxResults` | `50` | Maximum items in each list a call returns, 1 to 100 |
| `limits.callTimeout` | `30s` | Maximum duration of one call; a call that runs longer fails |

## Tools

All tools are annotated as read-only and idempotent.

| Tool | Inputs | Returns |
| --- | --- | --- |
| `search_images` | `query` (required), `limit` (1 to 100, default 20) | Matching repositories with newest image, last update, platforms (with `totalPlatforms`) and size; `total` and `truncated` |
| `get_image` | `image` (required): `repository:tag` | Digest, media type, per-platform manifests, size, push time, descriptive annotations and signatures; `totalManifests` and `truncated` |
| `list_referrers` | `image` (required): `repository:tag` or `repository@digest`, `artifactTypes` | OCI referrers such as SBOMs and attestations; `total` and `truncated` |

`limits.callTimeout` is checked between metadata lookups: a lookup that is already running is not interrupted, but a
call that runs past the limit returns an error instead of a late result.

`list_referrers` is not a complete signature check: zot records signatures separately, so use `get_image` to find
out whether an image is signed.

## Client setup

Point an MCP client at the endpoint and pass credentials for a dedicated agent identity, preferably an API key with
an expiry. For example, for a client that accepts a JSON server list:

```json
{
  "mcpServers": {
    "zot": {
      "type": "http",
      "url": "https://zot.example.com/v2/_zot/ext/mcp",
      "headers": { "Authorization": "Basic <base64 of user:api-key>" }
    }
  }
}
```

## Testing

See [test/mcpclient/README.md](../../test/mcpclient/README.md) for how the extension is tested, including the
blackbox suite and the client used for load tests.
