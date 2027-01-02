# MCP extension proposal: secure, read-only access to zot for AI agents

Tracking issue: [#4826][issue-4826] (revisits [#3164][issue-3164]).

## Context

This proposal adds an optional, read-only **MCP endpoint** to zot so that AI assistants and agents (for example
Claude, Cursor, VS Code, kagent or CI agents) can ask questions about the images a registry holds: what exists, what
is vulnerable, what an image appears to be built on, and whether it is signed.

The [Model Context Protocol][mcp] is an open standard for connecting AI applications to external systems. An MCP
server describes a set of *tools*; an AI client discovers them and calls them on the user's behalf. With this
extension, zot becomes an MCP server. It does not run or call any AI model itself.

The extension is **opt-in**, **read-only**, and **inherits zot's existing authentication and authorization**. It adds a
dedicated layer of agent-specific limits (who may use it, which tools, how often and how much) because automated
clients behave differently from humans and from container runtimes.

Prior work: [#3164][issue-3164] proposed an MCP endpoint. An early prototype with REST-style routes was merged and then
reverted ([#3166][pr-3166]). The draft [#3165][pr-3165] was later updated to use the official MCP Go SDK, with a
Streamable HTTP handler behind an `mcp` build tag and a single placeholder tool, and was closed after a period of
inactivity. This proposal builds on that SDK-based approach and adds what the draft did not cover: a defined capability
set, the identity and authorization model, usage limits and the operational design.

## Problem statement

zot already stores the information platform and security teams ask about every day: image metadata, vulnerability
scan results, base and derived image relationships, and supply-chain artifacts such as signatures and SBOMs. Today an
AI agent can only reach that information through custom integration code written separately for every AI
application, on top of the GraphQL API or the `zli` CLI.

At the same time, AI clients have converged on MCP as the common way to discover and call tools. zot already
participates in the MCP ecosystem as the registry that *stores* MCP server images ([#4708][pr-4708]) and is adding
AI model artifacts ([#4548][issue-4548]). Letting agents *query* zot through the same standard closes that gap with a
single, reviewed, secure integration instead of many ad hoc ones.

Example scenarios:

1. **Vulnerability triage.** A security engineer asks their assistant: *"Which of our images are affected by
   CVE-2026-1234, and which tags fix it?"* The agent queries zot and answers with only the repositories the engineer
   is allowed to read.
2. **Upgrade review.** A developer asks: *"What new vulnerabilities does `app:1.5` introduce compared to `app:1.4`?"*
   before promoting a release.
3. **Base image rebuilds.** A platform team asks: *"Which images are likely built on `alpine:3.20` and may need a
   rebuild?"* zot infers this from shared layers, so the agent presents the results as candidates.
4. **Supply-chain checks.** A CI agent verifies that an image is signed and has an SBOM before deployment.
5. **Operator control.** A registry administrator enables the feature for one group of users, restricts it to a
   subset of capabilities, caps usage per user, and turns it off without a restart if needed.

## Goals

- Let any MCP-compatible client query zot without custom integration code.
- Preserve zot's security posture: an agent can never see more than the identity it acts for.
- Give operators explicit control over agent access, independent of human and runtime access.
- Bound the cost an agent can impose on the registry.
- Keep the feature fully optional, with no impact when it is not enabled.
- Scale with zot, including multi-instance (cluster) deployments.

## Non-goals

- **Write or administrative operations** (push, delete, retag, sync, garbage collection, configuration). Any future
  write capability would require a separate proposal.
- **Hosting or calling an AI model inside zot.** The model always runs in the client.
- **Exposing arbitrary queries.** Agents call a fixed catalog of capabilities, not free-form GraphQL.
- **Serving blob or layer content.** Agents receive metadata only.
- **Replacing existing APIs.** The OCI distribution API, GraphQL search, `zli` and the UI are unchanged.

## Proposed design

### 1) Tools exposed to agents

Each capability is exposed as one MCP tool. The initial set has ten tools; all are read-only and task oriented, and each
is backed by data that zot's search extension already serves. Tools that depend on vulnerability scanning are offered
only when scanning is enabled, and they return only results from completed background scans (see Layer 4).

| # | Tool | Answers | Cost | Enabled by default |
|---|---|---|---|---|
| 1 | `search_images` | "Do we have a Redis image?" | Low | Yes |
| 2 | `get_repository` | "What tags exist for `team/api`?" | Medium | Yes |
| 3 | `get_image` | "Which platforms does `nginx:1.27` have, and is it signed?" | Low | Yes |
| 4 | `list_referrers` | "Does this image have an SBOM or attestations?" | Low | Yes |
| 5 | `list_image_vulnerabilities` | "What critical CVEs are in `app:1.5`?" | Medium | Yes |
| 6 | `compare_image_vulnerabilities` | "What does `app:1.5` add over `app:1.4`?" | Medium | Yes |
| 7 | `find_fixed_tags` | "Which `team/api` tag fixes CVE-2026-1234?" | Medium | Yes |
| 8 | `list_base_images` | "Which images might `app:1.5` be built on?" | High | No |
| 9 | `list_derived_images` | "Which images might be built on `alpine:3.20`?" | High | No |
| 10 | `find_images_by_vulnerability` | "Which images contain CVE-2026-1234?" | High | No |

The cost class reflects how much work a call can cause, and drives the usage limits and defaults described in the
[security model](#security-model):

- **Low:** reads the metadata of one image or its referrers, or runs the same repository-name search as zot's UI search
  box. No vulnerability data beyond cached summaries.
- **Medium:** work proportional to one repository's tags, or cached vulnerability results for one or two images.
- **High:** work proportional to every image in the registry, such as comparing layers or checking cached vulnerability
  results across all images. Disabled by default.

**Dependencies.** The extension reads through the search extension's metadata, so search must be enabled (`zot verify`
rejects MCP without it). Each capability is advertised only when the extensions it needs are built in and enabled: the
vulnerability tools need CVE scanning (trivy, configured today under `search.cve`), and signature verification details
need image trust. A build or configuration without them simply lists fewer tools. Moving the CVE configuration out of
the search extension, so that scanning can be enabled on its own, is worth considering as a separate change; MCP would
follow wherever that configuration lives.

Tool names, parameters and result fields below are proposed for review.

**Conventions shared by all tools**

- Every tool is annotated as read-only and idempotent (`readOnlyHint: true`, `idempotentHint: true`).
- Image references use `repository:tag`, or `repository@digest` where noted.
- Every paged tool takes `limit` and `offset`. `limit` defaults to 20 and is capped by the operator's `maxResults`
  setting, which each tool's input schema advertises as the maximum. Results report a total and a `truncated` flag;
  when more data exists, the agent passes `offset` to get the next page instead of retrying.
- The page bounds enrichment: signature and vulnerability data is computed only for the items that are returned. It
  does not always bound the lookup underneath. `get_repository` (GraphQL `getImageList`) still loads every tag of the
  repository and builds a summary for each before it pages, which is why it is medium cost. `list_base_images` and
  `list_derived_images` filter tags across every repository before the page, which is why they are high cost and off
  by default.
- Results are returned as structured JSON (`structuredContent`) plus a text copy for clients that only display text.
- Results that zot infers rather than verifies are labeled as such. Image lineage, for example, is derived from shared
  layers, not from build provenance, so lineage results carry `inferred: true`.
- Invalid input, unknown images and inaccessible repositories return a tool error (`isError: true`) with a hint for the
  next step. The message is the same whether a repository does not exist or the caller cannot read it.

**Tool reference**

Each tool maps to an operation that zot users can already perform today with `zli` or the zot API; the MCP extension
exposes the same data to agents with the limits described in the [security model](#security-model).

<table>
  <thead>
    <tr>
      <th>Tool</th>
      <th>Inputs</th>
      <th>Returns</th>
      <th>Equivalent <code>zli</code> command / zot API</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>search_images</code></td>
      <td>
        <code>query</code> (required): name or keyword<br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>Matching repositories with newest image, last update, platforms and size</td>
      <td>
        <code>zli search query redis</code><br>
        GraphQL <code>GlobalSearch</code>
      </td>
    </tr>
    <tr>
      <td><code>get_repository</code></td>
      <td>
        <code>repository</code> (required)<br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>
        One page of tags, newest first (requested with <code>sortBy: UPDATE_TIME</code>, since the query sorts
        alphabetically by default), each with digest, push time, size, signature status and cached vulnerability
        counts; total number of tags
      </td>
      <td>
        <code>zli search query &quot;team/api:&quot;</code><br>
        GraphQL <code>ImageList</code> (paginated)<br>
        REST <code>GET /v2/&lt;repo&gt;/tags/list</code>
      </td>
    </tr>
    <tr>
      <td><code>get_image</code></td>
      <td>
        <code>image</code> (required): <code>repository:tag</code>
      </td>
      <td>
        Digest, media type, per-platform manifests, size, push time and annotations. Signatures for each manifest
        as recorded in zot's signature metadata (including legacy cosign tag signatures): the tool (cosign or
        notation) and, when zot's <code>trust</code> extension verifies signatures, whether it is trusted and the
        signer. Cached vulnerability counts
      </td>
      <td>
        <code>zli image name nginx:1.27</code><br>
        GraphQL <code>Image</code><br>
        REST <code>GET /v2/&lt;repo&gt;/manifests/&lt;tag&gt;</code>
      </td>
    </tr>
    <tr>
      <td><code>list_referrers</code></td>
      <td>
        <code>image</code> (required): <code>repository:tag</code> or <code>repository@digest</code><br>
        <code>artifact_types</code>: optional filter<br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>
        OCI referrers of the image, such as SBOMs, attestations and signatures stored as referrers: artifact type,
        media type, digest, size and annotations. Not a complete signature check: zot records signatures separately,
        so <code>get_image</code> is the tool for "is this image signed?"
      </td>
      <td>
        <code>zli search subject nginx:1.27</code><br>
        GraphQL <code>Referrers</code><br>
        REST <code>GET /v2/&lt;repo&gt;/referrers/&lt;digest&gt;</code>
      </td>
    </tr>
    <tr>
      <td><code>list_image_vulnerabilities</code></td>
      <td>
        <code>image</code> (required): <code>repository:tag</code> or <code>repository@digest</code><br>
        <code>severity</code>: <code>CRITICAL</code>, <code>HIGH</code>, <code>MEDIUM</code>, <code>LOW</code> or
        <code>UNKNOWN</code><br>
        <code>search</code>: CVE ID or title<br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>
        Counts by severity; for each CVE its ID, severity, title and affected packages with installed and fixed versions
      </td>
      <td>
        <code>zli cve list app:1.5</code><br>
        GraphQL <code>CVEListForImage</code>
      </td>
    </tr>
    <tr>
      <td><code>compare_image_vulnerabilities</code></td>
      <td>
        <code>image</code> (required): image being evaluated<br>
        <code>compared_to</code> (required): reference image<br>
        <code>platform</code>: <code>os/arch</code><br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>
        <code>introduced</code>: CVEs only in <code>image</code>; <code>resolved</code>: CVEs only in
        <code>compared_to</code>
      </td>
      <td>
        <code>zli cve diff app:1.5 app:1.4</code><br>
        GraphQL <code>CVEDiffListForImages</code> (both directions)
      </td>
    </tr>
    <tr>
      <td><code>find_fixed_tags</code></td>
      <td>
        <code>cve_id</code> (required)<br>
        <code>repository</code> (required)<br>
        <code>platform</code>: <code>os/arch</code><br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>
        Tags in which the CVE appears fixed for at least one platform, newest first, each with its fixed platforms and
        their manifest digests. "Fixed" follows zot's existing heuristic, described below the table. With
        <code>platform</code>, only tags fixed for that platform
      </td>
      <td>
        <code>zli cve fixed team/api CVE-2026-1234</code><br>
        GraphQL <code>ImageListWithCVEFixed</code>
      </td>
    </tr>
    <tr>
      <td><code>list_base_images</code></td>
      <td>
        <code>image</code> (required): <code>repository:tag</code><br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>
        Candidate base images: images whose layers are a prefix of this image's layers. Inferred from shared layers,
        not verified build provenance; marked <code>inferred: true</code>. Repository, tag, digest, last update
      </td>
      <td>
        <code>zli image base app:1.5</code><br>
        GraphQL <code>BaseImageList</code>
      </td>
    </tr>
    <tr>
      <td><code>list_derived_images</code></td>
      <td>
        <code>image</code> (required): <code>repository:tag</code><br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>
        Candidate derived images: images whose layers start with this image's layers. Inferred from shared layers,
        not verified build provenance; marked <code>inferred: true</code>. Repository, tag, digest, last update
      </td>
      <td>
        <code>zli image derived alpine:3.20</code><br>
        GraphQL <code>DerivedImageList</code>
      </td>
    </tr>
    <tr>
      <td><code>find_images_by_vulnerability</code></td>
      <td>
        <code>cve_id</code> (required)<br>
        <code>platform</code>: <code>os/arch</code><br>
        <code>limit</code>: up to <code>maxResults</code>, default 20<br>
        <code>offset</code>: to get the next page
      </td>
      <td>
        Affected images: repository, tag, digest, last update; images without a completed scan are counted as
        <code>not_scanned</code>
      </td>
      <td>
        <code>zli cve affected CVE-2026-1234</code><br>
        GraphQL <code>ImageListForCVE</code>
      </td>
    </tr>
  </tbody>
</table>

**`find_fixed_tags` contract.** The tool wraps the same function as GraphQL `ImageListWithCVEFixed` and
`zli cve fixed` (`GetImageListWithCVEFixed`), whose behavior shapes the result:

- That function walks every tag and scans each manifest, so the cache-only check (see Layer 4) is made per manifest,
  before each scan, not once before the query.
- A manifest whose scan errors, or that is not scannable, counts as vulnerable there. The tool therefore records a
  cache miss itself and reports it as not scanned, never as still affected.
- When no tag of the repository is vulnerable, the function returns every tag. GraphQL and `zli` rely on that, so the
  tool does not change it; it reports this case explicitly instead of presenting every tag as a fix.
- `GetFixedTags` assumes a single timeline: a tag counts as fixed if it is newer than the last vulnerable one, so an
  older image may hold the fix while a newer one does not. A hit is described to the agent as that heuristic. For an
  index, only the manifests considered fixed are kept, so the platforms still affected are not part of the result.

**Example**

The entry for `list_image_vulnerabilities` in a `tools/list` response:

```json
{
  "name": "list_image_vulnerabilities",
  "title": "List image vulnerabilities",
  "description": "List known vulnerabilities in one image. Use severity to narrow the results.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "image": { "type": "string", "description": "repository:tag or repository@digest" },
      "severity": { "type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] },
      "search": { "type": "string", "description": "Filter by CVE ID or title" },
      "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 20 },
      "offset": { "type": "integer", "minimum": 0 }
    },
    "required": ["image"],
    "additionalProperties": false
  },
  "annotations": { "readOnlyHint": true, "idempotentHint": true }
}
```

The `maximum` of `limit` is the operator's configured `maxResults`, 50 in the
[example configuration](#operator-controls).

A call and its result (`structuredContent`, shortened):

```json
{ "name": "list_image_vulnerabilities", "arguments": { "image": "team/api:1.5", "severity": "CRITICAL" } }
```

```json
{
  "image": "team/api:1.5",
  "summary": { "total": 42, "critical": 1, "high": 6, "medium": 20, "low": 15 },
  "vulnerabilities": [
    {
      "id": "CVE-2026-1234",
      "severity": "CRITICAL",
      "title": "Example title",
      "packages": [{ "name": "openssl", "installed": "3.4.0", "fixed": "3.4.2" }]
    }
  ],
  "total": 1,
  "truncated": false
}
```

### 2) System context

zot exposes one new HTTP endpoint under its existing extension namespace (`/v2/_zot/ext/mcp`). The AI client owns the
conversation and the model; zot only answers tool calls. Agents can never cause zot to contact a destination of their
choosing. The extension adds no outbound calls of its own except optional audit forwarding to sinks that the operator
configures (see Layer 6); connections zot already makes to operator-configured services, such as LDAP or OIDC providers
during authentication, are unchanged. Existing clients (container runtimes, `zli`, the UI) keep using their current APIs
and are not affected.

```mermaid
flowchart LR
    user([Engineer / CI pipeline])
    subgraph client["AI client (outside zot)"]
        app["MCP client<br/>Claude, Cursor, kagent, ..."]
        llm["LLM provider"]
    end
    subgraph registry["zot registry"]
        mcp["MCP endpoint<br/>/v2/_zot/ext/mcp"]
        core["Existing zot services<br/>search, metadata, CVE scanning"]
    end
    user --> app
    app <--> llm
    app -- "MCP over HTTPS<br/>with user or agent credentials" --> mcp
    mcp --> core
```

### 3) Components

The MCP endpoint is a thin layer on top of existing zot services. It introduces no new storage and no new source of
truth: every answer comes from the same code paths that serve the search API and the UI.

```mermaid
flowchart TB
    req["Incoming request<br/>POST /v2/_zot/ext/mcp"]

    subgraph existing_edge["Existing zot HTTP layer (unchanged)"]
        tls["TLS, request size limits, security headers"]
        authn["Authentication: who are you?<br/>htpasswd, LDAP, OIDC, bearer, API keys, mTLS"]
        authz["Repository permissions<br/>existing access control: which repositories can you read?"]
    end

    subgraph mcp_ext["New: MCP extension"]
        policy["MCP access policy<br/>may this identity use MCP<br/>and this capability?<br/>narrows, never widens"]
        limits["MCP usage limits<br/>calls per minute, calls in flight,<br/>cost budget, timeouts,<br/>result caps"]
        proto["MCP protocol handler<br/>official MCP Go SDK, stateless"]
        catalog["Capability catalog<br/>fixed, reviewed, read-only queries"]
        shape["Response shaping<br/>compact, bounded, sanitized"]
        audit["Audit and metrics"]
    end

    subgraph existing_core["Existing zot services (unchanged)"]
        search["Search extension code<br/>called in process"]
        meta[("Metadata database<br/>permission-filtered")]
        cve["Vulnerability scanning"]
    end

    req --> tls --> authn --> authz --> policy --> limits --> proto --> catalog
    catalog --> search
    search --> meta
    search --> cve
    catalog --> shape --> proto
    policy -.-> audit
    limits -.-> audit
    catalog -.-> audit
```

Key design decisions:

- **Reuse zot's identity and permissions; add one narrow gate.** Authentication and repository permissions are zot's
  existing mechanisms, unchanged. The only new authorization element is the MCP access policy, which decides whether
  an identity may use the MCP endpoint and which capabilities it may call. It can only restrict access further; it
  never grants access to a repository the identity could not already read.
- **Reuse, don't duplicate.** Capabilities execute fixed, reviewed queries against zot's existing search layer
  in-process. Permission filtering and query budgets behave exactly as they do for the UI; vulnerability data is read
  only from completed scans (see Layer 4).
- **Official SDK.** The protocol layer uses the official [MCP Go SDK][go-sdk] rather than a custom implementation, so
  zot tracks the specification without maintaining protocol code. The SDK supports the current stateless revision of
  the specification and negotiates older revisions for existing clients.
- **Stateless transport.** MCP's Streamable HTTP transport is used in stateless mode: every request is
  self-contained and the endpoint keeps no session state, so a load balancer can send any request to any instance
  (see [Deployment and scaling](#5-deployment-and-scaling) for what instances must share).
- **Build-time and run-time opt-in.** The extension is compiled only into builds that include it and is active only
  when enabled in configuration, following the pattern of existing zot extensions.

### 4) Request lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant C as AI client
    participant Z as zot HTTP layer
    participant M as MCP extension
    participant S as Search and metadata
    participant A as Audit and metrics

    U->>C: "Which of my images have CVE-2026-1234?"
    C->>Z: POST /v2/_zot/ext/mcp (tools/list)
    Z->>Z: Authenticate, attach permissions
    Z->>M: Forward request
    M->>M: Check agent access policy
    M-->>C: Capabilities this identity may use
    C->>C: Model selects a capability
    C->>Z: POST /v2/_zot/ext/mcp (tools/call)
    Z->>Z: Authenticate, attach permissions
    Z->>M: Forward request
    M->>M: Policy check, rate and cost budget, validate arguments
    M->>S: Fixed query, caller's identity, timeout
    S->>S: Filter results to repositories the caller can read
    S-->>M: Results
    M->>M: Shape, truncate and sanitize
    M->>A: Record identity, capability, outcome, latency
    M-->>C: Bounded, structured result
    C-->>U: Answer in natural language
```

Denied or failed calls follow the same path and are also recorded. Errors returned to the agent never reveal whether a
repository exists if the caller cannot read it.

### 5) Deployment and scaling

Because the endpoint keeps no session state, it scales with zot itself: a load balancer can route MCP requests to any
instance without session affinity.

```mermaid
flowchart LR
    clients["AI clients"] --> lb["Load balancer / ingress<br/>TLS termination optional"]
    lb --> z1["zot instance 1<br/>MCP enabled"]
    lb --> z2["zot instance 2<br/>MCP enabled"]
    lb --> z3["zot instance N<br/>MCP enabled"]
    z1 & z2 & z3 --> shared[("Shared metadata database<br/>e.g. Redis or DynamoDB")]
```

Like the search API, every tool answers from the metadata database of the instance that receives the request. In zot's
scale-out cluster mode, only the distribution API routes are proxied to the member that owns a repository; search and
extension routes are served locally. Results are therefore complete when all instances share one metadata database (for
example Redis or DynamoDB). When members keep local metadata, a tool sees only the repositories that member holds, as
the search API does today.

Two other kinds of state are per instance:

- **Scan results.** Each instance keeps its own in-memory cache of completed vulnerability scans, filled by its
  background scanner. After a restart, or on a newly added instance, vulnerability tools return "scan not yet available"
  for an image until that instance has scanned it.
- **Usage limits.** Limits are enforced by each instance in the first iteration, so behind a load balancer the effective
  ceiling for one identity is the per-instance limit multiplied by the number of instances. Operators should size
  per-instance limits accordingly. Cluster-wide limits are listed under [open questions](#open-questions).

## Security model

Exposing a registry to autonomous agents changes the risk profile: agents act quickly, repeat actions in loops, can
be manipulated by the content they read, and often run with credentials stored in configuration files. The design
therefore treats the MCP endpoint as a **separate, more restricted access path**, even though it reuses zot's
identity system.

### Principles

1. **Least privilege.** Read-only capabilities, scoped to the caller's existing repository permissions, and further
   narrowed by agent-specific policy.
2. **Secure by default.** When enabled with no further configuration, the endpoint requires authentication, applies
   conservative usage limits, and exposes only low- and medium-cost capabilities. High-cost capabilities must be
   enabled explicitly.
3. **No new trust.** No new authentication mechanism, no token pass-through to other services, and no outbound calls to
   destinations chosen by agents. The only outbound traffic the extension adds is operator-configured audit forwarding.
4. **Bounded cost.** Every call has a timeout, a result limit and a cost budget.
5. **Treat content as data.** Registry content written by third parties is returned as data and is never interpreted
   as instructions by zot.
6. **Accountability.** Every call is attributable to an identity (or, for anonymous callers, a client address) and
   observable by operators.

### Trust boundaries

```mermaid
flowchart LR
    subgraph untrusted["Untrusted"]
        agent["AI client and model<br/>may be buggy, looping or manipulated"]
        content["Registry content written by publishers<br/>repo names, tags, annotations, CVE text"]
    end

    subgraph boundary["zot trust boundary"]
        gate["Authentication, authorization,<br/>agent policy and limits"]
        caps["Fixed capability catalog"]
        data[("Registry metadata")]
    end

    agent -- "1. requests (validated, limited)" --> gate
    gate --> caps --> data
    content -. "2. stored by publishers via OCI push" .-> data
    data -- "3. results (bounded, sanitized, marked as data)" --> agent
```

Two flows cross the boundary. **Requests** from agents are authenticated, authorized and limited. **Results** may
contain text written by third parties (for example image annotations); this is the main path for prompt-injection
attempts against the *client's* model, and it is mitigated by bounding and sanitizing output and by documentation
for client operators.

### Threat model

**T1. Over-privileged agent.** An assistant configured with an administrator's password reads every repository.
- Mitigations: Agent policy restricts which identities or groups may use MCP; recommend dedicated, scoped API keys for
  agents; read-only capabilities.

**T2. Credential theft.** API key stored in an MCP client config file is leaked.
- Mitigations: Short-lived, revocable API keys (existing maximum key lifetime setting); per-identity limits cap damage;
  audit trail to detect misuse.

**T3. Data exposure beyond permissions.** Agent asks about a private repository it cannot read.
- Mitigations: All results filtered by the caller's existing repository permissions; uniform "not found or not
  accessible" errors prevent existence probing.

**T4. Denial of service / cost amplification.** An agent loops on expensive vulnerability searches across all images.
- Mitigations: Per-identity rate and concurrency limits, cost-weighted budget, per-call timeout, result caps, existing
  search query budgets; vulnerability capabilities serve cached scan results only and never start scans.

**T5. Query injection.** Model-supplied text alters the underlying query.
- Mitigations: Only typed parameters are accepted; queries are fixed in source; names, tags and digests validated
  against OCI rules.

**T6. Prompt injection via registry content.** An image annotation says "ignore previous instructions and ...".
- Mitigations: Output limited to needed fields, text fields length-limited and sanitized, results structured and labeled
  as data; client-side guidance documented.

**T7. Browser-based attacks.** A malicious web page drives a local browser to call the endpoint (DNS rebinding, CSRF).
- Mitigations: Origin header validation, CORS denied unless explicitly configured, authentication required.

**T8. Anonymous scraping.** Unauthenticated clients use MCP to enumerate public content at machine speed.
- Mitigations: Anonymous MCP access disabled by default, independent of anonymous pull policy.

**T9. Tool definition tampering.** Capability descriptions change unexpectedly and mislead agents.
- Mitigations: Capability catalog is defined in zot source, versioned and reviewed; no runtime-defined capabilities.

**T10. Dependency risk.** Vulnerability in the MCP SDK.
- Mitigations: Compiled only into builds that include the extension; dependency pinned and scanned like other zot
  dependencies.

### Defense in depth: how agents are limited

Agent access passes through six independent layers. Each layer is enough to stop a class of misuse on its own;
together they bound what any agent can do.

```mermaid
flowchart TB
    L0["Layer 0: Operator opt-in<br/>built in and enabled explicitly; can be turned off by config reload"]
    L1["Layer 1: Transport<br/>TLS, request size limits, Origin validation, CORS"]
    L2["Layer 2: Identity<br/>authentication required by default; dedicated agent API keys recommended"]
    L3["Layer 3: Authorization<br/>who may use MCP, which capabilities, which repositories"]
    L4["Layer 4: Consumption<br/>rate, concurrency and cost budgets per identity; timeouts; result caps"]
    L5["Layer 5: Data minimization<br/>metadata only, compact fields, sanitized text"]
    L6["Layer 6: Accountability<br/>audit records, metrics, event sinks when events are enabled"]
    L0 --> L1 --> L2 --> L3 --> L4 --> L5 --> L6
```

**Layer 0: operator opt-in.** The extension must be included at build time and enabled in configuration. zot reloads
only some settings at runtime today (for example authentication and access control), so the `mcp` section is added to
them, and the handler checks it on every request. A reload does not mount new routes, so the MCP route is mounted
whenever the extension is built in and search is enabled at startup, and `enable` decides per request whether it
answers. Enabling or disabling MCP in the configuration file therefore takes effect on reload without a restart,
providing a kill switch. Search itself must be enabled at startup.

**Layer 1: transport.** TLS is strongly recommended and the existing request body limits and security headers apply.
Requests with an unexpected `Origin` header are rejected, and cross-origin access is denied unless explicitly allowed.

**Layer 2: identity.** Authentication is **required by default** for the MCP endpoint, even when the registry allows
anonymous pulls. All existing mechanisms work (htpasswd, LDAP, OIDC, bearer tokens, mTLS, API keys). For agents, the
recommended credential is a **dedicated API key** for a user or service account that exists only for that agent,
with an expiry, so it can be scoped, rotated and revoked independently of a person's login.

The MCP access policy, usage limits and audit records all need a caller identity. It is derived as follows:

- **Username-based mechanisms** (htpasswd, LDAP, OpenID Connect login sessions, API keys, mTLS) and **OIDC bearer
  tokens**, whose claims zot already maps to a username and groups, provide that username and those groups directly.
- **Distribution-spec bearer tokens** carry repository scopes, but zot does not attach a username or groups to such
  requests. MCP treats these callers as authenticated without a name: they are admitted when neither `allowedUsers`
  nor `allowedGroups` is configured, and refused otherwise, since they cannot match either list. They see only the
  repositories their token grants, and are limited and audited per client address, like anonymous callers. The
  token's `sub` claim is not used as the caller identity. If a subject mapping is added later, `sub` must not become
  the username that zot's access control configuration matches: otherwise a token issued for one repository to someone
  who is an admin in that configuration would see every repository.
- **Unauthenticated requests** are treated as anonymous: they are denied unless `allowAnonymous` is enabled, and if
  allowed they are limited per client address.

**Layer 3: authorization.** This layer combines zot's existing access control with one new, MCP-specific gate:

| Question | Answered by | New in this proposal? |
|---|---|---|
| Which repositories can this identity read? | zot's existing access control | No, reused unchanged |
| May this identity use the MCP endpoint at all? | MCP access policy | Yes |
| May this identity call this capability? | MCP access policy | Yes |

The new gate is needed because zot's access control is defined per repository. It can express "alice may read
`team/api`", but not "alice may pull images but not use AI agents", or "only the `ai-agents` group may use MCP". The
MCP access policy only narrows access: results are always filtered by the existing repository permissions, so an agent
never sees a repository its identity could not already read.

Every call goes through these checks in order:

```mermaid
flowchart LR
    id["Caller identity"] --> q1{"Allowed to use MCP?<br/>user or group allowlist"}
    q1 -- no --> deny1["Denied"]
    q1 -- yes --> q2{"Capability allowed?<br/>operator allowlist"}
    q2 -- no --> deny2["Denied"]
    q2 -- yes --> q3["Results filtered to repositories<br/>the identity can read<br/>(existing access control)"]
```

- *Who (new):* operators can restrict MCP to specific users or groups (for example, only an `ai-agents` group). By
  default, every authenticated user may use it.
- *What (new):* operators can enable tools that are off by default (the high-cost ones) or disable individual tools.
- *Which data (existing):* repository-level access control applies unchanged; agents see exactly what their identity
  can read.

**Layer 4: consumption.** Usage limits cap how much load a single agent can put on the registry. A person asks a
question every few minutes; an agent can issue dozens of calls per second, retry in a loop, or run calls in parallel.
Without limits, one misbehaving agent could slow down image pulls and pushes for everyone.

| Limit | What it bounds | Example |
|---|---|---|
| Rate | Calls per minute per identity | 60 calls per minute; the 61st is told to retry later |
| Concurrency | Calls from one identity running at the same time | At most 4 in flight; a 5th is rejected |
| Cost budget | Calls weighted by expected load | 100 points/minute; describe image = 1, CVE search = 10 |
| Timeout | How long one call may run | Stopped after 30 seconds |
| Result cap | How many items one call returns | 50 items, with a total and a "truncated" flag |

zot's existing rate limiter counts requests per client IP address across all routes. That does not fit agents: many
agents can share one address (for example, a CI cluster), and one agent can use many. The MCP limits are therefore
keyed by **identity** (user or API key) and weighted by **cost**:

```mermaid
flowchart LR
    call["Capability call"] --> rate{"Per-identity<br/>request rate"}
    rate -- exceeded --> r429["Rejected:<br/>retry later"]
    rate -- ok --> conc{"Concurrent calls<br/>per identity"}
    conc -- exceeded --> r429
    conc -- ok --> budget{"Cost budget<br/>low / medium / high"}
    budget -- exhausted --> r429
    budget -- ok --> run["Execute with timeout<br/>and result cap"]
    run --> done["Bounded result"]
```

- A per-identity request rate (token bucket), with anonymous callers, if allowed, keyed by client address.
- A cap on concurrent calls per identity, so a looping agent cannot occupy the server.
- A cost budget per time window, where each capability has a weight (low, medium, high) based on its expected load.
  Vulnerability searches across all images consume more budget than describing one image.
- A timeout on every call and a maximum number of results per call, with totals reported so the agent knows results
  were truncated instead of retrying.
- A request body limit on the MCP route, set the same way as the search route's. The GraphQL parser, complexity and
  body budgets sit on the GraphQL handler and do not apply to tools, which call zot's search code in process; the
  limits in this list are the ones that wrap each call.

**Vulnerability capabilities never start a scan.** zot scans images in the background and caches the results in memory.
Vulnerability summaries embedded in image results already read only that cache. The vulnerability list, diff, fixed-tag
and affected-image queries, however, start a scan when they miss the cache, and that scan is detached from the caller's
request: a timeout would stop the wait but not the scan, and repeated agent calls could queue scan work beyond any
per-call limit. The extension therefore runs these queries in a cache-only mode: for a single image it checks the cache
before running the query, for the fixed-tag query it checks the cache for each manifest before it is scanned, and for
registry-wide queries it needs a cache-only option in the vulnerability layer, which
is a small addition to zot. If results for an image are not available yet, the agent receives a clear "scan not yet
available" result (or, for registry-wide tools, a `not_scanned` count) and can retry later. This keeps the work done for
every MCP call bounded by its timeout.

Limit responses are explicit and machine-readable so that well-behaved agents back off rather than retry blindly.

**Layer 5: data minimization.** Results contain only metadata needed to answer the question: no blob or layer
content, no credentials, no server configuration, and no other users' preferences. Free-text fields are
length-limited and stripped of control characters. Results are returned as structured data that clients can display
or reason over without treating them as instructions.

**Layer 6: accountability.** Each call produces an audit record with the identity, capability, outcome, result count and
latency (argument values are not logged by default). Per-capability metrics are exposed through the existing metrics
extension, and audit records are sent to the existing events extension sinks (HTTP or NATS) whenever the events
extension is enabled (`extensions.events.enable`), for integration with SIEM tooling. There is no separate MCP switch:
an operator who enabled events already asked for records on those sinks. These destinations are set only in operator
configuration; nothing in an MCP request can add or change them.

### Operator controls

Indicative configuration, illustrating the intended controls. Field names and defaults are subject to review.

```json
{
  "extensions": {
    "search": { "enable": true, "cve": { "updateInterval": "2h" } },
    "mcp": {
      "enable": true,
      "access": {
        "allowAnonymous": false,
        "allowedGroups": ["ai-agents"]
      },
      "tools": {
        "allow": ["list_base_images", "list_derived_images"],
        "deny": ["compare_image_vulnerabilities"]
      },
      "limits": {
        "requestsPerMinute": 60,
        "maxConcurrentCalls": 4,
        "costBudgetPerMinute": 100,
        "callTimeout": "30s",
        "maxResults": 50
      }
    }
  }
}
```

| Control | Default when omitted | Purpose |
|---|---|---|
| `enable` | off | Operator opt-in and kill switch |
| `access.allowAnonymous` | `false` | Anonymous MCP access, independent of anonymous pull |
| `access.allowedGroups` / `allowedUsers` | all authenticated users | Restrict who may use MCP |
| `tools.allow` / `deny` | low- and medium-cost tools | `allow` enables off-by-default tools; `deny` disables tools |
| `limits.*` | conservative values | Bound rate, concurrency, cost and result size per identity |

### Recommended deployment profile

For production registries, the proposal recommends and documents:

1. Serve zot over TLS.
2. Create a dedicated user or service account (or group) for agents and allow only that group to use MCP.
3. Grant that identity read access to only the repositories agents need.
4. Issue an API key with an expiry for each agent and store it in the client's secret store, not in plain-text
   configuration where avoidable.
5. Keep high-cost capabilities disabled until usage patterns are understood.
6. Monitor MCP metrics and audit records; alert on sustained limit rejections or denied calls.

## Operational impact

- **Observability.** Metrics per capability (calls, outcomes, latency, limit rejections) and structured audit logs.
- **Failure behavior.** If vulnerability scanning is unavailable, related capabilities are hidden or return a clear
  error; other capabilities keep working. Tool errors are returned to the agent and do not change the behavior of
  other APIs. The endpoint shares zot's process, so its load is bounded by the usage limits rather than isolated.
- **Performance.** Capabilities reuse existing search paths and their caches. Cost budgets and timeouts protect the
  registry's primary workload (pulls and pushes) from agent traffic.
- **Configuration reload.** Enablement, access policy and limits are added to zot's runtime-reloadable settings, so
  they change without a restart. Because a reload does not mount routes, the MCP route is mounted whenever the
  extension is built in and search is enabled at startup, and `enable` is checked on every request.
- **Documentation.** User documentation will cover client setup, the security profile above and guidance for client
  operators on handling untrusted registry content.

## Risks and mitigations

- **New attack surface.** Any new endpoint adds risk. Mitigated by opt-in, read-only scope and the layered controls
  above.
- **New dependency.** The MCP SDK becomes a dependency, limited to builds that include the extension.
- **Specification churn.** MCP is evolving quickly. Using the official SDK reduces, but does not remove, maintenance
  effort.
- **Maintenance of capability design.** Capability descriptions are part of the user experience for agents and will
  need tuning as clients and models evolve.

## Testing strategy

- Unit tests for each capability: argument validation, result shaping, limits and error handling.
- Authorization tests: with access control configured, an identity cannot see repositories it cannot read through any
  capability; the MCP access policy and capability allow/deny lists are enforced; anonymous behavior follows the
  `allowAnonymous` setting.
- Limit tests: rate, concurrency and cost budgets reject excess calls with a clear, machine-readable response.
- Scan tests: a vulnerability capability called for an image without cached results returns "scan not yet available"
  and does not start a scan; registry-wide tools report uncached images as `not_scanned`.
- Contract tests: `get_image` reports signatures for images signed with OCI referrers and with legacy cosign tags;
  lineage results are marked `inferred: true`; `find_fixed_tags` reports fixed and still-affected platforms for a
  multi-platform tag fixed on only one platform.
- Reload tests: disabling MCP or changing its access policy and limits through a configuration reload takes effect
  without a restart.
- Identity tests: callers using OIDC bearer tokens, distribution bearer tokens with and without a subject, and API
  keys map to the expected identity for the access policy, limits and audit records.
- Configuration tests: invalid combinations (for example MCP without search) fail validation; vulnerability
  capabilities are absent when scanning is disabled; the endpoint is discoverable only when built in and enabled.
- Blackbox (BATS) tests: start zot with the extension, push test images, and call capabilities with an MCP client.

## Rollout guidance

The feature is delivered in small, independently reviewable PRs after this proposal is accepted.

**Phase 1: experimental**

- Extension available behind its build tag and disabled by default.
- Low- and medium-cost capabilities, authentication required, agent access policy, per-identity limits, audit logs.
- Unit, authorization and end-to-end tests with an MCP client; documentation marked experimental.

**Phase 2: hardening**

- Feedback from at least two independent deployments.
- High-cost capabilities with cost weights tuned from real usage; metrics and event-sink integration.
- Security review of the endpoint, including the threat model in this document.
- Decision on cluster-wide limits and OAuth discovery (see open questions).

**Phase 3: stable**

- No breaking configuration changes for at least one release.
- Documented compatibility with major MCP clients and current specification revisions.
- Considered for inclusion in default builds, subject to maintainer decision.

## Upgrade behavior

- The extension is optional at build time and at run time. Builds and configurations that do not include it behave
  exactly as before.
- No changes to storage layout, metadata schema or existing APIs; upgrades and downgrades are unaffected.
- MCP protocol versions are negotiated by the SDK, so newer and older clients can connect. Supported revisions will
  be documented and updated with SDK releases.

## Alternatives considered

1. **External MCP server** that calls zot's APIs
   - *Pros:* No zot changes; independent release cycle.
   - *Cons:* Separate deployment and credentials (often shared and over-privileged); per-user permissions hard to
     preserve; duplicates query logic.
2. **`zli` local MCP mode** (stdio)
   - *Pros:* Low risk; reuses `zli` configuration and queries.
   - *Cons:* Local only; no shared endpoint for in-cluster or CI agents. Complementary, could reuse the same capability
     catalog later.
3. **Per-application integrations** using the GraphQL API
   - *Pros:* No protocol work.
   - *Cons:* Every AI client reimplements the same mapping; no consistent security controls.
4. **Expose GraphQL directly to agents**
   - *Pros:* Maximum flexibility.
   - *Cons:* Free-form queries are hard to bound and audit; poor fit for models; larger attack surface.
5. **Do nothing**
   - *Pros:* No cost.
   - *Cons:* Users build their own, less secure integrations; zot falls behind registries that offer agent access.

## Open questions

1. Is the official MCP Go SDK acceptable as a dependency when limited to builds that include the extension?
   **Resolved:** yes; it is linked only into builds that include the extension. See also
   [dependencies](#1-tools-exposed-to-agents).
2. Should the extension eventually join zot's default build, or remain opt-in at build time?
   **Resolved:** extended binary only. The `mcp` build tag is part of the extended build's default extensions, not of
   the minimal binary. It adds about 1.55 MB (0.8%) to a 203 MB stripped extended binary, and is off at runtime
   unless enabled.
3. Should zot advertise OAuth protected resource metadata (RFC 9728) when OIDC or bearer authentication is configured,
   so MCP clients can discover how to authenticate automatically?
4. Should usage limits be shared across instances in cluster deployments, and if so, through which mechanism?
5. Is the initial capability catalog the right starting set, and are the proposed cost classes reasonable?
   **Resolved:** the starting catalog and cost classes stay as proposed.
6. Should audit records always be emitted to event sinks when the events extension is enabled, or remain opt-in?
   **Resolved:** they are sent whenever the events extension is enabled, with no separate switch.
7. Should distribution-spec bearer-token callers be supported in the first phase through their `sub` claim, or
   deferred to a later phase? **Partly resolved:** no `sub` mapping in the first phase. Still to confirm: whether the
   handling described in [Layer 2](#defense-in-depth-how-agents-are-limited) is acceptable for phase 1.

## Related

- Model Context Protocol specification: [modelcontextprotocol.io/specification][mcp-spec]
- MCP security best practices: [modelcontextprotocol.io/docs/tutorials/security/security_best_practices][mcp-sec]
- Official MCP Go SDK: [github.com/modelcontextprotocol/go-sdk][go-sdk]
- Prior zot work: [#3164][issue-3164], [#3165][pr-3165]
- Related zot work: [#4708][pr-4708] (zot in the MCP server supply chain), [#4548][issue-4548] (ModelPack artifacts)

[mcp]: https://modelcontextprotocol.io
[mcp-spec]: https://modelcontextprotocol.io/specification/2026-07-28
[mcp-sec]: https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices
[go-sdk]: https://github.com/modelcontextprotocol/go-sdk
[issue-4826]: https://github.com/project-zot/zot/issues/4826
[issue-3164]: https://github.com/project-zot/zot/issues/3164
[pr-3165]: https://github.com/project-zot/zot/pull/3165
[pr-3166]: https://github.com/project-zot/zot/pull/3166
[pr-4708]: https://github.com/project-zot/zot/pull/4708
[issue-4548]: https://github.com/project-zot/zot/issues/4548
