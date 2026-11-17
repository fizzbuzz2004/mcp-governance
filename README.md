# MCP Governance Server

An enterprise-grade [Model Context Protocol](https://modelcontextprotocol.io) server
written in Rust. It exposes tools, resources, and prompt templates to AI agents under
strict multi-tenant governance: authenticated access (API keys **and** asymmetric
OIDC tokens), deny-by-default RBAC, tenant isolation, sandboxed tool execution,
human approval gates, structured audit logs, SIEM shipping, distributed tracing,
and Prometheus metrics.

## Highlights

| Concern | Implementation |
| --- | --- |
| Memory safety | `#![forbid(unsafe_code)]`, panic-guarded dispatch, no `unwrap` on request paths |
| Async I/O | `tokio` + `axum` streaming transport, bounded non-blocking audit queue |
| Authentication | Static bearer keys **or** RS256/RS384/RS512/ES256/ES384 JWTs via cached JWKS |
| Multi-tenancy | Every request carries a `TenantContext`; tenant-owned keys are namespaced |
| RBAC | Declarative permission matrix with globs and explicit `!deny` overrides |
| Sandbox | Per-tool timeout, output byte ceiling, concurrency cap, circuit breaker |
| HITL approvals | `approval_required` tool patterns, single-use challenges, webhook callback |
| Audit | One JSON line per action, to stdout/file **and** batched to a SIEM endpoint |
| Tracing | OpenTelemetry OTLP/gRPC with W3C `traceparent` propagation |
| Operations | `SIGHUP` zero-downtime credential reload, `SIGTERM` graceful drain + audit flush |
| Observability | `/metrics` (Prometheus), `/health`, `/ready`, bounded label cardinality |
| Testing | 185 tests: unit coverage per module plus end-to-end HTTP tests |

## Architecture

```
src/
├── main.rs          binary entry point (config + tracing + serve)
├── lib.rs           crate root, graceful shutdown, SIGHUP reload, maintenance task
├── protocol.rs      JSON-RPC 2.0 framing, MCP constants, batch handling
├── error.rs         typed errors mapped to JSON-RPC codes
├── config.rs        TOML/JSON config, validation, secret resolution
├── transport.rs     HTTP surface: POST /mcp, /health, /ready, /metrics, drain state
├── audit.rs         structured audit events and pluggable sinks (+ SIEM fan-out)
├── siem.rs          bounded batching shipper with exponential backoff and drop metrics
├── telemetry.rs     OTLP export, W3C traceparent parsing, privacy-scoped spans
├── metrics.rs       Prometheus registry
├── security/
│   ├── auth.rs      API key verification (constant time), swappable credential set
│   ├── jwt.rs       asymmetric JWT validation with JWKS caching
│   ├── sandbox.rs   timeouts, output ceilings, concurrency, circuit breakers
│   ├── approval.rs  HITL challenge store, policy, webhook notifier
│   ├── rbac.rs      glob permission matrix
│   ├── session.rs   TTL sessions, tenant-scoped context
│   └── mod.rs       auth + session + rate-limit gate
└── core/
    ├── tools.rs     echo, tenant_info, resource_search, summarize_text
    ├── resources.rs tenant-scoped document catalogue
    ├── prompts.rs   incident_triage, code_review
    └── mod.rs       dispatcher: RBAC → approval → sandbox → audit → metrics
```

Requests flow: **auth → session → rate limit → parse → RBAC → approval → sandbox →
execute → audit → metrics**. Authentication is checked before body parsing, so
anonymous clients cannot consume parsing work. Authorization is checked before
existence, so denied tenants cannot probe the catalogue.

## Quick start

```bash
cp .env.example .env          # then set real keys
set -a && . ./.env && set +a

cargo run --release
```

The server reads `config/mcp.toml` by default, or `MCP_CONFIG=<path>`, or inline JSON
via `MCP_CONFIG_JSON`.

```bash
curl -s localhost:8080/health

curl -s -X POST localhost:8080/mcp \
  -H "Authorization: Bearer $MCP_ACME_API_KEY" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq
```

The response carries an `Mcp-Session-Id` header; send it back on subsequent calls to
reuse the session. Omit it to receive a fresh one.

## Docker

```bash
cp .env.example .env   # set keys
docker compose up --build -d
```

The image is multi-stage, ships only the stripped binary on `debian:bookworm-slim`,
runs as UID/GID `10001`, drops all capabilities, uses a read-only root filesystem,
and has a container health check. `stop_grace_period: 30s` gives the server time to
drain in-flight tool calls and flush audit batches on `SIGTERM`.

## Configuration

```toml
[server]
bind = "0.0.0.0:8080"
max_body_bytes = 1048576
session_ttl_secs = 3600
rate_limit_per_window = 600
rate_limit_window_secs = 60
tool_timeout_ms = 5000          # hard ceiling per tool execution
max_tool_output_bytes = 262144  # reject oversized results instead of truncating
max_inflight_tools = 256        # concurrent tool executions
drain_timeout_secs = 20         # SIGTERM grace period
hot_reload = true               # SIGHUP reloads config and credentials

[audit]
sink = "stdout"        # stdout | stderr | /path/to/audit.log

[[tenants]]
id = "acme"
display_name = "Acme Corporation"
api_key_env = "MCP_ACME_API_KEY"   # secrets come from the environment
roles = ["analyst"]
permissions = { tools = ["echo", "tenant_info"], resources = ["docs/*", "tenant/*"], prompts = ["code_review"], approval_required = ["delete_*"] }
```

### Permission semantics

- **Deny by default.** Only listed names are reachable.
- `*` and `?` globs are supported (`docs/*`, `tenant_*`).
- A `!pattern` entry denies even when a broader allow matched: `["*", "!tenant_info"]`.
- `approval_required` entries must be positive patterns; they add a human gate on
  top of an allow, never grant access on their own.

### Enterprise authentication (JWT / OIDC)

Static API keys keep working unchanged. Credentials that parse as JWTs (three
dot-separated segments) are verified against the configured issuers instead:

```toml
[jwt]
tenant_claim = "tenant"     # must name a configured tenant
roles_claim = "roles"       # merged with the tenant's configured roles
clock_skew_secs = 30
jwks_cache_secs = 300
jwks_min_refresh_secs = 30

[[jwt.issuers]]
issuer = "https://keycloak.example.com/realms/acme"
audience = "mcp-governance"
jwks_uri = "https://keycloak.example.com/realms/acme/protocol/openid-connect/certs"
algorithms = ["RS256", "ES256"]
```

- Only **asymmetric** algorithms are accepted. `HS256` and `alg: none` are rejected
  before any key lookup, so a public key can never be abused as an HMAC secret.
- Key sets are cached per issuer, refreshed lazily, and the refresh rate is bounded
  so a hostile `kid` cannot force unbounded fetches. A local `jwks_file` is supported
  for air-gapped deployments.
- IdP roles are additive. Authorization is still driven by the tenant's permission
  matrix, so a token cannot widen its own access.
- A tenant may authenticate exclusively via JWT (omit `api_key_env`).

### Sandboxing and circuit breakers

Every tool call runs inside `security::sandbox`:

- a wall-clock timeout (`tokio::time::timeout`) — exceeded calls return `-32033`;
- a serialized output ceiling — oversized results are rejected with `-32034`
  rather than truncated, so clients never receive silently mangled data;
- a global concurrency cap — overflow fails fast with `-32032` instead of queueing;
- a per-dependency circuit breaker (closed → open → half-open) that fails fast
  after repeated downstream failures and probes recovery after a cooldown.

Tune with `[circuit_breaker] failure_threshold`, `cooldown_ms`, `half_open_attempts`.
Client-caused errors (invalid params, not found, forbidden) never trip the breaker.

### HITL approvals

Mark sensitive tools per tenant:

```toml
permissions = { tools = ["echo", "delete_account"], approval_required = ["delete_*"] }
```

The first `tools/call` does **not** execute. It returns JSON-RPC error `-32031` with
a structured challenge and HTTP 403:

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32031,"message":"tool 'delete_account' requires human approval before execution",
 "data":{"approval_id":"appr_1f…","tool":"delete_account","expires_in_secs":900,"requested_at":"…",
         "retry_hint":"repeat tools/call with the same arguments and approval_id set"}}}
```

Repeat the call with the same arguments, the same session, and `"approval_id": "appr_…"`.
Challenges are bound to tenant + session + tool + a SHA-256 digest of the canonicalized
arguments, are single-use, and expire. Arguments are never echoed in the challenge.
`tools/list` advertises `requiresApproval` per tool.

Optionally notify a human or ticketing system. The webhook is fire-and-forget, so a
slow approver never delays the MCP response:

```toml
[approval]
ttl_secs = 900
webhook_url = "https://approvals.example.com/hooks/mcp"
webhook_token_env = "MCP_APPROVAL_WEBHOOK_TOKEN"
webhook_timeout_ms = 3000
```

### SIEM audit shipping

```toml
[siem]
enabled = true
endpoint = "https://siem.example.com/ingest"
authorization_env = "SIEM_TOKEN"
batch_size = 64
flush_interval_ms = 1000
max_queue = 4096
request_timeout_ms = 5000
max_retries = 5
```

Audit records still go to the local sink. In addition, a background worker batches
them as a JSON array of newline-delimited event strings over HTTP. The queue is
bounded: when it is full the newest event is dropped and counted, so **audit shipping
can never block a tool call**. Delivery retries with exponential backoff; 4xx
responses other than 429 are treated as permanent. `traceparent` is propagated to
the SIEM request.

Counters: `mcp_siem_events_shipped_total`, `mcp_siem_events_dropped_total`.

### Distributed tracing

```toml
[tracing]
enabled = true
endpoint = "http://otel-collector:4317"
service_name = "mcp-governance"
sample_ratio = 1.0
```

OTLP/gRPC export with parent-based ratio sampling. Inbound W3C `traceparent` headers
are parsed and echoed; malformed values are ignored rather than rejected. Outbound
SIEM and webhook calls carry the current trace context.

**Privacy:** spans carry only structural metadata — RPC method, tenant id, tool name,
argument digest, duration, outcome, result size. Tool arguments, resource bodies,
prompt text, and tool output are never attached to spans or metric labels. Arguments
appear only as a SHA-256 digest, so operators can correlate a call without reading it.

### Zero-downtime reload and graceful shutdown

- `SIGHUP` re-reads the config file (and therefore re-resolves `*_env` secrets),
  swaps the credential set in place, and invalidates the JWKS cache. Invalid config
  is rejected and the previous configuration stays active. Sessions are bound to
  tenant ids, so **active sessions survive key rotation**.
- `SIGTERM`/`SIGINT` marks the server draining: `/ready` and `/mcp` return 503 for
  new work, `/health` reports `"status":"draining"`, in-flight tool calls finish
  within `drain_timeout_secs`, then queued audit batches flush and the process exits.

## Error codes

| Code | Meaning |
| --- | --- |
| `-32700` | Parse error |
| `-32600` | Invalid request |
| `-32601` | Method not found |
| `-32602` | Invalid params |
| `-32001` | Unauthorized |
| `-32003` | Forbidden (RBAC) |
| `-32004` | Not found |
| `-32029` | Rate limited |
| `-32030` | Tenant isolation violation |
| `-32031` | Approval required (structured HITL challenge in `error.data`) |
| `-32032` | Temporarily unavailable (circuit open / at capacity / draining) |
| `-32033` | Tool execution timeout |
| `-32034` | Tool output exceeded the size ceiling |

Single requests map the JSON-RPC error to an HTTP status (`401`, `403`, `404`, `429`,
`503`, `500`). Batches return `200` with per-entry error objects, per the spec.

## Audit output

```json
{"timestamp":"2026-11-17T19:38:00.061Z","tenant_id":"acme","session_id":"5b54…","action":"resource_read","target":"tenant/globex/notes","duration_ms":0.03,"success":false,"error_code":-32030,"error_message":"resource URI is outside the caller's tenant scope"}
```

Tenant ids appear in audit records but never as metric labels, keeping cardinality bounded.

## Development

```bash
cargo test                       # 185 tests (137 unit + 26 integration + 22 v2)
cargo clippy --all-targets       # clean, zero warnings
MCP_ACME_API_KEY=... MCP_GLOBEX_API_KEY=... ./scripts/smoke.sh
```

Test fixtures under `tests/fixtures/` contain throwaway JWT signing keys used only by
the test suite; they are not production secrets.

## Security notes

- API keys are compared in constant time and never logged.
- Keys are supplied via environment variables; config files contain only the variable name.
- JWTs are asymmetric-only; `alg: none` and HMAC are rejected before key lookup.
- JWKS responses are size-capped and refresh is rate-limited.
- Cross-tenant access attempts are rejected and logged server-side.
- Internal errors return a generic message; details go to logs only.
- Request bodies are size-limited and hostile tool/method names are truncated and
  collapsed before appearing in logs, metrics, or error messages.
- Tool execution is bounded in time, size, and concurrency; repeated downstream
  failures trip a circuit breaker.
