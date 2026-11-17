# MCP Governance Server

An enterprise-grade [Model Context Protocol](https://modelcontextprotocol.io) server
written in Rust. It exposes tools, resources, and prompt templates to AI agents under
strict multi-tenant governance: authenticated access, deny-by-default RBAC, tenant
isolation, structured audit logs, and Prometheus metrics.

## Highlights

| Concern | Implementation |
| --- | --- |
| Memory safety | `#![forbid(unsafe_code)]`, panic-guarded dispatch, no `unwrap` on request paths |
| Async I/O | `tokio` + `axum` streaming transport, non-blocking audit channel |
| Authentication | Bearer token / API key, constant-time comparison via `subtle` |
| Multi-tenancy | Every request carries a `TenantContext`; tenant-owned keys are namespaced |
| RBAC | Declarative permission matrix with globs and explicit `!deny` overrides |
| Audit | One JSON line per tool call, resource read, and prompt delivery |
| Observability | `/metrics` in Prometheus text format, `/health`, bounded label cardinality |
| Testing | 107 tests: unit coverage per module plus end-to-end HTTP tests |

## Architecture

```
src/
├── main.rs          binary entry point (config + tracing + serve)
├── lib.rs           crate root, graceful shutdown, maintenance task
├── protocol.rs      JSON-RPC 2.0 framing, MCP constants, batch handling
├── error.rs         typed errors mapped to JSON-RPC codes
├── config.rs        TOML/JSON config, validation, secret resolution
├── transport.rs     HTTP surface: POST /mcp, GET /health, GET /metrics
├── audit.rs         structured audit events and pluggable sinks
├── metrics.rs       Prometheus registry
├── security/
│   ├── auth.rs      API key verification (constant time)
│   ├── rbac.rs      glob permission matrix
│   ├── session.rs   TTL sessions, tenant-scoped context
│   └── mod.rs       auth + session + rate-limit gate
└── core/
    ├── tools.rs     echo, tenant_info, resource_search, summarize_text
    ├── resources.rs tenant-scoped document catalogue
    ├── prompts.rs   incident_triage, code_review
    └── mod.rs       dispatcher: RBAC → execute → audit → metrics
```

Requests flow: **auth → session → rate limit → parse → RBAC → execute → audit → metrics**.
Authentication is checked before body parsing, so anonymous clients cannot consume
parsing work. Authorization is checked before existence, so denied tenants cannot
probe the catalogue.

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
and has a container health check.

## Configuration

```toml
[server]
bind = "0.0.0.0:8080"
max_body_bytes = 1048576
session_ttl_secs = 3600
rate_limit_per_window = 600
rate_limit_window_secs = 60

[audit]
sink = "stdout"        # stdout | stderr | /path/to/audit.log

[[tenants]]
id = "acme"
display_name = "Acme Corporation"
api_key_env = "MCP_ACME_API_KEY"   # secrets come from the environment
roles = ["analyst"]
permissions = { tools = ["echo", "tenant_info"], resources = ["docs/*", "tenant/*"], prompts = ["code_review"] }
```

### Permission semantics

- **Deny by default.** Only listed names are reachable.
- `*` and `?` globs are supported (`docs/*`, `tenant_*`).
- A `!pattern` entry denies even when a broader allow matched: `["*", "!tenant_info"]`.

### Error codes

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

## Audit output

```json
{"timestamp":"2026-11-17T19:38:00.061Z","tenant_id":"acme","session_id":"5b54…","action":"resource_read","target":"tenant/globex/notes","duration_ms":0.03,"success":false,"error_code":-32030,"error_message":"resource URI is outside the caller's tenant scope"}
```

Tenant ids appear in audit records but never as metric labels, keeping cardinality bounded.

## Development

```bash
cargo test                     # 107 tests
cargo clippy --all-targets     # clean
MCP_ACME_API_KEY=... MCP_GLOBEX_API_KEY=... ./scripts/smoke.sh
```

## Security notes

- API keys are compared in constant time and never logged.
- Keys are supplied via environment variables; config files contain only the variable name.
- Cross-tenant access attempts are rejected and logged server-side.
- Internal errors return a generic message; details go to logs only.
- Request bodies are size-limited and hostile tool/method names are truncated and
  collapsed before appearing in logs, metrics, or error messages.
