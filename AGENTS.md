# Project notes

freecode reads this file before every change. Add anything it should always remember about this project.

## mcp-governance (Rust MCP server)
- Rust crate `mcp-governance`, edition 2021, `#![forbid(unsafe_code)]`. Cargo lives at `~/.cargo` (source `$HOME/.cargo/env`).
- Layout: `protocol` (JSON-RPC), `security/{auth,jwt,sandbox,approval,rbac,session}` (auth, JWT/JWKS, sandbox+breakers, HITL, glob RBAC, TTL sessions + rate limit), `core/{tools,resources,prompts}` (domain), `transport` (axum: POST /mcp, /health, /ready, /metrics), `audit`, `siem`, `telemetry`, `metrics`, `testkit` (test-only mock HTTP).
- Request path: auth → session → rate limit → parse → RBAC → approval → sandbox → execute → audit → metrics. Auth before parsing; RBAC before existence (no catalogue probing).
- Config: `config/mcp.toml` (or `MCP_CONFIG` / `MCP_CONFIG_JSON`). Secrets only via `*_env` names, min 16 chars, unique.
- v2 (2.0.0) features: OTLP tracing with W3C `traceparent` (no payload attributes — args only as SHA-256 digest), asymmetric JWT (RS*/ES* only; HS256/`none` rejected pre-key-lookup), per-tool timeout/output-ceiling/concurrency + per-tool circuit breaker, HITL approval gate (`-32031` challenge + optional webhook), bounded SIEM batcher with backoff, SIGHUP credential reload, SIGTERM drain.
- Error codes: `-32031` approval required, `-32032` unavailable, `-32033` timeout, `-32034` output too large. Single requests map error → HTTP status; batches stay 200.
- `jsonwebtoken` 10.x needs `features = ["rust_crypto"]` or key use panics at runtime with "Could not automatically determine the process-level CryptoProvider".
- `AuditLogger.siem` is `Arc<RwLock<Option<SiemSink>>>` so `with_siem` reaches dispatcher clones; `ApprovalStore` is clone-shared via `Arc<DashMap>`.
- Tests: `cargo test` (137 unit + 26 `tests/integration.rs` + 22 `tests/v2.rs`). Clippy must stay clean. Live check: `scripts/smoke.sh`.
- Docker: multi-stage, `rust:1.90-slim-bookworm` builder (pinned; needs >=1.85), unprivileged uid 10001, read-only rootfs, `stop_grace_period: 30s`. Local `.env` (gitignored) holds dev keys; container verified healthy + smoke 14/14.
- Disk on this VM is tight: use `CARGO_INCREMENTAL=0`, and `rm -rf target/debug` between large builds if space runs out. Check `df -h /` first.
- Never commit `.env`; `.env.example` holds placeholders only. `tests/fixtures/*.pem` are throwaway test-only JWT keys.
