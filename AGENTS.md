# Project notes

freecode reads this file before every change. Add anything it should always remember about this project.

## mcp-governance (Rust MCP server)
- Rust crate `mcp-governance`, edition 2021, `#![forbid(unsafe_code)]`. Cargo lives at `~/.cargo` (source `$HOME/.cargo/env`).
- Layout: `protocol` (JSON-RPC), `security/{auth,rbac,session}` (auth, glob RBAC, TTL sessions + rate limit), `core/{tools,resources,prompts}` (domain), `transport` (axum: POST /mcp, /health, /metrics), `audit` + `metrics`.
- Request path: auth → session → rate limit → parse → RBAC → execute → audit → metrics. Auth before parsing; RBAC before existence (no catalogue probing).
- Config: `config/mcp.toml` (or `MCP_CONFIG` / `MCP_CONFIG_JSON`). Secrets only via `api_key_env` env vars, min 16 chars, must be unique.
- Tests: `cargo test` (81 unit + 26 integration in `tests/integration.rs`). Clippy must stay clean. Live check: `scripts/smoke.sh`.
- Docker: multi-stage, `rust:1.90-slim-bookworm` builder (pinned; needs >=1.85 for edition-2024 deps), unprivileged uid 10001, read-only rootfs, `docker compose up --build`.
- Local `.env` (gitignored) holds dev API keys; `docker compose` reads it automatically. Verified: container healthy + `scripts/smoke.sh` 14/14.
- Never commit `.env`; `.env.example` holds placeholders only.
