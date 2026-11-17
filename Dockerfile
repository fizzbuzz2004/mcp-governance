# syntax=docker/dockerfile:1.7
# Multi-stage build producing a small, unprivileged runtime image.

# ---------- dependency cache layer ----------
FROM rust:1.90-slim-bookworm AS chef
WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
# Compile dependency graph ahead of the app source for better layer reuse.
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
    && cargo build --release --locked 2>/dev/null || true

# ---------- build ----------
FROM chef AS builder
COPY src ./src
COPY tests ./tests
COPY Cargo.toml Cargo.lock ./
# Touch so the placeholder binary is rebuilt with the real sources.
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked \
    && strip target/release/mcp-governance

# ---------- runtime ----------
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 mcp \
    && useradd --system --uid 10001 --gid mcp --no-create-home --shell /usr/sbin/nologin mcp

WORKDIR /app
COPY --from=builder /src/target/release/mcp-governance /usr/local/bin/mcp-governance
COPY config ./config

# Audit logs go to stdout by default; the filesystem stays read-only.
ENV MCP_CONFIG=/app/config/mcp.toml \
    RUST_LOG=info,mcp_governance=info

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/mcp-governance"]
