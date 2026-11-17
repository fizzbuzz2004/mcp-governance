//! Binary entry point: configuration, tracing, and server startup.

#![forbid(unsafe_code)]

use anyhow::Context;
use mcp_governance::config::Config;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Structured logs for operators; audit records are separate JSON lines.
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,mcp_governance=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    let config = Config::from_env().context("loading configuration")?;
    tracing::info!(
        tenants = config.tenants.len(),
        bind = %config.server.bind,
        audit_sink = %config.audit.sink,
        "configuration loaded"
    );

    mcp_governance::serve(config).await
}
