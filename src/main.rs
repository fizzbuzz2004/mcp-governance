//! Binary entry point: configuration, tracing, and server startup.

#![forbid(unsafe_code)]

use anyhow::Context;
use mcp_governance::config::Config;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,mcp_governance=info"));

    let config = Config::from_env().context("loading configuration")?;

    // Tracing must be installed before the first span is created.
    let tracing_guard = mcp_governance::telemetry::TracingGuard::init(&config.tracing, filter)
        .context("initializing tracing")?;

    tracing::info!(
        tenants = config.tenants.len(),
        bind = %config.server.bind,
        audit_sink = %config.audit.sink,
        siem_enabled = config.siem.enabled,
        jwt_issuers = config.jwt.issuers.len(),
        tracing_enabled = config.tracing.enabled,
        "configuration loaded"
    );

    let result = mcp_governance::serve(config).await;
    tracing_guard.shutdown();
    result
}
