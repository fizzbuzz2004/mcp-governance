//! Enterprise-governed MCP server.
//!
//! # Architecture
//! - [`transport`] — HTTP surface, request decoding, response encoding.
//! - [`protocol`] — JSON-RPC 2.0 framing and MCP constants.
//! - [`security`] — authentication, sessions, rate limiting, RBAC.
//! - [`core`] — tools, resources, prompts, and the dispatcher.
//! - [`audit`]/[`metrics`] — observability.
//!
//! The crate forbids unsafe code and avoids panics: fallible operations return
//! `Result`, and interior invariants are checked at the boundaries.

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]
#![warn(clippy::all)]

pub mod audit;
pub mod config;
pub mod core;
pub mod error;
pub mod metrics;
pub mod protocol;
pub mod security;
pub mod transport;

pub use config::ResolvedConfig;
pub use error::RpcError;

/// Entry point used by `main` and by integration tests that need a live server.
pub async fn serve(config: ResolvedConfig) -> anyhow::Result<()> {
    let bind = config.server.bind.clone();
    let state = transport::build_state(&config)?;
    let limiter = state.security.limiter.clone();
    let sessions = state.security.sessions.clone();
    let metrics = state.metrics.clone();

    // Background maintenance: evict stale rate-limit windows and idle sessions.
    let maintenance = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            ticker.tick().await;
            limiter.evict();
            metrics.active_sessions.set(sessions.active_count() as i64);
        }
    });

    let app = transport::router(state);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| anyhow::anyhow!("binding {bind}: {e}"))?;
    tracing::info!(%bind, "mcp governance server listening");

    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    maintenance.abort();
    result.map_err(|e| anyhow::anyhow!("server error: {e}"))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => futures::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = futures::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
