//! Enterprise-governed MCP server.
//!
//! # Architecture
//! - [`transport`] — HTTP surface, request decoding, response encoding, drain.
//! - [`protocol`] — JSON-RPC 2.0 framing and MCP constants.
//! - [`security`] — authentication (API key + JWT), sessions, rate limiting,
//!   RBAC, sandboxing, and HITL approvals.
//! - [`core`] — tools, resources, prompts, and the dispatcher.
//! - [`audit`] / [`siem`] / [`metrics`] / [`telemetry`] — observability.
//!
//! The crate forbids unsafe code. Panics are contained: request dispatch runs in
//! its own task, and the transport reports a join error as a JSON-RPC internal
//! error instead of dropping the connection.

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
pub mod siem;
pub mod telemetry;
pub mod testkit;
pub mod transport;

pub use config::ResolvedConfig;
pub use error::RpcError;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;

/// Server handle returned to callers that need to trigger shutdown in tests.
#[derive(Debug, Clone)]
pub struct ShutdownHandle {
    state: transport::AppState,
}

impl ShutdownHandle {
    /// Begin draining: refuse new requests, then wait for in-flight work.
    pub async fn drain(&self, timeout: Duration) -> bool {
        self.state.begin_drain();
        self.state.wait_for_drain(timeout).await
    }
}

/// Run the server until `SIGTERM`/`SIGINT`, then drain gracefully.
pub async fn serve(config: ResolvedConfig) -> anyhow::Result<()> {
    let bind = config.server.bind.clone();
    let hot_reload = config.server.hot_reload;
    let drain_timeout = Duration::from_secs(config.server.drain_timeout_secs);

    let state = transport::build_state(&config)?;
    let limiter = state.security.limiter.clone();
    let sessions = state.security.sessions.clone();
    let metrics = state.metrics.clone();
    let approvals = state.dispatcher.clone();

    // SIEM shipper: bounded queue + batched delivery, if configured.
    let (siem_sink, siem_worker, siem_stats) = if config.siem.enabled {
        let stats = Arc::new(siem::SiemStats::default());
        let settings = siem::SiemSettings::from_config(&config.siem);
        let (sink, worker) = siem::spawn(settings, stats.clone());
        tracing::info!(endpoint = %config.siem.endpoint, "SIEM audit shipping enabled");
        (sink, Some(worker), Some(stats))
    } else {
        (siem::SiemSink::disabled(), None, None)
    };

    // Fan every audit record into the local sink (inside AuditLogger) and the
    // SIEM queue, without ever blocking the request path.
    let state = if siem_sink.is_enabled() {
        let mut state = state;
        state.audit = state.audit.with_siem(siem_sink.clone());
        state
    } else {
        state
    };

    // Background maintenance: rate-limit windows, sessions, approvals, metrics.
    let maintenance_sink = siem_sink.clone();
    let maintenance_stats = siem_stats.clone();
    let maintenance = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        loop {
            ticker.tick().await;
            limiter.evict();
            sessions.sweep_expired();
            metrics.active_sessions.set(sessions.active_count() as i64);
            let _ = approvals;
            if let Some(stats) = &maintenance_stats {
                metrics.sync_siem(stats.snapshot());
            }
            let _ = &maintenance_sink;
        }
    });

    // SIGHUP: reload configuration and API keys without dropping sessions.
    let reload = if hot_reload {
        spawn_reload_task(state.clone(), config_path())
    } else {
        None
    };

    let app = transport::router(state.clone());
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| anyhow::anyhow!("binding {bind}: {e}"))?;
    tracing::info!(%bind, "mcp governance server listening");

    let shutdown_state = state.clone();
    let mut server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
    });

    // Race the server against its own shutdown so drain happens before exit.
    let outcome = tokio::select! {
        result = &mut server => result,
        _ = wait_for_shutdown_signal() => {
            shutdown_state.begin_drain();
            tracing::info!("shutdown signal received; draining in-flight requests");
            let drained = shutdown_state.wait_for_drain(drain_timeout).await;
            if drained {
                tracing::info!("in-flight requests drained");
            } else {
                tracing::warn!(remaining = shutdown_state.inflight_count(), "drain timeout reached");
            }
            // Give axum a chance to close listeners/connections cleanly.
            let _ = tokio::time::timeout(Duration::from_secs(5), &mut server).await;
            Ok(Ok(()))
        }
    };

    maintenance.abort();
    if let Some(handle) = reload {
        handle.abort();
    }

    // Flush audit batches: dropping the sink closes the channel and the worker
    // drains whatever is queued before exiting.
    drop(siem_sink);
    if let Some(worker) = siem_worker {
        let drained = tokio::time::timeout(Duration::from_secs(10), worker).await;
        match drained {
            Ok(Ok(())) => tracing::info!("SIEM audit batches flushed"),
            Ok(Err(err)) => tracing::warn!(error = %err, "SIEM worker failed during shutdown"),
            Err(_) => tracing::warn!("SIEM flush timed out; unsent batches dropped"),
        }
    }

    match outcome {
        Ok(Ok(())) => {
            tracing::info!("server stopped cleanly");
            Ok(())
        }
        Ok(Err(e)) => Err(anyhow::anyhow!("server error: {e}")),
        Err(join_err) => Err(anyhow::anyhow!("server task failed: {join_err}")),
    }
}

/// Resolve the configuration path used for SIGHUP reloads.
fn config_path() -> Option<PathBuf> {
    if std::env::var_os("MCP_CONFIG_JSON").is_some() {
        // Inline JSON has no file to re-read.
        return None;
    }
    Some(PathBuf::from(
        std::env::var("MCP_CONFIG").unwrap_or_else(|_| "config/mcp.toml".into()),
    ))
}

/// Watch for SIGHUP and swap credentials in place.
fn spawn_reload_task(
    state: transport::AppState,
    path: Option<PathBuf>,
) -> Option<tokio::task::JoinHandle<()>> {
    let path = path?;
    Some(tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut hup = match signal(SignalKind::hangup()) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(error = %err, "cannot install SIGHUP handler; hot reload disabled");
                    return;
                }
            };
            loop {
                hup.recv().await;
                tracing::info!(path = %path.display(), "SIGHUP received; reloading configuration");
                match config::Config::load_file(&path)
                    .and_then(|c| c.resolve(|k| std::env::var(k).ok()))
                {
                    Ok(new_cfg) => {
                        let authenticator =
                            security::Authenticator::new(new_cfg.tenants.clone());
                        state.security.auth.replace(authenticator);
                        // Force JWKS refresh so rotated IdP keys are picked up.
                        if let Some(jwt) = &state.security.jwt {
                            jwt.invalidate_cache();
                        }
                        tracing::info!(
                            tenants = new_cfg.tenants.len(),
                            "configuration reloaded; active sessions preserved"
                        );
                    }
                    Err(err) => {
                        // Keep serving with the previous configuration.
                        tracing::error!(error = %format!("{err:#}"), "configuration reload failed; keeping previous configuration");
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            tracing::info!("SIGHUP hot reload is Unix-only; skipping");
        }
    }))
}

/// Resolve once a terminating signal arrives.
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                // Fall back to Ctrl-C only.
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        let mut int = signal(SignalKind::interrupt()).ok();
        match int.as_mut() {
            Some(int) => tokio::select! {
                _ = term.recv() => {},
                _ = int.recv() => {},
                _ = tokio::signal::ctrl_c() => {},
            },
            None => tokio::select! {
                _ = term.recv() => {},
                _ = tokio::signal::ctrl_c() => {},
            },
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Kept for axum's graceful shutdown hook.
async fn shutdown_signal() {
    wait_for_shutdown_signal().await;
}

/// Build a `ShutdownHandle` for embedding and tests.
pub fn shutdown_handle(state: &transport::AppState) -> ShutdownHandle {
    ShutdownHandle {
        state: state.clone(),
    }
}

/// Convenience loader used by `main` and tests.
pub fn resolve_config_from_env() -> anyhow::Result<ResolvedConfig> {
    config::Config::from_env().context("loading configuration")
}
