//! HTTP transport (MCP Streamable HTTP): JSON-RPC over POST, plus `/health`
//! and `/metrics`. Authentication happens before any body parsing so
//! unauthenticated clients cannot consume parsing work.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response as HttpResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::Value;

use crate::audit::{Action, AuditEvent, AuditLogger};
use crate::config::ResolvedConfig;
use crate::core::Dispatcher;
use crate::error::RpcError;
use crate::metrics::SharedMetrics;
use crate::protocol::{self, ErrorResponse, Parsed, Request, Response};
use crate::security::{Caller, SecurityLayer};

pub const SESSION_HEADER: &str = "Mcp-Session-Id";

#[derive(Clone, Debug)]
pub struct AppState {
    pub dispatcher: Arc<Dispatcher>,
    pub security: SecurityLayer,
    pub metrics: SharedMetrics,
    pub audit: AuditLogger,
    pub max_body: usize,
}

/// Build the router with its shared state.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp))
        .route("/health", get(health))
        .route("/metrics", get(handle_metrics))
        .layer(DefaultBodyLimit::max(state.max_body))
        .with_state(state)
}

/// Assemble state from resolved configuration.
pub fn build_state(cfg: &ResolvedConfig) -> anyhow::Result<AppState> {
    let metrics = Arc::new(crate::metrics::Metrics::new()?);
    let audit = AuditLogger::from_spec(&cfg.audit.sink)?;
    let security = SecurityLayer::new(
        crate::security::Authenticator::new(cfg.tenants.clone()),
        crate::security::SessionStore::new(
            Duration::from_secs(cfg.server.session_ttl_secs),
            // Bound total sessions relative to tenant count.
            cfg.tenants.len().saturating_mul(256).max(64),
        ),
        crate::security::RateLimiter::new(
            cfg.server.rate_limit_per_window,
            Duration::from_secs(cfg.server.rate_limit_window_secs),
        ),
    );
    let dispatcher = Dispatcher::new(
        crate::core::tools::ToolRegistry::new(),
        audit.clone(),
        metrics.clone(),
    );
    Ok(AppState {
        dispatcher: Arc::new(dispatcher),
        security,
        metrics,
        audit,
        max_body: cfg.server.max_body_bytes,
    })
}

async fn health(State(state): State<AppState>) -> HttpResponse {
    let active = state.security.sessions.active_count();
    state.metrics.active_sessions.set(active as i64);
    Json(serde_json::json!({
        "status": "ok",
        "version": protocol::SERVER_VERSION,
        "protocolVersion": protocol::PROTOCOL_VERSION,
        "sessions": active
    }))
    .into_response()
}

async fn handle_metrics(State(state): State<AppState>) -> HttpResponse {
    match state.metrics.render() {
        Ok(body) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            )],
            body,
        )
            .into_response(),
        Err(err) => error_response(StatusCode::INTERNAL_SERVER_ERROR, Value::Null, err),
    }
}

async fn handle_mcp(State(state): State<AppState>, headers: HeaderMap, body: axum::body::Bytes) -> HttpResponse {
    state.metrics.active_connections.inc();
    let result = run_mcp(&state, &headers, &body).await;
    state.metrics.active_connections.dec();
    state.metrics.active_sessions.set(state.security.sessions.active_count() as i64);
    result
}

async fn run_mcp(state: &AppState, headers: &HeaderMap, body: &[u8]) -> HttpResponse {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let session_header = headers.get(SESSION_HEADER).and_then(|v| v.to_str().ok());

    let caller = match state.security.inspect(authorization, session_header) {
        Ok(c) => c,
        Err(err) => {
            state.metrics.record_error(&err);
            let action = match err.code {
                crate::error::ErrorCode::RateLimited => Action::RateLimited,
                _ => Action::AuthFailure,
            };
            state.audit.emit(
                AuditEvent::start("unknown", "none", action, "authenticate")
                    .failure(err.code.code(), &err.message),
            );
            return error_response(status_for(&err), Value::Null, err);
        }
    };

    let parsed = protocol::parse_message(body);
    let (status, payload) = execute(state, &caller, parsed).await;
    let mut response = match payload {
        Some(value) => (
            status,
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            value.to_string(),
        )
            .into_response(),
        // Notifications and all-notification batches: 202 with no body.
        None => StatusCode::ACCEPTED.into_response(),
    };

    if let Ok(value) = HeaderValue::from_str(&caller.context.session_id) {
        response.headers_mut().insert(SESSION_HEADER, value);
    }
    if let Ok(value) = HeaderValue::from_str(&caller.remaining_quota.to_string()) {
        response.headers_mut().insert("X-RateLimit-Remaining", value);
    }
    response
}

/// Execute a parsed message, returning status, optional JSON body, and session.
async fn execute(
    state: &AppState,
    caller: &Caller,
    parsed: Parsed,
) -> (StatusCode, Option<Value>) {
    match parsed {
        Parsed::Error(err) => {
            state.metrics.record_error(&err);
            let status = status_for(&err);
            (
                status,
                Some(serde_json::to_value(ErrorResponse::new(Value::Null, err)).unwrap_or(Value::Null)),
            )
        }
        Parsed::Request(req) => {
            let v = dispatch_one(state, caller, req);
            (StatusCode::OK, v)
        }
        Parsed::Batch(items) => {
            let mut out = Vec::new();
            for item in items {
                match item {
                    Parsed::Request(req) => {
                        if let Some(v) = dispatch_one(state, caller, req) {
                            out.push(v);
                        }
                    }
                    Parsed::Batch(_) => {
                        let err = RpcError::invalid_request("nested batches are not allowed");
                        state.metrics.record_error(&err);
                        out.push(
                            serde_json::to_value(ErrorResponse::new(Value::Null, err))
                                .unwrap_or(Value::Null),
                        );
                    }
                    Parsed::Error(err) => {
                        state.metrics.record_error(&err);
                        out.push(
                            serde_json::to_value(ErrorResponse::new(Value::Null, err))
                                .unwrap_or(Value::Null),
                        );
                    }
                }
            }
            if out.is_empty() {
                (StatusCode::ACCEPTED, None)
            } else {
                (StatusCode::OK, Some(Value::Array(out)))
            }
        }
    }
}

fn dispatch_one(state: &AppState, caller: &Caller, req: Request) -> Option<Value> {
    let is_notification = req.is_notification();
    let id = req.id.clone().unwrap_or(Value::Null);

    // The dispatcher is CPU-bound and short; keep it on the current task but
    // guard against panics so a bug can never take down the connection.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        state.dispatcher.dispatch(&caller.context, req)
    }));

    match outcome {
        Ok(Ok(crate::core::Outcome::Reply { id, result })) => {
            serde_json::to_value(Response::new(id, result)).ok()
        }
        Ok(Ok(crate::core::Outcome::NoReply)) => None,
        Ok(Err(err)) => {
            if is_notification {
                None
            } else {
                serde_json::to_value(ErrorResponse::new(id, err)).ok()
            }
        }
        Err(_) => {
            tracing::error!("panic caught while dispatching request");
            let err = RpcError::internal("internal server error");
            serde_json::to_value(ErrorResponse::new(id, err)).ok()
        }
    }
}

fn status_for(err: &RpcError) -> StatusCode {
    use crate::error::ErrorCode as C;
    match err.code {
        C::ParseError | C::InvalidRequest | C::InvalidParams => StatusCode::BAD_REQUEST,
        C::Unauthorized => StatusCode::UNAUTHORIZED,
        C::Forbidden | C::TenantIsolation => StatusCode::FORBIDDEN,
        C::NotFound | C::MethodNotFound => StatusCode::NOT_FOUND,
        C::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        C::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn error_response(status: StatusCode, id: Value, err: RpcError) -> HttpResponse {
    let body = serde_json::to_value(ErrorResponse::new(id, err)).unwrap_or(Value::Null);
    (status, Json(body)).into_response()
}
