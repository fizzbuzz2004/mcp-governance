//! HTTP transport (MCP Streamable HTTP): JSON-RPC over POST, plus `/health`
//! and `/metrics`. Authentication happens before any body parsing so
//! unauthenticated clients cannot consume parsing work.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
use crate::security::{AuthMethod, Caller, SecurityLayer};

pub const SESSION_HEADER: &str = "Mcp-Session-Id";
pub const TRACEPARENT_HEADER: &str = "traceparent";

#[derive(Clone, Debug)]
pub struct AppState {
    pub dispatcher: Arc<Dispatcher>,
    pub security: SecurityLayer,
    pub metrics: SharedMetrics,
    pub audit: AuditLogger,
    pub max_body: usize,
    /// In-flight JSON-RPC dispatches, tracked so shutdown can drain them.
    pub inflight: Arc<AtomicUsize>,
    /// Set during shutdown; new requests are refused with 503.
    pub draining: Arc<AtomicBool>,
}

impl AppState {
    /// Whether a graceful shutdown is in progress.
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// Mark the server as draining. Called by the shutdown handler.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    /// In-flight request count.
    pub fn inflight_count(&self) -> usize {
        self.inflight.load(Ordering::SeqCst)
    }

    /// Wait until in-flight work reaches zero or the deadline passes.
    pub async fn wait_for_drain(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while self.inflight_count() > 0 {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        true
    }
}

/// Build the router with its shared state.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(handle_metrics))
        .layer(DefaultBodyLimit::max(state.max_body))
        .with_state(state)
}

/// Assemble state from resolved configuration.
pub fn build_state(cfg: &ResolvedConfig) -> anyhow::Result<AppState> {
    let metrics = Arc::new(crate::metrics::Metrics::new()?);
    let audit = AuditLogger::from_spec(&cfg.audit.sink)?;

    let jwt = if cfg.jwt.issuers.is_empty() {
        None
    } else {
        Some(Arc::new(crate::security::JwtValidator::new(cfg.jwt.clone())?))
    };

    let security = SecurityLayer::new(
        crate::security::AuthState::new(crate::security::Authenticator::new(cfg.tenants.clone())),
        jwt,
        crate::security::SessionStore::new(
            Duration::from_secs(cfg.server.session_ttl_secs),
            cfg.tenants.len().saturating_mul(256).max(64),
        ),
        crate::security::RateLimiter::new(
            cfg.server.rate_limit_per_window,
            Duration::from_secs(cfg.server.rate_limit_window_secs),
        ),
    );

    let sandbox = Arc::new(crate::security::Sandbox::new(
        crate::security::SandboxLimits {
            timeout: Duration::from_millis(cfg.server.tool_timeout_ms),
            max_output_bytes: cfg.server.max_tool_output_bytes,
            max_inflight: cfg.server.max_inflight_tools,
        },
        cfg.circuit_breaker.failure_threshold,
        Duration::from_millis(cfg.circuit_breaker.cooldown_ms),
        cfg.circuit_breaker.half_open_attempts,
    ));

    let approval_gate = build_approval_gate(cfg)?;

    let dispatcher = Dispatcher::new(
        crate::core::tools::ToolRegistry::new(),
        audit.clone(),
        metrics.clone(),
        sandbox,
        approval_gate,
    );

    Ok(AppState {
        dispatcher: Arc::new(dispatcher),
        security,
        metrics,
        audit,
        max_body: cfg.server.max_body_bytes,
        inflight: Arc::new(AtomicUsize::new(0)),
        draining: Arc::new(AtomicBool::new(false)),
    })
}

fn build_approval_gate(
    cfg: &ResolvedConfig,
) -> anyhow::Result<Option<Arc<crate::core::ApprovalGate>>> {
    let any_approval = cfg
        .tenants
        .iter()
        .any(|t| !t.permissions.approval_required.is_empty());
    if !any_approval {
        return Ok(None);
    }
    let notifier =
        crate::security::ApprovalNotifier::new(&cfg.approval.as_config(), cfg.approval.webhook_token.clone())?;
    let store = crate::security::ApprovalStore::new(cfg.approval.ttl_secs, 4096);
    Ok(Some(Arc::new(crate::core::ApprovalGate::new(
        store,
        Some(Arc::new(notifier)),
    ))))
}

async fn health(State(state): State<AppState>) -> HttpResponse {
    let active = state.security.sessions.active_count();
    state.metrics.active_sessions.set(active as i64);
    Json(serde_json::json!({
        "status": if state.is_draining() { "draining" } else { "ok" },
        "version": protocol::SERVER_VERSION,
        "protocolVersion": protocol::PROTOCOL_VERSION,
        "sessions": active,
        "inflight": state.inflight_count()
    }))
    .into_response()
}

async fn ready(State(state): State<AppState>) -> HttpResponse {
    if state.is_draining() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "draining" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(serde_json::json!({ "status": "ready" }))).into_response()
}

async fn handle_metrics(State(state): State<AppState>) -> HttpResponse {
    state
        .metrics
        .active_sessions
        .set(state.security.sessions.active_count() as i64);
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

async fn handle_mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> HttpResponse {
    if state.is_draining() {
        let err = RpcError::unavailable("server is shutting down; retry shortly");
        return error_response(StatusCode::SERVICE_UNAVAILABLE, Value::Null, err);
    }

    state.metrics.active_connections.inc();
    state.inflight.fetch_add(1, Ordering::SeqCst);
    let result = run_mcp(&state, &headers, &body).await;
    state.inflight.fetch_sub(1, Ordering::SeqCst);
    state.metrics.active_connections.dec();
    state
        .metrics
        .active_sessions
        .set(state.security.sessions.active_count() as i64);
    result
}

async fn run_mcp(state: &AppState, headers: &HeaderMap, body: &[u8]) -> HttpResponse {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let session_header = headers.get(SESSION_HEADER).and_then(|v| v.to_str().ok());

    // Extract an inbound W3C trace context. It seeds the request span; the
    // value is propagated to outbound calls (SIEM, webhooks).
    let inbound_trace = headers
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::telemetry::TraceParent::parse);

    let caller = match state.security.inspect(authorization, session_header).await {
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
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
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
    if let Some(tp) = inbound_trace {
        if let Ok(value) = HeaderValue::from_str(&format!(
            "00-{}-{}-0{}",
            tp.trace_id,
            tp.parent_span_id,
            u8::from(tp.sampled)
        )) {
            response.headers_mut().insert(TRACEPARENT_HEADER, value);
        }
    }
    response
}

/// Execute a parsed message, returning status and optional JSON body.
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
            // Single requests surface the JSON-RPC error as the HTTP status too,
            // so clients and proxies can act on it without parsing the body.
            match dispatch_one(state, caller, req).await {
                Ok(v) => (StatusCode::OK, v),
                Err((value, err)) => {
                    state.metrics.record_error(&err);
                    (status_for(&err), Some(value))
                }
            }
        }
        Parsed::Batch(items) => {
            let mut out = Vec::new();
            for item in items {
                match item {
                    Parsed::Request(req) => {
                        // In a batch, per-request failures are body-level only;
                        // the batch itself returns 200.
                        match dispatch_one(state, caller, req).await {
                            Ok(Some(v)) => out.push(v),
                            Ok(None) => {}
                            Err((value, err)) => {
                                state.metrics.record_error(&err);
                                out.push(value);
                            }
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

/// Dispatch one request. Errors carry the serialized error envelope plus the
/// error itself, so the caller can choose an HTTP status.
async fn dispatch_one(
    state: &AppState,
    caller: &Caller,
    req: Request,
) -> Result<Option<Value>, (Value, RpcError)> {
    let is_notification = req.is_notification();
    let id = req.id.clone().unwrap_or(Value::Null);
    let method = req.method.clone();
    let auth_method = caller.method;

    // Dispatch runs in a child task so a panic (or an abort during shutdown)
    // cannot take down the connection handler; the join error is reported.
    let dispatcher = state.dispatcher.clone();
    let context = caller.context.clone();
    let join = tokio::spawn(async move {
        dispatcher.dispatch(&context, req, auth_method).await
    });

    match join.await {
        Ok(Ok(crate::core::Outcome::Reply { id, result })) => {
            Ok(serde_json::to_value(Response::new(id, result)).ok())
        }
        Ok(Ok(crate::core::Outcome::NoReply)) => Ok(None),
        Ok(Err(err)) => {
            if is_notification {
                return Ok(None);
            }
            let value = serde_json::to_value(ErrorResponse::new(id, err.clone()))
                .unwrap_or(Value::Null);
            Err((value, err))
        }
        Err(join_err) => {
            tracing::error!(error = %join_err, method = %method, "dispatch task failed");
            let err = RpcError::internal("internal server error");
            let value = serde_json::to_value(ErrorResponse::new(id, err.clone()))
                .unwrap_or(Value::Null);
            Err((value, err))
        }
    }
}

fn status_for(err: &RpcError) -> StatusCode {
    use crate::error::ErrorCode as C;
    match err.code {
        C::ParseError | C::InvalidRequest | C::InvalidParams => StatusCode::BAD_REQUEST,
        C::Unauthorized => StatusCode::UNAUTHORIZED,
        C::Forbidden | C::TenantIsolation | C::ApprovalRequired => StatusCode::FORBIDDEN,
        C::NotFound | C::MethodNotFound => StatusCode::NOT_FOUND,
        C::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        C::Unavailable | C::Timeout | C::OutputTooLarge => StatusCode::SERVICE_UNAVAILABLE,
        C::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn error_response(status: StatusCode, id: Value, err: RpcError) -> HttpResponse {
    let body = serde_json::to_value(ErrorResponse::new(id, err)).unwrap_or(Value::Null);
    (status, Json(body)).into_response()
}

/// Convenience for tests and embedding: auth method of a caller.
pub fn caller_method(caller: &Caller) -> AuthMethod {
    caller.method
}
