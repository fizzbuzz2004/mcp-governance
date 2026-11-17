//! Core MCP dispatch: method routing, RBAC, HITL approval, sandboxed execution,
//! audit, and metrics.
//!
//! The dispatcher is transport-agnostic. It accepts a validated [`Request`] plus
//! an authenticated [`TenantContext`] and returns either a result value or a
//! [`RpcError`]. Ordering is deliberate:
//!
//! 1. authorization (a denied tenant learns nothing about the catalogue);
//! 2. approval gate (sensitive tools stop before any execution);
//! 3. sandbox (timeout, size ceiling, circuit breaker, concurrency);
//! 4. audit and metrics for the final outcome.

pub mod prompts;
pub mod resources;
pub mod tools;

use std::time::Instant;

use serde_json::{json, Value};

use crate::audit::{Action, AuditEvent, AuditLogger};
use crate::error::{ErrorCode, RpcError};
use crate::metrics::SharedMetrics;
use crate::protocol::{self, Request};
use crate::security::approval::{arguments_digest, ApprovalPolicy, ApprovalStore, Challenge};
use crate::security::{AuthMethod, ResourceKind, SharedSandbox, TenantContext};

use self::tools::ToolRegistry;

/// Result of dispatching one request.
#[derive(Debug)]
pub enum Outcome {
    /// A response must be sent with this id and result.
    Reply { id: Value, result: Value },
    /// A notification: no response on the wire.
    NoReply,
}

/// Per-tenant approval configuration resolved at request time.
#[derive(Debug, Clone)]
pub struct ApprovalGate {
    pub store: ApprovalStore,
    pub notifier: Option<std::sync::Arc<crate::security::ApprovalNotifier>>,
}

#[derive(Debug, Clone)]
pub struct Dispatcher {
    tools: ToolRegistry,
    audit: AuditLogger,
    metrics: SharedMetrics,
    sandbox: SharedSandbox,
    approvals: Option<std::sync::Arc<ApprovalGate>>,
}

impl Dispatcher {
    pub fn new(
        tools: ToolRegistry,
        audit: AuditLogger,
        metrics: SharedMetrics,
        sandbox: SharedSandbox,
        approvals: Option<std::sync::Arc<ApprovalGate>>,
    ) -> Self {
        Self {
            tools,
            audit,
            metrics,
            sandbox,
            approvals,
        }
    }

    /// Dispatch a single request.
    pub async fn dispatch(
        &self,
        caller: &TenantContext,
        req: Request,
        auth_method: AuthMethod,
    ) -> Result<Outcome, RpcError> {
        let started = Instant::now();
        let span = crate::telemetry::request_span(&req.method, &caller.tenant_id);
        let _guard = span.enter();

        let result = self.route(caller, &req, auth_method).await;
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics
            .record_request(&req.method, result.is_ok(), elapsed);
        if let Err(err) = &result {
            self.metrics.record_error(err);
        }

        match result {
            Ok(value) => Ok(match req.id {
                Some(id) => Outcome::Reply { id, result: value },
                None => Outcome::NoReply,
            }),
            Err(err) => Err(err),
        }
    }

    async fn route(
        &self,
        ctx: &TenantContext,
        req: &Request,
        auth_method: AuthMethod,
    ) -> Result<Value, RpcError> {
        match req.method.as_str() {
            "initialize" => Ok(self.initialize(ctx, auth_method)),
            "ping" => Ok(json!({})),
            "tools/list" => self.list_tools(ctx),
            "tools/call" => self.call_tool(ctx, req).await,
            "resources/list" => self.list_resources(ctx),
            "resources/read" => self.read_resource(ctx, req),
            "prompts/list" => self.list_prompts(ctx),
            "prompts/get" => self.get_prompt(ctx, req),
            "notifications/initialized" | "notifications/cancelled" => Ok(json!({})),
            other => Err(RpcError::method_not_found(other)),
        }
    }

    /// Emit an audit record and keep the audit counter in sync.
    fn record(
        &self,
        start: crate::audit::AuditStart,
        result: Result<Value, RpcError>,
    ) -> Result<Value, RpcError> {
        self.metrics.audit_events.inc();
        match &result {
            Ok(_) => self.audit.emit(start.success()),
            Err(err) => self.audit.emit(start.failure(err.code.code(), &err.message)),
        }
        result
    }

    fn initialize(&self, ctx: &TenantContext, auth_method: AuthMethod) -> Value {
        self.metrics.audit_events.inc();
        self.audit.emit(
            AuditEvent::start(&ctx.tenant_id, &ctx.session_id, Action::Initialize, "initialize")
                .success(),
        );
        json!({
            "protocolVersion": protocol::PROTOCOL_VERSION,
            "serverInfo": {
                "name": protocol::SERVER_NAME,
                "version": protocol::SERVER_VERSION
            },
            "capabilities": protocol::capabilities(),
            "instructions": format!(
                "Authenticated as tenant '{}' via {}. Access is limited to your declared permissions.",
                ctx.display_name,
                auth_method.as_str()
            ),
            "serverCapabilities": {
                "approvalRequired": self.approvals.is_some(),
                "tracing": true
            }
        })
    }

    fn list_tools(&self, ctx: &TenantContext) -> Result<Value, RpcError> {
        let tools: Vec<Value> = self
            .tools
            .specs()
            .filter(|spec| ctx.permissions.permits(ResourceKind::Tool, spec.name))
            .map(|spec| {
                let needs_approval = self
                    .approvals
                    .as_ref()
                    .map(|g| g.requires_approval(ctx, spec.name))
                    .unwrap_or(false);
                json!({
                    "name": spec.name,
                    "description": spec.description,
                    "inputSchema": spec.input_schema,
                    "requiresApproval": needs_approval
                })
            })
            .collect();
        Ok(json!({ "tools": tools }))
    }

    async fn call_tool(&self, ctx: &TenantContext, req: &Request) -> Result<Value, RpcError> {
        let name = req.str_param("name")?.to_string();
        let audit = AuditEvent::start(
            &ctx.tenant_id,
            &ctx.session_id,
            Action::ToolCall,
            &name,
        );

        // 1. Authorization before existence, to avoid catalogue probing.
        if let Err(err) = ctx.require(ResourceKind::Tool, &name) {
            self.metrics.record_tool(&name, false);
            return self.record(audit, Err(err));
        }
        let Some(spec) = self.tools.spec(&name) else {
            self.metrics.record_tool(&name, false);
            return self.record(audit, Err(RpcError::not_found("unknown tool")));
        };

        let args = match req.params.get("arguments") {
            None | Some(Value::Null) => serde_json::Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => {
                self.metrics.record_tool(&name, false);
                return self.record(
                    audit,
                    Err(RpcError::invalid_params("arguments must be an object")),
                );
            }
        };

        let digest = arguments_digest(&args);
        let started = Instant::now();
        let span = crate::telemetry::tool_span(&name, &ctx.tenant_id, &digest);
        let _guard = span.enter();

        // 2. Human approval gate.
        if let Some(gate) = &self.approvals {
            if gate.requires_approval(ctx, spec.name) {
                let approval_id = req
                    .params
                    .get("approval_id")
                    .and_then(Value::as_str)
                    .map(str::to_string);

                match approval_id {
                    Some(id) => {
                        if let Err(err) =
                            gate.store
                                .consume(&id, &ctx.tenant_id, &ctx.session_id, spec.name, &digest)
                        {
                            self.metrics.record_tool(&name, false);
                            self.metrics.record_approval("denied");
                            return self.record(audit, Err(err));
                        }
                        self.metrics.record_approval("granted");
                    }
                    None => {
                        return self
                            .issue_challenge(ctx, gate, spec.name, &args, digest, audit)
                            .await;
                    }
                }
            }
        }

        // 3. Sandboxed execution.
        let result = self
            .sandbox
            .run(spec.name, || self.tools.call(ctx, spec.name, &args))
            .await;

        match &result {
            Ok(value) => {
                let size = serde_json::to_vec(value).map(|v| v.len()).ok();
                crate::telemetry::record_outcome(&span, true, duration_ms(started), size);
            }
            Err(err) => {
                crate::telemetry::record_outcome(&span, false, duration_ms(started), None);
                // Breaker/timeout failures are operational signal, not client error.
                if matches!(err.code, ErrorCode::Unavailable | ErrorCode::Timeout) {
                    self.metrics.record_breaker(err.code);
                }
            }
        }

        self.metrics.record_tool(&name, result.is_ok());
        self.record(audit, result)
    }

    /// Create an approval challenge, notify the webhook, and return the
    /// structured `-32031` error carrying the challenge.
    async fn issue_challenge(
        &self,
        ctx: &TenantContext,
        gate: &ApprovalGate,
        tool: &str,
        args: &serde_json::Map<String, Value>,
        digest: String,
        audit: crate::audit::AuditStart,
    ) -> Result<Value, RpcError> {
        let _ = args; // arguments are represented by the digest only
        let Some(challenge): Option<Challenge> =
            gate.store.create(&ctx.tenant_id, &ctx.session_id, tool, digest)
        else {
            let err = RpcError::approval_required(
                "too many pending approvals; retry once existing ones are resolved",
            );
            self.metrics.record_tool(tool, false);
            self.metrics.record_approval("rejected_capacity");
            return self.record(audit, Err(err));
        };

        self.metrics.record_approval("requested");
        if let Some(notifier) = &gate.notifier {
            let notifier = notifier.clone();
            let challenge_clone = challenge.clone();
            // Notification must not delay or fail the MCP response.
            tokio::spawn(async move {
                notifier.notify(&challenge_clone).await;
            });
        }

        let err = RpcError::approval_required(format!(
            "tool '{}' requires human approval before execution",
            tool
        ))
        .with_data(json!({
            "approval_id": challenge.approval_id,
            "tool": challenge.tool,
            "expires_in_secs": challenge.expires_in_secs,
            "requested_at": challenge.requested_at,
            "retry_hint": "repeat tools/call with the same arguments and approval_id set"
        }));

        self.metrics.record_tool(tool, false);
        // Audit the pending state distinctly from a denial.
        self.metrics.audit_events.inc();
        self.audit.emit(audit.failure(ErrorCode::ApprovalRequired.code(), "approval pending"));
        Err(err)
    }

    fn list_resources(&self, ctx: &TenantContext) -> Result<Value, RpcError> {
        Ok(json!({ "resources": resources::list(ctx) }))
    }

    fn read_resource(&self, ctx: &TenantContext, req: &Request) -> Result<Value, RpcError> {
        let uri = req.str_param("uri")?.to_string();
        let audit = AuditEvent::start(
            &ctx.tenant_id,
            &ctx.session_id,
            Action::ResourceRead,
            &uri,
        );
        self.record(audit, resources::read(ctx, &uri))
    }

    fn list_prompts(&self, ctx: &TenantContext) -> Result<Value, RpcError> {
        Ok(json!({ "prompts": prompts::list(ctx) }))
    }

    fn get_prompt(&self, ctx: &TenantContext, req: &Request) -> Result<Value, RpcError> {
        let name = req.str_param("name")?.to_string();
        let audit = AuditEvent::start(
            &ctx.tenant_id,
            &ctx.session_id,
            Action::PromptGet,
            &name,
        );
        let args = match req.params.get("arguments") {
            None | Some(Value::Null) => serde_json::Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => {
                return self.record(
                    audit,
                    Err(RpcError::invalid_params("arguments must be an object")),
                );
            }
        };
        self.record(audit, prompts::get(ctx, &name, &args))
    }
}

impl ApprovalGate {
    /// Build a gate from a store, notifier, and per-tenant policy lookup.
    pub fn new(
        store: ApprovalStore,
        notifier: Option<std::sync::Arc<crate::security::ApprovalNotifier>>,
    ) -> Self {
        Self { store, notifier }
    }

    /// Whether `tool` needs approval for this tenant.
    pub fn requires_approval(&self, ctx: &TenantContext, tool: &str) -> bool {
        ctx.approval_policy.requires(tool)
    }

    /// Expose the policy for a tenant, for tests and diagnostics.
    pub fn policy_for<'a>(&self, ctx: &'a TenantContext) -> &'a ApprovalPolicy {
        &ctx.approval_policy
    }
}

/// Milliseconds elapsed, rounded to two decimals for span attributes.
fn duration_ms(started: Instant) -> f64 {
    (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}
