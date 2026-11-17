//! Core MCP dispatch: method routing, RBAC enforcement, audit, and metrics.
//!
//! The dispatcher is transport-agnostic. It accepts a validated [`Request`]
//! plus an authenticated [`Caller`] and returns either a result value or a
//! [`RpcError`]. Notifications never produce a response.

pub mod prompts;
pub mod resources;
pub mod tools;

use std::time::Instant;

use serde_json::{json, Value};

use crate::audit::{Action, AuditEvent, AuditLogger};
use crate::error::RpcError;
use crate::metrics::SharedMetrics;
use crate::protocol::{self, Request};
use crate::security::{ResourceKind, TenantContext};

use self::tools::ToolRegistry;

/// Result of dispatching one request.
#[derive(Debug)]
pub enum Outcome {
    /// A response must be sent with this id and result.
    Reply { id: Value, result: Value },
    /// A notification: no response on the wire.
    NoReply,
}

#[derive(Debug, Clone)]
pub struct Dispatcher {
    tools: ToolRegistry,
    audit: AuditLogger,
    metrics: SharedMetrics,
}

impl Dispatcher {
    pub fn new(tools: ToolRegistry, audit: AuditLogger, metrics: SharedMetrics) -> Self {
        Self {
            tools,
            audit,
            metrics,
        }
    }

    /// Dispatch a single request. Errors are returned, not logged here, so the
    /// transport can render them consistently.
    pub fn dispatch(&self, caller: &TenantContext, req: Request) -> Result<Outcome, RpcError> {
        let started = Instant::now();
        let result = self.route(caller, &req);
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.record_request(&req.method, result.is_ok(), elapsed);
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

    fn route(&self, ctx: &TenantContext, req: &Request) -> Result<Value, RpcError> {
        match req.method.as_str() {
            "initialize" => Ok(self.initialize(ctx)),
            "ping" => Ok(json!({})),
            "tools/list" => self.list_tools(ctx),
            "tools/call" => self.call_tool(ctx, req),
            "resources/list" => self.list_resources(ctx),
            "resources/read" => self.read_resource(ctx, req),
            "prompts/list" => self.list_prompts(ctx),
            "prompts/get" => self.get_prompt(ctx, req),
            // Client acknowledgements carry no result semantics.
            "notifications/initialized" | "notifications/cancelled" => Ok(json!({})),
            other => Err(RpcError::method_not_found(other)),
        }
    }

    /// Emit an audit record and keep the audit counter in sync with the sink.
    fn record(&self, start: crate::audit::AuditStart, result: Result<Value, RpcError>) -> Result<Value, RpcError> {
        self.metrics.audit_events.inc();
        match &result {
            Ok(_) => self.audit.emit(start.success()),
            Err(err) => self.audit.emit(start.failure(err.code.code(), &err.message)),
        }
        result
    }

    fn initialize(&self, ctx: &TenantContext) -> Value {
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
            "instructions": format!("Authenticated as tenant '{}'. Access is limited to your declared permissions.", ctx.display_name)
        })
    }

    fn list_tools(&self, ctx: &TenantContext) -> Result<Value, RpcError> {
        let tools: Vec<Value> = self
            .tools
            .specs()
            .filter(|spec| ctx.permissions.permits(ResourceKind::Tool, spec.name))
            .map(|spec| {
                json!({
                    "name": spec.name,
                    "description": spec.description,
                    "inputSchema": spec.input_schema
                })
            })
            .collect();
        Ok(json!({ "tools": tools }))
    }

    fn call_tool(&self, ctx: &TenantContext, req: &Request) -> Result<Value, RpcError> {
        let name = req.str_param("name")?.to_string();
        let audit = AuditEvent::start(
            &ctx.tenant_id,
            &ctx.session_id,
            Action::ToolCall,
            &name,
        );

        // Existence is checked only after authorization, so an unauthorized
        // tenant learns nothing about the catalogue.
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

        let result = self.tools.call(ctx, spec.name, &args);
        self.metrics.record_tool(&name, result.is_ok());
        self.record(audit, result)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PermissionConfig, ResolvedTenant};
    use crate::metrics::Metrics;
    use std::sync::Arc;

    fn caller(id: &str, perms: PermissionConfig) -> (TenantContext, AuditLogger, Arc<crate::audit::MemorySink>) {
        let t = ResolvedTenant {
            id: id.into(),
            display_name: id.into(),
            api_key: "k".repeat(24),
            roles: vec![],
            permissions: perms,
        };
        let sink = Arc::new(crate::audit::MemorySink::new());
        let audit = AuditLogger::with_sink(sink.clone());
        (TenantContext::new(&t, "sess-1".into()), audit, sink)
    }

    fn dispatcher(audit: AuditLogger) -> Dispatcher {
        Dispatcher::new(
            ToolRegistry::new(),
            audit,
            Arc::new(Metrics::new().unwrap()),
        )
    }

    fn request(method: &str, params: Value) -> Request {
        Request {
            id: Some(Value::from(1)),
            method: method.into(),
            params: params.as_object().cloned().unwrap_or_default(),
        }
    }

    #[test]
    fn initialize_advertises_version() {
        let (ctx, audit, _) = caller("acme", PermissionConfig::default());
        let d = dispatcher(audit);
        let out = d.dispatch(&ctx, request("initialize", json!({}))).unwrap();
        match out {
            Outcome::Reply { result, .. } => {
                assert_eq!(result["protocolVersion"], protocol::PROTOCOL_VERSION);
                assert_eq!(result["serverInfo"]["name"], protocol::SERVER_NAME);
            }
            _ => panic!("expected reply"),
        }
    }

    #[test]
    fn notifications_do_not_reply() {
        let (ctx, audit, _) = caller("acme", PermissionConfig::default());
        let d = dispatcher(audit);
        let req = Request {
            id: None,
            method: "notifications/initialized".into(),
            params: Default::default(),
        };
        assert!(matches!(d.dispatch(&ctx, req), Ok(Outcome::NoReply)));
    }

    #[test]
    fn tool_list_is_filtered_and_call_denied() {
        let (ctx, audit, sink) = caller(
            "acme",
            PermissionConfig {
                tools: vec!["echo".into()],
                ..Default::default()
            },
        );
        let d = dispatcher(audit);
        let out = d.dispatch(&ctx, request("tools/list", json!({}))).unwrap();
        let Outcome::Reply { result, .. } = out else { panic!() };
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "echo");

        let err = d
            .dispatch(
                &ctx,
                request("tools/call", json!({"name": "tenant_info", "arguments": {}})),
            )
            .unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::Forbidden);
        // Audit recorded the denial.
        let events = sink.events();
        assert!(events.iter().any(|e| e["success"] == false && e["target"] == "tenant_info"));
    }

    #[test]
    fn tool_call_success_is_audited() {
        let (ctx, audit, sink) = caller(
            "acme",
            PermissionConfig {
                tools: vec!["echo".into()],
                ..Default::default()
            },
        );
        let d = dispatcher(audit);
        let out = d
            .dispatch(
                &ctx,
                request("tools/call", json!({"name": "echo", "arguments": {"text": "hi"}})),
            )
            .unwrap();
        assert!(matches!(out, Outcome::Reply { .. }));
        let events = sink.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["success"], true);
        assert_eq!(events[0]["action"], "tool_call");
    }

    #[test]
    fn unknown_method_is_rejected() {
        let (ctx, audit, _) = caller("acme", PermissionConfig::default());
        let d = dispatcher(audit);
        let err = d.dispatch(&ctx, request("bogus/method", json!({}))).unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::MethodNotFound);
    }

    #[test]
    fn resource_and_prompt_paths_work() {
        let (ctx, audit, _) = caller(
            "acme",
            PermissionConfig {
                resources: vec!["docs/*".into()],
                prompts: vec!["code_review".into()],
                ..Default::default()
            },
        );
        let d = dispatcher(audit);
        let list = d.dispatch(&ctx, request("resources/list", json!({}))).unwrap();
        let Outcome::Reply { result, .. } = list else { panic!() };
        assert_eq!(result["resources"].as_array().unwrap().len(), 3);

        let read = d
            .dispatch(&ctx, request("resources/read", json!({"uri": "docs/runbook"})))
            .unwrap();
        assert!(matches!(read, Outcome::Reply { .. }));

        let prompt = d
            .dispatch(&ctx, request("prompts/get", json!({"name": "code_review", "arguments": {}})))
            .unwrap();
        assert!(matches!(prompt, Outcome::Reply { .. }));
    }

    #[test]
    fn missing_params_produce_invalid_params() {
        let (ctx, audit, _) = caller("acme", PermissionConfig { tools: vec!["*".into()], ..Default::default() });
        let d = dispatcher(audit);
        assert_eq!(
            d.dispatch(&ctx, request("tools/call", json!({}))).unwrap_err().code,
            crate::error::ErrorCode::InvalidParams
        );
        assert_eq!(
            d.dispatch(&ctx, request("resources/read", json!({}))).unwrap_err().code,
            crate::error::ErrorCode::InvalidParams
        );
    }

    #[test]
    fn bad_arguments_type_is_rejected() {
        let (ctx, audit, _) = caller("acme", PermissionConfig { tools: vec!["echo".into()], ..Default::default() });
        let d = dispatcher(audit);
        let err = d
            .dispatch(&ctx, request("tools/call", json!({"name": "echo", "arguments": [1]})))
            .unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::InvalidParams);
    }
}
