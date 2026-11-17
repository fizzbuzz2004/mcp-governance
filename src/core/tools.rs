//! Core tool catalogue. Handlers receive an immutable [`TenantContext`], so
//! tenant-owned state is always keyed by the authenticated identity.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::error::RpcError;
use crate::security::TenantContext;

/// Per-tenant scratch storage used by the `echo` tool to demonstrate isolation.
#[derive(Debug, Default)]
pub struct TenantStore {
    inner: dashmap::DashMap<String, Vec<String>>,
}

impl TenantStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&self, key: &str, value: String) {
        self.inner.entry(key.to_string()).or_default().push(value);
    }

    pub fn read(&self, key: &str) -> Vec<String> {
        self.inner.get(key).map(|v| v.clone()).unwrap_or_default()
    }
}

/// Tool definition as advertised over MCP.
#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Registry of all tools, with dispatch by name.
#[derive(Debug, Clone)]
pub struct ToolRegistry {
    tools: BTreeMap<&'static str, ToolSpec>,
    store: Arc<TenantStore>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        let mut tools = BTreeMap::new();
        for spec in [
            ToolSpec {
                name: "echo",
                description: "Echo text back and record it in tenant-scoped history. Useful for connectivity checks.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "text": { "type": "string", "description": "Text to echo (max 4096 chars)" }
                    },
                    "required": ["text"],
                    "additionalProperties": false
                }),
            },
            ToolSpec {
                name: "tenant_info",
                description: "Return the caller's tenant identity, roles, and effective permissions.",
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            ToolSpec {
                name: "resource_search",
                description: "Search tenant-visible documents by keyword.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }),
            },
            ToolSpec {
                name: "summarize_text",
                description: "Produce a short extractive summary of provided text.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "text": { "type": "string", "minLength": 1, "maxLength": 20000 },
                        "max_sentences": { "type": "integer", "minimum": 1, "maximum": 10 }
                    },
                    "required": ["text"],
                    "additionalProperties": false
                }),
            },
        ] {
            tools.insert(spec.name, spec);
        }
        Self {
            tools,
            store: Arc::new(TenantStore::new()),
        }
    }

    /// All tool specs (authorization filtering happens in the dispatcher).
    pub fn specs(&self) -> impl Iterator<Item = &ToolSpec> {
        self.tools.values()
    }

    pub fn spec(&self, name: &str) -> Option<&ToolSpec> {
        self.tools.get(name)
    }

    /// Execute a tool after the caller has passed RBAC and approval checks.
    ///
    /// Async because real tools perform downstream I/O; the sandbox applies
    /// timeouts around this future. Synchronous tools simply return immediately.
    pub async fn call(
        &self,
        ctx: &TenantContext,
        name: &str,
        args: &Map<String, Value>,
    ) -> Result<Value, RpcError> {
        match name {
            "echo" => self.echo(ctx, args),
            "tenant_info" => self.tenant_info(ctx, args),
            "resource_search" => self.resource_search(ctx, args),
            "summarize_text" => self.summarize_text(ctx, args),
            other => Err(RpcError::not_found(format!("unknown tool: {other}"))),
        }
    }

    fn echo(&self, ctx: &TenantContext, args: &Map<String, Value>) -> Result<Value, RpcError> {
        let text = args
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("text must be a string"))?;
        if text.is_empty() || text.chars().count() > 4096 {
            return Err(RpcError::invalid_params("text must be 1..=4096 characters"));
        }
        let key = ctx.scoped_key("history");
        self.store.append(&key, text.to_string());
        // Read only through the namespaced key.
        ctx.assert_owned(&key)?;
        let history = self.store.read(&key);
        Ok(json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": {
                "echo": text,
                "tenant": ctx.tenant_id,
                "history_length": history.len()
            },
            "isError": false
        }))
    }

    fn tenant_info(&self, ctx: &TenantContext, _args: &Map<String, Value>) -> Result<Value, RpcError> {
        let body = json!({
            "tenant_id": ctx.tenant_id,
            "display_name": ctx.display_name,
            "roles": ctx.roles,
            "session_id": ctx.session_id,
            "permissions": ctx.permissions.describe()
        });
        Ok(json!({
            "content": [{ "type": "text", "text": body.to_string() }],
            "structuredContent": body,
            "isError": false
        }))
    }

    fn resource_search(&self, ctx: &TenantContext, args: &Map<String, Value>) -> Result<Value, RpcError> {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("query must be a string"))?
            .to_lowercase();
        if query.trim().is_empty() || query.chars().count() > 128 {
            return Err(RpcError::invalid_params("query must be 1..=128 characters"));
        }
        let hits: Vec<Value> = crate::core::resources::catalogue()
            .into_iter()
            .filter(|doc| ctx.permissions.permits(crate::security::ResourceKind::Resource, doc.uri))
            .filter(|doc| {
                doc.title.to_lowercase().contains(&query)
                    || doc.body.to_lowercase().contains(&query)
            })
            .take(20)
            .map(|doc| json!({ "uri": doc.uri, "title": doc.title }))
            .collect();
        Ok(json!({
            "content": [{ "type": "text", "text": format!("{} matching documents", hits.len()) }],
            "structuredContent": { "results": hits },
            "isError": false
        }))
    }

    fn summarize_text(&self, ctx: &TenantContext, args: &Map<String, Value>) -> Result<Value, RpcError> {
        let _ = ctx;
        let text = args
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("text must be a string"))?;
        if text.trim().is_empty() || text.chars().count() > 20_000 {
            return Err(RpcError::invalid_params("text must be 1..=20000 characters"));
        }
        let max = match args.get("max_sentences") {
            None | Some(Value::Null) => 3,
            Some(v) => v
                .as_u64()
                .filter(|n| (1..=10).contains(n))
                .ok_or_else(|| RpcError::invalid_params("max_sentences must be an integer 1..=10"))?
                as usize,
        };
        let summary = summarize(text, max);
        Ok(json!({
            "content": [{ "type": "text", "text": summary }],
            "structuredContent": { "summary": summary },
            "isError": false
        }))
    }
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Split on sentence terminators and join the first `max` non-empty sentences.
pub fn summarize(text: &str, max: usize) -> String {
    let mut sentences = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        current.push(ch);
        if matches!(ch, '.' | '!' | '?' | '\n') {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                sentences.push(trimmed.to_string());
            }
            current.clear();
            if sentences.len() >= max {
                break;
            }
        }
    }
    if sentences.len() < max {
        let trimmed = current.trim();
        if !trimmed.is_empty() {
            sentences.push(trimmed.to_string());
        }
    }
    sentences.into_iter().take(max).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PermissionConfig, ResolvedTenant};

    fn ctx(id: &str, tools: &[&str]) -> TenantContext {
        let tenant = ResolvedTenant {
            id: id.into(),
            display_name: id.into(),
            api_key: Some("k".repeat(24)),
            roles: vec![],
            permissions: PermissionConfig {
                tools: tools.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        };
        TenantContext::new(&tenant, "s".into())
    }

    fn args(json: Value) -> Map<String, Value> {
        json.as_object().cloned().unwrap_or_default()
    }

    #[tokio::test]
    async fn catalogue_lists_all_known_tools() {
        let reg = ToolRegistry::new();
        let mut names: Vec<_> = reg.specs().map(|s| s.name).collect();
        names.sort_unstable();
        let mut expected = crate::protocol::KNOWN_TOOLS.to_vec();
        expected.sort_unstable();
        assert_eq!(names, expected);
        assert!(reg.spec("echo").is_some());
        assert!(reg.spec("nope").is_none());
    }

    #[tokio::test]
    async fn echo_roundtrip_and_isolation_across_tenants() {
        let reg = ToolRegistry::new();
        let a = ctx("acme", &["echo"]);
        let b = ctx("globex", &["echo"]);
        let out = reg
            .call(&a, "echo", &args(json!({"text": "hello"})))
            .await
            .unwrap();
        assert_eq!(out["structuredContent"]["echo"], "hello");
        assert_eq!(out["structuredContent"]["history_length"], 1);
        // Same tool, different tenant: history is separate.
        let other = reg
            .call(&b, "echo", &args(json!({"text": "hi"})))
            .await
            .unwrap();
        assert_eq!(other["structuredContent"]["history_length"], 1);
        // Repeating as tenant A accumulates only A's history.
        let again = reg
            .call(&a, "echo", &args(json!({"text": "two"})))
            .await
            .unwrap();
        assert_eq!(again["structuredContent"]["history_length"], 2);
    }

    #[tokio::test]
    async fn echo_validates_input() {
        let reg = ToolRegistry::new();
        let c = ctx("acme", &["echo"]);
        for bad in [json!({}), json!({"text": 5}), json!({"text": ""})] {
            let err = reg.call(&c, "echo", &args(bad)).await.unwrap_err();
            assert_eq!(err.code, crate::error::ErrorCode::InvalidParams);
        }
        let long = json!({ "text": "x".repeat(5000) });
        assert!(reg.call(&c, "echo", &args(long)).await.is_err());
    }

    #[tokio::test]
    async fn tenant_info_reflects_identity() {
        let reg = ToolRegistry::new();
        let c = ctx("acme", &["tenant_info"]);
        let out = reg.call(&c, "tenant_info", &Map::new()).await.unwrap();
        assert_eq!(out["structuredContent"]["tenant_id"], "acme");
        assert_eq!(out["structuredContent"]["session_id"], "s");
    }

    #[tokio::test]
    async fn search_respects_resource_permissions() {
        let reg = ToolRegistry::new();
        let denied = ctx("acme", &["resource_search"]);
        let out = reg
            .call(&denied, "resource_search", &args(json!({"query": "runbook"})))
            .await
            .unwrap();
        assert_eq!(out["structuredContent"]["results"].as_array().unwrap().len(), 0);

        let mut allowed_tenant = ResolvedTenant {
            id: "acme".into(),
            display_name: "acme".into(),
            api_key: Some("k".repeat(24)),
            roles: vec![],
            permissions: PermissionConfig {
                tools: vec!["resource_search".into()],
                resources: vec!["docs/*".into()],
                ..Default::default()
            },
        };
        allowed_tenant.id = "acme".into();
        let allowed = TenantContext::new(&allowed_tenant, "s".into());
        let out = reg
            .call(&allowed, "resource_search", &args(json!({"query": "runbook"})))
            .await
            .unwrap();
        assert!(!out["structuredContent"]["results"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_tool_is_not_found() {
        let reg = ToolRegistry::new();
        let err = reg.call(&ctx("a", &["*"]), "ghost", &Map::new()).await.unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::NotFound);
    }

    #[test]
    fn summarize_limits_sentences() {
        assert_eq!(summarize("One. Two. Three. Four.", 2), "One. Two.");
        assert_eq!(summarize("Only one", 3), "Only one");
        assert_eq!(summarize("A!\nB?\nC.", 10), "A! B? C.");
        assert_eq!(summarize("", 3), "");
    }

    #[tokio::test]
    async fn summarize_tool_validates_bounds() {
        let reg = ToolRegistry::new();
        let c = ctx("a", &["summarize_text"]);
        assert!(reg
            .call(&c, "summarize_text", &args(json!({"text": "Hi there. Bye."})))
            .await
            .is_ok());
        assert!(reg
            .call(&c, "summarize_text", &args(json!({"text": "x", "max_sentences": 0})))
            .await
            .is_err());
        assert!(reg
            .call(&c, "summarize_text", &args(json!({"text": "x", "max_sentences": 99})))
            .await
            .is_err());
        assert!(reg
            .call(&c, "summarize_text", &args(json!({"text": "x", "max_sentences": "two"})))
            .await
            .is_err());
    }
}
