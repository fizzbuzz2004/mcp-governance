//! Prompt templates with tenant-scoped rendering.

use serde_json::{json, Value};

use crate::error::RpcError;
use crate::security::{ResourceKind, TenantContext};

#[derive(Debug, Clone)]
pub struct PromptSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub arguments: &'static [(&'static str, &'static str, bool)],
}

pub const PROMPTS: &[PromptSpec] = &[
    PromptSpec {
        name: "incident_triage",
        description: "Structured triage prompt for an active incident.",
        arguments: &[
            ("service", "Affected service name", true),
            ("severity", "Severity level (sev1..sev4)", true),
        ],
    },
    PromptSpec {
        name: "code_review",
        description: "Review diff guidance for a pull request.",
        arguments: &[
            ("language", "Primary language", false),
            ("focus", "Area to focus on", false),
        ],
    },
];

pub fn list(ctx: &TenantContext) -> Vec<Value> {
    PROMPTS
        .iter()
        .filter(|p| ctx.permissions.permits(ResourceKind::Prompt, p.name))
        .map(|p| {
            json!({
                "name": p.name,
                "description": p.description,
                "arguments": p.arguments.iter().map(|(name, desc, required)| json!({
                    "name": name,
                    "description": desc,
                    "required": required
                })).collect::<Vec<_>>()
            })
        })
        .collect()
}

pub fn get(ctx: &TenantContext, name: &str, args: &serde_json::Map<String, Value>) -> Result<Value, RpcError> {
    ctx.require(ResourceKind::Prompt, name)?;

    let messages = match name {
        "incident_triage" => {
            let service = required_arg(args, "service")?;
            let severity = required_arg(args, "severity")?;
            let sev = severity.to_ascii_lowercase();
            if !matches!(sev.as_str(), "sev1" | "sev2" | "sev3" | "sev4") {
                return Err(RpcError::invalid_params("severity must be sev1..sev4"));
            }
            vec![
                json!({ "role": "user", "content": { "type": "text", "text":
                    format!("Incident triage for service '{service}' at {sev}.") }}),
                json!({ "role": "assistant", "content": { "type": "text", "text":
                    format!("Running as tenant {}. Outline impact, blast radius, immediate mitigations, and owners for a {sev} in {service}.", ctx.tenant_id) }}),
            ]
        }
        "code_review" => {
            let language = optional_arg(args, "language").unwrap_or("unspecified");
            let focus = optional_arg(args, "focus").unwrap_or("correctness, security, tests");
            vec![json!({ "role": "user", "content": { "type": "text", "text":
                format!("Review this {language} change focusing on {focus}. Tenant context: {}.", ctx.tenant_id) }})]
        }
        other => return Err(RpcError::not_found(format!("unknown prompt: {other}"))),
    };

    Ok(json!({
        "description": PROMPTS.iter().find(|p| p.name == name).map(|p| p.description).unwrap_or_default(),
        "messages": messages
    }))
}

fn required_arg<'a>(args: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str, RpcError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.chars().count() <= 256)
        .ok_or_else(|| RpcError::invalid_params(format!("missing or invalid argument: {key}")))
}

fn optional_arg<'a>(args: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.chars().count() <= 256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PermissionConfig, ResolvedTenant};

    fn ctx(prompts: &[&str]) -> TenantContext {
        let t = ResolvedTenant {
            id: "acme".into(),
            display_name: "Acme".into(),
            api_key: Some("k".repeat(24)),
            roles: vec![],
            permissions: PermissionConfig {
                prompts: prompts.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        };
        TenantContext::new(&t, "s".into())
    }

    fn args(v: Value) -> serde_json::Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn list_filters_prompts() {
        assert!(list(&ctx(&[])).is_empty());
        let one = list(&ctx(&["incident_triage"]));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0]["name"], "incident_triage");
        assert_eq!(one[0]["arguments"][0]["name"], "service");
    }

    #[test]
    fn get_incident_triage_renders() {
        let c = ctx(&["incident_triage"]);
        let out = get(
            &c,
            "incident_triage",
            &args(json!({"service": "api", "severity": "SEV2"})),
        )
        .unwrap();
        let msgs = out["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2);
        assert!(msgs[1]["content"]["text"].as_str().unwrap().contains("acme"));
    }

    #[test]
    fn get_rejects_denied_and_invalid() {
        let denied = ctx(&[]);
        assert_eq!(
            get(&denied, "code_review", &args(json!({}))).unwrap_err().code,
            crate::error::ErrorCode::Forbidden
        );
        let c = ctx(&["incident_triage", "code_review"]);
        assert!(get(&c, "incident_triage", &args(json!({"service": "api"}))).is_err());
        assert!(get(
            &c,
            "incident_triage",
            &args(json!({"service": "api", "severity": "sev9"}))
        )
        .is_err());
        // Unknown prompts are denied before lookup so the catalogue is opaque.
        assert_eq!(
            get(&c, "ghost", &args(json!({}))).unwrap_err().code,
            crate::error::ErrorCode::Forbidden
        );
        // With a wildcard grant the not-found path is reachable.
        let all = ctx(&["*"]);
        assert_eq!(
            get(&all, "ghost", &args(json!({}))).unwrap_err().code,
            crate::error::ErrorCode::NotFound
        );
    }

    #[test]
    fn long_arguments_are_rejected() {
        let c = ctx(&["incident_triage"]);
        let long = "a".repeat(300);
        let err = get(
            &c,
            "incident_triage",
            &args(json!({"service": long, "severity": "sev1"})),
        )
        .unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::InvalidParams);
    }
}
