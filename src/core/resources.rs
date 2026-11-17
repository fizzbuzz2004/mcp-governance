//! Tenant-scoped resources backed by an in-memory document catalogue.
//!
//! Read paths enforce two checks: RBAC on the URI, and ownership of the tenant
//! namespace embedded in the URI. A tenant that can read `tenant/*` still only
//! ever matches its own prefix.

use serde_json::{json, Value};

use crate::error::RpcError;
use crate::security::{ResourceKind, TenantContext};

/// A static document in the catalogue.
#[derive(Debug, Clone)]
pub struct Document {
    pub uri: &'static str,
    pub title: &'static str,
    pub mime: &'static str,
    pub body: &'static str,
    /// When true the document is materialised per requesting tenant.
    pub tenant_scoped: bool,
}

const CATALOGUE: &[Document] = &[
    Document {
        uri: "docs/runbook",
        title: "Incident Runbook",
        mime: "text/markdown",
        body: "# Incident Runbook\n\n1. Acknowledge the page.\n2. Check dashboards.\n3. Escalate after 15 minutes.\n",
        tenant_scoped: false,
    },
    Document {
        uri: "docs/security-policy",
        title: "Security Policy",
        mime: "text/markdown",
        body: "# Security Policy\n\nAll tool access is authenticated and audited. Tenant data is isolated by namespace.\n",
        tenant_scoped: false,
    },
    Document {
        uri: "docs/onboarding",
        title: "Onboarding Guide",
        mime: "text/markdown",
        body: "# Onboarding\n\nRequest access from your administrator, then initialize an MCP session.\n",
        tenant_scoped: false,
    },
    Document {
        uri: "tenant/notes",
        title: "Tenant Notes",
        mime: "text/markdown",
        body: "Private notes for the authenticated tenant.",
        tenant_scoped: true,
    },
];

pub fn catalogue() -> Vec<Document> {
    CATALOGUE.to_vec()
}

/// List resources visible to this tenant. Tenant-scoped documents are surfaced
/// with a URI that embeds the tenant's own id, so listing cannot leak others.
pub fn list(ctx: &TenantContext) -> Vec<Value> {
    catalogue()
        .into_iter()
        .filter_map(|doc| {
            let uri = resolve_uri(ctx, doc.uri);
            if ctx.permissions.permits(ResourceKind::Resource, doc.uri) {
                Some(json!({
                    "uri": uri,
                    "name": doc.uri,
                    "title": doc.title,
                    "mimeType": doc.mime
                }))
            } else {
                None
            }
        })
        .collect()
}

/// Map a catalogue URI to its per-tenant concrete form.
fn resolve_uri(ctx: &TenantContext, uri: &str) -> String {
    match uri {
        "tenant/notes" => format!("tenant/{}/notes", ctx.tenant_id),
        other => other.to_string(),
    }
}

/// Read a resource by its concrete URI.
pub fn read(ctx: &TenantContext, uri: &str) -> Result<Value, RpcError> {
    // RBAC first: permission patterns match the canonical catalogue name or the
    // concrete tenant URI.
    let canonical = canonical_name(uri);
    ctx.require(ResourceKind::Resource, canonical)?;

    let doc = catalogue()
        .into_iter()
        .find(|d| d.uri == canonical)
        .ok_or_else(|| RpcError::not_found("resource not found"))?;

    let body = if doc.tenant_scoped {
        // Verify the caller supplied their own tenant in the URI.
        let prefix = format!("tenant/{}/", ctx.tenant_id);
        if !uri.starts_with(&prefix) {
            tracing::error!(
                tenant_id = %ctx.tenant_id,
                requested = %uri,
                "cross-tenant resource read blocked"
            );
            return Err(RpcError::isolation(
                "resource URI is outside the caller's tenant scope",
            ));
        }
        format!("{} (tenant {})", doc.body, ctx.tenant_id)
    } else {
        doc.body.to_string()
    };

    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": doc.mime,
            "text": body
        }]
    }))
}

/// Reduce a concrete URI to its catalogue key without allowing escapes.
fn canonical_name(uri: &str) -> &str {
    if let Some(rest) = uri.strip_prefix("tenant/") {
        // tenant/<id>/notes -> tenant/notes ; anything else is rejected later.
        if let Some((_, tail)) = rest.split_once('/') {
            return match tail {
                "notes" => "tenant/notes",
                _ => "tenant/unknown",
            };
        }
        return "tenant/unknown";
    }
    uri
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PermissionConfig, ResolvedTenant};

    fn ctx(id: &str, resources: &[&str]) -> TenantContext {
        let t = ResolvedTenant {
            id: id.into(),
            display_name: id.into(),
            api_key: Some("k".repeat(24)),
            roles: vec![],
            permissions: PermissionConfig {
                resources: resources.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        };
        TenantContext::new(&t, "s".into())
    }

    #[test]
    fn list_filters_by_permission() {
        let empty = ctx("acme", &[]);
        assert!(list(&empty).is_empty());

        let some = ctx("acme", &["docs/runbook"]);
        let items = list(&some);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["uri"], "docs/runbook");
    }

    #[test]
    fn list_uses_tenant_scoped_uri() {
        let c = ctx("acme", &["tenant/*"]);
        let items = list(&c);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["uri"], "tenant/acme/notes");
    }

    #[test]
    fn read_allowed_document() {
        let c = ctx("acme", &["docs/*"]);
        let out = read(&c, "docs/runbook").unwrap();
        assert!(out["contents"][0]["text"].as_str().unwrap().contains("Acknowledge"));
    }

    #[test]
    fn read_denied_document() {
        let c = ctx("acme", &["docs/onboarding"]);
        let err = read(&c, "docs/runbook").unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::Forbidden);
    }

    #[test]
    fn missing_document_is_not_found_with_permission() {
        let c = ctx("acme", &["docs/*"]);
        let err = read(&c, "docs/nope").unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::NotFound);
    }

    #[test]
    fn tenant_scoped_read_own_namespace() {
        let c = ctx("acme", &["tenant/*"]);
        let out = read(&c, "tenant/acme/notes").unwrap();
        assert!(out["contents"][0]["text"].as_str().unwrap().contains("acme"));
    }

    #[test]
    fn cross_tenant_read_is_blocked() {
        let c = ctx("acme", &["tenant/*"]);
        let err = read(&c, "tenant/globex/notes").unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::TenantIsolation);
    }

    #[test]
    fn traversal_attempts_are_rejected() {
        let c = ctx("acme", &["*"]);
        for bad in [
            "tenant/../globex/notes",
            "tenant/acme/../../globex/notes",
            "docs/../../etc/passwd",
        ] {
            let err = read(&c, bad).unwrap_err();
            assert!(
                matches!(
                    err.code,
                    crate::error::ErrorCode::NotFound | crate::error::ErrorCode::TenantIsolation
                ),
                "{bad} unexpectedly allowed"
            );
        }
    }
}
