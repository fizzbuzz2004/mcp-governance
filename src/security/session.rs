//! Session-scoped security context and tenant isolation helpers.
//!
//! A [`TenantContext`] is the only way core logic learns who is calling. Every
//! tool/resource/prompt handler receives one and uses its helpers, which embed
//! the tenant scope into stored data so cross-tenant reads are impossible by
//! construction rather than by convention.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::config::ResolvedTenant;
use crate::error::RpcError;
use crate::security::approval::ApprovalPolicy;
use crate::security::rbac::{PermissionMatrix, ResourceKind};

/// Authenticated caller identity for the lifetime of one request.
#[derive(Debug, Clone)]
pub struct TenantContext {
    pub tenant_id: String,
    pub display_name: String,
    pub roles: Vec<String>,
    pub session_id: String,
    pub permissions: Arc<PermissionMatrix>,
    /// Tool patterns that require human approval before execution.
    pub approval_policy: ApprovalPolicy,
}

impl TenantContext {
    pub fn new(tenant: &ResolvedTenant, session_id: String) -> Self {
        Self::new_with_roles(tenant, session_id, Vec::new())
    }

    /// Build a context merging configured roles with roles asserted by the
    /// identity provider. IdP roles are additive, never removing configured
    /// ones; authorization itself is still driven by the permission matrix.
    pub fn new_with_roles(
        tenant: &ResolvedTenant,
        session_id: String,
        idp_roles: Vec<String>,
    ) -> Self {
        let mut roles = tenant.roles.clone();
        for role in idp_roles {
            if !roles.contains(&role) {
                roles.push(role);
            }
        }
        Self {
            tenant_id: tenant.id.clone(),
            display_name: tenant.display_name.clone(),
            roles,
            session_id,
            permissions: Arc::new(PermissionMatrix::from_config(&tenant.permissions)),
            approval_policy: ApprovalPolicy::new(&tenant.permissions.approval_required),
        }
    }

    /// Whether the caller holds a role, as asserted by config or the IdP.
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    /// Authorization check that produces a uniform error for the client.
    pub fn require(&self, kind: ResourceKind, target: &str) -> Result<(), RpcError> {
        if self.permissions.permits(kind, target) {
            return Ok(());
        }
        // Log identity server-side; return a stable message that does not
        // disclose whether the target exists.
        tracing::warn!(
            tenant_id = %self.tenant_id,
            kind = kind.label(),
            target = %target,
            "rbac denied"
        );
        Err(RpcError::forbidden(format!(
            "tenant is not permitted to access {} '{}'",
            kind.label(),
            // Truncate hostile input before echoing it back.
            target.chars().take(64).collect::<String>()
        )))
    }

    /// Namespace any tenant-owned identifier, e.g. `acme:sandbox-1`.
    pub fn scoped_key(&self, local: &str) -> String {
        format!("{}:{}", self.tenant_id, sanitize_component(local))
    }

    /// Confirm that a stored key belongs to this tenant before use.
    pub fn assert_owned(&self, key: &str) -> Result<(), RpcError> {
        if key.starts_with(&format!("{}:", self.tenant_id)) {
            Ok(())
        } else {
            tracing::error!(
                tenant_id = %self.tenant_id,
                "tenant isolation violation blocked"
            );
            Err(RpcError::isolation("resource is outside the caller's tenant scope"))
        }
    }
}

/// Keep tenant-local identifiers to a safe character set so namespacing
/// cannot be spoofed with embedded separators.
fn sanitize_component(local: &str) -> String {
    let cleaned: String = local
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "default".into()
    } else {
        cleaned
    }
}

/// Server-side session record, keyed by an opaque id handed to the client.
#[derive(Debug)]
struct SessionRecord {
    tenant_id: String,
    created: Instant,
    last_seen: Instant,
    requests: u64,
}

/// Metadata safe to expose to the owning tenant only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session_id: String,
    pub tenant_id: String,
    pub age_secs: u64,
    pub idle_secs: u64,
    pub requests: u64,
}

/// Bounded, TTL-evicting session registry.
#[derive(Debug)]
pub struct SessionStore {
    sessions: DashMap<String, SessionRecord>,
    ttl: Duration,
    max_sessions: usize,
}

impl SessionStore {
    pub fn new(ttl: Duration, max_sessions: usize) -> Self {
        Self {
            sessions: DashMap::new(),
            ttl,
            max_sessions: max_sessions.max(1),
        }
    }

    /// Create a session for a tenant, evicting expired entries first.
    pub fn create(&self, tenant_id: &str) -> String {
        self.evict_expired();
        if self.sessions.len() >= self.max_sessions {
            // Capacity pressure: drop the least recently used session rather
            // than growing without bound.
            if let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|e| e.value().last_seen)
                .map(|e| e.key().clone())
            {
                self.sessions.remove(&oldest);
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        let now = Instant::now();
        self.sessions.insert(
            id.clone(),
            SessionRecord {
                tenant_id: tenant_id.to_string(),
                created: now,
                last_seen: now,
                requests: 0,
            },
        );
        id
    }

    /// Validate a session id for a tenant and count a request against it.
    /// Returns `None` for unknown, expired, or cross-tenant sessions — all of
    /// which are indistinguishable to the caller.
    pub fn touch(&self, session_id: &str, tenant_id: &str) -> Option<()> {
        let mut entry = self.sessions.get_mut(session_id)?;
        if entry.tenant_id != tenant_id || entry.last_seen.elapsed() > self.ttl {
            let stale = entry.last_seen.elapsed() > self.ttl;
            drop(entry);
            if stale {
                self.sessions.remove(session_id);
            }
            return None;
        }
        entry.last_seen = Instant::now();
        entry.requests = entry.requests.saturating_add(1);
        Some(())
    }

    pub fn info(&self, session_id: &str, tenant_id: &str) -> Option<SessionInfo> {
        let entry = self.sessions.get(session_id)?;
        if entry.tenant_id != tenant_id {
            return None;
        }
        Some(SessionInfo {
            session_id: session_id.to_string(),
            tenant_id: entry.tenant_id.clone(),
            age_secs: entry.created.elapsed().as_secs(),
            idle_secs: entry.last_seen.elapsed().as_secs(),
            requests: entry.requests,
        })
    }

    /// Public sweep used by the maintenance task.
    pub fn sweep_expired(&self) {
        self.evict_expired();
    }

    pub fn active_count(&self) -> usize {
        self.evict_expired();
        self.sessions.len()
    }

    fn evict_expired(&self) {
        let ttl = self.ttl;
        self.sessions
            .retain(|_, rec| rec.last_seen.elapsed() <= ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PermissionConfig;

    fn tenant() -> ResolvedTenant {
        ResolvedTenant {
            id: "acme".into(),
            display_name: "Acme".into(),
            api_key: Some("acme-secret-key-0001".into()),
            roles: vec!["analyst".into()],
            permissions: PermissionConfig {
                tools: vec!["echo".into()],
                ..Default::default()
            },
        }
    }

    fn ctx() -> TenantContext {
        TenantContext::new(&tenant(), "session-1".into())
    }

    #[test]
    fn require_allows_and_denies() {
        let c = ctx();
        assert!(c.require(ResourceKind::Tool, "echo").is_ok());
        let err = c.require(ResourceKind::Tool, "tenant_info").unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::Forbidden);
    }

    #[test]
    fn denial_does_not_echo_long_targets() {
        let c = ctx();
        let err = c.require(ResourceKind::Tool, &"x".repeat(500)).unwrap_err();
        assert!(err.message.len() < 200);
    }

    #[test]
    fn scoped_keys_are_namespaced() {
        let c = ctx();
        assert_eq!(c.scoped_key("sandbox-1"), "acme:sandbox-1");
        // Separator injection is stripped.
        assert_eq!(c.scoped_key("evil:other"), "acme:evilother");
        assert_eq!(c.scoped_key("!!!"), "acme:default");
        assert_eq!(c.scoped_key("a".repeat(500).as_str()).len(), 5 + 64);
    }

    #[test]
    fn ownership_is_enforced() {
        let c = ctx();
        assert!(c.assert_owned("acme:key").is_ok());
        let err = c.assert_owned("globex:key").unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::TenantIsolation);
    }

    #[test]
    fn sessions_are_tenant_bound() {
        let store = SessionStore::new(Duration::from_secs(60), 10);
        let sid = store.create("acme");
        assert!(store.touch(&sid, "acme").is_some());
        assert!(store.touch(&sid, "globex").is_none());
        assert!(store.info(&sid, "globex").is_none());
        assert!(store.info(&sid, "acme").is_some());
        assert!(store.touch("unknown", "acme").is_none());
    }

    #[test]
    fn expired_sessions_are_rejected() {
        let store = SessionStore::new(Duration::from_millis(1), 10);
        let sid = store.create("acme");
        std::thread::sleep(Duration::from_millis(10));
        assert!(store.touch(&sid, "acme").is_none());
        assert_eq!(store.active_count(), 0);
    }

    #[test]
    fn session_capacity_is_bounded() {
        let store = SessionStore::new(Duration::from_secs(60), 3);
        for _ in 0..10 {
            store.create("acme");
        }
        assert!(store.active_count() <= 3);
    }

    #[test]
    fn request_counts_accumulate() {
        let store = SessionStore::new(Duration::from_secs(60), 10);
        let sid = store.create("acme");
        for _ in 0..3 {
            store.touch(&sid, "acme").unwrap();
        }
        assert_eq!(store.info(&sid, "acme").unwrap().requests, 3);
    }
}
