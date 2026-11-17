//! Human-in-the-Loop approval gate for sensitive tool calls.
//!
//! Tools matching a tenant's `approval_required` patterns cannot execute on the
//! first attempt. Instead the server:
//!
//! 1. creates a short-lived, cryptographically random challenge bound to the
//!    tenant, session, tool, and a hash of the arguments;
//! 2. optionally POSTs that challenge to a configured webhook so a human or
//!    ticketing system can act on it;
//! 3. returns a structured JSON-RPC error (`-32031`) carrying the challenge id.
//!
//! A second `tools/call` carrying `approval_id` executes the tool once, with
//! the arguments fingerprint re-checked so an approval cannot be replayed
//! against different inputs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::ApprovalConfig;
use crate::error::RpcError;
use crate::security::rbac::PolicySet;

/// A pending approval challenge.
#[derive(Debug, Clone, Serialize)]
pub struct Challenge {
    pub approval_id: String,
    pub tenant_id: String,
    pub session_id: String,
    pub tool: String,
    /// SHA-256 over the canonicalized arguments; never the arguments themselves.
    pub arguments_digest: String,
    pub requested_at: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone)]
struct Pending {
    tenant_id: String,
    session_id: String,
    tool: String,
    digest: String,
    created: Instant,
}

/// Tracks pending approvals and expiry. Cheap to clone: state is shared.
#[derive(Debug, Clone)]
pub struct ApprovalStore {
    pending: Arc<DashMap<String, Pending>>,
    ttl: Duration,
    /// Cap on pending challenges to bound memory under abuse.
    max_pending: usize,
    /// Challenges consumed or rejected, so ids cannot be replayed.
    spent: Arc<DashMap<String, Instant>>,
}

impl ApprovalStore {
    pub fn new(ttl_secs: u64, max_pending: usize) -> Self {
        Self {
            pending: Arc::new(DashMap::new()),
            ttl: Duration::from_secs(ttl_secs.max(1)),
            max_pending: max_pending.max(1),
            spent: Arc::new(DashMap::new()),
        }
    }

    pub fn ttl_secs(&self) -> u64 {
        self.ttl.as_secs()
    }

    /// Create a challenge, evicting expired entries first.
    pub fn create(
        &self,
        tenant_id: &str,
        session_id: &str,
        tool: &str,
        arguments_digest: String,
    ) -> Option<Challenge> {
        self.evict_expired();
        if self.pending.len() >= self.max_pending {
            return None;
        }
        let approval_id = format!("appr_{}", uuid::Uuid::new_v4().simple());
        let challenge = Challenge {
            approval_id: approval_id.clone(),
            tenant_id: tenant_id.to_string(),
            session_id: session_id.to_string(),
            tool: tool.to_string(),
            arguments_digest: arguments_digest.clone(),
            requested_at: chrono::Utc::now().to_rfc3339(),
            expires_in_secs: self.ttl.as_secs(),
        };
        self.pending.insert(
            approval_id,
            Pending {
                tenant_id: tenant_id.to_string(),
                session_id: session_id.to_string(),
                tool: tool.to_string(),
                digest: arguments_digest,
                created: Instant::now(),
            },
        );
        Some(challenge)
    }

    /// Consume an approval id. Binding checks (tenant, session, tool, digest)
    /// all must match, and each id is single-use.
    pub fn consume(
        &self,
        approval_id: &str,
        tenant_id: &str,
        session_id: &str,
        tool: &str,
        arguments_digest: &str,
    ) -> Result<(), RpcError> {
        self.evict_expired();
        if self.spent.contains_key(approval_id) {
            return Err(RpcError::approval_required("approval has already been used"));
        }
        let entry = self
            .pending
            .remove(approval_id)
            .ok_or_else(|| RpcError::approval_required("approval not found or expired"))?;
        let pending = entry.1;
        let mismatch = pending.tenant_id != tenant_id
            || pending.session_id != session_id
            || pending.tool != tool
            || pending.digest != arguments_digest;
        if mismatch {
            // Do not reveal which binding failed.
            return Err(RpcError::approval_required(
                "approval does not match this request",
            ));
        }
        self.spent.insert(approval_id.to_string(), Instant::now());
        Ok(())
    }

    pub fn pending_count(&self) -> usize {
        self.evict_expired();
        self.pending.len()
    }

    fn evict_expired(&self) {
        let ttl = self.ttl;
        self.pending.retain(|_, p| p.created.elapsed() <= ttl);
        self.spent
            .retain(|_, at| at.elapsed() <= ttl * 2);
    }

    /// Drop consumed ids; called by the maintenance task.
    pub fn sweep(&self) {
        self.evict_expired();
    }
}

/// Stable digest of a tool's arguments.
///
/// Object keys are sorted so semantically identical arguments hash equally
/// regardless of client key ordering.
pub fn arguments_digest(args: &serde_json::Map<String, Value>) -> String {
    let mut hasher = Sha256::new();
    let mut keys: Vec<_> = args.keys().collect();
    keys.sort_unstable();
    for key in keys {
        hasher.update(key.as_bytes());
        hasher.update([0u8]);
        // Canonical serialization of the value.
        let canonical = canonical_json(&args[key]);
        hasher.update(canonical.as_bytes());
        hasher.update([0u8]);
    }
    hex(&hasher.finalize())
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort_unstable();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap_or_default(), canonical_json(&map[*k])))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Decides whether a tool needs approval for a given tenant.
#[derive(Debug, Clone, Default)]
pub struct ApprovalPolicy {
    set: PolicySet,
}

impl ApprovalPolicy {
    pub fn new(patterns: &[String]) -> Self {
        Self {
            set: PolicySet::parse(patterns),
        }
    }

    pub fn requires(&self, tool: &str) -> bool {
        self.set.permits(tool)
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// Notifies an external system that approval is pending.
#[derive(Debug)]
pub struct ApprovalNotifier {
    client: reqwest::Client,
    url: Option<String>,
    token: Option<String>,
    timeout: Duration,
}

impl ApprovalNotifier {
    pub fn new(cfg: &ApprovalConfig, token: Option<String>) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(cfg.webhook_timeout_ms.max(100)))
            .build()?;
        Ok(Self {
            client,
            url: cfg.webhook_url.clone(),
            token,
            timeout: Duration::from_millis(cfg.webhook_timeout_ms.max(100)),
        })
    }

    pub fn is_configured(&self) -> bool {
        self.url.is_some()
    }

    /// Fire-and-forget notification. Failures are logged and never block or
    /// fail the MCP response: the challenge is still returned to the caller.
    pub async fn notify(&self, challenge: &Challenge) {
        let Some(url) = &self.url else { return };
        let mut request = self.client.post(url).json(&serde_json::json!({
            "event": "approval_requested",
            "challenge": challenge
        }));
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        match tokio::time::timeout(self.timeout, request.send()).await {
            Ok(Ok(resp)) if resp.status().is_success() => {
                tracing::info!(approval_id = %challenge.approval_id, "approval webhook delivered");
            }
            Ok(Ok(resp)) => {
                tracing::warn!(status = %resp.status(), "approval webhook rejected request");
            }
            Ok(Err(e)) => tracing::warn!(error = %e, "approval webhook failed"),
            Err(_) => tracing::warn!("approval webhook timed out"),
        }
    }
}

pub type SharedApprovalStore = Arc<ApprovalStore>;

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> ApprovalStore {
        ApprovalStore::new(60, 8)
    }

    fn digest_of(v: Value) -> String {
        arguments_digest(v.as_object().unwrap())
    }

    #[test]
    fn digest_is_order_independent() {
        let a = digest_of(serde_json::json!({"a": 1, "b": 2}));
        let b = digest_of(serde_json::json!({"b": 2, "a": 1}));
        assert_eq!(a, b);
        let c = digest_of(serde_json::json!({"a": 2, "b": 1}));
        assert_ne!(a, c);
    }

    #[test]
    fn digest_handles_nesting_and_types() {
        let a = digest_of(serde_json::json!({"x": {"p": 1, "q": 2}}));
        let b = digest_of(serde_json::json!({"x": {"q": 2, "p": 1}}));
        assert_eq!(a, b);
        assert_ne!(
            digest_of(serde_json::json!({"x": "1"})),
            digest_of(serde_json::json!({"x": 1}))
        );
        assert_eq!(digest_of(serde_json::json!({})).len(), 64);
    }

    #[test]
    fn create_and_consume_roundtrip() {
        let s = store();
        let d = digest_of(serde_json::json!({"q": "x"}));
        let ch = s.create("acme", "sess", "echo", d.clone()).unwrap();
        assert_eq!(s.pending_count(), 1);
        assert!(s.consume(&ch.approval_id, "acme", "sess", "echo", &d).is_ok());
        assert_eq!(s.pending_count(), 0);
    }

    #[test]
    fn approval_is_single_use() {
        let s = store();
        let d = digest_of(serde_json::json!({"q": "x"}));
        let ch = s.create("acme", "sess", "echo", d.clone()).unwrap();
        s.consume(&ch.approval_id, "acme", "sess", "echo", &d).unwrap();
        let err = s.consume(&ch.approval_id, "acme", "sess", "echo", &d).unwrap_err();
        assert!(err.message.contains("already been used"));
    }

    #[test]
    fn replay_with_different_arguments_is_rejected() {
        let s = store();
        let d1 = digest_of(serde_json::json!({"q": "safe"}));
        let d2 = digest_of(serde_json::json!({"q": "dangerous"}));
        let ch = s.create("acme", "sess", "echo", d1).unwrap();
        let err = s.consume(&ch.approval_id, "acme", "sess", "echo", &d2).unwrap_err();
        assert!(err.message.contains("does not match"));
    }

    #[test]
    fn cross_tenant_and_cross_session_are_rejected() {
        let s = store();
        let d = digest_of(serde_json::json!({}));
        let a = s.create("acme", "s1", "echo", d.clone()).unwrap();
        assert!(s.consume(&a.approval_id, "globex", "s1", "echo", &d).is_err());

        let b = s.create("acme", "s1", "echo", d.clone()).unwrap();
        assert!(s.consume(&b.approval_id, "acme", "s2", "echo", &d).is_err());

        let c = s.create("acme", "s1", "echo", d.clone()).unwrap();
        assert!(s.consume(&c.approval_id, "acme", "s1", "other", &d).is_err());
    }

    #[test]
    fn expired_approvals_are_rejected() {
        let s = ApprovalStore::new(1, 8);
        let d = digest_of(serde_json::json!({}));
        let ch = s.create("acme", "s", "echo", d.clone()).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        assert!(s.consume(&ch.approval_id, "acme", "s", "echo", &d).is_err());
        assert_eq!(s.pending_count(), 0);
    }

    #[test]
    fn unknown_approval_is_rejected() {
        let s = store();
        assert!(s.consume("appr_missing", "acme", "s", "echo", "x").is_err());
    }

    #[test]
    fn pending_capacity_is_bounded() {
        let s = ApprovalStore::new(60, 2);
        assert!(s.create("a", "s", "t", "d".into()).is_some());
        assert!(s.create("a", "s", "t", "d".into()).is_some());
        assert!(s.create("a", "s", "t", "d".into()).is_none());
    }

    #[test]
    fn challenge_ids_are_unique_and_prefixed() {
        let s = store();
        let a = s.create("a", "s", "t", "d".into()).unwrap();
        let b = s.create("a", "s", "t", "d".into()).unwrap();
        assert_ne!(a.approval_id, b.approval_id);
        assert!(a.approval_id.starts_with("appr_"));
        assert_eq!(a.approval_id.len(), 5 + 32);
    }

    #[test]
    fn policy_matches_globs() {
        let p = ApprovalPolicy::new(&["delete_*".into(), "tenant_info".into()]);
        assert!(p.requires("delete_account"));
        assert!(p.requires("tenant_info"));
        assert!(!p.requires("echo"));
        assert!(ApprovalPolicy::new(&[]).is_empty());
    }

    #[tokio::test]
    async fn notifier_without_url_is_a_noop() {
        let cfg = ApprovalConfig::default();
        let n = ApprovalNotifier::new(&cfg, None).unwrap();
        assert!(!n.is_configured());
        let ch = Challenge {
            approval_id: "appr_x".into(),
            tenant_id: "acme".into(),
            session_id: "s".into(),
            tool: "echo".into(),
            arguments_digest: "d".into(),
            requested_at: "now".into(),
            expires_in_secs: 60,
        };
        n.notify(&ch).await;
    }
}
