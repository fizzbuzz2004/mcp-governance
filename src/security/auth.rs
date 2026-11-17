//! Authentication: bearer token / API key verification with constant-time
//! compares, plus asymmetric JWT identities from enterprise IdPs.
//!
//! The credential set is swappable at runtime so `SIGHUP` can reload rotated
//! API keys without dropping active sessions: sessions are bound to a tenant
//! id, never to a key.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use subtle::ConstantTimeEq;

use crate::config::ResolvedTenant;

/// Immutable set of credentials, indexed by a fast non-secret digest.
/// The digest only narrows candidates; the final comparison is constant time
/// over the full secret to avoid timing side channels.
#[derive(Debug, Clone)]
pub struct Authenticator {
    by_digest: HashMap<[u8; 32], ResolvedTenant>,
    by_id: HashMap<String, ResolvedTenant>,
    tenant_ids: Vec<String>,
}

impl Authenticator {
    pub fn new(tenants: Vec<ResolvedTenant>) -> Self {
        let by_digest = tenants
            .iter()
            .filter_map(|t| t.api_key.as_ref().map(|k| (digest(k), t.clone())))
            .collect();
        let by_id = tenants.iter().map(|t| (t.id.clone(), t.clone())).collect();
        Self {
            by_digest,
            by_id,
            tenant_ids: tenants.into_iter().map(|t| t.id).collect(),
        }
    }

    /// Verify a raw credential, returning the tenant on success.
    pub fn authenticate(&self, presented: &str) -> Option<&ResolvedTenant> {
        let candidate = self.by_digest.get(&digest(presented))?;
        let stored = candidate.api_key.as_deref().unwrap_or_default();
        if bool::from(presented.as_bytes().ct_eq(stored.as_bytes())) {
            Some(candidate)
        } else {
            None
        }
    }

    /// Look up a tenant by id. Used after JWT verification maps a claim to a
    /// provisioned tenant.
    pub fn tenant_by_id(&self, tenant_id: &str) -> Option<&ResolvedTenant> {
        self.by_id.get(tenant_id)
    }

    /// Whether a tenant id exists in configuration (used to gate JWT claims).
    pub fn tenant_exists(&self, tenant_id: &str) -> bool {
        self.tenant_ids.iter().any(|t| t == tenant_id)
    }

    pub fn tenant_count(&self) -> usize {
        self.tenant_ids.len()
    }

    pub fn keyed_tenant_count(&self) -> usize {
        self.by_digest.len()
    }

    /// Extract a credential from an `Authorization` header value.
    /// Accepts `Bearer <token>` (case-insensitive scheme) or the raw token.
    pub fn from_header(value: &str) -> Option<&str> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        let token = match value.split_once(' ') {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim(),
            Some((scheme, _)) if !scheme.is_empty() => return None,
            _ => value,
        };
        // A scheme with no credential (`Bearer`) is not a valid token.
        if token.is_empty() || token.eq_ignore_ascii_case("bearer") {
            return None;
        }
        (!token.chars().any(char::is_whitespace)).then_some(token)
    }
}

/// Holds the current authenticator, allowing zero-downtime replacement.
#[derive(Debug, Clone)]
pub struct AuthState {
    inner: Arc<RwLock<Arc<Authenticator>>>,
}

impl AuthState {
    pub fn new(authenticator: Authenticator) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(authenticator))),
        }
    }

    /// Read access; cheap clone of the Arc so no lock is held during I/O.
    pub fn current(&self) -> Arc<Authenticator> {
        match self.inner.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Swap in a new credential set. Existing sessions keep working because
    /// they reference tenant ids, not credentials.
    pub fn replace(&self, authenticator: Authenticator) {
        match self.inner.write() {
            Ok(mut guard) => *guard = Arc::new(authenticator),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(authenticator),
        }
    }
}

fn digest(secret: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PermissionConfig;

    fn tenant(id: &str, key: &str) -> ResolvedTenant {
        ResolvedTenant {
            id: id.into(),
            display_name: id.into(),
            api_key: Some(key.into()),
            roles: vec![],
            permissions: PermissionConfig::default(),
        }
    }

    fn auth() -> Authenticator {
        Authenticator::new(vec![
            tenant("acme", "acme-secret-key-0001"),
            tenant("globex", "globex-secret-key-01"),
        ])
    }

    #[test]
    fn accepts_valid_key() {
        let authenticator = auth();
        let got = authenticator.authenticate("globex-secret-key-01").unwrap();
        assert_eq!(got.id, "globex");
    }

    #[test]
    fn rejects_unknown_and_similar_keys() {
        let a = auth();
        assert!(a.authenticate("nope").is_none());
        assert!(a.authenticate("globex-secret-key-02").is_none());
        assert!(a.authenticate("acme-secret-key-000").is_none());
        assert!(a.authenticate("").is_none());
    }

    #[test]
    fn parses_header_forms() {
        assert_eq!(Authenticator::from_header("Bearer xyz"), Some("xyz"));
        assert_eq!(Authenticator::from_header("bearer   xyz"), Some("xyz"));
        assert_eq!(Authenticator::from_header("xyz"), Some("xyz"));
        assert_eq!(Authenticator::from_header("Basic xyz"), None);
        assert_eq!(Authenticator::from_header("Bearer "), None);
        assert_eq!(Authenticator::from_header("Bearer a b"), None);
        assert_eq!(Authenticator::from_header("  "), None);
    }

    #[test]
    fn jwt_only_tenants_have_no_api_key() {
        let a = Authenticator::new(vec![ResolvedTenant {
            id: "entra".into(),
            display_name: "entra".into(),
            api_key: None,
            roles: vec![],
            permissions: PermissionConfig::default(),
        }]);
        assert_eq!(a.tenant_count(), 1);
        assert_eq!(a.keyed_tenant_count(), 0);
        assert!(a.authenticate("anything").is_none());
        assert!(a.tenant_exists("entra"));
    }

    #[test]
    fn tenant_lookup_is_exact() {
        let a = auth();
        assert!(a.tenant_exists("acme"));
        assert!(!a.tenant_exists("ACME"));
        assert!(!a.tenant_exists(""));
    }

    #[test]
    fn rotation_replaces_keys_without_touching_sessions() {
        let state = AuthState::new(auth());
        assert!(state.current().authenticate("acme-secret-key-0001").is_some());

        // Rotate: new key for acme, globex removed, new tenant added.
        state.replace(Authenticator::new(vec![
            tenant("acme", "acme-rotated-key-0002"),
            tenant("initech", "initech-secret-key-01"),
        ]));
        let now = state.current();
        assert!(now.authenticate("acme-secret-key-0001").is_none());
        assert!(now.authenticate("acme-rotated-key-0002").is_some());
        assert!(now.authenticate("globex-secret-key-01").is_none());
        assert!(now.tenant_exists("initech"));
        // Tenant ids are still resolvable, so live sessions remain valid.
        assert!(now.tenant_exists("acme"));
    }

    #[test]
    fn concurrent_readers_see_a_consistent_set() {
        let state = AuthState::new(auth());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let st = state.clone();
                std::thread::spawn(move || st.current().tenant_count())
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), 2);
        }
    }
}
