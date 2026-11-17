//! Authentication: bearer token / API key verification with constant-time compares.

use std::collections::HashMap;

use subtle::ConstantTimeEq;

use crate::config::ResolvedTenant;

/// Immutable set of credentials, indexed by a fast non-secret digest.
/// The digest only narrows candidates; the final comparison is constant time
/// over the full secret to avoid timing side channels.
#[derive(Debug, Clone)]
pub struct Authenticator {
    by_digest: HashMap<[u8; 32], ResolvedTenant>,
}

impl Authenticator {
    pub fn new(tenants: Vec<ResolvedTenant>) -> Self {
        let by_digest = tenants
            .into_iter()
            .map(|t| (digest(&t.api_key), t))
            .collect();
        Self { by_digest }
    }

    /// Verify a raw credential, returning the tenant on success.
    pub fn authenticate(&self, presented: &str) -> Option<&ResolvedTenant> {
        let candidate = self.by_digest.get(&digest(presented))?;
        if bool::from(presented.as_bytes().ct_eq(candidate.api_key.as_bytes())) {
            Some(candidate)
        } else {
            None
        }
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
            api_key: key.into(),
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
}
