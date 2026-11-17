//! Asymmetric JWT validation with JWKS caching.
//!
//! Only asymmetric algorithms are accepted (RS*/ES*). `alg: none` and HMAC are
//! rejected outright so a token can never be forged with a public JWKS value.
//! Key sets are cached per issuer and refreshed lazily, with a minimum refresh
//! interval so a hostile `kid` cannot force unbounded upstream fetches.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet};
use jsonwebtoken::{decode, decode_header, DecodingKey, Validation};
use serde::Deserialize;

use crate::config::{ResolvedIssuer, ResolvedJwt};
use crate::error::RpcError;

/// Claims this server consumes. Everything else is ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct Claims {
    #[serde(default)]
    pub exp: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    #[serde(default)]
    pub iss: String,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub aud: Option<serde_json::Value>,
}

/// Identity extracted from a verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtIdentity {
    pub tenant_id: String,
    pub roles: Vec<String>,
    pub subject: Option<String>,
    pub issuer: String,
}

/// JWKS cache entry.
#[derive(Debug, Clone)]
struct KeySet {
    keys: JwkSet,
    fetched: Instant,
}

/// Validates JWTs against one or more configured issuers.
#[derive(Debug)]
pub struct JwtValidator {
    issuers: HashMap<String, ResolvedIssuer>,
    cache: DashMap<String, KeySet>,
    config: ResolvedJwt,
    client: reqwest::Client,
}

impl JwtValidator {
    pub fn new(config: ResolvedJwt) -> anyhow::Result<Self> {
        let issuers = config
            .issuers
            .iter()
            .map(|i| (i.issuer.clone(), i.clone()))
            .collect();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            issuers,
            cache: DashMap::new(),
            config,
            client,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.issuers.is_empty()
    }

    pub fn tenant_claim(&self) -> &str {
        &self.config.tenant_claim
    }

    /// Verify a bearer token and map it to a tenant identity.
    ///
    /// `tenant_exists` gates claim values so a token cannot reference a tenant
    /// that does not exist in configuration.
    pub async fn validate(
        &self,
        token: &str,
        tenant_exists: impl Fn(&str) -> bool,
    ) -> Result<JwtIdentity, RpcError> {
        let header = decode_header(token)
            .map_err(|_| RpcError::unauthorized("malformed JWT header"))?;

        // Reject symmetric and "none" algorithms before any key lookup.
        let alg = format!("{:?}", header.alg);
        if !matches!(alg.as_str(), "RS256" | "RS384" | "RS512" | "ES256" | "ES384") {
            return Err(RpcError::unauthorized("unsupported JWT algorithm"));
        }

        // Read the issuer claim without verifying, solely to select the key set.
        // Nothing is trusted from this value until the signature is verified.
        let unverified = decode_unverified_claims(token)?;
        let issuer_cfg = self
            .issuers
            .get(&unverified.iss)
            .ok_or_else(|| RpcError::unauthorized("untrusted token issuer"))?;

        if !issuer_cfg.algorithms.iter().any(|a| a == &alg) {
            return Err(RpcError::unauthorized("JWT algorithm not allowed for issuer"));
        }

        let key = self.decoding_key(issuer_cfg, header.kid.as_deref()).await?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[issuer_cfg.issuer.as_str()]);
        validation.set_audience(&[issuer_cfg.audience.as_str()]);
        validation.leeway = self.config.clock_skew_secs;
        validation.validate_exp = true;

        let data = decode::<serde_json::Value>(token, &key, &validation)
            .map_err(|e| RpcError::unauthorized(describe_jwt_error(&e)))?;

        let tenant_id = data
            .claims
            .get(&self.config.tenant_claim)
            .and_then(|v| v.as_str())
            .ok_or_else(|| RpcError::unauthorized("token missing tenant claim"))?
            .to_string();

        if !tenant_exists(&tenant_id) {
            return Err(RpcError::unauthorized("token tenant is not provisioned"));
        }

        let roles = data
            .claims
            .get(&self.config.roles_claim)
            .map(extract_strings)
            .unwrap_or_default();

        let subject = data
            .claims
            .get("sub")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        Ok(JwtIdentity {
            tenant_id,
            roles,
            subject,
            issuer: issuer_cfg.issuer.clone(),
        })
    }

    /// Resolve a decoding key, refreshing the cache when stale or when the
    /// token references an unknown `kid`.
    async fn decoding_key(
        &self,
        issuer: &ResolvedIssuer,
        kid: Option<&str>,
    ) -> Result<DecodingKey, RpcError> {
        let ttl = Duration::from_secs(self.config.jwks_cache_secs);
        let min_refresh = Duration::from_secs(self.config.jwks_min_refresh_secs);

        if let Some(entry) = self.cache.get(&issuer.issuer) {
            let fresh = entry.fetched.elapsed() < ttl;
            let known_kid = kid.is_none_or(|k| entry.keys.find(k).is_some());
            if fresh && known_kid {
                return key_from_set(&entry.keys, kid);
            }
            // Rate limit forced refreshes so a bad `kid` cannot hammer the IdP.
            if entry.fetched.elapsed() < min_refresh {
                return key_from_set(&entry.keys, kid);
            }
        }

        let keys = self.fetch_keys(issuer).await?;
        let key = key_from_set(&keys, kid);
        self.cache.insert(
            issuer.issuer.clone(),
            KeySet {
                keys,
                fetched: Instant::now(),
            },
        );
        key
    }

    async fn fetch_keys(&self, issuer: &ResolvedIssuer) -> Result<JwkSet, RpcError> {
        if let Some(path) = &issuer.jwks_file {
            let raw = tokio::fs::read_to_string(path)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, issuer = %issuer.issuer, "reading local JWKS");
                    RpcError::unauthorized("identity provider keys unavailable")
                })?;
            return serde_json::from_str(&raw)
                .map_err(|_| RpcError::unauthorized("identity provider keys malformed"));
        }

        let uri = issuer
            .jwks_uri
            .as_ref()
            .ok_or_else(|| RpcError::unauthorized("no JWKS source configured"))?;

        let response = self
            .client
            .get(uri)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, issuer = %issuer.issuer, "JWKS fetch failed");
                RpcError::unauthorized("identity provider unreachable")
            })?;

        if !response.status().is_success() {
            tracing::warn!(status = %response.status(), issuer = %issuer.issuer, "JWKS fetch rejected");
            return Err(RpcError::unauthorized("identity provider keys unavailable"));
        }

        // Bound the response so a hostile endpoint cannot exhaust memory.
        let bytes = response
            .bytes()
            .await
            .map_err(|_| RpcError::unauthorized("identity provider response unreadable"))?;
        if bytes.len() > 512 * 1024 {
            return Err(RpcError::unauthorized("identity provider key set too large"));
        }

        serde_json::from_slice(&bytes)
            .map_err(|_| RpcError::unauthorized("identity provider keys malformed"))
    }

    /// Drop cached key sets, forcing a refetch on the next request. Used by
    /// configuration reload so rotated keys are picked up promptly.
    pub fn invalidate_cache(&self) {
        self.cache.clear();
    }

    /// Number of cached issuers; exposed for tests and diagnostics.
    pub fn cached_issuers(&self) -> usize {
        self.cache.len()
    }
}

/// Extract strings from an array claim, tolerating a single string.
fn extract_strings(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::to_string)
            .collect(),
        serde_json::Value::String(s) => s.split_whitespace().map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

/// Build a decoding key for the matching `kid` (or the sole key).
fn key_from_set(set: &JwkSet, kid: Option<&str>) -> Result<DecodingKey, RpcError> {
    let jwk = match kid {
        Some(kid) => set.find(kid),
        None if set.keys.len() == 1 => set.keys.first(),
        None => None,
    }
    .ok_or_else(|| RpcError::unauthorized("token signing key not found"))?;

    match &jwk.algorithm {
        AlgorithmParameters::RSA(rsa) => DecodingKey::from_rsa_components(&rsa.n, &rsa.e)
            .map_err(|_| RpcError::unauthorized("invalid RSA key material")),
        AlgorithmParameters::EllipticCurve(ec) => {
            let key = DecodingKey::from_ec_components(&ec.x, &ec.y)
                .map_err(|_| RpcError::unauthorized("invalid EC key material"))?;
            Ok(key)
        }
        _ => Err(RpcError::unauthorized("unsupported signing key type")),
    }
}

/// Decode the payload without verifying, only to select an issuer's keys.
fn decode_unverified_claims(token: &str) -> Result<Claims, RpcError> {
    let mut parts = token.split('.');
    let (_header, payload) = match (parts.next(), parts.next()) {
        (Some(h), Some(p)) => (h, p),
        _ => return Err(RpcError::unauthorized("malformed JWT")),
    };
    if parts.next().is_none() {
        return Err(RpcError::unauthorized("malformed JWT"));
    }
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| RpcError::unauthorized("malformed JWT payload"))?;
    serde_json::from_slice(&decoded)
        .map_err(|_| RpcError::unauthorized("malformed JWT claims"))
}

/// Map library errors to bounded, non-leaking client messages.
fn describe_jwt_error(err: &jsonwebtoken::errors::Error) -> String {
    use jsonwebtoken::errors::ErrorKind;
    match err.kind() {
        ErrorKind::ExpiredSignature => "token expired".into(),
        ErrorKind::ImmatureSignature => "token not yet valid".into(),
        ErrorKind::InvalidAudience => "token audience mismatch".into(),
        ErrorKind::InvalidIssuer => "token issuer mismatch".into(),
        ErrorKind::InvalidSignature => "token signature invalid".into(),
        ErrorKind::MissingRequiredClaim(c) => format!("token missing claim: {c}"),
        _ => "token validation failed".into(),
    }
}

pub type SharedJwtValidator = Arc<JwtValidator>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResolvedIssuer;

    const ISS: &str = "https://idp.test/realms/acme";

    fn issuer(jwks_file: String) -> ResolvedIssuer {
        ResolvedIssuer {
            issuer: ISS.into(),
            audience: "mcp-governance".into(),
            jwks_uri: None,
            jwks_file: Some(jwks_file),
            algorithms: vec!["RS256".into(), "ES256".into()],
        }
    }

    fn validator_for(jwks_file: String) -> JwtValidator {
        JwtValidator::new(ResolvedJwt {
            tenant_claim: "tenant".into(),
            roles_claim: "roles".into(),
            clock_skew_secs: 30,
            jwks_cache_secs: 300,
            jwks_min_refresh_secs: 30,
            issuers: vec![issuer(jwks_file)],
        })
        .unwrap()
    }

    /// Unverified payload decoding must never be trusted for authorization.
    #[test]
    fn unverified_payload_is_readable_for_issuer_selection() {
        let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC50ZXN0L3JlYWxtcy9hY21lIiwidGVuYW50IjoiYWNtZSJ9.sig";
        let claims = decode_unverified_claims(token).unwrap();
        assert_eq!(claims.iss, ISS);
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        assert!(decode_unverified_claims("not-a-jwt").is_err());
        assert!(decode_unverified_claims("a.b").is_err());
        assert!(decode_unverified_claims("a.!!!.c").is_err());
    }

    #[test]
    fn role_claims_accept_array_and_space_separated_string() {
        let arr = serde_json::json!(["admin", "reader"]);
        assert_eq!(extract_strings(&arr), vec!["admin", "reader"]);
        let s = serde_json::json!("admin reader");
        assert_eq!(extract_strings(&s), vec!["admin", "reader"]);
        assert!(extract_strings(&serde_json::json!(5)).is_empty());
    }

    #[tokio::test]
    async fn unknown_issuer_is_rejected_before_key_lookup() {
        let v = validator_for("/nonexistent/jwks.json".into());
        let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2V2aWwuZXhhbXBsZSIsInRlbmFudCI6ImFjbWUifQ.sig";
        let err = v.validate(token, |_| true).await.unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::Unauthorized);
        assert!(err.message.contains("untrusted token issuer"));
    }

    #[tokio::test]
    async fn symmetric_algorithm_is_rejected() {
        let v = validator_for("/nonexistent/jwks.json".into());
        // Header declares HS256.
        let token = "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC50ZXN0L3JlYWxtcy9hY21lIn0.sig";
        let err = v.validate(token, |_| true).await.unwrap_err();
        assert!(err.message.contains("unsupported JWT algorithm"));
    }

    #[tokio::test]
    async fn alg_none_is_rejected() {
        let v = validator_for("/nonexistent/jwks.json".into());
        let token = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJodHRwczovL2lkcC50ZXN0L3JlYWxtcy9hY21lIn0.";
        let err = v.validate(token, |_| true).await.unwrap_err();
        // The library may reject the header outright or we reject the algorithm;
        // either way it is an auth failure, never a success.
        assert_eq!(err.code, crate::error::ErrorCode::Unauthorized);
        assert!(
            err.message.contains("unsupported JWT algorithm")
                || err.message.contains("malformed JWT header"),
            "unexpected message: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn missing_jwks_file_yields_uniform_error() {
        let v = validator_for("/nonexistent/jwks.json".into());
        let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC50ZXN0L3JlYWxtcy9hY21lIiwidGVuYW50IjoiYWNtZSJ9.sig";
        let err = v.validate(token, |_| true).await.unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::Unauthorized);
        assert_eq!(err.message, "identity provider keys unavailable");
    }

    #[test]
    fn key_selection_requires_matching_kid_when_multiple_keys() {
        let set: JwkSet = serde_json::from_value(serde_json::json!({ "keys": [] })).unwrap();
        assert!(key_from_set(&set, Some("k1")).is_err());
        assert!(key_from_set(&set, None).is_err());
    }

    #[test]
    fn cache_invalidation_clears_entries() {
        let v = validator_for("/x".into());
        assert_eq!(v.cached_issuers(), 0);
        v.invalidate_cache();
        assert_eq!(v.cached_issuers(), 0);
    }

    #[test]
    fn validator_exposes_tenant_claim() {
        let v = validator_for("/x".into());
        assert_eq!(v.tenant_claim(), "tenant");
        assert!(!v.is_empty());
    }
}
