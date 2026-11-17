//! Security middleware: authentication (API key + JWT), tenancy, sessions,
//! rate limiting, RBAC, sandboxing, and HITL approvals.

pub mod approval;
pub mod auth;
pub mod jwt;
pub mod rbac;
pub mod sandbox;
pub mod session;

pub use approval::{ApprovalNotifier, ApprovalPolicy, ApprovalStore, Challenge};
pub use auth::{AuthState, Authenticator};
pub use jwt::{JwtIdentity, JwtValidator};
pub use rbac::{glob_match, PermissionMatrix, PolicySet, ResourceKind};
pub use sandbox::{BreakerState, Sandbox, SandboxLimits, SharedSandbox};
pub use session::{SessionInfo, SessionStore, TenantContext};

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::error::RpcError;

/// Fixed-window rate limiter scoped per session.
#[derive(Debug)]
pub struct RateLimiter {
    windows: DashMap<String, Window>,
    limit: u32,
    window: Duration,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    started: Instant,
    count: u32,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            windows: DashMap::new(),
            limit: limit.max(1),
            window,
        }
    }

    /// Record a request; returns the remaining quota or an error when exceeded.
    pub fn check(&self, key: &str) -> Result<u32, RpcError> {
        let now = Instant::now();
        let mut entry = self.windows.entry(key.to_string()).or_insert(Window {
            started: now,
            count: 0,
        });
        if now.duration_since(entry.started) >= self.window {
            *entry = Window {
                started: now,
                count: 0,
            };
        }
        if entry.count >= self.limit {
            return Err(RpcError::rate_limited());
        }
        entry.count += 1;
        Ok(self.limit - entry.count)
    }

    /// Periodically drop stale windows; called by the maintenance task.
    pub fn evict(&self) {
        let window = self.window;
        self.windows.retain(|_, w| w.started.elapsed() < window * 2);
    }

    pub fn tracked(&self) -> usize {
        self.windows.len()
    }
}

/// An authenticated caller: tenant context, credentials provenance, quota.
#[derive(Debug, Clone)]
pub struct Caller {
    pub context: TenantContext,
    pub remaining_quota: u32,
    /// How the caller proved identity, for audit records.
    pub method: AuthMethod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    ApiKey,
    Jwt,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::ApiKey => "api_key",
            AuthMethod::Jwt => "jwt",
        }
    }
}

/// Shared security services.
#[derive(Debug, Clone)]
pub struct SecurityLayer {
    pub auth: AuthState,
    pub jwt: Option<Arc<JwtValidator>>,
    pub sessions: Arc<SessionStore>,
    pub limiter: Arc<RateLimiter>,
}

impl SecurityLayer {
    pub fn new(
        auth: AuthState,
        jwt: Option<Arc<JwtValidator>>,
        sessions: SessionStore,
        limiter: RateLimiter,
    ) -> Self {
        Self {
            auth,
            jwt,
            sessions: Arc::new(sessions),
            limiter: Arc::new(limiter),
        }
    }

    /// Full gate: credential -> tenant -> session -> rate limit.
    ///
    /// Tokens that parse as JWTs (three dot-separated segments) are verified
    /// asymmetrically; anything else is treated as a static API key, so
    /// existing clients keep working unchanged.
    pub async fn inspect(
        &self,
        authorization: Option<&str>,
        session_header: Option<&str>,
    ) -> Result<Caller, RpcError> {
        let header = authorization.ok_or_else(|| RpcError::unauthorized("missing Authorization header"))?;
        let token = Authenticator::from_header(header)
            .ok_or_else(|| RpcError::unauthorized("malformed Authorization header"))?;

        let authenticator = self.auth.current();

        let (tenant, method, jwt_roles) = if looks_like_jwt(token) {
            let validator = self
                .jwt
                .as_ref()
                .ok_or_else(|| RpcError::unauthorized("JWT authentication is not enabled"))?;
            let identity = validator
                .validate(token, |t| authenticator.tenant_exists(t))
                .await?;
            let tenant = authenticator
                .tenant_by_id(&identity.tenant_id)
                .ok_or_else(|| RpcError::unauthorized("token tenant is not provisioned"))?;
            (tenant, AuthMethod::Jwt, identity.roles)
        } else {
            let tenant = authenticator
                .authenticate(token)
                .ok_or_else(|| RpcError::unauthorized("invalid credentials"))?;
            (tenant, AuthMethod::ApiKey, Vec::new())
        };

        let context = match session_header {
            Some(sid) => {
                let sid = sid.trim();
                if sid.is_empty() || self.sessions.touch(sid, &tenant.id).is_none() {
                    return Err(RpcError::unauthorized("invalid or expired session"));
                }
                TenantContext::new_with_roles(tenant, sid.to_string(), jwt_roles)
            }
            None => {
                let sid = self.sessions.create(&tenant.id);
                self.sessions.touch(&sid, &tenant.id);
                TenantContext::new_with_roles(tenant, sid, jwt_roles)
            }
        };

        let remaining_quota = self.limiter.check(&context.session_id)?;
        Ok(Caller {
            context,
            remaining_quota,
            method,
        })
    }
}

/// Heuristic for "this is a JWT, verify it asymmetrically".
fn looks_like_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None) if !a.is_empty() && !b.is_empty() && !c.is_empty()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PermissionConfig, ResolvedTenant};

    fn tenant(id: &str, key: &str) -> ResolvedTenant {
        ResolvedTenant {
            id: id.into(),
            display_name: id.into(),
            api_key: Some(key.into()),
            roles: vec![],
            permissions: PermissionConfig::default(),
        }
    }

    fn layer(limit: u32) -> SecurityLayer {
        SecurityLayer::new(
            AuthState::new(Authenticator::new(vec![tenant("acme", "acme-secret-key-0001")])),
            None,
            SessionStore::new(Duration::from_secs(60), 100),
            RateLimiter::new(limit, Duration::from_secs(60)),
        )
    }

    #[tokio::test]
    async fn rejects_missing_and_bad_auth() {
        let l = layer(10);
        assert_eq!(
            l.inspect(None, None).await.unwrap_err().code,
            crate::error::ErrorCode::Unauthorized
        );
        assert_eq!(
            l.inspect(Some("Basic abc"), None).await.unwrap_err().code,
            crate::error::ErrorCode::Unauthorized
        );
        assert_eq!(
            l.inspect(Some("Bearer wrong-key-here"), None)
                .await
                .unwrap_err()
                .code,
            crate::error::ErrorCode::Unauthorized
        );
    }

    #[tokio::test]
    async fn issues_session_when_absent() {
        let l = layer(10);
        let caller = l
            .inspect(Some("Bearer acme-secret-key-0001"), None)
            .await
            .unwrap();
        assert_eq!(caller.context.tenant_id, "acme");
        assert!(!caller.context.session_id.is_empty());
        assert_eq!(caller.method, AuthMethod::ApiKey);
        assert_eq!(l.sessions.active_count(), 1);
    }

    #[tokio::test]
    async fn reuses_session_when_present() {
        let l = layer(10);
        let first = l
            .inspect(Some("Bearer acme-secret-key-0001"), None)
            .await
            .unwrap();
        let sid = first.context.session_id.clone();
        let second = l
            .inspect(Some("Bearer acme-secret-key-0001"), Some(&sid))
            .await
            .unwrap();
        assert_eq!(second.context.session_id, sid);
        assert_eq!(l.sessions.active_count(), 1);
    }

    #[tokio::test]
    async fn unknown_session_is_rejected() {
        let l = layer(10);
        let err = l
            .inspect(Some("Bearer acme-secret-key-0001"), Some("bogus"))
            .await
            .unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::Unauthorized);
    }

    #[tokio::test]
    async fn rate_limit_blocks_after_quota() {
        let l = layer(2);
        let a = l
            .inspect(Some("Bearer acme-secret-key-0001"), None)
            .await
            .unwrap();
        let sid = a.context.session_id.clone();
        assert!(l
            .inspect(Some("Bearer acme-secret-key-0001"), Some(&sid))
            .await
            .is_ok());
        assert_eq!(
            l.inspect(Some("Bearer acme-secret-key-0001"), Some(&sid))
                .await
                .unwrap_err()
                .code,
            crate::error::ErrorCode::RateLimited
        );
    }

    #[tokio::test]
    async fn jwt_shaped_token_without_validator_is_rejected() {
        let l = layer(10);
        let err = l
            .inspect(Some("Bearer aaa.bbb.ccc"), None)
            .await
            .unwrap_err();
        assert!(err.message.contains("JWT authentication is not enabled"));
    }

    #[tokio::test]
    async fn live_sessions_survive_credential_rotation() {
        let l = layer(100);
        let caller = l
            .inspect(Some("Bearer acme-secret-key-0001"), None)
            .await
            .unwrap();
        let sid = caller.context.session_id.clone();

        // Rotate the key; the old key stops working but the session persists.
        l.auth.replace(Authenticator::new(vec![tenant(
            "acme",
            "acme-rotated-key-0002",
        )]));
        assert!(l
            .inspect(Some("Bearer acme-secret-key-0001"), None)
            .await
            .is_err());
        let again = l
            .inspect(Some("Bearer acme-rotated-key-0002"), Some(&sid))
            .await
            .unwrap();
        assert_eq!(again.context.session_id, sid);
    }

    #[test]
    fn quota_counts_down() {
        let limiter = RateLimiter::new(3, Duration::from_secs(60));
        assert_eq!(limiter.check("a").unwrap(), 2);
        assert_eq!(limiter.check("a").unwrap(), 1);
        assert_eq!(limiter.check("a").unwrap(), 0);
        assert!(limiter.check("a").is_err());
        assert_eq!(limiter.check("b").unwrap(), 2);
    }

    #[test]
    fn window_resets() {
        let limiter = RateLimiter::new(1, Duration::from_millis(5));
        assert!(limiter.check("a").is_ok());
        assert!(limiter.check("a").is_err());
        std::thread::sleep(Duration::from_millis(15));
        assert!(limiter.check("a").is_ok());
    }

    #[test]
    fn jwt_detection_is_strict() {
        assert!(looks_like_jwt("a.b.c"));
        assert!(!looks_like_jwt("a.b"));
        assert!(!looks_like_jwt("a.b.c.d"));
        assert!(!looks_like_jwt("plain-api-key"));
        assert!(!looks_like_jwt(".."));
    }
}
