//! Security middleware: authentication, tenancy, sessions, and rate limiting.

pub mod auth;
pub mod rbac;
pub mod session;

pub use auth::Authenticator;
pub use rbac::{glob_match, PermissionMatrix, ResourceKind};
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
        self.windows
            .retain(|_, w| w.started.elapsed() < window * 2);
    }

    pub fn tracked(&self) -> usize {
        self.windows.len()
    }
}

/// Everything a request handler needs about the caller, assembled by the
/// transport after header authentication.
#[derive(Debug, Clone)]
pub struct Caller {
    pub context: TenantContext,
    pub remaining_quota: u32,
}

/// Shared security services.
#[derive(Debug, Clone)]
pub struct SecurityLayer {
    pub authenticator: Arc<Authenticator>,
    pub sessions: Arc<SessionStore>,
    pub limiter: Arc<RateLimiter>,
}

impl SecurityLayer {
    pub fn new(
        authenticator: Authenticator,
        sessions: SessionStore,
        limiter: RateLimiter,
    ) -> Self {
        Self {
            authenticator: Arc::new(authenticator),
            sessions: Arc::new(sessions),
            limiter: Arc::new(limiter),
        }
    }

    /// Full gate: credential -> tenant -> session -> rate limit.
    pub fn inspect(&self, authorization: Option<&str>, session_header: Option<&str>) -> Result<Caller, RpcError> {
        let header = authorization.ok_or_else(|| {
            RpcError::unauthorized("missing Authorization header")
        })?;
        let token = Authenticator::from_header(header)
            .ok_or_else(|| RpcError::unauthorized("malformed Authorization header"))?;
        let tenant = self
            .authenticator
            .authenticate(token)
            .ok_or_else(|| RpcError::unauthorized("invalid credentials"))?;

        let context = match session_header {
            Some(sid) => {
                let sid = sid.trim();
                if sid.is_empty() || self.sessions.touch(sid, &tenant.id).is_none() {
                    return Err(RpcError::unauthorized("invalid or expired session"));
                }
                TenantContext::new(tenant, sid.to_string())
            }
            None => {
                let sid = self.sessions.create(&tenant.id);
                self.sessions.touch(&sid, &tenant.id);
                TenantContext::new(tenant, sid)
            }
        };

        let remaining_quota = self.limiter.check(&context.session_id)?;
        Ok(Caller {
            context,
            remaining_quota,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PermissionConfig, ResolvedTenant};

    fn layer(limit: u32) -> SecurityLayer {
        let tenant = ResolvedTenant {
            id: "acme".into(),
            display_name: "Acme".into(),
            api_key: "acme-secret-key-0001".into(),
            roles: vec![],
            permissions: PermissionConfig::default(),
        };
        SecurityLayer::new(
            Authenticator::new(vec![tenant]),
            SessionStore::new(Duration::from_secs(60), 100),
            RateLimiter::new(limit, Duration::from_secs(60)),
        )
    }

    #[test]
    fn rejects_missing_and_bad_auth() {
        let l = layer(10);
        assert_eq!(l.inspect(None, None).unwrap_err().code, crate::error::ErrorCode::Unauthorized);
        assert_eq!(
            l.inspect(Some("Basic abc"), None).unwrap_err().code,
            crate::error::ErrorCode::Unauthorized
        );
        assert_eq!(
            l.inspect(Some("Bearer wrong-key-here"), None).unwrap_err().code,
            crate::error::ErrorCode::Unauthorized
        );
    }

    #[test]
    fn issues_session_when_absent() {
        let l = layer(10);
        let caller = l.inspect(Some("Bearer acme-secret-key-0001"), None).unwrap();
        assert_eq!(caller.context.tenant_id, "acme");
        assert!(!caller.context.session_id.is_empty());
        assert_eq!(l.sessions.active_count(), 1);
    }

    #[test]
    fn reuses_session_when_present() {
        let l = layer(10);
        let first = l.inspect(Some("Bearer acme-secret-key-0001"), None).unwrap();
        let sid = first.context.session_id.clone();
        let second = l.inspect(Some("Bearer acme-secret-key-0001"), Some(&sid)).unwrap();
        assert_eq!(second.context.session_id, sid);
        assert_eq!(l.sessions.active_count(), 1);
    }

    #[test]
    fn unknown_session_is_rejected() {
        let l = layer(10);
        let err = l
            .inspect(Some("Bearer acme-secret-key-0001"), Some("bogus"))
            .unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::Unauthorized);
    }

    #[test]
    fn rate_limit_blocks_after_quota() {
        let l = layer(2);
        let a = l.inspect(Some("Bearer acme-secret-key-0001"), None).unwrap();
        let sid = a.context.session_id.clone();
        assert!(l.inspect(Some("Bearer acme-secret-key-0001"), Some(&sid)).is_ok());
        assert_eq!(
            l.inspect(Some("Bearer acme-secret-key-0001"), Some(&sid))
                .unwrap_err()
                .code,
            crate::error::ErrorCode::RateLimited
        );
    }

    #[test]
    fn quota_counts_down() {
        let limiter = RateLimiter::new(3, Duration::from_secs(60));
        assert_eq!(limiter.check("a").unwrap(), 2);
        assert_eq!(limiter.check("a").unwrap(), 1);
        assert_eq!(limiter.check("a").unwrap(), 0);
        assert!(limiter.check("a").is_err());
        // Independent keys have independent windows.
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
}
