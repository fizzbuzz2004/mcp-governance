//! Tool execution sandboxing: timeouts, output ceilings, concurrency limits,
//! and per-dependency circuit breakers.
//!
//! A tool is treated as untrusted downstream code: it may hang, return an
//! enormous payload, or fail repeatedly. Each of those is bounded here rather
//! than at the call site, so new tools inherit the guarantees automatically.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::error::{ErrorCode, RpcError};

/// Breaker states, stored as a small integer for atomic transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    fn as_u8(self) -> u8 {
        match self {
            BreakerState::Closed => 0,
            BreakerState::Open => 1,
            BreakerState::HalfOpen => 2,
        }
    }
    fn from_u8(v: u8) -> Self {
        match v {
            1 => BreakerState::Open,
            2 => BreakerState::HalfOpen,
            _ => BreakerState::Closed,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            BreakerState::Closed => "closed",
            BreakerState::Open => "open",
            BreakerState::HalfOpen => "half_open",
        }
    }
}

/// A single circuit breaker guarding one downstream dependency.
#[derive(Debug)]
pub struct CircuitBreaker {
    state: AtomicU8,
    failures: AtomicU64,
    opened_at: dashmap::DashMap<(), Instant>,
    failure_threshold: u32,
    cooldown: Duration,
    half_open_attempts: u32,
    in_half_open: AtomicU64,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown: Duration, half_open_attempts: u32) -> Self {
        Self {
            state: AtomicU8::new(BreakerState::Closed.as_u8()),
            failures: AtomicU64::new(0),
            opened_at: DashMap::new(),
            failure_threshold: failure_threshold.max(1),
            cooldown,
            half_open_attempts: half_open_attempts.max(1),
            in_half_open: AtomicU64::new(0),
        }
    }

    pub fn state(&self) -> BreakerState {
        BreakerState::from_u8(self.state.load(Ordering::Relaxed))
    }

    /// Decide whether a call may proceed. Transitions Open -> HalfOpen once the
    /// cooldown has elapsed, admitting a bounded number of probes.
    pub fn acquire(&self) -> Result<(), RpcError> {
        match self.state() {
            BreakerState::Closed => Ok(()),
            BreakerState::Open => {
                let elapsed = self
                    .opened_at
                    .get(&())
                    .map(|t| t.elapsed())
                    .unwrap_or(self.cooldown);
                if elapsed >= self.cooldown {
                    self.state
                        .store(BreakerState::HalfOpen.as_u8(), Ordering::Relaxed);
                    self.in_half_open.store(0, Ordering::Relaxed);
                    self.probe()
                } else {
                    Err(RpcError::new(
                        ErrorCode::Unavailable,
                        "downstream dependency temporarily unavailable (circuit open)",
                    ))
                }
            }
            BreakerState::HalfOpen => self.probe(),
        }
    }

    fn probe(&self) -> Result<(), RpcError> {
        let used = self.in_half_open.fetch_add(1, Ordering::Relaxed);
        if used >= u64::from(self.half_open_attempts) {
            self.in_half_open.fetch_sub(1, Ordering::Relaxed);
            return Err(RpcError::new(
                ErrorCode::Unavailable,
                "downstream dependency still recovering (circuit half-open)",
            ));
        }
        Ok(())
    }

    /// Record a successful call; a half-open probe closes the breaker.
    pub fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.in_half_open.store(0, Ordering::Relaxed);
        self.state
            .store(BreakerState::Closed.as_u8(), Ordering::Relaxed);
        self.opened_at.remove(&());
    }

    /// Record a failed call, opening the breaker at the threshold.
    pub fn record_failure(&self) {
        let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if self.state() == BreakerState::HalfOpen || failures >= u64::from(self.failure_threshold) {
            self.trip();
        }
    }

    fn trip(&self) {
        self.state
            .store(BreakerState::Open.as_u8(), Ordering::Relaxed);
        self.opened_at.insert((), Instant::now());
        self.in_half_open.store(0, Ordering::Relaxed);
        tracing::warn!("circuit breaker opened for downstream dependency");
    }

    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }
}

/// Sandbox limits applied to every tool invocation.
#[derive(Debug, Clone)]
pub struct SandboxLimits {
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub max_inflight: usize,
}

/// Guards tool execution: concurrency, timeout, size ceiling, breaker.
#[derive(Debug)]
pub struct Sandbox {
    limits: SandboxLimits,
    semaphore: Arc<Semaphore>,
    breakers: DashMap<String, Arc<CircuitBreaker>>,
    breaker_cfg: (u32, Duration, u32),
    pub timeout_total: AtomicU64,
    pub output_rejected_total: AtomicU64,
    pub breaker_rejected_total: AtomicU64,
    pub saturated_total: AtomicU64,
}

impl Sandbox {
    pub fn new(
        limits: SandboxLimits,
        failure_threshold: u32,
        cooldown: Duration,
        half_open_attempts: u32,
    ) -> Self {
        let semaphore = Arc::new(Semaphore::new(limits.max_inflight.max(1)));
        Self {
            limits,
            semaphore,
            breakers: DashMap::new(),
            breaker_cfg: (failure_threshold, cooldown, half_open_attempts),
            timeout_total: AtomicU64::new(0),
            output_rejected_total: AtomicU64::new(0),
            breaker_rejected_total: AtomicU64::new(0),
            saturated_total: AtomicU64::new(0),
        }
    }

    pub fn limits(&self) -> &SandboxLimits {
        &self.limits
    }

    /// Breaker for a dependency key, created on first use.
    pub fn breaker(&self, key: &str) -> Arc<CircuitBreaker> {
        self.breakers
            .entry(key.to_string())
            .or_insert_with(|| {
                let (threshold, cooldown, probes) = self.breaker_cfg;
                Arc::new(CircuitBreaker::new(threshold, cooldown, probes))
            })
            .clone()
    }

    pub fn breaker_states(&self) -> Vec<(String, BreakerState)> {
        self.breakers
            .iter()
            .map(|e| (e.key().clone(), e.value().state()))
            .collect()
    }

    /// Run `f` under all sandbox guarantees.
    ///
    /// `dependency` names the downstream system guarded by a breaker (usually
    /// the tool name). Results larger than the ceiling are rejected rather than
    /// truncated, so callers never receive silently mangled data.
    pub async fn run<F, Fut>(
        &self,
        dependency: &str,
        f: F,
    ) -> Result<Value, RpcError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Value, RpcError>>,
    {
        let breaker = self.breaker(dependency);

        if breaker.acquire().is_err() {
            self.breaker_rejected_total.fetch_add(1, Ordering::Relaxed);
            return Err(RpcError::new(
                ErrorCode::Unavailable,
                "downstream dependency temporarily unavailable (circuit open)",
            ));
        }

        // Bounded concurrency: reject fast instead of queueing unboundedly.
        let permit = match self.semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                self.saturated_total.fetch_add(1, Ordering::Relaxed);
                return Err(RpcError::new(
                    ErrorCode::Unavailable,
                    "server is at capacity for tool execution",
                ));
            }
        };

        let outcome = match tokio::time::timeout(self.limits.timeout, f()).await {
            Ok(result) => result,
            Err(_) => {
                self.timeout_total.fetch_add(1, Ordering::Relaxed);
                breaker.record_failure();
                drop(permit);
                return Err(RpcError::new(
                    ErrorCode::Timeout,
                    "tool execution exceeded its time budget",
                ));
            }
        };
        drop(permit);

        match outcome {
            Ok(value) => {
                let size = serde_json::to_vec(&value).map(|v| v.len()).unwrap_or(usize::MAX);
                if size > self.limits.max_output_bytes {
                    self.output_rejected_total.fetch_add(1, Ordering::Relaxed);
                    breaker.record_success();
                    return Err(RpcError::new(
                        ErrorCode::OutputTooLarge,
                        "tool result exceeded the configured size ceiling",
                    ));
                }
                breaker.record_success();
                Ok(value)
            }
            Err(err) => {
                // Client-caused validation errors are not downstream failures.
                let downstream = !matches!(
                    err.code,
                    ErrorCode::InvalidParams | ErrorCode::NotFound | ErrorCode::Forbidden
                );
                if downstream {
                    breaker.record_failure();
                } else {
                    breaker.record_success();
                }
                Err(err)
            }
        }
    }
}

pub type SharedSandbox = Arc<Sandbox>;

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox() -> Sandbox {
        Sandbox::new(
            SandboxLimits {
                timeout: Duration::from_millis(100),
                max_output_bytes: 256,
                max_inflight: 4,
            },
            2,
            Duration::from_millis(200),
            1,
        )
    }

    #[tokio::test]
    async fn passes_through_small_results() {
        let s = sandbox();
        let out = s
            .run("echo", || async { Ok(serde_json::json!({"ok": true})) })
            .await
            .unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(s.breaker("echo").state(), BreakerState::Closed);
    }

    #[tokio::test]
    async fn hanging_tool_times_out() {
        let s = sandbox();
        let err = s
            .run("slow", || async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(serde_json::json!({}))
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Timeout);
        assert_eq!(s.timeout_total.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn oversized_output_is_rejected() {
        let s = sandbox();
        let err = s
            .run("verbose", || async {
                Ok(serde_json::json!({ "blob": "x".repeat(4096) }))
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::OutputTooLarge);
        assert_eq!(s.output_rejected_total.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn repeated_failures_open_the_breaker() {
        let s = sandbox();
        let fail = || async {
            Err::<Value, _>(RpcError::internal("downstream exploded"))
        };
        assert!(s.run("flaky", fail).await.is_err());
        assert!(s.run("flaky", fail).await.is_err());
        assert_eq!(s.breaker("flaky").state(), BreakerState::Open);
        // Now it fails fast without invoking the closure.
        let err = s.run("flaky", || async { Ok(serde_json::json!({})) }).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        assert!(err.message.contains("circuit open"));
        assert_eq!(s.breaker_rejected_total.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn client_errors_do_not_trip_the_breaker() {
        let s = sandbox();
        for _ in 0..5 {
            let _ = s
                .run("validating", || async {
                    Err::<Value, _>(RpcError::invalid_params("bad input"))
                })
                .await;
        }
        assert_eq!(s.breaker("validating").state(), BreakerState::Closed);
    }

    #[tokio::test]
    async fn breaker_recovers_after_cooldown() {
        let s = sandbox();
        for _ in 0..2 {
            let _ = s
                .run("recover", || async { Err::<Value, _>(RpcError::internal("boom")) })
                .await;
        }
        assert_eq!(s.breaker("recover").state(), BreakerState::Open);
        tokio::time::sleep(Duration::from_millis(250)).await;
        let out = s
            .run("recover", || async { Ok(serde_json::json!({"ok": 1})) })
            .await
            .unwrap();
        assert_eq!(out["ok"], 1);
        assert_eq!(s.breaker("recover").state(), BreakerState::Closed);
        assert_eq!(s.breaker("recover").failures(), 0);
    }

    #[tokio::test]
    async fn concurrency_limit_fails_fast() {
        let s = Sandbox::new(
            SandboxLimits {
                timeout: Duration::from_secs(5),
                max_output_bytes: 1024,
                max_inflight: 1,
            },
            5,
            Duration::from_secs(1),
            1,
        );
        let hold = s.run("one", || async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok(serde_json::json!({}))
        });
        let second = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            s.run("one", || async { Ok(serde_json::json!({})) }).await
        };
        let (a, b) = tokio::join!(hold, second);
        assert!(a.is_ok());
        assert_eq!(b.unwrap_err().code, ErrorCode::Unavailable);
        assert_eq!(s.saturated_total.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn half_open_admits_limited_probes() {
        let breaker = CircuitBreaker::new(1, Duration::from_millis(20), 1);
        breaker.record_failure();
        assert_eq!(breaker.state(), BreakerState::Open);
        assert!(breaker.acquire().is_err());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(breaker.acquire().is_ok());
        // Second probe in the same half-open window is refused.
        assert!(breaker.acquire().is_err());
    }

    #[test]
    fn breaker_states_are_reported() {
        let s = sandbox();
        s.breaker("a");
        s.breaker("b");
        let states = s.breaker_states();
        assert_eq!(states.len(), 2);
        assert!(states.iter().all(|(_, st)| *st == BreakerState::Closed));
    }
}
