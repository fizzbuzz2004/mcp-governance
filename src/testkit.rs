//! Test-only helpers shared by unit and integration tests.
//!
//! Provides a tiny HTTP capture server so SIEM shipping and approval webhooks
//! can be tested end-to-end without external services.
//!
//! It is compiled into the library because unit tests inside the crate need it,
//! but nothing in the server's request path constructs it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use serde_json::Value;

/// What the capture server should do with an incoming request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    /// 200 immediately.
    Accept,
    /// 500 for the first `n` requests, then accept.
    FailThenAccept(usize),
    /// Always 500.
    Fail,
    /// Always 400 (non-retryable).
    Reject,
    /// Sleep before responding, to exercise timeouts.
    Slow(u64),
}

#[derive(Debug, Default)]
pub struct Captured {
    pub bodies: Vec<Value>,
    pub traceparents: Vec<Option<String>>,
    pub authorizations: Vec<Option<String>>,
}

impl std::fmt::Debug for MockState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockState")
            .field("behavior", &self.behavior)
            .finish_non_exhaustive()
    }
}

struct MockState {
    behavior: Behavior,
    seen: Mutex<usize>,
    captured: Mutex<Captured>,
}

/// A started mock server; dropping it stops the listener.
#[derive(Debug)]
#[doc(hidden)]
pub struct MockHttp {
    addr: SocketAddr,
    state: Arc<MockState>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MockHttp {
    /// Start on an ephemeral port with the given behavior.
    pub async fn start(behavior: Behavior) -> Self {
        let state = Arc::new(MockState {
            behavior,
            seen: Mutex::new(0),
            captured: Mutex::new(Captured::default()),
        });
        let app = Router::new()
            .route("/ingest", post(capture))
            .route("/hook", post(capture))
            .route("/health", axum::routing::get(|| async { "ok" }))
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock listener");
        let addr = listener.local_addr().expect("mock addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });

        Self {
            addr,
            state,
            shutdown: Some(tx),
            task: Some(task),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    pub fn captured(&self) -> std::sync::MutexGuard<'_, Captured> {
        self.state.captured.lock().expect("captured lock")
    }

    pub fn seen(&self) -> usize {
        *self.state.seen.lock().expect("seen lock")
    }

    /// Wait until at least `n` requests have been captured, or time out.
    pub async fn wait_for(&self, n: usize, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < deadline {
            if self.seen() >= n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// Stop the listener and wait for the task to finish.
    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
    }
}

impl Drop for MockHttp {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn capture(
    State(state): State<Arc<MockState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> StatusCode {
    let count = {
        let mut seen = state.seen.lock().expect("seen lock");
        *seen += 1;
        *seen
    };

    {
        let mut captured = state.captured.lock().expect("captured lock");
        let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        captured.bodies.push(value);
        captured.traceparents.push(
            headers
                .get("traceparent")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
        );
        captured.authorizations.push(
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
        );
    }

    match state.behavior {
        Behavior::Accept => StatusCode::OK,
        Behavior::Reject => StatusCode::BAD_REQUEST,
        Behavior::Fail => StatusCode::INTERNAL_SERVER_ERROR,
        Behavior::FailThenAccept(n) if count <= n => StatusCode::INTERNAL_SERVER_ERROR,
        Behavior::FailThenAccept(_) => StatusCode::OK,
        Behavior::Slow(ms) => {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            StatusCode::OK
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn captures_bodies_and_headers() {
        let mock = MockHttp::start(Behavior::Accept).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(mock.url("/ingest"))
            .header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .header("authorization", "Bearer token")
            .json(&serde_json::json!([{"a": 1}]))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        assert!(mock.wait_for(1, Duration::from_secs(2)).await);
        let captured = mock.captured();
        assert_eq!(captured.bodies[0][0]["a"], 1);
        assert!(captured.traceparents[0].is_some());
        assert_eq!(captured.authorizations[0].as_deref(), Some("Bearer token"));
    }

    #[tokio::test]
    async fn fail_then_accept_recovers() {
        let mock = MockHttp::start(Behavior::FailThenAccept(1)).await;
        let client = reqwest::Client::new();
        let url = mock.url("/ingest");
        let first = client.post(&url).body("{}").send().await.unwrap();
        assert_eq!(first.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let second = client.post(&url).body("{}").send().await.unwrap();
        assert!(second.status().is_success());
    }
}
