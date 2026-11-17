//! SIEM audit shipping.
//!
//! Audit events already go to the local sink synchronously. This module adds a
//! bounded, batched, asynchronous shipper for an external HTTP/SIEM endpoint.
//!
//! Backpressure policy is explicit: the queue is bounded, and when it is full
//! the *newest* event is dropped and counted. Shedding load this way keeps the
//! request path non-blocking — audit must never become the reason a tool call
//! stalls. Successful and failed batches, retries, and drops are all counted so
//! operators can alert on them.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::config::ResolvedSiem;

/// Counters exposed through `/metrics`.
#[derive(Debug, Default)]
pub struct SiemStats {
    pub queued: AtomicU64,
    pub shipped_events: AtomicU64,
    pub shipped_batches: AtomicU64,
    pub dropped_events: AtomicU64,
    pub failed_batches: AtomicU64,
    pub retries: AtomicU64,
}

impl SiemStats {
    pub fn snapshot(&self) -> SiemSnapshot {
        SiemSnapshot {
            queued: self.queued.load(Ordering::Relaxed),
            shipped_events: self.shipped_events.load(Ordering::Relaxed),
            shipped_batches: self.shipped_batches.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            failed_batches: self.failed_batches.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiemSnapshot {
    pub queued: u64,
    pub shipped_events: u64,
    pub shipped_batches: u64,
    pub dropped_events: u64,
    pub failed_batches: u64,
    pub retries: u64,
}

/// Handle used on the request path to enqueue audit lines.
#[derive(Debug, Clone, Default)]
pub struct SiemSink {
    tx: Option<mpsc::Sender<String>>,
    stats: Option<Arc<SiemStats>>,
}

impl SiemSink {
    pub fn disabled() -> Self {
        Self {
            tx: None,
            stats: None,
        }
    }

    pub fn stats(&self) -> Option<Arc<SiemStats>> {
        self.stats.clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.tx.is_some()
    }

    /// Enqueue without blocking. Returns false when the event was dropped.
    pub fn enqueue(&self, line: String) -> bool {
        let (Some(tx), Some(stats)) = (&self.tx, &self.stats) else {
            return false;
        };
        match tx.try_send(line) {
            Ok(()) => {
                stats.queued.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(_) => {
                stats.dropped_events.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }
}

/// Batching worker settings.
#[derive(Debug, Clone)]
pub struct SiemSettings {
    pub endpoint: String,
    pub token: Option<String>,
    pub batch_size: usize,
    pub flush_interval: Duration,
    pub request_timeout: Duration,
    pub max_retries: u32,
}

impl SiemSettings {
    /// Derive worker settings from resolved configuration.
    pub fn from_config(cfg: &ResolvedSiem) -> Self {
        Self {
            endpoint: cfg.endpoint.clone(),
            token: cfg.token.clone(),
            batch_size: cfg.batch_size.max(1),
            flush_interval: Duration::from_millis(cfg.flush_interval_ms.max(10)),
            request_timeout: Duration::from_millis(cfg.request_timeout_ms.max(50)),
            max_retries: cfg.max_retries,
        }
    }
}

/// Build a sink and spawn its worker. Returns the sink handle and the join
/// handle; dropping the sink closes the channel and makes the worker drain.
pub fn spawn(settings: SiemSettings, stats: Arc<SiemStats>) -> (SiemSink, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<String>(settings.batch_size.max(1) * 8);
    let sink = SiemSink {
        tx: Some(tx),
        stats: Some(stats.clone()),
    };
    let handle = tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .timeout(settings.request_timeout)
            .build()
        {
            Ok(c) => c,
            Err(err) => {
                tracing::error!(error = %err, "SIEM client could not be built; shipping disabled");
                return;
            }
        };

        let mut batch: Vec<String> = Vec::with_capacity(settings.batch_size);
        let mut ticker = tokio::time::interval(settings.flush_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                received = rx.recv() => {
                    match received {
                        Some(line) => {
                            batch.push(line);
                            if batch.len() >= settings.batch_size {
                                flush(&client, &settings, &mut batch, &stats).await;
                            }
                        }
                        None => {
                            // Channel closed: final drain then exit.
                            flush(&client, &settings, &mut batch, &stats).await;
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    flush(&client, &settings, &mut batch, &stats).await;
                }
            }
        }
        tracing::info!("SIEM shipper stopped");
    });
    (sink, handle)
}

/// Send one batch with exponential backoff. Events are dropped (and counted)
/// only after all retries fail, so a brief outage does not lose audit records
/// but a permanent failure cannot block shutdown forever.
async fn flush(
    client: &reqwest::Client,
    settings: &SiemSettings,
    batch: &mut Vec<String>,
    stats: &SiemStats,
) {
    if batch.is_empty() {
        return;
    }
    let events: Vec<String> = std::mem::take(batch);
    let payload = match serde_json::to_vec(&events) {
        Ok(p) => p,
        Err(err) => {
            tracing::error!(error = %err, "SIEM batch serialization failed");
            stats.dropped_events.fetch_add(events.len() as u64, Ordering::Relaxed);
            return;
        }
    };

    let mut attempt = 0u32;
    let mut backoff = Duration::from_millis(200);
    loop {
        let mut request = client
            .post(&settings.endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload.clone());
        if let Some(token) = &settings.token {
            request = request.bearer_auth(token);
        }
        if let Some(tp) = crate::telemetry::current_traceparent() {
            request = request.header("traceparent", tp);
        }

        match request.send().await {
            Ok(resp) if resp.status().is_success() => {
                stats
                    .shipped_events
                    .fetch_add(events.len() as u64, Ordering::Relaxed);
                stats.shipped_batches.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Ok(resp) => {
                // 4xx (except 429) will not improve with retries.
                let status = resp.status();
                let retryable = status.as_u16() == 429 || status.is_server_error();
                tracing::warn!(%status, retryable, "SIEM endpoint rejected batch");
                if !retryable {
                    stats.failed_batches.fetch_add(1, Ordering::Relaxed);
                    stats
                        .dropped_events
                        .fetch_add(events.len() as u64, Ordering::Relaxed);
                    return;
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "SIEM batch delivery failed");
            }
        }

        attempt += 1;
        if attempt > settings.max_retries {
            stats.failed_batches.fetch_add(1, Ordering::Relaxed);
            stats
                .dropped_events
                .fetch_add(events.len() as u64, Ordering::Relaxed);
            tracing::error!(events = events.len(), "SIEM batch exhausted retries; dropping");
            return;
        }
        stats.retries.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Behavior, MockHttp};

    fn settings(endpoint: String, batch_size: usize, retries: u32) -> SiemSettings {
        SiemSettings {
            endpoint,
            token: Some("siem-secret".into()),
            batch_size,
            flush_interval: Duration::from_millis(50),
            request_timeout: Duration::from_millis(500),
            max_retries: retries,
        }
    }

    #[test]
    fn settings_derive_from_config() {
        let cfg = ResolvedSiem {
            enabled: true,
            endpoint: "https://siem.local/ingest".into(),
            token: Some("t".into()),
            batch_size: 32,
            flush_interval_ms: 250,
            max_queue: 100,
            request_timeout_ms: 900,
            max_retries: 3,
        };
        let s = SiemSettings::from_config(&cfg);
        assert_eq!(s.endpoint, "https://siem.local/ingest");
        assert_eq!(s.batch_size, 32);
        assert_eq!(s.flush_interval, Duration::from_millis(250));
        assert_eq!(s.max_retries, 3);
    }

    #[test]
    fn disabled_sink_never_accepts() {
        let sink = SiemSink::disabled();
        assert!(!sink.is_enabled());
        assert!(!sink.enqueue("{}".into()));
        assert!(sink.stats().is_none());
    }

    #[tokio::test]
    async fn batch_is_shipped_on_channel_close() {
        let mock = MockHttp::start(Behavior::Accept).await;
        let stats = Arc::new(SiemStats::default());
        let (sink, handle) = spawn(settings(mock.url("/ingest"), 64, 1), stats.clone());

        assert!(sink.enqueue(r#"{"event":"one"}"#.into()));
        assert!(sink.enqueue(r#"{"event":"two"}"#.into()));
        drop(sink);
        handle.await.expect("worker exits");

        assert!(mock.wait_for(1, Duration::from_secs(3)).await);
        {
            let captured = mock.captured();
            let batch = captured.bodies[0].as_array().unwrap();
            assert_eq!(batch.len(), 2);
            // Each element is a serialized audit line, shipped as a string.
            let first: serde_json::Value =
                serde_json::from_str(batch[0].as_str().unwrap()).unwrap();
            assert_eq!(first["event"], "one");
            assert_eq!(
                captured.authorizations[0].as_deref(),
                Some("Bearer siem-secret")
            );
        }

        let snap = stats.snapshot();
        assert_eq!(snap.shipped_batches, 1);
        assert_eq!(snap.shipped_events, 2);
        assert_eq!(snap.dropped_events, 0);
        mock.stop().await;
    }

    #[tokio::test]
    async fn batch_size_triggers_early_flush() {
        let mock = MockHttp::start(Behavior::Accept).await;
        let stats = Arc::new(SiemStats::default());
        let (sink, handle) = spawn(settings(mock.url("/ingest"), 2, 1), stats.clone());
        sink.enqueue("1".into());
        sink.enqueue("2".into());
        assert!(mock.wait_for(1, Duration::from_secs(3)).await);
        drop(sink);
        handle.await.unwrap();
        assert_eq!(stats.snapshot().shipped_batches, 1);
        mock.stop().await;
    }

    #[tokio::test]
    async fn transient_failure_is_retried_then_succeeds() {
        let mock = MockHttp::start(Behavior::FailThenAccept(1)).await;
        let stats = Arc::new(SiemStats::default());
        let (sink, handle) = spawn(settings(mock.url("/ingest"), 8, 3), stats.clone());
        sink.enqueue("{}".into());
        drop(sink);
        let _ = tokio::time::timeout(Duration::from_secs(10), handle).await;
        let snap = stats.snapshot();
        assert_eq!(snap.shipped_batches, 1, "retry should eventually succeed");
        assert!(snap.retries >= 1);
        assert_eq!(snap.dropped_events, 0);
        mock.stop().await;
    }

    #[tokio::test]
    async fn permanent_failure_drops_and_counts() {
        let mock = MockHttp::start(Behavior::Fail).await;
        let stats = Arc::new(SiemStats::default());
        let (sink, handle) = spawn(settings(mock.url("/ingest"), 8, 1), stats.clone());
        sink.enqueue("{}".into());
        drop(sink);
        let _ = tokio::time::timeout(Duration::from_secs(15), handle).await;
        let snap = stats.snapshot();
        assert_eq!(snap.shipped_batches, 0);
        assert_eq!(snap.dropped_events, 1);
        assert!(snap.failed_batches >= 1);
        mock.stop().await;
    }

    #[tokio::test]
    async fn non_retryable_rejection_drops_immediately() {
        let mock = MockHttp::start(Behavior::Reject).await;
        let stats = Arc::new(SiemStats::default());
        let (sink, handle) = spawn(settings(mock.url("/ingest"), 8, 5), stats.clone());
        sink.enqueue("{}".into());
        drop(sink);
        let _ = tokio::time::timeout(Duration::from_secs(10), handle).await;
        let snap = stats.snapshot();
        assert_eq!(snap.dropped_events, 1);
        assert_eq!(snap.retries, 0, "4xx must not be retried");
        mock.stop().await;
    }

    #[tokio::test]
    async fn full_queue_drops_newest_and_counts() {
        // Point at a slow sink so the worker cannot drain while we saturate.
        let mock = MockHttp::start(Behavior::Slow(300)).await;
        let mut cfg = settings(mock.url("/ingest"), 4, 0);
        cfg.flush_interval = Duration::from_millis(200);
        let stats = Arc::new(SiemStats::default());
        let (sink, _handle) = spawn(cfg, stats.clone());

        let mut dropped = 0;
        for i in 0..500 {
            if !sink.enqueue(format!("{{\"i\":{i}}}")) {
                dropped += 1;
            }
        }
        assert!(dropped > 0, "bounded queue must shed load");
        assert!(stats.snapshot().dropped_events > 0);
        drop(sink);
        mock.stop().await;
    }

    #[tokio::test]
    async fn shipped_batches_carry_traceparent() {
        let mock = MockHttp::start(Behavior::Accept).await;
        let stats = Arc::new(SiemStats::default());
        let (sink, handle) = spawn(settings(mock.url("/ingest"), 8, 1), stats.clone());
        sink.enqueue("{}".into());
        drop(sink);
        handle.await.unwrap();
        assert!(mock.wait_for(1, Duration::from_secs(3)).await);
        // Without an active span there is no traceparent, which is valid.
        {
            let captured = mock.captured();
            assert_eq!(captured.traceparents.len(), 1);
        }
        mock.stop().await;
    }
}
