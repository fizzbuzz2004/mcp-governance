//! Structured audit logging.
//!
//! Every tool call, resource read, and prompt delivery produces exactly one
//! JSON line. Records are written through a single mutex-protected writer so
//! lines never interleave, and delivered to stdout, stderr, or a file.

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::mpsc;
use tracing::warn;

/// Audit actions tracked by the server.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    ToolCall,
    ResourceRead,
    PromptGet,
    AuthFailure,
    RateLimited,
    Initialize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub tenant_id: String,
    pub session_id: String,
    pub action: Action,
    /// Tool name, resource URI, or prompt name.
    pub target: String,
    pub duration_ms: f64,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl AuditEvent {
    pub fn start(tenant_id: &str, session_id: &str, action: Action, target: &str) -> AuditStart {
        AuditStart {
            tenant_id: tenant_id.to_string(),
            session_id: session_id.to_string(),
            action,
            target: target.chars().take(256).collect(),
            started: Instant::now(),
        }
    }
}

/// Builder carrying the start instant; finish it with success/failure.
#[derive(Debug)]
pub struct AuditStart {
    tenant_id: String,
    session_id: String,
    action: Action,
    target: String,
    started: Instant,
}

impl AuditStart {
    pub fn success(self) -> AuditEvent {
        self.finish(true, None, None)
    }

    pub fn failure(self, code: i64, message: &str) -> AuditEvent {
        self.finish(false, Some(code), Some(message.chars().take(256).collect()))
    }

    fn finish(self, success: bool, error_code: Option<i64>, error_message: Option<String>) -> AuditEvent {
        AuditEvent {
            timestamp: Utc::now(),
            tenant_id: self.tenant_id,
            session_id: self.session_id,
            action: self.action,
            target: self.target,
            duration_ms: (self.started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
            success,
            error_code,
            error_message,
        }
    }
}

/// Sink abstraction so tests can capture records.
pub trait Sink: Send + Sync + std::fmt::Debug {
    fn write(&self, line: &str);
}

#[derive(Debug)]
struct StdoutSink;
impl Sink for StdoutSink {
    fn write(&self, line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
    }
}

#[derive(Debug)]
struct FileSink {
    file: Mutex<std::fs::File>,
}
impl Sink for FileSink {
    fn write(&self, line: &str) {
        if let Ok(mut f) = self.file.lock() {
            let _ = writeln!(f, "{line}");
        }
    }
}

#[derive(Debug)]
/// Captures lines in memory. Used by tests and optionally by embedding users.
pub struct MemorySink {
    lines: Mutex<Vec<String>>,
}

impl MemorySink {
    pub fn new() -> Self {
        Self {
            lines: Mutex::new(Vec::new()),
        }
    }
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().map(|l| l.clone()).unwrap_or_default()
    }
    pub fn events(&self) -> Vec<serde_json::Value> {
        self.lines()
            .iter()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }
}

impl Default for MemorySink {
    fn default() -> Self {
        Self::new()
    }
}

impl Sink for MemorySink {
    fn write(&self, line: &str) {
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(line.to_string());
        }
    }
}

/// Non-blocking audit writer. Emits are fire-and-forget and never block the
/// request path or propagate errors to callers.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    tx: Option<mpsc::UnboundedSender<AuditEvent>>,
    direct: Option<Arc<dyn Sink>>,
    /// Optional external shipper, shared across clones so attaching it after
    /// construction reaches every dispatcher handle. Failures never affect the
    /// request path.
    siem: Arc<std::sync::RwLock<Option<crate::siem::SiemSink>>>,
}

impl AuditLogger {
    /// Build a logger from a sink specification.
    pub fn from_spec(spec: &str) -> anyhow::Result<Self> {
        let sink: Arc<dyn Sink> = match spec.trim() {
            "stdout" => Arc::new(StdoutSink),
            "stderr" => Arc::new(StderrSink),
            path => {
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| anyhow::anyhow!("opening audit log {path}: {e}"))?;
                Arc::new(FileSink {
                    file: Mutex::new(file),
                })
            }
        };
        Ok(Self::with_sink(sink))
    }

    /// Logger that writes synchronously with no background task (tests).
    pub fn with_sink(sink: Arc<dyn Sink>) -> Self {
        Self {
            tx: None,
            direct: Some(sink),
            siem: Arc::new(std::sync::RwLock::new(None)),
        }
    }

    /// Spawn the background drain task and return the handle.
    pub fn spawn(sink: Arc<dyn Sink>) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = mpsc::unbounded_channel::<AuditEvent>();
        let handle = tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                match serde_json::to_string(&event) {
                    Ok(line) => sink.write(&line),
                    Err(err) => warn!(error = %err, "failed to serialize audit event"),
                }
            }
        });
        (
            Self {
                tx: Some(tx),
                direct: None,
                siem: Arc::new(std::sync::RwLock::new(None)),
            },
            handle,
        )
    }

    /// Attach an external SIEM shipper. Each event is serialized once, written
    /// to the local sink, then offered to the bounded SIEM queue.
    pub fn with_siem(&self, siem: crate::siem::SiemSink) -> Self {
        if let Ok(mut guard) = self.siem.write() {
            *guard = Some(siem);
        }
        self.clone()
    }

    pub fn emit(&self, event: AuditEvent) {
        let line = match serde_json::to_string(&event) {
            Ok(line) => line,
            Err(err) => {
                warn!(error = %err, "failed to serialize audit event");
                return;
            }
        };

        if let Some(tx) = &self.tx {
            if tx.send(event).is_err() {
                warn!("audit channel closed; event dropped");
            }
        } else if let Some(sink) = &self.direct {
            sink.write(&line);
        }

        let siem = self.siem.read().ok().and_then(|g| g.clone());
        if let Some(siem) = siem {
            // Return value is intentionally ignored: drops are counted inside
            // the shipper and surfaced through metrics.
            let _ = siem.enqueue(line);
        }
    }
}

#[derive(Debug)]
struct StderrSink;
impl Sink for StderrSink {
    fn write(&self, line: &str) {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_event_is_complete_json() {
        let sink = Arc::new(MemorySink::new());
        let logger = AuditLogger::with_sink(sink.clone());
        let start = AuditEvent::start("acme", "sess-1", Action::ToolCall, "echo");
        logger.emit(start.success());

        let raw = sink.lines();
        assert_eq!(raw.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&raw[0]).unwrap();
        assert_eq!(v["tenant_id"], "acme");
        assert_eq!(v["session_id"], "sess-1");
        assert_eq!(v["action"], "tool_call");
        assert_eq!(v["target"], "echo");
        assert_eq!(v["success"], true);
        assert!(v["timestamp"].is_string());
        assert!(v["duration_ms"].is_number());
        assert!(v.get("error_code").is_none());
    }

    #[test]
    fn failure_event_includes_error() {
        let sink = Arc::new(MemorySink::new());
        let logger = AuditLogger::with_sink(sink.clone());
        let start = AuditEvent::start("acme", "s", Action::ResourceRead, "docs/a.md");
        logger.emit(start.failure(-32003, "forbidden"));
        let events = sink.events();
        assert_eq!(events[0]["success"], false);
        assert_eq!(events[0]["error_code"], -32003);
        assert_eq!(events[0]["action"], "resource_read");
    }

    #[test]
    fn targets_are_truncated() {
        let sink = Arc::new(MemorySink::new());
        let logger = AuditLogger::with_sink(sink.clone());
        logger.emit(
            AuditEvent::start("t", "s", Action::PromptGet, &"x".repeat(900)).success(),
        );
        let v = &sink.events()[0];
        assert_eq!(v["target"].as_str().unwrap().len(), 256);
    }

    #[test]
    fn file_sink_writes_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let logger = AuditLogger::from_spec(path.to_str().unwrap()).unwrap();
        logger.emit(AuditEvent::start("acme", "s", Action::Initialize, "initialize").success());
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"action\":\"initialize\""));
    }

    #[tokio::test]
    async fn async_logger_drains_channel() {
        let sink = Arc::new(MemorySink::new());
        let (logger, handle) = AuditLogger::spawn(sink.clone());
        logger.emit(AuditEvent::start("acme", "s", Action::ToolCall, "echo").success());
        drop(logger);
        handle.await.unwrap();
        assert_eq!(sink.lines().len(), 1);
    }
}
