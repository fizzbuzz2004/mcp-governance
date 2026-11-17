//! Prometheus metrics: latency histograms, error counters, connection gauges.
//!
//! Metric labels are deliberately bounded (method/action/tool name from a fixed
//! set) to prevent cardinality explosion from hostile input. Tenant ids are
//! never used as labels.

use std::sync::Arc;

use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, Opts, Registry,
    TextEncoder,
};

use crate::error::RpcError;

/// Metric name for the latency histogram.
pub const LATENCY_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Debug)]
pub struct Metrics {
    registry: Registry,
    pub requests: IntCounterVec,
    pub errors: IntCounterVec,
    pub latency: HistogramVec,
    pub active_connections: IntGauge,
    pub active_sessions: IntGauge,
    pub tool_calls: IntCounterVec,
    pub audit_events: IntCounter,
    pub auth_failures: IntCounter,
    pub approvals: IntCounterVec,
    pub breaker_trips: IntCounterVec,
    pub siem_shipped: IntCounter,
    pub siem_dropped: IntCounter,
}

impl Metrics {
    /// Build a new registry-backed metrics set. Each server owns its registry
    /// so tests can instantiate many without global-state collisions.
    pub fn new() -> anyhow::Result<Self> {
        let registry = Registry::new();

        let requests = IntCounterVec::new(
            Opts::new("mcp_requests_total", "JSON-RPC requests processed"),
            &["method", "status"],
        )?;
        let errors = IntCounterVec::new(
            Opts::new("mcp_errors_total", "JSON-RPC errors by code"),
            &["code"],
        )?;
        let latency = HistogramVec::new(
            HistogramOpts::new("mcp_request_duration_seconds", "Request latency")
                .buckets(LATENCY_BUCKETS.to_vec()),
            &["method"],
        )?;
        let active_connections =
            IntGauge::new("mcp_active_connections", "In-flight HTTP requests")?;
        let active_sessions = IntGauge::new("mcp_active_sessions", "Live MCP sessions")?;
        let tool_calls = IntCounterVec::new(
            Opts::new("mcp_tool_calls_total", "Tool invocations"),
            &["tool", "status"],
        )?;
        let audit_events = IntCounter::new(
            "mcp_audit_events_total",
            "Structured audit records emitted",
        )?;
        let auth_failures = IntCounter::new(
            "mcp_auth_failures_total",
            "Rejected authentication attempts",
        )?;

        registry.register(Box::new(requests.clone()))?;
        registry.register(Box::new(errors.clone()))?;
        registry.register(Box::new(latency.clone()))?;
        registry.register(Box::new(active_connections.clone()))?;
        registry.register(Box::new(active_sessions.clone()))?;
        registry.register(Box::new(tool_calls.clone()))?;
        registry.register(Box::new(audit_events.clone()))?;
        registry.register(Box::new(auth_failures.clone()))?;

        let approvals = IntCounterVec::new(
            Opts::new("mcp_approvals_total", "HITL approval outcomes"),
            &["outcome"],
        )?;
        let breaker_trips = IntCounterVec::new(
            Opts::new("mcp_breaker_events_total", "Circuit breaker rejections by code"),
            &["code"],
        )?;
        let siem_shipped = IntCounter::new(
            "mcp_siem_events_shipped_total",
            "Audit events delivered to the SIEM endpoint",
        )?;
        let siem_dropped = IntCounter::new(
            "mcp_siem_events_dropped_total",
            "Audit events dropped before delivery to the SIEM endpoint",
        )?;
        registry.register(Box::new(approvals.clone()))?;
        registry.register(Box::new(breaker_trips.clone()))?;
        registry.register(Box::new(siem_shipped.clone()))?;
        registry.register(Box::new(siem_dropped.clone()))?;

        for outcome in ["requested", "granted", "denied", "rejected_capacity"] {
            approvals.with_label_values(&[outcome]).inc_by(0);
        }
        for code in ["timeout", "unavailable", "other"] {
            breaker_trips.with_label_values(&[code]).inc_by(0);
        }

        // Pre-register the finite label sets so every family is always present
        // in the exposition, even before the first event.
        for code in [
            -32700, -32600, -32601, -32602, -32603, -32001, -32003, -32004, -32029, -32030,
        ] {
            errors.with_label_values(&[&code.to_string()]).inc_by(0);
        }
        for method in [
            "initialize", "ping", "tools/list", "tools/call", "resources/list",
            "resources/read", "prompts/list", "prompts/get", "other",
        ] {
            for status in ["ok", "error"] {
                requests.with_label_values(&[method, status]).inc_by(0);
            }
            latency.with_label_values(&[method]);
        }
        for tool in crate::protocol::KNOWN_TOOLS.iter().chain(std::iter::once(&"unknown")) {
            for status in ["ok", "error"] {
                tool_calls.with_label_values(&[tool, status]).inc_by(0);
            }
        }

        Ok(Self {
            registry,
            requests,
            errors,
            latency,
            active_connections,
            active_sessions,
            tool_calls,
            audit_events,
            auth_failures,
            approvals,
            breaker_trips,
            siem_shipped,
            siem_dropped,
        })
    }

    pub fn record_request(&self, method: &str, success: bool, elapsed_secs: f64) {
        let method = bounded_method(method);
        let status = if success { "ok" } else { "error" };
        self.requests.with_label_values(&[method, status]).inc();
        self.latency
            .with_label_values(&[method])
            .observe(elapsed_secs.max(0.0));
    }

    pub fn record_error(&self, err: &RpcError) {
        let code = err.code.code().to_string();
        self.errors.with_label_values(&[&code]).inc();
        if err.code == crate::error::ErrorCode::Unauthorized {
            self.auth_failures.inc();
        }
    }

    pub fn record_tool(&self, tool: &str, success: bool) {
        let status = if success { "ok" } else { "error" };
        self.tool_calls
            .with_label_values(&[&bounded_tool(tool), status])
            .inc();
    }

    /// Record a HITL approval outcome.
    pub fn record_approval(&self, outcome: &str) {
        let bounded = match outcome {
            "requested" | "granted" | "denied" | "rejected_capacity" => outcome,
            _ => "other",
        };
        self.approvals.with_label_values(&[bounded]).inc();
    }

    /// Record a circuit breaker / capacity rejection.
    pub fn record_breaker(&self, code: crate::error::ErrorCode) {
        let label = match code {
            crate::error::ErrorCode::Timeout => "timeout",
            crate::error::ErrorCode::Unavailable => "unavailable",
            _ => "other",
        };
        self.breaker_trips.with_label_values(&[label]).inc();
    }

    /// Sync SIEM counters from the shipper's atomic stats.
    pub fn sync_siem(&self, snap: crate::siem::SiemSnapshot) {
        let shipped = self.siem_shipped.get();
        if snap.shipped_events > shipped {
            self.siem_shipped.inc_by(snap.shipped_events - shipped);
        }
        let dropped = self.siem_dropped.get();
        if snap.dropped_events > dropped {
            self.siem_dropped.inc_by(snap.dropped_events - dropped);
        }
    }

    /// Render the Prometheus text exposition format.
    pub fn render(&self) -> Result<String, RpcError> {
        let families = self.registry.gather();
        let mut buf = Vec::with_capacity(4096);
        let encoder = TextEncoder::new();
        encoder
            .encode(&families, &mut buf)
            .map_err(|e| RpcError::internal(format!("metrics encoding failed: {e}")))?;
        String::from_utf8(buf)
            .map_err(|e| RpcError::internal(format!("metrics not utf-8: {e}")))
    }
}

/// Methods are a small closed set, but client input could be anything.
fn bounded_method(method: &str) -> &str {
    match method {
        "initialize" => "initialize",
        "ping" => "ping",
        "tools/list" => "tools/list",
        "tools/call" => "tools/call",
        "resources/list" => "resources/list",
        "resources/read" => "resources/read",
        "prompts/list" => "prompts/list",
        "prompts/get" => "prompts/get",
        "notifications/initialized" => "notifications/initialized",
        _ => "other",
    }
}

/// Tool names are also bounded to the compiled-in catalogue.
fn bounded_tool(tool: &str) -> String {
    if crate::protocol::KNOWN_TOOLS.contains(&tool) {
        tool.to_string()
    } else {
        "unknown".to_string()
    }
}

pub type SharedMetrics = Arc<Metrics>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_expected_metric_families() {
        let m = Metrics::new().unwrap();
        m.record_request("ping", true, 0.01);
        m.record_request("tools/call", false, 0.5);
        m.record_error(&RpcError::forbidden("nope"));
        m.record_tool("echo", true);
        m.active_connections.set(2);
        m.active_sessions.set(5);

        let out = m.render().unwrap();
        for needle in [
            "mcp_requests_total",
            "mcp_request_duration_seconds_bucket",
            "mcp_errors_total",
            "mcp_tool_calls_total",
            "mcp_active_connections 2",
            "mcp_active_sessions 5",
            "mcp_auth_failures_total",
            "mcp_approvals_total",
            "mcp_breaker_events_total",
            "mcp_siem_events_shipped_total",
            "mcp_siem_events_dropped_total",
        ] {
            assert!(out.contains(needle), "missing {needle} in:\n{out}");
        }
    }

    #[test]
    fn hostile_method_names_are_bounded() {
        let m = Metrics::new().unwrap();
        m.record_request("../../etc/passwd", true, 0.1);
        let out = m.render().unwrap();
        assert!(!out.contains("passwd"));
        assert!(out.contains("method=\"other\""));
    }

    #[test]
    fn unknown_tools_collapse_to_one_label() {
        let m = Metrics::new().unwrap();
        for i in 0..50 {
            m.record_tool(&format!("tool-{i}"), true);
        }
        let out = m.render().unwrap();
        assert!(out.contains("tool=\"unknown\""));
        assert!(!out.contains("tool-49"));
    }

    #[test]
    fn auth_failure_counter_tracks_unauthorized() {
        let m = Metrics::new().unwrap();
        m.record_error(&RpcError::unauthorized("x"));
        m.record_error(&RpcError::unauthorized("y"));
        m.record_error(&RpcError::forbidden("z"));
        let out = m.render().unwrap();
        assert!(out.contains("mcp_auth_failures_total 2"));
    }
}
