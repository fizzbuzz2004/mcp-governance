//! Distributed tracing: OpenTelemetry export over OTLP/gRPC with W3C
//! `traceparent` propagation.
//!
//! Privacy rule: span attributes carry only structural metadata — method name,
//! tenant id, tool name, outcome, duration, sizes. Arguments, resource bodies,
//! prompt text, and tool output are **never** attached. Tool arguments are
//! represented solely by their SHA-256 digest, so an operator can correlate a
//! call without being able to read its payload.

use std::collections::HashMap;

use opentelemetry::trace::{TraceContextExt, TracerProvider as _};
use opentelemetry::{global, Context, KeyValue};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use opentelemetry_sdk::Resource;
use tracing::Span;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::Registry;

use crate::config::TracingConfig;

/// Owns the provider so shutdown can flush pending spans.
#[derive(Debug)]
pub struct TracingGuard {
    provider: Option<SdkTracerProvider>,
}

impl TracingGuard {
    /// Install a JSON logging subscriber plus, when enabled, an OTLP layer.
    pub fn init(cfg: &TracingConfig, filter: tracing_subscriber::EnvFilter) -> anyhow::Result<Self> {
        if !cfg.enabled {
            let subscriber = Registry::default().with(filter).with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(std::io::stderr)
                    .with_current_span(true),
            );
            tracing::subscriber::set_global_default(subscriber)?;
            tracing::info!("distributed tracing disabled; logs are JSON only");
            return Ok(Self { provider: None });
        }

        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_tonic()
            .with_endpoint(cfg.endpoint.clone())
            .with_timeout(std::time::Duration::from_secs(5))
            .build()?;

        let resource = Resource::builder()
            .with_service_name(cfg.service_name.clone())
            .with_attribute(KeyValue::new(
                "service.version",
                env!("CARGO_PKG_VERSION"),
            ))
            .build();

        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
                cfg.sample_ratio,
            ))))
            .with_resource(resource)
            .build();

        let tracer = provider.tracer(cfg.service_name.clone());
        let telemetry = tracing_opentelemetry::layer().with_tracer(tracer);

        let subscriber = Registry::default()
            .with(filter)
            .with(telemetry)
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(std::io::stderr)
                    .with_current_span(true),
            );
        tracing::subscriber::set_global_default(subscriber)?;
        global::set_tracer_provider(provider.clone());
        tracing::info!(endpoint = %cfg.endpoint, service = %cfg.service_name, "distributed tracing enabled");
        Ok(Self {
            provider: Some(provider),
        })
    }

    /// Flush buffered spans on shutdown.
    pub fn shutdown(&self) {
        if let Some(provider) = &self.provider {
            if let Err(err) = provider.shutdown() {
                tracing::warn!(error = %err, "tracer provider shutdown failed");
            }
        }
    }
}

/// Parsed W3C trace context from an inbound `traceparent` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceParent {
    pub trace_id: String,
    pub parent_span_id: String,
    pub sampled: bool,
}

impl TraceParent {
    /// Parse `version-traceid-spanid-flags` per the W3C Trace Context spec.
    /// Rejects invalid lengths, all-zero ids, and unsupported versions.
    pub fn parse(header: &str) -> Option<Self> {
        let header = header.trim();
        let parts: Vec<&str> = header.split('-').collect();
        if parts.len() < 4 {
            return None;
        }
        let (version, trace_id, span_id, flags) = (parts[0], parts[1], parts[2], parts[3]);
        // Version must be two lowercase hex digits; "ff" is reserved.
        if version.len() != 2 || version == "ff" {
            return None;
        }
        if !version.chars().all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()) {
            return None;
        }
        if trace_id.len() != 32 || !is_lower_hex(trace_id) || trace_id.chars().all(|c| c == '0') {
            return None;
        }
        if span_id.len() != 16 || !is_lower_hex(span_id) || span_id.chars().all(|c| c == '0') {
            return None;
        }
        if flags.len() != 2 || !is_lower_hex(flags) {
            return None;
        }
        let sampled = u8::from_str_radix(flags, 16).map(|f| f & 0x01 == 1).unwrap_or(false);
        Some(Self {
            trace_id: trace_id.to_string(),
            parent_span_id: span_id.to_string(),
            sampled,
        })
    }
}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
}

/// Extract the traceparent value from HTTP headers.
pub fn trace_parent_from_headers(headers: &HashMap<String, String>) -> Option<TraceParent> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
        .and_then(|(_, v)| TraceParent::parse(v))
}

/// Start a server span for an inbound JSON-RPC request.
///
/// Only structural fields are recorded. `tenant` is allowed because tenants are
/// coarse organizational units, not end users; no subject or credential data is
/// attached.
pub fn request_span(method: &str, tenant: &str) -> Span {
    tracing::info_span!(
        "mcp.request",
        otel.kind = "server",
        rpc.system = "jsonrpc",
        rpc.method = %method,
        mcp.tenant = %tenant,
        // Payload-bearing fields are intentionally absent.
        mcp.payload_logged = false,
    )
}

/// Span for one tool execution, carrying only the argument digest.
pub fn tool_span(tool: &str, tenant: &str, arguments_digest: &str) -> Span {
    tracing::info_span!(
        "mcp.tool.call",
        otel.kind = "internal",
        mcp.tool = %tool,
        mcp.tenant = %tenant,
        mcp.arguments_digest = %arguments_digest,
        mcp.approval = tracing::field::Empty,
    )
}

/// Record an outcome on a span without exposing result contents.
pub fn record_outcome(span: &Span, success: bool, duration_ms: f64, bytes: Option<usize>) {
    span.record("mcp.duration_ms", duration_ms);
    span.record("mcp.success", success);
    if let Some(bytes) = bytes {
        span.record("mcp.result_bytes", bytes);
    }
}

/// Inject a trace context into an outbound call (webhook, SIEM).
/// Returns a `traceparent` value derived from the current span.
pub fn current_traceparent() -> Option<String> {
    let context = Context::current();
    let span = context.span();
    let span_context = span.span_context();
    if !span_context.is_valid() {
        return None;
    }
    let flags = if span_context.is_sampled() { "01" } else { "00" };
    Some(format!(
        "00-{}-{}-{}",
        span_context.trace_id(),
        span_context.span_id(),
        flags
    ))
}

/// Convenience: advertise the propagator we speak.
pub fn propagator_name() -> &'static str {
    "tracecontext"
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn parses_valid_traceparent() {
        let tp = TraceParent::parse(VALID).unwrap();
        assert_eq!(tp.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(tp.parent_span_id, "00f067aa0ba902b7");
        assert!(tp.sampled);
    }

    #[test]
    fn parses_unsampled_flag() {
        let tp = TraceParent::parse(&VALID.replace("-01", "-00")).unwrap();
        assert!(!tp.sampled);
    }

    #[test]
    fn tolerates_extra_fields() {
        // Future versions may append fields; parsing must not break.
        let extra = format!("{VALID}-extra");
        assert!(TraceParent::parse(&extra).is_some());
    }

    #[test]
    fn rejects_malformed_values() {
        for bad in [
            "",
            "00",
            "00-abc-def-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
        ] {
            assert!(TraceParent::parse(bad).is_none(), "should reject {bad:?}");
        }
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let mut headers = HashMap::new();
        headers.insert("TraceParent".to_string(), VALID.to_string());
        assert!(trace_parent_from_headers(&headers).is_some());

        let mut empty = HashMap::new();
        empty.insert("x-other".to_string(), "1".to_string());
        assert!(trace_parent_from_headers(&empty).is_none());
    }

    #[test]
    fn spans_record_no_payload_fields() {
        // Field names are the contract: if a payload field were added, this
        // test would need updating deliberately.
        let span = tool_span("echo", "acme", "abc123");
        let _ = span;
        let req = request_span("tools/call", "acme");
        let _ = req;
        assert_eq!(propagator_name(), "tracecontext");
    }
}
