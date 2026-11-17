//! JSON-RPC 2.0 envelope types and MCP protocol constants.
//!
//! Framing is deliberately tolerant on input and strict on output: inbound
//! messages are parsed into [`Incoming`] so malformed requests produce a
//! spec-compliant error instead of a panic.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::RpcError;

/// Supported MCP protocol revision advertised during initialization.
pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const SERVER_NAME: &str = "mcp-governance";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A raw inbound frame, before id/params validation.
#[derive(Debug, Clone, Deserialize)]
pub struct RawMessage {
    #[serde(default)]
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub params: Option<Value>,
}

/// A validated request ready for dispatch.
#[derive(Debug, Clone)]
pub struct Request {
    /// `None` for notifications, which must never receive a response.
    pub id: Option<Value>,
    pub method: String,
    pub params: Map<String, Value>,
}

impl Request {
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }

    /// Fetch a required string parameter.
    pub fn str_param(&self, key: &str) -> Result<&str, RpcError> {
        self.params
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params(format!("missing or invalid parameter: {key}")))
    }

    /// Fetch an optional string parameter, rejecting wrong types.
    pub fn opt_str_param(&self, key: &str) -> Result<Option<&str>, RpcError> {
        match self.params.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.as_str())),
            Some(_) => Err(RpcError::invalid_params(format!(
                "parameter {key} must be a string"
            ))),
        }
    }
}

/// Outcome of parsing one frame.
#[derive(Debug)]
pub enum Parsed {
    Request(Request),
    /// A batch array; each entry is parsed independently.
    Batch(Vec<Parsed>),
    /// Parse failed; the error must be returned with a null id.
    Error(RpcError),
}

/// Parse a single JSON document into a request, notification, or error.
pub fn parse_message(bytes: &[u8]) -> Parsed {
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(err) => return Parsed::Error(RpcError::parse(format!("invalid JSON: {err}"))),
    };
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Parsed::Error(RpcError::invalid_request("empty batch"));
            }
            Parsed::Batch(
                items
                    .into_iter()
                    .map(parse_value)
                    .collect(),
            )
        }
        other => parse_value(other),
    }
}

fn parse_value(value: Value) -> Parsed {
    let raw: RawMessage = match serde_json::from_value(value) {
        Ok(v) => v,
        Err(err) => return Parsed::Error(RpcError::invalid_request(format!("bad message: {err}"))),
    };

    if raw.jsonrpc.as_deref() != Some("2.0") {
        return Parsed::Error(RpcError::invalid_request("jsonrpc must be \"2.0\""));
    }

    // Responses from the client are legal per spec but this server is
    // request/notification driven, so they are ignored as unsupported.
    let method = match raw.method {
        Some(m) if !m.trim().is_empty() => m,
        _ => return Parsed::Error(RpcError::invalid_request("missing method")),
    };

    if let Some(id) = &raw.id {
        let valid = matches!(id, Value::String(_) | Value::Number(_) | Value::Null);
        if !valid {
            return Parsed::Error(RpcError::invalid_request("id must be string, number or null"));
        }
    }

    let params = match raw.params {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Parsed::Error(RpcError::invalid_params("params must be an object"));
        }
    };

    Parsed::Request(Request {
        id: raw.id,
        method,
        params,
    })
}

/// A successful JSON-RPC response envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Response {
    pub jsonrpc: &'static str,
    pub id: Value,
    pub result: Value,
}

/// A JSON-RPC error envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ErrorResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    pub error: super::error::ErrorObject,
}

impl Response {
    pub fn new(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result,
        }
    }
}

impl ErrorResponse {
    pub fn new(id: Value, err: RpcError) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            error: err.into(),
        }
    }
}

/// Server capabilities returned from `initialize`.
pub fn capabilities() -> Value {
    serde_json::json!({
        "tools": { "listChanged": false },
        "resources": { "subscribe": false, "listChanged": false },
        "prompts": { "listChanged": false },
        "logging": {}
    })
}

/// Tools exposed by this server, independent of tenant permission.
pub const KNOWN_TOOLS: &[&str] = &[
    "echo",
    "tenant_info",
    "resource_search",
    "summarize_text",
];

pub const KNOWN_RESOURCE_PREFIXES: &[&str] = &["docs/", "tenant/"];
pub const KNOWN_PROMPTS: &[&str] = &["incident_triage", "code_review"];

#[cfg(test)]
mod tests {
    use super::*;

    fn req(json: &str) -> Request {
        match parse_message(json.as_bytes()) {
            Parsed::Request(r) => r,
            other => panic!("expected request, got {other:?}"),
        }
    }

    #[test]
    fn parses_valid_request() {
        let r = req(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
        assert_eq!(r.method, "ping");
        assert_eq!(r.id, Some(Value::from(1)));
        assert!(!r.is_notification());
    }

    #[test]
    fn notification_has_no_id() {
        let r = req(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert!(r.is_notification());
    }

    #[test]
    fn rejects_wrong_version() {
        let out = parse_message(br#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#);
        assert!(matches!(out, Parsed::Error(e) if e.message.contains("2.0")));
    }

    #[test]
    fn rejects_missing_method() {
        let out = parse_message(br#"{"jsonrpc":"2.0","id":1}"#);
        assert!(matches!(out, Parsed::Error(_)));
    }

    #[test]
    fn rejects_non_object_params() {
        let out = parse_message(br#"{"jsonrpc":"2.0","id":1,"method":"x","params":[1,2]}"#);
        assert!(matches!(out, Parsed::Error(e) if e.code == crate::error::ErrorCode::InvalidParams));
    }

    #[test]
    fn rejects_malformed_json() {
        let out = parse_message(b"{not json");
        assert!(matches!(out, Parsed::Error(e) if e.code == crate::error::ErrorCode::ParseError));
    }

    #[test]
    fn rejects_empty_batch() {
        let out = parse_message(b"[]");
        assert!(matches!(out, Parsed::Error(_)));
    }

    #[test]
    fn parses_mixed_batch() {
        let out = parse_message(
            br#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"x"}]"#,
        );
        match out {
            Parsed::Batch(items) => {
                assert_eq!(items.len(), 2);
                assert!(matches!(items[0], Parsed::Request(_)));
                assert!(matches!(&items[1], Parsed::Request(r) if r.is_notification()));
            }
            other => panic!("expected batch, got {other:?}"),
        }
    }

    #[test]
    fn str_param_errors_are_invalid_params() {
        let r = req(r#"{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":5}}"#);
        let err = r.str_param("a").unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::InvalidParams);
        assert!(r.opt_str_param("a").is_err());
        assert_eq!(r.opt_str_param("missing").unwrap(), None);
    }
}
