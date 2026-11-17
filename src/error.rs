//! JSON-RPC 2.0 error model.
//!
//! Every failure the server produces is representable as a JSON-RPC error object.
//! Transport-level problems that happen before a request id is known use `null`
//! as the id, per the specification.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// JSON-RPC 2.0 error codes, including MCP-relevant server codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    InternalError,
    Unauthorized,
    Forbidden,
    NotFound,
    RateLimited,
    TenantIsolation,
    ApprovalRequired,
    Unavailable,
    Timeout,
    OutputTooLarge,
}

impl ErrorCode {
    pub const fn code(self) -> i64 {
        match self {
            ErrorCode::ParseError => -32700,
            ErrorCode::InvalidRequest => -32600,
            ErrorCode::MethodNotFound => -32601,
            ErrorCode::InvalidParams => -32602,
            ErrorCode::InternalError => -32603,
            // Implementation-defined server errors live in -32000..=-32099.
            ErrorCode::Unauthorized => -32001,
            ErrorCode::Forbidden => -32003,
            ErrorCode::NotFound => -32004,
            ErrorCode::RateLimited => -32029,
            ErrorCode::TenantIsolation => -32030,
            // -32031 is the structured approval challenge.
            ErrorCode::ApprovalRequired => -32031,
            ErrorCode::Unavailable => -32032,
            ErrorCode::Timeout => -32033,
            ErrorCode::OutputTooLarge => -32034,
        }
    }
}

#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
    /// Optional structured detail, safe for returning to the client.
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn parse(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ParseError, message)
    }
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidRequest, message)
    }
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidParams, message)
    }
    pub fn method_not_found(method: &str) -> Self {
        Self::new(ErrorCode::MethodNotFound, format!("unknown method: {method}"))
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, message)
    }
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthorized, message)
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }
    pub fn rate_limited() -> Self {
        Self::new(ErrorCode::RateLimited, "rate limit exceeded")
    }
    pub fn isolation(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TenantIsolation, message)
    }
    pub fn approval_required(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ApprovalRequired, message)
    }
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unavailable, message)
    }
}

impl From<anyhow::Error> for RpcError {
    fn from(err: anyhow::Error) -> Self {
        // Never leak internal chain details to clients.
        tracing::error!(error = %format!("{err:#}"), "internal error");
        RpcError::internal("internal server error")
    }
}

/// The wire representation of a JSON-RPC error.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ErrorObject {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl From<RpcError> for ErrorObject {
    fn from(err: RpcError) -> Self {
        Self {
            code: err.code.code(),
            message: err.message,
            data: err.data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_codes_match_spec() {
        assert_eq!(ErrorCode::ParseError.code(), -32700);
        assert_eq!(ErrorCode::InvalidRequest.code(), -32600);
        assert_eq!(ErrorCode::MethodNotFound.code(), -32601);
        assert_eq!(ErrorCode::InvalidParams.code(), -32602);
        assert_eq!(ErrorCode::InternalError.code(), -32603);
    }

    #[test]
    fn server_codes_are_in_reserved_range() {
        for code in [
            ErrorCode::Unauthorized,
            ErrorCode::Forbidden,
            ErrorCode::NotFound,
            ErrorCode::RateLimited,
            ErrorCode::TenantIsolation,
            ErrorCode::ApprovalRequired,
            ErrorCode::Unavailable,
            ErrorCode::Timeout,
            ErrorCode::OutputTooLarge,
        ] {
            let n = code.code();
            assert!((-32099..=-32000).contains(&n), "{n} outside reserved range");
        }
    }

    #[test]
    fn internal_errors_do_not_leak_details() {
        let anyhow_err = anyhow::anyhow!("db password is hunter2");
        let converted: RpcError = anyhow_err.into();
        assert_eq!(converted.message, "internal server error");
        assert!(converted.data.is_none());
    }

    #[test]
    fn error_object_omits_null_data() {
        let obj: ErrorObject = RpcError::forbidden("nope").into();
        let json = serde_json::to_value(&obj).unwrap();
        assert!(json.get("data").is_none());
        assert_eq!(json["code"], -32003);
    }
}
