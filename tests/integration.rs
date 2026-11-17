//! End-to-end tests against the real Axum router.
//!
//! These exercise authentication, RBAC, tenant isolation, JSON-RPC framing,
//! batching, notifications, metrics, and audit output through the HTTP surface.

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use mcp_governance::config::Config;
use mcp_governance::transport::{build_state, router, AppState, SESSION_HEADER};
use serde_json::{json, Value};
use tower::ServiceExt;

const ACME: &str = "acme-secret-key-0001";
const GLOBEX: &str = "globex-secret-key-0001";

const CFG: &str = r#"
[audit]
sink = "stdout"

[server]
session_ttl_secs = 3600
rate_limit_per_window = 1000
rate_limit_window_secs = 60

[[tenants]]
id = "acme"
display_name = "Acme Corporation"
api_key_env = "ACME_KEY"
roles = ["analyst"]
permissions = { tools = ["echo", "tenant_info", "summarize_text"], resources = ["docs/*", "tenant/*"], prompts = ["code_review"] }

[[tenants]]
id = "globex"
display_name = "Globex"
api_key_env = "GLOBEX_KEY"
permissions = { tools = ["echo"], resources = ["docs/onboarding"], prompts = [] }
"#;

fn state() -> AppState {
    let cfg = Config::from_toml_str(CFG)
        .expect("config parses")
        .resolve(|k| match k {
            "ACME_KEY" => Some(ACME.into()),
            "GLOBEX_KEY" => Some(GLOBEX.into()),
            _ => None,
        })
        .expect("config resolves");
    build_state(&cfg).expect("state builds")
}

struct Reply {
    status: StatusCode,
    body: Option<Value>,
    headers: HeaderMap,
}

impl Reply {
    fn json(&self) -> &Value {
        self.body.as_ref().expect("expected JSON body")
    }
    fn error_code(&self) -> i64 {
        self.json()["error"]["code"].as_i64().expect("error code")
    }
    fn session(&self) -> String {
        self.headers
            .get(SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("session header")
            .to_string()
    }
}

async fn send_raw(state: &AppState, key: Option<&str>, session: Option<&str>, body: &str) -> Reply {
    let mut req = Request::builder().method("POST").uri("/mcp");
    if let Some(k) = key {
        req = req.header(header::AUTHORIZATION, format!("Bearer {k}"));
    }
    if let Some(s) = session {
        req = req.header(SESSION_HEADER, s);
    }
    let req = req.body(Body::from(body.to_string())).unwrap();
    let resp = router(state.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(&bytes).ok()
    };
    Reply {
        status,
        body,
        headers,
    }
}

async fn call(state: &AppState, key: &str, method: &str, params: Value) -> Reply {
    let body = json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params });
    send_raw(state, Some(key), None, &body.to_string()).await
}

async fn get(state: &AppState, path: &str) -> (StatusCode, String) {
    let req = Request::builder().uri(path).body(Body::empty()).unwrap();
    let resp = router(state.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

// ---------------------------------------------------------------- transport

#[tokio::test]
async fn missing_auth_is_rejected() {
    let s = state();
    let reply = send_raw(&s, None, None, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.json()["jsonrpc"], "2.0");
    assert_eq!(reply.json()["id"], Value::Null);
    assert_eq!(reply.error_code(), -32001);
}

#[tokio::test]
async fn bad_auth_is_rejected_before_parsing() {
    let s = state();
    // Body is invalid JSON, yet auth fails first and yields 401.
    let reply = send_raw(&s, Some("wrong-key-value"), None, "not json").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn init_lists_capabilities_and_sets_session() {
    let s = state();
    let reply = call(&s, ACME, "initialize", json!({})).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(reply.json()["result"]["serverInfo"]["name"], "mcp-governance");
    assert!(!reply.session().is_empty());
}

#[tokio::test]
async fn session_is_reusable_and_tenant_bound() {
    let s = state();
    let first = call(&s, ACME, "initialize", json!({})).await;
    let sid = first.session();
    let again = send_raw(
        &s,
        Some(ACME),
        Some(&sid),
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
    )
    .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.session(), sid);

    // Another tenant presenting that session id is rejected.
    let stolen = send_raw(
        &s,
        Some(GLOBEX),
        Some(&sid),
        r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
    )
    .await;
    assert_eq!(stolen.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn malformed_json_gives_parse_error() {
    let s = state();
    let reply = send_raw(&s, Some(ACME), None, "{oops").await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.error_code(), -32700);
}

#[tokio::test]
async fn unknown_method_is_method_not_found() {
    let s = state();
    let reply = call(&s, ACME, "does/not/exist", json!({})).await;
    assert_eq!(reply.error_code(), -32601);
}

#[tokio::test]
async fn notifications_return_accepted_with_empty_body() {
    let s = state();
    let reply = send_raw(
        &s,
        Some(ACME),
        None,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    )
    .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    assert!(reply.body.is_none());
    assert!(!reply.session().is_empty());
}

#[tokio::test]
async fn batch_returns_one_entry_per_request() {
    let s = state();
    let body = r#"[
        {"jsonrpc":"2.0","id":1,"method":"ping"},
        {"jsonrpc":"2.0","id":"two","method":"tools/list"},
        {"jsonrpc":"2.0","method":"notifications/initialized"},
        {"jsonrpc":"2.0","id":3,"method":"nope"}
    ]"#;
    let reply = send_raw(&s, Some(ACME), None, body).await;
    assert_eq!(reply.status, StatusCode::OK);
    let arr = reply.json().as_array().unwrap();
    // Notification is omitted from the batch response.
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["id"], 1);
    assert_eq!(arr[1]["id"], "two");
    assert_eq!(arr[2]["error"]["code"], -32601);
}

#[tokio::test]
async fn empty_batch_is_invalid_request() {
    let s = state();
    let reply = send_raw(&s, Some(ACME), None, "[]").await;
    assert_eq!(reply.error_code(), -32600);
}

// -------------------------------------------------------------------- RBAC

#[tokio::test]
async fn tool_listing_is_per_tenant() {
    let s = state();
    let acme = call(&s, ACME, "tools/list", json!({})).await;
    let names: Vec<&str> = acme.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["echo", "summarize_text", "tenant_info"]);

    let globex = call(&s, GLOBEX, "tools/list", json!({})).await;
    let names: Vec<&str> = globex.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["echo"]);
}

#[tokio::test]
async fn unauthorized_tool_call_is_forbidden() {
    let s = state();
    let reply = call(
        &s,
        GLOBEX,
        "tools/call",
        json!({"name": "tenant_info", "arguments": {}}),
    )
    .await;
    assert_eq!(reply.error_code(), -32003);
    assert!(reply.json()["error"]["message"].as_str().unwrap().contains("not permitted"));
}

#[tokio::test]
async fn authorized_tool_call_succeeds() {
    let s = state();
    let reply = call(
        &s,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "hello"}}),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["result"]["structuredContent"]["echo"], "hello");
    assert_eq!(reply.json()["result"]["isError"], false);
}

#[tokio::test]
async fn denied_resource_is_forbidden_and_allowed_one_reads() {
    let s = state();
    let denied = call(&s, GLOBEX, "resources/read", json!({"uri": "docs/runbook"})).await;
    assert_eq!(denied.error_code(), -32003);

    let ok = call(&s, GLOBEX, "resources/read", json!({"uri": "docs/onboarding"})).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert!(ok.json()["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Onboarding"));
}

#[tokio::test]
async fn resource_listing_hides_unpermitted_docs() {
    let s = state();
    let g = call(&s, GLOBEX, "resources/list", json!({})).await;
    let uris: Vec<&str> = g.json()["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert_eq!(uris, vec!["docs/onboarding"]);
}

#[tokio::test]
async fn prompt_listing_and_delivery_respect_rbac() {
    let s = state();
    let g = call(&s, GLOBEX, "prompts/list", json!({})).await;
    assert!(g.json()["result"]["prompts"].as_array().unwrap().is_empty());

    let denied = call(&s, GLOBEX, "prompts/get", json!({"name": "code_review"})).await;
    assert_eq!(denied.error_code(), -32003);

    let a = call(&s, ACME, "prompts/get", json!({"name": "code_review", "arguments": {}})).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.json()["result"]["messages"].as_array().unwrap().len() == 1);
}

// --------------------------------------------------------- tenant isolation

#[tokio::test]
async fn tenant_scoped_resources_are_isolated() {
    let s = state();
    let acme = call(&s, ACME, "resources/read", json!({"uri": "tenant/acme/notes"})).await;
    assert_eq!(acme.status, StatusCode::OK);
    assert!(acme.json()["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("acme"));

    // Acme may use the tenant/* wildcard, but not another tenant's namespace.
    let cross = call(&s, ACME, "resources/read", json!({"uri": "tenant/globex/notes"})).await;
    assert_eq!(cross.error_code(), -32030);
}

#[tokio::test]
async fn echo_history_does_not_cross_tenants() {
    let s = state();
    let first = call(&s, ACME, "tools/call", json!({"name": "echo", "arguments": {"text": "a"}})).await;
    assert_eq!(first.json()["result"]["structuredContent"]["history_length"], 1);

    // Globex starts from its own empty history.
    let other = call(&s, GLOBEX, "tools/call", json!({"name": "echo", "arguments": {"text": "b"}})).await;
    assert_eq!(other.json()["result"]["structuredContent"]["history_length"], 1);
    assert_eq!(other.json()["result"]["structuredContent"]["tenant"], "globex");
}

// ------------------------------------------------------------ error paths

#[tokio::test]
async fn invalid_params_are_reported() {
    let s = state();
    let a = call(&s, ACME, "tools/call", json!({"arguments": {}})).await;
    assert_eq!(a.error_code(), -32602);
    let b = call(&s, ACME, "tools/call", json!({"name": "echo", "arguments": [1, 2]})).await;
    assert_eq!(b.error_code(), -32602);
    let c = call(&s, ACME, "tools/call", json!({"name": "echo", "arguments": {"text": 9}})).await;
    assert_eq!(c.error_code(), -32602);
}

#[tokio::test]
async fn wrong_jsonrpc_version_is_rejected() {
    let s = state();
    let reply = send_raw(
        &s,
        Some(ACME),
        None,
        r#"{"jsonrpc":"1.1","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(reply.error_code(), -32600);
}

#[tokio::test]
async fn unknown_tool_with_wildcard_permission_is_not_found() {
    // Globex lacks a wildcard, so use a tenant granted one via a second state.
    let cfg = Config::from_toml_str(
        r#"
[[tenants]]
id = "root"
api_key_env = "ROOT_KEY"
permissions = { tools = ["*"], resources = [], prompts = [] }
"#,
    )
    .unwrap()
    .resolve(|_| Some("root-secret-key-00001".into()))
    .unwrap();
    let s = build_state(&cfg).unwrap();
    let reply = call(&s, "root-secret-key-00001", "tools/call", json!({"name": "ghost"})).await;
    assert_eq!(reply.error_code(), -32004);
}

// ----------------------------------------------------- metrics and health

#[tokio::test]
async fn metrics_endpoint_exposes_prometheus_text() {
    let s = state();
    call(&s, ACME, "ping", json!({})).await;
    let (status, body) = get(&s, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    for needle in [
        "mcp_requests_total",
        "mcp_request_duration_seconds",
        "mcp_errors_total",
        "mcp_active_connections",
        "mcp_active_sessions",
    ] {
        assert!(body.contains(needle), "missing {needle}");
    }
    assert!(body.contains(r#"method="ping""#));
}

#[tokio::test]
async fn health_endpoint_reports_ok() {
    let s = state();
    let (status, body) = get(&s, "/health").await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["protocolVersion"], "2025-06-18");
}

#[tokio::test]
async fn errors_are_counted_in_metrics() {
    let s = state();
    call(&s, GLOBEX, "tools/call", json!({"name": "tenant_info"})).await;
    let (_, body) = get(&s, "/metrics").await;
    assert!(body.contains("mcp_errors_total"));
    assert!(body.contains(r#"code="-32003""#));
}

#[tokio::test]
async fn rate_limit_returns_429() {
    let cfg = Config::from_toml_str(
        r#"
[server]
rate_limit_per_window = 2
rate_limit_window_secs = 60

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
permissions = { tools = ["echo"], resources = [], prompts = [] }
"#,
    )
    .unwrap()
    .resolve(|_| Some(ACME.into()))
    .unwrap();
    let s = build_state(&cfg).unwrap();

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let first = send_raw(&s, Some(ACME), None, body).await;
    let sid = first.session();
    // Second request consumes the remaining quota.
    let second = send_raw(&s, Some(ACME), Some(&sid), body).await;
    assert_eq!(second.status, StatusCode::OK);
    let third = send_raw(&s, Some(ACME), Some(&sid), body).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(third.error_code(), -32029);
}

#[tokio::test]
async fn body_limit_is_enforced() {
    let cfg = Config::from_toml_str(
        r#"
[server]
max_body_bytes = 128

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
permissions = { tools = ["echo"], resources = [], prompts = [] }
"#,
    )
    .unwrap()
    .resolve(|_| Some(ACME.into()))
    .unwrap();
    let s = build_state(&cfg).unwrap();
    let big = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "echo", "arguments": { "text": "x".repeat(400) } }
    });
    let reply = send_raw(&s, Some(ACME), None, &big.to_string()).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn audit_records_are_emitted_for_tool_calls() {
    let s = state();
    call(&s, ACME, "tools/call", json!({"name": "echo", "arguments": {"text": "audit"}})).await;
    call(&s, GLOBEX, "tools/call", json!({"name": "tenant_info"})).await;
    // The default sink is stdout; the metrics counter confirms emission.
    let (_, body) = get(&s, "/metrics").await;
    assert!(body.contains("mcp_audit_events_total"));
    assert!(body.contains("mcp_tool_calls_total"));
}
