//! v2.0 end-to-end tests: JWT/OIDC authentication, HITL approval gates,
//! sandbox ceilings, graceful drain, and SIEM audit shipping.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mcp_governance::config::Config;
use mcp_governance::siem::{self, SiemSettings, SiemStats};
use mcp_governance::testkit::{Behavior, MockHttp};
use mcp_governance::transport::{build_state, router, AppState, SESSION_HEADER};
use serde_json::{json, Value};
use tower::ServiceExt;

const ACME: &str = "acme-secret-key-0001";
const ISSUER: &str = "https://idp.test/realms/acme";
const AUDIENCE: &str = "mcp-governance";

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

// ------------------------------------------------------------------ helpers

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

async fn send(state: &AppState, key: Option<&str>, session: Option<&str>, body: &str) -> Reply {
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
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    send(state, Some(key), None, &body.to_string()).await
}

async fn call_with_approval(
    state: &AppState,
    key: &str,
    session: &str,
    tool: &str,
    arguments: Value,
    approval_id: &str,
) -> Reply {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": tool, "arguments": arguments, "approval_id": approval_id }
    });
    send(state, Some(key), Some(session), &body.to_string()).await
}

fn state_from(raw: &str, env: impl Fn(&str) -> Option<String>) -> AppState {
    let cfg = Config::from_toml_str(raw)
        .expect("config parses")
        .resolve(env)
        .expect("config resolves");
    build_state(&cfg).expect("state builds")
}

fn env_with_siem(extra: &'static str, path: &str) -> AppState {
    let raw = format!(
        r#"
[server]
tool_timeout_ms = 2000
max_tool_output_bytes = 262144

[audit]
sink = "stdout"

[siem]
enabled = true
endpoint = "{path}"
authorization_env = "SIEM_TOKEN"
batch_size = 16
flush_interval_ms = 50
max_retries = 1

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
permissions = {{ tools = ["echo"], resources = [], prompts = [] }}
{extra}
"#
    );
    state_from(
        &raw,
        |k| match k {
            "ACME_KEY" => Some(ACME.into()),
            "SIEM_TOKEN" => Some("siem-token".into()),
            _ => None,
        },
    )
}

// ---------------------------------------------------------------------- JWT

fn mint(alg: Algorithm, kid: &str, claims: Value, pem: &str) -> String {
    let mut header = Header::new(alg);
    header.kid = Some(kid.to_string());
    let key = match alg {
        Algorithm::ES256 => EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
        _ => EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
    };
    jsonwebtoken::encode(&header, &claims, &key).unwrap()
}

fn claims(tenant: &str, exp_offset: i64) -> Value {
    let now = chrono::Utc::now().timestamp();
    json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-123",
        "tenant": tenant,
        "roles": ["analyst"],
        "iat": now,
        "exp": now + exp_offset
    })
}

fn jwt_state() -> AppState {
    let raw = format!(
        r#"
[jwt]
tenant_claim = "tenant"
roles_claim = "roles"
clock_skew_secs = 5

[[jwt.issuers]]
issuer = "{ISSUER}"
audience = "{AUDIENCE}"
jwks_file = "{jwks}"
algorithms = ["RS256", "ES256"]

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
roles = ["operator"]
permissions = {{ tools = ["echo", "tenant_info"], resources = [], prompts = [] }}

[[tenants]]
id = "jwtco"
roles = ["reader"]
permissions = {{ tools = ["echo"], resources = [], prompts = [] }}
"#,
        jwks = fixture("jwks.json")
    );
    state_from(&raw, |k| (k == "ACME_KEY").then(|| ACME.to_string()))
}

#[tokio::test]
async fn rs256_token_authenticates_and_carries_roles() {
    let s = jwt_state();
    let pem = std::fs::read_to_string(fixture("jwt_rsa_private.pem")).unwrap();
    let token = mint(Algorithm::RS256, "rsa-test-1", claims("jwtco", 300), &pem);

    let reply = call(&s, &token, "initialize", json!({})).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["result"]["result"], Value::Null);
    assert!(reply.json()["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("jwt"));

    let info = call(&s, &token, "tools/call", json!({"name": "echo", "arguments": {"text": "hi"}})).await;
    assert_eq!(info.status, StatusCode::OK);
    assert_eq!(info.json()["result"]["structuredContent"]["tenant"], "jwtco");
}

#[tokio::test]
async fn es256_token_authenticates() {
    let s = jwt_state();
    let pem = std::fs::read_to_string(fixture("jwt_ec_private.pem")).unwrap();
    let token = mint(Algorithm::ES256, "ec-test-1", claims("acme", 300), &pem);
    let reply = call(&s, &token, "ping", json!({})).await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[tokio::test]
async fn expired_token_is_rejected() {
    let s = jwt_state();
    let pem = std::fs::read_to_string(fixture("jwt_rsa_private.pem")).unwrap();
    let token = mint(Algorithm::RS256, "rsa-test-1", claims("acme", -3600), &pem);
    let reply = call(&s, &token, "ping", json!({})).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(reply.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("expired"));
}

#[tokio::test]
async fn wrong_audience_is_rejected() {
    let s = jwt_state();
    let pem = std::fs::read_to_string(fixture("jwt_rsa_private.pem")).unwrap();
    let mut c = claims("acme", 300);
    c["aud"] = json!("some-other-api");
    let token = mint(Algorithm::RS256, "rsa-test-1", c, &pem);
    let reply = call(&s, &token, "ping", json!({})).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unprovisioned_tenant_claim_is_rejected() {
    let s = jwt_state();
    let pem = std::fs::read_to_string(fixture("jwt_rsa_private.pem")).unwrap();
    let token = mint(Algorithm::RS256, "rsa-test-1", claims("ghost-co", 300), &pem);
    let reply = call(&s, &token, "ping", json!({})).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(reply.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("not provisioned"));
}

#[tokio::test]
async fn token_signed_by_wrong_key_is_rejected() {
    let s = jwt_state();
    // Sign with a second RSA key that is not present in the JWKS fixture.
    let other_pem = std::fs::read_to_string(fixture("untrusted_rsa_private.pem")).unwrap();
    let token = mint(Algorithm::RS256, "rsa-test-1", claims("acme", 300), &other_pem);
    let reply = call(&s, &token, "ping", json!({})).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(reply.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("signature"));
}

#[tokio::test]
async fn jwt_tenant_still_obeys_rbac() {
    let s = jwt_state();
    let pem = std::fs::read_to_string(fixture("jwt_rsa_private.pem")).unwrap();
    let token = mint(Algorithm::RS256, "rsa-test-1", claims("jwtco", 300), &pem);
    let reply = call(&s, &token, "tools/call", json!({"name": "tenant_info"})).await;
    assert_eq!(reply.error_code(), -32003);
}

#[tokio::test]
async fn api_key_still_works_alongside_jwt() {
    let s = jwt_state();
    let reply = call(&s, ACME, "ping", json!({})).await;
    assert_eq!(reply.status, StatusCode::OK);
}

// --------------------------------------------------------------------- HITL

const HITL_CFG: &str = r#"
[approval]
ttl_secs = 300

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
permissions = { tools = ["echo", "tenant_info"], resources = [], prompts = [], approval_required = ["echo"] }

[[tenants]]
id = "globex"
api_key_env = "GLOBEX_KEY"
permissions = { tools = ["echo"], resources = [], prompts = [] }
"#;

fn hitl_state() -> AppState {
    state_from(HITL_CFG, |k| match k {
        "ACME_KEY" => Some(ACME.into()),
        "GLOBEX_KEY" => Some("globex-secret-key-01".into()),
        _ => None,
    })
}

#[tokio::test]
async fn approval_required_returns_structured_challenge() {
    let s = hitl_state();
    let reply = call(
        &s,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "deploy"}}),
    )
    .await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.error_code(), -32031);
    let data = &reply.json()["error"]["data"];
    let approval_id = data["approval_id"].as_str().expect("approval id");
    assert!(approval_id.starts_with("appr_"));
    assert_eq!(data["tool"], "echo");
    assert!(data["expires_in_secs"].as_u64().unwrap() > 0);
    // The challenge must not echo the arguments back.
    assert!(!reply.json()["error"].to_string().contains("deploy"));
}

#[tokio::test]
async fn approval_id_unblocks_exactly_one_call() {
    let s = hitl_state();
    let first = call(
        &s,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "rotate"}}),
    )
    .await;
    let id = first.json()["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    let session = first.session();

    let ok = call_with_approval(
        &s,
        ACME,
        &session,
        "echo",
        json!({"text": "rotate"}),
        &id,
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.json()["result"]["structuredContent"]["echo"], "rotate");

    // Replaying the same approval must fail.
    let replay = call_with_approval(
        &s,
        ACME,
        &session,
        "echo",
        json!({"text": "rotate"}),
        &id,
    )
    .await;
    assert_eq!(replay.error_code(), -32031);
}

#[tokio::test]
async fn approval_cannot_be_reused_for_different_arguments() {
    let s = hitl_state();
    let first = call(
        &s,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "safe"}}),
    )
    .await;
    let id = first.json()["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    let session = first.session();

    let switched = call_with_approval(
        &s,
        ACME,
        &session,
        "echo",
        json!({"text": "something-else"}),
        &id,
    )
    .await;
    assert_eq!(switched.error_code(), -32031);
}

#[tokio::test]
async fn approval_is_bound_to_the_requesting_tenant() {
    let s = hitl_state();
    // Globex does not require approval for echo, so it needs no challenge.
    let globex = call(
        &s,
        "globex-secret-key-01",
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "x"}}),
    )
    .await;
    assert_eq!(globex.status, StatusCode::OK);

    // Acme's challenge cannot be redeemed by globex's session.
    let acme = call(
        &s,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "y"}}),
    )
    .await;
    let id = acme.json()["error"]["data"]["approval_id"].as_str().unwrap();
    let acme_session = acme.session();
    let cross = call_with_approval(
        &s,
        "globex-secret-key-01",
        &acme_session,
        "echo",
        json!({"text": "y"}),
        id,
    )
    .await;
    assert_eq!(cross.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn tools_list_advertises_approval_requirement() {
    let s = hitl_state();
    let reply = call(&s, ACME, "tools/list", json!({})).await;
    let tools = reply.json()["result"]["tools"].as_array().unwrap();
    let echo = tools.iter().find(|t| t["name"] == "echo").unwrap();
    let info = tools.iter().find(|t| t["name"] == "tenant_info").unwrap();
    assert_eq!(echo["requiresApproval"], true);
    assert_eq!(info["requiresApproval"], false);
}

#[tokio::test]
async fn approval_webhook_is_notified() {
    let mock = MockHttp::start(Behavior::Accept).await;
    let raw = format!(
        r#"
[approval]
ttl_secs = 120
webhook_url = "{}"
webhook_token_env = "HOOK_TOKEN"

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
permissions = {{ tools = ["echo"], approval_required = ["echo"] }}
"#,
        mock.url("/hook")
    );
    let s = state_from(&raw, |k| match k {
        "ACME_KEY" => Some(ACME.into()),
        "HOOK_TOKEN" => Some("hook-secret".into()),
        _ => None,
    });

    let _ = call(
        &s,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "please-approve"}}),
    )
    .await;

    assert!(
        mock.wait_for(1, Duration::from_secs(3)).await,
        "webhook should be called"
    );
    {
        let captured = mock.captured();
        let body = &captured.bodies[0];
        assert_eq!(body["event"], "approval_requested");
        assert!(body["challenge"]["approval_id"]
            .as_str()
            .unwrap()
            .starts_with("appr_"));
        // The webhook must not receive raw tool arguments.
        assert!(!body.to_string().contains("please-approve"));
        assert_eq!(
            captured.authorizations[0].as_deref(),
            Some("Bearer hook-secret")
        );
    }
    mock.stop().await;
}

// ----------------------------------------------------------- sandbox limits

#[tokio::test]
async fn oversized_tool_output_is_rejected_by_the_sandbox() {
    let raw = r#"
[server]
max_tool_output_bytes = 256

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
permissions = { tools = ["echo"] }
"#;
    let s = state_from(raw, |k| (k == "ACME_KEY").then(|| ACME.to_string()));
    let reply = call(
        &s,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "x".repeat(2000)}}),
    )
    .await;
    assert_eq!(reply.error_code(), -32034);
    assert!(reply.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("size ceiling"));
}

#[tokio::test]
async fn sandbox_metrics_are_exposed() {
    let raw = r#"
[server]
max_tool_output_bytes = 128

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
permissions = { tools = ["echo"] }
"#;
    let s = state_from(raw, |k| (k == "ACME_KEY").then(|| ACME.to_string()));
    let _ = call(
        &s,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "y".repeat(1000)}}),
    )
    .await;

    let req = Request::builder().uri("/metrics").body(Body::empty()).unwrap();
    let resp = router(s.clone()).oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes);
    for needle in [
        "mcp_breaker_events_total",
        "mcp_approvals_total",
        "mcp_siem_events_shipped_total",
        "mcp_requests_total",
    ] {
        assert!(body.contains(needle), "missing {needle}");
    }
}

// ------------------------------------------------------------ SIEM shipping

#[tokio::test]
async fn audit_events_are_shipped_to_siem_in_batches() {
    let mock = MockHttp::start(Behavior::Accept).await;
    let mut state = env_with_siem("", &mock.url("/ingest"));

    // Attach the shipper exactly as serve() does.
    let stats = Arc::new(SiemStats::default());
    let settings = SiemSettings {
        endpoint: mock.url("/ingest"),
        token: Some("siem-token".into()),
        batch_size: 8,
        flush_interval: Duration::from_millis(50),
        request_timeout: Duration::from_millis(500),
        max_retries: 1,
    };
    let (sink, worker) = siem::spawn(settings, stats.clone());
    state.audit = state.audit.clone().with_siem(sink.clone());

    let _ = call(
        &state,
        ACME,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "audited"}}),
    )
    .await;

    // Drop both the transport state and our handle so the channel closes.
    drop(state);
    drop(sink);
    let _ = tokio::time::timeout(Duration::from_secs(10), worker).await;
    assert!(mock.wait_for(1, Duration::from_secs(3)).await);

    let snap = stats.snapshot();
    assert_eq!(snap.shipped_batches, 1);
    assert!(snap.shipped_events >= 1);
    assert_eq!(snap.dropped_events, 0);

    {
        let captured = mock.captured();
        let batch = captured.bodies[0].as_array().unwrap();
        let first: Value = serde_json::from_str(batch[0].as_str().unwrap()).unwrap();
        assert_eq!(first["tenant_id"], "acme");
        assert_eq!(first["action"], "tool_call");
        assert_eq!(
            captured.authorizations[0].as_deref(),
            Some("Bearer siem-token")
        );
        // Audit records must not contain tool payloads.
        assert!(!captured.bodies[0].to_string().contains("audited"));
    }
    mock.stop().await;
}

// ---------------------------------------------------------------- draining

#[tokio::test]
async fn draining_refuses_new_requests_and_reports_state() {
    let s = hitl_state();
    assert!(!s.is_draining());

    s.begin_drain();
    let reply = call(&s, ACME, "ping", json!({})).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), -32032);

    let health = Request::builder().uri("/health").body(Body::empty()).unwrap();
    let resp = router(s.clone()).oneshot(health).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["status"], "draining");

    let ready = Request::builder().uri("/ready").body(Body::empty()).unwrap();
    let resp = router(s.clone()).oneshot(ready).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn drain_waits_for_inflight_work_to_finish() {
    let s = hitl_state();
    // Simulate one request in flight.
    s.inflight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let state_clone = s.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        state_clone
            .inflight
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    });
    s.begin_drain();
    let drained = s.wait_for_drain(Duration::from_secs(3)).await;
    assert!(drained, "drain should wait for the in-flight request");
    assert_eq!(s.inflight_count(), 0);
}

#[tokio::test]
async fn drain_times_out_when_work_never_finishes() {
    let s = hitl_state();
    s.inflight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    s.begin_drain();
    let drained = s.wait_for_drain(Duration::from_millis(150)).await;
    assert!(!drained, "drain must report timeout rather than hang");
}

// -------------------------------------------------------------- traceparent

#[tokio::test]
async fn traceparent_is_accepted_and_echoed() {
    let s = hitl_state();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {ACME}"))
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .body(Body::from(body))
        .unwrap();
    let resp = router(s.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tp = resp
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .expect("traceparent echoed");
    assert!(tp.contains("4bf92f3577b34da6a3ce929d0e0e4736"));
}

#[tokio::test]
async fn invalid_traceparent_is_ignored_not_fatal() {
    let s = hitl_state();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {ACME}"))
        .header("traceparent", "garbage")
        .body(Body::from(body))
        .unwrap();
    let resp = router(s.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("traceparent").is_none());
}
