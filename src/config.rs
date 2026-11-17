//! Configuration loading and validation.
//!
//! Configuration is provided as TOML via `MCP_CONFIG` (a path) or `MCP_CONFIG_JSON`
//! (inline JSON, useful for containers). Secrets may be injected through
//! `api_key_env` / `authorization_env`, which are resolved at startup so keys
//! never live in the configuration file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{bail, Context};
use serde::Deserialize;

/// Top level configuration document.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub tracing: TracingConfig,
    #[serde(default)]
    pub siem: SiemConfig,
    #[serde(default)]
    pub approval: ApprovalConfig,
    #[serde(default)]
    pub circuit_breaker: BreakerConfig,
    #[serde(default)]
    pub jwt: JwtConfig,
    #[serde(default)]
    pub tenants: Vec<TenantConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    /// Session idle expiry in seconds.
    #[serde(default = "default_session_ttl")]
    pub session_ttl_secs: u64,
    /// Requests allowed per session per rolling window.
    #[serde(default = "default_rate")]
    pub rate_limit_per_window: u32,
    #[serde(default = "default_rate_window")]
    pub rate_limit_window_secs: u64,
    /// Hard wall-clock ceiling for a single tool execution.
    #[serde(default = "default_tool_timeout")]
    pub tool_timeout_ms: u64,
    /// Maximum serialized tool result size; larger results are rejected.
    #[serde(default = "default_max_tool_output")]
    pub max_tool_output_bytes: usize,
    /// Concurrent in-flight tool executions allowed server-wide.
    #[serde(default = "default_max_inflight")]
    pub max_inflight_tools: usize,
    /// Grace period for draining in-flight work on shutdown.
    #[serde(default = "default_drain_timeout")]
    pub drain_timeout_secs: u64,
    /// Allow hot reload of configuration and API keys on SIGHUP.
    #[serde(default = "default_true")]
    pub hot_reload: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            max_body_bytes: default_max_body(),
            session_ttl_secs: default_session_ttl(),
            rate_limit_per_window: default_rate(),
            rate_limit_window_secs: default_rate_window(),
            tool_timeout_ms: default_tool_timeout(),
            max_tool_output_bytes: default_max_tool_output(),
            max_inflight_tools: default_max_inflight(),
            drain_timeout_secs: default_drain_timeout(),
            hot_reload: true,
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_bind() -> String {
    "0.0.0.0:8080".into()
}
fn default_max_body() -> usize {
    1024 * 1024
}
fn default_session_ttl() -> u64 {
    3600
}
fn default_rate() -> u32 {
    600
}
fn default_rate_window() -> u64 {
    60
}
fn default_tool_timeout() -> u64 {
    5_000
}
fn default_max_tool_output() -> usize {
    256 * 1024
}
fn default_max_inflight() -> usize {
    256
}
fn default_drain_timeout() -> u64 {
    20
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditConfig {
    /// `stdout`, `stderr`, or a filesystem path.
    #[serde(default = "default_audit_sink")]
    pub sink: String,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            sink: default_audit_sink(),
        }
    }
}

fn default_audit_sink() -> String {
    "stdout".into()
}

/// OpenTelemetry export settings.
#[derive(Debug, Clone, Deserialize)]
pub struct TracingConfig {
    #[serde(default)]
    pub enabled: bool,
    /// OTLP/gRPC endpoint, e.g. `http://otel-collector:4317`.
    #[serde(default = "default_otlp_endpoint")]
    pub endpoint: String,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Head sampling ratio in 0.0..=1.0.
    #[serde(default = "default_sample_ratio")]
    pub sample_ratio: f64,
}

fn default_otlp_endpoint() -> String {
    "http://127.0.0.1:4317".into()
}
fn default_service_name() -> String {
    "mcp-governance".into()
}
fn default_sample_ratio() -> f64 {
    1.0
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_otlp_endpoint(),
            service_name: default_service_name(),
            sample_ratio: default_sample_ratio(),
        }
    }
}

/// SIEM audit shipping settings.
#[derive(Debug, Clone, Deserialize)]
pub struct SiemConfig {
    #[serde(default)]
    pub enabled: bool,
    /// HTTP(S) endpoint accepting newline-delimited JSON audit batches.
    #[serde(default)]
    pub endpoint: String,
    /// Environment variable holding the bearer token for the SIEM endpoint.
    #[serde(default)]
    pub authorization_env: Option<String>,
    #[serde(default = "default_siem_batch")]
    pub batch_size: usize,
    #[serde(default = "default_siem_flush")]
    pub flush_interval_ms: u64,
    /// Bounded queue depth; beyond this, batches are dropped and counted.
    #[serde(default = "default_siem_queue")]
    pub max_queue: usize,
    #[serde(default = "default_siem_timeout")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_siem_retries")]
    pub max_retries: u32,
}

fn default_siem_batch() -> usize {
    64
}
fn default_siem_flush() -> u64 {
    1_000
}
fn default_siem_queue() -> usize {
    4_096
}
fn default_siem_timeout() -> u64 {
    5_000
}
fn default_siem_retries() -> u32 {
    5
}

impl Default for SiemConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            authorization_env: None,
            batch_size: default_siem_batch(),
            flush_interval_ms: default_siem_flush(),
            max_queue: default_siem_queue(),
            request_timeout_ms: default_siem_timeout(),
            max_retries: default_siem_retries(),
        }
    }
}

/// Human-in-the-loop approval settings.
#[derive(Debug, Clone, Deserialize)]
pub struct ApprovalConfig {
    /// Seconds an approval challenge remains actionable.
    #[serde(default = "default_approval_ttl")]
    pub ttl_secs: u64,
    /// Optional webhook notified when an approval is requested.
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Environment variable holding the webhook bearer token.
    #[serde(default)]
    pub webhook_token_env: Option<String>,
    #[serde(default = "default_webhook_timeout")]
    pub webhook_timeout_ms: u64,
}

fn default_approval_ttl() -> u64 {
    900
}
fn default_webhook_timeout() -> u64 {
    3_000
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            ttl_secs: default_approval_ttl(),
            webhook_url: None,
            webhook_token_env: None,
            webhook_timeout_ms: default_webhook_timeout(),
        }
    }
}

/// Circuit breaker tuning, applied per downstream dependency.
#[derive(Debug, Clone, Deserialize)]
pub struct BreakerConfig {
    #[serde(default = "default_breaker_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_breaker_cooldown")]
    pub cooldown_ms: u64,
    #[serde(default = "default_breaker_half_open")]
    pub half_open_attempts: u32,
}

fn default_breaker_threshold() -> u32 {
    3
}
fn default_breaker_cooldown() -> u64 {
    10_000
}
fn default_breaker_half_open() -> u32 {
    1
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: default_breaker_threshold(),
            cooldown_ms: default_breaker_cooldown(),
            half_open_attempts: default_breaker_half_open(),
        }
    }
}

/// Asymmetric JWT validation settings.
#[derive(Debug, Clone, Deserialize)]
pub struct JwtConfig {
    /// JWT claim carrying the tenant id (must match a configured tenant).
    #[serde(default = "default_tenant_claim")]
    pub tenant_claim: String,
    /// JWT claim carrying role names, merged into the tenant's roles.
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    #[serde(default = "default_skew")]
    pub clock_skew_secs: u64,
    #[serde(default = "default_jwks_ttl")]
    pub jwks_cache_secs: u64,
    #[serde(default = "default_jwks_min_refresh")]
    pub jwks_min_refresh_secs: u64,
    #[serde(default)]
    pub issuers: Vec<JwtIssuerConfig>,
}

fn default_tenant_claim() -> String {
    "tenant".into()
}
fn default_roles_claim() -> String {
    "roles".into()
}
fn default_skew() -> u64 {
    30
}
fn default_jwks_ttl() -> u64 {
    300
}
fn default_jwks_min_refresh() -> u64 {
    30
}

impl Default for JwtConfig {
    fn default() -> Self {
        Self {
            tenant_claim: default_tenant_claim(),
            roles_claim: default_roles_claim(),
            clock_skew_secs: default_skew(),
            jwks_cache_secs: default_jwks_ttl(),
            jwks_min_refresh_secs: default_jwks_min_refresh(),
            issuers: Vec::new(),
        }
    }
}

/// One trusted token issuer.
#[derive(Debug, Clone, Deserialize)]
pub struct JwtIssuerConfig {
    pub issuer: String,
    pub audience: String,
    /// Remote JWKS endpoint (Keycloak, Entra ID, Auth0, ...).
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Local JWKS file, for air-gapped deployments and tests.
    #[serde(default)]
    pub jwks_file: Option<String>,
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<String>,
}

fn default_algorithms() -> Vec<String> {
    vec!["RS256".into(), "ES256".into()]
}

/// A tenant plus everything it may reach.
#[derive(Debug, Clone, Deserialize)]
pub struct TenantConfig {
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    /// Name of the environment variable holding the bearer token / API key.
    /// Optional when the tenant authenticates exclusively via JWT.
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub permissions: PermissionConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PermissionConfig {
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub prompts: Vec<String>,
    /// Tool patterns that require human approval before execution.
    #[serde(default)]
    pub approval_required: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedTenant {
    pub id: String,
    pub display_name: String,
    pub api_key: Option<String>,
    pub roles: Vec<String>,
    pub permissions: PermissionConfig,
}

#[derive(Debug, Clone)]
pub struct ResolvedApproval {
    pub ttl_secs: u64,
    pub webhook_url: Option<String>,
    /// Bearer token resolved from `webhook_token_env`.
    pub webhook_token: Option<String>,
    pub webhook_timeout_ms: u64,
}

impl ResolvedApproval {
    /// Reconstruct the raw config shape for the notifier.
    pub fn as_config(&self) -> ApprovalConfig {
        ApprovalConfig {
            ttl_secs: self.ttl_secs,
            webhook_url: self.webhook_url.clone(),
            webhook_token_env: None,
            webhook_timeout_ms: self.webhook_timeout_ms,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedSiem {
    pub enabled: bool,
    pub endpoint: String,
    pub token: Option<String>,
    pub batch_size: usize,
    pub flush_interval_ms: u64,
    pub max_queue: usize,
    pub request_timeout_ms: u64,
    pub max_retries: u32,
}

#[derive(Debug, Clone)]
pub struct ResolvedIssuer {
    pub issuer: String,
    pub audience: String,
    pub jwks_uri: Option<String>,
    pub jwks_file: Option<String>,
    pub algorithms: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedJwt {
    pub tenant_claim: String,
    pub roles_claim: String,
    pub clock_skew_secs: u64,
    pub jwks_cache_secs: u64,
    pub jwks_min_refresh_secs: u64,
    pub issuers: Vec<ResolvedIssuer>,
}

#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub server: ServerConfig,
    pub audit: AuditConfig,
    pub tracing: TracingConfig,
    pub siem: ResolvedSiem,
    pub approval: ResolvedApproval,
    pub circuit_breaker: BreakerConfig,
    pub jwt: ResolvedJwt,
    pub tenants: Vec<ResolvedTenant>,
}

impl Config {
    /// Parse from a TOML string.
    pub fn from_toml_str(raw: &str) -> anyhow::Result<Self> {
        toml::from_str(raw).context("invalid TOML configuration")
    }

    /// Parse from a JSON string.
    pub fn from_json_str(raw: &str) -> anyhow::Result<Self> {
        serde_json::from_str(raw).context("invalid JSON configuration")
    }

    /// Load from the environment, preferring `MCP_CONFIG_JSON` over `MCP_CONFIG`.
    pub fn from_env() -> anyhow::Result<ResolvedConfig> {
        if let Ok(inline) = std::env::var("MCP_CONFIG_JSON") {
            return Config::from_json_str(&inline)?.resolve(|k| std::env::var(k).ok());
        }
        let path = std::env::var("MCP_CONFIG").unwrap_or_else(|_| "config/mcp.toml".into());
        Config::load_file(Path::new(&path))?.resolve(|k| std::env::var(k).ok())
    }

    /// Read and parse a configuration file.
    pub fn load_file(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") => Config::from_json_str(&raw),
            _ => Config::from_toml_str(&raw),
        }
    }

    /// Validate invariants and resolve secrets from the environment.
    pub fn resolve(
        self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<ResolvedConfig> {
        if self.tenants.is_empty() {
            bail!("configuration must declare at least one tenant");
        }
        if self.server.max_body_bytes == 0 {
            bail!("server.max_body_bytes must be greater than zero");
        }
        if self.server.rate_limit_per_window == 0 || self.server.rate_limit_window_secs == 0 {
            bail!("rate limit window and quota must both be greater than zero");
        }
        if self.server.tool_timeout_ms == 0 || self.server.max_tool_output_bytes == 0 {
            bail!("tool timeout and output ceiling must both be greater than zero");
        }
        if !(0.0..=1.0).contains(&self.tracing.sample_ratio) {
            bail!("tracing.sample_ratio must be within 0.0..=1.0");
        }
        if self.siem.enabled {
            if self.siem.endpoint.trim().is_empty() {
                bail!("siem.enabled requires siem.endpoint");
            }
            if !self.siem.endpoint.starts_with("http://") && !self.siem.endpoint.starts_with("https://")
            {
                bail!("siem.endpoint must be an http(s) URL");
            }
            if self.siem.batch_size == 0 || self.siem.max_queue == 0 {
                bail!("siem.batch_size and siem.max_queue must be greater than zero");
            }
        }
        if self.approval.ttl_secs == 0 {
            bail!("approval.ttl_secs must be greater than zero");
        }
        if self.circuit_breaker.failure_threshold == 0 {
            bail!("circuit_breaker.failure_threshold must be greater than zero");
        }

        let mut seen_ids = BTreeSet::new();
        let mut seen_keys: BTreeMap<String, String> = BTreeMap::new();
        let mut tenants = Vec::with_capacity(self.tenants.len());

        for tenant in self.tenants {
            if tenant.id.trim().is_empty() {
                bail!("tenant id must not be empty");
            }
            if !tenant
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                bail!(
                    "tenant id {:?} must be alphanumeric with dashes or underscores",
                    tenant.id
                );
            }
            if !seen_ids.insert(tenant.id.clone()) {
                bail!("duplicate tenant id {:?}", tenant.id);
            }

            let api_key = match &tenant.api_key_env {
                Some(env) => {
                    let key = lookup(env).with_context(|| {
                        format!("tenant {:?} references unset env var {:?}", tenant.id, env)
                    })?;
                    if key.len() < 16 {
                        bail!(
                            "api key for tenant {:?} must be at least 16 characters",
                            tenant.id
                        );
                    }
                    if let Some(other) = seen_keys.insert(key.clone(), tenant.id.clone()) {
                        bail!(
                            "tenants {:?} and {:?} share the same api key",
                            other, tenant.id
                        );
                    }
                    Some(key)
                }
                None => None,
            };

            validate_permissions(&tenant.id, &tenant.permissions)?;
            tenants.push(ResolvedTenant {
                display_name: if tenant.display_name.is_empty() {
                    tenant.id.clone()
                } else {
                    tenant.display_name
                },
                id: tenant.id,
                api_key,
                roles: tenant.roles,
                permissions: tenant.permissions,
            });
        }

        for issuer in &self.jwt.issuers {
            if issuer.issuer.trim().is_empty() || issuer.audience.trim().is_empty() {
                bail!("jwt issuer entries require non-empty issuer and audience");
            }
            if issuer.jwks_uri.is_none() && issuer.jwks_file.is_none() {
                bail!(
                    "jwt issuer {:?} needs either jwks_uri or jwks_file",
                    issuer.issuer
                );
            }
            for alg in &issuer.algorithms {
                if !matches!(alg.as_str(), "RS256" | "RS384" | "RS512" | "ES256" | "ES384") {
                    bail!("unsupported JWT algorithm {alg:?} (asymmetric only)");
                }
            }
        }

        let has_jwt = !self.jwt.issuers.is_empty();
        if !has_jwt && tenants.iter().all(|t| t.api_key.is_none()) {
            bail!("every tenant needs authentication: configure api_key_env or a jwt issuer");
        }

        if let Some(url) = &self.approval.webhook_url {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                bail!("approval.webhook_url must be an http(s) URL");
            }
        }

        let siem = ResolvedSiem {
            enabled: self.siem.enabled,
            endpoint: self.siem.endpoint,
            token: self
                .siem
                .authorization_env
                .as_ref()
                .and_then(|env| lookup(env)),
            batch_size: self.siem.batch_size,
            flush_interval_ms: self.siem.flush_interval_ms,
            max_queue: self.siem.max_queue,
            request_timeout_ms: self.siem.request_timeout_ms,
            max_retries: self.siem.max_retries,
        };

        let jwt = ResolvedJwt {
            tenant_claim: self.jwt.tenant_claim,
            roles_claim: self.jwt.roles_claim,
            clock_skew_secs: self.jwt.clock_skew_secs,
            jwks_cache_secs: self.jwt.jwks_cache_secs,
            jwks_min_refresh_secs: self.jwt.jwks_min_refresh_secs,
            issuers: self
                .jwt
                .issuers
                .into_iter()
                .map(|i| ResolvedIssuer {
                    issuer: i.issuer,
                    audience: i.audience,
                    jwks_uri: i.jwks_uri,
                    jwks_file: i.jwks_file,
                    algorithms: i.algorithms,
                })
                .collect(),
        };

        let approval = ResolvedApproval {
            ttl_secs: self.approval.ttl_secs,
            webhook_url: self.approval.webhook_url.clone(),
            webhook_token: self
                .approval
                .webhook_token_env
                .as_ref()
                .and_then(|env| lookup(env)),
            webhook_timeout_ms: self.approval.webhook_timeout_ms,
        };

        Ok(ResolvedConfig {
            server: self.server,
            audit: self.audit,
            tracing: self.tracing,
            siem,
            approval,
            circuit_breaker: self.circuit_breaker,
            jwt,
            tenants,
        })
    }
}

fn validate_permissions(tenant: &str, perms: &PermissionConfig) -> anyhow::Result<()> {
    for (kind, entries) in [
        ("tools", &perms.tools),
        ("resources", &perms.resources),
        ("prompts", &perms.prompts),
    ] {
        for entry in entries {
            if entry.trim().is_empty() {
                bail!("tenant {tenant:?} has an empty {kind} permission entry");
            }
        }
    }
    for entry in &perms.approval_required {
        if entry.trim().is_empty() {
            bail!("tenant {tenant:?} has an empty approval_required entry");
        }
        // Approval entries must not be negations: they are additive gates.
        if entry.trim_start().starts_with('!') {
            bail!("tenant {tenant:?} approval_required entries cannot be negations");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
[server]
bind = "127.0.0.1:9000"

[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
roles = ["analyst"]
permissions = { tools = ["echo"], resources = ["docs/*"], prompts = [] }
"#;

    fn resolve(raw: &str, key: Option<&str>) -> anyhow::Result<ResolvedConfig> {
        Config::from_toml_str(raw)?
            .resolve(|k| (k == "ACME_KEY").then(|| key.unwrap_or("super-secret-key-value").to_string()))
    }

    #[test]
    fn resolves_valid_config() {
        let cfg = resolve(GOOD, None).unwrap();
        assert_eq!(cfg.tenants.len(), 1);
        assert_eq!(cfg.tenants[0].id, "acme");
        assert_eq!(cfg.tenants[0].display_name, "acme");
        assert_eq!(cfg.server.bind, "127.0.0.1:9000");
        assert_eq!(cfg.server.tool_timeout_ms, 5_000);
        assert!(!cfg.tracing.enabled);
        assert!(!cfg.siem.enabled);
    }

    #[test]
    fn rejects_missing_key_env() {
        let err = Config::from_toml_str(GOOD).unwrap().resolve(|_| None).unwrap_err();
        assert!(format!("{err:#}").contains("unset env var"));
    }

    #[test]
    fn rejects_short_key() {
        let err = resolve(GOOD, Some("short")).unwrap_err();
        assert!(format!("{err}").contains("at least 16"));
    }

    #[test]
    fn rejects_duplicate_ids() {
        let raw = format!("{GOOD}\n[[tenants]]\nid = \"acme\"\napi_key_env = \"OTHER\"\n");
        let err = resolve(&raw, None).unwrap_err();
        assert!(format!("{err}").contains("duplicate tenant"));
    }

    #[test]
    fn rejects_duplicate_keys() {
        let raw = format!("{GOOD}\n[[tenants]]\nid = \"globex\"\napi_key_env = \"GLOBEX_KEY\"\n");
        let err = Config::from_toml_str(&raw)
            .unwrap()
            .resolve(|_| Some("shared-secret-value-123".into()))
            .unwrap_err();
        assert!(format!("{err}").contains("share the same api key"));
    }

    #[test]
    fn rejects_empty_tenant_list() {
        let err = Config::from_toml_str("[server]\nbind=\"0.0.0.0:1\"\n")
            .unwrap()
            .resolve(|_| None)
            .unwrap_err();
        assert!(format!("{err}").contains("at least one tenant"));
    }

    #[test]
    fn tenant_without_auth_methods_is_rejected() {
        let raw = r#"
[[tenants]]
id = "acme"
permissions = { tools = ["echo"] }
"#;
        let err = Config::from_toml_str(raw).unwrap().resolve(|_| None).unwrap_err();
        assert!(format!("{err}").contains("needs authentication"));
    }

    #[test]
    fn jwt_only_tenant_is_allowed() {
        let raw = r#"
[jwt]
[[jwt.issuers]]
issuer = "https://idp.example/realms/acme"
audience = "mcp-governance"
jwks_uri = "https://idp.example/realms/acme/certs"

[[tenants]]
id = "acme"
permissions = { tools = ["echo"] }
"#;
        let cfg = Config::from_toml_str(raw).unwrap().resolve(|_| None).unwrap();
        assert!(cfg.tenants[0].api_key.is_none());
        assert_eq!(cfg.jwt.issuers.len(), 1);
        assert_eq!(cfg.jwt.issuers[0].algorithms, vec!["RS256", "ES256"]);
    }

    #[test]
    fn symmetric_algorithms_are_rejected() {
        let raw = r#"
[jwt]
[[jwt.issuers]]
issuer = "https://idp.example"
audience = "mcp"
jwks_uri = "https://idp.example/certs"
algorithms = ["HS256"]

[[tenants]]
id = "acme"
permissions = { tools = ["echo"] }
"#;
        let err = Config::from_toml_str(raw).unwrap().resolve(|_| None).unwrap_err();
        assert!(format!("{err}").contains("asymmetric"));
    }

    #[test]
    fn issuer_requires_jwks_source() {
        let raw = r#"
[jwt]
[[jwt.issuers]]
issuer = "https://idp.example"
audience = "mcp"

[[tenants]]
id = "acme"
permissions = { tools = ["echo"] }
"#;
        let err = Config::from_toml_str(raw).unwrap().resolve(|_| None).unwrap_err();
        assert!(format!("{err}").contains("jwks_uri or jwks_file"));
    }

    #[test]
    fn siem_requires_endpoint() {
        let raw = format!("{GOOD}\n[siem]\nenabled = true\n");
        let err = resolve(&raw, None).unwrap_err();
        assert!(format!("{err}").contains("siem.endpoint"));
    }

    #[test]
    fn siem_endpoint_must_be_http() {
        let raw = format!("{GOOD}\n[siem]\nenabled = true\nendpoint = \"ftp://x\"\n");
        let err = resolve(&raw, None).unwrap_err();
        assert!(format!("{err}").contains("http(s) URL"));
    }

    #[test]
    fn approval_entries_cannot_be_negated() {
        let raw = r#"
[[tenants]]
id = "acme"
api_key_env = "ACME_KEY"
permissions = { tools = ["echo"], approval_required = ["!echo"] }
"#;
        let err = resolve(raw, None).unwrap_err();
        assert!(format!("{err}").contains("cannot be negations"));
    }

    #[test]
    fn sample_ratio_is_bounded() {
        let raw = format!("{GOOD}\n[tracing]\nenabled = true\nsample_ratio = 1.5\n");
        let err = resolve(&raw, None).unwrap_err();
        assert!(format!("{err}").contains("sample_ratio"));
    }

    #[test]
    fn siem_token_is_resolved_from_env() {
        let raw = format!("{GOOD}\n[siem]\nenabled = true\nendpoint = \"https://siem.local/ingest\"\nauthorization_env = \"SIEM_TOKEN\"\n");
        let cfg = Config::from_toml_str(&raw)
            .unwrap()
            .resolve(|k| match k {
                "ACME_KEY" => Some("super-secret-key-value".into()),
                "SIEM_TOKEN" => Some("siem-bearer-token".into()),
                _ => None,
            })
            .unwrap();
        assert!(cfg.siem.enabled);
        assert_eq!(cfg.siem.token.as_deref(), Some("siem-bearer-token"));
    }
}
