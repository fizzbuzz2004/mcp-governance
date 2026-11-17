//! Configuration loading and validation.
//!
//! Configuration is provided as TOML via `MCP_CONFIG` (a path) or `MCP_CONFIG_JSON`
//! (inline JSON, useful for containers). Secrets may be injected through
//! `api_key_env`, which is resolved at startup so keys never live in the file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{bail, Context};
use serde::Deserialize;

/// Top level configuration document.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub audit: AuditConfig,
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            max_body_bytes: default_max_body(),
            session_ttl_secs: default_session_ttl(),
            rate_limit_per_window: default_rate(),
            rate_limit_window_secs: default_rate_window(),
        }
    }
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

/// A tenant plus everything it may reach.
#[derive(Debug, Clone, Deserialize)]
pub struct TenantConfig {
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    /// Name of the environment variable holding the bearer token / API key.
    pub api_key_env: String,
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
}

#[derive(Debug, Clone)]
pub struct ResolvedTenant {
    pub id: String,
    pub display_name: String,
    pub api_key: String,
    pub roles: Vec<String>,
    pub permissions: PermissionConfig,
}

#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub server: ServerConfig,
    pub audit: AuditConfig,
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
        let raw = std::fs::read_to_string(Path::new(&path))
            .with_context(|| format!("reading config file {path}"))?;
        Config::from_toml_str(&raw)?.resolve(|k| std::env::var(k).ok())
    }

    /// Validate invariants and resolve API key environment variables.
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

        let mut seen_ids = BTreeSet::new();
        let mut seen_keys = BTreeMap::new();
        let mut tenants = Vec::with_capacity(self.tenants.len());

        for tenant in self.tenants {
            if tenant.id.trim().is_empty() {
                bail!("tenant id must not be empty");
            }
            if !tenant.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                bail!("tenant id {:?} must be alphanumeric with dashes or underscores", tenant.id);
            }
            if !seen_ids.insert(tenant.id.clone()) {
                bail!("duplicate tenant id {:?}", tenant.id);
            }
            let api_key = lookup(&tenant.api_key_env).with_context(|| {
                format!(
                    "tenant {:?} references unset env var {:?}",
                    tenant.id, tenant.api_key_env
                )
            })?;
            if api_key.len() < 16 {
                bail!("api key for tenant {:?} must be at least 16 characters", tenant.id);
            }
            if let Some(other) = seen_keys.insert(api_key.clone(), tenant.id.clone()) {
                bail!("tenants {:?} and {:?} share the same api key", other, tenant.id);
            }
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

        Ok(ResolvedConfig {
            server: self.server,
            audit: self.audit,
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

    #[test]
    fn resolves_valid_config() {
        let cfg = Config::from_toml_str(GOOD).unwrap();
        let out = cfg
            .resolve(|k| (k == "ACME_KEY").then(|| "super-secret-key-value".to_string()))
            .unwrap();
        assert_eq!(out.tenants.len(), 1);
        assert_eq!(out.tenants[0].id, "acme");
        assert_eq!(out.tenants[0].display_name, "acme");
        assert_eq!(out.server.bind, "127.0.0.1:9000");
    }

    #[test]
    fn rejects_missing_key_env() {
        let err = Config::from_toml_str(GOOD)
            .unwrap()
            .resolve(|_| None)
            .unwrap_err();
        assert!(format!("{err:#}").contains("unset env var"));
    }

    #[test]
    fn rejects_short_key() {
        let err = Config::from_toml_str(GOOD)
            .unwrap()
            .resolve(|_| Some("short".into()))
            .unwrap_err();
        assert!(format!("{err}").contains("at least 16"));
    }

    #[test]
    fn rejects_duplicate_ids() {
        let raw = format!("{GOOD}\n[[tenants]]\nid = \"acme\"\napi_key_env = \"OTHER\"\n");
        let err = Config::from_toml_str(&raw)
            .unwrap()
            .resolve(|_| Some("another-secret-value-123".into()))
            .unwrap_err();
        assert!(format!("{err}").contains("duplicate tenant"));
    }

    #[test]
    fn rejects_duplicate_keys() {
        let raw = format!(
            "{GOOD}\n[[tenants]]\nid = \"globex\"\napi_key_env = \"GLOBEX_KEY\"\n"
        );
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
}
