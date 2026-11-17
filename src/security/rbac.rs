//! Declarative RBAC permission matrix with glob support.
//!
//! Permissions are deny-by-default. An entry may be an exact name or a glob
//! (`*` matches any run of characters, `?` one character). Explicit `!pattern`
//! entries deny even if a broader allow matched, which lets operators carve
//! exceptions out of wildcards.

use std::collections::BTreeSet;

use crate::config::PermissionConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Tool,
    Resource,
    Prompt,
}

impl ResourceKind {
    pub fn label(self) -> &'static str {
        match self {
            ResourceKind::Tool => "tool",
            ResourceKind::Resource => "resource",
            ResourceKind::Prompt => "prompt",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicySet {
    allows: Vec<String>,
    denies: Vec<String>,
}

impl PolicySet {
    pub fn parse(entries: &[String]) -> Self {
        let mut allows = Vec::new();
        let mut denies = Vec::new();
        for raw in entries {
            let entry = raw.trim();
            if let Some(rest) = entry.strip_prefix('!') {
                denies.push(rest.trim().to_string());
            } else if !entry.is_empty() {
                allows.push(entry.to_string());
            }
        }
        Self { allows, denies }
    }

    pub fn permits(&self, target: &str) -> bool {
        if self.denies.iter().any(|p| glob_match(p, target)) {
            return false;
        }
        self.allows.iter().any(|p| glob_match(p, target))
    }

    pub fn is_empty(&self) -> bool {
        self.allows.is_empty() && self.denies.is_empty()
    }
}

/// The full matrix for one tenant.
#[derive(Debug, Clone, Default)]
pub struct PermissionMatrix {
    pub tools: PolicySet,
    pub resources: PolicySet,
    pub prompts: PolicySet,
}

impl PermissionMatrix {
    pub fn from_config(cfg: &PermissionConfig) -> Self {
        Self {
            tools: PolicySet::parse(&cfg.tools),
            resources: PolicySet::parse(&cfg.resources),
            prompts: PolicySet::parse(&cfg.prompts),
        }
    }

    pub fn permits(&self, kind: ResourceKind, target: &str) -> bool {
        match kind {
            ResourceKind::Tool => self.tools.permits(target),
            ResourceKind::Resource => self.resources.permits(target),
            ResourceKind::Prompt => self.prompts.permits(target),
        }
    }

    /// Compact description used in capability discovery responses.
    pub fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "tools": self.tools.allows,
            "resources": self.resources.allows,
            "prompts": self.prompts.allows,
        })
    }
}

/// Pathological patterns are bounded to keep matching linear-ish.
const MAX_PATTERN_LEN: usize = 512;

/// Iterative wildcard match supporting `*` and `?`, with backtracking only on
/// the last star. Runs in O(n*m) worst case and never recurses.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.len() > MAX_PATTERN_LEN || text.len() > MAX_PATTERN_LEN * 4 {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Filter a list of names by what the matrix allows for that kind.
pub fn visible_names<'a>(
    matrix: &PermissionMatrix,
    kind: ResourceKind,
    names: impl IntoIterator<Item = &'a str>,
) -> BTreeSet<String> {
    names
        .into_iter()
        .filter(|n| matrix.permits(kind, n))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[&str]) -> PolicySet {
        PolicySet::parse(&entries.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn glob_semantics() {
        assert!(glob_match("echo", "echo"));
        assert!(!glob_match("echo", "echoo"));
        assert!(glob_match("docs/*", "docs/a/b.md"));
        assert!(!glob_match("docs/*", "docs"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*suffix", "xxsuffix"));
        assert!(glob_match("prefix*", "prefixyy"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
    }

    #[test]
    fn glob_edge_cases_do_not_panic() {
        assert!(glob_match("", ""));
        assert!(!glob_match("", "x"));
        assert!(glob_match("**", "x"));
        assert!(!glob_match(&"*".repeat(1000), "x"));
        let long = "a".repeat(5000);
        assert!(!glob_match("*", &long));
    }

    #[test]
    fn deny_by_default() {
        assert!(!set(&[]).permits("echo"));
        assert!(!set(&["!echo"]).permits("echo"));
    }

    #[test]
    fn explicit_deny_wins_over_wildcard() {
        let s = set(&["*", "!tenant_info"]);
        assert!(s.permits("echo"));
        assert!(!s.permits("tenant_info"));
    }

    #[test]
    fn matrix_routes_by_kind() {
        let cfg = PermissionConfig {
            tools: vec!["echo".into(), "!summarize_text".into()],
            resources: vec!["docs/*".into()],
            prompts: vec![],
            approval_required: vec![],
        };
        let m = PermissionMatrix::from_config(&cfg);
        assert!(m.permits(ResourceKind::Tool, "echo"));
        assert!(m.permits(ResourceKind::Resource, "docs/a.md"));
        assert!(!m.permits(ResourceKind::Resource, "tenant/acme/secret"));
        assert!(!m.permits(ResourceKind::Prompt, "code_review"));
    }

    #[test]
    fn tenant_prefix_cannot_escape_scope() {
        let m = PermissionMatrix::from_config(&PermissionConfig {
            resources: vec!["tenant/*".into()],
            ..Default::default()
        });
        assert!(m.permits(ResourceKind::Resource, "tenant/acme/notes"));
        assert!(!m.permits(ResourceKind::Resource, "docs/x"));
    }

    #[test]
    fn visible_names_filters() {
        let m = PermissionMatrix::from_config(&PermissionConfig {
            tools: vec!["echo".into(), "tenant_*".into()],
            ..Default::default()
        });
        let names = visible_names(&m, ResourceKind::Tool, ["echo", "tenant_info", "summarize_text"]);
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            vec!["echo".to_string(), "tenant_info".to_string()]
        );
    }
}
