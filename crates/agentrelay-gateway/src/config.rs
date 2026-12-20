//! Gateway configuration (`agentrelay.yaml`). Unknown keys are errors: a typo in
//! security configuration must not silently fall back to a default.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agentrelay_core::Capability;
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub server: ServerConfig,
    pub gateway: GatewaySettings,
    pub policy: PolicyConfig,
    pub audit: AuditConfig,
    pub trust: FileRef,
    pub state: FileRef,
    /// MCP servers reachable through `/mcp/{name}`.
    #[serde(default)]
    pub mcp: BTreeMap<String, McpServer>,
    /// A2A agents reachable through `/a2a/{name}`.
    #[serde(default)]
    pub a2a: BTreeMap<String, Upstream>,
    /// Generic HTTP upstreams reachable through `/proxy/{name}/...` and
    /// matched for the Envoy `ext_authz`-compatible `/v1/ext_authz/...`
    /// endpoint (forwarding happens only through `/proxy`; Envoy forwards
    /// the real request itself).
    #[serde(default)]
    pub proxy: BTreeMap<String, ProxyUpstream>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyUpstream {
    pub url: String,
    /// Route key `"METHOD /path"`, or `"METHOD /prefix/*"` to match any
    /// path under `/prefix`.
    #[serde(default)]
    pub routes: BTreeMap<String, Capability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: String,
    /// Native TLS termination. Omit to serve plain HTTP (e.g. behind a
    /// reverse proxy that terminates TLS).
    #[serde(default)]
    pub tls: Option<TlsConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain, server leaf first.
    pub cert: PathBuf,
    /// PEM private key, matching `cert`.
    pub key: PathBuf,
    /// PEM CA bundle. When set, client certificates are required and
    /// verified against it (mTLS); callers without one are rejected at the
    /// TLS layer, before any AgentRelay grant is read.
    #[serde(default)]
    pub client_ca: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySettings {
    /// The audience this gateway accepts grants and proofs for. Normally the
    /// receiving organization's trust domain, e.g. `abc.com`.
    pub audience: String,
    /// Tolerated clock skew between issuers, agents and this gateway.
    #[serde(default = "d30")]
    pub clock_skew_seconds: i64,
    /// Maximum age of a proof of possession.
    #[serde(default = "d60")]
    pub proof_max_age_seconds: i64,
    #[serde(default = "d3600")]
    pub approval_ttl_seconds: i64,
    #[serde(default = "d1mib")]
    pub max_body_bytes: usize,
    /// Maximum requests per subject per `rate_limit_window_seconds`, before
    /// policy evaluation. `None` disables rate limiting.
    #[serde(default)]
    pub rate_limit_per_subject: Option<u32>,
    #[serde(default = "d60")]
    pub rate_limit_window_seconds: i64,
}

fn d30() -> i64 {
    30
}
fn d60() -> i64 {
    60
}
fn d3600() -> i64 {
    3600
}
fn d1mib() -> usize {
    1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// `builtin` (YAML `file`) or `opa` (`url` of an OPA data API rule).
    pub provider: String,
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// OPA: e.g. `http://127.0.0.1:8181/v1/data/agentrelay/authz`.
    #[serde(default)]
    pub url: Option<String>,
    /// OPA request timeout. Default 500 ms.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

impl PolicyConfig {
    /// The built-in policy file, for commands that evaluate policy locally.
    pub fn builtin_file(&self) -> anyhow::Result<&Path> {
        match (&*self.provider, &self.file) {
            ("builtin", Some(f)) => Ok(f),
            _ => bail!(
                "this needs the builtin policy provider (configured: {}); test external engines with `agentrelay eval run`",
                self.provider
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// `sqlite` or `jsonl`.
    pub provider: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRef {
    #[serde(alias = "path")]
    pub file: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    pub url: String,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolMapping {
    /// Capability required to call this tool. Default: `mcp.<server>.tool.<tool>`.
    #[serde(default)]
    pub action: Option<Capability>,
    /// Name of a non-negative integer argument to expose as the request value.
    #[serde(default)]
    pub value_argument: Option<String>,
}

impl Config {
    /// Load and resolve relative paths against the config file's directory.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let mut cfg: Config = yaml_serde::from_str(&text)
            .with_context(|| format!("parsing config {}", path.display()))?;
        if cfg.api_version != agentrelay_core::API_VERSION {
            bail!(
                "unsupported apiVersion {:?} (expected {})",
                cfg.api_version,
                agentrelay_core::API_VERSION
            );
        }
        match (&*cfg.policy.provider, &cfg.policy.file, &cfg.policy.url) {
            ("builtin", Some(_), None) => {}
            ("cedar", Some(_), None) => {}
            ("opa", None, Some(u)) if u.starts_with("http://") || u.starts_with("https://") => {}
            ("builtin", ..) => bail!("policy provider builtin needs `file` (and no `url`)"),
            ("cedar", ..) => bail!("policy provider cedar needs `file` (and no `url`)"),
            ("opa", ..) => bail!("policy provider opa needs an http(s) `url` (and no `file`)"),
            (other, ..) => bail!("unsupported policy provider {other:?} (builtin, cedar or opa)"),
        }
        if cfg.gateway.audience.is_empty() {
            bail!("gateway.audience is required");
        }
        if cfg.gateway.clock_skew_seconds < 0 || cfg.gateway.proof_max_age_seconds <= 0 {
            bail!("clock_skew_seconds must be >= 0 and proof_max_age_seconds > 0");
        }
        if cfg.gateway.approval_ttl_seconds <= 0 || cfg.gateway.max_body_bytes == 0 {
            bail!("approval_ttl_seconds and max_body_bytes must be > 0");
        }
        if cfg.gateway.rate_limit_window_seconds <= 0 {
            bail!("rate_limit_window_seconds must be > 0");
        }
        let base = path.parent().unwrap_or(Path::new("."));
        if let Some(f) = cfg.policy.file.as_mut().filter(|f| f.is_relative()) {
            *f = base.join(&*f);
        }
        for p in [
            &mut cfg.audit.path,
            &mut cfg.trust.file,
            &mut cfg.state.file,
        ] {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        if let Some(tls) = cfg.server.tls.as_mut() {
            for p in [
                Some(&mut tls.cert),
                Some(&mut tls.key),
                tls.client_ca.as_mut(),
            ]
            .into_iter()
            .flatten()
            {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
        }
        Ok(cfg)
    }
}
