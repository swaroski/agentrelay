//! The AgentRelay enforcement gateway.
//!
//! Runs next to the agents and resources it protects. It needs no control
//! plane: trust, policy, revocations and approvals are local files the
//! customer owns.

#![forbid(unsafe_code)]

pub mod adapters;
pub mod authorizer;
pub mod cedar;
pub mod config;
pub mod discover;
pub mod eval;
pub mod opa;
pub mod rest;
pub mod risk;
pub mod server;
pub mod simulate;
pub mod store;
pub mod tls;

use std::path::Path;
use std::sync::Arc;

use agentrelay_grant::{Jwk, TrustStore};
use agentrelay_policy::{BuiltinPdp, PolicySet};
use anyhow::Context;

use crate::adapters::{A2aAdapter, McpAdapter};
use crate::authorizer::{Authorizer, Metrics};
use crate::config::Config;
use crate::server::AppState;
use crate::store::State;

pub fn load_trust(path: &Path) -> anyhow::Result<TrustStore> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading trust store {}", path.display()))?;
    let trust: TrustStore = yaml_serde::from_str(&text)
        .with_context(|| format!("parsing trust store {}", path.display()))?;
    trust
        .validate()
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    Ok(trust)
}

pub fn load_policy(path: &Path) -> anyhow::Result<PolicySet> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading policy {}", path.display()))?;
    PolicySet::from_yaml(&text).with_context(|| format!("loading policy {}", path.display()))
}

/// JWKS responses larger than this are rejected.
const MAX_JWKS_BYTES: usize = 64 * 1024;

#[derive(serde::Deserialize)]
struct JwksResponse {
    keys: Vec<Jwk>,
}

/// Fetch each trust domain's `jwks_uri`, keeping only keys whose RFC 7638
/// thumbprint is in `jwks_pin`, and extend `keys` with them. Fail closed: any
/// network, HTTP or parse error aborts the whole resolution so the gateway
/// refuses to start rather than run with a stale or partial trust store.
pub async fn resolve_jwks(trust: &mut TrustStore, http: &reqwest::Client) -> anyhow::Result<()> {
    for (name, domain) in trust.trust_domains.iter_mut() {
        let Some(uri) = &domain.jwks_uri else {
            continue;
        };
        let resp = http
            .get(uri)
            .send()
            .await
            .with_context(|| format!("trust domain {name}: fetching jwks_uri {uri}"))?;
        if resp.status() != reqwest::StatusCode::OK {
            anyhow::bail!(
                "trust domain {name}: jwks_uri returned HTTP {}",
                resp.status()
            );
        }
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_JWKS_BYTES as u64)
        {
            anyhow::bail!("trust domain {name}: jwks response too large");
        }
        let body = resp
            .bytes()
            .await
            .with_context(|| format!("trust domain {name}: reading jwks response"))?;
        if body.len() > MAX_JWKS_BYTES {
            anyhow::bail!("trust domain {name}: jwks response too large");
        }
        let parsed: JwksResponse = serde_json::from_slice(&body)
            .with_context(|| format!("trust domain {name}: parsing jwks response"))?;
        for key in parsed.keys {
            if key.kid.is_none() {
                continue;
            }
            if domain.jwks_pin.contains(&key.thumbprint()) {
                domain.keys.push(key);
            }
        }
    }
    Ok(())
}

pub async fn build(cfg: &Config) -> anyhow::Result<Arc<AppState>> {
    for name in cfg.mcp.keys().chain(cfg.a2a.keys()).chain(cfg.proxy.keys()) {
        agentrelay_core::Capability::parse(name)
            .map_err(|_| anyhow::anyhow!("upstream name {name:?} must be [A-Za-z0-9_-]+"))?;
    }
    let http = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .read_timeout(std::time::Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut trust = load_trust(&cfg.trust.file)?;
    resolve_jwks(&mut trust, &http).await?;
    let rate_limiter = crate::authorizer::RateLimiter::new(
        cfg.gateway.rate_limit_per_subject,
        cfg.gateway.rate_limit_window_seconds,
    );
    let authorizer = Authorizer {
        settings: cfg.gateway.clone(),
        trust,
        state: Arc::new(State::open(&cfg.state.file)?),
        pdp: match (cfg.policy.provider.as_str(), cfg.policy.url.clone()) {
            ("opa", Some(url)) => Arc::new(opa::OpaPdp::new(
                url,
                std::time::Duration::from_millis(cfg.policy.timeout_ms.unwrap_or(500)),
            )?),
            ("cedar", _) => {
                let file = cfg
                    .policy
                    .file
                    .as_deref()
                    .context("policy provider cedar needs `file`")?;
                let text = std::fs::read_to_string(file)
                    .with_context(|| format!("reading cedar policies {}", file.display()))?;
                Arc::new(
                    cedar::CedarPdp::parse(&text)
                        .with_context(|| format!("loading cedar policies {}", file.display()))?,
                )
            }
            _ => Arc::new(BuiltinPdp {
                set: load_policy(cfg.policy.builtin_file()?)?,
            }),
        },
        audit: Arc::from(
            agentrelay_audit::open(&cfg.audit.provider, &cfg.audit.path)
                .with_context(|| format!("opening audit log {}", cfg.audit.path.display()))?,
        ),
        metrics: Metrics::default(),
        rate_limiter,
    };
    Ok(Arc::new(AppState {
        authorizer,
        mcp: McpAdapter {
            servers: cfg.mcp.clone(),
        },
        a2a: A2aAdapter {
            agents: cfg.a2a.clone(),
        },
        proxy: cfg.proxy.clone(),
        http,
    }))
}

pub async fn serve(cfg: Config) -> anyhow::Result<()> {
    let state = build(&cfg).await?;
    let listener = tokio::net::TcpListener::bind(&cfg.server.listen)
        .await
        .with_context(|| format!("binding {}", cfg.server.listen))?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, audience = %cfg.gateway.audience, "agentrelay gateway listening");
    match &cfg.server.tls {
        Some(tls_cfg) => {
            let rustls_config =
                axum_server::tls_rustls::RustlsConfig::from_config(tls::server_config(tls_cfg)?);
            tracing::info!(
                mtls = tls_cfg.client_ca.is_some(),
                "TLS termination enabled"
            );
            let handle = axum_server::Handle::new();
            tokio::spawn({
                let handle = handle.clone();
                async move {
                    shutdown_signal().await;
                    handle.graceful_shutdown(None);
                }
            });
            axum_server::from_tcp_rustls(listener.into_std()?, rustls_config)?
                .handle(handle)
                .serve(server::router(state).into_make_service())
                .await?;
        }
        None => {
            if !addr.ip().is_loopback() {
                tracing::warn!(
                    %addr,
                    "listening on a non-loopback address without TLS; terminate TLS in front of the gateway"
                );
            }
            axum::serve(listener, server::router(state))
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
    }
    Ok(())
}

/// Ctrl-C, or SIGTERM from `docker stop` / Kubernetes. As a container's
/// PID 1 the gateway would otherwise ignore SIGTERM and be killed mid-request.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGTERM");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}
