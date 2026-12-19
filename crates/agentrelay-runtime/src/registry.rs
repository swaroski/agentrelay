//! Capability registry and discovery.
//!
//! Discovery is deliberately separate from authorization. A query can find
//! capabilities the caller may not execute; the runtime checks authority and
//! policy at the execution boundary.

use std::collections::BTreeMap;

use agentrelay_core::{Capability, TrustDomain};
use agentrelay_grant::Jwk;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    #[default]
    Public,
    Internal,
    Confidential,
    Restricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    #[default]
    Tool,
    Skill,
    Agent,
    ExternalAgent,
}

/// Everything discovery knows about one capability provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilityEntry {
    pub id: String,
    pub capability: Capability,
    pub description: String,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub required_inputs: Vec<String>,
    #[serde(default)]
    pub protocols: Vec<String>,
    pub cost: u64,
    pub latency_ms: u64,
    pub reliability: f64,
    #[serde(default = "default_true")]
    pub available: bool,
    /// `None` means visible to every tenant; `Some` restricts visibility.
    #[serde(default)]
    pub tenant: Option<TrustDomain>,
    #[serde(default)]
    pub classification: DataClass,
    #[serde(default)]
    pub kind: CapabilityKind,
    #[serde(default = "default_version")]
    pub version: String,
    /// For `ExternalAgent` entries: the remote endpoint.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// For `ExternalAgent` entries: the provider's own trust domain.
    #[serde(default)]
    pub provider_domain: Option<TrustDomain>,
    /// For `ExternalAgent` entries: public key that signs response artifacts.
    #[serde(default)]
    pub provider_key: Option<Jwk>,
}

fn default_true() -> bool {
    true
}

fn default_version() -> String {
    "1".into()
}

impl CapabilityEntry {
    pub fn tool(
        id: impl Into<String>,
        capability: Capability,
        description: impl Into<String>,
        cost: u64,
        reliability: f64,
    ) -> Self {
        Self {
            id: id.into(),
            capability,
            description: description.into(),
            keywords: vec![],
            required_inputs: vec![],
            protocols: vec!["native".into()],
            cost,
            latency_ms: 0,
            reliability,
            available: true,
            tenant: None,
            classification: DataClass::Internal,
            kind: CapabilityKind::Tool,
            version: "1".into(),
            endpoint: None,
            provider_domain: None,
            provider_key: None,
        }
    }

    pub fn visible_to(&self, tenant: &TrustDomain) -> bool {
        self.tenant.as_ref().is_none_or(|t| t == tenant)
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveryQuery {
    pub tenant: TrustDomain,
    pub capability: Capability,
    pub text: String,
    pub max_cost: Option<u64>,
    pub min_reliability: Option<f64>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Discovered {
    pub entry: CapabilityEntry,
    pub score: f64,
    pub reasons: Vec<String>,
}

#[derive(Debug, Default)]
pub struct CapabilityRegistry {
    entries: BTreeMap<String, CapabilityEntry>,
}

impl CapabilityRegistry {
    pub fn insert(&mut self, entry: CapabilityEntry) -> Result<(), String> {
        if entry.id.is_empty() {
            return Err("capability id is required".into());
        }
        if self.entries.contains_key(&entry.id) {
            return Err(format!("duplicate capability id {:?}", entry.id));
        }
        self.entries.insert(entry.id.clone(), entry);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&CapabilityEntry> {
        self.entries.get(id)
    }

    pub fn entries(&self) -> impl Iterator<Item = &CapabilityEntry> {
        self.entries.values()
    }

    /// Structured filtering plus lexical relevance and reliability ranking.
    /// No authority check happens here by design.
    pub fn discover(&self, query: &DiscoveryQuery) -> Vec<Discovered> {
        let text_tokens = tokens(&query.text);
        let mut out: Vec<Discovered> = self
            .entries
            .values()
            .filter(|e| e.available)
            .filter(|e| e.visible_to(&query.tenant))
            .filter(|e| e.capability.covers(&query.capability))
            .filter(|e| query.max_cost.is_none_or(|max| e.cost <= max))
            .filter(|e| query.min_reliability.is_none_or(|min| e.reliability >= min))
            .filter(|e| {
                query
                    .protocol
                    .as_ref()
                    .is_none_or(|p| e.protocols.iter().any(|x| x == p))
            })
            .map(|e| {
                let mut hay = e.description.clone();
                hay.push(' ');
                hay.push_str(&e.keywords.join(" "));
                hay.push(' ');
                hay.push_str(e.capability.as_str());
                let hay_tokens = tokens(&hay);
                let matched = text_tokens
                    .iter()
                    .filter(|t| hay_tokens.iter().any(|h| h == *t))
                    .count();
                let overlap = if text_tokens.is_empty() {
                    0.0
                } else {
                    matched as f64 / text_tokens.len() as f64
                };
                let score = 0.5 * e.reliability.clamp(0.0, 1.0) + 0.5 * overlap;
                let mut reasons = vec![
                    "capability_match".to_string(),
                    format!("reliability={:.2}", e.reliability),
                    format!("keyword_overlap={:.2}", overlap),
                ];
                if e.tenant.as_ref() == Some(&query.tenant) {
                    reasons.push("tenant_scoped".into());
                }
                Discovered {
                    entry: e.clone(),
                    score,
                    reasons,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.entry.cost.cmp(&b.entry.cost))
                .then_with(|| a.entry.id.cmp(&b.entry.id))
        });
        out
    }
}

fn tokens(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() > 1)
        .map(str::to_ascii_lowercase)
        .collect();
    out.sort();
    out.dedup();
    out
}
