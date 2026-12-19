//! Tenant-scoped experiential and procedural memory for the runtime slice.
//!
//! Every entry carries provenance, classification and validation state. The
//! store refuses cross-tenant queries instead of trusting callers to filter.

use std::sync::Mutex;

use agentrelay_core::{AgentId, Capability, TrustDomain};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::registry::DataClass;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    Proposed,
    Quarantined,
    Validating,
    Rejected,
    Approved,
    Deployed,
    RolledBack,
    Deprecated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    Candidate,
    Quarantined,
    Validated,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Episode {
    pub id: Uuid,
    pub tenant: TrustDomain,
    pub task_id: Uuid,
    pub swarm_id: Uuid,
    pub objective: String,
    pub capabilities: Vec<Capability>,
    pub passed: bool,
    pub failures: usize,
    pub recoveries: usize,
    pub cost: u64,
    pub provenance: String,
    pub classification: DataClass,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseOutcome {
    pub name: String,
    pub protected: bool,
    pub baseline_passed: bool,
    pub candidate_passed: bool,
    pub baseline_failures: usize,
    pub candidate_failures: usize,
    pub baseline_cost: u64,
    pub candidate_cost: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub accepted: bool,
    pub reason: String,
    pub cases: Vec<CaseOutcome>,
    pub baseline_failures: usize,
    pub candidate_failures: usize,
    pub baseline_cost: u64,
    pub candidate_cost: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcedureCandidate {
    pub id: Uuid,
    pub tenant: TrustDomain,
    pub name: String,
    pub capability: Capability,
    pub preferred_tool_id: String,
    pub state: CandidateState,
    pub derived_from: Vec<Uuid>,
    pub validation: Option<ValidationReport>,
    pub created_at: DateTime<Utc>,
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeEntry {
    pub id: Uuid,
    pub tenant: TrustDomain,
    pub source: String,
    pub content: Value,
    pub classification: DataClass,
    pub confidence: f64,
    pub validation: ValidationStatus,
    pub provenance: String,
    pub created_at: DateTime<Utc>,
    pub version: u32,
}

#[derive(Debug, Clone)]
pub struct MemoryQuery {
    pub tenant: TrustDomain,
    pub agent: AgentId,
    pub text: String,
    pub classification_max: DataClass,
}

impl MemoryQuery {
    pub fn new(tenant: TrustDomain, agent: AgentId) -> Self {
        Self {
            tenant,
            agent,
            text: String::new(),
            classification_max: DataClass::Internal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MemoryError {
    #[error("agent {agent} cannot query memory of tenant {tenant}")]
    CrossTenant { agent: AgentId, tenant: TrustDomain },
    #[error("memory entry {0} was not found for this tenant")]
    NotFound(Uuid),
}

#[derive(Debug, Default)]
struct MemoryInner {
    episodes: Vec<Episode>,
    procedures: Vec<ProcedureCandidate>,
    knowledge: Vec<KnowledgeEntry>,
}

#[derive(Debug, Default)]
pub struct MemoryStore {
    inner: Mutex<MemoryInner>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn record_episode(&self, episode: Episode) -> Uuid {
        let id = episode.id;
        self.lock().episodes.push(episode);
        id
    }

    pub fn episodes(&self, tenant: &TrustDomain) -> Vec<Episode> {
        self.lock()
            .episodes
            .iter()
            .filter(|e| &e.tenant == tenant)
            .cloned()
            .collect()
    }

    pub fn store_procedure(&self, procedure: ProcedureCandidate) {
        let mut inner = self.lock();
        if let Some(existing) = inner.procedures.iter_mut().find(|p| p.id == procedure.id) {
            *existing = procedure;
        } else {
            inner.procedures.push(procedure);
        }
    }

    /// Only deployed procedures from the caller's tenant are reusable.
    pub fn find_deployed_procedure(
        &self,
        tenant: &TrustDomain,
        capability: &Capability,
    ) -> Option<ProcedureCandidate> {
        self.lock()
            .procedures
            .iter()
            .filter(|p| {
                p.state == CandidateState::Deployed
                    && &p.tenant == tenant
                    && &p.capability == capability
            })
            .max_by_key(|p| (p.version, p.created_at))
            .cloned()
    }

    pub fn procedures(&self, tenant: &TrustDomain) -> Vec<ProcedureCandidate> {
        self.lock()
            .procedures
            .iter()
            .filter(|p| &p.tenant == tenant)
            .cloned()
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_knowledge(
        &self,
        tenant: TrustDomain,
        source: impl Into<String>,
        content: Value,
        classification: DataClass,
        confidence: f64,
        validation: ValidationStatus,
        provenance: impl Into<String>,
    ) -> Uuid {
        let id = Uuid::now_v7();
        let entry = KnowledgeEntry {
            id,
            tenant,
            source: source.into(),
            content,
            classification,
            confidence,
            validation,
            provenance: provenance.into(),
            created_at: Utc::now(),
            version: 1,
        };
        self.lock().knowledge.push(entry);
        id
    }

    /// Move knowledge through candidate, quarantined, validated or rejected.
    /// Tenant scoping is enforced; missing and foreign entries are reported
    /// the same way.
    pub fn set_knowledge_validation(
        &self,
        tenant: &TrustDomain,
        id: Uuid,
        validation: ValidationStatus,
    ) -> Result<KnowledgeEntry, MemoryError> {
        let mut inner = self.lock();
        let entry = inner
            .knowledge
            .iter_mut()
            .find(|e| e.id == id && &e.tenant == tenant)
            .ok_or(MemoryError::NotFound(id))?;
        entry.validation = validation;
        entry.version = entry.version.saturating_add(1);
        Ok(entry.clone())
    }

    /// Delete one knowledge entry within a tenant.
    pub fn delete_knowledge(&self, tenant: &TrustDomain, id: Uuid) -> bool {
        let mut inner = self.lock();
        let before = inner.knowledge.len();
        inner
            .knowledge
            .retain(|e| !(e.id == id && &e.tenant == tenant));
        inner.knowledge.len() != before
    }

    /// Roll back, deprecate or otherwise transition a procedure's lifecycle.
    pub fn transition_procedure(
        &self,
        tenant: &TrustDomain,
        id: Uuid,
        state: CandidateState,
    ) -> bool {
        let mut inner = self.lock();
        let Some(procedure) = inner
            .procedures
            .iter_mut()
            .find(|p| p.id == id && &p.tenant == tenant)
        else {
            return false;
        };
        procedure.state = state;
        procedure.version = procedure.version.saturating_add(1);
        true
    }

    /// Remove knowledge, episodes and procedures for one tenant. Entities in
    /// other tenants are untouched. Returns the number of removed records.
    pub fn purge_tenant(&self, tenant: &TrustDomain) -> usize {
        let mut inner = self.lock();
        let mut removed = 0;
        let before = inner.knowledge.len();
        inner.knowledge.retain(|e| &e.tenant != tenant);
        removed += before - inner.knowledge.len();
        let before = inner.episodes.len();
        inner.episodes.retain(|e| &e.tenant != tenant);
        removed += before - inner.episodes.len();
        let before = inner.procedures.len();
        inner.procedures.retain(|p| &p.tenant != tenant);
        removed += before - inner.procedures.len();
        removed
    }

    /// Retrieval is enforced here: the querying agent must belong to the
    /// queried tenant, and only that tenant's non-rejected entries within the
    /// caller's classification ceiling are returned.
    pub fn retrieve_knowledge(
        &self,
        query: &MemoryQuery,
    ) -> Result<Vec<KnowledgeEntry>, MemoryError> {
        if query.agent.trust_domain() != query.tenant {
            return Err(MemoryError::CrossTenant {
                agent: query.agent.clone(),
                tenant: query.tenant.clone(),
            });
        }
        let wanted = token_set(&query.text);
        let inner = self.lock();
        Ok(inner
            .knowledge
            .iter()
            .filter(|e| e.tenant == query.tenant)
            .filter(|e| e.classification <= query.classification_max)
            .filter(|e| e.validation != ValidationStatus::Rejected)
            .filter(|e| {
                if wanted.is_empty() {
                    return true;
                }
                let content = e.content.to_string();
                let hay = token_set(&format!("{} {} {}", e.source, e.provenance, content));
                wanted.iter().any(|t| hay.contains(t))
            })
            .cloned()
            .collect())
    }
}

fn token_set(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() > 1)
        .map(str::to_ascii_lowercase)
        .collect();
    out.sort();
    out.dedup();
    out
}
