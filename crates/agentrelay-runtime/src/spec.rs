//! Declarative swarm specifications and the caller's originating authority.

use agentrelay_core::{AgentId, Capability, ResourcePattern, TrustDomain};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::RuntimeError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecMetadata {
    pub name: String,
    pub tenant: TrustDomain,
}

/// A single capability requirement. The runtime discovers a provider for it;
/// the requirement does not name a workflow or a fixed agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementSpec {
    pub name: String,
    pub capability: Capability,
    pub resource: ResourcePattern,
    #[serde(default)]
    pub input: Value,
    #[serde(default)]
    pub include_previous_findings: bool,
    #[serde(default)]
    pub value: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AcceptanceCheck {
    AllRequirementsSatisfied,
    MinFindings { count: usize },
    FindingsContain { text: String },
}

impl AcceptanceCheck {
    pub fn label(&self) -> String {
        match self {
            AcceptanceCheck::AllRequirementsSatisfied => "all_requirements_satisfied".into(),
            AcceptanceCheck::MinFindings { count } => format!("min_findings({count})"),
            AcceptanceCheck::FindingsContain { text } => format!("findings_contain({text})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsSpec {
    pub max_agents: usize,
    pub max_depth: u32,
    pub budget: u64,
    pub max_spawns_per_agent: u32,
    pub max_recovery_attempts: u32,
}

impl Default for LimitsSpec {
    fn default() -> Self {
        Self {
            max_agents: 8,
            max_depth: 2,
            budget: 1_000,
            max_spawns_per_agent: 4,
            max_recovery_attempts: 2,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LearningSpec {
    pub enabled: bool,
}

/// How agents coordinate work. Coordinator assigns requirements through the
/// root agent; peer mode lets peers claim open requirements from a shared
/// board using leases and fencing tokens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Topology {
    #[default]
    Coordinator,
    Peer,
    /// Single-agent baseline: the coordinator executes every requirement.
    Single,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmSpec {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    pub metadata: SpecMetadata,
    pub objective: String,
    #[serde(default)]
    pub acceptance: Vec<String>,
    #[serde(default)]
    pub checks: Vec<AcceptanceCheck>,
    #[serde(default)]
    pub topology: Topology,
    pub requirements: Vec<RequirementSpec>,
    #[serde(default)]
    pub limits: LimitsSpec,
    #[serde(default)]
    pub learning: LearningSpec,
}

impl SwarmSpec {
    pub fn from_yaml(text: &str) -> Result<Self, RuntimeError> {
        let spec: SwarmSpec =
            yaml_serde::from_str(text).map_err(|e| RuntimeError::Spec(e.to_string()))?;
        spec.validate()?;
        Ok(spec)
    }

    /// Validate before anything is scheduled. Unknown fields already fail
    /// serde parsing, so a typo cannot silently relax a restriction.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        let bad = |msg: &str| RuntimeError::Spec(msg.to_owned());
        if self.api_version != agentrelay_core::API_VERSION {
            return Err(bad(&format!(
                "unsupported apiVersion {:?}",
                self.api_version
            )));
        }
        if self.kind != "SwarmSpec" {
            return Err(bad("kind must be SwarmSpec"));
        }
        if self.metadata.name.trim().is_empty() {
            return Err(bad("metadata.name is required"));
        }
        if self.objective.trim().is_empty() {
            return Err(bad("objective is required"));
        }
        if self.requirements.is_empty() {
            return Err(bad("at least one requirement is required"));
        }
        let mut names = Vec::new();
        for r in &self.requirements {
            if r.name.trim().is_empty() {
                return Err(bad("requirement name is required"));
            }
            if names.contains(&r.name) {
                return Err(bad(&format!("duplicate requirement name {:?}", r.name)));
            }
            names.push(r.name.clone());
            if !r.capability.is_exact() {
                return Err(bad(&format!(
                    "requirement {:?}: capability must be exact",
                    r.name
                )));
            }
            if !r.resource.is_exact() {
                return Err(bad(&format!(
                    "requirement {:?}: resource must be exact",
                    r.name
                )));
            }
        }
        if self.limits.max_agents == 0 {
            return Err(bad("limits.max_agents must be at least 1"));
        }
        if self.limits.budget == 0 {
            return Err(bad("limits.budget must be greater than 0"));
        }
        if self.limits.max_depth == 0 && self.requirements.len() > 1 {
            return Err(bad(
                "limits.max_depth must allow at least one spawned specialist",
            ));
        }
        Ok(())
    }
}

/// The human/user authority a task starts from. Every spawned agent is
/// attenuated from this grant; nothing can widen it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserGrant {
    pub actor: String,
    pub agent: AgentId,
    pub capabilities: Vec<Capability>,
    pub resources: Vec<ResourcePattern>,
    pub max_value: Option<u64>,
    pub budget: u64,
    pub expires_at: Option<DateTime<Utc>>,
}

/// A held-out task used to validate a proposed learning improvement.
#[derive(Debug, Clone)]
pub struct ValidationCase {
    pub name: String,
    /// Protected cases are reported explicitly; any regression on them
    /// rejects the candidate just like a regression on an ordinary case.
    pub protected: bool,
    pub spec: SwarmSpec,
    pub grant: UserGrant,
}
