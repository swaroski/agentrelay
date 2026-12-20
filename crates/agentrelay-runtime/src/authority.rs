//! Delegated authority for runtime agents.
//!
//! Every agent holds an EdDSA grant chain issued from the coordinator's root
//! grant. Tool actions and spawn requests create a holder-of-key proof over
//! the exact request body, verify the chain and proof with `agentrelay-grant`,
//! then evaluate the same `agentrelay-policy` policy set as the gateway. Checks are
//! deterministic; generated instructions and tool output never change them.

use std::collections::BTreeMap;
use std::sync::Arc;

use agentrelay_audit::{AuditLog, AuditRecord};
use agentrelay_core::{
    AgentId, AuthorizationRequest, Capability, Outcome, ReasonCode, RequestContext,
    ResourcePattern, RevocationList, RevocationTarget, TrustDomain, is_attenuation,
    is_resource_attenuation, resources_cover, set_covers,
};
use agentrelay_grant::{Clock, MemoryReplayGuard, Verifier, create_proof, decode_unverified};
use agentrelay_policy::PolicySet;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::signing::{AgentKey, SigningContext};
use crate::spec::LimitsSpec;
use crate::state::{AgentState, SwarmState};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentAuthority {
    pub capabilities: Vec<Capability>,
    pub resources: Vec<ResourcePattern>,
    pub max_value: Option<u64>,
    pub budget: u64,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: AgentId,
    pub tenant: TrustDomain,
    pub parent: Option<AgentId>,
    pub depth: u32,
    pub role: String,
    pub instructions: String,
    pub state: AgentState,
    pub authority: AgentAuthority,
    pub spent: u64,
    pub spawned_children: u32,
    pub ephemeral: bool,
    pub created_at: DateTime<Utc>,
    /// Compact signed grant chain, root first.
    #[serde(default)]
    pub grants: Vec<String>,
    /// Holder key for the leaf grant.
    #[serde(default)]
    pub key: Option<AgentKey>,
}

#[derive(Debug, Clone)]
pub struct SpawnRequest {
    pub role: String,
    pub capabilities: Vec<Capability>,
    pub resources: Vec<ResourcePattern>,
    pub max_value: Option<u64>,
    pub budget: u64,
    pub instructions: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpawnDenied {
    #[error("spawning denied by policy ({0:?})")]
    Policy(ReasonCode),
    #[error("requested authority exceeds the parent delegation ({0:?})")]
    AuthorityEscalation(ReasonCode),
    #[error("budget {requested} exceeds parent remaining budget {remaining}")]
    BudgetExceeded { requested: u64, remaining: u64 },
    #[error("agent limit reached ({max})")]
    AgentLimitReached { max: usize },
    #[error("maximum spawn depth reached ({max})")]
    DepthExceeded { max: u32 },
    #[error("spawn limit reached for parent ({max})")]
    SpawnLimitReached { max: u32 },
    #[error("parent agent is unavailable ({0:?})")]
    ParentUnavailable(ReasonCode),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthDecision {
    pub allowed: bool,
    pub outcome: Outcome,
    pub reason: ReasonCode,
    pub policy_id: Option<String>,
    pub rule_id: Option<String>,
}

pub struct Authority {
    pub policy: PolicySet,
    pub audit: Arc<dyn AuditLog>,
    pub signing: SigningContext,
    pub replay: Arc<MemoryReplayGuard>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("policies", &self.policy.policies.len())
            .field("issuer", &self.signing.issuer)
            .finish_non_exhaustive()
    }
}

fn lineage<'a>(state: &'a SwarmState, agent: &'a AgentRecord) -> Vec<&'a AgentRecord> {
    let mut out = vec![agent];
    let mut cursor = agent.parent.clone();
    while let Some(parent_id) = cursor {
        let Some(parent) = state.agents.get(&parent_id) else {
            break;
        };
        out.push(parent);
        cursor = parent.parent.clone();
    }
    out.reverse();
    out
}

fn revocation_reason(state: &SwarmState, agent_id: &AgentId) -> Option<ReasonCode> {
    let agent_target = RevocationTarget::Agent(agent_id.to_string());
    let grant_target = RevocationTarget::Grant(format!("runtime:{agent_id}"));
    let tenant_target = RevocationTarget::TrustDomain(state.tenant.to_string());
    if state.revocations.contains(&agent_target) {
        Some(ReasonCode::AgentRevoked)
    } else if state.revocations.contains(&grant_target) {
        Some(ReasonCode::GrantRevoked)
    } else if state.revocations.contains(&tenant_target) {
        Some(ReasonCode::TrustRevoked)
    } else {
        None
    }
}

struct StateRevocations<'a> {
    state: &'a SwarmState,
}

impl RevocationList for StateRevocations<'_> {
    fn is_revoked(
        &self,
        target: &RevocationTarget,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.state.revocations.contains(target))
    }
}

fn proof_body(action: &Capability, resource: &ResourcePattern, value: Option<u64>) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "action": action.to_string(),
        "resource": resource.to_string(),
        "value": value,
    }))
    .unwrap_or_default()
}

impl Authority {
    /// Verify the agent's signed grant chain and a fresh proof of possession
    /// over this exact request, then build the canonical authorization request
    /// from the verified leaf grant.
    fn verified_request(
        &self,
        state: &SwarmState,
        agent_id: &AgentId,
        agent: &AgentRecord,
        action: &Capability,
        resource: &ResourcePattern,
        value: Option<u64>,
    ) -> Result<AuthorizationRequest, ReasonCode> {
        let leaf = agent.grants.last().ok_or(ReasonCode::GrantMissing)?;
        let key = agent.key.as_ref().ok_or(ReasonCode::ProofMissing)?;
        let body = proof_body(action, resource, value);
        let now = Utc::now().timestamp();
        let proof = create_proof(key.pair(), leaf, &self.signing.audience, &body, now, None)
            .map_err(|_| ReasonCode::ProofInvalid)?;
        let revocations = StateRevocations { state };
        let verifier = Verifier {
            trust: &self.signing.trust,
            revocations: &revocations,
            audience: &self.signing.audience,
            clock: Clock {
                now,
                leeway: self.signing.clock_skew_seconds,
            },
        };
        let tokens: Vec<&str> = agent.grants.iter().map(String::as_str).collect();
        let chain = verifier.verify_chain(&tokens)?;
        verifier.verify_proof(
            &chain,
            &proof,
            &body,
            self.replay.as_ref(),
            self.signing.proof_max_age_seconds,
            None,
        )?;
        let request = chain.to_request(
            Uuid::now_v7(),
            Utc::now(),
            action.clone(),
            resource.clone(),
            RequestContext {
                value,
                protocol: "agentrelay-runtime".into(),
                attributes: BTreeMap::new(),
            },
        );
        if request.subject != *agent_id {
            return Err(ReasonCode::BrokenChain);
        }
        Ok(request)
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_decision(
        &self,
        state: &SwarmState,
        agent_id: &AgentId,
        agent: Option<&AgentRecord>,
        action: &Capability,
        resource: &ResourcePattern,
        value: Option<u64>,
        outcome: Outcome,
        reason: ReasonCode,
        policy_id: Option<String>,
        grant_ids: Vec<String>,
        detail: Option<String>,
    ) -> Result<(), agentrelay_audit::AuditError> {
        let mut rec = AuditRecord::new("runtime.authorization");
        rec.decision_id = Some(Uuid::now_v7());
        rec.agent = Some(agent_id.to_string());
        rec.organization = Some(state.tenant.to_string());
        rec.actor = Some(state.actor.clone());
        rec.action = Some(action.to_string());
        rec.resource = Some(resource.to_string());
        rec.value = value;
        rec.decision = Some(outcome);
        rec.reason_codes = vec![reason];
        rec.delegation_depth = agent.map(|a| a.depth as usize);
        rec.policy = policy_id;
        rec.protocol = Some("agentrelay-runtime".into());
        rec.grant_ids = grant_ids;
        rec.chain = agent
            .map(|a| {
                lineage(state, a)
                    .into_iter()
                    .map(|x| x.id.to_string())
                    .collect()
            })
            .unwrap_or_default();
        rec.detail = detail;
        self.audit.append(rec).map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_action(
        &self,
        state: &SwarmState,
        agent_id: &AgentId,
        agent: Option<&AgentRecord>,
        action: &Capability,
        resource: &ResourcePattern,
        value: Option<u64>,
        outcome: Outcome,
        reason: ReasonCode,
        policy_id: Option<String>,
        rule_id: Option<String>,
        grant_ids: Vec<String>,
        detail: Option<String>,
    ) -> AuthDecision {
        let allowed = outcome == Outcome::Allow;
        let merged_detail = match (detail, rule_id.clone()) {
            (Some(mut d), Some(r)) => {
                d.push_str("; rule=");
                d.push_str(&r);
                Some(d)
            }
            (None, Some(r)) => Some(format!("rule={r}")),
            (Some(d), None) => Some(d),
            (None, None) => None,
        };
        if self
            .audit_decision(
                state,
                agent_id,
                agent,
                action,
                resource,
                value,
                outcome,
                reason,
                policy_id.clone(),
                grant_ids,
                merged_detail,
            )
            .is_err()
        {
            return AuthDecision {
                allowed: false,
                outcome: Outcome::Deny,
                reason: ReasonCode::AuditUnavailable,
                policy_id: None,
                rule_id: None,
            };
        }
        AuthDecision {
            allowed,
            outcome,
            reason,
            policy_id,
            rule_id,
        }
    }

    /// Authorize one concrete action at the resource boundary.
    pub fn check_action(
        &self,
        state: &SwarmState,
        agent_id: &AgentId,
        action: &Capability,
        resource: &ResourcePattern,
        value: Option<u64>,
    ) -> AuthDecision {
        let agent = state.agents.get(agent_id);
        let now = Utc::now();
        let deny = |reason, detail: Option<String>| {
            self.finish_action(
                state,
                agent_id,
                agent,
                action,
                resource,
                value,
                Outcome::Deny,
                reason,
                None,
                None,
                Vec::new(),
                detail,
            )
        };

        let Some(agent) = agent else {
            return deny(ReasonCode::InvalidRequest, Some("unknown agent".into()));
        };
        if let Some(reason) = revocation_reason(state, agent_id) {
            return deny(reason, Some("revoked".into()));
        }
        if agent.authority.expires_at <= now {
            return deny(ReasonCode::GrantExpired, None);
        }
        if matches!(
            agent.state,
            AgentState::Terminated | AgentState::Cancelled | AgentState::Failed
        ) {
            return deny(
                ReasonCode::InvalidRequest,
                Some("agent is not active".into()),
            );
        }
        if !action.is_exact() || !resource.is_exact() {
            return deny(ReasonCode::InvalidRequest, Some("non-exact request".into()));
        }

        let request = match self.verified_request(state, agent_id, agent, action, resource, value) {
            Ok(request) => request,
            Err(reason) => return deny(reason, Some("grant verification failed".into())),
        };
        let grant_ids: Vec<String> = request
            .delegation_chain
            .iter()
            .map(|l| l.grant_id.clone())
            .collect();
        let auth = &request.authority;
        if !set_covers(&auth.capabilities, action) {
            return self.finish_action(
                state,
                agent_id,
                Some(agent),
                action,
                resource,
                value,
                Outcome::Deny,
                ReasonCode::CapabilityNotInChain,
                None,
                None,
                grant_ids,
                None,
            );
        }
        if !resources_cover(&auth.resources, resource) {
            return self.finish_action(
                state,
                agent_id,
                Some(agent),
                action,
                resource,
                value,
                Outcome::Deny,
                ReasonCode::ResourceNotInChain,
                None,
                None,
                grant_ids,
                None,
            );
        }
        if auth
            .max_value
            .is_some_and(|max| value.is_none_or(|v| v > max))
        {
            return self.finish_action(
                state,
                agent_id,
                Some(agent),
                action,
                resource,
                value,
                Outcome::Deny,
                ReasonCode::ValueExceedsGrant,
                None,
                None,
                grant_ids,
                None,
            );
        }
        if !self.signing.trust.accepts(&request.organization, action) {
            return self.finish_action(
                state,
                agent_id,
                Some(agent),
                action,
                resource,
                value,
                Outcome::Deny,
                ReasonCode::TrustDomainDenies,
                None,
                None,
                grant_ids,
                None,
            );
        }

        let decision = self.policy.evaluate(&request);
        self.finish_action(
            state,
            agent_id,
            Some(agent),
            action,
            resource,
            value,
            decision.outcome,
            decision.reason,
            decision.policy_id,
            decision.rule_id,
            grant_ids,
            None,
        )
    }

    /// Authorize a spawn request. The parent, not the child, proves possession
    /// of its leaf grant. Policy must permit `agent.spawn` on the swarm's
    /// agent namespace. Limits and attenuation are checked here and again
    /// when the child grant is built.
    pub fn check_spawn(
        &self,
        state: &SwarmState,
        parent_id: &AgentId,
        request: &SpawnRequest,
        limits: &LimitsSpec,
        role_resource: &ResourcePattern,
    ) -> Result<(), SpawnDenied> {
        let parent = state.agents.get(parent_id);
        let now = Utc::now();
        let Ok(spawn_action) = Capability::parse("agent.spawn") else {
            return Err(SpawnDenied::ParentUnavailable(ReasonCode::InvalidRequest));
        };
        let result: Result<(), SpawnDenied> = (|| {
            let Some(parent) = parent else {
                return Err(SpawnDenied::ParentUnavailable(ReasonCode::InvalidRequest));
            };
            if let Some(reason) = revocation_reason(state, parent_id) {
                return Err(SpawnDenied::ParentUnavailable(reason));
            }
            if parent.authority.expires_at <= now {
                return Err(SpawnDenied::ParentUnavailable(ReasonCode::GrantExpired));
            }
            if matches!(
                parent.state,
                AgentState::Terminated | AgentState::Cancelled | AgentState::Failed
            ) {
                return Err(SpawnDenied::ParentUnavailable(ReasonCode::InvalidRequest));
            }
            let active = state
                .agents
                .values()
                .filter(|a| {
                    !matches!(
                        a.state,
                        AgentState::Terminated | AgentState::Cancelled | AgentState::Failed
                    )
                })
                .count();
            if active >= limits.max_agents {
                return Err(SpawnDenied::AgentLimitReached {
                    max: limits.max_agents,
                });
            }
            if parent.depth.saturating_add(1) > limits.max_depth {
                return Err(SpawnDenied::DepthExceeded {
                    max: limits.max_depth,
                });
            }
            if parent.spawned_children >= limits.max_spawns_per_agent {
                return Err(SpawnDenied::SpawnLimitReached {
                    max: limits.max_spawns_per_agent,
                });
            }
            if request.capabilities.is_empty()
                || !is_attenuation(&request.capabilities, &parent.authority.capabilities)
            {
                return Err(SpawnDenied::AuthorityEscalation(
                    ReasonCode::CapabilityEscalation,
                ));
            }
            if request.resources.is_empty()
                || !is_resource_attenuation(&request.resources, &parent.authority.resources)
            {
                return Err(SpawnDenied::AuthorityEscalation(
                    ReasonCode::ResourceEscalation,
                ));
            }
            let value_ok = match (request.max_value, parent.authority.max_value) {
                (Some(child), Some(parent_max)) => child <= parent_max,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => true,
            };
            if !value_ok {
                return Err(SpawnDenied::AuthorityEscalation(
                    ReasonCode::LimitEscalation,
                ));
            }
            if request.budget > parent.authority.budget {
                return Err(SpawnDenied::BudgetExceeded {
                    requested: request.budget,
                    remaining: parent.authority.budget,
                });
            }
            let leaf_token = parent
                .grants
                .last()
                .ok_or(SpawnDenied::ParentUnavailable(ReasonCode::GrantMissing))?;
            let parent_claims = decode_unverified(leaf_token)
                .map_err(|_| SpawnDenied::ParentUnavailable(ReasonCode::MalformedGrant))?;
            if parent_claims.mdd == 0 {
                return Err(SpawnDenied::DepthExceeded {
                    max: limits.max_depth,
                });
            }
            let auth = self
                .verified_request(state, parent_id, parent, &spawn_action, role_resource, None)
                .map_err(SpawnDenied::ParentUnavailable)?;
            let decision = self.policy.evaluate(&auth);
            if decision.outcome != Outcome::Allow {
                return Err(SpawnDenied::Policy(decision.reason));
            }
            Ok(())
        })();

        let grant_ids: Vec<String> = parent
            .and_then(|a| a.grants.last())
            .and_then(|token| decode_unverified(token).ok())
            .map(|claims| vec![claims.jti])
            .unwrap_or_default();
        match &result {
            Ok(()) => {
                if self
                    .audit_decision(
                        state,
                        parent_id,
                        parent,
                        &spawn_action,
                        role_resource,
                        None,
                        Outcome::Allow,
                        ReasonCode::PolicyAllow,
                        Some("spawn".into()),
                        grant_ids,
                        Some(format!("role={}", request.role)),
                    )
                    .is_err()
                {
                    return Err(SpawnDenied::Policy(ReasonCode::AuditUnavailable));
                }
                Ok(())
            }
            Err(denied) => {
                let code = match denied {
                    SpawnDenied::Policy(r) | SpawnDenied::ParentUnavailable(r) => *r,
                    SpawnDenied::AuthorityEscalation(r) => *r,
                    SpawnDenied::BudgetExceeded { .. } => ReasonCode::LimitEscalation,
                    SpawnDenied::AgentLimitReached { .. }
                    | SpawnDenied::DepthExceeded { .. }
                    | SpawnDenied::SpawnLimitReached { .. } => ReasonCode::DelegationDepthPolicy,
                };
                if self
                    .audit_decision(
                        state,
                        parent_id,
                        parent,
                        &spawn_action,
                        role_resource,
                        None,
                        Outcome::Deny,
                        code,
                        None,
                        grant_ids,
                        Some(denied.to_string()),
                    )
                    .is_err()
                {
                    return Err(SpawnDenied::Policy(ReasonCode::AuditUnavailable));
                }
                Err(denied.clone())
            }
        }
    }
}
