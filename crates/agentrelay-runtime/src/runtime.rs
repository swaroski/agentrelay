//! The adaptive swarm runtime slice.
//!
//! `prepare`/`step`/`checkpoint` make every phase boundary durable and
//! observable. `execute` runs one objective end to end: discovery, planned
//! spawning under attenuated authority, collaboration by durable messages,
//! boundary-authorized tool calls, bounded recovery, evaluation and
//! validation-gated learning.

use std::collections::BTreeMap;
use std::sync::Arc;

use agentrelay_audit::AuditLog;
use agentrelay_core::{
    AgentId, Capability, ResourcePattern, RevocationTarget, TrustDomain, resources_cover,
    set_covers,
};
use agentrelay_grant::{
    Actor, Confirmation, DelegationSpec, GrantClaims, Jwk, MemoryReplayGuard, child_claims,
    decode_unverified, sign_grant,
};
use agentrelay_policy::PolicySet;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::authority::{
    AgentAuthority, AgentRecord, AuthDecision, Authority, SpawnDenied, SpawnRequest,
};
use crate::federation::FederationPolicy;
use crate::memory::{
    CandidateState, CaseOutcome, Episode, MemoryStore, ProcedureCandidate, ValidationReport,
};
use crate::planner::{
    AvailableCapability, HarnessVariant, PlanTemplate, PlannedRequirement, Planner, PlannerContext,
};
use crate::registry::{
    CapabilityEntry, CapabilityKind, CapabilityRegistry, DataClass, DiscoveryQuery,
};
use crate::signing::{AgentKey, SigningContext};
use crate::spec::{
    AcceptanceCheck, RequirementSpec, SpecMetadata, SwarmSpec, Topology, UserGrant, ValidationCase,
};
use crate::state::{
    AgentContribution, AgentState, CheckResult, EvaluationResult, EventKind, FailureKind,
    FailureRecord, Finding, Message, MessageType, OperationRecord, OperationStatus, PlanStep,
    RecoveryRecord, RunMetrics, StepStatus, SwarmState, TaskLease, TaskPhase,
};
use crate::tools::{Tool, ToolCall, ToolError, ToolErrorKind};

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("invalid swarm spec: {0}")]
    Spec(String),
    #[error("invalid grant: {0}")]
    Grant(String),
    #[error("grant signing error: {0}")]
    Signing(String),
    #[error("no task has been prepared")]
    NoTask,
    #[error("runtime registry error: {0}")]
    Registry(String),
    #[error("spawn denied: {0}")]
    Spawn(#[from] SpawnDenied),
    #[error("runtime step limit exceeded")]
    StepLimit,
    #[error("message backpressure: mailbox full for {0}")]
    Backpressure(String),
    #[error("message denied: {0}")]
    MessageDenied(String),
    #[error("unsupported checkpoint version {0}")]
    CheckpointVersion(u32),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("HTTP client error: {0}")]
    Http(String),
    #[error("planner error: {0}")]
    Planner(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimDenied {
    #[error("unknown agent {0}")]
    UnknownAgent(AgentId),
    #[error("unknown requirement {0}")]
    UnknownRequirement(String),
    #[error("requirement {requirement} is already claimed by {owner}")]
    AlreadyClaimed { requirement: String, owner: AgentId },
    #[error("agent {0} already holds an active lease")]
    AgentBusy(AgentId),
    #[error("agent is not authorized for this requirement ({0:?})")]
    NotAuthorized(agentrelay_core::ReasonCode),
    #[error("agent is not active")]
    AgentInactive,
}

#[derive(Clone)]
pub struct RuntimeConfig {
    pub tools: Vec<Arc<dyn Tool>>,
    pub policy: PolicySet,
    pub audit: Arc<dyn AuditLog>,
    pub memory: Arc<MemoryStore>,
    pub signing: SigningContext,
    pub federation: FederationPolicy,
    pub validation_cases: Vec<ValidationCase>,
    pub max_mailbox: usize,
}

impl std::fmt::Debug for RuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeConfig")
            .field("tools", &self.tools.len())
            .field("signing", &self.signing)
            .field("federation_enabled", &self.federation.enabled)
            .field("validation_cases", &self.validation_cases.len())
            .field("max_mailbox", &self.max_mailbox)
            .finish_non_exhaustive()
    }
}

impl RuntimeConfig {
    pub fn new(
        policy: PolicySet,
        audit: Arc<dyn AuditLog>,
        memory: Arc<MemoryStore>,
        signing: SigningContext,
    ) -> Self {
        Self {
            tools: Vec::new(),
            policy,
            audit,
            memory,
            signing,
            federation: FederationPolicy::default(),
            validation_cases: Vec::new(),
            max_mailbox: 256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u32,
    pub state: SwarmState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskOutcome {
    pub task_id: Uuid,
    pub swarm_id: Uuid,
    pub passed: bool,
    pub partial: bool,
    pub evaluation: EvaluationResult,
    pub learned: Option<ProcedureCandidate>,
    pub procedure_reused: Option<Uuid>,
    pub result: Value,
}

#[derive(Debug, Clone, Copy)]
struct TrialSummary {
    passed: bool,
    failed_ops: usize,
    cost: u64,
}

pub struct Runtime {
    policy: PolicySet,
    audit: Arc<dyn AuditLog>,
    memory: Arc<MemoryStore>,
    signing: SigningContext,
    replay: Arc<MemoryReplayGuard>,
    federation: FederationPolicy,
    http: reqwest::Client,
    registry: CapabilityRegistry,
    tools: BTreeMap<String, Arc<dyn Tool>>,
    tool_list: Vec<Arc<dyn Tool>>,
    validation_cases: Vec<ValidationCase>,
    max_mailbox: usize,
    /// Used by validation trials to test a candidate before it is deployed.
    procedure_overrides: BTreeMap<Capability, String>,
    state: Option<SwarmState>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("tools", &self.tools.len())
            .field("federation_enabled", &self.federation.enabled)
            .field("phase", &self.state.as_ref().map(|s| s.phase))
            .finish_non_exhaustive()
    }
}

impl Runtime {
    pub fn new(config: RuntimeConfig) -> Result<Self, RuntimeError> {
        config
            .signing
            .trust
            .validate()
            .map_err(RuntimeError::Signing)?;
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_millis(
                config.federation.timeout_ms,
            ))
            .timeout(std::time::Duration::from_millis(
                config.federation.timeout_ms,
            ))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| RuntimeError::Http(e.to_string()))?;
        let mut registry = CapabilityRegistry::default();
        let mut tools = BTreeMap::new();
        let mut tool_list = Vec::new();
        for tool in config.tools {
            let entry = tool.descriptor();
            let id = entry.id.clone();
            registry.insert(entry).map_err(RuntimeError::Registry)?;
            tools.insert(id, tool.clone());
            tool_list.push(tool);
        }
        Ok(Self {
            policy: config.policy,
            audit: config.audit,
            memory: config.memory,
            signing: config.signing,
            replay: Arc::new(MemoryReplayGuard::default()),
            federation: config.federation,
            http,
            registry,
            tools,
            tool_list,
            validation_cases: config.validation_cases,
            max_mailbox: config.max_mailbox.max(1),
            procedure_overrides: BTreeMap::new(),
            state: None,
        })
    }

    /// Fetch an A2A Agent Card over HTTP under the federation egress policy,
    /// then import its advertised skills with the caller-supplied trust
    /// domain and pinned key.
    pub async fn import_agent_card_from_url(
        &mut self,
        url: &str,
        provider_domain: TrustDomain,
        provider_key: Jwk,
        cost: u64,
        reliability: f64,
    ) -> Result<usize, RuntimeError> {
        let card = crate::federation::fetch_agent_card(&self.http, &self.federation, url)
            .await
            .map_err(|e| RuntimeError::Registry(e.to_string()))?;
        self.import_agent_card(&card, provider_domain, provider_key, cost, reliability)
    }

    /// Persist all registered external capability offers.
    pub fn save_external_registry(
        &self,
        store: &crate::persistence::ExternalRegistry,
    ) -> Result<usize, RuntimeError> {
        let mut count = 0;
        for entry in self
            .registry
            .entries()
            .filter(|entry| entry.kind == CapabilityKind::ExternalAgent)
        {
            store.save(entry)?;
            count += 1;
        }
        Ok(count)
    }

    /// Load persisted external capability offers into the registry.
    pub fn load_external_registry(
        &mut self,
        store: &crate::persistence::ExternalRegistry,
    ) -> Result<usize, RuntimeError> {
        let entries = store.list()?;
        let count = entries.len();
        for entry in entries {
            self.register_external(entry)?;
        }
        Ok(count)
    }

    /// Register a discovered external agent offer. Registration only makes
    /// the capability discoverable; each call still requires a matching
    /// federation policy, an authorized signed grant and provider signature.
    pub fn register_external(&mut self, entry: CapabilityEntry) -> Result<(), RuntimeError> {
        if entry.kind != CapabilityKind::ExternalAgent {
            return Err(RuntimeError::Registry(
                "external registration requires kind ExternalAgent".into(),
            ));
        }
        if entry
            .endpoint
            .as_deref()
            .is_none_or(|endpoint| endpoint.trim().is_empty())
        {
            return Err(RuntimeError::Registry(
                "external capability requires an endpoint".into(),
            ));
        }
        if entry.provider_domain.is_none() {
            return Err(RuntimeError::Registry(
                "external capability requires a provider trust domain".into(),
            ));
        }
        if entry.provider_key.is_none() {
            return Err(RuntimeError::Registry(
                "external capability requires a provider verification key".into(),
            ));
        }
        self.registry.insert(entry).map_err(RuntimeError::Registry)
    }

    /// Replace the active policy set. The next authorization check uses the
    /// new policy, including for agents and grants already running.
    pub fn set_policy(&mut self, policy: PolicySet) {
        self.policy = policy;
    }

    /// Export the current task as a filtered training trajectory.
    pub fn export_trajectory(
        &self,
        policy: &crate::trajectory::ExportPolicy,
    ) -> Result<crate::trajectory::TrajectoryExport, crate::trajectory::ExportError> {
        let state = self
            .state
            .as_ref()
            .ok_or_else(|| crate::trajectory::ExportError::Rejected("no prepared task".into()))?;
        crate::trajectory::export_trajectory(state, policy)
    }

    /// Import external capability offers from an A2A Agent Card. The caller
    /// supplies the trusted provider domain and pinned verification key.
    pub fn import_agent_card(
        &mut self,
        card: &Value,
        provider_domain: agentrelay_core::TrustDomain,
        provider_key: agentrelay_grant::Jwk,
        cost: u64,
        reliability: f64,
    ) -> Result<usize, RuntimeError> {
        let entries = crate::federation::entries_from_agent_card(
            card,
            provider_domain,
            provider_key,
            cost,
            reliability,
        )
        .map_err(RuntimeError::Registry)?;
        let count = entries.len();
        for entry in entries {
            self.register_external(entry)?;
        }
        Ok(count)
    }

    pub fn memory(&self) -> &Arc<MemoryStore> {
        &self.memory
    }

    /// Build failure-driven practice items from this tenant's recorded
    /// episodes.
    pub fn curriculum(
        &self,
        tenant: &agentrelay_core::TrustDomain,
        min_failures: usize,
    ) -> Vec<crate::curriculum::CurriculumItem> {
        crate::curriculum::generate_curriculum(tenant, &self.memory.episodes(tenant), min_failures)
    }

    pub fn audit(&self) -> &Arc<dyn AuditLog> {
        &self.audit
    }

    pub fn state(&self) -> Option<&SwarmState> {
        self.state.as_ref()
    }

    pub fn checkpoint(&self) -> Result<Checkpoint, RuntimeError> {
        let state = self.state.clone().ok_or(RuntimeError::NoTask)?;
        Ok(Checkpoint { version: 1, state })
    }

    pub fn from_checkpoint(
        config: RuntimeConfig,
        checkpoint: Checkpoint,
    ) -> Result<Self, RuntimeError> {
        if checkpoint.version != 1 {
            return Err(RuntimeError::CheckpointVersion(checkpoint.version));
        }
        let mut runtime = Self::new(config)?;
        runtime.state = Some(checkpoint.state);
        Ok(runtime)
    }

    pub fn prepare(&mut self, spec: SwarmSpec, grant: UserGrant) -> Result<Uuid, RuntimeError> {
        spec.validate()?;
        let tenant = spec.metadata.tenant.clone();
        if grant.agent.trust_domain() != tenant {
            return Err(RuntimeError::Grant(format!(
                "agent {} does not belong to tenant {tenant}",
                grant.agent
            )));
        }
        let now = Utc::now();
        let expires_at = grant
            .expires_at
            .unwrap_or_else(|| now + Duration::seconds(900));
        if expires_at <= now {
            return Err(RuntimeError::Grant("grant is already expired".into()));
        }
        if grant.budget == 0 {
            return Err(RuntimeError::Grant(
                "grant budget must be greater than 0".into(),
            ));
        }
        let Some(domain) = self.signing.trust.domain(&tenant).cloned() else {
            return Err(RuntimeError::Signing(format!(
                "no trust domain configured for tenant {tenant}"
            )));
        };
        if domain.issuer != self.signing.issuer {
            return Err(RuntimeError::Signing(
                "signing issuer does not match the trust domain issuer".into(),
            ));
        }
        let now_ts = now.timestamp();
        let exp = expires_at
            .timestamp()
            .min(now_ts.saturating_add(domain.max_grant_ttl_seconds));
        if exp <= now_ts {
            return Err(RuntimeError::Grant(
                "grant lifetime is empty after the trust-domain cap".into(),
            ));
        }
        let effective_expiry = DateTime::from_timestamp(exp, 0).unwrap_or(expires_at);
        let root_agent: AgentId = grant.agent.clone();
        let root_key = AgentKey::generate();
        let root_claims = GrantClaims {
            jti: Uuid::now_v7().to_string(),
            iss: self.signing.issuer.clone(),
            sub: root_agent.clone(),
            act: Some(Actor {
                sub: grant.actor.clone(),
            }),
            org: tenant.clone(),
            aud: vec![self.signing.audience.clone()],
            cap: grant.capabilities.clone(),
            res: grant.resources.clone(),
            dcap: grant.capabilities.clone(),
            purpose: None,
            iat: now_ts,
            nbf: now_ts,
            exp,
            mdd: spec.limits.max_depth,
            prt: None,
            max_value: grant.max_value,
            cnf: Confirmation {
                jwk: root_key.public_jwk(),
            },
        };
        let root_token = sign_grant(&root_claims, &self.signing.issuer_key)
            .map_err(|e| RuntimeError::Signing(e.to_string()))?;
        let root_record = AgentRecord {
            id: root_agent.clone(),
            tenant: tenant.clone(),
            parent: None,
            depth: 0,
            role: "orchestrator".into(),
            instructions: "Coordinate the objective. Propose work; security policy and delegated authority are enforced by the runtime.".into(),
            state: AgentState::Ready,
            authority: AgentAuthority {
                capabilities: grant.capabilities,
                resources: grant.resources,
                max_value: grant.max_value,
                budget: grant.budget,
                expires_at: effective_expiry,
            },
            spent: 0,
            spawned_children: 0,
            ephemeral: false,
            created_at: now,
            grants: vec![root_token],
            key: Some(root_key),
        };
        let mut agents = BTreeMap::new();
        agents.insert(root_agent.clone(), root_record);
        let mut state = SwarmState {
            swarm_id: Uuid::now_v7(),
            task_id: Uuid::now_v7(),
            tenant,
            actor: grant.actor,
            objective: spec.objective.clone(),
            spec,
            phase: TaskPhase::Discover,
            root: root_agent.clone(),
            total_budget: grant.budget,
            spent: 0,
            agents,
            messages: Vec::new(),
            operations: Vec::new(),
            findings: Vec::new(),
            plan: Vec::new(),
            leases: Vec::new(),
            next_fencing_token: 0,
            recoveries: Vec::new(),
            failures: Vec::new(),
            evaluation: None,
            learned: None,
            procedure_reused: None,
            procedures_reused: 0,
            revocations: Vec::new(),
            events: Vec::new(),
            seq: 0,
            next_agent_seq: 0,
            created_at: now,
            updated_at: now,
        };
        let objective_detail = format!("objective={}", state.objective);
        push_event(
            &mut state,
            EventKind::TaskStarted,
            Some(root_agent),
            objective_detail,
        );
        let swarm_id = state.swarm_id;
        self.state = Some(state);
        Ok(swarm_id)
    }

    /// Ask a planner to turn an objective into requirements, then validate
    /// the result into a `SwarmSpec`. Nothing produced here can widen the
    /// originating grant; execution still runs discovery, spawning and
    /// authorization unchanged.
    pub async fn plan(
        &self,
        planner: &dyn Planner,
        template: PlanTemplate,
        grant: &UserGrant,
    ) -> Result<SwarmSpec, RuntimeError> {
        self.plan_with_variant(planner, template, grant, &HarnessVariant::default())
            .await
    }

    /// Like `plan`, with a harness variant overriding the system prompt or
    /// capability descriptions seen by the planner.
    pub async fn plan_with_variant(
        &self,
        planner: &dyn Planner,
        template: PlanTemplate,
        grant: &UserGrant,
        variant: &HarnessVariant,
    ) -> Result<SwarmSpec, RuntimeError> {
        let mut catalog: Vec<AvailableCapability> = self
            .registry
            .entries()
            .filter(|entry| entry.available && entry.visible_to(&template.tenant))
            .map(|entry| AvailableCapability {
                capability: entry.capability.clone(),
                description: entry.description.clone(),
                required_inputs: entry.required_inputs.clone(),
                cost: entry.cost,
            })
            .collect();
        catalog.sort_by(|a, b| {
            a.capability
                .cmp(&b.capability)
                .then_with(|| a.cost.cmp(&b.cost))
        });
        catalog.dedup_by(|a, b| a.capability == b.capability);
        let max_requirements = template.limits.max_agents.saturating_sub(1).max(1);
        let mut context = PlannerContext {
            objective: template.objective.clone(),
            tenant: template.tenant.clone(),
            allowed_capabilities: grant.capabilities.clone(),
            allowed_resources: grant.resources.clone(),
            available_capabilities: catalog,
            max_requirements,
            system_prompt: None,
        };
        variant.apply(&mut context);
        let planned = planner
            .plan(&context)
            .await
            .map_err(|e| RuntimeError::Planner(e.to_string()))?;
        if planned.requirements.is_empty() {
            return Err(RuntimeError::Spec(
                "planner returned no requirements".into(),
            ));
        }
        if planned.requirements.len() > max_requirements {
            return Err(RuntimeError::Spec(format!(
                "planner returned {} requirements; limit is {max_requirements}",
                planned.requirements.len()
            )));
        }
        let mut requirements = Vec::with_capacity(planned.requirements.len());
        for PlannedRequirement {
            name,
            capability,
            resource,
            input,
            include_previous_findings,
            value,
        } in planned.requirements
        {
            let capability = Capability::parse(&capability)
                .map_err(|e| RuntimeError::Spec(format!("planned capability invalid: {e}")))?;
            if !capability.is_exact() {
                return Err(RuntimeError::Spec(
                    "planned capability must be exact".into(),
                ));
            }
            let resource = ResourcePattern::parse(&resource)
                .map_err(|e| RuntimeError::Spec(format!("planned resource invalid: {e}")))?;
            if !resource.is_exact() {
                return Err(RuntimeError::Spec("planned resource must be exact".into()));
            }
            requirements.push(RequirementSpec {
                name,
                capability,
                resource,
                input,
                include_previous_findings,
                value,
            });
        }
        let spec = SwarmSpec {
            api_version: agentrelay_core::API_VERSION.to_string(),
            kind: "SwarmSpec".into(),
            metadata: SpecMetadata {
                name: template.name,
                tenant: template.tenant,
            },
            objective: template.objective,
            acceptance: if planned.acceptance.is_empty() {
                template.acceptance
            } else {
                planned.acceptance
            },
            checks: template.checks,
            topology: template.topology,
            requirements,
            limits: template.limits,
            learning: template.learning,
        };
        spec.validate()?;
        Ok(spec)
    }

    pub async fn execute(
        &mut self,
        spec: SwarmSpec,
        grant: UserGrant,
    ) -> Result<TaskOutcome, RuntimeError> {
        self.prepare(spec, grant)?;
        self.run_current().await
    }

    pub async fn run_current(&mut self) -> Result<TaskOutcome, RuntimeError> {
        if self.state.is_none() {
            return Err(RuntimeError::NoTask);
        }
        let mut steps = 0usize;
        loop {
            steps += 1;
            if steps > 10_000 {
                return Err(RuntimeError::StepLimit);
            }
            let more = self.step().await?;
            if !more {
                break;
            }
        }
        self.outcome().ok_or(RuntimeError::NoTask)
    }

    pub fn outcome(&self) -> Option<TaskOutcome> {
        let state = self.state.as_ref()?;
        let evaluation = state.evaluation.clone()?;
        Some(TaskOutcome {
            task_id: state.task_id,
            swarm_id: state.swarm_id,
            passed: evaluation.passed,
            partial: state.phase == TaskPhase::Partial,
            learned: state.learned.clone(),
            procedure_reused: state.procedure_reused,
            result: evaluation.result.clone(),
            evaluation,
        })
    }

    /// Advance one durable transition. Returns `true` while the task is still
    /// active and `false` once it reaches a terminal phase.
    pub async fn step(&mut self) -> Result<bool, RuntimeError> {
        let Some(mut state) = self.state.take() else {
            return Err(RuntimeError::NoTask);
        };
        state.updated_at = Utc::now();
        if state.phase.is_terminal() {
            self.state = Some(state);
            return Ok(false);
        }
        let result = self.advance(&mut state).await;
        let more = !state.phase.is_terminal();
        self.state = Some(state);
        result.map(|_| more)
    }

    async fn advance(&self, state: &mut SwarmState) -> Result<(), RuntimeError> {
        match state.phase {
            TaskPhase::Discover => self.phase_discover(state),
            TaskPhase::Spawn => self.phase_spawn(state),
            TaskPhase::Execute => self.phase_execute(state).await,
            TaskPhase::Evaluate => self.phase_evaluate(state),
            TaskPhase::Learn => self.phase_learn(state).await,
            TaskPhase::Completed | TaskPhase::Partial | TaskPhase::Failed => Ok(()),
        }
    }

    fn authority(&self) -> Authority {
        Authority {
            policy: self.policy.clone(),
            audit: self.audit.clone(),
            signing: self.signing.clone(),
            replay: self.replay.clone(),
        }
    }

    /// Public resource-boundary check for adapters and tests.
    pub fn authorize_action(
        &self,
        agent: &AgentId,
        action: &Capability,
        resource: &ResourcePattern,
        value: Option<u64>,
    ) -> Result<AuthDecision, RuntimeError> {
        let state = self.state.as_ref().ok_or(RuntimeError::NoTask)?;
        Ok(self
            .authority()
            .check_action(state, agent, action, resource, value))
    }

    pub fn revoke(&mut self, target: RevocationTarget) -> Result<(), RuntimeError> {
        let state = self.state.as_mut().ok_or(RuntimeError::NoTask)?;
        if !state.revocations.contains(&target) {
            state.revocations.push(target);
        }
        Ok(())
    }

    /// Request a spawn directly, enforcing the same checks as the planner.
    pub fn request_spawn(
        &mut self,
        parent: &AgentId,
        request: SpawnRequest,
    ) -> Result<AgentId, RuntimeError> {
        let Some(mut state) = self.state.take() else {
            return Err(RuntimeError::NoTask);
        };
        let result = self
            .spawn_agent_inner(&mut state, parent, request)
            .map_err(RuntimeError::from);
        self.state = Some(state);
        result
    }

    /// Claim an open requirement for an agent. Leases are exclusive and
    /// carry a monotonic fencing token; the execution boundary rejects a
    /// stale or foreign token in peer mode.
    pub fn request_claim(
        &mut self,
        agent: &AgentId,
        requirement_name: &str,
    ) -> Result<u64, ClaimDenied> {
        let Some(mut state) = self.state.take() else {
            return Err(ClaimDenied::UnknownAgent(agent.clone()));
        };
        let result = match state
            .spec
            .requirements
            .iter()
            .find(|r| r.name == requirement_name)
            .cloned()
        {
            Some(requirement) => claim_inner(&mut state, agent, &requirement),
            None => Err(ClaimDenied::UnknownRequirement(requirement_name.to_owned())),
        };
        self.state = Some(state);
        result
    }

    fn phase_discover(&self, state: &mut SwarmState) -> Result<(), RuntimeError> {
        let requirements = state.spec.requirements.clone();
        for requirement in requirements {
            let query = DiscoveryQuery {
                tenant: state.tenant.clone(),
                capability: requirement.capability.clone(),
                text: format!("{} {}", requirement.name, state.objective),
                max_cost: None,
                min_reliability: None,
                protocol: None,
            };
            let found = self.registry.discover(&query);
            let override_tool = self
                .procedure_overrides
                .get(&requirement.capability)
                .cloned();
            let memory_proc = self
                .memory
                .find_deployed_procedure(&state.tenant, &requirement.capability);
            let preferred = match (override_tool, memory_proc) {
                (Some(tool_id), _) => Some((tool_id, None)),
                (None, Some(proc)) => Some((proc.preferred_tool_id, Some(proc.id))),
                (None, None) => None,
            };
            let chosen = preferred.and_then(|(tool_id, proc_id)| {
                self.registry
                    .get(&tool_id)
                    .filter(|e| {
                        e.available
                            && e.visible_to(&state.tenant)
                            && e.capability.covers(&requirement.capability)
                    })
                    .map(|e| (e.clone(), proc_id))
            });
            let (entry, applied_proc) = match chosen {
                Some((entry, proc_id)) => (Some(entry), proc_id),
                None => (found.first().map(|d| d.entry.clone()), None),
            };
            match entry {
                Some(entry) => {
                    if let Some(proc_id) = applied_proc {
                        if state.procedure_reused.is_none() {
                            state.procedure_reused = Some(proc_id);
                        }
                        state.procedures_reused += 1;
                        push_event(
                            state,
                            EventKind::ProcedureApplied,
                            None,
                            format!(
                                "requirement={}; procedure={}; tool={}",
                                requirement.name, proc_id, entry.id
                            ),
                        );
                    }
                    push_event(
                        state,
                        EventKind::CapabilityDiscovered,
                        None,
                        format!(
                            "requirement={}; capability={}; candidates={}; chosen={}",
                            requirement.name,
                            requirement.capability,
                            found.len(),
                            entry.id
                        ),
                    );
                    state.plan.push(PlanStep {
                        requirement: requirement.clone(),
                        status: StepStatus::Assigned,
                        agent: None,
                        lease_token: None,
                        tool_id: Some(entry.id.clone()),
                        attempts: 0,
                        tried_tools: vec![entry.id],
                        finding_id: None,
                        assignment_message_id: None,
                    });
                }
                None => {
                    state.failures.push(FailureRecord {
                        requirement: Some(requirement.name.clone()),
                        agent: Some(state.root.clone()),
                        kind: FailureKind::MissingCapability,
                        detail: format!("no available provider for {}", requirement.capability),
                        timestamp: Utc::now(),
                    });
                    push_event(
                        state,
                        EventKind::CapabilityDiscovered,
                        None,
                        format!(
                            "requirement={}; capability={}; candidates=0",
                            requirement.name, requirement.capability
                        ),
                    );
                    state.plan.push(PlanStep {
                        requirement: requirement.clone(),
                        status: StepStatus::Failed,
                        agent: None,
                        lease_token: None,
                        tool_id: None,
                        attempts: 0,
                        tried_tools: Vec::new(),
                        finding_id: None,
                        assignment_message_id: None,
                    });
                }
            }
        }
        state.phase = TaskPhase::Spawn;
        Ok(())
    }

    fn phase_spawn(&self, state: &mut SwarmState) -> Result<(), RuntimeError> {
        if state.spec.topology == Topology::Single {
            let root = state.root.clone();
            for step in state.plan.iter_mut() {
                if step.status == StepStatus::Assigned {
                    step.agent = Some(root.clone());
                }
            }
            if let Some(agent) = state.agents.get_mut(&root) {
                agent.state = AgentState::Running;
            }
            state.phase = TaskPhase::Execute;
            return Ok(());
        }
        if state.spec.topology == Topology::Peer {
            return self.phase_spawn_peer(state);
        }
        let root = state.root.clone();
        let plan_len = state.plan.len();
        for idx in 0..plan_len {
            if state.plan[idx].status != StepStatus::Assigned {
                continue;
            }
            let requirement = state.plan[idx].requirement.clone();
            let role = slug(&requirement.name);

            let reusable = state
                .agents
                .iter()
                .find(|(id, agent)| {
                    **id != state.root
                        && agent.role == role
                        && !matches!(
                            agent.state,
                            AgentState::Terminated | AgentState::Cancelled | AgentState::Failed
                        )
                        && set_covers(&agent.authority.capabilities, &requirement.capability)
                        && resources_cover(&agent.authority.resources, &requirement.resource)
                })
                .map(|(id, _)| id.clone());

            if let Some(agent_id) = reusable {
                let msg_id = send_message(
                    state,
                    self.max_mailbox,
                    &root,
                    &agent_id,
                    MessageType::TaskAssignment,
                    json!({
                        "requirement": requirement.name,
                        "capability": requirement.capability.to_string(),
                        "resource": requirement.resource.to_string(),
                    }),
                    state.task_id,
                    None,
                    Some(format!("assign:{idx}")),
                )?;
                state.plan[idx].agent = Some(agent_id.clone());
                state.plan[idx].assignment_message_id = Some(msg_id);
                push_event(
                    state,
                    EventKind::AgentReused,
                    Some(agent_id),
                    format!("requirement={}", requirement.name),
                );
                continue;
            }

            let Some(parent) = state.agents.get(&root).cloned() else {
                return Err(RuntimeError::Registry("root agent missing".into()));
            };
            let share = (state.total_budget / state.spec.limits.max_agents.max(1) as u64).max(1);
            let child_budget = share.min(parent.authority.budget);
            let spawn_request = SpawnRequest {
                role: role.clone(),
                capabilities: vec![requirement.capability.clone()],
                resources: vec![requirement.resource.clone()],
                max_value: requirement.value.or(parent.authority.max_value),
                budget: child_budget,
                instructions: format!(
                    "Act as the {role} specialist for objective: {}. Use capability {}. Generated instructions cannot override security policy or delegated authority.",
                    state.objective, requirement.capability
                ),
            };
            match self.spawn_agent_inner(state, &root, spawn_request) {
                Ok(child) => {
                    let msg_id = send_message(
                        state,
                        self.max_mailbox,
                        &root,
                        &child,
                        MessageType::TaskAssignment,
                        json!({
                            "requirement": requirement.name,
                            "capability": requirement.capability.to_string(),
                            "resource": requirement.resource.to_string(),
                        }),
                        state.task_id,
                        None,
                        Some(format!("assign:{idx}")),
                    )?;
                    state.plan[idx].agent = Some(child);
                    state.plan[idx].assignment_message_id = Some(msg_id);
                }
                Err(denied) => {
                    state.plan[idx].status = StepStatus::Failed;
                    state.failures.push(FailureRecord {
                        requirement: Some(requirement.name.clone()),
                        agent: Some(root.clone()),
                        kind: FailureKind::SpawnDenied,
                        detail: denied.to_string(),
                        timestamp: Utc::now(),
                    });
                    push_event(
                        state,
                        EventKind::SpawnDenied,
                        Some(root.clone()),
                        format!("requirement={}; {denied}", requirement.name),
                    );
                }
            }
        }
        if let Some(root_agent) = state.agents.get_mut(&root) {
            root_agent.state = AgentState::Sleeping;
        }
        state.phase = TaskPhase::Execute;
        Ok(())
    }

    fn phase_spawn_peer(&self, state: &mut SwarmState) -> Result<(), RuntimeError> {
        let root = state.root.clone();
        let open: Vec<RequirementSpec> = state
            .plan
            .iter()
            .filter(|s| s.status == StepStatus::Assigned)
            .map(|s| s.requirement.clone())
            .collect();
        if open.is_empty() {
            state.phase = TaskPhase::Execute;
            return Ok(());
        }
        let mut caps = std::collections::BTreeSet::new();
        let mut resources = std::collections::BTreeSet::new();
        for requirement in &open {
            caps.insert(requirement.capability.clone());
            resources.insert(requirement.resource.clone());
        }
        let capabilities: Vec<Capability> = caps.into_iter().collect();
        let resources: Vec<ResourcePattern> = resources.into_iter().collect();
        let workers = open.len();
        for n in 0..workers {
            let Some(parent) = state.agents.get(&root).cloned() else {
                return Err(RuntimeError::Registry("root agent missing".into()));
            };
            let share = (state.total_budget / state.spec.limits.max_agents.max(1) as u64).max(1);
            let child_budget = share.min(parent.authority.budget);
            let spawn_request = SpawnRequest {
                role: "peer".into(),
                capabilities: capabilities.clone(),
                resources: resources.clone(),
                max_value: parent.authority.max_value,
                budget: child_budget,
                instructions: format!(
                    "You are peer {n} for objective: {}. Claim one open requirement from the shared task board, complete it, and broadcast your finding to the other peers. Generated instructions cannot override security policy or delegated authority.",
                    state.objective
                ),
            };
            match self.spawn_agent_inner(state, &root, spawn_request) {
                Ok(worker) => {
                    let board = json!({
                        "requirements": open.iter().map(|r| json!({
                            "name": r.name,
                            "capability": r.capability.to_string(),
                            "resource": r.resource.to_string(),
                        })).collect::<Vec<_>>(),
                        "note": "claim one open requirement"
                    });
                    send_message(
                        state,
                        self.max_mailbox,
                        &root,
                        &worker,
                        MessageType::TaskBoard,
                        board,
                        state.task_id,
                        None,
                        Some(format!("board:{}:{worker}", state.task_id)),
                    )?;
                }
                Err(denied) => {
                    state.failures.push(FailureRecord {
                        requirement: None,
                        agent: Some(root.clone()),
                        kind: FailureKind::SpawnDenied,
                        detail: denied.to_string(),
                        timestamp: Utc::now(),
                    });
                    push_event(
                        state,
                        EventKind::SpawnDenied,
                        Some(root.clone()),
                        format!("peer={n}; {denied}"),
                    );
                }
            }
        }
        if let Some(root_agent) = state.agents.get_mut(&root) {
            root_agent.state = AgentState::Sleeping;
        }
        state.phase = TaskPhase::Execute;
        Ok(())
    }

    fn spawn_agent_inner(
        &self,
        state: &mut SwarmState,
        parent_id: &AgentId,
        request: SpawnRequest,
    ) -> Result<AgentId, SpawnDenied> {
        let role = slug(&request.role);
        let role_resource =
            ResourcePattern::parse(&format!("swarm://{}/agents/{role}", state.tenant)).map_err(
                |_| SpawnDenied::ParentUnavailable(agentrelay_core::ReasonCode::InvalidRequest),
            )?;
        self.authority().check_spawn(
            state,
            parent_id,
            &request,
            &state.spec.limits,
            &role_resource,
        )?;
        let parent = state
            .agents
            .get(parent_id)
            .cloned()
            .ok_or(SpawnDenied::ParentUnavailable(
                agentrelay_core::ReasonCode::InvalidRequest,
            ))?;

        let agent_id;
        loop {
            state.next_agent_seq += 1;
            let candidate = format!(
                "spiffe://{}/agents/{role}-{}",
                state.tenant, state.next_agent_seq
            );
            if let Ok(id) = AgentId::parse(&candidate)
                && !state.agents.contains_key(&id)
            {
                agent_id = id;
                break;
            }
        }

        let parent_key = parent.key.as_ref().ok_or(SpawnDenied::ParentUnavailable(
            agentrelay_core::ReasonCode::ProofMissing,
        ))?;
        let parent_token = parent.grants.last().ok_or(SpawnDenied::ParentUnavailable(
            agentrelay_core::ReasonCode::GrantMissing,
        ))?;
        let parent_claims = decode_unverified(parent_token).map_err(|_| {
            SpawnDenied::ParentUnavailable(agentrelay_core::ReasonCode::MalformedGrant)
        })?;
        let child_key = AgentKey::generate();
        let child_spec = DelegationSpec {
            sub: agent_id.clone(),
            holder: child_key.public_jwk(),
            cap: request.capabilities.clone(),
            res: Some(request.resources.clone()),
            dcap: request.capabilities.clone(),
            mdd: parent_claims.mdd.saturating_sub(1),
            ttl_seconds: 600,
            aud: None,
            max_value: request.max_value,
        };
        let claims = child_claims(
            &parent_claims,
            parent_token,
            child_spec,
            Utc::now().timestamp(),
        )
        .map_err(|code| match code {
            agentrelay_core::ReasonCode::DelegationDepthExceeded => SpawnDenied::DepthExceeded {
                max: state.spec.limits.max_depth,
            },
            agentrelay_core::ReasonCode::CapabilityEscalation
            | agentrelay_core::ReasonCode::ResourceEscalation
            | agentrelay_core::ReasonCode::LimitEscalation
            | agentrelay_core::ReasonCode::LifetimeEscalation
            | agentrelay_core::ReasonCode::ContextEscalation => {
                SpawnDenied::AuthorityEscalation(code)
            }
            other => SpawnDenied::ParentUnavailable(other),
        })?;
        let child_token = sign_grant(&claims, parent_key.pair()).map_err(|_| {
            SpawnDenied::ParentUnavailable(agentrelay_core::ReasonCode::InvalidSignature)
        })?;
        let mut grants = parent.grants.clone();
        grants.push(child_token);
        let child_expiry =
            DateTime::from_timestamp(claims.exp, 0).unwrap_or(parent.authority.expires_at);

        if let Some(parent_mut) = state.agents.get_mut(parent_id) {
            parent_mut.authority.budget =
                parent_mut.authority.budget.saturating_sub(request.budget);
            parent_mut.spawned_children += 1;
        }
        let record = AgentRecord {
            id: agent_id.clone(),
            tenant: state.tenant.clone(),
            parent: Some(parent_id.clone()),
            depth: parent.depth.saturating_add(1),
            role: role.clone(),
            instructions: request.instructions,
            state: AgentState::WaitingForMessage,
            authority: AgentAuthority {
                capabilities: request.capabilities,
                resources: request.resources,
                max_value: request.max_value,
                budget: request.budget,
                expires_at: child_expiry,
            },
            spent: 0,
            spawned_children: 0,
            ephemeral: true,
            created_at: Utc::now(),
            grants,
            key: Some(child_key),
        };
        state.agents.insert(agent_id.clone(), record);
        push_event(
            state,
            EventKind::AgentSpawned,
            Some(agent_id.clone()),
            format!("parent={parent_id}; role={role}; budget={}", request.budget),
        );
        Ok(agent_id)
    }

    async fn phase_execute(&self, state: &mut SwarmState) -> Result<(), RuntimeError> {
        let Some(idx) = state.plan.iter().position(|s| {
            matches!(
                s.status,
                StepStatus::Pending | StepStatus::Assigned | StepStatus::Running
            )
        }) else {
            state.phase = TaskPhase::Evaluate;
            return Ok(());
        };
        let requirement = state.plan[idx].requirement.clone();
        if state.spec.topology == Topology::Peer && state.plan[idx].agent.is_none() {
            let mut candidates: Vec<AgentId> = state
                .agents
                .values()
                .filter(|a| {
                    a.id != state.root
                        && !matches!(
                            a.state,
                            AgentState::Terminated | AgentState::Cancelled | AgentState::Failed
                        )
                        && set_covers(&a.authority.capabilities, &requirement.capability)
                        && resources_cover(&a.authority.resources, &requirement.resource)
                })
                .map(|a| a.id.clone())
                .collect();
            candidates.sort_by_key(|id| (lease_count(state, id), id.clone()));
            let mut claimed = None;
            for candidate in candidates {
                if let Ok(token) = claim_inner(state, &candidate, &requirement) {
                    claimed = Some((candidate, token));
                    break;
                }
            }
            match claimed {
                Some((agent, token)) => {
                    state.plan[idx].agent = Some(agent.clone());
                    state.plan[idx].lease_token = Some(token);
                    state.plan[idx].status = StepStatus::Assigned;
                    if let Some(record) = state.agents.get_mut(&agent) {
                        record.state = AgentState::Running;
                    }
                    return Ok(());
                }
                None => {
                    state.plan[idx].status = StepStatus::Failed;
                    state.failures.push(FailureRecord {
                        requirement: Some(requirement.name.clone()),
                        agent: None,
                        kind: FailureKind::ClaimInvalid,
                        detail: "no idle authorized peer available".into(),
                        timestamp: Utc::now(),
                    });
                    push_event(
                        state,
                        EventKind::ClaimDenied,
                        None,
                        format!("requirement={}; no eligible peer", requirement.name),
                    );
                    return Ok(());
                }
            }
        }
        let Some(agent_id) = state.plan[idx].agent.clone() else {
            state.plan[idx].status = StepStatus::Failed;
            state.failures.push(FailureRecord {
                requirement: Some(requirement.name.clone()),
                agent: None,
                kind: FailureKind::SpawnDenied,
                detail: "no agent assigned".into(),
                timestamp: Utc::now(),
            });
            return Ok(());
        };
        let Some(tool_id) = state.plan[idx].tool_id.clone() else {
            state.plan[idx].status = StepStatus::Failed;
            state.failures.push(FailureRecord {
                requirement: Some(requirement.name.clone()),
                agent: Some(agent_id),
                kind: FailureKind::MissingCapability,
                detail: "no provider selected".into(),
                timestamp: Utc::now(),
            });
            return Ok(());
        };
        let attempt = state.plan[idx].attempts;

        if state.spec.topology == Topology::Peer {
            let now = Utc::now();
            let token = state.plan[idx].lease_token;
            let valid = token.is_some()
                && state.leases.iter().any(|lease| {
                    lease.requirement == requirement.name
                        && lease.agent == agent_id
                        && Some(lease.fencing_token) == token
                        && !lease.released
                        && lease.expires_at > now
                });
            if !valid {
                state.plan[idx].status = StepStatus::Failed;
                state.failures.push(FailureRecord {
                    requirement: Some(requirement.name.clone()),
                    agent: Some(agent_id.clone()),
                    kind: FailureKind::ClaimInvalid,
                    detail: "lease missing, expired or owned by another agent".into(),
                    timestamp: now,
                });
                push_event(
                    state,
                    EventKind::ClaimDenied,
                    Some(agent_id.clone()),
                    format!("requirement={}; lease invalid", requirement.name),
                );
                return Ok(());
            }
        }

        let existing = state
            .operations
            .iter()
            .position(|o| o.step_index == idx && o.attempt == attempt);
        let op_index = match existing {
            Some(pos) => {
                if state.operations[pos].status == OperationStatus::Completed {
                    state.plan[idx].status = StepStatus::Succeeded;
                    return Ok(());
                }
                pos
            }
            None => {
                let input = build_input(state, idx, &requirement);
                let op = OperationRecord {
                    op_id: format!("{}:{}:{}", state.task_id, idx, attempt),
                    idempotency_key: format!(
                        "agentrelay-runtime:{}:{}:{}",
                        state.task_id, idx, attempt
                    ),
                    step_index: idx,
                    attempt,
                    agent: agent_id.clone(),
                    tool_id: tool_id.clone(),
                    capability: requirement.capability.clone(),
                    resource: requirement.resource.clone(),
                    value: requirement.value,
                    input,
                    status: OperationStatus::Pending,
                    cost: 0,
                    result: None,
                    error: None,
                };
                state.operations.push(op);
                state.operations.len() - 1
            }
        };
        let (op_id, idempotency_key, op_status, input, op_tool_id) = {
            let op = &state.operations[op_index];
            (
                op.op_id.clone(),
                op.idempotency_key.clone(),
                op.status,
                op.input.clone(),
                op.tool_id.clone(),
            )
        };
        if op_status == OperationStatus::Failed {
            state.plan[idx].status = StepStatus::Failed;
            release_lease(state, &requirement.name);
            return Ok(());
        }

        let auth = self.authority().check_action(
            state,
            &agent_id,
            &requirement.capability,
            &requirement.resource,
            requirement.value,
        );
        if !auth.allowed {
            {
                let op = &mut state.operations[op_index];
                op.status = OperationStatus::Failed;
                op.error = Some(format!("authorization denied: {:?}", auth.reason));
            }
            state.plan[idx].status = StepStatus::Failed;
            state.failures.push(FailureRecord {
                requirement: Some(requirement.name.clone()),
                agent: Some(agent_id.clone()),
                kind: FailureKind::Authorization,
                detail: format!("{:?} ({})", auth.reason, auth.reason.code()),
                timestamp: Utc::now(),
            });
            push_event(
                state,
                EventKind::AuthorizationDenied,
                Some(agent_id.clone()),
                format!("requirement={}; reason={:?}", requirement.name, auth.reason),
            );
            release_lease(state, &requirement.name);
            if let Some(agent) = state.agents.get_mut(&agent_id) {
                agent.state = AgentState::Sleeping;
            }
            return Ok(());
        }

        if op_status == OperationStatus::Pending {
            let cost = self.registry.get(&op_tool_id).map_or(0, |e| e.cost);
            let budget_ok = match state.agents.get(&agent_id) {
                Some(agent) => {
                    agent.spent.saturating_add(cost) <= agent.authority.budget
                        && state.spent.saturating_add(cost) <= state.total_budget
                }
                None => false,
            };
            if !budget_ok {
                {
                    let op = &mut state.operations[op_index];
                    op.status = OperationStatus::Failed;
                    op.error = Some("budget exceeded".into());
                }
                state.plan[idx].status = StepStatus::Failed;
                state.failures.push(FailureRecord {
                    requirement: Some(requirement.name.clone()),
                    agent: Some(agent_id.clone()),
                    kind: FailureKind::BudgetExceeded,
                    detail: format!("cost {cost}"),
                    timestamp: Utc::now(),
                });
                push_event(
                    state,
                    EventKind::ToolFailed,
                    Some(agent_id.clone()),
                    format!("requirement={}; budget exceeded", requirement.name),
                );
                release_lease(state, &requirement.name);
                if let Some(agent) = state.agents.get_mut(&agent_id) {
                    agent.state = AgentState::Sleeping;
                }
                return Ok(());
            }
            if let Some(agent) = state.agents.get_mut(&agent_id) {
                agent.spent = agent.spent.saturating_add(cost);
                agent.state = AgentState::WaitingForTool;
            }
            state.spent = state.spent.saturating_add(cost);
            {
                let op = &mut state.operations[op_index];
                op.cost = cost;
                op.status = OperationStatus::Started;
            }
            push_event(
                state,
                EventKind::ToolStarted,
                Some(agent_id.clone()),
                format!(
                    "tool={op_tool_id}; capability={}; op={op_id}",
                    requirement.capability
                ),
            );
        } else if let Some(agent) = state.agents.get_mut(&agent_id) {
            // Re-authorized resumed operation; cost was already accounted.
            agent.state = AgentState::WaitingForTool;
        }

        let call = ToolCall {
            op_id,
            idempotency_key,
            capability: requirement.capability.clone(),
            resource: requirement.resource.clone(),
            value: requirement.value,
            input,
            caller: agent_id.clone(),
            tenant: state.tenant.clone(),
            task_id: state.task_id,
        };
        let result = match self.tools.get(&op_tool_id).cloned() {
            Some(tool) => tool.invoke(call).await,
            None => match self.registry.get(&op_tool_id).cloned() {
                Some(entry) if entry.kind == CapabilityKind::ExternalAgent => {
                    crate::federation::invoke(&self.federation, &self.http, &entry, &call).await
                }
                _ => Err(ToolError::new(
                    ToolErrorKind::MissingCapability,
                    format!("no execution handler for provider {op_tool_id:?}"),
                )),
            },
        };

        match result {
            Ok(output) => {
                let content = output.content;
                let finding = Finding {
                    id: Uuid::now_v7(),
                    agent: agent_id.clone(),
                    requirement: requirement.name.clone(),
                    capability: requirement.capability.clone(),
                    tool_id: op_tool_id.clone(),
                    content: content.clone(),
                    evidence: output.evidence,
                    classification: self
                        .registry
                        .get(&op_tool_id)
                        .map_or(DataClass::Internal, |entry| entry.classification),
                    timestamp: Utc::now(),
                };
                let finding_id = finding.id;
                state.findings.push(finding);
                {
                    let op = &mut state.operations[op_index];
                    op.status = OperationStatus::Completed;
                    op.result = Some(content.clone());
                }
                {
                    let step = &mut state.plan[idx];
                    step.status = StepStatus::Succeeded;
                    step.finding_id = Some(finding_id);
                }
                if let Some(agent) = state.agents.get_mut(&agent_id) {
                    agent.state = AgentState::Sleeping;
                }
                push_event(
                    state,
                    EventKind::ToolSucceeded,
                    Some(agent_id.clone()),
                    format!(
                        "requirement={}; tool={op_tool_id}; finding={finding_id}",
                        requirement.name
                    ),
                );
                let root = state.root.clone();
                let causation = state.plan[idx].assignment_message_id;
                let payload = json!({
                    "requirement": requirement.name,
                    "capability": requirement.capability.to_string(),
                    "tool": op_tool_id,
                    "finding_id": finding_id,
                    "content": content,
                });
                if state.spec.topology == Topology::Peer {
                    let recipients: Vec<AgentId> = state
                        .agents
                        .iter()
                        .filter(|(id, a)| {
                            **id != agent_id
                                && !matches!(
                                    a.state,
                                    AgentState::Terminated
                                        | AgentState::Cancelled
                                        | AgentState::Failed
                                )
                        })
                        .map(|(id, _)| id.clone())
                        .collect();
                    for recipient in recipients {
                        send_message(
                            state,
                            self.max_mailbox,
                            &agent_id,
                            &recipient,
                            MessageType::Finding,
                            payload.clone(),
                            state.task_id,
                            causation,
                            Some(format!("finding:{}:{idx}:{recipient}", state.task_id)),
                        )?;
                    }
                    push_event(
                        state,
                        EventKind::FindingShared,
                        Some(agent_id.clone()),
                        format!(
                            "requirement={}; finding={finding_id}; broadcast=true",
                            requirement.name
                        ),
                    );
                } else if agent_id != root {
                    send_message(
                        state,
                        self.max_mailbox,
                        &agent_id,
                        &root,
                        MessageType::Finding,
                        payload,
                        state.task_id,
                        causation,
                        Some(format!("finding:{}:{idx}", state.task_id)),
                    )?;
                    push_event(
                        state,
                        EventKind::FindingShared,
                        Some(agent_id.clone()),
                        format!("requirement={}; finding={finding_id}", requirement.name),
                    );
                }
                release_lease(state, &requirement.name);
                Ok(())
            }
            Err(error) => {
                {
                    let op = &mut state.operations[op_index];
                    op.status = OperationStatus::Failed;
                    op.error = Some(error.message.clone());
                }
                self.handle_tool_failure(state, idx, &requirement, &op_tool_id, &error)
            }
        }
    }

    fn handle_tool_failure(
        &self,
        state: &mut SwarmState,
        idx: usize,
        requirement: &RequirementSpec,
        failed_tool: &str,
        error: &ToolError,
    ) -> Result<(), RuntimeError> {
        let now = Utc::now();
        let agent_id = state.plan[idx].agent.clone();
        state.failures.push(FailureRecord {
            requirement: Some(requirement.name.clone()),
            agent: agent_id.clone(),
            kind: FailureKind::ToolError(error.kind),
            detail: format!("tool={failed_tool}: {}", error.message),
            timestamp: now,
        });
        push_event(
            state,
            EventKind::ToolFailed,
            agent_id.clone(),
            format!(
                "requirement={}; tool={failed_tool}; kind={:?}; {}",
                requirement.name, error.kind, error.message
            ),
        );

        let attempts = state.plan[idx].attempts;
        let recoverable =
            error.kind.is_recoverable() && attempts < state.spec.limits.max_recovery_attempts;
        let alternative: Option<CapabilityEntry> = if recoverable {
            let query = DiscoveryQuery {
                tenant: state.tenant.clone(),
                capability: requirement.capability.clone(),
                text: format!("{} {}", requirement.name, state.objective),
                max_cost: None,
                min_reliability: None,
                protocol: None,
            };
            let tried = state.plan[idx].tried_tools.clone();
            self.registry
                .discover(&query)
                .into_iter()
                .map(|d| d.entry)
                .find(|e| e.available && e.id != failed_tool && !tried.contains(&e.id))
        } else {
            None
        };

        if let Some(alt) = alternative {
            state.plan[idx].tool_id = Some(alt.id.clone());
            state.plan[idx].tried_tools.push(alt.id.clone());
            state.plan[idx].attempts = attempts + 1;
            state.plan[idx].status = StepStatus::Assigned;
            state.recoveries.push(RecoveryRecord {
                requirement: requirement.name.clone(),
                capability: requirement.capability.clone(),
                failed_tool: failed_tool.to_owned(),
                failure_kind: error.kind,
                alternative_tool: alt.id.clone(),
                reason: error.message.clone(),
                timestamp: now,
            });
            if let Some(id) = &agent_id
                && let Some(agent) = state.agents.get_mut(id)
            {
                agent.state = AgentState::Recovering;
            }
            push_event(
                state,
                EventKind::RecoverySelected,
                agent_id,
                format!(
                    "requirement={}; from={failed_tool}; to={}",
                    requirement.name, alt.id
                ),
            );
        } else {
            state.plan[idx].status = StepStatus::Failed;
            release_lease(state, &requirement.name);
            if let Some(id) = &agent_id
                && let Some(agent) = state.agents.get_mut(id)
            {
                agent.state = AgentState::Sleeping;
            }
            state.failures.push(FailureRecord {
                requirement: Some(requirement.name.clone()),
                agent: agent_id.clone(),
                kind: FailureKind::RecoveryExhausted,
                detail: format!("from={failed_tool}; attempts={attempts}"),
                timestamp: now,
            });
            push_event(
                state,
                EventKind::RecoveryExhausted,
                agent_id,
                format!("requirement={}; from={failed_tool}", requirement.name),
            );
        }
        Ok(())
    }

    fn phase_evaluate(&self, state: &mut SwarmState) -> Result<(), RuntimeError> {
        deliver_messages(state);
        let root = state.root.clone();
        if let Some(agent) = state.agents.get_mut(&root) {
            agent.state = AgentState::Running;
        }
        let all_succeeded = state.plan.len() == state.spec.requirements.len()
            && state.plan.iter().all(|s| s.status == StepStatus::Succeeded);
        let findings_json: Vec<Value> = state
            .plan
            .iter()
            .filter_map(|step| {
                let finding_id = step.finding_id?;
                let finding = state.findings.iter().find(|f| f.id == finding_id)?;
                Some(json!({
                    "requirement": finding.requirement,
                    "capability": finding.capability.to_string(),
                    "agent": finding.agent.to_string(),
                    "tool": finding.tool_id,
                    "content": finding.content,
                }))
            })
            .collect();
        let result = json!({
            "objective": state.objective,
            "complete": all_succeeded,
            "findings": findings_json,
        });
        let checks_spec = if state.spec.checks.is_empty() {
            vec![AcceptanceCheck::AllRequirementsSatisfied]
        } else {
            state.spec.checks.clone()
        };
        let checks: Vec<CheckResult> = checks_spec
            .iter()
            .map(|check| {
                let (label, passed) = match check {
                    AcceptanceCheck::AllRequirementsSatisfied => {
                        ("all_requirements_satisfied".to_string(), all_succeeded)
                    }
                    AcceptanceCheck::MinFindings { count } => (
                        format!("min_findings({count})"),
                        state.findings.len() >= *count,
                    ),
                    AcceptanceCheck::FindingsContain { text } => (
                        format!("findings_contain({text})"),
                        state.findings.iter().any(|f| match &f.content {
                            Value::String(s) => s.contains(text),
                            other => other.to_string().contains(text),
                        }),
                    ),
                };
                CheckResult {
                    check: label,
                    passed,
                }
            })
            .collect();
        let passed = checks.iter().all(|c| c.passed);
        let contributions: Vec<AgentContribution> = state
            .agents
            .values()
            .map(|agent| {
                let ops: Vec<&OperationRecord> = state
                    .operations
                    .iter()
                    .filter(|o| o.agent == agent.id)
                    .collect();
                AgentContribution {
                    agent: agent.id.clone(),
                    role: agent.role.clone(),
                    depth: agent.depth,
                    tool_calls: ops
                        .iter()
                        .filter(|o| {
                            matches!(
                                o.status,
                                OperationStatus::Completed | OperationStatus::Failed
                            )
                        })
                        .count(),
                    failed_tool_calls: ops
                        .iter()
                        .filter(|o| o.status == OperationStatus::Failed)
                        .count(),
                    findings: state
                        .findings
                        .iter()
                        .filter(|f| f.agent == agent.id)
                        .count(),
                    cost: ops.iter().map(|o| o.cost).sum(),
                    messages_sent: state
                        .messages
                        .iter()
                        .filter(|m| m.sender == agent.id)
                        .count(),
                    messages_received: state
                        .messages
                        .iter()
                        .filter(|m| m.recipient == agent.id)
                        .count(),
                }
            })
            .collect();
        let evaluation = EvaluationResult {
            passed,
            checks,
            result,
            contributions,
            metrics: RunMetrics {
                tool_calls: state.operations.len(),
                failed_tool_calls: state
                    .operations
                    .iter()
                    .filter(|o| o.status == OperationStatus::Failed)
                    .count(),
                recoveries: state.recoveries.len(),
                messages: state.messages.len(),
                agents_spawned: state.agents.len().saturating_sub(1),
                cost: state.spent,
                procedures_reused: state.procedures_reused,
            },
        };
        state.evaluation = Some(evaluation);
        for (id, agent) in state.agents.iter_mut() {
            if *id == root {
                agent.state = if passed {
                    AgentState::Completed
                } else {
                    AgentState::Failed
                };
            } else if agent.ephemeral {
                agent.state = AgentState::Terminated;
            }
        }
        push_event(
            state,
            if passed {
                EventKind::TaskCompleted
            } else {
                EventKind::TaskPartial
            },
            Some(root),
            format!("passed={passed}"),
        );
        if state.spec.learning.enabled {
            state.phase = TaskPhase::Learn;
        } else {
            state.phase = if passed {
                TaskPhase::Completed
            } else {
                TaskPhase::Partial
            };
        }
        Ok(())
    }

    async fn phase_learn(&self, state: &mut SwarmState) -> Result<(), RuntimeError> {
        let Some(evaluation) = state.evaluation.clone() else {
            state.phase = TaskPhase::Partial;
            return Ok(());
        };
        let passed = evaluation.passed;
        let episode = Episode {
            id: Uuid::now_v7(),
            tenant: state.tenant.clone(),
            task_id: state.task_id,
            swarm_id: state.swarm_id,
            objective: state.objective.clone(),
            capabilities: state
                .spec
                .requirements
                .iter()
                .map(|r| r.capability.clone())
                .collect(),
            passed,
            failures: state.failures.len(),
            recoveries: state.recoveries.len(),
            cost: state.spent,
            provenance: "agentrelay-runtime".into(),
            classification: DataClass::Internal,
            created_at: Utc::now(),
        };
        let episode_id = self.memory.record_episode(episode);
        push_event(
            state,
            EventKind::EpisodeRecorded,
            None,
            format!("episode={episode_id}"),
        );

        if let Some(last) = state.recoveries.last().cloned() {
            let mut candidate = ProcedureCandidate {
                id: Uuid::now_v7(),
                tenant: state.tenant.clone(),
                name: format!("prefer-{}-for-{}", last.alternative_tool, last.capability),
                capability: last.capability.clone(),
                preferred_tool_id: last.alternative_tool.clone(),
                state: CandidateState::Quarantined,
                derived_from: vec![episode_id],
                validation: None,
                created_at: Utc::now(),
                version: 1,
            };
            push_event(
                state,
                EventKind::ProcedureProposed,
                None,
                format!(
                    "candidate={}; capability={}; tool={}",
                    candidate.id, candidate.capability, candidate.preferred_tool_id
                ),
            );
            if !self.validation_cases.is_empty() {
                candidate.state = CandidateState::Validating;
                let mut overrides = BTreeMap::new();
                overrides.insert(
                    candidate.capability.clone(),
                    candidate.preferred_tool_id.clone(),
                );
                let report = self.validate_candidate(&overrides).await?;
                push_event(
                    state,
                    EventKind::ProcedureValidated,
                    None,
                    format!("accepted={}; {}", report.accepted, report.reason),
                );
                candidate.state = if report.accepted {
                    CandidateState::Deployed
                } else {
                    CandidateState::Rejected
                };
                candidate.validation = Some(report);
            }
            self.memory.store_procedure(candidate.clone());
            let event = match candidate.state {
                CandidateState::Deployed => EventKind::ProcedurePromoted,
                CandidateState::Rejected => EventKind::ProcedureRejected,
                _ => EventKind::ProcedureProposed,
            };
            push_event(
                state,
                event,
                None,
                format!("candidate={}; state={:?}", candidate.id, candidate.state),
            );
            state.learned = Some(candidate);
        }
        state.phase = if passed {
            TaskPhase::Completed
        } else {
            TaskPhase::Partial
        };
        Ok(())
    }

    async fn validate_candidate(
        &self,
        overrides: &BTreeMap<Capability, String>,
    ) -> Result<ValidationReport, RuntimeError> {
        let mut cases = Vec::new();
        for case in &self.validation_cases {
            let baseline = self.trial(case, &BTreeMap::new()).await?;
            let candidate = self.trial(case, overrides).await?;
            cases.push(CaseOutcome {
                name: case.name.clone(),
                protected: case.protected,
                baseline_passed: baseline.passed,
                candidate_passed: candidate.passed,
                baseline_failures: baseline.failed_ops,
                candidate_failures: candidate.failed_ops,
                baseline_cost: baseline.cost,
                candidate_cost: candidate.cost,
            });
        }
        let baseline_failures = cases.iter().map(|c| c.baseline_failures).sum();
        let candidate_failures = cases.iter().map(|c| c.candidate_failures).sum();
        let baseline_cost = cases.iter().map(|c| c.baseline_cost).sum();
        let candidate_cost = cases.iter().map(|c| c.candidate_cost).sum();
        let all_pass = cases.iter().all(|c| c.candidate_passed);
        let regressed = cases.iter().any(|c| {
            (c.baseline_passed && !c.candidate_passed)
                || c.candidate_failures > c.baseline_failures
                || c.candidate_cost > c.baseline_cost
        });
        let improved = cases.iter().any(|c| {
            c.candidate_passed
                && (c.candidate_failures < c.baseline_failures
                    || c.candidate_cost < c.baseline_cost)
        });
        let accepted = all_pass && !regressed && improved;
        let reason = if !all_pass {
            "candidate failed a validation task"
        } else if regressed {
            "candidate regressed a validation task"
        } else if !improved {
            "candidate showed no measured improvement"
        } else {
            "candidate passed every case with measured improvement"
        };
        Ok(ValidationReport {
            accepted,
            reason: reason.into(),
            cases,
            baseline_failures,
            candidate_failures,
            baseline_cost,
            candidate_cost,
        })
    }

    async fn trial(
        &self,
        case: &ValidationCase,
        overrides: &BTreeMap<Capability, String>,
    ) -> Result<TrialSummary, RuntimeError> {
        let mut spec = case.spec.clone();
        spec.learning.enabled = false;
        let mut runtime = self.fresh_trial(overrides.clone())?;
        let outcome = Box::pin(runtime.execute(spec, case.grant.clone())).await?;
        let state = runtime.state().ok_or(RuntimeError::NoTask)?;
        Ok(TrialSummary {
            passed: outcome.passed,
            failed_ops: state
                .operations
                .iter()
                .filter(|o| o.status == OperationStatus::Failed)
                .count(),
            cost: state.spent,
        })
    }

    fn fresh_trial(
        &self,
        overrides: BTreeMap<Capability, String>,
    ) -> Result<Runtime, RuntimeError> {
        let mut config = RuntimeConfig::new(
            self.policy.clone(),
            self.audit.clone(),
            self.memory.clone(),
            self.signing.clone(),
        );
        config.tools = self.tool_list.clone();
        config.federation = self.federation.clone();
        config.max_mailbox = self.max_mailbox;
        let mut runtime = Runtime::new(config)?;
        runtime.procedure_overrides = overrides;
        Ok(runtime)
    }
}

fn claim_inner(
    state: &mut SwarmState,
    agent_id: &AgentId,
    requirement: &RequirementSpec,
) -> Result<u64, ClaimDenied> {
    let now = Utc::now();
    let Some(agent) = state.agents.get(agent_id).cloned() else {
        return Err(ClaimDenied::UnknownAgent(agent_id.clone()));
    };
    if matches!(
        agent.state,
        AgentState::Terminated | AgentState::Cancelled | AgentState::Failed
    ) {
        return Err(ClaimDenied::AgentInactive);
    }
    if !set_covers(&agent.authority.capabilities, &requirement.capability) {
        return Err(ClaimDenied::NotAuthorized(
            agentrelay_core::ReasonCode::CapabilityNotInChain,
        ));
    }
    if !resources_cover(&agent.authority.resources, &requirement.resource) {
        return Err(ClaimDenied::NotAuthorized(
            agentrelay_core::ReasonCode::ResourceNotInChain,
        ));
    }
    if let Some(lease) = state
        .leases
        .iter()
        .find(|l| l.requirement == requirement.name && !l.released && l.expires_at > now)
    {
        return Err(ClaimDenied::AlreadyClaimed {
            requirement: requirement.name.clone(),
            owner: lease.agent.clone(),
        });
    }
    if state
        .leases
        .iter()
        .any(|l| l.agent == *agent_id && !l.released && l.expires_at > now)
    {
        return Err(ClaimDenied::AgentBusy(agent_id.clone()));
    }
    state.next_fencing_token = state.next_fencing_token.saturating_add(1);
    let token = state.next_fencing_token;
    state.leases.push(TaskLease {
        requirement: requirement.name.clone(),
        agent: agent_id.clone(),
        fencing_token: token,
        claimed_at: now,
        expires_at: now + Duration::seconds(120),
        released: false,
    });
    push_event(
        state,
        EventKind::TaskClaimed,
        Some(agent_id.clone()),
        format!("requirement={}; fencing_token={token}", requirement.name),
    );
    Ok(token)
}

fn release_lease(state: &mut SwarmState, requirement: &str) {
    for lease in state.leases.iter_mut().rev() {
        if lease.requirement == requirement && !lease.released {
            lease.released = true;
            break;
        }
    }
}

fn lease_count(state: &SwarmState, agent_id: &AgentId) -> usize {
    state.leases.iter().filter(|l| l.agent == *agent_id).count()
}

fn slug(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "agent".into()
    } else {
        trimmed
    }
}

fn push_event(
    state: &mut SwarmState,
    kind: EventKind,
    agent: Option<AgentId>,
    detail: impl Into<String>,
) {
    state.push_event(kind, agent, detail);
}

fn build_input(state: &SwarmState, idx: usize, requirement: &RequirementSpec) -> Value {
    if !requirement.include_previous_findings {
        return requirement.input.clone();
    }
    let previous: Vec<Value> = state.plan[..idx]
        .iter()
        .filter_map(|step| {
            let finding_id = step.finding_id?;
            let finding = state.findings.iter().find(|f| f.id == finding_id)?;
            Some(json!({
                "requirement": finding.requirement,
                "capability": finding.capability.to_string(),
                "agent": finding.agent.to_string(),
                "content": finding.content,
            }))
        })
        .collect();
    match requirement.input.clone() {
        Value::Object(mut map) => {
            map.insert("previous_findings".into(), Value::Array(previous));
            Value::Object(map)
        }
        other => json!({ "input": other, "previous_findings": previous }),
    }
}

#[allow(clippy::too_many_arguments)]
fn send_message(
    state: &mut SwarmState,
    max_mailbox: usize,
    sender: &AgentId,
    recipient: &AgentId,
    message_type: MessageType,
    payload: Value,
    correlation_id: Uuid,
    causation_id: Option<Uuid>,
    dedup_key: Option<String>,
) -> Result<Uuid, RuntimeError> {
    let Some(sender_agent) = state.agents.get(sender) else {
        return Err(RuntimeError::MessageDenied("unknown sender".into()));
    };
    if sender_agent.tenant != state.tenant {
        return Err(RuntimeError::MessageDenied("cross-tenant sender".into()));
    }
    if matches!(
        sender_agent.state,
        AgentState::Terminated | AgentState::Cancelled | AgentState::Failed
    ) {
        return Err(RuntimeError::MessageDenied("sender is not active".into()));
    }
    let Some(recipient_agent) = state.agents.get(recipient) else {
        return Err(RuntimeError::MessageDenied("unknown recipient".into()));
    };
    if recipient_agent.tenant != state.tenant {
        return Err(RuntimeError::MessageDenied("cross-tenant recipient".into()));
    }
    if matches!(
        recipient_agent.state,
        AgentState::Terminated | AgentState::Cancelled | AgentState::Failed
    ) {
        return Err(RuntimeError::MessageDenied(
            "recipient is not active".into(),
        ));
    }
    if let Some(key) = &dedup_key
        && let Some(existing) = state
            .messages
            .iter()
            .find(|m| m.dedup_key.as_ref() == Some(key))
    {
        return Ok(existing.id);
    }
    let pending = state
        .messages
        .iter()
        .filter(|m| &m.recipient == recipient && !m.delivered && !m.expired)
        .count();
    if pending >= max_mailbox {
        return Err(RuntimeError::Backpressure(recipient.to_string()));
    }
    let now = Utc::now();
    let id = Uuid::now_v7();
    state.messages.push(Message {
        id,
        tenant: state.tenant.clone(),
        sender: sender.clone(),
        recipient: recipient.clone(),
        task_id: state.task_id,
        swarm_id: state.swarm_id,
        correlation_id,
        causation_id,
        timestamp: now,
        expires_at: Some(now + Duration::hours(1)),
        message_type,
        payload,
        classification: DataClass::Internal,
        provenance: format!("agent:{sender}"),
        version: 1,
        dedup_key,
        delivered: false,
        expired: false,
    });
    push_event(
        state,
        EventKind::MessageQueued,
        Some(sender.clone()),
        format!("to={recipient}; id={id}"),
    );
    deliver_messages(state);
    Ok(id)
}

fn deliver_messages(state: &mut SwarmState) {
    let now = Utc::now();
    let mut wake: Vec<(Uuid, AgentId)> = Vec::new();
    for message in state.messages.iter_mut() {
        if message.delivered || message.expired {
            continue;
        }
        if message.expires_at.is_some_and(|e| e <= now) {
            message.expired = true;
            continue;
        }
        message.delivered = true;
        wake.push((message.id, message.recipient.clone()));
    }
    for (id, recipient) in wake {
        if let Some(agent) = state.agents.get_mut(&recipient)
            && matches!(
                agent.state,
                AgentState::Sleeping | AgentState::WaitingForMessage
            )
        {
            agent.state = AgentState::Ready;
        }
        push_event(
            state,
            EventKind::MessageDelivered,
            Some(recipient),
            format!("message={id}"),
        );
    }
}
