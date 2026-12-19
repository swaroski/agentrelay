//! Durable, serializable task and swarm state.
//!
//! The LLM/agent context is never the source of operational truth. Every
//! transition lands here and can be checkpointed and restored.

use std::collections::BTreeMap;

use agentrelay_core::{AgentId, Capability, ResourcePattern, RevocationTarget, TrustDomain};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::authority::{AgentAuthority, AgentRecord};
use crate::memory::ProcedureCandidate;
use crate::registry::DataClass;
use crate::spec::{RequirementSpec, SwarmSpec};
use crate::tools::ToolErrorKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Created,
    Ready,
    Running,
    WaitingForTool,
    WaitingForMessage,
    Sleeping,
    Suspended,
    Recovering,
    Completed,
    Failed,
    Cancelled,
    Terminated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPhase {
    Discover,
    Spawn,
    Execute,
    Evaluate,
    Learn,
    Completed,
    Partial,
    Failed,
}

impl TaskPhase {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TaskPhase::Completed | TaskPhase::Partial | TaskPhase::Failed
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Pending,
    Assigned,
    Running,
    Succeeded,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanStep {
    pub requirement: RequirementSpec,
    pub status: StepStatus,
    pub agent: Option<AgentId>,
    /// Fencing token for the active task lease in peer mode.
    #[serde(default)]
    pub lease_token: Option<u64>,
    /// Registry id of the provider selected for the next attempt.
    pub tool_id: Option<String>,
    pub attempts: u32,
    pub tried_tools: Vec<String>,
    pub finding_id: Option<Uuid>,
    pub assignment_message_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Pending,
    Started,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationRecord {
    pub op_id: String,
    pub idempotency_key: String,
    pub step_index: usize,
    pub attempt: u32,
    pub agent: AgentId,
    pub tool_id: String,
    pub capability: Capability,
    pub resource: ResourcePattern,
    pub value: Option<u64>,
    pub input: Value,
    pub status: OperationStatus,
    pub cost: u64,
    pub result: Option<Value>,
    pub error: Option<String>,
}

/// Exclusive claim on one requirement, with a monotonic fencing token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskLease {
    pub requirement: String,
    pub agent: AgentId,
    pub fencing_token: u64,
    pub claimed_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub released: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub agent: AgentId,
    pub requirement: String,
    pub capability: Capability,
    pub tool_id: String,
    pub content: Value,
    pub evidence: Vec<String>,
    #[serde(default)]
    pub classification: DataClass,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    TaskAssignment,
    TaskBoard,
    Finding,
    Request,
    Response,
    Counterargument,
    Artifact,
    HumanIntervention,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: Uuid,
    pub tenant: TrustDomain,
    pub sender: AgentId,
    pub recipient: AgentId,
    pub task_id: Uuid,
    pub swarm_id: Uuid,
    pub correlation_id: Uuid,
    pub causation_id: Option<Uuid>,
    pub timestamp: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub message_type: MessageType,
    pub payload: Value,
    pub classification: DataClass,
    pub provenance: String,
    pub version: u32,
    pub dedup_key: Option<String>,
    pub delivered: bool,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryRecord {
    pub requirement: String,
    pub capability: Capability,
    pub failed_tool: String,
    pub failure_kind: ToolErrorKind,
    pub alternative_tool: String,
    pub reason: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    MissingCapability,
    SpawnDenied,
    ClaimInvalid,
    Authorization,
    BudgetExceeded,
    ToolError(ToolErrorKind),
    RecoveryExhausted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailureRecord {
    pub requirement: Option<String>,
    pub agent: Option<AgentId>,
    pub kind: FailureKind,
    pub detail: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    pub check: String,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct RunMetrics {
    pub tool_calls: usize,
    pub failed_tool_calls: usize,
    pub recoveries: usize,
    pub messages: usize,
    pub agents_spawned: usize,
    pub cost: u64,
    pub procedures_reused: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentContribution {
    pub agent: AgentId,
    pub role: String,
    pub depth: u32,
    pub tool_calls: usize,
    pub failed_tool_calls: usize,
    pub findings: usize,
    pub cost: u64,
    pub messages_sent: usize,
    pub messages_received: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationResult {
    pub passed: bool,
    pub checks: Vec<CheckResult>,
    pub result: Value,
    pub metrics: RunMetrics,
    pub contributions: Vec<AgentContribution>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    TaskStarted,
    CapabilityDiscovered,
    TaskClaimed,
    ClaimDenied,
    ProcedureApplied,
    AgentSpawned,
    AgentReused,
    SpawnDenied,
    MessageQueued,
    MessageDelivered,
    ToolStarted,
    ToolSucceeded,
    ToolFailed,
    RecoverySelected,
    RecoveryExhausted,
    AuthorizationDenied,
    FindingShared,
    Evaluated,
    EpisodeRecorded,
    ProcedureProposed,
    ProcedureValidated,
    ProcedurePromoted,
    ProcedureRejected,
    TaskCompleted,
    TaskPartial,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeEvent {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub kind: EventKind,
    pub agent: Option<AgentId>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmState {
    pub swarm_id: Uuid,
    pub task_id: Uuid,
    pub tenant: TrustDomain,
    pub actor: String,
    pub objective: String,
    pub spec: SwarmSpec,
    pub phase: TaskPhase,
    pub root: AgentId,
    pub total_budget: u64,
    pub spent: u64,
    pub agents: BTreeMap<AgentId, AgentRecord>,
    pub messages: Vec<Message>,
    pub operations: Vec<OperationRecord>,
    pub findings: Vec<Finding>,
    pub plan: Vec<PlanStep>,
    pub leases: Vec<TaskLease>,
    pub next_fencing_token: u64,
    pub recoveries: Vec<RecoveryRecord>,
    pub failures: Vec<FailureRecord>,
    pub evaluation: Option<EvaluationResult>,
    pub learned: Option<ProcedureCandidate>,
    pub procedure_reused: Option<Uuid>,
    pub procedures_reused: u32,
    pub revocations: Vec<RevocationTarget>,
    pub events: Vec<RuntimeEvent>,
    pub seq: u64,
    pub next_agent_seq: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SwarmState {
    pub fn push_event(
        &mut self,
        kind: EventKind,
        agent: Option<AgentId>,
        detail: impl Into<String>,
    ) {
        self.seq += 1;
        self.events.push(RuntimeEvent {
            seq: self.seq,
            timestamp: Utc::now(),
            kind,
            agent,
            detail: detail.into(),
        });
    }

    pub fn root_authority(&self) -> Option<&AgentAuthority> {
        self.agents.get(&self.root).map(|a| &a.authority)
    }
}
