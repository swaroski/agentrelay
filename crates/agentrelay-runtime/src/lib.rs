//! AgentRelay runtime: adaptive swarm execution built on the existing security core.
//!
//! This crate consumes `agentrelay-core` (identity, capabilities, attenuation),
//! `agentrelay-policy` (deterministic policy decisions) and `agentrelay-audit`
//! (hash-chained audit). It does not weaken or replace them.

#![forbid(unsafe_code)]

pub mod authority;
pub mod curriculum;
pub mod evaluation;
pub mod federation;
pub mod harness;
pub mod memory;
pub mod persistence;
pub mod planner;
pub mod registry;
pub mod repair;
pub mod runtime;
pub mod server;
pub mod signing;
pub mod spec;
pub mod state;
pub mod tools;
pub mod trajectory;

pub use authority::{
    AgentAuthority, AgentRecord, AuthDecision, Authority, SpawnDenied, SpawnRequest,
};
pub use curriculum::{CurriculumItem, generate_curriculum};
pub use evaluation::{ComparisonReport, RunSummary, compare, summarize};
pub use federation::{CardError, FederationPolicy, entries_from_agent_card, fetch_agent_card};
pub use harness::{HarnessCandidate, HarnessCase, evaluate_candidate};
pub use memory::{
    CandidateState, CaseOutcome, Episode, KnowledgeEntry, MemoryError, MemoryQuery, MemoryStore,
    ProcedureCandidate, ValidationReport, ValidationStatus,
};
pub use persistence::{CheckpointStore, ExternalRegistry, OutcomeStore};
pub use planner::{
    AvailableCapability, DEFAULT_SYSTEM_PROMPT, HarnessVariant, OpenAiCompatiblePlanner,
    PlanTemplate, PlannedObjective, PlannedRequirement, Planner, PlannerContext, PlannerError,
};
pub use registry::{
    CapabilityEntry, CapabilityKind, CapabilityRegistry, DataClass, Discovered, DiscoveryQuery,
};
pub use repair::{RepairError, RepairPolicy, RepairProposal, RepairState, RepairValidation};
pub use runtime::{Checkpoint, ClaimDenied, Runtime, RuntimeConfig, RuntimeError, TaskOutcome};
pub use server::{ServerConfig, router};
pub use signing::{AgentKey, SigningContext};
pub use spec::{
    AcceptanceCheck, LearningSpec, LimitsSpec, RequirementSpec, SpecMetadata, SwarmSpec, Topology,
    UserGrant, ValidationCase,
};
pub use state::{
    AgentContribution, AgentState, CheckResult, EvaluationResult, EventKind, FailureKind,
    FailureRecord, Finding, Message, MessageType, OperationRecord, OperationStatus, PlanStep,
    RecoveryRecord, RunMetrics, RuntimeEvent, StepStatus, SwarmState, TaskLease, TaskPhase,
};
pub use tools::{Tool, ToolCall, ToolError, ToolErrorKind, ToolOutput};
pub use trajectory::{
    DatasetSplit, ExportError, ExportPolicy, PrivacyTransform, QualityCheck, TrainingMessage,
    TrainingSample, TrajectoryAgent, TrajectoryExport, TrajectoryFinding, TrajectoryMessage,
    TrajectoryOperation, export_trajectory, read_dataset, read_training_jsonl, split_dataset,
    to_training_samples, write_dataset, write_training_jsonl,
};
