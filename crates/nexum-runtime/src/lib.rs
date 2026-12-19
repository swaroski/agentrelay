//! Nexum runtime: adaptive swarm execution built on the existing security core.
//!
//! This crate consumes `nexum-core` (identity, capabilities, attenuation),
//! `nexum-policy` (deterministic policy decisions) and `nexum-audit`
//! (hash-chained audit). It does not weaken or replace them.

#![forbid(unsafe_code)]

pub mod authority;
pub mod federation;
pub mod memory;
pub mod persistence;
pub mod planner;
pub mod registry;
pub mod runtime;
pub mod signing;
pub mod spec;
pub mod state;
pub mod tools;

pub use authority::{
    AgentAuthority, AgentRecord, AuthDecision, Authority, SpawnDenied, SpawnRequest,
};
pub use federation::FederationPolicy;
pub use memory::{
    CandidateState, CaseOutcome, Episode, KnowledgeEntry, MemoryError, MemoryQuery, MemoryStore,
    ProcedureCandidate, ValidationReport, ValidationStatus,
};
pub use persistence::CheckpointStore;
pub use planner::{
    AvailableCapability, OpenAiCompatiblePlanner, PlanTemplate, PlannedObjective,
    PlannedRequirement, Planner, PlannerContext, PlannerError,
};
pub use registry::{
    CapabilityEntry, CapabilityKind, CapabilityRegistry, DataClass, Discovered, DiscoveryQuery,
};
pub use runtime::{Checkpoint, ClaimDenied, Runtime, RuntimeConfig, RuntimeError, TaskOutcome};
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
