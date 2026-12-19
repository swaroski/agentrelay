//! Trajectory export for collaborative training datasets.
//!
//! Exports an approved, sanitized view of `SwarmState`: no grants, holder
//! keys, checkpoints or private instructions. Entries above the export
//! classification ceiling are omitted. Quality filters reject failed tasks,
//! unsupported findings (claims without a completed tool operation by the same
//! agent) and repetitive operation loops, following the spirit of the
//! SmolSwarm dataset filters.

use std::collections::BTreeMap;
use std::path::Path;

use agentrelay_core::{AgentId, Capability, ResourcePattern, TrustDomain};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::registry::DataClass;
use crate::spec::Topology;
use crate::state::{AgentState, MessageType, OperationStatus, RunMetrics, SwarmState, TaskPhase};

#[derive(Debug, Clone)]
pub struct ExportPolicy {
    pub max_classification: DataClass,
    pub include_inputs: bool,
    pub include_messages: bool,
    pub require_success: bool,
    pub min_findings: usize,
    pub max_repeated_operations: usize,
    pub max_messages_per_finding: f64,
}

impl Default for ExportPolicy {
    fn default() -> Self {
        Self {
            max_classification: DataClass::Internal,
            include_inputs: false,
            include_messages: true,
            require_success: true,
            min_findings: 1,
            max_repeated_operations: 3,
            max_messages_per_finding: 6.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QualityCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryAgent {
    pub agent: AgentId,
    pub role: String,
    pub depth: u32,
    pub parent: Option<AgentId>,
    pub state: AgentState,
    pub tool_calls: usize,
    pub failed_tool_calls: usize,
    pub findings: usize,
    pub cost: u64,
    pub messages_sent: usize,
    pub messages_received: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryOperation {
    pub op_id: String,
    pub agent: AgentId,
    pub tool_id: String,
    pub capability: Capability,
    pub resource: ResourcePattern,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<Value>,
    pub status: OperationStatus,
    pub attempt: u32,
    pub cost: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryFinding {
    pub requirement: String,
    pub capability: Capability,
    pub tool_id: String,
    pub agent: AgentId,
    pub content: Value,
    pub evidence: Vec<String>,
    pub classification: DataClass,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryMessage {
    pub id: Uuid,
    pub sender: AgentId,
    pub recipient: AgentId,
    pub message_type: MessageType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    pub causation_id: Option<Uuid>,
    pub timestamp: DateTime<Utc>,
    pub classification: DataClass,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryExport {
    pub schema_version: u32,
    pub tenant: TrustDomain,
    pub task_id: Uuid,
    pub swarm_id: Uuid,
    pub objective: String,
    pub passed: bool,
    pub topology: Topology,
    pub recoveries: usize,
    pub agents: Vec<TrajectoryAgent>,
    pub operations: Vec<TrajectoryOperation>,
    pub findings: Vec<TrajectoryFinding>,
    pub messages: Vec<TrajectoryMessage>,
    pub metrics: RunMetrics,
    pub quality: Vec<QualityCheck>,
    pub filtered_entries: usize,
    pub provenance: String,
    pub exported_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExportError {
    #[error("trajectory rejected: {0}")]
    Rejected(String),
    #[error("dataset error: {0}")]
    Dataset(String),
}

/// Optional privacy pass applied to an exported trajectory before it is
/// written to a dataset. Pseudonyms are stable within one export.
#[derive(Debug, Clone, Default)]
pub struct PrivacyTransform {
    pub pseudonymize_agents: bool,
    pub redact_terms: Vec<String>,
}

impl PrivacyTransform {
    pub fn apply(&self, export: &mut TrajectoryExport) {
        if self.pseudonymize_agents {
            let mut ids: Vec<AgentId> = export.agents.iter().map(|a| a.agent.clone()).collect();
            ids.sort();
            ids.dedup();
            let mut mapping: BTreeMap<AgentId, AgentId> = BTreeMap::new();
            for (index, id) in ids.iter().enumerate() {
                if let Ok(alias) = AgentId::parse(&format!(
                    "spiffe://{}/agents/anon-{}",
                    id.trust_domain().as_str(),
                    index + 1
                )) {
                    mapping.insert(id.clone(), alias);
                }
            }
            let map = |id: &AgentId| mapping.get(id).cloned().unwrap_or_else(|| id.clone());
            for agent in &mut export.agents {
                agent.agent = map(&agent.agent);
                agent.parent = agent.parent.as_ref().map(map);
            }
            for op in &mut export.operations {
                op.agent = map(&op.agent);
            }
            for finding in &mut export.findings {
                finding.agent = map(&finding.agent);
            }
            for message in &mut export.messages {
                message.sender = map(&message.sender);
                message.recipient = map(&message.recipient);
            }
        }
        if !self.redact_terms.is_empty() {
            let redact = |text: &mut String| {
                for term in &self.redact_terms {
                    if !term.is_empty() {
                        *text = text.replace(term, "[redacted]");
                    }
                }
            };
            redact(&mut export.objective);
            for agent in &mut export.agents {
                redact(&mut agent.role);
            }
            for op in &mut export.operations {
                if let Some(input) = &mut op.input {
                    redact_value(input, &self.redact_terms);
                }
                if let Some(error) = &mut op.error {
                    redact(error);
                }
            }
            for finding in &mut export.findings {
                redact_value(&mut finding.content, &self.redact_terms);
                for item in &mut finding.evidence {
                    redact(item);
                }
            }
            for message in &mut export.messages {
                if let Some(payload) = &mut message.payload {
                    redact_value(payload, &self.redact_terms);
                }
            }
        }
    }
}

fn redact_value(value: &mut Value, terms: &[String]) {
    match value {
        Value::String(text) => {
            for term in terms {
                if !term.is_empty() {
                    *text = text.replace(term, "[redacted]");
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item, terms);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_value(item, terms);
            }
        }
        _ => {}
    }
}

/// Deterministic train/held-out split by input order: every `held_out_every`th
/// export (1-based) goes to `held_out`; `0` keeps everything in `train`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DatasetSplit {
    pub train: Vec<TrajectoryExport>,
    pub held_out: Vec<TrajectoryExport>,
}

pub fn split_dataset(exports: Vec<TrajectoryExport>, held_out_every: usize) -> DatasetSplit {
    let mut split = DatasetSplit::default();
    for (index, export) in exports.into_iter().enumerate() {
        if held_out_every > 0 && (index + 1) % held_out_every == 0 {
            split.held_out.push(export);
        } else {
            split.train.push(export);
        }
    }
    split
}

/// A provider-neutral chat sample for supervised training. The assistant
/// message is a JSON summary of the trajectory's findings and operations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrainingSample {
    pub schema_version: u32,
    pub task_id: Uuid,
    pub messages: Vec<TrainingMessage>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrainingMessage {
    pub role: String,
    pub content: String,
}

/// Convert exports into chat samples. Apply `PrivacyTransform` before calling
/// this when the dataset leaves the trust boundary.
pub fn to_training_samples(exports: &[TrajectoryExport]) -> Vec<TrainingSample> {
    exports
        .iter()
        .map(|export| {
            let findings: Vec<Value> = export
                .findings
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "requirement": f.requirement,
                        "capability": f.capability,
                        "content": f.content,
                        "evidence": f.evidence,
                    })
                })
                .collect();
            let operations: Vec<Value> = export
                .operations
                .iter()
                .map(|o| {
                    serde_json::json!({
                        "capability": o.capability,
                        "resource": o.resource,
                        "tool_id": o.tool_id,
                        "status": o.status,
                    })
                })
                .collect();
            let assistant = serde_json::json!({
                "outcome": if export.passed { "passed" } else { "failed" },
                "findings": findings,
                "operations": operations,
            });
            TrainingSample {
                schema_version: 1,
                task_id: export.task_id,
                messages: vec![
                    TrainingMessage {
                        role: "user".into(),
                        content: export.objective.clone(),
                    },
                    TrainingMessage {
                        role: "assistant".into(),
                        content: assistant.to_string(),
                    },
                ],
            }
        })
        .collect()
}

fn write_jsonl<T: Serialize>(path: &Path, items: &[T]) -> Result<(), ExportError> {
    let mut body = String::new();
    for item in items {
        let line = serde_json::to_string(item)
            .map_err(|e| ExportError::Dataset(format!("serialize record: {e}")))?;
        body.push_str(&line);
        body.push('\n');
    }
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&temp, body)
        .map_err(|e| ExportError::Dataset(format!("write {}: {e}", temp.display())))?;
    std::fs::rename(&temp, path)
        .map_err(|e| ExportError::Dataset(format!("rename {}: {e}", path.display())))
}

fn read_jsonl<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>, ExportError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ExportError::Dataset(format!("read {}: {e}", path.display())))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<T>(line)
                .map_err(|e| ExportError::Dataset(format!("parse record: {e}")))
        })
        .collect()
}

/// Write exports as JSON Lines. Writes a sibling temporary file first and
/// renames it into place so a failed write does not truncate a dataset.
pub fn write_dataset(path: &Path, exports: &[TrajectoryExport]) -> Result<(), ExportError> {
    write_jsonl(path, exports)
}

/// Read JSON Lines written by `write_dataset`.
pub fn read_dataset(path: &Path) -> Result<Vec<TrajectoryExport>, ExportError> {
    read_jsonl(path)
}

/// Write OpenAI-compatible chat fine-tuning JSONL.
pub fn write_training_jsonl(path: &Path, samples: &[TrainingSample]) -> Result<(), ExportError> {
    write_jsonl(path, samples)
}

/// Read chat samples written by `write_training_jsonl`.
pub fn read_training_jsonl(path: &Path) -> Result<Vec<TrainingSample>, ExportError> {
    read_jsonl(path)
}

/// Build a filtered training trajectory from a finished task state.
pub fn export_trajectory(
    state: &SwarmState,
    policy: &ExportPolicy,
) -> Result<TrajectoryExport, ExportError> {
    let mut checks = Vec::new();
    let evaluation = state.evaluation.as_ref();
    let passed = evaluation.is_some_and(|e| e.passed);
    checks.push(QualityCheck {
        name: "objective_passed".into(),
        passed,
        detail: format!("phase={:?}; passed={passed}", state.phase),
    });
    if policy.require_success && !passed {
        return Err(ExportError::Rejected("objective was not passed".into()));
    }
    if state.phase != TaskPhase::Completed && state.phase != TaskPhase::Partial {
        return Err(ExportError::Rejected(
            "task is not in a terminal evaluation phase".into(),
        ));
    }

    let mut filtered_entries = 0usize;
    let findings: Vec<TrajectoryFinding> = state
        .findings
        .iter()
        .filter(|finding| {
            let keep = finding.classification <= policy.max_classification;
            if !keep {
                filtered_entries += 1;
            }
            keep
        })
        .map(|finding| TrajectoryFinding {
            requirement: finding.requirement.clone(),
            capability: finding.capability.clone(),
            tool_id: finding.tool_id.clone(),
            agent: finding.agent.clone(),
            content: finding.content.clone(),
            evidence: finding.evidence.clone(),
            classification: finding.classification,
        })
        .collect();
    checks.push(QualityCheck {
        name: "min_findings".into(),
        passed: findings.len() >= policy.min_findings,
        detail: format!("findings={} min={}", findings.len(), policy.min_findings),
    });
    if findings.len() < policy.min_findings {
        return Err(ExportError::Rejected(format!(
            "only {} findings after classification filtering",
            findings.len()
        )));
    }

    let unsupported: Vec<String> = findings
        .iter()
        .filter(|finding| {
            !state.operations.iter().any(|op| {
                op.agent == finding.agent
                    && op.tool_id == finding.tool_id
                    && op.status == OperationStatus::Completed
            })
        })
        .map(|f| format!("{}:{}", f.requirement, f.agent))
        .collect();
    checks.push(QualityCheck {
        name: "supported_findings".into(),
        passed: unsupported.is_empty(),
        detail: if unsupported.is_empty() {
            "every finding has a completed operation by its agent".into()
        } else {
            format!("unsupported={}", unsupported.join(","))
        },
    });
    if !unsupported.is_empty() {
        return Err(ExportError::Rejected(format!(
            "unsupported findings: {}",
            unsupported.join(", ")
        )));
    }

    let mut repeated: std::collections::BTreeMap<(AgentId, Capability, ResourcePattern), usize> =
        std::collections::BTreeMap::new();
    for op in &state.operations {
        *repeated
            .entry((op.agent.clone(), op.capability.clone(), op.resource.clone()))
            .or_default() += 1;
    }
    let loops: Vec<String> = repeated
        .into_iter()
        .filter(|(_, count)| *count > policy.max_repeated_operations)
        .map(|((agent, capability, _), count)| format!("{agent}:{capability}x{count}"))
        .collect();
    checks.push(QualityCheck {
        name: "no_repetitive_loops".into(),
        passed: loops.is_empty(),
        detail: if loops.is_empty() {
            "no operation exceeds the repetition ceiling".into()
        } else {
            format!("repeated={}", loops.join(","))
        },
    });
    if !loops.is_empty() {
        return Err(ExportError::Rejected(format!(
            "repetitive operation loop: {}",
            loops.join(", ")
        )));
    }

    let messages: Vec<TrajectoryMessage> = if policy.include_messages {
        state
            .messages
            .iter()
            .filter(|message| {
                let keep = message.classification <= policy.max_classification;
                if !keep {
                    filtered_entries += 1;
                }
                keep
            })
            .map(|message| TrajectoryMessage {
                id: message.id,
                sender: message.sender.clone(),
                recipient: message.recipient.clone(),
                message_type: message.message_type,
                payload: Some(message.payload.clone()),
                causation_id: message.causation_id,
                timestamp: message.timestamp,
                classification: message.classification,
            })
            .collect()
    } else {
        Vec::new()
    };
    let communication_ratio = messages.len() as f64 / findings.len() as f64;
    checks.push(QualityCheck {
        name: "communication_budget".into(),
        passed: communication_ratio <= policy.max_messages_per_finding,
        detail: format!(
            "messages={} per_finding={:.2} max={:.2}",
            messages.len(),
            communication_ratio,
            policy.max_messages_per_finding
        ),
    });
    if communication_ratio > policy.max_messages_per_finding {
        return Err(ExportError::Rejected(format!(
            "communication overhead {:.2} messages per finding exceeds {:.2}",
            communication_ratio, policy.max_messages_per_finding
        )));
    }

    let agents: Vec<TrajectoryAgent> = state
        .agents
        .values()
        .map(|agent| {
            let ops: Vec<_> = state
                .operations
                .iter()
                .filter(|o| o.agent == agent.id)
                .collect();
            TrajectoryAgent {
                agent: agent.id.clone(),
                role: agent.role.clone(),
                depth: agent.depth,
                parent: agent.parent.clone(),
                state: agent.state,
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

    let operations: Vec<TrajectoryOperation> = state
        .operations
        .iter()
        .map(|op| TrajectoryOperation {
            op_id: op.op_id.clone(),
            agent: op.agent.clone(),
            tool_id: op.tool_id.clone(),
            capability: op.capability.clone(),
            resource: op.resource.clone(),
            input: policy.include_inputs.then(|| op.input.clone()),
            status: op.status,
            attempt: op.attempt,
            cost: op.cost,
            error: op.error.clone(),
        })
        .collect();

    Ok(TrajectoryExport {
        schema_version: 1,
        tenant: state.tenant.clone(),
        task_id: state.task_id,
        swarm_id: state.swarm_id,
        objective: state.objective.clone(),
        passed,
        topology: state.spec.topology,
        recoveries: state.recoveries.len(),
        agents,
        operations,
        findings,
        messages,
        metrics: evaluation.map(|e| e.metrics.clone()).unwrap_or_default(),
        quality: checks,
        filtered_entries,
        provenance: "agentrelay-runtime:trajectory:v1".into(),
        exported_at: Utc::now(),
    })
}
