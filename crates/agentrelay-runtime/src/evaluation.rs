//! Run summaries and matched-budget comparisons.
//!
//! Compare a single-agent baseline (`Topology::Single`) with a collaborative
//! swarm on the same specification, tools and grant budget.

use serde::{Deserialize, Serialize};

use crate::TaskOutcome;
use crate::state::{AgentContribution, RunMetrics};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    pub label: String,
    pub passed: bool,
    pub metrics: RunMetrics,
    pub contributions: Vec<AgentContribution>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComparisonReport {
    pub baseline: RunSummary,
    pub candidate: RunSummary,
    pub same_outcome: bool,
    pub cost_delta: i64,
    pub failed_call_delta: i64,
    pub message_delta: i64,
    pub agent_delta: i64,
}

pub fn summarize(label: impl Into<String>, outcome: &TaskOutcome) -> RunSummary {
    RunSummary {
        label: label.into(),
        passed: outcome.passed,
        metrics: outcome.evaluation.metrics.clone(),
        contributions: outcome.evaluation.contributions.clone(),
    }
}

/// Deltas are candidate minus baseline. Positive cost or message deltas mean
/// the candidate consumed more than the baseline.
pub fn compare(baseline: RunSummary, candidate: RunSummary) -> ComparisonReport {
    let delta = |a: usize, b: usize| b as i64 - a as i64;
    ComparisonReport {
        same_outcome: baseline.passed == candidate.passed,
        cost_delta: candidate.metrics.cost as i64 - baseline.metrics.cost as i64,
        failed_call_delta: delta(
            baseline.metrics.failed_tool_calls,
            candidate.metrics.failed_tool_calls,
        ),
        message_delta: delta(baseline.metrics.messages, candidate.metrics.messages),
        agent_delta: delta(
            baseline.metrics.agents_spawned,
            candidate.metrics.agents_spawned,
        ),
        baseline,
        candidate,
    }
}
