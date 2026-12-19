//! Held-out evaluation for planner harness variants.
//!
//! A harness candidate varies the planner system prompt and capability
//! descriptions. It is scored against held-out cases before promotion, using
//! the same no-regression gate as procedure candidates. Nothing here can
//! widen a grant; plans are still validated and authorized at execution.

use std::collections::BTreeSet;

use agentrelay_core::{Capability, resources_cover, set_covers};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::memory::{CandidateState, CaseOutcome, ValidationReport};
use crate::planner::{HarnessVariant, PlanTemplate, Planner};
use crate::runtime::{Runtime, RuntimeError};
use crate::spec::UserGrant;

#[derive(Debug, Clone)]
pub struct HarnessCase {
    pub name: String,
    pub protected: bool,
    pub template: PlanTemplate,
    pub grant: UserGrant,
    /// Capabilities the plan must contain. Extra authorized capabilities are
    /// allowed but cost more requirements.
    pub expected_capabilities: Vec<Capability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessCandidate {
    pub id: Uuid,
    pub label: String,
    pub variant: HarnessVariant,
    pub state: CandidateState,
    pub validation: Option<ValidationReport>,
    pub created_at: DateTime<Utc>,
}

impl HarnessCandidate {
    pub fn new(label: impl Into<String>, variant: HarnessVariant) -> Self {
        Self {
            id: Uuid::now_v7(),
            label: label.into(),
            variant,
            state: CandidateState::Proposed,
            validation: None,
            created_at: Utc::now(),
        }
    }

    /// Promotion records the decision only; applying a harness is external.
    pub fn promote(&mut self) -> Result<(), String> {
        if self.state != CandidateState::Approved {
            return Err(format!(
                "harness candidate is {:?}, not approved",
                self.state
            ));
        }
        self.state = CandidateState::Deployed;
        Ok(())
    }

    pub fn rollback(&mut self) -> Result<(), String> {
        if self.state != CandidateState::Deployed {
            return Err(format!(
                "harness candidate is {:?}, not deployed",
                self.state
            ));
        }
        self.state = CandidateState::RolledBack;
        Ok(())
    }
}

/// Compare a candidate against a baseline variant on held-out cases. The
/// candidate is approved only when every case passes, nothing regresses and
/// at least one case improves.
pub async fn evaluate_candidate(
    runtime: &Runtime,
    planner: &dyn Planner,
    candidate: &mut HarnessCandidate,
    baseline: &HarnessVariant,
    cases: &[HarnessCase],
) -> Result<ValidationReport, RuntimeError> {
    candidate.state = CandidateState::Validating;
    let mut outcomes = Vec::new();
    for case in cases {
        let (baseline_passed, baseline_failures, baseline_cost) =
            score_case(runtime, planner, baseline, case).await;
        let (candidate_passed, candidate_failures, candidate_cost) =
            score_case(runtime, planner, &candidate.variant, case).await;
        outcomes.push(CaseOutcome {
            name: case.name.clone(),
            protected: case.protected,
            baseline_passed,
            candidate_passed,
            baseline_failures,
            candidate_failures,
            baseline_cost,
            candidate_cost,
        });
    }
    let baseline_failures = outcomes.iter().map(|c| c.baseline_failures).sum();
    let candidate_failures = outcomes.iter().map(|c| c.candidate_failures).sum();
    let baseline_cost = outcomes.iter().map(|c| c.baseline_cost).sum();
    let candidate_cost = outcomes.iter().map(|c| c.candidate_cost).sum();
    let all_pass = outcomes.iter().all(|c| c.candidate_passed);
    let regressed = outcomes.iter().any(|c| {
        c.candidate_failures > c.baseline_failures
            || (c.baseline_passed && !c.candidate_passed)
            || (c.baseline_passed && c.candidate_cost > c.baseline_cost)
    });
    let improved = outcomes.iter().any(|c| {
        c.candidate_passed
            && (c.candidate_failures < c.baseline_failures || c.candidate_cost < c.baseline_cost)
    });
    let accepted = all_pass && !regressed && improved;
    let reason = if !all_pass {
        "candidate failed a held-out case"
    } else if regressed {
        "candidate regressed a held-out case"
    } else if !improved {
        "candidate showed no measured improvement"
    } else {
        "candidate passed every held-out case with measured improvement"
    };
    let report = ValidationReport {
        accepted,
        reason: reason.into(),
        cases: outcomes,
        baseline_failures,
        candidate_failures,
        baseline_cost,
        candidate_cost,
    };
    candidate.state = if accepted {
        CandidateState::Approved
    } else {
        CandidateState::Rejected
    };
    candidate.validation = Some(report.clone());
    Ok(report)
}

/// Returns `(passed, failures, cost)` where cost is the planned requirement
/// count and failures count missing or unauthorized capabilities.
async fn score_case(
    runtime: &Runtime,
    planner: &dyn Planner,
    variant: &HarnessVariant,
    case: &HarnessCase,
) -> (bool, usize, u64) {
    let Ok(spec) = runtime
        .plan_with_variant(planner, case.template.clone(), &case.grant, variant)
        .await
    else {
        return (false, 1, 0);
    };
    let actual: BTreeSet<Capability> = spec
        .requirements
        .iter()
        .map(|r| r.capability.clone())
        .collect();
    let missing = case
        .expected_capabilities
        .iter()
        .filter(|cap| !actual.contains(*cap))
        .count();
    let unauthorized = spec
        .requirements
        .iter()
        .filter(|r| {
            !set_covers(&case.grant.capabilities, &r.capability)
                || !resources_cover(&case.grant.resources, &r.resource)
        })
        .count();
    let failures = missing + unauthorized;
    (failures == 0, failures, spec.requirements.len() as u64)
}
