//! Failure-driven curriculum generation from recorded episodes.
//!
//! Failed episodes are grouped by objective and capability set so repeated
//! failures become one practice item. Passing episodes and other tenants are
//! excluded. The output is data for future tasks or validation cases; it
//! grants no authority.

use std::collections::BTreeMap;

use agentrelay_core::{Capability, TrustDomain};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::memory::Episode;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CurriculumItem {
    pub id: Uuid,
    pub tenant: TrustDomain,
    pub objective: String,
    pub capabilities: Vec<Capability>,
    pub source_episodes: Vec<Uuid>,
    pub attempts: usize,
    pub failures: usize,
    pub created_at: DateTime<Utc>,
}

/// Generate prioritized practice items from failed episodes of one tenant.
/// Items with fewer than `min_failures` total failures are omitted. Higher
/// total failures come first; ties break by objective for determinism.
pub fn generate_curriculum(
    tenant: &TrustDomain,
    episodes: &[Episode],
    min_failures: usize,
) -> Vec<CurriculumItem> {
    struct Group {
        objective: String,
        capabilities: Vec<Capability>,
        source_episodes: Vec<Uuid>,
        failures: usize,
    }
    let mut groups: BTreeMap<(String, Vec<String>), Group> = BTreeMap::new();
    for episode in episodes {
        if &episode.tenant != tenant || episode.passed {
            continue;
        }
        let mut capabilities = episode.capabilities.clone();
        capabilities.sort();
        capabilities.dedup();
        let key = (
            episode.objective.clone(),
            capabilities.iter().map(|c| c.as_str().to_owned()).collect(),
        );
        let group = groups.entry(key).or_insert_with(|| Group {
            objective: episode.objective.clone(),
            capabilities,
            source_episodes: Vec::new(),
            failures: 0,
        });
        group.source_episodes.push(episode.id);
        group.failures += episode.failures;
    }
    let mut items: Vec<CurriculumItem> = groups
        .into_values()
        .filter(|group| group.failures >= min_failures)
        .map(|group| CurriculumItem {
            id: Uuid::now_v7(),
            tenant: tenant.clone(),
            objective: group.objective,
            capabilities: group.capabilities,
            attempts: group.source_episodes.len(),
            source_episodes: group.source_episodes,
            failures: group.failures,
            created_at: Utc::now(),
        })
        .collect();
    items.sort_by(|a, b| {
        b.failures
            .cmp(&a.failures)
            .then_with(|| a.objective.cmp(&b.objective))
    });
    items
}
