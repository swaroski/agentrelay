//! Policy simulation: re-evaluate recorded decisions under a proposed policy.
//!
//! Policy runs after chain authority and trust, so only decisions that
//! reached the policy stage can change. Earlier denials (identity, proof,
//! authority, trust) are counted but never re-evaluated: a policy change can't
//! affect them. Events from before the audit log recorded the delegation chain
//! and value lack the data to re-evaluate and are reported separately rather
//! than guessed.

use std::collections::{BTreeMap, BTreeSet};

use agentrelay_audit::AuditEvent;
use agentrelay_core::{
    AgentId, AuthorizationRequest, Capability, DelegationLink, GrantedAuthority, Outcome,
    RequestContext, ResourcePattern, Stage, TrustDomain,
};
use agentrelay_grant::TrustStore;
use agentrelay_policy::PolicySet;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Change {
    pub request_id: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub agent: String,
    pub organization: String,
    pub action: String,
    pub resource: String,
    pub value: Option<u64>,
    pub before: Outcome,
    pub after: Outcome,
    pub before_rule: Option<String>,
    pub after_rule: Option<String>,
    /// The proposed policy is more permissive for this request.
    pub widens: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    /// `authorization.decision` events read.
    pub decisions: usize,
    /// Denied before policy ran; no policy change can affect them.
    pub decided_before_policy: usize,
    pub reevaluated: usize,
    pub unchanged: usize,
    /// Reached policy but predate chain/value recording.
    pub insufficient_data: usize,
    /// "DENY → ALLOW" etc.
    pub transitions: BTreeMap<String, usize>,
    pub changes: Vec<Change>,
    pub affected_agents: BTreeSet<String>,
    pub affected_organizations: BTreeSet<String>,
}

impl Report {
    pub fn widened(&self) -> usize {
        self.changes.iter().filter(|c| c.widens).count()
    }
}

fn permissiveness(o: Outcome) -> u8 {
    match o {
        Outcome::Deny => 0,
        Outcome::RequireApproval => 1,
        Outcome::Allow => 2,
    }
}

/// Rebuild the request policy saw. `None` if the event lacks the data.
fn request(e: &AuditEvent) -> Option<AuthorizationRequest> {
    let r = &e.record;
    if r.chain.is_empty() {
        return None;
    }
    let subject = AgentId::parse(r.agent.as_deref()?).ok()?;
    let links = r
        .chain
        .iter()
        .map(|s| {
            Some(DelegationLink {
                grant_id: String::new(),
                issuer: String::new(),
                subject: AgentId::parse(s).ok()?,
                capabilities: vec![],
                expires_at: r.timestamp,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let action = Capability::parse(r.action.as_deref()?).ok()?;
    Some(AuthorizationRequest {
        request_id: r.request_id,
        timestamp: r.timestamp,
        subject,
        actor: r.actor.clone(),
        organization: TrustDomain::parse(r.organization.as_deref()?).ok()?,
        action: action.clone(),
        resource: ResourcePattern::parse(r.resource.as_deref()?).ok()?,
        purpose: r.purpose.clone(),
        delegation_chain: links,
        // Policy never reads the granted authority; chain checks already ran.
        authority: GrantedAuthority {
            capabilities: vec![action],
            resources: vec![],
            max_value: None,
            expires_at: r.timestamp,
        },
        context: RequestContext {
            value: r.value,
            protocol: r.protocol.clone().unwrap_or_default(),
            attributes: Default::default(),
        },
    })
}

pub fn simulate(events: &[AuditEvent], current: &PolicySet, proposed: &PolicySet) -> Report {
    run(events, Stage::Policy, |req| {
        let a = current.evaluate(req);
        let b = proposed.evaluate(req);
        ((a.outcome, a.rule_id), (b.outcome, b.rule_id))
    })
}

/// Like [`simulate`], but for a proposed trust store: only the organization
/// trust check (stage [`Stage::Trust`]) changes, policy stays as configured.
/// An event is only re-evaluated if it reached the trust stage (chain and
/// delegated authority already held), mirroring the gateway's own pipeline
/// order.
pub fn simulate_trust(
    events: &[AuditEvent],
    current: &TrustStore,
    proposed: &TrustStore,
    policy: &PolicySet,
) -> Report {
    run(events, Stage::Trust, |req| {
        let decide = |trust: &TrustStore| {
            if !trust.accepts(&req.organization, &req.action) {
                (Outcome::Deny, None)
            } else {
                let r = policy.evaluate(req);
                (r.outcome, r.rule_id)
            }
        };
        (decide(current), decide(proposed))
    })
}

fn run(
    events: &[AuditEvent],
    min_stage: Stage,
    eval: impl Fn(&AuthorizationRequest) -> ((Outcome, Option<String>), (Outcome, Option<String>)),
) -> Report {
    let mut rep = Report::default();
    for e in events {
        let r = &e.record;
        if r.event_type != "authorization.decision" {
            continue;
        }
        rep.decisions += 1;
        let Some(code) = r.reason_codes.first() else {
            rep.insufficient_data += 1;
            continue;
        };
        if code.stage() < min_stage {
            rep.decided_before_policy += 1;
            continue;
        }
        let Some(req) = request(e) else {
            rep.insufficient_data += 1;
            continue;
        };
        rep.reevaluated += 1;
        let ((before, before_rule), (after, after_rule)) = eval(&req);
        if before == after {
            rep.unchanged += 1;
            continue;
        }
        *rep.transitions
            .entry(format!("{before} → {after}"))
            .or_default() += 1;
        rep.affected_agents.insert(req.subject.to_string());
        rep.affected_organizations
            .insert(req.organization.to_string());
        rep.changes.push(Change {
            request_id: r.request_id.to_string(),
            timestamp: r.timestamp,
            agent: req.subject.to_string(),
            organization: req.organization.to_string(),
            action: req.action.to_string(),
            resource: req.resource.to_string(),
            value: req.context.value,
            widens: permissiveness(after) > permissiveness(before),
            before,
            after,
            before_rule,
            after_rule,
        });
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrelay_audit::AuditRecord;

    fn trust_denying(action: &str) -> TrustStore {
        yaml_serde::from_str(&format!(
            "apiVersion: agentrelay.dev/v1alpha1\ntrust_domains:\n  xyz.com:\n    issuer: https://identity.xyz.com\n    allow: [{action}]\n    deny: [{action}]\n"
        ))
        .unwrap()
    }

    fn trust_allowing() -> TrustStore {
        yaml_serde::from_str(
            "apiVersion: agentrelay.dev/v1alpha1\ntrust_domains:\n  xyz.com:\n    issuer: https://identity.xyz.com\n    allow: [payment.execute]\n",
        )
        .unwrap()
    }

    fn allow_everything() -> PolicySet {
        PolicySet::from_yaml(
            r#"
apiVersion: agentrelay.dev/v1alpha1
kind: Policy
id: p
subjects: [{ organization: xyz.com }]
rules:
  - { action: payment.execute, effect: allow }
"#,
        )
        .unwrap()
    }

    fn decided_at_trust_event() -> AuditEvent {
        AuditEvent {
            seq: 0,
            record: AuditRecord {
                agent: Some("spiffe://xyz.com/agents/procurement".into()),
                organization: Some("xyz.com".into()),
                action: Some("payment.execute".into()),
                resource: Some("supplier://abc/i/1".into()),
                chain: vec!["spiffe://xyz.com/agents/procurement".into()],
                decision: Some(Outcome::Deny),
                reason_codes: vec![agentrelay_core::ReasonCode::TrustDomainDenies],
                ..AuditRecord::new("authorization.decision")
            },
            previous_event_hash: "0".repeat(68),
            event_hash: "1".repeat(64),
        }
    }

    #[test]
    fn a_trust_change_that_lifts_a_deny_is_reported_as_widened() {
        let events = vec![decided_at_trust_event()];
        let rep = simulate_trust(
            &events,
            &trust_denying("payment.execute"),
            &trust_allowing(),
            &allow_everything(),
        );
        assert_eq!((rep.decisions, rep.reevaluated), (1, 1));
        assert_eq!(rep.transitions["DENY → ALLOW"], 1);
        assert_eq!(rep.widened(), 1);
    }

    #[test]
    fn an_unchanged_trust_store_reports_no_changes() {
        let events = vec![decided_at_trust_event()];
        let trust = trust_denying("payment.execute");
        let rep = simulate_trust(&events, &trust, &trust, &allow_everything());
        assert_eq!(rep.changes.len(), 0);
        assert_eq!(rep.unchanged, 1);
    }
}
