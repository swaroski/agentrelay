//! Cedar policy language as a policy decision point.
//!
//! `Permit`/`Forbid` policies over `AgentRelay::Agent` (principal),
//! `AgentRelay::Action` (action, one per capability string) and
//! `AgentRelay::Resource` (resource). Like the built-in engine and OPA
//! adapter, this runs after chain authority and trust, so it can only
//! narrow.
//!
//! Cedar's authorization model is binary (permit/forbid): there is no
//! `REQUIRE_APPROVAL`. A request Cedar would allow or deny maps straight to
//! [`Outcome::Allow`]/[`Outcome::Deny`]; approvals must come from the
//! built-in engine or OPA ahead of or behind this adapter.

use std::str::FromStr;

use agentrelay_core::{
    AuthorizationRequest, Outcome, PolicyDecisionPoint, PolicyResult, ReasonCode,
};
use async_trait::async_trait;
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet,
    Request,
};

#[derive(Debug, thiserror::Error)]
pub enum CedarError {
    #[error("parsing cedar policies: {0}")]
    Parse(String),
}

pub struct CedarPdp {
    policies: PolicySet,
    authorizer: Authorizer,
}

fn entity_uid(type_name: &str, id: &str) -> EntityUid {
    let ty = EntityTypeName::from_str(type_name)
        .unwrap_or_else(|e| panic!("invalid built-in Cedar entity type {type_name:?}: {e}"));
    EntityUid::from_type_name_and_id(ty, EntityId::from_str(id).expect("EntityId is infallible"))
}

impl CedarPdp {
    pub fn parse(policies: &str) -> Result<Self, CedarError> {
        let policies =
            PolicySet::from_str(policies).map_err(|e| CedarError::Parse(e.to_string()))?;
        Ok(Self {
            policies,
            authorizer: Authorizer::new(),
        })
    }
}

impl std::fmt::Debug for CedarPdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CedarPdp").finish_non_exhaustive()
    }
}

#[async_trait]
impl PolicyDecisionPoint for CedarPdp {
    async fn evaluate(
        &self,
        req: &AuthorizationRequest,
    ) -> Result<PolicyResult, Box<dyn std::error::Error + Send + Sync>> {
        let principal = entity_uid("AgentRelay::Agent", req.subject.as_str());
        let action = entity_uid("AgentRelay::Action", req.action.as_str());
        let resource = entity_uid("AgentRelay::Resource", req.resource.as_str());
        // Cedar rejects JSON `null`: omit fields the request left unset
        // rather than sending them as null.
        let mut ctx = serde_json::Map::new();
        ctx.insert("organization".into(), req.organization.as_str().into());
        ctx.insert("protocol".into(), req.context.protocol.clone().into());
        ctx.insert(
            "delegation_depth".into(),
            (req.delegation_depth() as i64).into(),
        );
        if let Some(actor) = &req.actor {
            ctx.insert("actor".into(), actor.clone().into());
        }
        if let Some(purpose) = &req.purpose {
            ctx.insert("purpose".into(), purpose.clone().into());
        }
        if let Some(value) = req.context.value {
            ctx.insert("value".into(), value.into());
        }
        let context = Context::from_json_str(&serde_json::to_string(&ctx)?, None)
            .map_err(|e| format!("building cedar context: {e}"))?;
        let request = Request::new(principal, action, resource, context, None)
            .map_err(|e| format!("building cedar request: {e}"))?;
        let response = self
            .authorizer
            .is_authorized(&request, &self.policies, &Entities::empty());
        let reason = response
            .diagnostics()
            .reason()
            .next()
            .map(|id| id.to_string());
        let (outcome, code) = match response.decision() {
            Decision::Allow => (Outcome::Allow, ReasonCode::PolicyAllow),
            Decision::Deny if reason.is_some() => (Outcome::Deny, ReasonCode::PolicyDeny),
            Decision::Deny => (Outcome::Deny, ReasonCode::NoMatchingPolicy),
        };
        Ok(PolicyResult {
            outcome,
            policy_id: reason,
            rule_id: None,
            reason: code,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrelay_core::{
        AgentId, Capability, DelegationLink, GrantedAuthority, RequestContext, ResourcePattern,
        TrustDomain,
    };

    fn req(action: &str) -> AuthorizationRequest {
        let sub = AgentId::parse("spiffe://xyz.com/agents/procurement").unwrap();
        let link = DelegationLink {
            grant_id: "g".into(),
            issuer: "i".into(),
            subject: sub.clone(),
            capabilities: vec![],
            expires_at: chrono::Utc::now(),
        };
        AuthorizationRequest {
            request_id: uuid::Uuid::new_v4(),
            timestamp: chrono::Utc::now(),
            subject: sub,
            actor: None,
            organization: TrustDomain::parse("xyz.com").unwrap(),
            action: Capability::parse(action).unwrap(),
            resource: ResourcePattern::parse("supplier://abc/sku/1").unwrap(),
            purpose: None,
            delegation_chain: vec![link],
            authority: GrantedAuthority {
                capabilities: vec![],
                resources: vec![],
                max_value: None,
                expires_at: chrono::Utc::now(),
            },
            context: RequestContext {
                value: None,
                protocol: "http".into(),
                attributes: Default::default(),
            },
        }
    }

    const POLICY: &str = r#"
permit (
  principal == AgentRelay::Agent::"spiffe://xyz.com/agents/procurement",
  action == AgentRelay::Action::"inventory.read",
  resource
);
forbid (
  principal,
  action == AgentRelay::Action::"payment.execute",
  resource
);
"#;

    #[tokio::test]
    async fn allows_the_permitted_action() {
        let pdp = CedarPdp::parse(POLICY).unwrap();
        let r = pdp.evaluate(&req("inventory.read")).await.unwrap();
        assert_eq!(r.outcome, Outcome::Allow);
        assert_eq!(r.reason, ReasonCode::PolicyAllow);
        assert!(r.policy_id.is_some());
    }

    #[tokio::test]
    async fn denies_the_forbidden_action() {
        let pdp = CedarPdp::parse(POLICY).unwrap();
        let r = pdp.evaluate(&req("payment.execute")).await.unwrap();
        assert_eq!(r.outcome, Outcome::Deny);
        assert_eq!(r.reason, ReasonCode::PolicyDeny);
    }

    #[tokio::test]
    async fn denies_an_action_with_no_matching_policy() {
        let pdp = CedarPdp::parse(POLICY).unwrap();
        let r = pdp.evaluate(&req("pricing.read")).await.unwrap();
        assert_eq!(r.outcome, Outcome::Deny);
        assert_eq!(r.reason, ReasonCode::NoMatchingPolicy);
        assert!(r.policy_id.is_none());
    }

    #[test]
    fn rejects_unparseable_policies() {
        assert!(CedarPdp::parse("not cedar").is_err());
    }
}
