//! External agent federation over HTTP JSON.
//!
//! Outbound calls are gated by an explicit policy: enabled flag, provider
//! trust domain allowlist, endpoint allowlist and maximum outbound data
//! classification. Only the capability, resource, requirement input, task id,
//! tenant and caller id leave the runtime. Responses must carry an Ed25519
//! signature from the provider key registered with the capability, and their
//! content is stored as untrusted finding data.

use agentrelay_core::{Capability, TrustDomain};
use agentrelay_grant::Jwk;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::registry::{CapabilityEntry, CapabilityKind, DataClass};
use crate::tools::{ToolCall, ToolError, ToolErrorKind, ToolOutput};

#[derive(Debug, Clone)]
pub struct FederationPolicy {
    pub enabled: bool,
    pub allowed_domains: Vec<TrustDomain>,
    /// Exact endpoint matches; a trailing `/` entry allows a path prefix.
    pub allowed_endpoints: Vec<String>,
    pub max_outbound_classification: DataClass,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl Default for FederationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_domains: Vec::new(),
            allowed_endpoints: Vec::new(),
            max_outbound_classification: DataClass::Internal,
            timeout_ms: 5_000,
            max_response_bytes: 1_048_576,
        }
    }
}

/// Canonical bytes covered by an external response signature.
pub fn external_artifact_bytes(
    content: &Value,
    evidence: &[String],
    agent: &str,
    domain: &str,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "agent": agent,
        "content": content,
        "domain": domain,
        "evidence": evidence,
    }))
    .unwrap_or_default()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalResponse {
    content: Value,
    #[serde(default)]
    evidence: Vec<String>,
    agent: String,
    domain: TrustDomain,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CardError {
    #[error("agent card endpoint is not allowed: {0}")]
    EndpointDenied(String),
    #[error("agent card fetch failed: {0}")]
    Transport(String),
    #[error("agent card returned HTTP {0}")]
    Status(u16),
    #[error("agent card response exceeds the size limit")]
    TooLarge,
    #[error("agent card is not valid JSON: {0}")]
    Invalid(String),
}

/// Fetch an A2A Agent Card over HTTP under the federation egress policy.
/// The caller still supplies the trusted provider domain and pinned key.
pub async fn fetch_agent_card(
    client: &reqwest::Client,
    policy: &FederationPolicy,
    url: &str,
) -> Result<Value, CardError> {
    if !policy.enabled {
        return Err(CardError::EndpointDenied("federation is disabled".into()));
    }
    if !endpoint_allowed(url, &policy.allowed_endpoints) {
        return Err(CardError::EndpointDenied(url.to_owned()));
    }
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| CardError::Transport(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(CardError::Status(status.as_u16()));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| CardError::Transport(e.to_string()))?;
    if bytes.len() > policy.max_response_bytes {
        return Err(CardError::TooLarge);
    }
    serde_json::from_slice(&bytes).map_err(|e| CardError::Invalid(e.to_string()))
}

fn endpoint_allowed(endpoint: &str, allowed: &[String]) -> bool {
    allowed
        .iter()
        .any(|a| endpoint == a || (a.ends_with('/') && endpoint.starts_with(a)))
}

/// Build external capability offers from an A2A v1.0 Agent Card. The caller
/// supplies the trusted provider domain and verification key; values inside
/// the card are advertisements, not trust anchors.
pub fn entries_from_agent_card(
    card: &Value,
    provider_domain: TrustDomain,
    provider_key: Jwk,
    cost: u64,
    reliability: f64,
) -> Result<Vec<CapabilityEntry>, String> {
    let url = card
        .get("supportedInterfaces")
        .and_then(Value::as_array)
        .and_then(|interfaces| {
            interfaces.iter().find(|i| {
                i.get("protocolBinding").and_then(Value::as_str) == Some("JSONRPC")
                    && i.get("url").and_then(Value::as_str).is_some()
            })
        })
        .and_then(|i| i.get("url"))
        .and_then(Value::as_str)
        .ok_or_else(|| "agent card has no JSONRPC supported interface".to_owned())?;
    let skills = card
        .get("skills")
        .and_then(Value::as_array)
        .ok_or_else(|| "agent card has no skills".to_owned())?;
    if skills.is_empty() {
        return Err("agent card skills are empty".into());
    }
    let mut entries = Vec::with_capacity(skills.len());
    let mut seen = std::collections::BTreeSet::new();
    for skill in skills {
        let capability_id = skill
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "skill is missing id".to_owned())?;
        let capability = Capability::parse(capability_id)
            .map_err(|_| format!("skill id {capability_id:?} is not a valid capability"))?;
        if !capability.is_exact() {
            return Err(format!("skill capability {capability_id:?} must be exact"));
        }
        if !seen.insert(capability.clone()) {
            return Err(format!("duplicate skill capability {capability_id:?}"));
        }
        let description = skill
            .get("description")
            .and_then(Value::as_str)
            .or_else(|| skill.get("name").and_then(Value::as_str))
            .unwrap_or(capability_id)
            .to_owned();
        let keywords = skill
            .get("tags")
            .and_then(Value::as_array)
            .map(|tags| {
                tags.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        entries.push(CapabilityEntry {
            id: format!("a2a:{}:{capability_id}", provider_domain),
            capability,
            description,
            keywords,
            required_inputs: Vec::new(),
            protocols: vec!["a2a".into()],
            cost,
            latency_ms: 0,
            reliability,
            available: true,
            tenant: None,
            classification: DataClass::Internal,
            kind: CapabilityKind::ExternalAgent,
            version: "1".into(),
            endpoint: Some(url.to_owned()),
            provider_domain: Some(provider_domain.clone()),
            provider_key: Some(provider_key.clone()),
        });
    }
    Ok(entries)
}

fn denied(message: &str) -> Result<ToolOutput, ToolError> {
    Err(ToolError::new(
        ToolErrorKind::Federation,
        message.to_owned(),
    ))
}

pub async fn invoke(
    policy: &FederationPolicy,
    client: &reqwest::Client,
    entry: &CapabilityEntry,
    call: &ToolCall,
) -> Result<ToolOutput, ToolError> {
    if !policy.enabled {
        return denied("federation is disabled");
    }
    if entry.kind != CapabilityKind::ExternalAgent {
        return denied("capability is not an external agent");
    }
    let Some(endpoint) = entry.endpoint.as_deref() else {
        return denied("external endpoint is missing");
    };
    let Some(domain) = entry.provider_domain.as_ref() else {
        return denied("provider trust domain is missing");
    };
    let Some(provider_key) = entry.provider_key.as_ref() else {
        return denied("provider verification key is missing");
    };
    if !policy.allowed_domains.contains(domain) {
        return denied("provider trust domain is not allowed by federation policy");
    }
    if !endpoint_allowed(endpoint, &policy.allowed_endpoints) {
        return denied("endpoint is not on the egress allowlist");
    }
    if entry.classification > policy.max_outbound_classification {
        return denied("capability classification exceeds outbound data policy");
    }
    let verifying_key = provider_key.to_key().map_err(|_| {
        ToolError::new(
            ToolErrorKind::Provenance,
            "registered provider key is invalid".to_owned(),
        )
    })?;

    // Deliberately minimal payload: no grant chain, holder key, actor email,
    // memory, checkpoints or internal state leave the runtime.
    let payload = json!({
        "capability": call.capability.to_string(),
        "resource": call.resource.to_string(),
        "input": call.input,
        "task_id": call.task_id.to_string(),
        "tenant": call.tenant.to_string(),
        "requester": call.caller.to_string(),
    });
    let use_a2a = entry.protocols.iter().any(|p| p == "a2a");
    let request_body = if use_a2a {
        json!({
            "jsonrpc": "2.0",
            "id": Uuid::now_v7().to_string(),
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": Uuid::now_v7().to_string(),
                    "role": "user",
                    "parts": [{ "kind": "data", "data": payload }],
                    "metadata": {
                        "agentrelay.capability": call.capability.to_string(),
                        "agentrelay.resource": call.resource.to_string(),
                    }
                }
            }
        })
    } else {
        payload
    };
    let response = client
        .post(endpoint)
        .json(&request_body)
        .send()
        .await
        .map_err(|e| {
            ToolError::new(
                ToolErrorKind::Infrastructure,
                format!("external request failed: {e}"),
            )
        })?;
    let status = response.status();
    let bytes = response.bytes().await.map_err(|e| {
        ToolError::new(
            ToolErrorKind::Infrastructure,
            format!("external response read failed: {e}"),
        )
    })?;
    if bytes.len() > policy.max_response_bytes {
        return Err(ToolError::new(
            ToolErrorKind::SchemaMismatch,
            "external response exceeds the configured size limit".to_owned(),
        ));
    }
    if !status.is_success() {
        return Err(ToolError::new(
            ToolErrorKind::Infrastructure,
            format!("external agent returned HTTP {status}"),
        ));
    }
    let parsed: ExternalResponse = if use_a2a {
        let envelope: Value = serde_json::from_slice(&bytes).map_err(|e| {
            ToolError::new(
                ToolErrorKind::SchemaMismatch,
                format!("invalid A2A response: {e}"),
            )
        })?;
        let artifact = extract_a2a_artifact(&envelope)?;
        serde_json::from_value(artifact).map_err(|e| {
            ToolError::new(
                ToolErrorKind::SchemaMismatch,
                format!("invalid A2A signed artifact: {e}"),
            )
        })?
    } else {
        serde_json::from_slice(&bytes).map_err(|e| {
            ToolError::new(
                ToolErrorKind::SchemaMismatch,
                format!("invalid external response: {e}"),
            )
        })?
    };
    verify_response(parsed, domain, &verifying_key)
}

fn extract_a2a_artifact(envelope: &Value) -> Result<Value, ToolError> {
    if let Some(error) = envelope.get("error") {
        return Err(ToolError::new(
            ToolErrorKind::Infrastructure,
            format!("A2A error response: {error}"),
        ));
    }
    let result = envelope.get("result").ok_or_else(|| {
        ToolError::new(
            ToolErrorKind::SchemaMismatch,
            "A2A response is missing result",
        )
    })?;
    let parts = result
        .get("parts")
        .and_then(Value::as_array)
        .or_else(|| {
            result
                .get("artifacts")
                .and_then(Value::as_array)
                .and_then(|artifacts| artifacts.first())
                .and_then(|artifact| artifact.get("parts"))
                .and_then(Value::as_array)
        })
        .ok_or_else(|| {
            ToolError::new(
                ToolErrorKind::SchemaMismatch,
                "A2A response is missing message or artifact parts",
            )
        })?;
    parts
        .iter()
        .find_map(|part| {
            (part.get("kind").and_then(Value::as_str) == Some("data"))
                .then(|| part.get("data").cloned())
                .flatten()
        })
        .ok_or_else(|| {
            ToolError::new(
                ToolErrorKind::SchemaMismatch,
                "A2A response has no data part",
            )
        })
}

fn verify_response(
    parsed: ExternalResponse,
    domain: &TrustDomain,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<ToolOutput, ToolError> {
    if &parsed.domain != domain {
        return Err(ToolError::new(
            ToolErrorKind::Provenance,
            "response trust domain does not match the registered provider",
        ));
    }
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(parsed.signature.as_bytes())
        .map_err(|_| {
            ToolError::new(
                ToolErrorKind::Provenance,
                "malformed external response signature",
            )
        })?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        ToolError::new(
            ToolErrorKind::Provenance,
            "malformed external response signature",
        )
    })?;
    let signed = external_artifact_bytes(
        &parsed.content,
        &parsed.evidence,
        &parsed.agent,
        parsed.domain.as_str(),
    );
    verifying_key.verify(&signed, &signature).map_err(|_| {
        ToolError::new(
            ToolErrorKind::Provenance,
            "external response signature did not verify",
        )
    })?;
    let mut evidence = parsed.evidence;
    evidence.push(format!("external:{}:{}", parsed.domain, parsed.agent));
    Ok(ToolOutput {
        content: parsed.content,
        evidence,
    })
}
