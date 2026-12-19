//! External agent federation over HTTP JSON.
//!
//! Outbound calls are gated by an explicit policy: enabled flag, provider
//! trust domain allowlist, endpoint allowlist and maximum outbound data
//! classification. Only the capability, resource, requirement input, task id,
//! tenant and caller id leave the runtime. Responses must carry an Ed25519
//! signature from the provider key registered with the capability, and their
//! content is stored as untrusted finding data.

use base64::Engine;
use ed25519_dalek::{Signature, Verifier};
use nexum_core::TrustDomain;
use serde::Deserialize;
use serde_json::{Value, json};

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

fn endpoint_allowed(endpoint: &str, allowed: &[String]) -> bool {
    allowed
        .iter()
        .any(|a| endpoint == a || (a.ends_with('/') && endpoint.starts_with(a)))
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
    let request_body = json!({
        "capability": call.capability.to_string(),
        "resource": call.resource.to_string(),
        "input": call.input,
        "task_id": call.task_id.to_string(),
        "tenant": call.tenant.to_string(),
        "requester": call.caller.to_string(),
    });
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
    let parsed: ExternalResponse = serde_json::from_slice(&bytes).map_err(|e| {
        ToolError::new(
            ToolErrorKind::SchemaMismatch,
            format!("invalid external response: {e}"),
        )
    })?;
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
