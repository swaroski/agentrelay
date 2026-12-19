//! Framework-neutral planning interface and an OpenAI-compatible adapter.
//!
//! A planner proposes requirements for an objective. Its output is data: the
//! runtime validates it into a `SwarmSpec`, then discovery, spawning and
//! authorization run unchanged. A planner cannot grant capabilities, choose
//! policy outcomes or bypass signed delegation.

use std::collections::BTreeMap;

use agentrelay_core::{Capability, ResourcePattern, TrustDomain};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::spec::{AcceptanceCheck, LearningSpec, LimitsSpec, Topology};

#[derive(Debug, Clone)]
pub struct PlanTemplate {
    pub name: String,
    pub tenant: TrustDomain,
    pub objective: String,
    pub acceptance: Vec<String>,
    pub checks: Vec<AcceptanceCheck>,
    pub topology: Topology,
    pub limits: LimitsSpec,
    pub learning: LearningSpec,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvailableCapability {
    pub capability: Capability,
    pub description: String,
    #[serde(default)]
    pub required_inputs: Vec<String>,
    pub cost: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannerContext {
    pub objective: String,
    pub tenant: TrustDomain,
    pub allowed_capabilities: Vec<Capability>,
    pub allowed_resources: Vec<ResourcePattern>,
    pub available_capabilities: Vec<AvailableCapability>,
    pub max_requirements: usize,
    /// Optional harness system prompt; `None` uses the adapter default.
    pub system_prompt: Option<String>,
}

/// A harness variant for held-out optimization: a system prompt override and
/// per-capability description overrides handed to the planner. It cannot
/// alter grants, policy or execution authority.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessVariant {
    #[serde(default)]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub description_overrides: BTreeMap<Capability, String>,
}

impl HarnessVariant {
    pub fn apply(&self, context: &mut PlannerContext) {
        if let Some(prompt) = &self.system_prompt {
            context.system_prompt = Some(prompt.clone());
        }
        for capability in &mut context.available_capabilities {
            if let Some(description) = self.description_overrides.get(&capability.capability) {
                capability.description = description.clone();
            }
        }
    }
}

pub const DEFAULT_SYSTEM_PROMPT: &str = "You plan a task as requirements for a security-enforced agent runtime. Reply with one JSON object only: {\"requirements\":[{\"name\":\"...\",\"capability\":\"exact.capability\",\"resource\":\"exact-resource-uri\",\"input\":{},\"include_previous_findings\":false,\"value\":null}],\"acceptance\":[\"...\"]}. Use only capabilities in available_capabilities and resources within allowed_resources. Do not invent capabilities. You cannot grant permissions; policy and delegated authority decide what runs.";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedRequirement {
    pub name: String,
    pub capability: String,
    pub resource: String,
    #[serde(default)]
    pub input: Value,
    #[serde(default)]
    pub include_previous_findings: bool,
    #[serde(default)]
    pub value: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedObjective {
    pub requirements: Vec<PlannedRequirement>,
    #[serde(default)]
    pub acceptance: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum PlannerError {
    #[error("planner transport error: {0}")]
    Http(String),
    #[error("planner output invalid: {0}")]
    Invalid(String),
}

#[async_trait]
pub trait Planner: Send + Sync {
    async fn plan(&self, context: &PlannerContext) -> Result<PlannedObjective, PlannerError>;
}

/// OpenAI-compatible chat completions adapter with strict JSON output.
pub struct OpenAiCompatiblePlanner {
    pub endpoint: String,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout_ms: u64,
    http: reqwest::Client,
}

impl std::fmt::Debug for OpenAiCompatiblePlanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenAiCompatiblePlanner")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl OpenAiCompatiblePlanner {
    pub fn new(
        endpoint: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<String>,
        timeout_ms: u64,
    ) -> Result<Self, PlannerError> {
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_millis(timeout_ms))
            .timeout(std::time::Duration::from_millis(timeout_ms))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| PlannerError::Http(e.to_string()))?;
        Ok(Self {
            endpoint: endpoint.into(),
            model: model.into(),
            api_key,
            timeout_ms,
            http,
        })
    }
}

fn strip_code_fence(text: &str) -> &str {
    if let Some(rest) = text
        .strip_prefix("```json")
        .or_else(|| text.strip_prefix("```"))
    {
        rest.trim_end_matches("```").trim()
    } else {
        text
    }
}

#[async_trait]
impl Planner for OpenAiCompatiblePlanner {
    async fn plan(&self, context: &PlannerContext) -> Result<PlannedObjective, PlannerError> {
        let system = context
            .system_prompt
            .as_deref()
            .unwrap_or(DEFAULT_SYSTEM_PROMPT);
        let user = serde_json::to_string(&json!({
            "objective": context.objective,
            "allowed_capabilities": context.allowed_capabilities,
            "allowed_resources": context.allowed_resources,
            "available_capabilities": context.available_capabilities,
            "max_requirements": context.max_requirements,
        }))
        .unwrap_or_default();
        let body = json!({
            "model": self.model,
            "temperature": 0,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user },
            ],
        });
        let mut request = self.http.post(&self.endpoint).json(&body);
        if let Some(key) = &self.api_key {
            request = request.bearer_auth(key);
        }
        let response = request
            .send()
            .await
            .map_err(|e| PlannerError::Http(e.to_string()))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|e| PlannerError::Http(e.to_string()))?;
        if !status.is_success() {
            return Err(PlannerError::Http(format!(
                "planner returned HTTP {status}"
            )));
        }
        let envelope: Value = serde_json::from_slice(&bytes)
            .map_err(|e| PlannerError::Invalid(format!("response is not JSON: {e}")))?;
        let content = envelope
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .ok_or_else(|| PlannerError::Invalid("missing choices[0].message.content".into()))?;
        serde_json::from_str::<PlannedObjective>(strip_code_fence(content.trim()))
            .map_err(|e| PlannerError::Invalid(format!("planned objective invalid: {e}")))
    }
}
