//! Tool execution boundary used by the runtime.

use agentrelay_core::{AgentId, Capability, ResourcePattern, TrustDomain};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::registry::CapabilityEntry;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub op_id: String,
    /// Stable across retries of the same operation. Tools that cause side
    /// effects must deduplicate on this key.
    pub idempotency_key: String,
    pub capability: Capability,
    pub resource: ResourcePattern,
    pub value: Option<u64>,
    pub input: Value,
    pub caller: AgentId,
    pub tenant: TrustDomain,
    pub task_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolOutput {
    pub content: Value,
    #[serde(default)]
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolErrorKind {
    Infrastructure,
    Model,
    ToolUnavailable,
    InvalidArguments,
    SchemaMismatch,
    MissingCapability,
    RateLimited,
    Timeout,
    ContextExhausted,
    DataRetrieval,
    Concurrency,
    SoftwareBug,
    Authorization,
    Budget,
    Federation,
    Provenance,
}

impl ToolErrorKind {
    /// Authorization and budget failures are security boundaries, not bugs.
    /// They are never recovered around.
    pub fn is_recoverable(self) -> bool {
        !matches!(
            self,
            ToolErrorKind::Authorization
                | ToolErrorKind::Budget
                | ToolErrorKind::Federation
                | ToolErrorKind::Provenance
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolError {
    pub kind: ToolErrorKind,
    pub message: String,
}

impl ToolError {
    pub fn new(kind: ToolErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for ToolError {}

#[async_trait]
pub trait Tool: Send + Sync {
    fn descriptor(&self) -> CapabilityEntry;
    async fn invoke(&self, call: ToolCall) -> Result<ToolOutput, ToolError>;
}
