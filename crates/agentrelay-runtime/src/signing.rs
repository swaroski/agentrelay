//! Signing context and holder keys for runtime agent grants.
//!
//! The runtime issues a root EdDSA grant for the coordinator from a configured
//! organization key, then each spawned agent receives an attenuated child
//! grant signed by its parent's holder key. The same `agentrelay-grant` verifier
//! used by the gateway checks chains and proofs at every boundary.

use agentrelay_grant::{Jwk, KeyPair, TrustStore};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone)]
pub struct SigningContext {
    pub trust: TrustStore,
    /// Expected root `iss`, matching the tenant trust-domain config.
    pub issuer: String,
    /// Organization key that signs root grants.
    pub issuer_key: KeyPair,
    /// Audience for grants and proofs (normally the tenant gateway domain).
    pub audience: String,
    pub proof_max_age_seconds: i64,
    pub clock_skew_seconds: i64,
}

impl std::fmt::Debug for SigningContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningContext")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field(
                "trust_domains",
                &self.trust.trust_domains.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// A holder private key stored on an agent record so checkpoints can resume.
///
/// Local development representation. Production deployments should keep agent
/// keys in a KMS or per-agent process and persist only a key reference.
#[derive(Clone)]
pub struct AgentKey(KeyPair);

impl AgentKey {
    pub fn generate() -> Self {
        Self(KeyPair::generate())
    }

    pub fn public_jwk(&self) -> Jwk {
        self.0.public_jwk()
    }

    pub(crate) fn pair(&self) -> &KeyPair {
        &self.0
    }
}

impl std::fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgentKey(<redacted>)")
    }
}

impl Serialize for AgentKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_json())
    }
}

impl<'de> Deserialize<'de> for AgentKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        KeyPair::from_json(&text)
            .map(Self)
            .map_err(|e| D::Error::custom(format!("invalid agent key: {e}")))
    }
}
