//! The receiving organization's trust store: which foreign (and local) trust
//! domains it accepts grants from, with which keys, for which capabilities.

use std::collections::BTreeMap;

use agentrelay_core::{Capability, TrustDomain, set_covers};
use serde::{Deserialize, Serialize};

use crate::keys::Jwk;

pub const DEFAULT_MAX_GRANT_TTL_SECONDS: i64 = 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustDomainConfig {
    /// Expected `iss` of root grants from this domain.
    pub issuer: String,
    /// Static JWKS. Every key must carry a `kid`.
    #[serde(default)]
    pub keys: Vec<Jwk>,
    /// Optional JWKS endpoint, fetched once at gateway startup to extend
    /// `keys` with keys the domain publishes for rotation. Requires
    /// `jwks_pin`: a fetched key is kept only if its RFC 7638 thumbprint is
    /// pinned here, so a compromised or spoofed endpoint cannot introduce an
    /// untrusted key. This is a convenience for rotation within an already
    /// trusted keyset, not a substitute for manual key exchange.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub jwks_pin: Vec<String>,
    /// Capabilities this domain's agents may exercise here.
    #[serde(default)]
    pub allow: Vec<Capability>,
    /// Capabilities never accepted from this domain, even if allowed above.
    #[serde(default)]
    pub deny: Vec<Capability>,
    #[serde(default = "default_ttl")]
    pub max_grant_ttl_seconds: i64,
}

fn default_ttl() -> i64 {
    DEFAULT_MAX_GRANT_TTL_SECONDS
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustStore {
    #[serde(rename = "apiVersion", default = "api_version")]
    pub api_version: String,
    #[serde(default)]
    pub trust_domains: BTreeMap<TrustDomain, TrustDomainConfig>,
}

fn api_version() -> String {
    agentrelay_core::API_VERSION.into()
}

impl TrustStore {
    pub fn validate(&self) -> Result<(), String> {
        if self.api_version != agentrelay_core::API_VERSION {
            return Err(format!("unsupported apiVersion {:?}", self.api_version));
        }
        for (name, d) in &self.trust_domains {
            if d.keys.is_empty() && d.jwks_uri.is_none() {
                return Err(format!("trust domain {name}: no keys and no jwks_uri"));
            }
            for k in &d.keys {
                k.to_key()
                    .map_err(|e| format!("trust domain {name}: bad key: {e}"))?;
                if k.kid.as_deref().is_none_or(str::is_empty) {
                    return Err(format!("trust domain {name}: every key needs a kid"));
                }
            }
            if d.jwks_uri.is_some() && d.jwks_pin.is_empty() {
                return Err(format!(
                    "trust domain {name}: jwks_uri requires a non-empty jwks_pin"
                ));
            }
            if d.jwks_uri.is_none() && !d.jwks_pin.is_empty() {
                return Err(format!(
                    "trust domain {name}: jwks_pin set without jwks_uri"
                ));
            }
            if d.max_grant_ttl_seconds <= 0 {
                return Err(format!(
                    "trust domain {name}: max_grant_ttl_seconds must be > 0"
                ));
            }
        }
        Ok(())
    }

    pub fn domain(&self, name: &TrustDomain) -> Option<&TrustDomainConfig> {
        self.trust_domains.get(name)
    }

    /// Does `domain` accept `action` (allowed and not denied)?
    pub fn accepts(&self, domain: &TrustDomain, action: &Capability) -> bool {
        self.domain(domain)
            .is_some_and(|d| set_covers(&d.allow, action) && !set_covers(&d.deny, action))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(jwks_uri: Option<&str>, jwks_pin: Vec<String>, keys: Vec<Jwk>) -> TrustStore {
        let mut trust_domains = BTreeMap::new();
        trust_domains.insert(
            TrustDomain::parse("acme.example").unwrap(),
            TrustDomainConfig {
                issuer: "https://acme.example".into(),
                keys,
                jwks_uri: jwks_uri.map(str::to_owned),
                jwks_pin,
                allow: vec![],
                deny: vec![],
                max_grant_ttl_seconds: DEFAULT_MAX_GRANT_TTL_SECONDS,
            },
        );
        TrustStore {
            api_version: agentrelay_core::API_VERSION.into(),
            trust_domains,
        }
    }

    #[test]
    fn jwks_uri_without_pin_is_rejected() {
        assert!(
            domain(Some("https://acme.example/jwks"), vec![], vec![])
                .validate()
                .is_err()
        );
    }

    #[test]
    fn jwks_pin_without_uri_is_rejected() {
        let jwk = crate::keys::KeyPair::generate().public_jwk();
        assert!(
            domain(None, vec!["abc".into()], vec![jwk])
                .validate()
                .is_err()
        );
    }

    #[test]
    fn jwks_uri_alone_is_allowed_without_static_keys() {
        assert!(
            domain(
                Some("https://acme.example/jwks"),
                vec!["abc".into()],
                vec![]
            )
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn no_keys_and_no_jwks_uri_is_rejected() {
        assert!(domain(None, vec![], vec![]).validate().is_err());
    }
}
