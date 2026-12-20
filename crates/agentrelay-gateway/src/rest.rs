//! Generic HTTP reverse-proxy mode: authorize an arbitrary REST call by
//! method and path (there's no JSON-RPC envelope to read an action from),
//! then forward it unchanged. The same route table also backs the
//! Envoy `ext_authz` HTTP check endpoint in [`crate::server`], which never
//! forwards anything itself — Envoy does that.

use std::collections::BTreeMap;

use agentrelay_core::{Capability, ReasonCode, ResourcePattern};

use crate::authorizer::Normalized;

/// The longest matching route wins. `"METHOD /prefix/*"` matches `/prefix`
/// and anything under it; `"METHOD /path"` matches only that exact path.
pub fn route(
    routes: &BTreeMap<String, Capability>,
    method: &str,
    path: &str,
) -> Option<Capability> {
    if let Some(c) = routes.get(&format!("{method} {path}")) {
        return Some(c.clone());
    }
    routes
        .iter()
        .filter_map(|(k, c)| {
            let (m, p) = k.split_once(' ')?;
            let prefix = p.strip_suffix("/*")?;
            (m == method && (path == prefix || path.starts_with(&format!("{prefix}/"))))
                .then_some((prefix.len(), c))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, c)| c.clone())
}

pub fn normalize(
    name: &str,
    method: &str,
    path: &str,
    routes: &BTreeMap<String, Capability>,
) -> Result<Normalized, ReasonCode> {
    let action = route(routes, method, path).ok_or(ReasonCode::InvalidRequest)?;
    normalized(name, method, path, action)
}

pub fn normalized(
    name: &str,
    method: &str,
    path: &str,
    action: Capability,
) -> Result<Normalized, ReasonCode> {
    let resource = ResourcePattern::parse(&format!("http://{name}{path}"))
        .map_err(|_| ReasonCode::InvalidRequest)?;
    Ok(Normalized {
        action,
        resource,
        value: None,
        protocol: "http",
        attributes: BTreeMap::from([
            ("http.method".to_string(), method.into()),
            ("http.path".to_string(), path.into()),
        ]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes() -> BTreeMap<String, Capability> {
        BTreeMap::from([
            (
                "GET /orders/*".to_string(),
                Capability::parse("orders.read").unwrap(),
            ),
            (
                "POST /orders".to_string(),
                Capability::parse("orders.create").unwrap(),
            ),
        ])
    }

    #[test]
    fn exact_match_wins_over_prefix() {
        let r = routes();
        assert_eq!(
            route(&r, "POST", "/orders").unwrap().to_string(),
            "orders.create"
        );
    }

    #[test]
    fn prefix_matches_any_suffix() {
        let r = routes();
        assert_eq!(
            route(&r, "GET", "/orders/42").unwrap().to_string(),
            "orders.read"
        );
    }

    #[test]
    fn unmatched_route_is_none() {
        let r = routes();
        assert!(route(&r, "DELETE", "/orders/42").is_none());
    }

    #[test]
    fn normalize_builds_a_resource_from_name_and_path() {
        let n = normalize("shop", "GET", "/orders/42", &routes()).unwrap();
        assert_eq!(n.resource.to_string(), "http://shop/orders/42");
    }
}
