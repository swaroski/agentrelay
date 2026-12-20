---
title: HTTP API
description: The decision API, enforcement proxies, health and metrics.
---

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/authorize` | Ask for a decision |
| `POST` | `/mcp/{server}` | Authorize an MCP JSON-RPC message, then forward it |
| `POST` | `/a2a/{agent}` | Authorize an A2A JSON-RPC message, then forward it |
| any | `/proxy/{name}/*` | Authorize a REST call by method and path, then forward it |
| any | `/v1/ext_authz/*` | Envoy `ext_authz` HTTP check: decide only, never forward |
| `GET` | `/healthz` | `ok` |
| `GET` | `/metrics` | Prometheus text |

## Credentials

Credentials travel in headers so the proof can sign the exact body:

| Header | Value |
|---|---|
| `AgentRelay-Grant` | compact grants, comma-separated, root first |
| `AgentRelay-Proof` | proof of possession signed by the leaf holder over this body |
| `AgentRelay-Approval` | approval id, when retrying an approved request |
| `traceparent` | optional W3C trace context; only links tracing |

AgentRelay credentials and `Authorization` are never forwarded to upstreams.

## `POST /v1/authorize`

```json
{
  "action": "quote.create",
  "resource": "supplier://abc/quote/new",
  "value": 250000,
  "attributes": {}
}
```

`action` and `resource` must be exact (no wildcards). Unknown fields are
rejected (`NX-5001`).

| Outcome | HTTP status |
|---|---|
| `ALLOW` | 200 |
| `REQUIRE_APPROVAL` | 202 |
| `DENY` | 403 |

```json
{
  "decision": {
    "outcome": "REQUIRE_APPROVAL",
    "decision_id": "…",
    "request_id": "…",
    "matched_policy": "abc-supplier-v1",
    "matched_rule": "quote-needs-approval",
    "reason_codes": ["approval_required"],
    "obligations": [{ "type": "human_approval", "approval_id": "…" }],
    "expires_at": "2026-11-02T15:15:08Z"
  },
  "code": "NX-4002",
  "message": "Policy requires human approval for this action."
}
```

## MCP and A2A proxies

Denied and approval-required messages are answered by the gateway with a
JSON-RPC error carrying the same decision body in `error.data`: code `-32001`
for `DENY` (HTTP 403) and `-32002` for `REQUIRE_APPROVAL` (HTTP 202). The
upstream is never called. See the [MCP](../../guides/mcp/) and
[A2A](../../guides/a2a/) guides for the action mapping.

## REST reverse proxy and `ext_authz`

`proxy.{name}.routes` in `agentrelay.yaml` maps `"METHOD /path"` (or
`"METHOD /prefix/*"` for a prefix match) to a capability. `/proxy/{name}/...`
authorizes the call against that mapping and forwards it to `proxy.{name}.url`
on `ALLOW`, returning the same decision body as `/v1/authorize` otherwise.

`/v1/ext_authz/...` makes the same decision against the merged route tables
of every configured `proxy` upstream, but never forwards: it's built for
Envoy's HTTP `ext_authz` filter, which calls out for a decision and then
forwards the real request itself. Configure the filter with
`path_prefix: /v1/ext_authz` so Envoy sends the original method and path
here.
