# Roadmap

Stability labels: **experimental** (may change or disappear) → **alpha**
(shape settling, breaking changes possible) → **beta** (breaking changes only
with a migration path) → **stable**. All APIs are `agentrelay.dev/v1alpha1` today.

AgentRelay is organized as product tracks around one runtime. The runtime never
depends on the others. Design and sequencing: [docs/PLATFORM.md](docs/PLATFORM.md).

## Next up

In priority order. Each item is small enough to be one pull request or one
decision; the tracks below hold the longer-term list.

**Decisions needed**

1. **Identity beyond Ed25519.** SPIRE SVIDs, OIDC and RFC 8693 token exchange
   need ES256/RS256 or mTLS, which relaxes the Ed25519-only rule. Decide the
   algorithm policy, then build SPIRE JWT-SVID as the first holder proof.
2. **crates.io names.** `agentrelay` and `agentrelay-core` belong to other projects.
   Pick a prefix (e.g. `agentrelay-cli` + `agentrelay-authz-*`) or stay on GitHub
   releases and ghcr.io only. Publishing also needs a `CARGO_REGISTRY_TOKEN`
   secret.
3. **`unsafe` badge.** The README says "unsafe: forbidden", true for runtime
   crates only; the playground's wasm shim uses ~40 lines. Reword the badge,
   or move the playground to `wasm-bindgen` and drop the shim.

**Credibility**

4. Independent security review of `agentrelay-grant` (verifier, proofs) and the
   gateway pipeline; publish the report.
5. Get 10–20 external developers through the cross-company demo and the
   playground; collect where the model breaks.
6. Benchmarks in CI: chain verification, policy evaluation, audit write,
   end-to-end decision latency.

**Developer**

7. Framework examples (CrewAI, Mastra, OpenAI Agents SDK, Google ADK) using
   the TypeScript and Python clients.
8. Versioned docs from v0.2; GitHub Discussions and a public RFC process.
9. **Gateway dry-run mode.** A config/CLI flag that evaluates every request
   and logs the decision as usual but never forwards or denies for real,
   for safe policy rollout in production (inspired by freefall's
   dry-run/background/drive/guide autonomy levels).
10. **Kill switch.** An endpoint/CLI command that instantly halts all
    activity for a subject (fast-path, independent of the revocation list
    and its propagation), separate from existing grant/key/trust-domain
    revocation.

## Shipped (v0.1)

| Area | Status |
|---|---|
| Canonical model, SPIFFE IDs, capability/resource patterns | alpha |
| Delegation grants (EdDSA JWS), attenuation, chain verification | alpha |
| Proof of possession, replay protection | alpha |
| Local trust store with per-domain allow/deny | alpha |
| Local revocation (agent, grant, key, trust domain) | alpha |
| Built-in policy engine, `policies validate/test` | alpha |
| ALLOW / DENY / REQUIRE_APPROVAL with single-use, request-bound approvals | alpha |
| Hash-chained audit (JSONL, SQLite) | alpha |
| REST decision API | alpha |
| MCP enforcement proxy (2026-07-28, Streamable HTTP) | experimental |
| A2A v1.0 JSON-RPC enforcement proxy, Agent Card export | experimental |
| Authority tracing: `agentrelay.authorize` spans, semantic conventions, security events, OTLP export, `traceparent` correlation, `agentrelay trace inspect` | experimental |
| AgentRelay Eval: `EvalSuite` DSL, `agentrelay eval run`, 12 built-in attacks, official suite, GitHub Action | experimental |
| Prometheus metrics | experimental |
| Docs site, generated reason-code and CLI reference, browser playground (wasm) | experimental |
| Administrative audit events, `policies simulate`, eval baselines | experimental |
| OPA policy provider | experimental |
| Local console, `risk scan`, passive A2A discovery | experimental |
| Local agent registry, Python client, LangGraph example | experimental |
| Signed trust/policy bundles (RFC 7515 JSON Serialization, multi-signature), `jwks_uri` pinning, proof-trace binding (`tid`), per-subject rate limiting, native TLS/mTLS listener, JSONL cross-process writer lock, SQLite-shared replay cache | experimental |
| Cedar policy provider | experimental |
| `trust simulate` for proposed trust-store changes | experimental |
| Policy/trust impact and eval-regression PR comments from the GitHub Action | experimental |
| HTTP reverse-proxy mode (`/proxy/{name}`), Envoy `ext_authz` endpoint | experimental |
| TypeScript client | experimental |
| MCP server discovery (`agentrelay discover mcp`), Kubernetes Service discovery (`agentrelay discover kubernetes`) | experimental |
| Release binaries (Linux, macOS, Windows), container on ghcr.io, SBOM, build provenance | v0.1.0 |

## Runtime

* **Identity:** SPIFFE/SPIRE (JWT-SVID / X.509-SVID as holder proof), OIDC and
  workload identity federation for issuers (Entra ID, Okta, Auth0, AWS IAM,
  GCP Workload Identity, Kubernetes service accounts).
* **Delegation:** RFC 8693 token-exchange endpoint to mint root grants from an
  IdP token; track emerging agent-authorization standards.
* **Federation:** `jwks_uri` pinning and signed trust/policy bundles shipped;
  SPIFFE federation still planned.
* **Policy adapters:** evaluate Cerbos, SpiceDB behind
  `PolicyDecisionPoint` (OPA and Cedar shipped).
* **Gateway:** HTTP reverse-proxy mode, Envoy `ext_authz`, native rustls
  listener and mTLS, and a replay cache and state shared across replicas on
  one SQLite file, shipped. Per-subject rate limiting is still in-memory and
  single-process; a shared store is needed for a limit enforced across
  replicas.
* **Config:** signed, versioned, rollback-capable policy/trust bundles.
* **Keys:** KMS/HSM signers (AWS KMS, Azure Key Vault, GCP KMS, Vault Transit,
  PKCS#11).
* **Audit:** PostgreSQL, Kafka, OpenTelemetry logs, SIEM; external anchoring
  of chain heads. JSONL cross-process writer lock shipped.
* **Tracing:** stage timing histograms; proof-bound trace ids; field
  redaction.
* **Performance:** benchmarks with history in CI (verification, policy,
  audit write, end-to-end).
* **Distribution:** crates.io (see Next up), Homebrew, Helm. GitHub
  releases, ghcr.io, SBOM and provenance shipped in v0.1.0.

## Eval

* Simulation for OPA and Cedar policies (`policies simulate` covers the
  built-in engine; `trust simulate` for trust-store changes shipped).
* GitLab and Azure DevOps templates (GitHub Action PR comments shipped).
* Larger attack library; protocol scenarios through the live proxy path.
* Model-generated adversarial variants (prompt injection, encoded arguments),
  always scored deterministically on whether an unauthorized action was allowed.

## Console

* **Local console:** eval-run history, risk findings and policy diffs in the UI.
* **Later, only with external demand:** hosted/hybrid/private control plane
  with fleet, central audit, trust graph, explainable risk, approvals,
  GitOps-driven policy distribution, SSO/RBAC.
* **Discovery:** passive A2A Agent Cards, MCP `initialize` and annotated
  Kubernetes Services shipped (`agentrelay discover a2a/mcp/kubernetes`).

## Hub

* Private enterprise agent directory (Agent Cards + AgentRelay trust metadata).
* Later: federated directories where organizations publish only what they
  choose. Not an open marketplace.

## Developer

* Framework adapters: CrewAI, Mastra, OpenAI Agents SDK, Semantic Kernel,
  Google ADK. Go client (TypeScript shipped).
* Docs: framework and identity guides, versioned docs from v0.2.
* Community: GitHub Discussions, public RFCs for major changes.

## Not planned

An LLM, an agent framework, an LLM-observability product, MCP/A2A
replacements, a proprietary PKI or cryptography, a full IAM provider, a
secrets vault, agent hosting, prompt management, model routing, or any
requirement to use a AgentRelay service for authorization.
