# ADR 0002: Signed grant chains for runtime agents

Date: 2026-12-19
Status: accepted

## Context

ADR 0001 kept runtime delegation as structured per-agent records for the first
slice. That made the runtime depend on its own record checks instead of the
existing gateway verifier, and a runtime child could not be verified elsewhere
from its grant alone.

## Decision

1. Add `SigningContext` with a trust store, issuer string, organization key,
   audience and proof settings. `RuntimeConfig` requires it.
2. `prepare` issues a root EdDSA grant for the coordinator from the configured
   organization key. Its capabilities and delegable capabilities come from the
   `UserGrant`, its lifetime is capped by the trust domain `max_grant_ttl_seconds`,
   and its remaining delegation depth comes from the swarm limits.
3. Each spawn signs an attenuated child grant with the parent holder key using
   `agentrelay_grant::child_claims` and `sign_grant`. The child keeps the full chain
   root first and its own holder key.
4. `Authority` creates a fresh holder-of-key proof over the action, resource
   and value, verifies the chain and proof with `agentrelay_grant::Verifier`, then
   builds the canonical request with `VerifiedChain::to_request`. Action
   authority, trust-domain acceptance and policy checks follow. Spawn requests
   verify the parent chain and proof before the `agent.spawn` policy check.
5. Revocation checks flow through the same `RevocationList` adapter over swarm
   state, so revoking a parent denies descendants as well.
6. Holder keys are serialized in agent records so checkpoint restore can
   continue. This is a local development representation; production moves keys
   to a KMS or per-agent process.

## Consequences

- Runtime authorization now follows the same chain and proof rules as the
  gateway. A widened mutable runtime record does not widen signed authority.
- Proof creation happens in process because the runtime acts as the holder.
  Isolation of keys per agent process remains future work.
- Tests must share one signing context across runtimes when a checkpoint is
  restored, because a new organization key invalidates earlier root grants.
