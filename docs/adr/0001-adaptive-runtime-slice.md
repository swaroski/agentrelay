# ADR 0001: Adaptive runtime slice inside the monorepo

Date: 2026-12-19
Status: accepted for the slice

## Context

Nexum v0.1 enforces identity, delegation, policy and audit at the gateway. The
adaptive platform brief asks for discovery, spawning, collaboration, recovery,
memory and learning while keeping the existing security core independent and
reusable.

## Decision

1. Add one crate, `nexum-runtime`, in the existing monorepo rather than split
   modules into separate services or crates.
2. Reuse `nexum-core` capability and resource attenuation, `nexum-policy`
   policy sets, and `nexum-audit` hash-chained records. Do not create a second
   authorization model.
3. Represent runtime authority as structured per-agent records for the slice.
   Signed `nexum-grant` chains are the target delegation format and will be
   minted per spawned agent in the next step.
4. Drive execution through serializable phases and `step()`, so task state is
   durable at every transition and checkpoint/restore does not depend on
   process memory. Agents wake from durable mailboxes.
5. Keep planning deterministic in tests. A planner trait and model adapter are
   deferred until the authorization boundary can be tested around them.
6. Validate learned procedures by replaying configured cases against baseline
   and candidate behavior. Promotions require all cases to pass, no regression
   and measurable improvement; the proposer cannot promote its own candidate.

## Consequences

- The slice integrates with existing policy, attenuation and audit today
  without changing gateway behavior.
- Runtime child agents are not yet verifiable by a separate Nexum gateway
  until signed grants are minted.
- One-process execution limits throughput and parallelism; the phase model
  leaves room for leased workers to claim steps later.
- Deterministic validation is narrow but testable and does not claim general
  harness optimization.
