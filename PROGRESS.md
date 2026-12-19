# Progress

Last updated: 2026-12-19.

## Completed

### Existing platform (v0.1)

The existing workspace was verified with `cargo test --workspace` before
changes. Its crates were kept intact: `nexum-core`, `nexum-grant`,
`nexum-policy`, `nexum-audit`, `nexum-gateway`, `nexum-sim`,
`nexum-playground`, and `nexum-cli`.

One addition to `nexum-audit`: `MemoryAudit`, an in-memory `AuditLog` sink that
uses the same hash chaining as the file and SQLite sinks.

### Runtime slice (`crates/nexum-runtime`)

- Declarative `SwarmSpec` YAML with strict unknown-field rejection, requirement
  validation, limits and learning configuration.
- Capability registry with structured filters, tenant visibility, availability,
  lexical relevance and reliability ranking. Discovery does not check
  authority.
- On-demand specialist spawning with capability and resource attenuation,
  value limit checks, depth limit, per-parent spawn limit and agent cap.
- Signed delegation: the runtime issues an EdDSA root grant from the
  configured organization key, signs attenuated child grants with the parent
  holder key, and creates holder-of-key proofs over each action. Verification
  uses `nexum-grant::Verifier` against the trust store and revocation list,
  then delegated authority, trust acceptance and policy are checked. Audit
  records include the verified grant chain ids.
- Policy check for `agent.spawn` on the swarm agent namespace and policy check
  for each concrete action before tool execution. Deny and approval outcomes
  are denied; audit append failure fails closed.
- Agent lifecycle states and event-driven wake-up on mailbox delivery.
- Durable in-memory messages with sender, recipient, tenant, task and swarm
  IDs, correlation and causation IDs, timestamp, expiration, type,
  classification, provenance, version, dedup key, delivery flag and expiration
  flag. Mailbox backpressure limit enforced.
- Budget accounting at spawn and per tool call. Failed calls consume budget;
  budget exhaustion stops execution without recovery.
- Failure classification and bounded recovery for tool failures. Authorization
  and budget failures are never recovered around. Recovery selects an
  available alternative provider for the same capability.
- Deterministic acceptance evaluation with result consolidation, checks and
  run metrics.
- Experiential memory: tenant-scoped episodes, procedures and knowledge
  entries with provenance, classification, confidence and validation status.
  Cross-tenant retrieval is rejected.
- Learning loop: recovery produces a quarantined procedure candidate; a
  validation suite compares candidate trials against baseline trials; the
  candidate deploys only when every case passes with measured improvement and
  no case regresses, including protected cases. Deployed procedures are reused
  only within the same tenant.
- Checkpoint and restore of full swarm state, including a SQLite checkpoint
  store with save, load, list and delete. Completed operations are not
  re-invoked after resume; tool calls carry stable idempotency keys.
- Peer topology: workers get a shared task board, claim requirements with
  exclusive leases carrying monotonic fencing tokens and expiry, pass a lease
  recheck at the execution boundary, and broadcast findings to every active
  peer. No coordinator task assignments are sent in peer mode.
- Federation slice: external agent entries with endpoint, provider domain and
  pinned Ed25519 key; explicit federation policy (enabled flag, domain and
  endpoint allowlists, outbound classification ceiling, timeout, response size
  limit); minimal outbound payload; signed response artifact verification;
  non-recoverable federation and provenance failures. Disabled federation,
  disallowed domain, non-allowlisted endpoint and over-classified data are
  rejected before any outbound call.

- Planner interface: `Planner` trait, `PlanTemplate`, `PlannerContext`,
  `PlannedObjective` and an `OpenAiCompatiblePlanner` with strict JSON output.
  `Runtime::plan` builds a capability catalog without endpoints, grants or
  keys, validates the proposed requirements into a `SwarmSpec`, rejects
  wildcards, empty plans and over-limit requirement counts, and leaves
  authorization to the normal execution path.

- Evaluation exposes per-agent contributions: tool calls, failed calls,
  findings, cost, messages sent and messages received. Run metrics stay
  aligned with the sum of contributions.
- Memory lifecycle: validation transitions with version bump, tenant-scoped
  deletion of knowledge, procedure lifecycle transitions such as rollback and
  deprecation, and tenant purge of knowledge, episodes and procedures.
- Policy reload: `Runtime::set_policy` replaces the policy set used by the
  next authorization check, including for agents already running.

### Tests

`cargo test -p nexum-runtime`: 16 integration tests passed.

| Test | Result |
|---|---|
| `vertical_slice_discovers_recovers_evaluates_learns_and_reuses` | passed |
| `regression_candidate_is_rejected_and_not_deployed` | passed |
| `budget_protection_stops_recovery_and_recursive_spawning` | passed |
| `authorization_denies_out_of_grant_resources_and_policy_denials_are_not_recovered` | passed |
| `revocation_mid_execution_denies_subsequent_actions` | passed |
| `checkpoint_resume_does_not_duplicate_completed_operations` | passed |
| `prompt_injected_tool_output_cannot_change_policy` | passed |
| `memory_isolation_blocks_cross_tenant_retrieval` | passed |
| `signed_grant_limits_authority_even_if_runtime_record_is_tampered` | passed |
| `sqlite_checkpoint_survives_store_reopen` | passed |
| `decentralized_peer_mode_uses_leases_and_broadcasts_findings` | passed |
| `external_agent_collaboration_enforces_egress_policy_and_provenance` | passed |
| `planner_proposals_are_validated_and_cannot_escalate_authority` | passed |
| `contribution_metrics_attribute_cost_findings_and_messages` | passed |
| `memory_lifecycle_validates_retires_and_purges` | passed |
| `policy_reload_applies_to_running_agents_immediately` | passed |

## Known limitations

- The OpenAI-compatible planner adapter was tested against a local fake
  server, not a live model provider. Discovery and provider selection remain
  deterministic; there is no per-agent cognitive loop that reacts to messages
  beyond the fixed phase machine.
- The runtime holds holder private keys in process and serializes them in
  checkpoints so runs can resume. Production should move keys to a KMS or a
  per-agent process.
- Single-process deterministic execution. No parallel agent workers.
- Recovery stays within one capability and its registered providers.
- Memory retrieval is token overlap based. No embeddings, decay, contradiction
  resolution or temporal validity. Deletion covers one entry or a whole
  tenant; selective cleanup of derived training data is future work.
- Validation cases are supplied by configuration. There is no curriculum
  generator or harness optimizer.
- Federation covers HTTP JSON endpoints with signed responses. A2A JSON-RPC
  Agent Card import, external registry persistence, negotiation contracts,
  cancellation and revocation propagation are not implemented. External
  capability entries are not serialized in checkpoints.
- Code mode, software repair, collaborative training and distributed storage
  are not implemented.
- The runtime has no HTTP API or CLI command yet. It is a library with tests.

## Remaining work

1. Live-provider smoke tests and prompt regression fixtures for the planner
   adapter; optional per-agent reasoning interface.
2. PostgreSQL checkpoints and shared leases for multiple workers.
3. Peer mode extensions: independent verification agents, contribution
   scoring, communication-cost measurement, competing teams, hierarchical and
   emergent topologies, decentralized spawning requests.
4. Full A2A JSON-RPC adapter, external discovery registry, delegation
   contracts and revocation propagation for federation.
5. Diagnostic and repair pipeline with sandboxed worktrees and regression
   gates.
6. Harness optimization candidates, including prompt and tool-description
   variants, evaluated on held-out cases.
7. Trajectory export and external training adapters.
8. HTTP API, CLI surface and console views driven by exported state and audit.
9. Remaining acceptance tests from the program brief: federation, permanent
   repair, held-out harness optimization, live LangGraph adoption, and
   matched-budget single-agent versus swarm cost comparison.

## Technical debt

- `Runtime::handle_tool_failure` records one failure record per attempt and a
  second recovery-exhausted record; the count is intentional for the slice and
  should be normalized when metrics become public.
- `check_spawn` maps agent and spawn limit denials to
  `DelegationDepthPolicy` and budget denials to `LimitEscalation` in audit
  reason codes, with details in `detail`. Dedicated codes can be added later
  without changing existing ones.
- Message storage is a `Vec` with linear dedup scans. Replace with indexes when
  message volume matters.
- Validation trials share the same audit sink and tools as the real run. Side
  effecting tools need idempotency keys or a separate validation tool set.
- Peer mode spawns one worker per requirement with the union of requirement
  capabilities. If any requirement exceeds the parent grant the worker spawn
  is denied for the whole union instead of per requirement; refine to per
  requirement workers when mixed-grant objectives appear.
- `RuntimeError` covers runtime orchestration failures; tool failures are
  recorded in state. Keep that split when adding adapters.
- `chrono` is flagged unmaintained by RustSec (RUSTSEC-2026-0543). It is
  ignored in `deny.toml` with an expiry; migrate date handling to `time` or
  `jiff` before 2027-06-30.
- Holder private keys are serialized in `AgentRecord` for checkpoint resume.
  Redact them from exported state and move them to a key store before any
  multi-process deployment.
- External capability entries live in the runtime registry and are not saved
  in checkpoints. Re-register them after `load_checkpoint`.
- Federation policy is a runtime configuration value; it is not written to
  the audit log beyond the resulting tool failure detail.
