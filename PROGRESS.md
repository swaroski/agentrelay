# Progress

Last updated: 2026-12-19.

## Completed

### Existing platform (v0.1)

The existing workspace was verified with `cargo test --workspace` before
changes. Its crates were kept intact: `agentrelay-core`, `agentrelay-grant`,
`agentrelay-policy`, `agentrelay-audit`, `agentrelay-gateway`, `agentrelay-sim`,
`agentrelay-playground`, and `agentrelay-cli`.

One addition to `agentrelay-audit`: `MemoryAudit`, an in-memory `AuditLog` sink that
uses the same hash chaining as the file and SQLite sinks.

### Runtime slice (`crates/agentrelay-runtime`)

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
  uses `agentrelay-grant::Verifier` against the trust store and revocation list,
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

- Trajectory export: `TrajectoryExport` / `ExportPolicy` produce a sanitized
  view of a finished task for collaborative training datasets. Defaults omit
  inputs, grants, holder keys and private instructions; classification
  ceilings filter findings and messages; quality checks reject failed tasks,
  unsupported findings, repetitive operation loops and excessive messaging
  overhead.
- CI maintenance: MSRV raised to Rust 1.89 for patched `rusqlite` /
  `libsqlite3-sys`, `ed25519-dalek` 3 / `curve25519-dalek` 5.1, Docker builder
  updated to `rust:1.89-bookworm`, audit job granted `checks: write`, and
  unmaintained `chrono` warning time-boxed in `deny.toml`.

- Federation A2A: outbound A2A v1.0 JSON-RPC `SendMessage` adapter for
  external entries advertising `a2a`, extraction of the signed artifact from
  response message or task artifact parts, and A2A Agent Card import with
  caller-pinned provider domain and verification key.
- HTTP API (`agentrelay_runtime::server`): `POST /v1/tasks`, `GET /v1/tasks/{id}`
  and `GET /healthz`, optional constant-time bearer token check, host-provided
  `RuntimeConfig`, in-memory outcome storage.

- Evaluation baseline: `Topology::Single` lets the coordinator execute every
  requirement without spawning, enabling matched-task, matched-budget
  comparisons; `evaluation::{summarize, compare}` reports outcome parity and
  deltas for cost, failed calls, messages and spawned agents.

- External discovery persistence: A2A Agent Card fetch under the federation
  egress allowlist, and a SQLite `ExternalRegistry` for saving, listing,
  removing and reloading imported external capability offers.

- Repair pipeline (`repair`): repair proposal lifecycle, isolated detached git
  worktree validation, protected-path rejection before test execution,
  configurable test command with timeout and bounded output excerpt, approval
  gates, explicit auto-deploy policy and rollback.
- Harness optimization (`harness`): `HarnessVariant` overrides the planner
  system prompt and capability descriptions; `HarnessCase` defines held-out
  cases with expected capabilities; `evaluate_candidate` scores plans for
  missing or ungranted capabilities and requirement cost with a no-regression
  gate; candidates move Proposed, Validating, Approved or Rejected, Deployed,
  RolledBack.
- Trajectory datasets: `PrivacyTransform` pseudonymizes agent IDs and redacts
  configured terms; `split_dataset` makes a deterministic train/held-out
  split; `write_dataset` writes JSONL atomically and `read_dataset` reloads it.
- Curriculum generation (`curriculum`): `generate_curriculum` groups failed
  episodes of one tenant by objective and capability set, sums failures and
  ranks practice items by total failures; passed episodes and other tenants
  are excluded.
- Training adapter (`trajectory`): `to_training_samples` converts exports into
  provider-neutral chat samples whose assistant message summarizes findings
  and operations; `write_training_jsonl` / `read_training_jsonl` use an
  OpenAI-compatible chat JSONL format.
- Persistent HTTP outcomes: `OutcomeStore` saves finished task outcomes in
  SQLite and `ServerConfig.outcomes` makes `GET /v1/tasks/{id}` survive a
  server restart.

### Tests

`cargo test -p agentrelay-runtime`: 27 integration tests passed.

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
| `trajectory_export_filters_training_data` | passed |
| `a2a_external_agent_round_trip_verifies_signed_artifact` | passed |
| `http_api_runs_tasks_behind_bearer_auth` | passed |
| `single_agent_and_swarm_compare_under_matched_budgets` | passed |
| `agent_card_fetch_import_and_registry_persistence` | passed |
| `repair_pipeline_validates_in_worktree_and_gates_promotion` | passed |
| `harness_candidates_are_evaluated_on_held_out_cases_and_gated` | passed |
| `trajectory_dataset_writes_splits_and_redacts` | passed |
| `curriculum_groups_failed_episodes_per_tenant` | passed |
| `training_adapter_emits_chat_jsonl` | passed |
| `http_outcomes_persist_across_server_restart` | passed |

## Known limitations

- The OpenAI-compatible planner adapter was tested against a local fake
  server, not a live model provider. Discovery and provider selection remain
  deterministic; there is no per-agent cognitive loop that reacts to messages
  beyond the fixed phase machine.
- Trajectory datasets are JSONL files with a deterministic input-order split,
  term-based redaction and a chat JSONL adapter; there are no adapters for
  framework-specific training pipelines.
- The runtime holds holder private keys in process and serializes them in
  checkpoints so runs can resume. Production should move keys to a KMS or a
  per-agent process.
- Single-process deterministic execution. No parallel agent workers.
- Recovery stays within one capability and its registered providers.
- Memory retrieval is token overlap based. No embeddings, decay, contradiction
  resolution or temporal validity. Deletion covers one entry or a whole
  tenant; selective cleanup of derived training data is future work.
- Procedure validation cases are supplied by configuration. Harness
  optimization compares one candidate variant against a baseline on
  caller-supplied held-out cases; there is no search algorithm, curriculum
  generator or statistical confidence check.
- Federation covers HTTP JSON and outbound A2A JSON-RPC with signed responses,
  Agent Card fetch/import and SQLite registry persistence. Multi-agent crawling,
  negotiation contracts, task cancellation and revocation propagation are not
  implemented. External capability entries are not serialized in runtime
  checkpoints; load them from `ExternalRegistry`.
- Repair validation covers patch application, protected paths and one test
  command. Diagnostic/repair agents, test generation, static analysis,
  merge/PR integration and OS-level sandboxing are not implemented; promotion
  records a decision only.
- Code mode, collaborative training adapters and distributed storage are not
  implemented.
- The HTTP API runs tasks synchronously and stores outcomes in memory or an
  optional SQLite store; there is no async job queue, and there is no runtime
  CLI or console view yet.

## Remaining work

1. Live-provider smoke tests and prompt regression fixtures for the planner
   adapter; optional per-agent reasoning interface.
2. PostgreSQL checkpoints and shared leases for multiple workers.
3. Peer mode extensions: independent verification agents, contribution
   scoring, communication-cost measurement, competing teams, hierarchical and
   emergent topologies, decentralized spawning requests.
4. Multi-agent discovery crawler, delegation contracts, cancellation and
   revocation propagation for federation.
5. Diagnostic and repair agents, test generation, OS sandboxing, merge/PR
   integration and deployment/rollback execution for the repair pipeline.
6. Harness search algorithms, candidate pools, shadow/canary evaluation and
   model-backed harness candidates beyond static prompt and description
   overrides.
7. Curriculum-driven task scheduling and framework-specific training
   adapters.
8. Runtime CLI, async HTTP jobs, SDK clients and console views driven by
   exported state and audit.
9. Remaining acceptance tests from the program brief: federation, permanent
   repair, live LangGraph adoption, and matched-budget single-agent versus
   swarm cost comparison.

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
