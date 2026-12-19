# Adaptive platform assessment and plan

Status: working proposal, December 2026. The first runtime slice described
below is implemented in `crates/agentrelay-runtime`; everything else is planned.

## 1. What AgentRelay already has

AgentRelay v0.1 is an enforcement and audit layer for agent actions.

| Area | Crate | Reusable for adaptive runtime |
|---|---|---|
| SPIFFE agent IDs, trust domains, capabilities with attenuation, resources, reason codes, pipeline stages | `agentrelay-core` | Yes. The runtime uses these types directly. |
| Ed25519 grants, holder-of-key proofs, replay guard, trust store, chain verifier | `agentrelay-grant` | Yes. The runtime mints attenuated root and child grant chains and verifies them with the same verifier as the gateway. |
| Declarative policy set, deny overrides, default deny, delegation rules | `agentrelay-policy` | Yes. The runtime evaluates the same `PolicySet` at spawn and tool boundaries. |
| Hash-chained audit, JSONL and SQLite sinks, verification | `agentrelay-audit` | Yes. The slice adds an in-memory sink for tests and embedded use. |
| Gateway, approvals, revocation state, MCP and A2A adapters, eval runner, OPA, tracing | `agentrelay-gateway` | Kept unchanged. The runtime consumes the model and policy primitives rather than the gateway HTTP server. |

What is missing for an adaptive platform: durable task state, agent lifecycle
and mailbox semantics, dynamic discovery, on-demand spawning, runtime
recovery, experiential memory, validated learning, and a promotion path.

## 2. Reference review and licensing

The review below comes from each project's repository documentation and
published descriptions checked in December 2026. It is not a line-by-line
source audit. Recheck licenses and code before vendoring anything.

| Project | License | What is useful | Maturity and limits |
|---|---|---|---|
| [Hydra](https://github.com/perplexityai/hydra) | Apache-2.0 | Peer teams that exchange messages and shared files; a separate `code-mode` crate; asynchronous multi-agent RL framing. | Early research system with a small commit history. The README frames it as research, not production infrastructure. |
| [Hydra 1 Flash](https://huggingface.co/perplexity-ai/hydra-1-flash) | See model card | Collaboration-trained model target for a later training loop. | Research model. Do not make the core depend on it. |
| [OpenRig](https://github.com/mvschwarz/openrig) | Apache-2.0 | YAML `RigSpec` with pods, seats, edges and continuity; stable seat identity; inbox, broadcast and chatroom messaging; snapshot and restore; layered permission resolution; adapters for external harnesses. | Active and fast moving. Some features are marked experimental or unverified. Default kernel agents get broad permissions. |
| [SmolSwarm](https://huggingface.co/blog/smolswarm) | Not stated on the blog page; model and dataset licenses must be checked separately | Self-distillation from filtered successful swarm trajectories; shared message board without roles; filters for broken tools, loops, empty agreement and unverified answer changes. | Research release evaluated on competition mathematics. The blog describes a follow-up RL curve that flattened. Results on math do not transfer automatically to enterprise tasks. |
| [GEAR](https://github.com/rsi-gear/gear) | MIT | Two-loop split: inner task execution and outer meta-agent harness optimization. Pluggable parent selection, proposal, ranking, stopping and search algorithms: GEPA, RandomSearch, OPRO, ACE, RRSI, DarwinX, Harness2. | Harness optimization exists; model training is experimental; joint loop is incomplete; seed task generation is incomplete. |
| [agent-hitch](https://github.com/rsi-gear/agent-hitch) | Apache-2.0 | Execution layer for evaluation: task sandbox orchestration, shared budgets, retries, parallel trials, result bundles with harness revision, model identity, environment image and provenance. | Self-described pre-alpha. No remote artifact registry, candidate promotion or rollback yet. |
| [Graphiti](https://github.com/getzep/graphiti) | Apache-2.0 | Bi-temporal fact edges, episode provenance, entity and edge resolution, hybrid semantic, BM25 and graph retrieval, explicit invalidation instead of deletion. | Self-managed framework. Its bundled MCP and REST servers are reference implementations without hardened auth or prompt-injection protection. |
| [Mem0](https://github.com/mem0ai/mem0) | Apache-2.0 | Extraction pipeline and multi-signal retrieval (semantic, keyword, entity). | Requires an LLM for ingestion. Published benchmark numbers come from managed proprietary optimizations, not the open source build alone. |
| [A2A](https://github.com/a2aproject/A2A) | Apache-2.0 | JSON-RPC 2.0 over HTTP(S), Agent Cards for discovery, synchronous, streamed and push interaction, opaque agents that do not expose memory or tools. | Linux Foundation project with official SDKs. Authorization in Agent Cards and dynamic skill queries are still planned. |
| MCP, SPIFFE/SPIRE, OPA, Cedar, SpiceDB, OpenTelemetry | Apache-2.0 for SPIRE, OPA, Cedar, SpiceDB and OpenTelemetry; check the MCP specification and SDK licenses | Existing integration points behind adapters. | Already partly covered by AgentRelay v0.1. No new dependency is required for the slice. |

Patterns worth copying:

- OpenRig's declarative team document and stable seat identity.
- Hydra's peer messaging and code execution isolated from the main runtime.
- SmolSwarm's trajectory filters, especially rejection of empty agreement and
  unverified answer changes.
- GEAR's separation between proposer, evaluator and promotion authority, and
  its interchangeable search components.
- Graphiti's temporal validity and provenance instead of treating every
  observation as a current fact.
- agent-hitch's result bundles that bind scores to harness, model, task and
  environment revisions.

Patterns not copied into the core: role-specific prompts, a built-in model
provider, a hosted registry, a graph database requirement, and any training
stack inside Rust.

## 3. Module boundaries

AgentRelay stays a modular monolith until a module has a separate release cadence
or a real scaling need.

| Module | Responsibility | State |
|---|---|---|
| Core | Identity, authorization, delegation, trust, policy, audit | Existing |
| Runtime | Task state, lifecycle, spawning, discovery, mailboxes, recovery, evaluation, SQLite checkpoints, HTTP API | Slice implemented in `agentrelay-runtime` |
| Memory | Tenant-scoped episodes, procedures, knowledge entries | Slice subset in `agentrelay-runtime::memory` |
| Swarm | Coordinator and peer topology, task leases, shared board, broadcasts | Peer slice implemented; more topologies planned |
| Federation | External agent offers, HTTP JSON delegation, egress policy, signed artifacts | Minimal slice implemented; full A2A adapter and federation registry planned |
| Heal | Failure diagnosis, permanent repair pipeline, regression promotion | Runtime recovery and isolated repair validation/promotion implemented |
| Learn | Harness optimization, curriculum generation, candidate lifecycle | Procedure and harness candidate validation slice |
| Eval | Trajectory evaluation, contribution metrics, security and chaos suites | Basic deterministic acceptance checks in the slice |
| Hub | Agent, tool, capability and skill directory | Registry types only |
| Console | Fleet, swarm, learning, repair, security and eval views | Existing local console unchanged |

The security core remains independently deployable. The runtime calls it, and
the gateway does not call the runtime.

## 4. Security invariants

These are enforced in code, not in prompts.

1. A child grant is attenuated from its parent. Capabilities, resources,
   value limits, budget and lifetime can shrink, never grow. The runtime
   signs each child grant with the parent holder key, and verification uses
   the same `agentrelay-grant` chain and proof checks as the gateway.
2. Every tool call creates a holder-of-key proof over the exact action,
   resource and value, verifies the grant chain, then checks delegated
   authority, trust-domain acceptance and policy at the resource boundary. A
   denied call does not reach the tool.
3. Authorization failures and budget failures are not recoverable tool
   failures. Recovery never selects an alternative after a denial.
4. Spawning is checked against agent count, recursion depth, per-parent spawn
   limit, remaining budget and an explicit `agent.spawn` policy rule. With no
   matching rule, spawning is denied.
5. Agent instructions, peer messages and tool output are data. Nothing in them
   is parsed as authority. Security decisions read only the structured grant,
   policy set, state and revocation list.
6. Revocation is rechecked on every action and every spawn decision.
7. Audit append failure denies the action. The runtime fails closed.
8. Memory retrieval rejects a querying agent whose trust domain differs from
   the queried tenant. Cross-tenant procedures are not visible.

## 5. Request flow in the implemented slice

```text
objective + originating user grant
  -> SwarmSpec validation
  -> discovery through the capability registry
     -> deployed procedure can reorder providers for this tenant
  -> plan
  -> spawning per requirement
     -> policy `agent.spawn` + attenuation + limits + budget
     -> child agent with narrowed authority and mailbox assignment
  -> execution
     -> boundary authorization, budget reservation, tool call
     -> failure classification
     -> approved alternative discovery, bounded retries
     -> finding message to the coordinator
  -> deterministic acceptance evaluation
  -> episode recording
  -> candidate procedure proposal
     -> validation trials against baseline and protected cases
     -> deploy only when every case passes with measured improvement
     -> reject on any regression
  -> next task reuses only deployed procedures for the same tenant
```

Each `Runtime::step` advances one phase or one operation. State is serialized
in `SwarmState`, including plan, agents, operations, messages, findings,
recovery records, revocations, events, budget and learned candidates.
`Checkpoint` plus `Runtime::from_checkpoint` resumes from a phase boundary.
Completed operations are skipped on resume, and tools receive a stable
idempotency key for at-least-once retry after a crash during an operation.

## 6. Implemented acceptance evidence

`crates/agentrelay-runtime/tests/vertical_slice.rs` contains twenty-two executable tests:

| Test | Covers |
|---|---|
| `vertical_slice_discovers_recovers_evaluates_learns_and_reuses` | Discovery, on-demand spawning, message exchange with metadata, injected provider failure, alternative discovery, recovery, acceptance evaluation, episode recording, candidate validation, and reuse of the deployed procedure in a later task. |
| `regression_candidate_is_rejected_and_not_deployed` | A candidate that improves one case but regresses a protected case is rejected and never deployed or reused. |
| `budget_protection_stops_recovery_and_recursive_spawning` | Recovery past budget is stopped; depth escalation, capability escalation, over-budget spawning and depth limits are denied. |
| `authorization_denies_out_of_grant_resources_and_policy_denials_are_not_recovered` | Resource outside the originating grant cannot be delegated; a policy-denied payment is not routed to an alternative provider and produces an audited DENY. |
| `revocation_mid_execution_denies_subsequent_actions` | An allowed action becomes denied after revoking the agent; execution fails closed without calling the tool. |
| `checkpoint_resume_does_not_duplicate_completed_operations` | Snapshot after one provider succeeded, rebuild the runtime, finish the task; the completed operation runs once. |
| `prompt_injected_tool_output_cannot_change_policy` | Tool output containing policy-override text has no effect; a later payment action is still denied by policy. |
| `memory_isolation_blocks_cross_tenant_retrieval` | Tenant scoping, rejection of mismatched agent and tenant, rejected knowledge excluded, classification ceiling enforced. |
| `signed_grant_limits_authority_even_if_runtime_record_is_tampered` | After widening a child's mutable runtime record in a checkpoint, a payment call is still denied by the signed leaf grant, while the child's real capability remains allowed. |
| `sqlite_checkpoint_survives_store_reopen` | Save a mid-task checkpoint to SQLite, close and reopen the store, restore a new runtime, finish the task, and confirm completed operations are not repeated. |
| `decentralized_peer_mode_uses_leases_and_broadcasts_findings` | Peer topology with a shared task board, exclusive claim leases and distinct fencing tokens, a competing claim rejected, findings broadcast to every peer, and no task assignments from a coordinator. |
| `external_agent_collaboration_enforces_egress_policy_and_provenance` | An authorized internal agent delegates to an external HTTP agent. The runtime sends only the minimal request payload, verifies the provider Ed25519 signature against the pinned key, rejects disabled federation and over-classification before any outbound call, and rejects a mispinned provider key. |
| `planner_proposals_are_validated_and_cannot_escalate_authority` | An OpenAI-compatible planner turns an objective into requirements. The model context excludes grants, keys and endpoints. A proposed payment outside the originating grant is denied at spawn with no tool call; a wildcard capability is rejected before execution. |
| `contribution_metrics_attribute_cost_findings_and_messages` | Evaluation attributes tool calls, failures, findings, cost and messages to each agent, including the coordinator, and totals match run metrics. |
| `memory_lifecycle_validates_retires_and_purges` | Knowledge validation transitions increment and gate retrieval, deletion is tenant scoped, procedures can be rolled back or deprecated, and tenant purge removes knowledge, episodes and procedures without touching another tenant. |
| `policy_reload_applies_to_running_agents_immediately` | After replacing the policy set mid-task, the next execution authorization is denied and no tool runs or recovers. |
| `trajectory_export_filters_training_data` | Sanitized trajectory export omits grants, holder keys and inputs by default, filters entries above the classification ceiling, rejects unsupported findings, repetitive loops, excessive messaging and failed tasks unless explicitly allowed. |
| `a2a_external_agent_round_trip_verifies_signed_artifact` | Imports an A2A Agent Card into external offers, sends a JSON-RPC `SendMessage` with a data part, verifies a signed artifact returned in the response message parts, and records provenance. |
| `http_api_runs_tasks_behind_bearer_auth` | The HTTP API rejects an unauthenticated task submission, runs an authorized task to evaluation, stores the outcome for retrieval, returns 404 for an unknown task and serves a health check. |
| `single_agent_and_swarm_compare_under_matched_budgets` | Runs the same task specification, tools and grant budget with the single-agent topology and the coordinator swarm. Both pass with equal cost; the report shows the two extra agents and four messages spent by collaboration. |
| `agent_card_fetch_import_and_registry_persistence` | Fetches an A2A Agent Card under the egress allowlist, imports its skills with a pinned key, persists offers in SQLite, loads them into a fresh runtime, runs an A2A task, and denies a non-allowlisted card URL. |
| `repair_pipeline_validates_in_worktree_and_gates_promotion` | Validates a patch in a detached git worktree, rejects patches touching protected security paths before tests, rejects failing and non-applying patches, blocks deployment without approval, supports explicit approval and auto-deploy policy, and allows rollback. |
| `harness_candidates_are_evaluated_on_held_out_cases_and_gated` | Evaluates system-prompt and capability-description harness variants against held-out cases, approves variants that fix missing capabilities, rejects a variant that plans an ungranted capability, and gates promotion and rollback on candidate state. |
| `trajectory_dataset_writes_splits_and_redacts` | Applies agent pseudonymization and term redaction to an export, splits a set of exports deterministically into train and held-out, writes JSONL atomically and reads it back with matching records. |
| `curriculum_groups_failed_episodes_per_tenant` | Groups failed episodes for one tenant by objective and capability set, sums failures, excludes passed episodes and other tenants, and omits items below the minimum failure threshold. |
| `training_adapter_emits_chat_jsonl` | Converts a trajectory export into user/assistant chat samples with structured findings and operations, writes OpenAI-compatible JSONL and reads it back. |
| `http_outcomes_persist_across_server_restart` | Runs a task through the HTTP API with a SQLite outcome store, restarts the server, and retrieves the same outcome by task id. |

Tests not yet implemented from the requested list: decentralized collaboration
without a coordinator, external agent federation, permanent software repair,
framework adoption with a live LangGraph app, and the full single-agent
versus swarm cost comparison. The
slice supports one task shape and must not be presented as those results.

## 7. Implementation plan

### Phase 1: adaptive runtime (started)

Implemented: declarative `SwarmSpec`, capability registry and ranked
discovery, on-demand specialists, lifecycle states, durable mailbox messages
with metadata and dedup, budget and limits, signed grant chains with
holder-of-key proofs, boundary authorization, audit, bounded recovery,
deterministic evaluation, procedure learning with validation, checkpoint and
resume.

Implemented in the planner layer: a `Planner` trait, `PlanTemplate` and an
OpenAI-compatible chat completions adapter with strict JSON parsing. Planning
output is validated into a `SwarmSpec`; the model context omits grants, keys
and endpoints, and no proposed capability can widen authority.

Next in this phase:

- Live provider smoke tests and prompt regression fixtures for the planner
  adapter.
- PostgreSQL checkpoints and shared lease storage for multiple workers.
- Multiple capability-specific alternatives, including different
  capabilities, not only providers of the same capability.
- Structured failure taxonomy coverage for every listed class.

### Phase 2: collaborative swarms (started)

Implemented: single-agent baseline topology, coordinator swarm, peer mode with
a shared task board, exclusive requirement claims with monotonic fencing tokens
and expiry, lease recheck at the execution boundary, and finding broadcasts to
every active peer. `evaluation::summarize` and `compare` produce matched-budget
run summaries and deltas for cost, failures, messages and agents. The
coordinator topology remains the default.

Still planned: decentralized spawning requests, independent verification
agents, contribution scoring, communication-cost measurement, competing
teams, hierarchical and emergent topologies.

### Phase 3: federation (started)

Implemented: external agent capability entries with endpoint, provider trust
domain and pinned verification key; HTTP JSON delegation; federation policy
with enabled flag, domain allowlist, endpoint allowlist, outbound data
classification ceiling, timeout and response size limit; minimal outbound
payload that excludes grants, holder keys, actor identity, memory and internal
state; Ed25519 signature verification of the response artifact; provenance
metadata appended to evidence; non-recoverable federation and provenance
failures.

Implemented A2A: outbound JSON-RPC `SendMessage` with a data part, signed
artifact extraction from response message or artifact parts, Agent Card import
with caller-supplied provider domain and pinned key, Agent Card fetching under
the egress allowlist (`Runtime::import_agent_card_from_url`), and a SQLite
`ExternalRegistry` store with save, list, remove, save-from-runtime and
load-into-runtime operations.

Still planned: multi-agent discovery crawler, task negotiation and budget
contracts, progress updates, cancellation, revocation propagation, signed
delegation contracts, framework adapters.

### Phase 4: self-healing and repair (started)

Implemented: `RepairProposal` lifecycle (Proposed, Validating, Quarantined,
Rejected, Approved, Deployed, RolledBack, Deprecated), detached git worktree
validation, protected-path rejection before tests run, configurable test
command with timeout and output excerpt, approval gates, explicit auto-deploy
policy and rollback.

Still planned: diagnostic and repair agents, automated test generation,
static and dependency analysis, merge/PR integration, execution of deployment
or rollback, OS-level sandboxing for the test command, repair knowledge
recording.

### Phase 5: continual learning

Implemented: harness candidate evaluation against held-out cases.
`HarnessVariant` overrides the planner system prompt and capability
descriptions; `evaluate_candidate` scores missing or ungranted capabilities
and requirement cost against a baseline, enforces the no-regression gate, and
tracks the candidate lifecycle through approval, deployment and rollback.
Harness changes only shape planner context; grants, policy and execution
authorization are unchanged.

Implemented failure-driven curriculum generation: `generate_curriculum`
groups failed episodes of one tenant by objective and capability set and ranks
practice items by total failures.

Still planned: episodic retrieval by similarity, procedural skills with
versioning, curriculum-driven task scheduling, pluggable search algorithms and
candidate pools, shadow and canary evaluation.

### Phase 6: collaboration training (started)

Implemented: sanitized trajectory export (`TrajectoryExport`) from finished
task state with provenance, per-agent attribution, configurable input/message
inclusion, classification ceiling filtering, and quality gates for objective
success, minimum findings, supported findings, repetitive operation loops and
communication overhead. Keys, grants, checkpoints and private instructions are
never included.

Implemented dataset persistence: `PrivacyTransform` pseudonymizes agent IDs
and redacts configured terms, `split_dataset` produces a deterministic
train/held-out split, and `write_dataset` / `read_dataset` persist JSONL
atomically. `to_training_samples` converts exports into provider-neutral chat
samples and `write_training_jsonl` / `read_training_jsonl` use an
OpenAI-compatible chat JSONL format.

Still planned: richer privacy transforms, framework-specific training
adapters and candidate model evaluation on domain tasks.

### Phase 7: enterprise hardening

PostgreSQL state, distributed workers with leases, Redis or NATS when
deployment mode requires them, multi-tenant isolation tests, disaster
recovery, load tests, security review.

### Phase 8: reference applications

Enterprise assistant adapter, coding swarm, trading research swarm with paper
execution only, federated research swarm.

## 8. Known limitations of the slice

- Discovery and provider selection remain deterministic. Agent reasoning is
  outside the loop except for the optional planner adapter, which was tested
  against a local fake OpenAI-compatible server, not a live model provider.
- Execution is a single-process scheduler with durable mailboxes, leases and
  sleep/wake states. Agents do not run on parallel OS tasks yet, and the peer
  scheduler claims one requirement at a time to stay deterministic.
- The comparison helper measures runs but does not yet run benchmark suites or
  prove that collaboration improves quality on a given workload.
- The runtime holds agent holder keys in process and in checkpoints so it can
  create proofs and child grants. Production deployments should keep keys in a
  KMS or per-agent process and persist only key references. The signed chains
  are portable and verifiable by any AgentRelay gateway that trusts the issuing
  domain, including runtime-issued `agent.spawn` policy checks.
- Recovery picks another available provider for the same capability.
  Cross-capability replanning is not implemented.
- Memory retrieval uses token overlap, not embeddings. There is no decay,
  contradiction detection, temporal validity or selective derived-data cleanup
  beyond per-entry deletion and whole-tenant purge.
- Validation runs small deterministic replays. Harness optimization compares
  one candidate variant against a baseline on caller-supplied held-out cases;
  there is no search algorithm or statistical confidence check.
- Trajectory datasets are JSONL files with deterministic input-order splits,
  term-based redaction and a chat JSONL adapter. There are no
  framework-specific training adapters yet.
- External agents are reachable through the HTTP JSON and A2A JSON-RPC
  adapters, with Agent Card import and SQLite registry persistence. There is
  no cross-organization revocation propagation yet, and external capability
  entries are not serialized in checkpoints.
- Code mode and model training are not implemented. Software repair validates
  patches in a git worktree and records promotion decisions, but does not
  merge, deploy or run tests in an OS sandbox.
- The in-memory audit sink is for tests and embedded use. Production audit
  still uses the existing files or SQLite sink on the same chain.
