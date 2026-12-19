# ADR 0003: Repair validation in a detached git worktree

Date: 2026-12-19
Status: accepted

## Context

Immediate task recovery must stay separate from permanent software repair.
A repair candidate must not touch authorization or security enforcement code,
must be tested in isolation, and must not be deployed by the proposing agent's
own judgment.

## Decision

1. `RepairProposal` carries a patch and an explicit lifecycle:
   Proposed, Validating, Quarantined, Rejected, Approved, Deployed, RolledBack
   and Deprecated.
2. `RepairPolicy` lists protected repo path prefixes, the test command, a
   timeout, and the approval and auto-deploy switches. Defaults protect the
   identity, grant, policy, audit and gateway authorizer code plus CI and
   deployment files.
3. Validation creates a detached git worktree at a supplied base revision,
   applies the patch, inspects changed paths, rejects protected paths before
   running tests, then runs the configured test command with a timeout.
4. Promotion requires passing validation. Human approval is required by
   default. Autonomous deployment requires both `allow_auto_deploy` and
   `require_human_approval = false`.
5. Promotion and rollback in this module are decisions and state transitions.
   Merging, pushing and deployment execution remain external.

## Consequences

- The proposer, evaluator and promotion authority remain separate; an agent
  cannot promote its own patch without policy and approval.
- The test command runs as the current OS user inside a temporary worktree.
  OS or container sandboxing is still required before running untrusted
  patches in production.
- Automated patch generation, test generation, static analysis and PR
  integration are future work.
