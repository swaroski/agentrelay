---
title: Quickstart
description: Install AgentRelay, issue a grant, and get your first decision.
---

## Install

Download a prebuilt binary for Linux (x86_64, arm64), macOS (Apple Silicon,
Intel) or Windows from the
[releases page](https://github.com/swaroski/agentrelay/releases). Each release has
`SHA256SUMS`, a CycloneDX SBOM and build provenance you can verify:

```bash
gh attestation verify agentrelay-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo swaroski/agentrelay
```

Or build from source, or run the container:

```bash
cargo install --locked --git https://github.com/swaroski/agentrelay --tag v0.1.0 agentrelay
docker run --rm ghcr.io/swaroski/agentrelay:0.1 --version
```

See [Deploy](/agentrelay/guides/deploy/) for Docker and Kubernetes.

## One organization, one agent

```bash
agentrelay init --domain example.com        # config, trust store, starter policy, org key
agentrelay agents register --id spiffe://example.com/agents/support-bot --name support-bot
agentrelay grants issue --sub spiffe://example.com/agents/support-bot \
  --holder .agentrelay/keys/support-bot.key.json \
  --cap refund.create --res 'app://orders/*' --aud example.com --out bot.jwt
agentrelay gateway start &
```

`init` writes `agentrelay.yaml`, `trust.yaml`, `policy.yaml` and an organization
signing key under `.agentrelay/`. The grant is a 15-minute, holder-bound JWT:
useless without the agent's private key.

## Ask for a decision

```bash
agentrelay call --grant bot.jwt --key .agentrelay/keys/support-bot.key.json \
  --action refund.create --resource app://orders/42 --value 1700
```

```text
APPROVAL REQUIRED NX-4002

  Agent:      spiffe://example.com/agents/support-bot
  Requested:  refund.create  app://orders/42
  Value:      1700
  Reason:     Policy requires human approval for this action.
  Policy:     example.com-default / refund-approval
  Approval:   01a1999a-6988-77d1-8883-a360a450ad5e
```

Approve it and retry with `--approval <id>`:

```bash
agentrelay approvals approve 01a1999a-6988-77d1-8883-a360a450ad5e --by you@example.com
```

## Check everything

```bash
agentrelay doctor          # config, keys, trust, policy, state, audit integrity
agentrelay audit tail      # every decision so far
agentrelay audit verify    # the hash chain is intact
```

Next: run the [cross-company demo](/agentrelay/start/cross-company-demo/).
