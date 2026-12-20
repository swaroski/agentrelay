/**
 * Minimal AgentRelay client for TypeScript/Node agents.
 *
 * Signs a fresh proof of possession for every request and asks the gateway
 * for a decision. No dependencies beyond Node's standard library (`node:crypto`
 * ed25519 support, Node >= 16).
 *
 *   import { AgentRelayClient } from "./agentrelay_client";
 *   const ar = new AgentRelayClient("http://127.0.0.1:8088", ["root.jwt"], "procurement.key.json");
 *   const d = await ar.authorize("inventory.read", "supplier://abc/sku/123");
 *   if (d.allowed) { ... }
 */

import { createPrivateKey, createHash, sign as signEd25519, randomUUID } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";

function b64(data: Buffer): string {
  return data.toString("base64url");
}

function unb64(s: string): Buffer {
  return Buffer.from(s, "base64url");
}

function readGrant(pathOrToken: string): string {
  return existsSync(pathOrToken) ? readFileSync(pathOrToken, "utf8").trim() : pathOrToken.trim();
}

export interface Decision {
  status: number;
  outcome: string;
  code: string | null;
  message: string | null;
  approvalId: string | null;
  raw: Record<string, unknown>;
}

function decisionFrom(status: number, resp: Record<string, unknown>): Decision {
  const d = (resp.decision as Record<string, unknown>) ?? {};
  const obligations = (d.obligations as Array<Record<string, unknown>>) ?? [{}];
  return {
    status,
    outcome: (d.outcome as string) ?? "DENY",
    code: (resp.code as string) ?? null,
    message: (resp.message as string) ?? null,
    approvalId: (obligations[0]?.approval_id as string) ?? null,
    raw: resp,
  };
}

export class AgentRelayClient {
  private gateway: string;
  private chain: string[];
  private key: ReturnType<typeof createPrivateKey>;
  private audience: string;

  constructor(gateway: string, grants: string[], keyFile: string, audience?: string) {
    this.gateway = gateway.replace(/\/+$/, "");
    this.chain = grants.map(readGrant);
    const jwk = JSON.parse(readFileSync(keyFile, "utf8"));
    if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") {
      throw new Error("key file must be an Ed25519 private JWK");
    }
    this.key = createPrivateKey({ key: jwk, format: "jwk" });
    const leafClaims = JSON.parse(unb64(this.chain[this.chain.length - 1].split(".")[1]).toString());
    if (audience === undefined) {
      if (leafClaims.aud.length !== 1) {
        throw new Error("leaf grant has several audiences; pass audience");
      }
      audience = leafClaims.aud[0];
    }
    this.audience = audience!;
  }

  private proof(body: Buffer): string {
    const header = { alg: "EdDSA", typ: "agentrelay-proof+jwt" };
    const claims = {
      jti: randomUUID(),
      iat: Math.floor(Date.now() / 1000),
      aud: this.audience,
      gh: b64(createHash("sha256").update(this.chain[this.chain.length - 1]).digest()),
      bh: b64(createHash("sha256").update(body).digest()),
    };
    const signingInput = `${b64(Buffer.from(JSON.stringify(header)))}.${b64(Buffer.from(JSON.stringify(claims)))}`;
    const signature = signEd25519(null, Buffer.from(signingInput), this.key);
    return `${signingInput}.${b64(signature)}`;
  }

  /** POST a JSON payload through the gateway with fresh credentials. */
  async post(
    path: string,
    payload: Record<string, unknown>,
    approvalId?: string,
  ): Promise<[number, Record<string, unknown>]> {
    const body = Buffer.from(JSON.stringify(payload));
    const headers: Record<string, string> = {
      "content-type": "application/json",
      "agentrelay-grant": this.chain.join(","),
      "agentrelay-proof": this.proof(body),
    };
    if (approvalId) headers["agentrelay-approval"] = approvalId;
    const resp = await fetch(this.gateway + path, { method: "POST", headers, body });
    const text = await resp.text();
    return [resp.status, text ? JSON.parse(text) : {}];
  }

  async authorize(action: string, resource: string, value?: number, approvalId?: string): Promise<Decision> {
    const payload: Record<string, unknown> = { action, resource };
    if (value !== undefined) payload.value = value;
    const [status, resp] = await this.post("/v1/authorize", payload, approvalId);
    return decisionFrom(status, resp);
  }
}
