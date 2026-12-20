/**
 * Self-check: run with `node --experimental-strip-types agentrelay_client.test.ts`.
 * Spins up a fake gateway that verifies the proof signature and body hash,
 * then asserts the client reports ALLOW.
 */

import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, verify } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AgentRelayClient } from "./agentrelay_client.ts";

function b64(data: Buffer): string {
  return data.toString("base64url");
}

async function main() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privateJwk = privateKey.export({ format: "jwk" }) as Record<string, string>;

  const dir = mkdtempSync(join(tmpdir(), "agentrelay-ts-"));
  const keyFile = join(dir, "key.json");
  writeFileSync(keyFile, JSON.stringify(privateJwk));

  // A grant is just header.claims.sig; this client never verifies the grant's
  // own signature, so a throwaway "sig" segment is fine for this self-check.
  const grantClaims = { aud: ["abc.com"] };
  const grant = `${b64(Buffer.from("{}"))}.${b64(Buffer.from(JSON.stringify(grantClaims)))}.sig`;

  let received: { proof: string; body: Buffer } | undefined;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      received = { proof: req.headers["agentrelay-proof"] as string, body: Buffer.concat(chunks) };
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ decision: { outcome: "ALLOW" }, code: null, message: null }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as { port: number };

  const client = new AgentRelayClient(`http://127.0.0.1:${port}`, [grant], keyFile);
  const decision = await client.authorize("example.read", "app://x");
  server.close();

  assert.equal(decision.outcome, "ALLOW");
  assert.ok(received, "gateway was called");

  const [headerB64, claimsB64, sigB64] = received!.proof.split(".");
  const claims = JSON.parse(Buffer.from(claimsB64, "base64url").toString());
  assert.equal(claims.aud, "abc.com");
  assert.equal(claims.bh, b64(createHash("sha256").update(received!.body).digest()));
  assert.equal(claims.gh, b64(createHash("sha256").update(grant).digest()));

  const signingInput = Buffer.from(`${headerB64}.${claimsB64}`);
  const signature = Buffer.from(sigB64, "base64url");
  assert.ok(verify(null, signingInput, publicKey, signature), "proof signature verifies");

  console.log("ok");
}

main();
