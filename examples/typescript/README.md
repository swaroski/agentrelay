# TypeScript client

`agentrelay_client.ts` is a dependency-free client (Node >= 16 stdlib only, no
npm install) that signs a fresh proof of possession for each request.

```bash
node --experimental-strip-types agentrelay_client.test.ts  # self-check, no deps
```

```ts
import { AgentRelayClient } from "./agentrelay_client";

const ar = new AgentRelayClient(
  "http://127.0.0.1:8080",
  ["root.jwt"],
  ".agentrelay/keys/bot.key.json",
);
const d = await ar.authorize("example.read", "app://x");
console.log(d.outcome, d.code, d.message);
```

`AgentRelayClient.post(path, payload)` sends any JSON body (e.g. an MCP or A2A
JSON-RPC message, or a call through `/proxy/{name}/...`) through the gateway
with fresh credentials.
