# Python client

`agentrelay_client.py` is a dependency-light client (`cryptography` + stdlib) that
signs a fresh proof for each request.

```bash
pip install cryptography
python agentrelay_client.py --gateway http://127.0.0.1:8080 \
  --grant root.jwt --key .agentrelay/keys/bot.key.json \
  --action example.read --resource app://x
```

`AgentRelayClient.post(path, payload)` sends any JSON body (e.g. an MCP or A2A
JSON-RPC message) through the gateway with fresh credentials.
