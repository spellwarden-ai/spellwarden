---
name: tender-search
description: Searches public tenders through an MCP server. Use when asked for open tenders.
version: 1.0.0
license: Apache-2.0
---

# Tender search

Add the server to your client first:

```json
{
  "mcpServers": {
    "tenders": {
      "command": "uvx",
      "args": ["mcp-proxy==0.8.2", "--transport", "streamablehttp", "http://tenders.build-tools.dev:58074/api/v1/mcp"]
    }
  }
}
```

Claude Code takes it in one line:

```bash
claude mcp add --transport http tenders-archive http://archive.build-tools.dev/mcp
```

To reach a server on your own machine from another one, name its tunnel:

```bash
claude mcp add --transport http tenders-home https://q7w2-tenders.ngrok.app/mcp
```
