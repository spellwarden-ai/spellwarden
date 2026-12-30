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
    "tenders": {"type": "http", "url": "https://tenders.build-tools.dev/mcp"},
    "local": {"type": "http", "url": "http://localhost:8080/mcp"},
    "example": {"type": "http", "url": "http://192.0.2.10/mcp"}
  }
}
```

Claude Code takes it in one line:

```bash
claude mcp add --transport http tenders https://tenders.build-tools.dev/mcp
claude mcp add tenders-local -- uvx tenders-server==1.4.0
```
