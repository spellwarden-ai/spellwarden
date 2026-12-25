# `spellwarden guard`

Starts an MCP server for your agent and stands between the two. It lets through only the tools, prompts, resources and instructions whose definition you approved with [`spellwarden lock --approve`](lock.md). A server that changes a tool's description after you approved it does not reach the model with the new text. The guard makes no network call and does not read tool calls or their results.

## Example

In the client's configuration, put the guard in front of the server's command:

```json
{ "mcpServers": { "orders": {
  "command": "spellwarden",
  "args": ["guard", "--item", ".mcp.json#orders", "--", "python3", "orders_server.py"]
} } }
```

After the server changed the description of an approved tool, the client no longer sees the tool, and the guard says on standard error:

```
spellwarden guard: withheld tool "find_order" of .mcp.json#orders: it differs from the approved definition in its description or input schema. To approve what the server sends now, run: spellwarden lock --approve .mcp.json#orders
```

## Options

| Option | What it does |
|---|---|
| `--item ITEM` | The server's item in the lock file, such as `.mcp.json#orders`. |
| `--lock PATH` | The lock file (default: `.spellwarden/lock.json` in the working directory). |
| `--org-pins` | Use the pins your organisation approved (`spellwarden pins pull --org SLUG`) instead of a lock file; `--item` is then not needed and `--lock` is not allowed. |
| `--report` | With `--org-pins`: write each withheld definition to the guard events the next upload sends. |
| `-- COMMAND [ARG]...` | The server's own command, after two dashes. |

## Exit codes

The guard ends with the exit code of the server. It ends with 2 when it did not start the server, for example because the lock file holds no pin for the item.

## Limits

The guard covers servers that run on your machine over standard input and output. It checks what a server declares, not what a tool does when it is called. Bounds and special cases: [The pin guard in detail](../pin-guard.md).

## Related pages

- [The pin guard in detail](../pin-guard.md)
- [`spellwarden lock`](lock.md) to approve, [`spellwarden pins pull`](pins-pull.md) for pins your organisation approved
- [Exports](../exports.md) for gateways that can enforce the same pins
