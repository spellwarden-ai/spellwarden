# `spellwarden lock`

Writes `.spellwarden/lock.json`, a record of every skill, configuration and plugin source the scan finds, with a hash for each. Commit it. From then on `spellwarden lock --check` and `spellwarden scan --locked` fail when one of them changed and nobody wrote the lock again, so a change to agent content is always a change somebody reviewed. With `--approve` it also pins what an MCP server sends, for [`spellwarden guard`](guard.md).

## Example

```console
$ spellwarden lock
Wrote .spellwarden/lock.json with 3 items.
$ spellwarden lock --check
.spellwarden/lock.json is up to date.
```

Pin the tools of a local server:

```console
$ spellwarden lock --approve .mcp.json#orders
Approved .mcp.json#orders: 1 tool, no instructions.
  new tool find_order:
    Find an order by its number.
    input schema: {"type":"object","properties":{"number":{"type":"string"}}}
Wrote .spellwarden/lock.json with 3 items.
```

`--approve` starts the server with the command of your configuration. Use it only on a server you would start anyway.

## Options

| Option | What it does |
|---|---|
| `PATH` | The scan root (default: the current directory). |
| `--check` | Compare without writing; exit 3 when absent or stale. |
| `--probe` | Also probe the configured remote servers (public https only) and pin the hashes of the tool lists they send. |
| `--follow-links` | Follow a linked directory in an instruction folder and an instruction file that is a link to a link, as `scan --follow-links` does. |
| `--follow-references` | Also fetch the text files and scripts on other hosts that the content tells the agent to follow or run, and keep their hashes. Not with `--check`. See [Following what a skill refers to](../following-references.md). |
| `--approve ITEM` | Start the configured stdio server ITEM (such as .mcp.json#orders), read what it sends and pin each definition for spellwarden guard; repeat for more servers. Not with --check. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The lock was written, or `--check` found it up to date. |
| 2 | Something could not be read in full, so no lock was written or confirmed; or an option is wrong. |
| 3 | `--check`, and the lock file is absent or out of date. |

## Limits

The lock is written only when everything was read. The bounds are those of a scan: [Limits](../limits.md).

## Related pages

- [The lock file, field by field](../lock-and-baseline.md)
- [`spellwarden guard`](guard.md) and [the pin guard in detail](../pin-guard.md)
- [Tool lists and SW-MCP-012](../library.md#tool-lists-and-sw-mcp-012)
