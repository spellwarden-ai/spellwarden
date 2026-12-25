# `spellwarden pins pull`

Fetches the MCP tool pins your organisation approved in the hosted product, and keeps them on this machine for `spellwarden guard --org-pins`. It is for organisations that approve servers once for everybody, in place of a lock file in each repository.

## Example

```sh
export SPELLWARDEN_WORKSTATION_KEY=swk_...
spellwarden pins pull --org acme
spellwarden guard --org-pins -- npx -y orders-mcp@1.4.2
```

## Options

| Option | What it does |
|---|---|
| `--org SLUG` | Your organisation's slug (the dashboard address after dash.spellwarden.ai/). |

## Exit codes

0 when the pins were fetched or are current, and also when the service refuses the request (403, 404 or 429): that is a notice, and the pins you have stay in use. 2 for every other failure, with the old pins unchanged.

## Limits

The command needs a workstation key. The file is replaced only after the answer was checked: that it is whole, that it is for the organisation you named, and that its digest is right.

## Related pages

- [The pin guard in detail](../pin-guard.md), with the organisation mode
- [`spellwarden guard`](guard.md)
- [Scanning a workstation](../workstation.md)
