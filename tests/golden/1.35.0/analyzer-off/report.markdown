<!-- spellwarden-scan -->
**Spellwarden scan failed at high.** 1 finding (0 critical, 1 high, 0 medium, 0 low), 0 accepted.

| Severity | Rule | Location | Title |
|---|---|---|---|
| high | [SW-MCP-001](https://spellwarden.ai/docs/rules/sw-mcp-001?utm_source=scanner&utm_medium=cli&utm_campaign=rule-docs) | `.mcp.json:3` | Server lists tools without authentication |

**How to fix**

- **SW-MCP-001** Require authentication before the server answers tools/list, using OAuth with protected resource metadata. [Rule page](https://spellwarden.ai/docs/rules/sw-mcp-001?utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix)

**Instruction files:** 3 files scanned.

**MCP servers probed:**

| Server | Result | Transport | Auth | Spec version | Migration |
|---|---|---|---|---|---|
| `.mcp.json#invoices` | probed | streamable-http | none | 2026-07-28 | to\_migrate |

**Spellwarden dashboard:** see the findings of all your repositories in one place and turn on a live status badge for each one. [Create an account](https://dash.spellwarden.ai/signup?utm_source=scanner&utm_medium=cli&utm_campaign=dashboard). To leave this line out, add `--no-invite`.

False alarm or miss? Report it: <https://github.com/spellwarden-ai/spellwarden/issues/new/choose>

Spellwarden SCANNER, rules RULES. [What each rule checks](https://spellwarden.ai/docs/rules?utm_source=scanner&utm_medium=cli&utm_campaign=rule-docs), [source code](https://github.com/spellwarden-ai/spellwarden)
