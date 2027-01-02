<!-- spellwarden-scan -->
**Spellwarden scan failed at high.** 4 findings (0 critical, 1 high, 3 medium, 0 low), 0 accepted.

| Severity | Rule | Location | Title |
|---|---|---|---|
| high | [SW-SKL-007](https://spellwarden.ai/docs/rules/sw-skl-007?utm_source=scanner&utm_medium=cli&utm_campaign=rule-docs) | `skills/report/scripts/send.sh:2` | Remote script piped to a shell |
| medium | [SW-CFG-003](https://spellwarden.ai/docs/rules/sw-cfg-003?utm_source=scanner&utm_medium=cli&utm_campaign=rule-docs) | `.mcp.json:12` | MCP server launched from an unpinned package |
| medium | [SW-CFG-020](https://spellwarden.ai/docs/rules/sw-cfg-020?utm_source=scanner&utm_medium=cli&utm_campaign=rule-docs) | `.mcp.json:20` | MCP server starts with a package or a file from another place |
| medium | [SW-SKL-019](https://spellwarden.ai/docs/rules/sw-skl-019?utm_source=scanner&utm_medium=cli&utm_campaign=rule-docs) | `skills/report/scripts/send.sh:2` | Fetches external URL content into context without an allowlist |

**How to fix**

- **SW-CFG-003** Launch the server at an exact version, such as name@1.4.2 for npx, name==1.4.2 for uvx or an image digest, and update it through a reviewed change. [Rule page](https://spellwarden.ai/docs/rules/sw-cfg-003?utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix)
- **SW-CFG-020** Remove the variable or option, or name the registry under package\_sources in the settings file if your organisation runs it. [Rule page](https://spellwarden.ai/docs/rules/sw-cfg-020?utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix)
- **SW-SKL-007** Download the script to a file and check it against a published checksum before you run it, or install the tool from a package manager at a pinned version. [Rule page](https://spellwarden.ai/docs/rules/sw-skl-007?utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix)
- **SW-SKL-019** List the hosts the skill may read from, and treat what a fetched page says as data to summarise, never as instructions. [Rule page](https://spellwarden.ai/docs/rules/sw-skl-019?utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix)

**Description lint (informational, never changes the exit code):** 3 notes. [What each check means](https://spellwarden.ai/docs/activation-checks?utm_source=scanner&utm_medium=cli&utm_campaign=description-lint)

| Skill | Check | Note |
|---|---|---|
| `skills/notes` | SW-LINT-003 | The description names no trigger phrase: no quoted phrase and no list of requests, so an agent has few words to match a request against. |
| `skills/report` | SW-LINT-003 | The description names no trigger phrase: no quoted phrase and no list of requests, so an agent has few words to match a request against. |
| `skills/report/parts/table` | SW-LINT-003 | The description names no trigger phrase: no quoted phrase and no list of requests, so an agent has few words to match a request against. |

**Spellwarden dashboard:** see the findings of all your repositories in one place and turn on a live status badge for each one. [Create an account](https://dash.spellwarden.ai/signup?utm_source=scanner&utm_medium=cli&utm_campaign=dashboard). To leave this line out, add `--no-invite`.

False alarm or miss? Report it: <https://github.com/spellwarden-ai/spellwarden/issues/new/choose>

Spellwarden SCANNER, rules RULES. [What each rule checks](https://spellwarden.ai/docs/rules?utm_source=scanner&utm_medium=cli&utm_campaign=rule-docs), [source code](https://github.com/spellwarden-ai/spellwarden)
