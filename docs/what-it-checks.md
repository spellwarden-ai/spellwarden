# What it checks and what it does not

It checks agent content before that content is installed, merged or served:

- skills (`SKILL.md` packages), Claude Code plugin marketplaces, settings and hooks, MCP client configurations, instruction files such as `AGENTS.md` and `CLAUDE.md`, and A2A agent cards, with [the rules](rules.md#the-rules), each mapped to the OWASP lists for agents and MCP, NIST SP 800-53 and MITRE ATLAS;
- since 1.47.0, which A2A agents a repository may call, who may call each one and how callers sign in, against a [delegation policy](delegation-rules.md#delegation-rules) you write;
- remote MCP servers against the 2026-07-28 specification, when you ask for it with [`--probe`](probing.md#probing---probe);
- since 1.31.0, the MCP servers that LangChain and LangGraph code and OpenAI Agents SDK code declare, in Python, notebooks, JavaScript and TypeScript, with the rules a configuration file's servers get ([What a scan reads](what-a-scan-reads.md#what-a-scan-reads));
- since 1.31.0, known vulnerabilities and malicious packages among the npm and PyPI packages a repository pins or a server launches, when you ask for it with [`--osv` or `--osv-db`](known-vulnerabilities.md#known-vulnerabilities---osv-and---osv-db);
- since 1.37.0, skills and MCP servers whose exact content a published [Spellwarden advisory](advisories.md#advisories) lists. The advisories ship with the scanner, so this needs no network; `--advisories-live` also reads the public feed;
- the agent configuration of a workstation, with [`scan --user`](workstation.md#scanning-a-workstation): Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Codex and Gemini CLI;
- each skill, instruction file and hook command, and with `--probe` each MCP server's own descriptions, with a model you choose, when you ask for it with [`--analyze`](analyzer.md#model-assisted-analyzer---analyze): your own endpoint and key, or [a local model without an account](analyzer.md#a-local-model-without-an-account). Its verdicts are advisory and never change the exit code.

It does not:

- sit in the path while an agent runs, apart from [`spellwarden guard`](pin-guard.md#spellwarden-guard-a-pin-guard-when-an-mcp-server-starts), which since 1.31.0 withholds the definitions of a stdio server that the lock file does not approve. It reads no tool call and no tool result. A policy pack [exports](exports.md#exports) to Claude Code hooks, Kong, Zuplo, ToolHive, Docker MCP Gateway and agentgateway, and each export lists what that target enforces; [Spellwarden at runtime](#spellwarden-at-runtime) shows which of them acts against which threat;
- look for MCP servers declared in program code other than the forms of the two frameworks it reads, or look up known vulnerabilities unless you ask for it with `--osv` or `--osv-db`, or judge whether vulnerable code is reachable. It flags installs without a pinned version;
- make a passed scan a promise of safety. A scan can pass with findings below the severity that fails it (`--fail-on`), and a pass does not mean that the content is safe. Content the scanner leaves unread ends the scan as incomplete, never as a pass ([Limits](limits.md#limits)).
- understand what text means. Rules match patterns; text written another way can pass them. See [Disguised content](measured-rates.md#disguised-content).

The scanner, its rules, the GitHub Action and the GitLab CI component ([Use it in CI](ci.md#use-it-in-ci)) and the [pre-commit hook](ci.md#pre-commit-hook) are free under Apache-2.0 and run on your machine or runner. The hosted product at spellwarden.ai is a paid subscription with a 14-day trial; it runs the same engine.

More: [what Spellwarden checks and what it does not](https://spellwarden.ai/docs/scope?utm_source=github&utm_medium=readme&utm_campaign=scope) and [questions and answers](https://spellwarden.ai/docs/faq?utm_source=github&utm_medium=readme&utm_campaign=faq).

One distribution holds two import packages. `spellwarden_scan` is the engine and is pure code: it never opens a connection, reads a file or an environment variable; you hand it the bytes of a package, a configuration file or the recorded result of a probe, and it hands back findings. `spellwarden_cli` is the `spellwarden` command: it finds the agent content in a repository, runs the engine on it on your machine or CI runner, and writes the reports. The GitHub Action and the GitLab CI component that run the command in pipelines arrive with 1.0.0.

```
pipx run spellwarden scan .          # or: pip install spellwarden, then spellwarden scan .
```

Python 3.11 or newer. The runtime dependencies are PyYAML; `cryptography`, which verifies the signatures on A2A agent cards; and, since 1.31.0, `tree-sitter` with its grammars `tree-sitter-javascript` and `tree-sitter-typescript` (MIT), which parse the JavaScript and TypeScript files of a framework project (see [What a scan reads](what-a-scan-reads.md#what-a-scan-reads)); since 1.34.0 also the grammars `tree-sitter-bash` and `tree-sitter-python` (MIT, pinned to exact versions), which parse the scripts, Makefile recipes and code blocks the text rules read; and `packaging` (Apache-2.0 OR BSD-2-Clause), PyPA's reference implementation of Python version ordering, with which the lookup of known vulnerabilities compares PyPI versions (see [Known vulnerabilities](known-vulnerabilities.md#known-vulnerabilities---osv-and---osv-db)).

## Spellwarden at runtime

A scan checks agent content before it is installed, merged or served. While an agent runs, only two parts of Spellwarden act: the policy pack [exports](exports.md#exports), each where it is deployed, and [`spellwarden guard`](pin-guard.md#spellwarden-guard-a-pin-guard-when-an-mcp-server-starts). The table says which of them acts against each threat, where, and what a team still needs beside it.

| Threat | What of Spellwarden enforces it, and where | What a team still needs beside it |
|---|---|---|
| An instruction arriving in a tool result or a web page in the middle of a session | The Docker MCP Gateway and Zuplo exports check MCP tool results against SW-GW-004's patterns; the Kong export checks prompts only. Nothing of Spellwarden reads a page the agent fetches with its own web tool, and `spellwarden guard` never reads a tool result. | Human approval for destructive operations, restricted file and shell permissions, network restrictions |
| A key leaking in the middle of a session | The Claude Code hooks export blocks reads of credential files (`~/.aws`, `~/.ssh`, `.env`, SW-HK-002). Nothing of Spellwarden watches what a tool sends or what leaves the machine. | Separate credentials for agents, network restrictions, audit logs |
| A server changing a tool after approval | `spellwarden guard` withholds each changed or unapproved definition of a stdio server a repository configures, when it starts and on every list, in any client; with the agentgateway export, the guard as a stdio target's command. Changed means any member of the definition: the name, the description and the input schema the probe hashes, and also its title, annotations, output schema and every other member, through a second hash of the whole definition the pin holds; a call by name to a withheld tool is not refused. For a remote server, `scan --probe --locked` in CI and the hosted product's re-probe alerts find the change after it happens; nothing stops it in the session. | Audit logs, restricted file and shell permissions (a stdio server runs with the user's permissions) |
| A destructive operation | SW-GW-006: the Claude Code hooks export asks a person; the ToolHive, Docker MCP Gateway, agentgateway and AWS AgentCore Policy exports deny the tool. SW-HK-001 blocks remote scripts piped to a shell. | Human approval for destructive operations, restricted file and shell permissions, backups |
| An agent calling an agent it should not | SW-DG-009: the Kong export, for a pack with a delegation policy, lets in only the callers the policy names, for the calls that pass through Kong. Elsewhere `spellwarden scan` finds the call in the repository before it is merged; nothing of Spellwarden stops it at run time. | Each agent's own address closed to everything but the gateway, separate credentials for agents, audit logs |
| A server reaching an unexpected host | SW-EG-005: the Cloudflare sandbox egress export, for sandboxes and containers that run on Cloudflare, allows only the hosts a private registry admitted when the export was built; elsewhere nothing of Spellwarden at run time. | Network restrictions, audit logs |

Nothing of Spellwarden inspects tool calls or tool results for data leaving the machine, brokers credentials for an agent or runs a gateway for you: those stay with the tools a team already runs.
