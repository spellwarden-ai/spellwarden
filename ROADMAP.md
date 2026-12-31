# Roadmap

What is being built, what comes next, what is being considered and what is not planned, for the open-source scanner in this repository and for the hosted product at spellwarden.ai that runs the same engine.

This page carries no dates. An item moves up when it is built, and [CHANGELOG.md](CHANGELOG.md) records each release. To ask for something or to argue against something here, open an issue: [CONTRIBUTING.md](CONTRIBUTING.md) says how.

## Shipped

The scanner checks agent skills, MCP client configurations, Claude Code settings and hooks, plugin marketplaces, instruction files and A2A agent cards, and probes remote MCP servers against the 2026-07-28 specification when asked. [What it checks](docs/what-it-checks.md) is the short version; the guides at [spellwarden.ai/docs](https://spellwarden.ai/docs?utm_source=github&utm_medium=readme&utm_campaign=roadmap) cover each feature, and [CHANGELOG.md](CHANGELOG.md) lists every release.

Since 1.20.0 the repository scan and the workstation scan read the files that Codex, Gemini CLI, Cursor, Windsurf (Devin Desktop) and Copilot load, wherever the vendor's documentation names the file and an existing rule can judge it: their configuration, hooks, commands, subagents and rule files, and the plugins installed in the home. [What a scan reads](docs/what-a-scan-reads.md) lists every path.

Since 1.21.0 every finding carries its rule's fix sentence and a link to the rule's page, in every report, in code scanning alerts and in the pull request comment ([How to fix](docs/reports.md#how-to-fix)).

Since 1.21.0 a rule id is never reused or renamed and a deprecation is announced at least one minor version ahead, held by a test that every build runs ([Schemas and compatibility](docs/compatibility.md)).

Since 1.21.0 every release measures the skill rules on fixed public sets of malicious and harmless skills, rules only and with no model, and publishes each rule's detection and false-positive rates with the samples the rules missed ([Measured rates](docs/measured-rates.md), [benchmarks/RESULTS.md](benchmarks/RESULTS.md)).

Since 1.23.0 a skill read from a large repository's archive is read whole: the scanner reads a symbolic link to a file inside the scanned tree at its target, measures the path bound on the path in the repository and bounds an archive's entries, and a link that leaves the tree is still left unread, with an incomplete scan that says so ([What a scan reads](docs/what-a-scan-reads.md)). The hosted scan reads a repository's archive of up to 50 MiB zipped in the same way.

Since 1.22.0 the skill rules also read a normalised copy of the text, so that content written another way (look-alike letters, hidden characters, base64) is still found, and every release measures how many detections survive disguised versions of the malicious skills ([Disguised content](docs/measured-rates.md#disguised-content)). Since 1.22.0 the rules also read text files up to 10 MiB, so a file padded past 1 MiB no longer hides its content.

Since 1.24.0 a scan can be given a time limit: `spellwarden scan --time-limit SECONDS` ends a scan that reaches it incomplete, naming every skill and instruction file it did not read and judging none of them in part, and the normalised scan is faster ([Limits](docs/limits.md)).

Since 1.25.0 two rules cover entries of the OWASP MCP Top 10 that had none. The table in [The rules](docs/rules.md) names the entries each rule maps to.

Since 1.31.0 a scan reads the MCP servers that a project declares in the code of an agent framework, `spellwarden scan --osv` and `--osv-db` look the dependencies of skills and servers up in a database of known vulnerabilities (off unless you ask, because the online lookup sends package names and versions to OSV.dev), and `spellwarden guard` compares a server's tools with the pinned ones at the moment the server starts.

Since 1.33.0 the scanner judges Python bytecode and disguised archives and documents inside a skill, and since 1.34.0 it reads shell, Python, JavaScript and TypeScript as programs and not only as lines of text. Since 1.49.0 it follows a payload that is held encoded, decoded and run over several lines, also in the dependency folders inside a skill.

Since 1.37.0 every scan compares what it reads with the [published advisories](https://spellwarden.ai/advisories?utm_source=github&utm_medium=readme&utm_campaign=roadmap) on skills and MCP servers, a feed that other tools can read too.

Since 1.41.0 policy packs export to AWS AgentCore Policy and to the egress proxy of a Cloudflare container sandbox as well. No target named in the code is left to build.

Since 1.43.0 a scan can write a signed statement of what it scanned, and `spellwarden verify` checks a folder against such statements; since 1.45.0 `scan --save-attestations` fetches the ones Spellwarden signed for the skills and servers of an organisation ([Signed attestations](docs/attestations.md)).

Since 1.47.0 a scan checks which A2A agents a repository may call, who may call each one and how callers sign in, against a [delegation policy](docs/delegation-rules.md) you write. In the hosted product the private registry holds A2A agents as well as skills and MCP servers.

Since 2.0.0:

- Far fewer false alarms: at medium the rules flag 25 of the 545 harmless skills of the public set, where 1.49.0 flagged 143. A scan now fails at the level that did best in our tests, `recommended`, unless you choose another ([test report](docs/test-report.md)).
- New rules for attack code that no skill needs (remote shells, miners, code that stays after the task, containers with a way out to their host), for settings that send a model's traffic elsewhere or weaken a sandbox, and for secrets followed from where they are read to where they are sent. [The rules](docs/rules.md) lists them all.
- One [verdict in words](docs/verdicts.md) for each skill, from its findings together, and [what a skill can do](docs/capabilities.md), with what a changed version can do that the approved one could not.
- Off unless you ask: reading [the pages and scripts a skill fetches](docs/following-references.md), reading [the code inside pinned packages](docs/inspecting-packages.md), and [a second opinion](docs/opinions.md) on each finding from a model you choose.
- A short README, with the manual in [`docs/`](docs/README.md) and a page for each command.

Since 2.1.0 long skills, and repositories whose skills start each other's programs, are scanned faster with the same findings, and SW-A2A-014 no longer reports the joiner that Persian, Arabic, Hindi and other scripts are spelled with.

Since 2.2.0 the files that a skill uses in its `.git`, `__pycache__`, `node_modules`, `.venv` or `venv` are judged by every rule ([What a scan reads](docs/what-a-scan-reads.md)).

Outside this repository, a [VS Code extension](https://spellwarden.ai/docs/vscode-extension?utm_source=github&utm_medium=readme&utm_campaign=roadmap) shows findings when agent content is saved, and a [GitHub App](https://spellwarden.ai/docs/github-app?utm_source=github&utm_medium=readme&utm_campaign=roadmap) checks pull requests without a workflow file.

Anyone can report a miss, a false alarm or a new pattern with an issue form, and a working bypass goes to private reporting ([CONTRIBUTING.md](CONTRIBUTING.md#report-a-miss-a-false-alarm-or-a-new-pattern)). Each accepted sample is a test in [`fixtures/community/`](fixtures/community/README.md) and a row of the rule benchmark's own marked set, which is never mixed into its fixed sets, and a thread per release in GitHub Discussions lists the rules that changed.

## Being built now

Nothing is announced at the moment. What comes next is listed below, and [CHANGELOG.md](CHANGELOG.md) says what each release changed.

## Next

In no fixed order.

- **More malicious skills found, without more false alarms.** On the public set the default level finds a little over half of the malicious skills without a model ([test report](docs/test-report.md)). A new or wider rule ships only when the [measured rates](benchmarks/RESULTS.md) show what it adds and what it costs on harmless skills.
- **Published rates for the analyzer of today.** The published rates hold for its version 2 and for skills. Version 3, in the scanner since 2.0.0, has none yet, and neither have instruction files, hooks and the texts of MCP servers. Every report says so beside each result ([The analyzer](docs/analyzer.md)).
- **Every skipped dependency folder named.** Since 1.49.0 a report names the dependency folders inside a skill. Outside a git repository, one that lies elsewhere in the scanned folder is still skipped without a word ([issue 106](https://github.com/spellwarden-ai/spellwarden/issues/106)).
- **More shapes of script and command.** Each is measured on public skills before it reports. One false alarm is on the list too: a script that asks before it deletes, which the scanner understands in words and not yet in code. A gap that a working bypass would use is reported privately, as in [CONTRIBUTING.md](CONTRIBUTING.md#report-a-miss-a-false-alarm-or-a-new-pattern), and is not listed here.

- **The code inside pinned packages, in the hosted scan as well.** It is an option of the command today. The hosted scan follows once the option has run for a while without a fault.
- **Reviews by a small local model.** The analyzer's questions were written for large models, and a small one on your own machine misses most malicious skills with them.

## Being considered

Not decided. It changes what the scan fetches, so it is weighed before it is promised.

- Reading the pages a skill fetches in the hosted scan as well. It is an option of the command today.

## Not planned

Each of these is a product of its own, and each would pull the scanner away from checking what agents load before they load it.

- An inline gateway or firewall that inspects the traffic between an agent and its tools. Policy packs export to the tools that do this.
- Hosting MCP servers, or brokering their OAuth credentials.
- Red teaming of a customer's agents.
- A device-management agent.
- A store that sells third-party skills or servers.
