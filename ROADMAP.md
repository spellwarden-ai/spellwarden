# Roadmap

What is being built, what comes next, what is being considered and what is not planned, for the open-source scanner in this repository and for the hosted product at spellwarden.ai that runs the same engine.

This page carries no dates. An item moves up when it is built, and [CHANGELOG.md](CHANGELOG.md) records each release. To ask for something or to argue against something here, open an issue: [CONTRIBUTING.md](CONTRIBUTING.md) says how.

## Shipped

The scanner checks agent skills, MCP client configurations, Claude Code settings and hooks, plugin marketplaces, instruction files and A2A agent cards, and probes remote MCP servers against the 2026-07-28 specification when asked. The README's first section, [What it checks and what it does not](README.md#what-it-checks-and-what-it-does-not), is the short version; the guides at [spellwarden.ai/docs](https://spellwarden.ai/docs?utm_source=github&utm_medium=readme&utm_campaign=roadmap) cover each feature, and [CHANGELOG.md](CHANGELOG.md) lists every release.

Since 1.20.0 the repository scan and the workstation scan read the files that Codex, Gemini CLI, Cursor, Windsurf (Devin Desktop) and Copilot load, wherever the vendor's documentation names the file and an existing rule can judge it: their configuration, hooks, commands, subagents and rule files, and the plugins installed in the home. The README's [What a scan reads](README.md#what-a-scan-reads) lists every path.

Since 1.21.0 every finding carries its rule's fix sentence and a link to the rule's page, in every report, in code scanning alerts and in the pull request comment ([How to fix](README.md#how-to-fix)).

Since 1.21.0 a rule id is never reused or renamed and a deprecation is announced at least one minor version ahead, held by a test that every build runs ([Schemas and compatibility](README.md#schemas-and-compatibility)).

Since 1.21.0 every release measures the skill rules on fixed public sets of malicious and harmless skills, rules only and with no model, and publishes each rule's detection and false-positive rates with the samples the rules missed ([Measured rates](README.md#measured-rates), [benchmarks/RESULTS.md](benchmarks/RESULTS.md)).

Since 1.23.0 a skill read from a large repository's archive is read whole: the scanner reads a symbolic link to a file inside the scanned tree at its target, measures the path bound on the path in the repository and bounds an archive's entries, and a link that leaves the tree is still left unread, with an incomplete scan that says so ([What a scan reads](README.md#what-a-scan-reads)). The hosted scan's part (a repository's archive up to 50 MiB zipped and a re-measurement of the first catalog round) is still to come.

Since 1.22.0 the skill rules also read a normalised copy of the text, so that content written another way (look-alike letters, hidden characters, base64) is still found, and every release measures how many detections survive disguised versions of the malicious skills ([Disguised content](README.md#disguised-content)). Since 1.22.0 the rules also read text files up to 10 MiB, so a file padded past 1 MiB no longer hides its content.

Since 1.24.0 a scan can be given a time limit: `spellwarden scan --time-limit SECONDS` ends a scan that reaches it incomplete, naming every skill and instruction file it did not read and judging none of them in part, and the normalised scan is faster ([Limits](README.md#limits)).

Since 1.31.0 a scan reads the MCP servers that a project declares in the code of an agent framework, `spellwarden scan --osv` and `--osv-db` look the dependencies of skills and servers up in a database of known vulnerabilities (off unless you ask, because the online lookup sends package names and versions to OSV.dev), and `spellwarden guard` compares a server's tools with the pinned ones at the moment the server starts.

Since 1.37.0 every scan compares what it reads with the [published advisories](https://spellwarden.ai/advisories?utm_source=github&utm_medium=readme&utm_campaign=roadmap) on skills and MCP servers, a feed that other tools can read too.

Since 1.41.0 policy packs export to AWS AgentCore Policy and to the egress proxy of a Cloudflare container sandbox as well. No target named in the code is left to build.

Since 1.43.0 a scan can write a signed statement of what it scanned, and `spellwarden verify` checks a folder against such statements; since 1.45.0 `scan --save-attestations` fetches the ones Spellwarden signed for the skills and servers of an organisation ([Signed attestations](README.md#signed-attestations)).

Anyone can report a miss, a false alarm or a new pattern with an issue form, and a working bypass goes to private reporting ([CONTRIBUTING.md](CONTRIBUTING.md#report-a-miss-a-false-alarm-or-a-new-pattern)). Each accepted sample is a test in [`fixtures/community/`](fixtures/community/README.md) and a row of the rule benchmark's own marked set, which is never mixed into its fixed sets, and a thread per release in GitHub Discussions lists the rules that changed.

## Being built now

Engine 1.35.0 is done and released (16 December 2026). It closes reading gaps of the text reading model of 1.34.0: make files (`Makefile`, `GNUmakefile`, `*.mk`) and the make fences of Markdown, Dockerfile `RUN` heredocs, scripts fed to a shell on its standard input, the command strings of `package.json` and agent hooks, and Node's network clients are read for SW-SKL-039 and SW-SKL-040. A new reading reports only what it can follow to a print, a write or a send, or a command that is a package tool the scanner knows, so the release census gained 38 SW-SKL-039 and 11 SW-SKL-040 findings at low and lost one intended finding, with no package newly unreadable. No rule is added or removed.

Engine 1.36.0 is done and released (17 December 2026). It changes no rule: a connected run names the source of its dependency lookup, two ways in which a hostile repository could make a scan run a program are closed, and this repository's checks take less time.

Engine 1.37.0 is done and released (17 December 2026). The model-assisted analyzer (`--analyze`) reads instruction files, hook commands and the texts of MCP servers as well as skills, and runs on a local model without an account; the README gives the detection and false-positive rates of two models. Every scan compares what it reads with the [published advisories](https://spellwarden.ai/advisories?utm_source=github&utm_medium=readme&utm_campaign=roadmap), without a network by default (SW-ADV-001); the list starts empty. The hook rules read a hook's arguments.

Engine 1.38.0 is done and released (18 December 2026). A precision pass on SW-SKL-009 and SW-SKL-019 with no malicious skill lost on any benchmark set: a prose line that only names the agent's fetch tool is shown low (it still fails `--fail-on medium`), and `npm install && npm test` is no longer read as an unpinned install. Two planned lowerings, an `npx` run of a well-known tool and a headers-only `curl`, were withdrawn in review and stay medium.

Engine 1.38.1 is done and released (18 December 2026). It withdraws the precision pass of 1.38.0, because reviews after the release found lines 1.37.0 judged that 1.38.0 missed; every rule reads as in 1.37.0 again, and the measured rates are 1.37.0's.

Engine 1.39.0 is done and released (18 December 2026). SW-SKL-009 reports a quoted scoped npm name with no version (`npm install "@scope/pkg"`) as an unpinned install; every line 1.38.1 reports keeps its finding, and the measured rates are unchanged.

Candidates for a later release, in no fixed order: name the dependency folders a plain directory scan skips ([issue 106](https://github.com/spellwarden-ai/spellwarden/issues/106)); and more shapes of script and command the text reading model does not read yet, each measured on its own census before it reports. A gap that a working bypass would use is reported privately, as in [CONTRIBUTING.md](CONTRIBUTING.md#report-a-miss-a-false-alarm-or-a-new-pattern), and is not listed here.

Engine 1.33.0: two skill rules, for Python bytecode (SW-SKL-041) and disguised archives and documents (SW-SKL-042). Each is measured on a set of its own before it ships. The environment printed, written or sent (SW-SKL-039, and a send of it in SW-SKL-008), and package sources and integrity checks (SW-SKL-040), come in 1.34.0 with the syntax tree reading of shell, Python, JavaScript and TypeScript.

In 1.34.0, with those text rules: SW-SKL-002 judges a hidden character by what it can do, not by its code point alone, so a character that only another encoding's bytes make, in any reading, is no longer reported at high by chance; 1.33.0 (owner decision D56) already leaves out, in readings with decoding errors and second readings of files with a byte-order mark only, the signs U+0600 to U+0605, U+06DD and U+070F and a U+034F that is not between two ASCII characters, keeps the rest of SW-SKL-002's character set and says in the evidence which reading a finding stands in. The normalised reading also takes a run of U+FFFD as one space, so text whose spaces are bad bytes is matched by the text rules. Also in 1.34.0: files that are scripts by their whole name (`Makefile`, `Rakefile`, `.bashrc`, `.profile` and the like) and executable files with a shebang under any name are read whatever their first bytes, as script extensions already are in 1.33.0 (they keep 1.32.0's treatment of a binary body in 1.33.0); and the 10 MiB per-file limit is measured against the large honest Office documents the 1.33.0 census found (29 packages, all exit 2 in 1.32.0 as well). SW-SKL-041's source comparison models the constant slices CPython 3.14 and 3.15 fold (`"abcdefghijklmnop"[1:]`); in 1.33.0 an honest cache holding one can be reported for reason B (medium), and none was found in the standard library or the release census.

## Next

In no fixed order.

- **Published rates for what the analyzer reads beyond skills.** Its rates are measured on skills. Instruction files, hooks and the texts of MCP servers have none yet, and every report says so beside each result.
- **Rules for the OWASP entries that have none.** Where a check before install can honestly detect part of an entry, a measured rule; where it cannot, a plain statement of what answers it.
- **Repositories the scan cannot read whole, in the hosted product.** The scanner's part shipped in 1.23.0. Next the hosted scan reads a repository's archive up to 50 MiB zipped and lists a marketplace without unpacking it, and the first catalog round is measured again. The rule does not change: content left unread never looks like a pass.

## Being considered

Not decided. Each of these changes what the scanner sends or where it runs, so it is weighed before it is promised.

- An editor extension that shows findings when agent content is saved, and a GitHub App that checks pull requests without a workflow file.
- A2A beyond agent cards: rules for which agent may call which, and A2A agents in the private registry of the hosted product.

## Not planned

Each of these is a product of its own, and each would pull the scanner away from checking what agents load before they load it.

- An inline gateway or firewall that inspects the traffic between an agent and its tools. Policy packs export to the tools that do this.
- Hosting MCP servers, or brokering their OAuth credentials.
- Red teaming of a customer's agents.
- A device-management agent.
- A store that sells third-party skills or servers.
