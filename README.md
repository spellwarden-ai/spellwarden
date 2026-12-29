<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/spellwarden-ai/spellwarden/main/docs/assets/logo-dark.svg">
    <img alt="Spellwarden" src="https://raw.githubusercontent.com/spellwarden-ai/spellwarden/main/docs/assets/logo-light.svg" width="285">
  </picture>
</h1>

**Check what your AI agents load, before they load it.** A skill, an MCP server or a hook runs with your agent's rights. Spellwarden reads them first and says what they would do: send a secret away, run a script from the internet, open a shell for somebody else, or tell your agent to ignore you.

It runs on your machine or in CI, needs no account, and is free under Apache-2.0.

## Quick start

Python 3.11 or newer.

```sh
pipx install spellwarden        # or: pip install spellwarden
cd your-repository
spellwarden scan
```

What a scan prints:

```console
$ spellwarden scan
.mcp.json
  medium SW-CFG-003 .mcp.json:3 MCP server launched from an unpinned package

skills/release-notes
  high SW-SKL-007 skills/release-notes/SKILL.md:10 Remote script piped to a shell

How to fix
  SW-CFG-003 Launch the server at an exact version, such as name@1.4.2 for npx, name==1.4.2 for uvx or an image digest, and update it through a reviewed change.
  SW-SKL-007 Download the script to a file and check it against a published checksum before you run it, or install the tool from a package manager at a pinned version.

Verdict on each skill (from its findings together; none says that a skill is safe)
  skills/release-notes: look at it before you use it (SW-SKL-007)

2 findings (0 critical, 1 high, 1 medium, 0 low), 0 accepted; failed at the recommended level
```

Every finding names the file, the line and the way out. A real report also links each rule's page.

## What fails a scan

You do not have to choose a level. The default, `recommended`, fails a scan (exit code 1) on:

- **anything high or critical**, in every kind of file;
- **anything medium in a skill or an instruction file**, because many malicious skills show nothing stronger than that.

Medium findings about MCP servers and agent settings are shown and do not fail the scan. We picked this level because it stops the most malicious skills for the harmless ones it stops. On the public test set below:

| `--fail-on` | Malicious skills stopped | Harmless skills stopped |
|---|---|---|
| `high`, the default until 1.49.0 | 11.4% | 5.5% |
| **`recommended`, the default** | **54.6%** | **7.2%** |
| `medium` | 57.6% | 17.1% |

Expect a few findings to read the first time: 13 in 100 ordinary public skills fail at this level. Fix the line, or accept it once with a reason and an end date: `spellwarden baseline add`. To go back to the old level, set `fail-on: high`. [All levels](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/README.md#what-fails-a-scan)

## How it compares

We ran the three free scanners on the same skills, by their rules alone. A long line is good: many malicious skills found, few harmless ones flagged.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/spellwarden-ai/spellwarden/main/docs/assets/test-results-dark.svg">
  <img alt="Malicious skills found and harmless skills flagged. Public test set: Spellwarden 54.6% and 7.2%, SkillSpector 80.6% and 39.1%, Cisco skill-scanner 31.0% and 5.5%. Our own small set: Spellwarden 47.2% and 8.2%, SkillSpector 81.1% and 38.2%, Cisco skill-scanner 47.2% and 11.8%." src="https://raw.githubusercontent.com/spellwarden-ai/spellwarden/main/docs/assets/test-results-light.svg" width="860">
</picture>

Spellwarden is shown at its default, and each of the others at the level that did best for it.

- **On the public test set Spellwarden tells malicious from harmless skills best**: 47.4 points between the two shares, against 41.5 for SkillSpector and 25.5 for Cisco skill-scanner.
- **SkillSpector finds more**, and flags about five times as many harmless skills to do it.
- **On our own small set SkillSpector is ahead** by 4 points. With 53 malicious skills it is too small to decide.
- **With a model all three do much better, and none is clearly ahead.** Same model for each, on fewer skills.

We make Spellwarden, so check us: [the test report](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/test-report.md) has every level of all three, what speaks against our figures, and how to repeat the test. What each one reads and how it runs is in [Spellwarden and SkillSpector](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/compared-with-skillspector.md).

## What it reads

| Content | Examples |
|---|---|
| Skills | `SKILL.md` packages with their scripts, documents, PDFs, archives and compiled Python files |
| MCP servers | client configurations of Claude Code, Cursor, VS Code and others, LangChain, LangGraph and OpenAI Agents SDK code, and with `--probe` the running remote servers |
| Agent settings and plugins | Claude Code settings, hooks, plugins and marketplaces |
| Instruction files | `CLAUDE.md`, `AGENTS.md` and their like |
| A2A agents | agent cards and their signatures, and [who may call which agent](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/delegation-rules.md) |
| Dependencies | npm and PyPI packages with known vulnerabilities, with `--osv` or offline with `--osv-db` |
| Your own machine | the agent clients in your home directory, with `scan --user` |

80+ rules, each mapped to the OWASP lists for agents and MCP, NIST SP 800-53 and MITRE ATLAS: [the rules](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/rules.md). The full list of files: [What a scan reads](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/what-a-scan-reads.md).

## Use it in CI

**GitHub Actions.** Pin the Action by commit:

```yaml
on: [pull_request]
permissions:
  contents: read
  security-events: write   # code scanning alerts
  pull-requests: write     # the pull request comment
jobs:
  spellwarden:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<commit>
      - uses: spellwarden-ai/scan@<commit>  # the release you chose
```

**GitLab CI/CD.**

```yaml
include:
  - component: gitlab.com/spellwarden-ai/scan/scan@<version>
```

**pre-commit.** In `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/spellwarden-ai/spellwarden
    rev: <version tag>
    hooks:
      - id: spellwarden
```

More, with the settings for forks and other CI services: [Use it in CI](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/ci.md).

## Commands

| Command | What it does | |
|---|---|---|
| `spellwarden scan` | Finds agent content and judges it | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/scan.md) |
| `spellwarden baseline` | Accepts a finding with a reason and an end date | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/baseline.md) |
| `spellwarden lock` | Records what you reviewed, so a later change is noticed | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/lock.md) |
| `spellwarden guard` | Starts an MCP server and withholds tools nobody approved | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/guard.md) |

<details>
<summary>All other commands</summary>

| Command | What it does | |
|---|---|---|
| `spellwarden verify` | Checks content against signed statements about it | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/verify.md) |
| `spellwarden hash` | Prints the hash that stands for a skill's exact content | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/hash.md) |
| `spellwarden rules` | Lists the rules and their severities | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/rules.md) |
| `spellwarden osv download` | Fetches the vulnerability data for offline lookups | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/osv-download.md) |
| `spellwarden pins pull` | Fetches the MCP tool pins your organisation approved | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/pins-pull.md) |
| `spellwarden otel normalise` | Shows what the hosted product would keep of your telemetry | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/otel-normalise.md) |
| `spellwarden ci comment` | Posts a report as one comment on a pull or merge request | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/ci-comment.md) |
| `spellwarden ci-run` | Runs the GitLab component's job | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/ci-run.md) |
| `spellwarden version` | Prints the scanner and rules versions | [More details](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/version.md) |

</details>

Reports come as text, JSON, SARIF, Markdown, HTML, GitLab Code Quality and CycloneDX: [Reports](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/reports.md). Exit codes are the same everywhere: 0 passed, 1 findings, 2 incomplete or wrong use, 3 the lock file is out of date ([all cases](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/README.md#exit-codes)).

## What it does not do

- **A pass is not a promise of safety.** It means that no rule fired at the severity you chose. Rules match patterns, and text written another way can pass them. We measure on public sets how much the rules find and how often they are wrong, and publish it for every release: [measured rates](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/measured-rates.md).
- **It does not watch an agent at run time**, apart from `spellwarden guard`, which holds back changed tool definitions.
- **It never runs what it scans.** It opens no connection to what your content names unless you ask for it with `--probe` or `--follow-references`, and it fetches packages only with `--inspect-packages`.
- **Content it could not read is never a pass.** The scan then ends as incomplete, with exit code 2: [Limits](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/limits.md).

What leaves your machine: nothing of your content, unless you turn on an option that says so. In CI the scanner sends one small [usage ping](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/usage-ping.md), which `--no-telemetry` turns off.

## Documentation

- **Set it up:** [settings](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/settings.md), [presets](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/presets.md), [lock file, baseline and reviewed lines](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/lock-and-baseline.md), [rules of your own organisation](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/org-rules.md)
- **Go further:** [probing MCP servers](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/probing.md), [the pin guard](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/pin-guard.md), [known vulnerabilities](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/known-vulnerabilities.md), [advisories](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/advisories.md), [a review by a model of your choice](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/analyzer.md), [workstations](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/workstation.md), [exports to gateways](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/exports.md)
- **Prove it:** [signed attestations](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/attestations.md), [verifying what you run](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/releases.md#verifying-what-you-run)
- **With the hosted product:** [connected mode](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/connected-mode.md). [spellwarden.ai](https://spellwarden.ai) runs the same engine for a whole organisation, with a private registry, history and alerts. It is a paid subscription with a 14-day trial.
- **Build on it:** [use it as a Python library](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/library.md), [schemas and compatibility](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/compatibility.md)
- [All pages](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/README.md), and guides at [spellwarden.ai/docs](https://spellwarden.ai/docs?utm_source=github&utm_medium=readme&utm_campaign=docs)

## Help and contributing

- A false alarm or a miss: [open an issue](https://github.com/spellwarden-ai/spellwarden/issues/new/choose). A way past a rule that works: [report it privately](https://github.com/spellwarden-ai/spellwarden/blob/main/SECURITY.md).
- [Contributing](https://github.com/spellwarden-ai/spellwarden/blob/main/CONTRIBUTING.md), [roadmap](https://github.com/spellwarden-ai/spellwarden/blob/main/ROADMAP.md), [changelog](https://github.com/spellwarden-ai/spellwarden/blob/main/CHANGELOG.md), [governance](https://github.com/spellwarden-ai/spellwarden/blob/main/GOVERNANCE.md)

## License

Apache-2.0. See [LICENSE](https://github.com/spellwarden-ai/spellwarden/blob/main/LICENSE). The advisories the package ships (`spellwarden_scan/data`) are licensed CC BY 4.0; see `LICENSE-ADVISORIES.txt` in the package.

## Moved

Until 1.49.0 this page held the whole manual. Old links to its sections end here:

- <a id="what-it-checks-and-what-it-does-not"></a><a id="spellwarden-at-runtime"></a>[What it checks and what it does not](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/what-it-checks.md)
- <a id="report-a-miss-or-a-false-alarm"></a>[Report a miss or a false alarm](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/report-a-miss.md)
- <a id="scanning-a-skill-package"></a><a id="tests-and-fixtures"></a><a id="evaluating-an-mcp-server-probe"></a><a id="tool-lists-and-sw-mcp-012"></a><a id="curation-score"></a>[Using it as a library](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/library.md)
- <a id="the-rules"></a><a id="rules-measured-on-a-set-of-their-own"></a>[The rules](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/rules.md)
- <a id="measured-rates"></a><a id="disguised-content"></a>[Measured rates](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/measured-rates.md)
- <a id="org-rules-packs-and-exports"></a><a id="org-rules"></a><a id="policy-packs"></a>[Organisation rules and policy packs](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/org-rules.md)
- <a id="exports"></a>[Exports](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/exports.md)
- <a id="the-spellwarden-command"></a><a id="exit-codes"></a>[The command and its exit codes](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/commands/README.md)
- <a id="what-a-scan-reads"></a><a id="instruction-files"></a>[What a scan reads](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/what-a-scan-reads.md)
- <a id="limits"></a>[Limits](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/limits.md)
- <a id="settings-spellwardenconfigyml"></a>[Settings](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/settings.md)
- <a id="the-lock-file-spellwardenlockjson"></a><a id="the-baseline-file-spellwardenbaselineyml"></a><a id="reviewed-lines"></a>[The lock file, the baseline and reviewed lines](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/lock-and-baseline.md)
- <a id="reports"></a><a id="html-report"></a><a id="how-to-fix"></a><a id="links-in-the-markdown-report"></a>[Reports](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/reports.md)
- <a id="presets"></a>[Presets](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/presets.md)
- <a id="checking-a2a-agent-cards"></a>[Checking A2A agent cards](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/agent-cards.md)
- <a id="delegation-rules"></a>[Delegation rules](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/delegation-rules.md)
- <a id="description-lint"></a>[Description lint](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/description-lint.md)
- <a id="model-assisted-analyzer---analyze"></a><a id="a-local-model-without-an-account"></a>[The model-assisted analyzer](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/analyzer.md)
- <a id="probing---probe"></a>[Probing](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/probing.md)
- <a id="spellwarden-guard-a-pin-guard-when-an-mcp-server-starts"></a>[The pin guard](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/pin-guard.md)
- <a id="known-vulnerabilities---osv-and---osv-db"></a>[Known vulnerabilities](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/known-vulnerabilities.md)
- <a id="advisories"></a>[Advisories](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/advisories.md)
- <a id="signed-attestations"></a>[Signed attestations](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/attestations.md)
- <a id="scanning-a-workstation"></a><a id="uploading-a-workstation-inventory"></a>[Workstations](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/workstation.md)
- <a id="the-usage-ping"></a>[The usage ping](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/usage-ping.md)
- <a id="connected-mode"></a><a id="turning-it-on"></a><a id="what-is-sent"></a><a id="the-calls"></a><a id="run-kinds-and-which-events-report"></a><a id="pull-requests-from-forks-the-two-job-recipe"></a><a id="the-gate"></a><a id="gate-reason-unhashable"></a><a id="gate-reason-unresolved"></a><a id="gate-reason-insecure"></a><a id="gate-reason-unpinned"></a><a id="gate-reason-unknown-launcher"></a><a id="gate-reason-launch-override"></a><a id="gate-reason-resolver-override"></a><a id="connectedrequired-and-the-dependabot-exemption"></a><a id="errors-and-their-fixes"></a><a id="proxies"></a><a id="line-endings-and-archives"></a><a id="the-test-hook"></a><a id="unsupported-setups"></a>[Connected mode](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/connected-mode.md)
- <a id="schemas-and-compatibility"></a>[Schemas and compatibility](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/compatibility.md)
- <a id="what-spellwarden-keeps-from-your-telemetry"></a>[What Spellwarden keeps from your telemetry](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/telemetry.md)
- <a id="versions"></a><a id="releases"></a><a id="verifying-what-you-run"></a>[Versions, releases and verifying them](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/releases.md)
- <a id="development"></a>[Development](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/development.md)
- <a id="pre-commit-hook"></a>[CI and the pre-commit hook](https://github.com/spellwarden-ai/spellwarden/blob/main/docs/ci.md)
