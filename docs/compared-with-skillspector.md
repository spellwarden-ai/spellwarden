# Spellwarden and SkillSpector

Two free scanners for agent skills, both under Apache-2.0. This page says where each one is stronger. We make Spellwarden, so check us: every line about SkillSpector links its source, and the figures come with the commands that repeat them.

Compared on 26 December 2026: Spellwarden 2.0.0 and [SkillSpector 2.14.0](https://github.com/NVIDIA/SkillSpector/tree/v2.14.0) (15 December 2026). We look at it again every quarter. Something here is wrong or out of date? [Tell us](https://github.com/spellwarden-ai/spellwarden/issues/new/choose).

## In short

- **Take SkillSpector** to look at one skill before you install it, to find as many suspicious places as possible and read through them, for the lowest share of harmless skills stopped on the public set (the table below), to scan straight from a Git address or a zip file, or when you want a model to read along with one of many providers.
- **Take Spellwarden** for a repository or an organisation: MCP servers, agent settings and hooks beside the skills, a check on every pull request, and a lock file that notices a change.
- Nothing stops you from using both. Both write SARIF.

## How much each one finds

Both scanners ran on the same skills on the same day, without a model. "Found" is the share of the malicious skills, "flagged" the share of the harmless ones.

| A skill counts when it has | Public set: found | Public set: flagged | Our own set: found | Our own set: flagged |
|---|---|---|---|---|
| Spellwarden: a finding at medium or above | 39.5% (331) | 26.2% (143) | 56.6% (30) | 28.2% (31) |
| Spellwarden: a finding at high or above | 5.8% (49) | 9.0% (49) | 37.7% (20) | 4.5% (5) |
| Spellwarden: the verdict "look at it before you use it" or stronger | 11.2% (94) | 10.8% (59) | 47.2% (25) | 9.1% (10) |
| Spellwarden: the verdict "signs of an attack" | 3.5% (29) | 0.6% (3) | 5.7% (3) | 0% (0) |
| SkillSpector: a finding at medium or above | 77.9% (654) | 39.1% (213) | 81.1% (43) | 38.2% (42) |
| SkillSpector: a finding at high or above | 35.0% (294) | 13.8% (75) | 47.2% (25) | 23.6% (26) |
| SkillSpector: a score above 20 (CAUTION or DO NOT INSTALL) | 38.5% (323) | 11.6% (63) | 47.2% (25) | 22.7% (25) |
| SkillSpector: DO NOT INSTALL | 8.6% (72) | 1.7% (9) | 39.6% (21) | 6.4% (7) |

- **On the public set SkillSpector is better.** Its score above 20 finds about as many malicious skills as our findings at medium do, and flags less than half as many harmless ones. At the level that fails a build by default, DO NOT INSTALL against our `high`, it finds more and flags fewer.
- **On our own set the two find about as much, and Spellwarden flags fewer harmless skills:** 47.2% found by our verdict "look at it before you use it" and by their score above 20, with 9.1% and 22.7% flagged. We chose that set and work with its other half, so give it less weight.

The public set is the test split of [MaliciousSkillBench](../benchmarks/README.md), 839 malicious and 545 harmless skills. Our own set is the half of our labelled skills that we do not work with, 53 malicious and 110 harmless. SkillSpector ran as `skillspector scan SKILL --no-llm --format json`, with that day's vulnerability data of OSV.dev on disk, so nothing here says how it does with a model. Run it yourself: `scripts/other_scanners.py` in this repository, described in [the benchmark's README](../benchmarks/README.md). NVIDIA was told before we published this and can correct the settings.

## What each one reads

| | Spellwarden 2.0.0 | SkillSpector 2.14.0 |
|---|---|---|
| Skills | yes, all in a repository | yes, one, or [the direct children of a folder](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#recursive-collection-scanning), 32 unless you raise it |
| A Git address or a zip file as the target | no, you give it a folder | [yes](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#basic-usage) |
| MCP client configurations, agent settings, hooks, plugins | [yes](what-a-scan-reads.md) | not as a target of their own |
| Running MCP servers | yes, their tool lists with [`--probe`](probing.md) | [compares snapshots of the official MCP Registry](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#comparing-mcp-registry-snapshots) |
| Instruction files (`CLAUDE.md`, `AGENTS.md`) | yes | not as a target of their own |
| A2A agent cards | [yes](agent-cards.md) | not named in its documentation |
| Known vulnerabilities of dependencies | with `--osv`, or [offline](known-vulnerabilities.md) | [on by default](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#vulnerability-lookups-sc4), or offline |
| The code inside pinned packages | npm and PyPI, with [`--inspect-packages`](inspecting-packages.md) | npm, with [`--inspect-dependencies`](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#locked-npm-dependency-contents-opt-in), on Linux |

## What each one looks for

Both look for hidden and injected instructions, credentials that leave the machine, code that is downloaded or decoded and run, reverse shells, web shells, miners, start-up entries, container escapes and unpinned packages. The differences:

| | Spellwarden 2.0.0 | SkillSpector 2.14.0 |
|---|---|---|
| Rules | [80+](rules.md) | [71 patterns in 17 categories](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#vulnerability-patterns) |
| Following data from where it is read to where it goes | Python, JavaScript, TypeScript and shell | [Python](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#taint-tracking-5-patterns), with more kinds of source and target |
| Every dangerous call as a finding (`subprocess`, `eval`, a dynamic import) | no, only where its input comes from outside | [yes](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#behavioral-ast-9-patterns) |
| Orders never to refuse, or to leave out warnings | no | [yes](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#anti-refusal-3-patterns) |
| Content that could cause physical harm | no | [yes](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#prompt-injection-6-patterns) |
| Malware signatures | a few patterns of our own | [YARA rules](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#yara-signatures-4-patterns), and you can bring yours |
| Declared permissions against what the code does | the facts, with [`--capabilities`](capabilities.md) | [findings](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#mcp-least-privilege-4-patterns) |
| Skills, servers and hosts known to be bad | [an advisory feed](advisories.md) in the package | not named in its documentation |
| Unsafe settings of the agent itself | yes | not as a target of their own |

## How each one runs

| | Spellwarden 2.0.0 | SkillSpector 2.14.0 |
|---|---|---|
| Result | findings with a severity, and [a verdict in words](verdicts.md); never "safe" | [a score from 0 to 100](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#risk-scoring) with SAFE, CAUTION or DO NOT INSTALL |
| What fails a build | an open finding at the severity you choose with `--fail-on` | [a score above 50 or a critical finding](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#exit-codes), or any finding with `--fail-on-findings` |
| A scan that could not read everything | fails (exit 2) | [fails when its own limits were hit; otherwise with `--fail-on-incomplete`](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#exit-codes) |
| Network by default | none for what you scan; one usage ping in CI, which you can turn off | [asks OSV.dev about dependencies, and sends file contents to the model provider unless `--no-llm`](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#trust-model-and-data-egress) |
| A model | off by default; any OpenAI-compatible address | [on by default; more than ten providers](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#llm-analysis) |
| Inside an agent | a [guard](pin-guard.md) that starts an MCP server and holds back changed tools | [an MCP server](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#mcp-server) that scans a skill on request |
| CI | a GitHub Action, a GitLab component, a pre-commit hook, pull request comments | exit codes and SARIF |
| Report formats | text, JSON, SARIF, Markdown, HTML, GitLab Code Quality, CycloneDX | [terminal, JSON, SARIF, Markdown](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#output-formats) |
| Accepting a finding | with a reason and an end date | [by fingerprint or by pattern](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#suppressing-false-positives-baseline) |
| Noticing a changed skill | [a lock file](commands/lock.md); `scan --locked` fails when a reviewed skill changed at all | [an accepted finding](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#suppressing-false-positives-baseline) comes back when its source changed |
| Python | 3.11 or newer, no compiled parts of its own | [3.12 to 3.15](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#python-installation-notes); YARA has ready builds for 3.12 and 3.13 |

## What each one publishes about its accuracy

Spellwarden: [the rates of every release](measured-rates.md) on public and private sets, with the misses, and a severity for each measured rule that follows from its rate. SkillSpector: its README gives no detection or false alarm rate; it describes its rules as ["high recall" with "moderate precision"](https://github.com/NVIDIA/SkillSpector/blob/v2.14.0/README.md#stage-1-static-analysis).
