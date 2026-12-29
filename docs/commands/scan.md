# `spellwarden scan`

Finds the agent content of a directory and judges it: skills, MCP configurations, Claude Code and Codex settings and hooks, plugins, instruction files such as `CLAUDE.md` and `AGENTS.md`, and A2A agent cards. It runs on your machine or CI runner, needs no account and never runs what it reads. Your content stays where it is. In CI, and only there, a scan sends one small [usage ping](../usage-ping.md), which `--no-telemetry` turns off.

## Example

```console
$ spellwarden scan
.mcp.json
  medium SW-CFG-003 .mcp.json:3 MCP server launched from an unpinned package

skills/release-notes
  high SW-SKL-007 skills/release-notes/SKILL.md:10 Remote script piped to a shell

How to fix
  SW-CFG-003 Launch the server at an exact version, such as name@1.4.2 for npx, name==1.4.2 for uvx or an image digest, and update it through a reviewed change.
  SW-SKL-007 Download the script to a file and check it against a published checksum before you run it, or install the tool from a package manager at a pinned version.

2 findings (0 critical, 1 high, 1 medium, 0 low), 0 accepted; failed at high
```

The links and the notes on the skill's description are left out here. More that is often used:

```sh
spellwarden scan --format sarif --output spellwarden.sarif   # a report for code scanning
spellwarden scan --format html --output report.html          # one file to send to somebody
spellwarden scan --fail-on medium                            # a stricter gate
spellwarden scan --locked                                    # also fail when content changed since `spellwarden lock`
spellwarden scan --user                                      # the agent clients of your own machine
```

## Options

| Option | What it does |
|---|---|
| `PATH` | The scan root (default: the current directory). |
| `--user` | Scan the agent clients' configuration in your home directory instead of a repository. |
| `--inventory` | With --user: list what is installed, without judging it. |
| `--device-label TEXT` | With --user --upload: the name your organisation sees for this device (kept for later runs). |
| `--format FMT` | text (default), json, sarif, markdown, gitlab-codequality, cyclonedx, html, attestation, attestation-predicate, attestation-type or attestation-subjects; repeatable. |
| `--output FILE` | The file the preceding --format writes. |
| `--fail-on recommended\|critical\|high\|medium\|low\|never` | Fail at this severity or worse (default: recommended, see [What fails a scan](#what-fails-a-scan)). |
| `--preset strict\|balanced\|low-noise` | strict, balanced or low-noise: raise or lower named rules (default: none, each rule's own). |
| `--locked` | Fail when .spellwarden/lock.json is absent or stale. |
| `--probe` | Probe remote MCP servers of the configuration (off by default). |
| `--no-probe` | Do not probe, whatever the settings say. |
| `--probe-private` | Allow probing private addresses on a trusted run. |
| `--no-probe-private` | Do not probe private addresses, whatever the settings say. |
| `--reviewed` | Accept the findings of lines Spellwarden reviewed as harmless (the default). |
| `--no-reviewed` | Count the findings of reviewed lines like any other finding. |
| `--capabilities` | Add what each skill can do to the reports: the programs it starts, the hosts it reaches, the files outside its folder, the variables, packages and tools it names (facts, never findings). |
| `--no-capabilities` | Leave what each skill can do out, whatever the settings say. |
| `--package-source URL` | A package source your organisation accepts for SW-SKL-040, https://host or https://host/path-prefix (repeatable; SPELLWARDEN_PACKAGE_SOURCES, comma separated, and the key package_sources do the same). |
| `--model-host HOST` | A host your organisation sends its model traffic to, so SW-CFG-016 does not report it (repeatable; SPELLWARDEN_MODEL_HOSTS, comma separated, and the key model_hosts do the same). |
| `--osv` | Look the dependencies up at OSV.dev (off by default): each package name and version is sent to OSV.dev, a Google service. |
| `--no-osv` | Do not ask OSV.dev, whatever the settings say. |
| `--osv-db DIR` | Look the dependencies up in the database `spellwarden osv download DIR` wrote, with no network call. |
| `--osv-cache DIR` | With --osv: keep the records fetched in DIR and reuse them. |
| `--advisories-live` | Also read the public advisory feed at dash.spellwarden.ai (off by default): nothing about the scan is sent. |
| `--no-advisories-live` | Do not read the live feed, whatever the settings say. |
| `--advisories-cache DIR` | With --advisories-live: keep the feed in DIR for six hours (default: your user cache directory). |
| `--repo URL` | With --commit: the github.com, gitlab.com or bitbucket.org repository the scanned files come from, to match advisories by address (default: the CI job's). |
| `--commit SHA` | With --repo: the full commit the scanned files are, unchanged. |
| `--baseline FILE` | The baseline file, relative to the scan root. |
| `--config FILE` | A settings file instead of .spellwarden/config.yml. |
| `--as-of YYYY-MM-DD` | Evaluation date (default: today, UTC). |
| `--no-telemetry` | Send no usage ping. |
| `--no-invite` | Leave the Spellwarden dashboard line and the README badge offer out of the Markdown report, the dashboard paragraph out of the HTML report, and the report-a-false-alarm line out of the text, Markdown and HTML reports; the rule page links stay. |
| `--upload` | In connected mode, upload the results in CI (default: on); with --user, upload the workstation inventory (default: off). |
| `--no-upload` | Upload nothing. |
| `--save-attestations DIR` | In connected mode, save Spellwarden's signed statements about the scanned items as files in DIR, a directory outside every skill and plugin folder; what cannot be saved is a notice and never changes the exit code. |
| `--staged` | Scan what is staged in the git index only, never untracked files or unstaged changes; sends nothing to Spellwarden (what the pre-commit hook runs). |
| `--follow-links` | Follow a linked directory in an instruction folder and judge its files under the link's path, and read an instruction file that is a link to a link (off by default; give lock and baseline the same argument). |
| `--follow-references` | Fetch the text files and scripts on other hosts that a skill or an instruction file tells the agent to follow or run, and judge them too (off by default: it makes network calls). |
| `--inspect-packages` | Fetch the npm and PyPI packages that lock files and server launches pin, compare each with its hash and judge what its code does when it is installed or started (off by default: it makes network calls). |
| `--assume-public-registry` | With `--inspect-packages`: also ask npm and PyPI for packages whose file names no registry (`pnpm-lock.yaml`, `requirements.txt`, launch lines). Without it they are only counted, so the name of a private package stays with you. |
| `--time-limit SECONDS` | Stop reading skills and instruction files after SECONDS and end the scan incomplete (exit 2); with --probe a server is also judged only for what is left, and one judged in part is a notice; default: no limit. |
| `--analyze` | Also send each skill's text files, the instruction files, the hook commands and, with --probe, the MCP servers' descriptions to your model endpoint for an advisory review. |
| `--opinions` | Also ask your model endpoint for a second opinion on each SW-SKL finding at medium or above: likely real, likely harmless or cannot tell; a note beside the finding, which changes no result. |
| `--model-endpoint URL` | With --analyze or --opinions: your OpenAI-compatible endpoint. |
| `--model NAME` | With --analyze or --opinions: the model name the endpoint expects. |
| `--analyze-max-bytes N` | With --analyze: the bound of what one skill, or one other item, may send (default 120000). |
| `--analyze-cache DIR` | With --analyze or --opinions: keep the model's results in DIR and reuse them. |
| `--quiet` | Print only the requested outputs and errors. |
| `--verbose` | Print network events and timings to stderr. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (default `recommended`) that nobody accepted. |
| 1 | Such a finding. |
| 2 | The scan is incomplete, or an option or a settings file is wrong. |
| 3 | `--locked`, and the lock file is absent or out of date. |

When several apply, 2 wins over 1, and 1 over 3. Every case is in [Exit codes](README.md#exit-codes).

## What fails a scan

Since 2.0.0 a scan without `--fail-on` fails at the level `recommended`. That is:

- every finding of severity high or critical, as before, including one that the report shows milder because of how its line reads;
- in skills and instruction files, also a finding of a skill rule (`SW-SKL-`) that the report shows at medium.

Findings at medium about MCP servers, agent settings, agent cards and your organisation's own rules are shown and do not fail the scan. We measured the level on skills, and an MCP server started without a version is common in honest repositories.

A medium finding that only `--preset strict` raised to medium does not count either.

| You want | Use |
|---|---|
| What we recommend for most repositories | nothing, or `--fail-on recommended` |
| The level of the releases before 2.0.0 | `--fail-on high` |
| To stop at everything that could be a risk, with many more findings to read | `--fail-on medium` |
| A report that never fails on findings | `--fail-on never` |

The same words work as `fail-on:` in `.spellwarden/config.yml` and in `SPELLWARDEN_FAIL_ON`. What you set there stays in force: only a scan that sets nothing changes. An honest finding is accepted once, with a reason and an end date, in [the baseline](baseline.md). How much each level finds is in [the test report](../test-report.md).

`spellwarden verify` has a `--fail-on` of its own, which stays at high: a signed statement holds the severities that a threshold judges and not the ones a report shows.

## Limits

Content the scan could not read makes it incomplete (exit 2); it never counts as a pass. The sizes and counts are in [Limits](../limits.md). A pass means that no rule fired, and it is not a promise that the content is safe: see [What it checks and what it does not](../what-it-checks.md).

## Related pages

- [What a scan reads](../what-a-scan-reads.md), [the rules](../rules.md) and [the measured rates](../measured-rates.md)
- [Settings](../settings.md), [presets](../presets.md) and [reports](../reports.md)
- [The verdict on each skill](../verdicts.md) that a report gives beside the findings
- Options with a page of their own: [`--probe`](../probing.md), [`--follow-references`](../following-references.md), [`--inspect-packages`](../inspecting-packages.md), [`--opinions`](../opinions.md), [`--osv`](../known-vulnerabilities.md), [`--advisories-live`](../advisories.md), [`--analyze`](../analyzer.md), [`--save-attestations`](../attestations.md), [`--user`](../workstation.md), [`--upload`](../connected-mode.md)
- [`spellwarden baseline`](baseline.md) to accept a finding, [`spellwarden lock`](lock.md) to notice a change
