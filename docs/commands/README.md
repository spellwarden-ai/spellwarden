# The `spellwarden` command

```
spellwarden scan [PATH] [--format FMT [--output FILE]]... [--fail-on LEVEL] [--locked] [--probe | --no-probe]
                 [--probe-private | --no-probe-private] [--baseline FILE] [--config FILE] [--as-of YYYY-MM-DD]
                 [--staged] [--follow-links] [--time-limit SECONDS] [--no-telemetry] [--no-invite] [--upload | --no-upload]
                 [--preset strict|balanced|low-noise] [--osv | --no-osv] [--osv-db DIR] [--osv-cache DIR] [--reviewed | --no-reviewed]
                 [--dependency-folders | --no-dependency-folders]
                 [--advisories-live | --no-advisories-live] [--advisories-cache DIR] [--repo URL --commit SHA]
                 [--save-attestations DIR] [--quiet] [--verbose]
spellwarden lock [PATH] [--check | --probe] [--follow-links]
spellwarden lock [PATH] --approve ITEM [--approve ITEM]... [--probe] [--follow-links]
spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...
spellwarden baseline add [PATH] (--fingerprint FP... | --all) --reason TEXT [--expires YYYY-MM-DD | --days N] [--follow-links] [--osv-db DIR]
spellwarden baseline add [PATH] --fingerprint FP --rule SW-REG-NNN|SW-ORG-NNN|SW-DEP-NNN|SW-ADV-NNN|SW-A2A-020|SW-A2A-021|SW-A2A-022|SW-A2A-023 [--finding-path PATH] --reason TEXT [--expires YYYY-MM-DD | --days N] [--follow-links]
spellwarden baseline review [PATH] --report FILE [--follow-links] [--osv-db DIR]
spellwarden baseline prune [PATH] [--follow-links] [--osv-db DIR]
spellwarden baseline list [PATH] [--follow-links] [--osv-db DIR]
spellwarden osv download DIR [--ecosystem npm|PyPI]...
spellwarden hash PATH [--json] [--write FILE]
spellwarden verify [PATH] [--attestations DIR|FILE]... [--trusted-statement FILE]... [--require scan|admission|both]
                   [--org SLUG] [--gate stdio,plugins] [--signer spellwarden|ci|any] [--fail-on LEVEL] [--trust-accepted]
                   [--max-age DAYS] [--min-rules-version V] [--keys FILE] [--online] [--probe] [--as-of YYYY-MM-DD]
                   [--format text|json [--output FILE]]... [--quiet]
spellwarden rules [--format text|json|markdown] [--preset strict|balanced|low-noise]
spellwarden ci comment --provider github|gitlab --body FILE
spellwarden ci-run gitlab
spellwarden otel normalise PATH --signal traces|logs [--encoding auto|protobuf|json] [--content] [--max-records N] [--max-bytes N]
spellwarden version
```

`python -m spellwarden_cli` is the same command; the CI wrappers use that form.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Passed: no unsuppressed finding at or above `--fail-on` (default [`recommended`](#what-fails-a-scan); `never` always passes on findings). |
| 1 | Failed on findings. |
| 2 | Incomplete or invalid (for `scan`, and since 1.16.2 for `lock` and `lock --check`, which then write and confirm no lock): a usage or settings error, an unreadable file (a file of agent content over 10 MiB among them), a configuration document or agent card the scanner refused or cut short (over 200 servers, 500 hooks or 200 plugins), a skill over 2000 files or 50 MiB (since 1.33.0 its compiled Python caches on disk count apart, to the same limits), a symbolic link inside a skill or a local plugin directory whose target leaves the scan root (since 1.23.0), a front matter past its limits (since 1.19.0), a package the scan did not finish because `--time-limit` was reached (since 1.24.0), also a skill discovery did not read before it (since 1.33.0), a framework source file that names a framework module in an import and does not parse, declares more than 200 servers or is over 10 MiB, or more framework source than 20,000 files or 256 MiB (since 1.31.0), with `--osv` or `--osv-db` a dependency manifest that does not parse or is over 10 MiB, over 50,000 entries in one, more than 1,000 manifests or 200,000 packages, or an `--osv-db` directory that holds no database (since 1.31.0), over 300 instruction files or 300 agent cards, a submodule or a git repository of its own inside the scan root that holds agent content the scan did not read (since 1.46.0), or with `--follow-links` over 50 linked directories in instruction folders or a linked instruction folder whose target leaves the scan root (since 1.23.0), an invalid baseline entry, or a scanner crash; under `--user`, over 300 instruction files of one client or 1,000 skills in one skills directory, a link out of the home directory to files the scan reads, or to a directory inside a skill, a missing workstation credential or label, or a workstation upload that failed or was too large. |
| 3 | `--locked` (or `lock --check`) and the lock file is absent or out of date, everything having been read. |

When several apply, 2 wins over 1, and 1 over 3: an incomplete scan never looks like a pass. Every requested report is written before the exit.

`spellwarden guard` has exit codes of its own: the server's, or 2 when the guard did not start the server (see [`spellwarden guard`](../pin-guard.md#spellwarden-guard-a-pin-guard-when-an-mcp-server-starts)).

`spellwarden verify` (since 1.43.0) uses the same four codes with the same precedence: 0 when every item is verified, 1 when one failed or was revoked or, since 1.46.0, the scan finds something at or above `--fail-on` in content no statement covers, 2 when something was not read in full, is not valid or could not be read, 3 when an item has no statement, changed, is too old, was admitted for a time that ended or lies where no statement of the repository reaches (see [Signed attestations](../attestations.md#signed-attestations)).

The notes of the description lint and the verdicts of the model-assisted analyzer (`--analyze`) never change the exit code: both are informational (see [Description lint](../description-lint.md#description-lint) and [Model-assisted analyzer](../analyzer.md#model-assisted-analyzer---analyze)). What a skill or another item the analyzer could not read does to the exit code is in [Limits](../limits.md#limits).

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
