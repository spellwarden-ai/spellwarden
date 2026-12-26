# `spellwarden baseline`

Accepts findings you have looked at, each with a reason and an end date, in `.spellwarden/baseline.yml`. An accepted finding stays in every report, marked with its reason, and no longer fails the scan. When its date passes it counts again, so nothing is accepted for ever.

- `baseline add` accepts findings: one by its fingerprint, or all current ones when you start with Spellwarden in an existing repository.
- `baseline review` goes through the findings that a model called likely harmless ([second opinion](../opinions.md)) and asks you about each one.
- `baseline list` shows every entry and its state.
- `baseline prune` removes entries that match nothing any more or that ended more than 30 days ago.

## Example

```console
$ spellwarden baseline add --all --reason "Reviewed on 26 December" --days 30
Accepted 2 findings in .spellwarden/baseline.yml.
$ spellwarden baseline list
active    2027-01-24  481a0ca002d8  SW-SKL-007  skills/release-notes/SKILL.md  Reviewed on 26 December
active    2027-01-24  9c3273573c56  SW-CFG-003  .mcp.json  Reviewed on 26 December
$ spellwarden scan
...
0 findings (0 critical, 0 high, 0 medium, 0 low), 2 accepted; passed
```

## Options

### `spellwarden baseline add`

| Option | What it does |
|---|---|
| `PATH` | The scan root (default: the current directory). |
| `--fingerprint FP` | The fingerprints of the findings to accept. |
| `--all` | Accept every current finding not yet accepted. |
| `--reason REASON` | Why the finding is acceptable; kept in the file. |
| `--rule RULE` | With one --fingerprint taken from a connected report, a report of a CI run with a delegation policy, or a report with a dependency lookup or an advisory match: the finding's rule, an SW-REG, SW-ORG, SW-DEP or SW-ADV rule id, or SW-A2A-020 to SW-A2A-023 (this command cannot see such a finding by itself). |
| `--finding-path PATH` | With --rule: the finding's path, kept in the entry. |
| `--expires YYYY-MM-DD` | The last day the entries count. |
| `--days N` | Expiry after N days (default 90; 30 for a malicious indicator or an advisory match). |
| `--as-of YYYY-MM-DD` | The evaluation date (default: today in UTC). |
| `--follow-links` | Follow a linked directory in an instruction folder and an instruction file that is a link to a link, as `scan --follow-links` does. |
| `--osv-db DIR` | Look the dependencies up in the offline OSV database in DIR, as `scan --osv-db` does, so SW-DEP findings can be accepted and kept; no network call. |

### `spellwarden baseline review`

| Option | What it does |
|---|---|
| `PATH` | The scan root (default: the current directory). |
| `--report FILE` | The JSON report of a `scan --opinions` of this folder. |
| `--as-of YYYY-MM-DD` | The evaluation date (default: today in UTC). |
| `--follow-links` | Follow a linked directory in an instruction folder and an instruction file that is a link to a link, as `scan --follow-links` does. |
| `--osv-db DIR` | Look the dependencies up in the offline OSV database in DIR, as `scan --osv-db` does, so SW-DEP findings can be accepted and kept; no network call. |

### `spellwarden baseline list`

| Option | What it does |
|---|---|
| `PATH` | The scan root (default: the current directory). |
| `--as-of YYYY-MM-DD` | The evaluation date (default: today in UTC). |
| `--follow-links` | Follow a linked directory in an instruction folder and an instruction file that is a link to a link, as `scan --follow-links` does. |
| `--osv-db DIR` | Look the dependencies up in the offline OSV database in DIR, as `scan --osv-db` does, so SW-DEP findings can be accepted and kept; no network call. |

### `spellwarden baseline prune`

| Option | What it does |
|---|---|
| `PATH` | The scan root (default: the current directory). |
| `--as-of YYYY-MM-DD` | The evaluation date (default: today in UTC). |
| `--follow-links` | Follow a linked directory in an instruction folder and an instruction file that is a link to a link, as `scan --follow-links` does. |
| `--osv-db DIR` | Look the dependencies up in the offline OSV database in DIR, as `scan --osv-db` does, so SW-DEP findings can be accepted and kept; no network call. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 2 | The scan behind the command was incomplete, a fingerprint matches no finding, the file is not valid, or an option is wrong. |

## Limits

An entry lasts 90 days unless you say otherwise, and 30 days for a sign of malice or a match with an advisory. On a pull request the baseline is read from the base branch, so a change cannot accept its own findings. The file's rules are in [The baseline file](../lock-and-baseline.md#the-baseline-file-spellwardenbaselineyml).

## Related pages

- [The baseline file, field by field](../lock-and-baseline.md#the-baseline-file-spellwardenbaselineyml)
- [Reviewed lines](../lock-and-baseline.md#reviewed-lines): lines Spellwarden itself reviewed as harmless
- [`spellwarden scan`](scan.md)
