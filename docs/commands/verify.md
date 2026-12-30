# `spellwarden verify`

Checks that a directory still holds exactly what signed statements describe, for example before you load skills somebody sent you. A statement says who scanned the content or admitted it to a registry, with which rules, and what was found. It works offline; `--online` also asks whether a statement was withdrawn.

## Example

```sh
spellwarden verify --attestations statements/                              # every item has a valid scan statement
spellwarden verify --attestations statements/ --signer spellwarden --online # signed by Spellwarden, and not withdrawn
spellwarden verify --require admission --org acme                          # admitted to the registry of `acme`
```

A directory without statements is never a pass:

```console
$ spellwarden verify
error verify_no_statements: No attestation files were found in .spellwarden/attestations. Pass --attestations with a file or a directory.
```

## Options

| Option | What it does |
|---|---|
| `PATH` | The scan root (default: the current directory). |
| `--attestations DIR\|FILE` | A directory of *.sigstore.json files or one file; repeatable (default: .spellwarden/attestations). |
| `--trusted-statement FILE` | The output of gh attestation verify --format json, or the Sigstore bundle cosign verified; repeatable. Only statements made in CI are accepted this way. |
| `--require scan\|admission\|both` | Which kind of attestation every item needs (default: scan). |
| `--org SLUG` | With --require admission or both: the organisation whose registry admits. |
| `--gate LIST` | stdio, plugins or both, comma separated: also require an admission for pinned commands, plugins and marketplaces. |
| `--signer spellwarden\|ci\|any` | Who must have signed (default: any). |
| `--fail-on critical\|high\|medium\|low\|never` | Fail on findings at this severity or worse, in a statement or in content no statement covers, such as instruction files and hooks (default: high). |
| `--trust-accepted` | Do not count the findings a baseline accepts. |
| `--max-age DAYS` | Statements older than this are stale (default: 30). |
| `--min-rules-version V` | Statements made with older rules are stale. |
| `--keys FILE` | A key list to trust in place of the one this scanner ships. |
| `--online` | Also ask Spellwarden for the published key list, the status of each statement and the advisory feed; what it says can only take trust away. A statement Spellwarden should have a record of and has not is not valid. |
| `--probe` | Probe remote servers and compare their tool lists. |
| `--as-of YYYY-MM-DD` | Judge freshness as of this day (default: today). |
| `--format FMT` | text (default) or json; repeatable. |
| `--output FILE` | The file the preceding --format writes. |
| `--quiet` | Print only the requested outputs. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every item is verified. |
| 1 | An item's scan failed or its statement was revoked, or content no statement covers has a finding at or above `--fail-on`. |
| 2 | Something was not read in full, is not valid or could not be read, or there is no statement. |
| 3 | An item has no statement, changed, is too old, or its admission ended. |

## Limits

A statement covers at most 1,000 items and is stale after 30 days unless `--max-age` says otherwise. Only statements made in CI are taken through `--trusted-statement`.

## Related pages

- [Signed attestations](../attestations.md): the format, who signs, and how to make them in CI
- [`spellwarden hash`](hash.md)
