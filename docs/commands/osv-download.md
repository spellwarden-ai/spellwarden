# `spellwarden osv download`

Downloads the known vulnerabilities and malicious packages of npm and PyPI from OSV into a directory, so that `spellwarden scan --osv-db DIR` can look your dependencies up without the network. Run it once, and then on a schedule.

## Example

```sh
spellwarden osv download ~/.cache/osv      # writes ~/.cache/osv/osv.sqlite
spellwarden scan --osv-db ~/.cache/osv     # makes no network call for the lookup
```

## Options

| Option | What it does |
|---|---|
| `DIR` | The directory that gets `osv.sqlite`. |
| `--ecosystem npm\|PyPI` | npm or PyPI; repeatable (default: both). |

## Exit codes

0 when every ecosystem you asked for was written, 2 when something failed. After a failure the old database is still there, unchanged.

## Limits

An archive may have 1 GiB and take 30 minutes, and the transfer stops after 60 seconds without data. The archives had about 213 MiB (npm) and 37 MiB (PyPI) in December 2026. An ecosystem you do not name keeps the data it had.

## Related pages

- [Known vulnerabilities](../known-vulnerabilities.md): what is looked up, what `--osv` sends, and the sources' licences
- [`spellwarden scan`](scan.md)
