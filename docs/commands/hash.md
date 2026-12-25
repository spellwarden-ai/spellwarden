# `spellwarden hash`

Prints the hash that stands for the exact content of a skill, taken from its folder or from a zip archive. Advisories, attestations and the lock file name a skill by it, so you can check that the copy you have is the one somebody else looked at.

## Example

```console
$ spellwarden hash skills/release-notes
c8c720253e2303f1b57e377683b05cce61e38fbf15d940bf67f0b2d05a050390
spellwarden: the hash counts SKILL.md; not scripts/ (--json lists them all)
```

The second line goes to standard error, so `$(spellwarden hash PATH)` holds only the hash.

## Options

| Option | What it does |
|---|---|
| `PATH` | A skill folder, or a .zip of one. |
| `--json` | Print {path, package_sha256, package_sha256_all_files, reason, files, left_out}; reason says why there is no hash, and the second hash is the one with the files git ignores. |
| `--write FILE` | Also write the bytes whose SHA-256 is the hash, for a tool that hashes a file (no hash, no file). |

## Exit codes

0 with the hash, 2 without one: a file that could not be read, an unsafe archive, or a folder that holds no file.

## Limits

Files that git ignores do not count; when there are such files, `--json` gives the hash with them too. What counts exactly, and what happens with links, is in [Advisories](../advisories.md).

## Related pages

- [Advisories](../advisories.md) and [signed attestations](../attestations.md)
- [`spellwarden verify`](verify.md)
