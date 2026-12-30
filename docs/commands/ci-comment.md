# `spellwarden ci comment`

Posts a report as the one Spellwarden comment on a pull or merge request, and updates that comment on the next run instead of adding another. The GitHub Action and the GitLab component do this for you; use the command in a pipeline of your own.

## Example

```sh
spellwarden scan --format markdown --output report.md
spellwarden ci comment --provider github --body report.md
```

## Options

| Option | What it does |
|---|---|
| `--provider github\|gitlab` | Which code host the comment goes to. |
| `--body FILE` | The file that holds the comment, such as a Markdown report. |

## Exit codes

Always 0. A comment that could not be posted is a notice, and it never fails the check.

## Limits

The command works only inside a pull or merge request job, with a token that may comment.

## Related pages

- [Use it in CI](../ci.md)
- [Reports](../reports.md)
- [`spellwarden ci-run`](ci-run.md)
