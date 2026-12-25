# `spellwarden ci-run`

The whole job of the GitLab component: it checks the component's inputs, scans, writes the reports and comments on the merge request. You do not call it yourself; include the component. It is described here because its name stands in the job log.

## Example

```yaml
include:
  - component: gitlab.com/spellwarden-ai/scan/scan@<version>
```

The component runs `spellwarden ci-run gitlab`.

## Options

| Option | What it does |
|---|---|
| `PROVIDER` | The CI service the job runs on. |

## Exit codes

Those of [`spellwarden scan`](scan.md#exit-codes). A wrong input is 2, before anything is scanned.

## Limits

The inputs arrive as variables that start with `SW_`. Files in your repository with the names of the job's reports are removed before the scan, so a revision cannot bring its own report.

## Related pages

- [Use it in CI](../ci.md)
- [The component and its inputs](https://gitlab.com/spellwarden-ai/scan)
- [`spellwarden ci comment`](ci-comment.md)
