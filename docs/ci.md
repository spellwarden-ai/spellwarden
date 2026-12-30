# Use it in CI

The same scanner runs in three wrappers, released with one version number. The Action and the component release at the same version.

**GitHub Actions.** Pin the Action by commit and keep the version in a comment. The workflow, not the Action, grants the permissions:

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
      - uses: spellwarden-ai/scan@<commit of v1.0.0>  # v1.0.0
```

Inputs, outputs and the behaviour on forks and Dependabot pull requests: [github.com/spellwarden-ai/scan](https://github.com/spellwarden-ai/scan). On a pull request the settings file and the baseline are read from the base commit (see [Settings](settings.md#settings-spellwardenconfigyml)): keep `actions/checkout`'s default persisted credentials, or set `fetch-depth: 0`.

**GitLab CI/CD.**

```yaml
include:
  - component: gitlab.com/spellwarden-ai/scan/scan@1.0.0
```

Inputs, the comment token and the merge request comparison: [gitlab.com/spellwarden-ai/scan](https://gitlab.com/spellwarden-ai/scan). The merge request job clones with `GIT_DEPTH: "0"`, so the settings file and the baseline can be read from the merge base.

**The dashboard line and the badge offer.** Both wrappers take an input `invite` (since 1.26.0, `true` by default): `false` leaves the dashboard line and the README badge offer out of the job summary and the comment, as `--no-invite` does. See [Links in the Markdown report](reports.md#links-in-the-markdown-report).

**Signed attestations.** Both wrappers take the inputs `attest` and `save-attestations` from their 1.45.0 release; on GitLab use 1.45.1 or later. `attest: true` signs the scan of the default branch with the pipeline's own identity; on a public repository, and on GitLab always, the signature goes to a public log for good, so read [Signed attestations](attestations.md#signed-attestations) first. `save-attestations` is a directory for the statements Spellwarden itself signed for the scan's items, in connected mode.

**Anywhere else.** `pipx run spellwarden==1.0.0 scan`, or the image `ghcr.io/spellwarden-ai/spellwarden:1.0.0`.

## Pre-commit hook

Since 1.18.0 this repository is a hook repository of the [pre-commit framework](https://pre-commit.com) (`.pre-commit-hooks.yaml`; guide: [spellwarden.ai/docs/pre-commit](https://spellwarden.ai/docs/pre-commit?utm_source=github&utm_medium=readme&utm_campaign=pre-commit)). In your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/spellwarden-ai/spellwarden
    rev: v1.24.0
    hooks:
      - id: spellwarden
        # args: [--preset, low-noise]   # any `spellwarden scan` option
        # args: [--follow-links]        # also judge linked directories in instruction folders
```

The framework (pre-commit 3.2.0 or later) installs the scanner from the tagged release into an environment of its own and runs `spellwarden scan --staged` at the repository root, at the stages `pre-commit`, `pre-push` and `manual`, when a commit changes agent content: a `SKILL.md`, anything under a folder named `skills`, `.claude`, `.cursor`, `.codex`, `.gemini`, `.devin`, `.windsurf`, `.agents`, `.vscode`, `.claude-plugin`, `.spellwarden` or `.well-known` or under `.github/hooks`, `.github/instructions`, `.github/agents` or `.github/copilot`, an MCP configuration file, a plugin's `hooks/hooks.json`, an instruction file (`CLAUDE.local.md`, `AGENTS.override.md`, `AGENTS.local.md` and `AGENT.md` among them) or an agent card. Since 1.19.0 the hook judges the staged content only (see [What a scan reads](what-a-scan-reads.md#what-a-scan-reads)): the whole repository as the git index holds it, never an untracked file or a change that is not staged, with `.spellwarden/config.yml` and the baseline as staged, so a file left out of the commit can neither fail it nor exclude what it holds. At `pre-commit` that is the content being committed; at `pre-push` and `manual` (a `pre-commit run --all-files` in CI among them) it is the checked-out commit plus whatever is staged. On a pull or merge request in CI the hook therefore reads the request's own settings file and baseline, where the Action and the GitLab component read the base revision's: keep one of those, or a scan without `--staged`, as the check that decides a merge. A change the file filter misses is judged on the next run and in CI: a change to a local plugin's `commands/` or `agents/`, and, with `args: [--follow-links]`, a change inside the directory a followed link names (`shared-rules/`), is not matched by the file filter. The hook sends nothing to Spellwarden: it never uploads to connected mode, never sends the usage ping, in CI or outside it, and ignores `SPELLWARDEN_ORG` and `SPELLWARDEN_API_KEY` with a notice, and in CI says with another notice when the settings require connected mode (`connected.required: true`), which it does not evaluate; `--probe` and `--analyze` in the hook's `args` still reach the servers and the model endpoint you name. Its exit code is the scanner's: findings at `--fail-on` (default [recommended](commands/README.md#what-fails-a-scan)) stop the commit (exit 1), and so does an incomplete scan (exit 2) or, with `--locked`, a stale lock (exit 3). To commit once without it: `SKIP=spellwarden git commit`.
