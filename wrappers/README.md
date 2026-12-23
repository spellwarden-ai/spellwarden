# Wrappers

The GitHub Action (`spellwarden-ai/scan`) and the GitLab CI/CD component (`gitlab.com/spellwarden-ai/scan`) run this scanner and live in their own repositories. This directory holds what this repository keeps about them: `scan-action.ref`, the Action commit the release workflow tests against this repository's wheel (`scripts/release-wrappers.py` writes it), and this note.

## The `preset` input (1.18.0)

Both wrappers take an input `preset` from their 1.18.0 release:

| Wrapper | Input | Values | How the scanner receives it |
|---|---|---|---|
| GitHub Action | `preset`, `description: "strict, balanced or low-noise; empty uses the scanner's settings"` | empty (the default), `strict`, `balanced`, `low-noise` | `--preset VALUE` when not empty |
| GitLab component | `spec:inputs: preset: {default: "", options: ["", "strict", "balanced", "low-noise"]}` | the same | the variable `SW_PRESET`, which `spellwarden ci-run gitlab` turns into `--preset VALUE` when not empty |

Empty passes no flag: the scanner's own settings decide (`SPELLWARDEN_PRESET`, else the `preset` of `.spellwarden/config.yml`, which on a pull or merge request is read from the base revision). A value outside the list fails the wrapper's input check before the scan, as every other input does. Each wrapper's README has the input's row; their CI runs on Linux and Windows runners. What a preset does: the README's "Presets".

In connected mode the upload keeps each rule's own severity and names the preset the check ran under.

## The `follow-links` input (1.20.0)

Both wrappers take an input `follow-links` from their 1.20.0 release:

| Wrapper | Input | Values | How the scanner receives it |
|---|---|---|---|
| GitHub Action | `follow-links`, `description: "true to follow a linked directory in an instruction folder; false by default"` | `false` (the default), `true` | `--follow-links` when `true` |
| GitLab component | `spec:inputs: follow-links: {default: false, type: boolean}`, as its other true or false inputs | the same | the variable `SW_FOLLOW_LINKS`, which `spellwarden ci-run gitlab` turns into `--follow-links` when it is `true` |

`false` passes no flag, and so does an empty or unset `SW_FOLLOW_LINKS`: a linked directory in an instruction folder is then the notice `symlink_skipped` and the files reached only through it are not judged. Any other value fails the wrapper's input check before the scan (the Action's own check; GitLab refuses a value that is not a boolean when it creates the pipeline), and `spellwarden ci-run gitlab` refuses another `SW_FOLLOW_LINKS` as a usage problem, as every other input. The lock does not record the argument, so a job that runs `scan --locked` with the input on needs a lock written with `spellwarden lock --follow-links`. What the argument follows and what it never follows: the README's "Instruction files".

## The `invite` input (1.26.0)

Both wrappers take an input `invite` from their 1.26.0 release:

| Wrapper | Input | Values | How the scanner receives it |
|---|---|---|---|
| GitHub Action | `invite`, `description: "false to leave the dashboard line and the badge offer out of the job summary and the comment; true by default"` | `true` (the default), `false` | `--no-invite` when `false` |
| GitLab component | `spec:inputs: invite: {default: true, type: boolean}`, as its other true or false inputs | the same | the variable `SW_INVITE`, which `spellwarden ci-run gitlab` turns into `--no-invite` when it is `false` |

`true` passes no flag, and so does an empty or unset `SW_INVITE`: the Markdown report then holds the dashboard line in free mode and, in the job summary of a default-branch run of a public GitHub repository, the badge offer. Any other value fails the wrapper's input check before the scan (the Action's own check; GitLab refuses a value that is not a boolean when it creates the pipeline), and `spellwarden ci-run gitlab` refuses another `SW_INVITE` as a usage problem, as every other input. The rule links stay whatever the input. What the line and the offer say and when they appear: the README's "Links in the Markdown report".

## The `attest` input (1.45.0)

Both wrappers take an input `attest` from their 1.45.0 release. The scanner writes the statement and signs nothing; the wrapper runs the code host's signing tool on it. On GitLab signing works from 1.45.1: the signing job runs as another user, and until then only their owner could read the files the scanner writes.

| Wrapper | Input | Values | How the scanner receives it |
|---|---|---|---|
| GitHub Action | `attest` | `false` (the default), `true` | in a run that signs: `--format attestation-predicate --output spellwarden-scan.predicate.json`, `--format attestation-type --output spellwarden-scan.type.txt` and `--format attestation-subjects --output spellwarden-scan.subjects.txt`, each file in the runner's temporary directory; `actions/attest` takes them as `predicate-path`, `predicate-type` and `subject-checksums` |
| GitLab component | `spec:inputs: attest: {default: false, type: boolean}`, as its other true or false inputs | the same | the variable `SW_ATTEST`, which `spellwarden ci-run gitlab` turns into `--format attestation --output spellwarden-scan.intoto.json` when it is `true` and the condition below holds; a second job signs `spellwarden-scan.intoto.json` with `cosign` |

`false` passes nothing, and so does an empty or unset `SW_ATTEST`. Any other value fails the wrapper's input check before the scan (the Action's own check; GitLab refuses a value that is not a boolean when it creates the pipeline), and `spellwarden ci-run gitlab` refuses another `SW_ATTEST` as a usage problem, as every other input.

`spellwarden ci-run gitlab` writes the statement only when `CI_COMMIT_BRANCH` is set and equals `CI_DEFAULT_BRANCH` and `CI_PIPELINE_SOURCE` is `push`, `schedule` or `web`, which is the signing job's own rule; `SPELLWARDEN_DEFAULT_BRANCH` plays no part in it. Elsewhere it writes none and says nothing. It also writes none, and says `attestation_other_commit`, when the checkout is not at the commit `CI_COMMIT_SHA` names (whoever starts a pipeline with variables can set that one), or holds a changed, removed or untracked file below the scanned folder, which an artifact of an earlier job can add. With `SW_ATTEST` `true` it removes a file of that name from the checkout before anything else, in every pipeline and also when it then refuses an input, so the job's artifact holds no statement the repository planted. A pipeline started with `SW_ATTEST` set to `false` skips that, so the signing job also compares the statement's commit with the one in the token GitLab signs for it. A scan that finds no item with a digest, or more than 1,000, writes no statement and keeps its exit code; the wrapper then fails the signing, not the scanner. When the Action signs, and what a signature makes public for good: the README's "Signed attestations".

## The `save-attestations` input (1.45.0)

Both wrappers take an input `save-attestations` from their 1.45.0 release:

| Wrapper | Input | Values | How the scanner receives it |
|---|---|---|---|
| GitHub Action | `save-attestations` | empty (the default), a relative directory | `--save-attestations VALUE` when not empty |
| GitLab component | `spec:inputs: save-attestations: {default: ""}` | the same | the variable `SW_SAVE_ATTESTATIONS`, which `spellwarden ci-run gitlab` turns into the one argument `--save-attestations=VALUE` when not empty, so a value that starts with a hyphen is still only a directory's name |

Empty passes no flag. A wrapper passes the input on in every event and needs no condition of its own: a pull or merge request from a fork or by Dependabot, and a run that fell back to free mode, give the notice `attestations_not_saved`, not an error, and keep their exit code. A run with no credential at all is the error `connected_config` (exit 2), and a directory inside a skill or plugin folder is the error `attestations_inside_content` (exit 2) in every event. What is saved, what the files are called and who should not publish them: the README's "Signed attestations".
