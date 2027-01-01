# Reports

`--format` may be given several times, each followed by its own `--output` (stdout when omitted, one format at most). Every report is byte-identical for the same files, settings and `--as-of` date and, for the Markdown report, the same CI service and run kind, which its links and lines depend on (see [Links in the Markdown report](#links-in-the-markdown-report)), holds no timestamp (a CycloneDX document's `metadata.timestamp` is the `--as-of` date at midnight UTC) and no absolute path, and is sorted. Since 1.46.0 the message about a nested repository also depends on `PATH` as given and on the folder the scan was started in, because it names a command to run.

| Format | For |
|---|---|
| `text` (default) | a terminal; since 1.28.0 the findings in tests and fixtures follow the others under their own heading, and the summary line counts the open ones; since 1.32.0 a reviewed line shows `(reviewed line, Spellwarden: RL-0001)` and its note, the summary counts the reviewed lines among the accepted findings, and a last line links the reviewed lines page |
| `json` | tools; the shape is `schemas/report.schema.json`; since 1.32.0 a finding may hold `reviewed` (`id`, `note`) |
| `sarif` | GitHub code scanning (SARIF 2.1.0, one fingerprint per result under `partialFingerprints["spellwarden/v1"]`, accepted findings as `suppressions`; since 1.32.0 a reviewed line is a suppression whose justification starts "Line reviewed by Spellwarden") |
| `markdown` | the job summary and the pull or merge request comment (starts with `<!-- spellwarden-scan -->`, at most 60,000 characters); links to each rule's page and, in free mode, a line about the dashboard; see [Links in the Markdown report](#links-in-the-markdown-report). Since 1.28.0 its table lists the open findings outside tests and fixtures, and the open findings in tests and fixtures follow the errors in a collapsed block (`<details>`, at most 25 rows); the verdict line says how many of the counted findings they are, and a cut at 60,000 characters inside the block closes it before the cut notice; since 1.32.0 the reviewed lines follow the baseline sentence in a collapsed block |
| `gitlab-codequality` | the GitLab Code Quality report (critical, high, medium and low become critical, major, minor and info); it lists open findings only, so never a reviewed line |
| `cyclonedx` | an AI bill of materials, CycloneDX 1.7 JSON (since 1.14.0): skills, plugins, marketplaces, instruction files and configuration documents as components, MCP servers and A2A agent cards as services, findings as vulnerabilities naming their component or service (open ones `in_triage`, accepted ones `exploitable` with `will_not_fix` and the baseline's reason, since 1.32.0 a reviewed line accepted with the state `false_positive` and the entry's note), the rest as `spellwarden:` properties; the serial number is derived from the content, so the same scan gives the same file |
| `attestation` | since 1.43.0, `scan` only: the in-toto statement of the scan, for signing in CI and checking with `spellwarden verify`; see [Signed attestations](attestations.md#signed-attestations). It and the three formats below are the only formats that may write no file (no item has a digest, or more than 1,000 do), and the scan says so on standard error; no other format changes |
| `attestation-predicate` | since 1.45.0, `scan` only: the predicate of that statement alone, for the input `predicate-path` of `actions/attest` |
| `attestation-type` | since 1.45.0, `scan` only: one line, the statement's predicate type, for the input `predicate-type` of `actions/attest` |
| `attestation-subjects` | since 1.45.0, `scan` only: one line for each item, its SHA-256 digest, two spaces and its subject name, as `sha256sum` writes them, for the input `subject-checksums` of `actions/attest` |
| `html` | a person, in a browser (since 1.18.0): one self-contained file, every string from the repository escaped, no script and no network request when opened; since 1.32.0 a reviewed line says "Line reviewed by Spellwarden" with its note and a link; see [HTML report](#html-report) |

Paths are relative to the scan root, except in SARIF and Code Quality, where they are relative to the repository root, because that is where GitHub and GitLab resolve them.

Since 2.3.0 every report shows the notice `dependency_dir_skipped`, which names the dependency folders (`node_modules`, `.venv`, `venv`) that the scan left out (see [What a scan reads](what-a-scan-reads.md#what-a-scan-reads)). There is at most one for a scan, and it never changes the exit code. The text, JSON and HTML reports list it with the other notices; in JSON its `path` is empty, because it is about the whole scan. SARIF has it as a notification of level `note` in the run's `invocations`, and CycloneDX as the property `spellwarden:dependency_dir_skipped`. In a Code Quality report it is a further line in the description of the first issue. A report without an issue gets one of severity `info`, with the check name `spellwarden-dependency-folders` when no other notice is shown there. The Markdown report has it under "Not judged", cut to 200 characters between two names; the line then says that more names, or all of them, are in the JSON report. A signed attestation counts it in `notices_total` and says no more of it. The upload of connected mode holds it like any other notice, its message cut at 300 characters. The count and the way to have the folders read stand before the names, so a cut takes only names.

Since 2.3.0 the notice `text_not_clean_utf8` names the files that are not clean UTF-8, which were judged in repaired readings too ([What a scan reads](what-a-scan-reads.md#text-that-is-not-clean-utf-8)). There is one for the scan, whatever the number of skills and files; `spellwarden verify` names the files that git ignores in one of its own. Every format that shows notices shows it, and the statement of `attestation` counts it. A Code Quality report without an issue gets one of severity `info`, with the check name `spellwarden-text` when nothing but this notice or `dependency_dir_skipped` is shown there. It changes no exit code, and in connected mode it is uploaded like any other notice.

## HTML report

`--format html` (since 1.18.0; `spellwarden scan --format html --output report.html`) writes one self-contained HTML file to open in a browser or attach to a ticket: the scanner and rules versions and the date, the preset when one other than `balanced` applied, the outcome and exit code, the counts by severity, the notices and errors, then every finding grouped by item (rule id, title, severity, location, evidence, fingerprint, the baseline's reason for an accepted finding, and a link to the rule's page), the items scanned, the probed servers and agent cards, the lock changes and the description lint. Under `--analyze` it also holds the analysis. Since 1.28.0 the findings in tests and fixtures follow the other findings, by item, in one collapsed `<details>` element, and the counts table has a row for the open ones when there are any. It does not hold everything the JSON report holds: the connected-mode details (the credential, the organisation, the run, the policy applied, the registry gate and the upload outcome) and the instruction-file scopes (when the agent applies each instruction file) are not in the HTML report. They are in the JSON report (its `connected` block, and each instruction file's `format` and `front_matter`), and the text and Markdown reports show them. The notices of a connected run, the upload's among them, are in the HTML report with every other notice. The report is byte-identical for the same files, settings and `--as-of` date.

The file is built for content you do not trust. Every string from the scanned repository or a probed server is escaped (`&`, `<`, `>`, `"` and `'` as character references, hidden characters and lone surrogates as `\u{NNNN}`, control characters as `\xNN`), so a skill whose text holds `<script>` shows it as text. There is no script element, no event attribute, no form, no frame, no image, no font and no stylesheet but one inline style without `url(`, and a Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`) forbids every fetch: opening the file makes no network request. The only links are the rule pages and the reviewed lines page on spellwarden.ai, the osv.dev record of an advisory, and, unless `--no-invite` is given, the report forms on github.com (since 1.30.1) and, in free mode, the Spellwarden sign-up page (since 1.42.0). The report has no size cap of its own (see [Limits](limits.md#limits)).

## How to fix

Since 1.21.0 every finding of a baseline rule says how to fix it: its rule's fix sentence (`Rule.fix`, one sentence, the same in every report) and the address of the rule's page, `https://spellwarden.ai/docs/rules/<id in lower case>` (`Rule.page`), where the full steps are. Each report shows them its own way:

| Report | What it shows |
|---|---|
| `json` | each finding's `fix` and `rule_url` (the page with `utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix`), and `fix_lines` where the finding has setting lines |
| `text` | a "How to fix" section after the findings, with each rule that has an open finding, its sentence and its page, and a `write in` line under a finding that has setting lines |
| `markdown` | a "How to fix" section under the findings table for the rules of the rows the tables show (since 1.28.0 the main table and the collapsed block of findings in tests and fixtures), with the setting lines under their rule; the pull request comment and the merge request note are this report; its links carry `utm_medium` of the CI service (`cli` for a local run) |
| `html` | the sentence and the setting lines in each finding, above its link to the rule page |
| `sarif` | each baseline rule's `help` (text and Markdown) and its page as its `helpUri`, which a code scanning alert shows; a result's setting lines as `properties.fix_lines` |
| `cyclonedx` | each vulnerability's `recommendation`, the sentence |
| `gitlab-codequality` | nothing new: GitLab shows only the description, and the merge request note carries the fix |

The text report's section, for a scan with findings of two rules:

```
How to fix
  SW-CFG-013 Add the server's read-only switch, and give write access to a separate entry that stays disabled until the work needs it.
    https://spellwarden.ai/docs/rules/sw-cfg-013?utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix
  SW-SKL-009 Pin each install to an exact version, such as package==1.4.2, take it from the public index or one your organisation runs, and add a lock file or hashes where the tool supports them.
    https://spellwarden.ai/docs/rules/sw-skl-009?utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix
```

Setting lines are text to copy, never applied: no report changes your files, and the SARIF file holds no `fixes` object. They are fixed words of the scanner, never text from your files, and only three rules write them, each where the lines are exact for every finding of the row:

| The finding is about | Rule | Where to write | Lines |
|---|---|---|---|
| the hosted Supabase endpoint without `read_only=true` | SW-CFG-013 | the query of the mcp.supabase.com address | `read_only=true` |
| `mcp-server-kubernetes` with no restricting switch, in a JSON configuration | SW-CFG-013 | the server's env | `"ALLOW_ONLY_NON_DESTRUCTIVE_TOOLS": "true"` |
| `mcp-server-kubernetes` with no restricting switch, in Codex's `config.toml` | SW-CFG-013 | the server's env table | `ALLOW_ONLY_NON_DESTRUCTIVE_TOOLS = "true"` |
| an authorization code flow without PKCE required | SW-A2A-006 | the authorizationCode flow of the card's OAuth scheme | `"pkceRequired": true` |
| dynamic client registration | SW-MCP-003 | the authorization server's metadata | `"client_id_metadata_document_supported": true` |

Each row is a switch its server's or protocol's own documentation names; `src/spellwarden_scan/rules/fix_lines.py` names the page and the date it was read. A line follows the syntax of the file its finding is in: the `mcp-server-kubernetes` line is a JSON member in a JSON configuration and a TOML key in Codex's `config.toml`, in the form Codex's documentation gives for a server's environment variables. Every other server SW-CFG-013 finds, the `@supabase/mcp-server-supabase` package and `kubernetes-mcp-server` among them, gets the sentence alone.

An organisation rule has no fix sentence and no page, because its policy pack holds no fix text: its findings have `fix` and `rule_url` null, and the text and Markdown sections end with one line that says to ask the people who manage the pack. The upload of connected mode leaves out `fix`, `rule_url` and `fix_lines`, as it leaves out `tags`.

## Links in the Markdown report

Since 1.26.0 the Markdown report, which is the job summary and the pull or merge request comment, links back to Spellwarden. Every link it writes to spellwarden.ai or to the dashboard carries `utm_source=scanner`, a `utm_medium` that names the CI service the scan detected, and a `utm_campaign` that names the link:

| The scan ran on | `utm_medium` |
|---|---|
| GitHub Actions | `github-action` |
| GitLab CI/CD | `gitlab-component` |
| another CI service | `ci` |
| no CI service (a local run) | `cli` |

The medium names the CI service, not the wrapper: a workflow that runs `pipx run spellwarden` on GitHub Actions counts as `github-action`. The campaigns are `rule-docs` for each rule id in the findings table and for the last line, `rule-fix` for the "How to fix" links, `description-lint`, `analyzer` and `presets` for the guides of those sections, `dashboard` for the dashboard line and `badge` for the badge guide; the HTML report's dashboard paragraph always carries `html-report`. The JSON, SARIF, text, CycloneDX and HTML reports keep their own links and tags in every environment (see [How to fix](#how-to-fix)).

Two runs over the same files, settings and `--as-of` date write the same Markdown report when they agree on the CI service (GitHub Actions, GitLab CI/CD, another CI service, or none for a local run), on the kind of run (a pull or merge request, the default branch, another branch) and, on GitHub, on whether the repository is public or private, which the badge offer reads. No other format depends on any of these.

The findings table links each baseline rule id to its page; an organisation rule's id stays plain text. The last line names the scanner and rules versions and links to `https://spellwarden.ai/docs/rules` and to the source code on GitHub.

**The dashboard line.** In free mode (no connected mode, no "Connected mode unavailable" line and no connected-mode error) the report has one line above its last line. On GitHub Actions and GitLab CI/CD it reads:

```text
**Spellwarden dashboard:** see the findings of all your repositories in one place and turn on a live status badge for each one. [Create an account](https://dash.spellwarden.ai/signup?utm_source=scanner&utm_medium=github-action&utm_campaign=dashboard). To leave this line out, set the input `invite` to `false`, or add `--no-invite` if you run the scanner yourself.
```

The address carries the medium of the run. On another CI service and in a local run the line ends "To leave this line out, add `--no-invite`." instead. It names no price. Since 1.42.0 the HTML report carries the same invitation as a paragraph, in free mode and unless `--no-invite` is given, with the fixed address `https://dash.spellwarden.ai/signup?utm_source=scanner&utm_medium=html-report&utm_campaign=dashboard`, so the HTML report stays byte-identical in every environment.

**The badge offer.** The job summary of a run that meets four conditions ends with a folded block that offers a "Scanned by Spellwarden" badge to copy into your README: the report is in free mode, the run is on GitHub Actions, it is a `push` or `workflow_dispatch` run of the default branch, never a pull request, and the repository is public. A scheduled run gets no block: its event does not say whether the repository is public, so the scanner treats it as private. The badge is a static image on spellwarden.ai: it shows that this repository runs the Spellwarden scan, not that the scan passed, so the block is there whatever the verdict. The block starts with the line `<!-- spellwarden-summary-only -->` and is the very end of the file. It lives only in the job summary: `spellwarden ci comment` and `spellwarden ci-run gitlab` post the report without it. They remove it only as the exact end of the file; that text anywhere else in a report cuts nothing. A report cut at 60,000 characters, or one that the block would take over that cap, has no block. A repository connected to the dashboard gets no block either: its `Results:` link leads to the repository page where its live status badge is turned on.

**The report line.** Since 1.30.1 the text, Markdown and HTML reports end their findings with one line that links the report forms of the public repository: `False alarm or miss? Report it: https://github.com/spellwarden-ai/spellwarden/issues/new/choose` (in Markdown the address is an autolink in angle brackets, in HTML an anchor). It carries no campaign tags, since the page is not on spellwarden.ai. It stands right after the summary line in the text report, above the last line in the Markdown report (below the dashboard line; the badge offer still comes after the last line, and the comment still leaves it out), and at the end of the HTML report. `scan --user` writes it too; an inventory (`--inventory`) does not. The JSON, SARIF, Code Quality and CycloneDX reports never hold it, and `--quiet` does not hide it.

**Leaving them out.** `--no-invite` (since 1.26.0) leaves out the dashboard line and the badge offer and, since 1.30.1, the report line of the text, Markdown and HTML reports; since 1.42.0 it also leaves out the dashboard paragraph of the HTML report. The rule links stay. The GitHub Action and the GitLab component take an input `invite`, `true` by default, and `false` passes `--no-invite`; `spellwarden ci-run gitlab` reads it as the variable `SW_INVITE`. `spellwarden scan` itself reads no settings key and no environment variable for it, so a scanned settings file cannot change it.

**Nothing is sent.** The scanner sends nothing for any of this: a link is a plain link, and the badge image is a static file on spellwarden.ai that a README viewer or GitHub's image proxy fetches like any image.
