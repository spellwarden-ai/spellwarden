# The Spellwarden manual

The [README](../README.md) is the short version. These pages hold everything else.

## Commands

[Overview and exit codes](commands/README.md)

- [`spellwarden scan`](commands/scan.md): find agent content and judge it
- [`spellwarden baseline`](commands/baseline.md): accept a finding with a reason and an end date
- [`spellwarden lock`](commands/lock.md): record what you reviewed
- [`spellwarden guard`](commands/guard.md): withhold MCP tools nobody approved
- [`spellwarden verify`](commands/verify.md): check content against signed statements
- [`spellwarden hash`](commands/hash.md): the hash that stands for a skill
- [`spellwarden rules`](commands/rules.md): list the rules
- [`spellwarden osv download`](commands/osv-download.md): vulnerability data for offline lookups
- [`spellwarden pins pull`](commands/pins-pull.md): the pins your organisation approved
- [`spellwarden otel normalise`](commands/otel-normalise.md): what the hosted product keeps of your telemetry
- [`spellwarden ci comment`](commands/ci-comment.md): one comment on a pull or merge request
- [`spellwarden ci-run`](commands/ci-run.md): the GitLab component's job
- [`spellwarden version`](commands/version.md): the versions

## What it checks

- [What it checks and what it does not](what-it-checks.md): the scope, and Spellwarden at run time
- [What a scan reads](what-a-scan-reads.md): every file and format, instruction files included
- [The rules](rules.md): every rule with its severity and mappings, and rules measured on a set of their own
- [What a skill can do](capabilities.md): programs, hosts, files and packages, and what a new version adds
- [Measured rates](measured-rates.md): detection and false alarms on public sets, and on disguised content
- [Limits](limits.md): sizes, counts and what an incomplete scan means
- [A2A agent cards](agent-cards.md): what is checked on a card and its signature
- [Delegation rules](delegation-rules.md): which agents a repository may call
- [Description lint](description-lint.md): notes on how well a skill's description works
- [Frameworks](frameworks.md): how the rules map to published frameworks
- [Test report](test-report.md): Spellwarden, NVIDIA SkillSpector and Cisco skill-scanner on the same skills
- [Spellwarden and NVIDIA SkillSpector](compared-with-skillspector.md): what each of the two scanners reads, looks for and does

## Set it up

- [Settings](settings.md): `.spellwarden/config.yml`
- [Presets](presets.md): strict, balanced and low-noise
- [Lock file, baseline and reviewed lines](lock-and-baseline.md): the files a repository keeps
- [Reports](reports.md): the formats, how to fix, and links
- [Use it in CI](ci.md): GitHub Actions, GitLab, pre-commit and others
- [Organisation rules and packs](org-rules.md): rules of your own
- [Exports](exports.md): hooks and gateways that enforce a pack

## Go further

- [Probing](probing.md): ask a running MCP server what it offers
- [Following what a skill refers to](following-references.md): judge the files on other hosts that a skill fetches
- [The pin guard](pin-guard.md): `spellwarden guard` in detail
- [Known vulnerabilities](known-vulnerabilities.md): `--osv` and `--osv-db`
- [The code inside packages](inspecting-packages.md): `--inspect-packages`, and names one slip from another
- [Advisories](advisories.md): skills and servers known to be bad
- [The model-assisted analyzer](analyzer.md): `--analyze`, with a hosted or a local model
- [The verdict on each skill](verdicts.md): what its findings come to together
- [A second opinion on findings](opinions.md): `--opinions`, and `baseline review`
- [Signed attestations](attestations.md): statements others can check
- [Workstations](workstation.md): `scan --user` and its upload
- [Connected mode](connected-mode.md): the hosted product's policy, registry gate and uploads

## Reference

- [Use it as a library](library.md): scan a package, judge a probe, the curation score
- [Schemas and compatibility](compatibility.md): what may change and what does not
- [Versions, releases and verifying them](releases.md): how a release is made and checked
- [The usage ping](usage-ping.md): what CI sends, and how to turn it off
- [Your telemetry](telemetry.md): what the hosted product keeps
- [Development](development.md): build and test
- [Report a miss or a false alarm](report-a-miss.md): where to write
