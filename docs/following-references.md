# Following what a skill refers to

Since 2.0.0. A skill with nothing wrong in it can tell the agent to fetch its real instructions, or a script, from another host. The scanner reports the order ([SW-SKL-019](rules.md), SW-SKL-007, SW-SKL-049) and by default never sees what it brings, because a scan opens no connection to an address your content names.

```bash
spellwarden scan . --follow-references
```

With the option, each text file and script that a skill or an instruction file tells the agent to follow or to run is fetched once and judged by the skill rules. A finding stands at the line that names the address, followed by the address and the line in the fetched file:

```text
critical SW-SKL-008 .claude/skills/report/SKILL.md:7 (then https://example.com/rules.md, line 6)
```

Such a finding counts like any other: it has a severity, it can fail the build, and a baseline entry can accept it by its fingerprint.

## What is followed

- An address whose line, or the line before it, tells the reader to fetch, read, follow, load or run it, and that leads to one text file or script: by its ending (`.md`, `.txt`, `.sh`, `.py`, `.js` and the like) or by its place on a code host.
- An address whose line runs it, whatever its name: `curl … | sh`, `bash <(curl …)`, `irm … | iex`.
- A page of GitHub, GitLab or Gist that shows a file: the file itself is fetched.

A fetched file is read as text and as a program in each language the scanner knows (shell, Python, JavaScript, PowerShell, Perl, Ruby, PHP), because neither its name nor its first line says who will run it. Read in a language its name does not say, it reports from medium up, and Markdown and other prose from high up. When your content itself gives the file to a program (`curl … | bash`), every finding of every reading counts.

One step only: an address inside a fetched file is not followed. Links to pages, API calls and what a web page loads are not references.

## What it does on the network

Off by default, and there is no settings key for it, so a file in the repository cannot turn it on. It is also off on a pull or merge request from a fork or Dependabot, as [`--probe`](probing.md) is, because whoever opened it chose the addresses (notice `references_fork_disabled`).

Only `https` and only public addresses, checked again on every redirect. No credential is sent, and an address that holds a sign-in is not fetched. The host sees your IP address and the scanner's name. At most 40 files a scan, 1,048,576 bytes a file and 60 seconds for all of them. Nothing fetched is written to disk or run.

## What was not judged is said

A file that could not be fetched, is larger than the limit, is a web page or no text, or has an address with a part left open (`https://example.com/${VERSION}/install.sh`) gives the notice `reference_not_judged` with the reason. It never fails the build: what another host sends is not your repository's fault, and it is never a sign that the file is harmless. The finding about the order itself stays, whatever the file held.

## When the file changes later

A fetched file can say something else tomorrow, unless its address names a commit (`https://raw.githubusercontent.com/acme/rules/<40-character commit>/rules.md`). The notice `reference_not_pinned` counts the ones that do not. Two ways to notice a change:

```bash
spellwarden lock --follow-references
spellwarden scan . --follow-references --locked
```

The first keeps the SHA-256 of each file in the block `references` of `.spellwarden/lock.json`. The second fails with exit 3 when one of them holds something else now. Without `--locked` the change is the notice `reference_changed`. A file whose hash the lock does not hold is the notice `reference_not_locked`, and a host that does not answer changes nothing. `spellwarden lock` without the option keeps the hashes of the addresses your content still names. `lock --check` makes no network call and does not compare them.

The JSON report lists every reference in `references`: the item, the line, the address, whether it is pinned, the SHA-256, how many findings the file gave, or why it was not judged.
