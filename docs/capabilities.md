# What a skill can do

Since 2.0.0. A review of a skill asks two questions that no finding answers: what does it touch, and what is new in this version. `spellwarden scan --capabilities` answers the first, the lock file the second.

These are facts beside the findings. They change no severity, no exit code and no baseline, and a short list never means "safe".

## What each skill can do

```bash
spellwarden scan . --capabilities
```

```text
What each skill can do (facts, not findings)
  .claude/skills/report
    starts: docker (.claude/skills/report/SKILL.md:12), git (.claude/skills/report/SKILL.md:8)
    reaches: api.example.com (.claude/skills/report/SKILL.md:12)
    asks for the tools: Bash(git:*) (.claude/skills/report/SKILL.md:4)
    reaches something the text does not name: .claude/skills/report/scripts/send.sh:4 curl "$BASE_URL/x"
    not read: .claude/skills/report/tool.go (Go is not followed)
    allowed-tools grants only git, and the skill's instructions also start docker
```

| Kind | What it lists | Where it comes from |
|---|---|---|
| `program` | each program that is started | shell scripts and shell blocks, and the processes that Python, JavaScript and TypeScript start |
| `host` | each host that is reached | `curl`, `wget`, `ssh`, `git` and their like, HTTP clients and sockets, and the addresses given to a client (`base_url`) |
| `reads`, `writes` | files outside the skill's folder | the same programs; temporary files are left out |
| `variable` | environment variables | the variables a program reads and does not set itself |
| `package` | packages that are installed | install commands (pip, uv, npm, npx, cargo, go, gem, brew, apt and others), `package.json`, `requirements.txt` and `pyproject.toml` |
| `server` | MCP servers the skill tells its reader to add | server blocks and `claude mcp add` in its text |
| `tool` | the entries of `allowed-tools` | the front matter of `SKILL.md` |

Every entry has the first line it stands on. The builtins of the shell and the everyday file tools (`cat`, `grep`, `mkdir`) are not listed as programs; what they read and write outside the folder is.

**What is not known is said.** An address, a program or a file that only a variable holds is listed with its line. A program in another language, a binary and a file past the limits (1,000,000 characters for a file, 4,000,000 for a skill) are listed as not read. At most 200 entries of a kind are kept, and the number left out is given. The summary does not see what a library reaches on its own: `boto3` is found as a package, its hosts are not.

**The note on `allowed-tools`** says when the instructions start programs that `allowed-tools` does not grant. The client then asks before each of them. It is a note and no finding, because it is common in harmless skills.

Turn it on for every run with `capabilities: true` in [`.spellwarden/config.yml`](settings.md) or `SPELLWARDEN_CAPABILITIES=true`. The reports that hold it are text, Markdown, HTML, JSON (`capabilities`) and the CycloneDX bill of materials (properties `spellwarden:capability:program` and so on).

## What changed since you approved it

`spellwarden lock` writes the names into the [lock file](lock-and-baseline.md), in the block `capabilities`. When the content of a skill changes, the next scan says what the change adds, with no option needed:

```text
What changed in what a skill can do, since .spellwarden/lock.json
  .claude/skills/report
    new: starts `docker`, reaches `api.example.com`
```

On a pull or merge request the comparison is with the lock file of the base branch, because a request can write its own lock file, and the answer stands in the comment. A skill that the base branch does not have is shown as a new skill with everything it can do.

- A place that is unresolved or unread now and was not before is said too: a new capability can hide there.
- The block takes no part in `--locked` or `lock --check`. Those compare hashes, as before, and an older scanner reads the file as it did.
- A lock file written before 2.0.0 has no such block. Run `spellwarden lock` once and commit it.
- When a later release reads more than the one that wrote the lock, the report says so.

## In code

`spellwarden_scan.skill_capabilities(files, root=...)` gives the summary, `scan_skill_package(..., capabilities=True)` adds it to a scan's result, and `spellwarden_scan.capabilities.change(before, after)` compares one with the names of an earlier version (`capabilities.names`). See [Use it as a library](library.md).
