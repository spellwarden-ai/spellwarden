# The verdict on each skill

Since 2.0.0. A severity says how much one finding matters. It does not say what to think of the whole skill: most skills with a finding at medium only install a package without a version. So a scan also gives one verdict in words for each skill, worked out from its open findings together.

```text
Verdict on each skill (from its findings together; none says that a skill is safe)
  skills/deploy: signs of an attack (SW-SKL-008)
  skills/release-notes: look at it before you use it (SW-SKL-007)
  4 skills: common risky practices only
  11 skills: no strong signs
```

## The five verdicts

| Verdict | In JSON | Given when |
|---|---|---|
| signs of an attack | `attack_signs` | A finding at high or critical of a rule that looks for what a careful author has no reason to write, such as a secret that leaves the machine or an instruction that is hidden from you. |
| look at it before you use it | `look_closer` | A finding at medium or above that needs a reason, such as a script that is downloaded and run. An attack rule at medium is here too, and so is every rule of your own organisation. |
| common risky practices only | `common_risks` | The findings at medium or above are all of rules that many careful authors break, such as a package without a version. |
| no strong signs | `nothing_strong` | No finding at medium or above. |
| not read in full | `not_read_in_full` | Something in the skill's folder was not read or not judged, and what was read gives neither of the first two. |

The strongest one counts, and the report names the rules it rests on. The same findings always give the same verdict: no model takes part, and there is no score.

- Signs of an attack: SW-SKL-001, 002, 004, 008, 014, 032, 041, 042, 043, 044, 045, 047, 048 and 049, SW-DEP-002 and 004, and SW-ADV-001.
- Common practices: SW-SKL-009, 015, 019, 031 and 036, and SW-DEP-001 and 003.
- Every other rule needs a reason.

## What it does not do

- **It never says that a skill is safe.** "No strong signs" means that no rule fired at medium or above. Text written another way can pass the rules.
- **It decides nothing.** It changes no severity, no exit code, no `--fail-on` result, no baseline and no lock file.
- **It is about skills only.** MCP servers, settings and agent cards have findings and no verdict.
- **An accepted finding does not count.** A finding in your baseline is one you have decided on. A [second opinion](opinions.md) changes no verdict.

## Where you find it

In the text, Markdown and HTML reports, where the first two verdicts and "not read in full" are listed by skill and the others as a count. In JSON under `verdicts`, one entry for each skill with `skill`, `verdict`, `rules` and `read_in_full`. In SARIF under `runs[0].properties.skill_verdicts`. The GitLab Code Quality, CycloneDX and attestation formats have no place for it. It is not part of the upload of [connected mode](connected-mode.md).
