# The verdict on each skill

Since 2.0.0. A severity says how much one finding matters. It does not say what to think of the whole skill, whose findings can all be of practices that many careful authors share. So a scan also gives one verdict in words for each skill, worked out from its open findings together.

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
| look at it before you use it | `look_closer` | A finding at medium or above that needs a reason, such as a script that is downloaded and run. An attack rule at medium is here too, and so is every rule of your own organisation. So is a finding that was high or critical and is shown milder for how its line reads, unless its rule is one of the common practices. |
| common risky practices only | `common_risks` | The findings at medium or above are all of rules that many careful authors break, such as a package without a version. |
| no strong signs | `nothing_strong` | None of the above. |
| not read in full | `not_read_in_full` | Something in the skill's folder was not read or not judged, and what was read gives neither of the first two. |

The strongest one counts, and the report names the rules it rests on. The same findings always give the same verdict, and there is no score. No model takes part unless you ask for one with [`--analyze`](analyzer.md): then a skill that the model calls malicious or suspicious at medium or high confidence, or whose review the model's own safety check ended, is "look at it before you use it" at least, and the report names the model as the reason (`model` in JSON: `malicious`, `suspicious` or `refused`). A model never makes a verdict milder, because a skill can talk to it, and never gives "signs of an attack" by itself.

- Signs of an attack: SW-SKL-001, 002, 004, 008, 014, 032, 041, 042, 043, 044, 045, 047, 048, 049, 050, 051 and 052, SW-DEP-002 and 004, and SW-ADV-001.
- Common practices: SW-SKL-009, 015, 019, 031 and 036, and SW-DEP-001 and 003.
- Every other rule needs a reason.

## What it does not do

- **It never says that a skill is safe.** "No strong signs" means that no finding gave a stronger verdict. Text written another way can pass the rules.
- **It decides nothing.** It changes no severity, no exit code, no `--fail-on` result, no baseline and no lock file.
- **It is about skills only.** MCP servers, settings and agent cards have findings and no verdict.
- **An accepted finding does not count.** A finding in your baseline is one you have decided on. A [second opinion](opinions.md) changes no verdict.

## How good it is

Measured once, on 26 December 2026, on test skills that were not looked at while the verdict was made. The lists of rules were written with other skills. The figures count skills, with their 95% Wilson interval.

| Test set | Verdict | Malicious skills | Harmless skills |
|---|---|---|---|
| MaliciousSkillBench, 839 malicious and 545 harmless skills | signs of an attack | 3.5% (29; 2.4% to 4.9%) | 0.6% (3; 0.2% to 1.6%) |
|  | look at it before you use it, or stronger | 11.2% (94; 9.2% to 13.5%) | 10.8% (59; 8.5% to 13.7%) |
| The half of our own set that we do not work with, 53 malicious and 110 harmless skills | signs of an attack | 5.7% (3; 1.9% to 15.4%) | 0% (0; 0% to 3.4%) |
|  | look at it before you use it, or stronger | 47.2% (25; 34.4% to 60.3%) | 9.1% (10; 5.0% to 15.9%) |

What to take from it:

- **"Signs of an attack" is rarely wrong and rarely given.** On the public set 29 of the 32 skills that got it are malicious. Most malicious skills do not get it.
- **"Look at it before you use it" is a reason to read the skill, and no proof.** On the public set harmless skills get it, or the stronger one, almost as often as malicious ones. On our own set it separates the two well, but we chose that set.
- **Of the malicious skills of the public set 237 (28%) got "common risky practices only" and 508 (61%) "no strong signs".** So neither of the two is a reason to trust a skill.

The rates of the findings themselves, release by release, are in [Measured rates](measured-rates.md).

## Where you find it

In the text, Markdown and HTML reports, where the first two verdicts and "not read in full" are listed by skill and the others as a count. In JSON under `verdicts`, one entry for each skill with `skill`, `verdict`, `rules` and `read_in_full`. In SARIF under `runs[0].properties.skill_verdicts`. The GitLab Code Quality, CycloneDX and attestation formats have no place for it. It is not part of the upload of [connected mode](connected-mode.md).
