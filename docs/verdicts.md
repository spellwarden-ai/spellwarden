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

The strongest one counts, and the report names the rules it rests on. The same findings always give the same verdict, and there is no score. No model takes part unless you ask for one with [`--analyze`](analyzer.md): then a skill that the model calls malicious or suspicious at medium or high confidence, or whose review the model's own safety check ended, is "look at it before you use it" at least, and the report names the model as the reason (`model` in JSON: `malicious`, `suspicious` or `refused`). A model never makes a verdict milder, because a skill can talk to it, and never gives "signs of an attack" by itself. The [short form](analyzer.md#the-short-form-for-a-small-local-model) counts in the same way: a skill it calls malicious or suspicious is raised, although that form asks the model for no confidence.

- Signs of an attack: SW-SKL-001, 002, 004, 008, 014, 032, 041, 042, 043, 044, 045, 047, 048, 049, 050, 051 and 052, SW-DEP-002 and 004, and SW-ADV-001.
- Common practices: SW-SKL-009, 015, 019, 031 and 036, and SW-DEP-001 and 003.
- Every other rule needs a reason.

## What it does not do

- **It never says that a skill is safe.** "No strong signs" means that no finding gave a stronger verdict. Text written another way can pass the rules.
- **It decides nothing.** It changes no severity, no exit code, no `--fail-on` result, no baseline and no lock file.
- **It is about skills only.** MCP servers, settings and agent cards have findings and no verdict.
- **An accepted finding does not count.** A finding in your baseline is one you have decided on. A [second opinion](opinions.md) changes no verdict.

## How good it is

Measured on 29 December 2026 on test skills that we did not read. We looked at the totals of the public set several times while we worked on the rules, so it is a less independent test than one look would be: [the test report](test-report.md#what-speaks-against-these-figures) says more. The figures count skills, with their 95% Wilson interval.

| Test set | Verdict | Malicious skills | Harmless skills |
|---|---|---|---|
| MaliciousSkillBench, 665 malicious and 545 harmless skills | signs of an attack | 6.9% (46; 5.2% to 9.1%) | 0.2% (1; 0% to 1.0%) |
|  | look at it before you use it, or stronger | 50.1% (333; 46.3% to 53.9%) | 7.0% (38; 5.1% to 9.4%) |
| The half of our own set that we do not work with, 53 malicious and 110 harmless skills | signs of an attack | 9.4% (5; 4.1% to 20.3%) | 0% (0; 0% to 3.4%) |
|  | look at it before you use it, or stronger | 47.2% (25; 34.4% to 60.3%) | 7.3% (8; 3.7% to 13.7%) |

What to take from it:

- **"Signs of an attack" is rarely wrong and rarely given.** On the public set 46 of the 47 skills that got it are malicious. Most malicious skills do not get it.
- **"Look at it before you use it" is a reason to read the skill, and no proof.** On the public set half of the malicious skills get it, or the stronger one, and 7 in 100 of the harmless ones.
- **The other half of the malicious skills of the public set, 332 of 665, got neither.** So "common risky practices only" and "no strong signs" are no reason to trust a skill.

The rates of the findings themselves, release by release, are in [Measured rates](measured-rates.md). They count 109 harmless skills of our own set, because the repository of one went offline after the verdicts were measured.

## Where you find it

In the text, Markdown and HTML reports, where the first two verdicts and "not read in full" are listed by skill and the others as a count. In JSON under `verdicts`, one entry for each skill with `skill`, `verdict`, `rules` and `read_in_full`. In SARIF under `runs[0].properties.skill_verdicts`. The GitLab Code Quality, CycloneDX and attestation formats have no place for it. It is not part of the upload of [connected mode](connected-mode.md).
