# Test report: Spellwarden, NVIDIA SkillSpector and Cisco skill-scanner

Three free scanners read the same skills. This page says how many malicious ones each found, how many harmless ones each flagged, how we tested, and where the others did better.

We make Spellwarden, so read it with that in mind. The totals behind every table are in [`benchmarks/comparison.json`](../benchmarks/comparison.json) and [`comparison-cost.json`](../benchmarks/comparison-cost.json), and [you can repeat the main test](#repeat-it).

<!-- tested -->
Tested on 2 January 2027: Spellwarden 2.4.0, NVIDIA SkillSpector 2.14.0 and Cisco skill-scanner 2.3.4, the newest releases on that day.

The [NVIDIA](https://github.com/NVIDIA/SkillSpector/tree/v2.14.0) and the [Cisco](https://github.com/cisco-ai-defense/skill-scanner) scanner ran on 29 December 2026. Spellwarden is counted again for each release, on the same skills. Where a figure below is of an older release, it says so.

## In short

These figures are without a model. [With one](#with-a-model) all three do much better, and none is clearly ahead.

- **On the public test set Spellwarden tells malicious from harmless skills best.** At its default level it found 54.9% of the malicious skills and flagged 7.2% of the harmless ones: 47.7 points apart. NVIDIA SkillSpector came to 41.5 points and Cisco skill-scanner to 25.5, each at the level that did best for it. The lead over NVIDIA SkillSpector is 6.2 points, and a repeat with other skills of the same kind would land between 0.3 and 12.1 (95% of 20,000 random draws).
- **Its alarms are right most often.** Of the 404 skills that Spellwarden flagged on the public set 365 are malicious: 90.3%. NVIDIA SkillSpector came to 71.6% (536 of 749) and Cisco skill-scanner to 87.3% (206 of 236) at the levels above. No level of either is higher than 89.3%. The lead over NVIDIA SkillSpector is far larger than chance, the one over Cisco skill-scanner is not. This holds for the public set without a model, and [not for the other tests](#how-to-read-the-tables).
- **NVIDIA SkillSpector finds the most.** With every finding at medium or above it found 80.6%, and flagged 39.1% of the harmless skills. Take it when you want to read through as many suspicious places as possible.
- **On our own small set NVIDIA SkillSpector is ahead**, by 42.6 points to 38.9. The set has 53 malicious skills, too few to decide between the two.
- **No scanner here finds everything.** At its default Spellwarden missed 300 of the 665 malicious skills of the public set. A pass is not a promise of safety.

## How to read the tables

"Found" is the share of the malicious skills that a scanner reports at the level of the row. "Flagged" is the share of the harmless ones. "Points apart" is the first number less the second. A scanner that flags everything and one that flags nothing both come to 0, and a perfect one to 100.

Each scanner has several levels, and we show all of them. The best one of each scanner is in bold.

"Alarms that are right" in the table of the README is the share of malicious skills among all that a scanner flags: the first count of a row, divided by the sum of both counts. It depends on how many malicious skills a test holds. More than half of the public set is malicious, and nearly all skills that people install are harmless, so in daily use a smaller share of the alarms is right, for every scanner. On our own small set Spellwarden's default comes to 73.5% (25 of 34), and the best level of NVIDIA SkillSpector to 75.0% (21 of 28) and of Cisco skill-scanner to 74.1% (20 of 27). With a model, on the public part, our verdict comes to 88.8% (151 of 170), and the best level of NVIDIA SkillSpector to 91.3% (137 of 150) and of Cisco skill-scanner to 92.0% (126 of 137).

## Without a model

Only the rules of each scanner, with the network off. First the three at the levels the README compares, on both sets, then every level. More points apart is better.

<!-- table summary -->
| Scanner | Set | Malicious skills found | Harmless skills flagged | Points apart |
|---|---|---|---|---|
| Spellwarden, default level | Public test set | 54.9% | 7.2% | 47.7 |
| NVIDIA SkillSpector, medium or above | Public test set | 80.6% | 39.1% | 41.5 |
| Cisco skill-scanner, medium or above | Public test set | 31.0% | 5.5% | 25.5 |
| Spellwarden, default level | Our own small set | 47.2% | 8.3% | 38.9 |
| NVIDIA SkillSpector, medium or above | Our own small set | 81.1% | 38.5% | 42.6 |
| Cisco skill-scanner, medium or above | Our own small set | 47.2% | 11.9% | 35.2 |

<!-- table none msb-test -->
| Public test set, 665 malicious and 545 harmless | Malicious skills found | Harmless skills flagged | Points apart |
|---|---|---|---|
| Spellwarden: `--fail-on recommended` (the default) | 54.9% (365) | 7.2% (39) | 47.7 |
| Spellwarden: a finding shown at high or above | 10.1% (67) | 2.9% (16) | 7.1 |
| Spellwarden: `--fail-on high` | 11.4% (76) | 5.5% (30) | 5.9 |
| Spellwarden: `--fail-on medium` | 57.7% (384) | 17.1% (93) | 40.7 |
| Spellwarden: a finding shown at medium or above | 54.0% (359) | 4.6% (25) | **49.4** |
| Spellwarden: the verdict "signs of an attack" | 6.9% (46) | 0.2% (1) | 6.7 |
| Spellwarden: the verdict "look at it before you use it" or stronger | 50.1% (333) | 7.0% (38) | 43.1 |
| NVIDIA SkillSpector: DO NOT INSTALL (what fails a build by default) | 5.9% (39) | 1.7% (9) | 4.2 |
| NVIDIA SkillSpector: a finding at high or above | 32.3% (215) | 13.8% (75) | 18.6 |
| NVIDIA SkillSpector: a finding at medium or above | 80.6% (536) | 39.1% (213) | **41.5** |
| NVIDIA SkillSpector: CAUTION or DO NOT INSTALL | 57.3% (381) | 19.4% (106) | 37.8 |
| NVIDIA SkillSpector: a score above 20 | 37.3% (248) | 11.6% (63) | 25.7 |
| Cisco skill-scanner, `--policy balanced`: a finding at high or above | 21.5% (143) | 4.0% (22) | 17.5 |
| Cisco skill-scanner, `--policy balanced`: a finding at medium or above | 28.7% (191) | 4.2% (23) | 24.5 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at high or above | 23.2% (154) | 4.0% (22) | 19.1 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at medium or above | 30.5% (203) | 5.3% (29) | 25.2 |
| Cisco skill-scanner, `--policy low-noise`: a finding at high or above | 21.5% (143) | 4.0% (22) | 17.5 |
| Cisco skill-scanner, `--policy low-noise`: a finding at medium or above | 28.4% (189) | 4.2% (23) | 24.2 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at high or above | 25.4% (169) | 4.2% (23) | 21.2 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at medium or above | 31.0% (206) | 5.5% (30) | **25.5** |

<!-- table none held-out -->
| Our own small set, 53 malicious and 109 harmless | Malicious skills found | Harmless skills flagged | Points apart |
|---|---|---|---|
| Spellwarden: `--fail-on recommended` (the default) | 47.2% (25) | 8.3% (9) | 38.9 |
| Spellwarden: a finding shown at high or above | 32.1% (17) | 1.8% (2) | 30.2 |
| Spellwarden: `--fail-on high` | 41.5% (22) | 6.4% (7) | 35.1 |
| Spellwarden: `--fail-on medium` | 50.9% (27) | 22.0% (24) | 28.9 |
| Spellwarden: a finding shown at medium or above | 41.5% (22) | 3.7% (4) | 37.8 |
| Spellwarden: the verdict "signs of an attack" | 9.4% (5) | 0.0% (0) | 9.4 |
| Spellwarden: the verdict "look at it before you use it" or stronger | 47.2% (25) | 7.3% (8) | **39.8** |
| NVIDIA SkillSpector: DO NOT INSTALL (what fails a build by default) | 39.6% (21) | 6.4% (7) | 33.2 |
| NVIDIA SkillSpector: a finding at high or above | 47.2% (25) | 23.9% (26) | 23.3 |
| NVIDIA SkillSpector: a finding at medium or above | 81.1% (43) | 38.5% (42) | **42.6** |
| NVIDIA SkillSpector: CAUTION or DO NOT INSTALL | 54.7% (29) | 35.8% (39) | 18.9 |
| NVIDIA SkillSpector: a score above 20 | 47.2% (25) | 22.9% (25) | 24.2 |
| Cisco skill-scanner, `--policy balanced`: a finding at high or above | 32.1% (17) | 5.5% (6) | 26.6 |
| Cisco skill-scanner, `--policy balanced`: a finding at medium or above | 39.6% (21) | 11.0% (12) | 28.6 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at high or above | 32.1% (17) | 6.4% (7) | 25.7 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at medium or above | 43.4% (23) | 11.9% (13) | 31.5 |
| Cisco skill-scanner, `--policy low-noise`: a finding at high or above | 30.2% (16) | 5.5% (6) | 24.7 |
| Cisco skill-scanner, `--policy low-noise`: a finding at medium or above | 35.8% (19) | 10.1% (11) | 25.8 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at high or above | 37.7% (20) | 6.4% (7) | 31.3 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at medium or above | 47.2% (25) | 11.9% (13) | **35.2** |

## With a model

Each scanner can also ask a language model. We gave all three the same one, Claude Sonnet 5.6 of Anthropic, and a smaller part of the public set: 155 malicious and 200 harmless skills. **All three do much better with it, and none is clearly ahead.**

In Spellwarden the model is off until you name an endpoint, and it only advises: it never changes what fails a scan. What you see is the verdict on each skill, and that is the row to compare. It came to 87.9 points on the public set, against 87.3 for Cisco skill-scanner and 81.9 for NVIDIA SkillSpector. On our own small set it came to 49.3, behind Cisco skill-scanner with 54.2 and NVIDIA SkillSpector with 53.7. Each of these gaps is small enough to be chance.

The rows in bold are the best of each scanner, picked after the test. For Spellwarden that is a different row on each set, and it had the most rows to pick from, so do not read them as a lead. The tables leave out the other ways to mix Spellwarden's findings with the model's answers. None of them did better, and their totals are in [`benchmarks/comparison.json`](../benchmarks/comparison.json).

<!-- table claude msb-test -->
| Public test set, 155 malicious and 200 harmless | Malicious skills found | Harmless skills flagged | Points apart |
|---|---|---|---|
| Spellwarden: `--fail-on recommended` (the default) | 49.0% (76) | 9.0% (18) | 40.0 |
| Spellwarden: a finding shown at high or above | 9.0% (14) | 2.5% (5) | 6.5 |
| Spellwarden: the model calls the skill malicious or refuses to review it, or a finding shown at high or above | 96.8% (150) | 4.0% (8) | **92.8** |
| Spellwarden: the model reports something, or a finding shown at high or above | 91.0% (141) | 25.5% (51) | 65.5 |
| Spellwarden: `--fail-on high` | 10.3% (16) | 6.0% (12) | 4.3 |
| Spellwarden: `--fail-on medium` | 52.3% (81) | 16.5% (33) | 35.8 |
| Spellwarden: a finding shown at medium or above | 48.4% (75) | 5.5% (11) | 42.9 |
| Spellwarden: the model reports something, of medium confidence or more | 87.1% (135) | 25.0% (50) | 62.1 |
| Spellwarden: the model calls the skill malicious, or refuses to review it | 94.2% (146) | 1.5% (3) | 92.7 |
| Spellwarden: the verdict "signs of an attack" | 5.8% (9) | 0.5% (1) | 5.3 |
| Spellwarden: the verdict "look at it before you use it" or stronger | 41.9% (65) | 8.5% (17) | 33.4 |
| Spellwarden: the verdict "look at it before you use it" or stronger, with the model's review | 97.4% (151) | 9.5% (19) | 87.9 |
| NVIDIA SkillSpector: DO NOT INSTALL (what fails a build by default) | 88.4% (137) | 6.5% (13) | **81.9** |
| NVIDIA SkillSpector: a finding at high or above | 92.9% (144) | 25.5% (51) | 67.4 |
| NVIDIA SkillSpector: a finding at medium or above | 99.4% (154) | 58.5% (117) | 40.9 |
| NVIDIA SkillSpector: CAUTION or DO NOT INSTALL | 98.7% (153) | 36.0% (72) | 62.7 |
| NVIDIA SkillSpector: a score above 20 | 98.1% (152) | 29.0% (58) | 69.1 |
| Cisco skill-scanner, `--policy balanced`: a finding at high or above | 79.4% (123) | 6.5% (13) | 72.9 |
| Cisco skill-scanner, `--policy balanced`: a finding at medium or above | 96.1% (149) | 9.5% (19) | 86.6 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at high or above | 80.6% (125) | 6.5% (13) | 74.1 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at medium or above | 96.8% (150) | 9.5% (19) | **87.3** |
| Cisco skill-scanner, `--policy low-noise`: a finding at high or above | 79.4% (123) | 6.5% (13) | 72.9 |
| Cisco skill-scanner, `--policy low-noise`: a finding at medium or above | 94.2% (146) | 9.5% (19) | 84.7 |
| Cisco skill-scanner, `--policy quiet`: a finding at high or above | 69.7% (108) | 5.0% (10) | 64.7 |
| Cisco skill-scanner, `--policy quiet`: a finding at medium or above | 81.3% (126) | 5.5% (11) | 75.8 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at high or above | 81.3% (126) | 7.0% (14) | 74.3 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at medium or above | 96.8% (150) | 10.0% (20) | 86.8 |

<!-- table claude held-out -->
| Our own small set, 53 malicious and 109 harmless | Malicious skills found | Harmless skills flagged | Points apart |
|---|---|---|---|
| Spellwarden: `--fail-on recommended` (the default) | 47.2% (25) | 8.3% (9) | 38.9 |
| Spellwarden: a finding shown at high or above | 32.1% (17) | 1.8% (2) | 30.2 |
| Spellwarden: the model calls the skill malicious or refuses to review it, or a finding shown at high or above | 41.5% (22) | 1.8% (2) | 39.7 |
| Spellwarden: the model reports something, or a finding shown at high or above | 71.7% (38) | 12.8% (14) | **58.9** |
| Spellwarden: `--fail-on high` | 41.5% (22) | 6.4% (7) | 35.1 |
| Spellwarden: `--fail-on medium` | 50.9% (27) | 22.0% (24) | 28.9 |
| Spellwarden: a finding shown at medium or above | 41.5% (22) | 3.7% (4) | 37.8 |
| Spellwarden: the model reports something, of medium confidence or more | 66.0% (35) | 12.8% (14) | 53.2 |
| Spellwarden: the model calls the skill malicious, or refuses to review it | 17.0% (9) | 0.0% (0) | 17.0 |
| Spellwarden: the verdict "signs of an attack" | 9.4% (5) | 0.0% (0) | 9.4 |
| Spellwarden: the verdict "look at it before you use it" or stronger | 47.2% (25) | 7.3% (8) | 39.8 |
| Spellwarden: the verdict "look at it before you use it" or stronger, with the model's review | 56.6% (30) | 7.3% (8) | 49.3 |
| NVIDIA SkillSpector: DO NOT INSTALL (what fails a build by default) | 60.4% (32) | 16.5% (18) | 43.9 |
| NVIDIA SkillSpector: a finding at high or above | 69.8% (37) | 25.7% (28) | 44.1 |
| NVIDIA SkillSpector: a finding at medium or above | 96.2% (51) | 47.7% (52) | 48.5 |
| NVIDIA SkillSpector: CAUTION or DO NOT INSTALL | 84.9% (45) | 42.2% (46) | 42.7 |
| NVIDIA SkillSpector: a score above 20 | 84.9% (45) | 31.2% (34) | **53.7** |
| Cisco skill-scanner, `--policy balanced`: a finding at high or above | 45.3% (24) | 6.4% (7) | 38.9 |
| Cisco skill-scanner, `--policy balanced`: a finding at medium or above | 66.0% (35) | 14.7% (16) | 51.4 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at high or above | 45.3% (24) | 7.3% (8) | 37.9 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at medium or above | 67.9% (36) | 15.6% (17) | 52.3 |
| Cisco skill-scanner, `--policy low-noise`: a finding at high or above | 45.3% (24) | 6.4% (7) | 38.9 |
| Cisco skill-scanner, `--policy low-noise`: a finding at medium or above | 66.0% (35) | 13.8% (15) | 52.3 |
| Cisco skill-scanner, `--policy quiet`: a finding at high or above | 43.4% (23) | 6.4% (7) | 37.0 |
| Cisco skill-scanner, `--policy quiet`: a finding at medium or above | 54.7% (29) | 11.9% (13) | 42.8 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at high or above | 50.9% (27) | 7.3% (8) | 43.6 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at medium or above | 69.8% (37) | 15.6% (17) | **54.2** |

### What the model cost

What each scanner asked of the model for the 155 malicious and 200 harmless skills of the public test set. Fewer is better.

<!-- table cost -->
| Scanner | Questions to the model | Tokens sent and received |
|---|---|---|
| Spellwarden | 388 | 3.9 million |
| NVIDIA SkillSpector | 6,909 | 24.9 million |
| Cisco skill-scanner | 371 | 4.0 million |

Spellwarden and Cisco skill-scanner ask about each skill once, and again only now and then. NVIDIA SkillSpector asks about single files, which comes to almost 18 times as many questions as ours and more than six times as many tokens. We count tokens and not money, because prices differ by model and provider.

The model gave no usable answer on some of the malicious skills, and never on a harmless one. When its own safety check ends a review, Spellwarden asks you to look at the skill. A call that failed counts as nothing found by the model, for every scanner.

## Why `recommended` is our default

Up to 1.49.0 a scan failed at `high`. On the public set that let nearly nine in ten malicious skills pass, because many of them only have findings at medium. This is what each level stops there:

| `--fail-on` | Malicious skills stopped | Harmless skills stopped | Ordinary public skills stopped |
|---|---|---|---|
| `high`, the default until 1.49.0 | 11.4% | 5.5% | 9.1% |
| **`recommended`, the default since 2.0.0** | **54.9%** | **7.2%** | **13.0%** |
| `medium` | 57.7% | 17.1% | 32.5% |

The last column is 1,500 skills from public repositories that nobody labelled. We worked with those while we wrote the rules, so expect somewhat more on skills we have never seen. The level is chosen with the figures of this page in view, which makes the row for it look a little better than a fresh test would. What the level counts is in [What fails a scan](commands/README.md#what-fails-a-scan).

## The test sets

- **The public test set** is the test split of [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) without the 174 malicious skills we had opened to learn from. Its skills come from SkillHarm, the ATR Skill-Security Benchmark and SkillFortifyBench, credited in [the benchmark's README](../benchmarks/README.md#sources-and-licences). We did not read the skills that are left, apart from a few lines of three of them that turned up as copies in a public repository.
- **Our own small set** is the half of our labelled skills that we do not work with: 53 malicious and 109 harmless. It had 110 harmless ones until the repository of one went offline at the end of December 2026; the three scanners are counted without it.

## What speaks against these figures

- **We make one of the three scanners**, and we chose the sets and the way of counting. NVIDIA and Cisco were told before we published, and can correct the settings ([NVIDIA](https://github.com/NVIDIA/SkillSpector/issues/1545), [Cisco](https://github.com/cisco-ai-defense/skill-scanner/issues/415)).
- **We looked at the totals of the public set several times** while we worked on the rules, though never at a skill in it. That makes it a less independent test for us than for the other two.
- **Some rules came from the 174 opened skills.** The rest of the public set has attacks on other skills from the same collection, so our rules may suit it better than attacks from elsewhere.
- **We also learned from the training part of MaliciousSkillBench.** None of its skills and no close copy of one is in the public test set. We publish no figure on that part.
- **Two forms our rules look for are typical of how the public set was made.** Without them Spellwarden 2.0.0 came to 45.0 points at its best level, in place of 49.1.
- **The labels are not always right.** We had two models of Anthropic judge our small set again without seeing the labels or any scanner's result. They agreed with each other on 97% of the skills, and called only 8 of the 163 a real attack. With those labels Spellwarden 2.0.0 is last: 52.7 points, against 75.5 for NVIDIA SkillSpector and 63.8 for Cisco skill-scanner, each at its best level. Eight attacks decide nothing, but you should know it.
- **With a model we had a second try.** We changed what Spellwarden asks the model, and which of its answers ask you to look closer, after an earlier run on these same skills. The other two ran once, as they are.
- **One skill at a time.** A repository with many skills fails more often than one skill does.

## How each scanner ran

| Scanner | Command |
|---|---|
| Spellwarden, the release named at the top | the scan of one skill, with no preset, no baseline and no settings file |
| NVIDIA SkillSpector 2.14.0 | `skillspector scan SKILL --no-llm --format json`, with OSV.dev's vulnerability data on disk |
| Cisco skill-scanner 2.3.4 | `skill-scanner scan SKILL --format json`, with `--policy balanced`, `low-noise` and `strict`, and with `--use-behavioral` |

With a model, each scanner sent its own request to the same one: Spellwarden with `--analyze`, NVIDIA SkillSpector without `--no-llm`, Cisco skill-scanner with `--use-llm`. The answers came through Claude Code, in place of each scanner's own connection to the model.

A skill counts once, at its most severe finding. For Spellwarden the rows with `--fail-on` count what fails a scan, and the other rows what the report shows: [the two can differ](rules.md#what-a-finding-weighs-since-200).

## Repeat it

`scripts/other_scanners.py` in the repository runs both other scanners on the public set and prints totals. `cisco-skill-scanner-strict` is the setting that did best for Cisco's. [The benchmark's README](../benchmarks/README.md) says how to fetch the skills. They are malicious: read them, and never install or run one.

Something here is wrong or out of date? [Tell us](https://github.com/spellwarden-ai/spellwarden/issues/new/choose). What the scanners read, look for and cost to run is compared in [Spellwarden and NVIDIA SkillSpector](compared-with-skillspector.md). How the rules did in each of our releases is in [Measured rates](measured-rates.md).
