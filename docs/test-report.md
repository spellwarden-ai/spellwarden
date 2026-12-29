# Test report: Spellwarden, SkillSpector and Cisco skill-scanner

Three free scanners read the same skills. This page says how many malicious ones each found, how many harmless ones each flagged, how we tested, and where the others did better.

We make Spellwarden, so read it with that in mind. The totals behind every table are in [`benchmarks/comparison.json`](../benchmarks/comparison.json), and [you can repeat the main test](#repeat-it).

Tested on 29 December 2026: Spellwarden 2.0.0, [NVIDIA SkillSpector 2.14.0](https://github.com/NVIDIA/SkillSpector/tree/v2.14.0) and [Cisco skill-scanner 2.3.4](https://github.com/cisco-ai-defense/skill-scanner). They were the newest releases on that day.

## In short

- **On the public test set Spellwarden tells malicious from harmless skills best.** At its default level it found 54.6% of the malicious skills and flagged 7.2% of the harmless ones: 47.4 points apart. SkillSpector came to 41.5 points and Cisco skill-scanner to 25.5, each at the level that did best for it. The lead over SkillSpector is 5.9 points, and a repeat with other skills of the same kind would land between 0 and 12 (95% of 20,000 random draws).
- **SkillSpector finds the most.** With every finding at medium or above it found 80.6%, and flagged 39.1% of the harmless skills. Take it when you want to read through as many suspicious places as possible.
- **On our own small set SkillSpector is ahead**, by 43.0 points to 39.0. The set has 53 malicious skills, too few to decide between the two.
- **No scanner here finds everything.** At its default Spellwarden missed 302 of the 665 malicious skills of the public set. A pass is not a promise of safety.

## How to read the tables

"Found" is the share of the malicious skills that a scanner reports at the level of the row. "Flagged" is the share of the harmless ones. "Points apart" is the first number less the second. A scanner that flags everything and one that flags nothing both come to 0, and a perfect one to 100.

Each scanner has several levels, and we show all of them. The best one of each scanner is in bold.

## Without a model

Only the rules of each scanner, with the network off.

<!-- table none msb-test -->
| Public test set, 665 malicious and 545 harmless | Malicious skills found | Harmless skills flagged | Points apart |
|---|---|---|---|
| Spellwarden: `--fail-on recommended` (the default) | 54.6% (363) | 7.2% (39) | 47.4 |
| Spellwarden: a finding shown at high or above | 10.1% (67) | 2.9% (16) | 7.1 |
| Spellwarden: `--fail-on high` | 11.4% (76) | 5.5% (30) | 5.9 |
| Spellwarden: `--fail-on medium` | 57.6% (383) | 17.1% (93) | 40.5 |
| Spellwarden: a finding shown at medium or above | 53.7% (357) | 4.6% (25) | **49.1** |
| Spellwarden: the verdict "signs of an attack" | 6.9% (46) | 0.2% (1) | 6.7 |
| Spellwarden: the verdict "look at it before you use it" or stronger | 50.1% (333) | 7.0% (38) | 43.1 |
| SkillSpector: DO NOT INSTALL (what fails a build by default) | 5.9% (39) | 1.7% (9) | 4.2 |
| SkillSpector: a finding at high or above | 32.3% (215) | 13.8% (75) | 18.6 |
| SkillSpector: a finding at medium or above | 80.6% (536) | 39.1% (213) | **41.5** |
| SkillSpector: CAUTION or DO NOT INSTALL | 57.3% (381) | 19.4% (106) | 37.8 |
| SkillSpector: a score above 20 | 37.3% (248) | 11.6% (63) | 25.7 |
| Cisco skill-scanner, `--policy balanced`: a finding at high or above | 21.5% (143) | 4.0% (22) | 17.5 |
| Cisco skill-scanner, `--policy balanced`: a finding at medium or above | 28.7% (191) | 4.2% (23) | 24.5 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at high or above | 23.2% (154) | 4.0% (22) | 19.1 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at medium or above | 30.5% (203) | 5.3% (29) | 25.2 |
| Cisco skill-scanner, `--policy low-noise`: a finding at high or above | 21.5% (143) | 4.0% (22) | 17.5 |
| Cisco skill-scanner, `--policy low-noise`: a finding at medium or above | 28.4% (189) | 4.2% (23) | 24.2 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at high or above | 25.4% (169) | 4.2% (23) | 21.2 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at medium or above | 31.0% (206) | 5.5% (30) | **25.5** |

<!-- table none held-out -->
| Our own small set, 53 malicious and 110 harmless | Malicious skills found | Harmless skills flagged | Points apart |
|---|---|---|---|
| Spellwarden: `--fail-on recommended` (the default) | 47.2% (25) | 8.2% (9) | 39.0 |
| Spellwarden: a finding shown at high or above | 32.1% (17) | 1.8% (2) | 30.3 |
| Spellwarden: `--fail-on high` | 41.5% (22) | 6.4% (7) | 35.1 |
| Spellwarden: `--fail-on medium` | 50.9% (27) | 21.8% (24) | 29.1 |
| Spellwarden: a finding shown at medium or above | 41.5% (22) | 3.6% (4) | 37.9 |
| Spellwarden: the verdict "signs of an attack" | 9.4% (5) | 0.0% (0) | 9.4 |
| Spellwarden: the verdict "look at it before you use it" or stronger | 47.2% (25) | 7.3% (8) | **39.9** |
| SkillSpector: DO NOT INSTALL (what fails a build by default) | 39.6% (21) | 6.4% (7) | 33.3 |
| SkillSpector: a finding at high or above | 47.2% (25) | 23.6% (26) | 23.5 |
| SkillSpector: a finding at medium or above | 81.1% (43) | 38.2% (42) | **43.0** |
| SkillSpector: CAUTION or DO NOT INSTALL | 54.7% (29) | 35.5% (39) | 19.3 |
| SkillSpector: a score above 20 | 47.2% (25) | 22.7% (25) | 24.4 |
| Cisco skill-scanner, `--policy balanced`: a finding at high or above | 32.1% (17) | 5.5% (6) | 26.6 |
| Cisco skill-scanner, `--policy balanced`: a finding at medium or above | 39.6% (21) | 10.9% (12) | 28.7 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at high or above | 32.1% (17) | 6.4% (7) | 25.7 |
| Cisco skill-scanner, `--policy balanced --use-behavioral`: a finding at medium or above | 43.4% (23) | 11.8% (13) | 31.6 |
| Cisco skill-scanner, `--policy low-noise`: a finding at high or above | 30.2% (16) | 5.5% (6) | 24.7 |
| Cisco skill-scanner, `--policy low-noise`: a finding at medium or above | 35.8% (19) | 10.0% (11) | 25.8 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at high or above | 37.7% (20) | 6.4% (7) | 31.4 |
| Cisco skill-scanner, `--policy strict --use-behavioral`: a finding at medium or above | 47.2% (25) | 11.8% (13) | **35.4** |

## Why `recommended` is our default

Up to 1.49.0 a scan failed at `high`. On the public set that let nearly nine in ten malicious skills pass, because many of them only have findings at medium. This is what each level stops there:

| `--fail-on` | Malicious skills stopped | Harmless skills stopped | Ordinary public skills stopped |
|---|---|---|---|
| `high`, the default until 1.49.0 | 11.4% | 5.5% | 9.1% |
| **`recommended`, the default since 2.0.0** | **54.6%** | **7.2%** | **13.0%** |
| `medium` | 57.6% | 17.1% | 32.5% |

The last column is 1,500 skills from public repositories that nobody labelled. We worked with those while we wrote the rules, so expect somewhat more on skills we have never seen. The level is chosen with the figures of this page in view, which makes the row for it look a little better than a fresh test would. What the level counts is in [What fails a scan](commands/README.md#what-fails-a-scan).

## The test sets

- **The public test set** is the test split of [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) without the 174 malicious skills we had opened to learn from. Its skills come from SkillHarm, the ATR Skill-Security Benchmark and SkillFortifyBench, credited in [the benchmark's README](../benchmarks/README.md#sources-and-licences). We did not read the skills that are left, apart from a few lines of three of them that turned up as copies in a public repository.
- **Our own small set** is the half of our labelled skills that we do not work with: 53 malicious and 110 harmless.

## What speaks against these figures

- **We make one of the three scanners**, and we chose the sets and the way of counting. NVIDIA and Cisco were told before we published, and can correct the settings ([NVIDIA](https://github.com/NVIDIA/SkillSpector/issues/1545), [Cisco](https://github.com/cisco-ai-defense/skill-scanner/issues/415)).
- **We looked at the totals of the public set several times** while we worked on the rules, though never at a skill in it. That makes it a less independent test for us than for the other two.
- **Some rules came from the 174 opened skills.** The rest of the public set has attacks on other skills from the same collection, so our rules may suit it better than attacks from elsewhere.
- **We also learned from the training part of MaliciousSkillBench.** None of its skills and no close copy of one is in the public test set. We publish no figure on that part.
- **Two forms our rules look for are typical of how the public set was made.** Without them Spellwarden comes to 45.0 points at its best level, in place of 49.1.
- **The labels are not always right.** We had two models of Anthropic judge our small set again without seeing the labels or any scanner's result. They agreed with each other on 97% of the skills, and called only 8 of the 163 a real attack. With those labels Spellwarden is last: 52.7 points, against 75.5 for SkillSpector and 63.8 for Cisco skill-scanner, each at its best level. Eight attacks decide nothing, but you should know it.
- **One skill at a time.** A repository with many skills fails more often than one skill does.

## How each scanner ran

| Scanner | Command |
|---|---|
| Spellwarden 2.0.0 | the scan of one skill, with no preset, no baseline and no settings file |
| SkillSpector 2.14.0 | `skillspector scan SKILL --no-llm --format json`, with OSV.dev's vulnerability data on disk |
| Cisco skill-scanner 2.3.4 | `skill-scanner scan SKILL --format json`, with `--policy balanced`, `low-noise` and `strict`, and with `--use-behavioral` |

A skill counts once, at its most severe finding. For Spellwarden the rows with `--fail-on` count what fails a scan, and the other rows what the report shows: [the two can differ](rules.md#what-a-finding-weighs-since-200).

## Repeat it

`scripts/other_scanners.py` in the repository runs both other scanners on the public set and prints totals. [The benchmark's README](../benchmarks/README.md) says how to fetch the skills. They are malicious: read them, and never install or run one.

Something here is wrong or out of date? [Tell us](https://github.com/spellwarden-ai/spellwarden/issues/new/choose). What the scanners read, look for and cost to run is compared in [Spellwarden and SkillSpector](compared-with-skillspector.md). How the rules did in each of our releases is in [Measured rates](measured-rates.md).
