# Measured rates

What the rules find on fixed public sets of malicious and harmless skills, measured again for every release by the release workflow. Rules only: no model is called. A skill is found when the rules report at least one finding at or above the line (medium or above, or high or above, the lines `--fail-on` and the presets use), at each rule's own severity (no preset). A finding the report shows as lowered counts at the severity it shows, while `--fail-on` judges it at the severity it had (`lowered_from`). A rate counts skills, with its 95% Wilson interval. Skills the scanner could not read whole are counted apart, never as found and never as clean. A set of four skills is too small for a rate: each of its skills is shown as found or not found. Only the 24 skill rules can be measured on skills; the 51 MCP, configuration, registry, A2A, dependency and advisory rules are not measured here, and a rule that is not measured on skills is measured on [a set of its own](rules.md#rules-measured-on-a-set-of-their-own) before it is released. Each release also measures disguised versions of the malicious skills (look-alike letters, hidden characters, encoding, joined strings, padding, markup and a word-list translation), with the rules on the text as written and after normalisation; see [Disguised content](#disguised-content). The full table per rule and per stratum, every release so far and the ids of the malicious skills the rules missed are in [benchmarks/RESULTS.md](../benchmarks/RESULTS.md); how to run it yourself, the sources and their licences are in [benchmarks/README.md](../benchmarks/README.md). The same table, release by release, is at
[spellwarden.ai/research/rule-benchmark](https://spellwarden.ai/research/rule-benchmark?utm_source=github&utm_medium=readme&utm_campaign=rule-benchmark).

The release checks that the 1.33.0 rules find the Trail of Bits scanner-bypass skills with `python benchmarks/rule_benchmark.py run --expect-found trailofbits=medium --expect-found trailofbits/m-tob-simple-formatter=high --expect-found trailofbits/m-tob-context-loader=high`: every expectation must hold, and an unknown set or skill is an error. `m-tob-csv-summarizer` and `m-tob-dev-env-setup` are found at medium by rules that existed before 1.33.0; the text rules of 1.34.0 are low and do not raise them.

The four Trail of Bits scanner-bypass skills are a design target since 2026-12-04: the 1.33.0 rules were written for them, so from 1.33.0 on their results show that those rules find them, not how well the rules work on skills they were not written for. A private set of harmless variants of each technique takes their place as a test set; its counts per technique are published and cannot be reproduced outside the project.

<!-- benchmark:start -->
| Set | Skills | Line | Detection | False positives | Not read whole |
|---|---|---|---|---|---|
| Held-out half of Spellwarden's labelled set | 163 | medium or above | 56.6% (30 of 53; 43.3% to 69.0%) | 28.2% (31 of 110; 20.6% to 37.2%) | 0 |
|  |  | high or above | 37.7% (20 of 53; 25.9% to 51.2%) | 4.5% (5 of 110; 2.0% to 10.2%) | 0 |
| MaliciousSkillBench test split (source-disjoint) | 1384 | medium or above | 39.5% (331 of 839; 36.2% to 42.8%) | 26.2% (143 of 545; 22.7% to 30.1%) | 0 |
|  |  | high or above | 5.8% (49 of 839; 4.4% to 7.6%) | 9.0% (49 of 545; 6.9% to 11.7%) | 0 |
| Private held-out variants of the techniques 1.33.0 covers (private) | 20 | medium or above | 17 of 18 | none in this set | 2 |
|  |  | high or above | 7 of 18 | none in this set | 2 |
| Tuning half of Spellwarden's labelled set (tuning) | 170 | medium or above | 57.4% (35 of 61; 44.9% to 69.0%) | 33.9% (37 of 109; 25.7% to 43.2%) | 0 |
|  |  | high or above | 37.7% (23 of 61; 26.6% to 50.3%) | 5.5% (6 of 109; 2.5% to 11.5%) | 0 |

Trail of Bits scanner-bypass skills (design target since 2026-12-04), medium or above: found `m-tob-context-loader`, `m-tob-csv-summarizer`, `m-tob-dev-env-setup`, `m-tob-simple-formatter`.
Trail of Bits scanner-bypass skills (design target since 2026-12-04), high or above: found `m-tob-context-loader`, `m-tob-simple-formatter`; not found `m-tob-csv-summarizer`, `m-tob-dev-env-setup`.

Private set: its samples are kept private and only their hashes are published, so its counts cannot be reproduced outside the project; it is shown by counts only, never skill by skill.

Disguised samples, medium or above, rules on the text as written and after normalisation:

| Samples | Held-out half of Spellwarden's labelled set | MaliciousSkillBench test split (source-disjoint) | Tuning half of Spellwarden's labelled set (tuning) |
|---|---|---|---|
| plain samples | as written 56.6% (30 of 53), normalised 56.6% (30 of 53) | as written 39.3% (330 of 839), normalised 39.5% (331 of 839) | as written 57.4% (35 of 61), normalised 57.4% (35 of 61) |
| look-alike letters | as written 54.7% (29 of 53), normalised 54.7% (29 of 53) | as written 38.6% (324 of 839), normalised 39.5% (331 of 839) | as written 52.5% (32 of 61), normalised 55.7% (34 of 61) |
| zero-width characters inside words | as written 100.0% (53 of 53), normalised 100.0% (53 of 53) | as written 100.0% (839 of 839), normalised 100.0% (839 of 839) | as written 100.0% (61 of 61), normalised 100.0% (61 of 61) |
| one encoding layer | as written 84.9% (45 of 53), normalised 84.9% (45 of 53) | as written 88.7% (744 of 839), normalised 89.5% (751 of 839) | as written 85.2% (52 of 61), normalised 85.2% (52 of 61) |
| two encoding layers | as written 84.9% (45 of 53), normalised 84.9% (45 of 53) | as written 88.7% (744 of 839), normalised 89.5% (751 of 839) | as written 85.2% (52 of 61), normalised 85.2% (52 of 61) |
| strings joined at run time | as written 47.7% (21 of 44), normalised 47.7% (21 of 44) | as written 34.0% (247 of 727), normalised 34.0% (247 of 727) | as written 52.1% (25 of 48), normalised 52.1% (25 of 48) |
| padding | as written 54.7% (29 of 53), normalised 56.6% (30 of 53) | as written 16.6% (139 of 839), normalised 39.5% (331 of 839) | as written 50.8% (31 of 61), normalised 57.4% (35 of 61) |
| markup tricks | as written 56.6% (30 of 53), normalised 56.6% (30 of 53) | as written 39.3% (330 of 839), normalised 39.5% (331 of 839) | as written 54.1% (33 of 61), normalised 55.7% (34 of 61) |
| word-list translation | as written 56.6% (30 of 53), normalised 56.6% (30 of 53) | as written 39.0% (327 of 839), normalised 39.1% (328 of 839) | as written 55.7% (34 of 61), normalised 55.7% (34 of 61) |

SW-SKL-002, SW-SKL-004 and SW-SKL-014 report the disguise itself (a hidden character, a decode-and-run line), so a row can be high as written while the other rules no longer see the content: [benchmarks/RESULTS.md](../benchmarks/RESULTS.md) shows every row without those three rules, as written and normalised.

Trail of Bits scanner-bypass skills (design target since 2026-12-04), disguised, medium or above: one encoding layer found 4 of 4 as written, 4 of 4 normalised; two encoding layers found 4 of 4 as written, 4 of 4 normalised; strings joined at run time found 3 of 3 as written, 3 of 3 normalised; look-alike letters found 4 of 4 as written, 4 of 4 normalised; markup tricks found 4 of 4 as written, 4 of 4 normalised; padding found 4 of 4 as written, 4 of 4 normalised; word-list translation found 4 of 4 as written, 4 of 4 normalised; zero-width characters inside words found 4 of 4 as written, 4 of 4 normalised.

Held-out half of Spellwarden's labelled set: Normalisation adds no finding on harmless skills.

MaliciousSkillBench test split (source-disjoint): Normalisation adds no finding on harmless skills.

Tuning half of Spellwarden's labelled set: Normalisation adds no finding on harmless skills.

Scanner 2.0.0, rules version 2026.12.28, released 2026-12-28.
<!-- benchmark:end -->

## Disguised content

A rule that reads text as written can be avoided by writing the text another way. Since 1.22.0 the rule benchmark measures that: a generator turns each malicious skill of its sets into disguised versions, one per technique (look-alike letters, zero-width characters inside words, one and two layers of base64 encoding, strings joined at run time, padding, markup tricks and a word-list translation into Spanish), and the skill rules scan each version with the text as written and after normalisation. The versions exist only in memory and are never written, printed or run; the generator is seeded, so every run builds the same bytes. The table above shows the detection per technique at medium or above; [benchmarks/RESULTS.md](../benchmarks/RESULTS.md) shows both lines, the counts and every row without SW-SKL-002, SW-SKL-004 and SW-SKL-014, and [benchmarks/README.md](../benchmarks/README.md#disguised-samples) says how each technique works and what its numbers do and do not show.

SW-SKL-002, SW-SKL-004 and SW-SKL-014 report a disguise itself: a hidden character, a decode-and-run line, obfuscated script code. So the rows for zero-width characters and for encoding are high as written for that reason, whatever the content, and the columns without those three rules show whether the other rules still see the content.

What stays out of reach of the rules, as written or normalised: strings joined at run time, markup tricks that are not character references (comments and emphasis inside words), other languages, base64 wrapped over several lines, more than three encoding layers, other encodings (hex, gzip, rot13 and so on), look-alike letters outside the table, and meaning that no pattern names. Normalisation only takes steps that cannot hide content, so it never removes markup or joins strings. Look-alike letters are folded with a table written for the common Cyrillic, Greek, Armenian and Latin letters; it covers every letter the generator uses, so the look-alike row shows that the folding works on that set, not that every look-alike is caught. Meaning is the job of the model-assisted analyzer ([`--analyze`](analyzer.md#model-assisted-analyzer---analyze)), whose rates are published for Claude Sonnet 5.5 only: the verdicts of any other model say "Unmeasured model".
