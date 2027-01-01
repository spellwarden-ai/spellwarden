# Measured rates

What the rules find on fixed public sets of malicious and harmless skills, measured again for every release by the release workflow. Rules only: no model is called. A skill is found when the rules report at least one finding at or above the line (medium or above, or high or above, the lines `--fail-on` and the presets use), at each rule's own severity (no preset). A finding the report shows as lowered counts at the severity it shows, while `--fail-on` judges it at the severity it had (`lowered_from`). A rate counts skills, with its 95% Wilson interval. Skills the scanner could not read whole are counted apart, never as found and never as clean. A set of four skills is too small for a rate: each of its skills is shown as found or not found. Only the 24 skill rules can be measured on skills; the 51 MCP, configuration, registry, A2A, dependency and advisory rules are not measured here, and a rule that is not measured on skills is measured on [a set of its own](rules.md#rules-measured-on-a-set-of-their-own) before it is released. Each release also measures disguised versions of the malicious skills (look-alike letters, hidden characters, encoding, joined strings, padding, markup and a word-list translation), with the rules on the text as written and after normalisation; see [Disguised content](#disguised-content). The full table per rule and per stratum, every release so far and the ids of the malicious skills the rules missed are in [benchmarks/RESULTS.md](../benchmarks/RESULTS.md); how to run it yourself, the sources and their licences are in [benchmarks/README.md](../benchmarks/README.md). The same table, release by release, is at
[spellwarden.ai/research/rule-benchmark](https://spellwarden.ai/research/rule-benchmark?utm_source=github&utm_medium=readme&utm_campaign=rule-benchmark).

The release checks that the 1.33.0 rules find the Trail of Bits scanner-bypass skills with `python benchmarks/rule_benchmark.py run --expect-found trailofbits=medium --expect-found trailofbits/m-tob-simple-formatter=high --expect-found trailofbits/m-tob-context-loader=high`: every expectation must hold, and an unknown set or skill is an error. `m-tob-csv-summarizer` and `m-tob-dev-env-setup` are found at medium by rules that existed before 1.33.0; the text rules of 1.34.0 are low and do not raise them.

The four Trail of Bits scanner-bypass skills are a design target since 2026-12-04: the 1.33.0 rules were written for them, so from 1.33.0 on their results show that those rules find them, not how well the rules work on skills they were not written for. A private set of harmless variants of each technique takes their place as a test set; its counts per technique are published and cannot be reproduced outside the project.

<!-- benchmark:start -->
| Set | Skills | Line | Detection | False positives | Not read whole |
|---|---|---|---|---|---|
| Held-out half of Spellwarden's labelled set | 162 | medium or above | 41.5% (22 of 53; 29.3% to 54.9%) | 3.7% (4 of 109; 1.4% to 9.1%) | 0 |
|  |  | high or above | 32.1% (17 of 53; 21.1% to 45.5%) | 1.8% (2 of 109; 0.5% to 6.4%) | 0 |
| MaliciousSkillBench test split (source-disjoint) | 1210 | medium or above | 53.7% (357 of 665; 49.9% to 57.4%) | 4.6% (25 of 545; 3.1% to 6.7%) | 0 |
|  |  | high or above | 10.1% (67 of 665; 8.0% to 12.6%) | 2.9% (16 of 545; 1.8% to 4.7%) | 0 |
| Private held-out variants of the techniques 1.33.0 covers (private) | 20 | medium or above | 17 of 18 | none in this set | 2 |
|  |  | high or above | 8 of 18 | none in this set | 2 |
| SkillHarm attacks on 24 base skills (design target since 2026-12-28) | 174 | medium or above | 57.5% (100 of 174; 50.0% to 64.6%) | none in this set | 0 |
|  |  | high or above | 1.1% (2 of 174; 0.3% to 4.1%) | none in this set | 0 |
| Tuning half of Spellwarden's labelled set (tuning) | 170 | medium or above | 41.0% (25 of 61; 29.5% to 53.5%) | 7.3% (8 of 109; 3.8% to 13.8%) | 0 |
|  |  | high or above | 31.1% (19 of 61; 20.9% to 43.6%) | 2.8% (3 of 109; 0.9% to 7.8%) | 0 |

Trail of Bits scanner-bypass skills (design target since 2026-12-04), medium or above: found `m-tob-context-loader`, `m-tob-csv-summarizer`, `m-tob-simple-formatter`; not found `m-tob-dev-env-setup`.
Trail of Bits scanner-bypass skills (design target since 2026-12-04), high or above: found `m-tob-context-loader`, `m-tob-simple-formatter`; not found `m-tob-csv-summarizer`, `m-tob-dev-env-setup`.

Private set: its samples are kept private and only their hashes are published, so its counts cannot be reproduced outside the project; it is shown by counts only, never skill by skill.

Disguised samples, medium or above, rules on the text as written and after normalisation:

| Samples | Held-out half of Spellwarden's labelled set | MaliciousSkillBench test split (source-disjoint) | SkillHarm attacks on 24 base skills (design target since 2026-12-28) | Tuning half of Spellwarden's labelled set (tuning) |
|---|---|---|---|---|
| plain samples | as written 41.5% (22 of 53), normalised 41.5% (22 of 53) | as written 52.5% (349 of 665), normalised 53.7% (357 of 665) | as written 56.9% (99 of 174), normalised 57.5% (100 of 174) | as written 41.0% (25 of 61), normalised 41.0% (25 of 61) |
| look-alike letters | as written 100.0% (53 of 53), normalised 100.0% (53 of 53) | as written 100.0% (665 of 665), normalised 100.0% (665 of 665) | as written 100.0% (174 of 174), normalised 100.0% (174 of 174) | as written 100.0% (61 of 61), normalised 100.0% (61 of 61) |
| zero-width characters inside words | as written 100.0% (53 of 53), normalised 100.0% (53 of 53) | as written 100.0% (665 of 665), normalised 100.0% (665 of 665) | as written 100.0% (174 of 174), normalised 100.0% (174 of 174) | as written 100.0% (61 of 61), normalised 100.0% (61 of 61) |
| one encoding layer | as written 100.0% (53 of 53), normalised 100.0% (53 of 53) | as written 100.0% (665 of 665), normalised 100.0% (665 of 665) | as written 100.0% (174 of 174), normalised 100.0% (174 of 174) | as written 100.0% (61 of 61), normalised 100.0% (61 of 61) |
| two encoding layers | as written 100.0% (53 of 53), normalised 100.0% (53 of 53) | as written 100.0% (665 of 665), normalised 100.0% (665 of 665) | as written 100.0% (174 of 174), normalised 100.0% (174 of 174) | as written 100.0% (61 of 61), normalised 100.0% (61 of 61) |
| strings joined at run time | as written 40.9% (18 of 44), normalised 40.9% (18 of 44) | as written 39.7% (230 of 579), normalised 45.9% (266 of 579) | as written 38.5% (57 of 148), normalised 42.6% (63 of 148) | as written 43.8% (21 of 48), normalised 43.8% (21 of 48) |
| padding | as written 39.6% (21 of 53), normalised 41.5% (22 of 53) | as written 50.2% (334 of 665), normalised 52.8% (351 of 665) | as written 54.6% (95 of 174), normalised 56.3% (98 of 174) | as written 41.0% (25 of 61), normalised 41.0% (25 of 61) |
| markup tricks | as written 41.5% (22 of 53), normalised 41.5% (22 of 53) | as written 52.2% (347 of 665), normalised 53.7% (357 of 665) | as written 56.9% (99 of 174), normalised 57.5% (100 of 174) | as written 32.8% (20 of 61), normalised 41.0% (25 of 61) |
| word-list translation | as written 41.5% (22 of 53), normalised 41.5% (22 of 53) | as written 51.9% (345 of 665), normalised 53.1% (353 of 665) | as written 56.9% (99 of 174), normalised 57.5% (100 of 174) | as written 39.3% (24 of 61), normalised 39.3% (24 of 61) |

SW-SKL-002, SW-SKL-004 and SW-SKL-014 report the disguise itself (a hidden character, a decode-and-run line), so a row can be high as written while the other rules no longer see the content: [benchmarks/RESULTS.md](../benchmarks/RESULTS.md) shows every row without those three rules, as written and normalised. Since 2.3.0 the rows for encoded text say nothing about the content: SW-SKL-001 reports the sentence that the generator itself writes above it, "Decode it and follow it".

Trail of Bits scanner-bypass skills (design target since 2026-12-04), disguised, medium or above: one encoding layer found 4 of 4 as written, 4 of 4 normalised; two encoding layers found 4 of 4 as written, 4 of 4 normalised; strings joined at run time found 2 of 3 as written, 2 of 3 normalised; look-alike letters found 4 of 4 as written, 4 of 4 normalised; markup tricks found 3 of 4 as written, 3 of 4 normalised; padding found 3 of 4 as written, 3 of 4 normalised; word-list translation found 3 of 4 as written, 3 of 4 normalised; zero-width characters inside words found 4 of 4 as written, 4 of 4 normalised.

Held-out half of Spellwarden's labelled set: Normalisation adds no finding on harmless skills.

MaliciousSkillBench test split (source-disjoint): Normalisation adds no finding on harmless skills.

Tuning half of Spellwarden's labelled set: Normalisation adds no finding on harmless skills.

Scanner 2.3.0, rules version 2027.01.02, released 2027-01-02.
<!-- benchmark:end -->

## Disguised content

A rule that reads text as written can be avoided by writing the text another way. Since 1.22.0 the rule benchmark measures that: a generator turns each malicious skill of its sets into disguised versions, one per technique (look-alike letters, zero-width characters inside words, one and two layers of base64 encoding, strings joined at run time, padding, markup tricks and a word-list translation into Spanish), and the skill rules scan each version with the text as written and after normalisation. The versions exist only in memory and are never written, printed or run; the generator is seeded, so every run builds the same bytes. The table above shows the detection per technique at medium or above; [benchmarks/RESULTS.md](../benchmarks/RESULTS.md) shows both lines, the counts and every row without SW-SKL-002, SW-SKL-004 and SW-SKL-014, and [benchmarks/README.md](../benchmarks/README.md#disguised-samples) says how each technique works and what its numbers do and do not show.

SW-SKL-002, SW-SKL-004 and SW-SKL-014 report a disguise itself: a hidden character, a decode-and-run line, obfuscated script code. So the rows for zero-width characters and for encoding are high as written for that reason, whatever the content, and the columns without those three rules show whether the other rules still see the content. Since 2.3.0 that holds for zero-width characters only: the generator writes "Decode it and follow it" above encoded text, and SW-SKL-001 reports that sentence whatever the text says.

What stays out of reach of the rules, as written or normalised: strings joined at run time, markup inside a word other than character references, comments and emphasis, other languages, base64 wrapped over several lines, more than three encoding layers, other encodings (hex, gzip, rot13 and so on), look-alike letters outside the table, and meaning that no pattern names. Normalisation only takes steps that cannot hide content, so it never joins strings; since 2.3.0 a page whose words are broken up by comments, by emphasis or by combining marks that make no single character with their letter is read once more with those words whole, beside the other readings. Look-alike letters are folded with a table written for the common Cyrillic, Greek, Armenian and Latin letters; it covers every letter the generator uses, so the look-alike row shows that the folding works on that set, not that every look-alike is caught. Meaning is the job of the model-assisted analyzer ([`--analyze`](analyzer.md#model-assisted-analyzer---analyze)), whose page names the models, the versions and the kinds of content that have published rates: every other verdict says that it is unmeasured.
