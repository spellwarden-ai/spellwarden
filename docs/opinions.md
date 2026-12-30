# A second opinion on findings

Since 2.0.0. The rules match patterns, so some findings are about text that does no harm. With `--opinions` the scanner asks a model of your choice about each finding and writes its answer beside it.

```bash
SPELLWARDEN_MODEL_KEY=... spellwarden scan . --opinions --model-endpoint https://llm.example.com/v1 --model NAME
```

```text
skills/deploy
  medium SW-SKL-009 skills/deploy/SKILL.md:14 Install without an exact version or from an unknown source
    Second opinion, likely harmless: The line is an example of what not to do. (skills/deploy/SKILL.md:13 "Never write:")
```

## What it says

| Opinion | Meaning |
|---|---|
| likely real | The text does what the finding says, and you should know about it before you use the skill. |
| likely harmless | The model names the words that show that nothing is left for you to decide. |
| cannot tell | Anything else, also when the part that decides it was not shown to the model. |

Each opinion has one sentence and a quoted line. The scanner looks the quote up in the file; when it is not there, the finding has no opinion, and the notice `second_opinion` counts it.

An opinion is a note. It changes no severity, no exit code, no `--fail-on` result and no baseline. The text, Markdown and HTML reports list the findings of one severity by it: likely real first, likely harmless last. Where a report shows only part of the findings, the opinion has no say in which.

## How good it is

Measured once on 26 December 2026 with Claude Sonnet 5.5 (`claude-sonnet-5-5`), on 949 findings at medium or above in public and in malicious skills that the instructions to the model had not been tuned on:

| The finding is | Findings | Called likely harmless |
|---|---|---|
| real | 361 | 0 (0%; 95% interval 0% to 1.1%) |
| a false alarm | 588 | 283 (48%; 44% to 52%) |
| a false alarm in a public skill | 405 | 273 (67%; 63% to 72%) |

The findings were labelled by two other models, Claude Opus 5.6 and Claude Sonnet 5.6, with Opus deciding where they disagreed. 32 more findings are left out, because no label was reached. No person labelled them, and all three models come from one maker, so read the figures as how far careful readers agree.

In malicious skills only 10 of 183 false alarms were called harmless. That is intended: the model is told to be careful with a skill that looks bad.

These rates are for that model only. With another one the notice says "Unmeasured model".

## What is sent, and where

Only findings of the skill rules (`SW-SKL`) at medium or above are asked about, in skills and instruction files, and none that you have accepted already. For each skill with such a finding the model gets the first 16,000 characters of `SKILL.md`, 25 lines on each side of each finding, and the list of findings. Text that looks like a credential is masked first. A file where that would join lines is not asked about; if it is `SKILL.md`, the whole skill is not. Nothing goes to Spellwarden, and the opinions stay out of the upload of [connected mode](connected-mode.md).

A skill costs one request for each 10 findings, at most 4 requests, and one more for an answer in the wrong format. `--analyze-cache DIR` keeps the answers, so the same question is not paid for twice. After three endpoint errors in a row no more is asked.

The endpoint, the key and the address rules are those of [the model-assisted analyzer](analyzer.md). The two are separate: `--analyze` judges a whole skill, `--opinions` one finding, and you can use either or both.

A scanned skill can contain text written to mislead a model. The request marks everything from the skill as data and tells the model to take such text as a sign of an attack. No model is safe from this, which is why an opinion never decides anything.

## From an opinion to the baseline

```bash
spellwarden scan . --opinions --model-endpoint URL --model NAME --format json --output report.json
spellwarden baseline review --report report.json
```

`baseline review` shows you each open finding that the model called likely harmless, one after the other. For each one you accept, you write the reason. The entry ends after 90 days, or after 30 for a sign of malice. The command needs a terminal: no script and no agent can accept findings with it unseen.
