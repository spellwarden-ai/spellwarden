"""Engine 1.34.0 (text reading model spec 7.1): what the recorded goldens of earlier releases need to be read as they were.

A SW-SKL-002 finding's evidence names each reported code point and, from 1.34.0, the words of its class (`splits a word`, `stray`,
...). The recorded reports, digests and results of 1.0.0 to 1.33.0 hold the names alone, so the tests that compare a live report
with one strip those words first (`strip_class_words`): nothing else of the evidence, no fingerprint and no severity changes."""
from __future__ import annotations

import re
from types import SimpleNamespace

from golden_new_rules import with_1_33_0_titles

from spellwarden_scan.rules.skill import CLASS_WORDS

CLASS_WORDS_RE = re.compile(" \\((?:" + "|".join(re.escape(words) for words in CLASS_WORDS.values()) + ")\\)")


def strip_class_words(text: str) -> str:
    """`text` as 1.33.0 wrote its SW-SKL-002 evidence."""
    return CLASS_WORDS_RE.sub("", text)


def stripped_result(result):
    """A scan result with the class words left out of every finding's evidence and the title of SW-SKL-008 as 1.33.0 wrote it, for
    `speed_profile.digest`."""
    import dataclasses

    return SimpleNamespace(findings=[dataclasses.replace(f, evidence=strip_class_words(f.evidence), title=with_1_33_0_titles(f.title))
                                  for f in result.findings],
                           truncated=result.truncated)


# 1.34.0 (spec 7.1): the full-size and reduced `generated/worst` case holds hidden characters of every class, so its findings'
# evidence carries class words that the pin of 1.23.0 does not; the speed tool's own digest (not stripped) differs for it.
CHANGED_BY_CLASS_WORDS: tuple[str, ...] = ("generated/worst/true", "generated/worst/false")
