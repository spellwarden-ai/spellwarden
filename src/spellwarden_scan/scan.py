"""`scan_skill_package` (spec 5.2): builds the package view, runs the skill
rules worst severity first, keeps at most `max_per_rule` findings per rule and
`max_findings` in all, counts what it drops, sorts what it kept.
`scan_agent_config` (spec 5.5) does the same for the `config` rules over parsed
configuration documents. `evaluate_agent_card` (O4 spec 5.2) does it for one A2A agent card."""
from __future__ import annotations

import copy
import dataclasses
import functools
import itertools
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence

from spellwarden_scan import advisories, lint, pdf_hidden
from spellwarden_scan import capabilities as can_do
from spellwarden_scan import reviewed as reviewed_lines
from spellwarden_scan.rules.growth_skl_040 import accepted_notice
from spellwarden_scan.rules.agent_settings import MAX_HOSTS, host_problem
from spellwarden_scan.rules.package_sources import MAX_SOURCES, valid_source
from spellwarden_scan.rules.remembered import forgets
from spellwarden_scan.rules.textparse import ParserUnavailable
from spellwarden_scan.a2a import AgentCardDocument
from spellwarden_scan.a2a_cardhash import CardParts
from spellwarden_scan.a2a_checklist import a2a_checklist
from spellwarden_scan.canonical import canonical_sha256
from spellwarden_scan.deadline import Deadline, Meter, TimeLimit
from spellwarden_scan.evidence import EVIDENCE_MAX, bounded_evidence, fingerprint
from spellwarden_scan.identity import package_files, package_hashes, package_sha256
from spellwarden_scan.model import (
    SEVERITY_RANK, A2aScanResult, CardOrigin, ConfigDocument, ConfigScanResult, Dependency, DependencyScanResult, Finding,
    Location, ScanNotice, SignatureOutcome, SkillCapabilities, SkillMeta, SkillScanResult,
)
from spellwarden_scan.normalise import CANDIDATE_STEPS, EVIDENCE_PREFIX, STEPS
from spellwarden_scan.normalise import OF_PROGRAMS
from spellwarden_scan.normalise import RULES as NORMALISED_RULES
from spellwarden_scan.orgrules import BudgetMeter, OrgRuleBudget, is_org_rule
from spellwarden_scan.package import (BESIDE_NOTES, DAMAGED_CAUSE, NOT_CLEAN, REPAIRED_NOTES, SEPARATOR, MemberUnit, Package,
                                      SecondView, View, not_clean_message)
from spellwarden_scan.rules import Rule, RuleSet, context, loaders
from spellwarden_scan.osv import OsvRecord, affects, affects_every_version
from spellwarden_scan.osv import normalise as osv_normalise
from spellwarden_scan.osv import unusable as osv_unusable
from spellwarden_scan.rules.config import AgentConfig
from spellwarden_scan.rules.skl_009_plain import plain_findings
from spellwarden_scan.rules.skl_009_quoted import RULE_ID as QUOTED_RULE_ID
from spellwarden_scan.rules.skl_009_quoted import quoted_findings
from spellwarden_scan.inside import Judged
from spellwarden_scan.rules.dependency import DependencySubject, Group, groups_of
from spellwarden_scan.version import RULES_VERSION, __version__

_retained_list = list


def _as_graver(given: Finding, held: Finding) -> Finding:
    """`given`, shown and judged as the more severe of both. One that is so already is returned as it is."""
    severity = min(given.severity, held.severity, key=SEVERITY_RANK.__getitem__)
    judged = min(given.fail_severity(), held.fail_severity(), key=SEVERITY_RANK.__getitem__)
    if (severity, judged) == (given.severity, given.fail_severity()):
        return given
    return dataclasses.replace(given, severity=severity, lowered_from=judged if judged != severity else None)


def _instead(held: Finding, given: Finding) -> Finding:
    """What is told of a path, line and fingerprint that an earlier reading gave as `held` and a later one gives as `given`. A
    result holds one finding of them: `held`, unless `given` is graver, as it is shown or as a threshold judges it. Then it is
    `given`, with the words of its reading; nothing that `held` said is lost: how grave it was, that it is an indicator of
    malice, and its `reviewed` mark, which belongs to the rule and the text of the line."""
    if SEVERITY_RANK[given.severity] >= SEVERITY_RANK[held.severity] \
            and SEVERITY_RANK[given.fail_severity()] >= SEVERITY_RANK[held.fail_severity()]:
        return held
    return dataclasses.replace(_as_graver(given, held), reviewed=held.reviewed,
                               malicious_indicator=given.malicious_indicator or held.malicious_indicator)


def _sort_key(finding: Finding) -> tuple:
    return (SEVERITY_RANK[finding.severity], finding.rule_id, finding.location.path, finding.location.line or 0)


class _Kept:
    """The findings a scan keeps under its two caps. 2.0.0: a rule grades each line by what it says, so its first findings need
    not be its worst. A new finding takes the place of the mildest one kept when it is more severe, as a threshold judges it
    (`fail_severity`) and then as shown; among equals the first stay. Half of the places are for those shown most severe, so that
    many that are shown mildly cannot take them all. What is left out is counted. With `firm` the findings in `retained` keep
    their places, whatever comes."""

    def __init__(self, retained: list[Finding], max_findings: int, max_per_rule: int, truncated: int = 0, *,
                 firm: bool = False) -> None:
        self.retained, self.truncated = retained, truncated
        self._firm = len(retained) if firm else 0
        self._caps = max_findings, max_per_rule
        self._of_rule = Counter(finding.rule_id for finding in retained)
        # by rule, and under None of all: what a new one has to be better than, as judged and as shown
        self._edges: dict[str | None, tuple[tuple[int, int], tuple[int, int]]] = {}

    @staticmethod
    def rank(finding: Finding) -> tuple[int, int]:
        """As judged and then as shown. Turned round, it is the rank as shown."""
        return SEVERITY_RANK[finding.fail_severity()], SEVERITY_RANK[finding.severity]

    def add(self, finding: Finding) -> bool:
        """Whether the finding was kept."""
        rule = finding.rule_id
        within = rule if self._of_rule[rule] >= self._caps[1] else None
        if within is not None or len(self.retained) >= self._caps[0]:
            self.truncated += 1
            if not self._gives_way(self.rank(finding), within):
                return False
        self.retained.append(finding)
        self._of_rule[rule] += 1
        self._edges.clear()
        return True

    def _gives_way(self, rank: tuple[int, int], within: str | None) -> bool:
        """Whether a finding, of the rule `within` or of any, was taken out for one of `rank`."""
        edge = self._edges.get(within)
        if edge is not None and rank >= edge[0] and rank[::-1] >= edge[1]:
            return False
        ranks = [(self.rank(kept), at) for at, kept in enumerate(self.retained)
                 if at >= self._firm and (within is None or kept.rule_id == within)]
        if not ranks:
            self._edges[within] = (-1, -1), (-1, -1)  # nothing is better than that: asked once until a place is taken
            return False
        new = (rank, len(self.retained))
        shown = sorted((*ranks, new), key=lambda each: (each[0][::-1], each[1]))
        half = len(ranks) // 2  # the places of those shown most severe
        out = max(shown[half:])
        if out is new:
            better = shown[half - 1][0][::-1] if half else (-1, -1)
            self._edges[within] = max(each for each in shown[half:] if each is not new)[0], better
            return False
        self._of_rule[self.retained.pop(out[1]).rule_id] -= 1
        return True

    def merge(self, more: _Kept) -> None:
        """Takes what another one kept, in its order."""
        self.truncated += more.truncated
        for finding in more.retained:
            self.add(finding)

    def put_for(self, finding: Finding) -> tuple[int, Finding] | None:
        """Puts a finding that `add` has just left out, and counted, in the place of the mildest one, a firm one too, when that is
        judged milder. Gives that place and what stood there, or None."""
        rule, rank = finding.rule_id, self.rank(finding)
        alone = self._of_rule[rule] >= self._caps[1]
        milder = [(self.rank(kept), at) for at, kept in enumerate(self.retained)
                  if (not alone or kept.rule_id == rule) and self.rank(kept)[0] > rank[0]]
        if not milder:
            return None
        at = max(milder)[1]
        gone, self.retained[at] = self.retained[at], finding
        self._of_rule[gone.rule_id] -= 1
        self._of_rule[rule] += 1
        self._edges.clear()
        return at, gone


_Key = tuple[str, str, int | None, str]  # rule, path, line and fingerprint: what makes two findings one


def _key(finding: Finding) -> _Key:
    return finding.rule_id, finding.location.path, finding.location.line, finding.fingerprint


_LONGER = 6  # times the seconds of an organisation's rules, for a skill with a file read by its mark or with decoding errors
_GRAVE_PLACES = 20  # of a full report, for what only a repaired reading gives and is judged high or critical


def fill_up(retained: list[Finding], truncated: int, later: Iterable[Finding], first: Collection[_Key], *, max_findings: int,
            max_per_rule: int, behind: Collection[_Key] = frozenset()) -> tuple[list[Finding], int]:
    """Adds `later`, what only the repaired readings of a skill give, to `retained`, what the caps left of its first reading and
    of the one of a byte order mark. Those keep their places, so that no finding goes because a file was read in more ways. The
    later ones take what is left, among themselves as `_Kept` says, and the others are counted in `truncated`. In two cases one
    takes the place of a finding that was there, when it is graver (`_instead`): it has the same rule, path, line and
    fingerprint, or it is of the same rule and line and finds no place of its own. One that is judged high or critical and finds
    none takes that of the mildest one, if that is judged milder, until 20 such findings are in the report: many mild findings
    do not hide a grave one from a threshold. `first` are the findings of those first
    readings, kept or not: one of them that a cap left out is counted already, and has a place only when
    it is judged high or critical here. Of two that the sort holds equal those of `behind`,
    what the units of SW-SKL-009 give, stand behind the others, as they do in a skill whose files are clean."""
    kept = _Kept(retained, max_findings, max_per_rule, truncated, firm=True)
    places: dict[_Key, int] = {}
    of_line: dict[tuple[str, str, int | None], list[int]] = {}
    for at, finding in enumerate(retained):
        places[_key(finding)] = at
        of_line.setdefault(_key(finding)[:3], []).append(at)
    told: set[_Key] = set()
    grave = _GRAVE_PLACES
    stuck: set[tuple[str, tuple[int, int]]] = set()  # rules and ranks for which there was nothing milder: asked once
    for finding in later:
        key = _key(finding)
        at = places.get(key)
        if at is None:
            if key in told:
                continue
            told.add(key)
            high = SEVERITY_RANK[finding.fail_severity()] <= SEVERITY_RANK["high"]
            if key not in first and kept.add(finding):
                grave -= high
                continue
            if key in first or key[:3] not in of_line:  # one of `first` is counted, and as grave as it is here it may be told
                asked = key[0], kept.rank(finding)
                if high and grave > 0 and asked not in stuck:
                    if (mild := kept.put_for(finding)) is None:
                        stuck.add(asked)
                        continue
                    grave -= 1
                    place, gone = mild
                    line = _key(gone)[:3]
                    places.pop(_key(gone), None)
                    if place in of_line.get(line, ()):
                        of_line[line].remove(place)
                        if not of_line[line]:
                            del of_line[line]
                continue
            at = max(of_line[key[:3]], key=lambda place: kept.rank(retained[place]))  # the mildest of the line
        retained[at] = _instead(retained[at], finding)
    retained.sort(key=lambda finding: (_sort_key(finding), _key(finding) in behind))
    return retained, kept.truncated


def _too_many(keys: Iterable[_Key], max_findings: int, max_per_rule: int) -> bool:
    """Whether a cap leaves some of these findings out."""
    of_rule = Counter(rule for rule, _path, _line, _fingerprint in keys)
    return of_rule.total() > max_findings or max(of_rule.values(), default=0) > max_per_rule


@forgets
def run_rules(rules, subject, *, max_findings: int, max_per_rule: int,
              meter: BudgetMeter | None = None, time_meter: Meter | None = None,
              drop_repeats: bool = False) -> tuple[list[Finding], int]:
    """Shared by the skill and the probe scans: lazily consumes each rule's
    findings, keeps at most the caps, counts the rest. With a `meter`, an org rule
    (Phase C spec 5.2.2) reads its units through it; baseline rules never do. With a `time_meter` (1.24.0, only
    `scan_skill_package` passes one) the clock is read before each rule, and the subject's lines tick it as rules read them.
    With `drop_repeats` (1.28.0, spec D13; only `scan_skill_package` passes it) a rule's finding at a path, line and fingerprint
    it already gave is kept once and not counted as left out: a line of a package can be read through two units. A probe scan
    keeps every finding, since two addresses can reduce to one location."""
    kept = _Kept(_retained_list(), max_findings, max_per_rule)
    most = min(max_per_rule, max_findings)
    for rule in rules:
        if time_meter is not None:
            time_meter.check()
        seen: set[tuple[str, int | None, str]] = set()
        of_rule = _Kept([], most, most)
        budgeted = meter is not None and is_org_rule(rule)
        for finding in (rule.detect.evaluate(subject, meter) if budgeted else rule.detect(subject)):
            if drop_repeats:
                key = (finding.location.path, finding.location.line, finding.fingerprint)
                if key in seen:  # spec D13: a line read through two units gives one finding, never two or a count left out
                    continue
                seen.add(key)
            of_rule.add(finding)
        kept.merge(of_rule)
    kept.retained.sort(key=_sort_key)
    return kept.retained, kept.truncated


def normalisation_steps(normalise: bool | Collection[str]) -> tuple[str, ...]:
    """The steps `scan_skill_package(normalise=...)` reads with (P6-4 spec 6.5.8): `normalise.STEPS` for True, none for False,
    the steps of a collection in the order they apply. A step id not in `normalise.CANDIDATE_STEPS` is a `ValueError`."""
    if normalise is True:
        return STEPS
    if normalise is False:
        return ()
    if isinstance(normalise, str) or not isinstance(normalise, Collection):
        raise ValueError("normalise must be True, False or a collection of step ids")
    unknown = sorted(set(normalise) - set(CANDIDATE_STEPS))
    if unknown:
        raise ValueError(f"unknown normalisation step {unknown[0]!r}; the steps are {', '.join(CANDIDATE_STEPS)}")
    return tuple(step for step in CANDIDATE_STEPS if step in normalise)


# The rules that grade a line by what it says (2.0.0), each with its top grade: what the normalised reading of a line gives can be
# more severe than what the line gives as written, and then stands in its place
_GRADED_BY_THE_LINE = {
    "SW-SKL-001": "high", "SW-SKL-003": "high", "SW-SKL-004": "critical", "SW-SKL-005": "high",
    "SW-SKL-006": "medium", "SW-SKL-007": "high",
    "SW-SKL-008": "critical", "SW-SKL-009": "high", "SW-SKL-012": "high", "SW-SKL-013": "medium", "SW-SKL-014": "high",
    "SW-SKL-019": "medium", "SW-SKL-037": "medium", "SW-SKL-039": "high", "SW-SKL-040": "medium",
    "SW-SKL-043": "critical", "SW-SKL-044": "critical",
    "SW-SKL-045": "high", "SW-SKL-046": "medium", "SW-SKL-047": "high", "SW-SKL-048": "high", "SW-SKL-049": "high",
    "SW-SKL-050": "high", "SW-SKL-051": "high", "SW-SKL-052": "high",
    "SW-SKL-053": "medium"}


def graver(one: Finding, other: Finding) -> Finding:
    """Of two findings of a line the one that is shown as more severe, the first of two alike, judged as the
    more severe of both."""
    shown, hidden = (other, one) if SEVERITY_RANK[other.severity] < SEVERITY_RANK[one.severity] else (one, other)
    if SEVERITY_RANK[hidden.fail_severity()] < SEVERITY_RANK[shown.fail_severity()]:
        return dataclasses.replace(shown, lowered_from=hidden.fail_severity())
    return shown


_BY_THE_LINE = frozenset({"SW-SKL-012"})  # a file and a verb far apart in a paragraph of the usual width say little


_AS_AN_ORDER = "said as an order: "
_GRADED = context.TEACHING_RULES | context.SPOKEN_RULES | frozenset(context.ANCHORS)


def _views_for(rule: Rule, views: Sequence[View]) -> tuple[View, ...]:
    """The normalised readings a rule reads beside the package."""
    if rule.id in NORMALISED_RULES:
        return tuple(views)
    return tuple(view for view in views if view.plain) if rule.id in OF_PROGRAMS else ()


def read_through(rule: Rule, package: Package, views: Sequence[View], time_meter: Meter | None = None) -> Rule:
    """`rule` with a detector that yields its findings on `package` unchanged, then (spec 6.5.6) its findings on each view at a
    line where it has none yet, each moved to the original line it stands for and rewritten to quote that line as written:
    evidence `EVIDENCE_PREFIX` and the line, fingerprint from the line. A finding without a line is dropped. With a `time_meter`
    (1.24.0) the clock is read before the rule's pass over each view. 2.0.0: for a rule of `_GRADED_BY_THE_LINE`, a view's finding
    takes the place of a less severe one of the same line.
    Of two findings that only the views have on a line the graver one is told."""
    texts = {unit.path: unit.lines for unit in package.text_files}
    top = SEVERITY_RANK[_GRADED_BY_THE_LINE.get(rule.id, "low")]

    def rank(finding: Finding) -> int:
        return SEVERITY_RANK[finding.severity]

    shown: dict[tuple[str, int], tuple[str, str]] = {}  # evidence and fingerprint of a line, made once

    # and the last line of the paragraph or text it stands for, 0 for a line; and whether that is a text of a program
    def on_views() -> Iterator[tuple[Finding, int, bool]]:
        for view in views:
            if time_meter is not None:
                time_meter.check()
            view_texts = {path: unit.lines for unit in view.text_files if (path := unit.path) in view.paragraphs}
            for finding in rule.detect(view):
                path, line = finding.location.path, finding.location.line
                original = view.original_line(path, line) if line is not None else None
                lines = texts.get(path, ())
                if original is None or not 1 <= original <= len(lines):
                    continue
                held = view.paragraphs.get(path)
                if held is not None and rule.id in _BY_THE_LINE and original not in held.narrow:
                    continue
                if held is not None:  # the finding's own words: the first line of a paragraph need not hold them
                    whole = view_texts[path][original - 1]
                    said = bounded_evidence(_AS_AN_ORDER + finding.evidence) if view.as_orders else finding.evidence
                    finding = dataclasses.replace(finding, rule_id=rule.id, location=Location(path, original), evidence=said,
                                                  fingerprint=fingerprint(rule.id, path, whole))
                    if rule.id in _GRADED and not is_org_rule(rule):  # by the whole paragraph, and not again by its first line
                        finding = context.grade(rule.id, view.page(), finding)
                        package.shared.setdefault("of_paragraphs", set()).add((rule.id, path, original, finding.fingerprint))
                    yield finding, held.last.get(original, original), False
                    continue
                if view.plain:  # a program written plainly: the finding quotes what it read there
                    held_line, own_line = view.line_of(path, original), lines[original - 1]
                    if held_line != own_line:
                        finding = dataclasses.replace(finding, evidence=bounded_evidence(EVIDENCE_PREFIX + finding.evidence),
                                                      fingerprint=fingerprint(rule.id, path, own_line))
                    finding = dataclasses.replace(finding, rule_id=rule.id, location=Location(path, original))
                    yield finding, view.last.get(path, {}).get(original, 0), True
                    continue
                if (path, original) not in shown:
                    text = lines[original - 1]
                    shown[path, original] = bounded_evidence(EVIDENCE_PREFIX + text), fingerprint(rule.id, path, text)
                evidence, print_ = shown[path, original]
                # 1.29.1 (round-3 review P1): every other field survives, `lowered_from` included
                yield dataclasses.replace(finding, rule_id=rule.id, location=Location(path, original),
                                          evidence=evidence, fingerprint=print_), 0, False

    def detect(subject: Package) -> Iterator[Finding]:
        none = (len(SEVERITY_RANK),) * 2
        held_at: dict[tuple[str, int | None], list[Finding]] = {}  # the findings of each line; of many, the gravest ones

        def note(finding: Finding) -> None:
            held = held_at.setdefault((finding.location.path, finding.location.line), [])
            held.append(finding)
            if len(held) > 16:
                held.sort(key=lambda own: (rank(own), SEVERITY_RANK[own.fail_severity()]))
                held.pop()

        severe: dict[tuple[str, int | None], Finding] | None = None  # by line, read when a finding can have a more severe one
        on_the_views: list[tuple[Finding, int, bool]] | None = None  # the views are read once
        whole_texts: dict[tuple[str, int | None], bool] = {}  # whether that one read a text without what stands around it
        judged: dict[tuple[str, int | None], str] = {}  # by line, the most severe that a threshold judges on a view
        for finding in rule.detect(subject):
            key = (finding.location.path, finding.location.line)
            if rank(finding) > top:
                if severe is None:
                    severe, on_the_views = {}, list(on_views())
                    for other, last, _of_a_text in on_the_views:
                        if last > (other.location.line or 0):
                            continue  # of several lines: judged below, against each of them
                        place = (other.location.path, other.location.line)
                        judged[place] = min(judged.get(place, "low"), other.fail_severity(), key=SEVERITY_RANK.__getitem__)
                        if rank(other) < SEVERITY_RANK["low"] and (place not in severe or rank(other) < rank(severe[place])):
                            severe[place], whole_texts[place] = other, last > 0
                # one of a view repeats a line that no step changed, so it is held against the finding as the rule gave it
                if key in severe and rank(severe[key]) < rank(judge(rule, package, finding) if whole_texts[key] else finding):
                    finding = severe[key]
                # one is shown, and what a threshold judges is not lost
                if SEVERITY_RANK[judged.get(key, "low")] < SEVERITY_RANK[finding.fail_severity()]:
                    finding = dataclasses.replace(finding, lowered_from=judged[key])
            note(finding)
            yield finding
        worst: dict[tuple[str, int | None], Finding] = {}  # of a line that only the views report, whichever of them says so
        paragraphs: list[tuple[Finding, int, bool]] = []
        told_of = {path for path, _line in held_at}
        for finding, last, of_a_text in on_views() if on_the_views is None else on_the_views:
            key = (finding.location.path, finding.location.line)
            if of_a_text and finding.location.path in told_of and finding.fail_severity() == finding.severity == "low":
                continue  # a program written plainly: a note the rule already gives for this file is not given again
            if last:
                paragraphs.append((finding, last, of_a_text))
            elif key not in held_at:
                worst[key] = graver(worst[key], finding) if key in worst else finding
        for finding in worst.values():
            note(finding)
            yield finding
        # 2.0.0: of a paragraph, unless one of its lines says as much, as shown and as judged; the gravest first
        by_line: dict[tuple[str, int | None], tuple[int, int]] = {}  # as `seen`, of each finding as it will be shown

        def told_at(path: str, line: int) -> tuple[int, int]:
            if (path, line) not in by_line:
                worst_ = none
                for own in held_at.get((path, line), ()):
                    own = judge(rule, package, own)
                    worst_ = min(worst_[0], rank(own)), min(worst_[1], SEVERITY_RANK[own.fail_severity()])
                by_line[path, line] = worst_
            return by_line[path, line]

        paragraphs.sort(key=lambda held: (rank(held[0]), SEVERITY_RANK[held[0].fail_severity()]))
        for finding, last, of_a_text in paragraphs:
            path, first = finding.location.path, finding.location.line or 0
            told = [told_at(path, line) for line in range(first, last + 1) if (path, line) in held_at]
            # a text of a program: a row that says as much was judged with what stands around it, and is not told again as graver
            if not any((of_a_text or shown_ <= rank(finding)) and judged_ <= SEVERITY_RANK[finding.fail_severity()]
                       for shown_, judged_ in told):
                held_at.setdefault((path, first), []).append(finding)
                by_line.pop((path, first), None)
                yield finding

    return dataclasses.replace(rule, detect=detect)


def _cut_shown(evidence: str, room: int) -> str:
    """Verification r8 AB3 with r9: `evidence` whole when it is shown within `room` characters, else its longest start shown
    within `room - 3` characters and `...`; a NUL is shown as ` > ` (three characters, `display_path`)."""
    if len(evidence) + 2 * evidence.count(SEPARATOR) <= room:
        return evidence
    width, limit = 0, max(room - 3, 0)
    for end, char in enumerate(evidence):
        width += 3 if char == SEPARATOR else 1
        if width > limit:
            return evidence[:end] + "..."
    return evidence + "..."


def noted(rule: Rule, notes: Mapping[str, str]) -> Rule:
    """Verification r7, design point 2: `rule` with a detector that adds to the evidence of each finding at a path of `notes`
    that path's note (`package.reading_notes`: the reading the finding stands in and the way out), `{line}` replaced by the
    finding's line, and `{cause}` by `DAMAGED_CAUSE` on a SW-SKL-002 finding and by nothing on any other (verification r8 AB5).
    Only a finding on a line of the reading is noted (SW-SKL-010, SW-SKL-041 and SW-SKL-042 judge files, not a reading). The
    note is kept whole and the rule's evidence before it is cut to fit `EVIDENCE_MAX` (verification r8 AB3). The fingerprint is
    the rule's, unchanged."""
    if not notes:
        return rule

    def detect(subject: Package) -> Iterator[Finding]:
        for finding in rule.detect(subject):
            yield _with_note(finding, notes.get(finding.location.path))

    return dataclasses.replace(rule, detect=detect)


def _with_note(finding: Finding, note: str | None) -> Finding:
    """The finding with the note of the reading it stands in behind its evidence; without a note, or without a line, as it
    is."""
    if note is None or finding.location.line is None:  # a finding on a line of that reading
        return finding
    # verification r8 AB5: only SW-SKL-002 is told its finding can come from the bad bytes
    cause = DAMAGED_CAUSE if finding.rule_id == "SW-SKL-002" else ""
    text = note.replace("{line}", str(finding.location.line)).replace("{cause}", cause)
    # verification r8 AB3: the note kept whole, the rule's evidence cut to make room (spec 5.10: 300 characters)
    room = EVIDENCE_MAX - len(text) - 2
    return dataclasses.replace(finding, evidence=f"{_cut_shown(finding.evidence, room)}; {text}")


_Line = tuple[str, int | None]  # a path and a line of it


def _join(found: list[Finding], given: Iterable[Finding], view: SecondView, shown: set[str] | None = None) -> None:
    """D55 with the security review of fold 6: adds to `found`, what a rule gave for the package and the further readings before
    this one, what it gives for `view`, a further reading of some files (`Package.second_view`: the other reading of each file
    that starts with a UTF-16 or UTF-32 byte order mark; `Package.repaired_views`: repaired readings of the files that are not
    clean UTF-8). Added is a finding in a file that the view holds, at a line where the rule has none as severe yet (verification
    r6 Z14: a finding lowered in one reading never hides a more severe one of the other). `given` comes from the whole pipeline as
    it reads that view alone (verification r6 Z1: through the view's own normalising views, `read_through`, as 1.32.0 read such a
    file), graded against the view's own Markdown when the rule is graded (second security review of fold 6): a finding is never
    lowered by context of the other reading. The readings of such a file are each what some reader sees, so their findings are
    joined, toward reporting. A finding that is marked as reviewed says something of its own text only, so it stands in the way of
    no other one. A result holds one finding of a path, line and fingerprint, the first it is given (`run_rules`). So where an
    earlier reading gave a finding with these three, as it does when the bytes that differ stand on another line, a graver one of
    this reading is told in the place of that one (`_instead`) and not behind it. Of two that this reading gives itself the first
    is told, as for a clean file. Of a file whose rows are others here than in its text (`SecondView.rows`) a finding is also held
    against those of the row it comes from. `shown` receives the files of `Package.quiet` whose reading a finding needed that was
    added."""
    paths = frozenset(unit.path for unit in view.text_files)
    seen: dict[_Line, tuple[int, int]] = {}  # the worst rank of each line, as shown and as judged
    none = (len(SEVERITY_RANK),) * 2

    def ranks(finding: Finding, held: tuple[int, int] = none) -> tuple[int, int]:
        return min(held[0], SEVERITY_RANK[finding.severity]), min(held[1], SEVERITY_RANK[finding.fail_severity()])

    first: dict[tuple[str, int | None, str], int] = {}  # where the one that a result keeps of these three stands in `found`
    for at, finding in enumerate(found):
        key = (finding.location.path, finding.location.line)
        if key[0] in paths:
            if finding.reviewed is None:
                seen[key] = ranks(finding, seen.get(key, none))
            first.setdefault((*key, finding.fingerprint), at)
    added: set[tuple[str, int | None, str]] = set()
    quiet = frozenset(path for path in view.origin.quiet
                      if view.stands.get(path) in (("dropped",) if path in view.origin.read_wide else REPAIRED_NOTES))
    for finding in given:
        path, line = key = (finding.location.path, finding.location.line)
        if path not in paths:
            continue
        held = seen.get(key, none)
        rows = view.rows.get(path)
        if rows is not None and line is not None and line <= len(rows):
            there = seen.get((path, rows[line - 1]), none)
            held = min(held[0], there[0]), min(held[1], there[1])
        worst = ranks(finding, held)
        if worst == held:
            continue
        same = (path, line, finding.fingerprint)
        if same not in first or found[first[same]].reviewed is None:
            seen[key] = worst
        if same in first:
            before = found[first[same]]
            found[first[same]] = _instead(before, finding)
            if found[first[same]] is before:
                continue
        elif same in added:
            continue
        else:
            added.add(same)
            found.append(finding)
        if shown is not None:
            shown |= quiet & {path} if path in view.stands else quiet


def _let_go(reading: Package, its_views: Iterable[View]) -> None:
    """Forgets what the rules worked out for a reading and the views made of it (`Package.shared`) once all have run: what is
    asked for again is worked out again. What holds for a file by itself stays, for the readings in which the file is the same."""
    for package in (reading, *its_views, *(page for view in its_views if (page := getattr(view, "_page", None)) is not None)):
        for name in [name for name in package.shared if name != "of_unit"]:
            del package.shared[name]


def _handed_on(found: list[Finding], _subject: Package) -> Iterator[Finding]:
    """The detector of a rule that has run."""
    return iter(found)


def within_budget(rule: Rule, meter: BudgetMeter) -> Rule:
    """An organisation's rule with a detector that reads its units through `meter`, any other rule as it is. `run_rules` knows
    such a rule by its detector, which another detector around it hides (`noted`)."""
    if not is_org_rule(rule):
        return rule
    return dataclasses.replace(rule, detect=lambda subject: rule.detect.evaluate(subject, meter))


def judge(rule: Rule, package: Package, finding: Finding) -> Finding:
    """2.0.0: `context.grade` for a rule that is graded. One of a whole paragraph was judged by it in `read_through`."""
    done = getattr(package, "shared", {}).get("of_paragraphs")
    if done and (rule.id, finding.location.path, finding.location.line, finding.fingerprint) in done:
        return finding
    return context.grade(rule.id, package, finding) if rule.id in _GRADED and not is_org_rule(rule) else finding


def graded(rule: Rule, package: Package, max_per_rule: int) -> Rule:
    """1.29.0 (engine 1.29.0 false-positives spec 4.2): `rule` with a detector that passes each finding through
    `context.grade`, which lowers it to low, keeping the rule's `malicious_indicator`, at a teaching or negated location of a
    Markdown file of `package` and leaves every other finding as it is. `scan_skill_package` applies it after `read_through`, to
    the rules of `context.TEACHING_RULES` and `context.ANCHORS` only, never to an organisation rule; the caps of `run_rules` see
    the lowered severity. A finding that was not lowered is yielded as it comes; the lowered ones come after the rule's stream
    ends, so a flood of lowered findings never fills the per-rule cap before a finding that stayed high. At most `max_per_rule`
    lowered findings are held (the most `run_rules` can keep for the rule); when the stream holds more, the rest are yielded by
    a second pass of the same detector that skips the first `max_per_rule` lowered findings, so the order `run_rules` sees, its
    repeat check and its count of what it leaves out are those of an unbounded hold, and the held memory stays bounded."""

    def detect(subject: Package) -> Iterator[Finding]:
        held: list[Finding] = []
        more = False
        for finding in rule.detect(subject):
            result = judge(rule, package, finding)
            if result is finding and result.lowered_from is None:  # 1.29.1 (N3): a finding the rule lowered itself is held too
                yield result
            elif len(held) < max_per_rule:
                held.append(result)
            else:
                more = True
        yield from held
        if more:
            skipped = 0
            for finding in rule.detect(subject):
                result = judge(rule, package, finding)
                if result is finding and result.lowered_from is None:
                    continue
                if skipped < max_per_rule:
                    skipped += 1
                    continue
                yield result

    return dataclasses.replace(rule, detect=detect)


def recorded(rule: Rule, positions: set[tuple[str, int | None]]) -> Rule:
    """1.40.0: `rule` with a detector that yields its findings unchanged and adds the `(path, line)` of each to `positions` as
    `run_rules` reads it, so `join_quoted_scoped` knows the lines a cap left out; the rule is read once."""

    def detect(subject: Package) -> Iterator[Finding]:
        for finding in rule.detect(subject):
            positions.add((finding.location.path, finding.location.line))
            yield finding

    return dataclasses.replace(rule, detect=detect)


def _older_lines(retained: Iterable[Finding], reported: Collection[_Line] | None) -> frozenset[_Line]:
    """The lines for which a unit of SW-SKL-009 gives nothing: `reported`, or those of the rule's findings in `retained`."""
    if reported is not None:
        return frozenset(reported)
    return frozenset((finding.location.path, finding.location.line) for finding in retained if finding.rule_id == QUOTED_RULE_ID)


def _of_the_units(package: Package, older: Iterable[_Line], tick: Callable[[int, str], None] | None) -> Iterator[Finding]:
    """What the two units of SW-SKL-009 give for a reading in which the rule itself has a finding on the lines `older`."""
    given = set(older)
    for unit in (quoted_findings, plain_findings):
        for finding in unit(package, frozenset(given), tick):
            given.add((finding.location.path, finding.location.line))
            yield finding


def with_the_units(rule: Rule, tick: Callable[[int, str], None] | None) -> Rule:
    """SW-SKL-009 with its two units in one detector, for a repaired reading. Those of the first reading join its result after
    `run_rules` (`join_quoted_scoped`, `join_plain_spellings`)."""

    def detect(subject: Package) -> Iterator[Finding]:
        older: set[_Line] = set()
        for finding in rule.detect(subject):
            older.add((finding.location.path, finding.location.line))
            yield finding
        yield from _of_the_units(subject, older, tick)

    return dataclasses.replace(rule, detect=detect)


def beside_the_units(rule: Rule, told: Mapping[_Line, Finding]) -> Rule:
    """SW-SKL-009 on a repaired reading, without what the units say of the first one: they speak after `run_rules`, so
    `_join` does not know it yet. `told` gives their findings by line. A finding for one of these lines is left out unless
    it is graver."""

    def detect(subject: Package) -> Iterator[Finding]:
        for finding in rule.detect(subject):
            key = (finding.location.path, finding.location.line)
            held = told.get(key)
            if held is not None and SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[held.severity] \
                    and SEVERITY_RANK[finding.fail_severity()] >= SEVERITY_RANK[held.fail_severity()]:
                continue
            yield finding

    return dataclasses.replace(rule, detect=detect)


def join_quoted_scoped(retained: list[Finding], truncated: int, package: Package, rule: Rule, notes: Mapping[str, str], *,
                       max_findings: int, max_per_rule: int, time_meter: Meter | None,
                       reported: Collection[_Line] | None = None,
                       gave: set[_Line] | None = None,
                       aside: Callable[[Finding], bool] | None = None) -> tuple[list[Finding], int]:
    """1.40.0: the one call of the SW-SKL-009 unit for a quoted scoped npm name (`rules.skl_009_quoted`), after `run_rules` and
    before the exit steps. Its findings join `retained` only while the result holds fewer findings of the rule than `max_per_rule`
    and fewer in all than `max_findings`; any other is counted in `truncated` like a finding `run_rules` leaves out, and
    since 2.0.0 it takes a place only from one that is judged milder (`_Kept`). `rule` is the scan's own
    SW-SKL-009 with its detector replaced by the unit's, so a reading note reaches the finding as it reaches the rule's others.
    The result is sorted again; the clock is read before the unit and ticked by the lines it reads. A finding
    of the older reading that a cap left out is already counted by `run_rules`: `reported` holds the `(path, line)` of every
    finding the rule gave `run_rules` (`recorded`), kept or not, and those lines are the unit's `older`, so a line is
    counted once, as without the unit; what the rule found in a repaired reading only is not among them (`beside_the_units`).
    Without `reported` they are the lines of `retained`. `gave` (1.41.0) is a set that receives the `(path, line)` of every
    finding the unit gives, kept or left out, for the unit that runs after it (`join_plain_spellings`). `aside` takes a finding
    that is not to join here, and says whether it did (`scan_skill_package`)."""
    if time_meter is not None:
        time_meter.check()
    older = _older_lines(retained, reported)
    tick = time_meter.tick if time_meter is not None else None
    unit = noted(dataclasses.replace(rule, detect=lambda subject: quoted_findings(subject, older, tick)), notes)
    kept = _Kept(retained, max_findings, max_per_rule, truncated)
    for finding in unit.detect(package):
        if gave is not None:
            gave.add((finding.location.path, finding.location.line))
        if aside is None or not aside(finding):
            kept.add(finding)
    retained.sort(key=_sort_key)
    return retained, kept.truncated


def join_plain_spellings(retained: list[Finding], truncated: int, package: Package, rule: Rule, notes: Mapping[str, str], *,
                         max_findings: int, max_per_rule: int, time_meter: Meter | None,
                         reported: Collection[_Line] | None = None,
                         aside: Callable[[Finding], bool] | None = None) -> tuple[list[Finding], int]:
    """1.41.0: the one call of the SW-SKL-009 unit for plain npm spellings (`rules.skl_009_plain`), after `join_quoted_scoped` and
    before the exit steps, joined exactly as that unit is: only while the result holds fewer findings of the rule than
    `max_per_rule` and fewer in all than `max_findings`, any other counted in `truncated`, the clock read before the unit and
    ticked by the lines it reads, a reading note reaching the finding as it reaches the rule's others. `reported` holds the
    `(path, line)` of every finding the older reading and the unit of 1.40.0 gave, kept or left out, and those lines are the
    unit's `older`, so a line is counted once, as without the unit. Without it they are the lines of `retained`. `aside` is that
    of `join_quoted_scoped`."""
    if time_meter is not None:
        time_meter.check()
    older = _older_lines(retained, reported)
    tick = time_meter.tick if time_meter is not None else None
    unit = noted(dataclasses.replace(rule, detect=lambda subject: plain_findings(subject, older, tick)), notes)
    kept = _Kept(retained, max_findings, max_per_rule, truncated)
    for finding in unit.detect(package):
        if aside is None or not aside(finding):
            kept.add(finding)
    retained.sort(key=_sort_key)
    return retained, kept.truncated


SCAN_KINDS = ("skill", "instructions")
# The two rules about the SKILL.md frontmatter: an instruction file (AGENTS.md, CLAUDE.md) has none to judge.
INSTRUCTION_SKIPPED_RULES = frozenset({"SW-SKL-015", "SW-SKL-031"})


@forgets
def scan_skill_package(files: Mapping[str, bytes], rules: RuleSet, *, root: str = "",
                       executable_paths: Collection[str] = frozenset(), max_findings: int = 500,
                       max_per_rule: int = 100, org_rule_budget: OrgRuleBudget | None = None,
                       nested_roots: Iterable[str] = (), kind: str = "skill",
                       markdown_paths: Collection[str] = frozenset(),
                       normalise: bool | Collection[str] = True, directory_links: Sequence[tuple[str, str]] = (),
                       deadline: Deadline | None = None, reviewed: bool = True,
                       on_disk: Collection[str] = frozenset(), unlisted: Collection[str] = frozenset(),
                       source_times: Mapping[str, int] | None = None,
                       package_sources: Sequence[str] = (),
                       vendored: Mapping[str, bytes] | None = None, capabilities: bool = False) -> SkillScanResult:
    """`kind` is `"skill"` (the default) or `"instructions"`; any other value is a `ValueError`. With `"instructions"`
    the package is an instruction file such as AGENTS.md, so SW-SKL-015 and SW-SKL-031 (`INSTRUCTION_SKIPPED_RULES`)
    are not run and every other skill rule is. `org_rule_budget` bounds the time org rules may take (Phase C spec 5.2.2);
    a non-empty `org_rules_incomplete` on the result is an incomplete policy evaluation, never a clean one. `nested_roots` are the
    skill directories inside `root` (`identity.nested_skill_roots`); the result's `package_sha256` leaves them out.
    `markdown_paths` (1.13.0) are paths read as Markdown whatever their suffix (`Package.build`): the command passes the path of
    an instruction file such as a Cursor `.mdc` rule. The default changes nothing. Raises `frontmatter.FrontmatterLimit` (1.19.0)
    naming the file when a front matter it reads is past one of the limits, and `package.TextLimit` (1.22.0) naming a text file
    over `package.TEXT_MAX`: content left unread is the caller's error to report. `normalise` (1.22.0, P6-4 spec 6.5.8): True
    (the default) also reads the rules of `normalise.RULES` through the normalised views with `normalise.STEPS`, False reads the
    text as written only (the reading of 1.21.0), a collection of step ids reads with those steps; a normalised reading only adds
    findings, each quoting the line as written. `deadline` (1.24.0) is a `deadline.Deadline`, one for every package of a scan:
    when its clock reaches it the call raises `deadline.TimeLimit` (naming the file and the stage) and returns nothing for the
    package, the fourth exception it can raise beside the two above and `ValueError`. The clock is read before each file, view
    and rule and once for every 64 KiB of line text read; without `deadline` nothing changes. `directory_links` (1.30.1, engine
    1.30.1 spec 5.1.3) are the directory links the caller accepted (`archive_links.judge`'s, or a discovery's), `(link, target
    directory)` in the names of `files`: with them the result's `sha256` and `package_sha256` are the hosted registry's folded
    hashes (`identity.package_hashes`), relative to `root` and over the files under `root` only, computed before any file is
    read; an `identity.LinkRefused` (a `ValueError`) propagates and nothing is judged. Without them (the default) both are as
    before, byte for byte: `sha256` then hashes every file as given, files outside `root` included, so it is not the hosted scan
    hash of a package whose `files` hold more than its folder. A host that wants the hosted pair with or without links calls
    `identity.package_hashes` (an empty `directory_links` gives the unfolded hosted pair; tests/test_1_30_1_identity.py,
    `test_a1_without_links_the_hosted_no_link_values`), never this function's `sha256` (final review r0:F2).
    `reviewed` (1.32.0, reviewed lines spec 2026-12-07 section 5.3): True (the default) marks the raw-pass finding of a line on
    the shipped list (`reviewed.shipped()`, looked up at each call) with `Finding.reviewed`, for the rules `reviewed.eligible`
    admits and only when the rule runs Spellwarden's own detector (`reviewed.own`), so never an organisation rule or a host's
    rule that reuses the id; False marks nothing. Marking never adds, drops, reorders or re-grades a finding, and a
    result that left any finding out (`truncated > 0`) carries no mark.
    `on_disk` and `unlisted` (1.33.0, skill recall spec 10.6): `on_disk` names the paths of `files` that are on disk rather than
    shipped (read by SW-SKL-041 only); `unlisted` the paths a listing of 1.32.0 would not have listed, which are judged and
    never enter `sha256`, `package_sha256` or any identity. Both default to empty: a library caller's files are shipped, listed
    and hashed.
    `source_times` (owner decision D42, spec 25) maps source paths of `files` to the whole seconds of their modification time on
    disk, as the command reads them: an on-disk timestamp cache whose recorded source time differs is not loadable, the test
    CPython makes; shipped caches never compare times. The default (none) leaves every verdict as before.
    `package_sources` (1.34.0, text reading model spec 5) are the entries `https://host` or `https://host/path-prefix` the
    caller's organisation accepts as package sources: SW-SKL-040 does not report a source at an accepted host and the
    result's notices carry `package_sources_accepted` with each host's count; an entry that is not of that form is a
    `ValueError`. `vendored` (1.49.0) are scripts of the skill's dependency folders (`node_modules`, `.venv`), by path: SW-SKL-004
    reads them for a payload that is decoded and run, no other rule reads them, and they enter no hash and no count; the default
    reads none. The build
    raises `package.ContentLimit` (a `TextLimit`) for a container or bytecode cache it does not read. A finding inside a
    container comes back with `Location.path` the container, `line` None, `member` and `member_line` set, and never a
    reviewed mark; no path, evidence or exception text holds the internal separator. `capabilities` (2.0.0) adds what the skill
    can do to the result, as facts; it changes no finding, and what stops it (the deadline too) is said in the summary."""
    if kind not in SCAN_KINDS:
        raise ValueError(f"kind must be one of {', '.join(SCAN_KINDS)}, not {kind!r}")
    if len(package_sources) > MAX_SOURCES:
        raise ValueError(f"package_sources: at most {MAX_SOURCES} entries, not {len(package_sources)}")
    for entry in package_sources:
        problem = valid_source(entry)
        if problem is not None:
            raise ValueError(f"package_sources: {problem}")
    nested_roots = tuple(nested_roots)
    left_out = frozenset(unlisted)
    hashed = {path: content for path, content in files.items() if path not in left_out} if left_out else files
    folded = package_hashes(hashed, root, nested_roots, directory_links) if directory_links else None
    steps = normalisation_steps(normalise)
    time_meter = Meter(deadline) if deadline is not None else None
    if time_meter is not None:
        time_meter.check()  # stage `before`: a deadline that has passed raises before any file is read
    try:
        package = Package.build(files, root=root, executable_paths=executable_paths, markdown_paths=markdown_paths,
                                meter=time_meter, on_disk=on_disk, source_times=source_times,
                                package_sources=tuple(package_sources),
                                vendored=tuple((path, content.decode("utf-8", "replace"), grammar)
                                               for path, content in sorted((vendored or {}).items())
                                               if (grammar := loaders.grammar_of_script(path, content)) is not None))
    except (TimeLimit, ParserUnavailable) as exc:
        raise _outer_limit(exc, {}) from None
    meter = BudgetMeter(org_rule_budget)
    ordered = rules.ordered_for_scan("skill")
    if kind == "instructions":
        ordered = tuple(rule for rule in ordered if rule.id not in INSTRUCTION_SKIPPED_RULES)
    # 1.40.0: the unit for a quoted scoped npm name runs for Spellwarden's own SW-SKL-009 only, taken before any wrapping
    quoted_at = next((at for at, rule in enumerate(ordered) if rule.id == QUOTED_RULE_ID and reviewed_lines.own(rule)), None)
    quoted_rule = ordered[quoted_at] if quoted_at is not None else None
    if reviewed:  # spec 2026-12-07 section 5.3: innermost, before `read_through` and `graded`, so only the raw pass is marked
        listed = reviewed_lines.shipped()
        ordered = tuple(reviewed_lines.marked(rule, package, listed)
                        if reviewed_lines.eligible(rule.id, rule.malicious_indicator) and not is_org_rule(rule)
                        and reviewed_lines.own(rule) else rule
                        for rule in ordered)
    try:
        views = package.views(steps) if steps else ()
        second = package.second_view()
        repaired = package.repaired_views()
    except (TimeLimit, ParserUnavailable) as exc:
        raise _outer_limit(exc, package.member_units) from None
    first_notes = {path: first for path, (first, _second) in package.reading_notes.items() if first is not None}
    further = second is not None or bool(repaired) or bool(package.unmarked)
    # the time of an organisation's rules for what earlier versions did not read: the repaired readings, and the text of a file
    # that is one only as UTF-16. What they read before keeps the time it had (`meter`). Where a file is read in the two ways of
    # its mark or with decoding errors, earlier versions had no limit: there it is far longer, so that they lose nothing
    more = BudgetMeter(org_rule_budget)
    if org_rule_budget is not None and not (second is None and first_notes.keys() <= package.unmarked):
        meter = BudgetMeter(dataclasses.replace(org_rule_budget, seconds=_LONGER * org_rule_budget.seconds))

    def on(at: int, reading: Package, its_views: Sequence[View], notes: Mapping[str, str],
           time: BudgetMeter | None = None) -> Rule:
        """A rule as it runs on one reading of the files and the normalised views made of it; one of an organisation within
        `time`, when there is a limit."""
        base = ordered[at]
        rule = read_through(base, reading, held, time_meter) if (held := _views_for(base, its_views)) else base
        rule = graded(rule, reading, max_per_rule) if base.id in _GRADED and not is_org_rule(base) else rule
        return noted(rule if time is None else within_budget(rule, time), notes)

    def repaired_only(finding: Finding) -> bool:
        """Whether a finding of the first reading stands in the text of a file that is one only as UTF-16."""
        return finding.location.path in package.unmarked and finding.location.line is not None

    def said_of(view: SecondView) -> dict[str, str]:
        """What the findings of a further reading say of it, by file."""
        if view is second:
            return {path: note for path, (_first, note) in package.reading_notes.items() if note is not None}
        return {unit.path: REPAIRED_NOTES.get(view.stands.get(unit.path, ""), BESIDE_NOTES[view.kind])
                for unit in view.text_files}

    reported: set[_Line] = set()  # 1.40.0: the lines SW-SKL-009 gives run_rules, whether a cap keeps them or not
    of_units: frozenset[_Key] = frozenset()  # what the units of SW-SKL-009 give for the package
    first: set[_Key] = set()  # the findings of the first reading and of the one of a mark, when there are others
    later: list[Finding] = []  # and those that only a repaired reading gives (`fill_up`)
    shown: set[str] = set()  # the files of `Package.quiet` in which a further reading shows something
    accepted: ScanNotice | None = None
    runs: list[Rule] = []
    try:
        if not further:
            runs = [on(at, package, views, first_notes) for at in range(len(ordered))]
            if quoted_at is not None:
                runs[quoted_at] = recorded(runs[quoted_at], reported)
        else:
            # D55, security review of fold 6: a file with a wide byte order mark is read both ways, and one that is not clean
            # UTF-8 in its repaired readings too, each reading through its own normalising views (verification r6 Z1) and graded
            # against its own Markdown. All rules run on one reading before the next one is taken up, and what they keep of it is
            # let go: its normalised views, and the answers in `shared`, which are many times as large as the text
            tick = time_meter.tick if time_meter is not None else None
            ours = [at for at, rule in enumerate(ordered) if not is_org_rule(rule)]
            theirs = [at for at, rule in enumerate(ordered) if is_org_rule(rule)]
            found: dict[int, list[Finding]] = {}
            told: Mapping[_Line, Finding] = {}  # what the units of SW-SKL-009 give for the package, by line

            def judging(these: Iterable[int] = ours) -> Iterator[int]:
                for at in these:
                    if time_meter is not None:
                        time_meter.stage = "judging"
                        time_meter.check()
                    yield at

            def go_through(view: SecondView, found: dict[int, list[Finding]]) -> None:
                """What the scanner's own rules find in a further reading joins what they found before."""
                notes = said_of(view)
                its_views = view.views(steps) if steps else ()
                for at in judging():
                    rule = on(at, view, its_views, {} if at == quoted_at else notes)
                    if at == quoted_at:
                        rule = noted(rule if view is second else beside_the_units(with_the_units(rule, tick), told), notes)
                    _join(found[at], rule.detect(view), view, shown)
                _let_go(view, its_views)

            for at in judging():
                found[at] = list(on(at, package, views, first_notes).detect(package))
            accepted = accepted_notice(package)
            _let_go(package, views)
            views = ()
            if second is not None:
                go_through(second, found)
            # every rule of an organisation has read what it always read before one of them reads anything more
            as_ever = package.without_unmarked() if package.unmarked else package
            as_utf_16 = copy.copy(package)
            as_utf_16.own_paths = package.unmarked
            for at in judging(theirs):
                found[at] = list(on(at, as_ever, (), first_notes, meter).detect(as_ever))
                if second is not None:
                    _join(found[at], on(at, second, (), said_of(second), meter).detect(second), second)
            before = {at: tuple(found[at]) for at in found}
            if quoted_at is not None:
                reported.update((finding.location.path, finding.location.line) for finding in found[quoted_at])
                if repaired or package.unmarked:
                    told = {(finding.location.path, finding.location.line): finding
                            for finding in _of_the_units(package, reported, tick)}
            for view in repaired:
                go_through(view, found)
            for at in judging(theirs):
                if package.unmarked:
                    found[at] += on(at, as_utf_16, (), first_notes, more).detect(as_utf_16)
                for view in repaired:
                    _join(found[at], on(at, view, (), said_of(view), more).detect(view), view, shown)
            if package.unmarked and _too_many({_key(each) for each in (*itertools.chain(*found.values()), *told.values())},
                                              max_findings, max_per_rule):
                # a finding in another file can need the text of one that is a text only as UTF-16: what there is without it is
                # asked for when places are short, for that is what keeps its place
                its_views = as_ever.views(steps) if steps else ()
                alone = {at: list(on(at, as_ever, its_views, first_notes).detect(as_ever)) for at in judging()}
                _let_go(as_ever, its_views)
                if second is not None:
                    go_through(second, alone)
                before |= {at: tuple(given) for at, given in alone.items()}
                found = {at: [*before[at], *(each for each in found[at] if each not in held)]
                         for at in found for held in (frozenset(before[at]),)}
            of_units = frozenset(map(_key, told.values()))
            first.update(_key(finding) for finding in told.values() if not repaired_only(finding))
            for at, rule in enumerate(ordered):
                as_before = [finding for finding in before[at] if not repaired_only(finding)]
                first.update(map(_key, as_before))
                later += [finding for finding, held in itertools.zip_longest(found[at], before[at])
                          if finding is not held or repaired_only(finding)]
                runs.append(dataclasses.replace(rule, detect=functools.partial(_handed_on, as_before)))
        if time_meter is not None:
            time_meter.stage = "judging"
        retained, truncated = run_rules(runs, package, max_findings=max_findings,
                                        max_per_rule=max_per_rule, meter=meter, time_meter=time_meter, drop_repeats=True)
    except (TimeLimit, ParserUnavailable) as exc:
        raise _outer_limit(exc, package.member_units) from None
    if quoted_rule is not None:
        try:
            quoted_gave: set[tuple[str, int | None]] = set()

            def aside(finding: Finding) -> bool:
                if alone := repaired_only(finding):
                    later.append(finding)
                return alone

            retained, truncated = join_quoted_scoped(retained, truncated, package, quoted_rule, first_notes,
                                                     max_findings=max_findings, max_per_rule=max_per_rule,
                                                     time_meter=time_meter, reported=reported, gave=quoted_gave, aside=aside)
            retained, truncated = join_plain_spellings(retained, truncated, package, quoted_rule, first_notes,
                                                       max_findings=max_findings, max_per_rule=max_per_rule,
                                                       time_meter=time_meter, reported=reported | quoted_gave, aside=aside)
        except TimeLimit as exc:
            raise _outer_limit(exc, package.member_units) from None
    if later:
        retained, truncated = fill_up(retained, truncated, later, first, max_findings=max_findings, max_per_rule=max_per_rule,
                                      behind=of_units)
    if package.member_units:  # spec 10.1: the one split of internal paths, at the exit
        retained = [split_member(finding, package.member_units) for finding in retained]
    if truncated:  # spec 2026-12-07 section 5.3, the cap rule: a result that left any finding out marks none
        retained = [dataclasses.replace(finding, reviewed=None) if finding.reviewed is not None else finding
                    for finding in retained]
    if folded is None:  # spec 7.9, D30: the files a listing of 1.32.0 would not list are judged and never hashed
        identified = package_files(hashed, root, nested_roots)
        sha256 = canonical_sha256(hashed)
        package_hash = None if identified.unhashable else package_sha256(identified.files)
    else:
        sha256, package_hash = folded.sha256, folded.package_sha256
    accepted = accepted or accepted_notice(package)  # 1.34.0: the hosts the setting accepted, shown and never hidden
    not_clean, notices = package.not_clean_with(shown), package.notices
    if shown:  # the notice names these files too; it is the last one of a package
        notices = (*(notice for notice in notices if notice.code != NOT_CLEAN),
                   ScanNotice(NOT_CLEAN, "", not_clean_message(not_clean)))
    # Phase 4 batch B spec 11.4: the single-skill notes of the description lint; an instruction file has no description to lint
    notes = (tuple(lint.single(SkillMeta(root.strip("/"), package.metadata.name, package.metadata.description)))
             if kind == "skill" else ())
    return SkillScanResult(
        findings=tuple(retained), truncated=truncated, sha256=sha256, metadata=package.metadata,
        files_scanned=package.files_scanned - len(left_out & frozenset(files)), rules_version=RULES_VERSION,
        scanner_version=__version__,
        package_sha256=package_hash,
        org_rules_incomplete=tuple(sorted(meter.incomplete | more.incomplete)), lint=notes,
        notices=notices + ((accepted,) if accepted is not None else ()),
        on_disk=len(frozenset(on_disk) & frozenset(files)),
        unlisted=len(left_out & frozenset(files)),
        programs_unread=tuple(sorted({
            package.member_units[path].container if path in package.member_units else path
            for path in package.programs_unread.union(second.programs_unread if second is not None else (),
                                                      *(view.programs_unread for view in repaired))})),
        capabilities=can_do.of_package(package) if capabilities else None,
        not_clean_utf8=not_clean,
    )


@forgets
def skill_capabilities(files: Mapping[str, bytes], *, root: str = "", executable_paths: Collection[str] = frozenset(),
                       deadline: Deadline | None = None) -> SkillCapabilities:
    """2.0.0: what a skill can do, without judging it: the summary `scan_skill_package(..., capabilities=True)` gives. Raises what
    `Package.build` raises for content it does not read (`TextLimit`, `ContentLimit`, `FrontmatterLimit`, `TimeLimit`)."""
    meter = Meter(deadline) if deadline is not None else None
    package = Package.build(files, root=root, executable_paths=executable_paths, meter=meter)
    return can_do.of_package(package)


_PROSE = (".md", ".mdx", ".markdown", ".mdc", ".txt", ".rst")
_CONTAINER = re.compile(rb"PK\x03\x04|PK\x05\x06|\x1f\x8b|BZh|\xfd7zXZ|\x28\xb5\x2f\xfd|%PDF|\xff\xfe|\xfe\xff")


def _may_name(listed: advisories.Advisories, content: bytes) -> bool:
    """The quick look of `scan_listed_addresses` at one file: whether it has to be read. A clean text is decoded once."""
    if _CONTAINER.match(content) or b"\0" in content:
        return True
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:  # a file with a byte order mark of UTF-16 as well
        return True
    return listed.may_name(text)


@forgets
def scan_listed_addresses(files: Mapping[str, bytes], listed: advisories.Advisories, *, root: str = "",
                          markdown_paths: Collection[str] = frozenset(), executable_paths: Collection[str] = frozenset(),
                          deadline: Deadline | None = None) -> list[tuple[advisories.Hit, Finding]]:
    """2.0.0: the hosts and addresses an advisory lists in the text files of a skill or in an instruction file: one `SW-ADV-001`
    for each advisory in each file, at the first line that names one. The files are read as `scan_skill_package` reads them, the
    members of archives and documents included and in every reading of each file; that is done only when a quick look finds a
    listed name, a container or content that is not clean UTF-8. Raises what `scan_skill_package` raises for files it does not
    read."""
    if not any(_may_name(listed, content) for content in files.values()):
        return []
    meter = None if deadline is None else Meter(deadline)
    units: Mapping[str, MemberUnit] = {}
    found: list[tuple[advisories.Hit, Finding]] = []
    try:
        package = Package.build(files, root=root, markdown_paths=markdown_paths, executable_paths=executable_paths, meter=meter)
        units = package.member_units
        second = package.second_view()  # the other reading of a file that starts with a wide byte order mark
        seen: set[tuple[str, str]] = set()
        read = [(unit, REPAIRED_NOTES["utf-16"] if unit.path in package.unmarked else None) for unit in package.text_files]
        read += [(unit, None) for unit in (second.text_files if second is not None else ())]
        read += [(unit, REPAIRED_NOTES[view.kind]) for view in package.repaired_views() for unit in view.text_files
                 if unit.path in view.own_paths]
        for unit, note in read:
            if meter is not None:
                meter.tick(len(unit.text), unit.path)
            bare = unit.path in markdown_paths or unit.path.lower().endswith(_PROSE) or unit.path in units
            for line, hit in listed.in_text(unit.lines, bare=bare):
                if (unit.path, hit.advisory.id) not in seen:
                    seen.add((unit.path, hit.advisory.id))
                    found.append((hit, split_member(_with_note(advisories.finding(hit, unit.path, line), note), units)))
    except (TimeLimit, ParserUnavailable) as exc:
        raise _outer_limit(exc, units) from None
    return found


def display_path(internal: str) -> str:
    """An internal path as people read it: the container, then each member, joined with ` > ` (spec 10.1, C47)."""
    return internal.replace(SEPARATOR, " > ")


def _displayed(evidence: str) -> str:
    """Verification r9: `display_path` of evidence, cut to `EVIDENCE_MAX` (each NUL character becomes ` > `, three characters)."""
    shown = display_path(evidence)
    return shown if len(shown) <= EVIDENCE_MAX else shown[:EVIDENCE_MAX - 3] + "..."


def split_member(finding: Finding, units: Mapping[str, MemberUnit]) -> Finding:
    """Spec 10.1: a finding at an internal path moved to its container: `path` the container, `line` None, `member` the
    member as stored (or the document part), `member_line` the line the rule found; the evidence of a document text unit opens
    with the paragraph it read. A mark of the reviewed-line list never stays on a member finding (spec 24.3). Every other
    finding is returned as it is, but evidence that quotes an internal path quotes it as people read it."""
    unit = units.get(finding.location.path)
    if unit is None:
        if SEPARATOR in finding.evidence:
            return dataclasses.replace(finding, evidence=_displayed(finding.evidence))
        return finding
    line = finding.location.line
    evidence = _displayed(finding.evidence)
    if unit.text and line is not None:
        within, _stroke, part = unit.member.rpartition("/")
        text = f"the text of {unit.member}"
        if part in (pdf_hidden.CERTAIN, pdf_hidden.LIKELY, pdf_hidden.SHOWN):
            text = f"the {part} of {within}" if within else f"its {part}"
        evidence = bounded_evidence(f"paragraph {line} of {text}: {evidence}")
    location = Location(unit.container, None, unit.member, line)
    return dataclasses.replace(finding, location=location, evidence=evidence, reviewed=None)


def _outer_limit(error: TimeLimit | ParserUnavailable, units: Mapping[str, MemberUnit]) -> TimeLimit | ParserUnavailable:
    """A `TimeLimit` reached inside a member names the container and the member (spec 10.1, C46); any other is unchanged. So does
    a `ParserUnavailable` (review r0:F10): its `path` is the container, never the internal path with its NUL separators."""
    path = error.path
    if path is None or SEPARATOR not in path:
        return error
    unit = units.get(path)
    container, _, rest = path.partition(SEPARATOR)
    member = unit.member if unit is not None else rest.replace(SEPARATOR, "/").removesuffix("/text")
    outer_path = unit.container if unit is not None else container
    if isinstance(error, ParserUnavailable):
        outer = ParserUnavailable(error.grammar, outer_path, error.cause)
        outer.args = (f"the {error.grammar} grammar could not be loaded (needed to read {outer_path} (member {member})): "
                      f"{error.cause}",)
    else:
        outer = TimeLimit(outer_path, error.stage)
        outer.args = (f"the time limit was reached while {error.stage} {outer.path} (member {member})",)
    outer.member = member  # type: ignore[attr-defined]
    return outer


def scan_agent_config(documents: Sequence[ConfigDocument], rules: RuleSet, *, max_findings: int = 500,
                      max_per_rule: int = 100, model_hosts: Sequence[str] = (), user: bool = False,
                      package_sources: Sequence[str] = ()) -> ConfigScanResult:
    """Every `config` rule over the documents that parsed (no error) or were truncated (their kept entries are
    judged; spec 5.2); a document with any other error is not judged and the caller reports it. 2.0.0: `model_hosts` are the host
    names SW-CFG-016 accepts for the model's traffic (at most 100; an entry that is no host name is a ValueError), and `user` says
    that the documents are the ones of a user's own machine, whose own settings SW-CFG-016 and SW-CFG-017 show at low.
    2.4.0: `package_sources` are the organisation's own registries, as `scan_skill_package` takes them (SW-CFG-020)."""
    if len(model_hosts) > MAX_HOSTS:
        raise ValueError(f"model_hosts: at most {MAX_HOSTS} entries, not {len(model_hosts)}")
    for entry in model_hosts:
        if (problem := host_problem(entry)) is not None:
            raise ValueError(f"model_hosts: {problem}")
    if len(package_sources) > MAX_SOURCES:
        raise ValueError(f"package_sources: at most {MAX_SOURCES} entries, not {len(package_sources)}")
    for entry in package_sources:
        if (problem := valid_source(entry)) is not None:
            raise ValueError(f"package_sources: {problem}")
    judged = AgentConfig((doc for doc in documents if doc.error in (None, "truncated")), model_hosts=model_hosts, user=user,
                         package_sources=package_sources)
    retained, truncated = run_rules(rules.ordered_for_scan("config"), judged, max_findings=max_findings,
                                    max_per_rule=max_per_rule)
    return ConfigScanResult(findings=tuple(retained), truncated=truncated,
                            documents=tuple(doc.path for doc in judged.documents), rules_version=RULES_VERSION,
                            scanner_version=__version__)


DEPENDENCY_MAX_FINDINGS = 500  # engine 1.31.0 spec 7: the output cap of SW-DEP findings, both rules together


def evaluate_dependencies(dependencies: Sequence[Dependency], records: Mapping[tuple[str, str], Sequence[OsvRecord]],
                          rules: RuleSet, *, lookup: str, confirmed: Collection[tuple[str, str, str, str]] | None = None,
                          max_findings: int = DEPENDENCY_MAX_FINDINGS) -> DependencyScanResult:
    """Every `dependency` rule over `dependencies` (engine 1.31.0 spec 5.9). `records` maps `(ecosystem, normalised name)` to the
    candidate records of that package. Without `confirmed` (the offline database, the hosted service's own data) a dependency
    with a version is matched by `osv.affects`; with `confirmed`, the `(ecosystem, normalised name, version, id)` OSV.dev
    answered (the online lookup), a dependency with a version matches exactly those ids, and `osv.affects` only supplies the
    fixed version; an answered id whose record is not in `records` (its fetch failed) still gives a finding, rated medium
    `unread` (spec 5.7). A dependency without a version is matched by `osv.affects_every_version` in both modes. One finding per
    file, server, package, version and group of aliases; at most `max_findings` in all, SW-DEP-002 first, each rule's worst first.
    `lookup` (`osv.dev`, `offline` or `spellwarden`) is copied into each advisory."""
    answered: dict[tuple[str, str, str], set[str]] = {}
    for ecosystem, name, version, identifier in confirmed or ():
        answered.setdefault((ecosystem, name, version), set()).add(identifier)
    unique: dict[tuple[str, str, str, str | None, str | None], Dependency] = {}
    for dependency in dependencies:  # one per server too (review osv m4): two servers of a file are two findings
        unique.setdefault((dependency.path, dependency.ecosystem, osv_normalise(dependency.ecosystem, dependency.name),
                           dependency.version, dependency.server), dependency)
    groups: list[Group] = []
    unread: set[str] = set()
    for (_path, ecosystem, name, version, _server), dependency in unique.items():
        candidates = [record for record in records.get((ecosystem, name), ()) if not record.withdrawn]
        ids: list[str] = []
        read: list[OsvRecord] = []
        fixed: dict[str, str | None] = {}
        if version is None:
            for record in candidates:
                if affects_every_version(record, dependency):
                    ids.append(record.id)
                    read.append(record)
        elif confirmed is None:
            for record in candidates:
                match = affects(record, dependency)
                if match is not None:
                    ids.append(record.id)
                    read.append(record)
                    fixed[record.id] = match.fixed
                elif osv_unusable(record, dependency):
                    unread.add(record.id)  # review osv m7: not evaluated, never a silent no
        else:
            by_id = {record.id: record for record in records.get((ecosystem, name), ())}
            for identifier in sorted(answered.get((ecosystem, name, version), ())):
                record = by_id.get(identifier)
                if record is not None and record.withdrawn:
                    continue
                ids.append(identifier)
                if record is not None:
                    read.append(record)
                    match = affects(record, dependency)
                    fixed[identifier] = match.fixed if match is not None else None
        if ids:
            groups.extend(groups_of(dependency, ids, read, fixed))
    subject = DependencySubject(tuple(groups), lookup)
    retained, truncated = run_rules(rules.ordered_for_scan("dependency"), subject, max_findings=max_findings,
                                    max_per_rule=max_findings)
    return DependencyScanResult(findings=tuple(retained), truncated=truncated, rules_version=RULES_VERSION,
                                scanner_version=__version__, unread=tuple(sorted(unread)))


def evaluate_packages(named: Sequence[Dependency], inspected: Sequence[tuple[Dependency, Judged]], rules: RuleSet, *,
                      max_findings: int = DEPENDENCY_MAX_FINDINGS) -> DependencyScanResult:
    """2.0.0: the `dependency` rules that need no record: over the names of `named` (SW-DEP-003) and over what `inside.judge` saw
    in the code of `inspected` (SW-DEP-004)."""
    subject = DependencySubject((), "", tuple(named), tuple(inspected))
    retained, truncated = run_rules(rules.ordered_for_scan("dependency"), subject, max_findings=max_findings,
                                    max_per_rule=max_findings)
    return DependencyScanResult(findings=tuple(retained), truncated=truncated, rules_version=RULES_VERSION,
                                scanner_version=__version__)


A2A_MAX_FINDINGS = 500
A2A_MAX_PER_RULE = 20  # below the default of 100 for skills and probes: a card with a hundred skills must not drown the report


def evaluate_agent_card(document: AgentCardDocument, rules: RuleSet, *, origin: CardOrigin,
                        signatures: Sequence[SignatureOutcome], location_path: str, baseline: CardParts | None = None,
                        pinned: bool = False) -> A2aScanResult:
    """Every `a2a` rule over one card in `rules.ordered_for_scan("a2a")` order, then the status fields and the migration
    checklist (O4 spec 5.2, 5.8). `signatures` are the outcomes the command recorded, one per entry of the card's `signatures`
    (the engine never verifies); `location_path` is where findings point: the card's own path for a repository card, the
    settings file for a remote one. A document that could not be read has only SW-A2A-018 (for a well-known or listed card)
    and the status `invalid`.

    1.47.0: `baseline` is the approved card's parts (`a2a_cardhash.card_parts`); each part of this card that differs from it is
    one SW-A2A-024, high when `pinned` says the caller relies on the agent, else medium. The scanner passes no baseline: then
    the rule never fires and `pinned` changes nothing. The finding moves neither the checklist nor the status."""
    # Here, not at the top: `rules.a2a` imports `rules.mcp`, which imports `probe`, which imports `run_rules` from this module.
    from spellwarden_scan.rules.a2a import CardSubject, signature_status_of

    outcomes = tuple(signatures)
    subject = CardSubject(document, origin, outcomes, location_path, baseline, pinned)
    retained, truncated = run_rules(rules.ordered_for_scan("a2a"), subject, max_findings=A2A_MAX_FINDINGS,
                                    max_per_rule=A2A_MAX_PER_RULE)
    findings = tuple(retained)
    root = document.root
    signed = root is not None and isinstance(root.get("signatures"), list) and bool(root["signatures"])
    checklist = a2a_checklist(document, findings)
    fired = {finding.rule_id for finding in findings}
    if document.card_format == "unknown":
        status = "invalid"
    elif (document.card_format == "1.0" and not fired & {"SW-A2A-001", "SW-A2A-002", "SW-A2A-003", "SW-A2A-005"}
          and [item.key for item in checklist] == ["rescan"]):
        status = "ready"
    else:
        status = "to_migrate"
    return A2aScanResult(
        findings=findings, truncated=truncated, card_format=document.card_format, protocol_versions=document.protocol_versions,
        migration_status=status, signature_status=signature_status_of(outcomes, signed=signed), signatures=outcomes,
        checklist=checklist, document_truncated=document.truncated)
