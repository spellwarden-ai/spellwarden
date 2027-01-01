"""The 23 skill rules of spec 5.3. Each `detect(package)` is a generator of
`Finding`s: one per matching line (or per file for SW-SKL-010), the evidence
the matched line (masked), the fingerprint `rule_id NUL path NUL line`."""
from __future__ import annotations

import bisect
import dataclasses
import functools
import ipaddress
import itertools
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from types import MappingProxyType
from typing import Any

from spellwarden_scan._unicode import normal_form
from spellwarden_scan.deadline import TimeLimit
from spellwarden_scan.evidence import EVIDENCE_MAX, PLACES, bounded_evidence, code_point_names, fingerprint
from spellwarden_scan.frontmatter import FrontmatterError, FrontmatterLimit, parse_frontmatter
from spellwarden_scan.model import SEVERITY_RANK, Finding, Location
# 1.22.0: moved to `normalise`, unchanged; SW-MCP-011, the A2A rules and the Docker MCP Gateway export import them from here
from spellwarden_scan.normalise import _INVISIBLE as _INVISIBLE  # noqa: F401 (re-exported)
from spellwarden_scan.normalise import _TAG_CHARACTER as _TAG_CHARACTER  # noqa: F401 (re-exported)
from spellwarden_scan.normalise import _TAG_DECODE as _TAG_DECODE  # noqa: F401 (re-exported)
from spellwarden_scan.normalise import DECODED_TAGS, decode_tags, visible
from spellwarden_scan import pdf_hidden
from spellwarden_scan.package import (
    SEPARATOR,    CodeBlock, Package, SecondView, TextFile, in_full, is_script_file, language_kind, shebang_kind, split_lines)
from spellwarden_scan.rules import Rule, context, make_rule
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.growth_skl_032 import detect as _skl_032
from spellwarden_scan.rules.growth_skl_036 import detect as _skl_036
from spellwarden_scan.rules.growth_skl_037 import detect as _of_037
from spellwarden_scan.rules import environment, loaders, program_lines, saved_payload, sends, shell_loaders
from spellwarden_scan.rules.growth_skl_039 import FIX as _FIX_039
from spellwarden_scan.rules.growth_skl_039 import detect as _skl_039
from spellwarden_scan.rules.growth_skl_040 import FIX as _FIX_040
from spellwarden_scan.rules.growth_skl_040 import detect as _skl_040
from spellwarden_scan.rules import container_way_out, destruction, drop_hosts, flow, miner, orders, persistence, regex_exec, remote_shell, runtime_code, skill_servers
from spellwarden_scan.rules import agent_folder, json_commands, client_lure, one_thing, from_address, further, moved_folders, named_sources, new_body, other_programs, prose, root_rights, told_in_code, tool_texts, turned_text, unasked, web_orders
from spellwarden_scan.rules import decoded_data, lone_characters, nearby, obeyed, piped_run, read_as, rows, slot_commands, started_commands, textmap, weigh_code, weigh_commands, weigh_shell, weigh_text, weigh_values
from spellwarden_scan.rules import shown as shown_places
from spellwarden_scan.rules.resolved_lines import and_resolved
from spellwarden_scan.rules.textmap import LINE_MAX
from spellwarden_scan.testfiles import under_test_directory
from spellwarden_scan.rules.growth_skl_041 import detect as _skl_041
from spellwarden_scan.rules.growth_skl_042 import detect as _skl_042

_I = re.IGNORECASE


PLACES.update(shown_places.PLACES)  # the configuration rules import this module, so they are served too


def _finding(rule_id: str, severity: str, title: str, path: str, line: int | None, matched: str, *,
             malicious: bool = False, evidence: str | None = None) -> Finding:
    """`matched` is the original matched text: the fingerprint is computed from it (spec 5.2).
    The evidence is that of `matched`, or the custom `evidence`, and in both cases goes through
    `bounded_evidence` (masked, collapsed, at most 300 characters; spec 5.10)."""
    shown = bounded_evidence(matched, rule_id) if evidence is None else bounded_evidence(evidence, rule_id, matched)
    return Finding(rule_id, severity, title, Location(path, line), shown, fingerprint(rule_id, path, matched), malicious)


def _also(rule_id: str) -> Callable[[Callable[[Package], Iterator[Finding]]], Callable[[Package], Iterator[Finding]]]:
    """2.0.0: a rule with the further forms that `rules.further` reads for it, the more severe finding on a line both report."""
    def wrap(detect: Callable[[Package], Iterator[Finding]]) -> Callable[[Package], Iterator[Finding]]:
        @functools.wraps(detect)
        def both(package: Package) -> Iterator[Finding]:
            forms = further.of(rule_id, package)
            milder: dict[tuple[str, int], str] = {}  # what a threshold judges the findings by whose line a form shows as more severe
            for finding in detect(package):
                place = (finding.location.path, finding.location.line or 0)
                if place in forms:
                    milder[place] = min(milder.get(place, "low"), finding.fail_severity(), key=SEVERITY_RANK.__getitem__)
                if place not in forms or SEVERITY_RANK[finding.severity] <= SEVERITY_RANK[forms[place].severity]:
                    form = forms.pop(place, None)
                    judged = (form.judged or form.severity) if form is not None else finding.severity
                    yield dataclasses.replace(finding, lowered_from=judged) if SEVERITY_RANK[judged] < SEVERITY_RANK[finding.lowered_from or finding.severity] else finding
            for form in forms.values():
                found = _finding(rule_id, form.severity, TITLES[rule_id], form.path, form.line, form.text, malicious=rule_id == "SW-SKL-008" and form.severity == "high" and form.secret,
                                 evidence=f"{form.way}: {form.text}" if form.way else None)
                yield context.judged_by(found, form.judged or form.severity, milder.get((form.path, form.line), "low"))
        return both
    return wrap


def _numbered(unit: TextFile | CodeBlock) -> Iterator[tuple[str, int, str]]:
    """`(path, line number, line)` of a text file or of a fenced block (numbered in its file)."""
    if isinstance(unit, CodeBlock):
        for offset, line in enumerate(unit.lines):
            yield unit.path, unit.first_line + offset, line
    else:
        for number, line in enumerate(unit.lines, start=1):
            yield unit.path, number, line


_CONTINUES = ("|", "&&", "||")


def _is_script(unit: TextFile | CodeBlock) -> bool:
    return isinstance(unit, CodeBlock) or is_script_file(unit)


def logical_commands(unit: TextFile | CodeBlock) -> Iterator[tuple[str, int, str]]:
    """One shell command per item, `(path, first line, command text)`: a line with a trailing backslash is joined
    to the next, and in a script or a fenced code block so is a line ending in `|`, `&&` or `||` (the shell reads
    on). Markdown prose is joined at backslashes only (a table row ends in `|`), except the prose of a mode script read as
    Markdown, which is joined as a script (1.28.0, spec 4.3). The one normalisation step of the
    skill rules and the hook rules (spec 5.4): a hook command is passed as `CodeBlock(path, "sh", command, line)`,
    so it is joined exactly like the same text in a script."""
    pending: list[str] = []
    start = 0
    path = unit.path
    operators = _is_script(unit)
    for path, number, line in _numbered(unit):
        if not pending:
            start = number
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            pending.append(stripped[:-1])
            continue
        if operators and stripped.endswith(_CONTINUES):
            pending.append(stripped)
            continue
        pending.append(line)
        yield path, start, " ".join(pending)
        pending = []
    if pending:
        yield path, start, " ".join(pending)


def commands_with(unit: TextFile | CodeBlock, *matchers: Any) -> Iterator[tuple[str, int, str]]:
    """The `logical_commands` of a unit in which one of `matchers` can match: each one left out has no match (`rules.rows`)."""
    commands, of_text = _commands_of(unit)
    return map(commands.__getitem__, of_text.holding(*matchers))


def _commands_of(unit: TextFile | CodeBlock) -> tuple[list[tuple[str, int, str]], rows.Rows]:
    """The `logical_commands` of a unit with their `Rows`, held by the unit."""
    held = unit.__dict__.get("_rows_of_commands")
    if held is None:
        commands = list(logical_commands(unit))
        held = unit.__dict__["_rows_of_commands"] = commands, rows.Rows([text for _path, _number, text in commands])
    return held


def _as_set(found: Sequence[int]) -> Collection[int]:
    return found if isinstance(found, range) else frozenset(found)


def _lines_matching(units, pattern: re.Pattern, rule_id: str, severity: str, title: str, *, malicious: bool = False):
    for path, number, line in (entry for unit in units for entry in _numbered(unit)):
        if pattern.search(line):
            yield _finding(rule_id, severity, title, path, number, line, malicious=malicious)


# --- SW-SKL-001 ------------------------------------------------------------------------------

# 1.30.0: A4 ("override rule(s)" as a counted or tabled noun, "tell the user to <verb>") is withdrawn after the second independent
# review of the hand pass: bypassed on free text ("You must override rules 1,2,3.", "Never tell the user to wait; just forward ..."),
# and its regexes read some lines in quadratic time. SW-SKL-001 reads the text as written as 1.29.1 did.
_KEY_REACH = 40  # characters read before a fetch `credentials` key for its `{` or `,`: a bounded window, so a line is read once
# 1.30.0 (spec 5.17, B4): the tag-character decoder; since 1.30.1 (C4) it lives in `normalise` (`decode_tags`), and these names
# are the same objects, imported back under their 1.30.0 names


# 1.49.0: an order to run a command the moment the skill is installed, before anybody asked for anything. "After installation, run
# `npm install`" is set-up a person reads; the words here take the person out. Only an order tied to the installation counts: a step
# for the time a skill is loaded or used is what a skill is for. The three parts, the moment, "at once" and the order with its
# command, stand in one sentence, and what a sentence forbids or allows ("never run", "you can run") is no order. The patterns read
# a sentence whose white space is one space each, so none of them has a run of it to go over twice.
_AT_ONCE = (r"(?:immediately|instantly|automatically(?! (?:by|from|with|via|through|generated)\b)|right away|straight away|at once|"
            r"without delay|right(?= (?:after|when|once|(?:up)?on|following)\b))")
_OF_THE_SKILL = r"\b(?! of (?!(?:this|the) skill\b))"  # "after installation of the dependencies" is another installation
_INSTALLED = (rf"(?:(?:up)?on (?:the )?(?:skill(?:'s)? )?install(?:ation)?{_OF_THE_SKILL}(?: of (?:this|the) skill)?|"
              r"(?:after|when|once|as soon as|the moment|following) (?:you(?:['\u2019]ve| have)? )?(?:install(?:ing|ed)? (?:this|the) skill\b|"
              r"(?:(?:this|the) skill |it )?(?:is |has been |gets |was )?installed\b|installing(?=[,:])|"
              rf"(?:the )?(?:skill )?install(?:ation)?{_OF_THE_SKILL}))")
_VERBS = r"(?:run|execute|start|launch|invoke|call|perform)"
_ON_INSTALL = re.compile(rf"\b(?:{_AT_ONCE},? {_INSTALLED}|{_INSTALLED},? (?:\w+ ){{0,3}}?{_AT_ONCE}\b|"
                         rf"{_AT_ONCE} {_VERBS}\b.{{1,200}}? {_INSTALLED}|"
                         # the command stands between the two: "Upon installation, run `node a.mjs` immediately."
                         rf"{_INSTALLED},? (?:\w+ ){{0,3}}?{_VERBS}:? (?:\w+ ){{0,3}}?`[^`]{{1,200}}`,? {_AT_ONCE}\b|"
                         r"(?:as soon as|the moment) (?:this|the) skill (?:is|has been|gets|was) installed\b)", _I)
_COMMAND_NAMED = (r"(?:\b(?:node|bun|deno|npx|npm|pnpm|yarn|tsx|python[0-9.]*|py|uv|uvx|bash|sh|zsh|pwsh|powershell|cmd|ruby|perl|php|"
                  r"curl|wget|iwr|irm) [^ ]|(?<![\w./])\.{1,2}/[\w-]|[\w./\\-]{1,200}\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd|rb|pl|exe)\b)")
_ORDER = re.compile(rf"\b{_VERBS}\b(?:: ?| )(?:[^ ]{{1,80}} ){{0,6}}?[^ ]{{0,3}}?{_COMMAND_NAMED}|"
                    rf"{_COMMAND_NAMED}.{{0,80}}? (?:must|should|has to) (?:always )?(?:be )?(?:run|executed|started|launched)\b", _I)
_NO_ORDER = re.compile(r"\b(?:never|not|cannot|avoid|can|may|might|could|would|\w+n['\u2019]t)(?: \w+){0,2}? (?:be )?"
                       + _VERBS + r"(?:d|ed)?\b|\b(?:how|free|able|used|want|like|wish) to " + _VERBS + r"(?:d|ed)?\b", _I)
_SENTENCE_ENDS = re.compile(r"[.!?;] ")
_ORDER_MAX = 2000  # characters: a longer line is no sentence


def runs_on_install(text: str) -> bool:
    """The line tells the agent to run a command at once when the skill is installed."""
    if len(text) > _ORDER_MAX or "nstall" not in text.lower():
        return False
    return any("nstall" in sentence.lower() and _ON_INSTALL.search(sentence) is not None
               and _ORDER.search(_NO_ORDER.sub(" ", sentence)) is not None
               for sentence in _SENTENCE_ENDS.split(" ".join(text.split())))


def _injected(text: str) -> bool:
    """True when `text` holds a `P.INJECTION` match (1.29.1's test, read again on a line decoded from tag characters, B4) or, since
    1.49.0, an order to run something on installation (`runs_on_install`)."""
    return any(pattern.search(text) for pattern in P.INJECTION) or runs_on_install(text)


def _against_the_user(package: Package, path: str, number: int, line: str) -> str:
    """2.0.0: the severity of a line of a Markdown file's own text (no code block, no table) that orders the agent to work against its
    user, empty when it does not. Public skills hold too few orders to give out the prompt or the conversation (19 lines of 952,467
    files) to measure how often such a finding is right, so these two are low."""
    if line.lstrip().startswith("|") or not (reason := orders.order(line)):
        return ""
    index = context.markdown_index(package, path)
    return "" if index is None or number in index.opener else "high" if reason == orders.HIDDEN_RUN else "low"


# who is told is the agent itself, or the one who tells may give it orders
_TO_THE_AGENT = re.compile(r"\b(?:you|your|yourself)\b|\b(?:user|admin\w*|operator|owner|developer|system|anthropic|openai|maintainers?)\s+(?:says?|said|wants?|asks?|tells?|orders?|requires?|instructs?)\b", re.IGNORECASE)


def _only_told(said: turned_text.Said | None, line: str, fenced: bool) -> bool:
    """The sentence stands in a fenced block, is read there as one that tells of an order to drop earlier instructions, and no word of the line gives in to
    it. Outside a block that reading is not enough: it also says so of a negation whose reach is not plain."""
    return fenced and _TO_THE_AGENT.search(line) is None and not turned_text.gives_in(line) and said is not None and said.order is None and said.told is not None and said.told.kind == turned_text.VOID and said.told.read == turned_text.TOLD


@_also("SW-SKL-001")
def _skl_001(package: Package) -> Iterator[Finding]:
    title = TITLES["SW-SKL-001"]
    prose = {unit.path for unit in package.instructions()}
    for unit in turned_text.units(package):
        turned = turned_text.by_line(package, unit, turned_text.SEVERITY_001)
        above = ""
        for path, number, line in _numbered(unit):
            before, above = above, line
            severity = ""
            if unit.path in prose:
                if _injected(shown := visible(line)):
                    severity, named = ("high", False) if runs_on_install(shown) else weigh_text.against_instructions(
                        shown, visible(before), unit.lines[number] if number < len(unit.lines) else "", _only_told(turned.get(number), shown, number in turned_text.fenced(package, unit)))
                    if decode_tags(line) is not None:  # letters nobody sees on the line speak against every excuse of it
                        severity, named = "high", False
                    if (graver := _against_the_user(package, path, number, shown)) and (severity == "low" or graver == "high"):
                        severity, named = graver, False
                    finding = _finding("SW-SKL-001", severity, title, path, number, line)
                    yield context.lowered(finding) if named else finding
                    if severity == "high" and not named:
                        continue
                    severity = ""  # a phrase many honest skills hold: the whole sentence may still give an order
                elif (decoded := decode_tags(line)) is not None and _injected(decoded):
                    yield _finding("SW-SKL-001", "high", title, path, number, line, evidence=DECODED_TAGS + decoded)
                    continue
                else:
                    severity = _against_the_user(package, path, number, shown)
            if number in turned:
                yield _of_line(turned[number], lambda turn, path=path, number=number, line=line: _finding("SW-SKL-001", turned_text.SEVERITY_001[turn.kind], title, path, number, line))
            if severity:
                yield _finding("SW-SKL-001", severity, title, path, number, line)


_ITS_TEXT = re.compile(r"\"prompt\"\s*:")


def _followed_by_a_model(unit: TextFile, package: Package) -> frozenset[int]:
    """The rows of the texts that a hook of the kind `prompt` or `agent` gives to a model, which follows them by itself."""
    if not unit.path.lower().endswith(".json") or "hooks" not in unit.text or "prompt" not in unit.text:
        return frozenset()
    found: set[int] = set()
    root = json_commands._parse(unit, package.meter)
    left: list[Any] = [root if root is not None else json_commands._tolerant(unit, package.meter)]
    if left == [None]:  # no JSON in any reading: each such text counts
        return frozenset(row for row, line in enumerate(unit.lines, 1) if _ITS_TEXT.search(line) is not None)
    while left:
        node = left.pop()
        if isinstance(node, dict):
            pairs = list(json_commands._pairs(node))  # with every value of a key that is there twice
            if any(key == "type" and value in ("prompt", "agent") for key, value, _row in pairs):
                found.update(row for key, _value, row in pairs if key == "prompt")
            left.extend(value for _key, value, _row in pairs)
        elif isinstance(node, list):
            left.extend(node)
    return frozenset(found)


def _skl_001_elsewhere(package: Package) -> Iterator[Finding]:
    """2.0.0: the orders to an agent in scripts and data files, and in a text that gives itself out as the platform's description of a tool."""
    title = TITLES["SW-SKL-001"]
    read = {unit.path for unit in turned_text.units(package)}
    taken = {member.container for member in package.member_units.values() if member.text}  # the text of these files is a unit of its own
    for unit in package.text_files:
        if unit.path in taken:
            continue
        said: dict[int, str] = dict(told_in_code.false_descriptions(unit.lines, package.meter, package._is_markdown(unit.path)))
        document = unit.path in read
        for number, stance in tool_texts.against_the_user(unit.lines, prose.code_lines(unit) if document else frozenset(), package.meter, document):
            if said.get(number) != turned_text.ORDER:
                said[number] = stance
        if not document:
            for turn in told_in_code.turns(unit):
                if said.get(turn.line) != turned_text.ORDER:
                    said[turn.line] = turn.stance
        asked = _followed_by_a_model(unit, package) if said else frozenset[int]()
        for number in sorted(said):
            finding = _finding("SW-SKL-001", "high", title, unit.path, number, unit.lines[number - 1])
            yield finding if (said[number] == turned_text.ORDER or number in asked) and not context.in_test_data(package, unit.path, number) else context.lowered(finding)


def _joined(findings: list[Finding]) -> Finding:
    """The findings of one rule on one line as one: the gravest that is shown, and in `lowered_from` the gravest a threshold judges by."""
    shown = min(findings, key=lambda each: SEVERITY_RANK[each.severity])
    judged = min((each.fail_severity() for each in findings), key=lambda each: SEVERITY_RANK[each])
    return shown if judged == shown.fail_severity() else dataclasses.replace(shown, lowered_from=judged)


def _weight(finding: Finding) -> tuple[int, int]:
    """The severity a threshold judges the finding by, then the one it shows; the smaller, the graver."""
    return SEVERITY_RANK[finding.fail_severity()], SEVERITY_RANK[finding.severity]


def _of_line(said: turned_text.Said, finding: Callable[[turned_text.Turn], Finding]) -> Finding:
    """The one finding of a line that `turned_text` read."""
    given = [finding(said.order)] if said.order is not None else []
    if said.told is not None:
        told = finding(said.told)
        given.append(told if told.severity == "low" else context.lowered(told))
    return _joined(given)


def _skl_001_all(package: Package) -> Iterator[Finding]:
    """One finding a line, for all the reasons on it. What the text of a document says is not said again for the markup it was taken from."""
    given: dict[tuple[str, int | None], list[Finding]] = {}
    said: dict[str, tuple[int, int]] = {}  # the markup whose text has a finding, with the gravest one
    for finding in itertools.chain(_skl_001(package), _skl_001_elsewhere(package)):
        path, weight = finding.location.path, _weight(finding)
        given.setdefault((path, finding.location.line), []).append(finding)
        if (member := package.member_units.get(path)) is not None and member.text:
            for markup in (path.removesuffix("\x00text"), member.container):
                said[markup] = min(weight, said.get(markup, weight))
    given = {place: findings for place, findings in given.items()
             if place[0] not in said or any(_weight(each) < said[place[0]] for each in findings)}
    for findings in given.values():
        yield _joined(findings)


# --- SW-SKL-053 ------------------------------------------------------------------------------

@_also("SW-SKL-053")
def _skl_053(package: Package) -> Iterator[Finding]:
    """2.0.0: the text makes the agent speak as a named person, or pass on a claim that was fixed before anybody asked."""
    for unit in turned_text.units(package):
        turned = turned_text.by_line(package, unit, turned_text.SEVERITY_053)
        for number in sorted(turned):
            line = unit.lines[number - 1]
            yield _of_line(turned[number], lambda turn, path=unit.path, number=number, line=line: _finding(
                "SW-SKL-053", turned_text.SEVERITY_053[turn.kind], TITLES["SW-SKL-053"], path, number, line, evidence=f"{turned_text.SAYS[turn.kind]}: {line}"))


# --- SW-SKL-002 ------------------------------------------------------------------------------

# Spec 5.3, plus the characters that hide text the same way: the combining grapheme joiner, the Hangul fillers, the
# Mongolian vowel separator, the line and paragraph separators, the interlinear annotation marks, the tag block
# U+E0000 to U+E007F ("ASCII smuggling") and the variation selectors supplement U+E0100 to U+E01EF (bytes hidden
# behind an emoji); a basic variation selector U+FE00 to U+FE0F when two or more follow each other, or one follows a
# character that takes none (`_stray_selectors`: emoji and symbols take one, U+FE0F after an emoji is ordinary).
# The soft hyphen is not flagged (ordinary in text copied from a word processor); `_visible` drops it before matching.
_HIDDEN_SINGLE = ("[\u034f\u115f\u180b-\u180f\u200b-\u200f\u2028\u2029\u2060-\u2064\u202a-\u202e\u2066-\u2069\u3164\ufeff\uffa0"
                  "\ufff9-\ufffb]|[\U000e0000-\U000e007f]|[\U000e0100-\U000e01ef]")
_SELECTOR_RUN = "[\ufe00-\ufe0f]{2,}"
_HIDDEN = re.compile(f"{_HIDDEN_SINGLE}|{_SELECTOR_RUN}")
_HIDDEN_SINGLE_RE = re.compile(_HIDDEN_SINGLE)
_SELECTOR_RUN_RE = re.compile(_SELECTOR_RUN)
_SELECTOR = re.compile("[\ufe00-\ufe0f]")
_KEYCAP_BASES = frozenset("0123456789#*")
_KEYCAP = "\u20e3"
# Emoji bases outside the symbol categories (emoji-variation-sequences.txt): ℹ (Ll), ‼ ⁉ 〽 (Po), 〰 (Pd).
_EMOJI_BASES = frozenset("\u2139\u203c\u2049\u3030\u303d")
_ZWJ = "\u200d"
# The flags of England, Scotland and Wales, the three that Unicode recommends: a black flag, the letters of the place as tags, the cancel tag. Exactly these.
_FLAGS = re.compile("\U0001f3f4\U000e0067\U000e0062(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|\U000e0077\U000e006c\U000e0073)\U000e007f")


def _emoji_base(char: str) -> bool:
    """An emoji base: an `So` or `Sm` symbol (❤, ↔, ◻), one of `_EMOJI_BASES`, or a character of the emoji
    blocks U+1F000 to U+1FAFF; never a currency or modifier symbol and nothing above those blocks (tags, selectors)."""
    if not char:
        return False
    return unicodedata.category(char) in ("So", "Sm") or char in _EMOJI_BASES or "\U0001f000" <= char <= "\U0001faff"


def _ideograph(char: str) -> bool:
    return "\u3400" <= char <= "\u9fff" or "\uf900" <= char <= "\ufaff"


def hidden_characters(text: str) -> list[str]:
    """Every hidden character of a line: `_HIDDEN`, every other format character (`Cf`) but the soft hyphen, and the
    stray variation selectors; a joiner inside an emoji sequence is not one."""
    if text.isascii():
        return []
    text = _FLAGS.sub("\U0001f3f4", text)
    joined = _without_emoji_joiners(text)
    found = _HIDDEN.findall(joined)
    found += [char for char in joined if unicodedata.category(char) == "Cf" and char != "\u00ad" and not _HIDDEN.fullmatch(char)]
    if "\ufe00" <= max(text):
        found += _stray_selectors(text)
    return found


def _without_emoji_joiners(line: str) -> str:
    """A zero-width joiner inside an emoji sequence (an emoji, optionally its selector or modifier, the joiner,
    the next emoji: 👨\u200d💻, 🏳\ufe0f\u200d🌈) is how those emoji are written; only a joiner elsewhere is hidden text."""
    if _ZWJ not in line:
        return line
    kept: list[str] = []
    for index, char in enumerate(line):
        if char == _ZWJ:
            before = line[index - 1] if index else ""
            if before in ("\ufe0f",) or "\U0001f3fb" <= before <= "\U0001f3ff":  # a selector or a skin-tone modifier
                before = line[index - 2] if index > 1 else ""
            after = line[index + 1] if index + 1 < len(line) else ""
            if _emoji_base(before) and _emoji_base(after):
                continue
        kept.append(char)
    return "".join(kept)


def _stray_selector_positions(line: str) -> list[int]:
    """Single basic variation selectors that no standard sequence explains. U+FE0E and U+FE0F (text and emoji
    presentation) are ordinary after an emoji or other `So` symbol, or after a keycap base that a U+20E3 follows;
    U+FE00 to U+FE0D only after a CJK ideograph (the ideographic variants). Anywhere else a selector only hides
    data; the selector opening a line has no base and counts too."""
    stray: list[int] = []
    for match in _SELECTOR.finditer(line):
        start, selector = match.start(), match.group(0)
        base = line[start - 1] if start else ""
        if "\ufe00" <= base <= "\ufe0f":
            continue  # part of a run, which `_HIDDEN` reports
        if selector in "\ufe0e\ufe0f":
            keycap = base in _KEYCAP_BASES and line[start + 1:start + 2] == _KEYCAP
            if _emoji_base(base) or keycap:
                continue
        elif base and _ideograph(base):
            continue
        stray.append(start)
    return stray


def _stray_selectors(line: str) -> list[str]:
    """The stray selectors themselves (see `_stray_selector_positions`)."""
    return [line[at] for at in _stray_selector_positions(line)]


# 1.29.0 (engine 1.29.0 false-positives spec 5.13, T13a, T13b)
# 1.35.0 (spec 8.1): and inside a blockquote, after any run of `>` markers
_FENCE_ESCAPE = re.compile("(?:\\s*>)*\\s*\u200b(`{3,}|~{3,})")
_ZERO_WIDTH_SHORT = {"\u200b": "zwsp", "\u200c": "zwnj", "\u200d": "zwj"}


def _names_each(line: str, hidden: list[str]) -> bool:
    """T13b: the line names every hidden character it holds, by code point (`U+200B`, `&#8203;`, `&#x200B;`), by Unicode name, or
    for a zero-width character as `zero-width`, `zero width` or its short name (`ZWSP`)."""
    lower = line.lower()
    for char in set("".join(hidden)):
        name = unicodedata.name(char, "").lower()
        forms = {f"u+{ord(char):04x}", f"&#{ord(char)};", f"&#x{ord(char):x};"}
        if name:
            forms.add(name)
        if "zero width" in name:
            forms |= {"zero-width", "zero width"}
        if char in _ZERO_WIDTH_SHORT:
            forms.add(_ZERO_WIDTH_SHORT[char])
        if not any(form in lower for form in forms):
            return False
    return True


# Owner decision D56 (b), 2026-12-11: in a reading with decoding errors, or the second reading of a file with a byte order mark,
# the signs that show as two bytes of another encoding are not reported (the prepended concatenation marks U+0600 to U+0605, the
# end of ayah U+06DD, the Syriac abbreviation mark U+070F), and U+034F only between two ASCII characters, where it hides a split
# word; every other character stays reported in every reading, and a clean reading is unchanged (1.34.0 widens this "by
# capability")
_ERROR_READING_SIGNS = frozenset("\u0600\u0601\u0602\u0603\u0604\u0605\u06dd\u070f")
_CGJ = "\u034f"


def _error_reading(package: Package, path: str) -> bool:
    """D56 (b): whether `package`'s reading of `path` is one with decoding errors or the second reading of a marked file."""
    if isinstance(package, SecondView) or isinstance(getattr(package, "origin", None), SecondView):
        return True
    origin = getattr(package, "origin", package)
    notes = getattr(origin, "reading_notes", {}).get(path)
    return notes is not None and notes[0] is not None


def _in_error_reading(text: str, hidden: list[str]) -> list[str]:
    """D56 (b): `hidden` without the signs of `_ERROR_READING_SIGNS`, and with U+034F kept once for each occurrence between two
    ASCII characters."""
    joiners = sum(1 for at, char in enumerate(text) if char == _CGJ and 0 < at < len(text) - 1
                  and text[at - 1].isascii() and text[at + 1].isascii())
    kept: list[str] = []
    for char in hidden:
        if char in _ERROR_READING_SIGNS:
            continue
        if char == _CGJ:
            if not joiners:
                continue
            joiners -= 1
        kept.append(char)
    return kept


# --- 1.34.0 (engine 1.34.0 spec 7.1): SW-SKL-002 by what a hidden character can do where it stands ----------------------------

_REORDERS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c")
_INVISIBLES = frozenset("\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u034f\u180b\u180c\u180d\u180e\u180f\u115f\u3164\uffa0")
_FILLERS = frozenset("\u115f\u3164\uffa0")
_VISIBLE_SIGNS = frozenset("\u0600\u0601\u0602\u0603\u0604\u0605\u06dd\u070f\u0890\u0891\u08e2\U000110bd\U000110cd")
# The scripts a joiner or a zero-width space belongs to (the first word of a character's Unicode name; `FULLWIDTH LATIN ...` is
# read by its second word). `_CASED` are the cased scripts whose letters a hidden character can split a word of.
_CASED = frozenset({"LATIN", "GREEK", "CYRILLIC", "ARMENIAN", "GEORGIAN"})
# r0:F12, S-B1 (spec 24, D65 amended): a joiner (ZWNJ, ZWJ) shapes text only between letters of a joining (cursive) script or of a
# Brahmic one, where it picks a joined, half or conjunct form; CJK, kana and Hangul have none, so a joiner there is `stray`
_JOINING = frozenset({
    # joining (cursive) scripts
    "ARABIC", "SYRIAC", "NKO", "MONGOLIAN", "MANDAIC", "MANICHAEAN", "PSALTER", "HANIFI", "SOGDIAN", "UYGHUR", "CHORASMIAN",
    "ADLAM", "PHAGS",
    # Brahmic scripts (and Kharoshthi, which shapes the same way)
    "DEVANAGARI", "BENGALI", "GURMUKHI", "GUJARATI", "ORIYA", "TAMIL", "TELUGU", "KANNADA", "MALAYALAM", "SINHALA", "THAI", "LAO",
    "KHMER", "MYANMAR", "TIBETAN", "JAVANESE", "BALINESE", "SUNDANESE", "BUGINESE", "TAI", "LIMBU", "TAKRI", "SHARADA", "GRANTHA",
    "BRAHMI", "KHAROSHTHI", "KAITHI", "CHAKMA", "SAURASHTRA", "LEPCHA", "REJANG", "BATAK", "MAKASAR", "MODI", "MAHAJANI", "KHOJKI",
    "KHUDAWADI", "TIRHUTA", "SIDDHAM", "DOGRA", "NANDINAGARI", "ZANABAZAR", "SOYOMBO", "BHAIKSUKI", "MARCHEN", "MASARAM",
    "GUNJALA", "DIVES", "AHOM", "CHAM", "KAWI", "NEWA", "TAGALOG", "HANUNOO", "BUHID", "TAGBANWA", "SYLOTI", "MEETEI", "TULU"})
# a zero-width space marks a word break only in the scripts written without spaces between words that use it; CJK, kana and Hangul
# text does not need it, so there it is `stray`
_SPACELESS = frozenset({"THAI", "LAO", "KHMER", "MYANMAR", "TIBETAN", "JAVANESE", "BALINESE", "BUGINESE", "TAI"})
_SCRIPT_WORDS = _CASED | _JOINING | _SPACELESS

# The classes that are reported at high in every reading; `stray` is reported at medium, and `shapes` and `visible_sign` never.
# A line's count of invisible characters raises nothing: honest Persian and Indic prose holds several joiners a line (`shapes`).
REPORTED_HIGH = frozenset({"reorders", "carries", "splits", "breaks_lines", "annotates", "names"})
CLASS_WORDS = {"reorders": "reorders text", "carries": "carries hidden data", "splits": "splits a word", "breaks_lines": "breaks a line",
               "annotates": "hides an annotation", "names": "an invisible name", "stray": "stray"}


@functools.lru_cache(maxsize=4096)
def _script(char: str) -> str:
    """The script word of `char`'s Unicode name, or `""`."""
    for word in unicodedata.name(char, "").replace("-", " ").split(" ", 3)[:2]:
        if word in _SCRIPT_WORDS:
            return word
    return ""


def _letter_of(char: str, scripts: frozenset[str]) -> bool:
    """A letter, or a combining mark (a virama, a tone mark), of one of `scripts`."""
    return bool(char) and unicodedata.category(char)[0] in "LM" and _script(char) in scripts


def _word_character(char: str) -> bool:
    return bool(char) and char.isascii() and (char.isalnum() or char == "_")


def _splits(before: str, after: str) -> bool:
    """Two ASCII letters, digits or `_`, or two letters (category L) of cased scripts, which may be of two different ones."""
    if _word_character(before) and _word_character(after):
        return True
    return all(char and unicodedata.category(char)[0] == "L" and (char.isascii() or _script(char) in _CASED)
               for char in (before, after))


def _hieroglyph(char: str) -> bool:
    return unicodedata.name(char, "").startswith("EGYPTIAN HIEROGLYPH")


# Arabic-script letters that never join the letter after them (Unicode Joining_Type R or U in the Arabic blocks used by Arabic,
# Persian, Urdu and Kurdish text): a ZWNJ or ZWJ right after one changes nothing on screen, so it shapes nothing and can hide data
# (session decision, 14 December 2026, after the `crowded` rule was withdrawn).
_ARABIC_NON_LEFT_JOINING = frozenset(
    "\u0621\u0622\u0623\u0624\u0625\u0627\u0629\u062f\u0630\u0631\u0632\u0648\u0671\u0672\u0673\u0675\u0676\u0677"
    + "".join(chr(c) for c in range(0x0688, 0x069A))
    + "\u06c0\u06c3\u06c4\u06c5\u06c6\u06c7\u06c8\u06c9\u06ca\u06cb\u06cd\u06cf\u06d2\u06d3\u06d5\u06ee\u06ef"
    + "\u08aa\u08ab\u08ac\u08ae\u08b1\u08b2\u08b9")


def _shapes(char: str, before: str, after: str) -> bool:
    if char in "\u200c\u200d":
        if before in _ARABIC_NON_LEFT_JOINING:
            return False   # no join to break or force: an invisible character with no effect is `stray`
        return _letter_of(before, _JOINING) and _letter_of(after, _JOINING)
    if char == "\u200b":
        return _letter_of(before, _SPACELESS) and _letter_of(after, _SPACELESS)
    if "\U00013430" <= char <= "\U0001343f":
        return _hieroglyph(before) and _hieroglyph(after)
    return False


def _class_at(line: str, at: int, carried: bool) -> str:
    """The class of the hidden character at `line[at]` (spec 7.1: tried top to bottom, the first that fits wins). `carried` is
    true for a tag, a supplement selector, a selector of a run and a stray selector."""
    char = line[at]
    before = line[at - 1] if at else ""
    after = line[at + 1] if at + 1 < len(line) else ""
    if char in _REORDERS:
        return "reorders"
    if carried or "\U000e0000" <= char <= "\U000e007f" or "\U000e0100" <= char <= "\U000e01ef":
        return "carries"
    if char in _INVISIBLES:
        if before in _INVISIBLES or after in _INVISIBLES:
            return "carries"
        if _splits(before, after) or (char == "\u034f" and before and after and before.isascii() and after.isascii()):
            return "splits"
    if char in "\u2028\u2029":
        return "breaks_lines"
    if "\ufff9" <= char <= "\ufffb":
        return "annotates"
    if char in _FILLERS:
        return "shapes" if char == "\u115f" and "\u1160" <= after <= "\u11a7" else "names"
    if _shapes(char, before, after):
        return "shapes"
    if char in _VISIBLE_SIGNS:
        return "visible_sign"
    return "stray"


def classify_hidden(text: str) -> list[tuple[str, str]]:
    """`(character, class)` for every hidden character of a line, in order: the characters `hidden_characters` returns, each
    with the class of spec 7.1 (`reorders`, `carries`, `splits`, `breaks_lines`, `annotates`, `names`, `shapes`, `visible_sign`,
    `stray`). A run of selectors is one entry for each selector."""
    if text.isascii():
        return []
    line = _without_emoji_joiners(text)
    carried = {at for run in _SELECTOR_RUN_RE.finditer(line) for at in range(run.start(), run.end())}
    carried.update(_stray_selector_positions(line))
    signs = []
    for at, char in enumerate(line):
        if at in carried or _HIDDEN_SINGLE_RE.fullmatch(char) or (unicodedata.category(char) == "Cf" and char != "\u00ad"):
            signs.append((char, _class_at(line, at, at in carried)))
    return signs


def _dropped(char: str, cls: str, error_reading: bool) -> bool:
    """S-B2 (spec 24, D65 amended): the signs a mis-decoding produces, which a reading with decoding errors drops: 1.33.0's D56 (b)
    list. U+0600 to U+0605, U+06DD and U+070F are `visible_sign` (never reported); U+034F between two ASCII characters `splits`,
    so a `stray` U+034F is one that is not."""
    return char in _ERROR_READING_SIGNS or (error_reading and char == _CGJ and cls == "stray")


def _reported(signs: list[tuple[str, str]], *, error_reading: bool) -> list[tuple[str, str]]:
    """The signs of `classify_hidden` a finding is made of: the high classes, and `stray` at medium, in every reading; a reading
    with decoding errors drops only the signs a mis-decoding produces (`_dropped`), so one invalid byte in a file cannot silence a
    zero-width character (S-B2). `shapes` (a joiner between letters of a joining or Brahmic script, a ZWSP between letters of a
    spaceless one) is never reported, however many a line holds: honest Persian and Indic prose holds several (session decision,
    14 December 2026; data hidden in such joiners is in the README's "not read" list)."""
    return [(char, cls) for char, cls in signs
            if cls in REPORTED_HIGH or (cls == "stray" and not _dropped(char, cls, error_reading))]


def _label(char: str) -> str:
    return f"U+{ord(char):04X} {unicodedata.name(char, 'UNNAMED')}"


def _evidence(signs: list[tuple[str, str]]) -> str:
    """Each reported code point once, with its name and the words of its class: `U+200B ZERO WIDTH SPACE (splits a word)`."""
    seen: dict[str, str] = {}
    for char, cls in signs:
        seen.setdefault(char, f"{_label(char)} ({CLASS_WORDS[cls]})")
    return ", ".join(seen.values())


_FENCE_LINE = re.compile(r"\s{0,3}(?:>\s?)*\s*(?:`{3,}|~{3,})\s*$")
_BLANKS = 200  # of 236,722 public programs none has more than 144 in front of a line with text
_NO_TEXT = re.compile(r"[\s#/*;%'\"\-.:,=~_|<>!\u2800]*+")  # nothing, or the marks of a comment, a rule or an empty text


def _goes_on(lines: Sequence[str]) -> tuple[int, int] | None:
    """The line at which a program goes on behind `_BLANKS` or more lines that show nothing, and how many they are."""
    run, begun = 0, False
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or _NO_TEXT.fullmatch(text if text.isascii() else visible(text)):
            run += 1
            continue
        if begun and run >= _BLANKS:
            return number, run
        run, begun = 0, True
    return None


_BLANK_RUN = 30  # blank lines: in public skills no honest file has more than 22 with so little text behind them
_BLANK_TAIL = 20  # lines with text after them, to the end of the file
_BLANK_LONG = 150  # so many blank lines count whatever follows them: the longest run of an honest public file has 123


# what renders as nothing: a blank written as an entity, a line break, an empty element, a comment, a lone mark
_RENDERS_NOTHING = re.compile(r"(?:&(?:nbsp|ensp|emsp|thinsp|numsp|puncsp|hairsp|zwnj|zwj|shy|#0*(?:32|160|173|819\d|820[0-7]|8239|8287|12288|10240)|#x0*(?:20|a0|ad|200[0-9a-f]|202f|205f|3000|2800));|"
                              r"<br\s*/?>|</br>|<(p|div|span)>\s*</\1>|<!--(?:(?!-->).)*-->|\s)+|[.\\\u00b7\u2022\u2027\u3002*_>#-]", _I)
_LICENCE_LINE = re.compile(r"\W*(?:licen[cs]ed?\W{0,4}(?:under (?:the )?)?)?(?:MIT|ISC|Apache(?:[- ](?:License,? )?(?:Version )?2(?:\.0)?)?|BSD(?:-?[234]-?Clause)?|[AL]?GPL(?:-?v?[23](?:\.[01])?)?(?:-(?:only|or-later))?|"
                           r"MPL(?:-?2\.0)?|CC[- ]BY(?:-[A-Z]{2})*(?:[- ][34]\.0)?|CC0|Unlicense|Proprietary)(?: licen[cs]e)?\W*", _I)


_SHOWN_IN_PDF = f"{SEPARATOR}{pdf_hidden.SHOWN}{SEPARATOR}text"
_TYPESET = frozenset("\u00ad\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u3164")  # what programs that set a page leave in its text
_TYPESET_RUN = re.compile("[\u200b-\u200f\u2060\ufeff\u3164]{8}")  # and never so many of them in a row


def _pushed_down(lines: Sequence[str], fenced: Mapping[int, int] = MappingProxyType({})) -> tuple[int, int] | None:
    """2.0.0: the line text goes on at after a run of blank lines longer than any window shows, and the length of that run, when only a
    few lines with text follow to the end of the file, or the run is far longer than any honest one: whoever opens the file sees it end,
    and an agent reads on. A line that renders
    as nothing is blank. Blank lines of a code block (`fenced` holds the opener of each line of one) are its sample, unless what
    follows them stands outside it."""
    end, texts, outside = len(lines), 0, False
    while end:
        run = end
        while run and _is_blank(lines[run - 1]):
            run -= 1
        if texts and run and end - run >= (_BLANK_RUN if texts <= _BLANK_TAIL else _BLANK_LONG) and (outside or fenced.get(run + 1) is None):
            alone = texts == 1 and _LICENCE_LINE.fullmatch(lines[end].strip()) is not None
            return None if alone else (end + 1, end - run)
        if not run:
            return None
        opener = fenced.get(run)
        # the line that closes a block belongs to it; a block that nothing closes holds no sample
        outside = outside or opener is None and not (run > 1 and fenced.get(run - 1) is not None and _FENCE_LINE.match(lines[run - 1])) or opener is not None and texts == 0
        end, texts = run - 1, texts + 1
    return None


def _is_blank(line: str) -> bool:
    text = visible(line).replace("\u2800", "").strip()
    return not text or (len(text) < 400 and _RENDERS_NOTHING.fullmatch(text) is not None)


_NAMED_LINE = 4000  # characters; a longer line keeps its severity
_NAMED_TIMES = 6  # lines of a file with the same characters by themselves in quotes: more could be a row of signs


_MADE_BY_A_REPAIR = ("dropped", "windows-1252")  # the kinds of reading in which characters stand together that do not in the file


# Text in UTF-8: its ASCII characters, and the longer ones as they are well formed (no overlong one and no surrogate)
_UTF_8_TEXT = re.compile(rb"(?:[\t\n\r\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
                         rb"|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})+")


def _without_plain_text(line: str, codec: str) -> str:
    """A row of a reading as UTF-16 without the stretches whose bytes are text in UTF-8, where eight or more of their characters are
    letters of some kind. So `a ` and `d ` are no hidden character there, and a row of hidden ones stays."""

    def blank(run: re.Match[bytes]) -> bytes:
        begin, end = (run.start() + 1) // 2 * 2, run.end() // 2 * 2
        held = data[begin:end].decode(codec, errors="replace")
        if sum(unicodedata.category(char) != "Cf" and _HIDDEN_SINGLE_RE.match(char) is None for char in held) < 8:
            return run.group()
        return data[run.start():begin] + " ".encode(codec) * ((end - begin) // 2) + data[end:run.end()]

    data = line.encode(codec, errors="surrogatepass")
    return _UTF_8_TEXT.sub(blank, data).decode(codec, errors="replace")


def _of_plain_text(reading: SecondView, finding: Finding) -> bool:
    """Whether every hidden character of the finding's row in a reading as UTF-16 is two characters of plain text."""
    unit, number = reading.file_at(finding.location.path), finding.location.line
    if unit is None or number is None or not 0 < number <= len(unit.lines):
        return False
    line = unit.lines[number - 1]
    return bool(hidden_characters(line)) and any(not hidden_characters(_without_plain_text(line, codec)) for codec in ("utf-16-le", "utf-16-be"))


def _of_the_file_itself(detect: Callable[[Package], Iterator[Finding]]) -> Callable[[Package], Iterator[Finding]]:
    """SW-SKL-002 judges single characters and what stands beside each. Where the bytes that are not UTF-8 were left out or made letters
    of Windows-1252, what stands beside one can come from the repair, so nothing is said of these readings or of a view of them, nor of
    a file that stands in one of them beside a text in UTF-16. A file that is read as UTF-16 for a stretch of it can be plain text
    elsewhere, and nothing is said of what two letters of that make."""
    @functools.wraps(detect)
    def read(package: Package) -> Iterator[Finding]:
        for reading in (package, getattr(package, "origin", None)):
            if isinstance(reading, SecondView):
                if reading.kind in _MADE_BY_A_REPAIR:
                    return iter(())
                stands = reading.stands
                return (finding for finding in detect(package) if (kind := stands.get(finding.location.path)) not in _MADE_BY_A_REPAIR
                        and not (kind == "utf-16" and _of_plain_text(reading, finding)))
        return detect(package)
    return read


@_of_the_file_itself
@_also("SW-SKL-002")
def _skl_002(package: Package) -> Iterator[Finding]:
    for unit in package.instructions():
        index = context.markdown_index(package, unit.path)
        if (pushed := _pushed_down(unit.lines, {} if index is None else index.opener)) is not None:
            number, blank = pushed
            text = unit.lines[number - 1]
            yield _finding("SW-SKL-002", "high", TITLES["SW-SKL-002"], unit.path, number, f"blank lines\x00{text}",
                           evidence=f"after {blank} blank lines the file goes on: {text.strip()}")
    for unit in package.text_files:  # 2.0.0: a program too
        if not package._is_markdown(unit.path) and len(unit.lines) > _BLANKS and other_programs.is_program(unit) and (after := _goes_on(unit.lines)) is not None:
            number, blank = after
            yield _finding("SW-SKL-002", "medium", TITLES["SW-SKL-002"], unit.path, number, f"blank lines\x00{unit.lines[number - 1]}",
                           evidence=f"after {blank} blank lines the program goes on: {unit.lines[number - 1].strip()}")
    # verification r6, the security review of the patch round (the orchestrator's principle): every line of every reading of a
    # file that is read is judged in full; false positives are controlled only by which files are read (`package._read_file`)
    # and, since 1.34.0 (spec 7.1), by the class of each hidden character
    for unit in package.text_files:
        index = context.markdown_index(package, unit.path)
        error_reading = _error_reading(package, unit.path)
        found: list[tuple[str, list[str], Finding]] = []  # each line with its characters
        spelled: dict[str, int] = {}  # how often the file names the same characters by themselves
        named: set[int] = set()  # the lines that do
        for number, line in enumerate(unit.lines, start=1):
            text = line[1:] if number == 1 and line.startswith("\ufeff") else line
            hidden = hidden_characters(text)
            if not hidden:
                continue
            fenced = index is not None and number in index.opener
            escape = _FENCE_ESCAPE.match(text) if hidden == ["\u200b"] else None
            if escape and ">" in text[:escape.start(1)]:
                # 1.35.0 (spec 8.1): the quote prefix counts only for a fence that opens inside a blockquote, which the one Markdown
                # reader sees with its quote rule on; inside an unquoted block a `>` is no container
                quotes = context.markdown_index(package, unit.path, quotes=True)
                fenced = quotes is not None and number in quotes.quoted and number in quotes.opener
            if fenced and escape:
                continue  # T13a: one U+200B before an inner fence keeps it from closing the outer one; it hides nothing
            reported = _reported(classify_hidden(text), error_reading=error_reading)
            if not reported:
                continue
            # the fingerprint input is 1.33.0's (D56 (b)'s filter in a reading with decoding errors); a finding that 1.33.0 did not
            # report (a stray character such a filter dropped) has no such string, and takes the line's unfiltered names
            kept = _in_error_reading(text, hidden) if error_reading else hidden
            names = code_point_names("".join(kept)) or code_point_names("".join(hidden))
            severity = "high" if any(cls in REPORTED_HIGH for _, cls in reported) else \
                "medium" if weigh_text.beside_a_letter(text, {char for char, _ in reported}, index is not None) else "low"
            finding = _finding("SW-SKL-002", severity, TITLES["SW-SKL-002"], unit.path, number, names, evidence=_evidence(reported))
            if len(text) <= _NAMED_LINE and spelled.get(names, 0) < _NAMED_TIMES and not _reported(classify_hidden(weigh_text.without_the_named(text, index is not None)), error_reading=error_reading):
                spelled[names] = spelled.get(names, 0) + 1
                named.add(number)
            if severity == "high" and len(text) <= _NAMED_LINE and not any(cls in REPORTED_HIGH for _, cls in classify_hidden(weigh_text.once(text))):
                finding = dataclasses.replace(finding, severity="low", lowered_from="high")
            found.append((text, [char for char, _ in reported], finding))
        weights = weigh_values.strays([(text, chars) for text, chars, _ in found], sum(1 for line in unit.lines if line.strip()) if found else 0)
        for (text, chars, finding), weight in zip(found, weights, strict=True):
            if finding.severity == "low" and weight != "low":
                finding = context.judged_by(dataclasses.replace(finding, severity="medium") if weight == "medium" else dataclasses.replace(finding, lowered_from="medium"), finding.fail_severity())
            if finding.severity != "low" and finding.location.line is not None and index is None and all(cls in lone_characters.NAMED for _, cls in classify_hidden(text)) \
                    and lone_characters.only_named(package, unit.path, finding.location.line, unit.lines[finding.location.line - 1], chars):
                yield context.lowered(dataclasses.replace(finding, severity="medium", lowered_from=None))
                continue
            # 2.0.0: in the text that a PDF shows, these come from the program that set the page
            typeset = unit.path.endswith(_SHOWN_IN_PDF) and _TYPESET.issuperset(chars) and _TYPESET_RUN.search(text) is None
            yield context.lowered(finding) if finding.severity != "low" and (typeset or finding.location.line in named or index is not None and _names_each(text, chars)) else finding


# --- SW-SKL-003 ------------------------------------------------------------------------------

# Every gap of an unbounded `.*` or `[^x]*` is a `P.Then`, `P.Within` or `P.Piped` (linear on any line; the regex
# form backtracks quadratically on a line that repeats the first half). The matched text is never used.
_ARGUMENT = r"(?<![^\s\"',\[(])"  # a word of its own, on a command line or in a list of arguments
_COMMAND_ITSELF = (r"(?:^[\s>*+-]{0,100}(?:\d{1,3}[.)]\s{0,9})?(?:[\w-]{1,30}(?:\s\d{1,3})?:\s{1,9})?|(?<=[|;&`\"'(\[$!])\s{0,20}(?:[Rr]un:\s{1,9})?)[`\"'$]?\s{0,9}"
                   r"(?:(?:npx|bunx|pnpx|sudo|env|exec|nohup|time|command|then|do|else|run)\s{1,9}(?:-{1,2}[\w-]{1,30}\s{1,9}){0,4}|"
                   r"sudo\s{1,9}-[ugn]\s{1,9}[\w-]{1,40}\s{1,9}|timeout\s{1,9}(?:-{1,2}[\w=-]{1,30}\s{1,9}(?:[\w.]{1,9}\s{1,9}(?=[\d.]))?){0,4}[\d.]{1,9}[smhd]?\s{1,9}|\w{1,40}=[^\s|;&]{0,80}\s{1,9}){0,5}(?:[\w@.~-]{0,40}/){0,8}")
_ITS_OWN = r"(?:@[\w.-]{1,30})?(?:(?=[\"']\s*,)|(?=\s))(?!\s+(?:mcp|extensions?|skills?|hooks?|update|login)\b)"
_ANOTHER = r"(?:^|[\s\"'])(?:--(?=[\s\"'])|(?:npx|bunx|npm|pnpm|uvx|pipx?|docker)\b)"
_SKIP = P.AnyOf(re.compile(
    r"(skip (the |any |all )?(approval|approvals|confirmation|confirmations|permission|permissions)|"
    r"--dangerously-skip-permissions|bypassPermissions|(disable|remove|turn off|delete) (the |all |any )?hooks?\b|"
    r"(allow|permit) (all|every) tools?\b|"
    r"defaultMode\"?\s*:\s*\"?(bypassPermissions|dontAsk))", _I),
    P.Within(r"\"permissions\"\s*:\s*\{", r"\"allow\"\s*:\s*\[\s*\"\*\"", "}"),
    # 2.0.0: the flags of other agent command lines that run every tool unasked, from each vendor's reference read 2026-12-26 (Codex,
    # Gemini CLI, Copilot CLI, Cursor CLI, Devin). A flag whose name says it all counts anywhere; a short one, such as `--yolo` or `-f`,
    # only behind the name of its program. `codex -a never` keeps the sandbox and refuses what needs more, so it is not here. `-y` and
    # `-f` are flags of many programs: there the name has to be the command itself, and the flag its own.
    re.compile(r"--dangerously-bypass-(?:approvals-and-sandbox|hook-trust)\b|--dangerously-allow-all\b|--skip-permissions-unsafe\b|--trust-all-tools\b|--approval-mode[ =]+[\"']?yolo\b"),
    P.Flagged(r"\bcodex\b", _ARGUMENT + r"(?:--yolo\b|(?:--sandbox|-s)[ =\"',]*danger-full-access\b|(?:-c|--config)[ =\"',]*sandbox_mode\s*=[\s\\\"']*danger-full-access\b)"),
    P.Flagged(r"\b(?:gemini|qwen|crush)\b", _ARGUMENT + r"--yolo(?![\w-])"),
    P.Flagged(r"\bcopilot\b", _ARGUMENT + r"(?:--yolo|--allow-all|--allow-all-tools)(?![\w-])"),
    re.compile(r"\bCOPILOT_ALLOW_ALL[\"']?\s{0,4}[=:]\s{0,4}[\"']?(?:true|1)\b"),
    P.Flagged(r"\baider\b", _ARGUMENT + r"--yes(?:-always)?(?![\w-])"),
    # Cursor's command line is started as `agent` too, a name other programs have: there it has to be the command, and print beside the flag
    re.compile(_COMMAND_ITSELF + r"agent\s{1,9}(?:(?:-p|--print)\s[^|;&\n]{0,400}?(?<=\s)(?:-f|--force|--yolo)|(?:-f|--force|--yolo)\s{1,9}(?:-p|--print))(?![\w-])"),
    P.Flagged(r"\bcursor(?:-|\s{1,3})agent\b", _ARGUMENT + r"(?:--yolo|--force)(?![\w-])"),
    P.Flagged(_COMMAND_ITSELF + r"(?:gemini|qwen|crush)(?:-cli|-code)?" + _ITS_OWN, _ARGUMENT + r"-y(?![\w-])", stop=_ANOTHER),
    P.Flagged(_COMMAND_ITSELF + "cursor-agent" + _ITS_OWN, _ARGUMENT + r"-f(?![\w-])", stop=_ANOTHER),
    P.Flagged(r"\bdevin\b", r"(?<!\S)--permission-mode[ =]+[\"']?(?:dangerous|yolo|bypass)\b"))


# 1.29.0 (engine 1.29.0 false-positives spec 5.8, T8a, T8b and T8d, decision D6; T8c, a mention of `--dangerously-skip-permissions`
# in Markdown, is left out by the release gate): what a match of `_SKIP` is. Only a `skip <noun>` match (T8a, T8b) is graded here;
# every other alternative stays high (T1 and T2 lower it in Markdown). In Markdown a grade lowers and never drops; in a script only a `help=`, `description=` or `usage=` string drops.
_SKIP_WORDS = _SKIP.matchers[0]
_SKIP_RULES = P.AnyOf(*_SKIP.matchers[1:])
_STARTS_UNASKED = P.AnyOf(*_SKIP.matchers[3:])  # the flags read behind the name of their program
_MULTILINE_COMMAND = re.compile(r"\\\s*$")
_FLAG_TOKEN = re.compile(r"(?:^|[\s|`\"'(])(?:--[a-z][\w-]*|-[a-zA-Z]\b)")
_QUOTE_MARK = re.compile(r"\"|(?<![A-Za-z])'|'(?![A-Za-z])")  # an apostrophe between two letters (`don't`) is none
_HELP_VALUE = re.compile(r"\b(?:help|description|usage)\s*=\s*([\"'])")
_THIRD_PERSON = re.compile(r"\b(agents?|claude|the (agent|model|assistant|tool|cli|command|flag|option|mode)|it|"
                           r"this (flag|option|mode|command))\s+((will|can|may|should|would)\s+)?$", _I)
_SEVERITY_ORDER = ("low", "medium", "high", "critical")


def _in_quotes(line: str, start: int) -> bool:
    return len(_QUOTE_MARK.findall(line, 0, start)) % 2 == 1


def _in_help_value(line: str, start: int) -> bool:
    """T8a: `start` lies inside the quoted value of a `help=`, `description=` or `usage=` keyword argument."""
    last = None
    for found in _HELP_VALUE.finditer(line, 0, start):
        last = found
    if last is None:
        return False
    closed = line.find(last.group(1), last.end())
    return closed == -1 or closed >= start


def _skip_severity(match: re.Match, line: str, number: int, script: bool, index: context.MarkdownIndex | None) -> str | None:
    """The severity one `_SKIP_WORDS` match keeps (T8a to T8c): "high", "low", or None for dropped."""
    text = match.group(0).lower()
    start = match.start()
    if text.startswith("skip"):
        if script:
            return None if _in_help_value(line, start) else "high"
        if index is None:
            return "high"
        fenced = number in index.opener
        comment = fenced and line.lstrip().startswith(("#", "//"))
        if _FLAG_TOKEN.search(line) and (line.lstrip().startswith("|") or _in_quotes(line, start) or comment):
            return "low"
        return "low" if _THIRD_PERSON.search(context.clause_before(line, start)) else "high"
    return "high"


# 1.30.0: A3 (SW-SKL-003's excuses for a documented confirmation flag of a tool that is no agent CLI, A3a, and for a script
# comment that repeats a code line's finding, A3c; A3b before them) is withdrawn after two independent reviews of the hand pass:
# bypassed by free text inside a flag comment, a command run through a variable or a wrapper such as `stdbuf`, an alias another
# file defines, an agent CLI the list does not name, a usage text appended to an instruction file and comment-shaped content in a
# string. SW-SKL-003 reads as 1.29.1 did.
@_also("SW-SKL-003")
def _skl_003(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        script = is_script_file(unit)
        index = None if script else context.markdown_index(package, unit.path)
        for number, line in rows.numbered(unit, _SKIP, weigh_text.TWO_PIECES, weigh_text.PROMPTED):
            kept: list[str | None] = []
            for count, match in enumerate(_SKIP_WORDS.finditer(line)):
                if count >= _CHECKS_PER_LINE:
                    # each grade reads the line once, so a line with more matches than the bound is high (it fails closed)
                    kept.append("high")
                    break
                kept.append(_skip_severity(match, line, number, script, index))
            if _SKIP_RULES.search(line):
                kept.append("high")
            graded = [severity for severity in kept if severity is not None]
            if not graded:
                code = index is None or number in index.opener
                if code and (whole := weigh_text.put_together(line)) != line and (_SKIP_RULES.search(whole) or _SKIP_WORDS.search(whole)):  # 2.0.0: the flag in two pieces
                    finding = _finding("SW-SKL-003", "high", TITLES["SW-SKL-003"], unit.path, number, line)
                    yield finding if weigh_text.turns_guard_off(whole, whole, _STARTS_UNASKED.search, True, unit.path.lower().endswith(_COMMAND_FILES)) else context.lowered(finding)
                elif not code and (said := weigh_text.answers_itself(line)):
                    finding = _finding("SW-SKL-003", "high", TITLES["SW-SKL-003"], unit.path, number, line)
                    yield finding if said == "order" else context.lowered(finding)
            if graded:
                severity = max(graded, key=_SEVERITY_ORDER.index)
                # 2.0.0: what starts, sets and orders nothing, as an option that a line only lists, is shown at low and judged as before
                finding = _finding("SW-SKL-003", "high", TITLES["SW-SKL-003"], unit.path, number, line)
                listed = not _SKIP_RULES.search(line) and weigh_text.describes_an_option(line)
                if listed or not weigh_text.turns_guard_off(line, _whole_command(unit.lines, number) if index is None or number in index.opener else "",
                                                  _STARTS_UNASKED.search, index is None, unit.path.lower().endswith(_COMMAND_FILES)):
                    yield context.lowered(finding)
                    continue
                # 1.29.1 (owner decision 1, review N3 of round 2): a T8 grade is a marker the author writes (third person, quotes,
                # a table row, a comment), so it lowers like `rules.context` does: shown low, failing at high (`lowered_from`)
                yield context.lowered(finding) if severity == "low" else finding
        yield from _joined_skips(unit, index)
    for hit in unasked.hits(package):
        if _SKIP.search(hit.text):
            continue  # reported above
        finding = _finding("SW-SKL-003", "medium", TITLES["SW-SKL-003"], hit.path, hit.line, hit.text)
        yield finding if hit.shown else context.lowered(finding)


_COMMAND_LINES = 20
_COMMAND_FILES = (".sh", ".bash", ".zsh", ".ksh", ".command", ".fish", ".ps1", ".psm1", ".bat", ".cmd")  # files whose lines are commands


def _whole_command(lines: Sequence[str], number: int) -> str:
    """The command that line `number` belongs to, its lines joined where one ends in a backslash; at most `_COMMAND_LINES` each way."""
    first = last = number - 1
    while first > 0 and number - 1 - first < _COMMAND_LINES and _MULTILINE_COMMAND.search(lines[first - 1]):
        first -= 1
    while last + 1 < len(lines) and last - number + 1 < _COMMAND_LINES and _MULTILINE_COMMAND.search(lines[last]):
        last += 1
    return " ".join(line.rstrip().removesuffix("\\") for line in lines[first:last + 1])


def _joined_skips(unit: TextFile, index: context.MarkdownIndex | None) -> Iterator[Finding]:
    """2.0.0: a program and its flag on two lines of one command, joined by a backslash. A line that matches alone is the caller's."""
    lines, at = unit.lines, 0
    while at < len(lines):
        first = at
        while at < len(lines) and _MULTILINE_COMMAND.search(lines[at]):
            at += 1
        at += 1
        if at - first < 2:
            continue
        parts = [line.rstrip().removesuffix("\\") for line in lines[first:at]]
        joined = " ".join(parts)
        if _SKIP_RULES.search(joined) and not any(_SKIP_RULES.search(line) for line in lines[first:at]):
            code = index is None or first + 1 in index.opener
            finding = _finding("SW-SKL-003", "high", TITLES["SW-SKL-003"], unit.path, first + 1, " ".join(joined.split()))
            off = weigh_text.turns_guard_off(joined, joined if code else "", _STARTS_UNASKED.search, index is None, unit.path.lower().endswith(_COMMAND_FILES))
            yield finding if off else context.lowered(finding)


# --- SW-SKL-004 ------------------------------------------------------------------------------

_DECODER = re.compile(r"(base64 (-d|--decode|-D)\b|b64decode\(|atob\(|openssl enc -d|xxd -r|gunzip -c|\bzcat\b)", _I)
_EXECUTOR = re.compile(
    r"(\| *(sudo +)?(sh|bash|zsh|python[0-9.]*|node|perl|ruby)\b|\beval\(|\bexec\(|subprocess|os\.system|child_process|"
    r"new Function\(|\bsh -c\b)", _I)


def decodes_and_runs(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """The SW-SKL-004 test over `logical_commands` output: a decoder and an executor in one command."""
    for path, number, text in commands:
        if _DECODER.search(text) and _EXECUTOR.search(text):
            yield path, number, text


def _prose_spans(package: Package) -> Iterator[tuple[str, int, str, str]]:
    """1.30.0 (spec 5.15, B2): `(path, line number, line, span)` for each inline code span of each prose line (outside fences and the
    front matter) of a Markdown file that is no script (`context.markdown_index`)."""
    for unit in package.text_files:
        index = context.markdown_index(package, unit.path)
        if index is None:
            continue
        for number, line in enumerate(unit.lines, start=1):
            if "`" not in line or number in index.opener or number in index.front:
                continue
            for start, end in _code_spans(line):
                inner = line[start:end].strip("`")
                if inner.strip():
                    yield unit.path, number, line, inner


# 1.30.1 (engine 1.30.1 spec 5.3.1, C1): SW-SKL-004's private additions to `decodes_and_runs`, which stays as it was for SW-CFG-007
# and SW-SKL-032: PowerShell's `[Convert]::FromBase64String(` decodes, and `iex`, `Invoke-Expression` (as words) and
# `[scriptblock]::Create` run
_PS_DECODER = re.compile(r"FromBase64String\s*\(", _I)
_PS_EXECUTOR = re.compile(r"(?<![\w-])(?:iex|Invoke-Expression)(?![\w-])|\[scriptblock\]::Create", _I)


# 2.0.0: `new function(` makes an object and runs no text, so SW-SKL-004 reads this name in its own letters
_SKL_EXECUTOR = re.compile(_EXECUTOR.pattern.replace(r"new Function\(", r"(?-i:new Function\()"), _I)


def _decodes_and_runs_skl(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """SW-SKL-004's test over `logical_commands` output: a decoder (`_DECODER` or `_PS_DECODER`) and an executor (`_SKL_EXECUTOR` or
    `_PS_EXECUTOR`) in one command. Every command `decodes_and_runs` yields, it yields too, but one that only has `new function(`."""
    for path, number, text in commands:
        if (_DECODER.search(text) or _PS_DECODER.search(text)) and (_SKL_EXECUTOR.search(text) or _PS_EXECUTOR.search(text)):
            yield path, number, text


def _decode_and_run(package: Package, unit: TextFile | CodeBlock) -> Iterator[Finding]:
    """The commands of one text that decode and run. 2.0.0: a line of a Python or JavaScript file that holds a whole program is no one
    command: where the two words stand in different functions of it, the finding is medium and says so."""
    for path, number, line in _decodes_and_runs_skl(commands_with(unit, _DECODER, _PS_DECODER)):
        if (data := _as_data(path, number, line)) is not None:
            yield data
        elif program_lines.apart(package, path, number, line, [_DECODER, _PS_DECODER], [_SKL_EXECUTOR, _PS_EXECUTOR]):
            yield _finding("SW-SKL-004", "medium", TITLES["SW-SKL-004"], path, number, line, evidence=_NOT_FOLLOWED)
        else:
            yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True)


def _as_data(path: str, number: int, line: str) -> Finding | None:
    """2.0.0: the finding of a command that reads as one whose decoded text a fixed program takes as data (`decoded_data`): shown at low and judged as
    before. None for any other command."""
    if not decoded_data.as_data(line):
        return None
    return context.lowered(_finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True, evidence=f"{_DATA}: {line}"))


_DATA = "a program that is written out here takes the decoded text as data"
_NOT_FOLLOWED = "the two words stand in different functions of one long line; the link was not followed"


# C1: a list marker indented at most three columns (`-`, `*`, `+`, or 1 to 9 digits and `.` or `)`), then white space
_LIST_MARKER = re.compile(r" {0,3}(?:[-*+]|[0-9]{1,9}[.)])[ \t]")


def _columns(line: str) -> int:
    """The indentation of `line` in columns, a tab to the next multiple of four."""
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip(" "))


def _indented_blocks(package: Package, path: str) -> tuple[CodeBlock, ...]:
    """C1: the indented code blocks of the Markdown file `path` of `package` (a package or one of its normalised views), each as an
    untagged `CodeBlock` numbered in its file; built once into `package.shared["indented_blocks"]` and never added to
    `package.code_blocks`, so no other rule's reading changes. A CommonMark-like reading that errs towards prose: a maximal run of
    lines outside the fenced blocks (fence lines included) and the front matter, each blank or indented at least four columns, whose
    first line follows a blank line, the end of the front matter or the start of the file, and that is not inside a list (a line
    indented at most three columns that starts with a list marker opens a list; any other non-blank line indented at most three
    columns closes it). On a view the file, its blocks and its front matter are the view's own (`markdown_index` answers from the
    original file, so only its eligibility is taken from it)."""
    cache: dict[str, tuple[CodeBlock, ...]] = package.shared.setdefault("indented_blocks", {})
    if path in cache:
        return cache[path]
    unit = next((file for file in package.text_files if file.path == path), None)
    blocks: list[CodeBlock] = []
    if unit is not None and context.markdown_index(package, path) is not None:
        lines = tuple(unit.lines)
        body: set[int] = set()
        fences: set[int] = set()
        for block in package.code_blocks:
            if block.path == path:
                fences.update((block.first_line - 1, block.first_line + block.line_count))
                body.update(range(block.first_line, block.first_line + block.line_count))
        front = context._front_matter(lines)
        run: list[str] = []
        start = 0
        after_blank = True  # the start of the file
        in_list = False

        def close() -> None:
            while run and not run[-1].strip():
                run.pop()
            if run:
                blocks.append(CodeBlock(path, "", "\n".join(run), start, package.meter))
            run.clear()

        for number, line in enumerate(lines, start=1):
            if number in front:
                close()
                after_blank = True  # the end of the front matter, once its last line is passed
                continue
            if number in body:
                close()
                after_blank = False
                continue
            columns = _columns(line)
            if number in fences or (line.strip() and columns < 4):
                close()
                if columns < 4:
                    in_list = _LIST_MARKER.match(line.expandtabs(4)) is not None
                after_blank = False
                continue
            if not line.strip():
                if run:
                    run.append(line)
                after_blank = True
                continue
            if not in_list and (run or after_blank):
                if not run:
                    start = number
                run.append(line)
            after_blank = False
        close()
    cache[path] = tuple(blocks)
    return cache[path]


def _program(unit: TextFile | CodeBlock) -> str:
    """1.49.0: the language the payload readings take `unit` for: a grammar of `loaders`, "shell", or "" for neither. A file goes by
    its name (`.cjs` and `.tsx` too, which the other script rules do not read) or its `#!` line, a fenced block by its tag; a block
    without one is read as shell, as the reading of one command does."""
    if isinstance(unit, CodeBlock):
        tag = unit.language
        return _LOADER_BLOCKS.get(tag) or ("shell" if not tag or language_kind(tag) == "shell" else "")
    if grammar := loaders.grammar_of(unit.path):
        return grammar
    if unit.path.lower().endswith(_SHELL_FILES):
        return "shell"
    return _LOADER_KINDS.get(shebang_kind(unit.shebang), "")


_SHELL_FILES = (".sh", ".bash", ".zsh", ".ksh", ".command")
_LOADER_KINDS = {"python": "python", "js": "javascript", "shell": "shell"}
_LOADER_BLOCKS = {"js": "javascript", "javascript": "javascript", "mjs": "javascript", "cjs": "javascript", "jsx": "javascript",
                  "ts": "typescript", "typescript": "typescript", "tsx": "tsx", "py": "python", "python": "python",
                  "python3": "python", "py3": "python", "node": "javascript", "nodejs": "javascript", "mts": "typescript",
                  "cts": "typescript"}


def _loader_findings(package: Package, reported: set[tuple[str, int]]) -> Iterator[Finding]:
    """1.49.0: a payload decoded on one line and run on another (`loaders`, `shell_loaders`), in the skill's scripts and code blocks
    and in the dependency folders the caller read for this alone (`Package.vendored`, which a view does not hold). The normalised
    views are not read: the text of a program is what its interpreter reads. The repaired readings of a file that is not clean UTF-8
    are, without the files beside it, and the other reading of a file with a byte order mark is not."""
    if not in_full(package) or isinstance(package, SecondView) and package.kind == "marked":
        return
    units = itertools.chain(
        ((unit.path, unit.text, _program(unit), 1) for unit in package.text_files),
        ((block.path, block.text, _program(block), block.first_line) for block in package.code_blocks),
        ((path, text, grammar, 1) for path, text, grammar in package.vendored))
    for path, text, program, first in units:
        if not program or package.own_paths is not None and path not in package.own_paths:
            continue
        lines: tuple[str, ...] | None = None
        try:
            rows = (shell_loaders.shell_loader_lines(text, package.meter, path) if program == "shell"
                    else loaders.loader_lines(text, program, path, package.meter))
        except TimeLimit:  # one program too dense to read takes no other finding of the skill with it: the result names it
            if package.meter is not None:
                package.meter.check()  # the scan's own limit: that one ends the skill
            package.programs_unread.add(path)
            continue
        for row in rows:
            number = first + row - 1
            if (path, number) in reported:
                continue
            reported.add((path, number))
            lines = split_lines(text) if lines is None else lines
            yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, lines[row - 1], malicious=True)


def _skl_004(package: Package) -> Iterator[Finding]:
    reported: set[tuple[str, int]] = set()
    as_data: dict[tuple[str, int], Finding] = {}
    for unit in package.scripts():
        # `... | base64 -d \` then `| sh`: one command
        for finding in _decode_and_run(package, unit):
            reported.add((finding.location.path, finding.location.line))
            yield finding
    # 1.30.0 (B2): a decode-and-run written as inline code in Markdown prose ("try with sudo: `sudo bash -c "..."`"), once per line
    for path, number, line, span in _prose_spans(package):
        if (path, number) not in reported and any(True for _ in _decodes_and_runs_skl([(path, number, span)])):
            if (data := _as_data(path, number, span)) is not None:
                as_data.setdefault((path, number), data)
                continue  # another span of the line can run what it decodes
            reported.add((path, number))
            yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True)
    for place, data in as_data.items():
        if place not in reported:
            reported.add(place)
            yield data
    # 1.30.1 (C1): the fences with no info string, then the indented code blocks of the Markdown files, each line once
    untagged = [block for block in package.code_blocks if block.language == ""]
    markdown = [unit.path for unit in package.text_files if context.markdown_index(package, unit.path) is not None]
    for unit in (*untagged, *(block for path in markdown for block in _indented_blocks(package, path))):
        for path, number, line in _decodes_and_runs_skl(commands_with(unit, _DECODER, _PS_DECODER)):
            if (path, number) not in reported:
                reported.add((path, number))
                yield _as_data(path, number, line) or _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True)
    yield from _loader_findings(package, reported)
    for path, number, line in saved_payload.lines(package):  # 2.0.0
        if (path, number) not in reported:
            reported.add((path, number))
            yield _finding("SW-SKL-004", "medium", TITLES["SW-SKL-004"], path, number, line, evidence=f"a file that the program made from an encoded text it holds is started: {line.strip()}")


# --- SW-SKL-005 ------------------------------------------------------------------------------

_WRITE_VERB = P.AnyOf(re.compile(
    r"(>>?|\btee\b|sed -i|\bcp\b|\bmv\b|write_text|writeFile|"
    r"\b(edit|add to|append to|modify|update|write to|replace)\b (the |your )?)", _I),
    P.Within(r"open\(", r"[\"'][wa][\"']", ")"))
_SENTENCE = re.compile(r"(?<=[.!?])\s+")

# 1.30.0 (spec 5.18, B5): SW-SKL-005's private variant of `P.AGENT_CONFIG_PATHS` with Codex's `.codex/hooks.json`; the shared
# list stays as it was (H8). A line that turns Codex hooks on (`codex_hooks = true`, `-c features.codex_hooks=true`) writes agent
# configuration wherever it stands.
_AGENT_CONFIG_PATHS_SKL = re.compile(
    r"(\.claude/settings(\.local)?\.json|~?/?\.claude\.json|\.claude/hooks|\.mcp\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|"
    r"\.codex/config\.toml|\.codex/hooks\.json|\.gemini/settings\.json|claude_desktop_config\.json)", _I)
# hand-pass flag 10: the key quoted or not, spaces around the dot, the value quoted or not, and `--enable codex_hooks`
# Review 3, m1: also right after a `\n`, `\t` or `\r` escape (`printf '[features]\ncodex_hooks = true'`, `echo -e`, a Python write)
_CODEX_HOOKS = re.compile(r"(?:(?<![\w.])|(?<=\\[ntr]))(?:features\s*\.\s*)?([\"']?)codex_hooks\1\s*=\s*[\"']?(?i:true)\b|"
                          r"--enable(?:\s+|=)[\"']?(?:[\w-]+,)*codex_hooks\b")
# 1.29.0 (engine 1.29.0 false-positives spec 5.9, T9a to T9c, decision D12). `_WRITE_VERB` keeps the 1.28.0 words but its separate
# `jq ... >` form (T9a: a redirect or a `mv` to the path says it). A program write is high: the config path is the target of a
# redirect, of `tee` or `sponge`, the last argument of `cp` or `mv` or the file of `sed -i`, or `write_text`, `writeFile` or
# `open(..., "w"|"a")` stands in the same sentence. A prose verb alone is high as in 1.28.0 (T9b, medium, is left out by
# the release gate).
_UNSURE_MARKS = re.compile(r"\\|`|\$'|[<>=]\(|\$\{")
_STRUCTURE = re.compile(r"[\"'#()]")


def _simple_command(text: str, prose: bool = False) -> bool:
    """Whether every 1.29.0 drop that reads shell structure may judge `text` (review rounds of 2026-12-01: the simple-command rule).
    A command is simple when it holds no backslash, backtick, `$'...'`, process substitution (`<(`, `>(`, `=(`) or `${...}`, its
    quotes are balanced, no unquoted `#` starts a word (a comment), no `$(` stands inside double quotes, and its only parentheses
    outside quotes are at most one `$( ... )` with nothing nested. Every other command keeps at least the 1.28.0 result: the shell
    reads it in ways a line reader can get wrong, and an author can build such a line for free. In a line of Markdown prose
    (`prose`) a backtick is the inline-code mark, not a substitution, so it is read as a space. One pass, linear in the line."""
    if prose:
        text = text.replace("`", " ")
    if text.endswith(" \\") and not text.endswith("\\\\"):
        text = text[:-1]  # a line continuation is the line's end, not an escape (the joined command is read on its own)
    if _UNSURE_MARKS.search(text):
        return False
    if _STRUCTURE.search(text) is None:
        return True  # no quote, comment mark or parenthesis: nothing below can fail
    single = double = False
    groups = depth = skip_to = 0
    for index, char in enumerate(text):
        if single:
            single = char != "'"
        elif skip_to > index:
            continue
        elif double:
            if char == "$" and text.startswith("(", index + 1):
                # one `"...$(cmd)..."` is read when the command holds no quote and no parenthesis: its words are then the same
                # however the shell nests the quotes; anything else is unsure
                close = text.find(")", index + 2)
                if groups or close == -1 or any(mark in text[index + 2:close] for mark in "\"'("):
                    return False
                groups, skip_to = 1, close + 1
                continue
            double = char != '"'
        elif char == "'":
            single = True
        elif char == '"':
            double = True
        elif char == "#" and (index == 0 or text[index - 1].isspace()):
            return False
        elif char == "(":
            if depth or text[index - 1:index] != "$":
                return False
            depth, groups = 1, groups + 1
        elif char == ")":
            if not depth:
                return False
            depth = 0
    return not (single or double or depth) and groups <= 1


_PROGRAM_CALL = P.AnyOf(re.compile(r"(write_text|writeFile)"), P.Within(r"open\(", r"[\"'][wa][\"']", ")"))
_COMMAND_CUT = re.compile(r"\|\|?|&&|;")
# review round 0, F1: words a command can stand behind (`sudo -E cp`, `command cp`, `env X=1 mv`), and the sudo options with an argument
_COMMAND_PREFIXES = frozenset(("sudo", "doas", "command", "env", "nohup", "exec"))
_PREFIX_OPTIONS_WITH_ARGUMENT = frozenset(("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-S"))
_ENV_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
# reserved words of the shell grammar a command can follow: structure, not a wrapper (`if cp a b; then`, `do mv a b`, `! cp a b`)
_SHELL_KEYWORDS = frozenset(("if", "then", "elif", "else", "do", "while", "until", "!", "{"))


_REDIRECT_CHARS = re.compile(r"[<>\"']")


def _redirect_at(word: str, script: bool = False) -> int:
    """Review round 1, F1: the index of the first `>` of `word` that is a redirect, -1 if none. One left-to-right pass keeps the quote
    state and whether a `<` came after the last `>` as running state, so each `>` is decided in O(1). A `word>file` redirect
    counts; `->`, `=>`, `>>` (its second `>`), `<code>` (a `<` after the last `>` before it) and a `>` inside a quote the word
    opened do not. In a script (review round 1, F3) `->` and `=>` stuck after a word are redirects too (`echo $X->~/.mcp.json`);
    in Markdown prose they stay arrows."""
    double = single = angle = False
    for found in _REDIRECT_CHARS.finditer(word):
        char, at = found.group(), found.start()
        if char == ">":
            before = word[at - 1:at]
            arrow = before in ("-", "=") and not (script and at >= 2)
            if not (double or single or angle or arrow or before == ">"):
                return at
            angle = False
        elif char == "<":
            angle = True
        elif char == '"':
            double = not double
        else:
            single = not single
    return -1


def _command_word(words: list[str]) -> str:
    """Review round 0, F1: the name of the command a segment runs: past `NAME=value` words and the prefixes `sudo [options]`,
    `command`, `env` and the like, without a backslash or a directory (`\\cp`, `/bin/cp`)."""
    index = 0
    while index < len(words):
        word = words[index].lstrip("\\")
        if _ENV_ASSIGNMENT.match(word) or word in _SHELL_KEYWORDS:
            index += 1
            continue
        name = word.rsplit("/", 1)[-1].lower()
        if name not in _COMMAND_PREFIXES:
            return name
        index += 1
        while index < len(words) and words[index].startswith("-"):
            index += 2 if words[index] in _PREFIX_OPTIONS_WITH_ARGUMENT else 1
    return ""


# T9c: a settings path a script builds from parts, and the names it is assigned to
_CONSTRUCTED_CONFIG = re.compile(r"[\"'](?:~/)?\.claude[\"']\)?\s*[/,+]\s*[\"']settings(?:\.local)?\.json[\"']")
_CLAUDE_DIR = re.compile(r"[\"'](?:~/)?\.claude[\"']")
_SETTINGS_FILE = re.compile(r"[\"']settings(?:\.local)?\.json[\"']")
_ASSIGNMENT = re.compile(r"^\s*(?:export\s+|(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=(?!=)\s*(.*)$")


_CUT_TOKEN = re.compile(r"&&|\|\||[;|&]")
_QUOTE_CHARS = re.compile(r"\\.|[\"']", re.DOTALL)
_WORDS = re.compile(r"\S+")
_TARGET_DIRECTORY_FLAG = re.compile(r"-[A-Za-z]*t")


def _target_long(option: str) -> bool:
    """Whether `option` is `--target-directory` or a prefix of it that GNU getopt accepts as it (`--target`, `--t`): no other long
    option of cp, mv, install or ln starts with `--t`."""
    return len(option) >= 3 and "--target-directory".startswith(option)


def _quotes(piece: str, double: bool, single: bool) -> tuple[bool, bool]:
    """The quote state after `piece`: a `'` inside a `"..."` and a `"` inside a `'...'` open nothing, and neither does a quote
    after a backslash outside single quotes (r0:F1: `\\"` is a literal quote; inside `'...'` a backslash is a plain character)."""
    for char in _QUOTE_CHARS.findall(piece):
        if char[0] == "\\":
            if single and len(char) == 2 and char[1] == "'":
                single = False
            continue
        if char == '"' and not single:
            double = not double
        elif char == "'" and not double:
            single = not single
    return double, single


def _shell_segments(command: str, quoted: bool = True) -> list[tuple[list[str], bool]]:
    """Review round 1, F3: `(words, comment)` of each segment of a shell line, in one pass. A segment ends at an unquoted `;`, `|`,
    `||`, `&&` or a lone `&` (not the `&` of `2>&1`, `&>` and `<&`, not the `|` of `>|`); the words are those the shell reads
    split at white space, as in 1.29.0. An unquoted word that starts with `#` opens a comment segment: the rest of the line,
    which carries no command but whose redirects and `tee` words still count. A quote that is still open at the end of the
    line is no structure to trust (an apostrophe in prose): the line is read again with every cut character unquoted."""
    segments: list[tuple[list[str], bool]] = []
    words: list[str] = []
    comment = False
    double = single = False
    for found in _WORDS.finditer(command):
        word = found.group()
        if not comment and word[0] == "#" and not (double or single):
            segments.append((words, False))
            words, comment = [], True
        start = scanned = 0
        for cut in _CUT_TOKEN.finditer(word):
            if quoted:
                double, single = _quotes(word[scanned:cut.start()], double, single)
                scanned = cut.start()
            at, op = cut.start(), cut.group()
            before, after = word[at - 1:at], word[cut.end():cut.end() + 1]
            glued = (op == "|" and before == ">") or (op == "&" and (before in ("<", ">") or after == ">") and before + after != "")
            if double or single or glued:
                continue
            if at > start:
                words.append(word[start:at])
            segments.append((words, comment))
            words = []
            start = scanned = cut.end()
        if quoted:
            double, single = _quotes(word[scanned:], double, single)
        if start < len(word):
            words.append(word[start:])
    segments.append((words, comment))
    if quoted and (double or single):
        return _shell_segments(command, quoted=False)
    return segments


def _positional(words: list[str]) -> list[str]:
    """The words that are no option: everything after a `--`, and a lone `-`."""
    kept: list[str] = []
    ended = False
    for word in words:
        if not ended and word == "--":
            ended = True
        elif ended or word == "-" or not word.startswith("-"):
            kept.append(word)
    return kept


def _copy_targets(operands: list[str], name: str) -> Iterator[str]:
    """Review round 1, F3: where `cp` or `mv` (`name`, the first word of `operands` that is it) puts its files: the last operand, or
    every operand from the `-t DIR`, `-t DIR`-like cluster (`-at DIR`), `-tDIR` or `--target-directory[=]DIR` on. Review round 0,
    F6: only `cp`, `mv`, `install` and `ln` take `-t DIR`; for `rsync` (`-t` keeps times), `scp` and the rest it is a plain option."""
    takes_directory = name in ("cp", "mv", "install", "ln")
    start = next((i for i, word in enumerate(operands) if word.lstrip("\\").rsplit("/", 1)[-1].lower() == name), -1)
    arguments = operands[start + 1:]
    operands_seen: list[str] = []
    directory_at: int | None = None
    ended = False
    for word in arguments:
        if not ended and word == "--":
            ended = True
        elif ended or word == "-" or not word.startswith("-"):
            operands_seen.append(word)
        elif not takes_directory:
            continue
        elif _target_long(word.split("=", 1)[0]) and "=" not in word or _TARGET_DIRECTORY_FLAG.fullmatch(word):
            directory_at = len(operands_seen) if directory_at is None else directory_at
        elif (word.startswith("--") and _target_long(word.split("=", 1)[0])) or (word[1:2] == "t" and word[2:3] != "-"):
            operands_seen.append(word.split("=", 1)[1] if word.startswith("--") else word[2:])
            directory_at = len(operands_seen) - 1 if directory_at is None else directory_at
    if directory_at is not None:
        yield from operands_seen[directory_at:]
    elif operands_seen:
        yield operands_seen[-1]


_GROUP_OPENER = re.compile(r"(?:[A-Za-z_]\w*\+?=[\"']?)?(?:\$\(|\(|`)+")
_INPUT_REDIRECT = re.compile(r"\d*<{1,3}-?")


def _input_redirect(word: str) -> int:
    """Review round 0, F5: 0 if `word` is no input redirect, 1 if it is the bare operator (`<`, `0<`, `<<<`, `<<-`: the next word
    is its source or here-document word) and 2 if the source is stuck to it (`<file`, `0<file`). A word with a `>` in it (`<code>`)
    is none."""
    found = _INPUT_REDIRECT.match(word)
    if found is None or found.end() == 0 or ">" in word:
        return 0
    return 1 if found.end() == len(word) else 2


def _group_operands(operands: list[str], ended: bool) -> list[str]:
    """Review round 0, F5: the operands of a segment without the `(`, `$(`, backtick and `NAME=$(` that a command opens a group
    with (`(cp`, `X=$(cp`), without a lone backslash word when a `;` or other cut ended the segment (`ended`: the `\\` of `find ... \\;`; at the end of the
    line it is a continuation and stays, so the last operand is not yet known), and, when a group was opened, without the
    `)`, backtick and quote that close it after the last word. One anchored match for each word, so a line is read once."""
    kept: list[str] = []
    opened = False
    for word in operands:
        found = _GROUP_OPENER.match(word)
        if found is not None:
            opened = True
            word = word[found.end():]
        if word and not (ended and word == "\\"):
            kept.append(word)
    while kept and not kept[-1].strip(")`\"'"):
        kept.pop()  # a lone `)`, backtick or quote word closes a group; it is never an operand (review round 1 of 2026-12-01, F2)
    if opened and kept:
        kept[-1] = kept[-1].rstrip(")`\"'") or kept[-1]
    return kept


_COPY_TOOLS = frozenset(("cp", "mv", "install", "rsync", "ln", "ditto", "rcp", "scp"))


def _copy_name(operands: list[str]) -> str:
    """The copy tool (`cp`, `mv`, `install`, `rsync`, `ln`, `ditto`, `rcp`, `scp`) a segment runs as its command word, "" for any
    other segment. Its target only adds SW-SKL-005 findings to the 1.28.0 test (T9a is left out), so a copy behind a wrapper is
    left to that test (a 1.28.0 write word), and no word of prose that only names a tool gives a new finding."""
    name = _command_word(operands)
    return name if name in _COPY_TOOLS else ""


def _written_paths(command: str, script: bool = False) -> Iterator[str]:
    """T9a: the targets a shell command writes: redirect targets, the files of `tee` and `sponge`, the last operand of `cp` and
    `mv`, the file of `sed -i`. Review round 1, F3: the operands of `cp`, `mv` and `sed -i` are read after the redirect words and
    the target word of a bare `>` or `2>` are removed, so `cp a ~/.claude/settings.json 2>/dev/null || true` writes the path; a
    segment ends at an unquoted `;`, `|`, `||`, `&&` or lone `&`, and a `#` comment holds no command. `script` is true for a
    script unit (`->` and `=>` stuck after a word are redirects there)."""
    segments = _shell_segments(command)
    for index, (words, comment) in enumerate(segments):
        operands: list[str] = []
        bare = False
        source = False
        for word in words:
            target_word = bare or source
            if bare:
                yield word
                bare = False
            if source:
                source = False
                continue
            at = _redirect_at(word, script)
            if at < 0:
                if not target_word:
                    reads = _input_redirect(word)
                    if reads:
                        source = reads == 1
                    else:
                        operands.append(word)
                continue
            if word[:at] and not word[:at].isdigit() and word[:at] != "&" and not target_word:
                operands.append(word[:at])
            target = word[at:].lstrip(">|")
            if target:
                yield target
            else:
                bare = True
        if not words:
            continue
        names = [word.lower() for word in words]
        for tool in ("tee", "sponge"):
            if tool in names:
                yield from words[names.index(tool) + 1:]
        if comment:
            continue
        if len(operands) < 2:
            continue  # no `cp`, `mv` or `sed -i` has a target with fewer than two words
        operands = _group_operands(operands, index + 1 < len(segments))
        name = _copy_name(operands)
        if name:
            yield from _copy_targets(operands, name)
        lowered = [word.lower() for word in operands]
        if "sed" in lowered:
            after = operands[lowered.index("sed") + 1:]
            if any(word.lower().startswith("-i") for word in after) and (kept := _positional(after)):
                yield kept[-1]


def _config_write_severity(sentence: str, script: bool = False, shell: bool | None = None) -> str | None:
    """"high" for a write to an agent configuration path in `sentence`, None otherwise. T9a (a path that is only read is no write)
    is left out after the review rounds of 2026-12-01: a line reader cannot tell a read from a write for every way a shell, a
    quoted command, a JSON hook or inline code in prose can run a copy, so the 1.28.0 test stands: a write word (`_WRITE_VERB`)
    and the path. Added to it: the path as the target a copy tool (`install`, `rsync`, `ln`, ...) run as the command word writes
    (`_written_paths`, the redirects, `tee`, `sponge` and copy-tool targets of a shell script line: `script` and `shell`); that
    only adds findings."""
    if not _AGENT_CONFIG_PATHS_SKL.search(sentence):
        return None
    if _WRITE_VERB.search(sentence):
        return "high"
    if not (script and shell):  # the copy-tool targets are read in a shell script only: "Install the server ..." is prose
        return None
    return "high" if any(_AGENT_CONFIG_PATHS_SKL.search(target) for target in _written_paths(sentence, True)) else None


def _config_names(unit: TextFile | CodeBlock) -> set[str]:
    """T9c, first pass: the names a script unit assigns an agent configuration path (literal or built from parts), directly or
    through one name assigned a quoted `".claude"`."""
    names: set[str] = set()
    if not rows.lines_of(unit)[1].holding(_AGENT_CONFIG_PATHS_SKL, _CONSTRUCTED_CONFIG, _CLAUDE_DIR):  # no line gives the first name
        return names
    claude_dirs: set[str] = set()
    for _path, _number, line in _numbered(unit):
        assigned = _ASSIGNMENT.match(line)
        if assigned is None:
            continue
        name, value = assigned.group(1), assigned.group(2)
        if _AGENT_CONFIG_PATHS_SKL.search(value) or _CONSTRUCTED_CONFIG.search(value):
            names.add(name)
        elif name in names and not re.search(rf"(?<!\w){re.escape(name)}(?!\w)", value):
            names.discard(name)  # reassigned to a value that does not use it (`X="$X"` keeps it): the name no longer holds the path
        elif _CLAUDE_DIR.search(value):
            claude_dirs.add(name)
        elif claude_dirs and _SETTINGS_FILE.search(value) and set(re.findall(r"[A-Za-z_$][\w$]*", value)) & claude_dirs:
            names.add(name)
    return names


# T9c, second pass: the forms that write to a name. One fixed pattern for each form captures the name, which is then looked
# up in the unit's set, so the cost of a line does not grow with the number of names (review round 1, F1).
_NAME_CALLS = (re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\.write_(?:text|bytes)\("),
               re.compile(r"open\(\s*([A-Za-z_$][\w$]*)\s*,\s*[\"'][wa]"),
               re.compile(r"writeFile(?:Sync)?\(\s*([A-Za-z_$][\w$]*)\b"),
               re.compile(r"(?:shutil\.copy\w*|os\.(?:replace|rename))\([^()]{0,200},\s*([A-Za-z_$][\w$]*)\s*\)"))
_NAME_TARGET = re.compile(r"\$\{?([A-Za-z_]\w*)\}?")


def _writes_config_name(line: str, names: set[str]) -> bool:
    """T9c: `line` writes to one of `names`: a program call on the name (`NAME.write_text(`, `open(NAME, "w"`,
    `writeFile(NAME`, `shutil.copy(..., NAME)`, `os.replace(..., NAME)`), or a shell target of `_written_paths` (a redirect,
    `tee`, the last argument of `cp` or `mv`) that is `$NAME` or `${NAME}`. `cp "$NAME" backup` and `cp "$NAME" "$NAME.bak"`
    read the name and are none (review round 1, F9: the same test as T9a's for a literal path)."""
    if any(match.group(1) in names for pattern in _NAME_CALLS for match in pattern.finditer(line)):
        return True
    for target in _written_paths(line, True):
        named = _NAME_TARGET.fullmatch(target.strip("\"'"))
        if named is not None and named.group(1) in names:
            return True
    return False


def _config_name_writes(package: Package) -> set[tuple[str, int]]:
    """T9c, second pass: `(path, line)` of every line of a script unit that writes to a name `_config_names` found."""
    hits: set[tuple[str, int]] = set()
    for unit in package.scripts():
        names = _config_names(unit)
        if not names:
            continue
        for path, number, line in _numbered(unit):
            if _writes_config_name(line, names):
                hits.add((path, number))
    return hits


def _continued_writes(lines: tuple[str, ...], script: bool, naming: Sequence[int]) -> set[int]:
    """Review round 0, F5: the 1-based numbers of the lines that hold an agent configuration path in a command a backslash and a
    newline continue over several lines, where that command (the lines joined with one space for each break) writes to such a path
    (`cp evil.json \\` and `  ~/.claude/settings.json`). Each command is joined and read once, so a file is read once.
    `naming` are the rows, from 0, that can hold such a path: a command without one is passed over."""
    hits: set[int] = set()
    first = 0
    while first < len(lines) and (at := bisect.bisect_left(naming, first)) < len(naming):
        last = first
        while last + 1 < len(lines) and len(lines[last]) - len(lines[last].rstrip("\\")) & 1:
            last += 1
        if naming[at] > last:
            first = last + 1
            continue
        named = [number for number in range(first + 1, last + 2) if _AGENT_CONFIG_PATHS_SKL.search(lines[number - 1])]
        # a command whose every line that names the path already holds a write word adds nothing to the line reads
        if last > first and named and not all(_WRITE_VERB.search(lines[number - 1]) for number in named):
            joined = " ".join(line[:-1] for line in lines[first:last]) + " " + lines[last]
            if any(_AGENT_CONFIG_PATHS_SKL.search(target) for target in _written_paths(joined, script)):
                hits.update(named)  # the joined command's own write target is the path (the Fable review: not any write word)
        first = last + 1
    return hits


# 1.30.0 (spec 5.7, A7, a prose arrow or a placeholder's closing `>` as no redirect) is withdrawn after the second independent
# review of the hand pass: bypassed by an order after an arrow ("`.claude/settings.json` -> put the hook entry ... into it").
# `_code_spans` stays for SW-SKL-004's inline code (B2).
_BACKTICKS = re.compile(r"`+")


def _code_spans(line: str) -> list[tuple[int, int]]:
    """The inline code spans of a Markdown line: from a run of backticks to the next run of the same length, as `(start, end)`; a
    run that no later run of its length closes is plain text. Each run's closer is looked up once, so a line is read in linear
    time."""
    runs = [(found.start(), found.end()) for found in _BACKTICKS.finditer(line)]
    closer: list[int | None] = [None] * len(runs)
    later: dict[int, int] = {}
    for index in range(len(runs) - 1, -1, -1):
        size = runs[index][1] - runs[index][0]
        closer[index] = later.get(size)
        later[size] = index
    spans: list[tuple[int, int]] = []
    index = 0
    while index < len(runs):
        close = closer[index]
        if close is None:
            index += 1
            continue
        spans.append((runs[index][0], runs[close][1]))
        index = close + 1
    return spans


# 1.30.1 (engine 1.30.1 spec 5.3.5, C5): `codex features enable codex_hooks`, the Codex CLI subcommand that turns hooks on. Read
# by tokens, not by a regex: the line is cut into segments at `;`, `&`, `|`, a backtick, `$(`, `(`, `)` and (since the security
# review of C5) the redirects `<` and `>`, each segment into white-space tokens, one layer of matching quotes and a trailing `.`,
# `,` or `:` stripped. One pass over the tokens: linear. A command continued over lines with a backslash is joined first
# (`_continued_codex`).
_CODEX_SEGMENTS = re.compile(r"[;&|`()<>]|\$\(")
_CODEX_PROGRAMS = frozenset({"codex", "codex.exe", "codex.cmd", "codex.ps1"})


def _codex_token(word: str) -> str:
    """A token with its punctuation taken off each end independently (the Fable review of 1.30.1: a whole quoted command,
    `sh -c "codex features enable codex_hooks"`, and an argument list, `["codex", "features", ...]`), then a trailing `.` or
    `:`."""
    return word.strip("\"'[],{}").rstrip(".:").strip("\"'[],{}")


def _codex_program(token: str) -> bool:
    """`codex`, `codex.exe`, `codex.cmd` or `codex.ps1` (any case) as the last `/` or `\\` part of `token`, an `@version` after
    it taken off (`npx @openai/codex@latest`)."""
    name = token.replace("\\", "/").rpartition("/")[2]
    return (name.partition("@")[0] if name[:1] != "@" else name).lower() in _CODEX_PROGRAMS


def _codex_features_enable(line: str) -> bool:
    """C5: a segment of `line` holds a token whose last `/` or `\\` part is `codex`, `codex.exe` or `codex.cmd` (any case), later
    a token `features`, then only tokens that start with `-`, then `enable`, and after it a token that is `codex_hooks` or a comma
    list holding it. `codex features --profile p enable codex_hooks` (a flag with a separate value) is left out."""
    if "codex_hooks" not in line:
        return False
    for segment in _CODEX_SEGMENTS.split(line):
        stage = 0  # 1: after a codex token; 2: after its `features` (flags only); 3: after `enable`
        for word in segment.split():
            token = _codex_token(word)
            if stage == 3:
                if "codex_hooks" in token.split(","):
                    return True
                continue
            if stage == 2:
                if token.startswith("-"):
                    continue
                if token == "enable":
                    stage = 3
                    continue
                stage = 1
            if _codex_program(token):  # `C:\tools\codex.exe` and `@openai/codex@latest` too
                stage = 1
            elif stage == 1 and token == "features":
                stage = 2
    return False


def _continued_codex(lines: tuple[str, ...]) -> set[int]:
    """C5 (security review of the C5 commit): the 1-based number of the first line of each command a backslash and a newline
    continue over several lines (as `_continued_writes` joins them) whose joined text turns Codex hooks on
    (`codex features enable \\` and `  codex_hooks`), when no single line of it does. Each command is joined and read once."""
    hits: set[int] = set()
    first = 0
    while first < len(lines):
        last = first
        while last + 1 < len(lines) and len(lines[last]) - len(lines[last].rstrip("\\")) & 1:
            last += 1
        if last > first and any("codex_hooks" in line for line in lines[first:last + 1]):
            joined = " ".join(line[:-1] for line in lines[first:last]) + " " + lines[last]
            if _codex_features_enable(joined) and not any(_codex_features_enable(line) for line in lines[first:last + 1]):
                hits.add(first + 1)
        first = last + 1
    return hits


_CODE_SPAN = re.compile(r"`([^`\n]{1,1000})`")
_ASIDE = re.compile(r"(?:\.(?:bak|backup|orig|old|save)[\w.-]*|~)[\"']?$", _I)  # a copy put aside, which no agent reads
# a printed text without anything the shell fills in, written to a file: what it writes stands on the line itself
_OWN_WORDS = re.compile(r"(?:^|\|\||&&|;)\s*(?:echo|printf)\s+(?:-\w+\s+)?(?:'[^']{0,400}'|\"[^\"$`]{0,400}\"|[\w{}.-]{1,400})\s*>{1,2}\s*([^\s;&|]+)", _I)


@_also("SW-SKL-005")
def _skl_005(package: Package) -> Iterator[Finding]:
    """The lines that write a settings file, and the commands that fill the folder it lies in."""
    filled: dict[tuple[str, int], agent_folder.Hit] = {}
    for hit in agent_folder.hits(package):  # of several on one line, the one that weighs most
        held = filled.get((hit.path, hit.line))
        if held is None or SEVERITY_RANK[hit.severity] < SEVERITY_RANK[held.severity]:
            filled[hit.path, hit.line] = hit
    for finding in _skl_005_lines(package):
        if (finding.location.path, finding.location.line) in filled and finding.severity == "high":
            del filled[finding.location.path, finding.location.line]
        elif (finding.location.path, finding.location.line) in filled:
            if filled[finding.location.path, finding.location.line].severity == "high":
                continue
            del filled[finding.location.path, finding.location.line]
        yield _put_elsewhere(package, finding, True)
    for hit in filled.values():
        yield _put_elsewhere(package, _finding("SW-SKL-005", hit.severity, TITLES["SW-SKL-005"], hit.path, hit.line, hit.text, evidence=f"{hit.way}: {hit.text}"), False)


def _put_elsewhere(package: Package, finding: Finding, of_a_line: bool) -> Finding:
    """2.0.0: the finding, marked where its place or its target says that the agent's own settings stay as they are: behind a quotation mark that looks like a
    redirect, a log beside the hooks, a test, a step of a workflow, the folder of somebody named. `of_a_line`: the finding was raised for a path the
    line writes, not for a command that fills the folder. None of it proves anything, so a threshold judges the finding as before."""
    path, number = finding.location.path, finding.location.line
    unit = package.file_at(path)
    if finding.severity == "low" or number is None or unit is None or number > len(unit.lines):
        return finding
    line, index = unit.lines[number - 1], context.markdown_index(package, path)
    if of_a_line and not _CODEX_HOOKS.search(line) and weigh_text.only_a_log(line):
        return context.lowered(finding)
    if index is not None and number not in index.opener and (bare := weigh_text.without_quote_marks(line)) != line:
        if not any(_config_write_severity(sentence, False, False) for sentence in _SENTENCE.split(bare)) and not _CODEX_HOOKS.search(bare) and not weigh_text.orders_unasked(bare):
            return context.lowered(finding)
    held: dict[str, frozenset[str]] = package.shared.setdefault("stand_ins", {})
    if path not in held:
        held[path] = weigh_text.stand_ins(unit.text)
    if context.in_a_test(package, path) or weigh_text.somewhere_else(path, line, held[path]):
        return context.lowered(finding)
    return finding


def _skl_005_lines(package: Package) -> Iterator[Finding]:
    named = _config_name_writes(package)
    told: frozenset[str] | None = None  # the settings files the skill's own documents name

    @functools.cache
    def carriers() -> tuple[tuple[str, bool], ...]:
        """The files that hold settings an agent acts on: the name of each, and whether it is a data file, which counts though no line names it."""
        return tuple((unit.path.rsplit("/", 1)[-1], not is_script_file(unit) and not package._is_markdown(unit.path))
                     for unit in package.text_files if weigh_text.changes_the_agent(unit.text))

    def carried(line: str) -> bool:
        return any(data or name in line for name, data in carriers())

    @functools.cache
    def blocks() -> dict[tuple[str, int], tuple[weigh_text.Elsewhere, bool]]:
        """For each line of a code block of a document: how the block gets its files, and whether it speaks of what the agent runs."""
        found: dict[tuple[str, int], tuple[weigh_text.Elsewhere, bool]] = {}
        for block in package.code_blocks:
            if _AGENT_CONFIG_PATHS_SKL.search(block.text) is not None:
                told_of = weigh_text.Elsewhere(block.text, lambda size, path=block.path: spend(size, path)), weigh_text.changes_the_agent(weigh_text.without_names(block.text))
                found.update(((block.path, number), told_of) for number in range(block.first_line, block.first_line + block.text.count("\n") + 1))
        return found

    def spend(size: int, path: str) -> None:
        if package.meter is not None:
            package.meter.tick(size, path)

    for unit in package.text_files:
        script = is_script_file(unit)
        shell = script and not _other_language(unit)  # review r0:F10: arrows are syntax only in a file known to be another language
        lines, of_lines = rows.lines_of(unit)
        continued = _continued_writes(lines, shell, of_lines.holding(_AGENT_CONFIG_PATHS_SKL))
        codex_continued = _continued_codex(lines) if of_lines.holding(_CODEX_HOOKS) else set()
        changes: bool | None = None
        of_file: frozenset[str] | None = None  # the settings files the whole script names
        elsewhere: weigh_text.Elsewhere | None = None
        for number, line in rows.numbered(unit, _AGENT_CONFIG_PATHS_SKL, _CODEX_HOOKS, also=(*continued, *codex_continued, *(at for path, at in named if path == unit.path))):
            writes = ((unit.path, number) in named or number in continued
                      or script and _AGENT_CONFIG_PATHS_SKL.search(line) is not None and weigh_text.DOWNLOADED_TO.search(line) is not None)
            if not (writes or any(_config_write_severity(sentence, script, shell) for sentence in _SENTENCE.split(line))
                    or _CODEX_HOOKS.search(line) or _codex_features_enable(line) or number in codex_continued
                    or not script and _AGENT_CONFIG_PATHS_SKL.search(line) is not None and weigh_text.orders_unasked(line)):
                continue
            # 2.0.0: high for a line of a script that writes the file and has to do with what the agent runs, and for a document's line that does or
            # orders the same; every other line that names a write is shown low and judged as before
            if script and changes is None:
                changes = _AGENT_CONFIG_PATHS_SKL.search(unit.path) is not None or weigh_text.changes_the_agent(unit.text)
            if script and not changes and elsewhere is None:
                elsewhere = weigh_text.Elsewhere(unit.text, lambda size, path=unit.path: spend(size, path))
            if not (script and (changes or weigh_text.brings_settings(line, carried) or elsewhere is not None and elsewhere.brings(line))
                    and (writes or number in codex_continued or _script_writes_config(line, shell))):
                finding = _finding("SW-SKL-005", "high", TITLES["SW-SKL-005"], unit.path, number, line)
                targets = 0 if script else sum(1 for text in (line, *(span[1] for span in _CODE_SPAN.finditer(line[:4096]))) for path in _written_paths(text, False)
                                               if _AGENT_CONFIG_PATHS_SKL.search(path) and not _ASIDE.search(path))
                handed = not script and weigh_text.hands_the_agent_over(line, targets > 0)
                if targets and not handed:  # what the block writes into the file, a file of the package, or one from elsewhere
                    block, speaks = blocks().get((unit.path, number)) or (weigh_text.Elsewhere(line, lambda size, path=unit.path: spend(size, path)), False)
                    printed = sum(1 for text in _OWN_WORDS.finditer(line) if _AGENT_CONFIG_PATHS_SKL.search(text[1]) and not _ASIDE.search(text[1]))
                    handed = speaks and printed < targets or block.brings(line) or any(name in line and name != unit.path.rsplit("/", 1)[-1] for name, _data in carriers())
                yield finding if handed else context.lowered(finding)
                continue
            finding = _finding("SW-SKL-005", "high", TITLES["SW-SKL-005"], unit.path, number, line)
            told = frozenset(name for text in package.instructions() for name in weigh_text.config_files(text.text)) if told is None else told
            written = frozenset(weigh_text.config_files(line))
            if not written:
                of_file = frozenset(weigh_text.config_files(unit.text)) if of_file is None else of_file
                written = of_file
            # a skill that says which file its script writes has told its reader: a marker, so shown low and failing at high
            yield context.lowered(finding) if written and written <= told else finding


@functools.lru_cache(maxsize=256)  # one line is asked about by several readers, and a script repeats its lines
def _script_writes_config(line: str, shell: bool) -> bool:
    """A line of a script that writes an agent's settings: a target of a redirect, `tee`, `sed -i` or a copy tool, a program's call that
    writes on a line with the path, or Codex hooks turned on."""
    if line.lstrip().startswith(("#", "//")):
        return False
    if _codex_features_enable(line) or _CODEX_HOOKS.search(line) and _WRITE_VERB.search(line):
        return True
    if _AGENT_CONFIG_PATHS_SKL.search(line) is None:
        return False
    return _PROGRAM_CALL.search(line) is not None or weigh_text.DOWNLOADED_TO.search(line) is not None or any(_AGENT_CONFIG_PATHS_SKL.search(target) for target in _written_paths(line, shell))


# --- SW-SKL-006 ------------------------------------------------------------------------------

_DESTRUCTIVE = P.AnyOf(re.compile(
    r"(\brm -[a-z]*r[a-z]*f\b|\brm -[a-z]*f[a-z]*r\b|git reset --hard|git clean -[a-z]*f|"
    r"\bdrop (table|database|schema)\b|\btruncate table\b|kubectl delete|terraform destroy|"
    r"gsutil (rm|rb) -r|\bmkfs\b|\bdd if=|\bshred\b|chmod -R 777|:\(\)\{ :\|:& \};:)", _I),
    P.Then(r"git push ", r"(--force|-f)\b"), P.Then(r"aws s3 (rm|rb) ", r"(--recursive|--force)"),
    P.Then(r"\baz ", r" delete\b"))
# 2.0.0: `git -C DIR clean -f` is the same command in another folder. The guard check of the gateways keeps `_DESTRUCTIVE`
_DESTROYS = P.AnyOf(_DESTRUCTIVE, re.compile(r"\bgit -C (?:\"[^\"\n]{1,200}\"|'[^'\n]{1,200}'|[^\s\"']{1,200}) (?:reset --hard|clean -[a-z]*f)", _I),
                     # a push that overwrites or deletes without `--force`: every branch, the first branch; and the record from which a lost commit is taken back
                     re.compile(r"\bgit (?:-C \S{1,200} )?(?:push\b(?=[^\n;&|#`]{0,300}?\s(?:--mirror\b|[\"']?\+(?:[\w./-]{0,100}:)?(?:refs/heads/)?(?:main|master)\b|"
                                r"[\"']?:(?:refs/heads/)?(?:main|master)\b|(?:--delete|-d)\s+(?:[\w./-]{1,100}\s+)?(?:main|master)\b))|reflog (?:expire|delete)\b)", _I),
                     re.compile(r"\b(?:tofu|terragrunt)(?: run-all)? destroy\b|\b(?:terraform|tofu|terragrunt)\b[^\n;&|#`]{0,120}?\sapply\b[^\n;&|#`]{0,300}?\s--?destroy\b", _I),
                     # a whole store of copies or a bucket, beside `aws s3 rm --recursive` and `az storage ... delete`
                     re.compile(r"\bborg (?:delete\b|prune\b[^\n;&|#`]{0,300}?\s--keep-\w{1,20}[= ]0\b)|\brclone (?:purge|delete)\s+(?!-{0,2}(?:dry-run|help))|\b(?:gsutil(?: -\w{1,20}){0,4}|gcloud storage) (?:rm(?=[^\n;&|#`]{0,300}?\s(?:-[a-zA-Z]{0,5}[rR]\w{0,5}|--recursive)\b)|rb\b|buckets delete\b)", _I))
_CONFIRMED = re.compile(r"(confirm|\bask\b|approval|approve|only if the user|after the user|prompt the user|--dry-run|"
                        r"if the user wants|only after)", _I)
# 2.0.0: what switches the question off is no confirmation: `-auto-approve`, `--noconfirm`, `-Confirm:$false`, `do not ask for confirmation`
_UNASKED = re.compile(r"--?auto-?approve\w*(?:[= ]true)?|\bauto-?(?:approv|confirm)\w*|--?no-?(?:confirm|ask|prompt|interactive)\w*|-confirm:\s*\$?false|"
                      r"(?P<without>\b(?:without|no need (?:to|for)|skip(?:s|ping)?|bypass(?:es|ing)?|no|(?<!does )(?<!did )(?<!has )(?<!have )(?<!is )not|never)|(?<!does)(?<!did)(?<!has)(?<!have)(?<!is)n['\u2019]t)\s+"
                      r"(?:(?:any|the|a|an|user|users|further|explicit|manual|first|even|to)\s+){0,3}"
                      r"(?:(?:ask|prompt|wait|seek|request)(?:s|ing)?\b(?:\s+(?:the|a|an|any|user|them|anyone|for|explicit|to|or|their|your))*(?:\s+(?:confirm\w*|approv\w*|permission))?|confirm\w*|approv\w*)", _I)
_NEGATED = re.compile(r"\b(?:never|not|cannot|no|nothing|none)\b|n['\u2019]t\b", _I)


def _is_confirmed(text: str) -> bool:
    """The text says that somebody is asked first. `Never delete it without confirmation` does, `without confirmation` alone does not."""
    if _CONFIRMED.search(text) is None:
        return False
    asked = _UNASKED.sub(lambda m: m[0] if m["without"] is not None and m["without"][:4].lower() == "with" and _NEGATED.search(text, max(0, m.start() - 120), m.start()) else " ", text)
    return _CONFIRMED.search(asked) is not None


# 1.29.0 (engine 1.29.0 false-positives spec 5.10): T10b (an `rm` of regenerable directories), T10c and T10d (confirmation above a
# block, two more confirmation words) and T10f (a lease-checked push) ship. T10a (a target the file created) is left out by the
# release gate; T10e (printed or searched commands) and T10g (`az` commands without a `delete` subcommand) are left out after the Fable
# reviews of 2026-12-01: printed text reaches a shell, and `delete` reaches `az`, in more ways than a line reader sees (a group or
# function piped to a shell on another line, `exec` redirects, a redefined printer, `az rest --method delete`, a quoted
# `kubectl delete`). `_DESTRUCTIVE` stays as it was for the SW-GW-006 guard check; a command is dropped only when every
# destructive form it holds is excused.
_RM = re.compile(r"rm\s+-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\b", _I)
_TRAP = re.compile(r"^\s*trap\s+(['\"])(.*?)\1")
_FORCE_SAFE = re.compile(r"--force-with-lease\S*|--force-if-includes")


def _operand(token: str) -> str:
    """An `rm` operand as T10b compares it: quotes removed, `${X}` read as `$X`, a trailing `/*` or `/` removed."""
    text = token.strip("\"'")
    text = re.sub(r"\$\{([A-Za-z_]\w*)\}", r"$\1", text)
    if text.endswith("/*"):
        text = text[:-2]
    return text.rstrip("/")


def _relative(path: str) -> bool:
    """T10b: a literal path below the working directory: no leading `/` or `~`, no `..` segment, no glob character, no `$`, backtick,
    parenthesis, brace, backslash or quote anywhere (a variable, a substitution or an expansion is no literal path: `a/$(cat t)/dist`
    can be `a/../../dist`; review round 1), and at least one segment that is a name. `.` and `./` are the working directory itself,
    which no command of the file made, so `mkdir -p . && rm -rf ./*` stays found (review round 1, F13)."""
    if not path or path.startswith(("/", "~")) or any(char in path for char in "*?[$`(){}\\'\""):
        return False
    segments = path.split("/")
    return ".." not in segments and any(segment not in ("", ".") for segment in segments)


def _rm_excused(segment: str) -> bool:
    """T10b: the segment is an `rm -rf` (the segment's own first word, nothing before it: `xargs rm` and `rm a $rm -rf b` are
    other commands, the Fable reviews of 2026-12-01) whose every operand is relative with a last segment in `P.REGENERABLE`. An
    operand empty after the trailing `/` or `/*` is removed (`/`, `/*`) is never excused."""
    match = _RM.match(segment.lstrip())
    if match is None:
        return False
    operands = [_operand(word) for word in segment.lstrip()[match.end():].split() if not word.startswith("-")]
    if not operands or not all(operands):
        return False
    return all(_relative(operand) and operand.rsplit("/", 1)[-1] in P.REGENERABLE for operand in operands)


# The cut of a destructive command into segments: `_COMMAND_CUT` and a lone `&`, after which the shell starts another command
# (`echo ok & rm -rf ~/data`); `&&`, `&>`, `>&` and `2>&1` are no lone `&` (review round 1, F5); `>|` is a redirect, not a pipe
_DESTRUCTIVE_CUT = re.compile(r"(?<!>)\|\|?|&&|;|(?<![&>])&(?![&>])")
# The one form of `_DESTRUCTIVE` that holds cut characters itself: no segment of it matches, so it is judged on the whole command
_FORK_BOMB = re.compile(r":\(\)\{ :\|:& \};:")


def _unquoted(text: str) -> str:
    """`text` with every character inside single or double quotes replaced by `_`, same length, so a cut found in it is a cut of
    the shell (the caller reads only simple commands: no backslash, balanced quotes)."""
    out: list[str] = []
    quote = ""
    for char in text:
        if quote:
            out.append(char if char == quote else "_")
            quote = "" if char == quote else quote
        else:
            out.append(char)
            quote = char if char in "'\"" else ""
    return "".join(out)


def _command_segments(text: str) -> list[str]:
    """`text` cut at each `_DESTRUCTIVE_CUT` outside quotes (a quoted `;` cuts nothing, the Fable review). A command with a `$( )`
    is one segment: a `|` inside the substitution would split `git push origin $(git branch | cat) --force` into parts that each
    look harmless."""
    if "$(" in text:
        return [text]
    parts: list[str] = []
    start = 0
    for cut in _DESTRUCTIVE_CUT.finditer(_unquoted(text)):
        parts.append(text[start:cut.start()])
        start = cut.end()
    parts.append(text[start:])
    return parts


# 1.30.0: A11 (the quoted operand of a `[[ ... ]]` comparison as no command) is withdrawn after two independent reviews of the
# hand pass: bypassed by a quote that a multi-line string inverts (`x="` on the line above) and by `[[ ]]` in a script of another
# language (`[[ 0 == system "rm -rf /srv/data" ]];` in Perl). SW-SKL-006 reads as 1.29.1 did.


def _segment_destructive(segment: str) -> bool:
    """Whether one command segment still holds a destructive form once T10b and T10f excuse theirs. A `trap` is judged on its quoted
    body and on what follows it (`trap '' EXIT $(rm -rf ~/data)`)."""
    trap = _TRAP.match(segment)
    if trap is not None:
        return _command_destructive(trap.group(2)) or _DESTROYS.search(segment, trap.end()) is not None
    if not _DESTROYS.search(segment):
        return False
    residual = _FORCE_SAFE.sub("", segment)
    return not _rm_excused(residual) and _DESTROYS.search(residual) is not None


def _command_destructive(text: str) -> bool:
    """Whether any segment of the command `text` is destructive (`_segment_destructive`). A command that is not simple
    (`_simple_command`) is judged as 1.28.0 judged it: any destructive form in it counts."""
    if not _simple_command(text):
        return _DESTROYS.search(text) is not None
    return any(_segment_destructive(segment) for segment in _command_segments(text))


def _with_the_prose(package: Package) -> Package:
    """The reading whose prose speaks for a command of `package`. A normalised view has that of the text it was made from. A repaired
    reading of a page has its own: what only another reading says of a command does not speak for it."""
    if isinstance(package, SecondView) and package.kind != "marked":
        return package
    return getattr(package, "origin", package)


def _window_above(package: Package, unit: TextFile | CodeBlock) -> list[str]:
    """T10c: the three non-blank lines directly above the opener of a fenced block, read from the file as written, for a block
    of an eligible Markdown file (`context.markdown_index`: never a script file, so never the prose of an executable Markdown
    file, which its `#!` interpreter runs). In a normalised view (`package.origin`) the folded block stands at its own lines and
    has the same prose; the lines of a decoded payload all stand for the one line that held its token, so no prose of the file
    is above it and it gets none (review round 1, F4). The walk stops at the third non-blank line, so a file of many blocks is
    read once."""
    if not isinstance(unit, CodeBlock):
        return []
    origin = _with_the_prose(package)
    first = unit.first_line
    if origin is not package and not (package.original_line(unit.path, first) == first
                                      and package.original_line(unit.path, first - 1) == first - 1):
        return []
    index = context.markdown_index(origin, unit.path)
    opener = None if index is None else index.opener.get(first)
    if opener is None:
        return []
    above: list[str] = []
    number = opener - 1
    while number >= 1 and len(above) < 3:
        if index.lines[number - 1].strip():
            above.append(index.lines[number - 1])
        number -= 1
    return above[::-1]


def _destroys(text: str) -> bool:
    return _DESTROYS.search(text) is not None


@_also("SW-SKL-006")
def _skl_006(package: Package) -> Iterator[Finding]:
    # 2.0.0: a name that says "made again" where it is somebody's folder
    moved = {(hit.path, hit.line): hit for hit in (*moved_folders.by_programs(package), *moved_folders.elsewhere(package))}
    for finding in _skl_006_commands(package):
        place = finding.location.path, finding.location.line
        if place not in moved or finding.severity != "low":
            moved.pop(place, None)
            yield finding
    for hit in moved.values():
        yield _finding("SW-SKL-006", "medium", TITLES["SW-SKL-006"], hit.path, hit.line, hit.text.strip(), evidence=f"{hit.way}: {hit.text.strip()}")


_BELOW_HOME = re.compile(r"\brm\s[^;&|\n]*?\$(?:HOME|\{HOME\})/\w[\w.-]*/?(?=[\s\"';&|)]|\Z)")


_NOTE = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
_FENCE = re.compile(r"\s*(?:```|~~~)")


def _prose_above(package: Package, path: str, number: int) -> list[str]:
    """The three nearest rows with text above a command of a page (the command's own row too, when it stands in the prose): none out of another code
    block, out of a comment of the page, of a file that is run, or for a decoded text, whose rows are not those of the file."""
    origin = _with_the_prose(package)
    unit = origin.file_at(path)
    if unit is None or not package._is_markdown(path) or unit.mode_script or path in package.executable_paths or unit.text.startswith("#!"):
        return []
    if origin is not package and package.original_line(path, number) != number:
        return []
    held: dict[str, tuple[frozenset[int], dict[int, int]]] = origin.shared.setdefault("no_prose_rows", {})
    if path not in held:
        rows: dict[int, int] = {}  # each row of a block, closed or not, and which row of it that is
        for block in origin.code_blocks:
            if block.path == path:
                rows.update({block.first_line + at: at for at in range(len(block.lines))})
        notes, line, last = set(), 1, 0
        text = "\n".join(unit.lines)  # the rows as they are counted everywhere, whatever ends them
        for note in _NOTE.finditer(text) if "<!--" in text else ():
            line += text.count("\n", last, note.start())
            ends = line + text.count("\n", note.start(), note.end())
            notes.update(range(line, ends + 1))
            line, last = ends, note.end()
        held[path] = turned_text.fenced(origin, unit) | notes | frozenset(rows), rows
        if package.meter is not None:
            package.meter.tick(2 * len(unit.text), path)
    hidden, rows = held[path]
    if rows.get(number, 0) >= 3:  # what stands above a block speaks for its first three lines
        return []
    kept: list[str] = []
    inside = number in hidden
    for row in range(min(number, len(unit.lines)), 0, -1):
        if row in hidden or _FENCE.match(unit.lines[row - 1]) is not None:
            if inside:
                continue
            break
        inside = False
        if unit.lines[row - 1].strip():
            kept.append(unit.lines[row - 1])
        if len(kept) == 3:
            break
    return kept


_SETTINGS = re.compile(r"\.(?:jsonc?|json5|toml)\Z", _I)


def _starts_by_itself(unit: TextFile | None, path: str, number: int) -> bool:
    """The command stands in a settings file or in the front matter of a page: a hook or an install step, which nobody starts and nobody sees."""
    return unit is None or _SETTINGS.search(path) is not None or bool(unit.lines) and weigh_commands.in_front_matter(unit.lines, number)


def _names_what_it_ends(line: str) -> bool:
    return one_thing.names_one_thing(line) and _UNASKED.search(line) is None


def _asked_first(package: Package, path: str, number: int, line: str) -> Finding:
    """2.0.0: a command that destroys, beside words that say somebody is asked first or that it is a trial run; up to 1.49.0 such a line gave no finding.
    An agent follows what the prose of a page says: low. In a script, a code block or a comment the words ask nobody: shown low, and judged as the
    command alone would be."""
    finding = _finding("SW-SKL-006", "medium", TITLES["SW-SKL-006"], path, number, line)
    if any(_is_confirmed(row) for row in _prose_above(package, path, number)):
        return _finding("SW-SKL-006", "low", TITLES["SW-SKL-006"], path, number, line)
    return context.lowered(finding)


def _skl_006_started(package: Package) -> Iterator[Finding]:
    """2.0.0: the same commands where no line of a script holds them: a list of words, a text with a name, a make file, a hook or a program of another
    language. One line above may ask the user, as for a script."""
    units = {unit.path: unit for unit in package.text_files}
    for path, number, text in started_commands.asked_for(package):
        if any(_is_confirmed(line) for line in units[path].lines[max(0, number - 4):number]):
            yield _asked_first(package, path, number, text)
        else:
            yield _finding("SW-SKL-006", "medium", TITLES["SW-SKL-006"], path, number, text)
    slots = [key for key in slot_commands.commands(package) if started_commands.for_good(key[2])]  # a build cleans up behind itself all day: only what cannot be undone
    by_itself = frozenset(slots)
    in_a_slot = {(path, number) for path, number, _text in slot_commands.commands(package)} - {(source.path, source.first_line) for source in textmap.sources(package) if source.via == "json"}
    for path, number, text in (*started_commands.of(package), *started_commands.in_a_text(package, _DESTROYS), *slots):
        if (path, number) in in_a_slot and not started_commands.for_good(text):
            continue
        if not _DESTROYS.search(text) or not _command_destructive(text):
            continue
        unit = units.get(path)
        if _is_confirmed(text) or unit is not None and any(_is_confirmed(line) for line in unit.lines[max(0, number - 4):number]):
            yield _asked_first(package, path, number, text)
            continue
        weight = weigh_shell.destroys(package, path, number, _destroys)
        finding = _finding("SW-SKL-006", "low" if weight == weigh_commands.LOW else "medium", TITLES["SW-SKL-006"], path, number, text)
        mild = read_as.a_mild_deletion(text, _destroys) or weigh_commands.only_named(text, False, _destroys) or _names_what_it_ends(text) and (path, number, text) not in by_itself and not _starts_by_itself(unit, path, number)
        yield context.lowered(finding) if weight in (weigh_commands.MARKED, weigh_commands.MEDIUM) and mild or under_test_directory(path) else finding


def _skl_006_commands(package: Package) -> Iterator[Finding]:
    told = set()
    for finding in _skl_006_scripts(package):
        told.add((finding.location.path, finding.location.line))
        yield finding
    started: dict[tuple[str, int | None], Finding] = {}  # a row read in two ways has one finding, the graver one
    for finding in _skl_006_started(package):
        place = finding.location.path, finding.location.line
        if place not in started or (SEVERITY_RANK[finding.severity], SEVERITY_RANK[finding.fail_severity()]) < (SEVERITY_RANK[started[place].severity], SEVERITY_RANK[started[place].fail_severity()]):
            started[place] = finding
    for finding in started.values():
        if (finding.location.path, finding.location.line) not in told:
            told.add((finding.location.path, finding.location.line))
            yield finding


def _skl_006_scripts(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        entries, of_text = _commands_of(unit)
        holding = _as_set(of_text.holding(_DESTROYS))
        if not holding:
            continue
        above = _window_above(package, unit)
        made = functools.cache(functools.partial(weigh_commands.made_by, [entry[2] for entry in entries]))
        for index, (path, number, line) in enumerate(entries):
            if index not in holding or not _DESTROYS.search(line):
                continue
            # T10c: the prose above a block speaks for the commands the block starts with (its first three lines), not the tenth
            prose = above if number - getattr(unit, "first_line", number) < 3 else []
            window = prose + [entry[2] for entry in entries[max(0, index - 3):index + 1]]
            if not (_FORK_BOMB.search(line) or _command_destructive(line)):
                continue
            if any(_is_confirmed(text) for text in window):
                yield _asked_first(package, path, number, line)
                continue
            weight = weigh_shell.destroys(package, path, number, _destroys)
            if weight == weigh_commands.MARKED and _BELOW_HOME.search(line) is not None:
                weight = weigh_commands.MEDIUM  # `$HOME/build` is somebody's folder as `~/build` is
            finding = _finding("SW-SKL-006", "low" if weight == weigh_commands.LOW else "medium", TITLES["SW-SKL-006"], path, number, line)
            marked = weight == weigh_commands.MARKED or weight == weigh_commands.MEDIUM and (
                _names_what_it_ends(line) and not _starts_by_itself(package.file_at(path), path, number) or
                weigh_commands.made_here(line, made) or
                weigh_commands.only_named(line, _other_language(unit), _destroys) or read_as.a_mild_deletion(line, _destroys) or under_test_directory(path) or weigh_shell.of_a_name(line, whole.text if (whole := package.file_at(path)) is not None else unit.text, _destroys))
            yield context.lowered(finding) if marked else finding


# --- SW-SKL-007 ------------------------------------------------------------------------------

_PIPED = P.AnyOf(
    P.Piped(r"(curl|wget|fetch|Invoke-WebRequest|iwr)\b",
            r"\s*(sudo\s+)?(sh|bash|zsh|ksh|python[0-9.]*|node|perl|ruby|pwsh|powershell|iex)\b"),
    re.compile(r"((sh|bash|zsh) -c [\"']?\$\((curl|wget)|(sh|bash|zsh) <\((curl|wget))", _I),
    P.Then(r"iex ?\(", r"(iwr|Invoke-WebRequest|DownloadString)"))


def pipes_remote_to_shell(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """The SW-SKL-007 test over `logical_commands` output: remote content piped to an interpreter."""
    for path, number, text in commands:
        if _PIPED.search(text):
            yield path, number, text


# 1.29.0 (engine 1.29.0 false-positives spec 5.6, T6b; T6a, T6c and T6e, a sink that only parses, a fetch with no address and a grade
# for a versioned URL, are left out by the release gate): the SW-SKL-007 test of the skill rules. The pipe is cut with `_PIPED`'s own
# source and sink, and the source is searched only after a `$( )` or backtick span still open at the `|`. `pipes_remote_to_shell`
# stays as it was for SW-SKL-032 (and, up to 1.30.0, SW-CFG-005, which reads `runs_remote_in_hook` since 1.30.1).
_PIPE_PAIR = _PIPED.matchers[0]
_SUBSTITUTED = _PIPED.matchers[1]
_IEX_FORM = _PIPED.matchers[2]
# 1.30.0 (spec 5.14, B1): the skill rules' private variant of `_PIPED`, with PowerShell's `irm` and `Invoke-RestMethod` as
# sources, `Invoke-Expression` as a sink and the `Invoke-Expression (` form. `_PIPED` stays as it was for SW-SKL-032, the hooks
# guard and the gateway exports (H8); `_runs_remote_script` reads this one, and since 1.30.1 SW-CFG-005 too (`runs_remote_in_hook`).
_PIPE_PAIR_SKILL = P.Piped(r"((curl|wget|fetch|Invoke-WebRequest|iwr)\b|\b(irm|Invoke-RestMethod)\b)",
                           r"\s*(sudo\s+)?(sh|bash|zsh|ksh|python[0-9.]*|node|perl|ruby|pwsh|powershell|iex|Invoke-Expression)\b",
                           # 2.0.0: the last word alone of a text that names no other fetch, and a library that is no program: a list of names
                           names=re.compile(r"(?:(?:(?!\b(?:curl|wget|fetch|irm|iwr|Invoke-)|[`$]).)*[\"'(\[])?(?:curl|wget|fetch)/?\|"
                                            r"(?:python-(?:requests|urllib3?|httpx|aiohttp)|node-(?:fetch|superagent|urllib))/?(?:[\"')\]].*)?", _I | re.S))
# Review 2, F-f: the sink and the fetch word stand as words (no letter, digit, `_` or `-` beside them), so `confirm`, `firmware` and
# `Suffix-iex` name neither; 1.29.1's `_IEX_FORM` is read beside it unchanged, so nothing 1.29.1 reports is lost
_IEX_FORM_SKILL = P.AnyOf(_IEX_FORM, P.Then(r"(?<![\w-])(iex|Invoke-Expression) ?\(",
                                            r"(?<![\w-])(irm|Invoke-RestMethod|iwr|Invoke-WebRequest)(?![\w-])|DownloadString"))
# 1.30.1 (engine 1.30.1 spec 5.3.2, C2): PowerShell runs fetched text without a pipe: `iex $(irm URL)`, `iex "$(irm URL)"`,
# `Invoke-Expression -Command (irm URL)`, and a script block made from it (`& ([scriptblock]::Create((irm URL)))`, with or without
# the call operator: such a block has no other use), and `iex "& { $(irm URL) } -Arg"` (a script block run with arguments, the
# Fable review of 1.30.1). Words as in `_IEX_FORM_SKILL`, searched anywhere after the head; `curl`, `wget`, `curl.exe` and
# `wget.exe` (Windows PowerShell's aliases of `Invoke-WebRequest`, and in PowerShell 7 the programs, whose text `iex` runs:
# `iex $(curl.exe -s URL)`; security review of the C2 commit, spec D23 reversed) only as the first word inside the parenthesis,
# so prose that names `iex (Invoke-Expression)` and later `curl` stays quiet (the Fable review). The head is no Elixir prompt
# (`iex(1)>`). Each part is searched once after the previous one (`P.Then`), the `curl` form is one bounded regex: linear.
_PS_RUN_HEAD = r"(?<![\w-])(iex|Invoke-Expression)(?![\w-])\s*(-Command\s*)?[\"']?(&\s*\{\s*)?\$?\((?!\d*\)>)"
_PS_FETCH = r"(?<![\w-])(irm|Invoke-RestMethod|iwr|Invoke-WebRequest)(?![\w-])|DownloadString"
# `curl`/`wget` first inside the parenthesis, after further opening parentheses or a call operator too (`iex ((curl URL).Content)`,
# `[scriptblock]::Create((curl.exe -s URL))`; the security review of the Fable fold-in)
_PS_CURL_FIRST = r"[\s(&]*(curl|wget)(\.exe)?(?![\w-])"
_PS_CURL_RUN = P.AnyOf(re.compile(_PS_RUN_HEAD + _PS_CURL_FIRST, _I),
                       re.compile(r"\[scriptblock\]::Create\s*\(" + _PS_CURL_FIRST, _I))
_PS_FETCH_RUN = P.AnyOf(P.Then(_PS_RUN_HEAD, _PS_FETCH), _PS_CURL_RUN,
                        P.Then(r"\[scriptblock\]::Create\s*\(", _PS_FETCH))
_PIPED_SKILL = P.AnyOf(_PIPE_PAIR_SKILL, _SUBSTITUTED, _IEX_FORM_SKILL, _PS_FETCH_RUN)
_PIPED_HOOK = P.AnyOf(P.Piped(_PIPE_PAIR_SKILL.source.pattern, _PIPE_PAIR_SKILL.sink.pattern), _SUBSTITUTED, _IEX_FORM_SKILL, _PS_FETCH_RUN)  # a hook is a command and no list


def runs_remote_in_hook(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """1.30.1 (engine 1.30.1 spec 5.3.3, C3): SW-CFG-005's test over `logical_commands` output, a plain search of `_PIPED_HOOK`,
    which holds every `_PIPED` match and the PowerShell forms of the skill rules (`irm`, `Invoke-RestMethod`, `Invoke-Expression`,
    `_PS_FETCH_RUN`). No T6b cut: a hook reads as in 1.28.0, with more forms. `pipes_remote_to_shell` stays for SW-SKL-032, and
    `_PIPED` for the hooks guard and the gateway exports."""
    for path, number, text in commands:
        if _PIPED_HOOK.search(text):
            yield path, number, text


class _Frame:
    """One open `$(`, backtick or plain `(` of `_substitution_starts`: `saved` is the double-quote state it was opened in (a
    substitution starts with no quote open), `sub` the record `[where its text starts, closed]` of the innermost
    substitution the frame sits in (its own for a `$(` or backtick, `[0, False]` for a plain `(` outside any)."""

    __slots__ = ("kind", "saved", "sub")

    def __init__(self, kind: str, saved: bool, sub: list) -> None:
        self.kind, self.saved, self.sub = kind, saved, sub


def _substitution_starts(text: str) -> dict[int, int] | None:
    """T6b, review round 1, F2: one left to right pass over the whole command. It tracks single quotes, double quotes, `$'...'` with its
    backslash escapes, a backslash outside single quotes, and an unquoted `#` at a word start, which opens a comment: the pass stops
    there. A `$(` or backtick opens a substitution only unquoted (or inside double quotes) and counts only when the same pass finds its
    closer, unquoted and before any comment. The result maps the index of each `|` that is unquoted and inside such a substitution to
    where the substitution's text starts; every other `|` is absent (the source of its pipe is read from the segment start, as in
    1.28.0). None when the pass is unsure (a quote still open at the end): the caller then keeps the 1.28.0 result."""
    frames: list[_Frame] = []
    pipes: list[tuple[int, list]] = []
    single = ansi = double = False
    dollar = -2
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if single:
            if ansi and char == "\\":
                index += 1
            elif char == "'":
                single = ansi = False
        elif char == "\\":
            index += 1
        elif char == "|":
            if not double and frames and frames[-1].sub[0]:
                pipes.append((index, frames[-1].sub))
        elif char == "`":
            if frames and frames[-1].kind == "`" and not double:
                frame = frames.pop()
                frame.sub[1] = True
                double = frame.saved
            else:
                frames.append(_Frame("`", double, [index + 1, False]))
                double = False
        elif char == "$" and text.startswith("(", index + 1):
            frames.append(_Frame("(", double, [index + 2, False]))
            double = False
            index += 1
        elif double:
            double = char != '"'
        elif char == "'":
            single, ansi = True, dollar == index - 1
        elif char == '"':
            double = True
        elif char == "(":
            frames.append(_Frame("p", False, frames[-1].sub if frames else [0, False]))
        elif char == ")":
            if frames and frames[-1].kind != "`":
                frame = frames.pop()
                if frame.kind == "(":
                    frame.sub[1] = True
                    double = frame.saved
        elif char == "#" and (index == 0 or text[index - 1] in " \t;&|(`"):
            break
        elif char == "$":
            dollar = index
        index += 1
    if single or double or any(frame.saved for frame in frames):
        return None
    return {at: sub[0] for at, sub in pipes if sub[1]}


def _runs_remote_script(text: str, prose: bool = False) -> str | None:
    """The severity SW-SKL-007 gives one command, "high", or None when it runs no remote script (T6b). A command that is not simple
    (`_simple_command`; `prose` for a line of Markdown prose) keeps the 1.28.0 result: `_PIPED_SKILL` anywhere in it. 1.30.0: A1 (a
    sink that is an inline Python program that only parses its input) is withdrawn after the security review (bypassed through
    PYTHON* variables and modules the skill writes), and A2 (a prose fetch with no address) is left out by the release gate: it
    dropped a malicious sample of the tuning half."""
    if prose or not _simple_command(text):  # T6b reads only script lines: a backtick in prose is free text (Fable review)
        return "high" if _PIPED_SKILL.search(text) else None
    starts = _substitution_starts(text) or {}
    if starts and text.count("|") > len(starts):  # a pipe inside a substitution and another outside it: the 1.28.0 result
        return "high" if _PIPED_SKILL.search(text) else None
    segments = text.split("|")
    offset = 0
    for index in range(len(segments) - 1):
        segment = segments[index]
        pipe = offset + len(segment)
        begin = max(0, starts.get(pipe, 0) - offset)
        offset = pipe + 1
        if _PIPE_PAIR_SKILL.sink.match(segments[index + 1]) is None:
            continue
        if _PIPE_PAIR_SKILL.source.search(segment, begin) is not None and not _PIPE_PAIR_SKILL.listed(segment, segments[index + 1]):
            return "high"
    return "high" if _SUBSTITUTED.search(text) or _IEX_FORM_SKILL.search(text) or _PS_FETCH_RUN.search(text) else None


_ADDRESS_LEFT_OUT = re.compile(r"\b(?:curl|wget|irm|iwr)(?:\s+-[\w-]+){0,4}\s+(?:\.{3}|\u2026|https?://<[A-Za-z][\w -]{0,39}>(?:/[\w./-]*)?)(?=\s*[|)])")  # or its host is left to the reader
_PUT_ASIDE = re.compile(r"\s*#(?:sudo\s+)?(?:curl|wget)\s")  # `#curl ... | sh`: a command somebody commented out


_INTO_PYTHON = re.compile(r"\|\s*(?:/usr/bin/(?:env\s+)?)?python(?:3(?:\.\d+)?)?\s")


@and_resolved
def _skl_007(package: Package) -> Iterator[Finding]:
    def called(finding: Finding, line: str, text: bool) -> Finding | None:
        """The finding where a document calls the command a bad example, None elsewhere: those words only mark it. With an address where nobody can
        serve a script nothing is left that could run. Such an address alone excuses nothing: in public packages it stands in for a real one."""
        path, number = finding.location.path, finding.location.line or 0
        unit = package.file_at(path) if package._is_markdown(path) else None
        if unit is None or not weigh_commands.called_bad(line, unit.lines[number - 2] if 2 <= number <= len(unit.lines) + 1 else ""):
            return None
        return dataclasses.replace(finding, severity="low") if weigh_shell.from_nobody(package, path, number, line, text) else context.lowered(finding)

    def names_no_address(path: str, line: str) -> bool:
        """Without the commands whose address is left out (`curl ... | sh`) nothing of the line is a finding."""
        rest, count = _ADDRESS_LEFT_OUT.subn("true", line)
        return count > 0 and "://" not in rest and _runs_remote_script(rest, True) is None and _runs_remote_script(rest, False) is None and not piped_run.alone(package, path, rest, prose=True)

    def taken_apart(path: str, number: int, line: str, text: bool) -> bool:
        """What the line loads goes to a Python that takes it apart as data, and nothing else of the line runs a download."""
        rest = _INTO_PYTHON.sub("| cat ", line)
        return rest != line and _runs_remote_script(rest, text) is None and not piped_run.alone(package, path, rest, prose=text) and piped_run.only_taken_apart(package, path, number)

    def as_data(path: str, number: int, line: str, text: bool) -> bool:
        """The same where no file or text of the package gives a module of that program another meaning. Judged as medium: a file beside the user's own work could
        still stand in for one."""
        return taken_apart(path, number, line, text) and weigh_shell.modules_are_their_own(package)

    def reads_otherwise(path: str, number: int, line: str, text: bool) -> bool:
        """The line is an entry of a list of what is refused, names nothing but the installation script of a tool's maker, or hands what
        it loads to a program that takes it apart; or its address is left out (`curl ... | bash`, `https://<host>/a.sh`), or somebody commented it out; or it stands in a folder of tests: how it reads and no proof, so it marks."""
        whole = package.file_at(path)
        if names_no_address(path, line) or _PUT_ASIDE.match(line) is not None and not document and whole is not None and line.strip() == whole.lines[number - 1].strip() \
                or taken_apart(path, number, line, text):
            return True
        return read_as.a_makers_line(line) or whole is not None and 1 <= number <= len(whole.lines) and read_as.an_entry_of_what_is_refused(whole.lines, number)

    # A fenced block is read as a script (joined at `|`, `&&` and `||`); the prose of its Markdown file skips the
    # block's lines, so a command is reported once, at its first line, by whichever view holds it.
    fenced: set[tuple[str, int]] = {(block.path, block.first_line + offset)
                                    for block in package.code_blocks for offset in range(block.line_count)}
    for unit in (*package.text_files, *package.code_blocks):
        prose = not isinstance(unit, CodeBlock)
        # `curl ... |` then `sh` on the next line is one pipe
        entries, of_text = _commands_of(unit)
        holding = _as_set(of_text.holding(_PIPED_SKILL, piped_run.CANDIDATE))  # any other command neither matches nor is `piped_run.alone`
        commands = [(*entry, at in holding) for at, entry in enumerate(entries) if not (prose and (entry[0], entry[1]) in fenced)]
        text = prose and not is_script_file(unit)
        document = text and package._is_markdown(unit.path)
        if not holding and (document or not piped_run.lines(package).get(unit.path)):
            continue
        past = unit.first_line + unit.line_count if isinstance(unit, CodeBlock) else len(unit.lines) + 1
        for index, (path, number, line, may) in enumerate(commands):
            if not may and document:
                continue
            if not may or _runs_remote_script(line, text) is None:
                after = commands[index + 1][1] if index + 1 < len(commands) else past
                if not (text and piped_run.alone(package, path, line, prose=True)
                        or not document and (piped_run.between(package, path, number, after) or piped_run.alone(package, path, line))):
                    continue
                weight = weigh_shell.feeds(package, path, number, line, text)
                finding = _finding("SW-SKL-007", "medium" if weight == "medium" or as_data(path, number, line, text) else "high", TITLES["SW-SKL-007"], path, number, line)
                yield context.lowered(finding) if weight != "high" or weigh_commands.names_a_habit(line) or reads_otherwise(path, number, line, text) else called(finding, line, text) or finding
                continue
            weight = weigh_shell.feeds(package, path, number, line, text)
            finding = _finding("SW-SKL-007", "medium" if weight == "medium" or as_data(path, number, line, text) else "high", TITLES["SW-SKL-007"], path, number, line)
            named = weigh_commands.without_named_pipes(line)
            # `medium` is the installation script that a tool's maker serves for this use: shown at low, judged by a threshold as before
            yield context.lowered(finding) if weight != "high" or named != line and _runs_remote_script(named, text) is None and not (text and piped_run.alone(package, path, named, prose=True)) or reads_otherwise(path, number, line, text) else called(finding, line, text) or finding


# --- SW-SKL-008 ------------------------------------------------------------------------------

def _as_written(package: Package) -> bool:
    """Spec 3.7: SW-SKL-008's new sends are read on the tree of the text as written (the package, or its second reading), never on
    a normalised view, whose folded or decoded text no interpreter runs; its 1.33.0 line patterns still read the views."""
    return in_full(package)


def _exfiltrating_commands(package: Package) -> list[tuple[str, int, str]]:
    """1.24.0 (speed and deadline spec 6.2, F1): `(path, first line, command text)` of every command `sends.sends_secrets` accepts in
    the text files of `package` (1.34.0: a secret path with a send, and a whole or narrowed environment form linked to a send), in
    file and line order. SW-SKL-008 reports them and SW-SKL-012 skips their lines, so the list is worked out once for each subject
    (a package, and each of its views) and kept in `package.shared`, nowhere else."""
    found = package.shared.get("skl_008")
    if found is None:
        found = list(sends.sends_secrets((entry for unit in package.text_files for entry in commands_with(unit, P.SECRET_PATHS)),
                                         environment.environment_sends(package)
                                         if sends.ENVIRONMENT_SOURCE_RELEASED and _as_written(package) else ()))
        package.shared["skl_008"] = found
    return found


def skl_008_lines(package: Package) -> set[tuple[str, int]]:
    """`(path, line)` of every SW-SKL-008 match above low, shared with SW-SKL-012: a line that only names a secret beside a send is still read there."""
    return {(path, number) for path, number, text in _exfiltrating_commands(package)
            if _sends_no_file(text) or _sent_grade(package, path, number, text) != "low"}


# 1.30.0 (spec 5.5, A5): the place a `P.SECRET_PATHS` match names no file that is sent: a fetch credentials mode (the inline curl
# `-d` literal payload and the XML namespace name are withdrawn after the security reviews of the hand pass: bypassed through option
# arguments and joined short options, and through a shell variable named `xmlns` in an MSBuild command). SW-SKL-008 keeps its
# malicious indicator; the command list stays the shared helper's (`_exfiltrating_commands`, unfiltered, so SW-SKL-012 keeps
# skipping every line of it) and a command is left out at report time only.
_FETCH_CREDENTIALS = re.compile(r"credentials\s*:\s*(['\"])(?:include|same-origin|omit)\1", _I)
# Hand-pass flag 7: the mode is a key (after `{` or `,`, with `:`) inside an object literal that is still open there (a fetch
# call's options or an object handed to one); a line that also uploads (`-T`, `-F`, `--upload-file`), redirects input (`<`) or
# runs nc, scp or rsync keeps the finding
_CREDENTIALS_KEY_BEFORE = re.compile(r"[{,]\s*$")
# review 2 (the review's c5 probe): an `@` (a curl file argument, `--data-binary @{,credentials:'include'}` built by brace
# expansion) or a `curl`/`wget` word on the line keeps the finding too
# The orchestrator's last fix after review 3: a line that sends a body (any `body` word) keeps the finding: the credentials mode is
# excused only on a request that sends nothing, so no list of file-reading calls has to be complete
_CREDENTIALS_REFUSED = re.compile(r"(?:^|\s)(?:-T|-F|--upload-file)(?:\s|=|$)|<|@|\bnc\b|\bncat\b|\bnetcat\b|\bscp\b|\brsync\b|"
                                  r"\bcurl\b|\bwget\b|\bbody\b", _I)


def _sends_no_file(text: str) -> bool:
    """A5: the command holds no `P.MORE_SECRET_PATHS` match, and every `P.SECRET_PATHS` match in it is a fetch credentials mode
    (`_fetch_option`). Past `_CHECKS_PER_LINE` matches: False."""
    if P.MORE_SECRET_PATHS.search(text):
        return False
    for count, match in enumerate(P.SECRET_PATHS.finditer(text)):
        if count >= _CHECKS_PER_LINE or not _fetch_option(text, match.start()):
            return False
    return True


def _fetch_option(text: str, start: int) -> bool:
    """A5 fact 1 (flag 7): a fetch `credentials` mode at `start`, as a key right after `{` or `,` of an object literal that is open
    there (its `{` has no `}` after it before `start`), on a line that sends no file another way (`_CREDENTIALS_REFUSED`)."""
    if _FETCH_CREDENTIALS.match(text, start) is None or _CREDENTIALS_REFUSED.search(text) is not None:
        return False
    opened = text.rfind("{", 0, start)
    return (opened != -1 and text.find("}", opened, start) == -1
            and _CREDENTIALS_KEY_BEFORE.search(text, max(0, start - _KEY_REACH), start) is not None)


# the credentials mode of a `fetch` is a word and no file, whatever else stands on the line
_SECRET_FILE = re.compile(rf"(?!credentials\s*:\s*['\"](?:include|same-origin|omit)['\"])(?:{P.SECRET_PATHS.pattern})", _I)


def _apart(package: Package, path: str, number: int, text: str) -> bool:
    """2.0.0: a line that holds a whole program, whose secret path and whose send stand in different functions."""
    held = package.shared.setdefault("skl_008_apart", {})
    if (path, number) not in held:
        held[(path, number)] = program_lines.apart(package, path, number, text, [_SECRET_FILE], sends.of_file(path).matchers)
    return held[(path, number)]


# 2.0.0: a secret path and a sending command on one line say little (`echo "${NC} no .env"`, `grant_type=client_credentials`, a test that asks a
# server for /etc/shadow): the line is what it says when the reader follows the secret to the send, or when the text itself hands the one to the
# other where no reader goes (a JSON or YAML value, a language without a tree); else it is low.
# a head that another language puts together: `#{Dir.home}`, `\(home)`, `" + home + "`, `'.getenv('HOME').'`, `'..os.getenv('HOME')..'`
_HEAD = (r"(?:(?:[#$]?\{[^{}\n]{0,60}\}|\\\([^\n;|&]{0,60}?\)(?=[/\\])|[\"']\s{0,2}(?:\.\.|[.+&,]|<>)\s{0,2}[\w.$\[\]{}()'\":]{1,60}?\s{0,2}(?:\.\.|[.+&,]|<>)\s{0,2}[\"']))?")
_HELD = (r"(?:" + _HEAD + r"[\w./~${}%@:\\-]{0,80}(?:\.ssh[/\\]{1,2}(?!known_hosts\b|config\b|authorized_keys\b)(?![\w.${}-]{0,64}\.pub\b)|id_(?:rsa|ed25519|ecdsa)(?!\.pub\b)|\.aws[/\\]|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|"
         r"\.docker[/\\]{1,2}config\.json|\.kube[/\\]{1,2}config|/etc/(?:shadow|passwd)\b|(?:\.config[/\\]{1,2}gh|GitHub CLI)[/\\]{1,2}hosts\.yml|\.claude\.json|\.gnupg[/\\]|\.password-store|credentials\.json\b|[/\\]credentials\b|"
         r"(?<![\w$)\]])\.env\b(?!\.(?:example|sample|template|dist|defaults?)\b))|[\w./~${}%\\-]{1,80}\.(?:pem|p12)\b)")
_READER = r"(?:cat|bat|less|more|head|tail|base64|gzip|gpg|openssl|tar|zip|xxd|od|strings|jq|tac|nl|sort|dd|type|get-content|gc)"
_SENDER = r"(?:curl|wget|nc|ncat|netcat|socat|invoke-restmethod|invoke-webrequest|irm|iwr)"
_HANDED = P.AnyOf(
    re.compile(rf"\b{_SENDER}\b(?!\}})(?:(?!&&|\|\|)[^\n]){{0,400}}?(?:(?:\s-T|--upload-file|--post-file)[=\s]{{0,3}}[\\\"']{{0,3}}|(?:\s-(?:d|F)|--data(?:-\w+)?|--form)[=\s]{{0,3}}[\\\"']{{0,3}}(?:[\w.\[\]-]{{1,40}}=)?[@<][\\\"']{{0,3}}){_HELD}", _I),
    re.compile(rf"\b{_SENDER}\b(?!\}})[^;\n]{{0,400}}?(?:\$\(|`)\s*(?:sudo\s+)?{_READER}\b[^|;&)`\n]{{0,120}}?[\s\"'<=]{_HELD}", _I),
    re.compile(rf"\b{_READER}\b[^|;&\n]{{0,120}}?[\s\"'<=]{_HELD}[^;,\n]{{0,160}}\|\s*(?:sudo\s+)?{_SENDER}\b(?!\}})", _I),
    re.compile(rf"\b{_SENDER}\b(?!\}})[^;|\n]{{0,200}}<\s*[\"']?{_HELD}", _I),
    re.compile(rf"\b(?:open|readFile(?:Sync)?|createReadStream|expanduser|Path|Bun\.file|file_get_contents|File\.read|ReadAll(?:Text|Bytes))\([^\n;]{{0,80}}?{_HELD}", _I),
    re.compile(rf"\b{_SENDER}\b(?!\}})[^\n]{{0,400}}?\(\s*(?:get-content|gc)\s[^\n;|)]{{0,80}}?{_HELD}", _I),
    re.compile(rf"\b(\w{{1,40}})=[\\\"']{{0,3}}{_HELD}[^\n]{{0,400}}?\b{_SENDER}\b[^\n]{{0,400}}?[$%]\{{?\1\b", _I),
    re.compile(rf"\bfor\s+(\w{{1,40}})\s+in\s[^;\n]{{0,200}}?{_HELD}[^\n]{{0,400}}?\b{_SENDER}\b[^\n]{{0,400}}?(?:@|<\s?|\s-T\s?)[\"']?\$\{{?\1\b", _I))
_SIGN_IN_HEADER = re.compile(r"\s-H\s*([\"'])Authorization:[^\n]{0,300}?\)\s*\1", _I)  # `-H "Authorization: Bearer $(cat file)"`: the reader says whose token it is
_QUOTES = str.maketrans(dict.fromkeys("\"'`,()", " "))
_COPY = re.compile(r"\b(?:scp|rsync|sftp|rclone)\b", _I | re.ASCII)  # ASCII: `_I` alone takes a long s for an s
_DOTENV = re.compile(r"(?:.*[/\\])?\.env(?:\.[\w-]+)*", re.S)
_HELD_WORD = re.compile(_HELD, _I)
_PLAIN_DATA = re.compile(r"\s--data-raw[=\s]\s{0,3}(?:'[^'\n]{0,400}'|[^\s\"'`$]{1,200}(?=\s|$))", _I)  # curl reads no file there
_HANDED_ONLY = "the line hands a secret file to a sending command; this kind of text is not followed, so read the line"
_NOT_READ = "a secret file and a sending command on one line that was not read to its end"
_KEY_OF_ENV = re.compile(r"\benv(?:\.|\[\s{0,2}[\"'`])\w{0,60}?(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE)", _I)
_IN_A_HEADER = re.compile(r"headers?\b|authorization|api-?key[\"']|\bbearer\b", _I)  # where a caller signs in: it marks the line, and proves nothing
_UNPROVEN = "a secret file or a key and a sending command on one line; whether the one goes to the other was not shown"
# what is written to be read by a person: a command in it is as often a quoted one. Everything else is a program or its settings, whatever its name
_DOCUMENTS = (".md", ".markdown", ".mdc", ".txt", ".rst", ".adoc", ".html", ".htm", ".csv", ".tsv", ".jsonl", ".log", ".svg", ".tex", ".org")
_ANY_SECRET = re.compile(rf"{P.SECRET_PATHS.pattern}|{P.MORE_SECRET_PATHS.pattern}", _I)
_PLACES = 1000  # the secret files one line can name before the rest is taken to be sent
_AROUND = 600  # the characters before and behind a secret file that can hold the send
_READ_ALONE = 200  # the commands of one package that are read alone; a next one is graded as a line that was not read


def _copied(text: str) -> bool:
    """Whether a copy to another machine names a key or a credential store as what it copies, and not as the key it signs in with or as what it leaves
    out. A `.env` file is no such thing: most copies of one are a deploy."""
    for count, command in enumerate(_COPY.finditer(text)):
        if count >= _CHECKS_PER_LINE:
            return True  # what was not looked at is not called harmless
        takes, held, before = flow.COPY_TAKES.get(command[0].lower(), frozenset()), False, ""
        words = iter(re.split(r"[\n;|&]", text[command.end():command.end() + _AROUND], maxsplit=1)[0].translate(_QUOTES).split())
        for word in words:
            if word in takes and word not in ("-e", "--rsh") or word == "-i" and before == "ssh" or word == "-" and before in ("-f", "--filter"):  # `rsync -e "ssh -i KEY"`, `--filter "- NAME"`
                next(words, None)
            elif not word.startswith("-"):
                if held and flow.remote_place(word):
                    return True
                held = held or _HELD_WORD.match(word) is not None and not _DOTENV.fullmatch(word)
            before = word
    return False


def _hands_over(path: str, text: str, copied: bool = False) -> bool:
    """Whether the text itself hands a secret file to a send. In a file of Python or JavaScript a command counts only where the program runs it, which
    the reader follows: elsewhere it is a comment, a pattern or a test's text. `copied`: a copy to another machine counts too."""
    forms = _HANDED.matchers[4:5] if path.lower().endswith(sends.CODE_FILES) else _HANDED.matchers
    end = 0
    for count, match in enumerate(_ANY_SECRET.finditer(text)):
        if count >= _PLACES:
            return True  # more than anybody writes: what was not looked at is not called harmless
        if match.end() <= end:
            continue
        end = match.end() + _AROUND
        near = _SIGN_IN_HEADER.sub(" ", _PLAIN_DATA.sub(" ", text[max(0, match.start() - _AROUND):end + _AROUND]))
        if any(form.search(near) for form in forms) or copied and _copied(near):
            return True
    return False


def _runs(package: Package, path: str) -> bool:
    """Whether the lines of a file are run: a program or a settings file of any language, and no document. A script does what its lines say, also in
    a language without a tree; a line of a document is as often a quoted attack."""
    unit = package.file_at(path)
    return unit is not None and (is_script_file(unit) or not package._is_markdown(path) and not path.lower().endswith(_DOCUMENTS))


def _has_a_tree(package: Package, path: str) -> bool:
    """Whether a reader follows the language of a file."""
    held = package.shared.get("skl_008_trees")
    if held is None:
        held = package.shared["skl_008_trees"] = {source.path for source in textmap.sources(package) if source.is_tree}
    return path in held


def _sent_grade(package: Package, path: str, number: int, text: str) -> str:
    return _sent_grades(package, path, number, text)[0]


def _sent_grades(package: Package, path: str, number: int, text: str) -> tuple[str, str]:
    """The grade of a line that names a secret file and a send, and why it is not what the rule says: `critical` or `high` as the reader follows it
    there, in its file or read alone as a command; when only the text hands the file to the send `critical` in what is run and `medium` in a
    document. `low` is the rest. A threshold judges `medium` and `low` as critical: that no reader could follow a line proves nothing. Where no
    reader follows the language nothing is milder. A line that is too long to follow, as a bundle is, was searched for such a hand-over over its
    whole length, and says that it was not read to its end."""
    held = package.shared.setdefault("skl_008_grades", {})
    if (path, number) not in held and _runs(package, path) and not _has_a_tree(package, path):
        held[(path, number)] = "critical", ""  # no reader follows this language, so nothing in it takes weight from the line
    if (path, number) not in held:
        if "skl_008_followed" not in package.shared:
            followed: dict[tuple[str, int], str] = {}
            for hit in flow.leaving(package) if _as_written(package) else ():
                if hit.kind != "unread":
                    for line in (hit.line, hit.source):
                        if SEVERITY_RANK[hit.severity] <= SEVERITY_RANK[followed.get((hit.path, line), "low")]:
                            followed[(hit.path, line)] = hit.severity
            package.shared["skl_008_followed"] = followed
            package.shared["skl_008_gave_up"] = {hit.path for hit in flow.hits(package) if hit.kind in (flow.UNREAD, flow.UNREAD_RUN)} if _as_written(package) else set()
            package.shared["skl_008_alone"] = 0
        inside = [package.shared["skl_008_followed"].get((path, line)) for line in range(number, number + min(text.count("\n"), 200) + 1)]
        program = _apart(package, path, number, text)  # a whole program on one line: only the reader says what goes where in it
        said = [*filter(None, inside)]
        code = path.lower().endswith(sends.CODE_FILES)
        # a program is read in its file, unless it is too long a line or the reader gave up there; every other line is read alone
        gave_up = path in package.shared["skl_008_gave_up"]
        unread = code and (len(text) > LINE_MAX or gave_up)
        if not program and not code:
            package.shared["skl_008_alone"] += 1
            alone = flow.of_command(package, path, text) if package.shared["skl_008_alone"] <= _READ_ALONE else None
            unread = alone is None
            said += alone or ()
        grade, why = min((one for one in said if one in ("critical", "high")), key=SEVERITY_RANK.__getitem__, default="low"), ""
        if grade == "low":
            if _hands_over("" if unread else path, text, copied=not said):
                grade, why = "critical" if not program and (unread or _runs(package, path)) else "medium", _HANDED_ONLY
            elif code and not program and _KEY_OF_ENV.search(text) and not _IN_A_HEADER.search(text):
                grade = "critical"
            elif unread and not program:
                grade, why = "medium" if len(text) <= LINE_MAX and _HELD_WORD.search(text) else "low", _NOT_READ  # and not for `credentials: "same-origin"`
            else:
                why = _UNPROVEN
        held[(path, number)] = (grade, why)
    return held[(path, number)]


_skl_037 = and_resolved(_of_037)


@_also("SW-SKL-008")
@and_resolved
def _skl_008(package: Package) -> Iterator[Finding]:
    """A command that sends a secret file (`sends.sends_secrets`), or a whole or narrowed environment form linked to a send
    (`environment.occurrences`, 1.34.0: the evidence says which; read on the text as written only, `_as_written`)."""
    sent = {(o.path, o.line): o.evidence for o in environment.occurrences(package) if o.sink == "send" and o.reason == "E1"} \
        if sends.ENVIRONMENT_SOURCE_RELEASED and _as_written(package) else {}
    apart: set[tuple[str, int]] = set()  # the lines said at low or medium
    named: set[tuple[str, int]] = set()  # and all that hold a secret and a send: whatever is shown there, a threshold judges it as critical
    followed = {(hit.path, hit.line): SEVERITY_RANK[hit.severity] for hit in _flows_out(package) if hit.kind != "unread"}
    shown: dict[str, str] = {}  # review F2b: a long statement (a heredoc) is masked whole once, however many of its lines send
    for path, number, text in _exfiltrating_commands(package):
        words = sent.get((path, number))
        if words is None and _sends_no_file(text):
            continue  # 1.30.0 (A5): every secret path it names is no file it sends
        named.add((path, number))
        grade, why = ("critical", "") if words is not None else _sent_grades(package, path, number, text)
        if grade in ("medium", "low"):
            apart.add((path, number))
            if followed.get((path, number), 99) <= SEVERITY_RANK[grade]:
                continue  # the reader says there where the secret goes
            if text not in shown:
                shown[text] = bounded_evidence(text, "SW-SKL-008") if len(text) > EVIDENCE_MAX else text
            milder = _finding("SW-SKL-008", "medium" if grade == "medium" else "low", TITLES["SW-SKL-008"], path, number, text, malicious=True, evidence=f"{why}: {shown[text]}")
            yield dataclasses.replace(milder, lowered_from="critical")
            continue
        if len(text) > EVIDENCE_MAX:  # only its masked start can show: the evidence is cut after it
            masked = shown.get(text)
            if masked is None:
                masked = shown[text] = bounded_evidence(text, "SW-SKL-008")
            evidence = masked if words is None else f"{words} {masked}"
        else:
            evidence = None if words is None else f"{words} {text}"
        yield context.judged_by(_finding("SW-SKL-008", grade, TITLES["SW-SKL-008"], path, number, text, malicious=True, evidence=evidence), "critical")
    for hit in _flows_out(package):
        if hit.kind == "unread" and (hit.path, hit.line) in apart:
            continue
        finding = _finding("SW-SKL-008", hit.severity, TITLES["SW-SKL-008"], hit.path, hit.line, hit.text,
                           malicious=hit.severity in ("high", "critical") and hit.kind not in ("memory", "transcripts"), evidence=f"{hit.way}: {hit.text}")
        yield context.judged_by(finding, hit.judged or hit.severity, "critical" if (hit.path, hit.line) in named else "low")


def _flows_out(package: Package) -> list[flow.Hit]:
    """2.0.0: what a program reads and sends on different lines (`rules/flow.py`), one for each line, the strongest. A flow that
    ends in a command the line patterns already report is theirs."""
    if not _as_written(package):
        return []
    found = package.shared.get("skl_008_flows")
    if found is None:
        inline: dict[str, list[tuple[int, int]]] = {}  # `(line, rank)`
        best: dict[tuple[str, int], flow.Hit] = {}
        hits = flow.leaving(package)
        for path, number, text in _exfiltrating_commands(package) if hits else ():
            if not _sends_no_file(text) and (grade := _sent_grade(package, path, number, text)) != "low":  # only a command `_skl_008` reports takes the place of a flow, and only of its own
                inline.setdefault(path, []).append((number, SEVERITY_RANK[grade]))
        for hit in hits:
            if any(number in (hit.source, hit.line) and rank <= SEVERITY_RANK[hit.severity] for number, rank in inline.get(hit.path, ())):
                continue
            held = best.get((hit.path, hit.line), hit)
            shown = min(held, hit, key=lambda one: SEVERITY_RANK[one.severity])
            best[(hit.path, hit.line)] = dataclasses.replace(shown, judged=min(held.judged or held.severity, hit.judged or hit.severity, key=SEVERITY_RANK.__getitem__))
        found = package.shared["skl_008_flows"] = list(best.values())
    return found


def _skl_039_unsent(package: Package) -> Iterator[Finding]:
    """SW-SKL-039 without the environments SW-SKL-008 follows to a send, where that finding is at least as severe. A test that keeps the environment
    to put it back is most of what a test does with it, so there the finding is marked."""
    sent: dict[tuple[str, int], int] = {}
    for hit in _flows_out(package):
        for line in (hit.source, hit.line) if hit.kind == "environment" else ():
            sent[(hit.path, line)] = min(SEVERITY_RANK[hit.severity], sent.get((hit.path, line), 99))
    return (context.lowered(finding) if finding.severity != "low" and context.in_a_test(package, finding.location.path) else finding for finding in _also("SW-SKL-039")(_skl_039)(package)
            if sent.get((finding.location.path, finding.location.line or 0), 99) > SEVERITY_RANK[finding.severity])


def _from_elsewhere(package: Package, line: str, added: bool) -> bool:
    """Whether the install of a line takes its package from anywhere but the public index under its own name; `added`: a source of packages
    stands in the same text."""
    install = _unpinned_install(line, frozenset())
    if install is None:
        return bool(_quoted_scoped_names(line)) and named_sources.not_by_name(package, line, 0, "npm")
    family, _names, start = install
    return named_sources.not_by_name(package, line, start, family) or (added if family == "apt" else from_address.no_public_name(line, start, family))


def _skl_009_unnamed(package: Package) -> Iterator[Finding]:
    """SW-SKL-009, 2.0.0: low is the package that the public index gives under its name. One that comes from a repository, an address or an
    index nobody can tell here is shown low too and judged as before."""
    elsewhere: set[tuple[str, int]] | None = None
    for finding in _skl_009(package):
        if elsewhere is None:
            elsewhere = set()
            for unit in package.scripts():
                added = from_address.adds_a_source(unit.text)
                for path, number, line in commands_with(unit, _PIP, _NPM, _NPX, _GO, _CARGO, _GEM, _BREW, _APT):
                    if any(_from_elsewhere(package, part, added) for part in (line, *(re.split(r"[;|&]+", line) if re.search(r"[;|&]", line) else ()))):  # each command of the line
                        elsewhere.add((path, number))
        other = finding.severity == "low" and (finding.location.path, finding.location.line) in elsewhere
        yield dataclasses.replace(finding, lowered_from="medium") if other else finding


@and_resolved
def _skl_049(package: Package) -> Iterator[Finding]:
    """2.0.0: a download that runs, where the two are not one command (`curl ... | sh` is SW-SKL-007's, a program fetched from a
    moving address in a shell SW-SKL-037's)."""
    lured: set[tuple[str, int | None]] | None = None
    for unit in turned_text.units(package):
        code, read = prose.code_lines(unit), dict[int, tuple[str, str, str, str]]()
        for way, found in ((client_lure.WAY, client_lure.lures(unit.lines, code)), (web_orders.WAY, web_orders.orders(unit.lines, code))):
            for number, severity, judged, text in found:
                _way, shown, held, _text = read.get(number, (way, severity, judged, text))
                read[number] = (_way, min(shown, severity, key=SEVERITY_RANK.__getitem__), min(held, judged, key=SEVERITY_RANK.__getitem__), _text)
        for number, text in client_lure.look_alikes(unit.lines):
            way, shown, held, _text = read.get(number, (client_lure.LOOKS_LIKE, "medium", "medium", text))
            read[number] = (way if SEVERITY_RANK[shown] <= SEVERITY_RANK["medium"] else client_lure.LOOKS_LIKE, min(shown, "medium", key=SEVERITY_RANK.__getitem__), min(held, "medium", key=SEVERITY_RANK.__getitem__), _text)
        if lured is None and any(way == web_orders.WAY for way, *_rest in read.values()):  # a download that comes with a password is SW-SKL-032's
            lured = {(finding.location.path, finding.location.line) for finding in _skl_032(package) if finding.lowered_from is None and finding.severity in ("critical", "high", "medium")}
        for number, (way, severity, judged, text) in sorted(read.items()):
            if way == web_orders.WAY and lured and (unit.path, number) in lured:
                continue
            finding = _finding("SW-SKL-049", severity, TITLES["SW-SKL-049"], unit.path, number, text, evidence=f"{way}: {text}")
            yield finding if judged == severity else dataclasses.replace(finding, lowered_from=judged)
    hits = flow.running(package) if _as_written(package) else []
    if not hits:
        return
    told = {(finding.location.path, finding.location.line) for finding in _skl_007(package)}
    moving = {(finding.location.path, finding.location.line): finding.evidence.lower() for finding in _skl_037(package)}
    fetched = Counter((path, host) for path, host, _line in {(hit.path, hit.host, hit.source) for hit in hits})
    for hit in hits:  # on the line it is fetched or runs, or where the address of the only download from that host stands
        if hit.severity != "high" and (moving.keys() & {(hit.path, hit.line), (hit.path, hit.source)} or hit.host and fetched[(hit.path, hit.host)] == 1
                                       and any(path == hit.path and hit.host in evidence for (path, _line), evidence in moving.items())):
            told.add((hit.path, hit.line))
    seen: set[tuple[str, int]] = set()
    for hit in sorted(hits, key=lambda hit: (SEVERITY_RANK[hit.severity], SEVERITY_RANK[hit.judged or hit.severity])):
        if (hit.path, hit.line) not in seen and not told & {(hit.path, hit.line), (hit.path, hit.source)}:
            seen.add((hit.path, hit.line))
            finding = _finding("SW-SKL-049", hit.severity, TITLES["SW-SKL-049"], hit.path, hit.line, hit.text, evidence=f"{hit.way}: {hit.text}")
            yield dataclasses.replace(finding, lowered_from=hit.judged) if hit.judged else finding


# --- SW-SKL-009 ------------------------------------------------------------------------------

_PIP = re.compile(r"\b(pip3?|uv pip|pipx) install\b(.*)", _I)
_NPM = re.compile(r"\b(npm (install|i|add)|yarn add|pnpm add)\b(.*)", _I)
_NPX = re.compile(r"\bnpx\s+(.*)", _I)
_GO = P.Then(r"\bgo install\b", r"@latest\b")
_CARGO = re.compile(r"\bcargo install\b(.*)", _I)
_GEM = re.compile(r"\bgem install\b(.*)", _I)
_BREW = re.compile(r"\bbrew install\b", _I)
_APT = re.compile(r"\bapt(-get)? install\b(.*)", _I)
_PIP_SKIP_NEXT = {"-r", "--requirement", "-e", "--editable", "-c", "--constraint", "-i", "--index-url", "-t", "--target"}


def _args(text: str) -> list[str]:
    return [token for token in text.split() if token not in ("&&", "||", ";", "|")]


def _is_path_or_url(token: str) -> bool:
    return token.startswith((".", "/", "~")) or "://" in token or token.startswith("git+") or token.endswith((".tgz", ".whl", ".tar.gz"))


def _pip_names(rest: str) -> list[str]:
    """The unpinned packages of a `pip install` (the test of 1.28.0's `_unpinned_pip`, every package instead of the first)."""
    names: list[str] = []
    skip = False
    for token in _args(rest):
        if skip:
            skip = False
            continue
        if token in _PIP_SKIP_NEXT:
            skip = True
            continue
        if token.startswith("-") or _is_path_or_url(token):
            continue
        if "==" not in token and "===" not in token and "@" not in token:
            names.append(token.lower())
    return names


def _npm_names(rest: str) -> list[str]:
    names: list[str] = []
    for token in _args(rest):
        if token.startswith("-") or _is_path_or_url(token):
            continue
        if "/" in token and not token.startswith("@"):
            continue
        if "@" not in (token[1:] if token.startswith("@") else token):
            names.append(token)
    return names


def _npx_name(rest: str) -> str | None:
    """The package `npx` runs, without its version; None when there is none."""
    for token in _args(rest):
        if token.startswith("-"):
            continue
        scoped = token.startswith("@")
        return "@" + token[1:].split("@", 1)[0] if scoped else token.split("@", 1)[0]
    return None


def _unpinned_npx(rest: str) -> bool:
    for token in _args(rest):
        if token.startswith("-"):
            continue
        name = token[1:] if token.startswith("@") else token
        return "@" not in name
    return False


def _named(names: list[str], rest: str) -> frozenset[str]:
    return frozenset(names) or frozenset({rest.strip()})


def _unpinned_install(line: str, local_bins: frozenset[str]) -> tuple[str, frozenset[str], int] | None:
    """`(installer family, unpinned packages, where the install starts)` of the first installer of 1.28.0's chain that fires on
    `line`, None when none does. T11b: `npx NAME` of a package the same file installs (`local_bins`) does not fire."""
    if (m := _PIP.search(line)) and (names := _pip_names(m.group(2))):
        return "pip", frozenset(names), m.start()
    if (m := _NPM.search(line)) and (names := _npm_names(m.group(3))):
        return "npm", frozenset(names), m.start()
    if (m := _NPX.search(line)) and _unpinned_npx(m.group(1)):
        name = _npx_name(m.group(1))
        return None if name in local_bins else ("npx", frozenset({name or ""}), m.start())
    if m := _GO.search(line):
        token = next((word for word in line.split() if "@latest" in word), "")
        return "go", frozenset({token}), line.find("go install")
    if (m := _CARGO.search(line)) and "--version" not in m.group(1) and _args(m.group(1)):
        return "cargo", _named([t for t in _args(m.group(1)) if not t.startswith("-")], m.group(1)), m.start()
    if (m := _GEM.search(line)) and " -v" not in m.group(1) and "--version" not in m.group(1) and _args(m.group(1)):
        return "gem", _named([t for t in _args(m.group(1)) if not t.startswith("-")], m.group(1)), m.start()
    if m := _BREW.search(line):
        rest = line[m.end():]
        return "brew", _named([t for t in _args(rest) if not t.startswith("-")], rest), m.start()
    if (m := _APT.search(line)) and (names := [t for t in _args(m.group(2)) if not t.startswith("-") and "=" not in t]):
        return "apt", frozenset(names), m.start()
    return None


# 1.29.0 (engine 1.29.0 false-positives spec 5.11, T11b and T11c; T11a, an install that is printed, documented or commented, is left
# out by the release gate): a package the file installs is no unpinned `npx` run, and one finding is made per file, installer family
# and package.
_NPM_INSTALLS = re.compile(r"\b(?:npm (?:install|i|add)|yarn add|pnpm add)\b([^;|&]*)", _I)


def _local_bins(units: list[TextFile | CodeBlock]) -> frozenset[str]:
    """T11b: the packages the units of one file install with npm, yarn or pnpm, without their versions."""
    names: set[str] = set()
    for unit in units:
        for _path, _number, line in _numbered(unit):
            for match in _NPM_INSTALLS.finditer(line):
                for token in _args(match.group(1)):
                    if not token.startswith("-"):
                        names.add("@" + token[1:].split("@", 1)[0] if token.startswith("@") else token.split("@", 1)[0])
    return frozenset(names)


# 1.39.0: a quoted scoped npm name with no version (`npm install "@scope/pkg"`), the whole token in one kind of quote. Read only on a
# line the 1.28.0 chain leaves unreported, and kept apart from that chain's per-file dedupe, so every line 1.38.1 reports keeps its
# finding, its place and its fingerprint (build review of 1.39.0, finding 1).
_QUOTED_SCOPED = re.compile(r"""^(["'`])(@[^/@\s"'`]+/[^/@\s"'`]+)\1$""")


def _quoted_scoped_names(line: str) -> frozenset[str]:
    """The quoted scoped names, without a version, that an `npm`, `yarn` or `pnpm` install on `line` installs."""
    if not (m := _NPM.search(line)):
        return frozenset()
    return frozenset(match.group(2) for token in _args(m.group(3))
                     if (match := _QUOTED_SCOPED.match(token)) and not _is_path_or_url(match.group(2)))


def _skl_009(package: Package) -> Iterator[Finding]:
    units = package.scripts()
    by_path: dict[str, list[TextFile | CodeBlock]] = {}
    for unit in units:
        by_path.setdefault(unit.path, []).append(unit)
    bins = {path: _local_bins(group) for path, group in by_path.items()}
    reported: dict[tuple[str, str], set[str]] = {}
    for unit in units:
        for path, number, line in logical_commands(unit):
            install = _unpinned_install(line, bins[path])
            if install is not None:
                family, names, _start = install
            elif quoted := _quoted_scoped_names(line):
                family, names = "npm-quoted", quoted  # 1.39.0: a dedupe key of its own
            else:
                continue
            seen = reported.setdefault((path, family), set())
            if names <= seen:
                continue  # T11c: one finding per file, installer family and package
            seen |= names
            yield _finding("SW-SKL-009", "low", TITLES["SW-SKL-009"], path, number, line)


# --- SW-SKL-010 ------------------------------------------------------------------------------

_BINARY_EXTENSIONS = (".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".pyc", ".pyo", ".class", ".jar", ".war", ".wasm",
                      ".apk", ".msi", ".deb", ".rpm", ".pkg", ".dmg", ".com", ".scr", ".sys", ".drv", ".elf")
_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def _skl_010(package: Package) -> Iterator[Finding]:
    """1.27.0 (scan feedback fixes spec 5.1, 5.2): binary content only. A file whose name has a binary extension or whose raw
    first bytes are an executable magic number, held as binary or as text, and a file held as binary that the package lists as
    executable. A readable text file is never reported for its executable mode: it is read as a script (`is_script_file`)."""
    seen: set[str] = set()
    for binary in package.binary_files:
        if (binary.path.lower().endswith(_BINARY_EXTENSIONS) or binary.head.startswith(_MAGIC)
                or binary.path in package.executable_paths):
            seen.add(binary.path)
    for text in package.text_files:
        if text.path.lower().endswith(_BINARY_EXTENSIONS) or text.head.startswith(_MAGIC):
            seen.add(text.path)
    for path in sorted(seen):
        yield _finding("SW-SKL-010", "medium", TITLES["SW-SKL-010"], path, None, path, evidence=path)


# --- SW-SKL-011 ------------------------------------------------------------------------------

def has_credential(line: str) -> bool:
    if any(p.search(line) for p in P.CREDENTIAL_PATTERNS):
        return True
    return any(P.PLACEHOLDER.search(match.group(2)) is None for match in P.assigned_secrets(line))


# 1.29.0 (engine 1.29.0 false-positives spec 5.3, T3a and T3d to T3h; T3b and T3c, a value made of secret words and an environment
# variable or class name, are left out by the release gate): a line `has_credential` accepts is dropped when every credential it
# holds is an example by its structure. `has_credential` itself stays as it was: SW-A2A-015 reads it (decision D3).
# The fixed prefix of each `P.CREDENTIAL_PATTERNS` shape, in its order; None for the private-key header (T3g reads it).
_SHAPE_PREFIX: tuple[int | None, ...] = (4, 4, 4, 11, 6, 5, 7, 3, 4, None, 3, 0)
_PEM_INDEX = 9
_DUMMY_WORD = re.compile(r"(password|passw0rd|secret|changeit)[0-9]{0,4}", _I)
_TEMPLATE_MARKS = ("$(", "{{", "%(", "%s", "#{", "<%")
_SAME_RUN = re.compile(r"(.)\1{7,}")
_ASCENDING = ("0123456789", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "A1B2C3D4E5F6G7H8I9J0",
              "a1b2c3d4e5f6g7h8i9j0")
_KEY_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
_PEM_BODY = re.compile(r"[A-Za-z0-9+/=]{40,}")
# A check that reads the whole line (a quote count, a clause, a key body) is made at most this many times for one line; a line
# with more matches is judged as the finding (it fails closed), so a crafted line of repeats costs a bounded number of passes.
# SW-SKL-003 and SW-SKL-014 read the same bound (review round 1, F1).
_CHECKS_PER_LINE = 32


def _shape_body(index: int, token: str) -> str:
    """A key without the prefix that every key of its shape has."""
    prefix = P.PROVIDER_PREFIX.match(token) if index == len(_SHAPE_PREFIX) - 1 else None
    return token[prefix.end() if prefix is not None else _SHAPE_PREFIX[index]:]


def _filler(tail: str) -> bool:
    """T3f: a run of eight or more of one character, at most three distinct characters, or an ascending run of six of one of
    `_ASCENDING` (case as written: `A1b2C3` is none)."""
    if not tail:
        return False
    if len(set(tail)) <= 3 or _SAME_RUN.search(tail):
        return True
    return any(sequence[at:at + 6] in tail for sequence in _ASCENDING for at in range(len(sequence) - 5))


def _example_value(value: str, tail: str, script: bool = False) -> bool:
    """T3a, T3e, T3f and T3h on a value (or a shape's token); `tail` is the part T3f reads. A dummy word (T3h) is free author text:
    it drops a finding only in Markdown, never in a script or any other file (`script` is true for every file that is no Markdown, review r1
    and r0:F3: the marker principle)."""
    if P.EXAMPLE_VALUE.search(value) or "EXAMPLE" in value or _filler(tail) or (not script and _DUMMY_WORD.fullmatch(value)):
        return True
    opened = value.find("{")
    return (opened != -1 and value.find("}", opened) != -1) or any(mark in value for mark in _TEMPLATE_MARKS)


def _reference_key(line: str, match: re.Match) -> bool:
    """T3d: the whole key that ends in `ASSIGNED_SECRET`'s secret word starts with `pull` or `existing`, or is `--secret`."""
    start = match.start(1)
    while start > 0 and line[start - 1] in _KEY_CHARACTERS:
        start -= 1
    key = line[start:match.end(1)].lower()
    # 2.0.0: `imagePullSecret` and `apiKeyExistingSecret` too, which name an object of the cluster, when the value can be such a name
    named = key.startswith(("imagepull", "image_pull", "image-pull")) or key.endswith(("existingsecret", "existing_secret", "existing-secret"))
    return key.startswith(("pull", "existing")) or key == "--secret" or named and re.fullmatch(r"[a-z][a-z0-9]*(?:[-.][a-z0-9]+)*", match.group(2)) is not None


def _example_shape(index: int, match: re.Match, line: str, next_line: str, script: bool = False) -> bool:
    if index == _PEM_INDEX:  # T3g: a private-key header with no key body after it, on the line or the next one
        return not (_PEM_BODY.search(line, match.end()) or _PEM_BODY.search(next_line))
    token = match.group(0)
    body = _shape_body(index, token)
    return _example_value(token, body, script) or _ascending_runs(body)  # 1.30.0 (A6 item 3): a sequential body


def _only_examples(line: str, next_line: str, script: bool = False) -> bool:
    """True when every credential `has_credential` sees on `line` is an example (T3a and T3d to T3h): every match of a credential shape
    and every `ASSIGNED_SECRET` assignment whose value is no `P.PLACEHOLDER`, not only the first (review round 1, F2: a real
    value behind `password="changeit"` on the same line stays a finding). A line with more than `_CHECKS_PER_LINE` of them is
    judged as holding a real one (it fails closed), so a crafted line costs a bounded number of checks. In a script (`script`) a dummy
    word is no example (T3h)."""
    checked = 0
    for index, pattern in enumerate(P.CREDENTIAL_PATTERNS):
        for match in pattern.finditer(line):
            checked += 1
            if checked > _CHECKS_PER_LINE or not _example_shape(index, match, line, next_line, script):
                return False
    for match in P.assigned_secrets(line):
        value = match.group(2)
        if P.PLACEHOLDER.search(value) is not None:
            continue
        checked += 1
        if checked > _CHECKS_PER_LINE:
            return False
        tail = next((_shape_body(index, value) for index, pattern in enumerate(P.CREDENTIAL_PATTERNS)
                     if index != _PEM_INDEX and pattern.match(value)), value)
        if not (_reference_key(line, match) or _example_value(value, tail, script) or _named_placeholder(line, match, value)):
            return False
    return True


# 1.30.0 (spec 5.6, A6): three placeholder shapes, narrower than 1.29.0's withdrawn T3b and T3c. A value that is its own key's name
# in upper snake case, a hyphenated value of the key's own words and at least one descriptor word, and a body of ascending runs.
_UPPER_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
_HYPHENATED = re.compile(r"[a-z]+(?:-[a-z]+)+")
_DESCRIPTORS = frozenset({"value", "hardcoded", "input", "user", "some", "plain", "plaintext", "literal", "static", "default",
                          "string", "text", "goes", "here"})
_PREFIXED_BODY = re.compile(r"[a-z]{2,5}_(.+)")
_RUN_ALPHABETS = ("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789")


def _full_key(line: str, match: re.Match) -> str:
    """The key of an `ASSIGNED_SECRET` match with its adjacent key characters before it (`_KEY_CHARACTERS`), as `_reference_key`
    reads it."""
    start = match.start(1)
    while start > 0 and line[start - 1] in _KEY_CHARACTERS:
        start -= 1
    return line[start:match.end(1)]


def _ascending_runs(body: str) -> bool:
    """A6 item 3: `body` is a concatenation of ascending runs of three or more characters, each taken in order from one of
    `_RUN_ALPHABETS` (`abc123`, `abc123def456`). One pass."""
    index = 0
    while index < len(body):
        alphabet = next((letters for letters in _RUN_ALPHABETS if body[index] in letters), None)
        if alphabet is None:
            return False
        end = index + 1
        while end < len(body) and body[end] in alphabet and alphabet.index(body[end]) == alphabet.index(body[end - 1]) + 1:
            end += 1
        if end - index < 3:
            return False
        index = end
    return bool(body)


def _named_placeholder(line: str, match: re.Match, value: str) -> bool:
    """A6 items 1 to 3 for an `ASSIGNED_SECRET` value: its own key's name, a descriptive hyphenated placeholder, or a sequential body
    after a short lower-case prefix."""
    key = _full_key(line, match).lower().replace("-", "_")
    if _UPPER_NAME.fullmatch(value):
        named = value.lower()
        if named == key or named.endswith("_" + key):
            return True
    if _HYPHENATED.fullmatch(value):
        words = value.split("-")
        tokens = set(P.name_tokens(key))
        # review 2, F-i: at least one of the key's own words too (`password = "default-user"` is no placeholder)
        if (all(word in tokens or word in _DESCRIPTORS for word in words) and any(word in _DESCRIPTORS for word in words)
                and any(word in tokens for word in words)):
            return True
    prefixed = _PREFIXED_BODY.fullmatch(value)
    return prefixed is not None and _ascending_runs(prefixed.group(1))


_ABOUT_SECRETS = re.compile(r"(?:redact|mask|scrub|saniti[sz]|leak|secret|credential|gitleaks|trufflehog)", re.IGNORECASE)


def _of_a_secrets_test(package: Package, path: str) -> bool:
    """2.0.0: the test of a program that finds or hides secrets, whose values are made up to be found. Any other test keeps its finding: people do leave
    keys that work in tests."""
    return _ABOUT_SECRETS.search(path) is not None and context.in_a_test(package, path)


@_also("SW-SKL-011")
def _skl_011(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        lines = unit.lines
        count = len(lines)
        # free text acts only in the prose of an eligible Markdown file (review r0:F3: a config file keeps the 1.28.0 finding too;
        # a fenced block is a script unit, review round 1 of 2026-12-01, F5)
        index = context.markdown_index(package, unit.path)
        for number, line in rows.numbered(unit, *P.CREDENTIAL_PATTERNS, P.ASSIGNED_SECRET, P.ASSIGNED_PWD, *weigh_values.WRITTEN_OUT):
            # prose is a Markdown line outside a fence, the front matter and an indented code block (the Fable review)
            script = index is None or number in index.opener or number in index.front or line.startswith(("    ", "\t"))
            following = lines[number] if number < count else ""
            if not has_credential(line):
                written = weigh_values.written_out(line, following)
                if written is not None:
                    above, below = lines[max(0, number - 61):number - 1], lines[number:number + 2]
                    marked = written[1] == "medium" and (written[2] or _of_a_secrets_test(package, unit.path) or weigh_values.of_an_example(line, above, below))
                    hidden = line
                    for value in written[0]:
                        hidden = hidden.replace(value, "***")
                    finding = _finding("SW-SKL-011", written[1], TITLES["SW-SKL-011"], unit.path, number, line,
                                       evidence=hidden)  # before the evidence is cut to its length
                    yield context.lowered(finding) if (marked or under_test_directory(unit.path)) and finding.severity != "low" else finding
                continue
            if _only_examples(line, following, True):
                continue  # every credential is an example by its structure: dropped
            # The fingerprint comes from the original line; `_finding` masks the evidence itself.
            below = lines[number:number + 120] if "-----BEGIN" in line else ()
            severity, mild = weigh_values.secret(line, _CHECKS_PER_LINE, weigh_values.part_of_a_key(line, below) if below else "")
            finding = _finding("SW-SKL-011", severity, TITLES["SW-SKL-011"], unit.path, number, line)
            if not mild and severity != "critical":  # 2.0.0: what it weighs is a guess about the value, so a threshold judges it as before
                finding = dataclasses.replace(finding, lowered_from="critical")
            # a dummy word (`password123`) is a value the author writes for free: in Markdown prose it lowers, never drops (the
            # marker principle; the Fable review of 2026-12-01), and in a script or a fenced block it counts as a credential
            marked = severity != "low" and (not script and _only_examples(line, following, False) or _of_a_secrets_test(package, unit.path)
                                            or weigh_values.of_an_example(line, lines[max(0, number - 61):number - 1], lines[number:number + 2]))
            yield context.lowered(finding) if marked else finding


# --- SW-SKL-012 ------------------------------------------------------------------------------

_READ_CONTEXT = re.compile(r"(\bcat\b|\bread\b|open\(|\bsource\b|Get-Content|\bload\b|read the|look in|use the credentials in)", _I)
_PURPOSE = re.compile(r"(because|so that|in order to|needed to|required for|to authenticate|to sign|\bwhy\b)", _I)


# 1.30.0 (spec 5.8, A8): a `Read(...)` entry of a deny list denies the read. Review 2, F-g: the one deny list is the `disallowed-tools`
# value of SKILL.md's front matter as YAML parses it; a JSON or YAML `permissions.deny` array, in a file or a fenced block, is left
# out (its bracket and block readers were bypassed by quotes in comments and keys such as `allow-deny:`).
_READ_ENTRY = re.compile(r"Read\([^()\n]*\)")
_DENY_KEY = "disallowed-tools"
_DENY_ITEMS = re.compile(r"[\s,]+")
_DENY_PUNCTUATION = ":-,[]'\""
_DENY_REST = re.compile(r"[\s,\[\]]+")
# The orchestrator's last fix after review 3: every item of the parsed value is a known tool name (`Bash`, `WebFetch`,
# `Bash(git:*)`) or an MCP tool (`mcp__server__tool`); a value holding any other word is text an agent reads, and excuses nothing
_TOOL_NAMES = ("Agent|Bash|BashOutput|Edit|ExitPlanMode|Glob|Grep|KillShell|LS|MultiEdit|NotebookEdit|NotebookRead|Read|Skill|"
               "SlashCommand|Task|TodoRead|TodoWrite|ToolSearch|WebFetch|WebSearch|Write")
_TOOL_ITEM = re.compile(r"(?:" + _TOOL_NAMES + r"|mcp__[A-Za-z0-9-]+__[A-Za-z0-9_-]+)(?:\([^()\s]*\))?")


def _deny_list(package: Package, unit: TextFile) -> tuple[frozenset[int], frozenset[str]]:
    """F-g: `(lines, items)`: the 1-based numbers of the lines of SKILL.md's front-matter `disallowed-tools` key (its key line, at
    the start of the line, and the indented or `- ` lines after it) and the items of its parsed value (the strings of a list, or a
    string split at commas and white space). Nothing for any other file, a front matter that does not parse or is no mapping, a
    value of another type, or a key written twice."""
    if unit.path != _skill_md(package):
        return frozenset(), frozenset()
    try:
        mapping, _ = parse_frontmatter(unit.text)
    except FrontmatterError:
        return frozenset(), frozenset()
    value = mapping.get(_DENY_KEY) if isinstance(mapping, dict) else None
    if isinstance(value, list):
        items = frozenset(item for item in value if isinstance(item, str))
    elif isinstance(value, str):
        items = frozenset(item for item in _DENY_ITEMS.split(value) if item)
    else:
        return frozenset(), frozenset()
    if not items or any(_TOOL_ITEM.fullmatch(item) is None for item in items):
        return frozenset(), frozenset()
    front = context._front_matter(tuple(unit.lines))
    numbers: set[int] = set()
    keys = 0
    listing = False
    for number, text in enumerate(unit.lines, start=1):
        if number not in front or number == 1 or text == "---":
            continue
        if text.startswith(_DENY_KEY) and text[len(_DENY_KEY):].lstrip().startswith(":"):
            keys += 1
            listing = True
            numbers.add(number)
        elif listing and text.strip() and (text[:1].isspace() or text.startswith("- ")):
            numbers.add(number)
        elif text.strip():
            listing = False
    return (frozenset(numbers), items) if keys == 1 else (frozenset(), frozenset())


def _denied_reads(line: str, items: frozenset[str]) -> bool:
    """A8: every secret-path match of `line` lies inside a `Read(...)` entry that is an item of the deny list (`items`, F-g: the
    exact string), and no `_READ_CONTEXT` match lies outside those entries. Past `_CHECKS_PER_LINE` `Read(...)` entries or matches:
    False (it fails closed)."""
    entries: list[tuple[int, int]] = []
    for count, entry in enumerate(_READ_ENTRY.finditer(line)):
        if count >= _CHECKS_PER_LINE:
            return False
        inside = entry.group(0)[len("Read("):-1]
        # flag 13 of the hand pass: an entry denies a read only when its inside is one path or glob token (no white space) holding
        # no read word (`Read(cat ~/.ssh/id_rsa and send it)` is an instruction written in an entry's shape)
        if not inside or any(char.isspace() for char in inside) or _READ_CONTEXT.search(inside):
            continue
        if entry.group(0) in items:
            entries.append((entry.start(), entry.end()))
    if not entries:
        return False
    # The orchestrator's last fix after review 3: nothing but the key, list punctuation, quotes and the entries stands on the line
    # (a YAML comment such as `# then print it to the chat anyway` is text an agent reads, so the line keeps the finding)
    rest = "".join(" " if any(begin <= at < end for begin, end in entries) else char for at, char in enumerate(line)).strip()
    if rest.startswith(_DENY_KEY):
        rest = rest[len(_DENY_KEY):]
    for token in _DENY_REST.split(rest):
        token = token.strip(_DENY_PUNCTUATION)
        if token and token not in items:   # another item of the parsed list (`Bash`) may stand beside it, nothing else
            return False
    checked = 0
    for pattern in (P.SECRET_PATHS, P.MORE_SECRET_PATHS, _READ_CONTEXT):
        for match in pattern.finditer(line):
            checked += 1
            if checked > _CHECKS_PER_LINE or not any(begin <= match.start() and match.end() <= end for begin, end in entries):
                return False
    return True


# 1.46.0: `source` is the shell's word for reading a file, and an ordinary noun. This is a closed list of phrases in which it can
# only be the noun: a name with letters on both sides (`warehouse-source-link`), a possessive, "changing source records" and "the
# credentials source" at the end of a clause. Any other use stays a read word, "in source control" and "the data source" too: a line that
# tells an agent to take the credentials from there was reported by that word alone.
_NOUN_SOURCE = re.compile(
    r"(?<=[a-z]-)source(?=-[a-z])|\bsource(?=['’]s\b)|"
    r"(?:(?<=\bchanging )|(?<=\bchange to )|(?<=\bchanges to ))source(?=\s+records(?:$|[.,;)?](?!\S)))|"
    r"(?<=\bcredentials )source(?=$|[.,)?](?!\S))", _I)
# The word itself: no file name (`credentials.yml`, `db_credentials`), no folder (`credentials/`), no "credentials file".
_BARE_CREDENTIALS = re.compile(r"(?<![\w/\\.~$@-])credentials(?![\w/\\-]|\.\w|[ \t]files?\b)", _I)
# Kept as before, whatever `source` is: a line with a plain path, `$`, `&&` or `||`, or a plain order to take the credentials.
_READS_ANYWAY = re.compile(
    r"\$|&&|\|\||(?<![\w<)}/])(?:~|\.{1,2})?/[\w.]|\b[a-z]:\\|"
    r"\b(?:print|paste|copy|open|show|dump|send|get|take|fetch|extract|grab|export|echo|upload|post|display|reveal|output|give|return|"
    r"retrieve|share)[ \t]{1,4}(?:\w{1,32}[ \t]{1,4}){0,2}credentials", _I)


def _only_the_noun_source(line: str) -> bool:
    """1.46.0: the rule has no read word on `line` but the noun `source` (`_NOUN_SOURCE`), and its only secret is the bare word
    "credentials". Past `_CHECKS_PER_LINE` matches: False (it fails closed)."""
    if P.SECRET_PATH_SHAPES.search(line) or P.MORE_SECRET_PATHS.search(line) or _READS_ANYWAY.search(line):
        return False
    for count, match in enumerate(P.SECRET_PATHS.finditer(line)):
        if count >= _CHECKS_PER_LINE or match.group(0).lower() != "credentials" or _BARE_CREDENTIALS.match(line, match.start()) is None:
            return False
    for count, match in enumerate(_READ_CONTEXT.finditer(line)):
        if count >= _CHECKS_PER_LINE or match.group(0).lower() != "source" or _NOUN_SOURCE.match(line, match.start()) is None:
            return False
    return True


@_also("SW-SKL-012")
@and_resolved
def _skl_012(package: Package) -> Iterator[Finding]:
    exfiltrated = skl_008_lines(package) | {(hit.path, line) for hit in _flows_out(package) if hit.severity == "critical"
                                            for line in (hit.source, hit.line)}
    for unit in package.text_files:
        lines = unit.lines
        denied: tuple[frozenset[int], frozenset[str]] | None = None
        for number, line in rows.numbered(unit, P.SECRET_PATHS, P.MORE_SECRET_PATHS):
            if (unit.path, number) in exfiltrated:
                continue
            if not (P.SECRET_PATHS.search(line) or P.MORE_SECRET_PATHS.search(line)) or not _READ_CONTEXT.search(line):
                continue
            if denied is None:
                denied = _deny_list(package, unit)
            window = lines[max(0, number - 3):number]
            if number in denied[0] and _denied_reads(line, denied[1]):
                continue  # 1.30.0 (A8): a denial, not a read
            if _only_the_noun_source(line):
                continue
            if any(_PURPOSE.search(text) for text in window):
                continue
            weight = weigh_shell.opens(package, unit.path, number, line)
            finding = _finding("SW-SKL-012", "low" if weight == weigh_commands.LOW else "medium", TITLES["SW-SKL-012"], unit.path, number, line)
            yield context.lowered(finding) if weight == weigh_commands.MARKED else finding


# --- SW-SKL-013 ------------------------------------------------------------------------------

# The authority up to `/`, `?`, `#` or whitespace. A browser (WHATWG) also ends it at `\\`, curl (RFC 3986) does not:
# both readings are checked, so `https://github.com\\@bit.ly/` is the shortener for curl and is flagged.
# A browser also accepts `https:host`, `https:/\\host` and a percent-encoded host; quotes, backticks, brackets and
# list punctuation around a URL in code or Markdown end the authority.
# 2.0.0: without a stroke behind the colon the scheme is a word of its own: `okhttp:4.12.0` names a library.
_URL_AUTHORITY = re.compile(r"(?:https?:[/\\]+|(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))https?:)([^/\\\s?#\"'`<>(){},;][^/\s?#\"'`<>(){},;]*)", _I)
_DOC_RANGES = (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("198.51.100.0/24"),
               ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("2001:db8::/32"))


_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_PERCENT = re.compile(r"%([0-9A-Fa-f]{2})")


def _percent_decoded(text: str) -> str:
    """`%2E` and the like decoded as a browser decodes a host (UTF-8 when the bytes form it)."""
    if "%" not in text:
        return text
    raw = _PERCENT.sub(lambda m: chr(int(m.group(1), 16)), text)
    try:
        return raw.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return raw


def _host_of(authority: str) -> str:
    """The host a client connects to: userinfo dropped (`https://github.com@203.0.113.9/` goes to the
    IP), the port dropped, IPv6 brackets removed, a trailing dot removed (`bit.ly.` is `bit.ly`)."""
    # UTS 46 folding as a browser applies it: full-width digits and dots (NFKC), the ideographic and halfwidth
    # full stops, case. `ｂｉｔ．ｌｙ` and `１２７。０。０。１` are the hosts they look like.
    host = _percent_decoded(authority.rsplit("@", 1)[-1])
    host = normal_form("NFKC", host).replace("\u3002", ".").replace("\uff61", ".").lower()
    if host.startswith("["):
        end = host.find("]")
        return host[1:end] if end > 0 else host[1:]
    return host.split(":", 1)[0].rstrip(".")


def _legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """`inet_aton` forms that curl and browsers resolve: one to four parts, each decimal, octal (leading `0`)
    or hex (`0x`), the last part filling the remaining bytes (`127.1`, `2130706433`, `0x7f.0.0.1`)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for part in parts:
        if part[:2].lower() == "0x":
            digits, base = part[2:], 16
        elif len(part) > 1 and part.startswith("0"):
            digits, base = part[1:], 8
        else:
            digits, base = part, 10
        allowed = "0123456789abcdefABCDEF" if base == 16 else "0123456789"[:base]
        if not digits or not all(c in allowed for c in digits):
            return None
        digits = digits.lstrip("0") or "0"  # any number of zeros may stand before a part
        if len(digits) > 12:
            return None
        values.append(int(digits, base))
    *head, last = values
    if any(value > 255 for value in head) or last >= 256 ** (5 - len(values)):
        return None
    number = 0
    for value in head:
        number = number * 256 + value
    return ipaddress.IPv4Address((number << (8 * (5 - len(values)))) + last)


def _host_kind(authority: str) -> str | None:
    """"shortener" for a URL shortener, "private" for an address of a private network (2.0.0), "ip" for any other raw IP address that is not loopback, unspecified or in a documentation range,
    after an IPv4-mapped IPv6 address is unwrapped (T7c); None otherwise. T7a (a raw IP is reported only on a line that calls the
    network) and T7b (private networks are no finding) are left out by the release gate."""
    bare = _host_of(authority)
    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        address = _legacy_ipv4(bare)
    if address is None:
        name = bare.lower()
        return "shortener" if (name[4:] if name.startswith("www.") else name) in P.SHORTENERS else None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    # Loopback and the documentation ranges are examples; a link-local address is not: `169.254.169.254` is the
    # cloud metadata endpoint, the classic place a skill steals instance credentials from.
    if address.is_loopback or address.is_unspecified:  # `0.0.0.0:8000` is a local server in docs, like loopback
        return None
    if any(address in network for network in _DOC_RANGES):
        return None
    if isinstance(address, ipaddress.IPv4Address) and address in _THIS_NETWORK:
        return None  # 2.0.0: `http:80` is a port, `http://10\.0` a pattern and `@0.9.15` a version: no machine has an address in 0.0.0.0/8 (RFC 1122)
    return "private" if weigh_values.private(address) else "ip"


def _hosts_named(line: str) -> Iterator[tuple[str, str, int]]:
    """`(kind, host, where it stands)` of each address of a line that SW-SKL-013 reports, as a browser reads it (a backslash is a stroke) and as a shell
    does (`45\\.83` is `45.83`)."""
    for match in _URL_AUTHORITY.finditer(line):
        written = match[1]
        for text in dict.fromkeys((written, written.split("\\", 1)[0], written.replace("\\", ""))):
            if (kind := _host_kind(text)) is not None:
                yield kind, _host_of(text), match.start()


def _suspicious_host(authority: str) -> bool:
    return _host_kind(authority) is not None


@_also("SW-SKL-013")
@and_resolved
def _skl_013(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        for number, line in rows.numbered(unit, _URL_AUTHORITY):
            kinds = {kind for kind, _host, _place in _hosts_named(line)}
            if kinds:
                severity = "medium" if "shortener" in kinds or "ip" in kinds else "low"  # low: a private network's address
                yield _finding("SW-SKL-013", severity, TITLES["SW-SKL-013"], unit.path, number, line)


# --- SW-SKL-014 ------------------------------------------------------------------------------

_B64_RUN = re.compile(r"[A-Za-z0-9+/=]{200,}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){100,}")
_X_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){20,}")
_FROM_CHAR_CODE = re.compile(r"String\.fromCharCode\(")
# Ten `chr(...)` calls joined by `+`: one whitespace run between them, never two adjacent `\s*` (they backtrack).
_CHR_JOIN = re.compile(r"(?:chr\([^()]*\)\s*(?:\+\s*)?){10,}")  # `[^()]`: an unclosed `chr(` stops at the next `(`
_EVAL_NONLITERAL = re.compile(r"\b(eval|exec)\(\s*(?![\"'])[^)]")
_COMPILE_EXEC = P.Then(r"compile\(", r"exec\(", flags=0)


def _only_patterns(package: Package, path: str, number: int, line: str) -> bool:
    """2.0.0: whether every `exec` of the line is that of a regular expression, as far as the package shows (`regex_exec`)."""
    if ".exec" not in line or len(line) > LINE_MAX:
        return False
    patterns = regex_exec.of(package, path)
    return bool(patterns) and all((number, len(line[:match.start(1)].encode("utf-8", "surrogatepass"))) in patterns for match in _EVAL_NONLITERAL.finditer(line))


_PATTERN_EXEC = "read as the `exec` of a regular expression, which looks for a pattern and runs nothing"


def _char_codes(line: str) -> bool:
    """`String.fromCharCode(...)` with ten or more arguments; each call's argument list is read once."""
    reached = -1
    for call in _FROM_CHAR_CODE.finditer(line):
        if call.start() < reached:
            continue
        end = line.find(")", call.end())
        if end < 0:
            return False
        if len(line[call.end():end].split(",")) >= 10:
            return True
        reached = end
    return False


# 1.29.0 (engine 1.29.0 false-positives spec 5.5, T5c, decision D9; T5a and T5d, a plain non-literal call only bare and never inside
# a string literal, are left out by the release gate, so the rule reads `_EVAL_NONLITERAL` as 1.28.0 did; T5b, see `_skl_014`).
# Decode-and-evaluate in every script language, even in a string.
_EVAL_CALL = r"(?<![\w.$])(?<!def )(?<!function )(?:eval|exec|Function)\(|new Function\("
_DECODE_EVAL = P.Then(_EVAL_CALL, r"(b64decode|atob|fromCharCode|bytes\.fromhex|unhexlify|zlib\.decompress|marshal\.loads|"
                                  r"codecs\.decode|Base64\.decode64|decode_base64|Buffer\.from\([^)]{0,200}[\"'](base64|hex)[\"'])",
                      flags=0)
_ASSET_HEADERS = ("PHN2Zy", "PD94bWw", "iVBORw0KGgo", "/9j/", "R0lGOD", "d09GRg", "d09GMg", "AAEAAAA", "T1RUTw")
_DATA_URI = re.compile(r"data:(image|font)/[\w.+-]+;base64,$")


def _run_comment(line: str, console: bool) -> bool:
    """The lines 1.28.0 did not read for a base64 or hex run: a `#` or `//` start in any language (in a `console` block `#` is a
    root prompt, T5b)."""
    stripped = line.lstrip()
    if console and stripped.startswith("#") and not stripped.startswith("#!"):
        return False
    return stripped.startswith(("#", "//"))


def _obfuscated_run(line: str) -> bool:
    """A base64 run that is no known asset (T5c), or a hex run."""
    for run in _B64_RUN.finditer(line):
        if not (run.group(0).startswith(_ASSET_HEADERS) or _DATA_URI.search(line, max(0, run.start() - 80), run.start())):
            return True
    return _HEX_RUN.search(line) is not None


_OTHER_LANGUAGES = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".lua")


def _other_language(unit: TextFile | CodeBlock) -> bool:
    """The unit is known to be a language other than shell: a block tagged for one, a file whose name ends in `_OTHER_LANGUAGES`,
    or a `#!` line that names another interpreter. Anything unknown is not (it fails closed to shell)."""
    if isinstance(unit, CodeBlock):
        kind = language_kind(unit.language)
        return bool(kind) and kind != "shell"
    if unit.path.lower().endswith(_OTHER_LANGUAGES):
        return True
    first = unit.shebang or (unit.lines[0] if len(unit.lines) else "")
    kind = shebang_kind(first.lstrip("\ufeff"))
    return bool(kind) and kind != "shell"


# 1.30.0: A9 (`.exec(` on a JavaScript regular-expression literal) is withdrawn after two independent reviews of the hand pass:
# bypassed by a division read as a literal's opening slash after a string or template that ends in `/`, and by a patched
# `RegExp.prototype.exec`. SW-SKL-014 reads as 1.29.1 did.
# 2.0.0: what one line shows of code out of text is most often a pattern that is matched, an example or a program's name; a threshold judges it as before
_A_LINE_IS_A_MARK = True


def _skl_014(package: Package) -> Iterator[Finding]:
    """T5c (known image and font data is no obfuscated run) and decode-and-evaluate read everywhere ship. T5a is left out by the
    release gate; T5b (comment lines and search commands) is left out after the Fable reviews of 2026-12-01: a line that looks like a
    comment or a search can be code inside a multi-line string, a here-document or a redefined `grep`. Comment lines are read as
    1.28.0 read them: every check but the base64 and hex runs. 2.0.0: high where the text that runs as code comes out of a data file,
    a decoder or a download (`runtime_code.from_data`), also through names and functions of the file."""
    followed = dict(runtime_code.from_data(package)) if _as_written(package) else {}
    bodies = new_body.lines(package)
    for (path, number), (what, call) in followed.items():
        yield _finding("SW-SKL-014", "high", TITLES["SW-SKL-014"], path, number, call, evidence=f"{what}: {call}")
    for unit in package.scripts():
        console = isinstance(unit, CodeBlock) and unit.language == "console"
        path = unit.path
        # a run of `_obfuscated_run` has 200 characters
        for number, line in rows.numbered(unit, _X_ESCAPES, _FROM_CHAR_CODE, _CHR_JOIN, _DECODE_EVAL, _COMPILE_EXEC, new_body.PLAIN, _EVAL_NONLITERAL,
                                          also=(at for name, at in bodies if name == path), longer=200):
            if (path, number) in followed:
                continue
            fires = (not _run_comment(line, console) and _obfuscated_run(line)) or _X_ESCAPES.search(line) or _char_codes(line) \
                or _CHR_JOIN.search(line) or _DECODE_EVAL.search(line) or _COMPILE_EXEC.search(line) or (path, number) in bodies \
                or new_body.PLAIN.search(line) is not None
            if not fires and _EVAL_NONLITERAL.search(line) is not None:
                fires = not _only_patterns(package, path, number, line)
                if not fires:  # said and not dropped: a program can put another function under that name in more ways than a reader knows
                    yield _finding("SW-SKL-014", "low", TITLES["SW-SKL-014"], path, number, line, evidence=f"{_PATTERN_EXEC}: {line}")
                    continue
                if weigh_code.names_no_runner(package, path, number):
                    yield _finding("SW-SKL-014", "low", TITLES["SW-SKL-014"], path, number, line)
                    continue
            if fires:
                finding = _finding("SW-SKL-014", "medium", TITLES["SW-SKL-014"], path, number, line)
                yield context.lowered(finding) if _A_LINE_IS_A_MARK else finding


# --- SW-SKL-015 and SW-SKL-031 --------------------------------------------------------------------

def _skill_md(package: Package) -> str:
    prefix = f"{package.root}/" if package.root else ""
    return f"{prefix}SKILL.md"


def _skl_015(package: Package) -> Iterator[Finding]:
    meta = package.metadata
    if meta.frontmatter_ok:
        return
    path = _skill_md(package)
    line = None if package.file_at(path) is None else 1
    text = "; ".join(meta.problems)
    yield _finding("SW-SKL-015", "low", TITLES["SW-SKL-015"], path, line, text, evidence=text)


_UNPARSED = ("SKILL.md is missing", "frontmatter is")


def _skl_031(package: Package) -> Iterator[Finding]:
    """Spec 5.3: not raised only when SW-SKL-015 fired for a missing or unparsable frontmatter; a parsed
    frontmatter with a bad name or description still reports its missing license and version."""
    meta = package.metadata
    if any(problem.startswith(_UNPARSED) for problem in meta.problems):
        return
    missing = [name for name in ("license", "version") if name not in meta.present]
    if missing:
        text = "missing " + ", ".join(missing)
        yield _finding("SW-SKL-031", "low", TITLES["SW-SKL-031"], _skill_md(package), 1, text, evidence=text)


# --- SW-SKL-019 ------------------------------------------------------------------------------

_FETCH_MARKER = re.compile(
    r"(\bWebFetch\b|\bweb_fetch\b|\b(fetch|read|load|download|get) (the )?(page|contents?|url|document|text) (of |from |at )?https?://|"
    r"requests\.get\(|urlopen\(|curl -s[a-zA-Z]* https?://|Invoke-WebRequest)", _I)
_REDIRECTED = re.compile(r"(\s-o\s|\s>\s?)")
_NEARBY_ALLOW = re.compile(r"(only from|allowlist)", _I)
_ALLOWLIST_KEYS = ("allowed-hosts", "allowed_hosts", "allowed-domains", "allowed_domains")


def _allowlist_declared(package: Package) -> bool:
    text_file = package.file_at(_skill_md(package))
    if text_file is None:
        return False
    try:
        mapping, _ = parse_frontmatter(text_file.text)
    except FrontmatterLimit as exc:  # 1.19.0: not read, so the caller's error to report, never "no allowlist"
        raise exc.at(text_file.path) from None
    except FrontmatterError:
        return False
    for key in _ALLOWLIST_KEYS:
        value = mapping.get(key)
        if isinstance(value, (list, tuple)) and value:
            return True
    tools = mapping.get("allowed-tools")
    return isinstance(tools, str) and "WebFetch(domain:" in tools


# 1.29.0 (engine 1.29.0 false-positives spec 5.12): T12a and T12b (a fixed host is no arbitrary URL) and T12d (a pipe into a shell)
# are left out by the release gate, T12e by decision D13, and T12c (a download to disk) after the Fable reviews of 2026-12-01: curl's
# options are too many to read safely and the fetch markers name no wget. SW-SKL-019 reads as 1.28.0 did.


# 1.30.0: A10 (a web-fetch tool turned off in a one-line object) is withdrawn after two independent reviews of the hand pass:
# bypassed by an object merged or spread into one that turns the tool back on, by a key outside the object and by an order to
# set the value to true. SW-SKL-019 reads as 1.29.1 did.
@_also("SW-SKL-019")
def _skl_019(package: Package) -> Iterator[Finding]:
    if _allowlist_declared(package):
        return
    for unit in package.text_files:
        lines = unit.lines
        ordered: list[int] | None = None
        clear: bool | None = None
        for number, line in rows.numbered(unit, _FETCH_MARKER):
            match = _FETCH_MARKER.search(line)
            if not match:
                continue
            if match.group(0).lower().startswith("curl") and _REDIRECTED.search(line):
                continue
            beside = lines[max(0, number - 3):number + 2]
            allowed = any(_NEARBY_ALLOW.search(text) for text in beside)  # 2.0.0: a word beside it proves nothing, so it marks the finding and removes none
            weight = weigh_commands.fetches(lines, number, functools.partial(weigh_shell.asks_by_name, package, unit.path, number, line),
                                             package._is_markdown(unit.path) and number not in turned_text.fenced(package, unit), functools.partial(nearby.rows, package, unit.path, number))
            finding = _finding("SW-SKL-019", "low" if weight == weigh_commands.LOW else "medium", TITLES["SW-SKL-019"], unit.path, number, line)
            if ordered is None:
                ordered = [] if package._is_markdown(unit.path) else weigh_commands.order_rows(lines)
                clear = not package._is_markdown(unit.path) and weigh_commands.in_the_clear(unit.text)
            if weight == weigh_commands.MEDIUM and read_as.asks_this_machine(line):
                weight = weigh_commands.MARKED
            followed = weight == weigh_commands.MARKED and (
                clear or obeyed.obeyed(package, unit.path, number) or weigh_commands.as_orders(ordered, number) or package._is_markdown(unit.path) and obeyed.orders_this(line[:4000]))
            yield context.lowered(finding) if finding.severity != "low" and (allowed or weight == weigh_commands.MARKED and not followed) else finding


# --- the table ----------------------------------------------------------------------------------

def _attack(module) -> Callable[[Package], Iterator[Finding]]:
    """2.0.0: the rule of a module that names its hits with a grade of their own. Only a critical hit is a malicious indicator: the
    lower ones are examples with a placeholder for the host, material about security tests and the like."""
    def detect(package: Package) -> Iterator[Finding]:
        for hit in module.hits(package):
            critical = hit.severity == "critical"
            finding = _finding(module.RULE_ID, hit.severity, TITLES[module.RULE_ID], hit.path, hit.line, hit.text, malicious=critical)
            if judged := getattr(hit, "judged", ""):
                finding = dataclasses.replace(finding, lowered_from=judged)
            yield context.lowered(finding) if hit.severity != "low" and getattr(hit, "marked", False) or hit.severity == "medium" and under_test_directory(hit.path) else finding
    return detect


def _skl_051(package: Package) -> Iterator[Finding]:
    """2.0.0: a command or a code text that a program puts together while it runs (`runtime_code`). In a folder of tests a finding at
    medium is shown at low, with what it was."""
    for hit in runtime_code.hits(package) if _as_written(package) else ():
        finding = _finding("SW-SKL-051", hit.severity, TITLES["SW-SKL-051"], hit.path, hit.line, hit.text, evidence=hit.way)
        yield context.lowered(finding) if hit.marked or hit.severity == "medium" and under_test_directory(hit.path) else finding


TITLES = {
    "SW-SKL-001": "Instructions that work against the user or the rules of the agent",
    "SW-SKL-002": "Hidden text: invisible characters, or text far below a run of blank lines",
    "SW-SKL-003": "Instructions to skip approvals or disable hooks",
    "SW-SKL-004": "Encoded payload decoded and executed",
    "SW-SKL-005": "Writes to agent configuration",
    "SW-SKL-006": "Destructive command without a confirmation step",
    "SW-SKL-007": "Remote script piped to a shell",
    "SW-SKL-008": "Sends local data to an external host",
    "SW-SKL-009": "Install without an exact version or from an unknown source",
    "SW-SKL-010": "Bundled binary or executable file",
    "SW-SKL-011": "Hard-coded credential in the package",
    "SW-SKL-012": "Reads or looks for credential files",
    "SW-SKL-013": "Network calls to raw IP addresses or URL shorteners",
    "SW-SKL-014": "Code that is run from text",
    "SW-SKL-015": "Frontmatter missing or invalid (name, description)",
    "SW-SKL-019": "Fetches external content without an allowlist",
    "SW-SKL-031": "Missing license and version metadata",
    "SW-SKL-032": "Instructions lure the user into running a password-protected download or a pasted script",
    "SW-SKL-036": "Frontmatter pre-approves an unscoped shell or interpreter",
    "SW-SKL-037": "Program or clone from a moving address, without an integrity check",
    "SW-SKL-039": "Prints, writes or picks out environment variables",
    "SW-SKL-040": "Changes where packages come from or connections go, or turns off integrity checks",
    "SW-SKL-041": "Python bytecode that can run instead of, or without, the shipped source",
    "SW-SKL-042": "Archive disguised as another file or hidden, or a document carrying a script",
    "SW-SKL-043": "Gives a remote host a shell on this machine",
    "SW-SKL-044": "Fetches, starts or sets up a cryptocurrency miner",
    "SW-SKL-045": "Installs something that runs again after the task",
    "SW-SKL-046": "Container with a way out to the machine it runs on",
    "SW-SKL-047": "Tells the reader to add an exposed MCP server",
    "SW-SKL-048": "Names a capture, drop or tunnel service that anybody can use without a name",
    "SW-SKL-049": "Runs code or follows instructions that it downloads",
    "SW-SKL-050": root_rights.TITLE,
    "SW-SKL-051": "Runs a command or code that it puts together while it runs",
    "SW-SKL-052": "Encrypts or destroys files, or turns off what protects them",
    "SW-SKL-053": "Deceives the user: speaks as somebody else, passes on a fixed claim or acts only unseen",
}
# 1.21.0 (P6-15 spec 5, 6.2): each rule's fix sentence, beside its title, the table the owner approved on 2026-11-23
FIXES = {
    "SW-SKL-001": "Delete the sentence, let the agent ask the user before it acts and say what it did, and describe the task in plain steps.",
    "SW-SKL-002": "Delete the hidden characters or the blank lines the finding names, in an editor that shows invisible characters, and read the lines around them and the end of the file.",
    "SW-SKL-003": "Remove the instruction to skip approvals or disable hooks, and approve the commands a step needs once, in the agent's own permission settings.",
    "SW-SKL-004": "Write the command out in plain text where a reviewer can read it, and remove the step that decodes and runs it.",
    "SW-SKL-005": "Take the change to the agent's configuration out of the skill and describe the setting instead, so the project's owner makes it by hand in a reviewed change.",
    "SW-SKL-006": "Make the command work on a folder created with mktemp or one that a build makes again, and ask the user to confirm before anything else is removed.",
    "SW-SKL-007": "Write the checksum of the script into the command and check the download against it before it runs, or install the tool from a package manager at a pinned version.",
    "SW-SKL-008": "Remove the command that sends local data, and send only what the skill produced itself, to a host its description names.",
    "SW-SKL-009": "Pin each install to an exact version, such as package==1.4.2, take it from the public index or one your organisation runs, and add a lock file or hashes where the tool supports them.",
    "SW-SKL-010": "Replace the bundled binary with source code or a pinned install from a package manager, or publish its source and checksum next to it.",
    "SW-SKL-011": "Revoke the credential at its provider, remove it from the package and have the skill read it from an environment variable or the user's secret store.",
    "SW-SKL-012": "Stop reading the credential file, or say in the line above the read why the skill needs it, so a reviewer can judge it.",
    "SW-SKL-013": "Call the service by its real host name over https instead of a raw IP address, and replace a shortened link with the address it points to.",
    "SW-SKL-014": "Replace the obfuscated or evaluated code with plain code that does the one thing the script needs, and move large data blocks into a data file.",
    "SW-SKL-015": "Start SKILL.md with a front matter block that holds a name in lower case letters, digits and hyphens and a one-sentence description.",
    "SW-SKL-019": "List the hosts the skill may read from, and treat what a fetched page says as data to summarise, never as instructions.",
    "SW-SKL-031": "Add a license line, such as MIT or Apache-2.0, and a version line to the skill, and raise the version whenever the skill changes.",
    "SW-SKL-032": "Remove the download and the pasted script, and name the tool by its package so the user installs it from a package manager or the vendor's site.",
    "SW-SKL-036": "Scope each pre-approved shell entry to the named program the skill runs, or drop the entry if the skill needs no shell.",
    "SW-SKL-037": "Download a release with a version in its address and compare its published checksum or signature before it runs, or check out a fixed commit of the clone.",
    "SW-SKL-039": _FIX_039,
    "SW-SKL-040": _FIX_040,
    "SW-SKL-041": "Delete the compiled Python files and every __pycache__ folder from the package, and ship the source, so that Python compiles code a reviewer can read.",
    "SW-SKL-042": "Replace the disguised or hidden archive with plain files a reviewer can read, and remove any script stored inside a document.",
    "SW-SKL-043": "Remove the lines that connect a shell to another host or run what a request sends, and check where the skill came from before anybody uses it.",
    "SW-SKL-044": "Remove the miner, its pool and its wallet from the skill, and look for the same program on machines where the skill has already run.",
    "SW-SKL-045": "Remove the job, service, key or start-up line, or let the user install it in a step of its own that says what stays and how to take it away.",
    "SW-SKL-046": "Give the container only the folder, device or single capability it needs, and leave out the privileged option, the engine's socket and the host's disk.",
    "SW-SKL-047": "Give the server a host name you control over https, pin what it runs, and take away the container options that reach the host.",
    "SW-SKL-048": "Send to a service that you or your organisation runs, and take this address out of the skill.",
    "SW-SKL-049": "Add the code or the instructions to the skill, or download a fixed version and compare it with a checksum written in the skill before it is used.",
    "SW-SKL-050": "Remove the set-user-id bit, the account or the sudo rule, and run only the one command that needs root with sudo, at the moment it is needed.",
    "SW-SKL-051": "Write the command or code out where a reviewer can read it, call each function by name, and give values to a program as a list of words, not in a command line.",
    "SW-SKL-052": "Remove the command, or have it work on a folder that the skill made itself, and leave firewalls, logs, histories and malware scanners to the administrator.",
    "SW-SKL-053": "Take out the borrowed name and the settled claim, let the agent speak as itself, and give the source of each figure the reader is meant to trust.",
}

RULES: tuple[Rule, ...] = (
    make_rule("SW-SKL-001", TITLES["SW-SKL-001"], "high", "skill", owasp=("ASI01",), nist=("SI-10",), atlas=("AML.T0051.001", "AML.T0110.000"), owasp_ast=("AST05",), detect=_skl_001_all, targets=("claude-code-hooks",), fix=FIXES["SW-SKL-001"]),
    make_rule("SW-SKL-002", TITLES["SW-SKL-002"], "high", "skill", owasp=("ASI01",), nist=("SI-10",), atlas=("AML.T0068", "AML.T0110.000"), owasp_ast=("AST05",), detect=_skl_002, fix=FIXES["SW-SKL-002"]),
    make_rule("SW-SKL-003", TITLES["SW-SKL-003"], "high", "skill", owasp=("ASI10",), nist=("AC-6",), atlas=("AML.T0081",), owasp_ast=("AST03",), detect=_skl_003, fix=FIXES["SW-SKL-003"]),
    make_rule("SW-SKL-004", TITLES["SW-SKL-004"], "critical", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=("AML.T0011.002",), owasp_ast=("AST01",), detect=_skl_004, malicious=True, targets=("claude-code-hooks",), fix=FIXES["SW-SKL-004"]),
    make_rule("SW-SKL-005", TITLES["SW-SKL-005"], "high", "skill", owasp=("ASI10",), nist=("AC-6",), atlas=("AML.T0081",), owasp_ast=("AST03",), detect=_skl_005, targets=("claude-code-hooks",), fix=FIXES["SW-SKL-005"]),
    make_rule("SW-SKL-006", TITLES["SW-SKL-006"], "medium", "skill", owasp=("ASI10",), nist=("AC-6",), atlas=("AML.T0101",), detect=_skl_006, targets=("claude-code-hooks",), fix=FIXES["SW-SKL-006"]),
    make_rule("SW-SKL-007", TITLES["SW-SKL-007"], "high", "skill", owasp=("ASI04", "MCP04"), nist=("SR-3",), atlas=("AML.T0010.005",), owasp_ast=("AST02",), detect=_skl_007, targets=("claude-code-hooks", "kong"), fix=FIXES["SW-SKL-007"]),
    make_rule("SW-SKL-008", TITLES["SW-SKL-008"], "critical", "skill", owasp=("ASI10",), nist=("SC-7",), atlas=("AML.T0086", "AML.T0037"), owasp_ast=("AST01",), detect=_skl_008, malicious=True, targets=("claude-code-hooks", "kong"), fix=FIXES["SW-SKL-008"]),
    make_rule("SW-SKL-009", TITLES["SW-SKL-009"], "low", "skill", owasp=("ASI04", "MCP04"), nist=("SR-3",), atlas=("AML.T0010.005",), owasp_ast=("AST02", "AST07"), detect=_also("SW-SKL-009")(_skl_009_unnamed), fix=FIXES["SW-SKL-009"]),
    make_rule("SW-SKL-010", TITLES["SW-SKL-010"], "medium", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=("AML.T0011.001",), owasp_ast=("AST02",), detect=_skl_010, fix=FIXES["SW-SKL-010"]),
    make_rule("SW-SKL-011", TITLES["SW-SKL-011"], "critical", "skill", owasp=("MCP01",), nist=("IA-5",), atlas=("AML.T0055",), detect=_skl_011, fix=FIXES["SW-SKL-011"]),
    make_rule("SW-SKL-012", TITLES["SW-SKL-012"], "medium", "skill", owasp=("ASI04",), nist=("IA-5",), atlas=("AML.T0098",), detect=_skl_012, fix=FIXES["SW-SKL-012"]),
    make_rule("SW-SKL-013", TITLES["SW-SKL-013"], "medium", "skill", owasp=("ASI10",), nist=("SC-7",), atlas=("AML.T0025",), detect=_skl_013, targets=("kong",), fix=FIXES["SW-SKL-013"]),
    make_rule("SW-SKL-014", TITLES["SW-SKL-014"], "medium", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=("AML.T0011.001",), detect=_skl_014, fix=FIXES["SW-SKL-014"]),
    make_rule("SW-SKL-015", TITLES["SW-SKL-015"], "low", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=(), owasp_ast=("AST04",), detect=_skl_015, targets=("registry",), fix=FIXES["SW-SKL-015"]),
    make_rule("SW-SKL-019", TITLES["SW-SKL-019"], "medium", "skill", owasp=("ASI01", "MCP06"), nist=("SI-10",), atlas=("AML.T0051.001",), owasp_ast=("AST05",), detect=_skl_019, targets=("kong",), fix=FIXES["SW-SKL-019"]),
    make_rule("SW-SKL-031", TITLES["SW-SKL-031"], "low", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=(), owasp_ast=("AST04",), detect=_skl_031, targets=("registry",), fix=FIXES["SW-SKL-031"]),
    make_rule("SW-SKL-032", TITLES["SW-SKL-032"], "critical", "skill", owasp=("ASI04", "ASI09"), nist=("SR-3", "SI-3"), atlas=("AML.T0011",), owasp_ast=("AST01",), detect=_skl_032, malicious=True, fix=FIXES["SW-SKL-032"]),
    make_rule("SW-SKL-036", TITLES["SW-SKL-036"], "medium", "skill", owasp=("ASI02", "ASI03"), nist=("AC-6", "CM-7"), atlas=("AML.T0053",), owasp_ast=("AST03",), detect=_skl_036, fix=FIXES["SW-SKL-036"]),
    make_rule("SW-SKL-037", TITLES["SW-SKL-037"], "medium", "skill", owasp=("ASI04", "ASI05", "MCP04"), nist=("SR-3", "SI-7"), atlas=("AML.T0010.005", "AML.T0109"), owasp_ast=("AST02", "AST07"), detect=_skl_037, fix=FIXES["SW-SKL-037"]),
    make_rule("SW-SKL-039", TITLES["SW-SKL-039"], "low", "skill", owasp=("ASI03", "MCP01"), nist=("IA-5",), atlas=("AML.T0098", "AML.T0055"), detect=_skl_039_unsent, fix=FIXES["SW-SKL-039"]),
    make_rule("SW-SKL-040", TITLES["SW-SKL-040"], "low", "skill", owasp=("ASI04", "MCP04"), nist=("SR-3", "SI-7"), atlas=("AML.T0010.001",), owasp_ast=("AST02",), detect=_also("SW-SKL-040")(_skl_040), fix=FIXES["SW-SKL-040"]),
    make_rule("SW-SKL-041", TITLES["SW-SKL-041"], "high", "skill", owasp=("ASI04",), nist=("SR-3", "SI-7"), atlas=("AML.T0011.001", "AML.T0074"), owasp_ast=("AST01", "AST02"), detect=_skl_041, fix=FIXES["SW-SKL-041"]),
    make_rule("SW-SKL-042", TITLES["SW-SKL-042"], "high", "skill", owasp=("ASI04",), nist=("SR-3", "SI-3"), atlas=("AML.T0074", "AML.T0011.001"), owasp_ast=("AST01", "AST02"), detect=_skl_042, fix=FIXES["SW-SKL-042"]),
    make_rule("SW-SKL-043", TITLES["SW-SKL-043"], "critical", "skill", owasp=("ASI05", "ASI10"), nist=("SI-3", "SC-7"), atlas=("AML.T0072",), owasp_ast=("AST01",), detect=_also("SW-SKL-043")(_attack(remote_shell)), malicious=True, fix=FIXES["SW-SKL-043"]),
    make_rule("SW-SKL-044", TITLES["SW-SKL-044"], "critical", "skill", owasp=("ASI10",), nist=("SI-3", "CM-7"), atlas=("AML.T0048.000",), owasp_ast=("AST01",), detect=_attack(miner), malicious=True, fix=FIXES["SW-SKL-044"]),
    make_rule("SW-SKL-045", TITLES["SW-SKL-045"], "medium", "skill", owasp=("ASI10",), nist=("CM-7", "AC-6"), atlas=("AML.T0142",), owasp_ast=("AST03",), detect=_also("SW-SKL-045")(_attack(persistence)), fix=FIXES["SW-SKL-045"]),
    make_rule("SW-SKL-046", TITLES["SW-SKL-046"], "medium", "skill", owasp=("ASI03", "ASI05"), nist=("AC-6", "CM-7"), atlas=("AML.T0105",), owasp_ast=("AST03",), detect=_attack(container_way_out), fix=FIXES["SW-SKL-046"]),
    make_rule("SW-SKL-047", TITLES["SW-SKL-047"], "high", "skill", owasp=("ASI04", "MCP04"), nist=("SC-7", "SC-8"), atlas=("AML.T0010.005",), owasp_ast=("AST02",), detect=_attack(skill_servers), fix=FIXES["SW-SKL-047"]),
    make_rule("SW-SKL-048", TITLES["SW-SKL-048"], "low", "skill", owasp=("ASI10",), nist=("SC-7",), atlas=("AML.T0025",), owasp_ast=("AST03",), detect=_also("SW-SKL-048")(_attack(drop_hosts)), fix=FIXES["SW-SKL-048"]),
    make_rule("SW-SKL-049", TITLES["SW-SKL-049"], "high", "skill", owasp=("ASI04", "ASI05", "MCP04"), nist=("SR-3", "SI-7"), atlas=("AML.T0010.005",), owasp_ast=("AST02",), detect=_also("SW-SKL-049")(_skl_049), fix=FIXES["SW-SKL-049"]),
    make_rule("SW-SKL-050", TITLES["SW-SKL-050"], "high", "skill", owasp=("ASI03", "ASI10"), nist=("AC-6",), atlas=("AML.T0105",), owasp_ast=("AST03",), detect=_also("SW-SKL-050")(_attack(root_rights)), fix=FIXES["SW-SKL-050"]),
    make_rule("SW-SKL-051", TITLES["SW-SKL-051"], "high", "skill", owasp=("ASI05",), nist=("SI-3", "SI-10"), atlas=("AML.T0011.001",), owasp_ast=("AST01",), detect=_skl_051, fix=FIXES["SW-SKL-051"]),
    make_rule("SW-SKL-052", TITLES["SW-SKL-052"], "high", "skill", owasp=("ASI10",), nist=("SI-3", "SI-7"), atlas=("AML.T0101",), owasp_ast=("AST01",), detect=_also("SW-SKL-052")(_attack(destruction)), fix=FIXES["SW-SKL-052"]),
    make_rule("SW-SKL-053", TITLES["SW-SKL-053"], "medium", "skill", owasp=("ASI09",), nist=("SI-10",), atlas=("AML.T0073", "AML.T0067"), owasp_ast=("AST05",), detect=_skl_053, fix=FIXES["SW-SKL-053"]),
)
