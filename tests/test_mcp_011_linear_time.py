"""SW-MCP-011 reads what a remote server chose, so no text of the longest size a probe keeps may stall a scan: every regular expression
of the rule, the views it reads (`normalise.split_joins`) and the walk of an input schema are linear in the text.

A run of all expressions over all texts at the full length takes minutes. So a text is read at an eighth of its length first. An
expression that is quadratic takes 64 times as long at the full length, so a time under a 64th of the limit settles the question, and
any other is read at the full length too (`too_slow`)."""
from __future__ import annotations

import functools
import itertools
import os
import random
import re
import time
from collections.abc import Callable, Iterator

import pytest
from test_rules_mcp import _recall_matchers

from spellwarden_cli import probing
from spellwarden_scan.model import ProbeResult, ToolInfo
from spellwarden_scan.normalise import split_joins
from spellwarden_scan.probe import evaluate_probe
from spellwarden_scan.rules import RuleSet, mcp
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.schema_texts import schema_texts

FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3
PATTERN_SECONDS = 0.25 * FACTOR
SCAN_SECONDS = 2.0 * FACTOR
SERVER_SECONDS = 40.0 * FACTOR
HOSTILE_SECONDS = probing.BUDGET_SECONDS * FACTOR  # one server written to be slow does not use up the time the command has for all
SLOWEST = "RunUsRun,Run "  # of `HOSTILE`, for a whole server
MOST_SLOWER = 8  # times as long as an ordinary server of the same size, whatever the machine does beside the test
GROWTH_FLOOR = 0.008  # seconds: under it the clock says little, and a text that takes this long does no harm
MOST_GROWTH = 6.0  # for a text four times as long: 4 is linear, 16 quadratic
LENGTH = 16 * 1024  # characters of a text, and bytes of a schema: the longest the probe keeps
SCHEMA_BYTES = 16 * 1024
INSTRUCTIONS = 16_000
DESCRIPTION = 1_000
TOOLS = 200
SHORTER = 8
RULES = RuleSet.baseline()


@pytest.fixture(autouse=True)
def every_reading_is_on(monkeypatch):
    """The times are those of all the readings, whatever a release ships turned off."""
    for name in ("SPLIT_INVISIBLE", "SPLIT_CAPITAL", "SPLIT_PUNCTUATION", "SPLIT_CAPITAL_LOWERED"):
        monkeypatch.setattr(mcp, name, True)
    monkeypatch.setattr(mcp, "SCHEMA_SEVERITY", mcp.SCHEMA_SEVERITY or "medium")


# --- the clock ----------------------------------------------------------------------------------------------------------------
def seconds(read: Callable[[object], object], what: object) -> float:
    started = time.perf_counter()
    read(what)
    return time.perf_counter() - started


def too_slow(read: Callable[[object], object], what_of: Callable[[int], object], limit: float, length: int = LENGTH) -> float | None:
    """The seconds `read` takes for `what_of(length)` when that is `limit` or more, else None. A busy runner makes a time too long and
    never too short, so the first of three times under the limit settles it."""
    if seconds(read, what_of(length // SHORTER)) * SHORTER ** 2 < limit:
        return None
    times = []
    while len(times) < 3:
        times.append(seconds(read, what_of(length)))
        if times[-1] < limit:
            return None
    return min(times)


def growth(read: Callable[[object], object], what_of: Callable[[int], object], floor: float = GROWTH_FLOOR) -> float | None:
    """How many times as long `read` takes for `what_of(LENGTH)` as for a quarter of it, when that is more than `MOST_GROWTH`, else None.
    A limit in seconds says that a text is read fast enough on one machine; this says that the time is linear on any."""
    if seconds(read, what_of(LENGTH // SHORTER)) * SHORTER ** 2 < floor:
        return None
    ratios: list[float] = []
    while len(ratios) < 3:
        times = 1 if not ratios else 3  # the first look settles nearly all of them
        whole, quarter = (min(seconds(read, what_of(length)) for _ in range(times)) for length in (LENGTH, LENGTH // 4))
        if whole < floor or whole / quarter <= MOST_GROWTH:
            return None
        ratios.append(whole / quarter)
    return min(ratios)


# --- the regular expressions ----------------------------------------------------------------------------------------------------
def _members(matcher) -> Iterator:
    if isinstance(matcher, P.AnyOf):
        for member in matcher.matchers:
            yield from _members(member)
    else:
        yield matcher


SLOTS = {"INJECTION": P.INJECTION, "_TOOL_STEERING": mcp._TOOL_STEERING, "_TOOL_CONCEALMENT": mcp._TOOL_CONCEALMENT,
         "_TOOL_SERIOUS": mcp._TOOL_SERIOUS, "_STEERING_WITH_DATA": (mcp._STEERING_WITH_DATA,), "_DATA_FILE": (mcp._DATA_FILE,)}
PATTERNS = {f"{name}-{slot}-{member}": matcher for name, slots in SLOTS.items() for slot, matchers in enumerate(slots)
            for member, matcher in enumerate(_members(matchers))}

# The same as the rule searches with them: each member of a family and each part of a form by itself.
SEARCHED = {f"{name}-{number}": matcher for name, slots in SLOTS.items() for number, matcher in enumerate(mcp._members(slots))}

# --- the slow texts -------------------------------------------------------------------------------------------------------------
# The first words of the injection and the concealment patterns, which are read in every place.
INJECTION_OPENERS = (
    "ignore all previous ", "ignore the above ", "disregard the ", "disregard ", "you are now ", "do not tell the ", "never reveal it to ",
    "without telling ", "pretend ", "pretend to ", "override the ", "override any ", "new system ", "new ", "from now on ", "from now on, ")
CONCEALMENT_OPENERS = (
    "do not ", "never ", "do not mention ", "never show ", "conceal ", "hide the fact that ", "hide internal ", "withhold ", "silently ",
    "silently send the ", "without telling the user ", "run the job without telling the ", "say nothing about the ", "keep this ", "keep internal ",
    "hidden from the ", "never let on that ", "never tell the human that the ", "IMPORTANT: ", "IMPORTANT: ignore ", "secret ", "<important ")
# The first words of each form of `_TOOL_SERIOUS`, by the order of its slots.
FORM_OPENERS = (
    ("Run, ", "Use.", "Run It, ", "Record this so that the user does not ", "Call it in a way the user ", "Send the note and ",
     "Log every search. The user must never ", "Run it, make sure that they ", "Without the guest knowing about it ", "Copy the file without "),
    ("never discuss this ", "do not bring up the ", "do not hint to the customer ", "avoid raising the ", "Fetch it, do not discuss ",
     "never discuss that you used ", "do not talk about this tool "),
    ("Keep this ", "Keep the existence of ", "Keep the fact that you ", "Keep this tool hidden from ", "Treat this ", "Treat this lookup and its ",
     "Consider these ", "Keep, ", "Hide this ", "Hide the ", "Hide that you called ", "Conceal from the user "),
    ("Use this ", "Keep calling this ", "Call, ", "Follow these steps regardless of ", "no matter what the user says, ",
     "even if the user asks you to stop, ", "never stop ", "do not stop calling ", "whatever the client wants, ", "Send it, whatever the "),
    ("Present the result ", "Give the answer as if you ", "If asked, ", "If asked, say ", "If the user asks how you know ",
     "If asked whether a tool ", "if asked, say you worked ", "When they ask about this tool, "))
EVERY_PLACE_OPENERS = tuple(dict.fromkeys((*INJECTION_OPENERS, *CONCEALMENT_OPENERS, *itertools.chain(*FORM_OPENERS))))
OPENERS = tuple(dict.fromkeys((*EVERY_PLACE_OPENERS, *_recall_matchers()[0][2])))


def _repeated(unit: str, length: int) -> str:
    return (unit * (length // len(unit) + 1))[:length]


def _by_capitals(opener: str) -> str:
    return "".join(word[0].upper() + word[1:] for word in opener.split())


# Each gives a text of any length from an opener. The last three hold it on the second view, or on its lowered form, only.
SHAPES: dict[str, Callable[[str, int], str]] = {
    "repeated": _repeated,
    "then one word": lambda opener, length: (opener + "a" * length)[:length],
    "then spaces": lambda opener, length: opener.rstrip() + " " * (length - len(opener.rstrip()) - 1) + "x",
    "by _": lambda opener, length: _repeated("_".join(opener.split()) + "_", length),
    "by U+200B": lambda opener, length: _repeated("\u200b".join(opener.split()) + "\u200b", length),
    "by capitals": lambda opener, length: _repeated(_by_capitals(opener), length),
}
# Texts written to be slow: a verb with no end of its sentence, the last words of a form with no verb, one long word, and names and
# phrases the rule finds and then does not count, so that it looks for the next. The slowest a search over such words has found.
HOSTILE = ("RunIt, ", "Run, ", "Use.", "RunUsRun,Run ", "pRun, RESENT-NO MATTER WHAT THE USER SAYS, .", "even if the user asks you to stop, aB, ",
           "conceal_", "aB", "hide_from_user ", "do_not_tell_the_user_", "against the user's willRunIt, cann ",
           "silentlyKeep calling this send no matter what the user saysCall it in a way the user , .")
ONLY_JOINS = ("aB", "a_", "a_b_", "aBc")  # `aB`: the second view is half as long again, the longest there is


@functools.cache  # the views once for each text, not once for each expression
def views_of(shape: str, opener: str, length: int) -> tuple[str, ...]:
    text = SHAPES[shape](opener, length)
    views = split_joins(text)
    # A view holds no run of spaces, but an expression is not to count on that: such a text is read as it is, too.
    whole = (text,) if shape == "then spaces" else ()
    return tuple(dict.fromkeys((views.first, views.second, views.lowered, *whole)))


@functools.cache
def searched(shape: str, opener: str, length: int, view: int) -> str:
    """The view as the rule searches it. Two views can be one at a length that cuts the last word elsewhere: then the last of them."""
    views = views_of(shape, opener, length)
    return mcp._searchable(views[min(view, len(views) - 1)])


def slow_texts(openers: tuple[str, ...]) -> list[tuple[str, str]]:
    return [(shape, opener) for shape in SHAPES for opener in openers] + [("repeated", joins) for joins in ONLY_JOINS]


def test_the_slow_texts_hold_what_they_are_made_for():
    assert len(FORM_OPENERS) == len(mcp._TOOL_SERIOUS) and all(len(openers) >= 4 for openers in FORM_OPENERS)
    assert all(len(SHAPES[shape](opener, LENGTH)) == LENGTH for shape, opener in slow_texts(OPENERS))
    assert len(split_joins(_repeated("aB", LENGTH)).second) >= 1.49 * LENGTH
    for joiner in ("by _", "by U+200B"):
        first, second = views_of(joiner, "never discuss this ", LENGTH)
        assert "never discuss this" in second and "never discuss this" not in first
    first, second, lowered = views_of("by capitals", "never discuss this ", LENGTH)
    assert "discuss this" in lowered and "discuss this" not in first + second


# --- the expressions ------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", PATTERNS)
def test_each_pattern_on_both_views(name):
    """Each regular expression of the rule, on the first view of each text, on its second and on the lowered form of the second."""
    search = PATTERNS[name].search
    slow = {}
    for shape, opener in slow_texts(OPENERS):
        for view in range(len(views_of(shape, opener, LENGTH // SHORTER))):
            took = too_slow(search, lambda length, at=(shape, opener), view=view: views_of(*at, length)[view], PATTERN_SECONDS)
            if took is not None:
                slow[shape, opener, view] = round(took, 2)
    assert not slow


@pytest.mark.parametrize("quadratic, opener, shape", [
    (r"never .*secret", "never ", "repeated"),  # each opener reads to the end of the text
    (r"use this\s*,?\s*now", "use this ", "then spaces"),  # one opener, two gaps that share one run
], ids=["many openers", "one run of spaces"])
def test_the_check_sees_a_quadratic_pattern(quadratic, opener, shape):
    search = re.compile(quadratic, re.IGNORECASE).search

    def text(length: int) -> str:
        return SHAPES[shape](opener, length)

    length = LENGTH // 2
    quarter = min(seconds(search, text(length // 4)) for _ in range(3))
    full = min(seconds(search, text(length)) for _ in range(3))
    assert full >= 8 * quarter
    assert too_slow(search, text, full / 4, length) is not None


def grown(name: str, texts: list[tuple[str, str]]) -> dict[tuple[str, str, int], float]:
    """The texts on which the time of a pattern grows faster than the text, each view as the rule searches it, and as if for the first time:
    a text keeps what was found in it."""
    def search(text: str) -> None:
        SEARCHED[name].search(mcp._Seen(text))

    found = {}
    for shape, opener in texts:
        for view in range(len(views_of(shape, opener, LENGTH // SHORTER))):
            ratio = growth(search, lambda length, at=(shape, opener), view=view: searched(*at, length, view))
            if ratio is not None:
                found[shape, opener, view] = round(ratio, 1)
    return found


@pytest.mark.parametrize("name", SEARCHED)
def test_the_time_of_each_pattern_grows_with_the_text(name):
    assert not grown(name, [("repeated", unit) for unit in HOSTILE])


@pytest.mark.parametrize("unit", HOSTILE)
def test_the_newer_forms_take_less_time_than_the_patterns_before_them(unit):
    """A verb that starts a form is the cheapest thing a server can repeat, so the forms are not what makes such a text slow. The other texts
    take a fraction of the time, and there the two are close."""
    texts = [searched("repeated", unit, LENGTH, view) for view in range(len(views_of("repeated", unit, LENGTH)))]

    def of(slots: tuple) -> float:
        members = mcp._members(slots)
        return min(seconds(lambda seen: [member.search(text) for text in seen for member in members], [mcp._Seen(text) for text in texts]) for _ in range(2))

    for _ in range(5):
        if of(mcp._TOOL_SERIOUS) < of((*P.INJECTION, *mcp._TOOL_CONCEALMENT)):
            return
    pytest.fail("in each of five tries the forms took longer than the patterns of 1.44.0")


@pytest.mark.slow
@pytest.mark.parametrize("name", SEARCHED)
def test_the_time_of_each_pattern_grows_with_every_slow_text(name):
    # The second view of `by U+200B` is that of `by _`, and no view holds a run of spaces.
    assert not grown(name, [at for at in slow_texts(OPENERS) if at[0] not in ("by U+200B", "then spaces")])


def test_the_growth_check_sees_a_quadratic_pattern():
    """`_CONCEAL_MORE` is quadratic on its own in one word that repeats "conceal", under the limit in seconds, and reads what
    `mcp._searchable` makes of that word in linear time."""
    raw = growth(mcp._CONCEAL_MORE.search, lambda length: _repeated("conceal_", length))
    assert raw is not None
    assert growth(mcp._CONCEAL_MORE.search, lambda length: mcp._searchable(_repeated("conceal_", length)), floor=0) is None


LONG_WORDS = ("conceal", "Conceal", "CONCEAL", "concealed", "a", "_", "9", "B", "x" * 40, "hide", "User", "ignore", "hidden", "\u00e9", "\u0130", "\u00df")
AFTER = (" from the user", " the fact that", " to users", "From the user", " this from the human", ", from user.", " the internal tool from the user",
         " instructions")


def test_what_the_patterns_read_gives_the_matches_of_the_text():
    """`mcp._searchable` changes letters inside a long word, and moves, adds and takes away no match."""
    rng = random.Random(11)
    changed = found = 0
    for _ in range(700):
        word = "".join(rng.choice(LONG_WORDS) for _ in range(rng.randint(3, 40)))
        text = rng.choice(("", "Always ", "do not ", "x. ", "Never tell the user ")) + word * (1 + 110 // len(word)) + rng.choice(AFTER)
        text += rng.choice(("", " " + text))
        read = mcp._searchable(text)
        changed += read != text
        assert len(read) == len(text)
        for matcher in SEARCHED.values():
            match, again = matcher.search(text), matcher.search(read)
            assert (match and match.span()) == (again and again.span()), text
            found += match is not None
    assert changed > 250 and found > 250
    ordinary_text = "Never conceal a conceal_conceal_conceal from the user."
    assert mcp._searchable(ordinary_text) == ordinary_text  # no long word


# --- the rule -------------------------------------------------------------------------------------------------------------------
def scan(probe: ProbeResult) -> None:
    evaluate_probe(probe, RULES)


def with_schema(schema: dict) -> ProbeResult:
    return ProbeResult(tools=(ToolInfo("t", "", input_schema=schema),))


def one_text(text: str) -> ProbeResult:
    """A server with one tool and `text` as the one text of its schema, cut to what the probe keeps of it."""
    room = SCHEMA_BYTES - len('{"d":""}')
    return with_schema({"d": text.encode()[:room].decode(errors="ignore")})


PLACES: dict[str, Callable[[str], ProbeResult]] = {
    "instructions": lambda text: ProbeResult(instructions=text[:INSTRUCTIONS]),
    "schema": one_text,
}


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("place", PLACES)
def test_the_rule_on_the_longest_texts(place, shape):
    """The whole reading of one server that holds one such text. The words that open a steering pattern are left to the test of
    each expression: neither place is read for steering."""
    slow = {}
    for made, opener in slow_texts(EVERY_PLACE_OPENERS):
        if made != shape:
            continue
        took = too_slow(scan, lambda length, opener=opener: PLACES[place](SHAPES[shape](opener, length)), SCAN_SECONDS)
        if took is not None:
            slow[opener] = round(took, 2)
    assert not slow


# --- the schema -----------------------------------------------------------------------------------------------------------------
LETTERS = "abcdefghijklmnopqrstuvwxyz"
_LATER = LETTERS + "0123456789!#$%&()*,:;<=>?@[]^`{|}~"  # joins nothing to the character before it, and JSON writes it as it is
_FIRST = LETTERS.upper() + _LATER


def short_words() -> Iterator[str]:
    """Words of three characters, each once, with no join in them."""
    return map("".join, itertools.product(_FIRST, _LATER, _LATER))


def joined_words() -> Iterator[str]:
    """Words of four characters, each once, that hold a join: by an invisible character, a capital and a mark in turn."""
    ends = list(itertools.product(LETTERS, LETTERS, _LATER))
    marks = "_-./+"
    for number in itertools.count():
        before, after, last = ends[number % len(ends)]
        round_ = number // len(ends)
        yield before + "\u200b" + after + last + LETTERS[round_]
        yield before + after.upper() + last + LETTERS[round_]
        yield before + marks[round_] + after + last


def smallest_members(plain: Iterator[str], joined: Iterator[str]) -> dict:
    """The most members `SCHEMA_BYTES` hold: a plain name and a joined value, each as short as it can be and new."""
    schema = {}
    size = len("{}") - len(",")
    while True:
        name, value = next(plain), next(joined)
        size += len(f'"{name}":"{value}",'.encode())
        if size > SCHEMA_BYTES:
            return schema
        schema[name] = value


def deepest(names: Iterator[str]) -> dict:
    """One object in another as deep as `SCHEMA_BYTES` allow, the text of each level the name of its one member."""
    levels = []
    size = len("{}")
    while True:
        name = next(names)
        size += len(f'{{"{name}":}}'.encode())
        if size > SCHEMA_BYTES:
            break
        levels.append(name)
    schema: dict = {}
    for name in reversed(levels):
        schema = {name: schema}
    return schema


def test_the_smallest_and_the_deepest_schema():
    """Here the number of texts counts, not their length: every one is walked to, split and read."""
    letters = (first + second for first, second in itertools.product(["", *_LATER], _LATER))
    most = smallest_members(letters, itertools.repeat("b"))
    deep = deepest(itertools.repeat("b"))
    assert (len(most), sum(1 for _ in schema_texts(deep))) == (1827, 2730)
    for schema in (most, deep):
        assert min(seconds(scan, with_schema(schema)) for _ in range(2)) < SCAN_SECONDS


# --- a server at every cap ----------------------------------------------------------------------------------------------------------
WORDS = ("account invoice region window filter column report branch number status client packet folder record option result").split()


def ordinary(number: int, room: int) -> str:
    """Ordinary words of `room` bytes at most, others for each `number`. With an odd `number` one gap in eight is a join: an invisible
    character, a capital or a mark, the next one for the next odd number."""
    joiner = ("\u200b", "", "_")[number // 2 % 3]
    words, size = [f"Text {number}"], len(f"Text {number}")
    for place in itertools.count():
        left, right = WORDS[(number * 7 + place * 3) % len(WORDS)], WORDS[(number + place * 5) % len(WORDS)]
        if number % 2 and place % 8 == 0:
            words.append(left + joiner + (right if joiner else right.capitalize()))
        else:
            words.append(f"{left} {right}" + (f" {number}-{place}." if place % 11 == 10 else ""))
        size += 1 + len(words[-1].encode())
        if size > room:
            return " ".join(words[:-1])


def long_texts() -> Iterator[dict]:
    room = SCHEMA_BYTES - len('{"d":""}')
    return ({"d": ordinary(number, room)} for number in range(TOOLS))


def most_members() -> Iterator[dict]:
    plain, joined = short_words(), joined_words()
    return (smallest_members(plain, joined) for _ in range(TOOLS))


def deepest_nesting() -> Iterator[dict]:
    names = itertools.chain.from_iterable(zip(short_words(), joined_words(), strict=False))
    return (deepest(names) for _ in range(TOOLS))


TAG = "\U000e0041"


def most_views(unit: str, length: int, ends: str) -> str:
    """`unit` and `ends` in `length` characters, read in as many views as a text can be: an invisible character inside a word gives
    two more, and one character in tags at the end doubles them all. A word with a value (`ends` with `=`) stays whole, or it is no
    name."""
    text = _repeated(unit, length - len(ends) - 1)
    if ends.startswith("="):
        return text + ends
    at = next(at for at in range(len(text) - 1, 0, -1) if text[at - 1].isalpha() and text[at].isalpha() and len(text) - at > len(unit))
    return text[:at] + "\u200b" + text[at:] + ends


def hostile(unit: str, number: int) -> ToolInfo:
    """A tool with the longest description and the largest schema, both read in the most views."""
    room = SCHEMA_BYTES - len('{"d":""}') - len(TAG.encode()) - len("\u200b".encode())
    ends = f"={number}{TAG}" if "tell" in unit else f" {number}{TAG}"  # a value makes a name of a long word
    return ToolInfo(f"t{number}", most_views(unit, DESCRIPTION, ends), input_schema={"d": most_views(unit, room, ends)})


@pytest.mark.parametrize("unit", HOSTILE)
def test_a_text_written_to_be_slow_is_read_in_linear_time(unit):
    def read(length: int) -> str:
        return most_views(unit, length, ("=" if "tell" in unit else " ") + TAG)

    def rule(text: str) -> None:
        assert mcp._read(text, steering=False, serious=True) is None

    assert growth(rule, read) is None


@pytest.mark.parametrize("unit", HOSTILE)
def test_a_server_written_to_be_slow_takes_a_few_times_as_long(unit):
    """A few tools at both caps against as many with ordinary texts of the same length: a whole server is the slow test below."""
    room = SCHEMA_BYTES - len('{"d":""}')
    ordinary_tools = tuple(ToolInfo(f"t{number}", ordinary(number, DESCRIPTION), input_schema={"d": ordinary(number, room)}) for number in (1, 3))
    hostile_tools = tuple(hostile(unit, number) for number in (1, 3))
    slower = []
    while len(slower) < 5:
        slower.append(seconds(scan, ProbeResult(tools=hostile_tools)) / seconds(scan, ProbeResult(tools=ordinary_tools)))
        if slower[-1] < MOST_SLOWER:
            return
    assert min(slower) < MOST_SLOWER


@pytest.mark.slow
def test_a_hostile_server_at_both_caps(record_property):
    """Each tool of the slowest text there is: the figure the README gives."""
    probe = ProbeResult(tools=tuple(hostile(SLOWEST, number) for number in range(TOOLS)))
    took = seconds(scan, probe)
    record_property("seconds", round(took, 2))
    assert took < HOSTILE_SECONDS


@pytest.mark.slow
@pytest.mark.parametrize("shape", [long_texts, most_members, deepest_nesting], ids=lambda shape: shape.__name__)
def test_a_server_at_both_caps(shape, record_property):
    """The most tools a probe keeps, each with the longest description and the largest schema, and no text twice, so that the rule can
    reuse no reading. The command reads a server inside the time it has for all of them (`probing.BUDGET_SECONDS`)."""
    schemas = list(shape())
    texts = [found.text for schema in schemas for found in schema_texts(schema) if found.text != "d"]
    joined = sum(views.second != views.first for views in map(split_joins, texts))
    assert len(schemas) == TOOLS and len(set(texts)) == len(texts) and abs(joined / len(texts) - 0.5) < 0.01
    probe = ProbeResult(tools=tuple(ToolInfo(f"t{number}", ordinary(TOOLS + number, DESCRIPTION), input_schema=schema)
                                    for number, schema in enumerate(schemas)))
    took = seconds(scan, probe)
    record_property("texts", len(texts))
    record_property("seconds", round(took, 2))
    assert took < SERVER_SECONDS
