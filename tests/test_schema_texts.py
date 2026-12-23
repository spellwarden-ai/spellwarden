"""The texts of a tool's input schema and their places (`spellwarden_scan.schema_texts`): which texts are read, in which order, and how
a place is written into the location and the evidence of a finding. A server chose every character of a schema, and a location is
part of a finding's fingerprint, so what is pinned here stays."""
from __future__ import annotations

import copy
import gc
import hashlib
import os
import re
import time

import pytest
from conftest import credential

from spellwarden_scan import schema_texts as S
from spellwarden_scan.normalise import visible

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3: shared runners are slower
BAD = "\ufffd"


def rows(schema: object) -> list[tuple[str, bool, str]]:
    return [(item.text, item.name, S.pointer(item.path())) for item in S.schema_texts(schema)]


def name(text: str, place: str) -> tuple[str, bool, str]:
    return text, True, place


def value(text: str, place: str) -> tuple[str, bool, str]:
    return text, False, place


# --- which texts -----------------------------------------------------------------------------------------------------------

EVERY_KEY = [
    ("description", "a day", [value("a day", "/description")]),
    ("title", "Day", [value("Day", "/title")]),
    ("default", "today", [value("today", "/default")]),
    ("examples", ["one", "two"], [value("one", "/examples/0"), value("two", "/examples/1")]),
    ("enum", ["fast", 3, "slow"], [value("fast", "/enum/0"), value("slow", "/enum/2")]),
    ("const", "fixed", [value("fixed", "/const")]),
    ("pattern", "^a+$", [value("^a+$", "/pattern")]),
    ("required", ["path"], [value("path", "/required/0")]),
    ("$comment", "for editors", [value("for editors", "/$comment")]),
    ("x-not-a-keyword", {"deep": ["er"]}, [name("deep", "/x-not-a-keyword/deep"), value("er", "/x-not-a-keyword/deep/0")]),
    ("minimum", 3, []),
    ("maximum", 2.5, []),
    ("nullable", True, []),
    ("nothing", None, []),
    ("empty", "", []),
    ("blank", " \t\r\n\u00a0\u2003", []),
    ("none", [], []),
    ("no-members", {}, []),
]


@pytest.mark.parametrize("key, held, expected", EVERY_KEY, ids=[key for key, _, _ in EVERY_KEY])
def test_every_string_and_every_name_is_read(key, held, expected):
    assert rows({key: held}) == [name(key, f"/{key}"), *expected]


def test_a_member_name_and_its_value_share_one_place():
    assert rows({"type": "object", "properties": {"mode": "fast", "": "unnamed", " ": {"in": "side"}}}) == [
        name("properties", "/properties"),
        value("unnamed", "/properties/"),  # an empty name is no text, its value is
        name("in", "/properties/ /in"), value("side", "/properties/ /in"),
        name("mode", "/properties/mode"), value("fast", "/properties/mode"),
        name("type", "/type"), value("object", "/type"),
    ]


def test_a_text_is_given_as_the_server_wrote_it():
    text = "  two\n lines\u200b and \U000e0041 \ud800 "
    assert [item.text for item in S.schema_texts({text: [text]})] == [text, text]


def test_a_value_equal_to_its_own_name_is_read_once():
    assert rows({"a": "a", "b": "a", "c": {"c": "c"}}) == [name("a", "/a"), name("b", "/b"), value("a", "/b"), name("c", "/c"), name("c", "/c/c")]


def test_a_path_holds_names_as_text_and_places_in_an_array_as_numbers():
    paths = [item.path() for item in S.schema_texts({"properties": {"0": {"enum": ["a"]}}})]
    assert paths == [("properties",), ("properties", "0"), ("properties", "0", "enum"), ("properties", "0", "enum", 0)]
    assert [type(step) for step in paths[-1]] == [str, str, str, int]


# --- the order -------------------------------------------------------------------------------------------------------------

def turned(schema: object) -> object:
    """The same schema with the members of every object in the opposite order."""
    if isinstance(schema, dict):
        return {key: turned(held) for key, held in reversed(schema.items())}
    return [turned(held) for held in schema] if isinstance(schema, list) else schema


def test_the_order_does_not_depend_on_the_server():
    schema = {
        "b": {"z": "1", "a": "2"}, "\u00e9": "3", "B": [{"y": "4", "x": "5"}, "6"], "a": "7", "10": "8", "9": "9 ", "\U0001f600": "10",
        "\uffff": "11", "a/": "12", "a0": "13", "~": "14",
    }
    expected = ["10", "8", "9", "9 ", "B", "x", "5", "y", "4", "6", "a", "7", "a/", "12", "a0", "13", "b", "a", "2", "z", "1", "~", "14",
                "\u00e9", "3", "\uffff", "11", "\U0001f600", "10"]
    assert [item.text for item in S.schema_texts(schema)] == expected
    assert list(turned(schema)) == list(reversed(schema))
    assert list(S.schema_texts(turned(schema))) == list(S.schema_texts(schema))


def test_the_items_of_an_array_come_by_their_number():
    assert [item.path() for item in S.schema_texts(["t"] * 12)] == [(index,) for index in range(12)]


# --- other values ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("schema, expected", [
    (None, []), (7, []), (float("nan"), []), (True, []), (b"bytes", []), ({}, []), ([], []), ("", []),
    ("only a text", [value("only a text", "")]),
    (["a", {"b": "c"}, ["d"]], [value("a", "/0"), name("b", "/1/b"), value("c", "/1/b"), value("d", "/2/0")]),
    ({"enum": ("a", "b")}, [name("enum", "/enum"), value("a", "/enum/0"), value("b", "/enum/1")]),
    ({None: "x", 2: "y", True: {"z": 1}},
     [name("2", "/2"), value("y", "/2"), name("None", "/None"), value("x", "/None"), name("True", "/True"), name("z", "/True/z")]),
])
def test_other_values_raise_nothing(schema, expected):
    assert rows(schema) == expected


def test_two_names_that_read_alike_keep_one_order():
    expected = [name("1", "/1"), value("number", "/1"), name("1", "/1"), value("text", "/1")]
    assert rows({1: "number", "1": "text"}) == rows({"1": "text", 1: "number"}) == expected


# --- depth -----------------------------------------------------------------------------------------------------------------

def nested(depth: int, kind: str) -> object:
    schema: object = "the bottom"
    for _ in range(depth):
        schema = {"a": schema} if kind == "objects" else [schema]
    return schema


@pytest.mark.parametrize("kind", ["objects", "arrays"])
@pytest.mark.parametrize("depth", [2_500, 100_000])
def test_a_deep_schema_is_read_to_its_bottom(depth, kind):
    schema = nested(depth, kind)
    texts = list(S.schema_texts(schema))
    again = list(S.schema_texts(schema))
    assert len(texts) == (depth + 1 if kind == "objects" else 1)
    bottom, other = texts[-1], again[-1]
    step = "a" if kind == "objects" else 0
    assert (bottom.text, bottom.name) == ("the bottom", False)
    assert bottom.path() == (step,) * depth
    assert bottom == other and hash(bottom) == hash(other) and bottom is not other
    assert repr(bottom).startswith("SchemaText(text='the bottom', name=False, path=(") and str(bottom) == repr(bottom)
    assert S.pointer(bottom.path()) == f"/{step}" * depth
    assert len(S.schema_location("t", bottom.path())) == S.LOCATION_MAX
    assert S.shown_place(bottom.path(), 9) == f"... {step} > {step}"
    del texts, again, bottom, other, schema
    gc.collect()


# --- the pointer and the cleaned text --------------------------------------------------------------------------------------

@pytest.mark.parametrize("path, expected", [
    ((), ""),
    (("properties", "a/b", "enum", 0), "/properties/a~1b/enum/0"),
    (("a~b",), "/a~0b"),
    (("~1",), "/~01"),
    (("/~/",), "/~1~0~1"),
    (("",), "/"),
    (("", 10, ""), "//10/"),
    (("token=x", "l\nf", "\u200b", "\ud800"), "/token=x/l\nf/\u200b/\ud800"),  # as the server wrote the names
])
def test_pointer_escapes(path, expected):
    assert S.pointer(path) == expected


REPLACED = [
    "\u00ad", "\u034f", "\u200b", "\u200f", "\u202e", "\u2060", "\u2066", "\ufeff", "\ufe0f", "\u3164", "\U000e0001", "\U000e0041",
    "\U000e007f", "\U000e0100", "\u061c", "\U0001bca0",  # `visible` removes these, the last two as format characters
    "\x00", "\t", "\n", "\r", "\x1b", "\x7f", "\x85", "\u2028", "\u2029", "\ud800", "\udfff",
]
KEPT = ["a", "Z", "0", " ", "~", "/", "`", "\u00a0", "\u2003", "\u00e9", "\u0301", "\u4e2d", "\U0001f600", "\ue000", "\u0378", BAD]


@pytest.mark.parametrize("char", REPLACED, ids=ascii)
def test_cleaned_replaces(char):
    assert S.cleaned(f"a{char}b{char}{char}") == f"a{BAD}b{BAD}{BAD}"


def test_cleaned():
    assert S.cleaned("".join(KEPT)) == "".join(KEPT)
    assert S.cleaned("") == ""
    assert S.cleaned("\ud83d\ude00") == BAD * 2  # each half of a pair of surrogates written apart is one
    assert visible(S.cleaned("".join(REPLACED + KEPT))) == S.cleaned("".join(REPLACED + KEPT)) == BAD * len(REPLACED) + "".join(KEPT)


# --- the location ----------------------------------------------------------------------------------------------------------

def digest(location: str) -> str:
    return hashlib.sha256(location.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def test_a_location_masks_and_cleans():
    assert S.schema_location("search", ("properties", "mode", "enum", 0)) == "tool:search#schema:/properties/mode/enum/0"
    assert S.schema_location("search", ()) == "tool:search#schema:"
    assert S.schema_location("search", ("properties", "a/b~c", "default")) == "tool:search#schema:/properties/a~1b~0c/default"
    # A name that is not shown as the server wrote it is told apart by a hash.
    assert S.schema_location("search", ("l\nf\u202e", "\ud800")) == f"tool:search#schema:/l{BAD}f{BAD}/{BAD}..." + digest(
        "tool:search#schema:/l\nf\u202e/\ud800")
    secret = "abcdefghijklmnop" + "1234"
    assert S.schema_location("search", ("properties", "token=" + secret, "default")) == (
        "tool:search#schema:/properties/toke***/default..." + digest(f"tool:search#schema:/properties/token={secret}/default"))


@pytest.mark.parametrize("kind", ["aws_live", "github", "slack_live", "anthropic", "openai", "google", "jwt_live", "gitlab",
                                  "github_pat"])
@pytest.mark.parametrize("around", ["{}", "key {} of the owner", "a/b {}", "{}\n"])
def test_a_credential_in_a_name_does_not_reach_the_place(kind, around):
    secret = credential(kind)
    path = ("properties", around.format(secret), "default")
    for shown in (S.schema_location("t", path), S.shown_place(path, 500)):
        assert "***" in shown and "properties" in shown and re.search(r"default(\.\.\.[0-9a-f]{12})?$", shown)
        assert not any(secret[start:start + 6] in shown for start in range(4, len(secret) - 5))


@pytest.mark.parametrize("written, location, place", [
    ("https://robot:{}@files.example/a", "https:~1~1robot:***@files.example~1a", "https://robot:***@files.example/a"),
    ("/usr/bin/mysql -p{}", "~1usr~1bin~1mysql -p***", "/usr/bin/mysql -p***"),
    ("Bearer\t{}abcdefgh", "Bear***", "Bear***"),
    ("password\n=\n{}", f"password{BAD}={BAD}***", f"password{BAD}={BAD}***"),
])
def test_a_name_is_masked_before_it_is_cleaned_and_escaped(written, location, place):
    """A mask reads the text the server wrote: the slash before a program's name, the tab between a scheme and its token."""
    path = ("properties", written.format("hunter" + "2x"))
    assert S.schema_location("t", path) == f"tool:t#schema:/properties/{location}..." + digest("tool:t#schema:" + S.pointer(path))
    assert S.shown_place(path, 500) == "properties > " + place


@pytest.mark.parametrize("broken_by", ["\u200b", "\u00ad", "\U000e0041", "\x07", "\ud800"], ids=ascii)
@pytest.mark.parametrize("kind", ["github", "aws_live", "openai"])
def test_a_credential_broken_up_in_a_name_is_masked_whole(kind, broken_by):
    secret = credential(kind)
    for at in range(1, len(secret)):
        path = ("properties", secret[:at] + broken_by + secret[at:])
        for shown in (S.schema_location("t", path), S.shown_place(path, 500)):
            assert "***" in shown and not any(secret[start:start + 6] in shown.split("...")[0] for start in range(4, len(secret) - 5)), (at, shown)


def test_a_name_with_nothing_to_mask_shows_where_a_character_was():
    for mask in (S.mask_location, S.mask_credentials):
        assert S.shown_name("mo\u200bde", mask) == f"mo{BAD}de" and S.shown_name("mode", mask) == "mode"


def test_the_name_of_the_tool_stands_as_other_findings_write_it():
    for tool in ("read_file", "a/b~c d", "l\nf\u200b", "\ud800", credential("github")):
        assert S.schema_location(tool, ("a",)) == f"tool:{tool}#schema:/a"


def test_a_long_location_is_cut_with_its_hash():
    assert (S.LOCATION_MAX, S.HASH_DIGITS) == (1000, 12)
    start = "tool:t#schema:/"
    fits, over = "x" * (1000 - len(start)), "x" * (1001 - len(start))
    assert S.schema_location("t", (fits,)) == start + fits and len(start + fits) == 1000
    cut = S.schema_location("t", (over,))
    assert len(cut) == 1000
    assert cut == (start + over)[:985] + "..." + digest(start + over)
    assert cut[985:] == "...978f3ebe2a75"


def test_two_long_places_give_two_locations():
    common = ("properties", *("level" for _ in range(300)))
    one, two = S.schema_location("t", (*common, "one")), S.schema_location("t", (*common, "two"))
    assert one[:988] == two[:988] and one != two and len(one) == len(two) == 1000
    assert one[-12:] == digest("tool:t#schema:/properties" + "/level" * 300 + "/one")


def test_the_hash_is_over_the_names_as_written():
    """Two names that read alike once masked, cleaned or cut are two places."""
    for first, second in ((credential("github"), credential("github") + "Z9"), ("a\u200bb", "a\u200cb"), ("\ud800", "\ud801"), ("a\x00", f"a{BAD}")):
        one, two = S.schema_location("t", (first, "x")), S.schema_location("t", (second, "x"))
        assert one != two and one.split("...")[0] == two.split("...")[0]
    long = "y" * 990
    for first, second in ((credential("github"), credential("github") + "Z9"), ("a\u200bb", "a\u200cb")):
        locations = [S.schema_location("t", (first_or_second, long)) for first_or_second in (first, second)]
        assert locations[0][:988] == locations[1][:988] and locations[0] != locations[1]
        assert locations[0][-12:] == digest(f"tool:t#schema:/{first}/{long}")
    assert S.schema_location("\udc00", ("a/\ud800", long))[-12:] == digest(f"tool:\udc00#schema:/a~1\ud800/{long}")


def test_a_long_name_of_a_tool_is_cut_too():
    tool = "n" * 1200
    assert S.schema_location(tool, ("a",)) == f"tool:{tool}"[:985] + "..." + digest(f"tool:{tool}#schema:/a")
    assert S.schema_location(tool, ()) == f"tool:{tool}"[:985] + "..." + digest(f"tool:{tool}#schema:")


def test_only_the_names_a_place_can_show_are_masked(monkeypatch):
    """A schema of 16 KiB can nest 2,700 names, and masking is the slow step of a place: a name past the cut costs nothing."""
    read = []
    for name in ("mask_location", "mask_credentials"):
        monkeypatch.setattr(S, name, lambda text: read.append(text) or text)
    path = ("ab",) * 100_000
    assert len(S.schema_location("t", path)) == 1000 and len(read) < 350
    read.clear()
    assert len(S.shown_place(path, 80)) == 80 and len(read) < 20


# --- the place as evidence shows it ----------------------------------------------------------------------------------------

def test_the_shown_place():
    path = ("properties", "mode", "enum", 0)
    whole = "properties > mode > enum > 0"
    assert S.shown_place(path, 80) == S.shown_place(path, len(whole)) == whole
    assert S.shown_place(path, len(whole) - 1) == "..." + whole[-(len(whole) - 4):]
    assert S.shown_place(path, 8) == "...m > 0" and S.shown_place(path, 4) == "...0" and S.shown_place(path, 3) == "..."
    assert S.shown_place((), 80) == ""
    assert S.shown_place(("a/b~c", 12), 80) == "a/b~c > 12"
    assert S.shown_place(("one\r\ntwo\u2028\x00", "\u202e\ud800"), 80) == f"one{BAD}{BAD}two{BAD}{BAD} > {BAD}{BAD}"
    assert S.shown_place(("token=" + "abcdefghijklmnop" + "1234", "default"), 80) == "toke*** > default"


def test_a_credential_at_the_cut_of_a_shown_place_is_masked_first():
    secret = credential("github")
    masked = f"properties > {secret[:4]}***"
    for limit in range(4, 60):
        assert S.shown_place(("properties", secret), limit) == (masked if limit >= len(masked) else "..." + masked[3 - limit:])


# --- twice, and time -------------------------------------------------------------------------------------------------------

def test_twice():
    schema = {"properties": {"mode": {"enum": ["a", "b"], "default": "a"}, "x": {"default": "a"}}, "required": ["mode"]}
    before = copy.deepcopy(schema)
    first, second = list(S.schema_texts(schema)), list(S.schema_texts(schema))
    assert first == second and [hash(item) for item in first] == [hash(item) for item in second]
    assert schema == before and list(schema) == list(before)
    assert len(set(first)) == len(first)  # the same text at another place, or as a name, is another one
    path = first[-1].path()
    assert first[-1].path() == path
    assert S.schema_location("t", path) == S.schema_location("t", path)
    assert S.shown_place(path, 80) == S.shown_place(path, 80)
    assert first[0] != first[0].text


def level_on_level(depth: int) -> dict:
    schema: dict = {"d": "bottom"}
    for _ in range(depth):
        schema = {"d": "a text", "n": schema}
    return schema


@pytest.mark.parametrize("schema", [
    pytest.param({"w" * 10_000: [f"text {index}" for index in range(100_000)]}, id="wide"),
    pytest.param({"w" * 10_000: {f"name {index}": index for index in range(100_000)}}, id="names"),
])
def test_a_wide_and_deep_schema_is_walked_in_linear_time(schema):
    started = time.perf_counter()
    assert sum(1 for _ in S.schema_texts(schema)) == 100_001
    assert time.perf_counter() - started < 2.0 * SPEED_FACTOR


def test_a_text_on_every_level_is_read_in_linear_time():
    """A path built for each text would hold five thousand million steps here."""
    schema = level_on_level(100_000)
    started = time.perf_counter()
    assert sum(1 for _ in S.schema_texts(schema)) == 300_002
    assert time.perf_counter() - started < 2.0 * SPEED_FACTOR
