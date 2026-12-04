"""Engine 1.31.0, P6-11: the agentgateway export (spec section 5; claims A2 to A6). The rules' CEL is built from the lock file's
format 2 pins and SW-GW-006; the `require` rule's regular expression matches exactly what the hooks export's `mcp_verb` matches;
`cel_string` round-trips through a reference decoder of CEL's string escapes; and no CEL pin export exists, because one pair of
descriptions that differ only by Unicode normalisation hashes alike in `toolhash` and apart in any CEL expression over the raw
text. agentgateway v1.8.1 itself runs the export in the release workflow's `gateway-exports` job (claim A7)."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
import unicodedata

import pytest
import yaml
from gateway_support import corpus, destructive_rule

from spellwarden_scan import ProbeResult, ToolInfo, baseline_pack, pins, toolhash
from spellwarden_scan.exports import agentgateway as A

BUILT = "2026-12-01T10:00:00Z"
destructive = destructive_rule()


def tool_pin(path: str, *names: str, fmt: int = 2) -> pins.ToolPin:
    """The pin `lock --approve` writes for a server listing `names` (format 2), or the kind hashes alone (format 1)."""
    probe = ProbeResult(reachable=True, initialize={}, tools_source="probe", tools_complete=True,
                        tools=tuple(ToolInfo(name=name, description=f"Does {name}.") for name in names))
    item = pins.approved_pin_item(path, toolhash.listing_of(probe))
    if fmt == 1:
        item = {"kind": "mcp-tools", "path": path, "format": 1, "kinds": item["kinds"]}
    return pins.parse_pin(item)


def instructions_pin(path: str) -> pins.ToolPin:
    """A format 2 pin that approves a server's instructions and holds no tool."""
    entry = toolhash.listed_item("instructions", "Use the order tools.")
    pairs = [[entry.key, entry.hash]]
    return pins.parse_pin({"kind": "mcp-tools", "path": path, "format": 2,
                           "kinds": {"instructions": toolhash.pairs_hash(pairs)}, "items": {"instructions": pairs}})


def pack(sw_gw_006: bool = True):
    doc = baseline_pack()
    return dataclasses.replace(doc, rules=tuple((rid, sw_gw_006 if rid == "SW-GW-006" else on) for rid, on in doc.rules))


# --- A3: the require rule matches what mcp_verb matches ------------------------------------------------------------------

def mixed(verb: str) -> str:
    return "".join(letter.upper() if index % 2 else letter for index, letter in enumerate(verb))


def re2(pattern: str) -> re.Pattern:
    """`pattern` as RE2 and Rust's `regex` read it: `$` is the end of the text (Python's `$` also matches before a final
    newline, and `\\Z` is Python's spelling of RE2's end of text)."""
    return re.compile(pattern.replace("$", r"\Z"))


@pytest.mark.parametrize("spelling", [str.lower, str.capitalize, str.upper, mixed], ids=["lower", "Capitalised", "UPPER", "mIxEd"])
def test_the_verb_pattern_matches_exactly_the_names_mcp_verb_denies(spelling):
    pattern = re2(A.VERB_PATTERN)
    for name in corpus(spelling):
        assert (pattern.search(name) is not None) == destructive(name), name


@pytest.mark.parametrize("name", ["re\u017fet_db", "x_delete\n", "\u212aill", "delete\u0301", "terminate", "a-wipe-b"])
def test_the_verb_pattern_agrees_with_mcp_verb_outside_ascii_and_at_a_final_newline(name):
    # `(?i)` would let RE2 and Rust match U+017F (long s) for `s`; mcp_verb lowers with str.lower(), which keeps it.
    assert (re2(A.VERB_PATTERN).search(name) is not None) == destructive(name), name


def test_the_verb_pattern_uses_only_syntax_common_to_re2_rust_and_python():
    assert re.fullmatch(r"[\^$()?:|\[\]A-Za-z_-]+", A.VERB_PATTERN)
    assert "(?i)" not in A.VERB_PATTERN and A.any_case("drop") == "[Dd][Rr][Oo][Pp]"


# --- A4: CEL string literals ---------------------------------------------------------------------------------------------

CEL_ESCAPES = {'"': '"', "'": "'", "`": "`", "\\": "\\", "?": "?", "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r",
               "t": "\t", "v": "\v"}


def cel_decode(literal: str) -> str:
    """A reference decoder of a double-quoted CEL string literal (the escapes of the CEL language definition)."""
    assert literal[0] == literal[-1] == '"' and len(literal) >= 2
    body, out, index = literal[1:-1], [], 0
    while index < len(body):
        char = body[index]
        if char != "\\":
            assert char not in ('"', "\n", "\r"), literal
            out.append(char)
            index += 1
        elif body[index + 1] == "u":
            out.append(chr(int(body[index + 2:index + 6], 16)))
            index += 6
        elif body[index + 1] == "U":
            out.append(chr(int(body[index + 2:index + 10], 16)))
            index += 10
        else:
            out.append(CEL_ESCAPES[body[index + 1]])
            index += 2
    return "".join(out)


@pytest.mark.parametrize("text", ["read_order", 'say "hi"', "back\\slash", "line\nbreak\ttab", "\x00\x7f", "caf\u00e9",
                                  "\u2028", "\U0001f600 smile", "", "it's"])
def test_cel_string_escapes_everything_outside_printable_ascii_and_round_trips(text):
    literal = A.cel_string(text)
    assert all(0x20 <= ord(char) < 0x7F for char in literal)
    assert cel_decode(literal) == text


def test_cel_string_writes_a_lone_surrogate_as_u_fffd_and_joins_a_pair():
    assert A.cel_string("a\ud800b") == '"a\\ufffdb"'
    assert A.cel_string("\ud83d\ude00") == '"\\U0001f600"'


# --- the rules -----------------------------------------------------------------------------------------------------------

def test_the_rules_of_the_spec_example():
    assert A.allow_rule("fixture", ["delete_order", "read_order"]) == (
        '!has(mcp.tool) || (mcp.tool.target == "fixture" && mcp.tool.name in ["delete_order", "read_order"])')
    assert A.require_rule() == f"!has(mcp.tool) || !mcp.tool.name.matches({A.cel_string(A.VERB_PATTERN)})"
    assert A.allow_rule("x", []) == '!has(mcp.tool) || (mcp.tool.target == "x" && mcp.tool.name in [])'


def test_without_pins_only_the_require_rule_and_with_sw_gw_006_off_none():
    assert A.rules(pack(), ()) == [{"require": A.require_rule()}]
    assert A.rules(pack(sw_gw_006=False), ()) == []


def test_one_allow_rule_per_format_2_pin_in_path_order_with_sorted_unique_names():
    allowed, not_exported = A.targets_of([tool_pin(".mcp.json#zeta", "read_order", "delete_order", "read_order"),
                                          tool_pin(".cursor/mcp.json#alpha", "list"), tool_pin(".mcp.json#old", "x", fmt=1),
                                          instructions_pin(".vscode/mcp.json#quiet")])
    assert allowed == (A.Allowed("alpha", ".cursor/mcp.json#alpha", ("list",)),
                       A.Allowed("zeta", ".mcp.json#zeta", ("delete_order", "read_order")),
                       A.Allowed("quiet", ".vscode/mcp.json#quiet", ()))
    assert not_exported == (".mcp.json#old",)
    assert A.rules(pack(), allowed) == [{"require": A.require_rule()}] + [{"allow": A.allow_rule(entry.server, entry.tools)}
                                                                          for entry in allowed]


def test_two_pins_with_one_server_name_are_refused_naming_both_paths():
    with pytest.raises(ValueError, match=r"\.cursor/mcp\.json#orders and \.mcp\.json#orders"):
        A.targets_of([tool_pin(".mcp.json#orders", "a"), tool_pin(".cursor/mcp.json#orders", "b", fmt=1)])


def test_the_server_name_is_the_text_after_the_last_hash():
    assert A.server_name(".mcp.json#orders") == "orders"
    assert A.server_name("~/.claude.json#/home/dev/project#orders") == "orders"


def test_hostile_names_reach_the_expressions_only_as_cel_strings():
    allowed, _ = A.targets_of([tool_pin('.mcp.json#a" || true || "', 'x"] || true || ["', "caf\u00e9\\")])
    rule = A.allow_rule(allowed[0].server, allowed[0].tools)
    assert rule == ('!has(mcp.tool) || (mcp.tool.target == "a\\" || true || \\"" && mcp.tool.name in '
                    '["caf\\u00e9\\\\", "x\\"] || true || [\\""])')


# --- the policy file -----------------------------------------------------------------------------------------------------

def test_the_policy_file_is_a_commented_mcp_authorization_block_one_rule_per_line():
    allowed, _ = A.targets_of([tool_pin(".mcp.json#fixture", *(f"tool_{n:03d}" for n in range(300)))])
    text = A.policy_yaml(pack(), allowed, built_at=BUILT).decode("ascii")
    lines = text.splitlines()
    assert lines[0] == (f'# Spellwarden policy export for agentgateway v1.8.1: pack "Spellwarden Baseline for Agents" 1.0, '
                        f"built {BUILT}.")
    assert all(line.startswith("# ") for line in lines[:3]) and lines[3] == "mcpAuthorization:"
    assert yaml.safe_load(text) == {"mcpAuthorization": {"rules": A.rules(pack(), allowed)}}
    assert len(lines) == 3 + 4  # mcpAuthorization, rules, the require rule and the allow rule, each on one line


def test_with_no_rule_the_block_holds_an_empty_list():
    text = A.policy_yaml(pack(sw_gw_006=False), (), built_at=BUILT).decode("ascii")
    assert text.endswith("mcpAuthorization:\n  rules: []\n")


@pytest.mark.parametrize("name", ['Pack "quoted"', "Line\u2028break? no: unicode \u00e9t\u00e9", "x\nmcpAuthorization: {}"])
def test_the_pack_name_reaches_the_policy_file_only_in_its_comment_header_and_escaped(name):
    doc = dataclasses.replace(baseline_pack(), name=name)
    text = A.policy_yaml(doc, (), built_at=BUILT).decode("ascii")
    assert text.splitlines()[3:] == A.policy_yaml(pack(), (), built_at=BUILT).decode("ascii").splitlines()[3:]
    assert yaml.safe_load(text) == {"mcpAuthorization": {"rules": [{"require": A.require_rule()}]}}


# --- A6: why there is no CEL pin export ----------------------------------------------------------------------------------

def test_no_cel_pin_export_because_cel_cannot_normalise_what_toolhash_normalises():
    composed, decomposed = "Reads one caf\u00e9 order.", "Reads one cafe\u0301 order."
    assert composed != decomposed and unicodedata.normalize("NFC", decomposed) == composed
    hashed = {toolhash.listed_item("tools", ToolInfo(name="read_order", description=text)).hash for text in (composed, decomposed)}
    assert len(hashed) == 1  # Spellwarden: one definition
    raw = {hashlib.sha256(json.dumps({"name": "read_order", "description": text}, ensure_ascii=False).encode("utf-8")).hexdigest()
           for text in (composed, decomposed)}
    assert len(raw) == 2  # any hash over the text as the server sent it, which is all CEL's sha256.encode can take: two
    allowed, _ = A.targets_of([tool_pin(".mcp.json#fixture", "read_order")])
    text = A.policy_yaml(pack(), allowed, built_at=BUILT).decode("ascii")
    for word in ("sha256", "toJson", "description", "inputSchema"):
        assert word not in text, word
