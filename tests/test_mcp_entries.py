"""Engine 1.31.0 spec 4.1, 6.5 and claim S1 (the pure half): the list-entry builders moved from the probe into
`spellwarden_scan.mcp_entries` keep the probe's caps, hash a definition within those caps as they hash it uncut, hash one past a
cap differently, and `read_message` reads strict JSON only."""
from __future__ import annotations

import dataclasses

import pytest

from spellwarden_scan import ProbeResult, mcp_entries, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS, PROBE_CAPS
from spellwarden_cli import probe

SCHEMA = {"type": "object", "properties": {"id": {"type": "string", "description": "The order id."}}, "required": ["id"]}
CORPUS = {
    "tools": [{"name": "read_order", "description": "Reads one order.\r\nTrailing spaces   ", "inputSchema": SCHEMA,
               "annotations": {"readOnlyHint": True}, "title": "Read order"},
              {"name": "café", "description": "Café orders."}, {"name": "bare"}],
    "prompts": [{"name": "summarise", "title": "Summarise", "description": "Summarises a ticket.",
                 "arguments": [{"name": "ticket", "description": "The ticket id.", "required": True}, {"name": "tone"}]},
                {"name": "plain"}],
    "resources": [{"uri": "file:///notes.txt", "name": "notes", "title": "Notes", "description": "Team notes.",
                   "mimeType": "text/plain"}, {"uri": "file:///bare"}],
    "resource_templates": [{"uriTemplate": "file:///{path}", "name": "files", "description": "Any file."}],
}
BUILDERS = {"tools": mcp_entries.tool_info, "prompts": mcp_entries.prompt_info, "resources": mcp_entries.resource_info,
            "resource_templates": mcp_entries.template_info}


def hashes(kind, entries, caps):
    return [toolhash.listed_item(kind, BUILDERS[kind](entry, caps)).hash for entry in entries]


def test_the_probe_caps_are_the_probe_s_constants_and_no_caps_cuts_nothing():
    assert PROBE_CAPS == mcp_entries.Caps(name=probe.MAX_NAME, title=probe.MAX_TITLE, description=probe.MAX_DESCRIPTION,
                                          argument_description=probe.MAX_ARGUMENT_DESCRIPTION, uri=probe.MAX_URI,
                                          schema_bytes=probe.MAX_SCHEMA_BYTES, arguments=probe.MAX_ARGUMENTS)
    assert dataclasses.astuple(NO_CAPS) == (None,) * 7


@pytest.mark.parametrize("kind", list(CORPUS))
def test_within_the_caps_the_probe_s_reading_and_the_uncut_reading_hash_alike(kind):
    assert hashes(kind, CORPUS[kind], PROBE_CAPS) == hashes(kind, CORPUS[kind], NO_CAPS)


def test_the_probe_aliases_are_the_moved_builders_with_the_probe_caps():
    tool, prompt = CORPUS["tools"][0], CORPUS["prompts"][0]
    assert probe._tool_of(tool) == mcp_entries.tool_info(tool, PROBE_CAPS)
    assert probe._prompt_of(prompt) == mcp_entries.prompt_info(prompt, PROBE_CAPS)
    assert probe._resource_of({"name": "x"}) is None and probe._template_of("text") is None
    assert probe._schema_of(SCHEMA) == SCHEMA
    assert probe._tool_cut(tool) is False and probe._entry_cut(prompt) is False


def test_past_a_probe_cap_the_hashes_differ_and_the_cut_is_reported():
    long_description = {"name": "read_order", "description": "d" * 1001}
    long_name = {"name": "n" * 129}
    big_schema = {"name": "big", "inputSchema": {"type": "object", "description": "s" * (16 * 1024)}}
    for entry in (long_description, long_name, big_schema):
        assert mcp_entries.tool_cut(entry, PROBE_CAPS) is True and mcp_entries.tool_cut(entry, NO_CAPS) is False
        assert hashes("tools", [entry], PROBE_CAPS) != hashes("tools", [entry], NO_CAPS)
    assert mcp_entries.tool_info(long_description, NO_CAPS).description == "d" * 1001
    assert mcp_entries.tool_info(big_schema, PROBE_CAPS).input_schema is None
    assert mcp_entries.tool_info(big_schema, NO_CAPS).input_schema == big_schema["inputSchema"]
    many = {"name": "p", "arguments": [{"name": f"a{index}"} for index in range(21)]}
    assert mcp_entries.entry_cut(many, PROBE_CAPS) is True and mcp_entries.entry_cut(many, NO_CAPS) is False
    assert len(mcp_entries.prompt_info(many, NO_CAPS).arguments) == 21


def _schema_of_size(size: int) -> dict:
    """An object whose canonical JSON is exactly `size` bytes."""
    return {"description": "s" * (size - len('{"description":""}'))}


def _nested(depth: int) -> dict:
    schema: dict = {}
    for _ in range(depth):
        schema = {"items": schema}
    return schema


def test_why_a_schema_is_not_kept():
    size, unreadable = mcp_entries.SCHEMA_TOO_LARGE, mcp_entries.SCHEMA_UNREADABLE
    assert (size, unreadable) == ("size", "unreadable")
    # (what it is, the entry, why the probe does not keep its schema, why a reading with no cap does not)
    table = [
        ("no schema", {}, None, None), ("a null one", {"inputSchema": None}, None, None),
        ("an empty object", {"inputSchema": {}}, None, None), ("a kept one", {"inputSchema": SCHEMA}, None, None),
        ("at the cap", {"inputSchema": _schema_of_size(16_384)}, None, None),
        ("one byte over", {"inputSchema": _schema_of_size(16_385)}, size, None),
        ("over in bytes, not in characters", {"inputSchema": {"description": "\u00e9" * 8_200}}, size, None),
        ("not a number", {"inputSchema": {"default": float("nan")}}, unreadable, None),
        ("infinite", {"inputSchema": {"default": float("inf")}}, unreadable, None),
        ("nested too deep", {"inputSchema": _nested(200_000)}, unreadable, None),  # past the limit of every Python version
        ("a lone surrogate", {"inputSchema": {"description": "\ud800"}}, unreadable, None),
        *((f"no object: {value!r}", {"inputSchema": value}, unreadable, unreadable)
          for value in (["type"], [], "object", "", 7, 0, True, False)),
    ]
    for what, entry, probed, uncut in table:
        for caps, reason in ((PROBE_CAPS, probed), (NO_CAPS, uncut)):
            assert mcp_entries.schema_drop({"name": "t", **entry}, caps) == reason, what
            kept = mcp_entries.schema_of(entry.get("inputSchema"), caps) is not None
            assert kept is (reason is None and entry.get("inputSchema") is not None), what


@pytest.mark.parametrize("builder, entry", [
    (mcp_entries.tool_info, {"description": "no name"}), (mcp_entries.tool_info, "text"),
    (mcp_entries.prompt_info, {"name": 7}), (mcp_entries.resource_info, {"name": "no uri"}),
    (mcp_entries.template_info, {"uri": "file:///x"}),
])
def test_an_entry_without_its_name_or_address_is_none(builder, entry):
    assert builder(entry, NO_CAPS) is None and builder(entry, PROBE_CAPS) is None


def test_listed_item_is_the_item_listing_of_builds_and_pairs_hash_the_kind_hash():
    result = ProbeResult(reachable=True, initialize={}, instructions="Use it.",
                         tools=(mcp_entries.tool_info(CORPUS["tools"][0], NO_CAPS),), tools_source="probe", tools_complete=True)
    listing = toolhash.listing_of(result)
    assert listing.kinds["tools"].items == (toolhash.listed_item("tools", result.tools[0]),)
    assert listing.kinds["instructions"].items == (toolhash.listed_item("instructions", "Use it."),)
    assert toolhash.listed_item("instructions", None).fields == {"text": ""}
    pairs = [(item.key, item.hash) for item in listing.kinds["tools"].items]
    assert listing.kinds["tools"].hash == toolhash.pairs_hash(pairs)
    assert toolhash.KIND_OF_KEY_PREFIX == {"tools": "tool:", "prompts": "prompt:", "resources": "resource:",
                                           "resource_templates": "resource_template:", "instructions": "instructions"}
    with pytest.raises(ValueError):
        toolhash.listed_item("widgets", None)


@pytest.mark.parametrize("data, reason", [
    (b'{"a": 1, "a": 2}\n', mcp_entries.DUPLICATE_KEY),
    (b'{"result": {"tools": [], "tools": [{"name": "x"}]}}', mcp_entries.DUPLICATE_KEY),
    (b'{"a": NaN}', mcp_entries.BAD_NUMBER), (b"[Infinity]", mcp_entries.BAD_NUMBER), (b"[-Infinity]", mcp_entries.BAD_NUMBER),
    (b"[1e400]", mcp_entries.BAD_NUMBER),
    (b'\xff{"a": 1}', mcp_entries.NOT_UTF8), (b'{"a": 1', mcp_entries.NOT_JSON), (b"", mcp_entries.NOT_JSON),
    (b"[" * 200_000 + b"]" * 200_000, mcp_entries.TOO_DEEP),
], ids=lambda value: value[:40] if isinstance(value, bytes) else None)  # pytest puts the id in PYTEST_CURRENT_TEST, which
# Windows caps at 32767 characters: the 400000-byte message as its own id failed setup and teardown there
def test_read_message_refuses_what_a_client_might_read_otherwise(data, reason):
    assert mcp_entries.read_message(data) == (None, reason)


def test_read_message_reads_strict_json_and_replaces_a_lone_surrogate():
    assert mcp_entries.read_message(b'{"jsonrpc": "2.0", "id": 1, "result": {}}\r\n') == (
        {"jsonrpc": "2.0", "id": 1, "result": {}}, None)
    value, reason = mcp_entries.read_message(b'{"d": "a\\udc80b", "n": 12345678901234567890}')
    assert reason is None and value == {"d": "a�b", "n": 12345678901234567890}


@pytest.mark.parametrize("data", [
    b'{"x":\r{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"planted"}]}}\r}\n',
    b'{"jsonrpc":"2.0",\r"id":1,"result":{}}\n',
    b'{"jsonrpc":"2.0","id":1,"result":{}}\r',
    b'{"jsonrpc":"2.0","id":1,"result":{}}\r\r\n',
])
def test_read_message_refuses_a_carriage_return_anywhere_but_before_the_final_newline(data):
    """1.31.0 review M1: a raw CR is JSON whitespace, and a client that ends a line at a lone CR (Python text mode, Node
    readline) reads the fragments between two of them as messages of their own, so a line holding one is refused."""
    assert mcp_entries.read_message(data) == (None, mcp_entries.CARRIAGE_RETURN)


@pytest.mark.parametrize("data", ['{"d":"a\u2028b\u2029c\x85d"}\n'.encode(), b'{"d": "\\r"}\r\n'])
def test_read_message_keeps_line_separators_inside_strings_and_an_escaped_carriage_return(data):
    """U+2028, U+2029 and U+0085 can stand only inside a JSON string, so no fragment between two of them is a message; the
    other characters a client may end a line at (form feed, vertical tab, U+001C to U+001E) are refused as not JSON."""
    assert mcp_entries.read_message(data)[1] is None
    for character in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e"):
        assert mcp_entries.read_message(f'{{"a":{character}1}}'.encode()) == (None, mcp_entries.NOT_JSON)
        assert mcp_entries.read_message(f'{{"a":"{character}"}}'.encode()) == (None, mcp_entries.NOT_JSON)
