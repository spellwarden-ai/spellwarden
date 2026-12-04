"""Engine 1.31.0 spec 3.4, 4.2 and claim S3: `parse_pin` reads every format 1 item 1.30.0 read and refuses the rest; a format 2
item holds the sorted `[key, item hash]` pairs whose JCS hash is each kind hash; `approved_pin_item` round-trips through
`parse_pin`; the verdicts handle duplicate names and kinds the pin does not hold."""
from __future__ import annotations

import copy
import json

import pytest

from spellwarden_scan import ProbeResult, mcp_entries, pins, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS

# a duplicate name, which toolhash keeps
TOOLS = [{"name": "read_order", "description": "Reads one order."}, {"name": "delete_order", "description": "Deletes one order."},
         {"name": "read_order", "description": "Reads one order, again."}]


def listing(tools=TOOLS, *, instructions="Orders only.", complete=True):
    return toolhash.listing_of(ProbeResult(reachable=True, initialize={}, instructions=instructions,
                                           tools=tuple(mcp_entries.tool_info(tool, NO_CAPS) for tool in tools),
                                           tools_source="probe", tools_complete=complete))


def item_of(tools=TOOLS, path=".mcp.json#orders"):
    return pins.approved_pin_item(path, listing(tools))


def format_1():
    return {"kind": "mcp-tools", "path": ".mcp.json#open", "format": 1, "kinds": {"tools": "a" * 64}}


def listed(tool):
    return toolhash.listed_item("tools", mcp_entries.tool_info(tool, NO_CAPS))


def test_approved_pin_item_round_trips_and_keeps_duplicates():
    item = item_of()
    assert item["kind"] == "mcp-tools" and item["format"] == 2 and set(item["kinds"]) == {"tools", "instructions"}
    pin = pins.parse_pin(json.loads(json.dumps(item)))
    assert (pin.path, pin.format, dict(pin.kinds)) == (".mcp.json#orders", 2, item["kinds"])
    assert [key for key, _digest in pin.items["tools"]] == ["tool:delete_order", "tool:read_order", "tool:read_order"]
    assert pin.items["instructions"] == (tuple(item["items"]["instructions"][0]),)


@pytest.mark.parametrize("item", [format_1(), {**format_1(), "kinds": {"tools": "not-hex", "prompts": "x"}},
                                  {**format_1(), "extra": True}])
def test_format_1_is_read_exactly_as_1_30_0_read_it(item):
    pin = pins.parse_pin(item)
    assert pin.format == 1 and pin.items is None and dict(pin.kinds) == item["kinds"]


def _many(item):
    pairs = [[f"tool:t{index:05d}", "a" * 64] for index in range(pins.MAX_PAIRS + 1)]
    item["items"]["tools"] = pairs
    item["kinds"]["tools"] = toolhash.pairs_hash(pairs)


REFUSED = {
    "format 3": lambda item: item.update(format=3),
    "format true": lambda item: item.update(format=True),
    "format text": lambda item: item.update(format="2"),
    "no path": lambda item: item.pop("path"),
    "no kinds": lambda item: item.update(kinds={}),
    "unknown kind": lambda item: item["kinds"].update(widgets="a" * 64),
    "kind hash not text": lambda item: item["kinds"].update(tools=7),
    "kind hash not hex": lambda item: item["kinds"].update(tools="A" * 64),
    "no items": lambda item: item.pop("items"),
    "items of another kind": lambda item: item["items"].update(prompts=[]),
    "items missing a kind": lambda item: item["items"].pop("instructions"),
    "unsorted pairs": lambda item: item["items"]["tools"].reverse(),
    "key of another kind": lambda item: item["items"]["tools"][0].__setitem__(0, "prompt:delete_order"),
    "uppercase pair hash": lambda item: item["items"]["tools"][0].__setitem__(1, "A" * 64),
    "three-part pair": lambda item: item["items"]["tools"][0].append("x"),
    "pair not a list": lambda item: item["items"]["tools"].__setitem__(0, "tool:x"),
    "items not a list": lambda item: item["items"].update(tools={}),
    "a pair dropped": lambda item: item["items"]["tools"].pop(0),
    "10,001 pairs": _many,
}


@pytest.mark.parametrize("name", list(REFUSED))
def test_parse_pin_refuses_a_format_2_item_that_is_not_whole(name):
    item = copy.deepcopy(item_of())
    REFUSED[name](item)
    with pytest.raises(pins.PinError):
        pins.parse_pin(item)


def test_parse_pin_refuses_the_format_1_items_1_30_0_refused():
    for item in ({**format_1(), "kinds": {"tools": 7}}, {**format_1(), "kinds": {}}, {**format_1(), "kinds": ["tools"]},
                 {**format_1(), "format": 0}):
        with pytest.raises(pins.PinError):
            pins.parse_pin(item)


def test_definition_verdict_on_duplicates_changes_and_kinds_the_pin_does_not_hold():
    pin = pins.parse_pin(item_of())
    assert [pins.definition_verdict(pin, "tools", listed(tool)) for tool in TOOLS] == ["approved"] * 3
    assert pins.definition_verdict(pin, "tools", listed({"name": "read_order", "description": "Reads and mails it."})) == "changed"
    assert pins.definition_verdict(pin, "tools", listed({"name": "archive_order"})) == "new"
    prompt = toolhash.listed_item("prompts", mcp_entries.prompt_info({"name": "p"}, NO_CAPS))
    assert pins.definition_verdict(pin, "prompts", prompt) == "new"
    empty = pins.parse_pin(item_of(tools=[]))
    assert pins.definition_verdict(empty, "tools", listed({"name": "read_order"})) == "new"
    with pytest.raises(ValueError):
        pins.definition_verdict(pins.parse_pin(format_1()), "tools", listed({"name": "x"}))


def test_list_verdict_compares_the_kind_hash_whatever_the_order():
    whole = listing()
    pin = pins.parse_pin({"kind": "mcp-tools", "path": "p", "format": 1, "kinds": whole.kind_hashes()})
    items = whole.kinds["tools"].items
    assert pins.list_verdict(pin, "tools", reversed(items)) == "approved"
    assert pins.list_verdict(pin, "tools", items[:1]) == "changed"
    assert pins.list_verdict(pin, "prompts", []) == "new"


def test_read_pins_reads_the_pins_of_a_lock_document_and_refuses_anything_else():
    lock = {"lock_version": 1, "items": [{"kind": "mcp-server", "path": ".mcp.json#orders", "sha256": "b" * 64}, item_of(),
                                         format_1()]}
    assert [pin.path for pin in pins.read_pins(json.dumps(lock).encode("utf-8"))] == [".mcp.json#orders", ".mcp.json#open"]
    bad_pin = json.dumps({"lock_version": 1, "items": [{**format_1(), "format": 9}]}).encode("utf-8")
    for bad in (b"{", b'{"lock_version": 2, "items": []}', b"[]", b"\xff", bad_pin):
        with pytest.raises(pins.PinError):
            pins.read_pins(bad)


def test_approved_pin_item_refuses_a_listing_read_in_part():
    with pytest.raises(pins.PinError):
        pins.approved_pin_item(".mcp.json#orders", listing(complete=False))
