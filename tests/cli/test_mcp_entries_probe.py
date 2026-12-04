"""Engine 1.31.0 claim S1 (the probe half): a definition within the probe's caps hashes, read with `NO_CAPS` as the guard and
`lock --approve` read it, to the value the probe gives it through its own code path (a scripted fetcher; no socket)."""
from __future__ import annotations

from fake_net import FakeFetcher

from spellwarden_scan import mcp_entries, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS
from spellwarden_cli.probe import probe

ENDPOINT = "https://mcp.example/mcp"
TOOLS = [{"name": "read_order", "description": "Reads one order.  \r\n", "annotations": {"readOnlyHint": True},
          "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}},
         {"name": "delete_order", "description": "Deletes one order."}]
PROMPTS = [{"name": "summarise", "title": "Summarise", "description": "Summarises an order.",
            "arguments": [{"name": "order", "description": "The order id.", "required": True}]}]
RESOURCES = [{"uri": "file:///orders.csv", "name": "orders", "description": "Every order.", "mimeType": "text/csv"}]
TEMPLATES = [{"uriTemplate": "file:///orders/{id}", "name": "order", "title": "One order"}]
LISTS = (("tools", TOOLS, mcp_entries.tool_info), ("prompts", PROMPTS, mcp_entries.prompt_info),
         ("resources", RESOURCES, mcp_entries.resource_info), ("resource_templates", TEMPLATES, mcp_entries.template_info))


def rpc(result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": 1, "result": result}


def test_the_probe_and_the_uncut_reading_give_every_definition_the_same_hash():
    fetcher = FakeFetcher()
    fetcher.add("POST", ENDPOINT, body=rpc({"supportedVersions": ["2026-07-28"], "instructions": "Read orders only.",
                                            "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                                            "serverInfo": {"name": "s", "version": "1"}}))
    fetcher.add("POST", f"{ENDPOINT}#tools/list", body=rpc({"tools": TOOLS}))
    fetcher.add("POST", f"{ENDPOINT}#prompts/list", body=rpc({"prompts": PROMPTS}))
    fetcher.add("POST", f"{ENDPOINT}#resources/list", body=rpc({"resources": RESOURCES}))
    fetcher.add("POST", f"{ENDPOINT}#resources/templates/list", body=rpc({"resourceTemplates": TEMPLATES}))
    listing = toolhash.listing_of(probe(fetcher, ENDPOINT, release="test", now_iso="2026-12-04T10:00:00Z"))
    assert set(listing.kinds) == {"tools", "prompts", "resources", "resource_templates", "instructions"}
    for kind, entries, build in LISTS:
        uncut = sorted(toolhash.listed_item(kind, build(entry, NO_CAPS)).hash for entry in entries)
        assert sorted(item.hash for item in listing.kinds[kind].items) == uncut, kind
        assert listing.kinds[kind].complete, kind
    assert listing.kinds["instructions"].items == (toolhash.listed_item("instructions", "Read orders only."),)
