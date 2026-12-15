"""Shared helpers of the 1.34.0 tests of the lock pins in the upload, the organisation pins and the guard events (engine 1.34.0
spec 12.2 E5 to E7): a format 2 pin with definitions built the way `lock --approve` builds it, the stdio server the pins belong
to, and the document of an organisation pins file. Every name is fictitious."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta

from spellwarden_scan import ProbeResult, identity, mcp_entries, pins, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS

COMMAND, ARGS = "npx", ("-y", "@sw-fixture/fs@1.0.0")
MCP_JSON = {"mcpServers": {"fs": {"command": COMMAND, "args": list(ARGS), "env": {"SW_FIXTURE_TOKEN": "x"}}}}
ITEM = ".mcp.json#fs"
TOOLS = [{"name": "read_file", "description": "Reads a file.", "inputSchema": {"type": "object", "properties": {}}}]


def pin_item(path: str = ITEM, tools: list[dict] | None = None) -> dict:
    """The format 2 `mcp-tools` item of `lock --approve` for a server that lists `tools`."""
    listed = TOOLS if tools is None else tools
    probe = ProbeResult(reachable=True, initialize={}, tools_source="probe", tools_complete=True,
                        tools=tuple(mcp_entries.tool_info(tool, NO_CAPS) for tool in listed))
    return pins.approved_pin_item(path, toolhash.listing_of(probe), definitions={"tools": pins.definition_pairs("tools", listed)})


def lock_text(*items: dict) -> str:
    return json.dumps({"lock_version": 1, "items": list(items)})


def launch_identity() -> str:
    """What `identity.command_identity` says of the launch without the configuration's `env` names (E5, E6)."""
    return identity.command_identity(COMMAND, ARGS, {}).identity


def jcs_digest(pins_member: list) -> str:
    """The SHA-256 of the canonical JSON of a `pins` member (RFC 8785, as the service computes the `digest`)."""
    from spellwarden_scan.jcs import jcs_canonicalize

    return hashlib.sha256(jcs_canonicalize(pins_member)).hexdigest()


def org_pins_document(*, generated_at: datetime, entries: list[dict] | None = None, org: str = "acme") -> dict:
    """A `GET /registry/pins` answer as the service writes it: `expires_at` 14 days and `hard_expires_at` 90 days after
    `generated_at`, `digest` of the `pins` member."""
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    command = identity.command_identity(COMMAND, ARGS, MCP_JSON["mcpServers"]["fs"]["env"]).identity
    rows = entries if entries is not None else [{"command_identity": command, "launch_identity": launch_identity(),
                                                  "pin": pin_item(), "approved_at": generated_at.strftime(stamp)}]
    return {"schema": 1, "org": org, "generated_at": generated_at.strftime(stamp),
            "expires_at": (generated_at + timedelta(days=14)).strftime(stamp),
            "hard_expires_at": (generated_at + timedelta(days=90)).strftime(stamp), "digest": jcs_digest(rows), "pins": rows}
