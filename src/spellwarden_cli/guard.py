"""`spellwarden guard`: a pin guard when an MCP server starts (engine 1.31.0 spec 6, P6-12).

    spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...

Set as a stdio server's command in an MCP client's configuration, the guard starts COMMAND, copies what the client writes to
the server as bytes (never parsed), and reads every line the server writes. What a line is can be told only from the line:
the guard keeps no table of the client's requests and never matches a response to a request by its `id` (spec 6.3, review
round 1 F1). A line it cannot read is dropped, never forwarded. A message with an object `result` is checked for the
definitions it carries (`tools`, `prompts`, `resources` and `resourceTemplates` arrays, an `instructions` text): each is hashed
as the probe hashes it (`spellwarden_scan.toolhash`, uncut) and compared with the item's pin in the lock file; an approved
definition passes, a changed, new or unreadable one is withheld, and a message from which nothing is withheld is written as
the server's own bytes. Of a result the guard looks at the names and types of its top-level members only, and a tool result,
a prompt body or a resource's contents is never stored, logged or changed (spec 6.4). It makes no network call, holds no
credential and reads no setting or environment variable of its own (spec section 2)."""
from __future__ import annotations

import json
from dataclasses import dataclass

from spellwarden_scan import mcp_entries, pins, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS

MAX_DEFINITIONS = 10_000
# The members of a result that carry definitions (spec 6.4): the four arrays, with the toolhash kind each holds, and the
# string `instructions` (the `initialize` result's, and the `server/discover` result's of protocol 2026-07-28).
ARRAYS = (("tools", "tools"), ("prompts", "prompts"), ("resources", "resources"), ("resourceTemplates", "resource_templates"))
_BUILDERS = {"tools": mcp_entries.tool_info, "prompts": mcp_entries.prompt_info, "resources": mcp_entries.resource_info,
             "resource_templates": mcp_entries.template_info}
# Why a definition was withheld.
CHANGED, NEW, UNREADABLE, LIST, TOO_MANY = "changed", "new", "unreadable", "list", "too_many"


@dataclass(frozen=True)
class Withheld:
    """One definition withheld from the client, or every definition of one array (`too_many`). `name` is the definition's name
    or address (`toolhash.name_of` of its key); None for an unreadable one, the instructions and `too_many`."""
    kind: str
    name: str | None
    reason: str


@dataclass(frozen=True)
class Checked:
    """What the guard does with one server line: `output` is the bytes to write (the line itself when nothing is withheld),
    None to drop the line; `withheld` lists what was removed; `dropped` says why a line was dropped (an `mcp_entries` reason)."""
    output: bytes | None
    withheld: tuple[Withheld, ...] = ()
    dropped: str | None = None


def _dump(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def _verdicts(pin: pins.ToolPin | None, kind: str, items: list[toolhash.ListedItem]) -> list[str]:
    """One verdict per item: APPROVED, or the reason it is withheld. No pin: every item is new. A format 1 pin approves or
    withholds the items of one message together ("approved as one list", spec 6.4), so a page of a list is withheld until the
    server is approved again."""
    if pin is None:
        return [NEW] * len(items)
    if pin.format == 1:
        verdict = pins.list_verdict(pin, kind, items)
        return [pins.APPROVED if verdict == pins.APPROVED else (LIST if verdict == pins.CHANGED else NEW)] * len(items)
    return [pins.definition_verdict(pin, kind, item) for item in items]


def _check_entries(kind: str, entries: list, pin: pins.ToolPin | None) -> tuple[list, list[Withheld]]:
    if len(entries) > MAX_DEFINITIONS:
        return [], [Withheld(kind, None, TOO_MANY)]
    build = _BUILDERS[kind]
    items = [None if (info := build(entry, NO_CAPS)) is None else toolhash.listed_item(kind, info) for entry in entries]
    verdicts = iter(_verdicts(pin, kind, [item for item in items if item is not None]))
    kept: list = []
    withheld: list[Withheld] = []
    for entry, item in zip(entries, items, strict=True):
        if item is None:
            withheld.append(Withheld(kind, None, UNREADABLE))
            continue
        verdict = next(verdicts)
        if verdict == pins.APPROVED:
            kept.append(entry)
        else:
            withheld.append(Withheld(kind, toolhash.name_of(item.key), verdict))
    return kept, withheld


def check_result(result: dict, pin: pins.ToolPin | None) -> tuple[dict, list[Withheld]]:
    """`(result, [])` when the result carries nothing the pin does not approve, else a copy of it without what is withheld
    (a withheld `instructions` member is removed; every other member kept in its order) and the list of what was withheld."""
    changed = dict(result)
    withheld: list[Withheld] = []
    for member, kind in ARRAYS:
        entries = result.get(member)
        if isinstance(entries, list):
            kept, found = _check_entries(kind, entries, pin)
            if found:
                changed[member] = kept
                withheld.extend(found)
    text = result.get("instructions")
    if isinstance(text, str):
        (verdict,) = _verdicts(pin, "instructions", [toolhash.listed_item("instructions", text)])
        if verdict != pins.APPROVED:
            del changed["instructions"]
            withheld.append(Withheld("instructions", None, verdict))
    return (changed, withheld) if withheld else (result, [])


def _check_message(message: object, pin: pins.ToolPin | None) -> tuple[object, list[Withheld]]:
    if not isinstance(message, dict) or not isinstance(message.get("result"), dict):
        return message, []
    result, withheld = check_result(message["result"], pin)
    return ({**message, "result": result}, withheld) if withheld else (message, [])


def check_line(line: bytes, pin: pins.ToolPin | None) -> Checked:
    """What one server line becomes (spec 6.3, 6.4). A line of whitespace only passes (it carries nothing). A line
    `mcp_entries.read_message` refuses is dropped. A message, or each element of a batch array, with an object `result` is
    checked by `check_result`; when nothing is withheld the line's own bytes are written, else the message (or the whole batch)
    is written again as one line of compact ASCII JSON with only the withheld definitions removed."""
    if not line.strip():
        return Checked(line)
    value, reason = mcp_entries.read_message(line)
    if reason is not None:
        return Checked(None, dropped=reason)
    if isinstance(value, list):
        messages: list = []
        withheld: list[Withheld] = []
        for element in value:
            checked, found = _check_message(element, pin)
            messages.append(checked)
            withheld.extend(found)
        return Checked(_dump(messages), tuple(withheld)) if withheld else Checked(line)
    checked, found = _check_message(value, pin)
    return Checked(_dump(checked), tuple(found)) if found else Checked(line)
