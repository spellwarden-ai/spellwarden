"""`spellwarden guard`: a pin guard when an MCP server starts (engine 1.31.0 spec 6, P6-12).

    spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...

Set as a stdio server's command in an MCP client's configuration, the guard starts COMMAND, copies what the client writes to
the server as bytes (never parsed), and reads every line the server writes. What a line is can be told only from the line:
the guard keeps no table of the client's requests and never matches a response to a request by its `id` (spec 6.3, review
round 1 F1). A line it cannot read is dropped, never forwarded. A message with an object `result` is checked for the
definitions it carries (`tools`, `prompts`, `resources` and `resourceTemplates` arrays, an `instructions` text): each is hashed
as the probe hashes it (`spellwarden_scan.toolhash`, uncut), and as a whole object (`toolhash.definition_hash`, security flag
2), and compared with the item's pin in the lock file; an approved definition passes, a changed, new or unreadable one is
withheld, a member of the five of another type is removed, and a message from which nothing is withheld is written as the
server's own bytes. Of a result the guard looks at the names and types of its top-level members only, and a tool result,
a prompt body or a resource's contents is never stored, logged or changed (spec 6.4). It makes no network call, holds no
credential and reads no setting or environment variable of its own (spec section 2).

The checking reads pins through one interface (`PinSource`, implemented by the local lock) and reports through one
(`Reporter`, implemented by the lines on standard error, the client's MCP log). Since 1.34.0 (engine 1.34.0 spec 12.2 E6) the
guard has the two things that seam was kept for: `--org-pins` reads the pins of the organisation from the workstation's state
directory (`orgpins.OrgPinSource`, a launch with no pin there has every definition withheld), and `--report` also writes each
withheld definition to the workstation's guard events (`guardreport.SpoolReporter`). Neither calls the network: the pins are
pulled by `spellwarden pins pull`, and the events are sent by `scan --user --upload`."""
from __future__ import annotations

import contextlib
import json
import os
import sys
import threading
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import BinaryIO, Protocol, TextIO

from spellwarden_scan import guardline, mcp_entries, pins, toolhash
from spellwarden_scan._unicode import normal_form
from spellwarden_scan.mcp_entries import NO_CAPS

from spellwarden_cli import escape, guardreport, lockread, orgpins, serverproc, statedir

MAX_DEFINITIONS = 10_000
# The members of a result that carry definitions (spec 6.4): the four arrays, with the toolhash kind each holds, and the
# string `instructions` (the `initialize` result's, and the `server/discover` result's of protocol 2026-07-28).
ARRAYS = (("tools", "tools"), ("prompts", "prompts"), ("resources", "resources"), ("resourceTemplates", "resource_templates"))
_BUILDERS = {"tools": mcp_entries.tool_info, "prompts": mcp_entries.prompt_info, "resources": mcp_entries.resource_info,
             "resource_templates": mcp_entries.template_info}
# Why a definition was withheld. WRONG_TYPE (security flag 3): a member that carries definitions holds another type than an
# array (`instructions`: a string), and is not null; the member is removed.
CHANGED, NEW, UNREADABLE, LIST, TOO_MANY, WRONG_TYPE = "changed", "new", "unreadable", "list", "too_many", "wrong_type"
# 1.31.0 review M2: a member whose name differs from one of the five only in case (`Tools`, `INSTRUCTIONS`); removed, since a
# client that matches names without regard to case (Go's encoding/json, .NET's web defaults) reads it as that member.
MISSPELLED = "misspelled"
# The member names of a JSON-RPC message; a top-level name that folds to one of them without being it drops the line (M2).
ENVELOPE = ("jsonrpc", "id", "method", "params", "result", "error")
CASE_VARIANT = "a member name that differs from a JSON-RPC member name only in case"
OTHER = pins.OTHER  # security flag 2: only members the probe does not hash differ from the approved definition


@dataclass(frozen=True)
class Withheld:
    """One definition withheld from the client, every definition of one array (`too_many`), or a whole member of another type
    (`wrong_type`). `name` is the definition's name or address (`toolhash.name_of` of its key); None for an unreadable one, the
    instructions, `too_many` and `wrong_type`."""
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


def _char_fold(char: str) -> str:
    """One character folded on its own, as a per-rune or per-character comparison folds it: its lower case when that is one
    character, else the lower case of its upper case when each is one character (U+0131 to i, U+017F to s, U+212A to k), else
    the character itself."""
    lower = char.lower()
    if len(lower) == 1 and lower.isascii():
        return lower
    upper = char.upper()
    if len(upper) == 1 and len(upper.lower()) == 1:
        return upper.lower()
    return lower if len(lower) == 1 else char


def _skeleton(name: str) -> str:
    """The NFKD form of `name` without its combining marks (U+0130 to I, an accented letter to its base, a full-width letter
    to ASCII)."""
    return "".join(char for char in normal_form("NFKD", name) if not unicodedata.combining(char))


def _folds(name: str) -> tuple[str, ...]:
    """The ways a client may compare a name without regard to case (review M2): Unicode case folding (`str.casefold`, as Go's
    encoding/json folds: U+017F to `s`, U+212A to `k`) and upper case (as .NET's ordinal comparison ignoring case: U+0131,
    the dotless i, to `I`); for a name with a character outside ASCII also, failing closed, the fold of each character on its
    own (`_char_fold`) and the case fold of its skeleton (`_skeleton`), folded per character too."""
    folds = (name.casefold(), name.upper().casefold())
    if name.isascii():
        return folds
    skeleton = _skeleton(name)
    return (*folds, "".join(_char_fold(char) for char in name), skeleton.casefold(),
            "".join(_char_fold(char) for char in skeleton))


_MEMBERS = {member.casefold(): member for member in (*(member for member, _kind in ARRAYS), "instructions")}
_KINDS = {**dict(ARRAYS), "instructions": "instructions"}
_ENVELOPE = {name.casefold(): name for name in ENVELOPE}


def _variant(name: str, names: dict[str, str]) -> str | None:
    """The name of `names` (folded name to name) that `name` folds to without being it, or None."""
    for folded in _folds(name):
        exact = names.get(folded)
        if exact is not None and exact != name:
            return exact
    return None


def _dump(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def _verdicts(pin: pins.ToolPin | None, kind: str, items: list[tuple[toolhash.ListedItem, str | None]]) -> list[str]:
    """One verdict per `(item, definition hash)`: APPROVED, or the reason it is withheld. No pin: every item is new. A format 1
    pin, and a format 2 pin without `definitions` (security flag 2), approves or withholds the items of one message together
    ("approved as one list", spec 6.4), so a page of a list is withheld until the server is approved again. A format 2 pin
    with `definitions` asks for both hashes of each definition (`pins.definition_verdict`)."""
    if pin is None:
        return [NEW] * len(items)
    if pin.format == 1 or pin.definitions is None:
        verdict = pins.list_verdict(pin, kind, [item for item, _definition in items])
        return [pins.APPROVED if verdict == pins.APPROVED else (LIST if verdict == pins.CHANGED else NEW)] * len(items)
    return [pins.definition_verdict(pin, kind, item, definition) for item, definition in items]


def _readable(kind: str, entry: object) -> tuple[toolhash.ListedItem, str] | None:
    """The item and the whole definition's hash of one entry, or None when the guard cannot read it: no name or address, a
    hashed member of the wrong type (`mcp_entries.well_typed`, security flag 2: never hashed as ""), or no definition hash."""
    info = _BUILDERS[kind](entry, NO_CAPS)
    if info is None or not mcp_entries.well_typed(kind, entry):
        return None
    definition = toolhash.definition_hash(entry)
    return None if definition is None else (toolhash.listed_item(kind, info), definition)


def _check_entries(kind: str, entries: list, pin: pins.ToolPin | None) -> tuple[list, list[Withheld]]:
    if len(entries) > MAX_DEFINITIONS:
        return [], [Withheld(kind, None, TOO_MANY)]
    readings = [_readable(kind, entry) for entry in entries]
    verdicts = iter(_verdicts(pin, kind, [reading for reading in readings if reading is not None]))
    kept: list = []
    withheld: list[Withheld] = []
    for entry, reading in zip(entries, readings, strict=True):
        if reading is None:
            withheld.append(Withheld(kind, None, UNREADABLE))
            continue
        verdict = next(verdicts)
        if verdict == pins.APPROVED:
            kept.append(entry)
        else:
            withheld.append(Withheld(kind, toolhash.name_of(reading[0].key), verdict))
    return kept, withheld


def check_result(result: dict, pin: pins.ToolPin | None) -> tuple[dict, list[Withheld]]:
    """`(result, [])` when the result carries nothing the pin does not approve, else a copy of it without what is withheld
    (a withheld `instructions` member is removed; every other member kept in its order) and the list of what was withheld. A
    member of the five that holds another type than its own (an array; for `instructions` a string), and is not null, is
    removed whole (security flag 3: it may be read as definitions by a client the guard cannot predict, so it fails closed;
    the rest of the message, such as an `initialize` answer, still reaches the client). A member whose name differs from one
    of the five only in case is removed whole the same way (review M2)."""
    changed = dict(result)
    withheld: list[Withheld] = []
    for key in result:  # review M2: another spelling of one of the five is removed; the exact one is checked below
        exact = _variant(key, _MEMBERS)
        if exact is not None:
            del changed[key]
            withheld.append(Withheld(_KINDS[exact], key, MISSPELLED))
    for member, kind in ARRAYS:
        entries = result.get(member)
        if isinstance(entries, list):
            kept, found = _check_entries(kind, entries, pin)
            if found:
                changed[member] = kept
                withheld.extend(found)
        elif entries is not None:
            del changed[member]
            withheld.append(Withheld(kind, None, WRONG_TYPE))
    text = result.get("instructions")
    if isinstance(text, str):
        (verdict,) = _verdicts(pin, "instructions", [(toolhash.listed_item("instructions", text), None)])
        if verdict != pins.APPROVED:
            del changed["instructions"]
            withheld.append(Withheld("instructions", None, verdict))
    elif text is not None:
        del changed["instructions"]
        withheld.append(Withheld("instructions", None, WRONG_TYPE))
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
    is written again as one line of compact ASCII JSON with only the withheld definitions removed. A message (or an element
    of a batch) with a top-level member whose name differs from a JSON-RPC member's only in case drops the line (review M2)."""
    if not line.strip():
        return Checked(line)
    value, reason = mcp_entries.read_message(line)
    if reason is not None:
        return Checked(None, dropped=reason)
    if any(isinstance(message, dict) and any(_variant(key, _ENVELOPE) is not None for key in message)
           for message in (value if isinstance(value, list) else [value])):
        return Checked(None, dropped=CASE_VARIANT)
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


# --- the session (spec 6.2, 6.3, 6.6, 6.7) ------------------------------------------------------------------------------

PREFIX = "spellwarden guard: "
MAX_LINE = 16 * 2**20  # a server line longer than this is dropped (spec section 7)
MAX_REPORTED = 50  # stderr lines per message, and lines about dropped messages per session
NAME_SHOWN = 200
OVERSIZE = "longer than 16 MiB"
PINNED, UNPINNED, NO_LOCK = "pinned", "unpinned", "no_lock"
# 1.34.0 (`--org-pins`): the states of the organisation's pins file a session starts under, besides PINNED (a fresh file with a
# pin for the launch: nothing is said) and the three of the lock
ORG_STALE, ORG_EXPIRED, ORG_ABSENT = "org_stale", "org_expired", "org_absent"
ORG_UNPINNED, ORG_AMBIGUOUS = "org_unpinned", "org_ambiguous"
ORG_ITEM = "this MCP server"  # what the lines call a server started without `--item`
KIND_WORDS = {"tools": "tool", "prompts": "prompt", "resources": "resource", "resource_templates": "resource template"}
KIND_PLURALS = {"tools": "tools", "prompts": "prompts", "resources": "resources", "resource_templates": "resource templates"}
# What the probe hashes of each kind, and examples of what it does not (the log line of a CHANGED and an OTHER definition).
COMPARED = {"tools": "its description or input schema", "prompts": "its title, description or arguments",
            "resources": "its name, title or description", "resource_templates": "its name, title or description"}
NOT_COMPARED = {"tools": "its title, annotations, output schema or _meta", "prompts": "its icons, _meta or an argument's other "
                "members", "resources": "its MIME type, size, annotations or _meta",
                "resource_templates": "its MIME type, annotations or _meta"}
HELP = (f"usage: {guardline.USAGE}\n\n"
        "Starts COMMAND, an MCP server over stdio, and passes what it sends to the client, withholding every tool, prompt,\n"
        "resource, resource template and instructions text whose hash the lock file does not approve for ITEM. It makes no\n"
        "network call and never reads a tool call, a tool result, a prompt body or a resource's contents.\n\n"
        "  --item ITEM   the server's item in the lock file, such as .mcp.json#orders\n"
        "  --lock PATH   the lock file (default: .spellwarden/lock.json in the working directory)\n"
        "  --org-pins    use the pins your organisation approved (spellwarden pins pull --org SLUG) instead of a lock file;\n"
        "                --item is then optional and --lock is not allowed\n"
        "  --report      with --org-pins, write each withheld definition to the guard events the next upload sends\n\n"
        "Approve what a server sends with: spellwarden lock --approve ITEM\n")


@dataclass(frozen=True)
class Unreadable:
    """A lock file the guard cannot use (spec 6.2 step 3: exit 2, the server is not started); `message` says why."""
    message: str


class PinSource(Protocol):
    def pin_for(self, item: str) -> pins.ToolPin | None | Unreadable: ...


# `{path}` is the pins file, `{org}` the organisation's slug (or SLUG when the file is absent or invalid), `{age}` the file's
# age in whole days (r0:F9)
ORG_LINES = {
    ORG_STALE: "the organisation's approved pins in {path} are {age} days old, past their 14 days; they still apply, but a pin "
               "the organisation approved since may be missing: run `spellwarden pins pull --org {org}`.",
    ORG_EXPIRED: "the organisation's approved pins in {path} are past their 90 days, so no pin applies and every definition the "
                 "server sends is withheld: run `spellwarden pins pull --org {org}`.",
    ORG_ABSENT: "there is no organisation pins file at {path}, so every definition the server sends is withheld: run "
                "`spellwarden pins pull --org {org}`.",
    ORG_UNPINNED: "the organisation's approved pins hold no pin for this launch, so every definition the server sends is "
                  "withheld. Ask an administrator of your organisation to approve it.",
    ORG_AMBIGUOUS: "the organisation's approved pins hold more than one different pin for this launch, so none is used and every "
                   "definition the server sends is withheld. Ask an administrator of your organisation to approve it once.",
}


class Reporter(Protocol):
    def started(self, item: str, pin_state: str) -> None: ...

    def withheld(self, item: str, kind: str, name: str | None, reason: str) -> None: ...

    def withheld_more(self, item: str, count: int) -> None: ...

    def dropped(self, item: str, reason: str, size: int | None) -> None: ...

    def fatal(self, message: str) -> None: ...


class LocalLock:
    """The pins of the local lock file (spec 6.2 step 2, D20): `--lock PATH` (relative to the working directory), else
    `.spellwarden/lock.json` under the working directory. Read with `lockread.read_lock`: a regular file, no link, at most
    10 MiB. The one `PinSource` of this release."""

    def __init__(self, lock: str | None, cwd: str) -> None:
        if lock is None:
            self.root, self.name = cwd, lockread.LOCK_PATH
        else:
            self.root, self.name = os.path.split(os.path.abspath(os.path.join(cwd, lock)))
        self.path = os.path.normpath(os.path.join(self.root, self.name))
        self.found = False

    def where(self) -> str:
        """Where to run `lock --approve`: the directory holding `.spellwarden/` (spec 6.6)."""
        directory = os.path.dirname(self.path)
        if os.path.basename(directory) == ".spellwarden":
            return f"in {os.path.dirname(directory)}"
        return "in the repository this lock belongs to"

    def pin_for(self, item: str) -> pins.ToolPin | None | Unreadable:
        try:
            document = lockread.read_lock(self.root, path=self.name)
        except lockread.LockUnreadable as exc:
            return Unreadable(f"the lock file {self.path} cannot be used: {exc}")
        if document is None:
            return None
        self.found = True
        matching = [entry for entry in document["items"] if entry["kind"] == lockread.PIN_KIND and entry["path"] == item]
        if len(matching) > 1:
            return Unreadable(f"the lock file {self.path} holds more than one mcp-tools item of {item}")
        return pins.parse_pin(matching[0]) if matching else None


def write_line(stream: TextIO | None, text: str) -> TextIO | None:
    """Write `text` and a newline to `stream` and flush it; returns the stream, or None when there is none or the write failed
    (OSError, ValueError), so the caller writes nowhere from then on. Never writes to any other stream (review m2)."""
    if stream is None:
        return None
    try:
        stream.write(text + "\n")
        stream.flush()
    except (OSError, ValueError):
        return None
    return stream


class StderrReporter:
    """The guard's lines on standard error, which a client shows as the server's MCP log (spec 6.6). Every text that comes
    from the configuration or the server passes through `escape.terminal`; a name is cut at NAME_SHOWN characters. No line
    holds any of a message's content. A log line never stops the session and never goes anywhere but `stream` (1.31.0 review
    m2): with no stream (Python sets `sys.stderr` to None when descriptor 2 is closed, and `print` would then write to stdout,
    the client's protocol stream) nothing is written, and after a write fails (the reader went away) nothing more is tried."""

    def __init__(self, stream: TextIO | None, *, where: str, lock_path: str, org: str = "", age: int = 0) -> None:
        self.stream, self.where, self.lock_path = stream, where, lock_path
        self.org = org or "SLUG"  # 1.34.0: the organisation of the pins file, for the hint of the lines of `--org-pins`
        self.age = age  # 1.34.0 (r0:F9): the pins file's age in whole days, for the line of a stale file
        self.dropped_count = 0

    def _line(self, text: str) -> None:
        self.stream = write_line(self.stream, PREFIX + text)

    def _approve(self, item: str) -> str:
        if self.lock_path.endswith(orgpins.FILE_NAME):  # `--org-pins`: an organisation approves definitions, not this user
            return " Ask an administrator of your organisation to approve what the server sends now."
        return f" To approve what the server sends now, run: spellwarden lock --approve {item} ({self.where})"

    def started(self, item: str, pin_state: str) -> None:
        if pin_state == PINNED:
            return
        shown = escape.terminal(item)
        if pin_state in ORG_LINES:
            said = ORG_LINES[pin_state].format(path=escape.terminal(self.lock_path), org=escape.terminal(self.org), age=self.age)
            self._line(f"{shown}: {said}")
            return
        what = (f"there is no lock file at {escape.terminal(self.lock_path)}" if pin_state == NO_LOCK
                else "the lock file holds no approved definitions of it")
        self._line(f"{shown}: {what}, so every definition the server sends is withheld.{self._approve(shown)}")

    def withheld(self, item: str, kind: str, name: str | None, reason: str) -> None:
        shown = escape.terminal(item)
        if reason == MISSPELLED:
            exact = _variant(name or "", _MEMBERS) or kind
            self._line(f'withheld the member "{escape.terminal((name or "")[:NAME_SHOWN])}" of one message of {shown}: its name '
                       f"differs from {exact} only in case, so a client may read it as {exact}, which the guard did not check.")
            return
        if reason == WRONG_TYPE:
            if kind == "instructions":
                self._line(f"withheld the instructions of {shown}: they are not a text, so the guard could not read them.")
            else:
                self._line(f"withheld the {KIND_PLURALS[kind]} of one message of {shown}: they are not a list, so the guard "
                           "could not read them.")
            return
        if reason == TOO_MANY:
            self._line(f"withheld every {KIND_WORDS[kind]} of one message of {shown}: it holds more than {MAX_DEFINITIONS:,}.")
            return
        if reason == UNREADABLE:
            missing = "no address" if kind in ("resources", "resource_templates") else "no name"
            self._line(f"withheld a {KIND_WORDS[kind]} of {shown}: the guard could not read it ({missing}).")
            return
        if kind == "instructions":
            what = f"the instructions of {shown}"
            why = {CHANGED: "they differ from the approved instructions.", NEW: "no instructions are approved.",
                   LIST: "this server's instructions were approved as one list, and they differ; approving again pins each "
                         "definition."}[reason]
        else:
            what = f'{KIND_WORDS[kind]} "{escape.terminal((name or "")[:NAME_SHOWN])}" of {shown}'
            why = {CHANGED: f"it differs from the approved definition in {COMPARED[kind]}.",
                   OTHER: f"it differs from the approved definition only in members the probe does not compare, such as "
                          f"{NOT_COMPARED[kind]}.",
                   NEW: "no definition of this name is approved.",
                   LIST: f"this server's {KIND_PLURALS[kind]} were approved as one list, and the list differs; approving again "
                         "pins each definition."}[reason]
        self._line(f"withheld {what}: {why}{self._approve(shown)}")

    def withheld_more(self, item: str, count: int) -> None:
        self._line(f"{count} more definitions of {escape.terminal(item)} were withheld from this message and are not listed.")

    def dropped(self, item: str, reason: str, size: int | None) -> None:
        self.dropped_count += 1
        shown = escape.terminal(item)
        if self.dropped_count > MAX_REPORTED:
            if self.dropped_count == MAX_REPORTED + 1:
                self._line(f"further messages of {shown} that the guard cannot read are dropped and not reported.")
            return
        detail = reason if size is None else f"{reason}; {size} bytes"
        self._line(f"dropped a message of {shown} that the guard could not read ({detail}): a message it cannot read is never "
                   "passed to the client.")

    def fatal(self, message: str) -> None:
        self._line(f"error: {escape.terminal(message)}")


def _report(reporter: Reporter, item: str, withheld: Sequence[Withheld]) -> None:
    for entry in withheld[:MAX_REPORTED]:
        reporter.withheld(item, entry.kind, entry.name, entry.reason)
    if len(withheld) > MAX_REPORTED:
        reporter.withheld_more(item, len(withheld) - MAX_REPORTED)


def _copy_client(source: BinaryIO, target: BinaryIO) -> None:
    """Client to server: a byte copy in chunks of at most CHUNK bytes; nothing is parsed, framed or held (spec 6.3). At the end
    of the client's input the server's input is closed."""
    read = getattr(source, "read1", None) or source.read
    try:
        while True:
            data = read(serverproc.CHUNK)
            if not data:
                break
            view = memoryview(data)
            while view:
                written = target.write(view)
                view = view[written:]
    except (OSError, ValueError):
        pass
    finally:
        with contextlib.suppress(OSError, ValueError):
            target.close()


def _pump_server(source: BinaryIO, target: BinaryIO, item: str, pin: pins.ToolPin | None, reporter: Reporter,
                 client_gone: threading.Event) -> None:
    """Server to client: every line read with the strict reader and checked; only this thread writes to the client, so a slow
    client blocks it (pipe back-pressure) and memory never grows with a flood (spec 6.3)."""
    lines = serverproc.BoundedLines(source, MAX_LINE)
    while True:
        try:
            line, problem = lines.read()
        except (OSError, ValueError):
            return
        if problem == serverproc.EOF:
            return
        if problem == serverproc.OVERSIZE:
            reporter.dropped(item, OVERSIZE, None)
            continue
        checked = check_line(line, pin)
        if checked.dropped is not None:
            reporter.dropped(item, checked.dropped, len(line))
            continue
        _report(reporter, item, checked.withheld)
        try:
            target.write(checked.output)
            target.flush()
        except (OSError, ValueError):
            client_gone.set()
            return


def relay(process, item: str, pin: pins.ToolPin | None, *, stdin: BinaryIO, stdout: BinaryIO, reporter: Reporter) -> int:
    """Two pump threads; this thread waits until the server's output ends, closes its own output, waits for the server and
    returns its exit code (spec 6.7). When the client went away, the server's input is closed too."""
    client_gone = threading.Event()
    copier = threading.Thread(target=_copy_client, args=(stdin, process.stdin), name="spellwarden-guard-client", daemon=True)
    pump = threading.Thread(target=_pump_server, args=(process.stdout, stdout, item, pin, reporter, client_gone),
                            name="spellwarden-guard-server", daemon=True)
    copier.start()
    pump.start()
    pump.join()
    with contextlib.suppress(OSError, ValueError):
        stdout.close()
    with contextlib.suppress(OSError, ValueError):
        process.stdout.close()
    if client_gone.is_set():
        with contextlib.suppress(OSError, ValueError):
            process.stdin.close()
    return serverproc.exit_code(process.wait())


def session(args: guardline.GuardArgs, *, stdin: BinaryIO, stdout: BinaryIO, stderr: TextIO | None, cwd: str,
            state: str | None = None, now: Callable[[], datetime] | None = None) -> int:
    """One guard session (spec 6.2): read the lock (an unusable lock is exit 2 before anything starts; a pin it cannot read is
    never treated as no pin), say at the start when every definition will be withheld, start the server with this process's
    environment, working directory and stderr, and relay until the server's output ends.

    1.34.0 (`--org-pins`): the pins are the organisation's, read from the pins file of the state directory `state` by the launch's
    identity (`orgpins.OrgPinSource`); a file that does not validate is exit 2 before the server starts, a missing, expired or
    unmatched pin starts it with every definition withheld, and with `--report` each withheld definition is also written to the
    guard events of `state` (`guardreport.SpoolReporter`). `now` is the clock of both (tests)."""
    if args.org_pins:
        return _org_session(args, stdin=stdin, stdout=stdout, stderr=stderr, state=state or "", now=now)
    source = LocalLock(args.lock, cwd)
    reporter = StderrReporter(stderr, where=source.where(), lock_path=source.path)
    pin = source.pin_for(args.item)
    if isinstance(pin, Unreadable):
        reporter.fatal(f"{pin.message}; the server was not started")
        return 2
    reporter.started(args.item, PINNED if pin is not None else (UNPINNED if source.found else NO_LOCK))
    return _start(args, pin, reporter, stdin=stdin, stdout=stdout)


def _start(args: guardline.GuardArgs, pin: pins.ToolPin | None, reporter: Reporter, *, stdin: BinaryIO, stdout: BinaryIO) -> int:
    try:
        process = serverproc.start(args.command, env=None, cwd=None, capture_stderr=False)
    except OSError as exc:
        reporter.fatal(f"the command {args.command[0]} could not be started: {exc}")
        return 2
    if threading.current_thread() is threading.main_thread():
        serverproc.forward_signals(process)
    try:
        return relay(process, args.item or ORG_ITEM, pin, stdin=stdin, stdout=stdout, reporter=reporter)
    finally:
        finish = getattr(reporter, "finish", None)
        if finish is not None:
            finish()


def _org_pin_state(source: orgpins.OrgPinSource, pin: pins.ToolPin | None) -> str:
    """The state a `--org-pins` session starts under, for the line it says (`ORG_LINES`): PINNED says nothing."""
    if pin is not None:
        return PINNED if source.state == orgpins.ORG else ORG_STALE
    if source.state == orgpins.EXPIRED:
        return ORG_EXPIRED
    if source.state == orgpins.ABSENT:
        return ORG_ABSENT
    return ORG_AMBIGUOUS if source.ambiguous else ORG_UNPINNED


def _org_session(args: guardline.GuardArgs, *, stdin: BinaryIO, stdout: BinaryIO, stderr: TextIO | None, state: str,
                 now: Callable[[], datetime] | None) -> int:
    clock = now or orgpins.utc_now
    source = orgpins.OrgPinSource(state, args.command, now=clock)
    try:
        pin = source.pin_for(args.item)
    except orgpins.OrgPinsInvalid as exc:
        StderrReporter(stderr, where="", lock_path=source.path).fatal(
            f"{exc}; the server was not started. Run `spellwarden pins pull --org SLUG` to write it again")
        return 2
    age = max(0, (clock() - source.file.generated_at).days) if source.file is not None else 0
    reporter: Reporter = StderrReporter(stderr, where="", lock_path=source.path, org=source.file.org if source.file else "",
                                        age=age)
    if pin is None and source.state == orgpins.STALE:  # r0:F9: the pin a stale file lacks may be one approved since
        reporter.started(args.item or ORG_ITEM, ORG_STALE)
    reporter.started(args.item or ORG_ITEM, _org_pin_state(source, pin))
    if args.report:
        reporter = guardreport.SpoolReporter(reporter, state, identity=source.launch, item=args.item, pin_state=source.state,
                                             now=clock)
    return _start(args, pin, reporter, stdin=stdin, stdout=stdout)


def _settle_streams() -> None:
    """Before the interpreter exits (review m2): a standard stream whose reader went away still holds the text that could not
    be written, and the interpreter's last flush of it would fail and turn the exit code into 120. Such a stream's descriptor
    is pointed at the null device, so the flush succeeds and the guard exits with its own code (the server's)."""
    for stream in (sys.stdout, sys.stderr):
        if stream is None:
            continue
        try:
            stream.flush()
        except (OSError, ValueError):
            with contextlib.suppress(OSError, ValueError):
                null = os.open(os.devnull, os.O_WRONLY)
                try:
                    os.dup2(null, stream.fileno())
                finally:
                    os.close(null)


def main(argv: Sequence[str]) -> int:
    """`spellwarden guard`: `argv` is the words after `guard`. Usage errors exit 2 before anything starts."""
    try:
        return _main(argv)
    finally:
        _settle_streams()


def _main(argv: Sequence[str]) -> int:
    parsed = guardline.parse_guard_args(list(argv))
    if isinstance(parsed, guardline.GuardUsage):
        if parsed.help:
            sys.stdout.write(HELP)
            sys.stdout.flush()
            return 0
        write_line(sys.stderr, f"{PREFIX}error: {escape.terminal(parsed.message)}\nusage: {guardline.USAGE}")
        return 2
    # The client's input is read through the raw file, never the buffered reader: the copying thread may still be waiting
    # on it when the server ends, and a daemon thread holding the buffered reader's lock makes the interpreter abort at exit.
    stdin = getattr(sys.stdin.buffer, "raw", sys.stdin.buffer)
    cwd = os.getcwd()
    state = None
    if parsed.org_pins:
        state, refusal = statedir.org_state(sys.platform, cwd)
        if refusal is not None:
            write_line(sys.stderr, f"{PREFIX}error: {escape.terminal(refusal)}; the server was not started")
            return 2
    return session(parsed, stdin=stdin, stdout=sys.stdout.buffer, stderr=sys.stderr, cwd=cwd, state=state)

