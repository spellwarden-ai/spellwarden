"""`spellwarden lock --approve ITEM` (engine 1.31.0 spec 6.9, decision D8): a person approves what a stdio server of the
repository's configuration sends. The approval starts the command the configuration starts (inside a guard line, the command
after `--`), with the approver's environment plus the entry's `env`, in the scan root, after expanding the references the
clients expand; reads every definition as `spellwarden guard` will (uncut, the strict reader; each list only for a capability
the server declares, D36); and returns them as that item's format 2 pin, each definition's whole object hashed beside its probe
hash (security flag 2), which `lockfile.cmd_lock` writes with the rest of the lock. Every list must be read whole within
APPROVE_SECONDS, or the approval fails and no lock is written (every `--approve` of a run is all or nothing). Nothing is asked:
naming the item is the explicit act, and the output lists what was approved."""
from __future__ import annotations

import json
import os
import queue
import re
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from spellwarden_scan import ProbeResult, guardline, mcp_entries, pins, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS

from spellwarden_cli import distant_links, escape, serverproc

if TYPE_CHECKING:
    from spellwarden_cli.discover import Discovery

APPROVE_SECONDS = 60.0  # every list of one server read within this time (spec section 7)
STOP_SECONDS = 5.0
MAX_PAGES = 100
MAX_DEFINITIONS = 10_000
STDERR_LINES = 20
STDERR_CHARS = 1000
SHOWN_CHARS = 2000
NAME_SHOWN = 200  # the characters of a definition's name or address shown (1.31.0 review m3), then the count of the rest
MAX_LINE = 16 * 2**20
CLIENT_NAME = "spellwarden-approve"
PROTOCOL_VERSION = "2025-11-25"  # the probe's INITIALIZE_VERSION (spellwarden_cli/probe.py); a test keeps them equal (P19)
# (capability the server must declare, method, key of the answer, `ProbeResult` field), in the probe's order (`probe._LISTINGS`,
# `tools/list` first). A list is asked for only when its capability is declared (review finding r0:F2); a kind the server does
# not declare is pinned as an empty list read whole, so the guard withholds every definition of it the server sends later.
LISTINGS = (("tools", "tools/list", "tools", "tools"),
            ("prompts", "prompts/list", "prompts", "prompts"), ("resources", "resources/list", "resources", "resources"),
            ("resources", "resources/templates/list", "resourceTemplates", "resource_templates"))
# The lists asked for as a part of a declared capability, not as the capability itself (1.31.0 review M3): MCP gives
# `resources/templates/list` no capability of its own, so a server that declares `resources` without a template handler
# answers it with -32601 (method not found). That answer is an empty list read whole, pinned empty as D36 pins an undeclared
# kind, so the guard withholds any template the server sends later; any other error still fails the approval.
SUB_LISTS = frozenset({"resources/templates/list"})
METHOD_NOT_FOUND = -32601
_BUILDERS = {"tools": mcp_entries.tool_info, "prompts": mcp_entries.prompt_info, "resources": mcp_entries.resource_info,
             "resource_templates": mcp_entries.template_info}
KIND_WORDS = {"tools": "tool", "prompts": "prompt", "resources": "resource", "resource_templates": "resource template",
              "instructions": "instructions"}
KIND_PLURALS = {"tools": "tools", "prompts": "prompts", "resources": "resources", "resource_templates": "resource templates"}
NOT_GUARDED = ("this configuration does not start the server through spellwarden guard; the pin is written but nothing checks "
               "it until it does")
LOCK_FILE = os.path.join(".spellwarden", "lock.json")  # lockread.LOCK_PATH under the scan root, where cmd_lock writes
_REFERENCE = re.compile(r"\$\{([^}]*)\}")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_EOF = object()


class ApprovalError(Exception):
    """An approval that cannot complete; `message` says why, `stderr` holds the server's last lines of standard error."""

    def __init__(self, message: str, stderr: Iterable[str] = ()) -> None:
        super().__init__(message)
        self.message = message
        self.stderr = tuple(stderr)


class _ErrorAnswer(ApprovalError):
    """The server answered a request with an error; `code` is its integer code, or None."""

    def __init__(self, message: str, code: int | None) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Launch:
    """What the approval starts for one item: the argument list and the environment, references expanded, and the warning to
    print when the configuration does not start the server through the guard."""
    item: str
    argv: tuple[str, ...]
    env: dict[str, str]
    note: str | None


def expand(text: str, environ: Mapping[str, str], root: str, item: str) -> str:
    """`text` with the references the clients expand (spec 6.9 step 4): `${NAME}` and `${NAME:-default}` (Claude Code),
    `${env:NAME}`, `${userHome}`, `${workspaceFolder}` (the scan root), `${workspaceFolderBasename}` and `${pathSeparator}`
    (Cursor and VS Code). A variable that is not set and has no default, or any other `${...}`, raises ApprovalError."""
    def value(match: re.Match) -> str:
        body = match.group(1)
        if body.startswith("env:") and _NAME.fullmatch(body[4:]):
            if body[4:] in environ:
                return environ[body[4:]]
            raise ApprovalError(f"{item}: the variable {body[4:]} (${{{body}}}) is not set")
        if body == "userHome":
            return os.path.expanduser("~")
        if body == "workspaceFolder":
            return root
        if body == "workspaceFolderBasename":
            return os.path.basename(root)
        if body == "pathSeparator":
            return os.sep
        name, default_mark, default = body.partition(":-")
        if _NAME.fullmatch(name):
            if name in environ:
                return environ[name]
            if default_mark:
                return default
            raise ApprovalError(f"{item}: the variable {name} (${{{body}}}) is not set and has no default")
        raise ApprovalError(f"{item}: ${{{body}}} is not a reference lock --approve expands (Claude Code's ${{NAME}} and "
                            "${NAME:-default}, Cursor's and VS Code's ${env:NAME}, ${userHome}, ${workspaceFolder}, "
                            "${workspaceFolderBasename} and ${pathSeparator})")
    return _REFERENCE.sub(value, text)


def _server(found: Discovery, item: str):
    for document in (*found.documents, *found.code_documents):
        if document.error not in (None, "truncated"):
            continue
        for server in document.servers:
            if f"{document.path}#{server.name}" == item:
                return server
    return None


def launch_of(found: Discovery, item: str, root: str, environ: Mapping[str, str]) -> Launch:
    """What to start for `item` (spec 6.9 steps 2 to 4), or ApprovalError: not a server of the configuration (D35), a remote
    server, an entry without a command, a framework declaration with a computed part, a reference that cannot be expanded, a
    guard line of another item, one the guard refuses or one a reference makes or changes (D37), a guard behind another program
    (D34), or a guard inside a guard line."""
    server = _server(found, item)
    if server is None:
        raise ApprovalError(f"{item} is not a server of this repository's configuration; a server of your own files, such as "
                            "one added with claude mcp add without --scope project, cannot be approved")
    if server.transport in ("http", "sse"):
        raise ApprovalError(f"{item} is a remote server; lock --probe pins remote servers")
    if server.transport != "stdio" or not server.command:
        raise ApprovalError(f"{item} has no command to start")
    computed = server.options.get("computed")
    if computed is not None:
        fields = ", ".join(computed.get("value") or ())
        raise ApprovalError(f"{item} is declared in framework code with a part computed at run time ({fields}); it cannot be "
                            "started as declared")
    # Security flag 4: every word is expanded first, and the guard-line and nested-guard checks read the words as the client
    # starts them. A reference that makes or changes a guard line (in the program word, in `guard`, in the guard's options
    # before `--`, the value of `--lock` excepted) is refused, so the scanner, which reads the words as written, and the
    # approval never read the entry differently (decision D37).
    raw = [server.command, *server.args]
    argv = [expand(word, environ, root, item) for word in raw]
    env = {**environ, **{key: expand(value, environ, root, item) for key, value in server.env.items()}}
    line, written = guardline.guard_words(argv), guardline.guard_words(raw)
    note = None
    if line is not None or written is not None:
        if line is None or written is None or line.offset != written.offset or line.item != written.item:
            raise ApprovalError(f"{item}: a ${{...}} reference makes or changes its guard line; write spellwarden, guard, "
                                "--item and its value and -- without references (only the value of --lock may hold one), "
                                "then approve again")
        if line.item is not None and line.item != item:  # 1.34.0: an `--org-pins` guard line may name no item
            raise ApprovalError(f"the guard line of {item} names the pin {line.item}")
        if line.lock is not None:  # 1.31.0 review m4: the pin goes where the guard reads it, or not at all
            if distant_links.named_away(os.path.join(root, line.lock), root):
                raise ApprovalError(f"{item}: the guard line's --lock leads to another computer; leave it out and approve again")
            named = distant_links.real(os.path.join(root, line.lock))
            written_to = distant_links.real(os.path.join(root, LOCK_FILE))
            if os.path.normcase(named) != os.path.normcase(written_to):
                raise ApprovalError(f"{item}: the guard line's --lock names {named}, and the approval writes {written_to}; "
                                    "the guard would never read the pin. Point --lock at that file (in Cursor "
                                    "${workspaceFolder}/.spellwarden/lock.json) or leave it out, then approve again")
        inner, written_inner = argv[line.offset:], raw[line.offset:]
    elif guardline.is_spellwarden(argv[0]) and argv[1:2] == ["guard"]:
        usage = guardline.parse_guard_args(argv[2:])
        reason = usage.message if isinstance(usage, guardline.GuardUsage) else "it does not parse"
        raise ApprovalError(f"the guard line of {item} cannot be read ({reason})")
    elif guardline.hidden_guard(argv[0], argv[1:]) or guardline.hidden_guard(raw[0], raw[1:]):
        raise ApprovalError(f"{item} starts spellwarden guard through another program (python -m, uvx, a shell) or under "
                            "another spelling of its name; set spellwarden itself as the command (any path, with .exe or "
                            ".cmd on Windows) and guard as its first argument, then approve again")
    else:
        inner, written_inner, note = argv, raw, NOT_GUARDED
    for words in (inner, written_inner):
        if guardline.guard_words(words) is not None or guardline.hidden_guard(words[0], words[1:]):
            raise ApprovalError(f"{item} starts spellwarden guard inside its guard line; the approval would read what a guard "
                                "lets through")
    return Launch(item=item, argv=tuple(inner), env=env, note=note)


class _Server:
    """One started server: its stdout read into a queue by one thread (the strict reader; a line it cannot read is skipped),
    its stderr into a ring of its last lines by another."""

    def __init__(self, process, *, deadline: float, clock: Callable[[], float], seconds: float) -> None:
        self.process, self.deadline, self.clock, self.seconds = process, deadline, clock, seconds
        self.messages: queue.Queue = queue.Queue()
        self.stderr: deque[str] = deque(maxlen=STDERR_LINES)
        self.next_id = 0
        threading.Thread(target=self._read_stdout, daemon=True).start()
        self.stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self.stderr_thread.start()

    def _read_stdout(self) -> None:
        lines = serverproc.BoundedLines(self.process.stdout, MAX_LINE)
        try:
            while True:
                line, problem = lines.read()
                if problem == serverproc.EOF:
                    break
                if problem is not None:
                    continue
                value, reason = mcp_entries.read_message(line)
                if reason is None and isinstance(value, dict):
                    self.messages.put(value)
        except (OSError, ValueError):
            pass
        self.messages.put(_EOF)

    def _read_stderr(self) -> None:
        lines = serverproc.BoundedLines(self.process.stderr, 65536)
        try:
            while True:
                line, problem = lines.read()
                if problem == serverproc.EOF:
                    return
                text = "(a line longer than 64 KiB)" if line is None else line.decode("utf-8", "replace").rstrip("\r\n")
                self.stderr.append(text[:STDERR_CHARS])
        except (OSError, ValueError):
            return

    def _send(self, message: dict) -> None:
        """Write one message. A server that has exited, or closed its input, makes the write fail; that failure is not
        reported here: the answer the next request waits for then ends with the server's output, and the approval fails
        with "the server exited before it answered ..." whichever came first."""
        data = memoryview((json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8"))
        try:
            while data:
                data = data[self.process.stdin.write(data):]
        except (OSError, ValueError):
            return

    def _next(self, what: str) -> dict:
        remaining = self.deadline - self.clock()
        try:
            if remaining <= 0:
                raise queue.Empty
            message = self.messages.get(timeout=remaining)
        except queue.Empty:
            raise ApprovalError(f"the server did not answer {what} within {self.seconds:g} seconds") from None
        if message is _EOF:
            self.messages.put(_EOF)
            raise ApprovalError(f"the server exited before it answered {what}")
        return message

    def request(self, method: str, params: dict) -> dict:
        """The `result` of the server's answer to one request; a request of the server's own is refused with -32601, a
        notification and an answer to another id are skipped; an error answer or a result that is not an object fails."""
        self.next_id += 1
        ident = self.next_id
        self._send({"jsonrpc": "2.0", "id": ident, "method": method, "params": params})
        while True:
            message = self._next(method)
            if "method" in message:
                if "id" in message:
                    self._send({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "method not found"}})
                continue
            if type(message.get("id")) is not int or message["id"] != ident:
                continue
            if "error" in message or not isinstance(message.get("result"), dict):
                error = message.get("error")
                code = error.get("code") if isinstance(error, dict) else None
                raise _ErrorAnswer(f"the server answered {method} with an error", code if type(code) is int else None)
            return message["result"]

    def notify(self, method: str, params: dict) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def list_all(self, method: str, key: str) -> list:
        """Every entry of one list, following `nextCursor` (spec 6.9 step 5): at most MAX_PAGES pages and MAX_DEFINITIONS
        entries, a cursor never repeated; anything else fails the approval. A list of SUB_LISTS whose first page the server
        answers with -32601 is empty (review M3)."""
        entries: list = []
        cursor: object = None
        seen: set[str] = set()
        pages = 0
        while True:
            try:
                result = self.request(method, {} if cursor is None else {"cursor": cursor})
            except _ErrorAnswer as answer:
                if method in SUB_LISTS and cursor is None and answer.code == METHOD_NOT_FOUND:
                    return []  # review M3: no such list; pinned empty, read whole
                raise
            page = result.get(key)
            if not isinstance(page, list):
                raise ApprovalError(f"the server's answer to {method} holds no list")
            entries.extend(page)
            pages += 1
            if len(entries) > MAX_DEFINITIONS:
                raise ApprovalError(f"the server's {key} are more than {MAX_DEFINITIONS:,}")
            cursor = result.get("nextCursor")
            if cursor is None or cursor == "":
                return entries
            if not isinstance(cursor, str) or cursor in seen:
                raise ApprovalError(f"the pages of the server's {method} do not end")
            if pages >= MAX_PAGES:
                raise ApprovalError(f"the server's {method} has more than {MAX_PAGES} pages")
            seen.add(cursor)


def _read(server: _Server, release: str) -> tuple[ProbeResult, dict[str, list]]:
    initialize = server.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                               "clientInfo": {"name": CLIENT_NAME, "version": release}})
    server.notify("notifications/initialized", {})
    capabilities = initialize.get("capabilities") if isinstance(initialize.get("capabilities"), dict) else {}
    lists = {field: server.list_all(method, key) if isinstance(capabilities.get(capability), dict) else []
             for capability, method, key, field in LISTINGS}
    built: dict[str, tuple] = {}
    for field, entries in lists.items():
        infos = tuple(_BUILDERS[field](entry, NO_CAPS) for entry in entries)
        if any(info is None for info in infos) or not all(mcp_entries.well_typed(field, entry) for entry in entries):
            raise ApprovalError(f"the server sent one of its {field.replace('_', ' ')} without its name or address, or with a "
                                "member of the wrong type; the guard would withhold it, and nothing can approve it")
        built[field] = infos
    instructions = initialize.get("instructions")
    return ProbeResult(reachable=True, initialize=initialize, capabilities=capabilities,
                       instructions=instructions if isinstance(instructions, str) else None,
                       tools=built["tools"], tools_source="probe", tools_complete=True,
                       prompts=built["prompts"], prompts_complete=True, resources=built["resources"], resources_complete=True,
                       resource_templates=built["resource_templates"], resource_templates_complete=True,
                       lists_read=("prompts", "resources", "resource_templates")), lists


def read_server(launch: Launch, root: str, *, release: str,
                clock: Callable[[], float] = time.monotonic) -> tuple[ProbeResult, dict[str, list]]:
    """Start the server, read everything it lists (spec 6.9 steps 5 to 7) and stop it (5 seconds' grace, then firmer). The
    result is a `ProbeResult` with every kind read whole and uncut, so `toolhash.listing_of` hashes exactly as for the probe,
    and the entries of each kind as the server sent them, whose whole definitions the pin holds too (security flag 2)."""
    seconds = APPROVE_SECONDS
    try:
        process = serverproc.start(launch.argv, env=launch.env, cwd=root, capture_stderr=True)
    except OSError as exc:
        raise ApprovalError(f"{launch.item}: the command {launch.argv[0]} could not be started: {exc}") from exc
    server = _Server(process, deadline=clock() + seconds, clock=clock, seconds=seconds)
    try:
        result = _read(server, release)
    except ApprovalError as exc:
        serverproc.stop(process, STOP_SECONDS)
        server.stderr_thread.join(STOP_SECONDS)
        raise ApprovalError(f"{launch.item}: {exc.message}", server.stderr) from None
    serverproc.stop(process, STOP_SECONDS)
    return result


def _against(previous: pins.ToolPin | None, kind: str, listed: toolhash.KindListing, item: toolhash.ListedItem,
             definitions: tuple[str, ...]) -> str:
    """The verdict of the pin already stored on one item read now; `definitions` are the whole-definition hashes of the
    entries that gave the item (several for a duplicate name). A stored pin without `definitions` is read as one list."""
    if previous is None:
        return pins.NEW
    if previous.format == 2 and (previous.definitions is not None or kind == "instructions"):
        verdicts = {pins.definition_verdict(previous, kind, item, definition) for definition in definitions or (None,)}
        return next((verdict for verdict in (pins.NEW, pins.CHANGED, pins.OTHER) if verdict in verdicts), pins.APPROVED)
    return pins.APPROVED if pins.list_verdict(previous, kind, listed.items) == pins.APPROVED else pins.NEW


# The members of each kind's definitions that the probe hashes (`toolhash`); a definition shows the others as "other members"
# (1.31.0 review M4).
HASHED = {"tools": ("name", "description", "inputSchema"), "prompts": ("name", "title", "description", "arguments"),
          "resources": ("uri", "name", "title", "description"),
          "resource_templates": ("uriTemplate", "name", "title", "description")}
MIME_KINDS = ("resources", "resource_templates")  # the kinds whose MIME type is shown on a line of its own


def _compact(value: object) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (ValueError, TypeError, RecursionError):
        return "(nested too deep to show)"


def _members(kind: str, entry: Mapping) -> list[tuple[str, str]]:
    """What the approval shows of one definition beside its name and description (review M4), as `(part, text)`: a tool's
    input schema, a prompt's title and arguments, a resource's or template's name, title and MIME type, then every member the
    probe does not hash (a tool's `mimeType` among them), each as compact JSON or text."""
    parts: list[tuple[str, str]] = []
    if kind == "tools":
        parts.append(("input schema", _compact(entry["inputSchema"]) if "inputSchema" in entry else "(none)"))
    else:
        if kind != "prompts":
            parts.append(("name", entry.get("name") if isinstance(entry.get("name"), str) else ""))
        if isinstance(entry.get("title"), str) and entry["title"]:
            parts.append(("title", entry["title"]))
        if kind == "prompts" and entry.get("arguments") is not None:
            parts.append(("arguments", _compact(entry["arguments"])))
        if kind in MIME_KINDS and "mimeType" in entry:
            mime = entry["mimeType"]
            parts.append(("MIME type", mime if isinstance(mime, str) else _compact(mime)))
    others = {key: value for key, value in entry.items()
              if key not in HASHED[kind] and not (kind in MIME_KINDS and key == "mimeType")}
    if others:
        parts.append(("other members", _compact(others)))
    return parts


def _part(lines: list[str], part: str, text: str, label: str | None) -> None:
    """One part of a definition: its first SHOWN_CHARS characters through `escape.terminal`, each line indented, then the
    count of the characters not shown, naming the part (every part has its own budget, so a long description never hides the
    input schema after it)."""
    body = escape.terminal(text[:SHOWN_CHARS], single_line=False)
    shown = body.split("\n")
    if label is not None:
        shown[0] = f"{label}: {shown[0]}"
    lines.extend(f"    {line}" for line in shown)
    if len(text) > SHOWN_CHARS:
        lines.append(f"    ({len(text) - SHOWN_CHARS:,} more characters of the {part} not shown)")


def _shown(kind: str, item: toolhash.ListedItem, verdict: str, entries: Iterable[Mapping] = ()) -> list[str]:
    """The lines of one new or changed definition: its kind and name (a resource's address), then its description (or the
    instructions' text) and what `_members` shows of each entry that gave it, every text through `escape.terminal`, each part
    at most SHOWN_CHARS characters with the count of the rest (review M4)."""
    label = {pins.CHANGED: "changed", pins.OTHER: "changed"}.get(verdict, "new")
    name = ""
    if kind != "instructions":
        whole_name = toolhash.name_of(item.key)
        name = f" {escape.terminal(whole_name[:NAME_SHOWN])}"
        if len(whole_name) > NAME_SHOWN:  # review m3: a name is cut too, with the count of the rest
            name += f" ({len(whole_name) - NAME_SHOWN:,} more characters of its name not shown)"
    text = (item.fields.get("text") if kind == "instructions" else item.fields.get("description")) or ""
    other = " (only members the probe does not compare, such as its title or annotations)" if verdict == pins.OTHER else ""
    lines = [f"  {label} {KIND_WORDS[kind]}{name}{other}:"]
    if text:
        _part(lines, "text" if kind == "instructions" else "description", text, None)
    if kind != "instructions":
        for entry in entries:
            for part, value in _members(kind, entry):
                _part(lines, part, value, part)
    return lines


def _definitions_by_item(entries: Mapping[str, list]) -> dict[tuple[str, str, str], tuple[tuple[str, Mapping], ...]]:
    """`{(kind, key, item hash): (whole-definition hash, entry) of each entry that gave it}` of the entries read, for
    `describe`."""
    found: dict[tuple[str, str, str], tuple[tuple[str, Mapping], ...]] = {}
    for kind, listed in entries.items():
        for entry in listed:
            listed_item = toolhash.listed_item(kind, _BUILDERS[kind](entry, NO_CAPS))
            index = (kind, listed_item.key, listed_item.hash)
            found[index] = (*found.get(index, ()), (toolhash.definition_hash(entry) or "", entry))
    return found


def describe(item: str, listing: toolhash.ToolListing, stored: Mapping | None, entries: Mapping[str, list] | None = None
             ) -> list[str]:
    """The output for one approved item (spec 6.9 step 8): the count of tools and of each other kind that has definitions, then
    every definition that is new or changed against the pin already stored (its name, then its description or text and, since
    review M4, its input schema, arguments, name, title or MIME type and the members the probe does not hash, at most
    SHOWN_CHARS characters of each part)."""
    counts = [f"{len(listed.items)} {KIND_WORDS[kind] if len(listed.items) == 1 else KIND_PLURALS[kind]}"
              for kind, listed in listing.kinds.items() if kind == "tools" or (kind != "instructions" and listed.items)]
    instructions = listing.kinds.get("instructions")
    has_text = instructions is not None and bool(instructions.items[0].fields["text"])
    counts.append("instructions" if has_text else "no instructions")
    lines = [f"Approved {escape.terminal(item)}: {', '.join(counts)}."]
    try:
        previous = pins.parse_pin(stored) if stored is not None else None
    except pins.PinError:
        previous = None
    shown = 0
    definitions = _definitions_by_item(entries or {})
    for kind, listed in listing.kinds.items():
        for entry in listed.items:
            if kind == "instructions" and not entry.fields["text"]:
                continue
            given = definitions.get((kind, entry.key, entry.hash), ())
            verdict = _against(previous, kind, listed, entry, tuple(digest for digest, _entry in given))
            if verdict != pins.APPROVED:
                distinct = {digest: source for digest, source in given}  # one block per distinct definition
                lines.extend(_shown(kind, entry, verdict, distinct.values()))
                shown += 1
    if shown == 0:
        lines.append("  The server sends no definitions." if not any(listed.items for kind, listed in listing.kinds.items()
                                                                       if kind != "instructions") and not has_text
                     else "  Nothing is new or changed since the approval already in the lock file.")
    return lines


@dataclass(frozen=True)
class Approval:
    """What `approve` read: the format 2 pins by item, the lines that say what was approved and the warnings, which
    `lockfile.cmd_lock` prints with `show` only once the lock is known to be written (review m3: a lock too large to read
    fails the approval, and nothing is then printed as approved)."""
    pins: dict[str, dict]
    lines: tuple[str, ...]
    warnings: tuple[str, ...]

    def show(self) -> None:
        for warning in self.warnings:
            print(warning, file=sys.stderr)
        print("\n".join(self.lines))


def approve(found: Discovery, items: Iterable[str], root: str, environ: Mapping[str, str], *, release: str,
            stored: Mapping[str, Mapping]) -> Approval:
    """The format 2 pins of the named items, by item, and what to print, which the caller prints once the lock is written.
    Raises ApprovalError for the first item that fails; every launch (expansions included) is resolved before any server
    starts."""
    launches = [launch_of(found, item, root, environ) for item in dict.fromkeys(items)]
    approved: dict[str, dict] = {}
    output: list[str] = []
    for launch in launches:
        result, entries = read_server(launch, root, release=release)
        listing = toolhash.listing_of(result)
        try:
            definitions = {kind: pins.definition_pairs(kind, listed) for kind, listed in entries.items()}
            approved[launch.item] = pins.approved_pin_item(launch.item, listing, definitions=definitions)
        except pins.PinError as exc:
            raise ApprovalError(f"{launch.item}: {exc}") from exc
        output.extend(describe(launch.item, listing, stored.get(launch.item), entries))
    warnings = tuple(f"spellwarden: warning: {escape.terminal(launch.item)}: {launch.note}" for launch in launches
                     if launch.note is not None)
    return Approval(pins=approved, lines=tuple(output), warnings=warnings)
