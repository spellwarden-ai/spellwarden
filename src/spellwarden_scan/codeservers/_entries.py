"""Framework declarations into MCP server entries (engine 1.31.0, spec 6.4): the shapes every form shares, the names of unnamed
declarations, the hash of an entry and the synthetic `ConfigDocument` of a source file. Pure."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.codeservers._values import COMPUTED, Arr, Obj, plain
from spellwarden_scan.model import ConfigDocument, McpServerEntry, _Model
from spellwarden_scan.text import utf8

MAX_ENTRIES = 200  # entries kept per source file; more makes the document `truncated` (spec 6.4, section 7)
MAX_COMPUTED_FIELDS = 20  # fields named per declaration in a `ComputedDeclaration`; the rest are counted in the last one


@dataclass(frozen=True, slots=True)
class ComputedDeclaration(_Model):
    """One declaration with a value the reader could not know statically (spec 6.4): `line` is the declaration's line in the
    file, `form` its class or function name, `fields` what was not read (`url`, `args from args[2] on`, `env.TOKEN`,
    `the server map`)."""
    line: int
    form: str
    fields: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SourceRead(_Model):
    """What `read_source` found in one source file (spec 6.2). `imports`: the syntax tree imports a framework module. `document`:
    the synthetic configuration document of the declarations, None when `imports` is False, when no declaration gave an entry,
    or on `error`. `computed`: one per declaration with a computed value, and one per call of a declaration class's own name
    whose class the file does not resolve to a framework import, with or without one (review F2). `error`: `not_utf8`,
    `encoding` (a Python coding line Python cannot decode the file by, review F3, or a file too long for its coding), `language`
    and `language_mismatch` (a notebook of another kernel language, or whose kernel and language fields disagree, review F10),
    `syntax`, `not_notebook`, `too_deep`, `error_region`, `time_limit` (the scan's deadline passed while the file was read) or
    `reader` (the reader itself failed on the file, review F6, with the exception in `error_detail`), with the file line
    (`error_line`) and the parser's own message (`error_detail`, at most 200 characters) when known; on an error nothing else is
    set."""
    imports: bool
    document: ConfigDocument | None
    computed: tuple[ComputedDeclaration, ...]
    error: str | None = None
    error_line: int | None = None
    error_detail: str | None = None


def refused(code: str, line: int | None = None, detail: str | None = None) -> SourceRead:
    return SourceRead(imports=False, document=None, computed=(), error=code, error_line=line,
                      error_detail=None if detail is None else detail[:200])


@dataclass
class Server:
    """One server a declaration names, as read: `name` None when the declaration names none (it becomes `<form>#N`), `entry` the
    server's object as read (hashed into `raw_sha256`), `computed` the fields not read."""
    name: str | None
    line: int
    transport: str
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict = field(default_factory=dict)
    url: str | None = None
    headers: dict = field(default_factory=dict)
    entry: Any = None
    computed: list[str] = field(default_factory=list)


# --- reading the fields of one server object ------------------------------------------------------------------------------

def text(value: Any, name: str, computed: list[str]) -> str | None:
    """A non-empty literal string, else None; a computed value is named in `computed`."""
    if value is COMPUTED:
        computed.append(name)
        return None
    return str(value) if isinstance(value, str) and value else None


def strings(value: Any, name: str, computed: list[str]) -> dict[str, str]:
    """The literal string values of a map (`env`, `headers`); a computed value is left out and named (`env.TOKEN`), and so is a
    computed map (`env`)."""
    if value is COMPUTED:
        computed.append(name)
        return {}
    if not isinstance(value, Obj):
        return {}
    kept: dict[str, str] = {}
    for key, item in value.items():
        if item is COMPUTED:
            computed.append(f"{name}.{key}")
        elif isinstance(item, str):
            kept[key] = str(item)
    return kept


def arguments(value: Any, computed: list[str], name: str = "args") -> tuple[str, ...]:
    """The literal string items before the first computed item (spec 6.4: from there on nothing is kept, so no option is paired
    with a value it was not given and no package word is guessed); an item that is a literal of another type is skipped, as
    `agentconfig` skips it."""
    if value is COMPUTED:
        computed.append(name)
        return ()
    if not isinstance(value, Arr):
        return ()
    kept: list[str] = []
    for index, item in enumerate(value):
        if item is COMPUTED:
            computed.append(f"{name} from {name}[{index}] on")
            break
        if isinstance(item, str):
            kept.append(str(item))
    return tuple(kept)


def inferred(obj: Obj) -> str:
    """The transport of a server object without a transport key: `command` means stdio, `url` HTTP, as the frameworks infer."""
    return "stdio" if "command" in obj else "http" if "url" in obj else "unknown"


def connection(name: str | None, line: int, obj: Obj, *, keys: Sequence[str], table: dict[str, str],
               auth: bool = False) -> Server:
    """A server object of a server map (`MultiServerMCPClient`, `MCPAdapter`): the transport from the first of `keys` present,
    by `table` (a value it does not hold is `unknown`; missing or computed: `inferred`), then `command`, `args`, `env`, `url`,
    `headers` and, with `auth` (FastMCP's map), `auth` as the header `authorization`."""
    computed: list[str] = []
    transport = inferred(obj)
    for key in keys:
        if key in obj:
            declared = obj[key]
            if declared is COMPUTED:
                computed.append(key)
            else:
                transport = table.get(declared, "unknown") if isinstance(declared, str) else "unknown"
            break
    headers = strings(obj.get("headers"), "headers", computed)
    if auth and "auth" in obj:
        token = text(obj["auth"], "auth", computed)
        if token is not None and token.lower() != "oauth":  # FastMCP's word for its OAuth flow, not a token
            headers["authorization"] = token
    return Server(name=name, line=line, transport=transport, command=text(obj.get("command"), "command", computed),
                  args=arguments(obj.get("args"), computed), env=strings(obj.get("env"), "env", computed),
                  url=text(obj.get("url"), "url", computed), headers=headers, entry=obj, computed=computed)


def stdio(name: str | None, line: int, obj: Obj) -> Server:
    computed: list[str] = []
    return Server(name=name, line=line, transport="stdio", command=text(obj.get("command"), "command", computed),
                  args=arguments(obj.get("args"), computed), env=strings(obj.get("env"), "env", computed), entry=obj,
                  computed=computed)


def remote(name: str | None, line: int, obj: Obj, transport: str, headers: Any) -> Server:
    computed: list[str] = []
    return Server(name=name, line=line, transport=transport, url=text(obj.get("url"), "url", computed),
                  headers=strings(headers, "headers", computed), entry=obj, computed=computed)


def hosted(name: str | None, line: int, obj: Obj, *, url_key: str) -> Server:
    """A hosted MCP tool (`HostedMCPTool`, `hostedMcpTool`): HTTP when it has an address, else unknown (a connector or tunnel id
    names no address); `authorization` is read as the header `authorization`, so the secret rules judge it."""
    computed: list[str] = []
    url = text(obj.get(url_key), url_key, computed)
    headers = strings(obj.get("headers"), "headers", computed)
    if "authorization" in obj:
        token = text(obj["authorization"], "authorization", computed)
        if token is not None:
            headers["authorization"] = token
    return Server(name=name, line=line, transport="http" if url_key in obj else "unknown", url=url, headers=headers, entry=obj,
                  computed=computed)


def label(value: Any) -> str | None:
    return str(value) if isinstance(value, str) and value else None


# --- the document of one file ---------------------------------------------------------------------------------------------

class Collector:
    """Gathers the servers of a file's declarations in file order, names the unnamed ones (`<form>#N`, the ordinal among unnamed
    declarations of that form, so a declaration keeps its name when unrelated code moves; a name already taken gets `~2`, `~3`),
    and builds the document and the computed declarations."""

    def __init__(self) -> None:
        self.entries: list[McpServerEntry] = []
        self.computed: list[ComputedDeclaration] = []
        self.truncated = False
        self._unnamed: dict[str, int] = {}
        self._taken: dict[str, int] = {}

    def add(self, framework: str, form: str, line: int, servers: Sequence[Server], left_out: Sequence[str] = ()) -> None:
        fields = [name for server in servers for name in server.computed] + list(left_out)
        if fields:
            shown = fields[:MAX_COMPUTED_FIELDS]
            if len(fields) > MAX_COMPUTED_FIELDS:
                shown[-1] = f"{len(fields) - MAX_COMPUTED_FIELDS + 1} more fields"
            self.computed.append(ComputedDeclaration(line, form, tuple(shown)))
        for server in servers:
            name = server.name
            if name is None:
                self._unnamed[form] = self._unnamed.get(form, 0) + 1
                name = f"{form}#{self._unnamed[form]}"
            seen = self._taken.get(name, 0) + 1
            self._taken[name] = seen
            if seen > 1:
                name = f"{name}~{seen}"
            if len(self.entries) >= MAX_ENTRIES:
                self.truncated = True
                continue
            entry = {"framework": framework, "form": form, "entry": plain(server.entry)}
            raw = hashlib.sha256(utf8(json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False))).hexdigest()
            options = {"computed": {"value": list(server.computed), "line": server.line}} if server.computed else {}
            self.entries.append(McpServerEntry(name=name, line=server.line, transport=server.transport, url=server.url,
                                               command=server.command, args=server.args, env=dict(server.env),
                                               headers=dict(server.headers), raw_sha256=raw, options=options))

    def result(self, path: str, content: bytes, imports: bool) -> SourceRead:
        document = None
        if imports and self.entries:
            document = ConfigDocument(path=path, kind="mcp", error="truncated" if self.truncated else None,
                                      servers=tuple(self.entries), hooks=(), settings=(), plugins=(), references=(),
                                      truncated=self.truncated, sha256=hashlib.sha256(content).hexdigest())
        return SourceRead(imports=imports, document=document, computed=tuple(self.computed))
