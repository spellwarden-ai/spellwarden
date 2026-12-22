"""What an MCP server sends, read the same way wherever it is read (engine 1.31.0 spec 4.1, 6.5). Pure (tests/test_pure.py).

- The list entries. `tool_info`, `prompt_info`, `resource_info` and `template_info` build the engine's `ToolInfo`,
  `PromptInfo`, `ResourceInfo` and `ResourceTemplateInfo` from one entry of `tools/list`, `prompts/list`, `resources/list`
  and `resources/templates/list` (None for an entry without its name or address), cutting each text at the caps of a `Caps`.
  The probe reads with `PROBE_CAPS` (the builders moved here from `spellwarden_cli/probe.py`, behaviour unchanged; the probe
  keeps its private names as aliases). `spellwarden guard` and `spellwarden lock --approve` read with `NO_CAPS`: a definition
  the probe does not cut hashes to the same `toolhash` value in all three, and one past a probe cap is hashed whole by the
  guard and the approval, which is stricter than the probe.
- The messages. `read_message` is the one JSON boundary of the guard and the approval: strict JSON (a duplicate key, `NaN`,
  `Infinity`, `-Infinity` and a number too large for a double refused, as is anything not UTF-8 or nested too deep for the
  parser), and a lone surrogate read as U+FFFD, as the probe's `_loads` reads it. A line holding a raw carriage return
  anywhere but directly before its final newline is refused too (1.31.0 review M1): a CR is JSON whitespace, and a client
  that ends a line at a lone CR (Python's text mode, Node's `readline`, Java's `readLine`) would read the text between two of
  them as a message of its own, which the guard never read as one."""
from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass

from spellwarden_scan.model import PromptArgument, PromptInfo, ResourceInfo, ResourceTemplateInfo, ToolInfo
from spellwarden_scan.text import replace_lone_surrogates_in_json


@dataclass(frozen=True)
class Caps:
    """The longest text kept of each field (None: never cut), the largest input schema kept as compact sorted JSON in bytes
    (None: any size) and the most arguments of one prompt kept (None: all)."""
    name: int | None
    title: int | None
    description: int | None
    argument_description: int | None
    uri: int | None
    schema_bytes: int | None
    arguments: int | None


# The probe's caps (spellwarden_cli/probe.py MAX_NAME, MAX_TITLE, MAX_DESCRIPTION, MAX_ARGUMENT_DESCRIPTION, MAX_URI,
# MAX_SCHEMA_BYTES, MAX_ARGUMENTS; tests/test_mcp_entries.py keeps them equal).
PROBE_CAPS = Caps(name=128, title=256, description=1000, argument_description=500, uri=2048, schema_bytes=16 * 1024,
                  arguments=20)
NO_CAPS = Caps(name=None, title=None, description=None, argument_description=None, uri=None, schema_bytes=None,
               arguments=None)

# Why `read_message` refused a line. The guard names the reason in its message (spec 6.6), never any of the line's content.
NOT_UTF8 = "not UTF-8"
NOT_JSON = "not JSON"
DUPLICATE_KEY = "a duplicate key"
BAD_NUMBER = "a number JSON does not allow"
TOO_DEEP = "too deep"
CARRIAGE_RETURN = "a carriage return inside the message"  # 1.31.0 review M1

# Since 1.45.0: why `schema_of` kept no schema of a tool that gives one (`schema_drop`).
SCHEMA_TOO_LARGE = "size"
SCHEMA_UNREADABLE = "unreadable"


def _cut(text: str, limit: int | None) -> str:
    return text if limit is None else text[:limit]


def _over(value: object, limit: int | None) -> bool:
    return limit is not None and isinstance(value, str) and len(value) > limit


def _text(value: object, limit: int | None) -> str:
    return _cut(value, limit) if isinstance(value, str) else ""


def _title(entry: Mapping, caps: Caps) -> str | None:
    title = entry.get("title")
    return _cut(title, caps.title) if isinstance(title, str) and title else None


def _canonical_size(schema: dict) -> int | None:
    """The bytes of `schema` as canonical JSON (sorted keys, no whitespace, UTF-8); None when it cannot be written as such."""
    try:
        return len(json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):  # UnicodeEncodeError is a ValueError
        return None


def schema_of(value: object, caps: Caps) -> dict | None:
    """A tool's `inputSchema` when it is a JSON object whose canonical JSON (sorted keys, no whitespace, UTF-8) is at most
    `caps.schema_bytes`; anything else is no schema (Phase C spec 5.6). With no cap every object is kept: `toolhash` holds
    one that `jcs` refuses as its text. A server's lone surrogate never reaches this function (the readers replace it)."""
    if not isinstance(value, dict):
        return None
    if caps.schema_bytes is None:
        return value
    size = _canonical_size(value)
    return value if size is not None and size <= caps.schema_bytes else None


def schema_drop(entry: Mapping, caps: Caps) -> str | None:
    """Since 1.45.0: why `schema_of` keeps no schema of the `tools/list` entry `entry`: `SCHEMA_TOO_LARGE` for an object over
    `caps.schema_bytes`, `SCHEMA_UNREADABLE` for a value that is no object or that cannot be written as JSON (`NaN`, nested too
    deep). None when the schema is kept, and when the entry gives none (absent or null)."""
    schema = entry.get("inputSchema")
    if schema is None:
        return None
    if not isinstance(schema, dict):
        return SCHEMA_UNREADABLE
    if caps.schema_bytes is None:
        return None
    size = _canonical_size(schema)
    if size is None:
        return SCHEMA_UNREADABLE
    return SCHEMA_TOO_LARGE if size > caps.schema_bytes else None


def tool_info(entry: object, caps: Caps) -> ToolInfo | None:
    """One `tools/list` entry; None when it is not an object or has no string `name`."""
    if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
        return None
    description = entry.get("description") if isinstance(entry.get("description"), str) else ""
    annotations = entry.get("annotations") if isinstance(entry.get("annotations"), dict) else {}
    return ToolInfo(name=_cut(entry["name"], caps.name), description=_cut(description, caps.description),
                    annotations=annotations, input_schema=schema_of(entry.get("inputSchema"), caps))


def prompt_info(entry: object, caps: Caps) -> PromptInfo | None:
    """One `prompts/list` entry; None when it is not an object or has no string `name`. Never the prompt's text."""
    if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
        return None
    arguments = entry.get("arguments")
    listed = arguments if isinstance(arguments, list) else []
    if caps.arguments is not None:
        listed = listed[:caps.arguments]
    kept = tuple(PromptArgument(name=_cut(argument["name"], caps.name),
                                description=_text(argument.get("description"), caps.argument_description))
                 for argument in listed if isinstance(argument, dict) and isinstance(argument.get("name"), str))
    return PromptInfo(name=_cut(entry["name"], caps.name), title=_title(entry, caps),
                      description=_text(entry.get("description"), caps.description), arguments=kept)


def resource_info(entry: object, caps: Caps) -> ResourceInfo | None:
    """One `resources/list` entry; None when it is not an object or has no string `uri`. Never the resource's contents."""
    if not isinstance(entry, dict) or not isinstance(entry.get("uri"), str):
        return None
    return ResourceInfo(uri=_cut(entry["uri"], caps.uri), name=_text(entry.get("name"), caps.name), title=_title(entry, caps),
                        description=_text(entry.get("description"), caps.description))


def template_info(entry: object, caps: Caps) -> ResourceTemplateInfo | None:
    """One `resources/templates/list` entry; None when it is not an object or has no string `uriTemplate`."""
    if not isinstance(entry, dict) or not isinstance(entry.get("uriTemplate"), str):
        return None
    return ResourceTemplateInfo(uri_template=_cut(entry["uriTemplate"], caps.uri), name=_text(entry.get("name"), caps.name),
                                title=_title(entry, caps), description=_text(entry.get("description"), caps.description))


# The members each kind's `toolhash` item reads, with the one type each may have besides null (security flag 2).
_HASHED_TEXTS = {"tools": ("name", "description"), "prompts": ("name", "title", "description"),
                 "resources": ("uri", "name", "title", "description"), "resource_templates": ("uriTemplate", "name", "title",
                                                                                         "description")}


def well_typed(kind: str, entry: object) -> bool:
    """Whether every member of `entry` that the `toolhash` item of `kind` reads has its type, or is null or absent (engine
    1.31.0, security flag 2): the texts are strings, a tool's `inputSchema` an object, a prompt's `arguments` an array of
    objects each with a string `name` and a string or null `description`. The builders above read a member of another type as
    "" or no schema (the probe's behaviour, unchanged), so `spellwarden guard` withholds such an entry as unreadable and `lock
    --approve` refuses it, rather than approve a definition whose hash did not see that member. False for an entry that is not
    an object; raises ValueError for another kind."""
    if kind not in _HASHED_TEXTS:
        raise ValueError(f"unknown kind {kind!r}")
    if not isinstance(entry, dict):
        return False
    if any(entry.get(name) is not None and not isinstance(entry[name], str) for name in _HASHED_TEXTS[kind]):
        return False
    if kind == "tools":
        schema = entry.get("inputSchema")
        return schema is None or isinstance(schema, dict)
    if kind == "prompts":
        arguments = entry.get("arguments")
        if arguments is None:
            return True
        return isinstance(arguments, list) and all(
            isinstance(argument, dict) and isinstance(argument.get("name"), str)
            and (argument.get("description") is None or isinstance(argument["description"], str)) for argument in arguments)
    return True


def tool_cut(entry: Mapping, caps: Caps) -> bool:
    """True when `tool_info` cuts a text of `entry` or drops its input schema for size."""
    schema = entry.get("inputSchema")
    return (_over(entry.get("name"), caps.name) or _over(entry.get("description"), caps.description)
            or (isinstance(schema, dict) and schema_of(schema, caps) is None))


def entry_cut(entry: object, caps: Caps) -> bool:
    """True when `prompt_info`, `resource_info` or `template_info` cuts a text of `entry` (or drops prompt arguments past
    `caps.arguments`)."""
    if not isinstance(entry, dict):
        return False
    if any(_over(entry.get(key), limit) for key, limit in (
            ("name", caps.name), ("title", caps.title), ("description", caps.description), ("uri", caps.uri),
            ("uriTemplate", caps.uri))):
        return True
    arguments = entry.get("arguments")
    if isinstance(arguments, list):
        if caps.arguments is not None and len(arguments) > caps.arguments:
            return True
        kept = arguments if caps.arguments is None else arguments[:caps.arguments]
        return any(isinstance(argument, dict) and (_over(argument.get("name"), caps.name)
                                                   or _over(argument.get("description"), caps.argument_description))
                   for argument in kept)
    return False


# 1.37.0 (P6-7): the members of an entry that the builders above keep and `toolhash` lists, and the other members of the
# protocol, which `unread_members` may name. Any other member is `other`: its own name is the server's text.
_KEPT = {"tools": ("name", "description", "inputSchema"), "prompts": ("name", "title", "description", "arguments"),
         "resources": ("uri", "name", "title", "description"),
         "resource_templates": ("uriTemplate", "name", "title", "description")}
_OTHER_MEMBERS = ("title", "annotations", "outputSchema", "execution", "icons", "mimeType", "size", "_meta")


def unread_members(kind: str, entry: object) -> set[str]:
    """What `entry` of a list of `kind` holds that its builder does not keep, as `<kind>.<member>`: a member the builders do not
    read, and one of the wrong type, which they read as absent (`well_typed`). A member that is null or empty holds nothing.
    Cut texts and dropped entries are not here: `tool_cut`, `entry_cut` and the lists' `*_complete` flags say those."""
    if not isinstance(entry, dict):
        return set()
    found: set[str] = set()
    for name, value in entry.items():
        if value is None or value == "" or value == {} or value == []:
            continue
        if name not in _KEPT[kind]:
            found.add(name if name in _OTHER_MEMBERS else "other")
        elif name == "inputSchema":
            if not isinstance(value, dict):
                found.add(name)
        elif name == "arguments":
            if not isinstance(value, list) or not all(
                    isinstance(one, dict) and isinstance(one.get("name"), str) and isinstance(one.get("description"), str | None)
                    and not any(one[key] for key in one if key not in ("name", "description", "required")) for one in value):
                found.add(name)
        elif not isinstance(value, str):
            found.add(name)
    return {f"{kind}.{name}" for name in found}


_SERVER_INFO = ("title", "description", "websiteUrl", "icons")


def unread_server_info(info: object) -> set[str]:
    """1.37.0 (P6-7): the texts a server's `serverInfo` holds beside its `name` and `version`, as `serverInfo.<member>`; `other`
    for a member the protocol does not name, whose own name is the server's text."""
    if not isinstance(info, dict):
        return {"serverInfo"} if info else set()
    return {f"serverInfo.{name if name in _SERVER_INFO else 'other'}" for name, value in info.items()
            if name not in ("name", "version") and value not in (None, "", {}, [])}


class _Refused(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _object(pairs: list[tuple[str, object]]) -> dict:
    found: dict = {}
    for key, value in pairs:
        if key in found:
            raise _Refused(DUPLICATE_KEY)
        found[key] = value
    return found


def _constant(_name: str) -> object:
    raise _Refused(BAD_NUMBER)


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise _Refused(BAD_NUMBER)
    return value


def read_message(data: bytes) -> tuple[object, str | None]:
    """`(value, None)` for one line of strict JSON (surrounding whitespace allowed), else `(None, reason)` with one of the
    reasons above. Never raises for any bytes. Two equal keys in one object are refused, because a client's parser may keep
    the last where this one would keep the first: a message the guard has not read the way the client reads it is never
    passed. A raw carriage return anywhere but in a final `\r\n` is refused (CARRIAGE_RETURN): the other characters a client
    may end a line at are not JSON whitespace, so they are refused as not JSON or stand inside a string, where no text between
    two of them is a message (review M1)."""
    if b"\r" in (data[:-2] if data.endswith(b"\r\n") else data):
        return None, CARRIAGE_RETURN
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, NOT_UTF8
    try:
        value = json.loads(text, object_pairs_hook=_object, parse_constant=_constant, parse_float=_float)
    except _Refused as refused:
        return None, refused.reason
    except RecursionError:
        return None, TOO_DEEP
    except ValueError:
        return None, NOT_JSON
    return replace_lone_surrogates_in_json(value), None
