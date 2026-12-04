"""The agentgateway export (engine 1.31.0, P6-11, spec section 5): authorization rules for agentgateway's MCP policies, checked
against agentgateway v1.8.1 (its `schema/config.json`, `schema/config.md` and `schema/cel.md` at that tag). The policy file holds
one `mcpAuthorization` block, to be placed under `mcp.policies` (or a route's `policies`) of an agentgateway configuration:

- while SW-GW-006 is on in the pack, a `require` rule: a tool whose name `mcp_verb` of the Claude Code hooks export reads as
  destructive (it starts with one of `hooks.MCP_VERBS` or holds one as a `_`- or `-`-separated word, in any case) is refused;
  the gateway cannot ask a person. The regular expression spells each letter as a class of its two ASCII cases instead of
  `(?i)`, because RE2's and Rust's Unicode case folding would also match the long s (U+017F) for `s`, which `mcp_verb`
  does not.
- one `allow` rule per server of the format 2 pins given to `build(..., pins=...)`: the agentgateway target named as the server is
  named in the lock (the text after the pin path's last `#`; a path whose server name or folder holds `#` is refused) may use
  exactly the tools of the pin's `tool:` keys. Once a policy has an `allow` rule, agentgateway refuses what no `allow` rule
  matches. A format 1 pin holds no names and is not exported.

Both rules start with `!has(mcp.tool) ||`, so prompts, resources and every other request pass: this export restricts tools only
(spec decision D6). agentgateway checks no pin: its CEL has no Unicode normalisation, so no expression can compute `toolhash`'s
hash (spec 1.3 and D3); a definition changed under an approved name is stopped by `spellwarden guard`, set as each stdio target's
command (D4). Every string inside an expression is written by `cel_string`. Pure: the files are returned as `{path: bytes}`,
ASCII only; the pack's text reaches the policy file only through `comment_safe`, in its comment header."""
from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

import yaml

from spellwarden_scan.exports import README_NAME, TEXT_MAX, coverage, readme_text
from spellwarden_scan.exports.hooks import MCP_VERBS
from spellwarden_scan.packs import PackDocument
from spellwarden_scan.pins import ToolPin
from spellwarden_scan.text import comment_safe, replace_lone_surrogates
from spellwarden_scan.toolhash import KIND_OF_KEY_PREFIX

TARGET = "agentgateway"
GATEWAY = "agentgateway"
GATEWAY_VERSION = "v1.8.1"
POLICY_PATH = "agentgateway/spellwarden-policies.yaml"
SUMS_NAME = "SHA256SUMS"
GUIDE = "https://spellwarden.ai/docs/export-agentgateway?utm_source=export&utm_medium=agentgateway&utm_campaign=policy-export"
NO_TOOL = "!has(mcp.tool)"
# PyYAML folds a scalar longer than its width over several lines; one line per rule keeps the file readable and diffable.
YAML_WIDTH = 1 << 30
_TOOL_PREFIX = KIND_OF_KEY_PREFIX["tools"]


def cel_string(text: str) -> str:
    """`text` as a CEL string literal: `"`, then each character as itself when it is printable ASCII other than `"` and `\\`,
    else `\\"`, `\\\\`, `\\uXXXX` or `\\UXXXXXXXX` (a lone surrogate first becomes U+FFFD), then `"`. ASCII only."""
    out = ['"']
    for char in replace_lone_surrogates(text):
        code = ord(char)
        if char in ('"', "\\"):
            out.append("\\" + char)
        elif 0x20 <= code < 0x7F:
            out.append(char)
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    out.append('"')
    return "".join(out)


def any_case(word: str) -> str:
    """`word` (ASCII letters) as a regular expression that matches it in any ASCII case: `drop` is `[Dd][Rr][Oo][Pp]`."""
    return "".join(f"[{letter.upper()}{letter.lower()}]" for letter in word)


_VERBS = "|".join(any_case(verb) for verb in MCP_VERBS)
# What `mcp_verb` matches, for a bare tool name: a verb at the start, or a verb between `_`/`-` and `_`/`-` or the end. Only
# syntax RE2 (CEL's `matches`), Rust's `regex` (agentgateway) and Python's `re` read alike; `matches` finds a match anywhere.
VERB_PATTERN = f"^(?:{_VERBS})|[_-](?:{_VERBS})(?:[_-]|$)"


def require_rule() -> str:
    """The CEL of SW-GW-006: true for every request that is not about a tool, and for a tool whose name is not destructive."""
    return f"{NO_TOOL} || !mcp.tool.name.matches({cel_string(VERB_PATTERN)})"


def allow_rule(server: str, tools: Sequence[str]) -> str:
    """The CEL of one pinned server: true for every request that is not about a tool, and for one of `tools` on `server`."""
    names = ", ".join(cel_string(name) for name in tools)
    return f"{NO_TOOL} || (mcp.tool.target == {cel_string(server)} && mcp.tool.name in [{names}])"


@dataclass(frozen=True)
class Allowed:
    """One `allow` rule: the agentgateway target `server`, the pin `path` it comes from, and its approved tool names, sorted."""
    server: str
    path: str
    tools: tuple[str, ...]


_USER_STATE = "~/.claude.json#"  # the user scope's documents are `~/.claude.json#<scope>`, so their pins hold one `#` more


def server_name(path: str) -> str:
    """The server's name in a pin path: the text after its last `#` (`.mcp.json#orders` is `orders`,
    `~/.claude.json#~/project#orders` is `orders`). Raises ValueError naming the path when that text is empty or when the path
    holds more `#` than its document's form (a server name or a folder with `#` in it): the name could not be told apart from
    the path, and an allow rule for the wrong agentgateway target would be silently wrong."""
    expected = 2 if path.startswith(_USER_STATE) else 1
    name = path.rsplit("#", 1)[-1]
    if path.count("#") != expected or not name:
        raise ValueError(f"the server name of the pin {path!r} cannot be told apart from its path (a server name or a folder "
                         "with '#' in it, or no name); rename it to export its tools to agentgateway")
    return name


def targets_of(pins: Sequence[ToolPin]) -> tuple[tuple[Allowed, ...], tuple[str, ...]]:
    """The `allow` rules of `pins`, in path order, and the paths of the format 1 pins, which hold no tool names, sorted. Raises
    ValueError naming both paths when two pins have one server name: agentgateway would see them as one target."""
    seen: dict[str, str] = {}
    for pin in sorted(pins, key=lambda pin: pin.path):
        name = server_name(pin.path)
        if name in seen:
            raise ValueError(f"the pins of {seen[name]} and {pin.path} name the same server {name!r}; an agentgateway target "
                             "has one name")
        seen[name] = pin.path
    allowed: list[Allowed] = []
    not_exported: list[str] = []
    for pin in sorted(pins, key=lambda pin: pin.path):
        if pin.items is None:
            not_exported.append(pin.path)
            continue
        names = sorted({key[len(_TOOL_PREFIX):] for key, _digest in pin.items.get("tools", ())})
        allowed.append(Allowed(server=server_name(pin.path), path=pin.path, tools=tuple(names)))
    return tuple(allowed), tuple(not_exported)


def rules(doc: PackDocument, allowed: Sequence[Allowed]) -> list[dict[str, str]]:
    """The `require` rule while SW-GW-006 is on, then one `allow` rule per entry of `allowed`, in its order."""
    found: list[dict[str, str]] = []
    if "SW-GW-006" in doc.enabled():
        found.append({"require": require_rule()})
    found += [{"allow": allow_rule(entry.server, entry.tools)} for entry in allowed]
    return found


def policy_yaml(doc: PackDocument, allowed: Sequence[Allowed], *, built_at: str) -> bytes:
    """The policy file: a comment header (the pack's name, version and build time through `comment_safe`), then the
    `mcpAuthorization` block, one rule per line."""
    header = [
        f'# Spellwarden policy export for {GATEWAY} {GATEWAY_VERSION}: pack "{comment_safe(doc.name, TEXT_MAX)}" '
        f"{comment_safe(doc.version)}, built {comment_safe(built_at)}.",
        "# Place the mcpAuthorization block under mcp.policies (or a route's policies) of your agentgateway configuration.",
        f"# {README_NAME} says what it enforces, how to start each stdio server through spellwarden guard, and its limits.",
    ]
    block = yaml.safe_dump({"mcpAuthorization": {"rules": rules(doc, allowed)}}, sort_keys=False, allow_unicode=False,
                           width=YAML_WIDTH)
    return ("\n".join(header) + "\n" + block).encode("ascii")


INSTALL = [
    "Check the files against SHA256SUMS.",
    f"Merge the mcpAuthorization block of {POLICY_PATH} under mcp.policies of your agentgateway configuration, or under the "
    "policies of the route that serves your MCP targets. If a block is already there, add these rules to its rules list.",
    "Name each agentgateway target as the server is named in the lock file: orders for the pin .mcp.json#orders.",
    "Start every stdio server through spellwarden guard, so that a definition the server changes after approval is withheld: "
    "stdio: {cmd: spellwarden, args: [guard, --item, .mcp.json#orders, --lock, /absolute/path/of/the/repository/.spellwarden/"
    "lock.json, --, npx, -y, orders-mcp@1.4.2]}. Give the absolute path of the lock file, so that the guard finds it whatever "
    "directory agentgateway starts the server in, and approve each server with spellwarden lock --approve first.",
    "Run agentgateway -f config.yaml --validate-only before you use the configuration.",
]
LIMITS_COMMON = [
    f"Checked against {GATEWAY} {GATEWAY_VERSION}: the mcpAuthorization rules of its configuration and the CEL attributes "
    f"mcp.tool.name and mcp.tool.target. A later {GATEWAY} release may change them; a later Spellwarden engine release checks "
    "the export against it again.",
    "agentgateway cannot check a tool definition against Spellwarden's pins: a tool changed under an approved name passes "
    "agentgateway and is stopped only by spellwarden guard, on a stdio target that starts the server through the guard.",
    "A remote target gets the allow and deny rules and no pin check.",
    "Prompts and resources are not restricted by this export; on a stdio target the guard withholds those not approved.",
    "Tool names are matched as agentgateway resolves them, before it adds a target's prefix to a tool name when it serves "
    "several targets (mcp.tool.name).",
    "Once the export holds one allow rule, every tool of a target that has no format 2 pin is denied, because agentgateway "
    "denies what no allow rule matches: pin every server of the gateway, or build the export without pins. A remote server "
    "cannot get such a pin from a lock file: spellwarden lock --approve approves stdio servers only, and the format 1 pin "
    "that spellwarden lock --probe writes for a remote server holds no tool names. For a gateway that also serves a remote "
    "target, build the export without pins.",
    "A call by name to a tool the guard withheld is not refused, by the gateway or by the guard, when the name is an approved "
    "one: the guard hides a withheld tool from the client's lists and never reads a tool call.",
]
LIMIT_DENY = ("SW-GW-006 asks a person to approve destructive tools. The gateway cannot ask, so this export denies them; tool "
              "names are matched in any case.")
NO_PINS = "No allow rule: the export was built without a format 2 pin, so every tool that is not denied passes."
NOTHING_ENFORCED = ("Nothing is enforced: SW-GW-006 is off in this pack and the export was built without a format 2 pin, so the "
                    "policy file holds no rule.")


def _tools(count: int) -> str:
    return f"{count} tool" if count == 1 else f"{count} tools"


def limits(doc: PackDocument, allowed: Sequence[Allowed], not_exported: Sequence[str]) -> list[str]:
    """The README's limits: what the pins gave (or that none was of format 2), the format 1 pins left out, then the common
    limits. A format 1 pin is a remote server's in every lock the command writes (`lock --probe`), and `lock --approve` refuses
    a remote server, so its line gives the advice for a stdio server and says that a remote one cannot be approved."""
    on = "SW-GW-006" in doc.enabled()
    found: list[str] = []
    if allowed:
        servers = "; ".join(f"{comment_safe(entry.server, TEXT_MAX)} (from {comment_safe(entry.path, TEXT_MAX)}, "
                            f"{_tools(len(entry.tools))})" for entry in allowed)
        found.append(f"Allow rules from the lock file's format 2 pins, one per agentgateway target: {servers}.")
    else:
        found.append(NOTHING_ENFORCED if not on else NO_PINS)
    found += [f"Not exported: the pin of {comment_safe(path, TEXT_MAX)} is of format 1 and holds no tool names. If it is a stdio "
              "server, approve it with spellwarden lock --approve to export its tools; lock --approve does not approve a remote "
              "server." for path in not_exported]
    found += LIMITS_COMMON
    if on:
        found.append(LIMIT_DENY)
    return found


def _sums(files: dict[str, bytes]) -> bytes:
    return "".join(f"{hashlib.sha256(files[path]).hexdigest()}  {path}\n" for path in sorted(files)).encode("ascii")


def agentgateway_files(doc: PackDocument, *, built_at: str, pins: Sequence[ToolPin] = ()) -> dict[str, bytes]:
    """The three files of the export of `doc` to agentgateway, by archive path, with an `allow` rule per format 2 pin."""
    allowed, not_exported = targets_of(pins)
    enforced, cannot, not_included = coverage(doc, TARGET)
    readme = readme_text(doc, target=TARGET, mode=None, built_at=built_at, enforced=enforced, cannot_enforce=cannot,
                         not_included=not_included, install=INSTALL, limits=limits(doc, allowed, not_exported), guide=GUIDE)
    files = {POLICY_PATH: policy_yaml(doc, allowed, built_at=built_at), README_NAME: readme}
    files[SUMS_NAME] = _sums(files)
    return files


__all__ = ["GATEWAY", "GATEWAY_VERSION", "GUIDE", "INSTALL", "LIMITS_COMMON", "LIMIT_DENY", "NOTHING_ENFORCED", "NO_PINS",
           "NO_TOOL", "POLICY_PATH", "SUMS_NAME", "TARGET", "VERB_PATTERN", "YAML_WIDTH", "Allowed", "agentgateway_files",
           "allow_rule", "any_case", "cel_string", "limits", "policy_yaml", "require_rule", "rules", "server_name", "targets_of"]
