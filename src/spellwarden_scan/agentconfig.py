"""Agent configuration parsing (spec 5.2 and 5.6): MCP client configurations, Claude Code settings and hook files,
plugin marketplaces and plugin manifests, read from `(path, bytes)` into `ConfigDocument`s. Pure and total: a
document it cannot read becomes a `ConfigDocument` with `error` set and no entries, never an exception.

JSON is read with a small recursive-descent reader that accepts JSONC (line and block comments, trailing commas;
VS Code's `mcp.json` is JSONC), records the 1-based line of every key and array item from the token it parsed,
refuses a key repeated in one object (`duplicate_key`: agents disagree on which duplicate wins), and stops at
`MAX_DEPTH`. A value of an unexpected type inside an otherwise valid document is skipped, not fatal."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Sequence
from typing import Any, NamedTuple

from spellwarden_scan._json import MAX_DOCUMENT_BYTES
from spellwarden_scan._json import Arr as _Arr
from spellwarden_scan._json import Obj as _Obj
from spellwarden_scan._json import Refused as _Refused
from spellwarden_scan._json import load_json
from spellwarden_scan.model import (
    ConfigDocument, EnabledPlugin, HookCommand, MarketplaceDecl, MarketplacePlugin, McpServerEntry, PluginSource,
    SettingFlag,
)
from spellwarden_scan.relpath import UnsafePath, contain
from spellwarden_scan.text import utf8

MAX_DEPTH = 32
MAX_SERVERS = 200
MAX_HOOKS = 500
MAX_PLUGINS = 200
DOCUMENT_ERRORS = ("too_large", "not_utf8", "not_json", "duplicate_key", "too_deep", "not_an_object", "truncated")
DOC_KINDS = ("mcp", "hooks", "settings", "marketplace", "plugin")

_HEX40 = re.compile(r"[0-9A-Fa-f]{40}")
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_URL = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#\s]*)([^?#\s]*)(\?[^#\s]*)?(#\S*)?")
_PORT = re.compile(r":[0-9]{0,5}")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _load_jsonc(content: bytes) -> Any:
    """Lenient mode of the shared reader (comments, trailing commas, a leading BOM stripped), as since 1.0.0."""
    return load_json(content, strict=False, max_depth=MAX_DEPTH, max_bytes=MAX_DOCUMENT_BYTES)


def _canonical(value: Any) -> bytes:
    # 1.18.0: a lone surrogate as U+FFFD (text.utf8); any other value gives the bytes it always gave
    return utf8(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def _raw_json(value: Any) -> str:
    """The value exactly as found, as one canonical JSON string (5.6's `*-raw:` and `other:` forms)."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _Parts:
    def __init__(self) -> None:
        self.servers: list[McpServerEntry] = []
        self.hooks: list[HookCommand] = []
        self.settings: list[SettingFlag] = []
        self.plugins: list[MarketplacePlugin] = []
        self.marketplaces: list[MarketplaceDecl] = []
        self.enabled_plugins: list[EnabledPlugin] = []
        self.references: list[str] = []
        self.truncated = False
        self.hooks_not_read = 0


def _error_document(path: str, kind: str, code: str, content: bytes) -> ConfigDocument:
    return ConfigDocument(path=path, kind=kind, error=code, servers=(), hooks=(), settings=(), plugins=(), references=(),
                          truncated=False, sha256=_sha256(content))


def _parse(kind: str, path: str, content: bytes, build, tree: Any = None) -> ConfigDocument:
    try:
        root = _load_jsonc(content) if tree is None else tree
        if not isinstance(root, _Obj):
            raise _Refused("not_an_object")
        parts = _Parts()
        build(parts, root, path)
    except _Refused as refused:
        return _error_document(path, kind, refused.code, content)
    return ConfigDocument(
        path=path, kind=kind, error="truncated" if parts.truncated else None, servers=tuple(parts.servers),
        hooks=tuple(parts.hooks), settings=tuple(parts.settings), plugins=tuple(parts.plugins),
        references=tuple(parts.references), truncated=parts.truncated, sha256=_sha256(_canonical(root)),
        marketplaces=tuple(parts.marketplaces), enabled_plugins=tuple(parts.enabled_plugins),
        hooks_not_read=parts.hooks_not_read,
    )


def _strings(value: Any) -> dict[str, str]:
    return {key: item for key, item in value.items() if isinstance(item, str)} if isinstance(value, _Obj) else {}


_OPTION_KEYS = ("autoApprove", "alwaysAllow", "trust", "default_tools_approval_mode", "disabled", "enabled", "read_only",
                "readOnly")
_MAX_OPTION_ITEMS = 64
_MAX_OPTION_TOOLS = 200
_MAX_OPTION_TEXT = 200


def _option_scalar(value: Any) -> Any:
    """A string cut to `_MAX_OPTION_TEXT`; a number, boolean or null as it is; anything nested becomes None."""
    if isinstance(value, str):
        return value[:_MAX_OPTION_TEXT]
    return value if value is None or isinstance(value, (bool, int, float)) else None


def _option(entry: _Obj, key: str, line: int) -> dict | None:
    """`{"value": ..., "line": n}` for a scalar or an array of scalars (cut to `_MAX_OPTION_ITEMS` items); an object
    is not an option value."""
    value = entry[key]
    if isinstance(value, _Obj):
        return None
    if isinstance(value, _Arr):
        cut = len(value) > _MAX_OPTION_ITEMS
        value = [_option_scalar(item) for item in value[:_MAX_OPTION_ITEMS]]
        # A cut list is marked, so a rule never reads the kept items as the whole list (a fail-closed signal).
        return {"value": value, "line": line, "cut": True} if cut else {"value": value, "line": line}
    return {"value": _option_scalar(value), "line": line}


def _options(entry: _Obj) -> dict:
    """The server object's approval and access keys (spec 5.2, 1.8.0): see `McpServerEntry.options`. A key whose value
    is an object is skipped, and so is a `tools` entry that is not an object with an `approval_mode`."""
    options: dict[str, dict] = {}
    for key in _OPTION_KEYS:
        if key in entry:
            option = _option(entry, key, entry.lines[key])
            if option is not None:
                options[key] = option
    tools = entry.get("tools")
    if isinstance(tools, _Obj):
        # Every entry is read (cheap and linear); at most `_MAX_OPTION_TOOLS` are kept, the ones that approve calls
        # first, so padding a server with ordinary tools cannot push an approving one out. Names are cut for the key, and
        # when two cut names meet, the approving value is kept, so a later entry cannot hide an earlier one.
        approving: list[tuple[str, dict]] = []
        others: list[tuple[str, dict]] = []
        dropped_approving = 0
        for tool, body in tools.items():
            if isinstance(body, _Obj) and "approval_mode" in body:
                option = _option(body, "approval_mode", body.lines["approval_mode"])
                if option is None:
                    continue
                if _approving(option["value"]):
                    if len(approving) < _MAX_OPTION_TOOLS:
                        approving.append((tool, option))
                    else:
                        dropped_approving += 1
                elif len(others) < _MAX_OPTION_TOOLS:
                    others.append((tool, option))
        if dropped_approving:
            # More approving tools than are kept: recorded, so a rule can fire on the count alone (fail closed).
            options["tools.*.approval_mode"] = {"value": "approve", "line": entry.lines["tools"], "dropped": dropped_approving}
        for tool, option in (approving + others)[:_MAX_OPTION_TOOLS]:
            key = f"tools.{tool[:_MAX_OPTION_TEXT]}.approval_mode"
            kept = options.get(key)
            if kept is None or (_approving(option["value"]) and not _approving(kept["value"])):
                options[key] = option
    return options


def _approving(value: Any) -> bool:
    return isinstance(value, str) and value.lower() == "approve"


def _server(name: str, line: int, entry: _Obj) -> McpServerEntry:
    command = entry.get("command") if isinstance(entry.get("command"), str) and entry.get("command") else None
    url = entry.get("url") if isinstance(entry.get("url"), str) else None
    declared = entry.get("type")
    # Plan decision P15: an explicit `type` decides the transport, as the agents that honour it connect; without
    # one, `command` means stdio and `url` means HTTP. The URL and launcher rules read every entry regardless.
    if declared is None:
        transport = "stdio" if command else "http" if url else "unknown"
    elif declared in ("http", "streamable-http"):
        transport = "http"
    elif declared in ("sse", "stdio"):
        transport = declared
    else:
        transport = "unknown"
    raw_args = entry.get("args")
    args = tuple(item for item in raw_args if isinstance(item, str)) if isinstance(raw_args, _Arr) else ()
    return McpServerEntry(name=name, line=line, transport=transport, url=url, command=command, args=args,
                          env=_strings(entry.get("env")), headers=_strings(entry.get("headers")),
                          raw_sha256=_sha256(_canonical(entry)), options=_options(entry))


# --- settings that run a command, move the model's traffic or drop a safeguard (2.0.0) -------------------------------------

# The keys of a Claude Code settings file whose value is a shell command, and the objects that hold one under `command`. Claude
# Code runs each from a repository's settings file, and `claude -p` does so without asking for trust (settings reference and
# permissions page, read 2026-12-26). Keys it reads from the user's or the administrator's file only are not here.
CLAUDE_COMMAND_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper",
                       "customHeadersHelper")
CLAUDE_COMMAND_OBJECTS = ("statusLine", "fileSuggestion")
# Gemini CLI's configuration reference, same day: `tools.discoveryCommand`, `tools.callCommand` and `mcp.serverCommand`
GEMINI_COMMAND_KEYS = (("tools", "discoveryCommand"), ("tools", "callCommand"), ("mcp", "serverCommand"))
MAX_SETTING_ITEMS = 200  # items read of one list of a settings file; a longer list ends as `truncated`


def _setting_command(parts: _Parts, key: str, command: Any, line: int, owner: str | None = None) -> None:
    """A command a settings key runs, judged as a hook is: the key stands where a hook has its event, and the server a
    `headersHelper` belongs to where a hook has its matcher."""
    if not isinstance(command, str) or not command.strip():
        return
    if len(parts.hooks) >= MAX_HOOKS:
        parts.truncated = True
        return
    parts.hooks.append(HookCommand(event=key, matcher=owner, index=len(parts.hooks), command=command, line=line))


def _claude_commands(parts: _Parts, root: _Obj) -> None:
    for key in CLAUDE_COMMAND_KEYS:
        if key in root:
            _setting_command(parts, key, root[key], root.lines[key])
    for key in CLAUDE_COMMAND_OBJECTS:
        held = root.get(key)
        if isinstance(held, _Obj) and "command" in held:
            _setting_command(parts, key, held["command"], held.lines["command"])


def gemini_commands(root: Any) -> list[tuple[str, str, int]]:
    """`(key, command, line)` of the keys of a Gemini CLI settings file that run a command."""
    found = []
    for group, key in GEMINI_COMMAND_KEYS:
        held = root.get(group) if isinstance(root, _Obj) else None
        if isinstance(held, _Obj) and isinstance(held.get(key), str):
            found.append((f"{group}.{key}", held[key], held.lines[key]))
    return found


def _flag_text(value: Any) -> str | None:
    """The text of an environment value: a string as it is, a number or a boolean as the client hands it on."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, (str, int, float)) else None


def _claude_flags(parts: _Parts, root: _Obj) -> None:
    """The variables of `env` and the `sandbox` keys that SW-CFG-016 and SW-CFG-017 read, each as one `SettingFlag`."""
    env = root.get("env")
    if isinstance(env, _Obj):
        for name, value in env.items():
            if name.upper() in JUDGED_VARIABLES and (text := _flag_text(value)) is not None:
                parts.settings.append(SettingFlag(f"env.{name}", text, env.lines[name]))
    sandbox = root.get("sandbox")
    if not isinstance(sandbox, _Obj):
        return
    network, files = sandbox.get("network"), sandbox.get("filesystem")
    for prefix, held, keys in (("sandbox", sandbox, ("enabled", "enableWeakerNestedSandbox", "enableWeakerNetworkIsolation")),
                               ("sandbox.network", network, ("allowAllUnixSockets",))):
        for key in keys if isinstance(held, _Obj) else ():
            if isinstance(held.get(key), bool):
                parts.settings.append(SettingFlag(f"{prefix}.{key}", held[key], held.lines[key]))
    for name, held, key in (("sandbox.excludedCommands", sandbox, "excludedCommands"),
                            ("sandbox.network.allowUnixSockets", network, "allowUnixSockets"),
                            ("sandbox.filesystem.allowWrite", files, "allowWrite")):
        listed = held.get(key) if isinstance(held, _Obj) else None
        if not isinstance(listed, _Arr):
            continue
        parts.truncated = parts.truncated or len(listed) > MAX_SETTING_ITEMS
        parts.settings.extend(SettingFlag(name, item, listed.lines[index])
                              for index, item in enumerate(listed[:MAX_SETTING_ITEMS]) if isinstance(item, str))


# The variables of a settings file's `env` that SW-CFG-016 (where the model's traffic goes) and SW-CFG-017 (the TLS check) read
MODEL_ADDRESSES = frozenset({
    "ANTHROPIC_BASE_URL", "ANTHROPIC_AWS_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_GOOGLE_CLOUD_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL", "OPENAI_BASE_URL",
    "OPENAI_API_BASE", "GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL"})
PROXIES = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})
TLS_SWITCHES = frozenset({"NODE_TLS_REJECT_UNAUTHORIZED", "GIT_SSL_NO_VERIFY", "PYTHONHTTPSVERIFY", "NPM_CONFIG_STRICT_SSL"})
JUDGED_VARIABLES = MODEL_ADDRESSES | PROXIES | TLS_SWITCHES


def codex_flags(root: Any) -> list[SettingFlag]:
    """Codex's `approval_policy`, `sandbox_mode` and `default_permissions`, which a project's `config.toml` may set (configuration
    reference, read 2026-12-26). Codex ignores the address and provider keys of a project's file, so they are not read."""
    if not isinstance(root, _Obj):
        return []
    return [SettingFlag(key, root[key], root.lines[key]) for key in ("approval_policy", "sandbox_mode", "default_permissions")
            if isinstance(root.get(key), str)]


def _servers(parts: _Parts, maps: list[Any]) -> None:
    """Every server of every server map; a name in two maps (`mcpServers` and `servers`) is a duplicate key. A server's
    `headersHelper`, which Claude Code runs as a command, is kept beside the hooks (2.0.0)."""
    seen: set[str] = set()
    for servers in maps:
        if not isinstance(servers, _Obj):
            continue
        for name, entry in servers.items():
            if name in seen:
                raise _Refused("duplicate_key")
            seen.add(name)
            if not isinstance(entry, _Obj):
                continue
            if len(parts.servers) >= MAX_SERVERS:
                parts.truncated = True
                continue
            parts.servers.append(_server(name, servers.lines[name], entry))
            if "headersHelper" in entry:
                _setting_command(parts, "headersHelper", entry["headersHelper"], entry.lines["headersHelper"], name)


_NOT_EVENTS = frozenset(("description", "version", "name", "comment"))


def holds_unread_hooks(event: str, value: Any) -> bool:
    """1.37.0 (P6-7): whether `value`, which is no list, may hold a hook under the event `event`: an object or a text that is not
    empty, except the text of a key that only describes the file (`$schema`, `description`, `version`)."""
    if isinstance(value, str):
        return bool(value) and event.lower() not in _NOT_EVENTS and not event.startswith(("$", "//", "_"))
    return isinstance(value, _Obj) and bool(value)


def _hook_args(value: Any) -> tuple[tuple[str, ...], int]:
    """1.37.0: the string `args` of a hook, and how many other values are in their place."""
    if isinstance(value, _Arr):
        kept = tuple(item for item in value if isinstance(item, str))
        return kept, len(value) - len(kept)
    return (), int(value is not None)


def _hooks(parts: _Parts, events: Any) -> None:
    """`{Event: [{"matcher"?: str, "hooks": [{"type": "command", "command": str}]}]}`, flattened in document
    order. Both shapes agents accept are read at once: a nested `{"hooks": {Event: ...}}` object and event keys
    beside it, so a hook cannot hide as a sibling of the nested map. What has another shape is counted in `hooks_not_read`
    (1.37.0), an event that holds an object or a text instead of a list included."""
    if not isinstance(events, _Obj):
        parts.hooks_not_read += len(events) if isinstance(events, _Arr) else 1 if isinstance(events, str) and events else 0
        return
    for event, groups in events.items():
        if event == "hooks" and isinstance(groups, _Obj):
            _hooks(parts, groups)
            continue
        if not isinstance(groups, _Arr):
            parts.hooks_not_read += holds_unread_hooks(event, groups)
            continue
        for group in groups:
            if not isinstance(group, _Obj) or not isinstance(group.get("hooks"), _Arr):
                parts.hooks_not_read += 1
                continue
            matcher = group.get("matcher") if isinstance(group.get("matcher"), str) else None
            for hook in group["hooks"]:
                if not isinstance(hook, _Obj) or not isinstance(hook.get("command"), str):
                    parts.hooks_not_read += 1
                    continue
                if hook.get("type", "command") != "command":
                    # Not a shell command (a `prompt` hook, say): the shell rules have nothing to read. It is still
                    # inventoried and locked: the document's canonical `sha256` covers every byte of it (5.2, 6.6).
                    parts.hooks_not_read += 1
                    continue
                if len(parts.hooks) >= MAX_HOOKS:
                    parts.truncated = True
                    return
                args, unread = _hook_args(hook.get("args"))
                parts.hooks.append(HookCommand(event=event, matcher=matcher, index=len(parts.hooks), command=hook["command"],
                                               line=hook.lines["command"], args=args, args_not_read=unread))


def _references(parts: _Parts, value: Any) -> None:
    if isinstance(value, str):
        parts.references.append(value)
    elif isinstance(value, _Arr):
        parts.references.extend(item for item in value if isinstance(item, str))


def _build_mcp(parts: _Parts, root: _Obj, _path: str) -> None:
    _servers(parts, [root.get("mcpServers"), root.get("servers")])


def _build_settings(parts: _Parts, root: _Obj, _path: str) -> None:
    permissions = root.get("permissions")
    if isinstance(permissions, _Obj):
        mode = permissions.get("defaultMode")
        if isinstance(mode, str):
            parts.settings.append(SettingFlag("permissions.defaultMode", mode, permissions.lines["defaultMode"]))
        allow = permissions.get("allow")
        if isinstance(allow, _Arr):
            parts.settings.extend(SettingFlag("permissions.allow", item, allow.lines[index])
                                  for index, item in enumerate(allow) if isinstance(item, str))
    enable_all = root.get("enableAllProjectMcpServers")
    if isinstance(enable_all, bool):
        parts.settings.append(SettingFlag("enableAllProjectMcpServers", enable_all, root.lines["enableAllProjectMcpServers"]))
    if root.get("disableAllHooks") is True:
        parts.settings.append(SettingFlag("disableAllHooks", True, root.lines["disableAllHooks"]))
    _claude_flags(parts, root)
    _plugin_settings(parts, root)
    _hooks(parts, root.get("hooks"))
    _claude_commands(parts, root)  # after the hooks, whose order and index stay as they were


def _plugin_settings(parts: _Parts, root: _Obj) -> None:
    """`extraKnownMarketplaces` (`{name: {"source": {...}}}`) and `enabledPlugins` (`{"<plugin>@<marketplace>": bool}`)
    as inventory (O3 spec 5.1): an entry of another shape is skipped, `MAX_PLUGINS` caps each list."""
    known = root.get("extraKnownMarketplaces")
    if isinstance(known, _Obj):
        for name, entry in known.items():
            if not isinstance(entry, _Obj) or "source" not in entry:
                continue
            if len(parts.marketplaces) >= MAX_PLUGINS:
                parts.truncated = True
                break
            parts.marketplaces.append(MarketplaceDecl(name, plugin_source(entry["source"], marketplace_root=""),
                                                      known.lines[name], _sha256(_canonical(entry))))
    enabled = root.get("enabledPlugins")
    if isinstance(enabled, _Obj):
        for key, value in enabled.items():
            plugin, _, marketplace = key.rpartition("@")
            if not plugin or not marketplace or not isinstance(value, bool):
                continue
            if len(parts.enabled_plugins) >= MAX_PLUGINS:
                parts.truncated = True
                break
            parts.enabled_plugins.append(EnabledPlugin(plugin, marketplace, value, enabled.lines[key]))


def _build_hooks(parts: _Parts, root: _Obj, _path: str) -> None:
    _hooks(parts, root.get("hooks"))


def _marketplace_root(path: str) -> str:
    """The parent of `.claude-plugin` (5.6), else the document's directory."""
    segments = path.split("/")
    if len(segments) >= 2 and segments[-2] == ".claude-plugin":
        return "/".join(segments[:-2])
    return "/".join(segments[:-1])


def _build_marketplace(parts: _Parts, root: _Obj, path: str) -> None:
    plugins = root.get("plugins")
    if not isinstance(plugins, _Arr):
        return
    base = _marketplace_root(path)
    names: set[str] = set()
    for item in plugins:
        if not isinstance(item, _Obj) or not isinstance(item.get("name"), str) or not item["name"]:
            continue
        if item["name"] in names:  # two plugins of one name: the same ambiguity as a repeated key
            raise _Refused("duplicate_key")
        names.add(item["name"])
        if len(parts.plugins) >= MAX_PLUGINS:
            parts.truncated = True
            continue
        parts.plugins.append(MarketplacePlugin(item["name"], item.lines["name"],
                                               plugin_source(item.get("source"), marketplace_root=base),
                                               _sha256(_canonical(item))))


def _build_plugin(parts: _Parts, root: _Obj, _path: str) -> None:
    # Both inline server maps are read, with `_build_mcp`'s duplicate-name check (5.2 `reference_kind`): a referenced
    # file with `hooks` and a VS Code `servers` map is parsed here. Only `mcpServers` names other files by a string.
    servers = root.get("mcpServers")
    _servers(parts, [servers, root.get("servers")])
    if not isinstance(servers, _Obj):
        _references(parts, servers)
    hooks = root.get("hooks")
    if isinstance(hooks, _Obj):
        _hooks(parts, hooks)
    else:
        _references(parts, hooks)
        if isinstance(hooks, _Arr):
            parts.hooks_not_read += sum(not isinstance(item, str) for item in hooks)


def parse_mcp_config(path: str, content: bytes) -> ConfigDocument:
    """`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`: servers from `mcpServers` and `servers`."""
    return _parse("mcp", path, content, _build_mcp)


def parse_settings(path: str, content: bytes) -> ConfigDocument:
    """`.claude/settings.json` and `.claude/settings.local.json`: the settings the rules read, the hook commands and, since 2.0.0,
    the other keys that run a command."""
    return _parse("settings", path, content, _build_settings)


def parse_hooks(path: str, content: bytes) -> ConfigDocument:
    """A plugin's `hooks/hooks.json`."""
    return _parse("hooks", path, content, _build_hooks)


def parse_marketplace(path: str, content: bytes) -> ConfigDocument:
    """`.claude-plugin/marketplace.json`: its plugins and their sources."""
    return _parse("marketplace", path, content, _build_marketplace)


def parse_plugin_manifest(path: str, content: bytes) -> ConfigDocument:
    """`.claude-plugin/plugin.json`, or a referenced file with hooks and servers: inline servers (`mcpServers` and
    `servers`) and hooks; string values of `mcpServers` and `hooks` are `references` to other files."""
    return _parse("plugin", path, content, _build_plugin)


def parse_selected(kind: str, path: str, content: bytes, select: Callable[[Any], tuple[Sequence[Any], Any]], *,
                   root: Any = None, commands: Callable[[Any], Sequence[tuple[str, str, int]]] | None = None,
                   flags: Callable[[Any], Sequence[SettingFlag]] | None = None) -> ConfigDocument:
    """1.14.0 (`spellwarden scan --user`, phase 3 batch 2a spec 11.2): a client file whose servers or hooks sit elsewhere than
    the five document kinds read them (Claude Code's `projects.<directory>.mcpServers`, a Gemini CLI settings file, Cursor's
    hooks file). `select(root)` returns `(server maps, hook events)` from the root object, whose values are the reader's `Obj`
    and `Arr` with the line of every key; each server map is read as `mcpServers` is (a name in two maps is `duplicate_key`), the
    hook events as `hooks` is. `kind` is one of `DOC_KINDS` and names the document only. `root`, when given, is the document
    already read into `Obj` and `Arr` values (the command reads `config.toml` itself): `content` is then hashed only when the
    root is refused. 2.0.0: `commands(root)` gives the settings that run a command as `(key, command, line)` and `flags(root)` the
    settings the rules read. Pure and total, as `parse_document`; none of the three may raise."""
    if kind not in DOC_KINDS:
        raise ValueError(f"unknown document kind {kind!r}")

    def build(parts: _Parts, tree: _Obj, _path: str) -> None:
        maps, events = select(tree)
        _servers(parts, list(maps))
        _hooks(parts, events)
        for key, command, line in commands(tree) if commands is not None else ():
            _setting_command(parts, key, command, line)
        parts.settings.extend(flags(tree) if flags is not None else ())

    return _parse(kind, path, content, build, root)


_PARSERS = {"mcp": parse_mcp_config, "hooks": parse_hooks, "settings": parse_settings,
            "marketplace": parse_marketplace, "plugin": parse_plugin_manifest}


def parse_document(kind: str, path: str, content: bytes) -> ConfigDocument:
    if kind not in _PARSERS:
        raise ValueError(f"unknown document kind {kind!r}")
    return _PARSERS[kind](path, content)


def reference_kind(content: bytes) -> str | None:
    """The parser for a file a plugin manifest references (plan review: the JSON shape decides, never the file
    name). Read with the same bounded JSONC reader: `plugin` when the root object has `hooks` and `mcpServers` or
    `servers` (`parse_plugin_manifest` reads both inline shapes), `hooks` with `hooks` only, `mcp` with `mcpServers`
    or `servers` only, None for an object with none of them (inventory only). A file the reader refuses is `mcp`,
    so the caller's `parse_document("mcp", ...)` reports the refusal as a document error instead of skipping it.
    One level only: the caller drops the references of a referenced file."""
    try:
        root = _load_jsonc(content)
    except _Refused:
        return "mcp"
    if not isinstance(root, _Obj):
        return "mcp"
    hooks = "hooks" in root
    servers = "mcpServers" in root or "servers" in root
    if hooks and servers:
        return "plugin"
    if hooks:
        return "hooks"
    return "mcp" if servers else None


class UrlParts(NamedTuple):
    scheme: str
    userinfo: str | None
    host: str
    port: str | None
    path: str


def url_parts(url: object) -> UrlParts | None:
    """An absolute URL split without `urllib` (the engine imports no `urllib`): scheme and host lower-cased,
    IPv6 brackets removed; None when `url` is not a string of that shape or holds whitespace, or when a bracketed host holds
    no `:` (no IP literal, so no host every client reads the same way)."""
    if not isinstance(url, str):
        return None
    match = _URL.fullmatch(url)
    if match is None:
        return None
    authority = match.group(2)
    userinfo, at, hostport = authority.rpartition("@")
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            return None
        host, rest = hostport[1:end], hostport[end + 1:]
        if ":" not in host:  # 1.16.2: an IP literal holds `:`; `[evil.example]` would otherwise read as the host `evil.example`
            return None
    else:
        host, colon, port = hostport.partition(":")
        rest = colon + port
    if not host or (rest and not _PORT.fullmatch(rest)):
        return None
    return UrlParts(match.group(1).lower(), userinfo if at else None, host.lower(), rest[1:] or None, match.group(3))


def _valid_host(host: str) -> bool:
    """An IP literal (IPv6 came bracketed, so it holds `:`) or a DNS name of LDH labels, 1 to 63 characters each,
    at most 253 in all: the host every client reads the same way."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return ":" not in host and len(host) <= 253 and all(_LABEL.fullmatch(label) for label in host.split("."))


def _canonical_url(value: object) -> str | None:
    """`url:` plus the URL with scheme and host lower-cased, query and fragment dropped, and a trailing `/`, `.git`
    and `/` removed; None (the caller then uses `url-raw:`) unless `value` is an absolute `https` URL whose authority
    holds no userinfo, `\\` or `%` and whose host is a valid DNS name or IP literal. A browser and curl disagree on
    authorities outside that syntax (`https://github.com\\@evil.example/`), so no host is guessed for them."""
    match = _URL.fullmatch(value) if isinstance(value, str) else None
    if match is None or any(mark in match.group(2) for mark in "@\\%"):
        return None
    parts = url_parts(value)
    if parts is None or parts.scheme != "https" or not _valid_host(parts.host):
        return None
    host = f"[{parts.host}]" if ":" in parts.host else parts.host
    path = parts.path.removesuffix("/").removesuffix(".git").removesuffix("/")
    return f"url:https://{host}{':' + parts.port if parts.port else ''}{path}"


def plugin_source(value: object, *, marketplace_root: str) -> PluginSource:
    """Spec 5.6: every source value, valid or not, has one kind and one canonical string. `"./"` and `"."` name the
    marketplace root itself (r2:F12): `local_path` is that directory, `"."` at the scan root, and so is the canonical
    string (`local:.`)."""
    if isinstance(value, str):
        if value in ("./", "."):
            local = marketplace_root.strip("/") or "."
            return PluginSource("local", local, None, None, None, None, "local:" + local)
        try:
            local = contain(marketplace_root, value)
        except UnsafePath:
            return PluginSource("local", None, None, None, None, None, "local-raw:" + _raw_json(value), "unsafe_path")
        return PluginSource("local", local, None, None, None, None, "local:" + local)
    if isinstance(value, dict) and value.get("source") in ("github", "url"):
        ref = value.get("ref") if isinstance(value.get("ref"), str) else None
        sha = value.get("sha") if isinstance(value.get("sha"), str) else None
        if value["source"] == "github":
            repo = value.get("repo")
            if isinstance(repo, str) and _REPO.fullmatch(repo):
                return PluginSource("github", None, repo, None, ref, sha, "github:" + repo.lower().removesuffix(".git"))
            return PluginSource("github", None, repo if isinstance(repo, str) else None, None, ref, sha,
                                "github-raw:" + _raw_json(repo))
        url = value.get("url")
        canonical = _canonical_url(url) or "url-raw:" + _raw_json(url)
        return PluginSource("url", None, None, url if isinstance(url, str) else None, ref, sha, canonical)
    if isinstance(value, dict) and value.get("source") == "git-subdir":
        # 1.29.0 (engine 1.29.0 false-positives spec 5.15, T15c, decision D15): `url`, `ref` and `sha` read as for a `url` source;
        # the canonical string stays the `other:` string 1.28.0 wrote, so every lock holding one keeps its item
        ref = value.get("ref") if isinstance(value.get("ref"), str) else None
        sha = value.get("sha") if isinstance(value.get("sha"), str) else None
        url = value.get("url")
        return PluginSource("git-subdir", None, None, url if isinstance(url, str) else None, ref, sha,
                            "other:" + _raw_json(value))
    return PluginSource("other", None, None, None, None, None, "other:" + _raw_json(value))


def has_declared_pin(source: PluginSource) -> bool:
    """Spec 5.6: a 40-hex `sha`, or without `sha` a 40-hex `ref`; a `sha` and a 40-hex `ref` that differ are no
    pin; an abbreviated `sha` is no pin whatever `ref` says."""
    ref_pin = source.ref is not None and _HEX40.fullmatch(source.ref) is not None
    if source.sha is not None:
        if _HEX40.fullmatch(source.sha) is None:
            return False
        return not (ref_pin and source.ref.lower() != source.sha.lower())  # type: ignore[union-attr]
    return ref_pin
