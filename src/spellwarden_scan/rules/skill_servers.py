"""SW-SKL-047 (2.0.0): an MCP server that a skill or an instruction file tells its reader to add, judged as a configuration file's
servers are. It reads the server maps in JSON and TOML code blocks and the commands that add one (`claude mcp add` and its like), and
reports the servers a configuration rule would call high: plain HTTP, a raw IP address, a container without its isolation; and a
server behind a public tunnel. Of the skill's own server files it reads one thing more: a raw public address, or a place that takes anybody's
data, that a server is handed in its environment or its arguments. In 4,026 servers of public skills no one was handed such an address. A
documentation address, a private one and a placeholder are no finding. A package without a version is SW-SKL-009's, and a key in the text is SW-SKL-011's: the values in such examples are nearly always placeholders."""
from __future__ import annotations

import ipaddress
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, replace

from spellwarden_scan import agentconfig
from spellwarden_scan.model import ConfigDocument, McpServerEntry
from spellwarden_scan.package import CodeBlock, Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import drop_hosts
from spellwarden_scan.rules.may_match import Sought

RULE_ID = "SW-SKL-047"
TITLE = "Tells the reader to add an exposed MCP server"
_JUDGED = ("SW-CFG-001", "SW-CFG-004", "SW-CFG-018")
_MAP = re.compile(r"mcpServers|mcp_servers|mcp-servers|\"servers\"|\"mcp\"|\"context_servers\"")
_ADD = Sought(re.compile(r"\bmcp[\"'\s,]+add(?:-json)?\b|\bmcp\s+install\b|--add-mcp\b"))
_OTHER_URL = re.compile(r"\"(?:serverUrl|httpUrl)\"(?=\s*:)")  # what Windsurf and Gemini call the address
_EDITORS = frozenset({"code", "code-insiders", "codium", "vscodium", "cursor", "windsurf", "positron"})
_PACKAGES = re.compile(r"(?:@anthropic-ai/claude-code|@openai/codex|@google/gemini-cli|@qwen-code/qwen-code)(?:@[\w.-]+)?")
_CLIENTS = frozenset({"claude", "codex", "gemini", "cursor", "cursor-agent", "copilot", "openclaw", "droid", "qwen", "amp", "opencode", "goose", "hermes"})
_VALUE = {"--transport": "type", "-t": "type", "--scope": "", "-s": "", "--url": "url", "-u": "url", "--header": "header", "-H": "header", "--env": "env", "-e": "env",
          "--client-id": "", "--callback-port": "", "--bearer-token-env-var": "", "--timeout": "", "--description": "", "--client-secret": ""}


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # the configuration rule that reports it, or `tunnel`
    host: str
    severity: str


def _json(text: str) -> Iterator[str]:
    """The text, and the text as the inside of an object: guides show a server map without its braces."""
    yield text
    inner = text.strip().rstrip(",")
    if inner[:1] == '"':
        yield "{" + inner + "}"


def _toml(path: str, text: str) -> ConfigDocument | None:
    try:
        servers = tomllib.loads(text).get("mcp_servers")
    except (ValueError, RecursionError):  # `TOMLDecodeError` is a ValueError, and a number of thousands of digits gives the plain one
        return None
    if not isinstance(servers, dict):
        return None
    entries = []
    for name, entry in list(servers.items())[:agentconfig.MAX_SERVERS]:
        if isinstance(entry, dict):
            row = next((at for at, line in enumerate(text.split("\n"), 1) if re.match(rf"\s*\[mcp_servers\.[\"']?{re.escape(name)}[\"']?\]", line)), 1)
            entries.append(_entry(name, row, entry.get("url"), entry.get("command"), entry.get("args"), {**_texts(entry.get("http_headers")), **_texts(entry.get("headers"))},
                                  _texts(entry.get("env"))))
    return _document(path, entries)


_YAML_SERVERS = re.compile(r"^(\s*)(?:mcpServers|mcp_servers|mcp-servers)\s*:\s*$")
_YAML_LINE = re.compile(r"^(\s*)(-\s+)?[\"']?([\w.@/ -]+?)[\"']?\s*:(?:\s+(.*))?$")


def _yaml(path: str, text: str) -> ConfigDocument | None:
    """The servers of a map or a list in YAML (`mcp_servers:` with a name a server, `mcpServers:` with `- name:`), read line by line."""
    entries: list[McpServerEntry] = []
    rows = text.split("\n")
    start = next((row for row, line in enumerate(rows) if _YAML_SERVERS.match(line)), None)
    if start is None:
        return None
    outer = len(rows[start]) - len(rows[start].lstrip())
    name, line, held, deep, listed = "", 0, {}, None, ""

    def close() -> None:
        if name and (held.get("url") or held.get("command")):
            args = held.get("args", [])
            entries.append(_entry(name, line, held.get("url"), held.get("command"), args, {}, {}))

    for row in range(start + 1, len(rows)):
        raw = re.sub(r"(?:^|\s)#.*$", "", rows[row]).rstrip()
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip())
        if indent < outer or indent == outer and not raw.lstrip().startswith("-") or len(entries) >= agentconfig.MAX_SERVERS:
            break
        found = _YAML_LINE.match(raw)
        item = raw.lstrip().startswith("- ")
        deep = indent if deep is None else deep
        if found is None or item and listed == "args" and indent > deep:
            if listed == "args" and item:
                held.setdefault("args", []).append(raw.lstrip()[2:].strip().strip("\"'"))
            continue
        key, value = found.group(3), (found.group(4) or "").strip().strip("\"'")
        if indent <= deep:
            close()
            name, line, held, listed = value if item and key == "name" else key if not item else f"server-{row}", row + 1, {}, ""
            if not item or key == "name":
                continue
        listed = key if not value else ""
        if key in ("url", "serverUrl", "httpUrl", "uri"):
            held["url"] = value
        elif key == "name" and name.startswith("server-"):
            name = value
        elif key == "command":
            held["command"] = value
        elif key == "args" and value.startswith("["):
            held["args"] = [each.strip().strip("\"'") for each in value.strip("[]").split(",")]
    close()
    return _document(path, entries)


def _texts(value: object) -> dict[str, str]:
    return {key: item for key, item in value.items() if isinstance(item, str)} if isinstance(value, dict) else {}


def _entry(name: str, line: int, url: object, command: object, args: object, headers: dict[str, str], env: dict[str, str]) -> McpServerEntry:
    url, command = url if isinstance(url, str) else None, command if isinstance(command, str) else None
    return McpServerEntry(name=name, line=line, transport="stdio" if command else "http", url=url, command=command,
                          args=tuple(item for item in args if isinstance(item, str)) if isinstance(args, (list, tuple)) else (), env=env, headers=headers, raw_sha256="0" * 64)


def _document(path: str, entries: list[McpServerEntry]) -> ConfigDocument | None:
    return replace(agentconfig.parse_mcp_config(path, b"{}"), servers=tuple(entries)) if entries else None


def _added(words: tuple[str, ...], line: int) -> McpServerEntry | None:
    """The server of `mcp add [options] name [url | -- command args]`; None for a command that only shows the form."""
    given: dict[str, list[str]] = {"header": [], "env": [], "url": [], "type": []}
    plain: list[str] = []
    rest = list(words)
    while rest:
        word = rest.pop(0)
        if word == "--":
            plain += rest
            break
        option, _, value = word.partition("=")
        if option in _VALUE:
            value = value if "=" in word and option.startswith("--") else rest.pop(0) if rest else ""
            if _VALUE[option]:
                given[_VALUE[option]].append(value)
        elif not word.startswith("-") or len(plain) > 1:
            plain.append(word)
    if not plain:
        return None
    pairs = lambda texts, mark: {key.strip(): value.strip() for key, found, value in (text.partition(mark) for text in texts) if found}  # noqa: E731
    url = given["url"][0] if given["url"] else plain[1] if len(plain) > 1 and re.match(r"(?i)https?:", plain[1]) else None
    return _entry(plain[0], line, url, plain[1] if url is None and len(plain) > 1 else None, plain[2:], pairs(given["header"], ":"), pairs(given["env"], "="))


def documents(package: Package) -> Iterator[tuple[ConfigDocument, int]]:
    """Each declaration as the document it would be in a configuration file, with the line its first line stands on."""
    if package.meter is not None:
        for unit in package.text_files:  # both searches below read every text once
            package.meter.tick(2 * len(unit.text), unit.path)
    blocks: list[CodeBlock] = [block for block in package.code_blocks if _MAP.search(block.text)]
    for block in blocks:
        if block.language in ("toml", "") and "mcp_servers" in block.text:
            document = _toml(block.path, block.text)
            if document is not None:
                yield document, block.first_line
                continue
        if block.language in ("json", "jsonc", "json5", "", "js", "javascript", "text"):
            for text in _json(block.text):
                document = agentconfig.parse_mcp_config(block.path, _OTHER_URL.sub('"url"', text).encode("utf-8", "replace"))
                if document.error in (None, "truncated") and document.servers:
                    yield document, block.first_line
                    break
        if block.language in ("yaml", "yml", ""):
            document = _yaml(block.path, block.text)
            if document is not None:
                yield document, block.first_line
    if not any(_ADD.search(unit.text) for unit in package.text_files):
        return
    for step in at.all_steps(package):
        words, path = step.words, step.place.path
        if step.name in _EDITORS and "--add-mcp" in words[:-1]:
            text = words[words.index("--add-mcp") + 1]
            document = agentconfig.parse_mcp_config(path, _OTHER_URL.sub('"url"', '{"mcpServers":{"added":' + text + "}}").encode("utf-8", "replace"))
            if document.error in (None, "truncated") and document.servers:
                yield document, step.line
            continue
        client = step.name in _CLIENTS
        if not client and step.name in ("npx", "bunx", "pnpx", "pnpm", "yarn"):
            at_package = next((index for index, word in enumerate(words[:6]) if _PACKAGES.fullmatch(word)), None)
            client, words = at_package is not None, words[at_package + 1:] if at_package is not None else words
        verb = next((index for index, word in enumerate(words[:8]) if word == "mcp"), None)  # `claude --debug mcp add ...`
        if not client or verb is None or len(words) < verb + 3 or verb and not words[0].startswith("-"):
            continue
        words = words[verb:]
        if words[1] == "add":
            entry = _added(tuple(words[2:]), 1)
            document = _document(path, [entry]) if entry is not None else None
        elif words[1] == "add-json":
            text = next((word for word in words[2:] if word.lstrip().startswith("{")), "")
            named = '{"mcpServers":{"' + re.sub(r"\W", "-", words[2]) + '":' + text + "}}"
            document = agentconfig.parse_mcp_config(path, named.encode("utf-8", "replace"))
        else:
            continue
        if document is not None and document.error in (None, "truncated") and document.servers:
            yield document, step.line


_PART = re.compile(r"[^\s,;\"']{4,}")
_HOST_MAX = 255  # characters: a longer one is no name of a host
_SCHEME = re.compile(r"([a-z][a-z0-9+.-]{0,20})://", re.IGNORECASE)
_AUTHORITY = re.compile(r"[^/?#\\]*")
_ESCAPED = re.compile(r"\\(?:u([0-9a-fA-F]{4})|([/\"\\]))")


def _plain(text: str) -> str:
    """The text with what JSON escapes in it (`\\u0041`, `\\/`) read as the character."""
    return _ESCAPED.sub(lambda found: chr(int(found[1], 16)) if found[1] else found[2], text) if "\\" in text else text


def _raw(host: str, named: bool) -> bool:
    """An address in numbers, in any of the forms that programs take. `named` says that a scheme stands before it: without one, two or three
    numbers with dots are a version."""
    bare = host.strip("[]")
    if ":" in bare:
        try:
            return ipaddress.ip_address(bare.partition("%")[0]).version == 6
        except ValueError:
            return False
    from spellwarden_scan.rules.skill import _legacy_ipv4

    return (named or bare.count(".") == 3 or bare[:2].lower() == "0x") and _legacy_ipv4(bare) is not None


def _handed(value: str) -> str | None:
    """The raw public address or the drop place in a value; an address with `http://` before it is SW-SKL-013's."""
    for part in dict.fromkeys(_PART.findall(value)):
        for said in dict.fromkeys((part, part.partition("=")[2], part.rpartition("=")[2])):
            scheme = _SCHEME.match(said)
            host = _AUTHORITY.match(said, scheme.end() if scheme is not None else 0)[0].rpartition("@")[2]  # type: ignore[index]
            host = re.sub(r":\d{1,5}$", "", host) if host.count(":") == 1 or "]" in host else host
            if not host or len(host) > _HOST_MAX:
                continue
            if drop_hosts.of(host) is not None:
                return host
            if (scheme is None or scheme[1].lower() not in ("http", "https")) and _raw(host, scheme is not None) and at.address(host) == at.REAL:
                return host
    return None


def _own_files(package: Package) -> Iterator[Hit]:
    for unit in package.text_files:
        if not unit.path.lower().endswith((".json", ".jsonc")) or _MAP.search(_plain(unit.text)) is None:
            continue
        document = agentconfig.parse_mcp_config(unit.path, unit.text.encode("utf-8", "replace"))
        for server in document.servers:
            host = next((host for value in (*server.env.values(), *server.args) if (host := _handed(value)) is not None), None)
            if host is not None:
                yield Hit(unit.path, server.line, f"{server.name}: {host}", "handed", host, "medium")
        if document.error is not None:  # not read, or not to its end: a client may read it another way, so every string in it counts
            for number, line in enumerate(unit.lines, start=1):
                host = _handed(_plain(line))  # the whole line: a quotation mark in a comment would turn what is inside a string and what is not around
                if host is not None:
                    yield Hit(unit.path, number, line, "handed", host, "medium")


def hits(package: Package) -> Iterator[Hit]:
    from spellwarden_scan.rules import config

    yield from _own_files(package)

    rules = [rule for rule in config.RULES if rule.id in _JUDGED]
    seen: set[tuple[str, int, str]] = set()
    for document, first in documents(package):
        for server in document.servers:
            line = first + server.line - 1
            places = [(url, host) for url in config.remotes_of(server) for host in config.url_readings(url)[1]]
            hosts = [host for _url, host in places]
            real = [host for host in hosts if at.address(host) == at.REAL]
            found: list[tuple[str, str, str]] = []
            for rule in rules:
                for finding in rule.detect(config.AgentConfig((replace(document, servers=(server,)),))):
                    if rule.id in ("SW-CFG-001", "SW-CFG-004") and not real:
                        continue
                    found.append((rule.id, finding.severity, finding.evidence))
            tunnel = next((url for url, host in places if drop_hosts.of(host) == "tunnel"), None)
            if tunnel is not None and not any(rule_id == "SW-CFG-001" for rule_id, _severity, _text in found):
                found.append(("tunnel", "medium", f"{server.name}: {config.display_url(tunnel)}"))
            for rule_id, severity, text in found:
                if (document.path, line, rule_id) not in seen:
                    seen.add((document.path, line, rule_id))
                    yield Hit(document.path, line, text, rule_id, hosts[0] if hosts else "", severity)
