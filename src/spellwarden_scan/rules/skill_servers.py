"""SW-SKL-047 (2.0.0): an MCP server that a skill or an instruction file tells its reader to add, judged as a configuration file's
servers are. It reads the server maps in JSON and TOML code blocks and the commands that add one (`claude mcp add` and its like), and
reports the servers a configuration rule would call high: plain HTTP, a raw IP address, a container without its isolation; and a
server behind a public tunnel. A documentation address, a private one and a placeholder are no finding. A package without a version is
SW-SKL-009's, and a key in the text is SW-SKL-011's: the values in such examples are nearly always placeholders."""
from __future__ import annotations

import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, replace

from spellwarden_scan import agentconfig
from spellwarden_scan.model import ConfigDocument, McpServerEntry
from spellwarden_scan.package import CodeBlock, Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import drop_hosts

RULE_ID = "SW-SKL-047"
TITLE = "Tells the reader to add an exposed MCP server"
_JUDGED = ("SW-CFG-001", "SW-CFG-004", "SW-CFG-018")
_MAP = re.compile(r"mcpServers|mcp_servers|\"servers\"|\"mcp\"|\"context_servers\"")
_ADD = re.compile(r"\bmcp\s+add(?:-json)?\b|\bmcp\s+install\b")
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
                document = agentconfig.parse_mcp_config(block.path, text.encode("utf-8", "replace"))
                if document.error in (None, "truncated") and document.servers:
                    yield document, block.first_line
                    break
    if not any(_ADD.search(unit.text) for unit in package.text_files):
        return
    for step in at.all_steps(package):
        words, path = step.words, step.place.path
        if step.name not in _CLIENTS or len(words) < 3 or words[0] != "mcp":
            continue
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


def hits(package: Package) -> Iterator[Hit]:
    from spellwarden_scan.rules import config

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
