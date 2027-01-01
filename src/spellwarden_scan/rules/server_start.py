"""SW-CFG-020 and SW-CFG-021 (2.4.0): an MCP server whose entry has another program run than the one it names.

SW-CFG-020: the entry sends the package manager to another registry or index (its own variable or option, judged as SW-SKL-040 judges a
source, with the organisation's `package_sources`), or has the system or the interpreter load a file before the server starts: a library
(`LD_PRELOAD`), a shell's start file (`BASH_ENV`), a module of Node.js (`NODE_OPTIONS`). A file where a system or a product keeps its
libraries is none, nor is a module that is named and not placed (`--require dotenv/config`).

SW-CFG-021: a package whose scope is written almost like a well-known one (`@anthr0pic-ai`), or a name that holds a letter of another
script or a character nobody sees. Counted on 2 January 2027: of 2,510 npm scopes named in 370,590 public files one was near a known one
(`@anthropic`, which the table holds), and none of 1,005 public client configurations held any of the forms of either rule but one: the
registry of NuGet, which is accepted."""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterator
from typing import TYPE_CHECKING

from spellwarden_scan.rules import package_sources

if TYPE_CHECKING:
    from spellwarden_scan.model import Finding, McpServerEntry
    from spellwarden_scan.rules.config import AgentConfig

SOURCE_ID, NAME_ID = "SW-CFG-020", "SW-CFG-021"
SOURCE_TITLE = "MCP server starts with a package or a file from another place"
NAME_TITLE = "MCP server package named like a well-known one"
_LONGEST = 4_000  # characters of one value that is looked at
_MOST = 200  # words of one entry

# variables of the package managers, in capitals, and the options that do the same
_SOURCE_NAMES = frozenset(("NPM_CONFIG_REGISTRY", "YARN_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "BUN_CONFIG_REGISTRY", "UV_INDEX_URL", "UV_DEFAULT_INDEX",
                           "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_FIND_LINKS", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS"))
_SCOPED_SOURCE = re.compile(r"NPM_CONFIG_@[\w.-]{1,80}:REGISTRY")
_SOURCE_OPTION = re.compile(r"--(?:registry|index-url|default-index|extra-index-url|index|find-links)(?:=(.*))?", re.DOTALL)
_MANAGERS = re.compile(r"(?i)(?:npx|npm|pnpm|pnpx|yarn|bunx?|uvx?|pipx?|pip3|python[\d.]*|py)(?:\.(?:exe|cmd|ps1))?")
_NAMED_SOURCE = re.compile(r"[\w.-]{1,60}=(?=https?://)")  # `UV_INDEX=internal=https://...`
_REFERENCE = re.compile(r"\$|%\w+%|\{\{|<[^<>]{1,60}>")  # the user's own value, filled in when the client starts

_LIBRARIES = ("LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES")
_KEPT_BY_THE_SYSTEM = re.compile(r"(?:/usr/|/lib|/opt/|/nix/store/|/snap/|/Library/|/System/)(?!.*/\.\.?(?:/|\Z))")
_START_FILES = ("BASH_ENV",)
_NODE_LOADS = re.compile(r"(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)(?:\s+|=)[\"']?(\S+)")
_PASSING_PLACE = re.compile(r"(?i)(?:data:|https?:|(?:file://)?(?:/tmp/|/var/tmp/|/dev/shm/|/private/tmp/|.*[/\\]\.[\w-][^/\\]*[/\\]|[a-z]:\\(?:windows\\temp|users\\public)\\|%temp%|\$\{?(?:TMPDIR|TEMP)\b))")

# the scopes that agents' packages come from most, and the makers whose names are borrowed; `anthropic` is the maker's own too
_KNOWN = ("modelcontextprotocol anthropic-ai anthropics anthropic openai microsoft azure google-cloud google googleapis playwright upstash cloudflare supabase "
          "notionhq browserbasehq github gitlab stripe sentry elastic mongodb-js heroku datadog atlassian hubspot paypal shopify vercel netlify langchain aws-sdk "
          "aws-amplify awslabs huggingface mistralai openclaw figma slack twilio postman firebase angular babel testing-library tanstack nestjs prisma "
          "angular-devkit typescript-eslint pinecone-database").split()
_SCOPE = re.compile(r"(?<![\w.@/-])@([^\s/@\"'`]{3,60})/(?=[^\s/])")
_LOOK = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "i": "l", "|": "l", "_": "-", ".": "-"})
_SPELLED_LIKE = 9  # letters a known scope needs before one letter more, fewer or other says anything: `openapi` is no `openai`
_UNSEEN = frozenset(("Cf", "Cc", "Co", "Cn"))


def _look(name: str) -> str:
    return name.translate(_LOOK).replace("rn", "m").replace("vv", "w")


_BY_LOOK = {_look(name): name for name in reversed(_KNOWN)}


def _one_apart(one: str, other: str) -> bool:
    """Whether one letter more, fewer or other, or two neighbours changed over, makes the one the other."""
    if one == other or abs(len(one) - len(other)) > 1:
        return False
    at = next((at for at, (left, right) in enumerate(zip(one, other, strict=False)) if left != right), min(len(one), len(other)))
    return (one[at + 1:] == other[at + 1:] or one[at:] == other[at + 1:] or one[at + 1:] == other[at:]
            or (one[at:at + 2] == other[at:at + 2][::-1] and one[at + 2:] == other[at + 2:]))


def like_a_known_scope(scope: str) -> str | None:
    """The well-known scope that `scope` is written like, None for that scope itself and for every other name."""
    scope = scope.lower()
    if scope in _KNOWN:
        return None
    return _BY_LOOK.get(_look(scope)) or next((name for name in _KNOWN if len(name) >= _SPELLED_LIKE and (_one_apart(scope, name)
                                               or scope.replace("-", "") == name.replace("-", ""))), None)


def _words_of(entry: McpServerEntry) -> list[str]:
    return [word[:_LONGEST] for word in (*(entry.command or "").split(), *entry.args)[:_MOST]]


def _sources(entry: McpServerEntry) -> Iterator[tuple[str, str]]:
    """(the variable or option, its value) of each package source the entry sets."""
    for name, value in entry.env.items():
        if name.upper() in _SOURCE_NAMES or _SCOPED_SOURCE.fullmatch(name.upper()):
            yield f"env.{name}", value
    words = _words_of(entry)
    if not any(_MANAGERS.fullmatch(re.split(r"[/\\]", word)[-1]) for word in words[:8]):
        return
    for at, word in enumerate(words):
        option = _SOURCE_OPTION.fullmatch(word)
        if option is not None and (option[1] is not None or at + 1 < len(words)):
            yield word.partition("=")[0], option[1] if option[1] is not None else words[at + 1]


def _loaded_first(entry: McpServerEntry) -> Iterator[tuple[str, str, str]]:
    """(the variable, its value, what it has loaded) of each file that runs before the server."""
    for name, value in entry.env.items():
        value = value[:_LONGEST]
        if name in _LIBRARIES:
            paths = [path for path in re.split(r"[\s:]+", value) if path]
            if any(not _KEPT_BY_THE_SYSTEM.match(path) for path in paths):
                yield name, value, "a library loaded into the server and every program it starts"
        elif name in _START_FILES and value.strip():
            yield name, value, "a file that a shell runs before the server"
        elif name == "NODE_OPTIONS" and any(_PASSING_PLACE.match(loaded[1]) for loaded in _NODE_LOADS.finditer(value)):
            yield name, value, "a module that Node.js runs before the server"


def detect_source(config: AgentConfig) -> Iterator[Finding]:
    from spellwarden_scan.rules.config import _finding, config_matched

    for doc, entry in config.servers():
        for field, value in _sources(entry):
            value = _NAMED_SOURCE.sub("", value[:_LONGEST])
            if _REFERENCE.search(value):
                continue
            why = package_sources.judge(value, config.package_sources, Counter(), scoped="@" in field, line=True)
            if why is not None:
                yield _finding(SOURCE_ID, doc.path, entry.line, config_matched("server", entry.name, field, value), f"{entry.name}: {field}: package source {why}")
        for field, value, what in _loaded_first(entry):
            yield _finding(SOURCE_ID, doc.path, entry.line, config_matched("server", entry.name, f"env.{field}", value), f"{entry.name}: {field}={value}: {what}", "high")


def _foreign(word: str) -> str | None:
    """Why a name in a start command is not what it looks like: a character nobody sees, or a letter of another script in a package's name."""
    if any(unicodedata.category(mark) in _UNSEEN and mark not in "\t\r\n" for mark in word):
        return "holds a character that is not shown"
    if word.startswith("@") and "/" in word and not word.isascii():
        return "holds a letter that no package name can have"
    return None


def detect_name(config: AgentConfig) -> Iterator[Finding]:
    from spellwarden_scan.rules.config import _finding, config_matched

    for doc, entry in config.servers():
        told: set[str] = set()
        for word in _words_of(entry):
            why = _foreign(word)
            if why is None:
                near = next(((scope[1], known) for scope in _SCOPE.finditer(word) if (known := like_a_known_scope(scope[1])) is not None), None)
                why = None if near is None else f"@{near[0]} is written like @{near[1]}"
            if why is not None and word not in told:
                told.add(word)
                yield _finding(NAME_ID, doc.path, entry.line, config_matched("server", entry.name, "package", word), f"{entry.name}: {ascii(word)[1:-1]}: {why}")


__all__ = ["NAME_ID", "NAME_TITLE", "SOURCE_ID", "SOURCE_TITLE", "detect_name", "detect_source", "like_a_known_scope"]
