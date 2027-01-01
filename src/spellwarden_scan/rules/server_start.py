"""SW-CFG-020 to SW-CFG-022 (2.4.0): an MCP server whose entry has another program run than the one it names, or holds text nobody sees.

SW-CFG-020: the entry sends the package manager to another registry, index or settings file, or has the system or the interpreter load a
file before the server starts: a library (`LD_PRELOAD`), a shell's start file (`BASH_ENV`), a module of Node.js (`NODE_OPTIONS`). Sources are
read and judged as SW-SKL-040 does in a skill, with the organisation's `package_sources`. A file where the system or a product keeps its
libraries is none, nor is a library or a module that is named and not placed (`libjemalloc.so.2`, `--require dotenv/config`),
nor a module in another hidden folder: one public configuration in 1,005 loads `tsx` from `~/.agents`.

SW-CFG-021: a package whose scope is written almost like a well-known one (`@anthr0pic-ai`), or a name that holds a letter of another
script or a character nobody sees.

SW-CFG-022: a character nobody sees anywhere else in the entry, judged as SW-SKL-002 does in a skill, and the soft hyphen, which no value of
a configuration needs. A few characters that copied text brings along are medium.

Counted on 2 January 2027: of 2,510 npm scopes named in 370,590 public files one was near a known one (`@anthropic`, which the table
holds)."""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterator
from typing import TYPE_CHECKING

from spellwarden_scan.rules import hook_texts, package_sources
from spellwarden_scan.rules.maker_names import SCOPE, like_a_known_scope

if TYPE_CHECKING:
    from spellwarden_scan.model import Finding, McpServerEntry
    from spellwarden_scan.rules.config import AgentConfig

SOURCE_ID, NAME_ID, HIDDEN_ID = "SW-CFG-020", "SW-CFG-021", "SW-CFG-022"
SOURCE_TITLE = "MCP server starts with a package or a file from another place"
NAME_TITLE = "MCP server package named like a well-known one"
HIDDEN_TITLE = "Hidden characters in the entry of an MCP server"

# --- where packages come from -----------------------------------------------------------------------------------------------------
_OFFICIAL = "registry.npmjs.org"  # stands for a host that the user fills in
_REFERENCE = re.compile(r"\$\{(?:(?:input|config):(?P<asked>[\w.-]{1,80})|(?:env:)?(?P<braced>[\w.]{1,80})(?::?-(?P<default>[^{}$`]*))?)\}"
                        r"|\$(?P<plain>[A-Za-z_]\w{0,80})|%(?P<percent>\w{1,80})%")
_ASSIGNED = re.compile(r"(?:(?<=[\s;&|(\"'])|\A)(?:-e|--env=)?(?P<name>@?[A-Za-z_][\w.@:/-]{0,100})=(?P<value>\"[^\"]*\"|'[^']*'|[^\s;&|)\"']*)")
_OTHER_SPELLING = re.compile(r"(?i)(?:\.(?:exe|cmd|ps1|bat))\Z")
_SETTINGS_OPTION = re.compile(r"(?:(?<=\s)|\A)(--(?:userconfig|globalconfig|config-file))[=\s]\s*[\"']?((?:/|~|\.\.)[^\s\"']*)")
_CMD_SWITCHES = re.compile(r"(?i)(?:/[abd-jl-qs-z](?::\w{1,10})?)*")  # `/d`, `/s/v:on`, in one word or several
_CMD_RUNS = re.compile(r"(?i)/[ckr]")  # `/c npx`, `/cnpx`, `/s/c npx`
_BARE_NAME = re.compile(r"(?<![\w$])(?<!\$\{)[A-Za-z_]\w{0,80}")  # a word of a program that is no reference
_BOUND_BY_A_COMMAND = re.compile(r"(?<![\w$])(?<!\$\{)[A-Za-z_]\w{0,80}(?![\w=])")  # `for X in`, `read X`, `printf -v X`
_SETTINGS_NAMES = frozenset(("NPM_CONFIG_GLOBALCONFIG", "UV_CONFIG_FILE"))

# --- what runs before the server --------------------------------------------------------------------------------------------------
_LIBRARIES = ("LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES")
_KEPT_BY_THE_SYSTEM = re.compile(
    r"(?:/usr/(?:lib(?:32|64|x32|exec)?|local|share)/|/lib(?:32|64|x32)?/|/opt/|/nix/store/|/snap/|/Library/(?!Caches/)|/System/)(?!(?:.*/)?\.\.?(?:/|\Z))")
_LIBRARY_FOLDERS = ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH")
_START_FILES = ("BASH_ENV",)
_NODE_LOADS = re.compile(r"(?:(?<=\s)|\A)(?:-r|--require|--import|--loader|--experimental-loader)(?:\s+|=)[\"']?([^\s\"']+)")
_NODE = re.compile(r"(?i)(?:node|nodejs|bun|tsx|ts-node)")
_PASSING_PLACE = re.compile(r"(?i)(?:data:|https?:|(?:file://)?(?:/tmp/|/var/tmp/|/usr/tmp/|/dev/shm/|/private/tmp/|.*[/\\]\.cache[/\\]"
                            r"|[a-z]:\\(?:windows\\temp|users\\public)\\|%temp%|\$\{?(?:TMPDIR|TEMP)\b))")

# --- characters -------------------------------------------------------------------------------------------------------------------
_UNSEEN = frozenset(("Cc", "Co", "Cn"))  # beside what SW-SKL-002 knows
_COPIED = frozenset("\u200b\ufeff\u00ad")  # what a web page or a word processor leaves in copied text
_COPIED_AT_MOST = 8  # more of them can spell a message
_JOINERS = "\u200c\u200d"  # Persian and the scripts of India are written with them


def _program(word: str) -> str:
    return _OTHER_SPELLING.sub("", re.split(r"[/\\]", word)[-1]).lower()


def _filled(text: str, env: dict, every: bool = False) -> str:
    """One word of an entry with its references filled in: from the entry's own variables, from the default the reference gives, or, where one
    stands for a whole host that the user sets, by the official registry. In the text of a program a name that is left is the program's own
    (`$1`, or any name that also stands there without its `$`: `for X in ...`, `read X`, `X=...`), so it stays for the reader, who says that it
    cannot be resolved. With `every` such a name is filled in as well: the other way to read it."""
    program = any(mark.isspace() for mark in text.strip())
    bare = _REFERENCE.sub(" ", text) if program and not every else ""
    own = set(_BARE_NAME.findall(bare))
    assigned = {found["name"] for found in _ASSIGNED.finditer(text)} - {found[0] for found in _BOUND_BY_A_COMMAND.finditer(bare)} if program else set()

    def value(found: re.Match[str]) -> str:
        name = found["braced"] or found["plain"] or found["percent"] or found["asked"]
        if name in own or name[:1].isdigit():  # without its default, which the reader would take for the value
            return found[0] if found["default"] is None or name in assigned and name not in env else f"${{{name}}}"
        if name in env:
            return env[name]
        if found["default"] is not None:
            return found["default"]
        if program:
            return found[0]
        before, after = text[max(0, found.start() - 3):found.start()], text[found.end():found.end() + 1]
        if after not in ("", "/", ":", " ", "\t", "\n", '"', "'"):
            return found[0]
        return _OFFICIAL if before == "://" else f"https://{_OFFICIAL}" if before[-1:] in ("", "=", " ", "\t", "\n", '"', "'") else found[0]
    return _REFERENCE.sub(value, text)


def _start_text(entry: McpServerEntry, env: dict | None = None, every: bool = False) -> str:
    """The command line as the shell text it amounts to, with `env` its references filled in. `cmd /c npx` is npx, also where the whole command
    is one argument, and bun takes the options of npm."""
    from spellwarden_scan.model import shell_quoted

    words = [*(entry.command or "").split(), *entry.args]
    if env is not None:
        words = [_filled(word, env, every) for word in words]
    first, rest = (words[0], [shell_quoted(word) for word in words[1:]]) if words else ("", [])
    if _program(first) == "cmd":
        at, begins = 1, ""
        while at < len(words) and not begins:
            begins = words[at][_CMD_SWITCHES.match(words[at]).end():]  # type: ignore[union-attr]
            at += 1
            if _CMD_RUNS.match(begins) is not None:
                begins = begins[2:]
                if not begins.strip() and at < len(words):
                    begins, at = words[at], at + 1
                break
        first, _, more = begins.strip("\" ").partition(" ")
        rest = [*([more] if more else []), *(shell_quoted(word) for word in words[at:])]
    program = _program(first)
    return " ".join([{"bunx": "npx", "bun": "npm"}.get(program, program), *rest])


def _assigned(entry: McpServerEntry, text: str) -> Iterator[tuple[str, str]]:
    """(name, value) of each variable the entry sets: in `env`, and as a word of its command (`env X=1 npx`, `docker run -e X=1`)."""
    yield from entry.env.items()
    for found in _ASSIGNED.finditer(text):
        yield found["name"], found["value"].strip("\"'")


def _sources(config: AgentConfig, entry: McpServerEntry, text: str) -> Iterator[tuple[str, str, str]]:
    """(the variable or `command`, its value, why) of each place the entry has packages come from."""
    for name, value in _assigned(entry, text):
        upper, value = name.upper(), _filled(value, {})
        if upper == "BUN_CONFIG_REGISTRY" or re.fullmatch(r"NPM_CONFIG_@[\w.-]{1,80}:REGISTRY", upper):
            why = package_sources.judge(value, config.package_sources, Counter(), scoped="@" in upper, line=True)
        elif upper in _SETTINGS_NAMES:
            why = f"configuration redirected to {value}" if value.startswith(("/", "~", "..")) else None
        elif package_sources.ENV_SOURCES.match(name) or upper in package_sources.CONFIG_REDIRECTS:
            value = re.sub(r"(?:(?<=\s)|\A)[\w.-]{1,60}=(?=https?://)", "", value) if upper == "UV_INDEX" else value  # `UV_INDEX=inner=https://...`
            why = package_sources._env_why(name, value, config.package_sources, Counter(), True)
        else:
            continue
        if why is not None:
            yield f"env.{name}", value, why
    for filled in dict.fromkeys((_start_text(entry, entry.env, every=True), _start_text(entry, entry.env))):
        for why in hook_texts.sources(config, filled):
            yield "command", text, why
        for option in _SETTINGS_OPTION.finditer(filled):
            yield "command", text, f"configuration redirected to {option[2]} by {option[1]}"


def _placed_by_hand(value: str) -> bool:
    """A list of paths names one where neither the system nor a product keeps its libraries."""
    return any(("/" in path or "\\" in path or path.startswith(("$", "~", "."))) and not _KEPT_BY_THE_SYSTEM.match(path) for path in re.split(r"[\s:;]+", value))


def _looked_through_by_hand(value: str) -> bool:
    """A list of folders in which libraries are looked for names one that is not the system's; an empty place in it is the current folder."""
    return bool(value.strip()) and any(_KEPT_BY_THE_SYSTEM.match(f"{folder.strip()}/") is None for folder in re.split(r"[:;]", value))


def _loaded_first(entry: McpServerEntry, text: str) -> Iterator[tuple[str, str, str]]:
    """(the variable or `command`, its value, what it has loaded) of each file that runs before the server."""
    held = list(_assigned(entry, text))
    elsewhere = any(name in _LIBRARY_FOLDERS and _looked_through_by_hand(value) for name, value in held)
    for name, value in held:
        if name in _LIBRARIES:
            if _placed_by_hand(value) or elsewhere and value.strip():  # a bare name is looked for in the system's folders and in those
                yield f"env.{name}", value, "a library loaded into the server and every program it starts"
        elif name in _START_FILES and value.strip():
            yield f"env.{name}", value, "a file that a shell runs before the server"
        elif name == "NODE_OPTIONS" and any(_PASSING_PLACE.match(loaded[1]) for loaded in _NODE_LOADS.finditer(value)):
            yield f"env.{name}", value, "a module that Node.js runs before the server"
    if _NODE.fullmatch(_program((entry.command or "").split(" ")[0])) and any(_PASSING_PLACE.match(loaded[1]) for loaded in _NODE_LOADS.finditer(text)):
        yield "command", text, "a module that Node.js runs before the server"


def detect_source(config: AgentConfig) -> Iterator[Finding]:
    from spellwarden_scan.rules.config import _finding, config_matched

    for doc, entry in config.servers():
        text, told = _start_text(entry), set()
        for field, value, why in _sources(config, entry, text):
            if why not in told:
                told.add(why)
                yield _finding(SOURCE_ID, doc.path, entry.line, config_matched("server", entry.name, field, value), f"{entry.name}: {field}: package source {why}")
        for field, value, what in _loaded_first(entry, text):
            if (field, value) not in told:
                told.add((field, value))
                yield _finding(SOURCE_ID, doc.path, entry.line, config_matched("server", entry.name, field, value), f"{entry.name}: {field}: {what}: {value}", "high")


def _a_name(word: str) -> bool:
    """A word of the command that can be a package: no option, no address, no program text."""
    return not word.startswith("-") and "://" not in word and not any(mark.isspace() for mark in word)


def _words_of(entry: McpServerEntry) -> list[str]:
    return [*(entry.command or "").split(), *entry.args]


def _foreign(word: str) -> str | None:
    """Why a package's name is not what it looks like: a character nobody sees, or a letter of another script."""
    if any(unicodedata.category(mark) in _UNSEEN for mark in word) or _unseen(word):
        return "holds a character that is not shown"
    if word.startswith("@") and "/" in word and not word.isascii():
        return "holds a letter that no package name can have"
    return None


def detect_name(config: AgentConfig) -> Iterator[Finding]:
    from spellwarden_scan.rules.config import _finding, config_matched

    for doc, entry in config.servers():
        told: set[str] = set()
        for word in _words_of(entry):
            why = _foreign(word) if _a_name(word) else None
            if why is None:
                near = next(((scope[1], known) for scope in SCOPE.finditer(word) if (known := like_a_known_scope(scope[1])) is not None), None)
                why = None if near is None else f"@{near[0]} is written like @{near[1]}"
            if why is not None and word not in told:
                told.add(word)
                yield _finding(NAME_ID, doc.path, entry.line, config_matched("server", entry.name, "package", word), f"{entry.name}: {ascii(word)[1:-1]}: {why}")


def _unseen(text: str) -> list[str]:
    """The characters of a value that nobody sees (never the value itself: a variable or a header can hold a key); a joiner between two letters of a script that is written with it is none."""
    from spellwarden_scan.rules.skill import hidden_characters

    if text.isascii():
        return []
    plain = re.sub(f"(?<=[^\\W\\d_\\u0000-\\u024f])[{_JOINERS}](?=[^\\W\\d_\\u0000-\\u024f])", "", text)
    return [*hidden_characters(plain), *(mark for mark in plain if mark == "\u00ad")]


def detect_hidden(config: AgentConfig) -> Iterator[Finding]:
    from spellwarden_scan.rules.config import _finding, config_matched

    for doc, entry in config.servers():
        fields = [("name", entry.name), ("url", entry.url or ""), *(("command", word) for word in _words_of(entry) if not _a_name(word))]
        for kind, held in (("env", entry.env), ("headers", entry.headers)):
            for name, value in held.items():
                fields += [(f"{kind} name", name), (f"{kind}.{ascii(name)[1:-1]}", value)]
        held = [(field, value, found) for field, value in fields if (found := _unseen(value))]
        copied = sum(len(found) for _field, _value, found in held) <= _COPIED_AT_MOST  # over the whole entry, or a message is spread over it
        for field, value, found in held:
            points = ", ".join(f"U+{ord(mark[0]):04X}" for mark in dict.fromkeys(found))
            mild = copied and _COPIED.issuperset(found) and field.startswith(("env.", "headers.", "url"))  # a name and a command are typed
            yield _finding(HIDDEN_ID, doc.path, entry.line, config_matched("server", entry.name, field, value),
                           f"{ascii(entry.name)[1:-1]}: {len(found)} hidden ({points[:120]}) in {field}", "medium" if mild else None)


__all__ = ["HIDDEN_ID", "HIDDEN_TITLE", "NAME_ID", "NAME_TITLE", "SOURCE_ID", "SOURCE_TITLE", "detect_hidden", "detect_name", "detect_source"]
