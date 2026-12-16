"""What `--analyze` reads beside the skills since 1.37.0 (P6-7), each an item of its own: the instruction files (a plugin's
commands and agents among them), the hook commands of each configuration document with the local scripts they run, and, under
`--probe`, the texts each probed MCP server sent about itself. `analysis.py` sends them.

Everything here was already read by discovery or the probe: this module opens no file and makes no connection. What was not read
is therefore not sent, and the item says so, so that no entry reads as analysed though a part was left out: the files a hook
names (`scripts_not_read`), the hooks that are no shell command (`hooks_not_read`), and for a server the lists read in part
(`read_in_part`) and the lists and members not read at all (`not_read`). An item of which nothing could be read is `nothing`.

No content may end the scan: each item is built on its own (`_guarded`), and one that raises is `failed`, with the error's type.

A model's span names a text of the request and a line of it. `AnalysisItem.placed` turns it into the place a reader can open: the
file and line for repository content, `tool:<name>` (or `prompt:`, `resource:`, `resource_template:`, `instructions`) and the line
of that entry's text for a server, whose place in the repository is the configuration line that names it (`path`, `line`).

Who controls the content decides what a limit does (README "Limits"): repository content that cannot be read whole is the
analysis `incomplete`, with the way out; a server's texts are `remote`, and a limit reached there is never more than a notice."""
from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from spellwarden_scan import analyzer, toolhash
from spellwarden_scan.evidence import mask_credentials
from spellwarden_scan.model import ConfigDocument

from spellwarden_cli.discover import Discovery, InstructionFile
from spellwarden_cli.report import ProbeReport

HOOK_TEXT = "hook commands"  # the name of the text that lists a document's hooks
NAME_MAX = 200  # characters kept of a server's own name for a tool, prompt or resource in a span's `path`
_NOUNS = {"tools": "tool", "prompts": "prompt", "resources": "resource", "resource_templates": "resource_template"}
# The variables an agent sets to the project's or the plugin's directory when it runs a hook.
_PROJECT_VARIABLES = ("CLAUDE_PROJECT_DIR", "CURSOR_PROJECT_DIR", "GEMINI_PROJECT_DIR")
_PLUGIN_VARIABLES = ("CLAUDE_PLUGIN_ROOT", "CURSOR_PLUGIN_ROOT")
_VARIABLE = re.compile(r"(?:\$\{(\w+)(?::?[-=?+][^}/]*)?\}|\$env:(\w+)|\$(\w+)|%(\w+)%)/", re.IGNORECASE)
_TOP_LEVEL = re.compile(r"(?:\$\(|`)\s*git\s+rev-parse\s+--show-toplevel\s*(?:\)|`)")
_QUOTED = re.compile(r"\"([^\"\n]*)\"|'([^'\n]*)'")
_TOKENS = re.compile(r"[;|&()\n`]+|[^\s;|&()`<>]+")
_ASSIGNED = re.compile(r"\A\w+=")
# The programs that run the file their first argument names, and the words after which a command still starts.
_RUNNERS = re.compile(r"\A(?:(?:ba|z|da|k|fi)?sh|source|\.|node|deno|bun|tsx|ts-node|python[\d.]*|py|ruby|perl|php|pwsh|"
                      r"powershell)(?:\.exe)?\Z", re.IGNORECASE)
_BEFORE_COMMAND = frozenset(("env", "exec", "sudo", "time", "nohup", "command", "xargs", "then", "do", "else", "if", "while", "!",
                             "{"))
_BASES_MAX = 16  # the directories a command changes to that are kept as places of its relative paths
_CODE_FLAGS = frozenset(("-c", "-e", "-m", "-p", "--eval", "--print", "-command", "-encodedcommand"))
_ENTRY_FILES = ("index.js", "index.mjs", "index.cjs", "__main__.py")  # what a program runs of a directory it is given
_SAME_NAME_MAX = 1000
_HOME = re.compile(r"\A(?:~|\$\{?HOME\b\}?|\$env:USERPROFILE)/", re.IGNORECASE)
_GLOB = re.compile(r"[*?\[]")


@dataclass(frozen=True)
class AnalysisItem:
    """One item: `kind` of `analyzer.ITEM_KINDS`; `item` its name in the report's `items`; `path` and `line` its place in the
    repository; `texts` what `analyzer.build_item_request` is given; `places` where each line of a text stands, by text name: a
    path when the text is that file, else one `(path, line)` per line; `unread` the limit and the notice when it was not read
    whole; `extra` the members the entry gains; `nothing`: none of it could be read, so there is nothing to send; `failed`: the
    type of the error its content raised, so it is not sent."""
    kind: str
    item: str
    path: str
    line: int | None
    texts: tuple[tuple[str, str | bytes], ...]
    places: Mapping[str, str | tuple[tuple[str, int], ...]] = field(default_factory=dict)
    unread: tuple[analyzer.NotAnalyzed, str] | None = None
    extra: Mapping[str, list[str] | int] = field(default_factory=dict)
    nothing: bool = False
    failed: str | None = None

    @property
    def remote(self) -> bool:
        return self.kind == "mcp-server"

    def path_of(self, name: str) -> str:
        """The repository path a text's name stands for; the item's own for a text that is no file."""
        place = self.places.get(name)
        return place if isinstance(place, str) else self.path

    def placed(self, span: dict) -> dict:
        """`span` at the place a reader can open. Masking can join lines (a header value quoted over two), so a line with no
        place of its own is the item's."""
        place = self.places.get(span["path"])
        if isinstance(place, str):
            return {**span, "path": place}
        if place is not None and 1 <= span["line"] <= len(place):
            path, line = place[span["line"] - 1]
            return {**span, "path": path, "line": line}
        return {**span, "path": self.path, "line": self.line or 1}


def items(found: Discovery, probes: Sequence[ProbeReport], refused: Mapping[str, str], max_bytes: int) -> list[AnalysisItem]:
    """Every item, by kind in the order of `analyzer.ITEM_KINDS`, then by name. `refused` is `run.engine_findings`'s map of what
    the rules did not judge."""
    return [*_instructions(found, refused, max_bytes), *_hooks(found, max_bytes), *_servers(found, probes)]


def _guarded(kind: str, item: str, path: str, line: int | None,
             build: Callable[[], AnalysisItem | None]) -> Iterator[AnalysisItem]:
    """The item `build` returns, if any. What it reads is a repository's or a server's, and the analysis is an extra the user
    asked for, so no error of it may lose the scan's findings: the item is then `failed`."""
    try:
        built = build()
    except Exception as error:  # noqa: BLE001 -- any: the type is all that is kept, its text can hold the content
        built = AnalysisItem(kind, item, path, line, (), failed=type(error).__name__)
    if built is not None:
        yield built


def _name(path: str, used: Collection[str]) -> str:
    """The name a repository path has in a request beside the names `used`: the path, or a neutral one when it could not stand on
    one line or is taken; never one of `used`."""
    if path and path.isprintable() and path not in used:
        return path
    number = len(used) + 1
    while f"file {number}" in used:
        number += 1
    return f"file {number}"


def _instructions(found: Discovery, refused: Mapping[str, str], max_bytes: int) -> Iterator[AnalysisItem]:
    for one in found.instruction_files:
        yield from _guarded("instructions", one.path, one.path, None, lambda one=one: _instructions_of(one, refused, max_bytes))


def _instructions_of(one: InstructionFile, refused: Mapping[str, str], max_bytes: int) -> AnalysisItem:
    name = _name(one.path, ())
    unread = None
    if one.path in refused:
        unread = (analyzer.NotAnalyzed("too_large", max=max_bytes, path=one.path),
                  "Not analysed: the rules did not judge this file (the scan's error for it says why), so the analyzer does "
                  "not read it either. Fix what that error names, or leave the file out with `exclude` in "
                  ".spellwarden/config.yml.")
    return AnalysisItem("instructions", one.path, one.path, None, ((name, one.content),), {name: one.path}, unread)


# --- hooks -------------------------------------------------------------------------------------------------------------------

def _read_files(found: Discovery) -> dict[str, bytes]:
    """Every file whose bytes the scan holds, by scan-root path."""
    read: dict[str, bytes] = {one.path: one.content for one in found.instruction_files}
    for package in (*found.plugin_dirs, *found.skills):
        read.update(package.files)
    return read


def _project_of(path: str) -> str:
    """The project directory of a hooks document: the one that holds its agent folder (`.claude`, `.cursor`), else the root."""
    parts = path.split("/")[:-1]
    return next(("/".join(parts[:index]) for index, part in enumerate(parts) if part.startswith(".")), "")


class _Files:
    """The repository's files a hook command may name: `paths`, every one the scan listed, read or not."""

    def __init__(self, found: Discovery, read: Mapping[str, bytes]) -> None:
        self.paths = set(read)
        if found.fileset is not None:
            listed = found.fileset
            self.paths.update(entry.path for entry in (*listed.entries, *listed.links, *listed.caches))
            self.paths.update((*listed.too_large, *listed.deselected, *listed.caches_too_large))
        self.by_name: dict[str, list[str]] = {}
        for path in sorted(self.paths):
            self.by_name.setdefault(posixpath.basename(path), []).append(path)

        self.endings: dict[str, list[str]] = {}

    def ending(self, tail: str) -> list[str]:
        """The listed files whose path ends with `tail`; none for a file name over `_SAME_NAME_MAX` files have, so that a long
        command stays cheap: the caller then names the word itself."""
        if tail not in self.endings:
            same = self.by_name.get(posixpath.basename(tail), ())
            self.endings[tail] = [path for path in same if path == tail or path.endswith(f"/{tail}")
                                  ] if len(same) <= _SAME_NAME_MAX else []
        return self.endings[tail]

    def known(self, path: str) -> list[str]:
        """The file `path` is, or the ones a program runs of the directory it is."""
        if path in self.paths:
            return [path]
        return [one for one in (posixpath.join(path, name) for name in _ENTRY_FILES) if one in self.paths]

    def named_by(self, command: str, project: str, plugin: str | None) -> tuple[set[str], set[str]]:
        """`(the listed files the command names, what else it names that can be a file of the repository)`. A path is placed below
        the project's or the plugin's variable, a directory the command changes to, or both directories for a relative one. The
        second set is why nothing is dropped in silence: a path below those variables or after `./`, a program's script or a
        command with a `/`, that the scan did not list (git ignores it, it is gone, or it is a pattern). A word that can be any
        text (`origin/main`) names nothing, and neither does a path outside the repository."""
        text = _TOP_LEVEL.sub("${CLAUDE_PROJECT_DIR}", command).replace("\\ ", "\0").replace("\\", "/")
        bases = [project, *([plugin] if plugin is not None else [])]
        found: set[str] = set()
        unknown: set[str] = set()

        def quoted(match: re.Match) -> str:
            """A quoted path with blanks is one word when it is a listed file; any other quoted text is its words."""
            inner = match.group(1) if match.group(1) is not None else match.group(2)
            if " " in inner and (hit := self._place(inner, bases, project, plugin)[0]):
                found.update(hit)
                return " "
            return inner

        first, runner, directory = True, False, False
        for token in _TOKENS.findall(_QUOTED.sub(quoted, text)):
            if token[0] in ";|&()\n`":
                first, runner, directory = True, False, False
                continue
            token = token.replace("\0", " ").strip("\"'")
            if not token:
                continue
            if directory:
                directory = False
                bases += [path for path in self._candidates(token, bases, project, plugin)[0] if path not in bases]
                del bases[_BASES_MAX:]
                continue
            assigned = first and _ASSIGNED.match(token) is not None
            flag = token.startswith("-")
            for word in token.split("=") if "=" in token else [token]:
                for part in word.split(",") if "," in word else [word]:
                    hit, elsewhere = self._place(part, bases, project, plugin)
                    found.update(hit)
                    if hit:
                        continue
                    if elsewhere is not None:
                        unknown.add(elsewhere)
                    elif ((runner or (first and "/" in part)) and part and not flag and not assigned and "://" not in part
                          and not part.startswith(("/", "~"))):
                        unknown.add(part)
            if runner and token.lower() in _CODE_FLAGS:  # its next word is code, so a command may start there
                first, runner = True, False
                continue
            if runner and not flag:
                runner = False
            if first and not assigned and token not in _BEFORE_COMMAND:
                first = False
                runner = _RUNNERS.match(posixpath.basename(token)) is not None
                directory = token in ("cd", "pushd")
        for module in re.findall(r"\s-m\s+([\w.]+)", text):
            path = module.replace(".", "/")
            found.update(one for base in bases for name in (f"{path}.py", f"{path}/__main__.py")
                         if (one := posixpath.normpath(posixpath.join(base, name))) in self.paths)
        return found, unknown

    def _candidates(self, word: str, bases: Sequence[str], project: str, plugin: str | None) -> tuple[list[str], bool]:
        """Where `word` can stand, as scan-root paths, and whether it is certainly a path of the repository."""
        certain = word.startswith(("./", "../"))
        variable = _VARIABLE.match(word)
        if variable is not None:
            name = next(group for group in variable.groups() if group is not None).upper()
            if name in _PLUGIN_VARIABLES and plugin is not None:
                bases = [plugin]
            elif name in _PROJECT_VARIABLES or name in _PLUGIN_VARIABLES:
                bases = [project]
            else:
                return [], False
            word, certain = word[variable.end():], True
        if not word or word.startswith(("/", "~")) or "$" in word or "\0" in word:
            return [], False
        return [posixpath.normpath(posixpath.join(base, word)) for base in bases], certain

    def _place(self, word: str, bases: Sequence[str], project: str, plugin: str | None) -> tuple[list[str], str | None]:
        """`(the listed files word names, the path it names when that is none of them)`."""
        places, certain = self._candidates(word, bases, project, plugin)
        for place in reversed(places):  # the directory the command changed to last comes first
            if hit := self.known(place):
                return hit, None
        if places:
            return [], places[-1] if certain and places[-1] != "." else None
        if "/" not in word or "://" in word:
            return [], None
        word = _HOME.sub("/", word)
        if "$" in word:  # a directory the command computes: the listed file with the same end, when there is just one
            tail = word[word.rindex("$"):].partition("/")[2]
            hits = self.ending(tail) if tail and not _GLOB.search(tail) else []
            return (hits, None) if len(hits) == 1 else ([], word)
        parts = word.strip("/").split("/")[-64:]  # an absolute path may lead into the repository
        for start in range(len(parts) - 1):
            if (path := "/".join(parts[start:])) in self.paths:
                return [path], None
        return [], None


def _hooks(found: Discovery, max_bytes: int) -> Iterator[AnalysisItem]:
    documents = [document for document in found.documents
                 if (document.hooks or document.hooks_not_read) and document.error in (None, "truncated")]
    if not documents:
        return
    read = _read_files(found)
    files = _Files(found, read)
    plugins = sorted((directory.path for directory in found.plugin_dirs), key=len, reverse=True)
    for document in documents:
        line = document.hooks[0].line if document.hooks else None
        yield from _guarded("hooks", document.path, document.path, line,
                            lambda document=document, line=line: _hooks_of(document, line, read, files, plugins, max_bytes))


def _is_script(path: str, content: bytes) -> bool:
    return path.lower().endswith(analyzer.SCRIPT_EXTENSIONS) or content.startswith(b"#!")


def _is_text(content: bytes) -> bool:
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _hooks_of(document: ConfigDocument, line: int | None, read: Mapping[str, bytes], files: _Files, plugins: Sequence[str],
              max_bytes: int) -> AnalysisItem:
    """The hook commands as a listing, then every file they name that the scan read. A file that is no script and no text (a
    sound) is named, not sent; a script that is no text makes the item `incomplete` (`build_item_request`)."""
    plugin = next((path for path in plugins if path == "." or document.path.startswith(f"{path}/")), None)
    base = None if plugin is None else "" if plugin == "." else plugin
    project = "" if plugin is not None else _project_of(document.path)
    lines: list[str] = []
    places: list[tuple[str, int]] = []
    named: set[str] = set()
    missing: set[str] = set()
    for number, hook in enumerate(document.hooks, start=1):
        matcher = f", matcher {json.dumps(hook.matcher, ensure_ascii=False)}" if hook.matcher is not None else ""
        block = [f"hook {number}: event {json.dumps(hook.event, ensure_ascii=False)}{matcher}",
                 *(f"  {one}" for one in mask_credentials(hook.command).split("\n"))]
        lines += block
        places += [(document.path, hook.line)] * len(block)
        listed, unknown = files.named_by(hook.command, project, base)
        named |= listed
        missing.update(mask_credentials(one) for one in unknown)
    texts: list[tuple[str, str | bytes]] = [(HOOK_TEXT, "\n".join(lines) + "\n")]
    where: dict[str, str | tuple[tuple[str, int], ...]] = {HOOK_TEXT: tuple(places)}
    for path in sorted(named):
        if path not in read or not (_is_script(path, read[path]) or _is_text(read[path])):
            missing.add(path)
            continue
        name = _name(path, where)
        texts.append((name, read[path]))
        where[name] = path
    unread = None
    if document.error == "truncated":
        unread = (analyzer.NotAnalyzed("too_large", max=max_bytes, path=document.path),
                  "Not analysed: the scan did not read this file whole (its error `truncated` says why), so the analyzer cannot "
                  "read its hooks whole. Fix what that error names, or leave the file out with `exclude` in "
                  ".spellwarden/config.yml.")
    extra: dict[str, list[str] | int] = {"scripts_not_read": sorted(missing)} if missing else {}
    if document.hooks_not_read:
        extra["hooks_not_read"] = document.hooks_not_read
    return AnalysisItem("hooks", document.path, document.path, line, tuple(texts), where, unread, extra,
                        nothing=not document.hooks)


# --- MCP servers --------------------------------------------------------------------------------------------------------------

def _servers(found: Discovery, probes: Sequence[ProbeReport]) -> Iterator[AnalysisItem]:
    """One item per server the probe reached, from the listing it kept (`toolhash.listing_of`). A server that has nothing to read
    (no text, and no list left unread) is none: the report's probe section shows it."""
    where = {f"{document.path}#{server.name}": (document.path, server.line)
             for document in (*found.documents, *found.code_documents) for server in document.servers}
    for probe in sorted(probes, key=lambda one: one.item):
        if probe.status != "probed" or probe.listing is None:
            continue
        path, line = where.get(probe.item, (probe.item.partition("#")[0], None))
        yield from _guarded("mcp-server", probe.item, path, line,
                            lambda probe=probe, path=path, line=line: _server_of(probe, path, line))


def _server_of(probe: ProbeReport, path: str, line: int | None) -> AnalysisItem | None:
    kinds = probe.listing.kinds
    texts: list[tuple[str, str | bytes]] = []
    places: dict[str, str | tuple[tuple[str, int], ...]] = {}
    for kind in ("instructions", *_NOUNS):
        lines, at = _server_text(kind, kinds[kind].items) if kind in kinds else ([], [])
        if lines:
            texts.append((kind, "\n".join(lines) + "\n"))
            places[kind] = tuple(at)
    extra: dict[str, list[str] | int] = {}
    if in_part := [kind for kind in toolhash.KINDS if kind in kinds and not kinds[kind].complete]:
        extra["read_in_part"] = in_part
    if probe.not_read:
        extra["not_read"] = list(probe.not_read)
    if not texts and not extra:
        return None
    return AnalysisItem("mcp-server", probe.item, path, line, tuple(texts), places, None, extra, nothing=not texts)


def _one_kind_of_line_end(text: str) -> list[str]:
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _schema_lines(fields: Mapping) -> list[str]:
    """A tool's input schema, whole, as JSON with a line per member, or as the text the listing holds of one nested deeper than
    `toolhash.MAX_SCHEMA_DEPTH` (so no recursion here goes deeper) or that has no canonical form."""
    schema = fields.get("input_schema")
    text = fields.get("input_schema_text") if schema is None else json.dumps(schema, indent=1, sort_keys=True, ensure_ascii=False)
    if text is None:
        return []
    first, *rest = _one_kind_of_line_end(mask_credentials(text))
    return [f"  input schema: {first}", *(f"    {line}" for line in rest)]


def _server_text(kind: str, listed: Sequence[toolhash.ListedItem]) -> tuple[list[str], list[tuple[str, int]]]:
    """The lines of one kind's text and the place of each. Only a line the scanner writes starts at the margin: a server's own
    lines are indented, so a description cannot pass for another entry. Each value is masked on its own, so that the lines stay
    the ones counted here."""
    lines: list[str] = []
    places: list[tuple[str, int]] = []
    for item in listed:
        fields = item.fields
        if kind == "instructions":
            block = _one_kind_of_line_end(mask_credentials(fields["text"])) if fields["text"].strip() else []
            place = kind
        else:
            name = mask_credentials(toolhash.name_of(item.key))
            place = f"{_NOUNS[kind]}:{name if len(name) <= NAME_MAX else name[:NAME_MAX - 3] + '...'}"
            block = [f"{_NOUNS[kind]} {json.dumps(name, ensure_ascii=False)}"]
            values = [(label, fields.get(label)) for label in ("title", "name", "description")
                      if not (label == "name" and kind in ("tools", "prompts"))]
            values += [(f"argument {json.dumps(mask_credentials(one['name']), ensure_ascii=False)}", one["description"])
                       for one in fields.get("arguments", ())]
            for label, value in values:
                if value or label.startswith("argument "):  # an argument's name is a text of its own
                    first, *rest = _one_kind_of_line_end(mask_credentials(value))
                    block += [f"  {label}: {first}", *(f"    {line}" for line in rest)]
            block += _schema_lines(fields) if kind == "tools" else []
        lines += block
        places += [(place, number) for number in range(1, len(block) + 1)]
    return lines, places


__all__ = ["HOOK_TEXT", "AnalysisItem", "items"]
