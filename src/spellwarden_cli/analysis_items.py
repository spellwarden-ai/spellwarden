"""What `--analyze` reads beside the skills since 1.37.0 (P6-7), each an item of its own: the instruction files (a plugin's
commands and agents among them), the hook commands of each configuration document with the local scripts they run, and, under
`--probe`, the texts each probed MCP server sent about itself. `analysis.py` sends them.

Everything here was already read by discovery or the probe: this module opens no file and makes no connection. A script a hook
names and the scan did not read is therefore not sent; the item says so (`scripts_not_read`).

A model's span names a text of the request and a line of it. `AnalysisItem.placed` turns it into the place a reader can open: the
file and line for repository content, `tool:<name>` (or `prompt:`, `resource:`, `resource_template:`, `instructions`) and the line
of that entry's text for a server, whose place in the repository is the configuration line that names it (`path`, `line`).

Who controls the content decides what a limit does (README "Limits"): repository content that cannot be read whole is the
analysis `incomplete`, with the way out; a server's texts are `remote`, and a limit reached there is never more than a notice."""
from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from spellwarden_scan import analyzer, toolhash
from spellwarden_scan.evidence import mask_credentials
from spellwarden_scan.model import ConfigDocument

from spellwarden_cli.discover import Discovery
from spellwarden_cli.report import ProbeReport

HOOK_TEXT = "hook commands"  # the name of the text that lists a document's hooks
NAME_MAX = 200  # characters kept of a server's own name for a tool, prompt or resource in a span's `path`
_NOUNS = {"tools": "tool", "prompts": "prompt", "resources": "resource", "resource_templates": "resource_template"}
# The variables an agent sets to the project's or the plugin's directory when it runs a hook.
_PROJECT_VARIABLES = ("CLAUDE_PROJECT_DIR", "CURSOR_PROJECT_DIR", "GEMINI_PROJECT_DIR")
_PLUGIN_VARIABLES = ("CLAUDE_PLUGIN_ROOT", "CURSOR_PLUGIN_ROOT")
_VARIABLE = re.compile(r"\A(?:\$\{([A-Z_]+)\}|\$([A-Z_]+)|%([A-Z_]+)%)(?=/)")
_QUOTED = re.compile(r"\"([^\"\n]*)\"|'([^'\n]*)'")
_SEPARATORS = re.compile(r"[\s;|&()<>`=,]+")


@dataclass(frozen=True)
class AnalysisItem:
    """One item: `kind` of `analyzer.ITEM_KINDS`; `item` its name in the report's `items`; `path` and `line` its place in the
    repository; `texts` what `analyzer.build_item_request` is given; `places` where each line of a text stands, by text name: a
    path when the text is that file, else one `(path, line)` per line; `unread` the limit and the notice when it was not read
    whole; `extra` the members the entry gains."""
    kind: str
    item: str
    path: str
    line: int | None
    texts: tuple[tuple[str, str | bytes], ...]
    places: Mapping[str, str | tuple[tuple[str, int], ...]] = field(default_factory=dict)
    unread: tuple[analyzer.NotAnalyzed, str] | None = None
    extra: Mapping[str, list[str]] = field(default_factory=dict)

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


def _name(path: str, used: Collection[str]) -> str:
    """The name a repository path has in a request: the path, or a neutral one when it could not stand on one line."""
    return path if path.isprintable() and path not in used else f"file {len(used) + 1}"


def _instructions(found: Discovery, refused: Mapping[str, str], max_bytes: int) -> Iterator[AnalysisItem]:
    for one in found.instruction_files:
        name = _name(one.path, ())
        unread = None
        if one.path in refused:
            unread = (analyzer.NotAnalyzed("too_large", max=max_bytes, path=one.path),
                      "Not analysed: the rules did not judge this file (the scan's error for it says why), so the analyzer does "
                      "not read it either. Fix what that error names, or leave the file out with `exclude` in "
                      ".spellwarden/config.yml.")
        yield AnalysisItem("instructions", one.path, one.path, None, ((name, one.content),), {name: one.path}, unread)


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


def _local_paths(command: str, project: str, plugin: str | None) -> Iterator[str]:
    """The scan-root paths `command` may name, by its words and its quoted strings: a path below the project's or the plugin's
    variable, or a relative one. Linear in the command; a path it cannot place (absolute, climbing out, another variable) is
    none."""
    words = _SEPARATORS.split(command.replace('"', "").replace("'", ""))
    words += [first or second for first, second in _QUOTED.findall(command)]
    for word in words:
        word = word.replace("\\", "/")
        bases = [project, *([plugin] if plugin is not None else [])]
        variable = _VARIABLE.match(word)
        if variable is not None:
            name = variable.group(1) or variable.group(2) or variable.group(3)
            if name in _PLUGIN_VARIABLES and plugin is not None:
                bases = [plugin]
            elif name in _PROJECT_VARIABLES:
                bases = [project]
            else:
                continue
            word = word[variable.end() + 1:]
        if not word or word.startswith(("/", "~")) or "$" in word:
            continue
        for base in bases:
            path = posixpath.normpath(posixpath.join(base, word))
            if path != "." and not path.startswith("../") and path != "..":
                yield path


def _hooks(found: Discovery, max_bytes: int) -> Iterator[AnalysisItem]:
    documents = [document for document in found.documents if document.hooks and document.error in (None, "truncated")]
    if not documents:
        return
    read = _read_files(found)
    entries = {entry.path: entry for entry in found.fileset.entries} if found.fileset is not None else {}
    listed = {*entries, *(found.fileset.too_large if found.fileset is not None else ())}
    plugins = sorted((directory.path for directory in found.plugin_dirs), key=len, reverse=True)

    def runs(path: str) -> bool:
        """Whether a file a command names is a script it runs, and not data it is given."""
        return (path.lower().endswith(analyzer.SCRIPT_EXTENSIONS) or (path in entries and entries[path].executable)
                or read.get(path, b"").startswith(b"#!"))

    for document in documents:
        yield _hooks_of(document, read, listed, runs, plugins, max_bytes)


def _hooks_of(document: ConfigDocument, read: Mapping[str, bytes], listed: Collection[str], runs, plugins: Sequence[str],
              max_bytes: int) -> AnalysisItem:
    plugin = next((path for path in plugins if path == "." or document.path.startswith(f"{path}/")), None)
    base = None if plugin is None else "" if plugin == "." else plugin
    project = "" if plugin is not None else _project_of(document.path)
    lines: list[str] = []
    places: list[tuple[str, int]] = []
    scripts: set[str] = set()
    for number, hook in enumerate(document.hooks, start=1):
        matcher = f", matcher {json.dumps(hook.matcher, ensure_ascii=False)}" if hook.matcher is not None else ""
        block = [f"hook {number}: event {json.dumps(hook.event, ensure_ascii=False)}{matcher}",
                 *(f"  {line}" for line in mask_credentials(hook.command).split("\n"))]
        lines += block
        places += [(document.path, hook.line)] * len(block)
        scripts.update(path for path in _local_paths(hook.command, project, base) if path in read or path in listed)
    texts: list[tuple[str, str | bytes]] = [(HOOK_TEXT, "\n".join(lines) + "\n")]
    where: dict[str, str | tuple[tuple[str, int], ...]] = {HOOK_TEXT: tuple(places)}
    chosen = sorted(path for path in scripts if runs(path))
    for path in chosen:
        if path in read:
            name = _name(path, where)
            texts.append((name, read[path]))
            where[name] = path
    missing = [path for path in chosen if path not in read]
    unread = None
    if document.error == "truncated":
        unread = (analyzer.NotAnalyzed("too_large", max=max_bytes, path=document.path),
                  "Not analysed: the scan did not read this file whole (its error `truncated` says why), so the analyzer cannot "
                  "read its hooks whole. Fix what that error names, or leave the file out with `exclude` in "
                  ".spellwarden/config.yml.")
    return AnalysisItem("hooks", document.path, document.path, document.hooks[0].line, tuple(texts), where, unread,
                        {"scripts_not_read": missing} if missing else {})


# --- MCP servers --------------------------------------------------------------------------------------------------------------

def _servers(found: Discovery, probes: Sequence[ProbeReport]) -> Iterator[AnalysisItem]:
    """One item per probed server that sent any of these texts, from the listing the probe kept (`toolhash.listing_of`): a server
    that sent none has nothing to read, and the report's probe section shows it."""
    where = {f"{document.path}#{server.name}": (document.path, server.line)
             for document in (*found.documents, *found.code_documents) for server in document.servers}
    for probe in sorted(probes, key=lambda one: one.item):
        if probe.status != "probed" or probe.listing is None:
            continue
        texts: list[tuple[str, str | bytes]] = []
        places: dict[str, str | tuple[tuple[str, int], ...]] = {}
        for kind in ("instructions", *_NOUNS):
            listing = probe.listing.kinds.get(kind)
            lines, at = _server_text(kind, listing.items) if listing is not None else ([], [])
            if lines:
                texts.append((kind, "\n".join(lines) + "\n"))
                places[kind] = tuple(at)
        if not texts:
            continue
        in_part = [kind for kind in toolhash.KINDS if kind in probe.listing.kinds and not probe.listing.kinds[kind].complete]
        path, line = where.get(probe.item, (probe.item.partition("#")[0], None))
        yield AnalysisItem("mcp-server", probe.item, path, line, tuple(texts), places, None,
                           {"read_in_part": in_part} if in_part else {})


def _one_kind_of_line_end(text: str) -> list[str]:
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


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
                if value:
                    first, *rest = _one_kind_of_line_end(mask_credentials(value))
                    block += [f"  {label}: {first}", *(f"    {line}" for line in rest)]
        lines += block
        places += [(place, number) for number in range(1, len(block) + 1)]
    return lines, places


__all__ = ["HOOK_TEXT", "AnalysisItem", "items"]
