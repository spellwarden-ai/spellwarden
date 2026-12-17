"""What `--analyze` reads beside the skills since 1.37.0 (P6-7), each an item of its own: the instruction files (a plugin's
commands and agents among them), the hook commands of each configuration document with the local scripts they run, and, under
`--probe`, the texts each probed MCP server sent about itself. `analysis.py` sends them.

Everything here was already read by discovery or the probe: this module opens no file and makes no connection. What was not read
is therefore not sent, and the item says so, so that no entry reads as analysed though a part was left out: the files a hook
names (`scripts_not_read`), the hooks that are no shell command (`hooks_not_read`), and for a server the lists read in part
(`read_in_part`) and the lists and members not read at all (`not_read`). An item of which nothing could be read is `nothing`.
Reading a hook's command is no shell: each word is compared with the listed files by itself, and a search past its bounds
(`_LOOKUP_MAX`, `_WORD_MAX`, `_MISSING_MAX`) makes the item incomplete (`_TooMuch`).

Every value that goes out is masked by itself, before it is put into JSON or beside this module's own words (`MaskedText`).

No content may end the scan: each item is built on its own (`_guarded`), and one that raises is `failed`, with the error's type.

A model's span names a text of the request and a line of it. `AnalysisItem.placed` turns it into the place a reader can open: the
file and line for repository content, `tool:<name>` (or `prompt:`, `resource:`, `resource_template:`, `instructions`) and the line
of that entry's text for a server, whose place in the repository is the configuration line that names it (`path`, `line`).

Who controls the content decides what a limit does (README "Limits"): repository content that cannot be read whole is the
analysis `incomplete`, with the way out; a server's texts are `remote`, and a limit reached there is never more than a notice."""
from __future__ import annotations

import functools
import json
import posixpath
import re
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from spellwarden_scan import analyzer, toolhash
from spellwarden_scan.evidence import INTERPRETER, mask_arguments, mask_credentials, mask_name
from spellwarden_scan.model import ConfigDocument, HookCommand, shell_quoted

from spellwarden_cli.discover import Discovery, InstructionFile
from spellwarden_cli.files import FILE_MAX
from spellwarden_cli.report import ProbeReport

HOOK_TEXT = "hook commands"  # the name of the text that lists a document's hooks
NAME_MAX = 200  # characters kept of a server's own name for a tool, prompt or resource in a span's `path`
_NOUNS = {"tools": "tool", "prompts": "prompt", "resources": "resource", "resource_templates": "resource_template"}
# The words of a command: what stands between blanks, quotes, characters that mean something to a shell, `=` and `,`.
_WORD = re.compile(r"""([^\s"'=,;|&()<>`]+)([\s"'=,;|&()<>`]*)""")
_COMMAND_END = re.compile(r"[;|&)\n]")
_DEFAULT = re.compile(r"\$\{(\w++)(?:[%#][^{}]*|:?[-=?+]?([^{}]*))\}")  # `${NAME:-default}`, `${NAME%/}`
_CLOSED = re.compile(r"""(?<=[\w}%)`])["'](?=/)""")  # the quote of `"$NAME"/run.sh` ends no word
_OUTPUT = re.compile(r"[)`](?=/)")  # `$(command)/run.sh`
# A part of a path that is computed or a place of one machine: what follows the last one is the word's own path.
_COMPUTED = re.compile(r"[$\x01]|%\w+%|\A~|\A[A-Za-z]:\Z")
# The start of a path that stands in no repository for certain.
_ELSEWHERE = re.compile(r"/|~|[A-Za-z]:/|\$\{?HOME\b|\$env:USERPROFILE\b|%USERPROFILE%", re.IGNORECASE)
_MODULE = re.compile(r"\w+(?:\.\w+)*")
_SCRIPT_ENDINGS = (*analyzer.SCRIPT_EXTENSIONS, ".cjs", ".mts", ".cts", ".tsx", ".jsx", ".zsh", ".fish", ".php",
                   ".lua", ".cmd", ".bat")
_ENDING = re.compile(r"\.[A-Za-z]\w{0,5}\Z")  # a file's ending
_ENTRY_FILES = ("index.js", "index.mjs", "index.cjs", "__main__.py")  # what a program runs of a directory it is given
# The directories an operating system or its package manager fills: a program there is no file of the hook's author.
_SYSTEM = re.compile(r"/(?:usr/(?:local/)?)?s?bin/|/usr/(?:lib|lib64|libexec|share)/|/lib(?:64)?/|/(?:opt/homebrew|snap)/bin/|"
                     r"/nix/store/|/dev/(?:null|std(?:in|out|err)|tty|fd/\d+)\Z|[a-z]:/(?:windows|program files(?: \(x86\))?)/",
                     re.IGNORECASE)
# The bounds of the search for the files one document's commands name.
_LOOKUP_MAX = 8_000_000  # characters of words and files found, and 32 for each word: about a second
_WORD_MAX = 4096  # characters of a word: the longest path an operating system takes
_SAME_NAME_MAX = 20  # files a word without a `/` may name
_MISSING_MAX = 500  # names in `scripts_not_read`


class _TooMuch(Exception):
    """A bound of the search was reached; the text says which one."""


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
    read = {one.path: one for one in found.instruction_files}
    for path in sorted({*read, *found.instructions_unread}):
        yield from _guarded("instructions", path, path, None, lambda path=path: (
            _instructions_of(read[path], refused, max_bytes) if path in read else _instructions_unread(found, path, max_bytes)))


def _instructions_unread(found: Discovery, path: str, max_bytes: int) -> AnalysisItem:
    """An instruction file the scan did not read is `incomplete`, as a skill with such a file is."""
    large = found.fileset is not None and path in found.fileset.too_large
    why = (f"{path} is larger than {FILE_MAX // 2**20} MiB and was not read. Make the file smaller" if large else
           f"{path} was not read by the scan (its error says why). Fix what that error names")
    return AnalysisItem("instructions", path, path, None, (), unread=(
        analyzer.NotAnalyzed("too_large", bytes=FILE_MAX if large else None, max=max_bytes, path=path),
        f"Not analysed: {why}, or leave it out with `exclude` in .spellwarden/config.yml."))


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


def _words(text: str) -> Iterator[tuple[str, str]]:
    """The words of `text`, each with the characters that cut it from the next one. `\\` is `/`; `\x01` stands for the output of a
    command, and the default of a variable is words of its own before it."""
    def default(match: re.Match) -> str:
        return f" {match.group(2)} ${{{match.group(1)}}}" if match.group(2) else f"${{{match.group(1)}}}"

    text = re.sub(r"\\(?=\s)", "", text.replace("\x01", "\ufffd")).replace("\\", "/")
    text = _OUTPUT.sub(" \x01", _CLOSED.sub("", _DEFAULT.sub(default, text))).replace("$(", " \x01 (")
    for match in _WORD.finditer(text):
        yield match.group(1), match.group(2)


def _with_blanks(text: str) -> Iterator[str]:
    """What can be one path with a blank in it: the text between two quotes, and a word whose blanks are escaped."""
    for one in re.split(r"[\"'\n]", text):
        if " " in one.strip():
            yield one.replace("\\", "/")
    for one in re.findall(r"(?:[^\s\\\"']|\\.)+", text):
        if "\\ " in one:
            yield one.replace("\\ ", " ").replace("\\", "/")


def _own_path(word: str) -> list[str]:
    """The parts of the path `word` is, after its last part that is computed, `..`, `~` or a drive. The last part is always
    kept, whatever it holds, but for `..`."""
    parts = [part for part in word.split("/") if part not in ("", ".")]
    for index in range(len(parts) - 1, -1, -1):
        if parts[index] == ".." or (index < len(parts) - 1 and _COMPUTED.search(parts[index])):
            return parts[index + 1:]
    return parts


class _Files:
    """The repository's files a hook command may name: every one the scan listed, read or not, by its name and by its last two
    parts."""

    def __init__(self, found: Discovery, read: Mapping[str, bytes]) -> None:
        paths = set(read)
        if found.fileset is not None:
            listed = found.fileset
            paths.update(entry.path for entry in (*listed.entries, *listed.links, *listed.caches))
            paths.update((*listed.too_large, *listed.deselected, *listed.caches_too_large))
        self.left = _LOOKUP_MAX
        self.by_end: dict[str, list[str]] = {}
        for path in sorted(paths):
            parts = path.split("/")
            for end in {parts[-1], "/".join(parts[-2:])}:
                self.by_end.setdefault(end, []).append(path)

    def matches(self, word: str) -> list[str]:
        """The listed files `word` can be, or a program can run of the directory it is: those whose path ends with the word's own
        path, or shares its last two parts. None for a bare name that over `_SAME_NAME_MAX` files have."""
        own = _own_path(word)
        ends = (own, *([*own, name] for name in _ENTRY_FILES)) if own else ()
        hits = [path for end in ends for path in self.by_end.get("/".join(end[-2:]), ())]
        self.left -= len(word) + 32 + len(hits)
        if self.left < 0:
            raise _TooMuch("its commands hold more words than the analyzer looks up")
        return hits if "/" in word or len(hits) <= _SAME_NAME_MAX else []

    def named_by(self, texts: Sequence[str]) -> tuple[set[str], set[str]]:
        """`(the listed files a command and its arguments name, what else they name that can be a script)`. This is no shell:
        every word is looked at by itself, wherever it stands, and every listed file it can be counts. The second set holds the
        words that are a path or have a script's ending and match no listed file, or that start outside every repository (`/`,
        `~`), so that a listed file with the same end does not hide them; and the first word after an interpreter that is no
        option, whatever it is. Raises `_TooMuch` past a bound."""
        found: set[str] = set()
        names: set[str] = set()
        before, run = "", False  # the word before; an interpreter's name came and no word but options since
        for text in texts:
            for one in _with_blanks(text):
                if len(one) <= _WORD_MAX:
                    found.update(self.matches(one))
            for word, gap in _words(text):
                if len(word) > _WORD_MAX:
                    raise _TooMuch(f"a word of a command is longer than {_WORD_MAX:,} characters")
                hits = self.matches(word)
                module = word if before == "-m" else word[2:] if word.startswith("-m") else ""
                if _MODULE.fullmatch(module):
                    path = module.replace(".", "/")
                    hits = [*hits, *self.matches(f"{path}.py"), *self.matches(f"{path}/__main__.py")]
                found.update(hits)
                script = run and not word.startswith("-")
                path_like = (("/" in word and _own_path(word)) or word.lower().endswith(_SCRIPT_ENDINGS)) and not (
                    "://" in word or _SYSTEM.match(posixpath.normpath(word)))
                if (script and not hits) or (path_like and (not hits or _ELSEWHERE.match(word))):
                    names.add(word.replace("\x01", "$(...)"))
                    if len(names) > _MISSING_MAX:
                        raise _TooMuch(f"its commands name more than {_MISSING_MAX} files the scan did not read")
                run = (INTERPRETER.fullmatch(word.rsplit("/", 1)[-1]) is not None or (run and not script)
                       ) and _COMMAND_END.search(gap) is None
                before = word
        return found, names


def _hooks(found: Discovery, max_bytes: int) -> Iterator[AnalysisItem]:
    documents = [document for document in found.documents
                 if (document.hooks or document.hooks_not_read) and document.error in (None, "truncated")]
    if not documents:
        return
    read = _read_files(found)
    files = _Files(found, read)
    for document in documents:
        line = document.hooks[0].line if document.hooks else None
        yield from _guarded("hooks", document.path, document.path, line,
                            lambda document=document, line=line: _hooks_of(document, line, read, files, max_bytes))


def _hook_lines(number: int, hook: HookCommand) -> list[str]:
    """One hook of the listing, every value of it masked by itself: its event and matcher, then its command. Arguments follow the
    command quoted as a shell would need them."""
    def said(value: str) -> str:
        return json.dumps(mask_credentials(value), ensure_ascii=False)

    matcher = f", matcher {said(hook.matcher)}" if hook.matcher is not None else ""
    form = ", a program and its arguments" if hook.args else ""
    command, *args = mask_arguments(hook.command, hook.args)
    command = " ".join([command, *(arg if arg == "***" else shell_quoted(arg) for arg in args)])
    return [f"hook {number}: event {said(hook.event)}{matcher}{form}", *(f"  {one}" for one in command.split("\n"))]


def _is_script(path: str, content: bytes) -> bool:
    return path.lower().endswith(analyzer.SCRIPT_EXTENSIONS) or content.startswith(b"#!")


def _is_text(content: bytes) -> bool:
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _not_sent(files: _Files, hook: HookCommand, sendable: Callable[[str], bool]) -> tuple[set[str], set[str]]:
    """`(the files of the repository to send for a hook, the names of what else it names)`. Those names are the ones the masked
    command has too: one that only the command as written has is the masked name in its place, or `***`. One that is no listed
    file and has no file's ending is masked as text is: a key can hold a `/`."""
    found, names = files.named_by((hook.command, *hook.args))
    sent = {path for path in found if sendable(path)}
    listed = found - sent
    names |= listed
    masked = mask_arguments(hook.command, hook.args, name=True)
    if names and masked != [hook.command, *hook.args]:
        shown = set().union(*files.named_by(masked))
        hidden, instead = names - shown, {one for one in shown - names if "***" in one}
        names &= shown
        if hidden:
            names |= instead | ({"***"} if len(hidden) > len(instead) else set())
    return sent, {(mask_name if name in listed or _ENDING.search(name) else mask_credentials)(name) for name in names}


def _hooks_of(document: ConfigDocument, line: int | None, read: Mapping[str, bytes], files: _Files,
              max_bytes: int) -> AnalysisItem:
    """The hook commands as a listing, then every file they name that the scan read. A file that is no script and no text (a
    sound) is named, not sent; a script that is no text makes the item `incomplete` (`build_item_request`), and so does a search
    past its bounds."""
    lines: list[str] = []
    places: list[tuple[str, int]] = []
    named: set[str] = set()
    missing: set[str] = set()
    too_much: str | None = None
    files.left = _LOOKUP_MAX
    sendable = functools.cache(lambda path: path in read and (_is_script(path, read[path]) or _is_text(read[path])))
    for number, hook in enumerate(document.hooks, start=1):
        block = _hook_lines(number, hook)
        lines += block
        places += [(document.path, hook.line)] * len(block)
        if too_much is not None:
            continue
        try:
            sent, unseen = _not_sent(files, hook, sendable)
        except _TooMuch as reached:
            too_much = str(reached)
            continue
        named |= sent
        missing |= unseen
    texts: list[tuple[str, str | bytes]] = [(HOOK_TEXT, analyzer.MaskedText("\n".join(lines) + "\n"))]
    where: dict[str, str | tuple[tuple[str, int], ...]] = {HOOK_TEXT: tuple(places)}
    for path in sorted(named):
        name = _name(path, where)
        texts.append((name, read[path]))
        where[name] = path
    unread = None
    if document.error == "truncated":
        unread = (analyzer.NotAnalyzed("too_large", max=max_bytes, path=document.path),
                  "Not analysed: the scan did not read this file whole (its error `truncated` says why), so the analyzer cannot "
                  "read its hooks whole. Fix what that error names, or leave the file out with `exclude` in "
                  ".spellwarden/config.yml.")
    if too_much is None and len(missing) > _MISSING_MAX:
        too_much = f"its commands name more than {_MISSING_MAX} files the scan did not read"
    if unread is None and too_much is not None:
        unread = (analyzer.NotAnalyzed("too_large", max=max_bytes, path=document.path),
                  f"Not analysed: {too_much}, so the analyzer cannot say what the model would not see. Make the commands "
                  "simpler, or move them into a script of the repository.")
    extra: dict[str, list[str] | int] = {"scripts_not_read": sorted(missing)[:_MISSING_MAX]} if missing else {}
    if document.hooks_not_read:
        extra["hooks_not_read"] = document.hooks_not_read
    if any(hook.args_not_read for hook in document.hooks):
        extra["not_read"] = ["hooks.args"]
    return AnalysisItem("hooks", document.path, document.path, line, tuple(texts), where, unread, extra,
                        nothing=not document.hooks)


# --- MCP servers --------------------------------------------------------------------------------------------------------------

def _servers(found: Discovery, probes: Sequence[ProbeReport]) -> Iterator[AnalysisItem]:
    """One item per server the probe reached, from the listing it kept (`toolhash.listing_of`). A server that answered and gave
    nothing to read, not even a list (401 or 500 to every request), is `nothing` with what was not read. One that was read whole
    and holds no text is none: the report's probe section shows it."""
    where = {f"{document.path}#{server.name}": (document.path, server.line)
             for document in (*found.documents, *found.code_documents) for server in document.servers}
    for probe in sorted(probes, key=lambda one: one.item):
        if probe.status != "probed" or (probe.listing is None and not probe.not_read):
            continue
        path, line = where.get(probe.item, (probe.item.partition("#")[0], None))
        yield from _guarded("mcp-server", probe.item, path, line,
                            lambda probe=probe, path=path, line=line: _server_of(probe, path, line))


def _server_of(probe: ProbeReport, path: str, line: int | None) -> AnalysisItem | None:
    kinds = probe.listing.kinds if probe.listing is not None else {}
    hidden = False  # masking removed a part of an input schema
    texts: list[tuple[str, str | bytes]] = []
    places: dict[str, str | tuple[tuple[str, int], ...]] = {}
    for kind in ("instructions", *_NOUNS):
        lines, at, masked = _server_text(kind, kinds[kind].items) if kind in kinds else ([], [], False)
        hidden = hidden or masked
        if lines:
            texts.append((kind, analyzer.MaskedText("\n".join(lines) + "\n")))
            places[kind] = tuple(at)
    extra: dict[str, list[str] | int] = {}
    if in_part := [kind for kind in toolhash.KINDS if kind in kinds and not kinds[kind].complete]:
        extra["read_in_part"] = in_part
    if not_read := {*probe.not_read, *(("tools.inputSchema",) if hidden else ())}:
        extra["not_read"] = sorted(not_read)
    if not texts and not extra:
        return None
    return AnalysisItem("mcp-server", probe.item, path, line, tuple(texts), places, None, extra, nothing=not texts)


def _one_kind_of_line_end(text: str) -> list[str]:
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


_JSON_PART = re.compile(r'"(?:[^"\\]|\\.)*"(?P<key>\s*:)?|[{}\[\],]|[^\s"{}\[\],:]+', re.DOTALL)
# The members of a schema whose value is a value of the property itself, as against a text about it; the ones that hold
# properties or schemas by name; and the ones that hold a further schema of the same property.
_SCHEMA_VALUES = frozenset(("default", "const", "enum", "example", "examples"))
_SCHEMA_NAMES = frozenset(("properties", "patternProperties", "$defs", "definitions", "dependentSchemas"))
_SCHEMA_PARTS = frozenset(("anyOf", "oneOf", "allOf", "not", "if", "then", "else", "items", "prefixItems", "additionalItems",
                           "unevaluatedItems", "contains", "additionalProperties", "unevaluatedProperties"))


@functools.lru_cache(maxsize=4096)
def _names_secret(name: str) -> bool:
    """Whether masking would hide any value written after `name`."""
    pair = f"{json.dumps(name, ensure_ascii=False)}: \"Zq\""
    return mask_credentials(pair) != pair


def _below(place: tuple[str, bool], name: str) -> tuple[str, bool]:
    """The place of the value of the member `name` of an object at `place`. A place is what the object is (a `schema`, the
    `names` of properties, a `value` of a property, or a `secret` one, whole) and whether its nearest property, or the member it
    is, is named like a secret."""
    kind, secret = place
    if kind == "secret":
        return place
    if kind == "value" or (kind == "schema" and name in _SCHEMA_VALUES):
        return ("secret", True) if (_names_secret(name) if kind == "value" else secret) else ("value", False)
    if kind == "schema" and name in _SCHEMA_NAMES:
        return "names", False
    if kind == "schema" and name in _SCHEMA_PARTS:
        return place
    return "schema", _names_secret(name)


def _masked_json(text: str) -> tuple[str, bool]:
    """The JSON `text` with each string masked by itself, and whether that removed anything. A string or number is hidden whole
    when its member is named like a secret; and the default, an example or an allowed value of a property that is, hidden whole
    at any depth (`null` and an empty string are no value). One pass with a stack of the open members, so no depth fails."""
    removed = False
    places: list[tuple[str, bool]] = [("schema", False)]
    place = places[0]  # of the next value: an array's is that of its items

    def part(match: re.Match) -> str:
        nonlocal removed, place
        token = match.group(0)
        if token in ("{", "["):
            places.append(place)
            return token
        if token in ("}", "]"):
            if len(places) > 1:
                places.pop()
            place = places[-1]
            return token
        if token == ",":
            return token
        literal = token if match.group("key") is None else token[:token.rindex('"') + 1]
        try:
            value = json.loads(literal)
        except ValueError:
            value = literal
        if match.group("key") is not None:
            place = _below(places[-1], value)
            shown = mask_credentials(value)
        elif value is None or value == "" or (isinstance(value, bool) and place[0] != "secret"):
            return token
        else:
            shown = "***" if place[1] else mask_credentials(value) if isinstance(value, str) else value
        if shown == value:
            return token
        removed = True
        return json.dumps(shown, ensure_ascii=False) + token[len(literal):]

    return _JSON_PART.sub(part, text), removed


def _schema_lines(fields: Mapping) -> tuple[list[str], bool]:
    """A tool's input schema, whole, as JSON with a line per member, or as the text the listing holds of one nested deeper than
    `toolhash.MAX_SCHEMA_DEPTH` (so no recursion here goes deeper) or that has no canonical form; and whether masking removed a
    part of it."""
    schema = fields.get("input_schema")
    text = fields.get("input_schema_text") if schema is None else json.dumps(schema, indent=1, sort_keys=True, ensure_ascii=False)
    if text is None:
        return [], False
    masked, removed = _masked_json(text)
    first, *rest = _one_kind_of_line_end(masked)
    return [f"  input schema: {first}", *(f"    {line}" for line in rest)], removed


def _server_text(kind: str, listed: Sequence[toolhash.ListedItem]) -> tuple[list[str], list[tuple[str, int]], bool]:
    """The lines of one kind's text, the place of each, and whether masking removed a part of an input schema. Only a line the
    scanner writes starts at the margin: a server's own lines are indented, so a description cannot pass for another entry. Each
    value is masked on its own, so that the lines stay the ones counted here."""
    lines: list[str] = []
    places: list[tuple[str, int]] = []
    hidden = False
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
            if kind == "tools":
                schema, removed = _schema_lines(fields)
                block += schema
                hidden = hidden or removed
        lines += block
        places += [(place, number) for number in range(1, len(block) + 1)]
    return lines, places, hidden


__all__ = ["HOOK_TEXT", "AnalysisItem", "items"]
