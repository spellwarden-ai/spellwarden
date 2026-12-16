"""What `--analyze` reads beside the skills since 1.37.0 (P6-7), each an item of its own: the instruction files (a plugin's
commands and agents among them), the hook commands of each configuration document with the local scripts they run, and, under
`--probe`, the texts each probed MCP server sent about itself. `analysis.py` sends them.

Everything here was already read by discovery or the probe: this module opens no file and makes no connection. What was not read
is therefore not sent, and the item says so, so that no entry reads as analysed though a part was left out: the files a hook
names (`scripts_not_read`), the hooks that are no shell command (`hooks_not_read`), and for a server the lists read in part
(`read_in_part`) and the lists and members not read at all (`not_read`). An item of which nothing could be read is `nothing`.
Reading a hook's command is no shell: what this module does not understand it names, and a search past its bounds
(`_LOOKUP_MAX`, `_WORD_MAX`, `_BASES_MAX`, `_MISSING_MAX`) makes the item incomplete (`_TooMuch`).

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
import os
import posixpath
import re
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from spellwarden_scan import analyzer, toolhash
from spellwarden_scan.evidence import mask_credentials, mask_name, secret_option
from spellwarden_scan.model import ConfigDocument, HookCommand, shell_quoted

from spellwarden_cli.discover import Discovery, InstructionFile
from spellwarden_cli.files import FILE_MAX
from spellwarden_cli.report import ProbeReport

HOOK_TEXT = "hook commands"  # the name of the text that lists a document's hooks
NAME_MAX = 200  # characters kept of a server's own name for a tool, prompt or resource in a span's `path`
_NOUNS = {"tools": "tool", "prompts": "prompt", "resources": "resource", "resource_templates": "resource_template"}
# The variables an agent sets to the project's or the plugin's directory when it runs a hook.
_PROJECT_VARIABLES = ("CLAUDE_PROJECT_DIR", "CURSOR_PROJECT_DIR", "GEMINI_PROJECT_DIR")
_PLUGIN_VARIABLES = ("CLAUDE_PLUGIN_ROOT", "CURSOR_PLUGIN_ROOT")
_VARIABLE = re.compile(r"(?:\$\{(\w+)(?::?[-=?+][^}/]*)?\}|\$env:(\w+)|\$(\w+)|%(\w+)%)/", re.IGNORECASE)
_TOP_LEVEL = re.compile(r"(?:\$\(|`)\s*git\s+rev-parse\s+--show-toplevel\s*(?:\)|`)")
_HERE = re.compile(r"(?:\$\(\s*pwd\s*\)|`\s*pwd\s*`|\$\{PWD\}|\$PWD)/")
_SUBSTITUTION = re.compile(r"\$\(([^()`]*)\)|`([^`]*)`")
_SUBSTITUTIONS_MAX = 16  # command substitutions inside each other that are taken apart
_QUOTED = re.compile(r"\"([^\"\n]*)\"|'([^'\n]*)'")
_TOKENS = re.compile(r">+|[;|&()\n`]+|[^\s;|&()`<>]+")
_OUTPUT_AND = re.compile(r"&>>?|>>?&|>\|")  # redirections whose `&` or `|` ends no command
_BREAKS = re.compile(r"[\s;|&()]+")
_PATH_START = re.compile(r"(?:\.{0,2}|~|\$[\w{:}]+|[A-Za-z]:|%\w+%|\x01)/")
_ASSIGNED = re.compile(r"\A\w+=")
# The programs that run the file their first argument names: their options that take code, that read the program from the standard
# input, and that take a value which is no program.
_OPTIONS = (
    (re.compile(r"(?:ba|z|da|k|fi)?sh"), re.compile(r"-[A-Za-z]*c[A-Za-z]*"), re.compile(r"-[A-Za-z]*s[A-Za-z]*"),
     re.compile(r"[-+][A-Za-z]*[oO]|--(?:rc|init-)file")),
    (re.compile(r"python[\d.]*|py"), re.compile(r"-[A-Za-z]*[cm]"), None, re.compile(r"-[WX]")),
    (re.compile(r"node|deno|bun|tsx|ts-node"), re.compile(r"-[ep]+|--eval|--print"), None,
     re.compile(r"-r|-C|-P|--(?:require|import|(?:experimental-)?loader|conditions|env-file|config|project|preload|cwd)")),
    (re.compile(r"perl|ruby"), re.compile(r"-[A-Za-z]*[eE]"), None, re.compile(r"-[ICr]")),
    (re.compile(r"php"), re.compile(r"-r"), None, re.compile(r"-[cd]")),
    (re.compile(r"pwsh|powershell"), re.compile(r"-(?:c|command|e|ec|enc|encodedcommand)", re.IGNORECASE), None,
     re.compile(r"-(?:ep|ex|executionpolicy|w|windowstyle|v|version|wd|workingdirectory|configurationname|inputformat|outputformat)",
                re.IGNORECASE)),
    (re.compile(r"source|\."), None, None, None),
)
# The word after one of these programs may be its own word for "run this": `deno run x.ts`.
_RUN_WORDS = {"deno": frozenset(("run", "test", "bench", "serve", "task", "x", "check")),
              "bun": frozenset(("run", "test", "x", "exec"))}
# The words after which a command still starts, and the programs that start one after a word of their own (none: at once).
_BEFORE_COMMAND = frozenset(("env", "exec", "sudo", "doas", "time", "timeout", "nice", "ionice", "nohup", "setsid", "stdbuf",
                             "chronic", "caffeinate", "command", "eval", "xargs", "then", "do", "else", "elif", "if", "while",
                             "until", "!", "{"))
_LAUNCHERS = {"npx": (), "bunx": (), "uvx": (), "uv": ("run",), "poetry": ("run",), "pdm": ("run",), "pipenv": ("run",),
              "rye": ("run",), "hatch": ("run",), "pipx": ("run",), "npm": ("exec", "x"), "pnpm": ("exec", "dlx"),
              "yarn": ("exec", "dlx")}
_AMOUNT = re.compile(r"[-+]?\d+(?:\.\d+)?[smhd]?")
_SCRIPT_ENDINGS = (*analyzer.SCRIPT_EXTENSIONS, ".cjs", ".mts", ".cts", ".tsx", ".jsx", ".zsh", ".fish", ".php",
                   ".lua", ".cmd", ".bat")
_ENTRY_FILES = ("index.js", "index.mjs", "index.cjs", "__main__.py")  # what a program runs of a directory it is given
_SAME_NAME_MAX = 1000
_HOME = re.compile(r"\A(?:~|\$\{?HOME\b\}?|\$env:USERPROFILE)/", re.IGNORECASE)
_COMPUTED = re.compile(r"[$\x01][^/]*")
_ANCHORED = re.compile(r"[/~$%\x01]|[A-Za-z]:/")  # a path that does not stand in the directory a command changed to
_GLOB = re.compile(r"[*?\[]")
# The directories an operating system or its package manager fills: a program there is no file of the hook's author.
_SYSTEM = re.compile(r"/(?:usr/(?:local/)?)?s?bin/|/usr/(?:lib|lib64|libexec|share)/|/lib(?:64)?/|/(?:opt/homebrew|snap)/bin/|"
                     r"/nix/store/|/dev/(?:null|std(?:in|out|err)|tty|fd/\d+)\Z|/?[a-z]:/(?:windows|program files(?: \(x86\))?)/",
                     re.IGNORECASE)
# The bounds of the search for the files one document's commands name.
_LOOKUP_MAX = 8_000_000  # characters of paths compared, about a second
_WORD_MAX = 4096  # characters of a word: the longest path an operating system takes
_BASES_MAX = 64  # the directories commands change to that are kept as places of their relative paths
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
        self.root: str | None = None  # the scan root's own path, as `_place` writes an absolute one
        if found.fileset is not None:
            self.root = posixpath.normpath("/" + os.path.abspath(found.fileset.root).replace("\\", "/").lstrip("/"))
        self.left = _LOOKUP_MAX
        self.by_name: dict[str, list[str]] = {}
        for path in sorted(self.paths):
            self.by_name.setdefault(posixpath.basename(path), []).append(path)

        self.endings: dict[str, list[str]] = {}
        self.directories = {"."}
        for path in self.paths:
            while (path := posixpath.dirname(path)) and path not in self.directories:
                self.directories.add(path)

    def ending(self, tail: str) -> list[str]:
        """The listed files whose path ends with `tail`; none for a file name over `_SAME_NAME_MAX` files have, so that a long
        command stays cheap: the caller then names the word itself."""
        if tail not in self.endings:
            same = self.by_name.get(posixpath.basename(tail), ())
            self._spend(min(len(same), _SAME_NAME_MAX) * len(tail))
            self.endings[tail] = [path for path in same if path == tail or path.endswith(f"/{tail}")
                                  ] if len(same) <= _SAME_NAME_MAX else []
        return self.endings[tail]

    def _spend(self, characters: int) -> None:
        self.left -= characters
        if self.left < 0:
            raise _TooMuch("its commands name more paths than the analyzer looks up")

    def known(self, path: str) -> list[str]:
        """The file `path` is, or the ones a program runs of the directory it is."""
        if path in self.paths:
            return [path]
        return [one for one in (posixpath.join(path, name) for name in _ENTRY_FILES) if one in self.paths]

    def named_by(self, command: str, project: str, plugin: str | None) -> tuple[set[str], set[str]]:
        """`(the listed files the command names, what else it names that can be a file)`. A path is placed below the project's or
        the plugin's variable, or, when it is relative, below both directories and each directory the command changes to: every
        listed file it can be is returned, so one of the same name hides none. The second set is why nothing is dropped in
        silence: a path below those variables or after `./`, and a program's script or a command that the scan did not list (git
        ignores it, it is gone, it is a pattern, it stands outside the repository) or that could not be placed for certain. A
        word that can be any text (`origin/main`) names nothing, and neither does a program of the system.

        The names of the second set are those of the masked command, `***` for one that only the command as written has. Raises
        `_TooMuch` past a bound."""
        found, unknown = self._read(command, project, plugin)
        masked = mask_name(command)
        if not unknown or masked == command:
            return found, unknown
        kept = self._read(masked, project, plugin)[1]
        hidden = ({one for one in kept if "***" in one} or {"***"}) if unknown - kept else set()
        return found, (unknown & kept) | hidden

    def _read(self, command: str, project: str, plugin: str | None) -> tuple[set[str], set[str]]:
        text = command.replace("\0", "\ufffd").replace("\1", "\ufffd").replace("\\ ", "\0").replace("\\", "/")
        text = _HERE.sub("./", _TOP_LEVEL.sub("${CLAUDE_PROJECT_DIR}", text))
        inner: list[str] = []  # the commands whose output is a part of a word: read as commands of their own

        def substituted(match: re.Match) -> str:
            inner.append(match.group(1) if match.group(1) is not None else match.group(2))
            return "\1"

        for _ in range(_SUBSTITUTIONS_MAX):
            text, count = _SUBSTITUTION.subn(substituted, text)
            if not count:
                break
        else:
            if _SUBSTITUTION.search(text):
                raise _TooMuch(f"a command has over {_SUBSTITUTIONS_MAX} command substitutions inside each other")
        text = _OUTPUT_AND.sub(">", "\n".join([text, *inner]))
        bases = [project, *([plugin] if plugin is not None else [])]
        found: set[str] = set()
        unknown: set[str] = set()

        def quoted(match: re.Match) -> str:
            """A quoted text with blanks is one word when it is a listed file or stands where a path does; else it is its words,
            as the code of `sh -c` is."""
            words = match.group(1) if match.group(1) is not None else match.group(2)
            if " " not in words:
                return words
            if hit := self._place(words, bases, project, plugin)[0]:
                found.update(hit)
            before = _BREAKS.split(text[max(0, match.start() - 64):match.start()].rstrip(" \t"))[-1].strip("\"'").lower()
            path = bool(hit) or before == "-file" or (not before.startswith("-") and before != "eval" and (
                _PATH_START.match(words) is not None or _options_of(before) is not None))
            return words.replace(" ", "\0") if path else words

        state, away = _Reading(), None
        for token in _TOKENS.findall(_QUOTED.sub(quoted, text)):
            if token[0] == ">":
                state.output = True
                continue
            if token[0] in ";|&()\n`":
                state = _Reading()
                away = None if ")" in token else away
                continue
            token = token.replace("\0", " ").strip("\"'")
            if not token:
                continue
            if len(token) > _WORD_MAX:
                raise _TooMuch(f"a word of a command is longer than {_WORD_MAX:,} characters")
            if state.directory:
                state.directory = False
                if token.startswith("-"):
                    continue
                places = self._directory(token, bases, project, plugin)
                # a directory outside the repository, or a computed one: a path after it may be there or, if the command came
                # back, here
                away = None if places and away is None else f"{away}/{token}" if places else token.rstrip("/") or "/"
                bases += [path for path in places if path not in bases]
                if len(bases) > _BASES_MAX:
                    raise _TooMuch(f"its commands change to more than {_BASES_MAX} directories")
                continue
            rule = state.next(token)
            hits = False
            for word in token.split("=") if "=" in token else [token]:
                for part in word.split(",") if "," in word else [word]:
                    hit, name, certain = self._place(part, bases, project, plugin)
                    found.update(hit)
                    hits = hits or bool(hit)
                    runs = rule == "any" or (rule == "path" and _looks_like_a_path(part))
                    if runs and away is not None and _ANCHORED.match(part) is None:
                        name = posixpath.normpath(f"{away}/{part}")
                    if name and (certain or runs):
                        unknown.add("$(...)" if name == "$" else name.replace("\1", "$(...)"))
            state.seen(token, hits)
            if len(unknown) > _MISSING_MAX:
                raise _TooMuch(f"its commands name more than {_MISSING_MAX} files the scan did not read")
        for module in re.findall(r"\s-m\s+([\w.]+)", text):
            path = module.replace(".", "/")
            self._spend(len(bases) * len(path))
            found.update(one for base in bases for name in (f"{path}.py", f"{path}/__main__.py")
                         if (one := posixpath.normpath(posixpath.join(base, name))) in self.paths)
        return found, unknown

    def _candidates(self, word: str, bases: Sequence[str], project: str, plugin: str | None) -> tuple[list[str], bool]:
        """Where `word` can stand, as scan-root paths, and whether it is certainly a path."""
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
            word, certain = word[variable.end():] or ".", True
        if not word or word.startswith(("/", "~")) or re.match(r"[A-Za-z]:/", word) or "$" in word or "\1" in word:
            return [], False
        self._spend(sum(len(base) + len(word) + 32 for base in bases))
        return [posixpath.normpath(posixpath.join(base, word)) for base in bases], certain

    def _directory(self, word: str, bases: Sequence[str], project: str, plugin: str | None) -> list[str]:
        """The directories of the repository `cd <word>` can lead to: the listed ones, else where the word stands below the
        project and the plugin. None for a directory outside the repository or one the command computes."""
        absolute = posixpath.normpath(word)
        if self.root is not None and f"{absolute}/".startswith(f"{self.root}/"):
            return [absolute[len(self.root) + 1:]]
        places = self._candidates(f"{word}/", bases, project, plugin)[0]
        kept = [place for place in places if place in self.directories] or places[:1 if plugin is None else 2]
        return ["" if place == "." else place for place in kept]

    def _place(self, word: str, bases: Sequence[str], project: str,
               plugin: str | None) -> tuple[list[str], str | None, bool]:
        """`(the listed files word can be, the name of the path it is when none of them is it for certain, whether it is a path
        wherever it stands)`."""
        places, certain = self._candidates(word, bases, project, plugin)
        if places:
            if hit := list(dict.fromkeys(one for place in places for one in self.known(place))):
                return hit, None, False
            return [], (places[-1] if certain else word) if places[-1] != "." else None, certain
        if "://" in word:
            return [], None, False
        computed = [match.end() for match in _COMPUTED.finditer(_HOME.sub("/", word))]
        if computed:  # a directory the command computes: every listed file with the same end may be the one
            tail = _HOME.sub("/", word)[computed[-1]:].strip("/")
            hits = self.ending(tail) if tail and not _GLOB.search(tail) else []
            return hits, word, "/" in word
        absolute = posixpath.normpath("/" + _HOME.sub("/", word).lstrip("/"))
        if _SYSTEM.match(absolute):
            return [], None, False
        if self.root is not None and absolute.startswith(f"{self.root}/") and (hit := self.known(absolute[len(self.root) + 1:])):
            return hit, None, False
        parts = absolute.strip("/").split("/")[-64:]  # the repository may stand elsewhere on the machine that runs the hook
        self._spend(len(parts) * (len(word) + 32))
        ends = ("/".join(parts[start:]) for start in range(len(parts) - 1))
        return [path for path in ends if path in self.paths], word, False


def _options_of(program: str) -> tuple | None:
    """The row of `_OPTIONS` for a program that runs a file, by its name or path."""
    name = re.sub(r"\.exe\Z", "", posixpath.basename(program).lower())
    return next((row for row in _OPTIONS if row[0].fullmatch(name)), None) if name else None


def _looks_like_a_path(word: str) -> bool:
    return not word.startswith("@") and ("/" in word or word.lower().endswith(_SCRIPT_ENDINGS))


class _Reading:
    """Where the words of one simple command stand, as far as it matters: the command itself, a program's script, or neither. It
    is no shell: an option it does not know may take the next word as its value, so that word is named and the one after it is
    still read as the script or the command."""

    def __init__(self) -> None:
        self.first = True  # a command starts here
        self.runner: tuple | None = None  # the row of `_OPTIONS` whose script is next
        self.strict = False  # a script may have been seen already: only what looks like a path is one
        self.run_words: Collection[str] = ()  # words of the program's own that may stand before what it runs
        self.launcher = False  # `run_words` must come before the command
        self.option = self.secret = self.value = False  # the last word was an option; one whose value is a secret, or no script
        self.output = self.directory = False  # the next word is the target of a redirection; of `cd`
        self.skipped = False  # the word just given is no place of a script

    def next(self, word: str) -> str | None:
        """How the next word is named when no listed file is found for it: `any`, whatever it is; `path`, when it looks like one;
        None, only when it is certainly a path."""
        self.skipped = (self.output or self.secret or self.value or word.startswith("-") or "://" in word
                        or (self.first and _ASSIGNED.match(word) is not None) or word in self.run_words)
        if self.skipped:
            return None
        if self.runner is not None:
            return "path" if self.strict else "any"
        return "path" if self.first and not self.launcher else None

    def seen(self, word: str, hit: bool) -> None:
        """Moves on past `word`; `hit`: a listed file was found for it."""
        if self.output:
            self.output = False
            return
        if word.startswith("-"):
            self._option(word)
            return
        option, self.option = self.option, False
        if self.secret or self.value:
            self.secret = self.value = False
            return
        if word in self.run_words:
            self.run_words, self.strict = (), True
            self.launcher = False
            return
        if self.skipped:  # an assignment, or an address a program runs
            self.runner = None if not self.first else self.runner
            return
        if self.runner is not None:
            if option and not hit and not _looks_like_a_path(word):
                self.strict = True
            else:
                self.runner = None
            return
        if self.first:
            self._command(word, option)

    def _option(self, word: str) -> None:
        name, has_value = word.partition("=")[0], "=" in word
        self.option = not has_value
        self.secret = not has_value and name.startswith("--") and secret_option(name[2:])
        if self.runner is None:
            return
        _, code, stdin, value = self.runner
        if code is not None and code.fullmatch(name):  # its next word is code, so a command may start there
            self.first, self.runner, self.option = True, None, False
        elif stdin is not None and stdin.fullmatch(name):
            self.runner = None
        elif value is not None and value.fullmatch(name):
            self.value = not has_value

    def _command(self, word: str, option: bool) -> None:
        name = posixpath.basename(word)
        if name in _BEFORE_COMMAND or _AMOUNT.fullmatch(word):
            return
        self.runner = _options_of(word)
        if self.runner is None and name in _LAUNCHERS:
            self.run_words = _LAUNCHERS[name]
            self.launcher = bool(self.run_words)
            return
        if self.runner is None and option:  # the value of an option of `env`, `sudo` or a launcher, or the command
            return
        self.first = self.launcher = False
        self.run_words = _RUN_WORDS.get(name, ())
        self.strict = name in _RUN_WORDS
        self.directory = name in ("cd", "pushd")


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


def _hook_lines(number: int, hook: HookCommand) -> list[str]:
    """One hook of the listing, every value of it masked by itself: its event and matcher, then its command. Arguments follow the
    command quoted as a shell would need them; the whole is masked once more, for an option and its value in two arguments."""
    def said(value: str) -> str:
        return json.dumps(mask_credentials(value), ensure_ascii=False)

    matcher = f", matcher {said(hook.matcher)}" if hook.matcher is not None else ""
    form = ", a program and its arguments" if hook.args else ""
    command = mask_credentials(hook.command)
    if hook.args:
        command = mask_credentials(" ".join([command, *(shell_quoted(mask_credentials(arg)) for arg in hook.args)]))
    return [f"hook {number}: event {said(hook.event)}{matcher}{form}", *(f"  {one}" for one in command.split("\n"))]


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
    sound) is named, not sent; a script that is no text makes the item `incomplete` (`build_item_request`), and so does a search
    past its bounds."""
    plugin = next((path for path in plugins if path == "." or document.path.startswith(f"{path}/")), None)
    base = None if plugin is None else "" if plugin == "." else plugin
    project = "" if plugin is not None else _project_of(document.path)
    lines: list[str] = []
    places: list[tuple[str, int]] = []
    named: set[str] = set()
    missing: set[str] = set()
    too_much: str | None = None
    files.left = _LOOKUP_MAX
    for number, hook in enumerate(document.hooks, start=1):
        block = _hook_lines(number, hook)
        lines += block
        places += [(document.path, hook.line)] * len(block)
        if too_much is not None:
            continue
        try:
            listed, unknown = files.named_by(hook.readings[-1], project, base)
        except _TooMuch as reached:
            too_much = str(reached)
            continue
        named |= listed
        missing.update(mask_name(one) for one in unknown)
    texts: list[tuple[str, str | bytes]] = [(HOOK_TEXT, analyzer.MaskedText("\n".join(lines) + "\n"))]
    where: dict[str, str | tuple[tuple[str, int], ...]] = {HOOK_TEXT: tuple(places)}
    for path in sorted(named):
        if path not in read or not (_is_script(path, read[path]) or _is_text(read[path])):
            missing.add(mask_name(path))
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
# The members of a schema whose value is a value of the property itself, as against a text about it.
_SCHEMA_VALUES = frozenset(("default", "const", "enum", "example", "examples"))


@functools.lru_cache(maxsize=4096)
def _names_secret(name: str) -> bool:
    """Whether masking would hide any value written after `name`."""
    pair = f"{json.dumps(name, ensure_ascii=False)}: \"Zq\""
    return mask_credentials(pair) != pair


def _masked_json(text: str) -> tuple[str, bool]:
    """The JSON `text` with each string masked by itself, and whether that removed anything. A string or number is hidden whole
    when its member is named like a secret, or it is the default, an example or an allowed value of a property that is. One pass
    with a stack of the open members, so no depth fails."""
    removed = False
    open_members: list[str] = []
    key = ""

    def part(match: re.Match) -> str:
        nonlocal removed, key
        token = match.group(0)
        if token in ("{", "["):
            open_members.append(key)
            if token == "{":
                key = ""
            return token
        if token in ("}", "]"):
            key = open_members.pop() if open_members else ""
            return token
        if token == ",":
            return token
        literal = token if match.group("key") is None else token[:token.rindex('"') + 1]
        try:
            value = json.loads(literal)
        except ValueError:
            value = literal
        if match.group("key") is not None:
            key = value
            shown = mask_credentials(value)
        elif not isinstance(value, str) and (isinstance(value, bool) or value is None):
            return token
        else:
            owner = next((one for one in reversed(open_members) if one and one != key), "")  # the property a default is of
            if _names_secret(key) or (key in _SCHEMA_VALUES and _names_secret(owner)):
                shown = "***" if value != "" else value
            else:
                shown = mask_credentials(value) if isinstance(value, str) else value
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
