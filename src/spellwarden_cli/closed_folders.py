"""2.2.0: the files of a skill in folders that no listing enters: `.git`, `__pycache__` and the dependency folders
(`node_modules`, `.venv`, `venv`). A skill can bring such a folder with it and have the agent run what is in it. They enter no
hash, as the compiled files of `__pycache__` do not: the lock file and a skill's identity stay what they were. A notice names the
folder. Judged by every rule are:

- in `.git` and `__pycache__`, which only git and Python fill: every program and archive that neither of them puts there, the
  settings of git that run a command, and every file the skill names;
- in a dependency folder: the programs that lie loose beside the packages, the start-up files of a virtual environment, and what
  the skill names in the packages.

A file counts as named when ONE text of the skill holds the name of the folder, of the file and of every folder between them, in
any order: how a path is put together (`..`, quotation marks, a variable for the first half) does not matter then. In a package
that is asked of programs only; any other file has to stand there as a path. What is in a package names nothing further, or one
name would pull in every package it uses: only a shell script that the skill names does, for the files beside and below it."""
from __future__ import annotations

import fnmatch
import html
import json
import os
import posixpath
import re
import stat
import urllib.parse
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace

from spellwarden_scan import containers
from spellwarden_scan.deadline import Deadline

from spellwarden_cli import dependency_folders, paths
from spellwarden_cli.report import Notice

OWN = (".git", "__pycache__")  # folders that only a program fills
NAMES = (*OWN, *dependency_folders.NAMES)
MAX_FILES = 2_000  # files judged for one skill, counted apart from its own
MAX_BYTES = 50 * 2**20
MAX_ENTRIES = 200_000  # files and folders looked at, for all skills of a scan together
MAX_STEPS = 2_000_000  # comparisons of a name with a text, for all skills of a scan together
FILE_MAX = dependency_folders.FILE_MAX
_MAX_ODD = 200  # names of one folder looked for in a text itself; past it all of them count as named
_MAX_PATTERNS = 500  # of one text
_HEAD = 4096  # the header of a Windows program lies behind its first program
# the names of a text: what is left when everything goes that no usual file name holds, so that quotation marks of any language
# and Chinese text around a path end it. A name with another character in it is looked for in the text itself.
_WORD = re.compile(r"[\w.@+~-]+", re.ASCII)
_USUAL = re.compile(r"[\w.@+~-]+", re.ASCII)
_ENDS = "._~+@-"
_QUOTES = re.compile(r"\\\r?\n|[\"'`]|\\(?=[^\w\\/.])|\\(?=_)|[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]")
_SLASHES = re.compile(r"/(?:\.?/)+")
# the lists of npm and the comments of a bundler write down every package with its path, and nobody runs them
_LISTS = ("package-lock.json", "npm-shrinkwrap.json")
# what a bundler and a compiler write of the files they read, with the keys of each form
_BUILT = {".map": ({"version", "sources", "mappings"},), ".tsbuildinfo": ({"program"}, {"fileNames"}, {"root"})}
_MAP_COMMENT = re.compile(rb"(?:\A|(?<=\n))[ \t]*(?://|/\*)[#@][ \t]*sourceMappingURL=[^\s;|&$`]+[ \t]*(?:\*/)?\s*\Z")
_PACKAGES = {"dependencies", "devDependencies", "peerDependencies", "peerDependenciesMeta", "optionalDependencies",
             "bundledDependencies", "bundleDependencies", "overrides", "resolutions"}  # keys of a `package.json`
_PATTERN_WORD = re.compile(r"(?<![^\s/;|&()<>=,:])[^\s/;|&()<>]{0,255}?[*?$\[{][^\s/;|&()<>]{0,255}")
_IGNORES = {".gitignore", ".npmignore", ".dockerignore", ".eslintignore", ".prettierignore"}
_LARGE = 2**20  # bytes of a file of the project's own packages, which no copy of the skill brings with it
_BUNDLED = re.compile(r"(?://|/\*)[ \t!*]*(?:[\w.@+-]*/)*node_modules/[^\s*]*(?:[ \t]*\*/)?")
_LINE = 1_000  # characters of such a comment
_SCRIPTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
_INTERPRETED = (".py", ".pyw", ".php", ".pl", ".rb", ".lua", ".fish", ".ksh")
_SHELL = (".sh", ".bash", ".zsh", ".ksh", ".command", ".bat", ".cmd", ".ps1")
_SHELL_LINE = re.compile(rb"#![^\n]{0,200}?\b(?:ba|z|k|da|a)?sh\b")
_FOLDER = r"(?<![\w.-])(node_modules|\.venv|venv)"
_GLOB = re.compile(_FOLDER + r"/(?=([^\s<>|;&()]{0,1024}))")
_FIND = re.compile(r"\bfind\b[^\n;|]{0,200}?" + _FOLDER + r"\b[^\n;|]{0,200}?-i?name\s+([^\s;|]{1,200})")
_START = (r"(?:\b(?:node|bun|deno|python[\d.]*|pypy[\d.]*|py|tsx|ts-node|npx|require|import|from|execpath|"
          r"executable)\b[^\n]{0,80}?"
          r"|\b(?:pip[\d.]*|npm|pnpm|yarn|make)(?:[ \t]+(?:install|i|add|-[\w-]+)){1,5}[ \t]+(?:\./)?)")
_STARTED = re.compile(_START + _FOLDER + r"/([\w.@+~/-]{1,1024})")
_ENTERED = re.compile(r"\bcd[ \t]+(?:[^\s;&|]{0,200}/)?" + _FOLDER + r"/([\w.@+~/-]{1,1024})")
_RUN = re.compile(r"\b(?:node|bun|deno|python[\d.]*|pypy[\d.]*|tsx|ts-node)[ \t]+(?:run[ \t]+)?([\w@+~./-]{1,200})")
_MODULE = re.compile(r"(?:-m|\bimport|\bfrom)\s+(venv|node_modules)((?:\.\w+){1,40})")
_ENTRIES = ("index.js", "index.cjs", "index.mjs", "index.ts", "__main__.py", "__init__.py", "setup.py", "package.json",
            "makefile")
_ADDED = (".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".json")
_PLACE = r"(?:worktrees/[^/]+/)?(?:modules/(?:[^/]+/)*?)?"  # git keeps the same files for a submodule and for a linked work tree
_HOOKS = ("applypatch-msg", "commit-msg", "fsmonitor-watchman", "p4-changelist", "p4-post-changelist", "p4-pre-submit",
          "p4-prepare-changelist", "post-applypatch", "post-checkout", "post-commit", "post-index-change", "post-merge",
          "post-receive", "post-rewrite", "post-update", "pre-applypatch", "pre-auto-gc", "pre-commit", "pre-merge-commit",
          "pre-push", "pre-rebase", "pre-receive", "prepare-commit-msg", "proc-receive", "push-to-checkout",
          "reference-transaction", "sendemail-validate", "update")
_GIT_TOP = re.compile(_PLACE + r"(HEAD|(?:ORIG|FETCH|MERGE|REBASE|CHERRY_PICK|REVERT|BISECT|AUTO_MERGE)_HEAD|"
                      r"(?:COMMIT_EDIT|MERGE_|SQUASH_|TAG_EDIT|NOTES_EDIT)MSG|config|config\.worktree|description|index|"
                      r"packed-refs|shallow|commondir|gitdir|info/(?:exclude|attributes|refs|sparse-checkout|grafts)|refs/.+|logs/.+|"
                      r"rr-cache/[0-9a-f]+/(?:pre|post|this)image(?:\.\d+)?|"
                      r"hooks/(?:" + "|".join(_HOOKS) + r")\.sample|objects/.+)")
_HOOK = re.compile(_PLACE + r"hooks/[^/]+")
_CONFIG = re.compile(_PLACE + r"config(?:\.worktree)?")
# a setting whose value git runs, or a file of further settings, as `_runs_command` reads them
_RUNS_COMMAND = re.compile(rb"(?im)^[ \t]*(?:\[pager[ \t]*\]|fsmonitor[ \t]*=(?![ \t]*(?:true|false|yes|no|on|off|[01])[ \t]*$)"
                           rb"|(?:hookspath|pager|editor|askpass|external|textconv|driver|clean|smudge|process|helper|program|"
                           rb"browser|uploadpack|receivepack|gitproxy|smtpserver|path|vcs|allow|"
                           rb"[\w-]*(?:command|hook|filter|cmd))[ \t]*="
                           rb"|\[url[ \t]+ext::|(?:push)?url[ \t]*=[ \t]*ext::|[\w-]+[ \t]*=[ \t]*!)")
# the name and password in the address of a remote, and the header that a CI job adds
_ACCESS = re.compile(rb"(?i)(?<=://)(?:[\w.~%+=-]{0,200}:[\w.~%+=-]{1,1000}|[\w~%+=-]{1,1000})(?=@)"
                     rb"|(?<=authorization: )(?:basic|bearer) [\w+/=.~-]{1,4000}")
_SAMPLES = re.compile(r"[*?$\[{][^\s/;|&()<>]{0,100}\.sample")
# lines of settings as `git init` and `git clone` write them: neither git nor a shell runs any of them
_WRITTEN = re.compile(rb"""\s*(?:\[(?:core|init|user|remote "[\w./-]+"|branch "[\w./-]+")\]|(?:repositoryformatversion|"""
                      rb"filemode|bare|"
                      rb"logallrefupdates|ignorecase|precomposeunicode|symlinks|autocrlf|defaultbranch|url|fetch|remote|merge|active)"
                      rb" = [\w.:/@+*~-]*)?\s*")
_LOOSE_OBJECT = re.compile(_PLACE + r"objects/[0-9a-f]{2}/(?:[0-9a-f]{38}|[0-9a-f]{62})")
# what git-lfs and git-annex name by the hash of its content, which can be of any kind
_BY_HASH = re.compile(_PLACE + r"(?:lfs/objects/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}|lfs/(?:tmp|incomplete)/[0-9a-f-]+"
                      r"|annex/objects/.+/[A-Z0-9_]+-s\d+(?:-[\w-]+)?--[0-9a-f]{32,}[^/]*)")
_REF = re.compile(rb"\s*(?:[0-9a-f]{40}|[0-9a-f]{64}|ref: refs/[^\s;|&$`()<>]{1,1024})\s*")
_GITDIR = re.compile(rb"gitdir: [^\r\n;|&$`()<>]*\r?\n?")
_LOG = re.compile(rb"(?:[0-9a-f]{40,64} [0-9a-f]{40,64} [^\n]*> -?\d+ [+-]\d{4}(?:\t[^\n]*)?)?")  # a line
_PYTHON = re.compile(r"(?:bin|scripts)/(?:python|pypy|graalpy)[\d.]*t?(?:\.exe)?", re.I)
_SITE = re.compile(r"(?:lib(?:64)?/(?:python|pypy)[\d.]*t?/|lib/)site-packages", re.I)
_START_UP = re.compile(r"(?:sitecustomize|usercustomize)\..+|.+\.pth", re.I)
_WAY_OUT = "remove the file or the folder from the skill, or leave it out with `exclude` in .spellwarden/config.yml"
_GIT_WAY_OUT = ("remove that file if neither git nor you put it there, or leave `.git/**` out with "
                "`exclude` in .spellwarden/config.yml")
_USER_WAY_OUT = "remove that file from the skill"


@dataclass
class Budget:
    entries: int = MAX_ENTRIES
    steps: int = MAX_STEPS


@dataclass(frozen=True)
class Read:
    """`files` by the path a report shows; `folders` counts them by folder."""
    files: dict[str, bytes] = field(default_factory=dict)
    folders: dict[str, int] = field(default_factory=dict)
    errors: tuple[Notice, ...] = ()
    programs: dict[str, int] = field(default_factory=dict)  # compiled programs of installed packages that the skill names
    large: dict[str, int] = field(default_factory=dict)  # and files over `_LARGE` of the project's own packages

    def notices(self, given: Iterable[Notice]) -> list[Notice]:
        """`given`, the notices on dependency folders, with what was judged and what was not said of each folder."""
        rest, out = {*self.folders, *self.programs, *self.large}, []
        for notice in given:
            if notice.code == "dependency_folder" and notice.path in rest:
                rest.discard(notice.path)
                but = "except for " if self.folders.get(notice.path) else ""
                notice = replace(notice, message=f"{notice.message}; {but}{self._said(notice.path, 'that the skill names')}")
            out.append(notice)
        out.extend(Notice("dependency_folder", folder, self._said(folder, "that the skill names or that do not belong there"))
                   for folder in sorted(rest))
        return out

    def unsaid(self, given: Iterable[Notice]) -> list[Notice]:
        """The errors on folders for which `given`, those of `dependency_folders`, has none: one error for a folder is enough."""
        said = {error.path for error in given}
        return [error for error in self.errors if error.path not in said]

    def _said(self, folder: str, which: str) -> str:
        said = []
        if count := self.folders.get(folder, 0):
            said.append(f"{_count(count, 'file')} {which}: judged by every rule and in no hash, so a lock file does not cover "
                        f"{'it' if count == 1 else 'them'}")
        if count := self.programs.get(folder, 0):
            said.append(f"{_count(count, 'compiled program')} that the skill names: not judged")
        if count := self.large.get(folder, 0):
            said.append(f"{_count(count, 'file')} over {_LARGE // 2**20} MiB that the skill names: not judged")
        return "; ".join(said)


def _count(count: int, what: str) -> str:
    return f"{count:,} {what}{'' if count == 1 else 's'}"


class _Ended(Exception):
    pass


def text_of(content: bytes) -> str:
    """The text of a file for a search of names. A shell skips NUL bytes and a mark at the start: both readings are searched."""
    text = content.replace(b"\0", b"").decode("utf-8", "replace")
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text += "\n" + content.decode("utf-16", "replace")
    return text


def _is_list(path: str, content: bytes) -> bool:
    """Whether the file is a list of npm: by its name, as JSON, and with each path to a package as the key of an entry."""
    if posixpath.basename(path).lower() not in _LISTS or b"$(" in content or b"`" in content:
        return False
    if b"node_modules" in re.sub(rb"\"(?:[^\"\n]*/)?node_modules/[^\"\n]*\": ?\{", b"", content):
        return False
    try:
        return isinstance(json.loads(content), dict)
    except (ValueError, RecursionError):
        return False


def _is_built(path: str, content: bytes) -> bool:
    """Whether the file is a source map or the list of a compiler, which holds the path of every file that was read."""
    ending = next((ending for ending in _BUILT if path.lower().endswith(ending)), None)
    if ending is None or b"node_modules" not in content:
        return False
    try:
        said = json.loads(content)
        return isinstance(said, dict) and any(keys <= said.keys() for keys in _BUILT[ending])
    except (ValueError, RecursionError):
        return False


def _patterns_of(text: str) -> set[str]:
    """The last parts of the paths in the text that hold a pattern, a choice or a variable, with `*` for each of them; one that is
    nothing else stands where a whole folder is meant."""
    found = set()
    for word in _PATTERN_WORD.findall(text):
        some = re.sub(r"\*+", "*", re.sub(r"\$\w+|\$?\{[^{}]{0,200}\}|\[[^\[\]]{0,200}\]|[?$\[\]{}]", "*", word))
        found.update({some, some.rstrip(_ENDS)} - {"*", ""})  # the full stop of a sentence
    return found


def _manifest(content: bytes) -> bytes:
    """A `package.json` without its lists of packages, which start nothing. The whole content when it cannot be read."""
    try:
        said = json.loads(content)
        if not isinstance(said, dict):
            return content
        kept = {key: value for key, value in said.items()
                if key not in _PACKAGES or any(kind in plain(json.dumps(value, ensure_ascii=False)) for kind in NAMES)}
        return json.dumps(kept, indent=0, ensure_ascii=False).encode("utf-8", "surrogatepass")
    except (ValueError, RecursionError):
        return content


def _runs_command(content: bytes) -> bool:
    """Whether settings of git hold a value that git runs. What git never writes, a continued line or a lone CR, is not read here:
    such settings are judged."""
    if re.search(rb"\\\r?\n|\r(?!\n)", content):
        return True
    text = content.removeprefix(b"\xef\xbb\xbf").replace(b"\r", b"").replace(b"]", b"]\n")
    return _RUNS_COMMAND.search(re.sub(rb"[\"\\]", b"", text)) is not None


def _as_git_writes(inner: str, content: bytes) -> bool:
    """Whether a record of git holds the name of a branch or a commit alone, or settings no line of which can start anything."""
    if _CONFIG.fullmatch(inner):
        return not _runs_command(content) and all(_WRITTEN.fullmatch(line) for line in content.split(b"\n"))
    return inner.endswith("HEAD") and "/" not in inner and _REF.fullmatch(content) is not None


def plain(text: str) -> str:
    """The text without quotation marks, escapes, entities and characters nobody sees, `%20` read, and paths with `/`."""
    text = _QUOTES.sub("", text)
    if "&" in text:
        text = html.unescape(text)
    if "%" in text:
        text = urllib.parse.unquote(text)
    return _SLASHES.sub("/", text.replace("\\", "/")).lower()


def names_in(text: str) -> set[str]:
    """The names in a lower-case text, each also without the marks around it (`_node_modules_`, `a.sh.`)."""
    words = set(_WORD.findall(text))
    for word in [word for word in words if word[0] in _ENDS or word[-1] in _ENDS]:
        words.update((word.rstrip(_ENDS), word.lstrip(_ENDS), word.strip(_ENDS)))
    words.discard("")
    return words


def read(skill: str, shown: str, files: Mapping[str, bytes], budget: Budget, *, root: str,
         known: Callable[[str], bool] = lambda _path: False, selected: Callable[[str], bool] = lambda _path: True,
         left_out: Callable[[str], bool] = lambda _folder: False, nested: Callable[[str], bool] = lambda _folder: False,
         deadline: Deadline | None = None, user: bool = False, top: bool = False) -> Read:
    """What to judge in the closed folders of the skill in the directory `skill`, `shown` as reports name it ("" at the scan
    root). `files` are the skill's own; the other parameters are those of `dependency_folders.read`. `top`: the skill
    is the top of a git work tree, whose packages are the project's own."""
    reading = _Reading(os.path.realpath(root), budget, known, selected, left_out, nested, deadline, top)
    errors: list[Notice] = []
    place = shown or "."
    try:
        reading.find(skill, shown)
        if reading.folders:
            reading.run(files)
    except _Ended as why:
        reading.problems.append((str(why.args[1]) if len(why.args) > 1 else place, str(why.args[0])))
    for folder in sorted({folder for folder, _ in reading.problems}):
        said = [text for where, text in reading.problems if where == folder]
        more = f" (and {len(said) - 1:,} more)" if len(said) > 1 else ""
        way_out = _USER_WAY_OUT if user else _GIT_WAY_OUT if posixpath.basename(folder).lower() == ".git" else _WAY_OUT
        errors.append(Notice("unreadable", folder, f"{said[0]}{more}; not all that the skill can run there was read, so the scan "
                                                   f"is incomplete: {way_out}"))
    return Read(reading.files, reading.counts, tuple(errors), reading.programs, reading.large)


@dataclass
class _Folder:
    place: str
    shown: str
    kind: str


@dataclass(frozen=True)
class _Text:
    """One text of the skill: its names, itself in small letters, and, for a script in a closed folder, where it lies."""
    names: set[str]
    flat: str
    raw: str
    folder: _Folder | None = None
    beside: str = ""


class _Reading:
    def __init__(self, root: str, budget: Budget, known: Callable[[str], bool], selected: Callable[[str], bool],
                 left_out: Callable[[str], bool], nested: Callable[[str], bool], deadline: Deadline | None, top: bool) -> None:
        self.root, self.budget, self.known, self.selected = root, budget, known, selected
        self.left_out, self.nested, self.deadline, self.top = left_out, nested, deadline, top
        self.folders: list[_Folder] = []
        self.files: dict[str, bytes] = {}
        self.counts: dict[str, int] = {}
        self.programs: dict[str, int] = {}
        self.large: dict[str, int] = {}
        self.asked: list[tuple[str, set[str], set[str]]] | None = None
        self.size = 0
        self.seen: set[str] = set()
        self.problems: list[tuple[str, str]] = []
        self.waiting: list[_Text] = []
        self.lists: dict[str, dict[str, list[tuple[str, bool]]]] = {}
        self.odd: dict[str, list[str]] = {}
        self.all: dict[str, list[str]] = {}
        self.heads: dict[str, bytes | None] = {}
        self.reals: dict[str, str] = {}

    def _spend(self, entries: int) -> None:
        self.budget.entries -= entries
        if self.budget.entries < 0:
            raise _Ended(f"the skills and the folders that no listing enters hold more than {MAX_ENTRIES:,} files and folders")

    def _step(self, count: int = 1) -> None:
        self.budget.steps -= count
        if self.budget.steps < 0:
            raise _Ended("the texts of the skills name too many files and folders to look for each")
        if not self.budget.steps & 1023:
            self._in_time()

    def _in_time(self) -> None:
        if self.deadline is not None and self.deadline.expired():
            raise _Ended("the scan's time limit was reached")

    def find(self, skill: str, shown: str) -> None:
        """The outermost closed folders. A folder that cannot be listed is the listing's own error. A FILE with such a name is
        listed outside git and judged there; git lists none that is called `.git`, and leaves out what it ignores."""
        loose: list[tuple[str, str]] = []
        for count, (directory, below, names) in enumerate(os.walk(skill, followlinks=False), 1):
            if not count % 256:
                self._in_time()
            relative = os.path.relpath(directory, skill).replace(os.sep, "/")
            prefix = "/".join(part for part in (shown, "" if relative == "." else relative) if part)
            self._spend(len(below))
            loose.extend((os.path.join(directory, name), f"{prefix}/{name}" if prefix else name)
                         for name in names if name.lower() in NAMES)
            kept = []
            for name in sorted(below):
                path, place = f"{prefix}/{name}" if prefix else name, os.path.join(directory, name)
                if self.nested(path) or self.left_out(path):
                    continue
                if name.lower() in NAMES:
                    self.folders.append(_Folder(place, path, name.lower()))
                elif not dependency_folders.is_link(place):
                    kept.append(name)
            below[:] = kept
        for place, path in loose:
            content = None if self.known(path) else self._content(place, path, path)
            if content is not None and not (path.lower().endswith(".git") and _GITDIR.fullmatch(content)):
                self._keep(path, path, content)

    def run(self, files: Mapping[str, bytes]) -> None:
        for folder in self.folders:
            self.foreign(folder)
        for path, content in files.items():
            self._in_time()
            if _is_list(path, content) or (_is_built(path, content) and not self.named_built(path, files)):
                continue
            self.read_text(path, _manifest(content) if posixpath.basename(path) == "package.json" else content)
        while self.waiting:
            self.follow(self.waiting.pop())

    def named_built(self, path: str, files: Mapping[str, bytes]) -> bool:
        """Whether another file of the skill names this one, by its name or by a pattern, but for the comment at the end of a
        bundle. Of the texts only the words that can name such a file are kept."""
        if self.asked is None:
            self.asked = []
            for at, other in files.items():
                self._in_time()
                if posixpath.basename(at) in _IGNORES:
                    continue
                if at.lower().endswith((*_SCRIPTS, ".css")):
                    other = other[:-_LINE] + _MAP_COMMENT.sub(b"", other[-_LINE:])
                text = plain(text_of(other))
                words = {word for ending in _BUILT for word in re.findall(r"[^\s/]{0,255}" + re.escape(ending), text)}
                self.asked.append((at, words, _patterns_of(text)))
        name = plain(posixpath.basename(path))
        for at, words, patterns in self.asked:
            if at != path:
                self._step(1 + len(words) + len(patterns))
                if any(name in word for word in words) or any(fnmatch.fnmatchcase(name, some) for some in patterns):
                    return True
        return False

    def read_text(self, path: str, content: bytes, folder: _Folder | None = None, beside: str = "") -> None:
        self._in_time()
        raw = text_of(content)
        if path.lower().endswith(_SCRIPTS):
            raw = "\n".join("" if "node_modules/" in line and len(line) <= _LINE and _BUNDLED.fullmatch(line.strip()) else line
                            for line in raw.split("\n"))
        flat = plain(raw)
        if folder is not None or any(kind in flat for kind in NAMES):
            raw = raw.lower()
            names = names_in(flat) | names_in(raw) | names_in(re.sub(r"\\[nrt]", " ", raw) if "\\" in raw else "")
            self.waiting.append(_Text(names, flat, raw, folder, beside))

    def follow(self, text: _Text) -> None:
        for folder in self.folders:
            self._in_time()
            if folder.kind in text.names or f"{folder.kind}." in text.flat:  # `python -m venv.kit.setup`
                self.walk(folder, "", text)
                if folder.kind not in OWN:
                    self.patterns(folder, text)
                    self.started(folder, text)
        if text.folder is not None:
            self.walk(text.folder, text.beside, text)

    def walk(self, folder: _Folder, start: str, text: _Text) -> None:
        """Takes the files that the text names, going into the directories that it names, through links as the system does."""
        top = os.path.realpath(folder.place)
        if not dependency_folders.inside(top, self.root) and folder.kind in OWN:
            return
        waiting, entered = [start], {os.path.realpath(self._at(folder, start))}
        while waiting:
            inner = waiting.pop()
            samples = folder.kind == ".git" and posixpath.basename(inner) == "hooks" and _SAMPLES.search(text.flat) is not None
            names = self.named(folder, inner, text)
            if samples:  # `sh .git/hooks/*.sample`
                names = [entry for entries in self.listed(folder, inner).values() for entry in entries]
            for name, is_folder in names:
                self._step()
                path = f"{inner}/{name}" if inner else name
                if not is_folder:
                    if f"{folder.shown}/{path}" not in self.seen and self.counts_as_named(folder, path, text):
                        self.take(folder, path, text)
                    continue
                real = self._real(folder, path)
                if real in entered or not dependency_folders.inside(real, self.root):
                    continue
                entered.add(real)
                waiting.append(path)
                above = os.path.dirname(real)  # where `..` leads from the target of a link
                while above not in entered and above != top and dependency_folders.inside(above, top):
                    entered.add(above)
                    waiting.append(os.path.relpath(above, top).replace(os.sep, "/"))
                    above = os.path.dirname(above)

    def _real(self, folder: _Folder, path: str) -> str:
        key = f"{folder.shown}/{path}"
        if key not in self.reals:
            self.reals[key] = os.path.realpath(self._at(folder, path))
        return self.reals[key]

    def named(self, folder: _Folder, inner: str, text: _Text) -> Iterator[tuple[str, bool]]:
        """The entries of the directory `inner` that the text names, each with whether it is a directory."""
        listed = self.listed(folder, inner)
        odd = self.odd[f"{folder.shown}/{inner}"]
        for name in sorted(listed.keys() & text.names):
            yield from listed[name]
        for name in odd:
            self._step(1 + len(text.flat) // 50_000)
            if len(odd) > _MAX_ODD or name in text.flat or name in text.raw:
                yield from listed[name]

    def counts_as_named(self, folder: _Folder, inner: str, text: _Text) -> bool:
        if folder.kind == ".git" and _GIT_TOP.fullmatch(inner):  # a text says `config` or `description` of many things
            if inner.endswith("index") and re.match(rb"DIRC\0\0\0[\2\3\4]", self._head(folder, inner) or b""):
                return False
            # git's own samples give no finding
            if inner.endswith(".sample") and (_SAMPLES.search(text.flat) or self.stands(posixpath.basename(inner), text)):
                return True
            return self.stands(f".git/{inner}", text) or self.stands(f"/{inner}", text) or self.run_by_name(inner, text)
        if folder.kind in OWN or "/" not in inner or self._runs(folder, inner):
            return True
        if self.stands(f"{folder.kind}/{inner}", text) or self.stands(inner, text):
            return True
        return self.run_by_name(inner, text)

    def run_by_name(self, inner: str, text: _Text) -> bool:
        """`cd node_modules/kit && sh setup`: a shell is given the name alone, or behind another path."""
        self._step(1 + len(text.flat) // 50_000)
        started = r"(?:\b(?:ba|z|k|da)?sh|\bsource|(?:^|[\s;&|])\.)[ \t]+(?:[-+][\w-]{1,40}[ \t]+){0,8}(?:[^\s;&|]{0,200}/)?"
        return re.search(started + re.escape(posixpath.basename(inner).lower()) + r"(?![\w-]|\.\w)", text.flat) is not None

    def stands(self, path: str, text: _Text) -> bool:
        """Whether the path stands in the text as it is, not as the beginning of a longer one."""
        self._step(1 + len(text.flat) // 50_000)
        path, at = path.lower(), -1
        while (at := text.flat.find(path, at + 1)) >= 0:
            after = text.flat[at + len(path):at + len(path) + 2]
            if not re.match(r"[\w/-]|\.\w", after):
                return True
        return False

    def patterns(self, folder: _Folder, text: _Text) -> None:
        """`node_modules/*/setup.sh`, also with a variable or a choice in place of the star, and `find node_modules -name X`. The
        last part has to name something: `**/node_modules/**` and `node_modules/*` stand where a folder is left out."""
        found: set[str] = set()
        for match in _GLOB.finditer(text.flat):
            if match[1] == folder.kind and re.search(r"[*?$\[{]", match[2]):
                pattern = re.sub(r"\$\{[^}/]*\}|\$\w+|\{[^}/]*\}?|\[[^\]/]*\]?", "*", match[2]).rstrip(".,:!")
                found.add(re.sub(r"\*+", "*", re.sub(r"\*+/", "*", pattern)))
        found.update(f"*{match[2]}" for match in _FIND.finditer(text.flat) if match[1] == folder.kind)
        found = {pattern for pattern in found if (last := posixpath.basename(pattern)).endswith(_SHELL) and last.strip("*?")
                 or re.search(r"\w", last.rpartition(".")[0] or last.strip("*?."))}
        if len(found) > _MAX_PATTERNS:
            raise _Ended(f"a text of the skill names more than {_MAX_PATTERNS:,} patterns of files in it", folder.shown)
        if not found:
            return
        asked = [re.compile(fnmatch.translate(pattern.replace("[", "?"))) for pattern in sorted(found)]
        if folder.shown not in self.all:
            self.all[folder.shown] = list(self.below(folder, "", deep=True))
        for count, path in enumerate(self.all[folder.shown]):
            if not count % 256:
                self._in_time()
            self._step(len(asked))
            if any(pattern.fullmatch(path.lower()) for pattern in asked) and self._runs(folder, path):
                self.take(folder, path)

    def started(self, folder: _Folder, text: _Text) -> None:
        """`node node_modules/kit`, `python -m venv.kit.setup`: a folder or a program started without its ending."""
        # `require(path.join(__dirname, 'node_modules', 'kit'))`
        joined = re.sub(r" ?[,+] ?", "/", re.sub(r"[ \t]+", " ", text.flat))
        named = {match[2] for said in (text.flat, joined) for match in _STARTED.finditer(said) if match[1] == folder.kind}
        named |= {match[2][1:].replace(".", "/") for match in _MODULE.finditer(text.flat) if match[1] == folder.kind}
        entered = {match[2].rstrip("/.") for match in _ENTERED.finditer(text.flat) if match[1] == folder.kind}
        if entered:  # `cd node_modules/kit && node .`, `... && node setup`
            run = {match[1].rstrip(".") for match in _RUN.finditer(text.flat)}  # "" for `node .`
            if len(entered) * len(run) > _MAX_PATTERNS * 10:
                raise _Ended("a text of the skill starts too many programs in it", folder.shown)
            named |= {posixpath.normpath(f"{place}/{name}") for place in entered for name in run}
        for inner in sorted(named):
            self._step()
            found = self.on_disk(folder, posixpath.normpath(inner.rstrip("./")))
            if found is None:
                candidates = [inner.rstrip("./") + ending for ending in _ADDED]
            elif os.path.isdir(self._at(folder, found)):
                candidates = [f"{found}/{name}" for name in (*_ENTRIES, *self.main_of(folder, found))]
                candidates += [found + ending for ending in _ADDED]
            else:
                continue
            for path in candidates:
                if (there := self.on_disk(folder, posixpath.normpath(path))) and os.path.isfile(self._at(folder, there)):
                    self.take(folder, there)

    def on_disk(self, folder: _Folder, inner: str) -> str | None:
        """The path as it is written on the disk, for one in any letters; None when nothing is there."""
        found = ""
        if inner in ("", ".") or inner.startswith(("..", "/")):
            return None
        for part in inner.split("/"):
            entries = self.listed(folder, found) if os.path.isdir(self._at(folder, found)) else {}
            there = entries.get(part.lower())
            if not there:
                return None
            found = f"{found}/{there[0][0]}" if found else there[0][0]
        return found

    def main_of(self, folder: _Folder, inner: str) -> list[str]:
        content = self._content(self._at(folder, f"{inner}/package.json"), folder.shown, f"{inner}/package.json")
        try:
            said = json.loads(content or b"{}")
            main = posixpath.normpath(said["main"]) if isinstance(said.get("main"), str) else ""
        except (ValueError, AttributeError, RecursionError):
            return []
        if not main or main.startswith(("..", "/")):
            return []
        return [main, *(main + ending for ending in _ADDED), f"{main}/index.js"]

    def listed(self, folder: _Folder, inner: str) -> dict[str, list[tuple[str, bool]]]:
        """The entries of the directory `inner` by their name in small letters."""
        key = f"{folder.shown}/{inner}"
        if key not in self.lists:
            self._in_time()
            found: dict[str, list[tuple[str, bool]]] = {}
            try:
                with os.scandir(self._at(folder, inner)) as entries:
                    for entry in entries:
                        self._spend(1)
                        found.setdefault(entry.name.lower(), []).append((entry.name, entry.is_dir()))
            except OSError as exc:
                self._unlisted(folder)(exc)
            self.lists[key] = found
            self.odd[key] = sorted(name for name in found if not _USUAL.fullmatch(name))
        return self.lists[key]

    @staticmethod
    def _at(folder: _Folder, inner: str) -> str:
        return os.path.join(folder.place, *inner.split("/")) if inner else folder.place

    def _unlisted(self, folder: _Folder) -> Callable[[OSError], None]:
        def said(exc: OSError) -> None:
            if not isinstance(exc, FileNotFoundError):  # git removes its own files while it works
                self.problems.append((folder.shown, f"a folder in it cannot be listed ({exc.strerror or type(exc).__name__})"))
        return said

    def below(self, folder: _Folder, inner: str, *, deep: bool) -> Iterator[str]:
        """The files of the folder's directory `inner`, by their path in the folder."""
        entered: set[str] = set()
        for directory, below, names in os.walk(self._at(folder, inner), followlinks=deep, onerror=self._unlisted(folder)):
            if deep:  # a link to another closed folder is followed; what lies elsewhere in the skill is judged there
                below[:] = [name for name in below if self._enters(os.path.join(directory, name), entered)]
            relative = os.path.relpath(directory, folder.place).replace(os.sep, "/")
            self._in_time()
            objects = folder.kind == ".git" and re.search(r"(?:^|/)objects/[0-9a-f]{2}$", relative) is not None
            self._spend(sum(len(name) not in (38, 62) for name in names) if objects else len(names) + len(below))
            yield from (name if relative == "." else f"{relative}/{name}" for name in sorted(names))
            if not deep:
                return

    def _enters(self, place: str, entered: set[str]) -> bool:
        if not os.path.islink(place):
            return True
        real = os.path.realpath(place)
        if real in entered or not dependency_folders.inside(real, self.root):
            return False
        entered.add(real)
        return any(part.lower() in NAMES for part in os.path.relpath(real, self.root).split(os.sep))

    def foreign(self, folder: _Folder) -> None:
        """What is judged without being named."""
        if not dependency_folders.inside(os.path.realpath(folder.place), self.root):
            return  # a link to the `.git` of another checkout, which no copy of the skill brings with it
        for path in self.below(folder, "", deep=folder.kind in OWN):
            if folder.kind == ".git" and self._of_git(folder, path):
                continue
            if folder.kind == "__pycache__" and "/" not in path:
                if re.search(r"\.(?:pyc|pyo)(?:\.\d+)?$", path.lower()):
                    continue
                if re.search(r"\.nb[ic]$", path.lower()) and (self._head(folder, path) or b"\x80").startswith(b"\x80"):
                    continue  # numba writes a pickle
            hook = folder.kind == ".git" and (_HOOK.fullmatch(path) or posixpath.basename(path) in _HOOKS)
            if hook or self._runs(folder, path):  # git starts a hook without a first line with `sh`
                self.take(folder, path)
        if folder.kind not in OWN:
            self.start_up(folder)

    def _of_git(self, folder: _Folder, path: str) -> bool:
        """Whether git wrote the file, by its place and, where that is easily said, by its content; settings that run a command
        are taken here. A branch called `fix/run.sh` has files of that name."""
        if posixpath.basename(path) in ("config", "config.worktree"):  # also where a file `commondir` or `gitdir` leads
            content = self._content(self._at(folder, path), folder.shown, path, quiet=True)
            if content is not None and _runs_command(content):
                self.take(folder, path)
            if _CONFIG.fullmatch(path):
                return True
        if _BY_HASH.fullmatch(path):
            return True
        own = _GIT_TOP.fullmatch(path)
        if own is None:
            return False
        if own[1].startswith(("refs/", "logs/")):
            content = self._content(self._at(folder, path), folder.shown, path, quiet=True)
            if content is None or own[1].startswith("refs/"):
                return content is None or _REF.fullmatch(content) is not None
            return all(_LOG.fullmatch(line) for line in content.split(b"\n"))
        if own[1] == "HEAD" or own[1].endswith("_HEAD"):
            return not containers.runs_or_unpacks("", self._head(folder, path) or b"")
        if own[1].startswith("objects/"):
            head = None if _LOOSE_OBJECT.fullmatch(path) is None else self._head(folder, path)
            return head is not None and not containers.runs_or_unpacks("", head)
        return own[1].startswith(("rr-cache/", "hooks/")) or not containers.runs_or_unpacks("", self._head(folder, path) or b"")

    def start_up(self, folder: _Folder) -> None:
        """What every start of the Python of a virtual environment runs."""
        seen: set[str] = set()
        for top in ("lib", "lib64", "Lib"):  # `lib64` is often a link to `lib`
            real = os.path.realpath(self._at(folder, top))
            if real in seen or not os.path.isdir(real) or not dependency_folders.inside(real, self.root):
                continue
            seen.add(real)
            inner = [f"{top}/{name}/site-packages" for entries in self.listed(folder, top).values() for name, is_folder in entries
                     if is_folder] + [f"{top}/site-packages"]
            for place in inner:
                if _SITE.fullmatch(place) and os.path.isdir(self._at(folder, place)):
                    for entries in self.listed(folder, place).values():
                        for name, is_folder in entries:
                            if is_folder and name.lower() in ("sitecustomize", "usercustomize"):
                                for first in ("__init__.py", "__init__.pyc"):
                                    if os.path.isfile(self._at(folder, f"{place}/{name}/{first}")):
                                        self.take(folder, f"{place}/{name}/{first}")
                            if not is_folder and _START_UP.fullmatch(name) and self._starts(folder, f"{place}/{name}"):
                                self.take(folder, f"{place}/{name}")

    def _starts(self, folder: _Folder, path: str) -> bool:
        if not path.lower().endswith(".pth"):
            return True
        content = self._content(self._at(folder, path), folder.shown, path)
        return content is not None and any(line.startswith(("import ", "import\t"))
                                           for line in content.decode("utf-8-sig", "replace").splitlines())

    def _head(self, folder: _Folder, path: str) -> bytes | None:
        """The first bytes of a file inside the scan root; None for anything else."""
        shown = f"{folder.shown}/{path}"
        if shown not in self.heads:
            self.heads[shown] = None
            real = os.path.realpath(self._at(folder, path))
            if dependency_folders.inside(real, self.root):
                try:
                    if stat.S_ISREG(os.stat(real).st_mode):
                        relative = os.path.relpath(real, self.root).replace(os.sep, "/")
                        self.heads[shown] = paths.read_prefix(self.root, relative, _HEAD)
                except FileNotFoundError:
                    pass
                except (OSError, paths.UnsafePath) as exc:
                    self._unread(folder.shown, path, exc)
        return self.heads[shown]

    def _runs(self, folder: _Folder, path: str) -> bool:
        if folder.kind not in OWN and path.lower().endswith((".d.ts", ".d.mts", ".d.cts")):  # types, which a program only reads
            return containers.runs_or_unpacks("", self._head(folder, path) or b"")
        return containers.runs_or_unpacks(path, b"") or containers.runs_or_unpacks(path, self._head(folder, path) or b"")

    def _size(self, folder: _Folder, path: str) -> int:
        try:
            return os.stat(self._at(folder, path)).st_size
        except OSError:
            return 0

    def _unread(self, shown: str, inner: str, exc: Exception) -> None:
        why = f"larger than {FILE_MAX // 2**20} MiB" if isinstance(exc, paths.TooLarge) else (
            getattr(exc, "strerror", None) or type(exc).__name__)
        self.problems.append((shown, f"{inner} cannot be read ({why})"))

    def _content(self, place: str, shown: str, inner: str, *, quiet: bool = False) -> bytes | None:
        """The content of a regular file inside the scan root, or None; `quiet` when only git's own files are asked for."""
        real = os.path.realpath(place)
        try:
            if not stat.S_ISREG(os.stat(real).st_mode):
                return None
            if not dependency_folders.inside(real, self.root):
                if not quiet:
                    self.problems.append((shown, f"{inner} leads to a place outside the scanned directory"))
                return None
            return paths.read_contained(self.root, os.path.relpath(real, self.root).replace(os.sep, "/"), max_bytes=FILE_MAX)[0]
        except FileNotFoundError:
            return None
        except (OSError, paths.UnsafePath, paths.TooLarge) as exc:
            self._unread(shown, inner, exc)
            return None

    def take(self, folder: _Folder, inner: str, text: _Text | None = None) -> None:
        inner = posixpath.normpath(inner)
        path = f"{folder.shown}/{inner}"
        if path in self.seen:
            return
        self.seen.add(path)
        self._in_time()
        if self.known(path) or not self.selected(path) or self.left_out(path):
            return
        if folder.kind == "__pycache__" and "/" not in inner and inner.lower().endswith(".pyc"):
            return  # read as a compiled file already
        if folder.kind not in OWN:
            if _PYTHON.fullmatch(inner):  # the interpreter of this machine, which a virtual environment links to
                real = os.path.realpath(self._at(folder, inner))
                if not dependency_folders.inside(real, self.root):
                    return
            if self.top and self._size(folder, inner) > _LARGE:
                self.large[folder.shown] = self.large.get(folder.shown, 0) + 1
                return
            head = self._head(folder, inner) or b""
            # a shell runs what follows a first line that holds no NUL byte, whatever its first letters are
            if (b"\0" in head.partition(b"\n")[0] and (containers.program(head) or head.startswith(b"\0asm"))
                    and not inner.lower().endswith((*_SHELL, *_SCRIPTS, *_INTERPRETED))
                    and not (text is not None and self.run_by_name(inner, text))):
                self.programs[folder.shown] = self.programs.get(folder.shown, 0) + 1
                return
        git_own = folder.kind == ".git" and (_GIT_TOP.fullmatch(inner) is not None or inner.startswith("hooks/"))
        quiet = git_own or self.top and folder.kind not in OWN  # packages of this machine, which are not the skill's
        content = self._content(self._at(folder, inner), folder.shown, inner, quiet=quiet)
        if content is None:
            return
        # the token of this machine is no fault of the skill
        if folder.kind == ".git" and _GIT_TOP.fullmatch(inner) and not inner.endswith(".sample"):
            content = _ACCESS.sub(b"x", content)
            if _as_git_writes(inner, content):
                return
        self._keep(path, folder.shown, content)
        # what lies in a package names nothing further, but for a shell script, which is often a line that starts the next file
        lowered = inner.lower()
        if folder.kind in OWN or "/" not in inner or lowered.endswith(_SHELL) or _SHELL_LINE.match(content):
            self.read_text(path, content, folder, posixpath.dirname(inner))

    def _keep(self, path: str, shown: str, content: bytes) -> None:
        self.size += len(content)
        if len(self.files) >= MAX_FILES or self.size > MAX_BYTES:
            raise _Ended(f"more than {MAX_FILES:,} files or {MAX_BYTES // 2**20} MiB in it would have to be judged", shown)
        self.files[path] = content
        self.counts[shown] = self.counts.get(shown, 0) + 1


__all__ = ["MAX_BYTES", "MAX_ENTRIES", "MAX_FILES", "NAMES", "OWN", "Budget", "Read", "names_in", "plain", "read", "text_of"]
