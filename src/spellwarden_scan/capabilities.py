"""2.0.0: what a skill can do, as facts beside the findings, and what changed in them between two versions.

`of_package` reads every program, script and shell block of a package with the readers of SW-SKL-008 (`rules/flow.py`), which note
here each program that is started, each host that is reached, each file outside the skill's folder that is read or written, and
each environment variable that is named. The packages come from the install commands and from the manifests, the tools from
`allowed-tools`. Every entry has the first line it stands on.

A summary is no finding and no verdict: it changes no severity and no exit code. What the reader could not resolve (an address a
variable holds) and what it did not read (another language, a file past a bound) is part of the summary, so an empty list never
stands for "does nothing"."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from spellwarden_scan.deadline import TimeLimit
from spellwarden_scan.evidence import mask_credentials
from spellwarden_scan.frontmatter import FrontmatterError, FrontmatterLimit, parse_frontmatter
from spellwarden_scan.manifests import read_manifest
from spellwarden_scan.model import SkillCapabilities, SkillCapability, SkillUnread, SkillUnresolved
from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text, flow, textmap
from spellwarden_scan.rules import flow_values as fv

KINDS = ("program", "host", "reads", "writes", "variable", "package", "server", "tool")
WORDS = {
    "program": "starts",
    "host": "reaches",
    "reads": "reads",
    "writes": "writes",
    "variable": "uses the variable",
    "package": "installs",
    "server": "adds the MCP server",
    "tool": "asks for the tool",
}
READER = 1  # raised when a release reads capabilities another way, so that a comparison with an older summary can say so
MAX_ITEMS = 200  # of one kind
MAX_UNRESOLVED = 100
MAX_UNREAD = 100
TEXT_MAX = 1_000_000  # characters of one program
TEXT_TOTAL = 4_000_000  # characters of all programs of a skill

# builtins of the shell and the file and text tools every machine has: naming them says nothing. What they read and write outside
# the skill's folder is listed, and a program one of them starts (`find -exec`, `xargs`) is listed by its own name
_PLAIN = frozenset(
    """
    : . [ [[ alias awk base64 basename bg break builtin case cat cd chgrp chmod chown clear cmp column comm command compgen
    continue cp cut date declare diff dirname disown do done du df echo egrep elif else env esac eval exec exit export expr false
    fg fgrep fi file find fold for function gawk getopts grep groups hash head hostname id if in join jobs let ln local ls mapfile
    md5 md5sum mkdir mktemp more less mv nl od paste popd printenv printf pushd pwd read readarray readlink readonly realpath
    return rev rm rmdir sed select seq set sha1sum sha256sum shasum shift shopt shuf sleep sort source split stat strings sum tac
    tail tee test kill then time timeout touch tput tr trap true tty type typeset ulimit umask uname unalias uniq unset until wait
    wc which while whoami xargs xxd yes """.split()
)
_ASKS = frozenset(
    """
    [ [[ test echo printf cd pushd export dirname basename realpath readlink which command type local declare alias cp mv
    install tee scp rsync sftp curl wget find grep egrep fgrep rg sed awk gawk set eval for hash gh git """.split()
)
_CHANGES = frozenset({"rm", "rmdir", "mkdir", "touch", "chmod", "chown", "ln", "shred", "truncate", "unlink", "mkfifo", "tee"})
_NO_PROGRAM = re.compile(
    r"^[\d.]+$|^\d+-|^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$|\.(?:json|ya?ml|txt|md|html?|crt|csv|toml)$"
)
_MEDIA = re.compile(
    r"\.(?:jpe?g|png|gif|webp|svg|mp[34]|wav|webm|pdf|json|csv|txt|html?|ya?ml|gz|tar|docx?|xlsx?|pptx?)$"
)  # a file `curl` is given without an option
_PROGRAM = re.compile(r"[A-Za-z0-9_][\w.+-]{0,63}")
_VARIABLE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,99}")
# what every shell sets: no input a skill asks for
_COMMON = frozenset(
    """
    HOME PATH PWD OLDPWD USER LOGNAME SHELL TERM LANG LC_ALL TMPDIR TMP TEMP IFS BASH_SOURCE RANDOM SECONDS LINENO HOSTNAME
    OSTYPE EDITOR PS1 FUNCNAME PIPESTATUS OPTARG OPTIND REPLY UID EUID BASH_VERSION BASH_VERSINFO COLUMNS LINES PPID SHLVL
    DISPLAY NODE_ENV USERPROFILE APPDATA LOCALAPPDATA USERNAME HOMEPATH HOMEDRIVE SYSTEMROOT WINDIR PYTHONPATH ARGUMENTS
    CLAUDE_PLUGIN_ROOT CLAUDE_SKILL_DIR SKILL_DIR SKILL_ROOT CLAUDE_PROJECT_DIR CI DEBUG NO_COLOR FORCE_COLOR """.split()
)
_ROOTS = re.compile(
    r"/(?:etc|var|opt|usr|home|Users|root|Library|Applications|System|proc|sys|run|mnt|media|srv|boot|lib|dev|private|Volumes|workspace|workspaces|app|data)(?=/|$)"
)
_NOWHERE = re.compile(r"/dev/(?:null|stdin|stdout|stderr|fd\b|tty|tcp|udp|zero|u?random)|/(?:private/)?(?:var/)?tmp(?:/|$)")
_PROGRAMS = re.compile(r"/(?:usr/(?:local/)?)?s?bin/|/opt/homebrew/bin/")  # read there: a program that is started
_TEMPORARY = re.compile(r"\$\{?[\w.]*(?:tmp|temp|getcwd|cwd)", re.IGNORECASE)
# the folder of the file that names it, and the folder of the skill
_FILES_FOLDER = re.compile(r"^\$\{?(?:0(?![0-9])|BASH_SOURCE\b|[\w.]*(?:script_?dir|dirname))\w*\}?(?=/|$)", re.IGNORECASE)
_SKILLS_FOLDER = re.compile(r"^\$\{?\w*(?:SKILL_DIR|SKILL_ROOT|CLAUDE_PLUGIN_ROOT)\}?(?=/|$)", re.IGNORECASE)
_HOME = re.compile(r"^(?:\$\{?(?:HOME|USERPROFILE|homedir)\}?|%USERPROFILE%)(?=$|[/\\])", re.IGNORECASE)
_URLS = re.compile(r"(?:https?|wss?|ftp|ssh|git)://([^/\s?#\"'<>)]*)", re.IGNORECASE)  # the authority
_HOST = re.compile(r"(?=.*[a-z0-9])[a-z0-9_*-]+(?:\.[a-z0-9_-]+)*\.?|[0-9a-f:.]+", re.IGNORECASE)

# other languages a skill's programs are written in, which the reader does not follow
_OTHER = {
    ".rb": "Ruby",
    ".pl": "Perl",
    ".pm": "Perl",
    ".php": "PHP",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".swift": "Swift",
    ".c": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".cs": "C#",
    ".lua": "Lua",
    ".r": "R",
    ".jl": "Julia",
    ".scala": "Scala",
    ".ps1": "PowerShell",
    ".psm1": "PowerShell",
    ".bat": "batch",
    ".cmd": "batch",
    ".vbs": "VBScript",
    ".applescript": "AppleScript",
    ".fish": "fish",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".dart": "Dart",
    ".zig": "Zig",
    ".nim": "Nim",
    ".vue": "Vue",
    ".svelte": "Svelte",
}
_LANGUAGES = {
    "ruby": "Ruby",
    "powershell": "PowerShell",
    "shell": "fish",
    "long": "a line of more than 8,192 characters",
}  # what the floor reads
_MANIFESTS = {"package.json": "package-json", "requirements.txt": "requirements", "pyproject.toml": "pyproject"}


def _normal(path: str) -> tuple[int, str]:
    """How many folders `path` climbs above where it starts, and the rest of it, without `.`, `..` and doubled slashes."""
    climbs, parts = 0, []
    for part in path.split("/"):
        if part == "..":
            if parts:
                parts.pop()
            else:
                climbs += 1
        elif part not in ("", "."):
            parts.append(part)
    return climbs, "/".join(parts)


def _outside(text: str, source: str, *, certain: bool, written: bool) -> str | None:
    """The path `text` names when it lies outside the skill's folder, None when it is inside, no path, or a temporary file.
    `certain`: the call can only mean a file, so every absolute path is one (`/v1/items` in a command's words is not)."""
    path = fv.readable(text).strip().strip("\"'")
    if not path or re.search(r"[\n{}()|;<>\"'`]|://", path):
        return None
    path = _HOME.sub("~", path)
    if re.match(r"[A-Za-z]:[\\/]|%\w+%[\\/]", path):
        return _short(path.rstrip("\\/") or path)
    path = path.split(":", 1)[0]
    if path == "~" or path.startswith("~/"):
        climbs, rest = _normal(path[2:])
        return _short("/".join(["~", *[".."] * climbs, *([rest] if rest else [])]))
    if path.startswith("/"):
        path = "/" + _normal(path)[1]
        if _NOWHERE.match(path) or not written and _PROGRAMS.match(path) or not certain and not _ROOTS.match(path):
            return None
        return _short(path)
    depth = source.count("/")
    if _SKILLS_FOLDER.match(path):
        path, depth = _SKILLS_FOLDER.sub(".", path), 0
    path = _FILES_FOLDER.sub(".", path)
    if path.startswith("$"):
        return None
    climbs, rest = _normal(path)
    return _short("../" * climbs + rest) if climbs > depth else None


def _short(path: str) -> str:
    return path if len(path) <= 200 else path[:197] + "..."


class Facts:
    """What the readings of one package note. Every method is cheap and never fails: a word it cannot place is left out or
    unresolved."""

    def __init__(self, files: Iterable[str]) -> None:
        self.files = frozenset(files)
        self.names = frozenset(path.rsplit("/", 1)[-1] for path in self.files)
        self.functions: dict[str, set[str]] = {}  # the shell functions each file defines
        self.sources: dict[str, dict[str, int]] = {}  # the files of the skill each file sources whatever happens, and where
        self.certain = True  # whether the command that is noted runs whenever its program does
        self.started: dict[tuple[str, str], int] = {}  # each program in each file, its first line
        self.path = ""
        self.document = False
        self.typed: set[tuple[str, str]] = set()  # the programs of `started` that a document tells its reader to start
        self.broken: frozenset[int] = frozenset()  # the lines of a document's block that are not all shell
        self.found: dict[tuple[str, str], tuple[str, int]] = {}
        self.many: dict[str, int] = {}
        self.unknown: dict[tuple[str, str], tuple[int, str]] = {}
        self.unread: dict[str, str] = {}
        self.assigned: set[tuple[str, str]] = set()
        self.variables: dict[tuple[str, str], int] = {}
        self.direct: dict[str, tuple[str, int]] = {}  # programs a document tells its reader to start

    def add(self, kind: str, name: str, line: int, path: str = "") -> None:
        name = name.strip()
        if not name or len(name) > 300:
            return
        key, here = (kind, name), (path or self.path, line)
        held = self.found.get(key)
        if held is None:
            if self.many.get(kind, 0) >= 10 * MAX_ITEMS:
                return
            self.many[kind] = self.many.get(kind, 0) + 1
        if held is None or _order(here) < _order(held):
            self.found[key] = here

    def cannot(self, kind: str, line: int, text: str) -> None:
        """Something the file does not say: one entry of a kind for each file, its first line."""
        key = (kind, self.path)
        held = self.unknown.get(key)
        if held is None or line < held[0]:
            self.unknown[key] = (line, mask_credentials(text.strip())[:120])

    # --- what the readings call ------------------------------------------------------------------------------------------

    def program(self, name: str, words: Sequence[str], line: int, shown: str) -> None:
        """A command of a shell, or of a process another program starts: its name, and what its words say."""
        readable = [fv.readable(word) for word in words[:200]]
        if name == "$" and self.document:  # a prompt: the reading without it has the command
            return
        if not name or fv.HOLE in name:
            self.cannot("program", line, shown)
            if readable[:1] == ["-m"]:  # `[sys.executable, "-m", "pip", "install", ...]`
                self.installs(readable[1] if len(readable) > 1 else "", readable[2:], line)
            return
        name = name.removesuffix(".exe")
        if self.document and not self._typed(name, readable, line, shown):
            return
        if name not in _PLAIN and _PROGRAM.fullmatch(name) and not self._of_skill(name, shown):
            self.start(name, line)
        if name in ("python", "python3", "py") and readable[:1] == ["-m"] and len(readable) > 1:
            self.installs(readable[1], readable[2:], line)
        else:
            self.installs(name, readable, line)
        if name in ("echo", "printf"):
            return
        for word in words[:200]:
            for match in _URLS.finditer(word):
                for name_of_host in fv.hosts_of(match.group(1)):
                    self.host(name_of_host, line, shown)
        if name == "git" and (
            remote := next((match for word in readable if (match := re.fullmatch(r"[\w.-]+@([\w.-]+):[\w./~-]+", word))), None)
        ):
            self.host(remote[1], line, shown)
        if name == "printenv" and readable and _VARIABLE.fullmatch(readable[0]):
            self.variable(readable[0], line)
        if name in ("source", "."):
            self.file("reads", words[:1], line, shown)
            if self.certain and not self.document and words:
                self._sourced(words[0], line)
        elif name in _CHANGES:
            self.file("writes", [word for word in words if not word.startswith("-")], line, "")
        elif name not in _ASKS:
            self.file("reads", [word.partition("=")[2] if word.startswith("-") else word for word in words], line, "")

    def start(self, name: str, line: int) -> None:
        key = (name, self.path)
        if key in self.started or len(self.started) < 20 * MAX_ITEMS:
            self.started[key] = min(line, self.started.get(key, line))
            if self.document:
                self.typed.add(key)
        else:
            self.many["program"] = self.many.get("program", 0) + 1

    def _of_skill(self, name: str, shown: str) -> bool:
        """Whether the command is a file of the skill: a script by its name, any other file only by the path that leads to it."""
        if name not in self.names:
            return False
        if re.search(r"\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)$", name):
            return re.search(rf"(?:^|[\s\"'=(;|&])[~/][\w./~-]*(?<=/){re.escape(name)}(?![\w./-])", shown) is None
        for match in re.finditer(rf"([\w./-]*/){re.escape(name)}(?![\w./-])", shown):
            climbs, rest = _normal(match[1] + name)
            if not match[1].startswith("/") and shown[max(0, match.start() - 1) : match.start()] not in ("}", "~", "$"):
                if any(path == rest or path.endswith("/" + rest) for path in self.files):
                    return True
        return False

    def defines(self, names: Iterable[str]) -> None:
        """The functions a shell file defines whatever happens. A block of a document is a shell of its own."""
        if not self.document:
            self.functions.setdefault(self.path, set()).update(names)

    def _sourced(self, word: str, line: int) -> None:
        """A file of the skill that this one runs in its own shell."""
        path, folder = fv.readable(word).strip("\"'"), self.path.rpartition("/")[0]
        if _SKILLS_FOLDER.match(path):
            places = [_SKILLS_FOLDER.sub(".", path)]
        elif _FILES_FOLDER.match(path):
            places = [folder + "/" + _FILES_FOLDER.sub(".", path)]
        else:
            places = [folder + "/" + path, path] if not path.startswith(("/", "~", "$")) else []
        found = {rest for climbs, rest in map(_normal, places) if not climbs and rest in self.files}
        if len(found) == 1:
            held = self.sources.setdefault(self.path, {})
            held[found.pop()] = line

    def programs(self) -> None:
        """The programs found, without the functions of the files that a file sourced before."""
        known: dict[str, set[str]] = {}
        for (name, path), line in sorted(self.started.items(), key=lambda entry: (_order((entry[0][1], entry[1])), entry[0][0])):
            for other, since in self.sources.get(path, {}).items():
                if other not in known:
                    known[other] = self._functions_of(other)
                if since < line and name in known[other]:
                    break
            else:
                self.add("program", name, line, path)
                if (name, path) in self.typed:
                    self.direct.setdefault(name, (path, line))

    def _functions_of(self, path: str) -> set[str]:
        """The shell functions a file leaves to the one that sources it: its own and those of the files it sources."""
        found: set[str] = set()
        seen, waiting = {path}, [path]
        while waiting:
            here = waiting.pop()
            found |= self.functions.get(here, set())
            more = [other for other in self.sources.get(here, ()) if other not in seen]
            seen.update(more)
            waiting += more
        return found

    def _typed(self, name: str, words: Sequence[str], line: int, shown: str) -> bool:
        """Whether a block of a document shows a command here: such blocks also hold output, tables, requests and slash
        commands."""
        if _NO_PROGRAM.search(name) or shown.lstrip("$ ").startswith(f"/{name}"):
            return False
        if name[0].isupper() and not (words and words[0].startswith("-")) and name not in ("R", "Rscript"):
            return False
        return (
            line not in self.broken
            or "." not in name
            and re.match(rf"[\s$>#(]*(?:sudo\s+)?{re.escape(name)}(?:\s+[^=\s{{]|\s*$)", shown) is not None
        )

    def host(self, name: str, line: int, shown: str) -> None:
        name = name.strip("[]").lower().rstrip(".")
        if _MEDIA.search(name):
            return
        if "$" in name or "%" in name or not name:
            self.cannot("host", line, shown)
        elif _HOST.fullmatch(name) and ("." in name or ":" in name or attack_text.address(name) == attack_text.LOCAL):
            self.add("host", name, line)

    def hosts(self, value: fv.Value, line: int, shown: str) -> None:
        """The address of a call."""
        named = fv.hosts(value)
        for name in named:
            self.host(name, line, shown)
        if not named:
            self.cannot("host", line, shown)

    def file(self, kind: str, texts: Iterable[str], line: int, shown: str) -> None:
        """Paths that are read or written; `shown` is given when the call can only mean a file, so that an unknown one is said."""
        texts = list(texts)
        unknown = not texts
        for text in texts:
            # `<workspace>/x` in a document: a blank its reader fills in
            blank = self.document and re.search(rf"<[^<>\n]{{1,80}}>[\"']?{re.escape(text)}", shown) is not None
            path = _outside(text, self.path, certain=bool(shown) and not blank, written=kind == "writes")
            if path is not None:
                self.add(kind, path, line)
            elif text.startswith(fv.HOLE):
                named = fv.readable(text)
                if _SKILLS_FOLDER.match(named) or _FILES_FOLDER.match(named):
                    continue
                unknown = unknown or _TEMPORARY.match(named) is None or _normal(named.partition("/")[2])[0] > 0
            elif re.search(r"[\n{}()|;<>\"'`]", text) and re.match(r"\s*(?:/|~|\.\./)", text):  # a path this cannot name
                unknown = True
        if unknown and shown:
            self.cannot(kind, line, shown)

    def variable(self, name: str, line: int) -> None:
        if name not in _COMMON and _VARIABLE.fullmatch(name):
            self.variables.setdefault((self.path, name), line)

    def assign(self, name: str, value: str) -> None:
        """A name the shell text sets itself is no input, unless it is set from itself (`KEY="${KEY:-}"`)."""
        if name not in value:
            self.assigned.add((self.path, name))

    # --- packages --------------------------------------------------------------------------------------------------------

    def installs(self, name: str, words: Sequence[str], line: int) -> None:
        plain = [word for word in words if not word.startswith("-")]
        verb = plain[0] if plain else ""
        registry, taken = "", 1
        if name in ("pip", "pip2", "pip3", "pipx") and verb in ("install", "inject", "run"):
            registry = "pypi"
        elif name == "uv" and (verb == "add" or plain[:2] in (["pip", "install"], ["tool", "install"], ["tool", "run"])):
            registry, taken = "pypi", 1 if verb == "add" else 2
        elif name == "uvx":
            registry, taken = "pypi", 0
        elif name == "poetry" and verb == "add":
            registry = "pypi"
        elif (
            name in ("npm", "pnpm", "yarn", "bun")
            and verb in ("install", "i", "add", "dlx", "exec", "x")
            or name == "yarn"
            and plain[:2] == ["global", "add"]
        ):
            registry, taken = "npm", 2 if verb == "global" else 1
        elif name in ("npx", "bunx", "pnpx"):
            registry, taken = "npm", 0
        elif name in (
            "cargo",
            "gem",
            "go",
            "brew",
            "apt",
            "apt-get",
            "dnf",
            "yum",
            "apk",
            "conda",
            "mamba",
            "pacman",
            "winget",
            "choco",
            "scoop",
            "snap",
        ) and verb in ("install", "add", "reinstall", "get"):
            registry = {"apt-get": "apt", "mamba": "conda"}.get(name, name)
        if not registry:
            return
        one = name in ("npx", "bunx", "pnpx", "uvx") or verb in ("dlx", "exec", "x", "run") or plain[:2] == ["tool", "run"]
        valued = {
            "-r",
            "--requirement",
            "-c",
            "--constraint",
            "-i",
            "--index-url",
            "--extra-index-url",
            "-t",
            "--target",
            "--prefix",
            "--python",
            "-p",
            "--root",
            "--registry",
            "--from",
            "--with",
            "-f",
            "--find-links",
            "-n",
            "--name",
            "-C",
            "--cwd",
            "--features",
            "--branch",
            "--tag",
            "--rev",
        }
        given: list[str] = []
        skipping, seen = False, 0
        for word in words:
            if skipping:
                skipping = False
                continue
            if word.startswith("-"):
                source = word.partition("=")
                if source[0] in ("--from", "--with", "--package") or word == "-p" and registry == "npm":
                    given += [source[2]] if source[2] else []
                    skipping = False
                    continue
                skipping = word in valued and not source[1]
                continue
            seen += 1
            if seen <= taken:
                continue
            given.append(word)
            if one:
                break
        for word in given:
            package = _package(registry, word)
            if package:
                self.add("package", f"{registry}:{package}", line)
            elif "$" in word and self.path:
                self.cannot("package", line, " ".join([name, *words])[:120])


def _package(registry: str, word: str) -> str:
    """The name of a package without its version; empty for a folder, a file and a name that is not known."""
    word = word.strip("\"'")
    if match := re.fullmatch(r"(?:git\+)?(?:https?|ssh|git)://(?:[^/\s@]*@)?([^/\s$]+/[^\s@#$]+?)(?:\.git)?(?:[@#].*)?", word):
        return match[1]
    if registry == "npm":
        found = re.fullmatch(r"(@[\w.-]+/[\w.-]+|[A-Za-z0-9][\w.-]*)(?:@[^\s]*)?", word)
    elif registry == "go":
        found = re.fullmatch(r"([\w.-]+\.[\w-]+/[\w./-]+?)(?:/?\.\.\.)?(?:@\S*)?", word)
    elif registry == "brew":
        found = re.fullmatch(r"([\w@+.-]+(?:/[\w@+.-]+){0,2})", word)
    else:
        found = re.fullmatch(r"([A-Za-z0-9][\w.+-]*)(?:\[[\w,\s-]*\])?(?:\s*[=<>!~@].*)?", word)
    if found is None or registry in ("pypi", "npm") and re.search(r"\.(?:txt|whl|tgz|gz|zip|js|py|json)$", found[1]):
        return ""
    return found[1].lower().replace("_", "-") if registry == "pypi" else found[1]


def _order(place: tuple[str, int]) -> tuple[bool, int, str, int]:
    """The skill file first, then the files nearest to it."""
    path, line = place
    return path.rsplit("/", 1)[-1].lower() != "skill.md", path.count("/"), path, line


# --- a package -----------------------------------------------------------------------------------------------------------


def of_package(package: Package) -> SkillCapabilities:
    """The summary of one package. Never raises for its content: what stopped the reader is in `unread`."""
    held = package.shared.get("capabilities")
    if held is None:
        held = package.shared["capabilities"] = _of_package(package)
    return held


def _of_package(package: Package) -> SkillCapabilities:
    facts = Facts([unit.path for unit in (*package.text_files, *package.binary_files)])
    total = 0
    read: set[str] = set()
    try:
        for source in textmap.sources(package):
            facts.path = source.path
            if source.doubtful:
                continue
            if not source.is_tree:
                facts.unread.setdefault(source.path, f"{_LANGUAGES.get(source.kind, source.kind)} is not followed")
                continue
            total += len(source.text)
            if len(source.text) > TEXT_MAX or total > TEXT_TOTAL:
                facts.unread[source.path] = "too large for the summary"
                continue
            read.add(source.path)
            facts.document = package._is_markdown(source.path)
            facts.broken = _broken(source) if facts.document and source.lang == "bash" else frozenset()
            past = flow.note(package, source, facts)
            if past:
                facts.unread.setdefault(source.path, f"not followed past line {past}")
        _manifests(package, facts)
        _servers(package, facts)
    except TimeLimit:
        facts.unread[facts.path or package.root] = "the time limit was reached"
    for unit in package.text_files:
        language = _OTHER.get("." + unit.path.rsplit(".", 1)[-1].lower()) if "." in unit.path.rsplit("/", 1)[-1] else None
        if language and unit.path not in read:
            facts.unread.setdefault(unit.path, f"{language} is not followed")
    for binary in package.binary_files:
        if binary.path in package.executable_paths or re.search(
            r"\.(?:exe|dll|so|dylib|node|wasm|jar|pyc|bin)$", binary.path, re.IGNORECASE
        ):
            facts.unread.setdefault(binary.path, "a program in binary form")
    for (path, name), line in facts.variables.items():
        if (path, name) not in facts.assigned:
            facts.add("variable", name, line, path)
    facts.programs()
    notes = _tools(package, facts)
    return _summary(package, facts, notes)


def _broken(source: textmap.Source) -> frozenset[int]:
    """The lines the shell grammar could not read."""
    root = source.root
    if root is None or not root.has_error:
        return frozenset()
    lines: set[int] = set()
    nodes, read = [root], 0
    while nodes and read < flow.NODES:
        node = nodes.pop()
        read += 1
        if node.type == "ERROR" or node.is_missing:
            lines.update(range(source.first_line + node.start_point[0], source.first_line + node.end_point[0] + 1))
        elif node.has_error:
            nodes.extend(node.children)
    return frozenset(lines)


def _summary(package: Package, facts: Facts, notes: list[str]) -> SkillCapabilities:
    def shown(path: str) -> str:
        unit = package.member_units.get(path)
        return path if unit is None else f"{unit.container} (member {unit.member})"

    items: list[SkillCapability] = []
    left_out = 0
    for kind in KINDS:
        names = sorted(
            (name, place)
            for (held, name), place in facts.found.items()
            if held == kind
        )
        left_out += max(0, len(names) - MAX_ITEMS)
        items += [SkillCapability(kind, name, shown(path), line) for name, (path, line) in names[:MAX_ITEMS]]
    unresolved = [
        SkillUnresolved(kind, shown(path), line, text)
        for (kind, path), (line, text) in sorted(facts.unknown.items(), key=lambda entry: (KINDS.index(entry[0][0]), entry[0][1]))
    ]
    unread = [SkillUnread(shown(path), reason) for path, reason in sorted(facts.unread.items())]
    left_out += max(0, len(unresolved) - MAX_UNRESOLVED) + max(0, len(unread) - MAX_UNREAD)
    return SkillCapabilities(tuple(items), tuple(unresolved[:MAX_UNRESOLVED]), tuple(unread[:MAX_UNREAD]), left_out, tuple(notes))


def _manifests(package: Package, facts: Facts) -> None:
    for unit in package.text_files:
        name = unit.path.rsplit("/", 1)[-1]
        if name not in _MANIFESTS:
            continue
        facts.path = unit.path
        found = read_manifest(name, unit.text.encode("utf-8", "replace"), as_format=_MANIFESTS[name])
        if found.error is not None:
            facts.unread.setdefault(unit.path, "the manifest cannot be read")
            continue
        registry = "npm" if name == "package.json" else "pypi"
        for dependency in found.dependencies:
            facts.add(
                "package",
                f"{registry}:{dependency.name.lower().replace('_', '-') if registry == 'pypi' else dependency.name}",
                dependency.line or 1,
            )


def _servers(package: Package, facts: Facts) -> None:
    from spellwarden_scan.rules import skill_servers

    facts.document = False  # a declaration, not a block that shows commands
    for document, line in skill_servers.documents(package):
        facts.path = document.path
        for server in document.servers:
            row = line + (server.line or 1) - 1
            facts.add("server", server.name, row)
            if server.url:
                facts.hosts(fv.Value((server.url,)), row, server.url)
            if server.command:
                facts.program(server.command.rsplit("/", 1)[-1], [str(word) for word in server.args], row, server.command)


_TOOL = re.compile(r"[A-Za-z_][\w.:*-]*(?:\([^()]*\))?")


def _tools(package: Package, facts: Facts) -> list[str]:
    """The entries of `allowed-tools` of the skill's own file, and where they and the summary disagree."""
    unit = next(
        (
            unit
            for unit in package.text_files
            if unit.path.rsplit("/", 1)[-1].lower() == "skill.md"
            and unit.path.count("/") == (package.root.count("/") + 1 if package.root else 0)
        ),
        None,
    )
    if unit is None:
        return []
    try:
        mapping, _ = parse_frontmatter(unit.text)
    except (FrontmatterError, FrontmatterLimit):
        return []
    given = mapping.get("allowed-tools") if isinstance(mapping, Mapping) else None
    if given is None:
        return []
    texts = [str(entry) for entry in given] if isinstance(given, (list, tuple)) else [str(given)]
    tools = list(dict.fromkeys(match for text in texts[:500] for match in _TOOL.findall(text[:5000])))
    row = next((at for at, line in enumerate(unit.lines, 1) if line.lstrip("\"'").startswith("allowed-tools")), 1)
    for tool in tools:
        facts.add("tool", tool, row, unit.path)
    if any(
        tool in ("Bash", "*", "Bash(*)", "Bash(*:*)", "shell", "Shell", "Terminal", "terminal", "execute", "run_shell_command")
        for tool in tools
    ):
        return []
    granted = [match[1].strip() for tool in tools if (match := re.fullmatch(r"Bash\((.*)\)", tool))]
    covered = {re.split(r"[\s:*]", grant, maxsplit=1)[0].rsplit("/", 1)[-1] for grant in granted}
    outside = sorted(name for name in facts.direct if name not in covered)
    if not outside:
        return []
    listed = ", ".join(outside[:10]) + (f" and {len(outside) - 10} more" if len(outside) > 10 else "")
    grant = "no shell command" if not granted else f"only {', '.join(sorted(covered)[:10])}"
    return [f"allowed-tools grants {grant}, and the skill's instructions also start {listed}"]


# --- two versions --------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Change:
    """What a second version can do that the first could not, and the other way round. `uncertain` says why the lists may not be
    all."""

    added: tuple[SkillCapability, ...]
    removed: tuple[tuple[str, str], ...]
    uncertain: tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed or self.uncertain)

    def to_dict(self) -> dict:
        return {
            "added": [item.to_dict() for item in self.added],
            "removed": [{"kind": kind, "name": name} for kind, name in self.removed],
            "uncertain": list(self.uncertain),
        }


def names(summary: SkillCapabilities) -> dict[str, Any]:
    """The part of a summary a lock file keeps: names by kind, without lines, and what was not resolved or read."""
    kept: dict[str, Any] = {
        kind: listed for kind in KINDS if (listed := [item.name for item in summary.items if item.kind == kind])
    }
    unresolved = sorted({f"{entry.kind} {entry.path}" for entry in summary.unresolved})
    unread = sorted({entry.path for entry in summary.unread})
    return {
        **kept,
        **({"unresolved": unresolved} if unresolved else {}),
        **({"unread": unread} if unread else {}),
        **({"left_out": summary.left_out} if summary.left_out else {}),
    }


def change(before: Mapping[str, Any], after: SkillCapabilities) -> Change:
    """What is new and what is gone since `before`, a dict of `names`. A place that is unresolved or unread now and was not before
    can hide a capability, so it is said."""
    now = names(after)
    held = {(kind, str(name)) for kind in KINDS for name in _listed(before.get(kind))}
    added = tuple(item for item in after.items if (item.kind, item.name) not in held)
    present = {(item.kind, item.name) for item in after.items}
    removed = tuple(
        sorted((entry for entry in held if entry not in present), key=lambda entry: (KINDS.index(entry[0]), entry[1]))
    )
    uncertain = [
        f"cannot tell which {_WHICH[kind]} ({path})"
        for text in now.get("unresolved", ())
        if text not in _listed(before.get("unresolved"))
        for kind, _, path in [text.partition(" ")]
    ]
    uncertain += [f"{entry.path}: {entry.reason}" for entry in after.unread if entry.path not in _listed(before.get("unread"))]
    if after.left_out:
        uncertain.append(f"{after.left_out} entries are past the limits of the summary")
    return Change(added, removed, tuple(uncertain))


_WHICH = {
    "program": "program it starts",
    "host": "host it reaches",
    "reads": "file it reads",
    "writes": "file it writes",
    "variable": "variable it uses",
    "package": "package it installs",
    "server": "MCP server it adds",
    "tool": "tool it asks for",
}


def _listed(value: object) -> list:
    return value if isinstance(value, list) else []


def in_words(items: Iterable[tuple[str, str]], quote: str = "`") -> str:
    """`reaches `api.example.com`, starts `docker``, in the order of `KINDS`."""
    by_kind: dict[str, list[str]] = {}
    for kind, name in items:
        by_kind.setdefault(kind, []).append(f"{quote}{name}{quote}")
    parts = []
    for kind in (kind for kind in KINDS if kind in by_kind):
        *others, last = by_kind[kind]
        plural = "s" if others and kind in ("variable", "server", "tool") else ""
        parts.append(f"{WORDS[kind]}{plural} " + (f"{', '.join(others)} and {last}" if others else last))
    return ", ".join(parts)
