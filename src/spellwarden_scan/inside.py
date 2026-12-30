"""2.0.0: what a package of a registry does when it is installed and where it starts (`--inspect-packages`). Pure: the bytes of
an archive in, findings out; nothing is unpacked, run or asked for.

`judge` reads two sets of files. **What an installation runs**: the npm scripts `preinstall`, `install` and `postinstall`, a
`binding.gyp`, a `setup.py`, an in-tree build backend, a `.pth` file, and the files of the package that those name. **What the
package starts with**: its main file, its commands and its `__init__.py`. The skill rules whose behaviour no installation
needs read both, and the first set is also read for what stolen packages do there: send who the machine is to another host,
start a hidden or a fetched program, name a drop site. Of 589 ordinary packages that the rule was not shaped on, one is
reported.

An archive can be made to look different to each reader, so the files are taken as the installer takes them (`_views`): npm
drops the first folder of each name, whatever it is, pip drops one that all names share, and of two files of one name either
can win. What a bound leaves out is in `Judged.not_read`, never dropped."""

from __future__ import annotations

import bisect
import json
import posixpath
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, replace

from spellwarden_scan.deadline import Deadline, TimeLimit
from spellwarden_scan.frontmatter import FrontmatterLimit
from spellwarden_scan.model import SEVERITY_RANK
from spellwarden_scan.package import TextLimit
from spellwarden_scan.rules import RuleSet, drop_hosts
from spellwarden_scan.rules.textparse import ParserUnavailable

# The skill rules for a behaviour that no installation needs. Not among them: what an ordinary package's script says or does too
# (names an install command, reads its own settings, holds an example key)
AT_INSTALL = frozenset(f"SW-SKL-{number}" for number in ("004", "007", "008", "012", "013", "037", "043", "044", "045", "049"))
AT_START = frozenset(f"SW-SKL-{number}" for number in ("004", "008", "043", "044"))
_ONLY_READS_SO = " (from the way the line reads, which is no proof)"
FILE_MAX = 2 * 2**20  # a file past this is read for the behaviours below and not by the rules
FILES_MAX = 60
START_MAX = 2**20
STARTS_MAX = 20
SCRIPTS_MAX = 2_000  # npm scripts of one package
GLOBS_MAX = 50  # names with a `*` in them
TIME = "the time for its code was used up"
_DEPTH = 4  # how many files deep a script is followed to the files of its package
_NEAR = 4000  # characters between the question who the machine is and the connection: a library holds both somewhere
_LIBRARY = 64 * 2**10  # a Python file that a script only imports and that is larger is the library itself, with its documentation

_HOOKS = ("preinstall", "install", "postinstall")
_CODE = (".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".bash", ".bat", ".cmd", ".ps1", ".node.js")
_NAMED = re.compile(r"[\"'`]((?:\.{1,2}/)*[\w@+-][\w./@+-]{0,200})[\"'`]")
_LOADS = re.compile(  # what Node loads whatever it is called
    r"\b(?:require\s{0,20}\(|import\b(?:\s{0,20}\()?|from\b|fork\s{0,20}\()\s{0,20}[\"'`]([^\"'`\n]{1,200})[\"'`]"
)
_RUNS = re.compile(  # and what an interpreter runs: `node readme.md` runs a program
    r"\b(?:exec(?:file)?|run_path)\s{0,20}\([^\n\"'`]{0,60}[\"'`]([^\"'`\n]{1,200})[\"'`]"
    r"|\b(?:node|python3?|sh|bash|bun|deno[ ]run)(?:\.exe)?[\"'`,\s\[(]{1,10}([\w./\\@+-]{1,200})",
    re.IGNORECASE,
)
_COMPILED = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
_DATA = (".json", ".d.ts", ".css")  # not run by being named or loaded
_WORD = re.compile(r"[\w./@+\\-]{1,300}")
_IMPORTS = re.compile(
    r"^[ \t]*(?:from[ \t]+(\.{0,2}[\w.]+)[ \t]+import|import[ \t]+([\w.]+(?:[ \t]*,[ \t]*[\w.]+){0,20}))", re.MULTILINE
)

_WHO = re.compile(  # asks who or where the machine is
    r"\bos\s*\.\s*(?:hostname|userInfo|networkInterfaces)\s*\(|\bhostname\s*\(\s*\)|\buserInfo\s*\(|\bgethostname\s*\(|\bgetfqdn\s*\("
    r"|\bgetuser\s*\(|\bos\.getlogin\s*\(|\bplatform\s*\.\s*(?:node|uname)\s*\(|\buuid\.getnode\s*\(|\bwhoami\b"
    r"|\$\(\s*(?:hostname|id|uname)\b|`(?:hostname|id|uname)[^`]{0,20}`|(?<![\w$])\$?(?:HOSTNAME|COMPUTERNAME|USERNAME)\b"
    r"|/etc/(?:passwd|hostname)\b|\bifconfig\b|\bapi\.ipify\b|\bipinfo\.io\b|\bip-api\.com\b|\bhttpbin\.org/ip\b"
)
_SENDS = re.compile(
    r"\brequire\(\s*[\"'](?:node:)?(?:https?|net|dns|dgram)[\"']|\bfrom\s+[\"'](?:node:)?(?:https?|net|dns|dgram)[\"']"
    r"|\bdns(?:\.promises)?\s*\.\s*(?:lookup|resolve\w*)\s*\(|\bhttps?\s*\.\s*(?:request|get)\s*\(|(?<![\w.$])fetch\s*\(|\baxios\b\s*[.(]"
    r"|\brequests\s*\.\s*(?:get|post|put|request)\s*\(|urlopen\s*\(|\burlretrieve\s*\(|\bhttpx\.\w+\(|\bHTTPS?Connection\s*\("
    r"|\bsocket\.(?:getaddrinfo|gethostbyname|create_connection)\s*\(|\.connect\s*\(\s*\("
    r"|(?<![\w./-])(?:curl|wget|nslookup|dig|Invoke-WebRequest|iwr)\s|\bnew\s+WebSocket\s*\(|\bXMLHttpRequest\b|\blookup\s*\("
)
_HIDDEN = re.compile(
    r"\bpowershell(?:\.exe)?\b[^\n]{0,200}?\s-(?:e|en|enc|enco\w*|w|wi\w*)\b\s*(?:hidden|[a-z0-9+/=]{20,}|[\"'{$])"
    r"|-WindowStyle\s+Hidden|\.\s*(?-i:DownloadString|DownloadFile)\s*\(",
    re.IGNORECASE,
)
_FETCHED = re.compile(  # runs text that it fetched or unpacked
    r"\b(?:exec|eval)\s*\(\s*(?:\w+\s*\(\s*){0,4}(?:\w+\s*\.\s*){0,4}(?:\w*urlopen|b64decode|decompress|unhexlify|fromhex|atob)\b"
    r"|\bexec\s*\(\s*(?:Fernet|zlib|base64|marshal)\b|\b(?:exec|eval)\s*\(\s*requests\s*\.\s*get\b"
)
_SCRAMBLED = re.compile(r"\b_0x[0-9a-f]{4,6}\b")  # the names a common tool gives, and so many of them
_SCRAMBLED_NAMES = 20
_PTH = re.compile(
    r"^import[ \t].*(?:\bsubprocess\b|\bos\.system\b|\bpopen\b|\burllib\b|\bsocket\b|\bb64decode\b|\brequests\b)",
    re.MULTILINE | re.IGNORECASE,
)
_HOST = re.compile(r"(?<![\w.@-])((?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,12})(?![\w-]|\.\w|\s*\()", re.IGNORECASE)
_BEHAVIOURS = (
    ("starts a program with a hidden window, an encoded command or a download by PowerShell", _HIDDEN),
    ("runs text that it fetched or unpacked", _FETCHED),
)


@dataclass(frozen=True, slots=True)
class Seen:
    """One thing the code of a package does: where, in plain words, and the rule that saw it (None for a behaviour of this
    module)."""

    severity: str
    path: str
    line: int
    says: str
    rule_id: str | None = None


@dataclass(frozen=True, slots=True)
class Judged:
    seen: tuple[Seen, ...]
    not_read: tuple[str, ...]  # in words: what of the package was not judged
    missed: frozenset[str] = frozenset()  # files that it runs and that were not handed over; see `wanted`


def wanted(names: Iterable[str], missed: Collection[str] = ()) -> frozenset[str]:
    """The files of an archive worth reading, by name: the programs, what says which of them run, and those that an earlier
    `judge` missed."""
    ends = (*_CODE, ".pth", ".toml", ".gyp", ".cfg", "package.json")
    also = tuple(f"/{name.casefold()}" for name in missed)
    return frozenset(
        name
        for name in names
        if name.lower().endswith(ends)
        or "." not in posixpath.basename(name)
        or (
            also
            and "/".join(("", *(part for part in name.replace("\\", "/").split("/") if part != "."))).casefold().endswith(also)
        )
    )


def _top(names: Iterable[str]) -> str:
    """The folder that every file of the archive stands in, with its slash: pip leaves it out."""
    first = {name.split("/", 1)[0] if "/" in name else "" for name in names}
    return f"{first.pop()}/" if len(first) == 1 and "" not in first else ""


def _text(content: bytes) -> str:
    return content.decode("utf-8", "replace").replace("\0", "")


class _Files(dict[str, bytes]):
    """The files of a package by name; `find` also finds a name in other case, as macOS and Windows do. `missed` holds the files
    of the archive that were asked for and not handed over."""

    def __init__(self, files: Mapping[str, bytes], names: Iterable[str] = ()) -> None:
        super().__init__(files)
        self._folded = {name.casefold(): name for name in files}
        self._others = {folded: name for name in names if (folded := name.casefold()) not in self._folded}
        self.missed: set[str] = set()

    def find(self, name: str) -> str | None:
        found = name if name in self else self._folded.get(name.casefold())
        if found is None and (other := self._others.get(name.casefold())) is not None:
            self.missed.add(other)
        return found

    def text(self, name: str) -> str:
        found = self.find(name)
        return _text(self[found]) if found is not None else ""


def _views(ecosystem: str, held: Iterable[tuple[str, bytes]], names: Collection[str] = ()) -> list[_Files]:
    """The files as installers unpack them. Of two of one name the first or the last wins, the same way for the whole archive; a
    backslash is a letter or, on Windows, a separator; there and on macOS two names that differ in case are one."""
    held = list(held)
    views: list[tuple[dict[str, bytes], list[str]]] = []
    for windows in (False, True) if any("\\" in name for name in (*names, *(name for name, _content in held))) else (False,):

        def unpacked(name: str, windows: bool = windows) -> str:
            parts = (name.replace("\\", "/") if windows else name).split("/")
            # npm drops exactly the first part, whatever it is
            return "/".join(part for part in (parts[1:] if ecosystem == "npm" else parts) if part not in ("", "."))

        rows = [(name, content) for raw, content in held if (name := unpacked(raw))]
        others = [name for raw in names if (name := unpacked(raw))]
        last, spelt = dict(rows), {name.casefold(): name for name, _content in reversed(rows)}
        for view in (last, dict(reversed(rows)), {spelt[name.casefold()]: content for name, content in rows}):
            if all(view != before for before, _others in views):
                views.append((view, others))
    return [_Files(view, others) for view, others in views]


def _matches(glob: str, name: str) -> bool:
    """Whether `name` fits `glob`, whose `*` stands for anything. In one pass, whatever the two hold."""
    first, *middle, last = glob.split("*")
    at = len(first)
    if not name.startswith(first) or not name.endswith(last) or len(name) < at + len(last):
        return False
    for piece in middle:
        found = name.find(piece, at, len(name) - len(last))
        if found < 0:
            return False
        at = found + len(piece)
    return True


def _scripts(files: _Files) -> tuple[dict, dict[str, str], bool]:
    """`package.json`, the scripts of it that an installation runs with those that they start by name, and whether a bound left
    some out."""
    try:
        package = json.loads((files.text("package.json") or "{}").removeprefix("\ufeff"))
    except (ValueError, RecursionError):
        return {}, {}, False
    package = package if isinstance(package, dict) else {}
    scripts = package.get("scripts")
    scripts = {name: text for name, text in scripts.items() if isinstance(text, str)} if isinstance(scripts, dict) else {}
    held = {hook: scripts[hook] for hook in _HOOKS if hook in scripts}
    if not held or len(scripts) > SCRIPTS_MAX:
        return package, held, bool(held)
    waiting, asked, starred = list(held.values()), set(), 0
    while waiting:
        words = set(re.split(r"[\s;&|\"'`()]+", waiting.pop())) - asked  # `npm run x`, `yarn x`, `node --run x`, `run-s x:*`
        asked |= words
        globs = [word for word in words if "*" in word]
        starred += len(globs)
        if len(asked) > SCRIPTS_MAX or starred > GLOBS_MAX or any(len(glob) > 200 for glob in globs):
            return package, held, True
        for name in scripts:
            if name in words or any(_matches(glob, name) for glob in globs):
                for one in (f"pre{name}", name, f"post{name}"):
                    if one in scripts and one not in held:
                        held[one] = scripts[one]
                        waiting.append(scripts[one])
    return package, held, False


def _file(files: _Files, base: str, name: str) -> str | None:
    """The file of the package that `name` means to a script in the folder `base`."""
    path = posixpath.normpath(posixpath.join(base, name.replace("\\", "/")))
    ends = ("", ".js", ".cjs", ".mjs", ".py", "/index.js", "/__init__.py")
    return next((one for end in ends if (one := files.find(path + end)) is not None), None)


def _is_code(name: str) -> bool:
    return name.lower().endswith(_CODE) or "." not in posixpath.basename(name)


def _follow(files: _Files, starts: Iterable[str], top: str, deadline: Deadline | None = None) -> tuple[dict[str, int], bool]:
    """`starts` and the files of the package that they name in a string or import, a few steps deep: path to steps, and whether a
    bound left some out."""
    order = list(dict.fromkeys(starts))
    depth, left_out = dict.fromkeys(order, 0), len(order) > FILES_MAX
    for path in order:  # grows while it is walked
        if deadline is not None and deadline.expired():
            return {path: depth[path] for path in order[:FILES_MAX]}, True
        if len(files[path]) > FILE_MAX:
            continue  # said by `judge`
        text, base = _text(files[path]), posixpath.dirname(path)
        names = {match.group(1): False for match in _NAMED.finditer(text)}  # to whether it is run whatever its kind
        if path.lower().endswith((".py", ".pth")):
            for match in _IMPORTS.finditer(text):
                for one in (match.group(1) or match.group(2)).split(","):
                    names.setdefault(one.strip().lstrip(".").replace(".", "/"), False)
        names |= {match.group(1): not match.group(1).lower().endswith(_DATA) for match in _LOADS.finditer(text)}
        names |= {match.group(1) or match.group(2): True for match in _RUNS.finditer(text)}
        for name, runs in names.items():
            if not name or (not runs and (not _is_code(name) or name.lower().endswith(_DATA))):
                continue
            for at in dict.fromkeys((base, top)):
                one = _file(files, at, name)
                if one is None or one in depth or not (runs or (_is_code(one) and not one.lower().endswith(_DATA))):
                    continue
                if depth[path] >= _DEPTH or len(order) >= FILES_MAX:
                    left_out = True
                    continue
                depth[one] = depth[path] + 1
                order.append(one)
    return {path: depth[path] for path in order[:FILES_MAX]}, left_out


def at_install(ecosystem: str, files: _Files, deadline: Deadline | None = None) -> tuple[dict[str, int], dict[str, str], bool]:
    """`(the files an installation runs and how many steps from its start, the npm scripts by name, whether a bound left some
    out)`."""
    if ecosystem == "npm":
        _package, scripts, cut = _scripts(files)
        starts = [
            one for command in scripts.values() for word in _WORD.findall(command) if (one := _file(files, "", word)) is not None
        ]
        if (gyp := files.find("binding.gyp")) is not None:  # npm builds it when no script says otherwise, and it can run commands
            starts.append(gyp)
        paths, left_out = _follow(files, starts, "", deadline)
        return paths, scripts, left_out or cut
    top = _top(files)
    starts = [name for name in (files.find(f"{top}setup.py"),) if name is not None]
    starts += sorted(name for name in files if name.lower().endswith(".pth"))
    backend = re.search(r"^\s*backend-path\s*=\s*\[([^\]]{0,300})\]", files.text(f"{top}pyproject.toml"), re.MULTILINE)
    if backend is not None:
        for folder in re.findall(r"[\"']([^\"']+)[\"']", backend.group(1)):
            under = posixpath.normpath(posixpath.join(top, folder))
            starts += sorted(
                name
                for name in files
                if name.lower().endswith(".py") and posixpath.dirname(name) in (under, "" if under == "." else under)
            )
    paths, left_out = _follow(files, starts, top, deadline)
    return paths, {}, left_out


def at_start(ecosystem: str, files: _Files) -> list[str]:
    """The files that run when the package is used: its main file and its commands, or the `__init__.py` and `__main__.py` of
    each package that stands in no other."""
    if ecosystem != "npm":
        top = _top(files)
        roots = {"", top.rstrip("/"), f"{top}src"}  # what stands here is imported by its own name, so it is in no package
        named = [name for name in files if posixpath.basename(name) in ("__init__.py", "__main__.py")]
        folders = ((name, posixpath.dirname(posixpath.dirname(name))) for name in named)
        return sorted(name for name, above in folders if above in roots or f"{above}/__init__.py" not in files)
    package = _scripts(files)[0]
    commands = package.get("bin")
    named = [
        package.get("main") or "index.js",
        package.get("module"),
        *(commands.values() if isinstance(commands, dict) else [commands]),
    ]
    found = (_file(files, "", name) for name in named if isinstance(name, str))
    return list(dict.fromkeys(one for one in found if one is not None))


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def _who_and_sends(text: str) -> int | None:
    """Where the text asks who or where the machine is, with a connection to another host near it."""
    sends = [match.start() for match in _SENDS.finditer(text)]
    for match in _WHO.finditer(text) if sends else ():
        at = bisect.bisect_left(sends, match.start() - _NEAR)
        if at < len(sends) and sends[at] <= match.end() + _NEAR:
            return match.start()
    return None


def _behaviours(texts: Mapping[str, str], steps: Mapping[str, int], deadline: Deadline | None = None) -> tuple[list[Seen], bool]:
    """What the texts do, and whether the time was used up before the last."""
    seen: list[Seen] = []
    texts = {
        path: text
        for path, text in texts.items()
        if not (steps.get(path) and path.lower().endswith(".py")) or len(text) <= _LIBRARY
    }
    for path, text in texts.items():
        if deadline is not None and deadline.expired():
            return seen, True
        text = text[:FILE_MAX]
        if (at := _who_and_sends(text)) is not None:
            seen.append(Seen("high", path, _line(text, at), "reads who or where the machine is, and connects to another host"))
        for says, pattern in _BEHAVIOURS:
            if (match := pattern.search(text)) is not None:
                seen.append(Seen("high", path, _line(text, match.start()), says))
        names = {match.group() for match in _SCRAMBLED.finditer(text)}
        if len(names) >= _SCRAMBLED_NAMES:
            first = _SCRAMBLED.search(text)
            seen.append(
                Seen(
                    "high", path, _line(text, first.start() if first else 0), "is scrambled, so that nobody can read what it does"
                )
            )
        if path.lower().endswith(".pth") and (match := _PTH.search(text)) is not None:
            seen.append(Seen("high", path, _line(text, match.start()), "runs code each time Python starts"))
        for match in _HOST.finditer(text):
            if (kind := drop_hosts.of(match.group(1))) is not None:
                seen.append(
                    Seen(
                        "high",
                        path,
                        _line(text, match.start()),
                        f"names {match.group(1).lower()[-60:]}, a {kind} service that anybody can use without a name",
                    )
                )
                break
    return seen, False


def worst_first(seen: Iterable[Seen]) -> tuple[Seen, ...]:
    unique = {(one.path, one.rule_id, one.says): one for one in reversed(list(seen))}
    return tuple(sorted(unique.values(), key=lambda one: (SEVERITY_RANK[one.severity], one.path, one.line, one.rule_id or "")))


def judge(
    ecosystem: str,
    held: Mapping[str, bytes] | Iterable[tuple[str, bytes]],
    rules: RuleSet,
    *,
    deadline: Deadline | None = None,
    names: Collection[str] = (),
) -> Judged:
    """What the code of one archive (`archive.read_package`) does that an ordinary package does not, worst first, at most one for
    each file and rule. `names`: every file of the archive, so that one it runs and that was not handed over is said. Never raises
    for what the package holds."""
    views = _views(ecosystem, held.items() if isinstance(held, Mapping) else held, names)
    each = [_judge(ecosystem, files, rules, deadline) for files in views]
    not_read = tuple(dict.fromkeys(why for one in each for why in one.not_read)) if each else ("it holds no file",)
    return Judged(
        worst_first(one for judged in each for one in judged.seen), not_read, frozenset().union(*(one.missed for one in each))
    )


def _judge(ecosystem: str, files: _Files, rules: RuleSet, deadline: Deadline | None) -> Judged:
    from spellwarden_scan.scan import scan_skill_package

    not_read = []
    if ecosystem == "npm":
        if files.find("package.json") is None:
            not_read.append("it has no package.json where npm looks for one")
    elif not any(name.split("/", 1)[0].endswith(".dist-info") for name in files):
        if not any(files.find(f"{_top(files)}{name}") for name in ("setup.py", "pyproject.toml")):
            not_read.append("it has no setup.py or pyproject.toml where an installer looks for one")
    paths, scripts, left_out = at_install(ecosystem, files, deadline)
    if left_out:
        not_read.append(f"its installation runs more files than are followed ({FILES_MAX} files, {_DEPTH} steps)")
    if any(
        files[path].startswith(_COMPILED) or (b"\0" in files[path][:1024] and not path.lower().endswith((*_CODE, ".pth")))
        for path in paths
    ):
        not_read.append("it runs a compiled program")
    texts = {path: _text(files[path]) for path in paths}
    texts |= {f"package.json ({name})": command for name, command in scripts.items()}
    seen, late = _behaviours(texts, paths, deadline)
    if late:
        not_read.append(TIME)
    start = [path for path in at_start(ecosystem, files) if path not in paths]
    if len(start) > STARTS_MAX:
        not_read.append(f"it starts with more than {STARTS_MAX} files")
    # where it stands, the name the rules read it under, its bytes
    install = [(path, path, files[path]) for path in paths]
    install += [(f"package.json ({name})", "script.sh", command.encode("utf-8", "replace")) for name, command in scripts.items()]
    used = [(path, path, files[path]) for path in start[:STARTS_MAX]]
    for ids, severity, most, chosen in ((AT_INSTALL, "high", FILE_MAX, install), (AT_START, "medium", START_MAX, used)):
        only = RuleSet(rule for rule in rules if rule.id in ids)
        for path, name, content in chosen:  # one at a time: a file that cannot be read leaves the others
            if len(content) > most:
                not_read.append(f"a file that it runs is larger than {most // 2**20} MiB")
                continue
            name = re.sub(r"[^\x20-\x7e]", "_", name)
            try:
                result = scan_skill_package(
                    {name: content.replace(b"\0", b"")},
                    only,
                    root="",
                    kind="instructions",
                    executable_paths=frozenset({name}),
                    reviewed=False,
                    deadline=deadline,
                )
            except TimeLimit:
                not_read.append(TIME)
                break
            except (FrontmatterLimit, TextLimit, ParserUnavailable, ValueError):
                not_read.append("a file that it runs could not be read")
                continue
            for finding in result.findings:
                if SEVERITY_RANK[finding.fail_severity()] <= SEVERITY_RANK["high"]:  # also one that is only shown milder
                    title = finding.title + (_ONLY_READS_SO if finding.lowered_from else "")
                    seen.append(Seen(severity, path, finding.location.line or 1, title, finding.rule_id))
    seen = [replace(one, severity="medium") if paths.get(one.path, 0) > 1 else one for one in seen]
    missed = frozenset(files.missed)
    if missed:
        not_read.append("it runs a file of a kind that is not read")
    return Judged(worst_first(seen), tuple(dict.fromkeys(not_read)), missed)
