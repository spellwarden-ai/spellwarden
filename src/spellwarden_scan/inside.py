"""2.0.0: what a package of a registry does when it is installed and where it starts (`--inspect-packages`). Pure: the bytes of an
archive in, findings out; nothing is unpacked, run or asked for.

`judge` reads two sets of files. **What an installation runs**: the npm scripts `preinstall`, `install` and `postinstall`, a
`binding.gyp`, a `setup.py`, an in-tree build backend, a `.pth` file, and the files of the package that those name. **What the
package starts with**: its main file, its commands and its `__init__.py`. The skill rules whose behaviour no installation needs
read both, and the first set is also read for what stolen packages do there: send who the machine is to another host, start a
hidden or a fetched program, name a drop site. An ordinary package does none of it (0 of 1,091 popular ones, see
benchmarks/README.md)."""

from __future__ import annotations

import bisect
import json
import posixpath
import re
from collections.abc import Iterable, Mapping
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
FILE_MAX = 2 * 2**20  # a file past this is read for the behaviours below and not by the rules
FILES_MAX = 60
START_MAX = 256 * 2**10
_DEPTH = 4  # how many files deep a script is followed to the files of its package
_NEAR = 4000  # characters between the question who the machine is and the connection: a library holds both somewhere
_LIBRARY = 64 * 2**10  # a Python file that a script only imports and that is larger is the library itself, with its documentation

_HOOKS = ("preinstall", "install", "postinstall")
_CODE = (".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".bash", ".bat", ".cmd", ".ps1", ".node.js")
_NAMED = re.compile(r"[\"'`]((?:\.{1,2}/)*[\w@+-][\w./@+-]{0,200})[\"'`]")
_AGAIN = re.compile(r"#[0-9]+$")  # `archive.read_package` numbers the later files of one name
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


def wanted(names: Iterable[str]) -> frozenset[str]:
    """The files of an archive worth reading, by name: the programs, and what says which of them run."""
    ends = (*_CODE, ".pth", ".toml", ".gyp", ".cfg")
    return frozenset(
        name
        for name in names
        if name.lower().endswith(ends) or name.endswith("package.json") or "." not in posixpath.basename(name)
    )


def _top(names: Iterable[str]) -> str:
    """The folder that every file of the archive stands in, with its slash; npm ignores what it is called."""
    first = {name.split("/", 1)[0] if "/" in name else "" for name in names}
    return f"{first.pop()}/" if len(first) == 1 and "" not in first else ""


def _text(content: bytes) -> str:
    return content.decode("utf-8", "replace")


def _scripts(files: Mapping[str, bytes], top: str) -> tuple[dict, dict[str, str]]:
    try:
        package = json.loads(files.get(f"{top}package.json", b"{}").removeprefix(b"\xef\xbb\xbf"))
    except (ValueError, RecursionError):
        return {}, {}
    scripts = package.get("scripts") if isinstance(package, dict) else None
    held = {hook: scripts[hook] for hook in _HOOKS if isinstance(scripts.get(hook), str)} if isinstance(scripts, dict) else {}
    return package if isinstance(package, dict) else {}, held


def _file(files: Mapping[str, bytes], base: str, name: str) -> str | None:
    """The file of the package that `name` means to a script in the folder `base`."""
    path = posixpath.normpath(posixpath.join(base, name.replace("\\", "/")))
    return next(
        (
            one
            for one in (path, *(path + end for end in (".js", ".cjs", ".mjs", ".py", "/index.js", "/__init__.py")))
            if one in files
        ),
        None,
    )


def _follow(files: Mapping[str, bytes], starts: Iterable[str], top: str) -> dict[str, int]:
    """`starts` and the files of the package that they name in a string or import, a few steps deep: path to steps."""
    order = list(dict.fromkeys(starts))
    depth = dict.fromkeys(order, 0)
    for path in order:  # grows while it is walked
        if depth[path] >= _DEPTH or len(order) >= FILES_MAX or len(files[path]) > FILE_MAX:
            continue
        text, base = _text(files[path]), posixpath.dirname(path)
        names = [match.group(1) for match in _NAMED.finditer(text)]
        if path.endswith((".py", ".pth")):
            for match in _IMPORTS.finditer(text):
                names += [one.strip().lstrip(".").replace(".", "/") for one in (match.group(1) or match.group(2)).split(",")]
        for name in dict.fromkeys(names):
            for at in (base, top):
                one = _file(files, at, name) if name else None
                if (
                    one is not None
                    and one not in depth
                    and not one.endswith(".d.ts")
                    and (one.endswith(_CODE) or "." not in posixpath.basename(one))
                ):
                    depth[one] = depth[path] + 1
                    order.append(one)
    return {path: depth[path] for path in order[:FILES_MAX]}


def at_install(ecosystem: str, files: Mapping[str, bytes]) -> tuple[dict[str, int], dict[str, str]]:
    """`(the files an installation runs and how many steps from its start, the npm scripts by name)`."""
    top = _top(files)
    if ecosystem == "npm":
        _package, scripts = _scripts(files, top)
        starts = [
            one for command in scripts.values() for word in _WORD.findall(command) if (one := _file(files, top, word)) is not None
        ]
        if f"{top}binding.gyp" in files:  # npm builds it when no script says otherwise, and it can run commands
            starts.append(f"{top}binding.gyp")
        return _follow(files, [one for one in starts if not one.endswith("package.json")], top), scripts
    starts = [name for name in (f"{top}setup.py",) if name in files]
    starts += sorted(name for name in files if name.endswith(".pth"))
    backend = re.search(r"^\s*backend-path\s*=\s*\[([^\]]{0,300})\]", _text(files.get(f"{top}pyproject.toml", b"")), re.MULTILINE)
    if backend is not None:
        for folder in re.findall(r"[\"']([^\"']+)[\"']", backend.group(1)):
            under = posixpath.normpath(posixpath.join(top, folder))
            starts += sorted(
                name
                for name in files
                if name.endswith(".py") and posixpath.dirname(name) in (under, "" if under == "." else under)
            )
    return _follow(files, starts, top), {}


def at_start(ecosystem: str, files: Mapping[str, bytes]) -> list[str]:
    """The files that run when the package is used: its main file and its commands, or each top-level `__init__.py`."""
    top = _top(files)
    if ecosystem != "npm":
        named = [name for name in files if posixpath.basename(name) in ("__init__.py", "__main__.py")]
        return sorted(name for name in named if name.count("/") <= 3 and "/tests/" not in f"/{name}")[:10]
    package, _held = _scripts(files, top)
    commands = package.get("bin")
    named = [
        package.get("main") or "index.js",
        package.get("module"),
        *(commands.values() if isinstance(commands, dict) else [commands]),
    ]
    return list(dict.fromkeys(one for name in named if isinstance(name, str) and (one := _file(files, top, name)) is not None))[
        :10
    ]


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


def _behaviours(texts: Mapping[str, str], steps: Mapping[str, int]) -> list[Seen]:
    seen: list[Seen] = []
    texts = {
        path: text for path, text in texts.items() if not (steps.get(path) and path.endswith(".py")) or len(text) <= _LIBRARY
    }
    for path, text in texts.items():
        if (at := _who_and_sends(text)) is not None:
            seen.append(Seen("high", path, _line(text, at), "reads who or where the machine is, and connects to another host"))
    for path, text in texts.items():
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
        if path.endswith(".pth") and (match := _PTH.search(text)) is not None:
            seen.append(Seen("high", path, _line(text, match.start()), "runs code each time Python starts"))
        for match in _HOST.finditer(text[:FILE_MAX]):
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
    return seen


def worst_first(seen: Iterable[Seen]) -> tuple[Seen, ...]:
    unique = {(one.path, one.rule_id, one.says): one for one in reversed(list(seen))}
    return tuple(sorted(unique.values(), key=lambda one: (SEVERITY_RANK[one.severity], one.path, one.line, one.rule_id or "")))


def judge(ecosystem: str, files: Mapping[str, bytes], rules: RuleSet, *, deadline: Deadline | None = None) -> Judged:
    """What the code of one package does that an ordinary package does not, worst first, at most one for each file and rule.
    Never raises for what the package holds."""
    twice = {name: name.rpartition("#")[0] for name in files if _AGAIN.search(name) is not None}
    if twice:  # installers differ on which of two files of one name wins: the package is judged as each of them unpacks it
        first = {name: content for name, content in files.items() if name not in twice}
        views = (first, {**first, **{twice[name]: files[name] for name in twice}})
        both = [judge(ecosystem, view, rules, deadline=deadline) for view in views]
        return Judged(
            worst_first(one for each in both for one in each.seen),
            tuple(dict.fromkeys(why for each in both for why in each.not_read)),
        )
    from spellwarden_scan.scan import scan_skill_package

    paths, scripts = at_install(ecosystem, files)
    top = _top(files)
    texts = {path: _text(files[path]) for path in paths}
    for hook, command in scripts.items():
        texts[f"{top}package.json ({hook})"] = command
    seen, not_read = _behaviours(texts, paths), []
    groups = (
        (
            AT_INSTALL,
            "high",
            {**{path: files[path] for path in paths}, **{f"{hook}.sh": text.encode() for hook, text in scripts.items()}},
        ),
        (AT_START, "medium", {path: files[path] for path in at_start(ecosystem, files) if path not in texts}),
    )
    for ids, severity, chosen in groups:
        held = {}
        for path, content in chosen.items():
            if len(content) > (FILE_MAX if ids is AT_INSTALL else START_MAX):
                if ids is AT_INSTALL:
                    not_read.append(f"{path} is larger than {FILE_MAX // 2**20} MiB")
            elif b"\0" not in content:
                held[re.sub(r"[^\x20-\x7e]", "_", path)] = content
        for path, content in held.items():  # one at a time: a file that cannot be read leaves the others
            try:
                result = scan_skill_package(
                    {path: content},
                    RuleSet(rule for rule in rules if rule.id in ids),
                    root="",
                    kind="instructions",
                    executable_paths=frozenset({path}),
                    reviewed=False,
                    deadline=deadline,
                )
            except TimeLimit:
                not_read.append("the time for its code was used up")
                break
            except (FrontmatterLimit, TextLimit, ParserUnavailable, ValueError):
                not_read.append(f"{path} could not be read")
                continue
            for finding in result.findings:
                if SEVERITY_RANK[finding.severity] <= SEVERITY_RANK["high"]:
                    hook = path[:-3] if path[:-3] in scripts else None
                    seen.append(
                        Seen(
                            severity,
                            f"{top}package.json ({hook})" if hook else path,
                            finding.location.line or 1,
                            finding.title,
                            finding.rule_id,
                        )
                    )
    seen = [replace(one, severity="medium") if paths.get(one.path, 0) > 1 else one for one in seen]
    return Judged(worst_first(seen), tuple(dict.fromkeys(not_read)))
