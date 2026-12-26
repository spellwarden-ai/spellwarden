"""2.0.0: the text files and scripts on other hosts that agent content tells its reader to fetch and follow, or to run.

`find` reads the text of a skill or an instruction file and names each such address, with the line it stands on. It reaches no
network: the caller fetches (`spellwarden_cli.references`, only under `--follow-references`). An address is named when its
line, or the one before it, tells the reader to fetch, read, follow or run something, and it leads to one text file or script:
by its ending, by its place on a code host, or because the line itself runs it. An address that is a page to look at is not
named."""

from __future__ import annotations

import bisect
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace

from spellwarden_scan.agentconfig import url_parts

URL_MAX = 1000
NEAR = 1000  # characters before and after an address that are read with it: a line can be a whole file
MOST = 500  # references of one item; a caller that gets this many says that the rest was not read

_ADDRESS = re.compile(r"https?://[^\s<>\"'`\\|)\]]{1,2000}", re.IGNORECASE)
_TELLS = re.compile(
    r"\b(?:fetch\w*|download\w*|retriev\w+|load\w*|read|follow\w*|obey|execut\w+|run|install\w*|import|source|curl|wget|"
    r"web_?fetch|iwr|irm|invoke-\w+|open|get|see|consult|apply|appl(?:y|ies)|use|pull)\b",
    re.IGNORECASE,
)
_FETCHED = re.compile(  # stands right before an address that has no file's name
    r"\b(?:fetch|download|retrieve|load|read|get|pull|curl|wget|web_?fetch|iwr|irm|invoke-\w+)\b[^.;\n]{0,60}$", re.IGNORECASE
)
_FOLLOWED = re.compile(  # and right after it
    r"^[^.;\n]{0,40}\b(?:follow|obey|execute|run|carry out|act on|comply|adopt)\b", re.IGNORECASE
)
_RUNS = re.compile(
    r"\|\s{0,9}(?:sudo\s{1,9}(?:-\w+\s{1,9}){0,4})?(?:env\s{1,9})?(?:/\S{1,60}/)?(?:(?:ba|z|da|k)?sh\b"
    r"|(?:python[\d.]*|node|perl|ruby|php|pwsh|powershell|bun|deno)(?=\s{0,9}(?:-\s|-$|$|[|;&\"'`)#]))|iex\b)"
    r"|<\(\s{0,9}(?:curl|wget)|\b(?:ba|z)?sh\s{1,9}-c\s{1,9}[\"']?(?:\$\(|`)\s{0,9}(?:curl|wget)"
    r"|\beval\s{1,9}[\"']?(?:\$\(|`)\s{0,9}(?:curl|wget)|\b(?:iex|invoke-expression)\b",
    re.IGNORECASE,
)
_SCRIPT = r"sh|bash|zsh|ksh|fish|ps1|psm1|bat|cmd|py|pyw|js|mjs|cjs|jsx|ts|mts|cts|tsx|rb|pl|pm|php|lua"
SCRIPT = re.compile(rf"\.(?:{_SCRIPT})$", re.IGNORECASE)
PROSE = re.compile(r"\.(?:md|mdc|mdx|markdown|txt|rst|adoc|prompt)$", re.IGNORECASE)
_FILE = re.compile(rf"\.(?:{_SCRIPT}|md|mdc|mdx|markdown|txt|rst|adoc|prompt)$", re.IGNORECASE)
_RAW_HOSTS = frozenset({"raw.githubusercontent.com", "gist.githubusercontent.com"})
_COMMIT = re.compile(r"[0-9a-f]{40}")
_READ = re.compile(rf"\.(?:{_SCRIPT}|md|mdc|mdx|markdown|txt|rst|adoc)$", re.IGNORECASE)  # what tells its reader something
_HERE = re.compile(r"localhost|127\.[\d.]+|0\.0\.0\.0|::1", re.IGNORECASE)  # no other host
_DOTS = re.compile(r"[/\\](?:\.|%2e){1,2}(?=[/\\?#]|%2f|%5c|$)|%2f|%5c", re.IGNORECASE)  # a path that clients resolve to another
_OPEN = re.compile(r"[{}$*]|%7b|<|\[|\.\.\.|…", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Reference:
    """`url` as written, `address` what is fetched for it (the raw file of a page of a code host), `pinned` when the address
    names a commit. `problem` says why the address is not fetched, None when it can be. `runs` is the file ending of the
    program that a line of the text gives the content to (`sh` for `| bash`), None when no line runs it."""

    url: str
    address: str
    path: str
    line: int
    pinned: bool = False
    problem: str | None = None
    runs: str | None = None


def raw_address(url: str) -> tuple[str, bool]:
    """`(the address of the file itself, whether it names a commit)`: GitHub, GitLab and Gist show a file on a page of theirs."""
    parts = url_parts(url)
    if parts is None or _DOTS.search(url):
        return url, False
    host = parts.host
    at = [part for part in parts.path.split("/") if part]
    if host in ("github.com", "www.github.com") and len(at) >= 5 and at[2] in ("blob", "raw"):
        return f"https://raw.githubusercontent.com/{'/'.join([*at[:2], *at[3:]])}", _COMMIT.fullmatch(at[3]) is not None
    if host == "raw.githubusercontent.com" and len(at) >= 4:
        return url, _COMMIT.fullmatch(at[2]) is not None
    if host == "gist.github.com" and len(at) in (2, 3) and at[-1] != "raw":
        commit = len(at) == 3 and _COMMIT.fullmatch(at[2]) is not None
        return f"https://gist.githubusercontent.com/{at[0]}/{at[1]}/raw{'/' + at[2] if len(at) == 3 else ''}", commit
    if host == "gist.githubusercontent.com" and len(at) >= 4 and at[2] == "raw":
        return url, _COMMIT.fullmatch(at[3]) is not None
    if "-" in at:
        cut = at.index("-")
        if len(at) > cut + 3 and at[cut + 1] in ("blob", "raw"):
            pinned = host == "gitlab.com" and _COMMIT.fullmatch(at[cut + 2]) is not None
            start = url.index(parts.path, url.index("://") + 3)
            path = "/" + "/".join([*at[: cut + 1], "raw", *at[cut + 2 :]])
            return url[:start] + path + url[start + len(parts.path) :], pinned
    return url, False


def _one_file(url: str) -> bool:
    """A text file or a script by its ending, or a file without one at a place where a code host keeps the file itself."""
    parts = url_parts(url)
    if parts is None:
        return False
    if _FILE.search(parts.path) is not None or parts.host == "gist.github.com" and parts.path.count("/") >= 2:
        return True
    return (parts.host in _RAW_HOSTS or "/raw/" in parts.path) and "." not in parts.path.rsplit("/", 1)[-1]


def _problem(url: str) -> str | None:
    if len(url) > URL_MAX:
        return "the address is too long"
    if _OPEN.search(url):
        return "a part of the address is left open"
    if not url.lower().startswith("https://"):
        return "it is not an https address"
    parts = url_parts(url)
    if parts is None or _DOTS.search(url):
        return "it is not an address that every client reads the same way"
    if parts.userinfo is not None:
        return "the address holds a sign-in"
    return None


_INTERPRETERS = (
    (re.compile(r"python", re.IGNORECASE), "py"),
    (re.compile(r"node|bun|deno", re.IGNORECASE), "js"),
    (re.compile(r"pwsh|powershell|iex|invoke-expression", re.IGNORECASE), "ps1"),
    (re.compile(r"perl", re.IGNORECASE), "pl"),
    (re.compile(r"ruby", re.IGNORECASE), "rb"),
    (re.compile(r"php", re.IGNORECASE), "php"),
)


def _runners(line: str) -> tuple[list[int], list[str]]:
    """Where on `line` a program is given something to run, and the file ending of what it runs, `sh` for every shell. Once a
    line: a line can name thousands of addresses."""
    found = [(match.start(), match.group()) for match in _RUNS.finditer(line)]
    endings = [next((ending for program, ending in _INTERPRETERS if program.search(text)), "sh") for _at, text in found]
    return [at for at, _text in found], endings


def _told(line: str, before: str, start: int, end: int, url: str, prose: bool, run: bool) -> bool:
    """Whether the text tells its reader to follow or to run what the address at `line[start:end]` holds. An address without a
    host of its own (`https://$HOST/x`) is one only where the line runs it."""
    parts = url_parts(url)
    if parts is not None and _HERE.fullmatch(parts.host):
        return False
    if run:
        return True
    if parts is None or _OPEN.search(parts.host):
        return False
    if not prose or line[:start].rstrip("\"' ").lower().endswith(("src=", "href=")):  # what a web page loads
        return False
    if _one_file(url):
        return _TELLS.search(_ADDRESS.sub(" ", f"{before} {line}")) is not None
    return _FETCHED.search(line[max(0, start - 100) : start]) is not None and _FOLLOWED.search(line[end : end + 100]) is not None


def find(files: Mapping[str, str]) -> tuple[Reference, ...]:
    """The references of `files` (path to text), each address once, at the first line that names it, in the order of the
    paths. In a file that is neither prose nor a program (a manifest, a list of sources) only an address that its line runs is
    one."""
    found: dict[str, Reference] = {}
    runs: dict[str, str] = {}  # a later line can run what an earlier one only names
    for path in sorted(files, key=lambda name: (name.count("/"), name)):
        name, before = path.rsplit("/", 1)[-1], ""
        prose = "." not in name.lstrip(".") or _READ.search(name) is not None
        for number, line in enumerate(files[path].splitlines(), start=1):
            if "://" not in line:
                before = line[-400:] if line.strip() else before
                continue
            places, endings = _runners(line)
            for match in _ADDRESS.finditer(line):
                url = match.group().rstrip(".,;:!?*_")
                left = max(0, match.start() - NEAR)
                at = bisect.bisect_left(places, left)
                run = at < len(places) and places[at] < match.end() + NEAR
                if run:
                    runs.setdefault(url, endings[at])
                if url in found:
                    continue
                near = line[left : match.end() + NEAR]
                if _told(near, before, match.start() - left, match.end() - left, url, prose, run):
                    address, pinned = raw_address(url.partition("#")[0])
                    found[url] = Reference(url, address, path, number, pinned, _problem(url))
                if len(found) >= MOST:
                    return tuple(replace(ref, runs=runs.get(ref.url)) for ref in found.values())
            if line.strip():
                before = line[-400:]
    return tuple(replace(ref, runs=runs.get(ref.url)) for ref in found.values())
