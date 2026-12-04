"""The dependency manifests a scan with `--osv` or `--osv-db` reads (engine 1.31.0 spec 5.2): which files of the file set are
manifests, the segment test that keeps vendored copies out, "the lock wins" for `pyproject.toml`, and the cap on their number.
Discovery calls `collect` only when a lookup option is in effect; without one nothing here runs.

A path with a segment named `node_modules`, `.venv`, `venv` or `__pycache__` is never a manifest, whatever its name: a walk of
the directory never enters those, but the git listing holds what is tracked (or untracked and not ignored) below them, and a
committed `node_modules` would otherwise be read as thousands of manifests."""
from __future__ import annotations

import posixpath
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field

from spellwarden_scan.deadline import Deadline
from spellwarden_scan.manifests import manifest_format, workspace_globs

from spellwarden_cli.report import Notice

MAX_MANIFESTS = 1000
VENDORED = frozenset({"node_modules", ".venv", "venv", "__pycache__"})
WAY_OUT = "leave files out with `exclude` in .spellwarden/config.yml"


@dataclass(frozen=True)
class ManifestFile:
    """One manifest discovery read: its scan-root path and its bytes."""
    path: str
    content: bytes = field(repr=False)


@dataclass(frozen=True)
class ManifestCollection:
    """`files` read, in path order; `oversize` the manifests over the file cap (each the error `unreadable` of
    `discover._oversize_files`); `lockless` the `package.json` files with no npm lock file beside them and none at a workspace
    root that names them as members (`_covered`); `errors` the cap's;
    `unread` the count of manifests of the file set that were not read (the oversize ones, every one when their number is over
    the cap, and one whose read failed): the lookup is then never `complete`."""
    files: tuple[ManifestFile, ...] = ()
    oversize: frozenset[str] = frozenset()
    lockless: tuple[str, ...] = ()
    errors: tuple[Notice, ...] = ()
    unread: int = 0


def vendored(path: str) -> bool:
    """Whether `path` lies below a `node_modules`, `.venv`, `venv` or `__pycache__` directory (spec 5.2's segment test)."""
    return any(segment in VENDORED for segment in path.split("/")[:-1])


def is_manifest(path: str, siblings: Collection[str]) -> bool:
    """Whether `path` is read as a manifest: a name of the table (`manifests.manifest_format`), not vendored, and for
    `pyproject.toml` no `uv.lock` or `poetry.lock` in the same directory (`siblings`: every path of the file set)."""
    if vendored(path) or manifest_format(path) is None:
        return False
    if posixpath.basename(path) == "pyproject.toml":
        directory = posixpath.dirname(path)
        return not any(posixpath.join(directory, name) in siblings for name in ("uv.lock", "poetry.lock"))
    return True


_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
# The workspace file each lock honours: npm and Yarn read `workspaces` of package.json, pnpm only pnpm-workspace.yaml.
_WORKSPACE_LOCKS = (("package.json", ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock")),
                    ("pnpm-workspace.yaml", ("pnpm-lock.yaml",)))


MAX_WORKSPACE_PATTERNS = 1000  # 1.31.0 review osv M1: more patterns than this and the workspace file covers no member
MAX_PATTERN_LENGTH = 1024  # one pattern longer than this: the same


def _find(chunk: str, text: str, start: int) -> int:
    """The first index at or after `start` where `chunk` (literal characters and `?`, any one character) stands in `text`; -1
    when nowhere."""
    if "?" not in chunk:
        return text.find(chunk, start)
    for index in range(start, len(text) - len(chunk) + 1):
        if all(want in ("?", have) for want, have in zip(chunk, text[index:index + len(chunk)], strict=True)):
            return index
    return -1


def _segment(pattern: str, text: str) -> bool:
    """Whether one path segment `text` matches one pattern segment: `*` any run of characters, `?` one character, anything
    else itself (no bracket class). The pieces between stars are placed leftmost first, which is exact for this grammar and
    linear in the segment (1.31.0 review osv M1: the regular expression this replaced backtracked)."""
    chunks = pattern.split("*")
    if len(chunks) == 1:
        return len(text) == len(pattern) and _find(pattern, text, 0) == 0
    head, *middle, tail = chunks
    if len(head) + len(tail) > len(text) or _find(head, text, 0) != 0:
        return False
    if tail and _find(tail, text, len(text) - len(tail)) != len(text) - len(tail):
        return False
    position, end = len(head), len(text) - len(tail)
    for chunk in middle:
        found = _find(chunk, text[:end], position)
        if found < 0:
            return False
        position = found + len(chunk)
    return True


def _segments(pattern: tuple[str, ...], parts: Sequence[str]) -> bool:
    """Whether the path `parts` matches the pattern segments, `**` any number of segments: the walk with one point to go back
    to, linear in the path for each `**` (the same walk as a `*` in `_segment`, one level up)."""
    p = t = 0
    star, mark = -1, 0
    while t < len(parts):
        if p < len(pattern) and pattern[p] != "**" and _segment(pattern[p], parts[t]):
            p += 1
            t += 1
        elif p < len(pattern) and pattern[p] == "**":
            star, mark = p, t
            p += 1
        elif star >= 0:
            p, mark = star + 1, mark + 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "**":
        p += 1
    return p == len(pattern)


def workspace_matcher(globs: Sequence[str]) -> Callable[[str], bool]:
    """The member test of one workspace file's patterns, built once (1.31.0 review osv M1): a directory (relative to the
    workspace root) is a member when a pattern names it and no later `!` pattern excludes it. A pattern as npm and pnpm write
    it: `*` and `?` within one segment, `**` as a whole segment any number of segments; a leading `./` and a trailing `/` are
    dropped."""
    compiled: list[tuple[bool, tuple[str, ...]]] = []
    for raw in globs:
        negated = raw.startswith("!")
        text = (raw[1:] if negated else raw).strip()
        while text.startswith("./"):
            text = text[2:]
        compiled.append((negated, tuple(text.rstrip("/").split("/"))))

    def member(relative: str) -> bool:
        parts = relative.split("/")
        found = False
        for negated, pattern in compiled:
            if found == negated and _segments(pattern, parts):  # only a pattern that could change the answer is tried
                found = not negated
        return found

    return member


def _workspace(where: str, content: bytes | None) -> Callable[[str], bool] | None:
    """The member test of the workspace file `where`, None when it covers nothing: it cannot be read, declares no member, or
    holds more patterns than `MAX_WORKSPACE_PATTERNS` or one longer than `MAX_PATTERN_LENGTH` (1.31.0 review osv M1)."""
    globs = workspace_globs(where, content) if content is not None else None
    if globs is None or len(globs) > MAX_WORKSPACE_PATTERNS or any(len(glob) > MAX_PATTERN_LENGTH for glob in globs):
        return None
    return workspace_matcher(globs)


def _covered(path: str, every: Collection[str], readable: Collection[str], read: Callable[[str], bytes | None],
             declared: dict[str, Callable[[str], bool] | None]) -> bool:
    """Whether the `package.json` at `path` has a lock: an npm lock beside it, or an ancestor directory up to the scan root
    holding a lock whose workspace file there names this directory as a member (1.31.0 review r1:F2). The strict reading: the
    lock alone is not enough, since a directory below it that is no member (an example, a fixture) is not installed from it, and
    a workspace file that cannot be read covers nothing. `declared` keeps each workspace file's member test, built once."""
    directory = posixpath.dirname(path)
    if any(posixpath.join(directory, lock) in every for lock in _NPM_LOCKS):
        return True
    ancestor = directory
    while ancestor:
        ancestor = posixpath.dirname(ancestor)
        relative = directory[len(ancestor) + 1:] if ancestor else directory
        for workspace_file, locks in _WORKSPACE_LOCKS:
            where = posixpath.join(ancestor, workspace_file)
            if where not in every or not any(posixpath.join(ancestor, lock) in every for lock in locks):
                continue
            if where not in declared:  # one over the file cap is not read: no cover
                declared[where] = _workspace(where, read(where) if where in readable else None)
            member = declared[where]
            if member is not None and member(relative):
                return True
    return False


_TIME = ("the scan's time limit was reached before the dependency manifests were all found and read; {left} not looked up, so "
         "the scan is incomplete: leave files out with `exclude` in .spellwarden/config.yml, or raise --time-limit")


def _files(count: int) -> str:
    return f"{count} file" if count == 1 else f"{count} files"


def collect(paths: Collection[str], read: Callable[[str], bytes | None], too_large: Collection[str], *,
            deadline: Deadline | None = None) -> ManifestCollection:
    """The manifests of the file set (`paths`, read through `read`, which returns None for a file it could not read and records
    that error itself) and of its oversize files (`too_large`). More than `MAX_MANIFESTS` is the error `dependencies_limit` and
    reads none: the scan is incomplete. `deadline` is the scan's `--time-limit` (1.31.0 review osv M1), read before each
    `package.json` is placed and each manifest read: past it, the error `time_limit`, every manifest not yet read is unread and
    every `package.json` not yet placed counts as one without a lock."""
    every = set(paths) | set(too_large)
    chosen = sorted(path for path in paths if is_manifest(path, every))
    oversize = frozenset(path for path in too_large if is_manifest(path, every))
    declared: dict[str, Callable[[str], bool] | None] = {}
    readable = set(paths)
    candidates = sorted(path for path in paths if posixpath.basename(path) == "package.json" and not vendored(path))
    lockless: list[str] = []
    for index, path in enumerate(candidates):
        if deadline is not None and deadline.expired():
            lockless.extend(candidates[index:])
            left = len(chosen) + len(candidates) - index
            return ManifestCollection(oversize=oversize, lockless=tuple(lockless), unread=len(chosen) + len(oversize),
                                      errors=(Notice("time_limit", path, _TIME.format(left=_files(left))),))
        if not _covered(path, every, readable, read, declared):
            lockless.append(path)
    if len(chosen) + len(oversize) > MAX_MANIFESTS:
        message = (f"{len(chosen) + len(oversize)} dependency manifests, more than the {MAX_MANIFESTS:,} a scan reads; none was "
                   f"looked up, so the scan is incomplete: {WAY_OUT}")
        return ManifestCollection(oversize=oversize, lockless=tuple(lockless),
                                  errors=(Notice("dependencies_limit", "", message),), unread=len(chosen) + len(oversize))
    files = []
    for index, path in enumerate(chosen):
        if deadline is not None and deadline.expired():
            left = len(chosen) - index
            return ManifestCollection(tuple(files), oversize, tuple(lockless), unread=len(oversize) + left,
                                      errors=(Notice("time_limit", path, _TIME.format(left=_files(left))),))
        content = read(path)
        if content is not None:
            files.append(ManifestFile(path, content))
    return ManifestCollection(tuple(files), oversize, tuple(lockless), unread=len(oversize) + len(chosen) - len(files))


__all__ = ["MAX_MANIFESTS", "VENDORED", "ManifestCollection", "ManifestFile", "collect", "is_manifest", "vendored",
           "workspace_matcher", "MAX_WORKSPACE_PATTERNS", "MAX_PATTERN_LENGTH"]
