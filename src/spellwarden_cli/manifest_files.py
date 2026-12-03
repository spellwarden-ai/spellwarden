"""The dependency manifests a scan with `--osv` or `--osv-db` reads (engine 1.31.0 spec 5.2): which files of the file set are
manifests, the segment test that keeps vendored copies out, "the lock wins" for `pyproject.toml`, and the cap on their number.
Discovery calls `collect` only when a lookup option is in effect; without one nothing here runs.

A path with a segment named `node_modules`, `.venv`, `venv` or `__pycache__` is never a manifest, whatever its name: a walk of
the directory never enters those, but the git listing holds what is tracked (or untracked and not ignored) below them, and a
committed `node_modules` would otherwise be read as thousands of manifests."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field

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


def _glob(pattern: str) -> re.Pattern[str]:
    """A workspace pattern as npm and pnpm write it, relative to the workspace root: `*` and `?` within one segment, `**` any
    number of segments; a leading `./` and a trailing `/` are dropped."""
    text = pattern.strip()
    while text.startswith("./"):
        text = text[2:]
    text = text.rstrip("/")
    out, index = [], 0
    while index < len(text):
        if text.startswith("**/", index):
            out.append("(?:[^/]+/)*")
            index += 3
        elif text.startswith("**", index):
            out.append(".*")
            index += 2
        elif text[index] == "*":
            out.append("[^/]*")
            index += 1
        elif text[index] == "?":
            out.append("[^/]")
            index += 1
        else:
            out.append(re.escape(text[index]))
            index += 1
    return re.compile("".join(out))


def _member(globs: Sequence[str], relative: str) -> bool:
    """Whether the directory `relative` (to the workspace root) is a member: a pattern names it and no later `!` pattern
    excludes it."""
    member = False
    for pattern in globs:
        negated = pattern.startswith("!")
        if _glob(pattern[1:] if negated else pattern).fullmatch(relative):
            member = not negated
    return member


def _covered(path: str, every: Collection[str], readable: Collection[str], read: Callable[[str], bytes | None],
             declared: dict[str, tuple[str, ...] | None]) -> bool:
    """Whether the `package.json` at `path` has a lock: an npm lock beside it, or an ancestor directory up to the scan root
    holding a lock whose workspace file there names this directory as a member (1.31.0 review r1:F2). The strict reading: the
    lock alone is not enough, since a directory below it that is no member (an example, a fixture) is not installed from it, and
    a workspace file that cannot be read covers nothing."""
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
            if where not in declared:
                content = read(where) if where in readable else None  # one over the file cap is not read: no cover
                declared[where] = workspace_globs(where, content) if content is not None else None
            globs = declared[where]
            if globs is not None and _member(globs, relative):
                return True
    return False


def collect(paths: Collection[str], read: Callable[[str], bytes | None], too_large: Collection[str]) -> ManifestCollection:
    """The manifests of the file set (`paths`, read through `read`, which returns None for a file it could not read and records
    that error itself) and of its oversize files (`too_large`). More than `MAX_MANIFESTS` is the error `dependencies_limit` and
    reads none: the scan is incomplete."""
    every = set(paths) | set(too_large)
    chosen = sorted(path for path in paths if is_manifest(path, every))
    oversize = frozenset(path for path in too_large if is_manifest(path, every))
    declared: dict[str, tuple[str, ...] | None] = {}
    readable = set(paths)
    lockless = tuple(sorted(path for path in paths if posixpath.basename(path) == "package.json" and not vendored(path)
                            and not _covered(path, every, readable, read, declared)))
    if len(chosen) + len(oversize) > MAX_MANIFESTS:
        message = (f"{len(chosen) + len(oversize)} dependency manifests, more than the {MAX_MANIFESTS:,} a scan reads; none was "
                   f"looked up, so the scan is incomplete: {WAY_OUT}")
        return ManifestCollection(oversize=oversize, lockless=lockless, errors=(Notice("dependencies_limit", "", message),),
                                  unread=len(chosen) + len(oversize))
    files = []
    for path in chosen:
        content = read(path)
        if content is not None:
            files.append(ManifestFile(path, content))
    return ManifestCollection(tuple(files), oversize, lockless, unread=len(oversize) + len(chosen) - len(files))


__all__ = ["MAX_MANIFESTS", "VENDORED", "ManifestCollection", "ManifestFile", "collect", "is_manifest", "vendored"]
