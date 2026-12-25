"""1.49.0: the dependency folders inside a skill (`node_modules`, `.venv`, `venv`) that no listing of a scan enters. A skill can
bring one with it, and its own script can load what is in it, so a scan that says nothing about such a folder vouches for code it
did not look at. The rules for skills are made for what a skill's author wrote and say a lot about any published package, so the
folder is read for one thing only: a payload that a file holds encoded, decodes and runs (SW-SKL-004, `rules.loaders`). A notice
names every folder. Nothing of it is hashed: the lock file and a skill's identity stay what they were.

The files are read one at a time and only those that can hold such a payload are kept, so the limits are high. What a limit leaves
unread is an error and an incomplete scan, as for all content of a repository (README "Limits")."""
from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from spellwarden_scan import identity
from spellwarden_scan.deadline import Deadline
from spellwarden_scan.rules import loaders

from spellwarden_cli import paths
from spellwarden_cli.report import Notice

NAMES = tuple(name for name in identity.SKIP_DIRS if name != "__pycache__")  # Python's caches have a reading of their own
MAX_ENTRIES = 200_000  # files and folders looked at, in all such folders of a scan together
MAX_BYTES = 2**30  # bytes of scripts read, in all of them together
FILE_MAX = 10 * 2**20
_TOO_MANY = f"the skills and their dependency folders hold more than {MAX_ENTRIES:,} files and folders"
_WAY_OUT = "remove the folder from the skill, or leave it out with `exclude` in .spellwarden/config.yml"
_USER_WAY_OUT = "remove the folder from the skill"


@dataclass
class Budget:
    """What one scan may still read."""
    entries: int = MAX_ENTRIES
    bytes: int = MAX_BYTES


@dataclass(frozen=True)
class Read:
    """`files`: the scripts that can hold a payload, by the path a report shows. `notices` names the folders, `errors` what was
    not read."""
    files: dict[str, bytes] = field(default_factory=dict)
    notices: tuple[Notice, ...] = ()
    errors: tuple[Notice, ...] = ()


class _Unread(Exception):
    """The reading of a folder ended early; the text says why."""


def read(skill: str, shown: str, budget: Budget, *, root: str, known: Callable[[str], bool] = lambda _path: False,
         selected: Callable[[str], bool] = lambda _path: True, left_out: Callable[[str], bool] = lambda _folder: False,
         nested: Callable[[str], bool] = lambda _folder: False, deadline: Deadline | None = None, user: bool = False) -> Read:
    """The dependency folders of the skill in the directory `skill`, `shown` as reports name it ("" at the scan root). `known`
    says of a shown path that the scan reads the file already (a tracked one), `selected` that the settings do not leave it out,
    `left_out` that they leave out a whole folder, and `nested` that a folder is a skill of its own. A folder that is
    a symbolic link is read through while its target lies inside `root` (the scan root, or the home directory)."""
    files: dict[str, bytes] = {}
    notices: list[Notice] = []
    errors: list[Notice] = []
    folders: list[tuple[str, str]] = []
    try:
        folders.extend(_folders(skill, shown, budget, nested))
    except _Unread as why:
        errors.append(Notice("unreadable", shown or ".", f"{why}; the skill was not searched for such folders, so the scan is "
                                                         f"incomplete: {_USER_WAY_OUT if user else _WAY_OUT}"))
    for real, name in folders:
        if left_out(name):
            continue
        target = os.path.realpath(real)
        if not os.path.isdir(target):
            continue  # a link that leads nowhere: there is nothing to load
        try:
            if not _inside(target, os.path.realpath(root)):
                raise _Unread("it is a symbolic link to a place outside the scanned directory")
            new = _scripts(target, name, budget, files, known, selected, deadline)
        except _Unread as why:
            errors.append(Notice("unreadable", name, f"{why}; the rest of this folder was not read, so the scan is incomplete: "
                                                     f"{_USER_WAY_OUT if user else _WAY_OUT}"))
            continue
        if new:
            notices.append(Notice("dependency_folder", name, "installed packages inside the skill: read only for code that is "
                                  "hidden in encoded text and run (SW-SKL-004), not judged by the other rules"))
    return Read(files, tuple(notices), tuple(errors))


def _inside(place: str, root: str) -> bool:
    try:
        return os.path.commonpath([place, root]) == root
    except ValueError:  # two drives of a Windows machine
        return False


def _folders(skill: str, shown: str, budget: Budget, nested: Callable[[str], bool]) -> Iterator[tuple[str, str]]:
    """`(directory, shown path)` of each dependency folder of the skill, outermost only, outside the skills nested in it."""
    for directory, below, _files in os.walk(skill, followlinks=False):
        relative = os.path.relpath(directory, skill).replace(os.sep, "/")
        prefix = "/".join(part for part in (shown, "" if relative == "." else relative) if part)
        kept = []
        for name in sorted(below):
            path = f"{prefix}/{name}" if prefix else name
            if name in NAMES:
                yield os.path.join(directory, name), path
            elif name not in (".git", "__pycache__") and not nested(path) \
                    and not os.path.islink(os.path.join(directory, name)):
                budget.entries -= 1
                kept.append(name)
        if budget.entries < 0:
            raise _Unread(_TOO_MANY)
        below[:] = kept


def _scripts(real: str, shown: str, budget: Budget, files: dict[str, bytes], known: Callable[[str], bool],
             selected: Callable[[str], bool], deadline: Deadline | None) -> bool:
    """Reads the scripts below `real` into `files`, those that can hold a payload. Returns whether the folder holds a file the
    scan does not read already. Raises `_Unread` for one that is not read."""
    new = False

    def unlisted(exc: OSError) -> None:
        raise _Unread(f"a folder in it cannot be listed ({exc.strerror or type(exc).__name__})")

    for directory, below, names in os.walk(real, followlinks=False, onerror=unlisted):
        below.sort()
        if deadline is not None and deadline.expired():
            raise _Unread("the scan's time limit was reached")
        relative = os.path.relpath(directory, real).replace(os.sep, "/")
        prefix = shown if relative == "." else f"{shown}/{relative}"
        budget.entries -= len(below) + len(names)
        if budget.entries < 0:
            raise _Unread(_TOO_MANY)
        for name in sorted(names):
            path = f"{prefix}/{name}"
            if known(path) or not selected(path):
                continue
            new = True
            if loaders.grammar_of(name) is None:
                continue
            place = os.path.join(directory, name)
            try:
                info = os.lstat(place)
                if not stat.S_ISREG(info.st_mode):
                    continue  # a link leads to a file that is read where it lies, or to none of the skill's
                if info.st_size > FILE_MAX:
                    raise _Unread(f"{path[len(shown) + 1:]} is larger than {FILE_MAX // 2**20} MiB")
                budget.bytes -= info.st_size
                if budget.bytes < 0:
                    raise _Unread(f"the dependency folders of the skills hold more than {MAX_BYTES // 2**20:,} MiB of scripts")
                content = paths.read_contained(real, place[len(real) + 1:].replace(os.sep, "/"), max_bytes=FILE_MAX)[0]
            except (OSError, paths.UnsafePath, paths.TooLarge) as exc:
                raise _Unread(f"{path[len(shown) + 1:]} cannot be read "
                              f"({getattr(exc, 'strerror', None) or type(exc).__name__})") from None
            if loaders.can_hold(name, content):
                files[path] = content
    return new


__all__ = ["FILE_MAX", "MAX_BYTES", "MAX_ENTRIES", "NAMES", "Budget", "Read", "read"]
