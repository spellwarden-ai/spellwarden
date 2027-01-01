"""1.49.0: the dependency folders inside a skill (`node_modules`, `.venv`, `venv`) that no listing of a scan enters. A skill can
bring one with it, and its own script can load what is in it, so a scan that says nothing about such a folder vouches for code it
did not look at. The rules for skills are made for what a skill's author wrote and say a lot about any published package, so the
folder is read for one thing only: a payload that a JavaScript, TypeScript or Python file holds encoded, decodes and runs
(SW-SKL-004, `rules.loaders`). A notice names every folder. Nothing of it is hashed: the lock file and a skill's identity stay
what they were.

The files are read one at a time and only those that can hold such a payload are kept, so the limits are high. What a limit leaves
unread is an error and an incomplete scan, as for all content of a repository (docs/limits.md).

2.3.0: a folder that the setting `dependency_folders` has the scan read (an opened one) is judged by every rule
(`closed_folders`). This reading then adds what only its links lead to, and has no notice for it."""
from __future__ import annotations

import errno
import os
import stat
from collections.abc import Callable, Collection, Iterable, Iterator
from dataclasses import dataclass, field

from spellwarden_scan import identity
from spellwarden_scan.deadline import Deadline
from spellwarden_scan.rules import loaders

from spellwarden_cli import distant_links, nested_repositories, paths
from spellwarden_cli.report import Notice

NAMES = tuple(name for name in identity.SKIP_DIRS if name != "__pycache__")  # Python's caches have a reading of their own
MAX_ENTRIES = 200_000  # files and folders looked at, in all such folders of a scan together
MAX_BYTES = 2**30  # bytes of scripts read, in all of them together
MAX_KEPT = 2**28  # bytes of the scripts that can hold a payload, which stay in memory until the rules have read them
FILE_MAX = 10 * 2**20
NAMED_MAX = 50  # folders that `skipped_notice` names; it gives the number of the rest
_WAY_OUT = "remove the folder from the skill, or leave it out with `exclude` in .spellwarden/config.yml"
_USER_WAY_OUT = "remove the folder from the skill"
_JUNCTION = 0xA0000003  # `stat.IO_REPARSE_TAG_MOUNT_POINT`, which only Windows has


@dataclass
class Budget:
    """What one scan may still read, and the folders it has read: several skills can share one through links."""
    entries: int = MAX_ENTRIES
    bytes: int = MAX_BYTES
    kept: int = MAX_KEPT
    folders: dict[str, tuple[tuple[str, bytes], ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class Read:
    """`files`: the scripts that can hold a payload, by the path a report shows. `notices` names the folders, `errors` what was
    not read."""
    files: dict[str, bytes] = field(default_factory=dict)
    notices: tuple[Notice, ...] = ()
    errors: tuple[Notice, ...] = ()


class _Ended(Exception):
    """A limit ended the reading of a folder; the text says which."""


def read(skill: str, shown: str, budget: Budget, *, root: str, known: Callable[[str], bool] = lambda _path: False,
         selected: Callable[[str], bool] = lambda _path: True, left_out: Callable[[str], bool] = lambda _folder: False,
         nested: Callable[[str], bool] = lambda _folder: False, deadline: Deadline | None = None, user: bool = False,
         opened: Callable[[str], bool] = lambda _folder: False, judged: Callable[[str, str], bool] | None = None) -> Read:
    """The dependency folders of the skill in the directory `skill`, `shown` as reports name it ("" at the scan root). `known`
    says of a shown path that the scan reads the file already (a tracked one), `selected` that the settings do not leave it out,
    `left_out` that they leave out a whole folder, and `nested` that a folder is a skill of its own. A link is read through while
    its target lies inside `root` (the scan root, or the home directory). `opened` says of a folder that the listing read it: it
    gets no notice, and the listing judges the links in it that leave `root`. `judged` says of a file behind a link, by its shown
    path and its place, that every rule judges it: a folder without other files there gets no notice either."""
    reading = _Folders(distant_links.real(root), budget, known, selected, left_out, nested, deadline)
    notices: list[Notice] = []
    errors: list[Notice] = []
    way_out = _USER_WAY_OUT if user else _WAY_OUT
    folders: list[tuple[str, str]] = []
    try:
        folders.extend(reading.find(skill, shown))
    except _Ended as why:
        reading.problems.append(str(why))
    if reading.problems:
        errors.append(Notice("unreadable", shown or ".", f"{reading.said()}; the skill was not searched to the end for "
                                                         f"dependency folders, so the scan is incomplete: {way_out}"))
    for real, name in folders:
        reading.problems, reading.opened = [], opened(name)
        try:
            new = reading.scripts(real, name)
            if new and not reading.problems:
                new = not reading.opened if judged is None else reading.passed_over(real, name, judged)
        except _Ended as why:
            new = False
            reading.problems.append(str(why))
        if reading.problems:
            errors.append(Notice("unreadable", name, f"{reading.said()}; not all of this folder was read, so the scan is "
                                                     f"incomplete: {way_out}"))
        elif new:
            notices.append(Notice("dependency_folder", name, "installed packages inside the skill: read only for code that is "
                                  "hidden in encoded text and run (SW-SKL-004), not judged by the other rules"))
    return Read(reading.files, tuple(notices), tuple(errors))


def unread(root: str, known: Callable[[str], bool], left_out: Callable[[str], bool], nested: Callable[[str], bool],
           deadline: Deadline | None, opened: Callable[[str], bool] = lambda _folder: False,
           judged: Callable[[str, str], bool] | None = None) -> tuple[Notice, ...]:
    """The notices for a skill that is the top of a git work tree: its dependency folders are the project's own. What git does not
    list there was installed on this machine and is handed to nobody, so it is named and not read, unless it was `opened`, or
    each of its files was `judged` (see `read`)."""
    reading = _Folders(distant_links.real(root), Budget(), known, lambda _path: True, left_out, nested, deadline)
    notices: list[Notice] = []
    try:
        for real, name in reading.find(root, ""):
            reading.opened = opened(name)
            if (reading.opened or reading.unlisted_in(real, name)) and (
                    not reading.opened if judged is None else reading.passed_over(real, name, judged)):
                notices.append(Notice("dependency_folder", name, "installed packages of this repository, not in git: not read. "
                                      "A copy of the skill that holds the folder is read when it is scanned"))
    except _Ended as why:
        reading.problems.append(str(why))
    if reading.problems:  # nothing of these folders is read either way, so the scan is no less complete
        notices.append(Notice("dependency_folder", ".", f"{reading.said()}; dependency folders that are not in git may lie "
                                                        "there, and none of them is read"))
    return tuple(notices)


def skipped_notice(folders: Iterable[str], partly: Collection[str], *, user: bool) -> Notice | None:
    """2.3.0: the one notice that names the dependency folders a scan left out, or None when it left out none. A folder of
    `partly` is one of which the scan read some files. The count and the way to read the folders come before the names, so an
    output that cuts a long line loses names only. The first `): ` ends the brackets: `output.markdown` cuts behind it."""
    skipped = sorted(set(folders))
    if not skipped:
        return None
    one = len(skipped) == 1
    count = "1 dependency folder was" if one else f"{len(skipped):,} dependency folders were"
    way = ("`spellwarden scan --dependency-folders FOLDER` reads one by itself" if user else
           "`--dependency-folders`, or `dependency_folders: true` in .spellwarden/config.yml, reads " + ("it" if one else "them"))
    names = ", ".join(nested_repositories.named(folder) + (" (in part)" if folder in partly else "")
                      for folder in skipped[:NAMED_MAX])
    more = f", and {len(skipped) - NAMED_MAX:,} more" if len(skipped) > NAMED_MAX else ""
    return Notice("dependency_dir_skipped", "", f"{count} not read ({way}): {names}{more}")


def inside(place: str, root: str) -> bool:
    place, root = os.path.normcase(place), os.path.normcase(root)
    try:
        return os.path.commonpath([place, root]) == root
    except ValueError:  # two drives of a Windows machine
        return False


def is_link(place: str) -> bool:
    """A symbolic link, or a junction of Windows, which Python 3.11 takes for a directory."""
    try:
        info = os.lstat(place)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == _JUNCTION


class _Folders:
    """The reading of one skill's folders. `problems`: why something of the folder at hand was not read."""

    def __init__(self, root: str, budget: Budget, known: Callable[[str], bool], selected: Callable[[str], bool],
                 left_out: Callable[[str], bool], nested: Callable[[str], bool], deadline: Deadline | None) -> None:
        self.root, self.budget, self.known, self.selected = root, budget, known, selected
        self.left_out, self.nested, self.deadline = left_out, nested, deadline
        self.files: dict[str, bytes] = {}
        self.problems: list[str] = []
        self.opened = False  # whether the folder at hand is one that the listing read
        self.behind = False  # and what is read of it lies behind a link in it, for which the listing does not speak

    def said(self) -> str:
        more = len(self.problems) - 1
        return self.problems[0] + (f" (and {more:,} more)" if more else "")

    def _unlisted(self, exc: OSError) -> None:
        self.problems.append(f"a folder cannot be listed ({exc.strerror or type(exc).__name__})")

    def _spend(self, entries: int) -> None:
        self.budget.entries -= entries
        if self.budget.entries < 0:
            raise _Ended(f"the skills and their dependency folders hold more than {MAX_ENTRIES:,} files and folders")

    def _in_time(self) -> None:
        if self.deadline is not None and self.deadline.expired():
            raise _Ended("the scan's time limit was reached")

    def find(self, skill: str, shown: str) -> Iterator[tuple[str, str]]:
        """`(directory, shown path)` of each dependency folder of the skill, outermost only, outside the skills nested in it."""
        for count, (directory, below, names) in enumerate(os.walk(skill, followlinks=False, onerror=self._unlisted), 1):
            if not count % 256:
                self._in_time()
            relative = os.path.relpath(directory, skill).replace(os.sep, "/")
            prefix = "/".join(part for part in (shown, "" if relative == "." else relative) if part)
            kept = []
            # a link into a closed folder is listed as a file
            closed = [name for name in names if name.lower() in NAMES and is_link(os.path.join(directory, name))]
            for name in sorted((*below, *closed)):
                path = f"{prefix}/{name}" if prefix else name
                if name in (".git", "__pycache__") or self.nested(path) or self.left_out(path):
                    continue
                if name.lower() in NAMES:  # Windows and macOS find `Node_Modules` under the usual name
                    yield os.path.join(directory, name), path
                elif not is_link(os.path.join(directory, name)):
                    kept.append(name)
            self._spend(len(kept))
            below[:] = kept

    def unlisted_in(self, folder: str, shown: str) -> bool:
        """Whether the folder holds a file, or a link to a folder, that `known` does not list."""
        if is_link(folder):
            return not self.known(shown)
        for directory, below, names in os.walk(folder, followlinks=False, onerror=self._unlisted):
            self._spend(len(below) + len(names))
            self._in_time()
            relative = os.path.relpath(directory, folder).replace(os.sep, "/")
            prefix = shown if relative == "." else f"{shown}/{relative}"
            links = [name for name in below if is_link(os.path.join(directory, name))]
            if any(not self.known(f"{prefix}/{name}") for name in (*names, *links)):
                return True
            below[:] = [name for name in below if name not in links]
        return False

    def passed_over(self, folder: str, shown: str, judged: Callable[[str, str], bool]) -> bool:
        """Whether a file behind a link, which is the folder itself or lies in it, is not `judged` by every rule."""
        linked, real = is_link(folder), distant_links.real(folder)
        if not linked and not self.opened:
            return True
        waiting, entered = [(real, shown, linked)], {real}
        while waiting:
            top, top_shown, behind = waiting.pop()
            for directory, below, names in os.walk(top, followlinks=False):  # `scripts` says what cannot be listed
                self._in_time()
                relative = os.path.relpath(directory, top).replace(os.sep, "/")
                prefix = top_shown if relative == "." else f"{top_shown}/{relative}"
                kept = []
                for name in below:
                    path, place = f"{prefix}/{name}", os.path.join(directory, name)
                    if self.left_out(path) or not behind and self.nested(path):
                        continue
                    if not is_link(place):
                        kept.append(name)
                        continue
                    target = distant_links.real(place)
                    if target not in entered and inside(target, self.root) and not inside(target, real):
                        entered.add(target)
                        waiting.append((target, path, True))
                below[:] = kept
                if behind and any(not self.known(f"{prefix}/{name}") and self.selected(f"{prefix}/{name}")
                                  and not judged(f"{prefix}/{name}", os.path.join(directory, name)) for name in names):
                    return True
        return False

    def scripts(self, folder: str, shown: str) -> bool:
        """Reads the scripts below `folder` into `files`, those that can hold a payload. Returns whether the folder holds a file
        the scan does not read already. A link is read through, under its own path, when its target lies outside the folder and
        inside `root`; a target inside the folder is read where it lies."""
        real = distant_links.real(folder)
        if not self._exists(real, "the folder it links to") or not os.path.isdir(real):
            return False  # a link that leads nowhere: there is nothing to load
        if not inside(real, self.root):
            self.problems.append("it is a symbolic link to a place outside the scanned directory")
            return False
        before = self.budget.folders.get(real)
        if before is not None:
            new = {f"{shown}/{inner}": content for inner, content in before}
            self.files.update((path, content) for path, content in new.items() if not self.known(path) and self.selected(path))
            return True
        found: list[tuple[str, bytes]] = []
        new, whole = False, True
        waiting = [(real, shown)]
        entered = {real}  # the folders entered through a link, so that a loop ends
        while waiting:
            top, top_shown = waiting.pop()
            self.behind = top != real
            for directory, below, names in os.walk(top, followlinks=False, onerror=self._unlisted):
                relative = os.path.relpath(directory, top).replace(os.sep, "/")
                prefix = top_shown if relative == "." else f"{top_shown}/{relative}"
                kept = []
                for name in sorted(below):
                    path, place = f"{prefix}/{name}", os.path.join(directory, name)
                    if self.left_out(path) or self.opened and self.nested(path):
                        whole = False
                    elif not is_link(place):
                        kept.append(name)
                    elif (target := self._elsewhere(place, path[len(shown) + 1:], real)) is not None and target not in entered:
                        entered.add(target)
                        waiting.append((target, path))
                below[:] = kept
                self._spend(len(kept) + len(names))
                self._in_time()
                for name in sorted(names):
                    path = f"{prefix}/{name}"
                    if self.known(path) or not self.selected(path):
                        whole = False
                        continue
                    new = True
                    place = os.path.join(directory, name)
                    if loaders.grammar_of(name) is None and "." in name[1:]:
                        if is_link(place):  # it may be a folder, `lodash.merge`, that this user may not enter
                            self._elsewhere(place, path[len(shown) + 1:], real, quiet=True)
                        continue
                    content = self._script(place, path[len(shown) + 1:], real)
                    if content is not None:
                        self.files[path] = content
                        found.append((path[len(shown) + 1:], content))
        if new and whole and not self.problems and not self.opened:  # another skill's link to it says what is passed over here
            self.budget.folders[real] = tuple(found)
        return new

    def _exists(self, target: str, named: str) -> bool:
        """Whether there is something at the target of a link. One that this user may not reach is a problem: it does not lead
        nowhere."""
        try:
            os.stat(target)
        except OSError as exc:
            if not isinstance(exc, (FileNotFoundError, NotADirectoryError)) and exc.errno != errno.ELOOP:
                self.problems.append(f"{named} cannot be read ({exc.strerror or type(exc).__name__})")
            return False
        return True

    def _elsewhere(self, place: str, named: str, real: str, *, quiet: bool = False) -> str | None:
        """The target of the link `place` when nothing else in the folder `real` reads it; None for a link that leads nowhere, one
        whose target lies in the folder, and one that leaves `root`, which is a problem unless `quiet` or in an opened folder."""
        target, quiet = distant_links.real(place), quiet or self.opened and not self.behind
        if inside(target, real) or (quiet and not inside(target, self.root)) or not self._exists(target, named):
            return None
        if not inside(target, self.root):
            if not quiet:
                self.problems.append(f"{named} is a symbolic link to a place outside the scanned directory")
            return None
        return target

    def _read_there(self, named: str, target: str) -> bool:
        """The link `named` tells an interpreter nothing that the name of its target does not: the file is read where it lies."""
        grammar, there = loaders.grammar_of(named), loaders.grammar_of(target)
        if grammar is None:  # a command: its first line decides, and a target without an extension is read by that line too
            if "." not in os.path.basename(target)[1:]:
                return True
            relative = os.path.relpath(target, self.root).replace(os.sep, "/")
            grammar = loaders.grammar_of_script(named, paths.read_prefix(self.root, relative, 200))
        return grammar is None or grammar == there

    def _script(self, place: str, named: str, real: str) -> bytes | None:
        """The bytes of a script that can hold a payload, else None; `named` is its path in the folder, for a message. A file
        without an extension is a script by its first line, and a link of that kind that leaves the scanned directory is the
        interpreter of a virtual environment."""
        by_name = loaders.grammar_of(named) is not None
        try:
            if is_link(place):
                target = self._elsewhere(place, named, real, quiet=not by_name)
                if target is None:
                    target = distant_links.real(place)
                    if not inside(target, real) or not os.path.isfile(target) or self._read_there(named, target):
                        return None
                place = target
            info = os.lstat(place)
            if not stat.S_ISREG(info.st_mode):
                return None
            relative = os.path.relpath(place, self.root).replace(os.sep, "/")
            if not by_name and loaders.grammar_of_script(named, paths.read_prefix(self.root, relative, 200)) is None:
                return None
            if info.st_size > FILE_MAX:
                self.problems.append(f"{named} is larger than {FILE_MAX // 2**20} MiB")
                return None
            self.budget.bytes -= info.st_size
            if self.budget.bytes < 0:
                raise _Ended(f"the dependency folders of the skills hold more than {MAX_BYTES // 2**20:,} MiB of scripts")
            self._in_time()
            content = paths.read_contained(self.root, relative, max_bytes=FILE_MAX)[0]
        except (OSError, paths.UnsafePath, paths.TooLarge) as exc:
            self.problems.append(f"{named} cannot be read ({getattr(exc, 'strerror', None) or type(exc).__name__})")
            return None
        grammar = loaders.grammar_of_script(named, content)
        if grammar is None or not loaders.can_hold(grammar, content):
            return None
        self.budget.kept -= len(content)
        if self.budget.kept < 0:
            raise _Ended(f"the dependency folders of the skills hold more than {MAX_KEPT // 2**20:,} MiB of scripts "
                         "with encoded text")
        return content


__all__ = ["FILE_MAX", "MAX_BYTES", "MAX_ENTRIES", "MAX_KEPT", "NAMED_MAX", "NAMES", "Budget", "Read", "inside", "is_link",
           "read", "skipped_notice", "unread"]
