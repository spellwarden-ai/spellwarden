"""2.3.0: links of a folder that lead to another computer. Windows opens what a symbolic link names as soon as a program asks
whether it is a folder, and for a name such as `\\\\server\\share` it goes to that server and can sign in there. A scan may not do
that for a folder that somebody else wrote. So the folder is gone through once before anything else of it is looked at. Nothing is
followed here: a link is read for where it leads, and that place is walked to part by part, each asked for behind parts that are
no links. On other systems a path cannot name another computer, and nothing is done."""
from __future__ import annotations

import argparse
import errno
import ntpath
import os
import re
import stat
import sys
from collections.abc import Iterable, Iterator, Mapping

MESSAGE = ("leads to another computer, or so far that it cannot be told; Windows would go there as soon as it is followed, so "
           "nothing of this folder was read. Remove it, name a folder without it, or name the real address if you trust it")
LINKS_IN_A_ROW = 63  # as many as Windows follows for one path; with more, a link counts as leading away
NAMES_OUTSIDE = 2**20  # names that are looked at behind links out of the folder; with more, the link counts as leading away
# options whose value is never a file or folder: a link that happens to have that name stops nothing
NO_PATHS = frozenset((
    "analyze_form", "approve", "as_of", "baseline_command", "ci_command", "command", "commit", "device_label", "ecosystems",
    "encoding", "fail_on", "finding_path", "fingerprint", "format", "gate", "min_rules_version", "model", "model_endpoint",
    "model_hosts", "org", "osv_command", "otel_command", "package_sources", "pins_command", "preset", "provider", "reason",
    "repo", "require", "rule", "signal", "signer"))
_JUNCTION = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT: a folder of this computer that stands in a second place
_NOT_THERE = (errno.ENOENT, errno.ENOTDIR, errno.EINVAL, errno.ENAMETOOLONG)  # EINVAL: no name that Windows can hold
# the errors for which `os.path.realpath` of Windows takes a path as having no such end, by their numbers there (its
# `allowed_winerror`) and on the systems the tests run on; any other error is raised by it and by `real`
_NO_END = frozenset((1, 2, 3, 5, 21, 32, 50, 53, 65, 67, 87, 123, 161, 1005, 1920, 1921))
_NO_END_ELSEWHERE = (*_NOT_THERE, errno.EACCES, errno.ELOOP)
# `\\?\C:\...` and `\\?\Volume{...}\...` are written like the name of a server and are disks of this computer,
# unless a `..` in them can lead out of the disk
_OWN_DISK = re.compile(r"\\\\[?.]\\(?:[A-Za-z]:|Volume\{[0-9A-Fa-f-]*\})(?:\\(?!\.\.[. ]*(?:\\|$))[^\\]*)*", re.IGNORECASE)
# names of the system itself, among them how it writes `\\?\`
_DEVICE = re.compile(r"\\(?:\?\?|GLOBAL\?\?|DosDevices|Device|Sessions|SystemRoot|BaseNamedObjects)(?:\\|$)", re.IGNORECASE)
_DRIVE_ONLY = re.compile(r"[A-Za-z]:(?![\\/])")
_UPWARDS = re.compile(r"\\\.\.[. ]*(?:\\|$)")


def leads_away(target: str, place: str) -> bool:
    """Whether a link that stands at `place` and holds `target` leads to a computer that `place` is not on, both as Windows writes
    paths. A name in which no server can be read counts as away."""
    target = target.replace("/", "\\")
    if _OWN_DISK.fullmatch(target) is not None:
        return False
    if not target.startswith("\\\\"):  # a path of a disk, one that starts from where the link stands, or a device
        return _DEVICE.match(target) is not None
    there = _share(target)
    return not there or there != _share(place.replace("/", "\\"))


def _share(path: str) -> str:
    """Server and share that a path names, in small letters, "" for a path of a disk and where a `..` can lead to another one."""
    if path[:8].casefold() == "\\\\?\\unc\\":
        if _UPWARDS.search(path) is not None:
            return ""
        path = "\\\\" + path[8:]
    if not path.startswith("\\\\") or _OWN_DISK.fullmatch(path) is not None:
        return ""
    return ntpath.splitdrive(path)[0].casefold().rstrip("\\")


class _Away(Exception):
    """The place that was walked to lies on another computer, or nobody can say where it lies."""


class _Walk:
    """Walks to places without following a link, and asks for each name once. Every link is walked in two ways, since Windows can
    take a `..` in what a link holds on paper (it takes back the name before it, also where that is a link itself) or on disk."""

    def __init__(self) -> None:
        self._plain: set[str] = set()  # places that are there and are no links
        self._ends: dict[tuple[str, bool], tuple[str | None, int]] = {}  # where a link ends, and how many links that takes
        self._open: set[tuple[str, bool]] = set()  # links that are being walked: one that is met again goes round

    def ends(self, place: str) -> list[str]:
        """Where the full path `place` ends, in both ways; nothing where it is not there. Raises `_Away`."""
        drive, rest = os.path.splitdrive(place)
        found = [self._to(drive + os.sep, _parts(rest), on_paper, 0)[0] for on_paper in (False, True)]
        return list(dict.fromkeys(end for end in found if end is not None))

    def link_ends(self, folder: str, name: str) -> list[str]:
        """The same for the link `name` in `folder`, a place without a link on the way."""
        found = [self._to(folder, [name], on_paper, 0)[0] for on_paper in (False, True)]
        return list(dict.fromkeys(end for end in found if end is not None))

    def _to(self, current: str, parts: Iterable[str], on_paper: bool, depth: int) -> tuple[str | None, int]:
        links = 0
        for part in parts:
            if part == os.pardir:
                current = _above(current)
                continue
            here = _below(current, part)
            if here not in self._plain:
                try:
                    linked = is_link(here)
                except OSError as exc:
                    if exc.errno in _NOT_THERE:
                        return None, links
                    raise _Away from exc
                except ValueError:
                    return None, links
                if linked:
                    end, more = self._end(here, current, on_paper, depth + 1)
                    links += more
                    if links > LINKS_IN_A_ROW:
                        raise _Away
                    if end is None:
                        return None, links
                    current = end
                    continue
                self._plain.add(here)
            current = here
        return current, links

    def _end(self, link: str, folder: str, on_paper: bool, depth: int) -> tuple[str | None, int]:
        key = (link, on_paper)
        if key in self._ends:
            return self._ends[key]
        if key in self._open:
            return None, 0
        if depth > LINKS_IN_A_ROW:
            raise _Away
        try:
            target = os.readlink(_literal(link))
        except (OSError, ValueError) as exc:  # nobody can say where it leads
            raise _Away from exc
        if leads_away(target, link) or _is_rewritten(target):
            raise _Away
        start, parts = _from(folder, target)
        self._open.add(key)
        try:
            end, links = self._to(start, _on_paper(parts) if on_paper else parts, on_paper, depth)
        finally:
            self._open.discard(key)
        self._ends[key] = end, links + 1
        return self._ends[key]


def _is_rewritten(target: str) -> bool:
    """Whether the usual calls of Windows make another name of what a link holds: they take dots and spaces off the end of a name.
    A program that reads the link and asks for that name itself comes to another place than one that follows it. `C:a` starts
    from a folder that only the program knows."""
    if _DRIVE_ONLY.match(target):
        return True
    parts = target.replace("/", "\\").split("\\")
    return any(part.rstrip(". ") != part for part in parts if part not in ("", ".", "..", "?"))


def _from(folder: str, target: str) -> tuple[str, list[str]]:
    """The folder that the target of a link in `folder` starts from, and its parts."""
    target = target.replace("/", os.sep)
    if target[:8].casefold() == "\\\\?\\unc\\":
        target = "\\\\" + target[8:]
    elif re.match(r"\\\\[?.]\\[A-Za-z]:", target) is not None:
        target = target[4:]
    drive, rest = os.path.splitdrive(target)
    if drive or rest.startswith(os.sep):
        return (drive or os.path.splitdrive(folder)[0]) + os.sep, _parts(rest)
    return folder, _parts(rest)


def _on_paper(parts: list[str]) -> list[str]:
    """`parts` without the names that a `..` takes back; what leads further up stays in front."""
    kept: list[str] = []
    for part in parts:
        if part == os.pardir and kept and kept[-1] != os.pardir:
            kept.pop()
        else:
            kept.append(part)
    return kept


def _above(folder: str) -> str:
    drive, rest = os.path.splitdrive(folder)
    if rest in ("", os.sep):
        if drive.startswith("\\\\"):  # above a share is another one
            raise _Away
        return folder
    return drive + (rest.rpartition(os.sep)[0] or os.sep)


def _below(folder: str, name: str) -> str:
    """Not `os.path.join`, which starts anew at a name such as `C:`."""
    return folder + name if folder.endswith(os.sep) else folder + os.sep + name


def _parts(path: str) -> list[str]:
    return [part for part in path.replace("/", os.sep).split(os.sep) if part not in ("", os.curdir)]


def _literal(place: str) -> str:
    """A full path as the system takes it without a change. Windows' usual calls take a dot or a space off the end of a name and
    refuse a long path, and what a link holds is read without either."""
    if os.name != "nt" or place.startswith(("\\\\?\\", "\\\\.\\")):
        return place
    return "\\\\?\\UNC\\" + place[2:] if place.startswith("\\\\") else "\\\\?\\" + place


def is_link(place: str) -> bool:
    """Whether a symbolic link or a junction stands at a full path; nothing is followed."""
    there = os.lstat(_literal(place))
    return stat.S_ISLNK(there.st_mode) or getattr(there, "st_reparse_tag", 0) == _JUNCTION


def real(place: str) -> str:
    """`os.path.realpath`. For a link that leads nowhere Python on Windows joins what the link holds to the folder as it is
    written, which can be a link itself, and goes on from there: to a place that neither the system nor `found_in` comes to. Here
    such a link counts from the folder it stands in, as it does for the system, and none is followed to another computer."""
    return os.path.realpath(place) if sys.platform != "win32" else _real(os.path.abspath(place), LINKS_IN_A_ROW)


def _real(place: str, links: int) -> str:
    if "\0" in place:  # no name of any system
        return place
    head, names = place, []  # the part that the system comes to, and the names behind it from the last to the first
    while True:
        try:
            folder = os.path.realpath(head, strict=True)  # by the system alone
            break
        except OSError as exc:
            if not _has_no_end(exc):
                raise
            folder, name = os.path.split(head)
            if not name:
                break
            names.append(name)
            head = folder
    missing = ""
    while names and not missing:  # each name is asked for once: what lies behind one that is not there is not there either
        name = names.pop()
        here = _below(folder, name)
        try:
            target = os.readlink(_literal(here)) if is_link(here) else None
        except (OSError, ValueError):  # not there, or not to be read
            missing = name
            continue
        if target is None:
            folder = here
            continue
        if not links or leads_away(target, here) or _is_rewritten(target):
            missing = name
            continue
        there, parts = _from(folder, target)
        try:
            for part in _on_paper(parts):
                if part == os.pardir:  # these stand in front
                    there = _above(there)
        except _Away:
            missing = name
            continue
        folder, links = there, links - 1
        names.extend(part for part in reversed(_on_paper(parts)) if part != os.pardir)
    try:
        folder = os.path.realpath(folder, strict=True)  # as the system writes it; no link is on the way
    except OSError as exc:
        if not _has_no_end(exc):
            raise
    return _below(folder, os.sep.join([missing, *reversed(names)])) if missing else folder


def _has_no_end(error: OSError) -> bool:
    number = getattr(error, "winerror", None)
    return number in _NO_END if number is not None else error.errno in _NO_END_ELSEWHERE


def followed_away(place: str) -> bool:
    """Whether following the path `place` comes to another computer by a link, at its end or on the way; always False on a system
    other than Windows."""
    return sys.platform == "win32" and _followed_away(place)


def named_away(path: str, place: str) -> bool:
    """The same for a path that a file at `place` names, which can be a name of another computer itself."""
    return sys.platform == "win32" and (leads_away(path, place) or _followed_away(path))


def _followed_away(place: str, walk: _Walk | None = None) -> bool:
    try:
        (walk or _Walk()).ends(os.path.abspath(place))
    except _Away:
        return True
    return False


def named_in(args: argparse.Namespace, env: Mapping[str, str]) -> str | None:
    """The first value of a command line, or the variable, that names a file or folder behind such a link, None without one. Every
    text is asked for but those of `NO_PATHS`, so that a new option is not left out. The scanned `path` is not: each command
    answers for it."""
    if sys.platform != "win32":
        return None
    walk = _Walk()
    start = os.getcwd()
    if _followed_away(start, walk):  # the program stands there already
        start = os.path.realpath(start)
    bases = [start]
    given = getattr(args, "path", None)
    if isinstance(given, str) and not _followed_away(os.path.join(start, given), walk):
        bases.append(os.path.join(start, given))  # `--baseline` starts there
    texts = [(text, text) for name, value in vars(args).items() if name != "path" and name not in NO_PATHS
             for text in _texts([path for _format, path in value or ()] if name == "outputs" else value)]
    for text, shown in (*texts, (env.get("SPELLWARDEN_OSV_DB", "").strip(), "SPELLWARDEN_OSV_DB")):
        if text and "\0" not in text and any(_holds_one(os.path.join(base, text), walk) for base in bases):
            return shown
    return None


def _holds_one(place: str, walk: _Walk) -> bool:
    """Whether `place` lies behind such a link, or is a folder that holds one: a command opens the files of a folder that it is
    given. A junction is a folder for the listing."""
    try:
        for folder in walk.ends(os.path.abspath(place)):
            try:
                with os.scandir(_literal(folder)) as listing:
                    links = [entry.name for entry in listing if entry.is_symlink() or entry.is_dir(follow_symlinks=False)]
            except OSError:  # a file, or not there
                continue
            for name in links:
                walk.link_ends(folder, name)
    except _Away:
        return True
    return False


def _texts(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for each in value:
            yield from _texts(each)


def found_in(root: str) -> str | None:
    """The first link below the folder `root`, or behind a link that leads out of it, that comes to another computer; also one at
    or in the `.git` of a folder that `root` lies in, where git looks. As a path from `root`, with `/`; `.` where `root` itself is
    reached by such a link, None without one."""
    if sys.platform != "win32":
        return None
    walk, start = _Walk(), os.path.abspath(root)
    try:
        tops = walk.ends(start)
    except _Away:
        return os.curdir
    for place in dict.fromkeys(os.path.join(folder, ".git") for top in (start, *tops) for folder in _folders_above(top)):
        try:
            ends = walk.ends(place)
        except _Away:
            return _shown(place, start)
        found = _through(walk, ends, place)
        if found is not None:
            return _shown(found, start)
    found = _through(walk, tops, start)
    return None if found is None else _shown(found, start)


def _shown(place: str, root: str) -> str:
    try:
        return os.path.relpath(place, root).replace(os.sep, "/")
    except ValueError:  # on another disk
        return place.replace(os.sep, "/")


def _folders_above(folder: str) -> Iterator[str]:
    while os.path.dirname(folder) != folder:
        folder = os.path.dirname(folder)
        yield folder


def _through(walk: _Walk, tops: list[str], called: str) -> str | None:
    """The first such link below the folders `tops`, places without a link on the way, which are shown as `called`; then below the
    folders that links out of them lead to. What cannot be listed is left to the scan, which says so: it cannot list it either."""
    seen: set[object] = set()
    # a folder, its name to show, the link by which the scanned folder was left
    waiting = [(top, called, "") for top in reversed(tops)]
    outside: list[tuple[str, str, str]] = []  # looked through last, so that a link back into the folder adds nothing
    names = 0
    while waiting or outside:
        folder, shown, by = (waiting or outside).pop()
        try:
            one = _identity(folder)
            if one in seen:
                continue
            seen.add(one)
            with os.scandir(_literal(folder)) as listing:
                entries = sorted(listing, key=lambda entry: entry.name)
        except OSError:
            continue
        names += len(entries) if by else 0
        if names > NAMES_OUTSIDE:
            return by
        for entry in entries:
            linked = entry.is_symlink()
            if not linked and not entry.is_dir(follow_symlinks=False):
                continue
            place, name = _below(folder, entry.name), _below(shown, entry.name)
            try:
                if is_link(place):
                    outside.extend((end, name, by or name) for end in walk.link_ends(folder, entry.name))
                elif linked:  # the listing and the system do not agree
                    return name
                else:
                    (outside if by else waiting).append((place, name, by))
            except (_Away, OSError, ValueError):
                return name
    return None


def _identity(folder: str) -> object:
    """What the system calls a folder, whichever name it was reached by: two names that differ in case, or only for `normcase`,
    can be one folder or two."""
    there = os.lstat(_literal(folder))
    if there.st_ino in (0, 2**64 - 1, 2**128 - 1):  # a disk that gives its folders no numbers
        return folder
    return os.path.splitdrive(folder)[0].casefold(), there.st_dev, there.st_ino  # a path such as `\\a` counts from its drive
