"""1.46.0: the folders of a git work tree that git does not list the files of, so that a scan does not enter them: submodules,
untracked repositories of their own, and linked worktrees. `look` finds out what such a folder holds, `notice` names it always.
Whether what it holds is agent content is discovery's answer (`discover._unentered`), which reads the listing made here together
with the repository's own: there is no second list of what agent content is.

Git is never started in such a folder: its own `.git/config` can name programs that git runs. The files are walked, no link is
followed, and the walk is bounded for all folders of a scan together. A folder that was not looked at whole counts as unread, as
content of the customer that a limit cut off does everywhere (README "Limits")."""
from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from spellwarden_scan import identity
from spellwarden_scan.glob import glob_match

from spellwarden_cli import paths
from spellwarden_cli.report import Notice
from spellwarden_cli.settings import Settings

MAX_ENTRIES = 200_000  # files and folders looked at, in all such folders of a scan together
MAX_DEPTH = 64  # folders below the folder itself
MAX_READ = 128 * 2**20  # bytes of their files discovery reads, in all of them together
# not entered, as in every walk of the scanner, and named in the notice. `__pycache__` is entered: outside git a scan reads the
# compiled files in it, and this listing takes the place of that reading
SKIPPED = tuple(name for name in identity.SKIP_DIRS if name != "__pycache__")
MOST_NAMED = 3
_PLAIN = re.compile(r"[A-Za-z0-9_.@+][A-Za-z0-9_.@+/-]*")  # a path that needs no quoting in a shell, in YAML or in a pattern
_JUNCTION = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT, which `stat` holds on Windows only
_KINDS = {"submodule": "a git submodule", "repository": "a git repository of its own",
          "worktree": "a linked worktree of this repository"}
_TOO_MANY = f"such folders hold more than the {MAX_ENTRIES:,} files and folders the scan looks at"
_TOO_DEEP = f"it is more than {MAX_DEPTH} folders deep"


@dataclass(frozen=True)
class Found:
    """A folder git names and does not enter: `path` from the scan root as reports show it, `real` as the disk has it (the two
    differ for a name that is not UTF-8), `kind` one of `_KINDS`."""
    path: str
    real: str
    kind: str


@dataclass(frozen=True)
class Member:
    """A file or a symbolic link of such a folder, with paths as in `Found`."""
    path: str
    real: str
    size: int
    executable: bool = False
    link: bool = False


@dataclass(frozen=True)
class Repository:
    """What `look` found. `state` is `listed` (the files are in `members`), `empty`, `absent` (no folder on the disk), `left_out`
    (the settings leave all of it out), `index` (`--staged`, which reads no folder) or `linked` (a linked worktree). `unread` says
    why the listing is not whole; `skipped` are the folders below it that no walk of the scanner enters."""
    path: str
    kind: str
    state: str
    members: tuple[Member, ...] = field(default=(), repr=False)
    unread: str | None = None
    skipped: tuple[str, ...] = ()


def shown(name: str) -> str:
    """`name` as text: bytes that are not UTF-8 as `\\xff`, as the notice `non_utf8_path` writes them."""
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return os.fsencode(name).decode("utf-8", "backslashreplace")
    return name


def _covers(pattern: str, folder: str) -> bool:
    """Whether the `exclude` pattern leaves out every file below `folder`: it ends with `**` (or `**/*`) and matches it. One
    that does not, such as `vendor/*`, is judged file by file, as it is everywhere."""
    segments = pattern.strip("/").split("/")
    if segments[-2:] == ["**", "*"]:
        segments.pop()
    return segments[-1] == "**" and glob_match(folder, "/".join(segments))


def _reaches(pattern: str, folder: str) -> bool:
    """Whether the `include` pattern can match a file below `folder`."""
    segments = pattern.strip("/").split("/")
    return (segments[-1] == "**" and glob_match(folder, "/".join(segments))) or any(
        glob_match(folder, "/".join(segments[:count])) for count in range(1, len(segments)))


def left_out(folder: str, settings: Settings) -> bool:
    """Whether `include` and `exclude` leave out everything `folder` can hold."""
    if settings.include and not any(_reaches(pattern, folder) for pattern in settings.include):
        return True
    return any(_covers(pattern, folder) for pattern in settings.exclude)


class _Budget:
    def __init__(self) -> None:
        self.left = MAX_ENTRIES


def look(root: str, found: Sequence[Found], settings: Settings, selected: Callable[[str], bool],
         linked: Callable[[str], bool]) -> tuple[Repository, ...]:
    """What each folder of `found` holds. `selected` is the `include` and `exclude` rule for one file; `linked` says whether a
    folder (its path on the disk) is a linked worktree of the scanned repository, which is never entered."""
    budget = _Budget()
    more: list[Repository] = []
    looked = [_look(root, folder, settings, selected, linked, budget, more) for folder in sorted(found, key=lambda f: f.path)]
    return tuple(sorted([*looked, *more], key=lambda repository: repository.path))


def _directory(root: str, real: str) -> str | None:
    """The folder on the disk, None when there is none there or a link stands in its path."""
    place = os.path.join(root, *real.split("/"))
    try:
        if not stat.S_ISDIR(os.lstat(place).st_mode):
            return None
    except (OSError, ValueError):
        return None
    expected = os.path.join(os.path.realpath(root), *real.split("/"))
    return place if os.path.normcase(os.path.realpath(place)) == os.path.normcase(expected) else None


def _is_link(info: os.stat_result) -> bool:
    """A symbolic link, or on Windows a junction, which leads out of the folder as a link does (`DirEntry.is_junction` is newer
    than the oldest Python the scanner runs on)."""
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == _JUNCTION


def _look(root: str, folder: Found, settings: Settings, selected: Callable[[str], bool], linked: Callable[[str], bool],
          budget: _Budget, more: list[Repository]) -> Repository:
    top = _directory(root, folder.real)
    if top is None:
        return Repository(folder.path, folder.kind, "absent")
    if folder.kind != "submodule" and linked(top):
        return Repository(folder.path, "worktree", "linked")
    # `exclude` may also name the folder itself, which is how git lists a submodule
    if left_out(folder.path, settings) or folder.path in {pattern.strip("/") for pattern in settings.exclude}:
        return Repository(folder.path, folder.kind, "left_out")
    members: list[Member] = []
    skipped: list[str] = []
    unread: str | None = None
    empty = True
    left = [(folder.path, folder.real, 0)]
    while left:
        path, real, depth = left.pop()
        if depth > MAX_DEPTH:
            unread = unread or _TOO_DEEP
            continue
        place = os.path.join(root, *real.split("/"))
        if depth and os.path.lexists(os.path.join(place, ".git")) and linked(place):
            more.append(Repository(path, "worktree", "linked"))
            continue
        try:
            with os.scandir(place) as listing:
                for entry in listing:
                    if entry.name == ".git":
                        continue
                    empty = False
                    budget.left -= 1
                    if budget.left < 0:
                        return Repository(folder.path, folder.kind, "listed", tuple(members), _TOO_MANY, tuple(skipped))
                    below = Member(f"{path}/{shown(entry.name)}", f"{real}/{entry.name}", 0)
                    info = entry.stat(follow_symlinks=False)
                    if _is_link(info):
                        if selected(below.path):
                            members.append(Member(below.path, below.real, 0, link=True))
                    elif stat.S_ISDIR(info.st_mode):
                        if left_out(below.path, settings):
                            continue
                        if entry.name in SKIPPED:
                            skipped.append(below.path)
                        else:
                            left.append((below.path, below.real, depth + 1))
                    elif stat.S_ISREG(info.st_mode) and selected(below.path):
                        members.append(Member(below.path, below.real, info.st_size, bool(info.st_mode & 0o111)))
        except (OSError, ValueError) as error:
            reason = getattr(error, "strerror", None) or type(error).__name__
            unread = unread or f"{named(path)} cannot be listed: {reason}"
    return Repository(folder.path, folder.kind, "empty" if empty and unread is None else "listed",
                      tuple(sorted(members, key=lambda member: member.path)), unread, tuple(sorted(skipped)))


class Borrowed:
    """The files of the folders above for one more reading by discovery: which folder holds a path, and its bytes, read without
    following a link and only up to `MAX_READ` in all. `contents` are files of the repository itself that were read already."""

    def __init__(self, root: str, repositories: Sequence[Repository], contents: dict[str, bytes]) -> None:
        self.root = root
        self.contents = contents
        self.members = {member.path: member for repository in repositories for member in repository.members}
        self.owners = {member.path: repository.path for repository in repositories for member in repository.members}
        self.left = MAX_READ

    def read(self, path: str, limit: int) -> bytes:
        member = self.members[path]
        if member.size > self.left:
            raise OSError(0, f"past the {MAX_READ // 2**20} MiB the scan reads of such folders")
        content = paths.read_contained(self.root, member.real, max_bytes=min(limit, self.left))[0]
        self.left -= len(content)
        return content

    def link_text(self, path: str, limit: int) -> bytes:
        return paths.read_link(self.root, self.members[path].real, max_bytes=limit)


def named(path: str) -> str:
    """A path in a message: as it is when it is plain, else quoted, so that a line break or a quote in it cannot be misread."""
    text = path if _PLAIN.fullmatch(path) else repr(path)
    return text if len(text) <= 200 else text[:200] + "..."


def _command(path: str) -> str:
    """What scans the folder by itself. A name a shell would read as more than a name is never put into a command."""
    return f"`spellwarden scan {path}`" if _PLAIN.fullmatch(path) else "`spellwarden scan FOLDER`"


def _exclude(path: str) -> str:
    return f'`exclude: ["{path}/**"]`' if _PLAIN.fullmatch(path) else "`exclude`"


def notice(repository: Repository) -> Notice:
    """The notice every such folder gets, whatever it holds."""
    kind = _KINDS[repository.kind]
    if repository.state == "empty" and repository.kind == "submodule":
        text = f"{kind} that is not checked out: its folder is empty, so there was nothing to scan"
    elif repository.state == "absent":
        text = f"{kind} with no folder of its own on the disk, so there was nothing to scan"
    elif repository.state == "left_out":
        text = f"{kind}; not scanned, as `include` or `exclude` in the settings leaves it out"
    elif repository.state == "index":
        text = (f"{kind}; not scanned, as --staged reads the git index, which holds none of its files. Scan it by itself with "
                f"{_command(repository.path)}")
    else:
        text = f"{kind}; not scanned as part of this repository. Scan it by itself with {_command(repository.path)}"
    if repository.skipped:
        text += f". Not looked into: {_some(repository.skipped, 'folder')}"
    return Notice("nested_repository", repository.path, text)


def _some(names: Sequence[str], what: str) -> str:
    more = len(names) - MOST_NAMED
    text = ", ".join(named(name) for name in names[:MOST_NAMED])
    return text if more <= 0 else f"{text} and {more:,} more {what if more == 1 else what + 's'}"


def error(repository: Repository, content: Sequence[str], unread: str | None) -> Notice:
    """The error of a folder that holds agent content (`content`, the files), or that was not looked at whole (`unread`)."""
    why = (f"it holds agent content this scan did not read ({_some(content, 'file')})" if content
           else f"this scan did not look at all of it ({unread})")
    return Notice("nested_repository_unread", repository.path, (
        f"{_KINDS[repository.kind]}, and {why}, so the scan is incomplete: scan it by itself with {_command(repository.path)}, "
        f"and leave it out here with {_exclude(repository.path)} in .spellwarden/config.yml"))


__all__ = ["MAX_DEPTH", "MAX_ENTRIES", "MAX_READ", "Borrowed", "Found", "Member", "Repository", "error", "left_out", "look",
           "named", "notice", "shown"]
