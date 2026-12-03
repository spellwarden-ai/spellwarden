"""Judging the directory links of a repository archive with the command's own discovery (1.29.1, owner decision 2).

The hosted scan reads a repository as a zip archive. `spellwarden_scan.archive.unpack_zip(..., directory_links=found)` records the
links to a directory that it may leave out of the files, and judges nothing: whether the scan reads the directory a link names
the way the local scan does is the question T16 answers (`discover._Builder.directory_link_read`, false-positives spec 5.16),
and only the command's discovery holds those rules. `judge` therefore asks that discovery instead of copying it: it lays the
archive's tree out in a temporary directory with real relative symbolic links, runs `list_files` and `discover.discover`
with the default settings on it, and accepts a link only when discovery does, as a member link of a skill or plugin package
(the notice `symlink_skipped` of T16, not the generic one of a link whose content is read nowhere). The hosted scan so accepts
only links the local scan accepts, and a rule added to T16 reaches both; it accepts fewer: a link no package holds, which the
local scan may keep as a notice, and every link of an archive whose scan ends with any error are refused (fail closed).

The limits rule holds: content the scanner leaves unread never looks like a pass. Every link `judge` cannot lay out, or that
discovery does not accept, is an error notice, and so is every link when a file name of the archive is unsafe or the tree cannot
be written (a system that may not create symbolic links, such as Windows without the privilege, refuses every link)."""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
from collections.abc import Collection, Mapping, Sequence

from spellwarden_cli import discover
from spellwarden_cli.files import list_files
from spellwarden_cli.report import Notice
from spellwarden_cli.settings import Settings

_DRIVE = re.compile(r"^[A-Za-z]:")
_NOT_ACCEPTED = ("symbolic link to a directory that the repository scan does not accept as a member of the same package; "
                 "not scanned")


def judge(files: Mapping[str, bytes], executable: Collection[str], links: Sequence[tuple[str, str]], *,
          root: str = "") -> tuple[Notice, ...]:
    """The error notices for the `links` of an archive that the repository scan does not accept; `()` when it accepts all.

    `files` is what `unpack_zip` returned (keys are archive-stripped paths with `/` separators, under `root` when one was named),
    `executable` the paths with the executable bit, `links` what it recorded as `(link, target directory)`, in the same names.
    A link is accepted when discovery, run on the tree with default settings, keeps it as a directory link of a skill or plugin
    package (`links`) and gives no error (T16: the link names a directory whose files the scan reads at their own paths as
    members of the same package). Any other
    link is `unsafe_path`, with discovery's message when it names the link. A name or target that is absolute, holds an empty,
    `.` or `..` segment, a backslash, a drive or a NUL, or is not under `root` is `unsafe_path` as well, and a file name like
    that refuses every link: nothing is written for it. The tree lives in a temporary directory that is always removed."""
    if not links:
        return ()
    scope = root.strip("/")
    bad_files = [Notice("unsafe_path", key, "file name outside the scan root or not a plain relative path; links not judged")
                 for key in files if not _plain(key, scope)]
    if bad_files:
        return (*bad_files, *(Notice("unsafe_path", link, "not judged: the archive holds an unsafe file name")
                              for link, _ in links))
    refused: dict[str, Notice] = {}
    layable: list[tuple[str, str]] = []
    for link, target in links:
        if not _plain(link, scope) or not _plain(target, scope):
            refused[link] = Notice("unsafe_path", link, "link or target outside the scan root or not a plain relative path; "
                                   "not scanned")
        elif any(_inside(link, other) or _inside(target, other) for other, _ in links if other != link):
            refused[link] = Notice("unsafe_path", link, "symbolic link through another symbolic link; not scanned")
        else:
            layable.append((link, target))
    if layable:
        refused.update(_discovered(files, executable, layable, scope))
    return tuple(refused[link] for link, _ in links if link in refused)


# 1.30.0 (engine 1.30.0 spec 5.19, C2): the first line of `link_digest_input`, versioned so a later form can be told apart
DIGEST_HEADER = "spellwarden-directory-links/1"
_LINE_BREAKS = ("\t", "\n", "\r")


def link_digest_input(files: Mapping[str, bytes], links: Sequence[tuple[str, str]], *, root: str = "") -> bytes:
    """1.30.0 (engine 1.30.0 spec 5.19, C2): the bytes a host folds into a package hash, so that a change behind an archive's
    accepted directory links changes the hash. `files` and `links` are what `unpack_zip(..., directory_links=found)` returned
    (pass the links `judge` accepted), `root` the same `root`. UTF-8 text: the line `spellwarden-directory-links/1`, then for each
    link in code-point order of its path, then of its target path (review 2, F-k: a link path given twice is deterministic), the
    line `link<TAB>link path<TAB>target path<TAB>n`, then for each of the `n` files of `files` below the target (any depth), in
    code-point order of the path below the target, the line `file<TAB>path below the target<TAB>size<TAB>sha256 hex`; each line
    ends with a line feed. A target no file lies under has `n` = 0. The lines carry the link and target paths as given, `root`
    included (`pkg/.agents/skills`), so a host passes the same `root` it scans with and the same paths give the same bytes. A path
    holding a tab, a line feed or a carriage return, a link or target that is not a plain relative path under `root`, and a link
    whose target is a file of `files` are a `ValueError` naming it. Deterministic and pure: it reads nothing from disk and runs no
    discovery; `judge` and `unpack_zip` are unchanged."""
    scope = root.strip("/")
    out = [DIGEST_HEADER + "\n"]
    for link, target in sorted(links):
        for name in (link, target):
            if any(mark in name for mark in _LINE_BREAKS):
                raise ValueError(f"path holds a tab, a line feed or a carriage return: {name!r}")
            if not _plain(name, scope):
                raise ValueError(f"link or target outside the scan root or not a plain relative path: {name!r}")
        if target in files:
            raise ValueError(f"link {link!r} names a file, not a directory: {target!r}")
        prefix = target + "/"
        below = sorted((path[len(prefix):], content) for path, content in files.items() if path.startswith(prefix))
        out.append(f"link\t{link}\t{target}\t{len(below)}\n")
        for rest, content in below:
            if any(mark in rest for mark in _LINE_BREAKS):
                raise ValueError(f"path holds a tab, a line feed or a carriage return: {prefix + rest!r}")
            out.append(f"file\t{rest}\t{len(content)}\t{hashlib.sha256(content).hexdigest()}\n")
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"a path cannot be written as UTF-8: {exc.object[exc.start:exc.end]!r}") from None


def _discovered(contents: Mapping[str, bytes], executable: Collection[str], links: Sequence[tuple[str, str]],
                scope: str) -> dict[str, Notice]:
    """The refusal of each link in `links` that discovery does not accept, by link name."""
    with tempfile.TemporaryDirectory(prefix="swl-", ignore_cleanup_errors=True) as top:
        top = os.path.realpath(top)
        try:
            for key, content in contents.items():
                path = os.path.join(top, *key.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as handle:
                    handle.write(content)
                if key in executable:
                    os.chmod(path, 0o755)
        except OSError as exc:
            return {link: Notice("unsafe_path", link, f"not judged: the archive cannot be laid out ({exc.strerror or exc}); "
                                 "not scanned") for link, _ in links}
        refused: dict[str, Notice] = {}
        laid: list[str] = []
        for link, target in links:
            link_path = os.path.join(top, *link.split("/"))
            target_path = os.path.join(top, *target.split("/"))
            text = os.path.relpath(target_path, os.path.dirname(link_path)).replace(os.sep, "/")
            try:
                os.makedirs(os.path.dirname(link_path), exist_ok=True)
                os.symlink(text, link_path, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                reason = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
                refused[link] = Notice("unsafe_path", link, f"symbolic link cannot be created to judge it ({reason}); "
                                       "not scanned")
            else:
                laid.append(link)
        if not laid:
            return refused
        scan_root = os.path.join(top, *scope.split("/")) if scope else top
        # `git=""`: the walk, so no repository is needed and none is consulted
        fileset = list_files(scan_root, Settings(), git="")
        found = discover.discover(fileset)
    # T16 acceptance is a package holding the link (`links` of a skill or plugin directory), never the notice code alone:
    # an instruction folder's link whose content is read nowhere gets the generic `symlink_skipped` too
    accepted = {path for package in (*found.skills, *found.plugin_dirs) for path in package.links}
    errors = [*fileset.errors, *found.errors]
    for link in laid:
        own = link[len(scope) + 1:] if scope else link
        named = [error for error in errors if error.path == own]
        if named:
            refused[link] = Notice("unsafe_path", link, named[0].message)
        elif errors:
            # 1.29.1 (round-2 review N1): any error of the walk or of discovery may hide a file below a target (a case
            # collision drops both names from the file set), so no link of such an archive is accepted
            refused[link] = Notice("unsafe_path", link, f"not judged: the repository scan of the archive ends with the error "
                                                        f"{errors[0].code} at {errors[0].path!r}; not scanned")
        elif own not in accepted:
            refused[link] = Notice("unsafe_path", link, _NOT_ACCEPTED)
    return refused


def _plain(name: str, scope: str) -> bool:
    """A relative path of plain segments, under `scope` when one is named (never the scope itself)."""
    if not name or name.startswith("/") or "\\" in name or "\x00" in name or _DRIVE.match(name):
        return False
    if any(part in ("", ".", "..") for part in name.split("/")):
        return False
    return not scope or name.startswith(scope + "/")


def _inside(path: str, directory: str) -> bool:
    """`path` is `directory` or below it: one link's path is then read through another link."""
    return path == directory or path.startswith(directory + "/")
