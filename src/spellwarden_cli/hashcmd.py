"""`spellwarden hash PATH` (1.37.0): the package hash of a skill folder or of a zip archive, the value an advisory lists and the
one a scan compares. A folder is listed as a scan lists it: what git ignores and a `__pycache__` directory are not in the hash.
When the folder holds a file that does not count, the command names the files it counted, and when git ignores one of them it
gives the hash with every file too: a scan compares both. Exit 0 with the hash, 2 without one. `--write FILE` (1.43.0) writes the
bytes whose SHA-256 the hash is, for a tool that hashes a file (`gh attestation verify`): no file when there is no hash."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import sys
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from spellwarden_scan import REPOSITORY_LIMITS, ArchiveError, unpack_zip
from spellwarden_scan.identity import (
    SKILL_FILE, LinkRefused, nested_skill_roots, package_files, package_hashes, package_preimage,
)

from spellwarden_cli import advisories, archive_links, discover, escape
from spellwarden_cli.files import list_files
from spellwarden_cli.output import write_stdout
from spellwarden_cli.settings import Settings


MAX_NAMED = 20  # paths the command names outside --json; it counts the others


def add_parser(commands) -> None:
    parser = commands.add_parser("hash", help="print the package hash of a skill folder or a zip archive")
    parser.add_argument("path", metavar="PATH", help="a skill folder, or a .zip of one")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="print {path, package_sha256, package_sha256_all_files, reason, files, left_out}; reason says why "
                             "there is no hash, and the second hash is the one with the files git ignores")
    parser.add_argument("--write", metavar="FILE", default=None,
                        help="also write the bytes whose SHA-256 is the hash, for a tool that hashes a file (no hash, no file)")
    parser.set_defaults(handler=cmd_hash)


@dataclass(frozen=True)
class Hashed:
    """The answer: the hash or the reason there is none, the files that are in the hash, and what lies beside them and is not
    (a directory of which nothing counts as one path that ends with `/`)."""
    digest: str | None = None
    reason: str | None = None
    files: tuple[str, ...] = ()
    left_out: tuple[str, ...] = ()
    every: str | None = None  # the hash with the files git ignores; the same as `digest` when it ignores none
    # 1.43.0: the bytes whose SHA-256 is `digest`, made on demand (`(digest form, chunks)`); None when there is none to give
    preimage: Callable[[], tuple[str, Iterator[bytes]] | None] | None = field(default=None, compare=False, repr=False)


def _of_files(files: dict[str, bytes], links: list[tuple[str, str]]) -> Hashed:
    counted = {path: content for path, content in files.items() if not advisories.is_cache(path)}
    nested = nested_skill_roots(counted, "")
    package = package_files(counted, "", nested)
    if package.unhashable:
        return Hashed(reason=f"{sorted(package.unhashable)[0]} has no place in a package hash")
    if not package.files:
        return Hashed(reason="it holds no file")
    try:
        digest = package_hashes(counted, "", nested, links).package_sha256
    except LinkRefused as refused:
        return Hashed(reason=f"the link {refused.link} cannot be hashed")
    return Hashed(digest, files=tuple(sorted(package.files)), every=digest,
                  preimage=lambda: package_preimage(counted, "", nested, links))


def _of_folder(path: str) -> Hashed:
    hashed, by_git = _read(path, None)
    return dataclasses.replace(hashed, every=_read(path, "")[0].digest if by_git else hashed.digest)


def _read(path: str, git: str | None) -> tuple[Hashed, bool]:
    """The answer for a folder and whether git listed it; `git=""` reads it without git."""
    fileset = list_files(path, Settings(), git=git, env=os.environ)
    if fileset.git_listed and (os.path.isfile(os.path.join(path, SKILL_FILE)) and SKILL_FILE not in fileset.paths()
                               or not fileset.paths()):
        fileset = list_files(path, Settings(), git="", env=os.environ)  # git ignores the folder itself: it is read without git
    found = discover.discover(fileset)
    skill = next((skill for skill in found.skills if skill.path == "."), None)
    error = advisories.unread_of(fileset, found, skill)
    if error is not None:
        return Hashed(reason=error), fileset.git_listed
    if skill is not None:
        digest, reason = advisories.skill_hash(found, skill)
        counted = package_files({name: content for name, content in skill.files.items() if not advisories.is_cache(name)}, "",
                                skill.nested).files
        hashed = Hashed(digest, reason, tuple(sorted(counted)), preimage=lambda: advisories.skill_preimage(found, skill))
    else:
        unread = sorted((*(link.path for link in fileset.links), *fileset.too_large,
                         *(name for name in fileset.skipped_dirs if not advisories.is_cache(name + "/"))))
        hashed = (Hashed(reason=f"{unread[0]} was not read") if unread
                  else _of_files({name: fileset.read(name) for name in fileset.paths()}, []))
    if hashed.digest is None:
        return Hashed(reason=hashed.reason), fileset.git_listed
    return dataclasses.replace(hashed, left_out=_beside(path, hashed.files)), fileset.git_listed


def _beside(path: str, counted: tuple[str, ...]) -> tuple[str, ...]:
    """What the folder holds that is not in `counted`, without `.git` at its top."""
    known = set(counted)
    above = {name[:index] for name in counted for index, char in enumerate(name) if char == "/"}
    found: list[str] = []
    for directory, directories, names in os.walk(path):
        below = os.path.relpath(directory, path).replace(os.sep, "/")
        prefix = "" if below == "." else below + "/"
        for name in list(directories):
            if prefix + name not in above:
                directories.remove(name)
                if prefix + name != ".git" and prefix + name not in known:
                    found.append(prefix + name + "/")
        found.extend(prefix + name for name in names if prefix + name not in known and prefix + name != ".git")
    return tuple(sorted(found))


def _of_zip(path: str) -> Hashed:
    if os.path.getsize(path) > REPOSITORY_LIMITS.max_compressed:
        return Hashed(reason=f"the archive is over {REPOSITORY_LIMITS.max_compressed // 2**20} MiB")
    with open(path, "rb") as handle:
        data = handle.read()
    links: list[tuple[str, str]] = []
    try:
        files, executable = unpack_zip(data, REPOSITORY_LIMITS, with_modes=True, root="", directory_links=links)
    except ArchiveError as error:
        return Hashed(reason=f"the archive cannot be read ({error.code})")
    refused = archive_links.judge(files, executable, links)
    if refused:
        return Hashed(reason=f"{refused[0].path}: {refused[0].message}")
    hashed = _of_files(files, links)
    if hashed.digest is None:
        return hashed
    return dataclasses.replace(hashed, left_out=tuple(sorted(files.keys() - set(hashed.files))))


def package_hash(path: str) -> Hashed:
    try:
        if os.path.isdir(path):
            return _of_folder(os.path.abspath(path))
        if os.path.isfile(path):
            return _of_zip(path)
    except (OSError, ValueError) as error:
        return Hashed(reason=f"cannot be read ({getattr(error, 'strerror', None) or type(error).__name__})")
    return Hashed(reason="there is no such folder or zip archive")


def _named(paths: tuple[str, ...]) -> str:
    more = f" and {len(paths) - MAX_NAMED} more" if len(paths) > MAX_NAMED else ""
    return ", ".join(escape.terminal(path) for path in paths[:MAX_NAMED]) + more


def _inside(target: str, folder: str) -> bool:
    """Whether the file `target` would lie in the folder `folder` (as written or with every link resolved)."""
    for left, right in ((os.path.abspath(target), os.path.abspath(folder)),
                        (os.path.realpath(target), os.path.realpath(folder))):
        try:
            if os.path.commonpath([left, right]) == right:
                return True
        except ValueError:  # another drive
            continue
    return False


def write_preimage(target: str, chunks: Iterator[bytes]) -> str:
    """Write `chunks` to `target` (a temporary file in its directory, then renamed) and return the SHA-256 of what was written."""
    directory = os.path.dirname(os.path.abspath(target))
    os.makedirs(directory, exist_ok=True)
    sha = hashlib.sha256()
    handle = tempfile.NamedTemporaryFile(dir=directory, prefix=".spellwarden-", delete=False)
    try:
        with handle:
            for chunk in chunks:
                sha.update(chunk)
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(handle.name, target)
    except BaseException:
        if os.path.exists(handle.name):
            os.unlink(handle.name)
        raise
    return sha.hexdigest()


def _write(args: argparse.Namespace, hashed: Hashed) -> bool:
    """Write the bytes behind `hashed.digest` to `--write`; False, with the reason on stderr and no file, when that cannot be."""
    if os.path.isdir(args.path) and _inside(args.write, args.path):
        print(f"spellwarden: --write {escape.terminal(args.write)} lies inside {escape.terminal(args.path)}, which it would "
              "change: name a file outside the folder", file=sys.stderr)
        return False
    made = hashed.preimage() if hashed.preimage is not None else None
    if made is None:
        print(f"spellwarden: no bytes to write for {escape.terminal(args.path)}", file=sys.stderr)
        return False
    if write_preimage(args.write, made[1]) != hashed.digest:  # never leave a file that is not what the hash names
        os.unlink(args.write)
        print(f"spellwarden: the bytes written for {escape.terminal(args.path)} do not match its hash; removed", file=sys.stderr)
        return False
    return True


def cmd_hash(args: argparse.Namespace) -> int:
    hashed = package_hash(args.path)
    if args.write is not None and hashed.digest is not None and not _write(args, hashed):
        return 2
    if args.as_json:
        answer = {"path": args.path, "package_sha256": hashed.digest, "package_sha256_all_files": hashed.every,
                  "reason": hashed.reason, "files": hashed.files, "left_out": hashed.left_out}
        write_stdout(json.dumps(answer, indent=2, sort_keys=True) + "\n", sys.stdout)
    elif hashed.digest is not None:
        write_stdout(hashed.digest + "\n", sys.stdout)
        if hashed.left_out:
            print(f"spellwarden: the hash counts {_named(hashed.files)}; not {_named(hashed.left_out)} (--json lists them all)",
                  file=sys.stderr)
        if hashed.every != hashed.digest:
            print("spellwarden: git ignores files in it; " + (f"with every file the hash is {hashed.every}" if hashed.every else
                  "with every file it has no hash"), file=sys.stderr)
    else:
        print(f"spellwarden: no package hash for {escape.terminal(args.path)}: {escape.terminal(hashed.reason or '')}",
              file=sys.stderr)
    return 0 if hashed.digest is not None else 2


__all__ = ["Hashed", "add_parser", "cmd_hash", "package_hash", "write_preimage"]
