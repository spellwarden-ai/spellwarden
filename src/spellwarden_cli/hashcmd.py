"""`spellwarden hash PATH` (1.37.0): the package hash of a skill folder or of a zip archive, the value an advisory lists and the
one a scan compares. A folder is listed as a scan lists it, so files git ignores are not in it. Exit 0 with the hash, 2
without one."""
from __future__ import annotations

import argparse
import json
import os
import sys

from spellwarden_scan import REPOSITORY_LIMITS, ArchiveError, unpack_zip
from spellwarden_scan.identity import LinkRefused, nested_skill_roots, package_files, package_hashes

from spellwarden_cli import advisories, archive_links, discover, escape
from spellwarden_cli.files import list_files
from spellwarden_cli.output import write_stdout
from spellwarden_cli.settings import Settings


def add_parser(commands) -> None:
    parser = commands.add_parser("hash", help="print the package hash of a skill folder or a zip archive")
    parser.add_argument("path", metavar="PATH", help="a skill folder, or a .zip of one")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="print {path, package_sha256, reason}; reason says why there is no hash")
    parser.set_defaults(handler=cmd_hash)


def _of_files(files: dict[str, bytes], links: list[tuple[str, str]]) -> tuple[str | None, str | None]:
    nested = nested_skill_roots(files, "")
    package = package_files(files, "", nested)
    if package.unhashable:
        return None, f"{sorted(package.unhashable)[0]} has no place in a package hash"
    if not package.files:
        return None, "it holds no file"
    try:
        return package_hashes(files, "", nested, links).package_sha256, None
    except LinkRefused as refused:
        return None, f"the link {refused.link} cannot be hashed"


def _of_folder(path: str) -> tuple[str | None, str | None]:
    fileset = list_files(path, Settings(), env=os.environ)
    found = discover.discover(fileset)
    errors = (*fileset.errors, *found.errors)
    if errors:
        return None, f"{errors[0].path or path}: {errors[0].message}"
    for skill in found.skills:
        if skill.path == ".":
            return advisories.skill_hash(found, skill)
    caches = [path for path in fileset.skipped_dirs if path.rpartition("/")[2] != "__pycache__"]
    unread = sorted((*(link.path for link in fileset.links), *caches, *fileset.too_large))
    if unread:
        return None, f"{unread[0]} was not read"
    return _of_files({name: fileset.read(name) for name in fileset.paths()}, [])


def _of_zip(path: str) -> tuple[str | None, str | None]:
    if os.path.getsize(path) > REPOSITORY_LIMITS.max_compressed:
        return None, f"the archive is over {REPOSITORY_LIMITS.max_compressed // 2**20} MiB"
    with open(path, "rb") as handle:
        data = handle.read()
    links: list[tuple[str, str]] = []
    try:
        files, executable = unpack_zip(data, REPOSITORY_LIMITS, with_modes=True, root="", directory_links=links)
    except ArchiveError as error:
        return None, f"the archive cannot be read ({error.code})"
    refused = archive_links.judge(files, executable, links)
    if refused:
        return None, f"{refused[0].path}: {refused[0].message}"
    return _of_files(files, links)


def package_hash(path: str) -> tuple[str | None, str | None]:
    """`(hash, None)` or `(None, reason)`."""
    try:
        if os.path.isdir(path):
            return _of_folder(os.path.abspath(path))
        if os.path.isfile(path):
            return _of_zip(path)
    except (OSError, ValueError) as error:
        return None, f"cannot be read ({getattr(error, 'strerror', None) or type(error).__name__})"
    return None, "there is no such folder or zip archive"


def cmd_hash(args: argparse.Namespace) -> int:
    digest, reason = package_hash(args.path)
    if args.as_json:
        write_stdout(json.dumps({"path": args.path, "package_sha256": digest, "reason": reason}, indent=2, sort_keys=True) + "\n",
                     sys.stdout)
    elif digest is not None:
        write_stdout(digest + "\n", sys.stdout)
    else:
        print(f"spellwarden: no package hash for {escape.terminal(args.path)}: {escape.terminal(reason or '')}", file=sys.stderr)
    return 0 if digest is not None else 2


__all__ = ["add_parser", "cmd_hash", "package_hash"]
