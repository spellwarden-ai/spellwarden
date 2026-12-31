"""1.30.1 (engine 1.30.1 spec 5.1.5): the hashes the hosted registry gives a skill that discovery found, computed with the
engine's one definition (`spellwarden_scan.identity.package_hashes`), so that the connected gate and the `analysis` entries of a
local scan name a skill with an accepted directory link as the registry does. Pure apart from reading the discovery: no
file-system call."""
from __future__ import annotations

import bisect
from collections.abc import Iterator, Sequence

from spellwarden_scan.identity import PackageHashes, package_hashes, package_preimage

from spellwarden_cli.discover import Discovery, SkillPackage
from spellwarden_cli.files import FileSet


def _inputs(found: Discovery, skill: SkillPackage) -> tuple[dict[str, bytes], str, tuple[str, ...], list[tuple[str, str]]]:
    """What `package_hashes` and `package_preimage` take for `skill`: its files and those of every skill nested under it, its
    root, its nested roots, and its accepted directory links (those of the nested skills fold into the scan hash only).

    2.3.0: two kinds of skills below it are left out, with their links, because their folder is no part of its package. One that
    only the setting `dependency_folders` finds, below a skill that a scan without the setting finds: no hash of that one depends
    on the setting. And below a skill that only the setting finds, another such one in a dependency folder of its own."""
    root = "" if skill.path == "." else skill.path
    prefix = f"{root}/" if root else ""
    files = dict(skill.files)
    links = list(skill.directories.items())
    for other in found.skills:
        if other.path != skill.path and (not root or other.path.startswith(prefix)):
            if other.added and skill.is_added_file(other.path, link=True):  # `link`: the folder's own name counts too
                continue
            files.update(other.files)
            links.extend(other.directories.items())
    return files, root, skill.nested, links


def skill_hashes(found: Discovery, skill: SkillPackage) -> PackageHashes:
    """The scan hash and the identity of `skill`, a package of `found.skills`, with its accepted directory links folded in. The
    files are the skill's own (as written, a case variant of `SKILL.md` included) and those of every skill of `found` nested
    under it, which are the files the scan read below the skill's folder; the links are the `directories` of the same packages
    (a link of a nested skill folds into the scan hash only). Raises `identity.LinkRefused` when a link cannot be hashed or
    the identity would leave it uncovered."""
    return package_hashes(*_inputs(found, skill))


def skill_preimage(found: Discovery, skill: SkillPackage) -> tuple[str, Iterator[bytes]] | None:
    """1.43.0: `(digest_form, chunks)` whose SHA-256 is `skill_hashes(found, skill).package_sha256`, or None when the package is
    unhashable. Raises `identity.LinkRefused` as `skill_hashes` does."""
    return package_preimage(*_inputs(found, skill))


package_inputs = _inputs  # 1.43.1: `identities` reads the folded links from the same inputs


def unread(fileset: FileSet, skill: SkillPackage, *listings: Sequence[str]) -> Iterator[str]:
    """2.3.0: what the listing left unread of the package of `skill`, so that the package has no hash: the paths of `listings`
    (`FileSet.skipped_dirs`, `deselected`, `too_large`, each sorted) at or below its folder and in no skill nested in it. Two do
    not count, because they are in no hash of the skill when they are read either: an added file of the skill
    (`SkillPackage.is_added_file`), and the skill's own folder when that is a dependency folder and only the setting
    `dependency_folders`, which had it read, finds the skill."""
    nested = frozenset(skill.nested)
    for listing in listings:
        for path in at_or_below(listing, skill.path):
            if nested and _lies_in(path, nested):
                continue
            added = path in fileset.added_unread and skill.is_added_file(path)
            if not added and not (skill.added and path == skill.path):
                yield path


def at_or_below(paths: Sequence[str], directory: str) -> Iterator[str]:
    """The part of the sorted `paths` at or below `directory`, found without a look at the others: a scan can have many skills and
    many paths left out."""
    if directory == ".":
        yield from paths
        return
    at = bisect.bisect_left(paths, directory)
    if at < len(paths) and paths[at] == directory:
        yield directory
    yield from paths[bisect.bisect_left(paths, directory + "/"):bisect.bisect_left(paths, directory + "0")]  # `0` follows `/`


def _lies_in(path: str, directories: frozenset[str]) -> bool:
    while path not in directories:
        path = path.rpartition("/")[0]
        if not path:
            return False
    return True


__all__ = ["at_or_below", "package_inputs", "skill_hashes", "skill_preimage", "unread"]
