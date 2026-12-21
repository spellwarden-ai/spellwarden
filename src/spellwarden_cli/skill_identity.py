"""1.30.1 (engine 1.30.1 spec 5.1.5): the hashes the hosted registry gives a skill that discovery found, computed with the
engine's one definition (`spellwarden_scan.identity.package_hashes`), so that the connected gate and the `analysis` entries of a
local scan name a skill with an accepted directory link as the registry does. Pure apart from reading the discovery: no
file-system call."""
from __future__ import annotations

from collections.abc import Iterator

from spellwarden_scan.identity import PackageHashes, package_hashes, package_preimage

from spellwarden_cli.discover import Discovery, SkillPackage


def _inputs(found: Discovery, skill: SkillPackage) -> tuple[dict[str, bytes], str, tuple[str, ...], list[tuple[str, str]]]:
    """What `package_hashes` and `package_preimage` take for `skill`: its files and those of every skill nested under it, its
    root, its nested roots, and its accepted directory links (those of the nested skills fold into the scan hash only)."""
    root = "" if skill.path == "." else skill.path
    prefix = f"{root}/" if root else ""
    files = dict(skill.files)
    links = list(skill.directories.items())
    for other in found.skills:
        if other.path != skill.path and (not root or other.path.startswith(prefix)):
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

__all__ = ["package_inputs", "skill_hashes", "skill_preimage"]
