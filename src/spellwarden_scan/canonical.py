"""The canonical package hash (spec 5.5): SHA-256 over `path NUL content NUL`
for every path in byte-wise sorted order. A path is encoded with `text.utf8` (1.18.0), so a caller's path that holds a lone
surrogate hashes as its U+FFFD form instead of raising; any other path gives the bytes it always gave."""
from __future__ import annotations

import hashlib
from collections.abc import Iterator, Mapping

from spellwarden_scan.text import utf8


def canonical_chunks(files: Mapping[str, bytes]) -> Iterator[bytes]:
    """The byte string `canonical_sha256` hashes, in the pieces it is fed to the hash: the one definition, so a file written
    from it (`spellwarden hash --write`) and the hash cannot drift apart."""
    for path in sorted(files, key=utf8):
        yield utf8(path)
        yield b"\x00"
        yield files[path]
        yield b"\x00"


def canonical_sha256(files: Mapping[str, bytes]) -> str:
    digest = hashlib.sha256()
    for chunk in canonical_chunks(files):
        digest.update(chunk)
    return digest.hexdigest()
