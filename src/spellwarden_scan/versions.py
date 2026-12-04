"""Version ordering for the OSV matcher (engine 1.31.0 spec 5.5). Pure: strings in, keys out.

PyPI versions are ordered by PEP 440 with `packaging.version.Version` (PyPA's reference implementation; `1.0 == 1.0.0`, epochs,
pre-, post- and dev-releases and local versions all compare as pip compares them). npm versions are ordered by SemVer 2.0
precedence, written here: `MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`, numeric parts compared as integers (none with a leading
zero, as npm refuses one), a pre-release below its release, pre-release identifiers compared left to right (numeric below
alphanumeric, a longer list above an equal shorter prefix), build metadata ignored. A leading `v` or `=` is stripped.
A version that does not parse has no key: the matcher then compares it by exact string against a record's `versions[]` only,
never against a range."""
from __future__ import annotations

import re
from typing import Any

from packaging.version import InvalidVersion, Version

ECOSYSTEMS = ("npm", "PyPI")
# SemVer 2.0's grammar: no leading zero in a numeric part or a numeric pre-release identifier (review osv M4: npm's `semver`
# refuses `01.0.0`, so it is no version here either; its only leniency kept is a leading `v` or `=`)
_NUMBER = r"(0|[1-9]\d*)"
_IDENTIFIER = r"(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
_SEMVER = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-({_IDENTIFIER}(?:\.{_IDENTIFIER})*))?"
                     r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_MAX_TEXT = 256  # longer than any real version; a longer string has no key


def semver_key(text: str) -> tuple | None:
    """The SemVer 2.0 precedence key of `text`, or None when it does not parse. Keys compare with `<` and `==` as the versions'
    precedence does; two versions that differ only in build metadata have equal keys."""
    if not isinstance(text, str) or len(text) > _MAX_TEXT:
        return None
    match = _SEMVER.fullmatch(text[1:] if text[:1] in ("v", "=") else text)
    if match is None:
        return None
    major, minor, patch, pre = match.groups()
    if pre is None:
        return (int(major), int(minor), int(patch), 1, ())
    parts = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split("."))
    return (int(major), int(minor), int(patch), 0, parts)


def pep440_key(text: str) -> Version | None:
    """`packaging.version.Version(text)`, or None when it is not a PEP 440 version."""
    if not isinstance(text, str) or len(text) > _MAX_TEXT:
        return None
    try:
        return Version(text)
    except InvalidVersion:
        return None


def version_key(ecosystem: str, text: str) -> Any | None:
    """The ordering key of `text` in `ecosystem` (`npm` or `PyPI`), or None when it does not parse (or the ecosystem is
    neither). Keys of one ecosystem compare with `<`, `<=` and `==`."""
    if ecosystem == "npm":
        return semver_key(text)
    if ecosystem == "PyPI":
        return pep440_key(text)
    return None


__all__ = ["ECOSYSTEMS", "pep440_key", "semver_key", "version_key"]
