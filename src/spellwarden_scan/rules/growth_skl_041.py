"""SW-SKL-041 (engine 1.33.0, skill recall spec 7): Python bytecode that can run instead of, or without, the shipped source.

Reads `package.caches` (every `.pyc` candidate the build read with `bytecode.read_cache`) and decides one reason per candidate
(spec 7.3): A unchecked cache (flags 1, or flags 3 when a command of the package runs Python with `--check-hash-based-pycs never`),
B loadable and divergent (the names test found a name or string the source lacks), C loadable (shipped; on disk only for flags 2
or 3), D sourceless (a CPython 3.7 or later magic). The drops are `not_loadable` and `faithful_on_disk` (`DROPS`). Location: the
`.pyc` path, no line; fingerprint: the SHA-256 of the cache's bytes and of its source's bytes (equal on every interpreter). The
module is registered by the rule set, not here."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from spellwarden_scan import bytecode
from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.package import Package, TextFile, split_lines

RULE_ID = "SW-SKL-041"
TITLE = "Python bytecode that can run instead of, or without, the shipped source"
SEVERITY = "high"
REASON_SEVERITY = {"A": "high", "B": "medium", "C": "medium", "D": "medium"}  # owner decision D57 as amended (spec 11.3)
OWASP = ("ASI04",)
NIST = ("SR-3", "SI-7")
ATLAS = ("AML.T0011.001", "AML.T0074")
FIX = ("Delete the compiled Python files and every __pycache__ folder from the package, and ship the source, so that Python "
       "compiles code a reviewer can read.")
_NEVER = re.compile(r"--check-hash-based-pycs(?:\s+|=)never\b")
# Owner decision D48 (amends 7.3, D42) with the plan's table (verification r5 Y1, replacing the "any tool name" reading of fold
# 5): a cache that import would not load in place of its source still runs when the package runs it by path or gives its
# source the recorded time again. So `not_loadable` does not drop such a cache only when a text of the package (ignore files
# left out) holds an explicit time setter or names a `.pyc` in a command (`bytecode.keeps_stale`, the closed table; D52: other
# forms are README residuals). `sets_time` and `runs_pyc` are its two halves.
sets_time = bytecode.sets_time
runs_pyc = bytecode.runs_pyc
IGNORE_FILES = bytecode.IGNORE_FILES
_WORDS = {"A": "unchecked cache: Python runs it without comparing it to the source",
          "B": "loadable cache whose code differs from the source",
          "C": "loadable cache that runs instead of the source",
          "D": "compiled file with no source"}


def not_loadable(reading: bytecode.CacheReading) -> bool:
    """Spec 7.3: CPython would not load this cache in place of its source (size or hash differs, invalid flags, a tag that
    disagrees with the magic), or the file has no PEP 552 header (a magic before 3.7). A sourceless file is run by path
    whatever its flags word and tag say (spec 7.1, D31), so for it only the missing header drops; so is a `.pyc` the package's
    text runs by path (D54, the security review of the patch round: `python file` checks the magic number only)."""
    header = reading.header
    if header is None or bytecode.old_magic(header.magic):
        return True
    if reading.kind in ("sourceless", "by_path"):
        return False
    return not reading.tag_agrees or bool(header.flags & ~0x3) or reading.loadable == "no"


def _rows(package: Package, unit: TextFile) -> Iterator[str]:
    """The lines of a file in every reading: `lines` ticks the meter, then those of the second reading of a file with a wide byte order
    mark, which a shell runs as well (verification r6 Z8), and of the repaired ones of a file that is not clean UTF-8."""
    yield from unit.lines
    for text in (package.second_readings.get(unit.path, ""), *(reading.text for reading in package.repaired_readings.get(unit.path, ()))):
        yield from split_lines(text)


def package_makes_loadable(package: Package) -> bool:
    """Owner decision D48 (verification r5 Y1): a text file of the package but an ignore file holds an explicit time setter or
    names a `.pyc` in a command (`bytecode.keeps_stale`), in one of its readings (`_rows`)."""
    meter = getattr(package, "meter", None)
    for unit in package.text_files:
        if unit.path.rpartition("/")[2].lower() in IGNORE_FILES:
            continue
        tick = None if meter is None else (lambda weight, at=unit.path: meter.tick(weight, at))  # verification r8 AB2
        if any(bytecode.keeps_stale(line, tick) for line in _rows(package, unit)):
            return True
    return False


def kept_by_package(reading: bytecode.CacheReading, makes_loadable: bool) -> bool:
    """D48 (X12, X37): a cache `not_loadable` would drop is kept when the package can make it run (`package_makes_loadable`)
    and its header is one CPython reads (a 3.7 or later magic). This decides only that keep, never reason C of a loadable
    cache (spec 7.3). Shipped, always (plan P-row on D48): a shipped cache's header and recorded size are the sender's choice,
    a shipped stale cache in a package that sets file times or names a `.pyc` has no honest use, and the names test proves
    divergence, never faithfulness (spec 7.6), so finding none is no reason to drop it. On disk, as D48 is worded, unless the
    names test ran and found nothing: code not read or not compared keeps it (the Limits rule; reason C). The exact comparison
    is evidence only (spec 7.7, R-SAME), so it never decides."""
    header = reading.header
    if not makes_loadable or reading.kind != "cache" or header is None or bytecode.old_magic(header.magic):
        return False
    if not reading.on_disk:
        return True
    return reading.divergence is None or reading.divergence.found


def faithful_on_disk(reading: bytecode.CacheReading) -> bool:
    """Spec 7.8: an on-disk flags 0 cache that can validate and whose names test found no divergence: what CPython writes when
    the skill is imported once."""
    header = reading.header
    return (reading.on_disk and reading.kind == "cache" and header is not None and header.flags == 0
            and reading.loadable == "yes" and reading.divergence is not None and not reading.divergence.found)


DROPS: dict[str, Callable[..., bool]] = {"not_loadable": not_loadable, "faithful_on_disk": faithful_on_disk}


def reason(reading: bytecode.CacheReading, never: bool, makes_loadable: bool = False) -> str | None:
    """The reason of spec 7.3 for one candidate, or None (dropped, or a notice the build adds). `makes_loadable` (D48): the
    package names a `.pyc` or sets or keeps file times (`package_makes_loadable`); a cache `not_loadable` drops is then kept
    (`kept_by_package`): A for flags 1, B when its code differs, else C."""
    header = reading.header
    if header is None:
        return None
    if DROPS["not_loadable"](reading) and not (reading.kind == "cache" and header.flags == 3 and never):
        if not kept_by_package(reading, makes_loadable):
            return None
        if header.flags == 1:
            return "A"
        return "B" if reading.divergence is not None and reading.divergence.found else "C"
    if reading.kind == "sourceless" or (reading.kind == "by_path" and reading.source_path is None):
        return "D"
    if reading.kind == "by_path":  # D54: run by path whatever its header records, so compared with its source only
        return "B" if reading.divergence is not None and reading.divergence.found else "C"
    if header.flags == 1 or (header.flags == 3 and never):
        return "A"
    if reading.divergence is not None and reading.divergence.found:
        return "B"
    if DROPS["faithful_on_disk"](reading):
        return None
    if reading.notice is not None:
        return None  # an on-disk flags 0 cache this scanner cannot judge: the build's notice `bytecode_not_judged` (D33, F18)
    return "C"  # shipped; on disk flags 2 or 3; an on-disk flags 0 cache whose body could not be read (kept: fail closed)


def evidence(reading: bytecode.CacheReading, found: str, never: bool = False) -> str:
    """The evidence of one finding. Which rule kept a cache import would not load is said as it applied (verification r5 Y12):
    `--check-hash-based-pycs never` for a flags 3 cache whose hash differs, else D48's keep."""
    header = reading.header
    unchecked = never and header is not None and header.flags == 3 and reading.kind == "cache"
    kept = reading.unloadable is not None and DROPS["not_loadable"](reading)
    words = _WORDS[found].removeprefix("loadable ") if kept else _WORDS[found]
    parts = [f"reason {found}: {words}"]
    if kept and unchecked:
        parts.append(f"import would not load it ({reading.unloadable}), but a command of the package runs Python with "
                     "--check-hash-based-pycs never, which skips that check")
    elif kept:  # first, so the bound on evidence never cuts it (verification r4 X12, X37)
        parts.append(f"import would not load it ({reading.unloadable}), but the package sets a file time or names a .pyc in a "
                     "command, so it can run (D48)")
    if reading.kind == "by_path":
        parts.append("the package runs this file by path or removes its source, so it runs whatever its name (D54)")
    parts.append(f"shadows {reading.source_path}" if reading.source_path else "no source")
    if header is not None:
        release = ".".join(map(str, header.release)) if header.release else f"magic {header.magic}"
        parts.append(f"Python {release}, flags {header.flags}")
        if header.flags & ~0x3:  # the security review of the patch round: `python file` never checks the flags word
            parts.append(f"flags word {header.flags} has bits beyond 0b11, which import refuses and `python file` does not check")
    if reading.kind == "sourceless" and not reading.path.lower().endswith(".pyc"):
        parts.append("not named .pyc: `python file` runs it by its magic number (OQ-V6-2)")
    if reading.divergence is not None and reading.divergence.found:
        if reading.divergence.names:
            parts.append("names not in the source: " + bytecode.short(reading.divergence.names))
        if reading.divergence.strings:
            parts.append("strings not in the source: " + bytecode.short(reading.divergence.strings))
    if reading.exact is not None:
        parts.append(f"exact comparison on this Python: {reading.exact}")
    if reading.body_note:
        parts.append(reading.body_note)
    if reading.on_disk:
        parts.append("on disk")
    return "; ".join(parts)


def detect(package: Package) -> Iterator[Finding]:
    never = any(_NEVER.search(line) for unit in package.text_files for line in _rows(package, unit))
    makes_loadable = any(DROPS["not_loadable"](reading) for reading in package.caches) and package_makes_loadable(package)
    for reading in package.caches:
        found = reason(reading, never, makes_loadable)
        if found is None:
            continue
        yield Finding(RULE_ID, REASON_SEVERITY[found], TITLE, Location(reading.path, None),
                      bounded_evidence(evidence(reading, found, never)),
                      fingerprint(RULE_ID, reading.pyc_sha256, reading.source_sha256))
