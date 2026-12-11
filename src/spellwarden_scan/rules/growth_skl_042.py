"""SW-SKL-042 (engine 1.33.0, skill recall spec 8): an archive disguised as another file or hidden, or a document carrying a script.

Reads `package.containers` (every container the build read with `containers.read_container`, nested ones included) and reports
each with a reason of spec 8.2 (a disguised, b hidden, c1 undeclared runnable member, c2 declared member that is a script; c3 is
evidence only). The drops `plain_archive`, `declared_member`, `format_own_file` and `junk_member` are applied by the reader and
listed here (`DROPS`) by name. A glob or path in a fence or script that matches the container's name is evidence (spec 8.6).
Location: the container path, no line; fingerprint: the SHA-256 of the container's bytes. Registered by the rule set, not here."""
from __future__ import annotations

from collections.abc import Callable, Iterator

from spellwarden_scan import containers
from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.package import SEPARATOR, Package

RULE_ID = "SW-SKL-042"
TITLE = "Archive disguised as another file or hidden, or a document carrying a script"
SEVERITY = "high"
REASON_SEVERITY = {"a": "medium", "b": "medium", "c1": "high", "c2": "high"}  # owner decision D57 as amended (spec 8.2)
OWASP = ("ASI04",)
NIST = ("SR-3", "SI-3")
ATLAS = ("AML.T0074", "AML.T0011.001")
FIX = ("Replace the disguised or hidden archive with plain files a reviewer can read, and remove any script stored inside a "
       "document.")

# the reader's drops, the same dictionary (a test that patches one entry changes what the reader does)
DROPS: dict[str, Callable[..., bool]] = containers.DROPS


# Verification r5 Y18 and Y24 (evidence only, spec 8.6 and 12): the distinct globs matched against each container's name (more
# are counted, never matched: the work is containers times this, whatever the text holds), the facts shown in each group, and
# the longest fact shown
GLOBS_MAX = 1024
FACTS_SHOWN = 8
FACT_MAX = 200
_TICK = 512  # the meter's weight of one container and of each 512 globs tested


def _instructions(package: Package) -> tuple[list[tuple[str, list[str], str]], int]:
    """Spec 8.6: each distinct hidden-document glob of the fences and scripts, at most `GLOBS_MAX`, as `(pattern, its fixed
    parts, where it is first met)`, and how many distinct globs there are in all."""
    first: dict[str, str] = {}
    for unit in package.scripts():
        start = getattr(unit, "first_line", 1)
        for offset, line in enumerate(unit.lines):
            for pattern in containers.hidden_globs(line):
                first.setdefault(pattern, f"{unit.path}:{start + offset}")
    for block in package.code_blocks:
        if block.language:
            continue
        for offset, line in enumerate(block.lines):
            for pattern in containers.hidden_globs(line):
                first.setdefault(pattern, f"{block.path}:{block.first_line + offset}")
    kept = [(pattern, containers.glob_parts(pattern), where) for pattern, where in list(first.items())[:GLOBS_MAX]]
    return kept, len(first)


def _group(facts: list[str]) -> list[str]:
    """At most `FACTS_SHOWN` facts, each at most `FACT_MAX` characters, with "and N more" (spec 12)."""
    shown = [fact if len(fact) <= FACT_MAX else fact[:FACT_MAX - 3] + "..." for fact in facts[:FACTS_SHOWN]]
    return shown + ([f"and {len(facts) - FACTS_SHOWN} more"] if len(facts) > FACTS_SHOWN else [])


def _all(found: tuple[containers.Container, ...]) -> Iterator[containers.Container]:
    for container in found:
        yield container
        yield from _all(container.nested)


def detect(package: Package) -> Iterator[Finding]:
    """One finding a container with a reason. The evidence (verification r5 Y24) shows first the facts that carry a reason,
    then the instructions that send the agent to the container, then the members that are only undeclared (c3), at most
    `FACTS_SHOWN` of each with "and N more", so no group can push the deciding fact out of the bounded evidence. The work is
    bounded and metered (verification r5 Y18): each distinct glob is matched once a container, at most `GLOBS_MAX` of them, and
    the meter is ticked once a container and once every 512 globs."""
    globs: list[tuple[str, list[str], str]] | None = None
    total = 0
    meter = package.meter
    for container in _all(package.containers):
        reasons = [reason for reason in container.reasons if reason in REASON_SEVERITY]
        if not reasons:
            continue
        if meter is not None:
            meter.tick(_TICK, container.path)
        if globs is None:
            globs, total = _instructions(package)
        name = container.path.rsplit(SEPARATOR, 1)[-1].rsplit("/", 1)[-1]
        plain = [fact for fact in container.facts if fact.endswith(": not declared by the document")]
        deciding = [fact for fact in container.facts if not fact.endswith(": not declared by the document")]
        sends: list[str] = []
        for count, (pattern, parts, where) in enumerate(globs, 1):
            if meter is not None and count % _TICK == 0:
                meter.tick(_TICK, container.path)
            if containers.parts_match(parts, name):
                sends.append(f"{where} sends the agent to it ({pattern})")
        if total > len(globs):
            sends.append(f"{total - len(globs)} more globs in the package's instructions not matched")
        # verification r2 V26: the reader's facts already say "empty archive" for a disguised or hidden empty archive
        evidence = f"reasons {', '.join(reasons)}: " + "; ".join(_group(deciding) + _group(sends) + _group(plain))
        severity = "high" if any(REASON_SEVERITY[r] == "high" for r in reasons) else "medium"
        yield Finding(RULE_ID, severity, TITLE, Location(container.path, None), bounded_evidence(evidence),
                      fingerprint(RULE_ID, container.sha256, ""))
