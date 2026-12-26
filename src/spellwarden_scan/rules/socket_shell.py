"""2.0.0, for SW-SKL-043: a Python program whose three parts stand in functions of their own: one connects a socket, one makes the
socket the standard input and output, one starts a shell. The address is worked out from the settings, the parameters and the calls of
the file (`program_values`), so that a host in a dictionary counts like one beside the call."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, program_values

_SHELL = re.compile(r"(?:/(?:usr/(?:local/)?)?bin/)?(?:ba|z|da|k|a)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh", re.IGNORECASE)
_WRITTEN = re.compile(r"[\"'](?:/(?:usr/(?:local/)?)?bin/)?(?:ba|z|da|k|a)?sh[\"']")
_GIVEN = re.compile(r"\bstd(?:in|out|err)\s*=\s*[\w.]*(?:sock|conn|client|\bs\b|fileno)")


def _starts_a_shell(run: program_values.Run, text: str) -> bool:
    if run.kind not in ("args", "shell"):
        return False
    for val in run.vals:
        words = val.v if isinstance(val.v, tuple) else (val,)
        first = program_values.text_of(words[0]).split(" ")[0] if words else ""
        if _SHELL.fullmatch(first) or words and words[0].v is None and _WRITTEN.search(text) is not None:
            return True
    return False


def found(package: Package) -> Iterator[tuple[str, int, str, str, bool]]:
    """`(path, line, text, host, whether it is a document)`."""
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    for each in command_texts.programs(package):
        connects = [run for run in each.runs if run.kind == "connect"]
        if not connects:
            continue
        streams = sum(run.kind == "streams" for run in each.runs)
        for run in each.runs:
            if _starts_a_shell(run, each.source.text) and (streams >= 2 or _GIVEN.search(command_texts.call(run)) is not None):
                hosts = [program_values.shown(program_values.text_of(val)) for one in connects for val in one.vals] or [""]
                order = (at.LOCAL, at.OPEN, at.REAL)
                yield each.source.path, each.line or run.line, command_texts.call(run), max(hosts, key=lambda host: order.index(at.address(host))), each.source.path in documents
