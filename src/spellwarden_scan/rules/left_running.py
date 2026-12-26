"""2.0.0, for SW-SKL-045: a script or a program that makes a file writable by everybody and leaves a program running that nobody waits
for. Whoever may write the file decides what the program does from then on."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, textmap

_EVERYBODY = re.compile(r"0?[0246]?[0-7][0-7][2367]|[ugo]{0,3}[ao][ugo]{0,3}[+=][rxXs]*w[rwxXs]*")
_SAID = re.compile(r"\b(?:nohup|setsid|daemonize|disown)\b")
# a program's own call for the mode of a file, and what starts a process that outlives the program
_MODE = re.compile(r"(?m)^(?![ \t]*(?:#|//)).{0,400}?\bchmod(?:Sync)?\([^\n]{0,200}?(?:\b0o?[0246]?[0-7][0-7][2367]\b|[\"']0?[0246]?[0-7][0-7][2367][\"']|\bS_IWOTH\b|\bS_IRWXO\b)")
_DETACHED = re.compile(r"start_new_session\s*=\s*True|preexec_fn\s*=\s*os\.set(?:sid|pgrp)|\bdetached\s*:\s*true|DETACHED_PROCESS")


def _of(steps: Iterable[at.Step]) -> tuple[bool, at.Step | None]:
    """Whether a `chmod` gives a file to everybody, and the first command that starts a program nobody waits for."""
    opened, started = False, None
    try:
        for step in steps:
            if step.name == "chmod":
                mode = next((word for word in step.words if not re.match(r"-[RvcfH]|--", word)), "")
                opened = opened or _EVERYBODY.fullmatch(mode) is not None
            elif started is None and (said := _SAID.search(step.text)) is not None and (step.background or said.group() != "nohup"):
                started = step
    except RecursionError:  # a nesting no person writes: SW-SKL-039 and SW-SKL-040 report the file
        pass
    return opened, started


def _of_program(package: Package, each: Any) -> tuple[int, str] | None:
    text = each.source.text
    if "chmod" not in text or _SAID.search(text) is None and _DETACHED.search(text) is None:
        return None
    opened, started = _MODE.search(text) is not None, None
    for command in command_texts.commands(each):
        if "chmod" in command.text or _SAID.search(command.text) is not None:
            gives, step = _of(at.steps(command_texts.place(package, each.source.path, command.line, command.text, False)))
            opened, started = opened or gives, started or step and (command.line, command.text)
    if started is None:
        started = next(((each.line or run.line, command_texts.call(run)) for run in each.runs if run.kind in ("shell", "args") and _DETACHED.search(command_texts.call(run)) is not None), None)
    return started if opened else None


def found(package: Package) -> Iterator[tuple[str, int, str]]:
    """`(path, line, text)` of the command that starts the program, once for each script, when a `chmod` of the same script gives a file
    to everybody. A folder with the sticky bit (`1777`) is none: its files stay their owners'."""
    for source in textmap.sources(package):
        if source.lang == "bash" and "chmod" in source.text and _SAID.search(source.text) is not None:
            opened, step = _of(at.steps(at.Place(source.path, "bash", source.text, source.first_line, False, source, every=True)))
            if opened and step is not None:
                yield source.path, step.line, step.text
    for each in command_texts.programs(package):
        held = _of_program(package, each)
        if held is not None:
            yield each.source.path, *held
