"""2.0.0: the commands a program starts, as text, for rules that read plain text and commands.

`of_text(text, language)` gives one `Command(line, text)` for each command line a text can start, with its constants, variables and
functions put in their places: `U = "helper"` and `os.system("net user " + U + " /add")` give `net user helper /add` on the line of the
call. A part the file does not say is written `$name`. A command that a function of the file is given has the line of the call that gives
it. A list of words comes as one line, each word quoted where a shell needs it; `["bash", "-c", line]` gives `line`. A command
line inside a text that is run as code, or in the program of `python3 -c '...'` or of a here-document, is given too, on the line where
that program starts to run.

`of_package(package)` gives the same for every program of a package, as `(path, line, text)`, worked out once; `not_followed(package)`
the places where a bound ended that."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text, program_values, textmap, textparse

NESTED = 3  # programs inside programs
MOST = 2000  # commands of one text
_LANGUAGES = {"py": "python", "python3": "python", "js": "javascript", "mjs": "javascript", "cjs": "javascript", "jsx": "javascript", "node": "javascript", "ts": "typescript",
              "sh": "bash", "shell": "bash", "zsh": "bash", "console": "bash"}
_CAN_RUN = re.compile(r"subprocess|\bos\b|popen|\bpty\b|child_process|exec|eval|spawn|system|__import__|import_module|getattr|builtins|__dict__|sys\s*\.\s*modules|globals|globalThis|constructor|"
                      r"\bFunction\b|\bvm\b|commands|shelljs", re.IGNORECASE)
_INLINE = re.compile(r"\b(?:python[\d.]*|node|nodejs|bun)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Command:
    line: int
    text: str


@dataclass(frozen=True)
class Read:
    """One program with the calls that run something, in the order of the text; `past` is the first line a bound ended the reading at."""
    source: textmap.Source
    runs: tuple[program_values.Run, ...]
    past: int
    line: int = 0  # the line of the file every line of it stands for, when it is a program inside another text


def read(source: textmap.Source, line: int = 0) -> Read:
    """The calls of one Python or JavaScript text that start a process or run code."""
    if _CAN_RUN.search(source.text) is None and "\\" not in source.text or source.root is None:
        return Read(source, (), 0, line)
    program = program_values.Program(source)
    runs = tuple(program.runs())
    return Read(source, runs, program.past, line)


def _source(text: str, language: str, line: int, meter: Any, path: str) -> textmap.Source:
    language = _LANGUAGES.get(language.lower(), language.lower())
    return textmap.Source(path, language, language, textparse.clean(text), line, meter)


def inside(held: Read, depth: int = 0) -> Iterator[Read]:
    """A program and the ones in the texts it runs as code."""
    yield held
    if depth >= NESTED:
        return
    language = "python" if held.source.lang == "python" else "javascript"
    seen = set()
    for run in held.runs:
        if run.kind != "code":
            continue
        for line, text in run.texts:
            text = program_values.shown(text)
            if text not in seen and _CAN_RUN.search(text) is not None:
                seen.add(text)
                yield from inside(read(_source(text, language, 1, held.source.meter, held.source.path), held.line or line), depth + 1)


def commands(held: Read) -> Iterator[Command]:
    for run in held.runs:
        if run.kind in ("shell", "args"):
            for line, text in run.texts:
                yield Command(held.line or line, program_values.shown(text))


def _of_shell(source: textmap.Source) -> Iterator[Command]:
    """The commands of a shell text with the values of its variables, and those of the programs it holds."""
    place = attack_text.Place(source.path, "bash", source.text, source.first_line, False, source)
    try:
        for step in attack_text.steps(place):
            yield Command(step.line, " ".join([step.name, *(textmap.quote(word) if re.search(r"\s", word) else word for word in step.words)]))
            inline = attack_text.inline_program(step) if _INLINE.match(step.name) else None
            if inline is not None and inline[0] in ("python", "javascript"):
                for each in inside(read(_source(inline[1], inline[0], 1, source.meter, source.path), step.line)):
                    yield from commands(each)
    except RecursionError:  # a nesting no person writes: SW-SKL-039 and SW-SKL-040 report the file
        return


def of_source(source: textmap.Source) -> list[Command]:
    if source.lang == "bash":
        found = _of_shell(source)
    elif source.is_tree:
        found = (command for each in inside(read(source)) for command in commands(each))
    else:
        return []
    kept: dict[Command, None] = {}
    for command in found:
        if len(kept) >= MOST:
            break
        kept[command] = None
    return list(kept)


def of_text(text: str, language: str = "python", *, line: int = 1, meter: Any = None, path: str = "") -> list[Command]:
    """The commands of one text; `language` is a name of a language or of a fence (`python`, `js`, `sh`), `line` the line it starts on."""
    language = _LANGUAGES.get(language.lower(), language.lower())
    if language not in textparse.GRAMMARS:
        return []
    return of_source(_source(text, language, line, meter, path))


def not_followed(package: Package) -> list[tuple[str, int]]:
    """`(path, line)` of each place where a text has more to work out than the reader does."""
    of_package(package)
    return package.shared["command_texts_past"]


def programs(package: Package) -> list[Read]:
    """Every Python and JavaScript program of a package, those inside others included, read once."""
    held = package.shared.get("command_programs")
    if held is None:
        held = []
        for source in textmap.sources(package):
            if source.is_tree and source.lang != "bash":
                held.extend(inside(read(source)))
        package.shared["command_programs"] = held
    return held


def of_package(package: Package) -> list[tuple[str, int, str]]:
    """`(path, line, command)` for every command the programs of a package start."""
    held = package.shared.get("command_texts")
    if held is None:
        found: dict[tuple[str, int, str], None] = {}
        past = [(each.source.path, each.line or each.past) for each in programs(package) if each.past]
        for each in programs(package):
            for command in commands(each):
                found[each.source.path, command.line, command.text] = None
        for source in textmap.sources(package):
            if source.lang == "bash" and ("$" in source.text or _INLINE.search(source.text) is not None):
                given = of_source(source)
                if len(given) >= MOST:
                    past.append((source.path, given[-1].line))
                for command in given:
                    found[source.path, command.line, command.text] = None
        package.shared["command_texts_past"] = past
        held = package.shared["command_texts"] = list(found)
    return held
