"""2.0.0: the commands a program starts, as text, for rules that read plain text and commands.

`of_text(text, language)` gives one `Command(line, text)` for each command line a text can start, with its constants, variables and
functions put in their places: `U = "helper"` and `os.system("net user " + U + " /add")` give `net user helper /add` on the line of the
call. A part the file does not say is written `$name`. A command that a function of the file is given has the line of the call that gives
it. A list of words comes as one line, each word quoted where a shell needs it; `["bash", "-c", line]` gives `line`. A command
line inside a text that is run as code, or in the program of `python3 -c '...'` or of a here-document, is given too, on the line where
that program starts to run.

The list has `past`, the first line a bound ended the reading at, 0 for none. `of_package(package)` gives the same for every program of a package, as `(path, line, text)`, worked out once; `not_followed(package)`
the places where a bound ended that."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from itertools import chain, islice
from typing import Any

from spellwarden_scan.package import Package, in_full
from spellwarden_scan.rules import attack_text, notebooks, other_programs, program_values, spelled_words, textmap, textparse
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.value_ledger import Pool, pool

_QUOTED = re.compile(r"[\s&;|<>()'\"`#]")  # a word a shell would not take as one
NESTED = 3  # programs inside programs
MOST = 2000  # commands of one text
GIVEN = 300_000  # characters of the commands of one package that other rules read, about what a long script has
NEAR = 2000  # characters behind the start of a command in which its program is looked for
_LANGUAGES = {"py": "python", "python3": "python", "js": "javascript", "mjs": "javascript", "cjs": "javascript", "jsx": "javascript", "node": "javascript", "ts": "typescript",
              "sh": "bash", "shell": "bash", "zsh": "bash", "console": "bash"}
_CAN_RUN = Sought(r"subprocess|\bos\b|popen|\bpty\b|child_process|\b_compile\b|exec|eval|spawn|system|__import__|import_module|getattr|builtins|__dict__|sys\s*\.\s*modules|globals|globalThis|constructor|"
                      r"\bFunction(?:Type)?\b|\b(?:global|window|self)\s*\[|\bvm\b|commands|shelljs|require\s*\(\s*+(?![\"'`][^\"'`]*[\"'`]\s*\))|\bimport\s*\(|rmtree|rimraf|rmSync|\bfs\b|/dev/|\.unlink\(|\bextractall\b|\bcopytree\b|\bunpack_archive\b|symlink", re.IGNORECASE)
_INLINE = re.compile(r"\b(?:python[\d.]*|node|nodejs|bun)\b", re.IGNORECASE)


def _can_run(text: str) -> bool:
    """Whether a program can start something. A name can be written with a backslash (`\\x65xec`), so a text that has one is read."""
    return _CAN_RUN.matches(text) or "\\" in text


@dataclass(frozen=True)
class Command:
    line: int
    text: str
    parts: str = field(default="", compare=False)  # the text with what the program puts in between braces, where a letter follows such a part


class Commands(list[Command]):
    """The commands of one text; `past` is the first line of which something was left unread, 0 when all of it was read."""
    past: int = 0


@dataclass(frozen=True)
class Read:
    """One program with the calls that run something, in the order of the text; `past` is the first line a bound ended the reading at."""
    source: textmap.Source
    runs: tuple[program_values.Run, ...]
    past: int
    line: int = 0  # the line of the file every line of it stands for, when it is a program inside another text


def read(source: textmap.Source, line: int = 0, shared: Pool | None = None) -> Read:
    """The calls of one Python or JavaScript text that start a process or run code."""
    runs, writes = _can_run(source.text), program_values.names_a_file(source.text)
    if not runs and not writes or source.root is None:
        return Read(source, (), 0, line)
    try:
        program = program_values.Program(source, shared)
        found = program.runs() if runs or program.writes_there else []
        return Read(source, (*found, *program.own_writes()), program.past, line)
    except program_values.FAULTS:  # one text that sets off a fault ends the reading of no other
        return Read(source, (), source.first_line, line)


def _read_inside(text: str, language: str, first: int, around: textmap.Source, line: int, shared: Pool) -> Read:
    """`read` of a program inside another text. A shell script can give the same one to an interpreter a hundred times. What is left of the budget only
    gets less, so a later reading never finds more than the first: it is done once, and paid for each time as long as something is left."""
    key = (text, language, first, around.path)
    known = shared.read.get(key)
    if known is not None:
        shared.left -= min(known[1], max(shared.left, 0))
        return replace(known[0], line=line)
    before = shared.left
    found = read(_source(text, language, first, around.meter, around.path), line, shared)
    shared.read[key] = found, before - shared.left
    return found


def _source(text: str, language: str, line: int, meter: Any, path: str) -> textmap.Source:
    language = _LANGUAGES.get(language.lower(), language.lower())
    return textmap.Source(path, language, language, textparse.clean(text), line, meter)


def inside(held: Read, shared: Pool, depth: int = 0) -> Iterator[Read]:
    """A program and the ones in the texts it runs as code. Of those that are too deep inside each other the place is given."""
    yield held
    language = "python" if held.source.lang == "python" else "javascript"
    seen = set()
    for run in held.runs:
        if run.kind != "code":
            continue
        for line, text in run.texts:
            text = program_values.shown(text)
            if text not in seen and (_can_run(text) or program_values.names_a_file(text)):
                seen.add(text)
                if depth >= NESTED:
                    yield Read(held.source, (), line, held.line or line)
                    return
                yield from inside(_read_inside(text, language, 1, held.source, held.line or line, shared), shared, depth + 1)


def commands(held: Read) -> Iterator[Command]:
    for run in held.runs:
        if run.kind in ("shell", "args"):
            for line, text in run.texts:
                yield Command(held.line or line, program_values.shown(text), program_values.between_braces(text))


def place(package: Package, path: str, line: int, text: str, document: bool) -> attack_text.Place:
    """One command as a place of its own, whose commands are read (`attack_text.steps`)."""
    source = textmap.Source(path, "bash", "bash", textparse.clean(text), line, package.meter)
    return attack_text.Place(path, "bash", source.text, line, document, source, "", 1, True, True)


def call(run: program_values.Run) -> str:
    """A call as the file writes it."""
    return (run.node.text or b"")[:2000].decode("utf-8", "replace")


def steps_of(source: textmap.Source) -> tuple[list[attack_text.Step], bool]:
    """Every command of a shell text and of the texts its commands run, walked once, and whether something of it was left unread."""
    if source._steps is None:
        place = attack_text.Place(source.path, "bash", source.text, source.first_line, False, source, every=True)
        found, ended = [], False
        try:
            for step in attack_text.steps(place):
                found.append(step)
        except program_values.FAULTS:  # a nesting no person writes, too: SW-SKL-039 and SW-SKL-040 report the file
            ended = True
        source._steps = found, ended or bool(place.facts.get("past"))
    return source._steps


def _of_shell(source: textmap.Source, past: list[int]) -> Iterator[Command]:
    """The commands of a shell text with the values of its variables; `past` gets the lines of which something was left unread."""
    held, ended = steps_of(source)
    if ended:
        past.append(source.first_line)
    for step in held:
        yield Command(step.line, " ".join([step.name, *(textmap.quote(word) if _QUOTED.search(word) else word for word in step.words)]))


def _inline(source: textmap.Source, shared: Pool, line: int = 0) -> Iterator[Read]:
    """The programs a shell text gives to an interpreter (`python3 -c "..."`, `node -e "..."`, a here-document). One that stands in the
    text as it is run keeps its own lines; any other has the line of its command."""
    starts = [0, *(found.end() for found in re.finditer("\n", source.text))]
    held, _ended = steps_of(source)
    try:
        for step in held:
            inline = attack_text.inline_program(step) if _INLINE.match(step.name) else None
            if inline is not None and inline[0] in ("python", "javascript"):
                begin = starts[min(max(step.line - source.first_line, 0), len(starts) - 1)]
                at = source.text.find(inline[1], begin, begin + len(inline[1]) + NEAR) if not line else -1
                first = source.first_line + bisect_right(starts, at) - 1
                yield from inside(_read_inside(inline[1], inline[0], first if at >= 0 else 1, source, 0 if at >= 0 else line or step.line, shared), shared)
    except program_values.FAULTS:
        yield Read(source, (), source.first_line, line)


def _all_inside(source: textmap.Source, shared: Pool) -> Iterator[Read]:
    """The programs of one text: itself, those it runs as code, and those its commands give to an interpreter."""
    if source.lang == "bash":
        wave = list(_inline(source, shared)) if _INLINE.search(source.text) is not None else []
    else:
        wave = list(inside(read(source, 0, shared), shared))
    for depth in range(NESTED + 1):
        yield from wave
        given = [(each, command) for each in wave for command in dict.fromkeys(commands(each)) if _INLINE.search(command.text) is not None][:MOST]
        if depth == NESTED:
            yield from (Read(each.source, (), command.line, command.line) for each, command in given[:1])
            return
        wave = [found for each, command in given for found in _inline(_source(command.text, "bash", 1, source.meter, source.path), shared, command.line)]


def _of_program(source: textmap.Source, past: list[int], shared: Pool) -> Iterator[Command]:
    for each in _all_inside(source, shared):
        if each.past:
            past.append(each.line or each.past)
        yield from commands(each)


def of_source(source: textmap.Source, shared: Pool | None = None) -> Commands:
    kept: dict[Command, None] = {}
    past: list[int] = []
    if source.is_tree:
        for command in chain(_of_shell(source, past) if source.lang == "bash" else (), _of_program(source, past, shared or pool())):
            if len(kept) >= MOST:
                past.append(command.line)
                break
            kept[command] = None
    found = Commands(kept)
    found.past = min(past, default=0)
    return found


def of_text(text: str, language: str = "python", *, line: int = 1, meter: Any = None, path: str = "") -> Commands:
    """The commands of one text; `language` is a name of a language or of a fence (`python`, `js`, `sh`), `line` the line it starts on."""
    language = _LANGUAGES.get(language.lower(), language.lower())
    if language not in textparse.GRAMMARS:
        return Commands()
    return of_source(_source(text, language, line, meter, path))


def _shared(package: Package) -> Pool:
    return package.shared.setdefault("command_pool", pool())


def not_followed(package: Package) -> list[tuple[str, int]]:
    """`(path, line)` of each place where a text has more to work out than the reader does."""
    of_package(package)
    past: list[tuple[str, int]] = package.shared["command_texts_past"]
    past.extend(place for held in ("slot_commands_cut", "spelled_cut") for place in package.shared.get(held, ()) if place not in past)
    return past


def stopped(package: Package, path: str, line: int) -> None:
    """Records a place where a reader of these commands left something out."""
    of_package(package)
    held = package.shared["command_texts_past"]
    if (path, line) not in held:
        held.append((path, line))


def weighed(package: Package, step: attack_text.Step) -> None:
    """Tells the meter that one command is read: its words, since a line can hold any number of them."""
    if package.meter is not None:
        package.meter.tick(1 + len(step.words), step.place.path)


def programs(package: Package) -> list[Read]:
    """Every Python and JavaScript program of a package, those inside others included, read once."""
    held = package.shared.get("command_programs")
    if held is None:
        held, shared = [], _shared(package)
        for unit in package.text_files:
            if package.meter is not None and unit.text:
                package.meter.tick(len(unit.text), unit.path)
        for source in textmap.sources(package):
            if source.is_tree:
                held.extend(_all_inside(source, shared))
        package.shared["command_programs"] = held
    return held


def _as_a_shell_reads(package: Package, held: tuple[tuple[Read, Command], ...]) -> Iterator[tuple[Read, Command]]:
    """The commands and rows that hold a word a shell reads in another way than it is written: of the programs, whose commands are `held`, the name of a
    program in pieces (`attack_text.with_whole_names`), of shell texts each such word (`spelled_words`)."""
    cut = spelled_words.cuts(package)
    for source in textmap.sources(package):
        if source.lang == "bash":
            yield from ((Read(source, (), 0), Command(line, row)) for line, row in spelled_words.of(source, steps_of(source)[0] if "$" in source.text else None, cut))
    for each, command in held:
        if "$" in command.text and each.source.kind != "rows":  # the rows of PowerShell and batch files are no shell's
            source = _source(command.parts or command.text, "bash", command.line, package.meter, each.source.path)
            rows, apart = attack_text.with_whole_names(source, None, cut)
            if rows:
                yield each, Command(command.line, "\n".join(rows.get(row, line) for row, line in enumerate(source.text.split("\n"))))
            yield from ((each, Command(command.line, text)) for _line, text in apart)
    for block in package.code_blocks:  # one that names no language: an agent runs it all the same
        if not block.language and "$" in block.text and textmap._block_reading(block) is None:
            source = _source(block.text, "bash", block.first_line, package.meter, block.path)
            rows, apart = attack_text.with_whole_names(source, None, cut)
            yield from ((Read(source, (), 0), Command(line, text)) for line, text in (*((block.first_line + row, text) for row, text in sorted(rows.items())), *apart))


def given(package: Package) -> list[tuple[Read, Command]]:
    """The commands of the programs of a package that other rules read, each with its program, those that programs of other languages start
    (`other_programs`), and the texts its shell scripts decode and run (`decoded_shell`). One that has no room is left out, and
    its place is said (`not_followed`)."""
    held = package.shared.get("commands_given")
    if held is None:
        held, left, seen = [], GIVEN, set()
        out: dict[tuple[str, int], None] = {}
        for each in programs(package):
            for command in commands(each):
                key = (each.source.path, command.line, command.text)
                if key in seen:
                    continue
                seen.add(key)
                if len(command.text) > left:
                    out[each.source.path, command.line] = None
                    continue
                left -= len(command.text)
                held.append((each, command))
        for unit in package.text_files:
            kind = other_programs.kind_of(unit.path)
            started = other_programs.of_text(unit.text, kind, package.meter, unit.path) if kind else ()
            if started:
                program = Read(textmap.Source(unit.path, "floor", kind, unit.text, 1, package.meter), (), 0)
                for each_one in started:
                    key = (unit.path, each_one.line, each_one.text)
                    if key not in seen:
                        seen.add(key)
                        if len(each_one.text) > left:
                            out[key[:2]] = None
                            continue
                        left -= len(each_one.text)
                        held.append((program, Command(each_one.line, each_one.text)))
            if kind and started.past:
                out[unit.path, started.past] = None
        for each, command in _as_a_shell_reads(package, tuple(held)):
            key = (each.source.path, command.line, command.text)
            if key not in seen:
                seen.add(key)
                if len(command.text) > left:
                    out[key[:2]] = None
                    continue
                left -= len(command.text)
                held.append((each, command))
        if in_full(package):  # a view of decoded texts holds them itself
            from spellwarden_scan.rules import decoded_shell  # here: it reads commands with this module

            package.shared["decoded_shell"], more = decoded_shell.of(package, held)
            out.update(dict.fromkeys(more))
            for made in package.shared["decoded_shell"]:
                key = (made.source.path, made.line, made.text or "")
                if made.text and key not in seen and not decoded_shell.in_view(package, made):
                    seen.add(key)
                    if len(made.text) > left:
                        out[key[:2]] = None
                        continue
                    left -= len(made.text)
                    held.append((Read(made.source, (), 0), Command(made.line, made.text)))
        package.shared.update(commands_given=held, commands_left_out=list(out))
    return held


def of_package(package: Package) -> list[tuple[str, int, str]]:
    """`(path, line, command)` for every command the programs of a package start."""
    held = package.shared.get("command_texts")
    if held is None:
        found: dict[tuple[str, int, str], None] = {}
        past = [(each.source.path, each.line or each.past) for each in programs(package) if each.past]
        past.extend(notebooks.not_read(package))
        for each, command in given(package):
            found[each.source.path, command.line, command.text] = None
        past.extend(package.shared["commands_left_out"])
        for source in textmap.sources(package):
            if source.lang == "bash" and "$" in source.text:
                ended: list[int] = []
                for command in islice(_of_shell(source, ended), MOST):
                    found[source.path, command.line, command.text] = None
                past.extend((source.path, line) for line in ended)
        package.shared["command_texts_past"] = list(dict.fromkeys(past))
        held = package.shared["command_texts"] = list(found)
    return held
