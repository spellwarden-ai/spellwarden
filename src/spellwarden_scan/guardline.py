"""The one grammar of `spellwarden guard` (engine 1.31.0 spec 4.3). Pure (tests/test_pure.py).

    spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...

`parse_guard_args` reads the words after `guard` for the guard itself: `--item ITEM` and `--item=ITEM`, `--lock PATH` and
`--lock=PATH`, each at most once, `--help`, then a required `--` and a non-empty command, which is never parsed. `guard_words`
and `guard_line` answer for a configured launch whether it is a guard line: its program's base name (after the last `/` or
`\\`, `.exe` removed, any case) is `spellwarden`, its first argument is `guard`, and the rest parses. The configuration rules,
the connected registry gate's `command_identity` and `lock --approve` then read the command after `--` as the launch.
`hidden_guard` finds a guard started through another program (`python -m spellwarden_cli guard`, `uvx spellwarden guard`, a
shell script) or a guard line the guard refuses: it works, or fails, when a client starts it, but the scanner does not read
through it and `lock --approve` refuses it (decision D34)."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from itertools import pairwise

USAGE = "spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]..."
_OPTIONS = ("--item", "--lock")
_GUARD_TEXT = re.compile(r"spellwarden(?:_cli)?(?:\.exe)?[ \t]+guard(?![A-Za-z0-9_-])", re.IGNORECASE)


@dataclass(frozen=True)
class GuardArgs:
    """A guard line: the pin's item, the lock file `--lock` names (None: `.spellwarden/lock.json` under the working
    directory), the command to start, and `offset`, the index in the words given where the command starts."""
    item: str
    lock: str | None
    command: tuple[str, ...]
    offset: int


@dataclass(frozen=True)
class GuardUsage:
    """The words are no guard line: `message` names the word or what is missing; `help` is true for `--help`."""
    message: str
    help: bool = False


def parse_guard_args(words: Sequence[str]) -> GuardArgs | GuardUsage:
    """The guard's own arguments (the words after `guard`); the class docstring of each result says what it holds."""
    values: dict[str, str] = {}
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--":
            command = tuple(words[index + 1:])
            if "--item" not in values:
                return GuardUsage("--item ITEM is required")
            if not command:
                return GuardUsage("a command to start is required after --")
            return GuardArgs(item=values["--item"], lock=values.get("--lock"), command=command, offset=index + 1)
        if word == "--help":
            return GuardUsage("", help=True)
        name, equals, value = word.partition("=")
        if name not in _OPTIONS:
            return GuardUsage(f"unknown argument: {word}")
        if name in values:
            return GuardUsage(f"{name} is given twice")
        if not equals:
            if index + 1 >= len(words):
                return GuardUsage(f"{name} needs a value")
            index += 1
            value = words[index]
        if value in ("", "--"):
            return GuardUsage(f"{name} needs a value")
        values[name] = value
        index += 1
    return GuardUsage("-- and the command to start are required")


def is_spellwarden(word: str) -> bool:
    """Whether a program word names the `spellwarden` command: base name after the last `/` or `\\`, `.exe` removed, any case."""
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return (name[:-4] if name.endswith(".exe") else name) == "spellwarden"


def guard_words(words: Sequence[str]) -> GuardArgs | None:
    """The guard line of a launch given as words (the program first), or None; `offset` counts from the program."""
    if len(words) < 2 or not is_spellwarden(words[0]) or words[1] != "guard":
        return None
    parsed = parse_guard_args(words[2:])
    return replace(parsed, offset=parsed.offset + 2) if isinstance(parsed, GuardArgs) else None


def guard_line(command: str, args: Sequence[str]) -> GuardArgs | None:
    """The guard line of a configured launch (`command` one program, as a client starts it), or None."""
    return guard_words([command, *args])


def hidden_guard(command: str, args: Sequence[str]) -> bool:
    """True when the launch is no guard line and still starts the guard: the word `guard` directly follows a word naming
    `spellwarden` or the word `spellwarden_cli`, or one word (a shell's script, a `cmd /c` line) holds the text
    `spellwarden guard` or `spellwarden_cli guard`."""
    if guard_line(command, args) is not None:
        return False
    words = [command, *args]
    for previous, word in pairwise(words):
        if word == "guard" and (is_spellwarden(previous) or previous.lower() == "spellwarden_cli"):
            return True
    return any(_GUARD_TEXT.search(word) for word in words)
