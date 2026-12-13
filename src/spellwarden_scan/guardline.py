"""The one grammar of `spellwarden guard` (engine 1.31.0 spec 4.3). Pure (tests/test_pure.py).

    spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...
    spellwarden guard --org-pins [--report] [--item ITEM] -- COMMAND [ARG]...

`parse_guard_args` reads the words after `guard` for the guard itself: `--item ITEM` and `--item=ITEM`, `--lock PATH` and
`--lock=PATH`, each at most once, `--help`, then a required `--` and a non-empty command, which is never parsed. Since 1.34.0
(engine 1.34.0 spec 12.2 E6) `--org-pins` (the organisation's approved pins, pulled to the workstation, instead of a lock
file) and, with it only, `--report` (withheld definitions are written to the workstation's guard events) are flags with no
value, each at most once; `--item` is then optional (it only names the server in the lines and events), and `--lock` is
refused, since the pins come from one place. `guard_words`
and `guard_line` answer for a configured launch whether it is a guard line: its program is the guard program
(`is_spellwarden`: the base name after the last `/` or `\\`, one of the suffixes `.exe`, `.cmd`, `.bat`, `.ps1` and `.com`
removed in any case, is `spellwarden` exactly as written), its first argument is `guard`, and the rest parses. The
configuration rules, the connected registry gate's `command_identity` and `lock --approve` then read the command after `--` as
the launch.

`hidden_guard` is the fail-closed half of the same recogniser (security flag 1): the launch is no guard line, and a word names
spellwarden in any spelling (`names_spellwarden`: any case, a Windows suffix, `spellwarden_cli` and `spellwarden_cli.__main__`
as `python -m` runs them, a package with a version or extras as `uvx` and `pipx run` take it) and a later word is `guard`; a
word holding a shell line (a `sh -c` script, a `cmd /c` line, a `command` of several words) is split with the scanner's own
splitters (`spellwarden_scan.shellwords`, quotes and backslash-newlines as the shell reads them) and its words are read the
same way, three levels deep, and a word holding the text `spellwarden` and later the word `guard` in any spelling counts too
(only a whole middle component of a plain Windows path that ends in another file name, as in a checkout path, is no name,
and a `guard` that more path text follows is no argument).
Such a guard works, or fails, when a client starts it, but the scanner does not read through it, `lock --approve` refuses it
and the registry gate gives it no identity (decision D34, amended by security flag 1): it is never read silently as an
ordinary command, nor as a guarded one."""
from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace

from spellwarden_scan.shellwords import cmd_tokens, sh_tokens

USAGE = ("spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...\n"
         "       spellwarden guard --org-pins [--report] [--item ITEM] -- COMMAND [ARG]...")
_OPTIONS = ("--item", "--lock")
_FLAGS = ("--org-pins", "--report")
PROGRAM = "spellwarden"
# The suffixes Windows runs a program by (PATHEXT); one of them, in any case, may end the guard program's name.
WINDOWS_SUFFIXES = (".exe", ".cmd", ".bat", ".ps1", ".com")
# The names that start the guard when followed by `guard`: the console script and the module `python -m` runs.
_NAMES = frozenset({PROGRAM, "spellwarden_cli", "spellwarden_cli.__main__"})
# where a package or image name ends (`name==1.0`, `name@1.0`, `name[x]`, `image:tag`)
_SPEC_END = re.compile(r"[\[\]=<>~!@:;,\s]")
_SHELL_TEXT = re.compile(r"[\s'\"\\^`]")
_NAME_TEXT = re.compile("spellwarden", re.IGNORECASE)
# The text rule reads a word of a shell line as a word (it ends at whitespace, a quote or an operator), and passes over only
# what is surely a path. A `spellwarden` is a directory, and no name, only as a whole middle component of a Windows path that
# ends in another file name: `\` or `/` before it, `\` right after it, then plain path text to the end of the word (letters,
# digits, `_.+@~-` and `\`, ending in a file name), so nothing cmd.exe splits a program word at (`/`, `,`, `;`, `=`) nor any
# shell expansion or escape follows. `guard` counts unless more path text follows it (`/`, or a `\` that does not escape a
# line break): a directory named guard is no argument, while `\guard`, `/guard` and `$x\guard` still count. So the checkout
# `D:\a\spellwarden\spellwarden\tests\fixtures\guard\server.py` is no guard (1.31.0 Windows).
_WORD_END = re.compile(r"[\s'\"`;&|()<>]")
_NOT_PLAIN_PATH = re.compile(r"[^A-Za-z0-9_.+@~\\-]")
_GUARD_WORD = re.compile(r"(?<![A-Za-z0-9_.-])guard(?![A-Za-z0-9_./-]|\\(?![\r\n]))", re.IGNORECASE)
_SHELL_DEPTH = 3


@dataclass(frozen=True)
class GuardArgs:
    """A guard line: the pin's item (None only with `--org-pins`, which does not need one), the lock file `--lock` names (None:
    `.spellwarden/lock.json` under the working directory), the command to start, and `offset`, the index in the words given where
    the command starts. `org_pins` and `report` (1.34.0) are the two flags of the organisation's mode."""
    item: str | None
    lock: str | None
    command: tuple[str, ...]
    offset: int
    org_pins: bool = False
    report: bool = False


@dataclass(frozen=True)
class GuardUsage:
    """The words are no guard line: `message` names the word or what is missing; `help` is true for `--help`."""
    message: str
    help: bool = False


def parse_guard_args(words: Sequence[str]) -> GuardArgs | GuardUsage:
    """The guard's own arguments (the words after `guard`); the class docstring of each result says what it holds."""
    values: dict[str, str] = {}
    flags: set[str] = set()
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--":
            command = tuple(words[index + 1:])
            org = "--org-pins" in flags
            if "--item" not in values and not org:
                return GuardUsage("--item ITEM is required")
            if "--report" in flags and not org:
                return GuardUsage("--report needs --org-pins")
            if org and "--lock" in values:
                return GuardUsage("--lock cannot be used with --org-pins: the pins come from one place")
            if not command:
                return GuardUsage("a command to start is required after --")
            return GuardArgs(item=values.get("--item"), lock=values.get("--lock"), command=command, offset=index + 1,
                             org_pins=org, report="--report" in flags)
        if word == "--help":
            return GuardUsage("", help=True)
        if word in _FLAGS:
            if word in flags:
                return GuardUsage(f"{word} is given twice")
            flags.add(word)
            index += 1
            continue
        name, equals, value = word.partition("=")
        if name in _FLAGS:
            return GuardUsage(f"{name} takes no value")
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


def program_name(word: str) -> str:
    """The base name of a program word (after the last `/` or `\\`) without one of WINDOWS_SUFFIXES (in any case); the rest
    keeps its case."""
    name = word.replace("\\", "/").rsplit("/", 1)[-1]
    lower = name.lower()
    for suffix in WINDOWS_SUFFIXES:
        if lower.endswith(suffix) and len(name) > len(suffix):
            return name[:-len(suffix)]
    return name


def is_spellwarden(word: str) -> bool:
    """Whether a program word is the guard program: `program_name` is `spellwarden` exactly as written, so a lookalike
    (`Spellwarden-evil`, `spellwarden.sh`) or another case (`SPELLWARDEN`, which a case-sensitive file system holds as
    another file) is not (security flags 1 and 5: the same strict rule as the registry gate's launchers)."""
    return program_name(word) == PROGRAM


def names_spellwarden(word: str) -> bool:
    """Whether a word names spellwarden in any spelling: `program_name` in any case is `spellwarden`, `spellwarden_cli` or
    `spellwarden_cli.__main__`, read also after a leading `-m` (`python -mspellwarden_cli`), after the `=` of a long option
    (`--spec=spellwarden==1.31.0`) and without a version, extras or tag (`spellwarden@1.31.0`, `spellwarden[osv]==1.31.0`, an
    image `ghcr.io/spellwarden-ai/spellwarden:1.31.0`)."""
    candidates = [word]
    if word.startswith("-m") and len(word) > 2:
        candidates.append(word[2:])
    if word.startswith("--") and "=" in word:
        candidates.append(word.partition("=")[2])
    for candidate in candidates:
        base = program_name(candidate)
        if base.lower() in _NAMES or program_name(_SPEC_END.split(base, maxsplit=1)[0]).lower() in _NAMES:
            return True
    return False


def guard_words(words: Sequence[str]) -> GuardArgs | None:
    """The guard line of a launch given as words (the program first), or None; `offset` counts from the program."""
    if len(words) < 2 or not is_spellwarden(words[0]) or words[1] != "guard":
        return None
    parsed = parse_guard_args(words[2:])
    return replace(parsed, offset=parsed.offset + 2) if isinstance(parsed, GuardArgs) else None


def guard_line(command: str, args: Sequence[str]) -> GuardArgs | None:
    """The guard line of a configured launch (`command` one program, as a client starts it), or None."""
    return guard_words([command, *args])


def _name_end(word: str) -> int | None:
    """Where the first `spellwarden` (any case) that is not a directory of a plain Windows path ends, or None (the comment above
    `_WORD_END` says which are). Linear in `word`: the end of a shell word and the last character in it that is not plain path
    text are looked up once per shell word, and a directory moves the search past its `\\`."""
    position, word_end, last_odd = 0, -1, -1
    while (name := _NAME_TEXT.search(word, position)) is not None:
        start, end = name.start(), name.end()
        if word_end < end:
            found = _WORD_END.search(word, end)
            word_end = len(word) if found is None else found.start()
            last_odd = max((odd.start() for odd in _NOT_PLAIN_PATH.finditer(word, end, word_end)), default=-1)
        directory = (start > 0 and word[start - 1] in "\\/" and end + 1 < word_end and word[end] == "\\"
                     and word[word_end - 1] != "\\" and last_odd < end)
        if not directory:
            return end
        position = end + 1
    return None


def _names_then_guard(words: Iterable[str | None], depth: int) -> bool:
    named = False
    for word in words:
        if word is None:  # a command separator of a shell line: the guard must follow a name in the same command
            named = False
            continue
        if named and word == "guard":
            return True
        named = named or names_spellwarden(word)
        if depth < _SHELL_DEPTH and _SHELL_TEXT.search(word):
            name = _name_end(word)  # the first name: a `guard` after any name follows it (linear in the word)
            if name is not None and _GUARD_WORD.search(word, name):
                return True
            if (_names_then_guard(sh_tokens(word, operators=True), depth + 1)
                    or _names_then_guard(cmd_tokens(word), depth + 1)):
                return True
    return False


def hidden_guard(command: str, args: Sequence[str]) -> bool:
    """True when the launch is no guard line and may still start the guard (the module docstring says how it is told)."""
    if guard_line(command, args) is not None:
        return False
    return _names_then_guard([command, *args], 0)
