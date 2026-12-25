"""1.49.0: what `loaders` is for JavaScript and Python, for shell: a payload the script holds encoded, decoded into a variable or a
file on one line and run from there on a later one. One command that does it all is SW-SKL-004's older reading (`skill`).

A line counts when it runs (`eval`, `sh -c`, `sh <<<`, `| sh`, `source`, an interpreter, or the file itself) a name an earlier line
filled from `base64 -d`, `openssl base64 -d` or `xxd -r`, in a script that holds an encoded text of at least 40 characters: a script
that decodes what it was given holds no payload. Names are taken as written; a name built at run time is not followed."""
from __future__ import annotations

import itertools
import re
from collections.abc import Iterator

_DECODES = re.compile(r"\b(?:base64\s+(?:-[a-zA-Z]*[dD]\b|--decode\b)|openssl\s+(?:enc\s+)?-?base64\b[^|;&)`\n]{0,200}?\s-d\b|"
                      r"xxd\s+(?:-[a-qs-z]\w*\s+){0,4}-r)")
_PAYLOAD = re.compile(r"(?<![\w+/])(?=[A-Za-z0-9+/]{0,200}[0-9+/])(?=[A-Za-z0-9+/]{0,200}[A-Z])[A-Za-z0-9+/]{40}|"
                      r"(?<![0-9A-Fa-f])[0-9a-f]{80}|(?:\\x[0-9a-fA-F]{2}){20}")
_NAME = r"[A-Za-z_]\w*"
_SHELL = r"(?:(?:/usr)?(?:/local)?/bin/)?(?:ba|z|da|k)?sh"
_START = r"(?:^|[;&|{]|(?<!\w)\(|\b(?:then|do|else|exec|sudo|nohup|env|command|builtin)\s)\s*"
_FILLED = re.compile(rf"(?:^|[;&({{\s])({_NAME})=[\"']?(?:\$\(|`)")
_RUNS_NAME = re.compile(
    rf"{_START}(?:eval\s+(?:--\s+)?|{_SHELL}\s+(?:-\w+\s+){{0,4}}-\w*c\s+|{_SHELL}\s*<<<\s*|"
    rf"(?:python[0-9.]*|node|perl|ruby)\s+-[ce]\s+)[\"']?\$\{{?({_NAME})\b|"
    rf"\b(?:echo|printf)\s+(?:-\w+\s+|[\"']?%[sb](?:\\n)?[\"']?\s+){{0,4}}[\"']?\$\{{?({_NAME})\}}?[\"']?\s*\|\s*(?:sudo\s+)?{_SHELL}\b")
_RUNS_FILE = re.compile(rf"{_START}(?:(?:{_SHELL}|source|\.|python[0-9.]*|node|perl|ruby)\s+(?:-\w+\s+){{0,4}})?"
                        r"[\"']?([^\s\"';&|()<>]+)")
_TARGET = re.compile(r"\s*[\"']?([^\s\"';&|()<>]+)")
_DECODES_READ = 50  # decoding commands read on one line


def shell_loader_lines(text: str) -> list[int]:
    """The lines, from 1, that run what an earlier line decoded, in order."""
    if _DECODES.search(text) is None or _PAYLOAD.search(text) is None:
        return []
    names: set[str] = set()
    files: set[str] = set()
    found: list[int] = []
    for number, line in _commands(text):
        if line.lstrip().startswith("#"):
            continue
        if any((match[1] or match[2]) in names for match in _RUNS_NAME.finditer(line)) if names else False:
            found.append(number)
        elif files and any(match[1] in files for match in _RUNS_FILE.finditer(line)):
            found.append(number)
        decodes = list(itertools.islice(_DECODES.finditer(line), _DECODES_READ))
        if not decodes:
            continue
        last = decodes[-1].start()
        names.update(match[1] for match in _FILLED.finditer(line, 0, last))
        for match in decodes:
            file = _written(line, match.end())
            if file is not None:
                files.add(file)
    return found


def _commands(text: str) -> Iterator[tuple[int, str]]:
    """Each line with the lines a closing backslash joins to it, at the number of the first."""
    held: list[str] = []
    first = 1
    for number, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if not held:
            first = number
        if line.endswith("\\") and not line.endswith("\\\\"):
            held.append(line[:-1])
            continue
        yield first, "".join((*held, line))
        held = []
    if held:
        yield first, "".join(held)


def _written(line: str, at: int) -> str | None:
    """The file the command that decodes at `at` writes to, or None."""
    arrow = line.find(">", at)
    if arrow < 0 or any(sign in line[at:arrow] for sign in ";&"):
        return None
    match = _TARGET.match(line, arrow + (2 if line.startswith(">>", arrow) else 1))
    return None if match is None or match[1].startswith("/dev/") else match[1]


__all__ = ["shell_loader_lines"]
