"""1.49.0: what `loaders` is for JavaScript and Python, for shell: a payload the script holds encoded, decoded into a variable or a
file and run from there by a later command, or by the command it stands in (`eval "$(... | base64 -d)"`). A pipe into a shell
(`... | base64 -d | sh`) is SW-SKL-004's older reading (`skill`).

A line counts when it runs (`eval`, `sh -c`, `sh <<<`, `| sh`, `sh <`, `source`, an interpreter, or the file or the variable itself)
a name that an earlier line, or an earlier command of its own, filled from `base64 -d`, `base32 -d`, `openssl ... -d` or `xxd -r`, and that
command decodes a text of the script: one written in the command or in its here-document, or in a variable or a file that the script
filled with it. A script that decodes what it was given (a secret of a cluster, a download) holds no payload. Names are taken as
written; a name built at run time, a function's `$1` and pieces under 40 characters are not followed."""
from __future__ import annotations

import itertools
import posixpath
import re
from collections.abc import Iterator

from spellwarden_scan.deadline import Meter

_DECODES = re.compile(r"\b(?:base(?:64|32)\s+(?:-[a-zA-Z]+\s+(?:\d+\s+)?|--[a-z][a-z-]*(?:=\S{0,20})?\s+){0,4}(?:-[a-zA-Z]*[dD][a-zA-Z]*\b|--decode\b)|"
                      r"openssl\s+(?=[^|;&)`\n]{0,200}(?:base64\b|\s-a\b))[^|;&)`\n]{0,200}?\s-d\b|xxd\s+(?:-[a-qs-z]\w*\s+){0,4}-r)")
# encoded text: base64 with both cases and a digit, longer hexadecimal, or bytes as escapes. What a path, an address or a
# `sha256-` hash is part of has a sign before or after it that no encoded text has
_RUN = re.compile(r"(?<![\w+/=.:~@%-])[A-Za-z0-9+/]{40,}={0,2}(?![\w.:~@%-])|(?:\\x[0-9a-fA-F]{2}){20}")
_LONG = re.compile(r"[A-Za-z0-9+/]{40}|(?:\\x[0-9a-fA-F]{2}){20}")
_BASE32 = re.compile(r"[A-Z2-7]+\Z")
_HEX = re.compile(r"[0-9a-fA-F]+\Z")
_NAME = r"[A-Za-z_]\w*"
_SHELL = r"(?:(?:/usr)?(?:/local)?/bin/)?(?:ba|z|da|k)?sh"
_PROGRAM = rf"(?:{_SHELL}|python[0-9.]*|node|perl|ruby)"
# nothing after an interpreter that names a program of its own: the text on its standard input is the program, not data
_ALONE = (r"(?![\w.])(?=\s+(?:-|-s|/dev/stdin)(?:[\s\"')`;]|$)|(?:\s+--?[a-zA-Z][\w=-]{0,40}|\s+-o\s+\w{1,40}){0,6}"
          r"(?:[\"'`)}]|\s*(?:$|[;&|)<>#}]|\d>)))")
_PIPED = r"\s*\|\s*(?:(?:sudo|nohup|(?:/usr/bin/)?env)\s+)?"
_START = (r"(?:^|[;&|{]|(?<!\w)\()\s*(?:(?:then|do|else|if|while|!|exec|sudo|nohup|(?:/usr/bin/)?env|command|builtin|setsid|"
          r"timeout\s+(?:-\S{1,20}\s+){0,3}[\d.]+[smhd]?)\s+){0,4}")
_FILLED = re.compile(rf"(?:^|[;&({{\s])({_NAME})=[\"']?(?:\$\(|`)")
_ASSIGNED = re.compile(rf"(?:^|[;&({{\s])({_NAME})\+?=(\"[^\"]*\"|'[^']*'|[^\s;&|\"']*)")
_OPENED = re.compile(rf"(?:^|[;&({{\s])({_NAME})\+?=([\"'])[^\"']*\Z")
_NAMED = re.compile(rf"\$\{{?({_NAME})")
_HERE = re.compile(r"(?<!<)<<(?!<)-?\s*[\"'\\]?(\w+)")
_RUNS_NAME = re.compile(
    rf"{_START}(?:eval\s+(?:--\s+)?|trap\s+|{_SHELL}\s+(?:-\w+\s+){{0,4}}-\w*c\s+|{_SHELL}\s*<<<\s*|"
    rf"(?:python[0-9.]*|node|perl|ruby)\s+-[ce]\s+)?[\"']?\$\{{?({_NAME})\b|"
    rf"\b(?:echo|printf)\s+(?:-\w+\s+|[\"']?%[sb](?:\\n)?[\"']?\s+){{0,4}}[\"']?\$\{{?({_NAME})\}}?[\"']?{_PIPED}{_PROGRAM}{_ALONE}")
# a file without an interpreter before it runs by its path: `test` is the command of that name, `./test` the file
_RUNS_FILE = re.compile(rf"\bcat\s+[\"']?([^\s\"';&|()<>]+)[\"']?{_PIPED}{_PROGRAM}{_ALONE}|"
                        rf"{_START}(?:(?:(?:{_PROGRAM}|source|\.)\s+(?:-\w+\s+){{0,4}}(?:<\s*)?|{_PROGRAM}\s*<\s*)[\"']?|"
                        r"[\"']?(?=[^\s\"';&|()<>/$]{0,200}[/$]))([^\s\"';&|()<>]+)")
# `eval "$(... | base64 -d)"`, `bash -c "$(...)"`, `source <(...)`: the command runs what stands in it
_RUNS_NOW = re.compile(rf"{_START}(?:(?:eval\s+(?:--\s+)?|{_SHELL}\s+(?:-\w+\s+){{0,4}}-\w*c\s+|{_SHELL}\s*<<<\s*|"
                       rf"(?:python[0-9.]*|node|perl|ruby)\s+-[ce]\s+)[\"']?(?:\$\(|`)|(?:source|\.|{_PROGRAM})\s+(?:<\s*)?<\()")
_ARRAY = re.compile(rf"(?:^|[;&({{\s])({_NAME})\+?=\((.*)")
# a name given the text of a here-document: `P=$(cat <<'EOF'`, `read -r -d '' P <<'EOF'`
_KEPT = re.compile(rf"(?:^|[;&({{\s])(?:({_NAME})=[\"']?(?:\$\(|`)\s*cat\s*<<|read\s+(?:-\w+\s+|(?:''|\"\")\s+){{0,6}}({_NAME})\s*<<)")
_FOLDER = re.compile(r"(?:^|[;&({])\s*(?:cd|pushd)\s+[\"']?([^\s\"';&|()<>]+)")
_TARGET = re.compile(r"\s*[\"']?([^\s\"';&|()<>]+)")
_NAMED_TARGET = re.compile(r"\|\s*(?:sudo\s+)?tee\s+(?:-\w+\s+){0,3}[\"']?([^\s\"';&|()<>]+)|\s(?:-o|--?out(?:put)?)[=\s]\s*[\"']?([^\s\"';&|()<>]+)")
_TARGET_FIRST = re.compile(r"\s*>>?\s*[\"']?([^\s\"';&|()<>]+)[\"']?\s*\Z")  # `> x.sh base64 -d <<EOF`
_WORD = re.compile(r"[^\s\"';&|()<>]+")
_BRACED = re.compile(r"\$\{(\w+)\}")
_COMMENT = re.compile(r"\s#")
_ENDS = re.compile(r";|&&|\|\|")
_DECODES_READ = 50  # decoding commands read on one line


def _payload(text: str) -> bool:
    """The text holds encoded text of the script's own."""
    for match in _RUN.finditer(text):
        run = match[0].rstrip("=")
        if run.startswith("\\") or (_HEX.match(run) and len(run) >= 80):
            return True
        # a path has a sign in every few letters; what is padded with one still has a long part without
        parts = [run] if run.count("/") * 12 <= len(run) else [part for part in run.split("/") if len(part) >= 40]
        if any(_mixed(part) for part in parts):
            return True
    return False


def _mixed(run: str) -> bool:
    signs = set(run)
    if len(signs) < 14 or not any(c.isdigit() for c in signs) or not any(c.isupper() for c in signs):
        return False
    return any(c.islower() for c in signs) or (len(run) >= 64 and len(signs) >= 20 and _BASE32.match(run) is not None)


class _Script:
    """What the script has filled so far. `held`: names and files with encoded text; `decoded`: those with a decoded one."""

    def __init__(self) -> None:
        self.held: set[str] = set()
        self.held_files: set[str] = set()
        self.names: set[str] = set()
        self.files: set[str] = set()
        self.folder: str | None = None  # where the last `cd` went
        # the here-documents and quoted texts that go on: the word or the quote each ends with, and what it fills once a payload was
        # seen in it. Their lines are read as commands all the same: `echo "<<END"` opens nothing, and one may never end
        self.open: dict[str, tuple[set[str], set[str], set[str], set[str]]] = {}

    def inside(self, line: str) -> None:
        """Reads a line for the texts that are open."""
        if not self.open:
            return
        if _payload(line):
            for waiting in self.open.values():
                for known, new in zip((self.held, self.held_files, self.names, self.files), waiting, strict=True):
                    known.update(new)
            self.open.clear()  # each has what it waited for
            return
        self.open.pop(line.strip(), None)
        for quote in "\"'":
            if quote in line:
                self.open.pop(quote, None)

    def line(self, line: str) -> bool:
        """Reads one command line; whether it runs something decoded."""
        own = _payload(line)
        passed: list[tuple[int, str, list[str]]] = []  # names given the value of others
        for match in _ASSIGNED.finditer(line):
            value = match[2]
            used = [found[1] for found in _NAMED.finditer(value)] if "$" in value else []
            if used:
                passed.append((match.end(), match[1], used))
            if (len(value) >= 40 and _payload(value.strip("\"'"))) or any(name in self.held for name in used):
                self.held.add(match[1])
        for match in _ARRAY.finditer(line) if "=(" in line else ():
            if _payload(match[2]):
                self.held.add(match[1])
            if ")" not in match[2]:
                self._wait(")", ({match[1]}, set(), set(), set()))
        names, files, open_names, open_files, now = self._decoded(line)
        for end, given, used in passed:
            if any(name in self.names or name in names for name in used):
                names.setdefault(given, end)
        for match in _FOLDER.finditer(line) if "cd" in line or "pushd" in line else ():
            self.folder = _file(match[1])
        runs = now or (self.names or names) and any(
            name in self.names or match.start() >= names.get(name, len(line))
            for match in _RUNS_NAME.finditer(line) if (name := match[1] or match[2])) or (self.files or files) and any(
            file in self.files or match.start() >= files.get(file, len(line))
            for match in _RUNS_FILE.finditer(line) for file in self._paths(match[1] or match[2]))
        self.names.update(names)
        self.files.update(files)
        self._open(line, own, open_names, open_files)
        return bool(runs)

    def _paths(self, name: str) -> tuple[str, ...]:
        """What a file named so can be: the name as written, and in the folder the script went to."""
        file = _file(name)
        return (file,) if self.folder is None else (file, posixpath.normpath(posixpath.join(self.folder, file)))

    def _open(self, line: str, own: bool, names: set[str], files: set[str]) -> None:
        here = _HERE.search(line) if "<<" in line else None
        written = None if _DECODES.search(line) else _written(line, 0, len(line))
        if own and written is not None:  # `echo <payload> > text.b64`
            self.held_files.add(written[0])
        if here is not None:
            kept = _KEPT.search(line)
            self._wait(here[1], (set() if kept is None else {kept[1] or kept[2]}, set() if written is None else {written[0]}, names, files))
        elif (opened := _OPENED.search(line)) is not None:
            self._wait(opened[2], ({opened[1]}, set(), set(), set()))

    def _wait(self, end: str, waiting: tuple[set[str], set[str], set[str], set[str]]) -> None:
        for known, new in zip(self.open.setdefault(end, (set(), set(), set(), set())), waiting, strict=True):
            known.update(new)

    def _decoded(self, line: str) -> tuple[dict[str, int], dict[str, int], set[str], set[str], bool]:
        """The names and the files the line fills by decoding a text of the script, each with the place on the line after which it
        holds the text; then those it fills from a here-document that has yet to be read, and whether the command runs the text."""
        names: dict[str, int] = {}
        files: dict[str, int] = {}
        open_names: set[str] = set()
        open_files: set[str] = set()
        decodes = list(itertools.islice(_DECODES.finditer(line), _DECODES_READ))
        if not decodes:
            return names, files, open_names, open_files, False
        now = [match.end() for match in _RUNS_NOW.finditer(line)]
        ran = False
        fills = [(match.start(), match[1]) for match in _FILLED.finditer(line, 0, decodes[-1].start())]
        borders = [0, *(match.end() for match in _ENDS.finditer(line)), len(line)]
        at = piece = 0
        for match in decodes:
            while borders[piece + 1] < match.end():
                piece += 1
            start, end = borders[piece], borders[piece + 1]
            command = line[start:end]
            while at + 1 < len(fills) and fills[at + 1][0] < match.start():
                at += 1
            name = fills[at][1] if fills and start <= fills[at][0] + 1 <= match.start() else None
            written = _written(line, match.end(), end)
            if written is None and (first := _TARGET_FIRST.match(line, start, match.start())) is not None:
                written = _file(first[1]), match.end()
            if _payload(command) or any(found[1] in self.held for found in _NAMED.finditer(command)) or (
                    self.held_files and any(_file(word[0]) in self.held_files for word in _WORD.finditer(command))):
                if name is not None:
                    names.setdefault(name, match.end())
                if written is not None:
                    files.setdefault(written[0], written[1])
                ran = ran or any(start <= place <= match.start() for place in now[:_DECODES_READ])
            elif _HERE.search(command) is not None:
                open_names.update(() if name is None else (name,))
                open_files.update(() if written is None else (written[0],))
        return names, files, open_names, open_files, ran


def shell_loader_lines(text: str, meter: Meter | None = None, path: str | None = None) -> list[int]:
    """The lines, from 1, that run what an earlier line, or an earlier command of the same line, decoded, in order."""
    if not any(name in text for name in ("base64", "base32", "openssl", "xxd")) or _LONG.search(text) is None:
        return []
    script = _Script()
    found: list[int] = []
    for number, line in _commands(text):
        if meter is not None:
            meter.tick(len(line) + 1, path)
        script.inside(line)
        if line.lstrip().startswith("#"):
            continue
        if script.line(line):
            found.append(number)
    return found


def _file(name: str) -> str:
    """One spelling for a file: `./x.sh` is `x.sh`, `${T}` is `$T`, `~/x.sh` is `$HOME/x.sh`."""
    return posixpath.normpath(_BRACED.sub(r"$\1", f"$HOME{name[1:]}" if name.startswith("~/") else name))


def _commands(text: str) -> Iterator[tuple[int, str]]:
    """Each line with the lines a closing backslash joins to it, at the number of the first."""
    held: list[str] = []
    first = 1
    for number, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if not held:
            first = number
            if line.lstrip().startswith("#"):  # a comment ends with its line, whatever its last character is
                yield first, line
                continue
        if line.endswith("\\") and not line.endswith("\\\\") and _COMMENT.search(
                line, max(line.rfind("'"), line.rfind('"')) + 1) is None:
            held.append(line[:-1])
            continue
        yield first, "".join((*held, line))
        held = []
    if held:
        yield first, "".join(held)


def _written(line: str, at: int, end: int) -> tuple[str, int] | None:
    """The file that the command from `at` to `end` writes to, with the place after its name, or None."""
    named = _NAMED_TARGET.search(line, at, end)
    if named is not None:
        return _file(named[1] or named[2]), named.end()
    arrow = line.find(">", at, end)
    if arrow < 0:
        return None
    match = _TARGET.match(line, arrow + (2 if line.startswith(">>", arrow) else 1))
    return None if match is None or match[1].startswith("/dev/") else (_file(match[1]), match.end())


__all__ = ["shell_loader_lines"]
