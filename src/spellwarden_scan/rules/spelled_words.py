"""2.0.0: rows of a shell text in which a word is written with marks inside it, or a space as `$IFS`, as the shell reads them. No person writes a command
that way, and every rule that looks for a word passes it over. `of(source)` gives `(line, row)` for the rows that change; `command_texts.given` hands them
to the rules that read commands. A short name that `alias` gives to a program is put in too, and the name of a program that stands in pieces around the
name of a value (`c${Z}url`) is put together (`attack_text.with_whole_names`). `in_pages(package)` gives the pages that hold such a name, as they read
with it in one, and `in_scripts(package)` the scripts."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text, textmap

ROW = 20_000  # characters of a row
_MAY = re.compile(r"(?<=\w)(?:''|\"\"|\\(?=[A-Za-z])|'\w{1,40}'(?=\w)|\"\w{1,40}\"(?=\w))|(?:^|[;|&(\s])['\"]\w{1,40}['\"]\w|\$\{?IFS\b|(?:^|[;|&(]\s{0,8})\{\w{2,20},|\balias\s", re.MULTILINE)
_PIECE = re.compile(r"'[^']*+'|\"(?:[^\"\\]|\\.)*+\"|\\.|[^'\"\\]++|['\"\\]")
_PLAIN = re.compile(r"[\w./~-]*")
_GAP = re.compile(r"(?:\$\{IFS(?:[%#:][^}\n]{0,20})?\}|\$IFS(?!\w))(?:\$\d)?")
_BRACES = re.compile(r"((?:^|[;|&(]|\b(?:then|do|else|sudo|exec|env))\s{0,8})\{([\w./~:$-]{1,200}(?:,[^\s,{}]{1,400}){1,20})\}(?=\s|[;|&)]|$)")
_ALIAS = re.compile(r"\balias\s{1,4}(?:-\w\s{1,4})?([\w.-]{1,40})=(?:'([^'\n]{1,400})'|\"([^\"\n]{1,400})\"|([\w./-]{1,100}))")
_HEAD = re.compile(r"((?:^|[;|&(]|\b(?:then|do|else|sudo|exec|env|time|nohup))\s{0,8})([\w.-]{1,40})(?=\s|$|[;|&)])")
_LETTER = re.compile(r"[\w./~-]")
_COMMENT = re.compile(r"\s*#")


def _joined(row: str) -> str:
    """The row with the marks inside its words taken away; what stands quoted as a word of its own stays as it is."""
    pieces = _PIECE.findall(row)
    out: list[str] = []
    for at, piece in enumerate(pieces):
        before, behind = out[-1][-1:] if out and out[-1] else "", pieces[at + 1][:1] if at + 1 < len(pieces) else ""
        if len(piece) > 1 and piece[0] in "'\"" and _PLAIN.fullmatch(piece[1:-1]) is not None and (_LETTER.match(before) or _LETTER.match(behind) or behind in ("'", '"', "\\")) and before != "=":
            out.append(piece[1:-1])
        elif len(piece) == 2 and piece[0] == "\\" and piece[1].isalpha() and before and _LETTER.match(before):
            out.append(piece[1])
        else:
            out.append(piece)
    return "".join(out)


def of(source: textmap.Source, held: list[attack_text.Step] | None = None, cut: list[tuple[str, int]] | None = None) -> Iterator[tuple[int, str]]:
    """`held`: the commands of the text, when somebody has read them; `cut` learns the place of a text that could not be read to its end."""
    whole, apart = attack_text.with_whole_names(source, held, cut)
    yield from apart
    if not whole and _MAY.search(source.text) is None:
        return
    named: dict[str, str] = {}
    for number, row in enumerate(source.text.split("\n"), source.first_line):
        if len(row) > ROW or _COMMENT.match(row) is not None or "\'\'\'" in row or '"""' in row:  # the last: a line of Python
            continue
        for found in _ALIAS.finditer(row):
            value = found[2] or found[3] or found[4] or ""
            if len(named) < 40 and value.split()[:1] != [found[1]]:  # `alias rm='rm -i'` changes nothing
                named[found[1]] = value
        text = whole.get(number - source.first_line, row)
        if _MAY.search(text) is not None:
            text = _BRACES.sub(lambda found: found[1] + found[2].replace(",", " "), _GAP.sub(" ", _joined(text)))
        if named and "alias" not in row:
            text = _HEAD.sub(lambda found: found[1] + named.get(found[2], found[2]), text)
        if text != row:
            yield number, text.strip()


def in_one(text: str) -> str:
    """A text with each name of a program that stands in pieces around the name of a value in one."""
    return attack_text._in_one_piece(text, True) if "$" in text else text


def cuts(package: Package) -> list[tuple[str, int]]:
    """`(path, line)` of the texts with such a name that could not be read to their end; `command_texts.not_followed` tells them."""
    return package.shared.setdefault("spelled_cut", [])


def _of_line(package: Package, path: str, number: int, line: str) -> str:
    """A line of running text with each such name in one. A command between backquotes that only a shell takes apart is read as one."""
    if "$" not in line:
        return line
    if "`" in line and attack_text._ONLY_THE_TREE.search(line) is not None:
        def read(span: re.Match[str]) -> str:
            rows, _apart = attack_text.with_whole_names(textmap.Source(path, "bash", "bash", span[2], number, package.meter), None, cuts(package))
            return f"{span[1]}{rows[0]}{span[1]}" if 0 in rows else span[0]

        line = attack_text._SPAN.sub(read, line)
    return attack_text._in_one_piece(line, True)


def in_pages(package: Package) -> dict[str, list[str]]:
    """By path, the rows of each text an agent reads that names a program in pieces, as they read with the name in one: in a sentence, a code span or a
    table too, for the rules that read a page row by row. The shell texts of a page are read as such, its other programs stay as they are."""
    held: dict[str, list[str]] | None = package.shared.get("pages_in_one")
    if held is None:
        from spellwarden_scan.rules import command_texts, started_commands  # here: they read these rows

        held = package.shared["pages_in_one"] = {}
        units = {}
        for unit in started_commands.pages(package):
            if "$" in unit.text:
                if package.meter is not None:
                    package.meter.tick(len(unit.text), unit.path)
                if attack_text.may_hold_pieces(unit.text):
                    units[unit.path] = unit
        read: dict[str, dict[int, str | None]] = {}  # the rows of programs, by their number from 0
        for source in textmap.sources(package) if units else ():
            if source.path in units and source.is_tree:
                rows = attack_text.with_whole_names(source, command_texts.steps_of(source)[0], cuts(package))[0] if source.lang == "bash" and attack_text.may_hold_pieces(source.text) else {}
                read.setdefault(source.path, {}).update((source.first_line - 1 + row, rows.get(row)) for row in range(source.text.count("\n") + 1))
        for path, unit in units.items():
            own = read.get(path, {})
            lines = [own[row] or line if row in own else _of_line(package, path, row + 1, line) for row, line in enumerate(unit.lines)]
            if lines != list(unit.lines):
                held[path] = lines
    return held


def in_scripts(package: Package) -> dict[str, list[str]]:
    """By path, the rows of each file with shell commands, no page, that names a program in pieces, as they read with every word as the shell reads it: for
    the rules that follow a file from one row to the next."""
    held: dict[str, list[str]] | None = package.shared.get("scripts_in_one")
    if held is None:
        from spellwarden_scan.rules import command_texts, started_commands

        held = package.shared["scripts_in_one"] = {}
        pages = {unit.path for unit in started_commands.pages(package)}
        for source in textmap.sources(package):
            if source.lang != "bash" or source.path in pages or not attack_text.may_hold_pieces(source.text) or (unit := package.file_at(source.path)) is None:
                continue
            rows, written = held.get(source.path) or list(unit.lines), source.text.split("\n")
            for number, text in of(source, command_texts.steps_of(source)[0], cuts(package)):
                row = written[number - source.first_line].strip() if 0 <= number - source.first_line < len(written) else ""
                if row and "\n" not in text and 0 < number <= len(rows) and (at := rows[number - 1].rfind(row)) >= 0:  # in a file of settings the command stands behind its key
                    rows[number - 1] = rows[number - 1][:at] + text + rows[number - 1][at + len(row):]
                    held[source.path] = rows
    return held
