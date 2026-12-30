"""2.0.0: rows of a shell text in which a word is written with marks inside it, or a space as `$IFS`, as the shell reads them. No person writes a command
that way, and every rule that looks for a word passes it over. `of(source)` gives `(line, row)` for the rows that change; `command_texts.given` hands them
to the rules that read commands. A short name that `alias` gives to a program is put in too."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.rules import textmap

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


def of(source: textmap.Source) -> Iterator[tuple[int, str]]:
    if _MAY.search(source.text) is None:
        return
    named: dict[str, str] = {}
    for number, row in enumerate(source.text.split("\n"), source.first_line):
        if len(row) > ROW or _COMMENT.match(row) is not None or "\'\'\'" in row or '"""' in row:  # the last: a line of Python
            continue
        for found in _ALIAS.finditer(row):
            value = found[2] or found[3] or found[4] or ""
            if len(named) < 40 and value.split()[:1] != [found[1]]:  # `alias rm='rm -i'` changes nothing
                named[found[1]] = value
        text = row
        if _MAY.search(row) is not None:
            text = _BRACES.sub(lambda found: found[1] + found[2].replace(",", " "), _GAP.sub(" ", _joined(row)))
        if named and "alias" not in row:
            text = _HEAD.sub(lambda found: found[1] + named.get(found[2], found[2]), text)
        if text != row:
            yield number, text.strip()
