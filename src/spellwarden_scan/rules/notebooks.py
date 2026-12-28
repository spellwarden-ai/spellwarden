"""2.0.0: the code cells of a Jupyter notebook as programs. A notebook keeps one state, so its cells are one program in the order they stand; what a cell
hands to a shell (a row behind `!`, a cell that begins with `%%bash`) is a shell text beside it.

`nbformat` writes each row of a cell on a row of the file, and the texts read here have the same rows as the file. A cell whose rows share one row of the
file is joined to one row where its statements allow it; any other one is a program of its own that stands for its row (`packed`), and its place is noted
as one not every rule reads."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan import agentconfig
from spellwarden_scan._json import Arr, Obj, Refused, load_json
from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import json_commands, textmap

_TIMED = re.compile(r"(\s*)%{1,2}(?:time|timeit|prun|lprun|mprun|memit|capture|debug|pdb|snakeviz|pyinstrument|scalene|px|autopx|local|remote)\b(?:\s+-(?:[nrpmsltTDoc]\s*[\w./-]{1,60}|\w{1,20}))*\s*(.*)\Z")  # runs what stands behind it
_SHELL_CELL = re.compile(r"\s*%%(?:bash\b|sh\b|zsh\b|sx\b|system\b|!|script\s+(?:--\S{1,40}\s+){0,5}(?:/\S{1,40}/)?(?:ba|z)?sh\b)")
_SCRIPT_CELL = re.compile(r"\s*%%(?:javascript|js|html|svg|latex|markdown|writefile|file|sql|R|ruby|perl)\b", re.IGNORECASE)
_SHELL_ROW = re.compile(r"\s*(?:[\w, ]{1,80}=\s*)?(?:!{1,2}|%sx\s|%system\s)\s*(\S.*)\Z")
_MAGIC = re.compile(r"\s*%{1,2}\w")
_PLAIN_MAGIC = re.compile(r"\s*%{1,2}(?:matplotlib|load_ext|reload_ext|autoreload|config|pip|conda|mamba|uv|cd|pwd|env|set_env|who|whos|reset|precision|pylab|html|svg|latex|markdown|javascript|js|sql|R|ls|cat|bash|sh|zsh|sx|system|script|writefile|file|tensorboard|colors|store|xmode|inline|title|watermark|timeit|time)\b", re.IGNORECASE)
_OPENS = re.compile(r":\s*(?:#.*)?\Z|^\s|\"\"\"|'''|\\\Z|^@")
_CELL_HEAD = re.compile(r"\s*%%(?:script\s+\S+|!|\w+)(?:\s+--?\w[\w-]*(?:[= ]\w+)?)*\s*")
_LANGUAGES = {"javascript": "javascript", "typescript": "typescript", "bash": "bash", "sh": "bash", "zsh": "bash"}


def _cells(unit: TextFile, package: Package) -> tuple[str, list[list[tuple[int, str]]]] | None:
    """The language and, for each code cell, `(row of the file, text)` of each of its strings; None for a file no reader takes."""
    try:
        root: Any = load_json(unit.text.encode("utf-8", "replace"), max_depth=agentconfig.MAX_DEPTH, max_bytes=json_commands.FILE_MAX)
    except (Refused, RecursionError):
        root = json_commands._tolerant(unit, package.meter)
    if not isinstance(root, Obj):
        return None
    about = root.get("metadata")
    named = [each.get(key) for name, key in (("kernelspec", "language"), ("language_info", "name")) if isinstance(about, Obj) and isinstance(each := about.get(name), Obj)]
    sheets = [sheet.get("cells") for sheet in root["worksheets"] if isinstance(sheet, Obj)] if isinstance(root.get("worksheets"), Arr) else []
    found = []
    for cells in (root.get("cells"), *sheets):
        for cell in cells if isinstance(cells, Arr) else ():
            if not isinstance(cell, Obj) or cell.get("cell_type") != "code":
                continue
            key = "source" if "source" in cell else "input"
            source = cell.get(key)
            if isinstance(source, str):
                found.append([(cell.lines[key], source)])
            elif isinstance(source, Arr):
                found.append([(line, text) for line, text in zip(source.lines, source, strict=True) if isinstance(text, str)])
    return next((name.lower() for name in named if isinstance(name, str)), "python"), found


def _read(package: Package, unit: TextFile) -> tuple[list[textmap.Source], list[tuple[str, int, str, str]], list[int]]:
    held: dict[str, Any] = package.shared.setdefault("notebooks", {})
    if unit.path in held:
        return held[unit.path]
    if package.meter is not None:
        package.meter.tick(6 * len(unit.text) + 1, unit.path)
    cells = _cells(unit, package)
    if cells is None:
        held[unit.path] = [], [], [1]
        return held[unit.path]
    language = _LANGUAGES.get(cells[0], "python")  # what the file says; which kernel runs it is another entry, so it is read as Python too
    size = len(unit.lines) + 1
    code: list[list[str]] = [[] for _row in range(size)]
    shell: list[list[str]] = [[] for _row in range(size)]
    apart: list[tuple[str, int, str, str]] = []
    unknown: list[int] = []  # rows for a magic that may run what stands behind it
    for cell in cells[1]:
        text = "".join(part for _line, part in cell)
        in_shell, other = _SHELL_CELL.match(text) is not None, _SCRIPT_CELL.match(text) is not None
        held_by_row: dict[int, list[str]] = {}
        for line, part in cell:
            held_by_row.setdefault(line, []).append(part)
        by_row = {line: "".join(parts) for line, parts in held_by_row.items()}
        whole = any("\n" in part.rstrip("\n") for part in by_row.values())
        for line, part in by_row.items():
            rows = [behind[1] + behind[2] if (behind := _TIMED.match(row)) is not None else row for row in part.rstrip("\n").split("\n")]
            commands = [_CELL_HEAD.sub("", row) for row in rows] if in_shell else [found[1] for row in rows if (found := _SHELL_ROW.match(row)) is not None]
            if commands:
                shell[line - 1].append(json_commands._one_row("\n".join(commands)))
            if in_shell or other:
                continue
            unknown.extend(line for row in rows if _MAGIC.match(row) is not None and _PLAIN_MAGIC.match(row) is None)
            rows = [row for row in rows if _MAGIC.match(row) is None and _SHELL_ROW.match(row) is None]
            if not whole:
                code[line - 1].append("\n".join(rows))
            elif any(_OPENS.search(row) is not None for row in rows if row.strip()):
                apart.extend((unit.path, line, each, "\n".join(rows)) for each in dict.fromkeys((language, "python")))
            else:
                code[line - 1].extend(row.rstrip(" ;") for row in rows if row.strip() and not row.lstrip().startswith("#"))
    sources = [textmap.Source(unit.path, lang, lang, "\n".join("; ".join(row) for row in rows), 1, package.meter, "notebook")
               for lang, rows in ((language, code), *((("python", code),) if language != "python" else ()), ("bash", shell)) if any(part.strip() for row in rows for part in row)]
    held[unit.path] = sources, apart, [*(line for _path, line, _language, _text in apart), *unknown]
    return held[unit.path]


def sources(unit: TextFile, package: Package) -> Iterator[textmap.Source]:
    if unit.path.lower().endswith(".ipynb"):
        yield from _read(package, unit)[0]


def packed(package: Package) -> Iterator[tuple[str, int, str, str]]:
    """`(path, line, language, text)` of each cell that stands on one row of its file and cannot be joined."""
    for unit in package.text_files:
        if unit.path.lower().endswith(".ipynb"):
            yield from _read(package, unit)[1]


def not_read(package: Package) -> Iterator[tuple[str, int]]:
    for unit in package.text_files:
        if unit.path.lower().endswith(".ipynb"):
            yield from ((unit.path, line) for line in _read(package, unit)[2])
