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
from spellwarden_scan.rules import json_commands, textmap, weigh_python

_WRAPS = r"(?:time|timeit|prun|lprun|mprun|memit|capture|debug|pdb|snakeviz|pyinstrument|scalene|px|autopx|local|remote)"  # runs what stands behind it
_CAPTURE = re.compile(r"\s*+%%capture\b(?:\s++-\S{1,30}+)*+(?:\s++\w++)?+\s*+\Z")  # what stands behind it is the name for what is caught
_TIMED = re.compile(rf"(\s*)%{{1,2}}{_WRAPS}\b((?:\s+-\w{{1,20}}(?:\s*\d+)?(?=\s|$))*)\s*(.*)\Z")
_TAKES_A_WORD = re.compile(r"-\w*[slTDfm]\b")  # an option with a word behind it, which then stands before what runs
_WRAPPED_CELL = re.compile(rf"\s*%%{_WRAPS}\b[^\n]*(?:\n|\Z)")
_SHELL_CELL = re.compile(r"\s*%%(?:bash\b|sh\b|zsh\b|sx\b|system\b|!|script\s+(?:--\S{1,40}\s+){0,5}(?:/\S{1,40}/)?(?:ba|z)?sh\b)")
_OF_DATA = (".txt", ".md", ".json", ".yaml", ".yml", ".toml", ".csv", ".tsv", ".ini", ".cfg", ".html", ".css", ".xml", ".sql", ".rst", ".tex", ".jsonl", ".env", ".c", ".cpp", ".h", ".java", ".rs", ".go")
_WORDS = re.compile(r"[\w./+@~-]{1,200}+")
_FILE_CELL = re.compile(r"\s*%%(?:writefile|file)\s+(?:-a\s+)?[\"']?(\S{1,200}?)[\"']?\s*(?:\n|\Z)")
_OTHER_CELL = re.compile(r"\s*%%(?:javascript|js|html|svg|latex|markdown|sql|R)\b", re.IGNORECASE)
_PYTHON_CELL = re.compile(r"\s*%%(?:python[\d.]*|pypy[\d.]*|script\s+(?:/\S{1,40}/)?python[\d.]*)\b[^\n]*")
_SHELL_ROW = re.compile(r"\s*(?:[\w, ]{1,80}=\s*)?(?:!{1,2}|%sx\s|%system\s)\s*(\S.*)\Z")
_ALIAS_ROW = re.compile(r"\s*%((?:pip|conda|mamba|uv|ls|cat|cp|mv|rm|mkdir|rmdir|less|more|man|run)\b.*)\Z")  # a command of the shell under its own name
_MAGIC = re.compile(r"\s*%{1,2}\w")
_PLAIN_MAGIC = re.compile(r"\s*%{1,2}(?:matplotlib|load_ext|reload_ext|autoreload|config|cd|pwd|env|set_env|who|whos|reset|precision|pylab|html|svg|latex|markdown|javascript|js|sql|R|bash|sh|zsh|sx|system|"
                          r"tensorboard|colors|store|xmode|inline|title|watermark|python[\d.]*|pypy[\d.]*|time|timeit|capture|prun)\b", re.IGNORECASE)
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


def _unwrapped(text: str) -> str:
    """The cell without the magics that only watch or time what follows them."""
    for _wrapper in range(8):
        if (wrapped := _WRAPPED_CELL.match(text)) is None:
            break
        text = text[wrapped.end():]
    return text


def _rows_with(cells) -> dict[str, int]:
    """By each name that a cell writes a file under, how many rows of the notebook hold it."""
    written = (_FILE_CELL.match(_unwrapped("".join(part for _line, part in cell))) for cell in cells)
    held = {found[1].strip("\"'").rpartition("/")[2]: 0 for found in written if found is not None}
    for cell in cells:
        for _line, part in cell:
            for row in part.split("\n"):
                for name in {word.rpartition("/")[2] for word in _WORDS.findall(row)} & held.keys():
                    held[name] += 1
    return held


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
    rows_with: dict[str, int] | None = None
    unknown: list[int] = []  # rows for a magic that may run what stands behind it
    for cell in cells[1]:
        text = "".join(part for _line, part in cell)
        text = _unwrapped(text)
        in_shell = _SHELL_CELL.match(text) is not None
        as_python = False
        written = _FILE_CELL.match(text)  # a file of its own, whatever runs it later: read where it is written
        if written is not None and not written[1].endswith((".sh", ".bash", ".zsh", ".py")):
            if written[1].endswith((".js", ".mjs", ".cjs", ".ts")):
                apart.append((unit.path, cell[0][0], "javascript", text[written.end():]))
                continue
            # its name says little of who runs it: `bash notes.txt`
            body = text[written.end():]
            if rows_with is None:
                rows_with = _rows_with(cells[1])
            named = rows_with.get(written[1].strip("\"'").rpartition("/")[2], 2)  # its own row is one of them
            if named <= 1 and not body.lstrip().startswith("#!") and written[1].lower().endswith(_OF_DATA):
                continue
            as_python = weigh_python.parses(body)  # nothing here says who runs it: read as what it can be
            apart.append((unit.path, cell[0][0], "bash" if as_python else "python", body))
        in_shell = in_shell or written is not None and not written[1].endswith(".py") and not as_python
        other = _OTHER_CELL.match(text) is not None
        if written is None and _MAGIC.match(text) is not None and text.lstrip().startswith("%%") and not in_shell and not other and _PYTHON_CELL.match(text) is None:
            unknown.append(cell[0][0])
        held_by_row: dict[int, list[str]] = {}
        for line, part in cell:
            held_by_row.setdefault(line, []).append(part)
        by_row = {line: "".join(parts) for line, parts in held_by_row.items()}
        whole = any("\n" in part.rstrip("\n") for part in by_row.values())
        for line, part in by_row.items():
            rows = []
            for row in part.rstrip("\n").split("\n"):
                timed = _TIMED.match(row)
                if timed is not None and _TAKES_A_WORD.search(timed[2]) is not None:
                    unknown.append(line)
                rows.append(row if timed is None else "" if _CAPTURE.match(row) is not None else timed[1] + timed[3])
            commands = ["" if _FILE_CELL.match(row) is not None else _CELL_HEAD.sub("", row) for row in rows] if in_shell else [
                command for row in rows if (command := found[1] if (found := _SHELL_ROW.match(row) or _ALIAS_ROW.match(row)) is not None else "")]
            commands = [f"python {command[3:].strip()}" if re.match(r"run\s", command) else command for command in commands]
            if any(command.strip() for command in commands):
                shell[line - 1].append(json_commands._one_row("\n".join(commands)))
            if in_shell or other:
                continue
            unknown.extend(line for row in rows if _MAGIC.match(row) is not None and not row.lstrip().startswith("%%") and _PLAIN_MAGIC.match(row) is None and _ALIAS_ROW.match(row) is None)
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
