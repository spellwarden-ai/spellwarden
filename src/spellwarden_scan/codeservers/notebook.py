"""MCP servers declared in a Jupyter notebook (engine 1.31.0, spec 6.2): nbformat 4 JSON read with the engine's line-recording
reader; the code cells, in order, are joined as one module (an import in an early cell resolves a name in a later one) and read
as Python, each line mapped back to the notebook's own line. IPython's own syntax is read as IPython's input transformer reads it,
at the start of a logical line only: a magic, a shell escape or a help line keeps its indentation and becomes `pass`; a line magic
that runs Python (`%time`, `%timeit`, `%prun`) becomes the statement it runs; `name = !cmd` and `name = %magic` keep the name,
bound to a value computed at run time. A cell magic (`%%`) leaves its cell out, unless it is one that runs the cell's body as
Python in the notebook's own namespace (`%%time`, `%%capture` and the like), whose body is read. Pure."""
from __future__ import annotations

import io
import re
import tokenize

from spellwarden_scan._json import Arr as _JsonArr
from spellwarden_scan._json import Obj as _JsonObj
from spellwarden_scan._json import Refused, load_json
from spellwarden_scan.codeservers import _entries as E
from spellwarden_scan.codeservers.python_source import read_python
from spellwarden_scan.deadline import Deadline

MAX_NOTEBOOK_BYTES = 10 * 2**20  # the file set's cap: a notebook is read whole or not at all
# The cell magics of IPython itself that run the cell's body as Python in the notebook's own namespace: the magic line is left
# out and the body is read, since a server declared under `%%time` is declared (plan decision P15). The body of any other cell
# magic (`%%bash`, `%%writefile`, `%%html`) is no code of this module and is left out with its cell.
PYTHON_CELL_MAGICS = frozenset({"%%time", "%%timeit", "%%capture", "%%prun", "%%debug"})
# The line magics of IPython that run the rest of the line as a Python statement, with the options each takes before it (a
# letter followed by `:` takes a value): the line is read as that statement (r0:F4)
PYTHON_LINE_MAGICS = {"time": "", "timeit": "n:r:tcp:qo", "prun": "D:l:rs:T:q"}
PLACEHOLDER = "__spellwarden_ipython__()"  # the value of `name = !cmd`: a call, so the name is computed
_LINE_BREAK = re.compile(r"\r\n|\r|\n")  # where Python's tokenizer ends a line, and nowhere else (security flag 5)
_LINE = re.compile(r"([ \t\f]*)(.*)", re.S)
_ASSIGNED = re.compile(r"([ \t\f]*[\w.]+(?:\s*,\s*[\w.]+)*\s*=)\s*([%!])(.*)", re.S)  # IPython's MagicAssign and SystemAssign
_MAX_ROUNDS = 50


def _split(text: str) -> list[str]:
    """The lines of `text` as Python splits them (`\r\n`, `\r`, `\n`), without a last empty line after a final break."""
    lines = _LINE_BREAK.split(text)
    if len(lines) > 1 and lines[-1] == "":
        lines.pop()
    return lines


def _statement(magic: str, rest: str) -> str:
    """The Python statement a line magic of `PYTHON_LINE_MAGICS` runs: `rest` after the options it takes. An option it does not
    take is left in place, so the line does not parse and the notebook is unread, never read in part."""
    spec = PYTHON_LINE_MAGICS[magic]
    while True:
        match = re.match(r"-(\w)(\S*)\s*", rest)
        if match is None or match.group(1) not in spec.replace(":", ""):
            return rest
        letter, attached = match.group(1), match.group(2)
        rest = rest[match.end():]
        if f"{letter}:" in spec and not attached:
            value = re.match(r"\S+\s*", rest)
            rest = rest[value.end():] if value is not None else rest


def _transformed(line: str) -> str | None:
    """The line as IPython runs it, when it is IPython's own syntax at the start of a logical line; None for Python."""
    assigned = _ASSIGNED.fullmatch(line)
    if assigned is not None:
        lhs, mark, rest = assigned.groups()
        magic = re.match(r"(\w+)\s*(.*)", rest, re.S) if mark == "%" else None
        if magic is not None and magic.group(1) in PYTHON_LINE_MAGICS:
            return f"{lhs} {_statement(magic.group(1), magic.group(2))}"
        return f"{lhs} {PLACEHOLDER}"
    indent, body = _LINE.fullmatch(line).groups()
    if body.startswith("%"):
        magic = re.match(r"%(\w+)\s*(.*)", body, re.S)
        if magic is not None and magic.group(1) in PYTHON_LINE_MAGICS:
            statement = _statement(magic.group(1), magic.group(2)).rstrip()
            return indent + (statement or "pass")
        return indent + "pass"
    if body.startswith(("!", "?")):
        return indent + "pass"
    stripped = body.rstrip()
    # a line that ends in `?` and holds a quote or a `#` is Python with a string or a comment (`x = f()  # why?`), never help: it
    # is kept, so no declaration is left out with it (plan decision P15)
    if stripped.endswith("?") and not any(mark in stripped for mark in "#'\""):
        return indent + "pass"
    return None


def _logical_starts(text: str) -> tuple[set[int], int]:
    """The 1-based lines where a logical line starts, and the last line the tokenizer read to: all of them, or the line where it
    stopped on an error (an open bracket at the end, a bad dedent), when only the lines before it are known."""
    starts: set[int] = set()
    at_start = True
    last = 0
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            last = token.end[0]
            if token.type in (tokenize.NL, tokenize.COMMENT, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER):
                continue
            if at_start:
                starts.add(token.start[0])
            at_start = token.type == tokenize.NEWLINE
    except (tokenize.TokenError, SyntaxError):
        return starts, last
    return starts, text.count("\n") + 1


def _cell_code(lines: list[str]) -> list[str]:
    """The cell's lines with IPython's syntax read as IPython reads it (r0:F4), one line for each line. A line is IPython's own
    only at the start of a logical line: one inside open brackets, a string or a line continued with `\\` is Python and is put
    back as it is (`% 3` continuing a sum, `!` in a docstring), so masking never joins the lines around it into a statement
    the notebook does not hold (security flag 4); a shell line inside open brackets then does not parse, and the notebook is
    unread. A magic or shell line continued with `\\` takes its continuation lines with it."""
    out = list(lines)
    masked: dict[int, list[int]] = {}  # the first line of a masked command -> its continuation lines
    index = 0
    while index < len(lines):
        replaced = _transformed(lines[index])
        if replaced is None:
            index += 1
            continue
        first, following = index, []
        out[index] = replaced
        runs_python = replaced.strip() not in ("pass", "") and PLACEHOLDER not in replaced
        while lines[index].endswith("\\") and index + 1 < len(lines):
            index += 1
            following.append(index)
            if not runs_python:
                out[index] = ""
        masked[first] = following
        index += 1
    for _round in range(_MAX_ROUNDS):
        starts, last = _logical_starts("\n".join(out) + "\n")
        misplaced = [first for first in masked if first + 1 <= last and first + 1 not in starts]
        if not misplaced:
            return out
        for first in misplaced:
            for row in (first, *masked.pop(first)):
                out[row] = lines[row]
    return list(lines)  # never settled: read as written, so a line Python cannot read makes the notebook unread


def _cell_lines(source: object, line: int) -> list[tuple[str, int]] | None:
    """`(text, file line)` of each line of a cell's `source`: a list of strings (each item's own line) or one string (every line
    at the string's line). None when `source` is neither. Lines end where Python ends them (security flag 5)."""
    if isinstance(source, str):
        return [(text, line) for text in _split(source)]
    if isinstance(source, _JsonArr) and all(isinstance(item, str) for item in source):
        found: list[tuple[str, int]] = []
        for index, item in enumerate(source):
            found.extend((text, source.lines[index]) for text in _split(item) or [""])
        return found
    return None


def read_notebook(path: str, content: bytes, deadline: Deadline | None = None) -> E.SourceRead:
    try:
        document = load_json(content, strict=True, max_bytes=MAX_NOTEBOOK_BYTES)
    except Refused as refused:
        if refused.code == "not_utf8":
            return E.refused("not_utf8")
        return E.refused("not_notebook", None, f"not JSON ({refused.code})")
    if not isinstance(document, _JsonObj) or document.get("nbformat") != 4 or not isinstance(document.get("cells"), _JsonArr):
        return E.refused("not_notebook", None, "not a notebook of nbformat 4")
    texts: list[str] = []
    lines: list[int] = []
    for cell in document["cells"]:
        if not isinstance(cell, _JsonObj) or cell.get("cell_type") != "code":
            continue
        cell_lines = _cell_lines(cell.get("source"), cell.lines.get("source", cell.line))
        if cell_lines is None:
            return E.refused("not_notebook", cell.line, "a code cell's source is not text")
        first = cell_lines[0][0].split() if cell_lines else []
        if first and first[0].startswith("%%"):
            if first[0] not in PYTHON_CELL_MAGICS:
                continue
            cell_lines[0] = ("", cell_lines[0][1])
        texts.extend(_cell_code([text for text, _line in cell_lines]))
        lines.extend(line for _text, line in cell_lines)
    return read_python(path, content, "\n".join(texts) + "\n", lines, deadline)
