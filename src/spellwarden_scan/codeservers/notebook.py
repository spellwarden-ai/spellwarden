"""MCP servers declared in a Jupyter notebook (engine 1.31.0, spec 6.2): nbformat 4 JSON read with the engine's line-recording
reader; the code cells, in order, are joined as one module (an import in an early cell resolves a name in a later one) and read
as Python, each line mapped back to the notebook's own line. IPython magics, shell escapes and help lines become empty lines; a
cell magic (`%%`) leaves its cell out, unless it is one that runs the cell's body as Python in the notebook's own namespace
(`%%time`, `%%capture` and the like), whose body is read. Pure."""
from __future__ import annotations

import re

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
_LINE_BREAK = re.compile(r"\r\n|\r|\n")  # where Python's tokenizer ends a line, and nowhere else (security flag 5)


def _split(text: str) -> list[str]:
    """The lines of `text` as Python splits them (`\r\n`, `\r`, `\n`), without a last empty line after a final break."""
    lines = _LINE_BREAK.split(text)
    if len(lines) > 1 and lines[-1] == "":
        lines.pop()
    return lines


def _masked(line: str) -> str:
    """The line, or an empty line for an IPython magic (`%...`), a shell escape (`!...`) or a help line (`name?`). A line that
    ends in `?` and holds a quote or a `#` is Python with a string or a comment (`x = f()  # why?`), never help: it is kept, so
    no declaration is left out with it (plan decision P15)."""
    stripped = line.strip()
    if stripped.startswith(("%", "!")):
        return ""
    return "" if stripped.endswith("?") and not any(mark in stripped for mark in "#'\"") else line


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
        if first and first[0].startswith("%%") and first[0] not in PYTHON_CELL_MAGICS:
            continue
        for text, line in cell_lines:
            texts.append(_masked(text))
            lines.append(line)
    return read_python(path, content, "\n".join(texts) + "\n", lines, deadline)
