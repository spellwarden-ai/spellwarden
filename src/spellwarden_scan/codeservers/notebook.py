"""MCP servers declared in a Jupyter notebook (engine 1.31.0, spec 6.2): nbformat 4 JSON read with the engine's line-recording
reader; the code cells, in order, are joined as one module (an import in an early cell resolves a name in a later one) and read
as Python, each line mapped back to the notebook's own line. IPython's own syntax is read as IPython's input transformer reads it,
at the start of a logical line only: a magic, a shell escape or a help line keeps its indentation and becomes `pass`; a line magic
that runs Python (`%time`, `%timeit`, `%prun`) becomes the statement it runs; `name = !cmd` and `name = %magic` keep the name,
bound to a value computed at run time. A cell magic (`%%`) leaves its cell out, unless it is one that runs the cell's body as
Python in the notebook's own namespace (`%%time`, `%%capture` and the like), whose body is read. Pure."""
from __future__ import annotations

import dataclasses
import getopt
import io
import re
import tokenize

from spellwarden_scan._json import Arr as _JsonArr
from spellwarden_scan._json import Obj as _JsonObj
from spellwarden_scan._json import Refused, load_json
from spellwarden_scan.codeservers import _entries as E
from spellwarden_scan.codeservers.js_source import read_js
from spellwarden_scan.codeservers.projects import JS_CLASS_NAMES, PYTHON_CLASS_NAMES, framework_module_named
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
# The kernel languages read (review F10): Python with IPython's syntax, JavaScript and TypeScript (Deno, tslab, IJavascript)
# with the JS/TS reader; a notebook of any other language is unread, naming it
PYTHON_LANGUAGES = frozenset({"python", "python3", "ipython", "ipython3"})
JS_LANGUAGES = {"typescript": "typescript", "ts": "typescript", "javascript": "javascript", "js": "javascript"}
# Kernels by the name Jupyter starts them by, and the language each runs (review F10)
KERNEL_LANGUAGES = {"python": "python", "python2": "python", "python3": "python", "ipykernel": "python", "ipython": "python",
                    "pyodide": "python", "xpython": "python", "deno": "typescript", "tslab": "typescript",
                    "typescript": "typescript", "itypescript": "typescript", "jslab": "javascript", "javascript": "javascript",
                    "ijavascript": "javascript", "ir": "R", "ark": "R", "bash": "bash", "xcpp17": "C++"}
# A line that is a Python import and never JavaScript or TypeScript (no quotes, no braces, no `=`): in a notebook read with the
# JS/TS reader it says the cells are Python whatever the language fields say (review F10)
_PYTHON_IMPORT = re.compile(r"[ \t]*(?:from[ \t]+[\w.]+[ \t]+import[ \t]+[\w*(]|import[ \t]+[\w.]+(?:[ \t]+as[ \t]+\w+)?"
                            r"(?:[ \t]*,[ \t]*[\w.]+(?:[ \t]+as[ \t]+\w+)?)*[ \t]*$)", re.M)
_SHELL_NAMES = re.compile(r"\{([^{}]*)\}|\$([A-Za-z_]\w*)")  # what IPython evaluates in a shell line: `{expr}`, `$name`
_NAME = re.compile(r"[A-Za-z_]\w*")
_CLASS_WORD = re.compile("|".join((*PYTHON_CLASS_NAMES, *JS_CLASS_NAMES)))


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


def _rebound(names: list[str] | None) -> str:
    """Statements that make `names` computed (each bound once more, to a value known at run time), or every name of the module
    when `names` is None (`globals()`, as `%run -i` and `%store -r` without a name may rebind any) (review F10)."""
    if names is None:
        return f"{PLACEHOLDER}; globals()"
    return "; ".join(f"{name} = {PLACEHOLDER}" for name in dict.fromkeys(names)) or "pass"


def _shell_names(command: str) -> list[str]:
    """The names a shell line hands to IPython to evaluate (`!echo {ARGS.append('x')}`, `!echo $ARGS`): they may be changed."""
    found: list[str] = []
    for braced, dollar in _SHELL_NAMES.findall(command):
        found.extend(_NAME.findall(braced) if braced else [dollar])
    return found


_RUN_OPTIONS = "nidtN:b:pD:l:rs:T:em:G"  # IPython's `%run` options, as its getopt reads them
_STORE_OPTIONS = "drzq"


def _line_magic(magic: str, rest: str) -> list[str] | None:
    """The names a line magic other than `PYTHON_LINE_MAGICS` may change or rebind: those its line hands IPython to expand
    (`{expr}`, `$name`), and for `%run -i` (any option cluster holding `i`, `-ni`) and `%store -r` without a name every name
    (None); a list, empty for none. Options are read as getopt reads them; options getopt refuses count as every name."""
    names = _shell_names(rest)
    words = rest.split()
    try:
        if magic == "run":
            options, _arguments = getopt.getopt(words, _RUN_OPTIONS)
            if any(option == "-i" for option, _value in options):
                return None
        elif magic == "store":
            options, arguments = getopt.getopt(words, _STORE_OPTIONS)
            if any(option == "-r" for option, _value in options):
                return (names + arguments) if arguments else None
    except getopt.GetoptError:
        return None
    return names


def _transformed(line: str) -> str | None:
    """The line as IPython runs it, when it is IPython's own syntax at the start of a logical line; None for Python. A shell
    line's `{expr}` and `$name`, `%run -i` and `%store -r` may change or rebind names: those are made computed (review F10)."""
    assigned = _ASSIGNED.fullmatch(line)
    if assigned is not None:
        lhs, mark, rest = assigned.groups()
        magic = re.match(r"(\w+)\s*(.*)", rest, re.S) if mark == "%" else None
        if magic is not None and magic.group(1) in PYTHON_LINE_MAGICS:
            return f"{lhs} {_statement(magic.group(1), magic.group(2))}"
        if mark == "!":
            names: list[str] | None = _shell_names(rest)
        else:
            names = _line_magic(magic.group(1), magic.group(2)) if magic is not None else _shell_names(rest)
        return f"{lhs} {PLACEHOLDER}" + (f"; {_rebound(names)}" if names != [] else "")
    indent, body = _LINE.fullmatch(line).groups()
    if body.startswith("%"):
        magic = re.match(r"%(\w+)\s*(.*)", body, re.S)
        if magic is not None and magic.group(1) in PYTHON_LINE_MAGICS:
            statement = _statement(magic.group(1), magic.group(2)).rstrip()
            return indent + (statement or "pass")
        rebinds = _line_magic(magic.group(1), magic.group(2)) if magic is not None else []
        return indent + ("pass" if rebinds == [] else _rebound(rebinds))
    if body.startswith("!"):
        names = _shell_names(body)
        return indent + (_rebound(names) if names else "pass")
    if body.startswith("?"):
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


def _normal(language: str) -> str:
    lower = language.strip().lower()
    return "python" if lower in PYTHON_LANGUAGES else JS_LANGUAGES.get(lower, language.strip())


def _kernel_language(name: str) -> str | None:
    """The language of a kernel by its name, the name Jupyter starts the cells' kernel by; None for a name not known (a kernel
    named after a project's environment), which then adds no language."""
    lower = name.strip().lower()
    if lower in KERNEL_LANGUAGES:
        return KERNEL_LANGUAGES[lower]
    if lower.startswith("python") or (lower.startswith("conda-") and lower.endswith("-py")):
        return "python"
    if lower.startswith("julia"):
        return "julia"
    return None


def _language(document: _JsonObj) -> tuple[str | None, str | None]:
    """`(language, mismatch)`: the language that runs the cells, by every field that names one (the kernel's name mapped
    through the known kernels, `kernelspec.language`, `language_info.name`), None when none names one; `mismatch` describes
    fields that disagree (review F10: a hostile notebook can name TypeScript in its language fields while a Python kernel runs
    it)."""
    metadata = document.get("metadata")
    if not isinstance(metadata, _JsonObj):
        return None, None
    info, spec = metadata.get("language_info"), metadata.get("kernelspec")
    named: list[tuple[str, str, str]] = []  # (field, as written, normalised)
    kernel = spec.get("name") if isinstance(spec, _JsonObj) else None
    if isinstance(kernel, str) and kernel.strip() and (mapped := _kernel_language(kernel)) is not None:
        named.append(("kernelspec.name", kernel.strip(), mapped))
    for field, value in (("kernelspec.language", spec.get("language") if isinstance(spec, _JsonObj) else None),
                         ("language_info.name", info.get("name") if isinstance(info, _JsonObj) else None)):
        if isinstance(value, str) and value.strip():
            named.append((field, value.strip(), _normal(value)))
    languages = {normal.lower() for _field, _written, normal in named}
    if len(languages) > 1:
        return None, ", ".join(f"{field} {written}" for field, written, _normal_ in named)
    return (named[0][2] if named else None), None


def _written(cell_lines: list[tuple[str, int]]) -> E.ComputedDeclaration | None:
    """A `%%writefile` cell whose body holds a framework import or a declaration class's own name (review F10): the cell is
    no code of this notebook and is not read, so it is named with the file it writes, never passed over."""
    words = cell_lines[0][0].split()
    target = next((word for word in words[1:] if not word.startswith("-")), "a file")  # `%%writefile` or `%%file`
    body = "\n".join(text for text, _line in cell_lines[1:]).encode("utf-8", "surrogatepass")
    suffix = target if target.lower().endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")) else \
        "cell.py"
    if framework_module_named(suffix, body) is None and _CLASS_WORD.search(body.decode("utf-8", "replace")) is None:
        return None
    return E.ComputedDeclaration(cell_lines[0][1], "%%writefile", (f"the cell that writes {target}",))  # one form for both


def _mapped(result: E.SourceRead, lines: list[int]) -> E.SourceRead:
    """A result read from the joined cells, each line mapped back to the notebook's own line."""
    def line_of(line: int | None) -> int | None:
        return lines[line - 1] if isinstance(line, int) and 0 < line <= len(lines) else line

    document = result.document
    if document is not None:
        servers = tuple(dataclasses.replace(server, line=line_of(server.line), options={
            **server.options, **({"computed": {**server.options["computed"], "line": line_of(server.options["computed"]["line"])}}
                                 if "computed" in server.options else {})}) for server in document.servers)
        document = dataclasses.replace(document, servers=servers)
    return dataclasses.replace(result, document=document, error_line=line_of(result.error_line),
                               computed=tuple(dataclasses.replace(item, line=line_of(item.line)) for item in result.computed))


def read_notebook(path: str, content: bytes, deadline: Deadline | None = None) -> E.SourceRead:
    try:
        document = load_json(content, strict=True, max_bytes=MAX_NOTEBOOK_BYTES)
    except Refused as refused:
        if refused.code == "not_utf8":
            return E.refused("not_utf8")
        return E.refused("not_notebook", None, f"not JSON ({refused.code})")
    if not isinstance(document, _JsonObj) or document.get("nbformat") != 4 or not isinstance(document.get("cells"), _JsonArr):
        return E.refused("not_notebook", None, "not a notebook of nbformat 4")
    language, mismatch = _language(document)
    if mismatch is not None:
        return E.refused("language_mismatch", None, mismatch)
    grammar = language if language in ("typescript", "javascript") else None
    if language is not None and grammar is None and language != "python":
        return E.refused("language", None, language)  # read as Python it would be judged by the wrong rules (review F10)
    texts: list[str] = []
    lines: list[int] = []
    written: list[E.ComputedDeclaration] = []
    for cell in document["cells"]:
        if not isinstance(cell, _JsonObj) or cell.get("cell_type") != "code":
            continue
        cell_lines = _cell_lines(cell.get("source"), cell.lines.get("source", cell.line))
        if cell_lines is None:
            return E.refused("not_notebook", cell.line, "a code cell's source is not text")
        if grammar is not None:  # a JavaScript or TypeScript kernel: the cells are joined as they are
            texts.extend(text for text, _line in cell_lines)
            lines.extend(line for _text, line in cell_lines)
            continue
        first = cell_lines[0][0].split() if cell_lines else []
        if first and first[0].startswith("%%"):
            if first[0] not in PYTHON_CELL_MAGICS:
                if first[0] in ("%%writefile", "%%file") and (named := _written(cell_lines)) is not None:
                    written.append(named)
                names = _shell_names(cell_lines[0][0])  # IPython expands `{expr}` and `$name` in the magic's line
                if names:
                    texts.append(_rebound(names))
                    lines.append(cell_lines[0][1])
                continue
            cell_lines[0] = ("", cell_lines[0][1])
        texts.extend(_cell_code([text for text, _line in cell_lines]))
        lines.extend(line for _text, line in cell_lines)
    if grammar is not None:
        joined = "\n".join(texts) + "\n"
        if (python := _PYTHON_IMPORT.search(joined)) is not None:
            return E.refused("language_mismatch", lines[joined.count("\n", 0, python.start())],
                             f"the {grammar} notebook holds a Python import ({python.group(0).strip()[:60]})")
        source = joined.encode("utf-8", "surrogatepass")
        return _mapped(read_js(path, content, deadline, text=source, grammar=grammar), lines)
    result = read_python(path, content, "\n".join(texts) + "\n", lines, deadline)
    if written and result.error is None:
        computed = tuple(sorted((*result.computed, *written), key=lambda item: item.line))
        result = dataclasses.replace(result, computed=computed)
    return result
