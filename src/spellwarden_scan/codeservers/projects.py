"""Which directories are framework projects and which of their files are read (engine 1.31.0, spec 6.1). Every answer comes
from a path or a search of bytes, never from parsing: the step runs in every scan, and a manifest that does not parse still names
its framework. Pure."""
from __future__ import annotations

import io
import json
import re

from spellwarden_scan._parse_guard import LongSource, coding_of
from spellwarden_scan._unicode import normal_form

PYTHON_MANIFESTS = ("pyproject.toml", "Pipfile", "uv.lock", "poetry.lock", "Pipfile.lock")
JS_MANIFESTS = ("package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
PYTHON_SUFFIXES = (".py", ".ipynb")
JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
# Directories whose files are never read: build output and bundled copies of the frameworks' own sources (their docstrings hold
# example declarations), and the four directories a directory walk skips, which the git listing holds when they are committed
# or not ignored (spec 1.3).
SKIPPED_DIRECTORIES = frozenset({"dist", "build", "out", ".next", ".nuxt", ".svelte-kit", "coverage", "site-packages",
                                 "node_modules", ".venv", "venv", "__pycache__"})
VENDORED_DIRECTORIES = frozenset({"node_modules", ".venv", "venv", "__pycache__"})
_PYTHON_FRAMEWORK = re.compile(rb"(?i)(?<![a-z0-9])(langchain[-_.]+mcp[-_.]+adapters|langchain|openai[-_.]+agents)(?![a-z0-9])")
_JS_FRAMEWORK = re.compile(rb"@langchain/mcp-adapters|@openai/agents")
# The import pre-filter (spec 6.1), a superset by construction: the syntax tree decides what a file imports. The Python filter
# reads one logical line at a time and searches it twice, so its time is linear in the file's size whatever the file holds (one
# pattern `import ... module` restarts at every `import` of a long line and is quadratic there).
_IMPORT_WORD = re.compile(rb"\b(?:from|import)\b")
# In a notebook a code line sits inside a JSON string, where the line before it ends in the escape `\n` and a tab is `\t`: the
# escape's letter stands against the word (`\nfrom`), so no word boundary is asked for before it.
_NOTEBOOK_IMPORT_WORD = re.compile(rb"(?:from|import)\b")
_PYTHON_MODULE = re.compile(rb"\b(langchain_mcp_adapters|langchain|agents)\b")
_NOTEBOOK_CONTINUED = re.compile(rb'\\\\\\n"\s*,\s*"')  # a `source` item that ends in a backslash, up to the next item
# What the pre-filter undoes before a second search (r1:F5): JSON's `\uXXXX` (a surrogate pair is one letter) in a notebook, and
# a JS/TS string's escapes (`\u0061`, `\u{61}`, `\x61`, `\/`, a line continuation), which spell a module as well as its letters
_JSON_ESCAPE = re.compile(r"\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")
_JS_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(\r\n|[\s\S]))")
_JS_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": "", "\r": "", "\r\n": "",
              "\u2028": "", "\u2029": ""}
# The declaration classes' own names (review F2): a file that holds one passes the pre-filter too, so a call of the class
# imported through a module of the project is named in the notice, never passed over. No word boundary is asked for (a superset;
# in a notebook the escape `\n` stands against the word).
PYTHON_CLASS_NAMES = ("MultiServerMCPClient", "MCPAdapter", "MCPServerStdio", "MCPServerSse", "MCPServerStreamableHttp",
                      "HostedMCPTool")
JS_CLASS_NAMES = ("MultiServerMCPClient", "MCPAdapter", "MCPServerStdio", "MCPServerStreamableHttp", "MCPServerSSE",
                  "hostedMcpTool")
CLASS_NAMES = frozenset((*PYTHON_CLASS_NAMES, *JS_CLASS_NAMES))
# What `framework_module_named` gives for a Python file whose text is not decoded (`_parse_guard`) and whose bytes name nothing
NOT_TOLD = "an agent framework"
_PYTHON_CLASS = re.compile(b"|".join(name.encode() for name in PYTHON_CLASS_NAMES))
_JS_CLASS = re.compile(b"|".join(name.encode() for name in JS_CLASS_NAMES))
_JS_IMPORT = re.compile(rb"""(['"])(@langchain/mcp-adapters|@openai/agents(?:-core)?)(?:/[^'"\n]*)?\1"""
                        rb"""|`(@langchain/mcp-adapters|@openai/agents(?:-core)?)(?:/[^`$\n]*)?`""")


class SourceEncoding(Exception):
    """A Python source file that Python itself could not decode (review F3): `code` is `not_utf8` (no coding line, or a UTF-8
    one, and bytes that are not UTF-8) or `encoding` (a coding line naming a codec Python does not know or cannot use, bytes that
    codec refuses, or a source too long for its coding, `_parse_guard`), `detail` says which."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        super().__init__(code, detail)
        self.code = code
        self.detail = detail


def python_text(content: bytes) -> str:
    """The text of a Python source file as Python decodes it before it runs it (PEP 263, review F3): by its coding line or BOM
    (`tokenize.detect_encoding`, which reads at most two lines), else as UTF-8. A file that declares `utf-7` or
    `unicode_escape` can hold a line in its bytes that Python reads as two; the reader and the pre-filter read what Python
    reads. Raises `SourceEncoding`."""
    try:
        encoding = coding_of(content, io.BytesIO(content))
    except SyntaxError as exc:
        if "invalid or missing encoding declaration" in str(exc):  # no coding line, and a first line that is not UTF-8
            raise SourceEncoding("not_utf8") from None
        raise SourceEncoding("encoding", f"its coding line: {exc}") from None
    except (LookupError, ValueError) as exc:  # Python 3.14: a codec that is no text encoding (`rot13`: LookupError) or that
        # refuses every text (`undefined`: UnicodeError, a ValueError) is raised by the coding line's own check; or `LongSource`
        raise SourceEncoding("encoding", f"its coding line: {exc}") from None
    try:
        return content.decode(encoding)
    except UnicodeDecodeError as exc:
        if encoding in ("utf-8", "utf-8-sig"):
            raise SourceEncoding("not_utf8") from None
        raise SourceEncoding("encoding", f"the coding {encoding} it declares: {exc.reason} at byte {exc.start}") from None
    except (LookupError, ValueError, TypeError) as exc:  # a codec that is no text encoding (`rot13`, `hex`)
        raise SourceEncoding("encoding", f"the coding {encoding} it declares: {exc}") from None


def _python_bytes(content: bytes) -> bytes | None:
    """What the pre-filter searches in a Python file: the text Python reads, as UTF-8; the bytes as they are when Python could
    not decode them (the reader then refuses the file, naming why); None when Python might and the scanner does not
    (`_parse_guard`)."""
    try:
        encoding = coding_of(content, io.BytesIO(content))
        if encoding in ("utf-8", "utf-8-sig"):
            return content
        return content.decode(encoding).encode("utf-8", "surrogatepass")
    except LongSource:
        return None
    except (SyntaxError, LookupError, ValueError, TypeError):
        return content


def js_bytes(content: bytes) -> bytes:
    """A JavaScript or TypeScript file as UTF-8: one that starts with a UTF-16 byte-order mark, which `tsc` and Node read, is
    decoded from UTF-16 (review F9); any other is returned as it is (the reader refuses one that is not UTF-8)."""
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return content.decode("utf-16").encode("utf-8", "surrogatepass")
        except UnicodeDecodeError:
            return content
    return content


def _parts(path: str) -> tuple[list[str], str]:
    parts = path.split("/")
    return parts[:-1], parts[-1]


def _python_manifest(name: str) -> bool:
    return name in PYTHON_MANIFESTS or (name.startswith("requirements") and name.endswith(".txt"))


def is_manifest(path: str) -> bool:
    """A file whose name is one of the manifests of spec 6.1, outside a vendored directory."""
    directories, name = _parts(path)
    return (_python_manifest(name) or name in JS_MANIFESTS) and not VENDORED_DIRECTORIES.intersection(directories)


def project_frameworks(path: str, content: bytes) -> frozenset[str]:
    """The frameworks a manifest's text names (spec 6.1): a Python manifest that holds `langchain`, `openai-agents` or
    `langchain-mcp-adapters` as a whole word (any case, `-`, `_` or `.` between the parts), a JS/TS manifest that holds
    `@langchain/mcp-adapters` or `@openai/agents`. Empty for any other file and for a manifest below a vendored directory."""
    if not is_manifest(path):
        return frozenset()
    _directories, name = _parts(path)
    if name in JS_MANIFESTS:
        return frozenset(match.decode() for match in _JS_FRAMEWORK.findall(content))
    found: set[str] = set()
    for match in _PYTHON_FRAMEWORK.findall(content):
        word = re.sub(rb"[-_.]+", b"-", match.lower()).decode()
        found.add(word)
    return frozenset(found)


def is_candidate(path: str) -> bool:
    """A source file a framework project's subtree is read for (spec 6.1): `.py`, `.ipynb` and the eight JS/TS suffixes, not a
    declaration file (`.d.ts`, `.d.mts`, `.d.cts`) or `*.min.js`, and not below a skipped directory."""
    directories, name = _parts(path)
    lower = name.lower()
    if not lower.endswith(PYTHON_SUFFIXES + JS_SUFFIXES):
        return False
    if lower.endswith((".d.ts", ".d.mts", ".d.cts", ".min.js")):
        return False
    return not SKIPPED_DIRECTORIES.intersection(directories)


def _python_module_named(text: bytes, word: re.Pattern[bytes]) -> str | None:
    """The first framework module that a line of `text` names after its first `from` or `import`, None when no line does."""
    for line in text.split(b"\n"):
        first = word.search(line)
        if first is not None:
            named = _PYTHON_MODULE.search(line, first.end())
            if named is not None:
                return named.group(1).decode()
    return None


def _codepoint(digits: str) -> str:
    value = int(digits, 16)
    return chr(value) if value < 0x110000 else "\ufffd"


def _json_unescaped(text: str) -> str:
    def letter(match: re.Match[str]) -> str:
        if match.group(3) is not None:
            return _codepoint(match.group(3))
        return chr(0x10000 + ((int(match.group(1), 16) - 0xD800) << 10) + int(match.group(2), 16) - 0xDC00)

    return _JSON_ESCAPE.sub(letter, text)


def _js_unescaped(text: str) -> str:
    def letter(match: re.Match[str]) -> str:
        digits = match.group(1) or match.group(2) or match.group(3)
        if digits is not None:
            return _codepoint(digits)
        return _JS_SIMPLE.get(match.group(4), match.group(4))

    return _JS_ESCAPE.sub(letter, text)


def _normalised(content: bytes, *, json_escapes: bool = False) -> bytes | None:
    """The text as Python reads its identifiers (NFKC, so `𝐚gents` is `agents`), after a notebook's JSON escapes; None when that
    is the text itself (ASCII with no escape), so nothing needs a second search (r1:F5)."""
    escaped = json_escapes and b"\\u" in content
    if content.isascii() and not escaped:
        return None
    text = content.decode("utf-8", "replace")
    if escaped:
        text = _json_unescaped(text)
    return normal_form("NFKC", text).encode("utf-8", "replace")


def _python_named(content: bytes) -> str | None:
    return _python_module_named(content.replace(b"\\\r\n", b" ").replace(b"\\\n", b" "), _IMPORT_WORD)


def _notebook_named(content: bytes) -> str | None:
    return _python_module_named(_NOTEBOOK_CONTINUED.sub(b" ", content), _NOTEBOOK_IMPORT_WORD)


def _js_named(content: bytes) -> str | None:
    match = _JS_IMPORT.search(content)
    return None if match is None else (match.group(2) or match.group(3)).decode()


def _class_named(pattern: re.Pattern[bytes], *texts: bytes | None) -> str | None:
    for text in texts:
        match = pattern.search(text) if text is not None else None
        if match is not None:
            return match.group(0).decode()
    return None


def _notebook_sources(content: bytes) -> bytes | None:
    """The code cells' sources of a notebook, JSON-decoded and joined, as UTF-8; None when the bytes are no JSON object with a
    list of cells (the reader then refuses the notebook if it is a candidate at all)."""
    try:
        document = json.loads(content)
    except (ValueError, RecursionError):
        return None
    cells = document.get("cells") if isinstance(document, dict) else None
    if not isinstance(cells, list):
        return None
    parts: list[str] = []
    for cell in cells:
        source = cell.get("source") if isinstance(cell, dict) else None
        if isinstance(source, str):
            parts.append(source)
        elif isinstance(source, list):
            parts.extend(item for item in source if isinstance(item, str))
        parts.append("\n")
    return "".join(parts).encode("utf-8", "surrogatepass")


def _source_named(text: bytes) -> str | None:
    """The framework module or declaration class decoded source text names, searched as Python and as JavaScript."""
    second = _normalised(text)
    named = _python_named(text) or (_python_named(second) if second is not None else None) or _js_named(text)
    if named is None and b"\\" in text:
        named = _js_named(_js_unescaped(text.decode("utf-8", "replace")).encode("utf-8", "replace"))
    return named or _class_named(_PYTHON_CLASS, text, second) or _class_named(_JS_CLASS, text, second)


def framework_module_named(path: str, content: bytes) -> str | None:
    """The framework module a candidate's text names in a possible import (the pre-filter of spec 6.1), else a declaration
    class's own name the text holds (`CLASS_NAMES`, review F2), None when it holds neither: then the file is not parsed. The text
    is searched as it is and, when it holds a letter outside ASCII or an escape, once more as the parser reads it (r1:F5):
    Python's identifiers NFKC-normalised, a notebook's JSON escapes undone, a JS/TS string's escapes undone. Each search is
    linear in the file's size. A Python file whose text is not decoded (`_parse_guard`) is never None: its bytes are searched, and
    when they name nothing it is `NOT_TOLD`, so that the reader refuses it and it is not passed over."""
    lower = path.lower()
    if lower.endswith(".ipynb"):
        named = _notebook_named(content)
        second = None if named is not None else _normalised(content, json_escapes=True)
        named = named if second is None else _notebook_named(second)
        # the cells' sources as the JSON reader decodes them, searched as Python and as JavaScript or TypeScript (a notebook of
        # either kernel; JSON's escapes, `\"` around a module among them, undone; review F10)
        cells = None if named is not None else _notebook_sources(content)
        return named or (_source_named(cells) if cells is not None else None) or _class_named(_PYTHON_CLASS, content, second) \
            or _class_named(_JS_CLASS, content, second)
    if lower.endswith(PYTHON_SUFFIXES):
        text = _python_bytes(content)  # a notebook is JSON (UTF-8); a `.py` file is read in its coding (review F3)
        content = content if text is None else text
        named = _python_named(content)
        second = None if named is not None else _normalised(content)
        named = named if second is None else _python_named(second)
        return named or _class_named(_PYTHON_CLASS, content, second) or (NOT_TOLD if text is None else None)
    content = js_bytes(content)
    named = _js_named(content)
    if named is not None:
        return named
    second = _js_unescaped(content.decode("utf-8", "replace")).encode("utf-8", "replace") if b"\\" in content else None
    named = _js_named(second) if second is not None else None
    return named or _class_named(_JS_CLASS, content, second)


def may_import_framework(path: str, content: bytes) -> bool:
    return framework_module_named(path, content) is not None
