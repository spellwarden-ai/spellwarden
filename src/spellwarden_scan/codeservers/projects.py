"""Which directories are framework projects and which of their files are read (engine 1.31.0, spec 6.1). Every answer comes
from a path or a search of bytes, never from parsing: the step runs in every scan, and a manifest that does not parse still names
its framework. Pure."""
from __future__ import annotations

import re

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
_JS_IMPORT = re.compile(rb"""(['"])(@langchain/mcp-adapters|@openai/agents(?:-core)?)(?:/[^'"\n]*)?\1"""
                        rb"""|`(@langchain/mcp-adapters|@openai/agents(?:-core)?)(?:/[^`$\n]*)?`""")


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


def framework_module_named(path: str, content: bytes) -> str | None:
    """The framework module a candidate's text names in a possible import (the pre-filter of spec 6.1), None when it names none:
    then the file is not parsed."""
    lower = path.lower()
    if lower.endswith(".ipynb"):
        return _python_module_named(_NOTEBOOK_CONTINUED.sub(b" ", content), _NOTEBOOK_IMPORT_WORD)
    if lower.endswith(PYTHON_SUFFIXES):
        return _python_module_named(content.replace(b"\\\r\n", b" ").replace(b"\\\n", b" "), _IMPORT_WORD)
    match = _JS_IMPORT.search(content)
    if match is None:
        return None
    return (match.group(2) or match.group(3)).decode()


def may_import_framework(path: str, content: bytes) -> bool:
    return framework_module_named(path, content) is not None
