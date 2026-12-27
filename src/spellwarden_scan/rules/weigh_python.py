"""What a piece of Python can do, by an allow list over its syntax tree (engine 2.0.0): `only_reads` answers for the program behind `python3 -c` that a
download is handed to (SW-SKL-007). Anything that is not on the lists, and any text that does not parse, is not known to be harmless."""
from __future__ import annotations

import ast
import functools
import re
import warnings

from spellwarden_scan.rules.may_match import Sought

_PROGRAM = 8000  # characters of a program behind `-c`
_MODULES = frozenset(("json", "sys", "re", "csv", "datetime", "textwrap"))
_CALLS = frozenset(("print", "len", "str", "int", "float", "sorted", "list", "dict", "set", "range", "enumerate", "sum", "min", "max", "isinstance"))
_TYPES = frozenset(("str", "int", "float", "list", "dict", "set"))  # named without a call, as in `isinstance(x, dict)`
_METHODS = frozenset(("get", "items", "keys", "values", "join", "split", "strip", "lower", "upper", "startswith", "endswith", "replace", "format", "append"))
_JSON = frozenset(("load", "loads", "dumps"))
_NODES = (
    ast.Module, ast.Import, ast.alias, ast.Assign, ast.AugAssign, ast.For, ast.While, ast.If, ast.Break, ast.Continue, ast.Pass, ast.Expr, ast.IfExp, ast.ListComp, ast.SetComp, ast.DictComp,
    ast.GeneratorExp, ast.comprehension, ast.JoinedStr, ast.FormattedValue, ast.Constant, ast.Name, ast.Tuple, ast.List, ast.Dict, ast.Set, ast.Subscript, ast.Slice, ast.BinOp, ast.BoolOp, ast.UnaryOp,
    ast.Compare, ast.Call, ast.keyword, ast.Starred, ast.Attribute, ast.operator, ast.boolop, ast.unaryop, ast.cmpop, ast.expr_context)
# the modules those six and `json.tool` load, themselves included, but for those Python has loaded before it looks into the folder it starts in: a file of
# that name there is loaded in their place
_LOADED = frozenset((
    "json", "sys", "re", "csv", "datetime", "textwrap", "enum", "types", "functools", "collections", "keyword", "operator", "reprlib", "copyreg", "locale",
    "sre_compile", "sre_parse", "sre_constants", "_weakrefset", "weakref", "string", "math", "numbers", "argparse", "gettext", "pathlib", "shutil", "runpy", "importlib", "pkgutil",
    "warnings", "contextlib", "typing", "struct", "_strptime", "calendar", "_pydatetime", "_colorize", "dataclasses", "inspect", "ast", "dis", "opcode", "linecache", "tokenize", "token"))
_SUCH_A_FILE = re.compile(rf"(?:^|/)(?:{'|'.join(sorted(_LOADED))})(?:\.(?:py|pyc|pyd|so|[\w-]+\.so)|/__init__\.pyc?)\Z")
_NAMED = Sought(re.compile(r"(?<![\w-])(?:json|sys|re|csv|datetime|textwrap|enum|types|functools|collections|argparse|keyword|operator)\.py\b|\b(?:site|user)customize\b"))


def takes_a_modules_place(path: str) -> bool:
    return _SUCH_A_FILE.search(path) is not None


def names_such_a_file(text: str) -> bool:
    return _NAMED.matches(text)


def _parsed(text: str) -> ast.Module | None:
    if len(text) > _PROGRAM or "\0" in text:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _standard_input(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "stdin" and isinstance(node.value, ast.Name) and node.value.id == "sys"


@functools.lru_cache(maxsize=256)
def only_reads(program: str) -> bool:
    """The whole program is a constant that reads JSON or text from standard input, picks from it and prints."""
    tree = _parsed(program)
    if tree is None:
        return False
    nodes = list(ast.walk(tree))
    if not all(isinstance(node, _NODES) for node in nodes):
        return False
    imported = [alias for node in nodes if isinstance(node, ast.Import) for alias in node.names]
    if any(alias.asname is not None or alias.name not in _MODULES for alias in imported):
        return False
    modules = {alias.name for alias in imported}
    bound = {node.id for node in nodes if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)}
    if bound & (_CALLS | _MODULES) or any("__" in name for name in bound):
        return False
    settled: set[int] = set()  # names and attributes that stand where the list allows them
    for node in nodes:
        if _standard_input(node):
            settled.update((id(node), id(node.value)))  # type: ignore[attr-defined]
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        called = node.func
        if isinstance(called, ast.Name) and called.id in _CALLS:
            settled.add(id(called))
        elif isinstance(called, ast.Attribute):
            of = called.value
            if isinstance(of, ast.Name) and of.id == "json" and called.attr in _JSON:
                settled.update((id(called), id(of)))
            elif called.attr == "read" and _standard_input(of) or called.attr in _METHODS:
                settled.add(id(called))
            else:
                return False
        else:
            return False
    for node in nodes:
        if isinstance(node, ast.Attribute):
            if id(node) not in settled:
                return False
            if isinstance(node.value, ast.Name) and node.value.id == "sys" and "sys" not in modules:
                return False
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and id(node) not in settled and node.id not in bound and node.id not in _TYPES:
            return False
    return True


# For a mark, which a threshold judges as before: what a program that takes data apart loads and names. No module here starts a program or opens a connection
_PARSERS = frozenset((*_MODULES, "unicodedata", "html", "urllib.parse", "collections", "math", "base64", "itertools", "time", "statistics", "string", "xml.etree.ElementTree"))
_NAMES = frozenset((*_CALLS, *_TYPES, "bool", "abs", "any", "all", "zip", "map", "filter", "reversed", "round", "repr", "ord", "chr", "hex", "tuple", "next", "iter", "type", "format", "bytes", "exit", "quit",
                    "Exception", "KeyError", "ValueError", "TypeError", "IndexError", "AttributeError", "StopIteration", "SystemExit", "BaseException"))


_TAKE_APART = frozenset(("json", "re", "csv", "html", "xml"))


@functools.lru_cache(maxsize=256)
def only_parses(program: str) -> bool:
    """The program is a constant that names nothing but modules and functions which take data apart: how it reads, and no proof."""
    tree = _parsed(program)
    if tree is None:
        return False
    nodes = list(ast.walk(tree))
    bound = {node.id for node in nodes if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)} | {node.arg for node in nodes if isinstance(node, ast.arg)}
    bound |= {node.name for node in nodes if isinstance(node, (ast.FunctionDef, ast.ExceptHandler)) and node.name}
    for node in nodes:
        if isinstance(node, ast.Import):
            if any(alias.name not in _PARSERS for alias in node.names):
                return False
            bound |= {alias.asname or alias.name.partition(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in _PARSERS:
                return False
            bound |= {alias.asname or alias.name for alias in node.names}
    if not bound & _TAKE_APART:
        return False  # what it prints is what it was handed
    return not any(isinstance(node, ast.Attribute) and (node.attr.startswith("_") or node.attr == "modules")
                   or isinstance(node, ast.Name) and (node.id.startswith("__") or isinstance(node.ctx, ast.Load) and node.id not in bound | _NAMES) for node in nodes)


__all__ = ["names_such_a_file", "only_parses", "only_reads", "takes_a_modules_place"]
