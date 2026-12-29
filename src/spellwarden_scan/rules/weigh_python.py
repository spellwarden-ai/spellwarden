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
_FOR_THE_PARSERS = ("unicodedata", "html", "urllib", "base64", "binascii", "itertools", "time", "statistics", "random", "fractions", "decimal", "numbers", "bisect", "heapq", "hashlib", "xml", "io",
                    "_io", "codecs", "abc", "copy", "ipaddress", "string")
_OF_THE_PARSERS = re.compile(rf"(?:^|/)(?:{'|'.join(_FOR_THE_PARSERS)})"
                             r"(?:\.(?:py|pyc|pyd|so|[\w-]+\.so)|/(?:__init__|entities|parse|etree/\w{1,40})\.pyc?)\Z")
_NAMED = Sought(re.compile(r"(?<![\w-])(?:json|sys|re|csv|datetime|textwrap|enum|types|functools|collections|argparse|keyword|operator)\.py\b|\b(?:site|user)customize\b"))
_NAMED_FOR_THE_PARSERS = Sought(re.compile(rf"(?<![\w-])(?:{'|'.join(sorted({*_LOADED, *_FOR_THE_PARSERS}))})(?:\.(?:pyc?|pyd|so)\b|/(?:__init__|entities|parse|etree)\b)"))


def takes_a_modules_place(path: str) -> bool:
    return _SUCH_A_FILE.search(path) is not None


def takes_a_parsers_place(path: str) -> bool:
    """The same for every module that `only_parses` knows, and those that they load."""
    return takes_a_modules_place(path) or _OF_THE_PARSERS.search(path) is not None


def names_such_a_file(text: str) -> bool:
    return _NAMED.matches(text)


def names_a_parsers_file(text: str) -> bool:
    """The same for every module `takes_a_parsers_place` knows, also as a folder (`html/__init__`)."""
    return _NAMED_FOR_THE_PARSERS.matches(text)


def _parsed(text: str) -> ast.Module | None:
    if len(text) > _PROGRAM or "\0" in text:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def parses(text: str) -> bool:
    return _parsed(text) is not None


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


# For a mark, which a threshold judges as before: the modules of a program that takes data apart, and what it may take from each. A module holds the
# modules it loads itself (`json.codecs`), so nothing else is taken from one
_PARSERS = {
    "json": "load loads dump dumps JSONDecodeError", "sys": "stdin stdout stderr exit argv maxsize", "csv": "reader writer DictReader DictWriter QUOTE_ALL QUOTE_MINIMAL",
    "re": "findall finditer search match fullmatch sub subn split compile escape I M S X IGNORECASE MULTILINE DOTALL VERBOSE", "datetime": "datetime date time timedelta timezone",
    "textwrap": "shorten wrap fill indent dedent", "unicodedata": "name normalize category", "html": "unescape escape", "urllib.parse": "quote unquote urlparse urlencode parse_qs urljoin",
    "collections": "Counter defaultdict OrderedDict", "math": "ceil floor sqrt log log10 pi", "base64": "b64decode b64encode urlsafe_b64decode urlsafe_b64encode", "itertools": "chain groupby islice",
    "time": "time strftime gmtime localtime", "statistics": "mean median", "string": "ascii_letters digits printable", "io": "TextIOWrapper StringIO", "xml.etree.ElementTree": "parse fromstring"}
_NAMES = frozenset((*_CALLS, *_TYPES, "bool", "abs", "any", "all", "zip", "map", "filter", "reversed", "round", "repr", "ord", "chr", "hex", "tuple", "next", "iter", "bytes", "exit", "quit",
                    "Exception", "KeyError", "ValueError", "TypeError", "IndexError", "AttributeError", "StopIteration", "SystemExit", "BaseException"))
_OF_DATA = frozenset((*_METHODS, *(
    "read readline readlines write flush decode encode pop update copy count index find rfind extend insert sort reverse add discard isdigit isalpha title capitalize splitlines lstrip rstrip rsplit partition "
    "rpartition zfill ljust rjust center group groups groupdict start end span sub search match findall finditer fullmatch fromisoformat isoformat strftime strptime now utcnow today fromtimestamp "
    "utcfromtimestamp timestamp total_seconds utc days seconds year month day hour minute date most_common elements writerow writerows writeheader fieldnames setdefault union difference intersection "
    "issubset text attrib tag iter getroot iterfind findtext args msg lineno buffer").split()))
_TAKE_APART = frozenset(("json", "re", "csv", "html", "xml.etree.ElementTree"))
_ELSEWHERE = (ast.ClassDef, ast.AsyncFunctionDef, ast.With, ast.AsyncWith, ast.Await, ast.Global, ast.Nonlocal, ast.Delete)
_RUNS_TEXT = frozenset(("exec", "eval", "compile", "open", "getattr", "setattr", "delattr", "globals", "locals", "vars", "input", "breakpoint", "help", "object", "super", "type", "classmethod", "property"))


def _dotted(node: ast.AST) -> str:
    """`urllib.parse` for the attribute of a name, however long; empty for anything else."""
    names: list[str] = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(names)]) if isinstance(node, ast.Name) else ""


@functools.lru_cache(maxsize=256)
def only_parses(program: str) -> bool:
    """The program is a constant that takes data apart: from the modules it loads, and of all other values, it names only what is on a list. How it reads, and no proof."""
    tree = _parsed(program)
    if tree is None:
        return False
    nodes = list(ast.walk(tree))
    bound = {node.id for node in nodes if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)} | {node.arg for node in nodes if isinstance(node, ast.arg)}
    bound |= {node.name for node in nodes if isinstance(node, (ast.FunctionDef, ast.ExceptHandler)) and node.name}
    modules: dict[str, str] = {}  # what the program calls a module, and the module
    taken: set[str] = set()
    for node in nodes:
        if isinstance(node, _ELSEWHERE):
            return False
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _PARSERS:
                    return False
                modules[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in _PARSERS or any(alias.name not in _PARSERS[node.module].split() for alias in node.names):
                return False
            taken |= {alias.asname or alias.name for alias in node.names}
            modules[f" {node.module}"] = node.module
    roots = {name.partition(".")[0] for name in modules}
    if not _TAKE_APART & set(modules.values()) or bound & (_RUNS_TEXT | _NAMES | roots | taken) or taken & _RUNS_TEXT:
        return False  # what it prints is what it was handed, or a name stands for two things
    settled: set[int] = set()  # the names and attributes that take something from a module
    for node in nodes:
        if isinstance(node, ast.Attribute) and (module := modules.get(_dotted(node.value))) is not None:
            if node.attr not in _PARSERS[module].split():
                return False
            inner: ast.AST = node
            while isinstance(inner, ast.Attribute):
                settled.add(id(inner))
                inner = inner.value
            settled.add(id(inner))
    return not any(isinstance(node, ast.Attribute) and node.attr not in _OF_DATA or isinstance(node, ast.Name) and (node.id.startswith("__") or isinstance(node.ctx, ast.Load) and node.id not in bound | taken | _NAMES)
                   for node in nodes if id(node) not in settled)


__all__ = ["names_a_parsers_file", "names_such_a_file", "only_parses", "only_reads", "parses", "takes_a_modules_place", "takes_a_parsers_place"]
