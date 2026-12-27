"""2.0.0, for SW-SKL-004: decoded text that a fixed program takes as data. `base64 -d | python3 -m json.tool` and
`| python3 -c 'import json, sys; print(json.load(sys.stdin)["sub"])'` hold a decoder and the name of an interpreter, and as the line reads nothing that
was decoded runs: the program is written out, and what comes through the pipe is its input.

That is how the line reads and no proof. A function, an alias, `PATH` or a module of the package can give each of its words another meaning. So
`as_data` only says that the finding may be shown at low, and a threshold judges it as before. It says so when every command of the line, before and
behind the decoder and inside `$(...)`, is a program of a closed list that starts no other one, or Python with a program in which every name, member and
call is on a list (`fixed_program`). One command more, a name out of a variable or a sign that is not read, and the finding keeps its weight."""
from __future__ import annotations

import ast
import re
from functools import lru_cache
from typing import Any

from spellwarden_scan.rules import textmap, textread

_LINE = 4000  # characters; a longer command proves nothing
_PROGRAM = 2000
# programs that start no other one: they give a text, or print what comes in or a part of it. `sed`, `awk`, `find`, `less` and `xargs` can start a command
_STARTS_NOTHING = frozenset({"cat", "tr", "cut", "head", "tail", "sort", "uniq", "wc", "grep", "echo", "printf", "base64", "jq", "nl", "fold", "od", "rev", "xxd", "curl", "az", "aws", "gcloud", "openssl"})
_STARTS_ONE = re.compile(r"--co")  # `sort --compress-program=...`, also cut short
_PYTHON = re.compile(r"python(?:3(?:\.\d{1,2})?)?")
_OPTIONS = re.compile(r"--(?:sort-keys|no-ensure-ascii|compact|tab|no-indent)")

_FUNCTIONS = frozenset({"print", "len", "str", "int", "float", "bool", "bytes", "bytearray", "repr", "sorted", "list", "dict", "set", "tuple", "range", "enumerate", "zip", "min", "max", "sum", "any", "all", "isinstance",
                        "reversed", "round", "abs", "ord", "chr", "Exception", "ValueError", "KeyError"})
# what the program may take from a module, by the module's whole name: a module gives away others (`json.codecs`), so nothing else is taken
_MEMBERS = {
    "json": frozenset({"load", "loads", "dumps", "JSONDecodeError"}), "sys": frozenset({"stdin", "exit"}), "binascii": frozenset({"unhexlify", "hexlify", "a2b_base64"}),
    "base64": frozenset({"b64decode", "urlsafe_b64decode", "standard_b64decode", "b32decode", "b16decode", "b64encode", "urlsafe_b64encode"}),
    "urllib.parse": frozenset({"quote", "unquote", "quote_plus", "unquote_plus", "urlencode", "parse_qs", "parse_qsl"}), "html": frozenset({"escape", "unescape"}), "zlib": frozenset({"decompress"}), "gzip": frozenset({"decompress"}),
}
_METHODS = frozenset({"get", "items", "keys", "values", "decode", "encode", "split", "rsplit", "strip", "lstrip", "rstrip", "replace", "join", "read", "readline", "readlines", "buffer", "startswith", "endswith", "splitlines", "upper",
                      "lower", "hex", "title", "count", "find", "index", "ljust", "rjust", "zfill", "append", "extend", "partition", "rpartition"})
_NODES = (ast.Module, ast.Import, ast.ImportFrom, ast.alias, ast.Expr, ast.Assign, ast.Name, ast.Constant, ast.Attribute, ast.Call, ast.keyword, ast.Subscript, ast.Slice, ast.JoinedStr, ast.FormattedValue, ast.List, ast.Tuple,
          ast.Dict, ast.Set, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.comprehension, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.IfExp, ast.If, ast.For, ast.Starred, ast.Pass,
          ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.expr_context)


@lru_cache(512)
def fixed_program(text: str) -> bool:
    """Whether a Python program does nothing but work on text and print it. Every node is of a listed kind,
    every name is a listed function, a module or one the program gives a value itself, and every member is on a list."""
    if len(text) > _PROGRAM:
        return False
    try:
        nodes = [*ast.walk(ast.parse(text.strip()))]
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    if not all(isinstance(node, _NODES) for node in nodes):
        return False
    modules: set[str] = set()
    taken: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            if any(one.asname is not None or one.name not in _MEMBERS for one in node.names):
                return False
            modules.update(one.name for one in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in _MEMBERS or any(one.asname is not None or one.name not in _MEMBERS[node.module] for one in node.names):
                return False
            modules.add(node.module)
            taken.update(one.name for one in node.names)
    heads = {name.partition(".")[0] for name in modules}
    given = {node.id for node in nodes if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
    if given & (heads | taken | _FUNCTIONS):
        return False
    inside: set[int] = set()  # the parts of `urllib.parse.quote`, which are read with the whole
    for node in nodes:  # from the outside in, as `ast.walk` goes
        if isinstance(node, ast.Attribute) and id(node) not in inside:
            whole = _dotted(node)
            module = next((name for name in modules if whole is not None and whole.startswith(name + ".")), None)
            if module is not None:
                if whole is None or whole[len(module) + 1:].partition(".")[0] not in _MEMBERS[module] or any(part not in _METHODS for part in whole[len(module) + 1:].split(".")[1:]):
                    return False
                part = node
                while isinstance(part, ast.Attribute):
                    inside.add(id(part))
                    part = part.value
                inside.add(id(part))
            elif node.attr not in _METHODS:
                return False
        elif isinstance(node, ast.Name) and id(node) not in inside and node.id not in given | taken | _FUNCTIONS:
            return False
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print" and any(one.arg not in ("sep", "end", "flush") for one in node.keywords):
            return False
    return True


def _dotted(node: ast.expr) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join((node.id, *reversed(parts))) if isinstance(node, ast.Name) else None


def _text_of(word: str) -> str | None:
    """What a word that is one quotation holds, when the shell puts nothing into it."""
    if len(word) > 1 and word[0] == word[-1] == "'" and "'" not in word[1:-1]:
        return word[1:-1]
    if len(word) > 1 and word[0] == word[-1] == '"' and not re.search(r"[$`]|(?<!\\)\"", word[1:-1]):
        return re.sub(r"\\([\"\\])", r"\1", word[1:-1])
    return None


def _takes_data(words: list[str]) -> bool:
    """Whether the words behind `python3` give it a fixed program."""
    if words[:2] == ["-m", "json.tool"]:
        return all(map(_OPTIONS.fullmatch, words[2:]))
    program = _text_of(words[1]) if len(words) == 2 and words[0] == "-c" else None
    return program is not None and fixed_program(program)


def as_data(text: str) -> bool:
    """Whether the line reads as one that only prints what it decodes: every command of it is on the list, and one or more is Python with a fixed program."""
    if len(text) > _LINE or "python" not in text:
        return False
    root: Any = textmap.Source("", "bash", "bash", text, 1, None).root
    if root is None or root.has_error:
        return False
    fixed = 0
    for node in textread.descendants(root):
        if node.type == "function_definition":
            return False
        if node.type != "command":
            continue
        parts = node.named_children
        if not parts or parts[0].type != "command_name":  # a variable is set for it, or a file is given before its name
            return False
        name, words = textread.text(parts[0]), [textread.text(part) for part in parts[1:]]
        if _PYTHON.fullmatch(name) is not None:
            if not _takes_data(words):
                return False
            fixed += 1
        elif name not in _STARTS_NOTHING or name == "sort" and any(map(_STARTS_ONE.match, words)):
            return False
    return fixed > 0


__all__ = ["as_data", "fixed_program"]
