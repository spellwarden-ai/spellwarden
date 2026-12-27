"""2.0.0, for SW-SKL-004: decoded text that a fixed program takes as data. `base64 -d | python3 -m json.tool` and
`| python3 -c 'import json, sys; print(json.load(sys.stdin)["sub"])'` hold a decoder and the name of an interpreter, and nothing that was
decoded runs: the program is written out, and what comes through the pipe is its input.

`weight` proves that of a whole command or gives nothing. The command is one pipeline whose every sign is read (`_stages`); behind the decoder
stand only programs that print, and a Python program there is read as a tree in which every name, member and call is on a list
(`fixed_program`). Where the program is such a one and the command around it is not read whole (it stands in `$(...)`, its output goes to a file),
the line is `MARKED`: shown low, and a threshold judges it as before."""
from __future__ import annotations

import ast
import re
from collections.abc import Collection
from functools import lru_cache

LOW, MARKED = "low", "marked"
_LINE = 4000  # characters; a longer command proves nothing
_PROGRAM = 2000
_DECODES = re.compile(r"base64 (?:-d|--decode|-D)\b|b64decode\(|openssl enc -d|xxd -r|gunzip -c|\bzcat\b", re.IGNORECASE)
# programs that print what comes in, or a part of it, and start nothing; `sed` and `awk` can start a command
_PRINTS = frozenset({"jq", "head", "tail", "cut", "tr", "grep", "wc", "cat", "nl", "fold", "od", "strings", "hexdump", "base64", "rev"})
_WRITES = re.compile(r"-\w*o\w*|--output(?:=.*)?")  # `base64 -d -o FILE`
_STARTS = re.compile(r"\b(?:sudo|doas|env|xargs|exec|eval|source|nohup|time|parallel|ssh|su|watch|find|tee|(?:ba|z|k|da|fi)?sh|node|deno|bun|perl|ruby|php|lua|osascript|pwsh|powershell)\b", re.IGNORECASE)
_PYTHON = re.compile(r"python(?:3(?:\.\d{1,2})?)?")
_PIPED_PYTHON = re.compile(r"\|\s{0,20}python(?:3(?:\.\d{1,2})?)?\s{1,20}(?:-m\s{1,9}json\.tool\b(?![\w./-])|-c\s{0,9}(?:'([^']{0,2000})'|\"((?:[^\"\\$`]|\\[^\n]){0,2000})\"))")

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
def fixed_program(text: str) -> frozenset[str] | None:
    """The modules that a Python program takes in, when it does nothing but work on text and print it; None for any other. Every node is of a listed kind,
    every name is a listed function, a module or one the program gives a value itself, and every member is on a list."""
    if len(text) > _PROGRAM:
        return None
    try:
        nodes = [*ast.walk(ast.parse(text.strip()))]
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    if not all(isinstance(node, _NODES) for node in nodes):
        return None
    modules: set[str] = set()
    taken: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            if any(one.asname is not None or one.name not in _MEMBERS for one in node.names):
                return None
            modules.update(one.name for one in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in _MEMBERS or any(one.asname is not None or one.name not in _MEMBERS[node.module] for one in node.names):
                return None
            modules.add(node.module)
            taken.update(one.name for one in node.names)
    heads = {name.partition(".")[0] for name in modules}
    given = {node.id for node in nodes if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
    if given & (heads | taken | _FUNCTIONS):
        return None
    inside: set[int] = set()  # the parts of `urllib.parse.quote`, which are read with the whole
    for node in nodes:  # from the outside in, as `ast.walk` goes
        if isinstance(node, ast.Attribute) and id(node) not in inside:
            whole = _dotted(node)
            module = next((name for name in modules if whole is not None and whole.startswith(name + ".")), None)
            if module is not None:
                if whole is None or whole[len(module) + 1:].partition(".")[0] not in _MEMBERS[module] or any(part not in _METHODS for part in whole[len(module) + 1:].split(".")[1:]):
                    return None
                part = node
                while isinstance(part, ast.Attribute):
                    inside.add(id(part))
                    part = part.value
                inside.add(id(part))
            elif node.attr not in _METHODS:
                return None
        elif isinstance(node, ast.Name) and id(node) not in inside and node.id not in given | taken | _FUNCTIONS:
            return None
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print" and any(one.arg not in ("sep", "end", "flush") for one in node.keywords):
            return None
    return frozenset(heads)


def _dotted(node: ast.expr) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join((node.id, *reversed(parts))) if isinstance(node, ast.Name) else None


_SILENCED = re.compile(r"2>\s?/dev/null|2>&1")
_WORD = re.compile(r"""(?:[^\s"'\\|;&<>(){}`$#!*?\[\]~]|[*?~\[\]{}](?!\()|\$(?:\w+(?!\w)|\{\w+\})|(?<=[^\s])\#|'[^']*'|"(?:[^"\\`$]|\\[^\n]|\$(?:\w+(?!\w)|\{\w+\})|\$(?=[^\w({]))*")+""")


def _stages(text: str) -> list[list[str]] | None:
    """The words of each command of one pipeline, as they are written; None where any sign of the text is not read."""
    text = _SILENCED.sub(" ", text.strip())
    stages: list[list[str]] = [[]]
    at = 0
    while at < len(text):
        if text[at].isspace():
            at += 1
        elif text[at] == "|" and text[at + 1:at + 2] not in ("|", "&") and stages[-1]:
            stages.append([])
            at += 1
        elif text[at] == "#" and (not at or text[at - 1].isspace()):
            break
        elif (word := _WORD.match(text, at)) is not None:
            stages[-1].append(word[0])
            at = word.end()
        else:
            return None
    return stages if all(stages) else None


def _text_of(word: str) -> str | None:
    """What a word that is one quotation holds, when the shell puts nothing into it."""
    if len(word) > 1 and word[0] == word[-1] == "'" and "'" not in word[1:-1]:
        return word[1:-1]
    if len(word) > 1 and word[0] == word[-1] == '"' and not re.search(r"[$`]|(?<!\\)\"", word[1:-1]):
        return re.sub(r"\\([\"\\])", r"\1", word[1:-1])
    return None


def _takes_data(words: list[str]) -> frozenset[str] | None:
    """The modules of a Python command that is a fixed program, None for any other command."""
    if not _PYTHON.fullmatch(words[0]):
        return None
    if words[1:3] == ["-m", "json.tool"] and all(re.fullmatch(r"--(?:sort-keys|no-ensure-ascii|compact|tab|no-indent)", word) for word in words[3:]):
        return frozenset({"json"})
    program = _text_of(words[2]) if len(words) == 3 and words[1] == "-c" else None
    return None if program is None else fixed_program(program)


def weight(text: str, files: Collection[str] = ()) -> str:
    """`LOW` for a command that is read whole and only prints what it decodes, `MARKED` where each interpreter of it is such a program and the
    command around it is not read, empty for any other. `files`: the paths of the package, as a module of its own could stand in the place of `json`."""
    if len(text) > _LINE or "python" not in text:
        return ""
    modules: set[str] = set()
    stages = _stages(text)
    decoded = False
    proven = stages is not None
    for words in stages or ():
        taken = _takes_data(words)
        decoded = decoded or _DECODES.search(" ".join(words)) is not None
        if taken is not None:
            modules |= taken
        elif words[0].startswith("-") or "=" in words[0] or _STARTS.search(" ".join(words)) is not None or _PYTHON.fullmatch(words[0]) or decoded and (words[0] not in _PRINTS or words[0] == "base64" and any(map(_WRITES.fullmatch, words))):
            proven = False
    if proven and modules and not any(_shadows(path, modules) for path in files):
        return LOW
    programs = [*_PIPED_PYTHON.finditer(text)]
    if not programs:
        return ""
    for found in programs:
        program = found[1] if found[1] is not None else re.sub(r"\\([\"\\])", r"\1", found[2]) if found[2] is not None else None
        if program is not None and fixed_program(program) is None:
            return ""
    return MARKED


def rest(text: str) -> str:
    """The command without its fixed programs: what else starts something in it is still read."""
    return _PIPED_PYTHON.sub("| ", text)


def _shadows(path: str, modules: Collection[str]) -> bool:
    parts = path.replace("\\", "/").split("/")
    return any(part.partition(".")[0] in modules and (part.endswith((".py", ".pyc", ".so", ".pyd")) or part in modules) for part in parts)


__all__ = ["LOW", "MARKED", "fixed_program", "rest", "weight"]
