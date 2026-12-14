"""Engine 1.34.0 (text reading model spec 3.2 to 3.5, 3.8): what the text rules share when they read a syntax tree. A unit, the
statement list it stands in, a binding and the places it reaches, a loop, and a name or a literal as the language reads it
(NFKC identifiers in Python, decoded escapes, shell quote removal). Every definition is a shape of the tree, so "linked or not" is
decided by the tree alone. Pure; no bound of its own (the scan's budget is `textparse`, and the walks are iterative).

The language names are those of `textmap`: `python`, `javascript` (also `typescript` and `tsx`), `bash`."""
from __future__ import annotations

import ast
import re
import unicodedata
import warnings
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from spellwarden_scan.deadline import Meter

LISTS = {
    "python": frozenset(("module", "block")),
    "javascript": frozenset(("program", "statement_block", "switch_case", "switch_default")),
    "bash": frozenset(("program", "compound_statement", "do_group", "else_clause")),
}
FUNCTIONS = {
    "python": frozenset(("function_definition", "lambda")),
    "javascript": frozenset(("function_declaration", "function_expression", "function", "arrow_function", "method_definition",
                             "generator_function_declaration", "generator_function")),
    "bash": frozenset(("function_definition",)),
}
COMMENTS = frozenset(("comment",))


def family(lang: str) -> str:
    """The family of a tree's language: JavaScript, TypeScript and TSX read alike."""
    return "javascript" if lang in ("javascript", "typescript", "tsx") else lang


def text(node: Any) -> str:
    """A node's source text."""
    return node.text.decode("utf-8", "replace")


def kids(node: Any) -> list[Any]:
    """The named children of `node` that are not comments."""
    return [child for child in node.children if child.is_named and child.type not in COMMENTS]


def descendants(node: Any, *, stop: frozenset[str] = frozenset(), meter: Meter | None = None,
                path: str | None = None) -> Iterator[Any]:
    """`node`, then every node under it, in document order and without recursion. A node whose type is in `stop` is yielded and
    not entered (its children are not visited). With a meter each node weighs one."""
    pending = [node]
    while pending:
        current = pending.pop()
        if meter is not None:
            meter.tick(1, path)
        yield current
        if current is node or current.type not in stop:
            pending.extend(reversed(current.children))


def within(node: Any, outer: Any) -> bool:
    """Whether `node` is `outer` or lies under it."""
    return outer.start_byte <= node.start_byte and node.end_byte <= outer.end_byte and (
        node == outer or any(parent == outer for parent in ancestors(node)))


def ancestors(node: Any) -> Iterator[Any]:
    """The parents of `node`, nearest first."""
    parent = node.parent
    while parent is not None:
        yield parent
        parent = parent.parent


def _after(parent: Any, node: Any, token: str) -> bool:
    """Whether `node` stands after the first child token of type `token` of `parent` (a bash `if` or `case` body)."""
    for child in parent.children:
        if child.type == token:
            return node.start_byte >= child.end_byte
    return False


def list_child(lang: str, parent: Any, node: Any) -> bool:
    """Spec 3.2: whether `node` is one child of a statement list: a statement of a module, a function body, a block, a shell
    file, a brace group, a `do` group or one branch of a bash `if` or `case`."""
    if not node.is_named or node.type in COMMENTS:
        return False
    kind = family(lang)
    if parent.type in LISTS[kind]:
        if kind == "javascript" and parent.type in ("switch_case", "switch_default"):
            return node.type.endswith(("_statement", "_declaration"))
        return True
    if kind == "bash":
        if parent.type in ("if_statement", "elif_clause"):
            return _after(parent, node, "then") and node.type != "elif_clause" and node.type != "else_clause"
        if parent.type == "case_item":
            return _after(parent, node, ")")
    return False


def unit_of(lang: str, node: Any) -> Any:
    """Spec 3.2: the unit `node` stands in: the child of a statement list that holds it, which for a compound statement is its
    header (the nested lists are units of their own)."""
    while True:
        parent = node.parent
        if parent is None or list_child(lang, parent, node):
            return node
        node = parent


def error_rows(lang: str, root: Any, meter: Meter | None = None, path: str | None = None) -> list[tuple[int, int]]:
    """Spec 3.5: the rows `(first, last)` of every error or missing region of a tree, each widened to the unit it stands in (the
    whole statement list when no unit encloses it), for the floor to read. Only the nodes that hold an error are entered."""
    rows: list[tuple[int, int]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        if meter is not None:
            meter.tick(1, path)
        if node.is_error or node.is_missing:
            unit = unit_of(lang, node)
            last = unit.end_point[0] if unit.end_point[1] > 0 else max(unit.start_point[0], unit.end_point[0] - 1)
            rows.append((unit.start_point[0], last))
        elif node.has_error:
            pending.extend(reversed(node.children))
    return rows


def list_of(lang: str, unit: Any) -> Any | None:
    """The statement-list node `unit` is a child of (None for a root)."""
    parent = unit.parent
    return parent if parent is not None and list_child(lang, parent, unit) else None


def function_of(lang: str, node: Any) -> Any | None:
    """The function, lambda or method `node` stands in, None at the top level."""
    kinds = FUNCTIONS[family(lang)]
    for parent in ancestors(node):
        if parent.type in kinds:
            return parent
    return None


def siblings_after(lang: str, unit: Any) -> list[Any]:
    """The units of the statement list of `unit` that come after it (for a bash `if` branch, the branch's own units)."""
    parent = list_of(lang, unit)
    if parent is None:
        return []
    return [child for child in kids(parent) if child.start_byte >= unit.end_byte and list_child(lang, parent, child)]


# --- names and literals as the language reads them (spec 3.8) ------------------------------------------------------------

_STRING_PREFIX = re.compile(r"^[A-Za-z]*")


def py_identifier(node: Any) -> str:
    """CPython reads every identifier in NFKC (PEP 3131): `ｏｓ` is `os`."""
    return unicodedata.normalize("NFKC", text(node))


def py_dotted(node: Any, aliases: dict[str, str] | None = None) -> str | None:
    """`os.environ` of an attribute chain on identifiers, each part NFKC; None for anything else. `aliases` maps the first name
    through one alias level (`import os as o`: `o` is `os`)."""
    if node.type == "identifier":
        name = py_identifier(node)
        return (aliases or {}).get(name, name)
    if node.type == "attribute":
        base = node.child_by_field_name("object")
        attribute = node.child_by_field_name("attribute")
        head = py_dotted(base, aliases) if base is not None else None
        return f"{head}.{py_identifier(attribute)}" if head is not None and attribute is not None else None
    return None


def _literal(source: str) -> Any:
    """`ast.literal_eval` of one string literal; an escape Python warns about (`\\d` in a string) reads as itself, quietly."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.literal_eval(source)


def py_string(node: Any) -> str | None:
    """The value of a Python string expression, None when it is not a constant: a string or bytes literal with its escapes
    decoded, adjacent literals, and `+` of constants."""
    kind = node.type
    if kind == "string":
        literal = text(node)
        prefix = _STRING_PREFIX.match(literal).group(0).lower()
        if "f" in prefix or any(child.type == "interpolation" for child in node.children):
            return None
        try:
            value = _literal(literal)
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            return None
        return value if isinstance(value, str) else value.decode("latin-1") if isinstance(value, bytes) else None
    if kind == "concatenated_string":
        parts = [py_string(child) for child in kids(node)]
        return None if any(part is None for part in parts) else "".join(parts)  # type: ignore[arg-type]
    if kind == "parenthesized_expression":
        inner = kids(node)
        return py_string(inner[0]) if len(inner) == 1 else None
    if kind == "binary_operator" and node.child_by_field_name("operator") is not None \
            and text(node.child_by_field_name("operator")) == "+":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        left_value = py_string(left) if left is not None else None
        right_value = py_string(right) if right is not None else None
        return left_value + right_value if left_value is not None and right_value is not None else None
    return None


def py_template(node: Any, hole: str) -> str | None:
    """A Python string with interpolation (an f-string) or a literal given to `.format`, as text in which each interpolation is
    `hole`: the literal parts are what the shell runs. None when `node` is not such a string."""
    if node.type != "string":
        return None
    pieces: list[str] = []
    for child in node.children:
        if child.type == "string_content":
            pieces.append(py_string_part(child))
        elif child.type == "interpolation":
            pieces.append(hole)
    return "".join(pieces) if pieces else ""


def py_string_part(node: Any) -> str:
    """The text of one `string_content` with its escapes decoded."""
    raw = text(node)
    try:
        return _literal('"""' + raw.replace('"""', '\\"""') + '"""') if "\\" in raw else raw
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return raw


_JS_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\\": "\\", "'": "'", '"': '"',
               "`": "`", "$": "$"}
_JS_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})|\\(\r\n|\n|\r)|\\(.)", re.DOTALL)


def js_unescape(raw: str) -> str:
    """A JavaScript string's escapes undone: `\\xHH`, `\\uHHHH`, `\\u{H...}`, `\\n` and the like, a line continuation, any other
    escaped character as itself."""

    def one(match: re.Match) -> str:
        brace, short, byte, newline, other = match.groups()
        if newline is not None:
            return ""
        if other is not None:
            return _JS_ESCAPES.get(other, other)
        digits = brace or short or byte
        try:
            return chr(int(digits, 16))
        except (ValueError, OverflowError):
            return ""

    return _JS_ESCAPE.sub(one, raw) if "\\" in raw else raw


def js_identifier(node: Any) -> str:
    """An identifier with its `\\u` escapes undone (the engine's `js_source._text` does the same)."""
    return js_unescape(text(node))


def js_dotted(node: Any) -> str | None:
    """`process.env` of a member chain, or `process["env"]`, each name escape-decoded; None for anything else."""
    kind = node.type
    if kind == "identifier":
        return js_identifier(node)
    if kind == "member_expression":
        base, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        head = js_dotted(base) if base is not None else None
        return f"{head}.{js_identifier(prop)}" if head is not None and prop is not None else None
    if kind == "subscript_expression":
        base, index = node.child_by_field_name("object"), node.child_by_field_name("index")
        head = js_dotted(base) if base is not None else None
        value = js_string(index) if index is not None else None
        return f"{head}.{value}" if head is not None and value is not None else None
    if kind == "parenthesized_expression":
        inner = kids(node)
        return js_dotted(inner[0]) if len(inner) == 1 else None
    return None


def js_string(node: Any) -> str | None:
    """The value of a JavaScript string expression: a string literal or a template literal with no substitution, escapes decoded,
    and `+` of such constants; None otherwise."""
    kind = node.type
    if kind == "string":
        return "".join(js_unescape(text(child)) for child in node.children if child.type in ("string_fragment", "escape_sequence"))
    if kind == "template_string":
        if any(child.type == "template_substitution" for child in node.children):
            return None
        return "".join(js_unescape(text(child)) for child in node.children if child.type in ("string_fragment", "escape_sequence"))
    if kind == "parenthesized_expression":
        inner = kids(node)
        return js_string(inner[0]) if len(inner) == 1 else None
    if kind == "binary_expression" and node.child_by_field_name("operator") is not None \
            and text(node.child_by_field_name("operator")) == "+":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        left_value = js_string(left) if left is not None else None
        right_value = js_string(right) if right is not None else None
        return left_value + right_value if left_value is not None and right_value is not None else None
    return None


def js_template(node: Any, hole: str) -> str | None:
    """A JavaScript template literal as text with each `${...}` replaced by `hole`; None when `node` is not one."""
    if node.type != "template_string":
        return None
    pieces: list[str] = []
    for child in node.children:
        if child.type in ("string_fragment", "escape_sequence"):
            pieces.append(js_unescape(text(child)))
        elif child.type == "template_substitution":
            pieces.append(hole)
    return "".join(pieces)


_ANSI_C = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|(.))", re.DOTALL)
_ANSI_C_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v",
                  "\\": "\\", "'": "'", '"': '"', "?": "?"}


def ansi_c(raw: str) -> str:
    """The body of an ANSI-C string `$'...'` with its escapes decoded (`\\x65nv` is `env`)."""

    def one(match: re.Match) -> str:
        hexa, short, long, octal, other = match.groups()
        try:
            if hexa:
                return chr(int(hexa, 16))
            if short or long:
                return chr(int(short or long, 16))
            if octal:
                return chr(int(octal, 8) % 256)
        except (ValueError, OverflowError):
            return ""
        return _ANSI_C_SIMPLE.get(other, "\\" + other)

    return _ANSI_C.sub(one, raw)


# A shell word's value: `resolve(name)` gives the value of `$name` or None; `default` of `${name:-default}` is used when the name
# has no value (an unset or empty name takes the default: spec 5, "Values")
Resolver = Callable[[str], str | None]


def sh_value(node: Any, resolve: Resolver | None = None) -> str | None:
    """The value of a shell word as the shell reads it after quote removal (spec 3.8): `e""nv`, `'env'`, `\\env` and `$'\\x65nv'`
    are `env`. A word with an expansion has a value only when `resolve` gives one (one binding, spec 3.2); None otherwise."""
    kind = node.type
    if kind in ("word", "number", "extglob_pattern", "regex"):
        return _unslash(text(node))
    if kind == "raw_string":
        return text(node)[1:-1]
    if kind == "ansi_c_string":
        body = text(node)
        return ansi_c(body[2:-1])
    if kind == "string":
        parts: list[str] = []
        for child in node.children:
            if child.type in ('"',):
                continue
            if child.type in ("string_content", "escape_sequence"):
                parts.append(_dq_unescape(text(child)))
            else:
                value = sh_value(child, resolve)
                if value is None:
                    return None
                parts.append(value)
        return "".join(parts)
    if kind == "concatenation":
        pieces = [sh_value(child, resolve) for child in node.children]
        return None if any(piece is None for piece in pieces) else "".join(pieces)  # type: ignore[arg-type]
    if kind == "simple_expansion":
        name = next((text(child) for child in node.children if child.type in ("variable_name", "special_variable_name")), "")
        return resolve(name) if resolve is not None and name else None
    if kind == "expansion":
        return _expansion(node, resolve)
    if kind in ("command_name",):
        inner = kids(node)
        return sh_value(inner[0], resolve) if len(inner) == 1 else None
    return None


def _unslash(raw: str) -> str:
    """An unquoted word with its backslashes removed."""
    return re.sub(r"\\(.)", r"\1", raw, flags=re.DOTALL) if "\\" in raw else raw


def _dq_unescape(raw: str) -> str:
    """Double-quoted text: a backslash escapes only `$`, a backquote, `"`, `\\` and a newline."""
    return re.sub(r'\\([$`"\\\n])', r"\1", raw) if "\\" in raw else raw


def _expansion(node: Any, resolve: Resolver | None) -> str | None:
    """`${NAME}` and its defaults: `${NAME:-URL}`, `${NAME-URL}` and `${NAME:=URL}` give the value of NAME, or the default (a
    literal) when NAME has no value; the default is the value the shell uses when the name is unset or empty. Any other form is
    None."""
    inner = [child for child in node.children if child.type not in ("${", "}")]
    names = [child for child in inner if child.type in ("variable_name", "special_variable_name")]
    if len(names) != 1:
        return None
    name = text(names[0])
    operator = next((text(child) for child in inner if child.type == "operator" or text(child) in (":-", "-", ":=", "=")), None)
    value = resolve(name) if resolve is not None else None
    if operator is None:
        return value
    if operator not in (":-", "-", ":=", "="):
        return None
    index = inner.index(next(child for child in inner if text(child) == operator))
    rest = inner[index + 1:]
    default = "".join(filter(None, (sh_value(child) for child in rest))) if rest and all(sh_value(child) is not None for child in rest) \
        else ("" if not rest else None)
    if value:
        return value
    return default


def base_name(path: str) -> str:
    """A command word with a path compared by its base name (`/usr/bin/env` is `env`, `./node_modules/.bin/npm` is `npm`)."""
    return path.rstrip("/").rsplit("/", 1)[-1]


@dataclass(frozen=True)
class Occurrence:
    """One finding of a text rule on a tree or on the floor: where (`path`, `line` of the file), why (`reason`: E1, U and Us of
    SW-SKL-039, U of SW-SKL-040), what it ends in (`sink`: print, write, send, or empty for an unproven one), the text it is read
    from as written (`text`, the fingerprint's input) and the words of the evidence."""
    path: str
    line: int
    reason: str
    sink: str
    text: str
    evidence: str


# --- shell commands after their wrappers (spec 5.2: a runner `env`, `sudo`, `exec`, ... is not the command) -------------------

SHELL_WRAPPERS = frozenset(("env", "exec", "command", "builtin", "time", "nohup", "nice", "sudo", "doas"))
SHELL_WRAPPER_VALUE_OPTIONS = {"env": ("-u", "--unset", "-C", "--chdir", "-S"), "sudo": ("-u", "-g", "-h", "-p", "-U", "-C", "-D"),
                               "doas": ("-u", "-C"), "nice": ("-n",), "time": ("-f", "-o")}
ASSIGNMENT_WORD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CLEARS_ENV = re.compile(r"^-[0iv]*i[0iv]*$")  # a short option cluster of `env` that holds `-i`
_WRAPPER_DEPTH = 8  # `sudo nice env env ...`: at most this many wrappers are taken off


@dataclass
class Cmd:
    """A shell command after its wrappers: `name` is the base name of the command word as the shell reads it (None when it holds an
    expansion), `args` the argument nodes after it, `words` their values (None for an expansion), `wrapper` the last wrapper taken
    off (empty for none)."""
    node: Any
    name: str | None
    args: list[Any]
    words: list[str | None]
    wrapper: str = ""
    clears_env: bool = False  # a runner `env` with `-i`, `--ignore-environment` or a lone `-` and no command: it prints only its assignments


def shell_words(args: list[Any], resolve: Resolver | None = None) -> list[str | None]:
    """The values of shell word nodes after quote removal (None where a word holds an expansion `resolve` cannot give)."""
    return [sh_value(arg, resolve) for arg in args]


def shell_command(node: Any, resolve: Resolver | None = None) -> Cmd | None:
    """The command of a `command` or `declaration_command` node with the wrappers taken off. A runner `env` with no command after
    it is returned as the command `env` (it prints the environment); `env A=1 cmd` is `cmd` with the wrapper `env`."""
    name_node = node.child_by_field_name("name")
    if node.type == "declaration_command":
        keyword = node.children[0] if node.children else None
        args = [kid for kid in node.children[1:] if kid.is_named and kid.type != "comment"]
        return Cmd(node, text(keyword) if keyword is not None else None, args, shell_words(args, resolve))
    args = [kid for kid in kids(node) if kid.type not in ("command_name", "file_redirect", "heredoc_redirect", "herestring_redirect",
                                                          "variable_assignment") and kid != name_node]
    first = sh_value(name_node, resolve) if name_node is not None else None
    cmd = Cmd(node, base_name(first) if first else None, args, shell_words(args, resolve))
    depth = 0
    while cmd.name in SHELL_WRAPPERS and depth < _WRAPPER_DEPTH:
        depth += 1
        wrapper, options = cmd.name, SHELL_WRAPPER_VALUE_OPTIONS.get(cmd.name, ())
        index = 0
        clears = False
        while index < len(cmd.words):
            word = cmd.words[index]
            if word is None:
                break
            if word in options:
                index += 2
            elif word.startswith("-") and word != "-":
                clears = clears or (wrapper == "env" and (_CLEARS_ENV.match(word) is not None or word == "--ignore-environment"))
                index += 1
            elif wrapper == "env" and ASSIGNMENT_WORD.match(word):
                index += 1
            else:
                break
        rest = cmd.args[index:]
        if not rest:
            return Cmd(cmd.node, wrapper, [], [], wrapper, clears)
        first = sh_value(rest[0], resolve)
        cmd = Cmd(cmd.node, base_name(first) if first else None, rest[1:], shell_words(rest[1:], resolve), wrapper)
    if cmd.name in SHELL_WRAPPERS:  # more wrappers than `_WRAPPER_DEPTH`: read as the environment, toward reporting, never a pass
        return Cmd(cmd.node, "env", [], [], "depth")
    return cmd
