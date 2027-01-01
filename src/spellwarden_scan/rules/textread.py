"""Engine 1.34.0 (text reading model spec 3.2 to 3.5, 3.8): what the text rules share when they read a syntax tree. A unit, the
statement list it stands in, a binding and the places it reaches, a loop, and a name or a literal as the language reads it
(NFKC identifiers in Python, decoded escapes, shell quote removal). Every definition is a shape of the tree, so "linked or not" is
decided by the tree alone. Pure; no bound of its own (the scan's budget is `textparse`, and the walks are iterative).

The language names are those of `textmap`: `python`, `javascript` (also `typescript` and `tsx`), `bash`."""
from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from spellwarden_scan import split_words
from spellwarden_scan._parse_guard import marks_line, one_string
from spellwarden_scan._unicode import normal_form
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
                path: str | None = None, limit: int = 0) -> Iterator[Any]:
    """`node`, then every node under it, in document order and without recursion. A node whose type is in `stop` is yielded and
    not entered (its children are not visited). With a meter each node weighs one. `limit`: no more nodes than that. A `TreeCursor` walks: a node
    keeps the list that `node.children` gives for as long as it lives, and with it every node below."""
    cursor, read = node.walk(), 1
    if meter is not None:
        meter.tick(1, path)
    yield node
    enter = True
    while not limit or read < limit:
        if not (enter and cursor.goto_first_child()):
            while not cursor.goto_next_sibling():
                if not cursor.goto_parent():
                    return
        read += 1
        current = cursor.node
        if meter is not None:
            meter.tick(1, path)
        yield current
        enter = not stop or current.type not in stop


def named_nodes(root: Any, meter: Meter | None = None, path: str | None = None) -> list[Any]:
    """`root` and the nodes under it that have a name in the grammar, and those the text lacks, in document order; signs and keywords, more than half of a
    tree, are left out. A `TreeCursor` walks it: `node.children` would keep the nodes it gives as long as `node` lives. Each node of the tree weighs one."""
    found, cursor = [root], root.walk()
    if meter is not None:
        meter.tick(1, path)
    while True:
        if not cursor.goto_first_child():
            while not cursor.goto_next_sibling():
                if not cursor.goto_parent():
                    return found
        node = cursor.node
        if node.is_named or node.is_missing:
            found.append(node)
        if meter is not None:
            meter.tick(1, path)


def parent_index(root: Any, meter: Meter | None = None, path: str | None = None) -> dict[int, Any]:
    """Spec 6: `{node.id: parent node}` for every named node of the tree under `root` (the root maps to None), built by one walk of a
    `TreeCursor` (each step is O(1); the pinned `tree-sitter` finds `node.parent` by descending from the root, which costs the
    node's depth). `up` asks the tree for the parent of a sign or a keyword. With a meter each node weighs one."""
    index: dict[int, Any] = {root.id: None}
    cursor = root.walk()
    stack = [root]
    if meter is not None:
        meter.tick(1, path)
    while True:
        if cursor.goto_first_child():
            node = cursor.node
            if node.is_named:
                index[node.id] = stack[-1]
            stack.append(node)
        else:
            while not cursor.goto_next_sibling():
                if not cursor.goto_parent():
                    return index
                stack.pop()
            node = cursor.node
            stack[-1] = node
            if node.is_named:
                index[node.id] = stack[-2]
        if meter is not None:
            meter.tick(1, path)


def up(node: Any, index: dict[int, Any] | None = None) -> Any:
    """The parent of `node`: from `index` when it holds the node, else `node.parent` (a node outside the indexed tree)."""
    if index is not None and node.id in index:
        return index[node.id]
    return node.parent


def within(node: Any, outer: Any, index: dict[int, Any] | None = None) -> bool:
    """Whether `node` is `outer` or lies under it."""
    return outer.start_byte <= node.start_byte and node.end_byte <= outer.end_byte and (
        node == outer or any(parent == outer for parent in ancestors(node, index)))


def ancestors(node: Any, index: dict[int, Any] | None = None) -> Iterator[Any]:
    """The parents of `node`, nearest first."""
    parent = up(node, index)
    while parent is not None:
        yield parent
        parent = up(parent, index)


def _token_end(parent: Any, token: str) -> int | None:
    """The end byte of the first child token of type `token` of `parent`, None when it has none. The children are walked with a
    cursor up to that token and not listed whole (a branch of a thousand statements has a thousand children)."""
    cursor = parent.walk()
    if cursor.goto_first_child():
        while True:
            child = cursor.node
            if child is not None and child.type == token:
                return child.end_byte
            if not cursor.goto_next_sibling():
                break
    return None


def _after(parent: Any, node: Any, token: str, memo: dict | None = None) -> bool:
    """Whether `node` stands after the first child token of type `token` of `parent` (a bash `if` or `case` body). `memo` holds the
    end of that token for each parent a caller asks about many times (the floor asks for each error node of one branch)."""
    if memo is None:
        end = _token_end(parent, token)
    else:
        key = (parent.id, token)
        if key not in memo:
            memo[key] = _token_end(parent, token)
        end = memo[key]
    return end is not None and node.start_byte >= end


def list_child(lang: str, parent: Any, node: Any, memo: dict | None = None) -> bool:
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
            return _after(parent, node, "then", memo) and node.type != "elif_clause" and node.type != "else_clause"
        if parent.type == "case_item":
            return _after(parent, node, ")", memo)
    return False


def unit_of(lang: str, node: Any, memo: dict | None = None, index: dict[int, Any] | None = None) -> Any:
    """Spec 3.2: the unit `node` stands in: the child of a statement list that holds it, which for a compound statement is its
    header (the nested lists are units of their own). `index` is the tree's parent index (`parent_index`). With a `memo` every
    node passed on the climb is recorded with the unit found: the unit is the first node on the climb whose parent lists it, so
    every node on the way has the same unit and each node is climbed once for the whole scan (spec 6)."""
    path: list[Any] = []
    while True:
        if memo is not None and ("unit", node.id) in memo:
            node = memo[("unit", node.id)]
            break
        parent = up(node, index)
        if parent is None or list_child(lang, parent, node, memo):
            break
        path.append(node)
        node = parent
    if memo is not None:
        for passed in path:
            memo[("unit", passed.id)] = node
    return node


def error_rows(lang: str, root: Any, meter: Meter | None = None, path: str | None = None) -> list[tuple[int, int]]:
    """Spec 3.5: the rows `(first, last)` of every error or missing region of a tree, each widened to the unit it stands in (the
    whole statement list when no unit encloses it), for the floor to read. Only the nodes that hold an error are entered."""
    rows: list[tuple[int, int]] = []
    memo: dict = {}
    pending = [root]
    while pending:
        node = pending.pop()
        if meter is not None:
            meter.tick(1, path)
        if node.is_error or node.is_missing:
            unit = unit_of(lang, node, memo)
            last = unit.end_point[0] if unit.end_point[1] > 0 else max(unit.start_point[0], unit.end_point[0] - 1)
            rows.append((unit.start_point[0], last))
        elif node.has_error:
            pending.extend(reversed(node.children))
    return _coalesced(rows)


def _coalesced(rows: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The row ranges sorted, with identical, overlapping and adjacent ranges merged, so the floor reads each row once."""
    merged: list[tuple[int, int]] = []
    for first, last in sorted(rows):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return merged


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
    return normal_form("NFKC", text(node))


# The parts of a dotted name that are read. A longer chain is asked for at every one of its members: its name is its last parts behind
# `UNREAD`, which stands for the front.
NAME_PARTS = 64
UNREAD = "?"


def py_dotted(node: Any, aliases: dict[str, str] | None = None) -> str | None:
    """`os.environ` of an attribute chain on identifiers, each part NFKC; None for anything else, and of a chain of more than
    `NAME_PARTS` the last ones behind `UNREAD`. `aliases` maps the first name through one alias level (`import os as o`: `o` is `os`)."""
    parts: list[str] = []
    while node is not None and node.type == "attribute" and len(parts) < NAME_PARTS:
        attribute = node.child_by_field_name("attribute")
        if attribute is None:
            return None
        parts.append(py_identifier(attribute))
        node = node.child_by_field_name("object")
    if len(parts) == NAME_PARTS and node is not None and node.type == "attribute":
        return ".".join([UNREAD, *reversed(parts)])
    if node is None or node.type != "identifier":
        return None
    name = py_identifier(node)
    return ".".join([(aliases or {}).get(name, name), *reversed(parts)])


def _literal(source: str) -> Any:
    """`ast.literal_eval` of one string literal; an escape Python warns about (`\\d` in a string) reads as itself, quietly. A text with
    too many combining marks in a row is refused when a name may hold them (`_parse_guard`). One string literal never is: the parser
    leaves its text as it is, and a value not read would hide the command it holds."""
    if marks_line(source) is not None and not one_string(source):
        raise ValueError("too many combining marks in a row outside a string")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.literal_eval(source)


def _joined(node: Any, pieces: dict[str, Any]) -> str | None:
    """The text of `+` of constants, in brackets or not, read without recursion: a sum can have more pieces than Python has frames.
    `pieces` gives for a kind of node what its text is; any other kind is no constant."""
    found: list[str] = []
    waits = [node]
    while waits:
        each = waits.pop()
        kind = each.type
        if kind in pieces:
            value = pieces[kind](each)
            if value is None:
                return None
            found.append(value)
        elif kind == "parenthesized_expression":
            inner = kids(each)
            if len(inner) != 1:
                return None
            waits.append(inner[0])
        elif kind in ("binary_operator", "binary_expression"):
            sign, left, right = (each.child_by_field_name(field) for field in ("operator", "left", "right"))
            if sign is None or left is None or right is None or text(sign) != "+":
                return None
            waits += (right, left)
        elif kind == "concatenated_string":
            waits.extend(reversed(kids(each)))
        else:
            return None
    return "".join(found)


def _py_literal(node: Any) -> str | None:
    literal = text(node)
    prefix = _STRING_PREFIX.match(literal).group(0).lower()
    if "f" in prefix or any(child.type == "interpolation" for child in node.children):
        return None
    try:
        value = _literal(literal)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return None
    return value if isinstance(value, str) else value.decode("latin-1") if isinstance(value, bytes) else None


def py_string(node: Any) -> str | None:
    """The value of a Python string expression, None when it is not a constant: a string or bytes literal with its escapes
    decoded, adjacent literals, and `+` of constants."""
    return _joined(node, {"string": _py_literal})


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
    """`process.env` of a member chain, or `process["env"]`, each name escape-decoded; None for anything else, and of a chain
    of more than `NAME_PARTS` the last ones behind `UNREAD`."""
    parts: list[str] = []
    while node is not None and len(parts) <= NAME_PARTS:
        kind = node.type
        if kind == "identifier":
            return ".".join([js_identifier(node), *reversed(parts)])
        if kind == "parenthesized_expression":
            inner = kids(node)
            node = inner[0] if len(inner) == 1 else None
        elif kind in ("member_expression", "subscript_expression"):
            part = node.child_by_field_name("property" if kind == "member_expression" else "index")
            value = None if part is None else js_identifier(part) if kind == "member_expression" else js_string(part)
            if value is None:
                return None
            parts.append(value)
            node = node.child_by_field_name("object")
        else:
            return None
    return ".".join([UNREAD, *reversed(parts)]) if node is not None else None


def _js_literal(node: Any) -> str | None:
    if any(child.type == "template_substitution" for child in node.children):
        return None
    return "".join(js_unescape(text(child)) for child in node.children if child.type in ("string_fragment", "escape_sequence"))


def js_string(node: Any) -> str | None:
    """The value of a JavaScript string expression: a string literal or a template literal with no substitution, escapes decoded,
    and `+` of such constants; None otherwise."""
    return _joined(node, {"string": _js_literal, "template_string": _js_literal})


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
    if kind in ("word", "number", "extglob_pattern"):  # a glob or a brace expansion is a set of words, not a literal (S7)
        return None if _is_pattern(text(node)) else _unslash(text(node))
    if kind == "regex":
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
        whole = text(node)
        if "{" in whole and _WORKED_OUT.search(whole) is None:  # `{a,b}{c,d}.txt`: many pieces of plain text, read as the one text they are
            return None if _is_pattern(whole) else whole
        pieces = [sh_value(child, resolve) for child in node.children]
        if any(piece is None for piece in pieces):
            return None
        # a brace expansion is split over several words (`{`, `b,c`, `}`): the unquoted text is read as one, a quoted piece masked
        unquoted = "".join(text(child) if child.type in ("word", "number", "extglob_pattern") else "x" * len(piece or "")
                           for child, piece in zip(node.children, pieces, strict=True))
        return None if _is_pattern(unquoted) else "".join(pieces)  # type: ignore[arg-type]
    if kind == "simple_expansion":
        name = next((text(child) for child in node.children if child.type in ("variable_name", "special_variable_name")), "")
        return resolve(name) if resolve is not None and name else None
    if kind == "expansion":
        return _expansion(node, resolve)
    if kind in ("command_name",):
        inner = kids(node)
        return sh_value(inner[0], resolve) if len(inner) == 1 else None
    return None


_WORKED_OUT = re.compile(r"[\\'\"$`()<>]")  # a quote, a backslash or something the shell works out
_GLOB_META = re.compile(r"[*?\[]")
_BRACE_EXPANSION = re.compile(r"\{[^{}]*(?:,|\.\.)[^{}]*\}")


def _is_pattern(raw: str) -> bool:
    """An unquoted word with a glob metacharacter (`*`, `?`, `[`) or a brace expansion (`{a,b}`, `{1..3}`) that no backslash escapes."""
    bare = re.sub(r"\\.", "", raw, flags=re.DOTALL) if "\\" in raw else raw
    return _GLOB_META.search(bare) is not None or _BRACE_EXPANSION.search(bare) is not None


def _unslash(raw: str) -> str:
    """An unquoted word with its backslashes removed; one at the end of a line goes together with the line break."""
    return re.sub(r"\\(?:\n|(.))", lambda found: found[1] or "", raw, flags=re.DOTALL) if "\\" in raw else raw


def _dq_unescape(raw: str) -> str:
    """Double-quoted text: a backslash escapes only `$`, a backquote, `"` and `\\`; one at the end of a line goes together with the line break."""
    return re.sub(r'\\(?:\n|([$`"\\]))', lambda found: found[1] or "", raw) if "\\" in raw else raw


def _is_default(node: Any) -> bool:
    """The sign between a name and its default; the text of a long node is not read for it."""
    return node.end_byte - node.start_byte <= 2 and text(node) in (":-", "-", ":=", "=")


def _expansion(node: Any, resolve: Resolver | None) -> str | None:
    """`${NAME}` and its defaults: `${NAME:-URL}`, `${NAME-URL}` and `${NAME:=URL}` give the value of NAME, or the default (a
    literal) when NAME has no value; the default is the value the shell uses when the name is unset or empty. Any other form is
    None."""
    inner = [child for child in node.children if child.type not in ("${", "}")]
    names = [child for child in inner if child.type in ("variable_name", "special_variable_name")]
    if len(names) != 1:
        return None
    name = text(names[0])
    operator = next((text(child) for child in inner if child.type == "operator" or _is_default(child)), None)
    value = resolve(name) if resolve is not None else None
    if operator is None:
        return value
    if operator not in (":-", "-", ":=", "="):
        return None
    index = next(number for number, child in enumerate(inner) if _is_default(child))
    rest = inner[index + 1:]
    if value:
        return value
    values = [sh_value(child) for child in rest]  # each once: a default inside a default is read again by every one around it
    return None if None in values else "".join(values)  # type: ignore[arg-type]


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

SHELL_WRAPPERS = frozenset(("env", "exec", "command", "builtin", "time", "nohup", "nice", "sudo", "doas", "timeout", "xargs", "setsid",
                            "stdbuf", "ionice", "taskset", "chroot"))


@dataclass(frozen=True)
class WrapperOptions:
    """The options a wrapper is known to have (S8). `flags` and `values` are short option letters (a value option takes the rest of
    its word or the next word), `optional` short letters whose value is only ever attached (`xargs -i`); `long_flags`, `long_values`
    (`--name=VALUE` or `--name VALUE`) and `long_optional` (`--name[=VALUE]`) are long names; `operands` the words after the options
    that are not the command (`timeout DURATION`); `numeric` an option `-5` (`nice -5`); `assignments` `NAME=value` words before the
    command. An option not listed here leaves the command unknown."""
    flags: str = ""
    values: str = ""
    optional: str = ""
    long_flags: tuple[str, ...] = ()
    long_values: tuple[str, ...] = ()
    long_optional: tuple[str, ...] = ()
    operands: int = 0
    numeric: bool = False
    assignments: bool = False


WRAPPER_OPTIONS = {
    "env": WrapperOptions("i0v", "uCSa", "", ("ignore-environment", "null", "debug", "list-signal-handling"),
                          ("unset", "chdir", "split-string", "argv0"), ("block-signal", "default-signal", "ignore-signal"),
                          assignments=True),
    "exec": WrapperOptions("cl", "a"),
    "command": WrapperOptions("pvV"),
    "builtin": WrapperOptions(),
    "time": WrapperOptions("apvVq", "fo", "", ("append", "portability", "verbose", "quiet"), ("format", "output")),
    "nohup": WrapperOptions(),
    "nice": WrapperOptions("", "n", "", (), ("adjustment",), numeric=True),
    "sudo": WrapperOptions("AbEeHiKklnPSsVvB", "ugpUCDhrtRTac", "",
                           ("askpass", "background", "bell", "edit", "list", "login", "non-interactive", "preserve-groups",
                            "remove-timestamp", "reset-timestamp", "set-home", "shell", "stdin", "validate"),
                           ("chdir", "chroot", "close-from", "command-timeout", "group", "host", "other-user", "prompt", "role",
                            "type", "user"), ("preserve-env",), assignments=True),
    "doas": WrapperOptions("nsL", "uC"),
    "timeout": WrapperOptions("v", "sk", "", ("foreground", "preserve-status", "verbose"), ("signal", "kill-after"), operands=1),
    "xargs": WrapperOptions("0oprtx", "ILnPdEsa", "iel", ("null", "open-tty", "interactive", "no-run-if-empty", "verbose", "exit",
                                                          "show-limits"),
                            ("max-args", "max-procs", "delimiter", "max-chars", "arg-file", "process-slot-var"),
                            ("replace", "eof", "max-lines")),
    "setsid": WrapperOptions("cfw", "", "", ("ctty", "fork", "wait")),
    "stdbuf": WrapperOptions("", "ioe", "", (), ("input", "output", "error")),
    "ionice": WrapperOptions("t", "cnpPu", "", ("ignore",), ("class", "classdata", "pid", "pgid", "uid")),
    "taskset": WrapperOptions("acp", "", "", ("all-tasks", "cpu-list", "pid"), operands=1),
    "chroot": WrapperOptions("", "", "", ("skip-chdir",), ("userspec", "groups"), operands=1),
}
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
    unknown: bool = False  # a wrapper option the code does not know: `name` is None, `words` the rest; a rule reports toward U, never a pass
    head: Any = None  # the node of the command word (`$(VENV)/bin/pip`), None when no node is it (a wrapper with no command)


def shell_words(args: list[Any], resolve: Resolver | None = None) -> list[str | None]:
    """The values of shell word nodes after quote removal (None where a word holds an expansion `resolve` cannot give)."""
    return [sh_value(arg, resolve) for arg in args]


def _split(value: str | None) -> list[str] | None:
    """The words an `env -S` value is split into, None when `env` would do more than split it (an escape, a variable or a comment)
    or when it is not a literal or has an unclosed quote: the line `env` runs is not read."""
    if value is None or re.search(r"[$#\\]", value):
        return None
    try:
        return split_words.split(value)
    except ValueError:
        return None


class _SplitWord:
    """The word `env -S` makes of a piece of its value, standing in the argument list in place of a tree node: a raw string of the
    piece (so `sh_value` gives the piece itself, whatever characters it holds) that takes every other attribute from the node of the
    `-S` word it came from. A consumer reading `sh_value(arg)` therefore reads the piece, never the text of the option."""
    type = "raw_string"
    children: list[Any] = []
    named_children: list[Any] = []

    def __init__(self, origin: Any, word: str) -> None:
        self._origin = origin
        self.text = ("'" + word + "'").encode("utf-8")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._origin, name)


def _take_options(wrapper: str, args: list[Any], words: list[str | None]) -> tuple[int, bool, list[Any], list[str | None], bool]:
    """`(index, clears, args, words, unknown)` for the words after a wrapper: `index` of the first word that is not an option, an
    operand or an assignment of the wrapper (the command), `clears` for an `env` that ignores the environment, `args` and `words`
    the line after the wrapper in which the value of an `env -S` is spliced in at its own place (its words, each with the node of the
    `-S` word, are read with the options and assignments of `env` like the rest of the line), `unknown` when an option is not one
    the wrapper is known to have or the value of `-S` is not a literal."""
    spec = WRAPPER_OPTIONS[wrapper]
    args, words = list(args), list(words)
    index, operands, clears, done = 0, spec.operands, False, False
    splices = 0
    unknown = False

    def value_of(attached: str, at: int) -> tuple[str | None, int]:
        if attached:
            return attached, at + 1
        return (words[at + 1] if at + 1 < len(words) else None), at + 2

    def splice(start: int, value: str | None, following: int) -> bool:
        """Replace the words `start` to `following` (the `-S` and its value) by the split value, to be read again from `start`."""
        nonlocal splices
        pieces = _split(value)
        splices += 1
        if pieces is None or splices > _WRAPPER_DEPTH:
            return False
        words[start:following] = pieces
        args[start:following] = [_SplitWord(args[start], piece) for piece in pieces]
        return True

    while index < len(words):
        word = words[index]
        if word is None:
            break
        if not done and word == "--":
            index, done = index + 1, True
        elif not done and word.startswith("--"):
            name, equals, attached = word[2:].partition("=")
            if name in spec.long_flags or name in spec.long_optional:
                clears = clears or (wrapper == "env" and name == "ignore-environment")
                index += 1
            elif name in spec.long_values:
                value, following = value_of(attached if equals else "", index)
                if wrapper == "env" and name == "split-string":
                    if not splice(index, value, following):
                        index, unknown = following, True
                        break
                else:
                    index = following
            else:
                unknown = True
                break
        elif not done and spec.numeric and word.startswith("-") and word[1:].isdigit():  # `nice -5`
            index += 1
        elif not done and word.startswith("-") and word != "-":
            start, index = index, index + 1
            for position, letter in enumerate(word[1:], 1):
                if letter in spec.flags:
                    clears = clears or (wrapper == "env" and letter == "i")
                elif letter in spec.optional:
                    break
                elif letter in spec.values:
                    value, index = value_of(word[position + 1:], index - 1)
                    if wrapper == "env" and letter == "S":
                        if splice(start, value, index):
                            index = start
                        else:
                            unknown = True
                    break
                else:  # an option letter the wrapper does not have: what follows starts at that word
                    index, unknown = start, True
                    break
            if unknown:
                break
        elif wrapper == "env" and word == "-" and not done:  # a lone `-` is `-i`
            clears, index = True, index + 1
        elif spec.assignments and ASSIGNMENT_WORD.match(word):
            index += 1
        elif operands:
            operands -= 1
            index += 1
        else:
            break
    return index, clears, args, words, unknown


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
    cmd = Cmd(node, base_name(first) if first else None, args, shell_words(args, resolve), head=name_node)
    depth = 0
    while cmd.name in SHELL_WRAPPERS and depth < _WRAPPER_DEPTH:
        depth += 1
        wrapper = cmd.name
        index, clears, spliced_args, spliced_words, unknown = _take_options(wrapper, cmd.args, cmd.words)
        args, words = spliced_args[index:], spliced_words[index:]
        if unknown:  # an option the code does not know: what follows is unknown, never read as a command (toward reporting)
            return Cmd(cmd.node, None, args, words, wrapper, unknown=True)
        if not words:
            return Cmd(cmd.node, wrapper, [], [], wrapper, clears)
        first = words[0]
        cmd = Cmd(cmd.node, base_name(first) if first else None, args[1:], words[1:], wrapper, head=args[0])
    if cmd.name in SHELL_WRAPPERS:  # more wrappers than `_WRAPPER_DEPTH`: read as the environment, toward reporting, never a pass
        return Cmd(cmd.node, "env", [], [], "depth")
    return cmd
