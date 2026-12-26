"""Engine 2.0.0 (`flow`): which names hold a piece of one entry in the body of a loop over the lines of a file or the entries of a
mapping. A condition that chooses an entry by its name (`if key == "API_KEY":`) says as much of every other piece of the same entry.

It is read from the tree of the body alone, once, before the body is followed, and not from the order things are found in: a name
is a piece when everything the body gives it is cut from other pieces, at least once in a place every round passes, and nothing
outside the body can write to it. Whatever is not one of the shapes below makes the name no piece, and the finding stays."""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from spellwarden_scan.rules import textread

SIZE = 6000  # nodes of a body that are read: a longer one has no pieces
_NAMES = 60  # names of it that are looked at
# methods whose result is cut from what they are called on, whatever they are given
_CUTS = frozenset({"strip", "lstrip", "rstrip", "split", "rsplit", "partition", "rpartition", "splitlines", "lower", "upper", "casefold", "removeprefix", "removesuffix", "expandtabs", "encode", "decode",
                   "group", "groups", "groupdict", "trim", "trimStart", "trimEnd", "slice", "substring", "substr", "toLowerCase", "toUpperCase", "toString", "at", "shift", "pop"})
_FINDS = frozenset({"match", "search", "fullmatch", "exec", "matchAll"})
_PUTS_IN = frozenset({"replace", "replaceAll"})  # cut from what they are called on when what they put in is written there
_ADDS = frozenset({"append", "extend", "insert", "add", "update", "setdefault", "push", "unshift", "splice", "set", "fill"})  # and that put something else into a list of pieces
_CASTS = frozenset({"str", "String", "decodeURIComponent"})
_LITERALS = frozenset({"string", "integer", "float", "true", "false", "none", "null", "undefined", "number", "regex", "template_string"})
_WRAPS = frozenset({"parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression", "await", "await_expression"})
_TARGETS = frozenset({"identifier", "pattern_list", "tuple_pattern", "list_pattern", "array_pattern"})
_LEAVES = frozenset({"continue_statement", "return_statement", "break_statement", "raise_statement", "throw_statement"})
_BLOCKS = frozenset({"block", "statement_block"})
_FUNCTIONS = textread.FUNCTIONS["python"] | textread.FUNCTIONS["javascript"] | {"class_definition", "class_declaration", "class"}


def leaves(node: Any) -> bool:
    """Whether a branch ends the round, the function or the program."""
    while node is not None and node.type in (*_BLOCKS, "expression_statement"):
        node = (textread.kids(node) or [None])[-1]
    return node is not None and node.type in _LEAVES


def _literal(node: Any) -> bool:
    return node is not None and node.type in _LITERALS and not any(child.type in ("interpolation", "template_substitution") for child in node.children)


def piece_of(node: Any, pieces: Iterable[str]) -> str:
    """The piece an expression is cut from (`line.split("=")[0]`), empty when it is anything else."""
    for _ in range(40):
        if node is None:
            return ""
        kind = node.type
        if kind == "identifier":
            name = textread.text(node)
            return name if name in pieces else ""
        if kind in ("call", "call_expression"):
            function, arguments = node.child_by_field_name("function"), node.child_by_field_name("arguments")
            if function is None:
                return ""
            args = textread.kids(arguments)[:4] if arguments is not None else []
            if function.type in ("attribute", "member_expression"):
                method = textread.text(function.child_by_field_name("attribute") or function.child_by_field_name("property"))
                if method in _FINDS and (found := next((found for arg in args if (found := piece_of(arg, pieces))), "")):
                    return found
                if method not in _CUTS and method not in _FINDS and not (method in _PUTS_IN and len(args) > 1 and _literal(args[1])):
                    return ""
                node = function.child_by_field_name("object")
            elif textread.text(function) in _CASTS and args:
                node = args[0]
            else:
                return ""
        elif kind in ("attribute", "member_expression", "subscript_expression"):
            node = node.child_by_field_name("object")
        elif kind == "subscript":
            node = node.child_by_field_name("value")
        elif kind in _WRAPS:
            node = (textread.kids(node) or [None])[0]
        else:
            return ""
    return ""


def _cut(node: Any, pieces: Iterable[str]) -> bool:
    """Whether everything an expression can be is a piece, or written there."""
    if node is None:
        return False
    if _literal(node) or piece_of(node, pieces):
        return True
    kids = textread.kids(node)
    if node.type == "conditional_expression" and len(kids) == 3:
        return all(_cut(kid, pieces) for kid in ((kids[0], kids[2])))
    if node.type == "ternary_expression":
        return _cut(node.child_by_field_name("consequence"), pieces) and _cut(node.child_by_field_name("alternative"), pieces)
    if node.type in ("boolean_operator", "binary_expression") and len(kids) == 2 and textread.text(node.children[1]) in ("or", "||", "??", "and", "&&"):
        return all(_cut(kid, pieces) for kid in kids)
    return node.type in _WRAPS and len(kids) == 1 and _cut(kids[0], pieces)


def _names(target: Any) -> list[str] | None:
    """The names a target binds, None when it is not made of names alone."""
    if target is None or target.type not in _TARGETS:
        return None
    if target.type == "identifier":
        return [textread.text(target)]
    kids = textread.kids(target)
    return [textread.text(kid) for kid in kids] if all(kid.type == "identifier" for kid in kids) else None


def _passed(node: Any, body: Any) -> bool:
    """Whether every round that gets behind `node` has gone through it: it stands in the body itself, or in a `try` whose handlers leave."""
    while node.parent is not None:
        above = node.parent
        if above == body:
            return node.type in ("expression_statement", "assignment", "lexical_declaration", "try_statement", "with_statement")
        if above.type == "try_statement":
            handlers = [child for child in textread.kids(above) if child.type in ("except_clause", "except_group_clause", "catch_clause")]
            if node.type not in _BLOCKS or node != (above.child_by_field_name("body") or next((kid for kid in textread.kids(above) if kid.type in _BLOCKS), None)) \
                    or not all(leaves(next((kid for kid in reversed(textread.kids(handler)) if kid.type in _BLOCKS), None)) for handler in handlers):
                return False
        elif above.type not in ("expression_statement", "assignment", "lexical_declaration", "with_statement", *_BLOCKS):
            return False
        node = above
    return False


def pieces(header: list[str], body: Any, shared: Any) -> dict[str, Any]:
    """The names that hold a piece of the entry in `body`, each with the call that made it when there is only one (`m = PATTERN.match(line)`,
    whose truth says something of the entry). `shared` says whether a name can be written from outside the body."""
    given: dict[str, list[tuple[Any, bool, Any]]] = {}  # what a name is given; whether each round passes there
    refused: set[str] = set()
    declared: set[str] = set(header)

    def refuse(node: Any) -> None:
        if node is not None:
            refused.update(textread.text(part) for part in textread.descendants(node, limit=200) if part.type in ("identifier", "shorthand_property_identifier_pattern"))

    script = False
    for count, node in enumerate(textread.descendants(body, limit=SIZE + 1) if body is not None else ()):
        if count >= SIZE:
            return {}
        kind = node.type
        if kind in ("assignment", "assignment_expression", "variable_declarator", "named_expression"):
            script = script or kind in ("assignment_expression", "variable_declarator")
            left, right = node.child_by_field_name("left") or node.child_by_field_name("name"), node.child_by_field_name("right") or node.child_by_field_name("value")
            if kind == "variable_declarator":
                if node.parent.type == "lexical_declaration" and left is not None:
                    declared.update(_names(left) or ())
                if right is None:
                    continue
            names = _names(left)
            if names is None:
                refuse(left)
            elif right is not None:
                for name in names:
                    given.setdefault(name, []).append((right, kind != "named_expression" and _passed(node, body), node))
        elif kind in ("augmented_assignment", "augmented_assignment_expression", "for_statement", "for_in_statement", "for_in_clause"):
            refuse(node.child_by_field_name("left"))
        elif kind in _FUNCTIONS:
            refuse(node.child_by_field_name("name"))
            refuse(node.child_by_field_name("parameters") or node.child_by_field_name("parameter"))
        elif kind in ("with_item", "as_pattern", "as_pattern_target", "import_statement", "import_from_statement", "delete_statement", "global_statement", "nonlocal_statement", "case_pattern",
                      "exec_statement"):
            refuse(node)
        elif kind in ("call", "call_expression"):
            function = node.child_by_field_name("function")
            if function is not None and function.type in ("attribute", "member_expression") \
                    and textread.text(function.child_by_field_name("attribute") or function.child_by_field_name("property")) in _ADDS:
                refuse(function.child_by_field_name("object"))
        elif kind == "catch_clause":
            refuse(node.child_by_field_name("parameter"))
    found = {name for name in (*header, *given) if name not in refused and not shared(name) and (not script or name in declared)}
    found = set(list(found)[:_NAMES]) if len(found) > _NAMES else found
    while found:
        lost = {name for name in found if name in given and not all(_cut(right, found) for right, _, _ in given[name]) or name not in header and not any(passed for _, passed, _ in given[name])}
        if not lost:
            break
        found -= lost
    if not found.intersection(header):
        return {}
    return {name: given[name][0][0] if len(given.get(name, ())) == 1 and name not in header else None for name in found}


# --- the shell -----------------------------------------------------------------------------------------------------------

_WORD = r"(?<![\w$\{{!-]){0}(?![\w-])"


def shell_piece(node: Any, pieces: Iterable[str]) -> str:
    """The piece a word is, or is cut from (`"$key"`, `${line%%=*}`)."""
    match = re.fullmatch(r"[\"']?\$(?:(\w+)|\{(\w+)(?:(?:[%#]|\^|,)[^{}$`]*|:[0-9 :-]+)?\})[\"']?", textread.text(node).strip()) if node is not None else None
    name = (match[1] or match[2]) if match is not None else ""
    return name if name in pieces else ""


def shell_pieces(header: list[str], body: Any) -> frozenset[str]:
    """The same of a shell loop. Every other place that writes a name without its `$`, in the body or in a function of the file, can be
    one that gives it something else (`read key`, `printf -v key`, `unset key`)."""
    if body is None:
        return frozenset()
    text, root = textread.text(body), body
    if re.search(r"(?:^|[\s;&|(])(?:eval|source|\.)\s", text) or len(text) > 60_000:
        return frozenset()
    while root.parent is not None:
        root = root.parent
    given: dict[str, list[tuple[Any, bool]]] = {}
    for count, node in enumerate(textread.descendants(body, limit=SIZE + 1)):
        if count >= SIZE:
            return frozenset()
        if node.type == "variable_assignment" and (name := node.child_by_field_name("name")) is not None and name.type == "variable_name" and not any(child.type == "+=" for child in node.children):
            above = node.parent if node.parent.type == "declaration_command" else node
            given.setdefault(textread.text(name), []).append((node.child_by_field_name("value"), above.parent == body))
    functions = [textread.text(node) for node in textread.kids(root) if node.type == "function_definition" and not node.start_byte <= body.start_byte < node.end_byte][:200]
    found = set()
    for name in [*header, *given][:_NAMES]:
        word = re.compile(_WORD.format(re.escape(name)))
        bare = len(re.findall(rf"\b(?:local|declare|typeset)(?:\s+-\w+)*(?:\s+\w+)*?\s+{re.escape(name)}(?![\w=-])", text))
        if len(word.findall(text)) == len(given.get(name, ())) + bare and not any(word.search(one) and not re.search(rf"\b(?:local|declare|typeset)\b[^\n;]*\b{re.escape(name)}\b", one) for one in functions):
            found.add(name)

    def cut(value: Any) -> bool:
        return value is None or shell_piece(value, found) != "" or re.fullmatch(r"\"[^\"$`]*\"|'[^']*'|[\w.,/-]*", textread.text(value)) is not None

    while found:
        lost = {name for name in found if not all(cut(value) for value, _ in given.get(name, ())) or name not in header and not any(passed for _, passed in given[name])}
        if not lost:
            break
        found -= lost
    return frozenset(found) if found.intersection(header) else frozenset()
