"""2.0.0: `.exec(` of a regular expression in JavaScript and TypeScript looks for a pattern and runs nothing. SW-SKL-014 leaves such a line out when
the syntax tree shows the regular expression: `0/1/i.exec(command)` reads like one and is none. A file that gives anything a member
called `exec`, or that names a prototype of its own, can have put another function in its place, and keeps every finding. A program that
hides the member behind a built name could as well call it by that name, which this rule never read: nothing is lost there."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textread

_CALLED = re.compile(r"\.\s*exec\s*\(")
# a prototype but the three whose methods programs call on other values, a line that `-->` makes a comment, which the grammar does not know, and an
# escape that spells a letter of `exec`
_REPLACED = re.compile(r"(?<!\bObject\.)(?<!\bArray\.)(?<!\bString\.)\bprototype\b|__proto__|\b[gs]etPrototypeOf\b|\bReflect\b|\bProxy\b|(?:^|\r|\u2028|\u2029|\*/)[^\S\r\n\u2028\u2029]*-->|\\(?:u\{?0*|x)(?:65|78|63)", re.I | re.M)
# What stands right before a regular expression, on its line, and before no division: a slash behind it opens one however the lines above are read. The
# grammar alone does not settle that: after a line break it takes some divisions for a regular expression that JavaScript divides by.
_OPENS = re.compile(r"(?:[=(\[,:;{&|?]|=>|(?<![\w$.#])return[ \t])[ \t]*(?:![ \t]*){0,4}\Z")
_Before = Callable[[Any], str]  # the text right before a node
_LANGUAGES = frozenset(textmap.JS_EXTENSIONS.values())


def _is_pattern(node: Any, before: _Before) -> bool:
    if node is not None and node.type == "new_expression":
        made = node.child_by_field_name("constructor")
        return made is not None and textread.text(made) == "RegExp"
    if node is None or node.type != "regex":
        return False
    return _OPENS.search(before(node)) is not None


def _is_given(nodes: list[Any]) -> bool:
    """Whether the program gives something a member called `exec`: `x.exec = f`, `{ exec }`, `{ exec: f }`, `exec() {}` in a class, or the name as a text."""
    for node in nodes:
        if node.type == "with_statement" or node.type == "string_fragment" and textread.text(node) == "exec" or node.type == "shorthand_property_identifier" and textread.text(node) == "exec":
            return True
        if node.type in ("property_identifier", "private_property_identifier") and textread.text(node) == "exec":
            member = node.parent
            if member.type != "member_expression" and not (member.type == "pair_pattern"):
                return True
            if member.type == "member_expression" and not (member.parent.type == "call_expression" and member.parent.child_by_field_name("function") == member):
                return True
    return False


def _names(nodes: list[Any], before: _Before) -> set[str]:
    """The names that hold a regular expression wherever the file writes them: each is declared with one, by `const`, and otherwise only asked for a member
    or handed on."""
    held: set[str] = set()
    other: set[str] = set()
    for node in nodes:
        if node.type not in ("identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"):
            continue
        name, parent = textread.text(node), node.parent
        if name == "RegExp" and parent.type == "new_expression":
            continue
        if parent.type == "variable_declarator" and parent.child_by_field_name("name") == node:
            constant = parent.parent.type == "lexical_declaration" and textread.text(parent.parent.children[0]) == "const"
            (held if constant and name not in held and _is_pattern(parent.child_by_field_name("value"), before) else other).add(name)
        elif not (parent.type == "member_expression" and parent.child_by_field_name("object") == node or parent.type == "arguments"):
            other.add(name)
    return set() if "RegExp" in other else held - other


def _found(source: textmap.Source) -> Iterator[tuple[int, int]]:
    nodes = list(textread.descendants(source.root, meter=source.meter, path=source.path))
    if _is_given(nodes):
        return
    names: set[str] | None = None
    parsed, first = source.root.text, source.root.start_byte

    def before(node: Any) -> str:
        at = node.start_byte - first
        return parsed[max(0, at - 60):at].decode("utf-8", "replace")
    for node in nodes:
        if node.type != "call_expression":
            continue
        called = node.child_by_field_name("function")
        if called is None or called.type != "member_expression":
            continue
        asked, member = called.child_by_field_name("object"), called.child_by_field_name("property")
        if member is None or textread.text(member) != "exec":
            continue
        if asked.type == "identifier" and names is None:
            names = _names(nodes, before)
        if _is_pattern(asked, before) or asked.type == "identifier" and textread.text(asked) in (names or ()):
            row, column = member.start_point[0], member.start_point[1]
            yield source.first_line + row, column


def of(package: Package, path: str) -> frozenset[tuple[int, int]]:
    """The line and the byte of the line of each `exec` in a file that is a regular expression's own."""
    held = package.shared.setdefault("regex_exec", {})
    if path not in held:
        found: set[tuple[int, int]] = set()
        for source in textmap.sources(package):
            if source.path != path or source.lang not in _LANGUAGES or source.nested or source.doubtful or not _CALLED.search(source.text):
                continue
            text = source.text
            if _REPLACED.search(text) or source.root is None or source.root.has_error:
                continue
            found.update(_found(source))
        held[path] = frozenset(found)
    return held[path]
