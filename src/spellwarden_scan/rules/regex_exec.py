"""2.0.0: `.exec(` of a regular expression in JavaScript and TypeScript looks for a pattern and runs nothing. SW-SKL-014 says such a line at low when
the syntax tree shows the regular expression: `0/1/i.exec(command)` reads like one and is none. It does so only in a package whose JavaScript
files name `exec` for nothing but such calls, so that nothing can have put another function there by its name. A program that builds the name could as well
call it by that, which this rule never read: nothing is lost there."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textread

_CALLED = re.compile(r"\.\s*exec\s*\(")
# a prototype but the three whose methods programs call on other values, a line that `-->` makes a comment, which the grammar does not know, and an
# escape that spells a letter of `exec`
_ESCAPED = r"\\(?:u\{?0*|x)(?:65|78|63)"
_REPLACED = re.compile(r"(?<!\bObject\.)(?<!\bArray\.)(?<!\bString\.)\bprototype\b|__proto__|\b[gs]etPrototypeOf\b|\bReflect\b|\bProxy\b|(?:^|\r|\u2028|\u2029|\*/)[^\S\r\n\u2028\u2029]*-->|" + _ESCAPED, re.I | re.M)
# What stands right before a regular expression, on its line, and before no division: a slash behind it opens one however the lines above are read. The
# grammar alone does not settle that: after a line break it takes some divisions for a regular expression that JavaScript divides by.
_OPENS = re.compile(r"(?:[=(\[,:;{&|?]|=>|(?<![\w$.#])return[ \t])[ \t]*(?:![ \t]*){0,4}\Z")
_Before = Callable[[Any], str]  # the text right before a node
# `exec` as anything but the call of a member, and the prototype of regular expressions under any of its names
_ELSE = re.compile(r"(?<![\w$.])exec(?![\w$])|(?<![\w$])exec(?![\w$])(?!\s*\()|\b(?:RegExp|constructor)\s*\.\s*prototype\b|__proto__|PrototypeOf\s*\(\s*/|" + _ESCAPED)
# the same for `RegExp`; an escape that spells a letter ends it too
_NAMED_ELSE = re.compile(r"(?<!\bnew )(?<!\binstanceof )(?<![\w$])RegExp(?![\w$])|\\u\{?0*(?:4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a])", re.I)
# what a text of any other name could hold that Node loads as JavaScript all the same: another `exec`, or a prototype
_ELSEWHERE = re.compile(r"\bexec\s*(?:=(?!=)|:)|[\"'`]exec[\"'`]|\.\s*prototype\b|\bprototype\s*[:\]\"'`]|__proto__|PrototypeOf\b|" + _ESCAPED)
# what a regular expression is asked for and stays the one it is
_ASKED = frozenset(("exec", "test", "lastIndex", "source", "flags", "global", "ignoreCase", "multiline", "sticky", "unicode", "dotAll", "hasIndices"))
_LANGUAGES = frozenset(textmap.JS_EXTENSIONS.values())


def _is_pattern(node: Any, before: _Before, made: bool) -> bool:
    if node is not None and node.type == "new_expression":
        maker = node.child_by_field_name("constructor")
        return made and maker is not None and textread.text(maker) == "RegExp"
    if node is None or node.type != "regex":
        return False
    return _OPENS.search(before(node)) is not None


def _names(nodes: list[Any], before: _Before, made: bool) -> set[str]:
    """The names that hold a regular expression wherever the file writes them: each is declared with one, by `const`, and otherwise only asked for a member
    of `_ASKED`: what it is handed to could change it."""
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
            (held if constant and name not in held and _is_pattern(parent.child_by_field_name("value"), before, made) else other).add(name)
        elif not (parent.type == "member_expression" and parent.child_by_field_name("object") == node and textread.text(parent.child_by_field_name("property")) in _ASKED):
            other.add(name)
    return held - other


def _found(source: textmap.Source, made: bool) -> Iterator[tuple[int, int]]:
    nodes = list(textread.descendants(source.root, meter=source.meter, path=source.path))
    if any(node.type == "with_statement" for node in nodes):  # there a name can be anybody's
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
            names = _names(nodes, before, made)
        if _is_pattern(asked, before, made) or asked.type == "identifier" and textread.text(asked) in (names or ()):
            row, column = member.start_point[0], member.start_point[1]
            yield source.first_line + row, column


def _only_called(package: Package) -> tuple[bool, bool]:
    """Whether the texts name `exec` only to call it as a member, and `RegExp` only behind `new` and `instanceof`: every JavaScript text of the package,
    read or not, since files of one program share the prototype of regular expressions, and Node loads a file of any name. No use of the names is judged: another one ends it."""
    if "regex_exec_names" not in package.shared:
        spoken = [source for source in textmap.sources(package) if source.lang in _LANGUAGES]
        paths = {source.path for source in spoken}  # a file without an extension that starts Node is one of them
        texts = [unit.text for unit in package.text_files if unit.path in paths and not package._is_markdown(unit.path) or unit.path.lower().endswith(tuple(textmap.JS_EXTENSIONS))]
        texts += [source.text for source in spoken]
        others = [unit.text for unit in package.text_files if unit.path not in paths and not unit.path.lower().endswith(tuple(textmap.JS_EXTENSIONS))]
        ended = any(_ELSE.search(text) or _REPLACED.search(text) for text in texts) or any(map(_ELSEWHERE.search, others))
        package.shared["regex_exec_names"] = not ended, not any(map(_NAMED_ELSE.search, texts))
    names: tuple[bool, bool] = package.shared["regex_exec_names"]
    return names


def of(package: Package, path: str) -> frozenset[tuple[int, int]]:
    """The line and the byte of the line of each `exec` in a file that is a regular expression's own."""
    held = package.shared.setdefault("regex_exec", {})
    if path not in held:
        sources = [source for source in textmap.sources(package) if source.path == path and source.lang in _LANGUAGES and _CALLED.search(source.text)]
        called, made = _only_called(package) if sources else (False, False)
        found: set[tuple[int, int]] = set()
        for source in sources if called else ():
            if source.nested or source.doubtful or source.root is None or source.root.has_error:
                continue
            found.update(_found(source, made))
        held[path] = frozenset(found)
    return held[path]
