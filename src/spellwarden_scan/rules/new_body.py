"""2.0.0: a function of Python that is given another body: `f.__code__ = ...`, in any place that binds a value, or `setattr` with that
name. No public skill we hold does it. Read from the syntax tree, and the plain spellings from every line (`PLAIN`)."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import program_values, textmap, textread

NAME = "__code__"
_MAY = re.compile(r"__code__|setattr|\\[xuUN0-7]")
_WORDS = re.compile(r"\.\s{0,8}__code__\s{0,8}(?:=(?!=)|,|:)|setattr\b[^\n#]{0,400}__code__")
# the plain spellings, which a line is read for whatever holds it
PLAIN = re.compile(r"\.\s{0,8}__code__\s{0,8}=(?!=)|setattr(?:__)?\s{0,8}\([^\n#]{0,400}[\"']__code__[\"']")
_HOLDS = frozenset({"pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern", "parenthesized_expression", "tuple", "list", "expression_list",
                    "as_pattern_target", "list_splat"})
_BINDS = {"assignment": "left", "augmented_assignment": "left", "for_statement": "left", "for_in_clause": "left"}


def _bound(target: Any) -> bool:
    waits = [target]
    while waits:
        node = waits.pop()
        if node.type == "attribute":
            named = node.child_by_field_name("attribute")
            if named is not None and textread.py_identifier(named) == NAME:
                return True
        elif node.type in _HOLDS:
            waits.extend(textread.kids(node))
    return False


def _sets(call: Any) -> bool:
    function, given = call.child_by_field_name("function"), call.child_by_field_name("arguments")
    if function is None or given is None:
        return False
    named = function.child_by_field_name("attribute") if function.type == "attribute" else function
    if named is None or named.type != "identifier" or textread.py_identifier(named) not in ("setattr", "__setattr__"):
        return False
    try:
        return any(textread.py_string(each) == NAME for each in textread.kids(given)[:3])
    except program_values.FAULTS:  # a name nested as no person writes it
        return True


def lines(package: Package) -> frozenset[tuple[str, int]]:
    """The lines where it stands."""
    held = package.shared.get("new_body")
    if held is None:
        held = package.shared["new_body"] = frozenset(_lines(package))
    return held


def _lines(package: Package) -> Iterator[tuple[str, int]]:
    for source in textmap.sources(package):
        if source.lang == "python" and _MAY.search(source.text) is not None and source.root is not None:
            for node in textread.descendants(source.root, meter=source.meter, path=source.path):
                field = _BINDS.get(node.type)
                target = node.child_by_field_name(field) if field is not None else node if node.type == "as_pattern_target" else None
                if target is not None and _bound(target) or node.type == "call" and _sets(node):
                    yield source.path, source.line(node)
                elif node.type == "ERROR":
                    for row, line in enumerate(textread.text(node).split("\n")):
                        if _WORDS.search(line) is not None:
                            yield source.path, source.line(node) + row
