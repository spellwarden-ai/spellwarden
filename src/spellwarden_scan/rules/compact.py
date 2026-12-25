"""1.49.0: a syntax tree as rows of numbers, for a reading that goes over a whole bundle more than once. A node object of the parser
costs some hundred bytes and each question to it a call into C; here a node is its index, in document order, and what a reading asks
again and again (the parent, the next sibling, the field, the kind) is one look into an array. The parser's own tree is dropped when
the rows are filled.

Only named nodes have a row, and comments have none. A string that holds no code (`${...}`, an f-string's `{...}`) is one row, its
parts are left out."""
from __future__ import annotations

import bisect
import re
from array import array
from typing import Any

from spellwarden_scan.deadline import Meter, TimeLimit
from spellwarden_scan.rules import textparse

_LEAVES = frozenset({"comment", "html_comment", "hash_bang_line", "string_start", "string_end", "escape_sequence"})
_CODE_IN_TEXT = frozenset({"template_substitution", "interpolation"})
_TEXTS = frozenset({"string", "template_string"})
_NONE = 0xFFFFFFFF
# what the largest file that is read (10 MiB) can hold as a dense bundle: published ones have up to 0.6 nodes and 0.14 of the signs a
# character. A text of single signs has more, and takes gigabytes of memory; the signs are counted before the parser reads it
MAX_NODES = 8_000_000
MAX_SIGNS = 2_500_000
_SIGNS = ";,([{."
_BREAK = re.compile(rb"\n")


class CompactTree:
    """`kind`, `parent`, `field`, `position` and `next` of a node by its index; index 0 is the root."""

    def __init__(self, grammar: str, text: str, path: str, meter: Meter | None) -> None:
        self.data = textparse.clean(text).encode("utf-8", "surrogatepass")
        self.meter, self.path = meter, path
        self.kinds = array("H")
        self.parents = array("I")
        self.fields = array("H")
        self.positions = array("I")
        self.nexts = array("I")
        self.starts = array("I")
        self.stops = array("I")
        self.ends = array("I")  # the index after the last node below
        self.signs: dict[int, str] = {}  # the operator of a binary expression
        language = textparse.language(grammar, path)
        self.kind_names = [language.node_kind_for_id(number) or "" for number in range(language.node_kind_count)] + ["ERROR"]
        self.field_names = [""] + [language.field_name_for_id(number) or "" for number in range(1, language.field_count + 1)]
        named = [language.node_kind_is_named(number) for number in range(language.node_kind_count)]
        if sum(text.count(sign) for sign in _SIGNS) > MAX_SIGNS:
            raise TimeLimit(path, "syntax_trees")
        root = textparse.parse(grammar, text, path, meter, seconds=textparse.PARSE_SECONDS + len(text) / 2**19)
        if root.descendant_count > MAX_NODES:
            raise TimeLimit(path, "syntax_trees")
        self._fill(root, named)
        self._children: dict[int, list[int]] = {}
        self._breaks: list[int] | None = None

    def _tick(self, weight: int) -> None:
        if self.meter is not None:
            self.meter.tick(weight, self.path)

    def _fill(self, root: Any, named: list[bool]) -> None:
        names, operator = self.kind_names, self.field_names.index("operator") if "operator" in self.field_names else -1
        cursor = root.walk()
        above: list[int] = []  # the open nodes
        last: list[int] = []  # the last child of each of them, or _NONE
        count: list[int] = []
        while True:
            node = cursor.node
            number = node.kind_id
            deeper = False
            # an ERROR node has a number past the table: it takes the last name
            number = min(number, len(names) - 1)
            kind = names[number]
            if (number == len(named) or named[number]) and kind not in _LEAVES:
                index = len(self.kinds)
                if not index & 1023:
                    self._tick(1024)
                self.kinds.append(number)
                self.fields.append(cursor.field_id or 0)
                self.starts.append(node.start_byte)
                self.stops.append(node.end_byte)
                self.nexts.append(_NONE)
                self.ends.append(index + 1)
                if above:
                    self.parents.append(above[-1])
                    self.positions.append(count[-1])
                    count[-1] += 1
                    if last[-1] != _NONE:
                        self.nexts[last[-1]] = index
                    last[-1] = index
                else:
                    self.parents.append(_NONE)
                    self.positions.append(0)
                whole = kind in _TEXTS and not any(child.type in _CODE_IN_TEXT for child in node.named_children)
                deeper = not whole and cursor.goto_first_child()
                if deeper:
                    above.append(index)
                    last.append(_NONE)
                    count.append(0)
            elif cursor.field_id == operator and above:
                self.signs[above[-1]] = node.type
            if deeper:
                continue
            while not cursor.goto_next_sibling():
                if not above or not cursor.goto_parent():
                    return
                self.ends[above.pop()] = len(self.kinds)
                last.pop()
                count.pop()

    # -- one node -------------------------------------------------------------------------------------------------------

    def __len__(self) -> int:
        return len(self.kinds)

    def kind(self, index: int) -> str:
        return self.kind_names[self.kinds[index]]

    def parent(self, index: int) -> int:
        """The index of the parent, -1 for the root."""
        above = self.parents[index]
        return -1 if above == _NONE else above

    def field(self, index: int) -> str:
        return self.field_names[self.fields[index]]

    def last(self, index: int) -> bool:
        """Whether nothing follows the node in its parent."""
        return self.nexts[index] == _NONE

    def line(self, index: int) -> int:
        if self._breaks is None:
            self._breaks = [match.start() for match in _BREAK.finditer(self.data)]
        return bisect.bisect_left(self._breaks, self.starts[index]) + 1

    def text(self, index: int, most: int | None = None) -> str:
        stop = self.stops[index]
        if most is not None:
            stop = min(stop, self.starts[index] + most)
        return self.data[self.starts[index]:stop].decode("utf-8", "replace")

    def child(self, index: int, *fields: str) -> int:
        """The first child with one of the fields, -1 without one. Only asked of kinds that have few children."""
        here = index + 1
        if here >= self.ends[index]:
            return -1
        while here != _NONE:
            if self.field_names[self.fields[here]] in fields:
                return here
            here = self.nexts[here]
        return -1

    def children(self, index: int) -> list[int]:
        """Every child in order, collected once."""
        found = self._children.get(index)
        if found is None:
            found = []
            here = index + 1 if index + 1 < self.ends[index] else _NONE
            while here != _NONE:
                found.append(here)
                here = self.nexts[here]
            self._tick(len(found))
            self._children[index] = found
        return found


__all__ = ["CompactTree"]
