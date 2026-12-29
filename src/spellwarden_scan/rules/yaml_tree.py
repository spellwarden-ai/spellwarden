"""2.0.0: a YAML file as its own reader sees it, for what no row shows by itself: a value that stands under another name (`&name`, `*name`), a tag, a list
or a map between brackets. The readers of rows (`slot_commands`, `given_names`) read each file too, since many files with commands are no YAML that a reader
takes; what they cannot tell is said where this module has no tree either."""
from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Iterator
from typing import Any

import yaml

from spellwarden_scan.package import Package

MOST = 400_000  # letters of a file whose structure is read
KEYS = r"(?:run|script|cmd|cmds|command|commands|entry|entrypoint|shell|exec|args|runcmd|bootcmd|before_script|after_script|script_before|postStart|preStop|lifecycle_command)"  # below which commands stand
KEY = re.compile(KEYS, re.IGNORECASE)
MAY_HOLD = re.compile(KEYS + r"|\\", re.IGNORECASE)  # a name is written in full, or with an escape between quotes: a text with neither has no such key
_PAIRS = 200_000  # steps from a name to what stands below it, in one file


class _Loader(yaml.SafeLoader):
    """A name can be given again further down, and stands for the last text before it, and it can hold any letter: YAML allows both, and this reader of
    it did not."""

    def scan_anchor(self, TokenClass: Any) -> Any:  # noqa: N803 (the name it has there)
        start = self.get_mark()
        self.forward()
        length = 0
        while self.peek(length) not in "\0 \t\r\n\x85\u2028\u2029,[]{}":
            length += 1
        if not length:
            raise yaml.YAMLError("a name without letters")
        value = self.prefix(length)
        self.forward(length)
        return TokenClass(value, start, self.get_mark())

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        event = self.peek_event()
        if not isinstance(event, yaml.AliasEvent) and getattr(event, "anchor", None) is not None:
            self.anchors.pop(event.anchor, None)
        return super().compose_node(parent, index)


def documents(package: Package, path: str, text: str) -> list[yaml.Node] | None:
    """The trees of a file, None for one that is too long or that the YAML reader refuses."""
    held: dict[str, list[yaml.Node] | None] = package.shared.setdefault("yaml_trees", {})
    if path not in held:
        held[path] = None
        if len(text) <= MOST:
            if package.meter is not None:
                package.meter.tick(4 * len(text), path)
            try:
                held[path] = [node for node in yaml.compose_all(text, Loader=_Loader) if node is not None]
            except (yaml.YAMLError, RecursionError, ValueError):
                pass
    return held[path]


class Rows:
    """The rows of a file by the place of a letter: the YAML reader takes more letters for the end of a row than the file has."""

    def __init__(self, text: str) -> None:
        self._starts = [0, *itertools.accumulate(len(line) + 1 for line in text.split("\n"))]

    def of(self, index: int) -> int:
        return bisect.bisect_right(self._starts, index)


def fields(node: yaml.Node | None) -> dict[str, yaml.Node]:
    return {key.value: value for key, value in node.value if isinstance(key, yaml.ScalarNode)} if isinstance(node, yaml.MappingNode) else {}


def under(nodes: list[yaml.Node], keys: re.Pattern[str]) -> Iterator[yaml.ScalarNode | yaml.SequenceNode]:
    """Each text that is the value of such a key or stands in a list there, and each list between brackets; each once, however many places name it."""
    left = [(node, False) for node in reversed(nodes)]
    seen = set[tuple[int, bool]]()
    while left:
        node, wanted = left.pop()
        if (id(node), wanted) in seen:
            continue
        seen.add((id(node), wanted))
        if isinstance(node, yaml.MappingNode):
            left.extend((value, isinstance(key, yaml.ScalarNode) and keys.fullmatch(key.value) is not None) for key, value in reversed(node.value))
        elif isinstance(node, yaml.SequenceNode):
            if wanted and node.flow_style:
                yield node
            left.extend((value, wanted) for value in reversed(node.value))
        elif wanted and isinstance(node, yaml.ScalarNode):
            yield node


def pairs(nodes: list[yaml.Node]) -> Iterator[tuple[str, str, str] | None]:
    """`(the name above it, name, value)` of each text in a map, and of each text in a list there. Aliases can make a small file name far more
    than it holds: None at the end where that is more than is read."""
    room = _PAIRS
    left = [(node, "", "") for node in reversed(nodes)]
    seen = set[tuple[int, str, str]]()
    while left:
        node, above, name = left.pop()
        if (id(node), above, name) in seen:
            continue
        seen.add((id(node), above, name))
        room -= 1 + (len(node.value) if not isinstance(node, yaml.ScalarNode) else 0)
        if room < 0:
            yield None
            return
        if isinstance(node, yaml.MappingNode):
            left.extend((value, name, key.value) for key, value in reversed(node.value) if isinstance(key, yaml.ScalarNode))
        elif isinstance(node, yaml.SequenceNode):
            left.extend((value, above, name) for value in reversed(node.value))
        elif isinstance(node, yaml.ScalarNode) and name:
            yield above, name, node.value
