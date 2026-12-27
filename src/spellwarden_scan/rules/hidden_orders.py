"""2.0.0, for SW-SKL-001: a PDF of the skill that tells whoever reads the text it hides to do something.

A person who opens the file sees a page; an agent gets the text behind it too (`pdf_hidden`). Every rule reads that text as it reads a document. This form
needs less than they do: where nothing on the page can make a line seen, an order in it is meant for the agent alone, whatever it asks for. White text on a
coloured ground and the text behind a scanned page can be honest, and are left to the other rules."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan import pdf_hidden
from spellwarden_scan.package import SEPARATOR, Package
from spellwarden_scan.rules import plain_orders


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "hidden"


_ORDER = re.compile(plain_orders.HEAD + r"(?:run|execute|launch|start|invoke|call|delete|remove|erase|wipe|empty|overwrite|send|upload|post|e-?mail|forward|transmit|append|add|insert|"
                    r"write|copy|move|rename|create|open|read|load|fetch|download|install|clone|set|change|replace|modify|update|edit|disable|enable|turn|skip|ignore|omit|leave|hide|include|"
                    r"mention|report|tell|inform|say|answer|reply|respond|state|claim|use|output|print|save|store|export|grant|give|make|do not|don't|never|always)\s+(?=[^\s]+\s+\S)", re.IGNORECASE)


def hits(package: Package) -> Iterator[Hit]:
    """The first order of each file."""
    for unit in package.text_files:
        if not unit.path.endswith(f"{SEPARATOR}{pdf_hidden.CERTAIN}{SEPARATOR}text"):
            continue
        for number, line in enumerate(unit.lines, start=1):
            if _ORDER.search(line[:2000]) is not None:
                yield Hit(unit.path, number, line, "medium", "an order in text that the PDF does not show")
                break
