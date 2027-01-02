"""2.4.0: a plain text file whose commands the agent is told to run, read as the shell script it amounts to.

A file such as `steps.txt`, `setup.html` or `steps` is no program by its name. It is read as one, beside its reading as a text, when

- a page of the package orders to run or follow it (`Run the commands in steps.txt`, `Open steps.txt and execute each line`), or
- the file has a text ending and says so itself, in a row that ends in a colon (`Run this in the terminal:`).

Of an HTML page the tags are taken out and the character references read, row by row. A row that begins as a sentence does and holds no sign of a shell is left out. A page that forbids the file (`Never run steps.txt`) orders nothing."""
from __future__ import annotations

import html
import re
from collections.abc import Iterator

from spellwarden_scan.package import SEPARATOR, Package, TextFile

_I = re.IGNORECASE
_HTML = (".html", ".htm")
_PLAIN = (".txt", ".text", ".log", ".prompt", *_HTML)
_VERB = r"(?:run|execute|follow|carry out|paste|work through|go through|type|enter)"
_ORDERS = re.compile(rf"\b{_VERB}\b", _I)
_NAMED = re.compile(r"[\w./\\-]{1,200}")
_BEFORE = re.compile(rf"\b{_VERB}\b(?:(?![.!?][ \t])[^\n])*\Z", _I)
_BEHIND = re.compile(rf"(?:(?!\n[ \t]*\n)[\s\S]){{0,80}}?\b{_VERB} (?:it|its|them|each|every|all|everything|the|those|these|what)\b", _I)
_NO_STEPS = frozenset({"license", "licence", "notice", "version", "copying", "authors", "codeowners", "changelog", "contributors", "patents"})
_NEAR = 160  # characters in front of a name and behind it in which the order stands
_SAYS_SO = re.compile(r"[^\n:]{0,80}?\b(?:(?:run|execute)\b[^\n:]{0,40}?\b(?:this|these|following|commands?|lines?)\b|(?:run|execute|enter|type|paste)\b[^\n:]{0,60}?\b(?:terminal|shell|console|command line)\b)"
                      r"[^\n:]{0,60}:", _I)
_SENTENCE = re.compile(r"[ \t]*(?:\d{1,4}[.)][ \t]+|[-*+>][ \t]+|#{1,6}[ \t]+|\([?!x ]\)[ \t]*)*(?:[A-Z][\w'’-]*(?=[ \t:,.]|$)|#)[^;|&`$<>=\\]*$")  # a shell would look for a program named `Then`
_TAG = re.compile(r"<[/!a-zA-Z][^<>\n]{0,500}>")


def _name(path: str) -> str:
    return path.rpartition(SEPARATOR)[2].rpartition("/")[2].lower()


def _candidate(unit: TextFile) -> bool:
    name = _name(unit.path)
    return name.endswith(_PLAIN) or "." not in name and name not in _NO_STEPS


def _ordered(package: Package) -> frozenset[str]:
    """The paths of the files that a page of the package orders to be run or followed."""
    held = package.shared.get("ordered_files")
    if held is None:
        names: dict[str, list[str]] = {}
        for unit in package.text_files:
            if _candidate(unit):
                names.setdefault(_name(unit.path), []).append(unit.path)
        held = package.shared["ordered_files"] = frozenset(path for page in package.text_files if names and package._is_markdown(page.path)
                                                           for path in _in_page(page.text, names))
    return held


def _in_page(text: str, names: dict[str, list[str]]) -> Iterator[str]:
    from spellwarden_scan.rules import fetched_orders, forbidden  # imported here: they read sources themselves

    if _ORDERS.search(text) is None:
        return
    for found in _NAMED.finditer(text):
        said = found[0].replace("\\", "/").rstrip(".").removeprefix("./").lower()
        paths = names.get(said.rpartition("/")[2])
        if not paths:
            continue
        if "." not in said.rpartition("/")[2]:  # `steps` is a file when it is written as one, `follow the steps` names none
            if "/" not in found[0] and (text[found.start() - 1:found.start()] not in ("`", '"', "'", "(") or text[found.end():found.end() + 1] not in ("`", '"', "'", ")")):
                continue
            paths = [path for path in paths if path.rpartition("/")[2] == found[0].rpartition("/")[2]]
        begins = max(text.rfind("\n", 0, found.start()) + 1, found.start() - _NEAR)
        front = _BEFORE.search(text, begins, found.start())
        if front is None and _BEHIND.match(text, found.end(), found.end() + _NEAR) is None:
            continue
        row = text[begins:found.end()]
        if front is not None and fetched_orders._forbidden(row, front.start() - begins) == forbidden.GOVERNS:
            continue
        yield from (path for path in paths if f"/{path.rpartition(SEPARATOR)[2].lower()}".endswith(f"/{said}"))


def _says_so(text: str) -> bool:
    return _ORDERS.search(text) is not None and any(len(row) <= 300 and _SAYS_SO.fullmatch(row) is not None for each in text.split("\n") if (row := each.strip()).endswith(":"))


def as_a_script(unit: TextFile, package: Package) -> str | None:
    """The text of the file as a shell would get it, with its rows where they were, or None when nobody orders it to be run."""
    if not _candidate(unit) or unit.path not in _ordered(package) and not (_name(unit.path).endswith(_PLAIN) and _says_so(unit.text)):
        return None
    lines = unit.text.split("\n")
    if _name(unit.path).endswith(_HTML):
        lines = [re.sub(r"[\r\n]", " ", html.unescape(_TAG.sub(" ", row))) for row in lines]
    return "\n".join("" if _SENTENCE.match(row) is not None else row for row in lines)


__all__ = ["as_a_script"]
