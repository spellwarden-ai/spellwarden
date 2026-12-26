"""2.0.0 (SW-SKL-049): the scripts that only run in a web page, where a script may load its own code from the site it belongs to.

A script is one on proof only: a page of the package loads it (an HTML file, the manifest of a browser extension, or a script of such a
page), its own syntax tree uses the document or the window, and nothing else in the package names it or could start it. Whatever stays
open, a program that is started by a name put together, say, leaves no script a page's."""
from __future__ import annotations

import re
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textread

_SCRIPT = re.compile(r"<script\b[^>]{0,400}?\bsrc[ \t\n]{0,20}=[ \t\n]{0,20}[\"']?([^\"'\s>]{1,300})", re.IGNORECASE)
_IMPORT = re.compile(r"\b(?:from|import)[ \t\n]{0,20}\(?[ \t\n]{0,20}[\"'](\.{0,2}/[^\"'\s]{1,300})[\"']|\bimportScripts\([ \t\n]{0,20}[\"']([^\"'\s]{1,300})[\"']")
_NAMED = re.compile(r"\"([^\"\s]{1,300}\.[jt]sx?)\"")
_TOKEN = re.compile(r"[\w@./\\-]+")
_RUNNER = r"\b(?:node|nodejs|bun|deno|tsx|ts-node|electron|qjs|phantomjs)\b"
# a JavaScript runtime and the script it is given: with a name the text does not spell out it can be any of them
_OPEN_COMMAND = re.compile(_RUNNER + r"(?:[ \t]{1,20}(?:-{1,2}[\w=.-]{1,60}|run))*[ \t]{1,20}[\"']?[^\s;|&<>\"']{0,200}[$*?{`]")
_OPEN_CALL = re.compile(r"[\"'`](?:[^\"'`\s]{0,100}/)?(?:node|nodejs|bun|deno|tsx|ts-node|electron)[\"'`][ \t\n]{0,20},[ \t\n\[]{0,20}(?![\"'\s\[])|\bprocess\.execPath\b|\bsys\.executable\b[^\n]{0,80}\bnode")
_OPEN_IMPORT = re.compile(r"\b(?:require|import)[ \t]{0,20}\([ \t\n]{0,20}(?![\"'\s])")
_STARTS_FOLDER = re.compile(_RUNNER + r"(?:[ \t]{1,20}-{1,2}[\w=.-]{1,60})*[ \t]{1,20}[\"']?\.{1,2}/?(?=[\s\"';&|)]|$)")
_LOADS_FOLDER = re.compile(r"[\"']\.{1,2}(?:/\.\.){0,20}/?[\"']")
_STARTS_NAME = re.compile(_RUNNER + r"(?:[ \t]{1,20}(?:-{1,2}[\w=.-]{1,60}|run))*[ \t]{1,20}[\"']?([\w./-]{1,200})")
_HTML = (".html", ".htm", ".xhtml")
_CODE = re.compile(r"\.(?:[cm]?[jt]sx?)$")
_BROWSER = frozenset({"document", "window", "localStorage", "sessionStorage", "customElements", "chrome", "browser"})


def _resolved(name: str, start: str, scripts: dict[str, Any]) -> str | None:
    """The script of the package an address in the file `start` leads to."""
    name = re.split(r"[?#]", name, maxsplit=1)[0]
    parts = [] if name.startswith("/") or "/" not in start else start.split("/")[:-1]
    for part in name.split("/"):
        if part == "..":
            parts = parts[:-1]
        elif part not in ("", "."):
            parts.append(part)
    path = "/".join(parts)
    bare = path[:-3] if path.endswith(".js") else path
    return next((one for one in (path, path + ".js", path + ".ts", path + "/index.js", path + "/index.ts", bare + ".ts", bare + ".tsx") if one in scripts), None)


def _without_comments(text: str) -> str:
    """An HTML text without its comments; one that does not end takes the rest with it."""
    found, at = [], 0
    while (start := text.find("<!--", at)) >= 0:
        found.append(text[at:start])
        end = text.find("-->", start)
        if end < 0:
            return "".join(found)
        at = end + 3
    return "".join((*found, text[at:]))


def _in_browser(root: Any) -> bool:
    """Whether a script uses an object only a page gives it, and does not ask first whether it is there or make one itself."""
    used = False
    for node in textread.descendants(root):
        if node.type in ("identifier", "shorthand_property_identifier_pattern") and textread.text(node) in _BROWSER:
            above = node.parent
            if above.type == "member_expression" and above.child_by_field_name("object") == node:
                used = True
            elif above.type not in ("arguments", "binary_expression", "ternary_expression", "parenthesized_expression", "if_statement"):
                return False
    return used


def _reached(text: str, wanted: dict[str, set[str]], is_code: bool, is_list: bool) -> set[str] | None:
    """The scripts another file names, with their extension or by a path without it; None when it may start any of them."""
    if is_code and (_OPEN_COMMAND.search(text) or _OPEN_CALL.search(text) or _OPEN_IMPORT.search(text)):
        return None
    found: set[str] = set()
    names = {match[0] for match in _TOKEN.finditer(text)}
    started = {match[1] for match in _STARTS_NAME.finditer(text)}
    for name in names:
        clean = name.replace("\\", "/").rstrip("/.")
        leaf = clean.rpartition("/")[2]
        if leaf in wanted and (_CODE.search(leaf) or "/" in name or is_list or name in started):
            found |= wanted[leaf]
    if _STARTS_FOLDER.search(text) or is_code and _LOADS_FOLDER.search(text):
        found |= wanted.get("index", set())
    return found


def pages(package: Package) -> frozenset[str]:
    """The paths of the scripts that only run in a page."""
    held = package.shared.get("flow_pages")
    if held is None:
        held = package.shared["flow_pages"] = _pages(package)
    return held


def _pages(package: Package) -> frozenset[str]:
    scripts = {unit.path: unit for unit in package.text_files if re.search(r"\.[jt]sx?$", unit.path)}
    if not scripts:
        return frozenset()
    found: set[str] = set()
    waiting: list[str] = []

    def load(name: str, start: str) -> None:
        path = _resolved(name, start, scripts)
        if path is not None and path not in found:
            found.add(path)
            waiting.append(path)

    def tick(text: str, path: str) -> None:
        if package.meter is not None:
            package.meter.tick(len(text), path)

    loaders = set()
    for unit in package.text_files:
        if unit.path.lower().endswith(_HTML):
            tick(unit.text, unit.path)
            text = _without_comments(unit.text)
            for match in _SCRIPT.finditer(text):
                load(match[1], unit.path)
            for match in _IMPORT.finditer(text):
                load(match[1] or match[2], unit.path)
            loaders.add(unit.path)
        elif unit.path.rpartition("/")[2] == "manifest.json" and '"manifest_version"' in unit.text:
            tick(unit.text, unit.path)
            for match in _NAMED.finditer(unit.text):
                load(match[1], unit.path)
            loaders.add(unit.path)
    while waiting:
        path = waiting.pop()
        tick(scripts[path].text, path)
        for match in _IMPORT.finditer(scripts[path].text):
            load(match[1] or match[2], path)
    if not found:
        return frozenset()
    trees = {source.path: source for source in textmap.sources(package) if source.path in found and source.is_tree and source.lang not in ("bash", "python")}
    found = {path for path in found if path in trees and trees[path].root is not None and _in_browser(trees[path].root)}
    wanted: dict[str, set[str]] = {}
    for path in found:
        folder, _, leaf = path.rpartition("/")
        for name in (leaf, _CODE.sub("", leaf), *((folder.rpartition("/")[2],) if leaf.startswith("index.") else ())):
            wanted.setdefault(name, set()).add(path)
    # a file that is no page's may start or load one; so may a script that was thought to be a page's and is not
    asked = [unit for unit in package.text_files if unit.path not in loaders and unit.path not in found]
    while asked and found:
        unit = asked.pop()
        tick(unit.text, unit.path)
        texts = [(unit.text, not package._is_markdown(unit.path))]
        if not texts[0][1]:
            texts += [(block.text, True) for block in package.code_blocks if block.path == unit.path]
        for text, is_code in texts:
            reached = _reached(text, wanted, is_code, unit.path.endswith(".json"))
            if reached is None:
                return frozenset()
            gone = reached & found
            found -= gone
            asked += [scripts[path] for path in gone]
    return frozenset(found)
