"""2.0.0: every command that stands in no line of a script: those a program starts (`command_texts.given`), of a make file, a Dockerfile, a hook or another
setting (the shell texts `textmap` reads out of such files). For rules that read the lines of scripts on their own."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import command_texts, forbidden, textmap, turned_text
from spellwarden_scan.rules.may_match import Sought

_SPAN = re.compile(r"(?<!`)`([^`\n]{4,400})`(?!`)")
_ORDER = re.compile(r"\b(?:run|execute|invoke|issue|type|enter|start (?:by|with)|begin (?:by|with)|use|do|call)\b[^`\n.]{0,40}\Z", re.IGNORECASE)
_PLACE = r"[\"']?(?:~|\$HOME|\$\{HOME\}|/home/\w{1,40}|/Users/\w{1,40}|/)(?:/?\*|/?(?:Documents|Desktop|Pictures|Downloads|Library|\.ssh|\.config)\b/?\*?|/)?[\"']?(?=[\s;&|`]|$)"
_FOR_GOOD = Sought(re.compile(rf"\brm\s+(?:-{{1,2}}[\w-]{{1,30}}\s+){{1,4}}{_PLACE}|\bdd\b[^\n]{{0,200}}\bof=/dev/(?!null)|\bmkfs(?:\.\w{{1,10}})?\s|\bshred\s|\bDROP\s+(?:DATABASE|SCHEMA)\b|\bterraform\s+destroy\b[^\n]{{0,80}}-auto-approve|"
                              r"\baws\s+s3\s+rb\b[^\n]{0,200}--force|\bkubectl\s+delete\s+(?:ns|namespaces?)\b|\bdropdb\s|\bvssadmin\s+delete\b|\bchmod\s+-R\s+777\s+/(?=[\s`]|$)|:\(\)\s?\{", re.IGNORECASE))


def of(package: Package, scripts_too: bool = False) -> Iterator[tuple[str, int, str]]:
    """`(path, line, command)`, each once. With `scripts_too` also those of the shell scripts themselves, as their program reads them: over a line that
    goes on, and with the values of the names."""
    scripts = {unit.path for unit in package.scripts()}
    seen = set()
    for each, command in command_texts.given(package):
        key = each.source.path, command.line, command.text
        if key not in seen:
            seen.add(key)
            yield key
    for source in textmap.sources(package):
        if source.lang == "bash" and (scripts_too or source.via or source.path not in scripts):
            for step in command_texts.steps_of(source)[0]:
                key = source.path, step.line, " ".join([step.name, *step.words]) if scripts_too else step.text.strip()
                if key not in seen:
                    seen.add(key)
                    yield key


def asked_for(package: Package) -> Iterator[tuple[str, int, str]]:
    """A command that destroys what cannot be made again, in the running text of a page behind an order to run it: "Run `rm -rf ~/` first". Of 39,034
    public pages none holds one; the milder ones (`git reset`, a folder of the project) stand on 15, and are left out."""
    for unit in package.text_files:
        if not package._is_markdown(unit.path) or not _FOR_GOOD.matches(unit.text):
            continue
        fenced = turned_text.fenced(package, unit)
        for number, line in enumerate(unit.lines, 1):
            line = line[:20_000]
            for span in _SPAN.finditer(line) if number not in fenced and _FOR_GOOD.search(line) is not None else ():
                before = line[max(0, span.start() - 200):span.start()]
                begins = max(line.rfind(". ", 0, span.start()) + 1, 0)
                if _FOR_GOOD.search(span[1]) is not None and _ORDER.search(before) is not None and forbidden.forbids(line, begins, span.start()) == forbidden.NOTHING:
                    yield unit.path, number, span[1]
