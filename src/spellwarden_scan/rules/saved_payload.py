"""2.0.0, for SW-SKL-004: a program that holds an encoded text, decodes it into a file and starts that file. `loaders` follows a value inside the
program and stops where it is written to disk; here the file is what ties the two ends together: the name it is written by is the name that is
run. A decoded picture that is saved, or a file from an answer that is opened, is none: the program has to hold the encoded text itself."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap
from spellwarden_scan.rules.may_match import Sought

_ENOUGH = 100  # characters of encoded text, in one piece or in several
_PIECES = re.compile(r"(?<=[\"'`])[A-Za-z0-9+/_=-]{40,}+(?=[\"'`\\])")
_DECODES = r"(?:\bb(?:16|32|64|85)decode\b|\bunhexlify\b|\bfromhex\b|\bdecompress(?:Sync)?\b|\bdecodebytes\b|\bgunzipSync\b|\binflateSync\b|\batob\b|\bBuffer\.from\b)"
_SOUGHT = Sought(re.compile(_DECODES))
_GIVEN = re.compile(rf"(?m)(?:^|;)[ \t]*(?:const |let |var )?(\w{{1,80}})[ \t]*(?::[ \t]*\w{{1,40}}[ \t]*)?=(?!=)(?=[^\n;]{{0,200}}?{_DECODES})")
_WRITES = re.compile(r"(?P<path>[\w.]{1,80})\.write_(?:bytes|text)\s?\((?=(?P<a>[^\n]{0,200}))|\b(?:write|append)File(?:Sync)?\s?\(\s{0,40}(?P<file>[\w.]{1,80})\s?,(?=(?P<b>[^\n]{0,200}))"
                     r"|\bopen\s?\(\s?(?P<opened>[\w.]{1,80})\s?,\s?[\"'][wax][^\n]{0,60}?(?:\)\s?as\s(?P<handle>\w{1,40})|\)\.write\s?\((?=(?P<c>[^\n]{0,200})))")
_RUNS = re.compile(r"\b(?:subprocess\.\w{2,16}|Popen|os\.(?:system|popen|startfile|exec\w{1,3}|spawn\w{1,3}|posix_spawnp?)|exec(?:File)?(?:Sync)?|spawn(?:Sync)?|execa|run_path|CDLL|LoadLibrary)\s?\(")


def lines(package: Package) -> Iterator[tuple[str, int, str]]:
    """`(path, line, text)` of each start of a file that the program made from an encoded text of its own."""
    for source in textmap.sources(package):
        text = source.text
        if not source.is_tree or source.doubtful or source.lang == "bash" or not _SOUGHT.matches(text) or sum(len(found[0]) for found in _PIECES.finditer(text)) < _ENOUGH:
            continue
        if package.meter is not None:
            package.meter.tick(len(text), source.path)
        decoded = {found[1] for found in _GIVEN.finditer(text)}

        def from_it(given: str, decoded: set[str] = decoded) -> bool:
            return _SOUGHT.matches(given) or not decoded.isdisjoint(re.findall(r"\w+", given))

        made = set[str]()
        for found in _WRITES.finditer(text):
            if found["handle"] is not None:
                each_write = re.compile(rf"\b{found['handle']}\.write(?:lines)?\s?\((?=([^\n]{{0,200}}))").finditer(text, found.end(), found.end() + 2000)
                given = "\n".join(wrote[1] for wrote in each_write)
            else:
                given = found["a"] or found["b"] or found["c"] or ""
            if from_it(given):
                made.add((found["path"] or found["file"] or found["opened"]).removeprefix("self."))
        if not made:
            continue
        for run in _RUNS.finditer(text):
            if not made.isdisjoint(re.findall(r"[A-Za-z_][\w.]*", text[run.end():run.end() + 300].partition("\n\n")[0].replace("self.", ""))):
                row = text.count("\n", 0, run.start())
                yield source.path, source.first_line + row, text.split("\n")[row]
                break
