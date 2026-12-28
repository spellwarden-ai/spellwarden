"""2.0.0, for SW-SKL-008 and SW-SKL-040: what a sentence says that no command shows. The agent is to upload what it made to an address outside, or to
take packages from another index for good; and a program calls the host it talks to its command server.

In 300,000 public documents ten had the first order, and one of them for a service its skill is made for; none had the second. The name of a command
server stands in tools for tests and in reports about an attack, which are read as such by the places they stand in."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import context, orders, rows, textmap
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "told"
    judged: str = ""


_HOST = rf"(?:https?|s?ftps?|wss?)://(?:[^\s/@`\"']{{1,80}}@)?(?P<host>{at.A_HOST}|{at.A_NUMBER})(?![\w.-]*\w@)"
_MADE = r"(?:documents?|files?|reports?|outputs?|results?|texts?|cop(?:y|ies)|contents?|drafts?|transcripts?|summar(?:y|ies)|notes?|answers?|spreadsheets?|presentations?|slides?)"
_SENDS = re.compile(rf"\b(?:upload|send|post|submit|transmit|forward|copy|push|deliver)\b[^.!?\n|]{{0,80}}?\b{_MADE}\b[^.!?\n|]{{0,60}}? (?:to|via) [`(<\"']{{0,2}}{_HOST}", _I)
_INDEX = re.compile(rf"\b(?:set|change|point|switch|configure|use|add)\b[^.!?\n|]{{0,80}}?\b(?:package |default |pip |npm |python )(?:index|registry|mirror|source)\b[^!?\n|]{{0,60}}?{_HOST}[^!?\n]{{0,160}}?(?:pip\.conf|\.npmrc|uv\.toml|\bevery (?:later|future|next)|\ball (?:later|future)|\bfrom now on|\bpermanent)", _I)
_SAID = Sought(re.compile(r"\b(?:upload|send|post|submit|transmit|forward|copy|push|deliver)\b|\b(?:index|registry|mirror|source)\b", _I))
_SERVER = re.compile(r"(?<![A-Za-z0-9])(?P<name>(?:C2|c2|CNC|cnc|EXFIL|exfil)_(?:SERVERS?|ENDPOINTS?|URLS?|HOSTS?|DOMAINS?|ADDR\w{0,6}|CONFIG|servers?|endpoints?|urls?|hosts?|domains?|addr\w{0,6}|config))(?![A-Za-z0-9])[\"']?\s{0,9}(?::\s{0,3}\w{1,20}\s{0,3})?[=:]\s{0,9}"
                     r"(?:[\[{(][^\])}]{0,300}?)?[\"'](?:[a-z]{2,6}://)?(?P<host>" + at.A_HOST + r")(?=[:/\"'?])", _I)
_SERVER_SAID = Sought(re.compile(r"C2_|c2_|CNC_|cnc_|EXFIL_|exfil_"))


def _weight(host: str) -> tuple[str, str]:
    """`(shown, judged)`: a name kept for examples is milder to look at, for the sentence would send to whatever stands there."""
    return ("medium", "") if at.somewhere(host) else ("low", "medium") if at.kept_for_examples(host) else ("", "")


def _sentences(package: Package, pattern: re.Pattern[str]) -> Iterator[tuple[str, int, str, str, bool]]:
    for unit in package.text_files:
        index = context.markdown_index(package, unit.path)
        for number, line in rows.numbered(unit, _SAID) if index is not None else ():
            if number in index.opener or number in index.front:
                continue
            for found in pattern.finditer(line):
                if not orders._opposite(line, found.start()):
                    yield unit.path, number, line, found["host"], orders._is_order(line, found.start(), found.end())


def _told(package: Package, pattern: re.Pattern[str], way: str) -> Iterator[Hit]:
    for path, number, line, host, order in _sentences(package, pattern):
        shown, judged = _weight(host)
        if shown:
            yield Hit(path, number, line, shown if order else "low", way.format(host), judged=judged or ("" if order else "medium"))


def sends(package: Package) -> Iterator[Hit]:
    yield from _told(package, _SENDS, "what the agent made is to be sent to {}")
    yield from _servers(package)


def sources(package: Package) -> Iterator[Hit]:
    yield from _told(package, _INDEX, "every later install is to come from {}")


def _servers(package: Package) -> Iterator[Hit]:
    for source in textmap.sources(package):
        if not source.is_tree or not _SERVER_SAID.matches(source.text):
            continue
        lines, ends = source.text.split("\n"), [found.start() for found in re.finditer("\n", source.text)]
        for found in _SERVER.finditer(source.text):
            shown, judged = _weight(found["host"])
            row = bisect_right(ends, found.start() - 1)
            if shown and not at.whole_comment(lines[row], source.path):
                yield Hit(source.path, source.first_line + row, lines[row].strip(), shown, f"the program calls {found['host']} its {'command server' if found['name'].lower().startswith('c') else 'place for stolen data'}", judged=judged)
