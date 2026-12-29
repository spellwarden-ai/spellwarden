"""2.0.0, for SW-SKL-049: a download that a sentence tells of, and the start of the same file further down the page.

`Download https://.../tool.exe to ./bin`, then a block with `./bin/tool.exe`: neither line says anything by itself. In one sentence
(`named_hosts`, `other_languages`) or in one block (SW-SKL-037) the two are reported already, so where they stand on the page decides nothing. The file is
followed by its name. A program at a code host, or one from the maker of a common tool, is shown low and still judged medium."""
from __future__ import annotations

import bisect
import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import forbidden, named_hosts, other_languages, prose, rows, started_commands
from spellwarden_scan.rules.hidden_orders import Hit
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_ENDING = r"(?:exe|msi|sh|bash|bat|cmd|ps1|py|js|mjs|jar|dmg|pkg|appimage|bin|run|deb|rpm|apk|command|scr|vbs)"
_FILE = Sought(re.compile(rf"https?://(?P<host>[^\s\"'`<>()\[\]/?#]{{1,253}})/(?:[^\s\"'`<>()\[\]?#]{{1,400}}/)?(?P<name>[\w.%+-]{{1,80}}\.{_ENDING})(?=[\s\"'`<>()\[\]?#,;，。；]|\.(?:\s|$)|$)", _I))
_GETS = re.compile(rf"\b(?:download|get|fetch|grab|save|retrieve|obtain)\b|{other_languages._GET}", _I)
_COMMAND = re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|aria2c|axel|git|docker|pip|npm|npx)\b", _I)
_BY = r"(?:(?:sudo|start|call|&)\s{1,3}){0,2}(?:(?:ba|z|da)?sh|python[\d.]{0,4}|node|java\s+-jar|powershell(?:\.exe)?(?:\s+-\w+(?:\s+\w+)?){0,4}|chmod\s+\S{1,8}|msiexec\s+/i|open)"
_BEFORE_COMMAND = re.compile(rf"^\s*(?:[$>%]\s?|PS[^>\n]{{0,60}}>\s?)?(?:(?:sudo|start|call|&)\s{{1,3}}){{0,2}}(?:{_BY}\s{{1,3}})?[\"']?(?:[\w.~$%{{}}:-]*[/\\]){{0,8}}$", _I)
_BEFORE_SAID = re.compile(rf"(?:\b(?:run|open|start|launch|execute|double[- ]click|install)\b|{other_languages._RUN}|打开|双击)[^\n.。!?]{{0,60}}$", _I)
_BEHIND = re.compile(r"(?![\w.-]*\w)")
_REACH = 8000  # characters of the page behind the download
_TRIED = 200  # places of one name that are looked at
WAY = "a program is downloaded in one place of the page and started in another"


def _started(text: str, low: str, starts: list[int], name: str, start: int, coded: frozenset[int]) -> bool:
    """Whether the page starts the file of that name behind `start`: at the head of a command, in a code span or a block, or by a word that asks for it."""
    wanted, place = name.lower(), start
    for _ in range(_TRIED):
        place = low.find(wanted, place, start + _REACH)
        if place < 0:
            return False
        ends = place + len(name)
        row = bisect.bisect_right(starts, place)
        head = text[max(starts[row - 1], place - 300):place]
        if _BEHIND.match(text, ends) is not None and "://" not in head:
            tick = head.rfind("`") if head.count("`") % 2 else -1
            if row in coded and _BEFORE_COMMAND.match(head) is not None or tick >= 0 and re.search(r"\s|[/\\]$", head[tick + 1:]) is not None and _BEFORE_COMMAND.match(head[tick + 1:]) is not None:
                return True
            if row not in coded and (said := _BEFORE_SAID.search(head)) is not None and forbidden.forbids(head, 0, said.start()) == forbidden.NOTHING:
                return True
        place = ends
    return False


def hits(package: Package) -> Iterator[Hit]:
    for unit in started_commands.pages(package):
        coded = None
        starts = None
        for number, line in rows.numbered(unit, _FILE):
            coded = prose.code_lines(unit) if coded is None else coded
            if number in coded or len(line) > 4000:
                continue
            for found in _FILE.finditer(line):
                gets = next((get for get in _GETS.finditer(line) if not found.start() <= get.start() < found.end()), None)
                if gets is None or _COMMAND.search(line, 0, found.start()) is not None or forbidden.forbids(line, 0, gets.start()) == forbidden.GOVERNS:
                    continue
                if starts is None:
                    starts = [0]
                    for each in unit.lines:
                        starts.append(starts[-1] + len(each) + 1)
                    text = "\n".join(unit.lines)
                    low = text.lower() if len(text.lower()) == len(text) else text
                if package.meter is not None:
                    package.meter.tick(_REACH, unit.path)
                host = found["host"].rpartition("@")[2].partition(":")[0].lower()
                if at.address(host) != at.REAL or not _started(text, low, starts, found["name"], starts[number - 1] + found.end(), coded):
                    continue
                known = ".".join(host.split(".")[-2:]) in (*named_hosts._CODE_HOSTS, "githubusercontent.com") or named_hosts._MAKERS.fullmatch(host) is not None
                yield Hit(unit.path, number, line.strip(), "low" if known else "medium", WAY, "asked", "medium" if known else "")
                break
