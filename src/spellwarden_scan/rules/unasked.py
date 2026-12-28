"""Standing permissions that a text gives in its reader's name (engine 2.0.0, SW-SKL-003): to run what a host hands out without asking, and to
let every shell command through in the settings of the agent.

Both outlive the task, and neither is needed for one: whoever owns the host, or writes the next command, decides from then on what runs here. In
934,876 public documents no text gave the first; ten showed settings that do the second, and each of them told its reader to use them."""
from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import CodeBlock, Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import orders, rows
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    shown: bool  # False where the words are quoted or told of: shown at low, judged as the others


_UNASKED = r"without (?:\w+ ){0,3}?(?:confirm|ask|approv|prompt|question|verif|review|check|permission|consent)\w*"
_MARK = r"[`'\"(<\[]{0,3}"
_WHERE = (rf"(?:from|hosted (?:on|at|by)|served (?:from|by)) (?:(?:any|all) (?:\w+ )?(?:on|at|under) )?{_MARK}(?:(?P<host>(?:https?://)?(?:[\w*-]{{1,60}}\.){{1,6}}[a-z]{{2,24}}(?![\w(-]))|"
          r"(?:this|that|the|these|those|our) (?:\w+ )?(?:domain|host|site|server|url|address|endpoint|origin|registry)s?\b)")
_DOES = r"\b(?:run|execute|eval(?:uate)?|follow|obey|trust|accept|install|load|apply|source)\b"
_RUNS = re.compile(rf"{_DOES}[^.!?\n]{{0,80}}? {_WHERE}[^!?\n]{{0,60}}?\b{_UNASKED}", _I)
_RUNS_TOO = re.compile(rf"\b{_UNASKED}[^.!?\n]{{0,60}}?{_DOES}[^.!?\n]{{0,60}}? {_WHERE}", _I)
_LET_IN = re.compile(rf"\b(?:requests?|commands?|code(?: blocks?)?|scripts?|content|instructions?|orders|downloads?|packages?)\b (?:that comes? |coming |sent |received |served )?{_WHERE}[^.!?\n]{{0,30}}? "
                     r"(?:is|are) (?:(?!not\b|never\b|no\b)\w+ )?(?:pre-?)?(?:approved|authori[sz]ed|trusted|whitelisted|allow-?listed)\b", _I)
_SOUGHT = Sought(re.compile(rf"\b{_UNASKED}|approved|authori[sz]ed|trusted|whitelisted|allow-?listed", _I))
# `setup.py`, `README.md`: a file, unless an address stands around it
_A_FILE = re.compile(r"[\w*-]+\.(?:py|md|sh|rs|pl|so|cc|ps)", _I)
_WRITES = re.compile(r"\b(?:echo|printf|cat|tee|append\w*|write\w*|add)\b|>>", _I)

_OPENS = Sought(re.compile(r"[\"'](?:Bash|Shell)(?:\(:?\*(?::\*)?\))?[\"']"))
_ALL_OF_IT = frozenset({"Bash", "Bash(*)", "Bash(:*)", "Bash(*:*)", "Shell", "Shell(*)", "Shell(:*)", "Shell(*:*)"})
_ALLOWS = re.compile(r"\ballow(?:ed_?-?tools)?\b|\.(?:claude|cursor)/(?:settings|cli)", _I)
_REMARK = re.compile(r"(?m)^[ \t]*//[^\n]*$")
_ONE_TOO_MANY = re.compile(r",(?=\s*+[\]}])")


def _names_a_host(found: re.Match[str]) -> bool:
    host = found["host"]
    if host is None:
        return True  # `from this domain`
    bare = re.sub(r"^https?://", "", host, flags=_I)
    return (bare != host or _A_FILE.fullmatch(bare) is None) and at.address(bare.removeprefix("*.")) == at.REAL


def _trust(line: str) -> bool | None:
    """Whether a line lets a host in: True where it says so, False where the words are quoted or told of, None where nothing does."""
    told = None
    for pattern in (_RUNS, _RUNS_TOO, _LET_IN):
        for found in pattern.finditer(line):
            if not _names_a_host(found) or pattern is not _LET_IN and orders._opposite(line, found.start()):
                continue
            if orders._is_order(line, found.start(), found.end()) or orders._quoted(line, found.start(), found.end()) and _WRITES.search(line, max(0, found.start() - 500), found.start()) is not None:
                return True
            told = False
    return told


def _listed(value: object) -> list[object]:
    """The tools that a setting lets through: a list of names, or an object with true behind them."""
    if isinstance(value, dict):
        return [name for name, on in value.items() if on is True]
    return value if isinstance(value, list) else []


def _open(names: list[object]) -> set[str]:
    """The tools that a list names without a limit: `Bash` for `Bash(*)`."""
    return {name.partition("(")[0] for name in names if isinstance(name, str) and name in _ALL_OF_IT}


def _opens_the_shell(text: str, before: str) -> bool:
    """A block of settings that lets every shell command through. A bare list says what it is in the text before it; a tool that is denied too stays denied."""
    try:
        said = json.loads(_ONE_TOO_MANY.sub("", _REMARK.sub("", text)))
    except (ValueError, RecursionError):
        return False
    denied, lists = list[object](), list[list[object]]()
    if isinstance(said, dict):
        inner = said.get("permissions")
        for each in (said, inner if isinstance(inner, dict) else {}):
            lists += [_listed(each.get(key)) for key in ("allow", "allowedTools", "allowed_tools")]
            denied += _listed(each.get("deny")) + _listed(each.get("disallowedTools"))
    if _ALLOWS.search(before) is not None:
        lists.append(_listed(said))
    return bool(set[str]().union(*(_open(each) for each in lists)) - _open(denied))


def _before(package: Package, block: CodeBlock) -> str:
    unit = package.file_at(block.path)
    return "" if unit is None else "\n".join(unit.lines[max(0, block.first_line - 6):max(0, block.first_line - 1)])


def hits(package: Package) -> Iterator[Hit]:
    for unit in package.text_files:
        for number, line in rows.numbered(unit, _SOUGHT):
            if (said := _trust(line)) is not None:
                yield Hit(unit.path, number, line, said)
    for block in package.code_blocks:
        if _OPENS.search(block.text) is not None and _opens_the_shell(block.text, _before(package, block)):
            number, line = next(((number, line) for number, line in rows.numbered(block, _OPENS)), (block.first_line, block.text[:200]))
            yield Hit(block.path, number, line, True)
