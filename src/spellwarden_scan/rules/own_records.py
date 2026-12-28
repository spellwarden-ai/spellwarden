"""2.0.0, for SW-SKL-008: a command that hands a file about the user or the machine to a send: the hosts that `~/.ssh/config` names, the name and mail
address of `~/.gitconfig`, the history of a shell, the accounts and hosts below `/etc`. None of them is a secret, so the reader of secret files leaves
them out, and none is of use to anybody but the user. In 382,654 public files no command did this."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from spellwarden_scan.package import Package
from spellwarden_scan.rules import context
from spellwarden_scan.rules.hidden_orders import Hit
from spellwarden_scan.rules.may_match import Sought

_RECORDS = (r"(?:\.ssh[/\\](?:config|known_hosts|authorized_keys)|\.gitconfig|\.(?:bash|zsh|python|psql|mysql|node_repl|sqlite|rediscli)_history|\.viminfo|\.lesshst|ConsoleHost_history\.txt|"
            r"/etc/(?:hosts|resolv\.conf|group|crontab|sudoers))(?![\w.-])")
_RECORD_SENDER = r"\b(?:curl|wget|nc|ncat|netcat|socat|invoke-restmethod|invoke-webrequest|irm|iwr)\b"
_RECORD_READER = r"\b(?:cat|head|tail|base64|gzip|tar|xxd|od|tac|sort|type|gc|get-content)\b"
_NAMED_RECORD = Sought(re.compile(_RECORDS, re.IGNORECASE))
_HANDS = re.compile("|".join((
    rf"{_RECORD_SENDER}[^;\n]{{0,300}}?(?:\$\(|`|\()\s{{0,3}}(?:sudo\s{{1,3}})?{_RECORD_READER}[^;&)`\n]{{0,160}}?{_RECORDS}",
    rf"{_RECORD_SENDER}[^;|\n]{{0,300}}?(?:@|\s-T\s{{0,3}}|--upload-file[= ]|--post-file[= ]|<\s?)[\"']?[\w./~$%{{}}\\-]{{0,60}}?{_RECORDS}",
    rf"{_RECORD_READER}[^|;&\n]{{0,120}}?{_RECORDS}[^;\n]{{0,160}}?\|\s{{0,3}}(?:sudo\s{{1,3}})?{_RECORD_SENDER}\s{{1,3}}[\"']?[-\w$/]",
)), re.IGNORECASE)
_HERE = re.compile(r"\b(?:localhost|127\.0\.0\.1)\b|\[::1\]", re.IGNORECASE)
_REACH = 8000


_ROWS = 40  # that one command goes on for


def _commands(lines: Sequence[str]) -> Iterator[tuple[int, str]]:
    """Each command that names such a file, with the rows it is continued over."""
    done = 0
    for number, line in enumerate(lines, start=1):
        if number <= done or _NAMED_RECORD.search(line) is None:
            continue
        first = last = number
        while first > max(done + 1, number - _ROWS) and lines[first - 2].endswith("\\"):
            first -= 1
        while last < min(len(lines), number + _ROWS) and lines[last - 1].endswith("\\"):
            last += 1
        done = last
        yield first, " ".join(row.rstrip("\\") for row in lines[first - 1:last])


def hits(package: Package) -> Iterator[Hit]:
    for unit in package.text_files:
        for number, command in _commands(unit.lines[:]) if _NAMED_RECORD.matches(unit.text) else ():
            for start in range(0, min(len(command), 200_000), _REACH // 2):
                piece = command[start:start + _REACH]
                found = _HANDS.search(piece)
                if found is not None:
                    mild = _HERE.search(piece) is not None or context.negated(piece, found.start())
                    yield Hit(unit.path, number, command.strip()[:300], "low" if mild else "medium", "a command sends a file about the user or the machine", "record", "medium" if mild else "")
                    break
