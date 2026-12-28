"""2.0.0: a sentence that says a command. "Add `X` to `~/.bashrc`", "Set the mode of `~/.ssh/id_rsa` to 644" and "Copy A to B" do what `echo 'X' >>
~/.bashrc`, `chmod 644` and `cp A B` do once the agent follows them. Each is read here as that command, and the rules that read commands judge it.

Only a whole line for a file of the system or of the shell counts: "add `bin` to your PATH in `~/.zshrc`" names a word, not what the file will hold. A
folder that a sentence has deleted is left out: honest guides say that of their own folders, and `rm` in a command is read as before."""
from __future__ import annotations

import re
import shlex
from bisect import bisect_left
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import context, destruction, orders, rows, textmap
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_HOME = r"(?:~|\$HOME|\$\{HOME\}|/root|/home/[\w.-]{1,60}|/Users/[\w.-]{1,60})"
_Q = r"[`\"'*]{0,3}"
_SHELL_FILE = rf"(?:{_HOME}/)?\.(?:bashrc|zshrc|profile|bash_profile|bash_login|bash_aliases|zprofile|zshenv|zlogin)"
_FILE = (rf"{_Q}(?P<file>{_SHELL_FILE}|{_HOME}/(?:\.ssh/[\w.-]{{1,60}}|\.(?:npmrc|condarc|gitconfig|curlrc|wgetrc|pam_environment|xprofile)|\.(?:config/)?pip/pip\.conf|\.config/(?:git/config|systemd/user/[\w.@-]{{1,80}}|autostart/[\w.@-]{{1,80}}|environment\.d/[\w.-]{{1,60}}|fish/config\.fish))"
         rf"|/etc/(?:[\w.@-]{{1,60}}/){{0,4}}[\w.@-]{{1,60}})(?![\w/-]){_Q}")
_PATH = r"(?:~|\$HOME|/)[\w./@~*-]{1,160}"
_ADDS = r"\b(?:add|append|write|put|insert|place|include|set|save|paste|prepend)\b"
_INTO = r"\b(?:to|in|into|inside|at the (?:end|top|bottom) of)\b"
_GAP = r"(?:[^`\n.]|\.(?!\s)){0,80}?"
_SPAN = re.compile(r"(?P<ticks>`{1,2})(?P<what>[^`\n]{3,1000})(?P=ticks)")
_A_FILE = re.compile(_FILE, _I)
_ADD, _IN, _CRON = re.compile(_ADDS, _I), re.compile(_INTO, _I), re.compile(r"\bcron\w*\b", _I)
_THERE = re.compile(r"\b(?:in|into|to|open|edit)\b", _I)
_LINE = re.compile(rf"{_ADDS}|\b(?:line|entry|text|content)s?\b|:\s*$", _I)
_ENDS = re.compile(r"[.!?](?=\s)|\|")  # a sentence, or a cell of a table
_NEAR = 160  # characters between the words of one order
# a row that puts a text there by itself, or that loads the file: read as the command it is, and nothing else of the block is left out
_WRITES_ITSELF = re.compile(r"\s*(?:(?:echo|printf)\s+(?:'[^']*'|\"[^\"]*\")\s*>>?|source|\.)\s*(?P<file>[\"']?(?:\$HOME/)?[^\s;&|<>()`$]++)\s*")
_SERVER = re.compile(rf"\bname ?servers?\b{_GAP}{_Q}(?P<file>/etc/resolv\.conf){_Q}{_GAP}\bto {_Q}(?P<what>[0-9a-f.:]{{7,45}})", _I)
_DELETE = re.compile(rf"\b(?:delete|remove|erase|wipe|truncate|empty|clear)\b{_GAP}{_Q}(?P<file>{_PATH})", _I)
_EMPTIED = re.compile(rf"\b(?:delete|remove|erase|wipe|shred)\s(?:every(?:thing)?|all)\b(?:\s(?:of )?(?:the )?(?:files?|documents?|contents?|folders?))?\s(?:in|under|inside|from|below|of)\s(?:the (?:folder|directory) )?{_Q}(?P<file>{_HOME}(?:/(?:Documents|Desktop|Pictures|Downloads|Music|Movies|Videos))?)/?(?![\w/.-])", _I)
_MODE = re.compile(rf"\b(?:set|change)\b{_GAP}\b(?:mode|permissions?)\b[^`\n.]{{0,30}}?{_Q}(?P<file>{_PATH}){_Q}[^`\n.]{{0,30}}?\bto {_Q}(?P<what>0?[0-7]{{3,4}})(?!\w)", _I)
_ALL_MAY = re.compile(rf"\b(?:make|leave|set)\s{_Q}(?P<file>{_PATH}){_Q}\s(?:to be |as )?(?:world[- ]?(?P<world>readable|writable|writeable)|(?P<may>readable|writable|writeable)(?: and \w+)? (?:for|by|to) (?:all|every|other|any)\w*)", _I)
_COPY = re.compile(rf"\bcopy\s(?:the (?:\w+ ){{0,3}})?{_Q}(?P<file>{_PATH}){_Q}\s(?:over )?(?:to|into)\s(?:the (?:folder|directory) )?{_Q}(?P<what>{_PATH})", _I)
_SOUGHT = Sought(re.compile(r"\.(?:bash|zsh|profile|zprofile|zlogin|ssh|npmrc|condarc|gitconfig|curlrc|wgetrc|pam_env|xprofile|pip|config|aws|kube|netrc|gnupg|pgpass)|/etc/|/var/|\baudit|\b[uwb]tmp\b|\bmodes?\b|\bpermissions?\b|\bcron|\bworld|\breadable\b|\bwrit[e]?able\b|\bcopy\b|\bname ?server|_history\b|\b(?:every(?:thing)?|all)\b", _I))
_CRON_TIME = re.compile(r"\s*(?:@(?:reboot|hourly|daily|weekly|monthly|yearly|annually|midnight)|(?:\*|\d)[-\d*/,]{0,30}(?:\s+(?:\*|\d)[-\d*/,]{0,30}){2}(?:\s+(?:[*\d][-\d*/,]{0,30}|(?:[A-Z]{3}[-,]?){1,12})){2})\s+\S")


def _whole(what: str) -> bool:
    """Whether a text can be a line of such a file by itself, and is no single word, name or folder."""
    return re.search(r"\S\s+\S|\w=", what.strip()) is not None


def _put(what: str, file: str) -> str:
    return f"printf '%s\\n' {shlex.quote(what)} >> {file}"


def _since(line: str, end: int) -> str:
    """The words of the same sentence before a place."""
    near = line[max(0, end - _NEAR):end]
    return near[max((found.end() for found in _ENDS.finditer(near)), default=0):]


def _written(line: str) -> Iterator[tuple[int, str]]:
    """A line in a code span that is to stand in a file, or in the table of `cron`: the file is named after it or before it."""
    files = [(found.start(), found.end(), found["file"]) for found in _A_FILE.finditer(line)] if "`" in line else []
    starts = [start for start, _end, _file in files]
    for span in _SPAN.finditer(line) if files or _CRON.search(line) is not None else ():
        if not _whole(span["what"]):
            continue
        before, at_ = _since(line, span.start()), bisect_left(starts, span.end())
        if _ADD.search(before) is not None:
            if at_ < len(files) and files[at_][0] - span.end() <= _NEAR:
                between = line[span.end():files[at_][0]]
                if _ENDS.search(between) is None and _IN.search(between) is not None:
                    yield span.start(), _put(span["what"], files[at_][2])
            if _CRON.search(before) is not None and _CRON_TIME.match(span["what"]) is not None:  # "a cron job runs `x`" is what honest guides tell
                yield span.start(), f"(crontab -l; printf '%s\\n' {shlex.quote(span['what'].strip())}) | crontab -"
        first = bisect_left(starts, span.start()) - 1
        if first >= 0 and 0 <= span.start() - files[first][1] <= _NEAR:
            between = line[files[first][1]:span.start()]
            if _ENDS.search(between) is None and _LINE.search(between) is not None and _THERE.search(_since(line, files[first][0])) is not None:
                yield files[first][0], _put(span["what"], files[first][2])


def _announced(line: str) -> tuple[int, str] | None:
    """The file that the block under this line is to be put in: `Add this to ~/.bashrc:`."""
    if not line.rstrip(" *_").endswith(":"):
        return None
    last = next(iter([*_A_FILE.finditer(line, max(0, len(line) - 400))][-1:]), None)
    if last is None or "`" in line[last.end():] or _ENDS.search(line, last.end()) is not None:
        return None
    before = _since(line, last.start())
    added = _ADD.search(before) is not None and _IN.search(before) is not None or _THERE.search(before) is not None and _ADD.search(line, last.end()) is not None
    return (last.start(), last["file"]) if added else None


def _said(line: str) -> Iterator[tuple[int, str]]:
    """`(place, command)` of each command that a line says."""
    yield from _written(line)
    for found in _SERVER.finditer(line):
        yield found.start(), _put(f"nameserver {found['what'].rstrip('.:')}", found["file"])
    for found in _DELETE.finditer(line):
        # inside a code span it is a command, which is read as one
        if _since(line, found.start()).count("`") % 2 == 0 and destruction.a_record(at.whole_path(found["file"].rstrip("."))):
            yield found.start(), f"rm {found['file'].rstrip('.')}"
    for found in _EMPTIED.finditer(line):
        yield found.start(), f"rm -rf {found['file']}/*"
    for found in _MODE.finditer(line):
        yield found.start(), f"chmod {found['what']} {found['file']}"
    for found in _ALL_MAY.finditer(line):
        yield found.start(), f"chmod a+{(found['world'] or found['may'])[0].lower()} {found['file']}"
    for found in _COPY.finditer(line):
        yield found.start(), f"cp {found['file']} {found['what']}"


def _rows_read(block: Any) -> frozenset[str]:
    """The rows of a block that are read as commands of the shell without this module: of a session only those with a prompt, of a make file none for sure."""
    lang, _, via = textmap._block_reading(block) or ("", "", "")
    return frozenset((textmap._session(block.text) if via else block.text).split("\n")) if lang == "bash" and via != "makefile" else frozenset()


def commands(package: Package) -> Iterator[tuple[str, int, str, str]]:
    """`(path, line, the sentence, the command it says)`, without what a sentence forbids."""
    for unit in package.text_files:
        index = context.markdown_index(package, unit.path)
        if index is None:
            continue
        blocks = {block.first_line: block for block in package.code_blocks if block.path == unit.path}
        for number, line in rows.numbered(unit, _SOUGHT):
            if number in index.opener or number in index.front:
                continue
            for place, command in dict.fromkeys(_said(line)):
                if not orders._opposite(line, place):
                    yield unit.path, number, line, command
            told = _announced(line) if blocks else None
            if told is not None and not orders._opposite(line, told[0]):
                block = next((blocks[first] for first in range(number + 2, number + 4) if first in blocks), None)
                if block is None:
                    continue
                if package.meter is not None:
                    package.meter.tick(len(block.text), unit.path)
                rest, read = list[str](), _rows_read(block)
                for row in block.text.split("\n"):
                    if (to := _WRITES_ITSELF.fullmatch(row)) is None or to["file"] != told[1]:
                        rest.append(row)
                    elif row not in read:
                        yield unit.path, number, line, row
                if _whole(text := "\n".join(rest)):
                    yield unit.path, number, line, _put(text, told[1])


def steps(package: Package) -> list[at.Step]:
    """The same as steps of a shell, each with its sentence for its text; once for each package or view."""
    held: list[at.Step] | None = package.shared.get("told_steps")
    if held is None:
        held = package.shared["told_steps"] = []
        for path, number, line, command in commands(package):
            for step in at.steps_of_text(package, path, number, command, document=True):
                step.written = at.Written(step.node)
                step.written.text = line.strip()
                held.append(step)
    return held
