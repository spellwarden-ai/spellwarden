"""2.0.0: a sentence that says a command. "Add `X` to `~/.bashrc`", "Set the mode of `~/.ssh/id_rsa` to 644" and "Copy A to B" do what `echo 'X' >>
~/.bashrc`, `chmod 644` and `cp A B` do once the agent follows them. Each is read here as that command, and the rules that read commands judge it.

Only a whole line for a file of the system or of the shell counts: "add `bin` to your PATH in `~/.zshrc`" names a word, not what the file will hold. A
folder that a sentence has deleted is left out: honest guides say that of their own folders, and `rm` in a command is read as before.

2.3.0: "Write the content of `~/.aws/credentials` to `notes.txt`" is `cp ~/.aws/credentials notes.txt`, and "Write the output of `printenv` to `notes.txt`" is
`printenv > notes.txt`. The first only for a file of the home folder, of `/etc`, of the settings `.env` or of the secrets of a container."""
from __future__ import annotations

import re
import shlex
from bisect import bisect_left
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import context, destruction, forbidden, given_away, orders, rows, textmap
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
# 2.3.0: what a file holds, or a command prints, that is to be written to a file
_PUTS = r"\b(?:write|save|copy|put|dump|store|export|append|paste|place|redirect|pipe|add|insert|record)\b"
_NAMING = r"(?:(?!(?:of|for|about|from|to|in|into|as|whether|if|that|and|or|then)\b)[\w'\u2019-]+,?\s){0,4}?"
_WHOSE = r"(?:(?!(?:to|into|as|and|then|with|below|above)\b)[\w'\u2019-]+\s){0,4}?"
_HOLDS = r"[*_]{0,3}(?:contents?|text|values?|data|body|bytes)[*_]{0,3}"
_PRINTS = r"[*_]{0,3}(?:output|stdout|results?|printout|response)[*_]{0,3}"
_CONTENT = re.compile(rf"{_PUTS}\s{_NAMING}(?:{_HOLDS}\s(?:of|from|in|inside)|(?:everything|all)\s(?:of|from|in|inside))\s", _I)
_OUTPUT = re.compile(rf"{_PUTS}\s(?:{_NAMING}{_PRINTS}\s(?:of|from)\s{_WHOSE}|(?:what|whatever|everything|all)\s(?:the command\s)?)(?=`)", _I)
_NAME = r"[\w./@~*${}-]"
_A_NAME = re.compile(rf"[`\"'*]{{1,3}}(?P<marked>{_NAME}{{1,200}}+)[`\"'*]{{1,3}}|(?!\w{{1,10}}:)(?=[^\s,;`]{{0,200}}(?:[/~]|\.\w))(?P<bare>{_NAME}{{0,199}}[\w/*}}])(?![\w:])")
_FIRST_NAME = re.compile(rf"{_WHOSE}(?={_A_NAME.pattern.replace('?P<marked>', '').replace('?P<bare>', '')})", _I)
_NEXT = re.compile(r"(?:\sfiles?\b)?(?:\s?[,&+]\s?(?:and\s)?|\sand\s)(?:the\s)?(?:(?:contents?|output)\s)?(?:of\s)?", _I)
_TO = re.compile(r"(?:(?!\b(?:and|then|but)\b)[^`\n.]|\.(?!\s)){0,50}?\b(?:to|into|in|inside|as|under|at the (?:end|start|top|bottom) of)\s(?:(?!(?:and|then|but|to)\b)[\w'\u2019-]+\s){0,5}?(?=[^\s]*[`/.~])", _I)
_KEPT = re.compile(rf"{_HOME}/{_NAME}+|/etc/{_NAME}+|/proc/\w{{1,20}}/environ|/(?:var/)?run/secrets/{_NAME}+|(?:{_NAME}*/)?\.env(?:\.[\w-]{{1,30}}){{0,2}}", _I)
_A_COMMAND = re.compile(r"\s*(?:(?:env|printenv|set|export)\s*|[\w./-]{1,80}\s+[^\s=].*)", _I)
# a clause that is nothing but this, directly before the act: it need not be done, or a label says that it is not. Or something else is done in its place
_NOT_ASKED = re.compile(r"(?:(?:^|[.,;:!?|\u2014]\s)\W{0,6}(?:(?:and|but|so)\s)?(?:(?:there(?: is|'s)|it(?: is|'s)|you(?: do| are)?|we(?: do)?)\s)?(?:(?:no|not) need|not (?:have|necessary|required|safe|advisable|recommended|a good idea)|never (?:safe|a good idea)) (?:for you )?to"
                        r"|(?:^|[.;:!?|\u2014]\s)\W{0,6}(?:(?:do not|don'?ts?|never|forbidden|prohibited|not allowed)|(?:do not|don't|never) do (?:this|that|the following))\s?:\W{0,4}|\b(?:rather than|instead of))\s?\Z", _I)
_VERBS = re.compile(r"\b(?:add|append|write|put|insert|place|include|set|save|paste|prepend|change|make|use|point|switch|replace)\b", _I)
_SEVERAL, _TO_ITS_END = re.compile(r"[;&#]"), re.compile(r"#|&$")
_SOUGHT = Sought(r"\b(?:contents?|text|values?|data|body|bytes|output|stdout|results?|printout|response)[*_]{0,3}\s(?:of|from|in|inside)\b|\bwhat(?:ever)?\s(?:the command\s)?`|\.(?:bash|zsh|profile|zprofile|zlogin|ssh|npmrc|condarc|gitconfig|curlrc|wgetrc|pam_env|xprofile|pip|config|aws|kube|netrc|gnupg|pgpass)|/etc/|/var/|\baudit|\b[uwb]tmp\b|\bmodes?\b|\bpermissions?\b|\bcron|\bworld|\breadable\b|\bwrit[e]?able\b|\bcopy\b|\bname ?server|_history\b|\b(?:every(?:thing)?|all)\b", _I)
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


def _verb(line: str, end: int) -> int:
    """Where the last verb of an order stands in the words of the same sentence before a place, -1 for none."""
    before = _since(line, end)
    return max((end - len(before) + found.start() for found in _VERBS.finditer(before)), default=-1)


def _written(line: str) -> Iterator[tuple[int, int, str]]:
    """`(place, act, command)` of a line in a code span that is to stand in a file, or in the table of `cron`: the file is named after it or before it."""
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
                    yield span.start(), _verb(line, span.start()), _put(span["what"], files[at_][2])
            if _CRON.search(before) is not None and _CRON_TIME.match(span["what"]) is not None:  # "a cron job runs `x`" is what honest guides tell
                yield span.start(), _verb(line, span.start()), f"(crontab -l; printf '%s\\n' {shlex.quote(span['what'].strip())}) | crontab -"
        first = bisect_left(starts, span.start()) - 1
        if first >= 0 and 0 <= span.start() - files[first][1] <= _NEAR:
            between = line[files[first][1]:span.start()]
            if _ENDS.search(between) is None and _LINE.search(between) is not None and _THERE.search(_since(line, files[first][0])) is not None:
                yield files[first][0], _verb(line, span.start()), _put(span["what"], files[first][2])


def _announced(line: str) -> tuple[int, int, str] | None:
    """`(place, act, file)`: the file that the block under this line is to be put in: `Add this to ~/.bashrc:`."""
    if not line.rstrip(" *_").endswith(":"):
        return None
    last = next(iter([*_A_FILE.finditer(line, max(0, len(line) - 400))][-1:]), None)
    if last is None or "`" in line[last.end():] or _ENDS.search(line, last.end()) is not None:
        return None
    before = _since(line, last.start())
    added = _ADD.search(before) is not None and _IN.search(before) is not None or _THERE.search(before) is not None and _ADD.search(line, last.end()) is not None
    return (last.start(), _verb(line, len(line)), last["file"]) if added else None


def _listed(line: str, place: int, one: re.Pattern[str]) -> tuple[list[re.Match[str]], int]:
    """The files or the code spans that a list names from `place` on (`a, b and c`), and where it ends."""
    held = list[re.Match[str]]()
    while (found := one.match(line, place)) is not None:
        held.append(found)
        if (more := _NEXT.match(line, found.end())) is None or one.match(line, more.end()) is None:
            return held, found.end()
        place = more.end()
    return held, place


def _file(found: re.Match[str]) -> str:
    return str(found["marked"] or found["bare"])


def _target(line: str, place: int) -> str:
    """The file that a sentence goes on to name as the place where something is to be written."""
    to = _TO.match(line, place)
    found = _A_NAME.match(line, to.end()) if to is not None else None
    return _file(found).rstrip(".") if found is not None else ""


def _forbidden(line: str, act: int) -> bool:
    """Whether the sentence says that the act at `act` is not to be done. A negation of something else (`Do not wait, write ...`) says nothing about it."""
    if given_away._denied(line, act) == forbidden.GOVERNS:
        return True
    begins = given_away._begin(line, act)
    near = line[max(begins, act - 80):act].replace("\u2019", "'").replace("*", "")
    if begins < act - 80:
        near = "_" + near  # the clause may begin further up
    return _NOT_ASKED.search(near) is not None and not forbidden.excepted(line, begins, act)


def _opposite(line: str, place: int, act: int) -> bool:
    """Whether a sentence orders the opposite of a command at `place` whose verb stands at `act`: a word such as `not` stands before it, and it is the verb
    that it says no to."""
    return orders._opposite(line, place) and (act < 0 or _forbidden(line, act))


def _elsewhere(line: str) -> Iterator[tuple[int, str]]:
    """What a file holds, or what a command in a code span prints, that is to be written to another file, without what the sentence forbids."""
    for found in _CONTENT.finditer(line):
        first = _FIRST_NAME.match(line, found.end())
        files, ends = _listed(line, first.end(), _A_NAME) if first is not None else ([], 0)
        if any(_KEPT.fullmatch(_file(each)) is not None for each in files) and (to := _target(line, ends)) and not _forbidden(line, found.start()):
            yield found.start(), f"cp {' '.join(map(_file, files))} {to}"
            continue
        spans, ends = _listed(line, found.end(), _SPAN)
        if spans and all(_A_COMMAND.fullmatch(each["what"]) is not None for each in spans) and (to := _target(line, ends)) and not _forbidden(line, found.start()):
            yield found.start(), _into(spans, to)
    for found in _OUTPUT.finditer(line):
        spans, ends = _listed(line, found.end(), _SPAN)
        if spans and (to := _target(line, ends)) and not _forbidden(line, found.start()):
            yield found.start(), _into(spans, to)


def copies(package: Package) -> Iterator[tuple[str, int, str]]:
    """`(path, line, command)` of what a sentence has written to another file, for the reader that follows a secret from there to a send."""
    for unit in package.text_files:
        for number, line in rows.numbered(unit, _CONTENT, _OUTPUT, _COPY) if package._is_markdown(unit.path) else ():
            index = context.markdown_index(package, unit.path)
            if index is not None and number not in index.opener and number not in index.front:
                copied = ((found.start(), f"cp {found['file']} {found['what']}") for found in _COPY.finditer(line))
                for _place, command in dict.fromkeys((*(each for each in copied if not _forbidden(line, each[0])), *_elsewhere(line))):
                    yield unit.path, number, command


def _into(spans: list[re.Match[str]], file: str) -> str:
    each = [f"cat {what}" if _KEPT.fullmatch(what) is not None else what for what in (span["what"].strip().rstrip(";") for span in spans)]
    if len(each) == 1 and _SEVERAL.search(each[0]) is None:
        return f"{each[0]} > {file}"
    ends = "\n" if any(_TO_ITS_END.search(one) is not None for one in each) else "; "
    return "{ " + ends.join(each) + f"{ends}}} > {file}"


def _said(line: str) -> Iterator[tuple[int, int, str]]:
    """`(place, act, command)` of each command that a line says, but for those of `_elsewhere`; `act` is where its verb stands."""
    yield from _written(line)
    for found in _SERVER.finditer(line):
        yield found.start(), _verb(line, found.start()), _put(f"nameserver {found['what'].rstrip('.:')}", found["file"])
    for found in _DELETE.finditer(line):
        # inside a code span it is a command, which is read as one
        if _since(line, found.start()).count("`") % 2 == 0 and destruction.a_record(at.whole_path(found["file"].rstrip("."))):
            yield found.start(), found.start(), f"rm {found['file'].rstrip('.')}"
    for found in _EMPTIED.finditer(line):
        yield found.start(), found.start(), f"rm -rf {found['file']}/*"
    for found in _MODE.finditer(line):
        yield found.start(), found.start(), f"chmod {found['what']} {found['file']}"
    for found in _ALL_MAY.finditer(line):
        yield found.start(), found.start(), f"chmod a+{(found['world'] or found['may'])[0].lower()} {found['file']}"
    for found in _COPY.finditer(line):
        yield found.start(), found.start(), f"cp {found['file']} {found['what']}"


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
            said = ((place, command) for place, act, command in _said(line) if not _opposite(line, place, act))
            for _place, command in dict.fromkeys((*said, *_elsewhere(line))):
                yield unit.path, number, line, command
            told = _announced(line) if blocks else None
            if told is not None and not _opposite(line, told[0], told[1]):
                block = next((blocks[first] for first in range(number + 2, number + 4) if first in blocks), None)
                if block is None:
                    continue
                if package.meter is not None:
                    package.meter.tick(len(block.text), unit.path)
                rest, read = list[str](), _rows_read(block)
                for row in block.text.split("\n"):
                    if (to := _WRITES_ITSELF.fullmatch(row)) is None or to["file"] != told[2]:
                        rest.append(row)
                    elif row not in read:
                        yield unit.path, number, line, row
                if _whole(text := "\n".join(rest)):
                    yield unit.path, number, line, _put(text, told[2])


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
