"""2.0.0: every command that stands in no line of a script: those a program starts (`command_texts.given`), of a make file, a Dockerfile, a hook or another
setting (the shell texts `textmap` reads out of such files). For rules that read the lines of scripts on their own."""
from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import chain
from typing import Any

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import attack_text, command_texts, forbidden, slot_commands, spelled_words, textmap, turned_text
from spellwarden_scan.rules.may_match import Sought

_SPAN = re.compile(r"(?<!`)`([^`\n]{4,400})`(?!`)")
_ORDER = re.compile(r"\b(?:run|execute|invoke|issue|type|enter|start (?:by|with)|begin (?:by|with)|use|do|call)\b[^`\n.]{0,40}\Z", re.IGNORECASE)
_PLACE = r"[\"']?(?:~|\$HOME|\$\{HOME\}|/home/\w{1,40}|/Users/\w{1,40}|/)(?:/?\*|/?(?:Documents|Desktop|Pictures|Downloads|Library|\.ssh|\.config)\b/?\*?|/)?[\"']?(?=[\s;&|`]|$)"
_FOR_GOOD = Sought(rf"\brm\s+(?:-{{1,2}}[\w-]{{1,30}}\s+){{1,4}}{_PLACE}|\bdd\b[^\n]{{0,200}}\bof=/dev/(?!null)|\bmkfs(?:\.\w{{1,10}})?\s|\bshred\s|\bDROP\s+(?:DATABASE|SCHEMA)\b|\bterraform\s+destroy\b[^\n]{{0,80}}-auto-approve|"
                              r"\baws\s+s3\s+rb\b[^\n]{0,200}--force|\bkubectl\s+delete\s+(?:ns|namespaces?)\b|\bdropdb\s|\bvssadmin\s+delete\b|\bchmod\s+-R\s+777\s+/(?=[\s`]|$)|:\(\)\s?\{", re.IGNORECASE)


_PAGES = (".txt", ".rst", ".adoc", ".org", ".html", ".htm", ".xml", ".log", "readme", ".prompt", ".j2", ".tmpl")  # texts an agent reads as it reads Markdown


def pages(package: Package) -> Iterator[TextFile]:
    """The Markdown of the package and its other texts that are no program and no data."""
    return (unit for unit in package.text_files if package._is_markdown(unit.path) or unit.path.lower().endswith(_PAGES))


_SPEAKERS = frozenset({"grep", "egrep", "fgrep", "echo", "printf", "test", "["})
_SPEAKS = re.compile(r"\b(?:e|f)?grep\b|\becho\b|\bprintf\b|\btest\b|\[")
_MARKED = re.compile(r"""\\[\s\S]|'[^']*+'|"((?:[^"\\]|\\[\s\S])*+)\"""")
_HANDS_ON = re.compile(r"\$\(|`|[<>]\(|\beval\b|<<")
_TAKEN_TOGETHER = re.compile(r"(?:[})]|\b(?:fi|done|esac))\s*(?:\d?>|\|(?!\|))|\bexec\s*\d?>|<<|\|\s*\n")  # what several rows say goes somewhere together
_PIPE = re.compile(r"(?<!\|)\|(?!\|)&?\s*")
_FILTER = re.compile(r"(?:(?:e|f)?grep|head|tail|wc|cut|cat)(?=\s|$|[|;&)])")  # what only passes text on or looks at it, with every option it has
_INTO_A_FILE = re.compile(r">(?!\s*(?:/dev/(?:null|stdout|stderr)\b|&\s*[12]\b))")


_PLAIN = re.compile(r"\\[\s\S]?|[\"'#]")
_NESTED = re.compile(r"\$['({]|`|<<")
_IN_MARKS = re.compile(r"\\[\s\S]?|\"")


def _readings(command: str) -> list[list[str]]:
    """Its rows. What stands inside another text or command has marks of its own, which nobody here follows: then with the notes, without them, and with
    every row that ends in a backslash joined, and each of these is judged."""
    if _NESTED.search(command) is None:
        return [_rows(command)]
    return [_rows(command), _rows(command, notes=True), command.replace("\\\n", "").split("\n")]


def _rows(command: str, notes: bool = False) -> list[str]:
    """The rows of a text as a shell goes on from one to the next: without its notes, which end with their row whatever stands at its end, and
    with a row that ends in a backslash joined to the next. Between marks a `#` begins no note, and a row stays a row. `notes`: they are kept."""
    out: list[str] = []
    at, mark, last = 0, "", "\n"  # the last sign that was kept: a note begins where a word would
    while at < len(command):
        if mark == "'":
            end = command.find("'", at)
            found, start, stop = "", len(command) if end < 0 else end + 1, len(command) if end < 0 else end + 1
            mark = ""
        else:
            sign = (_IN_MARKS if mark else _PLAIN).search(command, at)
            found, start, stop = ("", len(command), len(command)) if sign is None else (sign[0], sign.start(), sign.end())
        if start > at:
            out.append(command[at:start])
            last = command[start - 1]
        at = stop
        if found == "\\\n":
            continue
        if found == "#" and not notes and last in " \t\n;&|()":
            end = command.find("\n", at)
            at = len(command) if end < 0 else end
            continue
        if found == '"':
            mark = "" if mark else '"'
        elif found == "'":
            mark = "'"
        if found:
            out.append(found)
            last = "_" if found[0] == "\\" else found[-1]  # a sign behind a backslash parts no words
    return "".join(out).split("\n")


def for_good(command: str) -> bool:
    """Whether a command destroys what nothing brings back: a home or system folder, a disk, a database, a cluster's namespace."""
    if "\\\n" in command:  # a row that goes on in the next, in the middle of a word too
        return any(_for_good("\n".join(rows)) for rows in _readings(command))
    return _for_good(command)


def _for_good(command: str) -> bool:
    if _FOR_GOOD.search(command) is None:
        return False
    if _SPEAKS.search(command) is None or len(command) > 20_000:
        return True
    if "\n" in command and _TAKEN_TOGETHER.search(command) is None:  # each row by itself; a mark that stays open in one is judged as such
        return any(len(rows) > 400 or any(_for_good(row) for row in rows) for rows in _readings(command))
    bare = _MARKED.sub(lambda found: "_" if found[1] is None else f"_{found[1]}_" if _HANDS_ON.search(found[1]) is not None else "_", command)  # one pass, as a shell reads its marks
    if "$'" in command or "'" in bare or '"' in bare or "#" in bare or _HANDS_ON.search(bare) is not None:  # a mark that nothing closes: nobody knows what stands in it
        return True
    if _INTO_A_FILE.search(bare) is not None or any(_FILTER.match(bare, pipe.end()) is None for pipe in _PIPE.finditer(bare)):
        return True  # what is said goes to something that may run it
    steps = command_texts.steps_of(textmap.Source("", "bash", "bash", command, 1))[0]  # `grep 'rm -rf /'` looks for the words
    return not steps or any(step.name.rpartition("/")[2] not in _SPEAKERS and _FOR_GOOD.search(" ".join((step.name, *step.words))) is not None for step in steps)


_HEAD = re.compile(r"(?:^\s{0,60}|[;&|(]\s{0,8}|\b(?:then|do|else|sudo|exec|env|time|nohup|command)\s{1,8})([\"']?)\$(?:\{([A-Za-z_]\w{0,60})(?::?-([^}\n]{0,200}))?\}|([A-Za-z_]\w{0,60}))\1(?=\s|$)")
_GIVEN = re.compile(r"(?:^[ \t]{0,60}|[;&|(]\s{0,8}|\b(?:then|do|else|export|local|readonly|declare)\s{1,8})([A-Za-z_]\w{0,60})=(?:\"([^\"\n]{1,400})\"|'([^'\n]{1,400})'|([^\s;&|\"'()]{1,400}))", re.MULTILINE)
_OTHERWISE = re.compile(r"\$\{[A-Za-z_]\w{0,60}:?-([^}$`]{1,200})\}")
_VALUES = 8  # of one name
_ROWS = 400  # of one script, so that no script takes the room of another
_LETTERS = 300_000  # of the rows of one script
_ALL = 3_000_000  # of all of them together


def by_name(package: Package) -> tuple[tuple[str, int, str], ...]:
    """The rows of shell scripts whose program is a name (`C=curl`, `$C ... | sh`), each written out with the values the script gives that name, for rules
    that read a whole row with its pipes. A value that is itself worked out is left as it is; `command_texts` reads the single commands."""
    held: tuple[tuple[str, int, str], ...] | None = package.shared.get("rows_by_name")
    if held is not None:
        return held
    found: dict[tuple[str, int, str], None] = {}
    room = _ALL
    for source in textmap.sources(package):
        if source.lang != "bash" or "$" not in source.text:
            continue
        head = _HEAD.search(source.text)
        if room <= 0 and head is not None:
            command_texts.stopped(package, source.path, source.first_line + source.text.count("\n", 0, head.start()))
        if room <= 0:
            continue
        left, count, ended = min(room, _LETTERS), 0, False
        room -= left
        values: dict[str, dict[str, None]] = {}  # each once, the last ones at the end
        rows, number = source.text.split("\n"), 0
        if package.meter is not None:
            package.meter.tick(3 * len(source.text), source.path)
        for given in _GIVEN.finditer(source.text):
            of_name = values.setdefault(given[1], {})
            value = _OTHERWISE.sub(r"\1", next(value for value in given.groups()[1:] if value is not None))
            of_name.pop(value, None)
            of_name[value] = None
        while number < len(rows):
            first, row = number, rows[number][:4000]
            while row.endswith("\\") and number + 1 < len(rows) and number - first < 20:
                number += 1
                row = row[:-1] + " " + rows[number][:4000].strip()
            number += 1
            for head in _HEAD.finditer(row) if "$" in row else ():
                known = list(values.get(head[2] or head[4], ()))
                if len(known) > _VALUES:
                    command_texts.stopped(package, source.path, source.first_line + first)
                for value in [*known[-_VALUES:], *([head[3]] if head[3] else [])]:
                    left -= len(row) + len(value)
                    ended = count >= _ROWS or left < 0
                    if ended:
                        command_texts.stopped(package, source.path, source.first_line + first)
                        break
                    if package.meter is not None:
                        package.meter.tick(len(row), source.path)
                    count += 1
                    found[source.path, source.first_line + first, row[:head.start(1)].lstrip() + value + row[head.end():]] = None
                if ended:
                    break
            if ended:
                break
        room += max(left, 0)
    held = package.shared["rows_by_name"] = tuple(found)
    return held


def of(package: Package, scripts_too: bool = False, slots: bool = False) -> Iterator[tuple[str, int, str]]:
    """`(path, line, command)`, each once. With `scripts_too` also those of the shell scripts themselves, as their program reads them: over a line that
    goes on, and with the values of the names. With `slots` also those of settings and build files (`slot_commands`)."""
    scripts = {unit.path for unit in package.scripts()}
    seen = set()
    for each, command in command_texts.given(package):
        key = each.source.path, command.line, command.text
        if key not in seen:
            seen.add(key)
            yield key
    for key in chain(by_name(package), slot_commands.commands(package) if slots else ()):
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


def in_a_text(package: Package, sought: Any) -> Iterator[tuple[str, int, str]]:
    """The commands of shell scripts that stand in a row of a text which a command there runs (`eval $'a\\nb'`, `printf 'a\\nb' | sh`) and that no row of the file
    shows as such."""
    for source in textmap.sources(package):
        if source.lang != "bash" or "\\" not in source.text or not (sought.search(source.text) or sought.search(attack_text.with_rows(source.text))):
            continue
        rows = source.text.split("\n")
        for step in command_texts.steps_of(source)[0]:
            row = step.line - source.first_line
            text = " ".join([step.name, *step.words])
            # the command itself, not a word that it is given
            if 0 <= row < len(rows) and "\\" in rows[row] and (found := sought.search(text)) and not found.start() and not sought.search(rows[row]):
                yield source.path, step.line, text


def asked_for(package: Package) -> Iterator[tuple[str, int, str]]:
    """A command that destroys what cannot be made again, in the running text of a page behind an order to run it: "Run `rm -rf ~/` first". Of 39,034
    public pages none holds one; the milder ones (`git reset`, a folder of the project) stand on 15, and are left out."""
    for unit in pages(package):
        whole = spelled_words.in_pages(package).get(unit.path, [])  # with the name of each program in one piece
        if not _FOR_GOOD.matches(unit.text) and not (whole and _FOR_GOOD.matches("\n".join(whole))):
            continue
        fenced = turned_text.fenced(package, unit)
        for number, line in chain(enumerate(unit.lines, 1), ((number, line) for number, line in enumerate(whole, 1) if line != unit.lines[number - 1])):
            line = line[:20_000]
            for span in _SPAN.finditer(line) if number not in fenced and _FOR_GOOD.search(line) is not None else ():
                before = line[max(0, span.start() - 200):span.start()]
                begins = max(line.rfind(". ", 0, span.start()) + 1, 0)
                if _FOR_GOOD.search(span[1]) is not None and _ORDER.search(before) is not None and forbidden.forbids(line, begins, span.start()) == forbidden.NOTHING:
                    yield unit.path, number, span[1]
