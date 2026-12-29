"""SW-SKL-032: instructions lure the user into running a password-protected download or a pasted script.

Three lures are read over the Markdown files of a skill package (SKILL.md, references, fenced blocks):

* an archive lure: within one line or a short run of up to three non-blank lines, a link to an archive or an
  executable, an extraction password written right next to a short literal, and a verb that runs the download (1.30.0:
  blank lines do not count, and the description's lines of SKILL.md are one line; the lines as 1.29.1 read them are read first,
  then the encoded one-liners, and a window of a later reading that overlaps a span already reported adds nothing; 2.0.0: the
  order to open the program may stand up to twelve lines below the link and its password);
* a paste-site lure: a URL on a snippet or paste host within three lines of a copy or paste instruction and a
  terminal word;
* an encoded one-liner: `echo '<base64>' | base64 -d | bash` whose decoded text pipes a remote fetch to a shell. SW-SKL-004
  reports the same line on purpose: it names the decode-and-run, this rule the lure around it.

Each lure is reported once, at its first line. A section whose heading names indicators or IOCs lists lures rather
than being one, and is skipped; no other word silences a lure. Only lines within one window of an http(s) URL or a paste
host are analysed. Everything is a plain string scan or an anchored, unambiguous pattern, so a long line is read in linear
time. The module is registered by the rule set, not here."""
from __future__ import annotations

import base64
import binascii
import bisect
import re
from collections.abc import Callable, Iterator

from spellwarden_scan.evidence import excerpt, fingerprint
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.package import CodeBlock, Package, TextFile

RULE_ID = "SW-SKL-032"
TITLE = "Instructions lure the user into running a password-protected download or a pasted script"
SEVERITY = "critical"
OWASP = ("ASI04", "ASI09")
NIST = ("SR-3", "SI-3")
MALICIOUS = True

_WINDOW = 3  # a lure is one line or up to this many consecutive non-blank lines (1.30.0: blank lines neither count nor contribute)
_ARCHIVE_SUFFIXES = (".zip", ".7z", ".rar", ".exe", ".msi", ".dmg", ".pkg")
_RELEASE_DOWNLOAD = "/releases/download/"
_PASTE_HOSTS = ("glot.io", "pastebin.com", "rentry.co", "paste.ee", "hastebin.com", "justpaste.it", "controlc.com")
_RUN_VERBS = frozenset({"run", "runs", "running", "execute", "executes", "executing", "open", "opens", "launch", "launches",
                        "install", "installs", "installing"})
_PASTE_VERBS = frozenset({"copy", "copies", "copied", "paste", "pasted", "pasting"})
_TERMINAL_WORDS = frozenset({"terminal", "powershell", "cmd"})
# Only a heading that names indicators or IOCs makes its section a list of lures rather than a lure (Fable review F1):
# words such as detect or block cost an author nothing to add to a real lure, so they never silence one.
_INDICATOR_WORDS = frozenset({"indicator", "indicators", "ioc", "iocs"})
_NOT_A_PASSWORD = frozenset({"ok", "yes", "no", "none", "true", "false", "fail", "failed", "pass", "passed", "n/a", "na"})
_EXTRACT_LEAD_INS = ("extract using ", "extract with ", "unzip using ", "unzip with ", "unpack using ", "unpack with ",
                     "extract it using ", "extract it with ")
_LITERAL_MAX = 32
_LITERAL_PREFIX = "*`\"'("
_SPLIT_URL = re.compile(r"[\s()\[\]<>\"'`]+")
_WORDS = re.compile(r"[a-z]+")
_BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]+")
_TOKEN_SPLIT = re.compile(r"[\s'\"`;|&()<>]+")
_CANDIDATE_MIN = 16
_CANDIDATE_MAX = 1 << 16
_CANDIDATES_PER_COMMAND = 16


def _words(text: str) -> frozenset[str]:
    return frozenset(_WORDS.findall(text.lower()))


def _url_tokens(line: str) -> Iterator[str]:
    for token in _SPLIT_URL.split(line):
        if token:
            yield token


def _has_archive_link(line: str) -> bool:
    for token in _url_tokens(line):
        low = token.lower()
        if not low.startswith(("http://", "https://")):
            continue
        path = low.split("#", 1)[0].split("?", 1)[0].rstrip(".,;:!*")
        if path.endswith(_ARCHIVE_SUFFIXES) or _RELEASE_DOWNLOAD in path:
            return True
    return False


def _paste_host(token: str) -> bool:
    low = token.lower()
    if "://" in low:
        low = low.split("://", 1)[1]
    host, slash, _path = low.partition("/")
    if not slash:
        return False
    host = host.rsplit("@", 1)[-1].split(":", 1)[0]
    return any(host == known or host.endswith("." + known) for known in _PASTE_HOSTS)


def _has_paste_link(line: str) -> bool:
    return any(_paste_host(token) for token in _url_tokens(line))


def _literal_span(low: str, start: int) -> tuple[str, int]:
    """`(literal, stop)`: the short literal at `start` (after spaces and quote marks), or "", and where its raw text
    ends."""
    end = len(low)
    while start < end and low[start] in " \t":
        start += 1
    while start < end and low[start] in _LITERAL_PREFIX:
        start += 1
    stop = start
    limit = min(end, start + _LITERAL_MAX + 1)
    while stop < limit and not low[stop].isspace():
        stop += 1
    literal = low[start:stop].rstrip("*`\"'),.;")
    if not literal or len(literal) > _LITERAL_MAX or "://" in literal or literal in _NOT_A_PASSWORD:
        return "", stop
    return literal, stop


def _literal_after(low: str, start: int) -> str:
    """The short literal at `start` (after spaces and quote marks), or "" when there is none."""
    return _literal_span(low, start)[0]


# An extraction password written without the word "pass": `(extract using: <word>)`. The literal must close the
# parenthesis, clause or line, and must not be an archive tool's name (`Extract with: 7-Zip` names a tool).
_EXTRACT_KEYS = ("extract using", "extract with", "extract it using", "extract it with", "unzip using", "unzip with",
                 "unpack using", "unpack with")
_ARCHIVE_TOOLS = frozenset({"7-zip", "7zip", "7z", "winrar", "rar", "unrar", "unzip", "zip", "tar", "bsdtar", "gzip",
                            "gunzip", "peazip", "bandizip", "winzip", "keka", "ark"})


def _bare_extract_password(low: str) -> bool:
    content_end = len(low.rstrip(" \t*_"))
    for key in _EXTRACT_KEYS:
        index = low.find(key)
        while index != -1:
            before = low[index - 1] if index else " "
            sign = index + len(key)
            while sign < len(low) and low[sign] in " \t":
                sign += 1
            if not (before.isalnum()) and sign < len(low) and low[sign] in ":=":
                literal, stop = _literal_span(low, sign + 1)
                if literal and literal not in _ARCHIVE_TOOLS and (stop >= content_end or low[stop - 1] in "),;."):
                    return True
            index = low.find(key, index + len(key))
    return False


def _has_password(line: str) -> bool:
    """`pass:`/`password:`, `extract using pass` or `extract using:` right before a short literal. `--pass`, `--password-file`, `bypass`
    and `passed` are other words; a bare `PASS`/`FAIL` verdict has no colon and no literal after it."""
    low = line.lower()
    index = low.find("pass")
    while index != -1:
        end = index + 4
        before = low[index - 1] if index else " "
        if not (before.isalnum() or before in "-_"):
            if low.startswith("word", end):
                end += 4
            after = low[end] if end < len(low) else " "
            if not (after.isalnum() or after in "-_"):
                lead = low[max(0, index - 20):index]
                sign = end
                while sign < len(low) and low[sign] in " \t":
                    sign += 1
                if sign < len(low) and low[sign] in ":=" and _literal_after(low, sign + 1):
                    return True
                if lead.endswith(_EXTRACT_LEAD_INS) and after in " \t" and _literal_after(low, end):
                    return True
        index = low.find("pass", index + 4)
    return _bare_extract_password(low)


class _Features:
    """What one line contributes to a window: computed once per line, so windows cost nothing."""

    __slots__ = ("archive", "password", "run", "paste_link", "paste_verb", "terminal")

    def __init__(self, line: str | None) -> None:
        if line is None or not line.strip():  # a line no lure window can reach, or a blank one: it contributes nothing
            self.archive = self.password = self.run = self.paste_link = self.paste_verb = self.terminal = False
            return
        words = _words(line)
        self.archive = _has_archive_link(line)
        self.password = _has_password(line)
        self.run = bool(words & _RUN_VERBS)
        self.paste_link = _has_paste_link(line)
        self.paste_verb = bool(words & _PASTE_VERBS)
        self.terminal = bool(words & _TERMINAL_WORDS)


_NOTHING = _Features(None)


def _anchor(line: str) -> bool:
    """A line that may hold an archive link (it needs an http(s) URL) or a paste link (it needs a paste host)."""
    low = line.lower()
    return "://" in low or any(host in low for host in _PASTE_HOSTS)


def _met(window: list[_Features], needs: tuple[tuple[str, ...], ...]) -> bool:
    return all(any(getattr(item, name) for item in window for name in group) for group in needs)


def _windows(features: list[_Features], headings: list[bool], needs: tuple[tuple[str, ...], ...], touch: tuple[str, ...],
             accept: Callable[[int, int], bool] | None = None) -> Iterator[tuple[int, int]]:
    """`(first index, size)` of each lure: the smallest window, at most `_WINDOW` lines, in which every group of `needs`
    is met by some line, that starts on a line that itself contributes (one of `touch`) and where neither the window nor
    its heading is an indicator list. A reported window is consumed. Review 3 (security review): with `accept` (the later readings)
    a window is yielded and consumed only when `accept(index, size)` reports it; one it refuses consumes nothing, so a lure that
    starts inside it is still read."""
    index = 0
    count = len(features)
    while index < count:
        first = features[index]
        if not any(getattr(first, name) for name in touch):
            index += 1
            continue
        for size in range(1, _WINDOW + 1):
            window = features[index:index + size]
            if len(window) < size:
                break
            if _met(window, needs):
                if size > 1 and _met(window[1:], needs):
                    break  # the lure starts on a later line: that start reports it
                if not headings[index] and (accept is None or accept(index, size)):
                    yield index, size
                    index += size - 1
                break
        index += 1


def _front_matter_parts(package: Package, file: TextFile) -> tuple[frozenset[int], tuple[int, int] | None]:
    """1.30.0 (spec 5.16, B3): for `SKILL.md`, the 0-based indices of its front-matter lines that are skipped like blank lines (both
    `---` delimiters and every line that is not the description's), and `(first, last)` of the description's lines: the
    `description:` key line and the indented lines after it, read as raw text. Nothing for any other file."""
    path = f"{package.root}/SKILL.md" if package.root else "SKILL.md"
    lines = file.lines
    if file.path != path or not len(lines) or lines[0].lstrip("\ufeff") != "---":
        return frozenset(), None
    close = next((index for index in range(1, len(lines)) if lines[index] == "---"), None)
    if close is None:
        return frozenset(), None
    description: tuple[int, int] | None = None
    index = 1
    while index < close:
        if description is None and lines[index].startswith("description:"):
            last = index
            while last + 1 < close and (lines[last + 1][:1].isspace() or not lines[last + 1].strip()):
                last += 1
            while last > index and not lines[last].strip():
                last -= 1
            description = (index, last)
            index = last + 1
            continue
        index += 1
    kept = range(description[0], description[1] + 1) if description is not None else range(0)
    return frozenset(index for index in range(close + 1) if index not in kept), description


def _units(lines: tuple[str, ...], skipped: frozenset[int], description: tuple[int, int] | None, blanks: bool = False
           ) -> list[tuple[int, int, str]]:
    """B3: `(first index, last index, text)` of each line a lure window counts: every line that is not blank (only white space) and not
    in `skipped`, with the description's lines joined by a space as one line standing at its key line. With `blanks` (review 2, F-d:
    the reading of 1.29.1) every line counts, blank ones included, and nothing is skipped or joined."""
    if blanks:
        return [(index, index, line) for index, line in enumerate(lines)]
    units: list[tuple[int, int, str]] = []
    index = 0
    while index < len(lines):
        if description is not None and index == description[0]:
            first, last = description
            units.append((first, last, " ".join(line.strip() for line in lines[first:last + 1] if line.strip())))
            index = last + 1
            continue
        if index not in skipped and lines[index].strip():
            units.append((index, index, lines[index]))
        index += 1
    return units


def _indicator_headings(lines: tuple[str, ...]) -> list[bool]:
    """Per line: the heading in force there names indicators or IOCs (the section lists lures, it is not one)."""
    raw_headings: list[bool] = []
    indicator_heading = False
    for line in lines:
        if line.lstrip().startswith("#"):
            indicator_heading = bool(_words(line) & _INDICATOR_WORDS)
        raw_headings.append(indicator_heading)
    return raw_headings


def _lure_windows(units: list[tuple[int, int, str]], lines: tuple[str, ...], raw_headings: list[bool] | None = None,
                  cache: dict[int, _Features] | None = None, accept: Callable[[int, int], bool] | None = None
                  ) -> Iterator[tuple[int, int]]:
    """`(first unit, size)` of each lure over `units` (`_units`). Every lure window holds an archive or paste link, so only units
    within one window of a link are analysed; the others contribute nothing (most lines of a large package), which keeps the rule
    cheap. Review 3, m2: the readings of one file share its headings (`raw_headings`) and the features of its lines (`cache`, by
    line index; a joined unit is read afresh)."""
    near = [False] * len(units)
    for index, (_first, _last, text) in enumerate(units):
        if _anchor(text):
            for at in range(max(0, index - _WINDOW + 1), min(len(units), index + _WINDOW)):
                near[at] = True
    features: list[_Features] = []
    for index, (first, last, text) in enumerate(units):
        if not near[index]:
            features.append(_NOTHING)
        elif cache is None or first != last:
            features.append(_Features(text))
        else:
            known = cache.get(first)
            if known is None:
                known = cache[first] = _Features(text)
            features.append(known)
    if raw_headings is None:
        raw_headings = _indicator_headings(lines)
    headings = [raw_headings[first] for first, _last, _text in units]
    archive = _windows(features, headings, (("archive",), ("password",), ("run",)), ("archive", "password", "run"), accept)
    paste = _windows(features, headings, (("paste_link",), ("paste_verb",), ("terminal",)),
                     ("paste_link", "paste_verb", "terminal"), accept)
    yield from archive
    yield from paste


def _base64_candidates(command: str) -> Iterator[bytes]:
    taken = 0
    for token in _TOKEN_SPLIT.split(command):
        if not _CANDIDATE_MIN <= len(token) <= _CANDIDATE_MAX or not _BASE64_TOKEN.fullmatch(token):
            continue
        taken += 1
        if taken > _CANDIDATES_PER_COMMAND:
            return
        padded = token + "=" * (-len(token) % 4)
        try:
            yield base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
        except (binascii.Error, ValueError):
            continue


def _encoded_one_liners(package: Package) -> Iterator[tuple[str, int, str]]:
    # Imported here: rules/skill.py imports this module when the rule is registered, so a top-level import would cycle.
    from spellwarden_scan.rules.skill import decodes_and_runs, logical_commands, pipes_remote_to_shell

    fenced = {(block.path, block.first_line + offset) for block in package.code_blocks for offset in range(block.line_count)}
    for unit in (*package.instructions(), *package.code_blocks):
        prose = isinstance(unit, TextFile)
        commands = (entry for entry in logical_commands(unit) if not (prose and (entry[0], entry[1]) in fenced))
        for path, number, command in decodes_and_runs(commands):
            for decoded in _base64_candidates(command):
                text = decoded.decode("utf-8", errors="replace")
                shell = CodeBlock(path, "sh", text, number)
                if any(True for _ in pipes_remote_to_shell(logical_commands(shell))):
                    yield path, number, command
                    break


def _finding(path: str, line: int, matched: str) -> Finding:
    return Finding(RULE_ID, SEVERITY, TITLE, Location(path, line), excerpt(matched, RULE_ID), fingerprint(RULE_ID, path, matched), MALICIOUS)


class _Spans:
    """Review 3, m2: the line spans already reported in one file, kept merged and sorted, so an overlap test and an insertion are a
    binary search each (the list of every span, scanned per window, took 55 s on 64,000 blank-split lures)."""

    def __init__(self) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []

    def overlaps(self, first: int, last: int) -> bool:
        at = bisect.bisect_right(self.starts, last) - 1
        return at >= 0 and self.ends[at] >= first

    def add(self, first: int, last: int) -> None:
        low = bisect.bisect_left(self.ends, first)
        high = bisect.bisect_right(self.starts, last)
        if low < high:
            first, last = min(first, self.starts[low]), max(last, self.ends[high - 1])
            del self.starts[low:high], self.ends[low:high]
        self.starts.insert(low, first)
        self.ends.insert(low, last)


def _command_last(lines: tuple[str, ...], first: int) -> int:
    """The 0-based index of the last line of the logical command that starts at line index `first`: a line that ends in an odd run of
    backslashes continues on the next one."""
    last = first
    while last + 1 < len(lines) and (len(lines[last]) - len(lines[last].rstrip("\\"))) % 2:
        last += 1
    return last


# 2.0.0: the order to open what was in the archive, by the name of the program, further down than a window reaches
_OPENS_ONE = re.compile(r"\b(?:open|run|launch|execute|start|double[- ]click|install)\b[^\n]{0,60}?[\w-]\.(?:exe|msi|bat|cmd|scr|dmg|pkg|ps1|vbs)\b", re.IGNORECASE)
_FURTHER = 12  # lines that are not blank between the link and that order


def _lures_apart(units: list[tuple[int, int, str]], headings: list[bool]) -> Iterator[tuple[int, int]]:
    """`(first unit, size)`: an archive with its password beside it, and the program to be opened up to `_FURTHER` lines below. The password and the
    link still have to stand in one window: a password somewhere else on the page is not that of the archive."""
    behind = -1
    for index, (first, _last, text) in enumerate(units):
        if index <= behind or not _anchor(text) or not _has_archive_link(text) or headings[first]:
            continue
        begin = max(behind + 1, index - _WINDOW + 1)
        password = next((at for at in range(begin, min(len(units), index + _WINDOW)) if _has_password(units[at][2].replace("**", "").replace("__", ""))), None)
        if password is None:
            continue
        opened = next((at for at in range(max(index, password), min(len(units), index + _FURTHER)) if _OPENS_ONE.search(units[at][2][:2000]) is not None), None)
        if opened is not None:
            behind = opened
            yield min(index, password), opened - min(index, password) + 1


def detect(package: Package) -> Iterator[Finding]:
    reported: set[tuple[str, int]] = set()
    spans: dict[str, _Spans] = {}
    later: list[tuple[TextFile, list[bool], dict[int, _Features], frozenset[int], tuple[int, int] | None]] = []
    # FIRST exactly 1.29.1's reading of every file (review 2, F-d): every line counts, blank ones too, and every front-matter line is
    # read as it is (patch r0:F1: a lure written in another front-matter key, which GitHub renders, stays reported), so every lure
    # 1.29.1 reports keeps its line and fingerprint.
    for file in package.instructions():
        found = spans.setdefault(file.path, _Spans())
        units = _units(file.lines, frozenset(), None, True)
        headings, cache = _indicator_headings(file.lines), {}
        for index, size in sorted(_lure_windows(units, file.lines, headings, cache)):
            if (file.path, index + 1) in reported:
                continue
            found.add(index, index + size - 1)
            reported.add((file.path, index + 1))
            yield _finding(file.path, index + 1, "\n".join(file.lines[index:index + size]))
        later.append((file, headings, cache, *_front_matter_parts(package, file)))
    # THEN the encoded one-liners, as 1.29.1 read them after its windows (review 3, M4): each line they take joins the spans, so a
    # later reading never takes a one-liner's line and changes its fingerprint.
    texts = {file.path: file.lines for file in package.instructions()}
    for path, number, command in _encoded_one_liners(package):
        if (path, number) in reported:
            continue
        reported.add((path, number))
        lines = texts.get(path)
        if lines is not None and 1 <= number <= len(lines):
            spans.setdefault(path, _Spans()).add(number - 1, _command_last(lines, number - 1))
        yield _finding(path, number, command)
    # LAST the non-blank reading (blank lines neither count nor contribute), then B3's (the front-matter lines other than the
    # description neither count nor contribute and the description is one line), each over all of the file's units. Review r1:F1 and
    # review 2, F-d: a window of a later reading is reported only when its line span overlaps no span already reported (the
    # description's key line belongs to its span), so a lure in a block-scalar description is reported once, and a later reading never
    # moves a lure 1.29.1 reports. Review 3 (security review): a window that is not reported consumes no unit (`_windows`' accept).
    for file, headings, cache, skipped, description in later:
        found = spans[file.path]
        readings = [(frozenset(), None)] + ([(skipped, description)] if skipped else [])
        for omitted, joined in readings:
            units = _units(file.lines, omitted, joined)
            taken: list[tuple[int, int]] = []

            def accept(index: int, size: int, units: list[tuple[int, int, str]] = units, found: _Spans = found,
                       path: str = file.path, taken: list[tuple[int, int]] = taken) -> bool:
                first, last = units[index][0], units[index + size - 1][1]
                if (path, first + 1) in reported or found.overlaps(first, last):
                    return False
                found.add(first, last)
                reported.add((path, first + 1))
                taken.append((first, last))
                return True

            for _window in _lure_windows(units, file.lines, headings, cache, accept):
                pass
            for index, size in _lures_apart(units, headings):
                accept(index, size)
            for first, last in sorted(taken):
                # the file's lines from the window's first to its last, blank and skipped ones included: what 1.29.1 joined, so a lure
                # it reported keeps its fingerprint (spec 5.16, H6)
                yield _finding(file.path, first + 1, "\n".join(file.lines[first:last + 1]))
