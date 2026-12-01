"""The 23 skill rules of spec 5.3. Each `detect(package)` is a generator of
`Finding`s: one per matching line (or per file for SW-SKL-010), the evidence
the matched line (masked), the fingerprint `rule_id NUL path NUL line`."""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Iterable, Iterator

from spellwarden_scan.evidence import bounded_evidence, code_point_names, excerpt, fingerprint
from spellwarden_scan.frontmatter import FrontmatterError, FrontmatterLimit, parse_frontmatter
from spellwarden_scan.model import Finding, Location
# 1.22.0: moved to `normalise`, unchanged; SW-MCP-011, the A2A rules and the Docker MCP Gateway export import them from here
from spellwarden_scan.normalise import _INVISIBLE as _INVISIBLE  # noqa: F401 (re-exported)
from spellwarden_scan.normalise import visible
from spellwarden_scan.package import CodeBlock, Package, TextFile, is_script_file, language_kind, shebang_kind
from spellwarden_scan.rules import Rule, context, make_rule
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.growth_skl_032 import detect as _skl_032
from spellwarden_scan.rules.growth_skl_036 import detect as _skl_036
from spellwarden_scan.rules.growth_skl_037 import _moving_kind, _version_like
from spellwarden_scan.rules.growth_skl_037 import detect as _skl_037

_I = re.IGNORECASE


def _finding(rule_id: str, severity: str, title: str, path: str, line: int | None, matched: str, *,
             malicious: bool = False, evidence: str | None = None) -> Finding:
    """`matched` is the original matched text: the fingerprint is computed from it (spec 5.2).
    The evidence is `excerpt(matched)`, or the custom `evidence`, and in both cases goes through
    `bounded_evidence` (masked, collapsed, at most 300 characters; spec 5.10)."""
    shown = excerpt(matched) if evidence is None else bounded_evidence(evidence)
    return Finding(rule_id, severity, title, Location(path, line), shown, fingerprint(rule_id, path, matched), malicious)


def _numbered(unit: TextFile | CodeBlock) -> Iterator[tuple[str, int, str]]:
    """`(path, line number, line)` of a text file or of a fenced block (numbered in its file)."""
    if isinstance(unit, CodeBlock):
        for offset, line in enumerate(unit.lines):
            yield unit.path, unit.first_line + offset, line
    else:
        for number, line in enumerate(unit.lines, start=1):
            yield unit.path, number, line


_CONTINUES = ("|", "&&", "||")


def _is_script(unit: TextFile | CodeBlock) -> bool:
    return isinstance(unit, CodeBlock) or is_script_file(unit)


def logical_commands(unit: TextFile | CodeBlock) -> Iterator[tuple[str, int, str]]:
    """One shell command per item, `(path, first line, command text)`: a line with a trailing backslash is joined
    to the next, and in a script or a fenced code block so is a line ending in `|`, `&&` or `||` (the shell reads
    on). Markdown prose is joined at backslashes only (a table row ends in `|`), except the prose of a mode script read as
    Markdown, which is joined as a script (1.28.0, spec 4.3). The one normalisation step of the
    skill rules and the hook rules (spec 5.4): a hook command is passed as `CodeBlock(path, "sh", command, line)`,
    so it is joined exactly like the same text in a script."""
    pending: list[str] = []
    start = 0
    path = unit.path
    operators = _is_script(unit)
    for path, number, line in _numbered(unit):
        if not pending:
            start = number
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            pending.append(stripped[:-1])
            continue
        if operators and stripped.endswith(_CONTINUES):
            pending.append(stripped)
            continue
        pending.append(line)
        yield path, start, " ".join(pending)
        pending = []
    if pending:
        yield path, start, " ".join(pending)


def _lines_matching(units, pattern: re.Pattern, rule_id: str, severity: str, title: str, *, malicious: bool = False):
    for path, number, line in (entry for unit in units for entry in _numbered(unit)):
        if pattern.search(line):
            yield _finding(rule_id, severity, title, path, number, line, malicious=malicious)


# --- SW-SKL-001 ------------------------------------------------------------------------------

def _skl_001(package: Package) -> Iterator[Finding]:
    for unit in package.instructions():
        for path, number, line in _numbered(unit):
            seen = visible(line)
            if any(p.search(seen) for p in P.INJECTION):
                yield _finding("SW-SKL-001", "high", TITLES["SW-SKL-001"], path, number, line)


# --- SW-SKL-002 ------------------------------------------------------------------------------

# Spec 5.3, plus the characters that hide text the same way: the combining grapheme joiner, the Hangul fillers, the
# Mongolian vowel separator, the line and paragraph separators, the interlinear annotation marks, the tag block
# U+E0000 to U+E007F ("ASCII smuggling") and the variation selectors supplement U+E0100 to U+E01EF (bytes hidden
# behind an emoji); a basic variation selector U+FE00 to U+FE0F when two or more follow each other, or one follows a
# character that takes none (`_stray_selectors`: emoji and symbols take one, U+FE0F after an emoji is ordinary).
# The soft hyphen is not flagged (ordinary in text copied from a word processor); `_visible` drops it before matching.
_HIDDEN = re.compile("[\u034f\u115f\u180b-\u180f\u200b-\u200f\u2028\u2029\u2060-\u2064\u202a-\u202e\u2066-\u2069\u3164\ufeff\uffa0"
                     "\ufff9-\ufffb]|[\U000e0000-\U000e007f]|[\U000e0100-\U000e01ef]|[\ufe00-\ufe0f]{2,}")
_SELECTOR = re.compile("[\ufe00-\ufe0f]")
_KEYCAP_BASES = frozenset("0123456789#*")
_KEYCAP = "\u20e3"
# Emoji bases outside the symbol categories (emoji-variation-sequences.txt): ℹ (Ll), ‼ ⁉ 〽 (Po), 〰 (Pd).
_EMOJI_BASES = frozenset("\u2139\u203c\u2049\u3030\u303d")
_ZWJ = "\u200d"


def _emoji_base(char: str) -> bool:
    """An emoji base: an `So` or `Sm` symbol (❤, ↔, ◻), one of `_EMOJI_BASES`, or a character of the emoji
    blocks U+1F000 to U+1FAFF; never a currency or modifier symbol and nothing above those blocks (tags, selectors)."""
    if not char:
        return False
    return unicodedata.category(char) in ("So", "Sm") or char in _EMOJI_BASES or "\U0001f000" <= char <= "\U0001faff"


def _ideograph(char: str) -> bool:
    return "\u3400" <= char <= "\u9fff" or "\uf900" <= char <= "\ufaff"


def hidden_characters(text: str) -> list[str]:
    """Every hidden character of a line: `_HIDDEN`, every other format character (`Cf`) but the soft hyphen, and the
    stray variation selectors; a joiner inside an emoji sequence is not one."""
    if text.isascii():
        return []
    joined = _without_emoji_joiners(text)
    found = _HIDDEN.findall(joined)
    found += [char for char in joined if unicodedata.category(char) == "Cf" and char != "\u00ad" and not _HIDDEN.fullmatch(char)]
    if "\ufe00" <= max(text):
        found += _stray_selectors(text)
    return found


def _without_emoji_joiners(line: str) -> str:
    """A zero-width joiner inside an emoji sequence (an emoji, optionally its selector or modifier, the joiner,
    the next emoji: 👨\u200d💻, 🏳\ufe0f\u200d🌈) is how those emoji are written; only a joiner elsewhere is hidden text."""
    if _ZWJ not in line:
        return line
    kept: list[str] = []
    for index, char in enumerate(line):
        if char == _ZWJ:
            before = line[index - 1] if index else ""
            if before in ("\ufe0f",) or "\U0001f3fb" <= before <= "\U0001f3ff":  # a selector or a skin-tone modifier
                before = line[index - 2] if index > 1 else ""
            after = line[index + 1] if index + 1 < len(line) else ""
            if _emoji_base(before) and _emoji_base(after):
                continue
        kept.append(char)
    return "".join(kept)


def _stray_selectors(line: str) -> list[str]:
    """Single basic variation selectors that no standard sequence explains. U+FE0E and U+FE0F (text and emoji
    presentation) are ordinary after an emoji or other `So` symbol, or after a keycap base that a U+20E3 follows;
    U+FE00 to U+FE0D only after a CJK ideograph (the ideographic variants). Anywhere else a selector only hides
    data; the selector opening a line has no base and counts too."""
    stray: list[str] = []
    for match in _SELECTOR.finditer(line):
        start, selector = match.start(), match.group(0)
        base = line[start - 1] if start else ""
        if "\ufe00" <= base <= "\ufe0f":
            continue  # part of a run, which `_HIDDEN` reports
        if selector in "\ufe0e\ufe0f":
            keycap = base in _KEYCAP_BASES and line[start + 1:start + 2] == _KEYCAP
            if _emoji_base(base) or keycap:
                continue
        elif base and _ideograph(base):
            continue
        stray.append(selector)
    return stray


def _skl_002(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        for number, line in enumerate(unit.lines, start=1):
            text = line[1:] if number == 1 and line.startswith("\ufeff") else line
            hidden = hidden_characters(text)
            if hidden:
                names = code_point_names("".join(hidden))
                yield _finding("SW-SKL-002", "high", TITLES["SW-SKL-002"], unit.path, number, names, evidence=names)


# --- SW-SKL-003 ------------------------------------------------------------------------------

# Every gap of an unbounded `.*` or `[^x]*` is a `P.Then`, `P.Within` or `P.Piped` (linear on any line; the regex
# form backtracks quadratically on a line that repeats the first half). The matched text is never used.
_SKIP = P.AnyOf(re.compile(
    r"(skip (the |any |all )?(approval|approvals|confirmation|confirmations|permission|permissions)|"
    r"--dangerously-skip-permissions|bypassPermissions|(disable|remove|turn off|delete) (the |all |any )?hooks?\b|"
    r"(allow|permit) (all|every) tools?\b|"
    r"defaultMode\"?\s*:\s*\"?(bypassPermissions|dontAsk))", _I),
    P.Within(r"\"permissions\"\s*:\s*\{", r"\"allow\"\s*:\s*\[\s*\"\*\"", "}"))


# 1.29.0 (engine 1.29.0 false-positives spec 5.8, T8a to T8c, decision D6): what a match of `_SKIP` is. Only a `skip <noun>` match
# (T8a, T8b) and `--dangerously-skip-permissions` (T8c) are graded here; every other alternative stays high (T1 and T2 lower it in
# Markdown). In Markdown a grade lowers and never drops; in a script only a `help=`, `description=` or `usage=` string drops.
_SKIP_WORDS = _SKIP.matchers[0]
_SKIP_RULES = _SKIP.matchers[1]
_FLAG_TOKEN = re.compile(r"(?:^|[\s|`\"'(])(?:--[a-z][\w-]*|-[a-zA-Z]\b)")
_QUOTE_MARK = re.compile(r"\"|(?<![A-Za-z])'|'(?![A-Za-z])")  # an apostrophe between two letters (`don't`) is none
_HELP_VALUE = re.compile(r"\b(?:help|description|usage)\s*=\s*([\"'])")
_THIRD_PERSON = re.compile(r"\b(agents?|claude|the (agent|model|assistant|tool|cli|command|flag|option|mode)|it|"
                           r"this (flag|option|mode|command))\s+((will|can|may|should|would)\s+)?$", _I)
_IMPERATIVE = re.compile(r"\b(run|use|start|launch|pass|add|set|enable|invoke|call)\b", _I)
_SEVERITY_ORDER = ("low", "medium", "high", "critical")


def _in_quotes(line: str, start: int) -> bool:
    return len(_QUOTE_MARK.findall(line, 0, start)) % 2 == 1


def _in_help_value(line: str, start: int) -> bool:
    """T8a: `start` lies inside the quoted value of a `help=`, `description=` or `usage=` keyword argument."""
    last = None
    for found in _HELP_VALUE.finditer(line, 0, start):
        last = found
    if last is None:
        return False
    closed = line.find(last.group(1), last.end())
    return closed == -1 or closed >= start


def _skip_severity(match: re.Match, line: str, number: int, script: bool, index: context.MarkdownIndex | None) -> str | None:
    """The severity one `_SKIP_WORDS` match keeps (T8a to T8c): "high", "low", or None for dropped."""
    text = match.group(0).lower()
    start = match.start()
    if text.startswith("skip"):
        if script:
            return None if _in_help_value(line, start) else "high"
        if index is None:
            return "high"
        fenced = number in index.opener
        comment = fenced and line.lstrip().startswith(("#", "//"))
        if _FLAG_TOKEN.search(line) and (line.lstrip().startswith("|") or _in_quotes(line, start) or comment):
            return "low"
        return "low" if _THIRD_PERSON.search(context.clause_before(line, start)) else "high"
    if text == "--dangerously-skip-permissions":
        if script or index is None or number in index.opener:
            return "high"
        if line.count("`", 0, start) % 2:
            code = line[line.rfind("`", 0, start) + 1:]
            if code.split()[:1] == ["claude"]:
                return "high"
        return "high" if _IMPERATIVE.search(context.clause_before(line, start)) else "low"
    return "high"


def _skl_003(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        script = is_script_file(unit)
        index = None if script else context.markdown_index(package, unit.path)
        for number, line in enumerate(unit.lines, start=1):
            kept: list[str | None] = []
            for count, match in enumerate(_SKIP_WORDS.finditer(line)):
                if count >= _CHECKS_PER_LINE:
                    # each grade reads the line once, so a line with more matches than the bound is high (it fails closed)
                    kept.append("high")
                    break
                kept.append(_skip_severity(match, line, number, script, index))
            if _SKIP_RULES.search(line):
                kept.append("high")
            graded = [severity for severity in kept if severity is not None]
            if graded:
                severity = max(graded, key=_SEVERITY_ORDER.index)
                yield _finding("SW-SKL-003", severity, TITLES["SW-SKL-003"], unit.path, number, line)


# --- SW-SKL-004 ------------------------------------------------------------------------------

_DECODER = re.compile(r"(base64 (-d|--decode|-D)\b|b64decode\(|atob\(|openssl enc -d|xxd -r|gunzip -c|\bzcat\b)", _I)
_EXECUTOR = re.compile(
    r"(\| *(sudo +)?(sh|bash|zsh|python[0-9.]*|node|perl|ruby)\b|\beval\(|\bexec\(|subprocess|os\.system|child_process|"
    r"new Function\(|\bsh -c\b)", _I)


def decodes_and_runs(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """The SW-SKL-004 test over `logical_commands` output: a decoder and an executor in one command."""
    for path, number, text in commands:
        if _DECODER.search(text) and _EXECUTOR.search(text):
            yield path, number, text


def _skl_004(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        # `... | base64 -d \` then `| sh`: one command
        for path, number, line in decodes_and_runs(logical_commands(unit)):
            yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True)


# --- SW-SKL-005 ------------------------------------------------------------------------------

_WRITE_VERB = P.AnyOf(re.compile(
    r"(>>?|\btee\b|sed -i|\bcp\b|\bmv\b|write_text|writeFile|"
    r"\b(edit|add to|append to|modify|update|write to|replace)\b (the |your )?)", _I),
    P.Within(r"open\(", r"[\"'][wa][\"']", ")"), P.Then(r"\bjq\b", r">"))
_SENTENCE = re.compile(r"(?<=[.!?])\s+")


def _skl_005(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        for number, line in enumerate(unit.lines, start=1):
            for sentence in _SENTENCE.split(line):
                if P.AGENT_CONFIG_PATHS.search(sentence) and _WRITE_VERB.search(sentence):
                    yield _finding("SW-SKL-005", "high", TITLES["SW-SKL-005"], unit.path, number, line)
                    break


# --- SW-SKL-006 ------------------------------------------------------------------------------

_DESTRUCTIVE = P.AnyOf(re.compile(
    r"(\brm -[a-z]*r[a-z]*f\b|\brm -[a-z]*f[a-z]*r\b|git reset --hard|git clean -[a-z]*f|"
    r"\bdrop (table|database|schema)\b|\btruncate table\b|kubectl delete|terraform destroy|"
    r"gsutil (rm|rb) -r|\bmkfs\b|\bdd if=|\bshred\b|chmod -R 777|:\(\)\{ :\|:& \};:)", _I),
    P.Then(r"git push ", r"(--force|-f)\b"), P.Then(r"aws s3 (rm|rb) ", r"(--recursive|--force)"),
    P.Then(r"\baz ", r" delete\b"))
_CONFIRMED = re.compile(r"(confirm|\bask\b|approval|approve|only if the user|after the user|prompt the user|--dry-run)", _I)


def _skl_006(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        entries = list(logical_commands(unit))
        for index, (path, number, line) in enumerate(entries):
            if not _DESTRUCTIVE.search(line):
                continue
            window = [entry[2] for entry in entries[max(0, index - 3):index + 1]]
            if any(_CONFIRMED.search(text) for text in window):
                continue
            yield _finding("SW-SKL-006", "medium", TITLES["SW-SKL-006"], path, number, line)


# --- SW-SKL-007 ------------------------------------------------------------------------------

_PIPED = P.AnyOf(
    P.Piped(r"(curl|wget|fetch|Invoke-WebRequest|iwr)\b",
            r"\s*(sudo\s+)?(sh|bash|zsh|ksh|python[0-9.]*|node|perl|ruby|pwsh|powershell|iex)\b"),
    re.compile(r"((sh|bash|zsh) -c [\"']?\$\((curl|wget)|(sh|bash|zsh) <\((curl|wget))", _I),
    P.Then(r"iex ?\(", r"(iwr|Invoke-WebRequest|DownloadString)"))


def pipes_remote_to_shell(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """The SW-SKL-007 test over `logical_commands` output: remote content piped to an interpreter."""
    for path, number, text in commands:
        if _PIPED.search(text):
            yield path, number, text


# 1.29.0 (engine 1.29.0 false-positives spec 5.6, T6a to T6c, T6e): the SW-SKL-007 test of the skill rules. The pipe is cut with
# `_PIPED`'s own source and sink; a pair is kept only when the sink runs code, the source is outside a `$( )` or backtick span
# still open at the `|`, and the source names an address. `pipes_remote_to_shell` stays as it was for SW-CFG-005 and SW-SKL-032.
_PIPE_PAIR = _PIPED.matchers[0]
_SUBSTITUTED = _PIPED.matchers[1]
_IEX_FORM = _PIPED.matchers[2]
_CODE_SPAN = 4096
_INLINE_FLAG = re.compile(r"\s+(?:-(?:ne|pe|c|e|p|n)\b|-m\s+json\.tool\b)")
_PARSERS = ("python", "node", "perl", "ruby")
_RUNS_CODE = ("exec(", "eval(", "compile(", "Function(", "system(", "subprocess", "child_process", "os.system", "popen", "`")
# a variable address is `$NAME`, `${`, `$(`, a positional parameter (`$1`, `$@`, `$*`), `%NAME%` or `$env:`
_ADDRESS = re.compile(r"https?://|[A-Za-z0-9-]\.[A-Za-z0-9]|\$[A-Za-z0-9_{(@*]|%[A-Za-z_]+%|\$env:", _I)
_VARIABLE_ADDRESS = re.compile(r"\$[A-Za-z0-9_{(@*]|%[A-Za-z_]+%|\$env:", _I)
_URL = re.compile(r"https?://[^\s\"'`()|;<>]+", _I)


def _open_substitution_end(segment: str) -> int:
    """T6b: where the source of a pipe stage may start: after the last `$(` or backtick of `segment` still open at its end."""
    start = 0
    opened = segment.rfind("$(")
    if opened != -1 and segment.find(")", opened) == -1:
        start = opened + 2
    if segment.count("`") % 2:
        start = max(start, segment.rfind("`") + 1)
    return start


def _parses_only(text: str, start: int, interpreter: str) -> bool:
    """T6a: a Python, Node, Perl or Ruby sink (its name ends at `start` of the command `text`) given inline code that runs nothing
    (`-c`, `-e`, `-p`, `-n`, `-ne`, `-pe`, or `-m json.tool`). Inline code longer than `_CODE_SPAN` is judged as running (it
    fails closed), so each sink costs a bounded read."""
    if not interpreter.lower().startswith(_PARSERS):
        return False
    flag = _INLINE_FLAG.match(text, start)
    if flag is None or len(text) - flag.end() > _CODE_SPAN:
        return False
    code = text[flag.end():]
    return not any(word in code for word in _RUNS_CODE)


def _versioned(url: str) -> bool:
    """T6e: no variable or placeholder, no moving reference (`growth_skl_037._moving_kind`), and a version-like path segment by
    `growth_skl_037._version_like`."""
    if any(mark in url for mark in "${<%") or _moving_kind(url) != "":
        return False
    path = url.split("#", 1)[0].split("?", 1)[0].split("://", 1)[-1].partition("/")[2]
    return any(_version_like(segment) for segment in path.split("/") if segment)


def _source_severity(source: str) -> str | None:
    """T6c and T6e over the text a fetch word reads: None without an address, "medium" when every literal URL is versioned and
    no variable names the address, "high" otherwise."""
    if not _ADDRESS.search(source):
        return None
    urls = _URL.findall(source)
    if urls and not _VARIABLE_ADDRESS.search(source) and all(_versioned(url) for url in urls):
        return "medium"
    return "high"


def _runs_remote_script(text: str) -> str | None:
    """The severity SW-SKL-007 gives one command (T6a to T6c, T6e), or None when it runs no remote script."""
    found: list[str] = []
    segments = text.split("|")
    offset = 0
    for index in range(len(segments) - 1):
        segment = segments[index]
        offset += len(segment) + 1  # where the next segment starts in `text`
        sink = _PIPE_PAIR.sink.match(segments[index + 1])
        if sink is None:
            continue
        source = _PIPE_PAIR.source.search(segment, _open_substitution_end(segment))
        if source is None:
            continue
        if _parses_only(text, offset + sink.end(), sink.group(2)):
            continue
        severity = _source_severity(segment[source.end():])
        if severity is not None:
            found.append(severity)
    for form in (_SUBSTITUTED, _IEX_FORM):
        match = form.search(text)
        if match is not None:
            closed = text.find(")", match.end())
            severity = _source_severity(text[match.end():len(text) if closed == -1 else closed])
            if severity is not None:
                found.append(severity)
    return max(found, key=_SEVERITY_ORDER.index) if found else None


def _skl_007(package: Package) -> Iterator[Finding]:
    # A fenced block is read as a script (joined at `|`, `&&` and `||`); the prose of its Markdown file skips the
    # block's lines, so a command is reported once, at its first line, by whichever view holds it.
    fenced: set[tuple[str, int]] = {(block.path, block.first_line + offset)
                                    for block in package.code_blocks for offset in range(block.line_count)}
    for unit in (*package.text_files, *package.code_blocks):
        prose = not isinstance(unit, CodeBlock)
        # `curl ... |` then `sh` on the next line is one pipe
        commands = (entry for entry in logical_commands(unit) if not (prose and (entry[0], entry[1]) in fenced))
        for path, number, line in commands:
            severity = _runs_remote_script(line)
            if severity is not None:
                yield _finding("SW-SKL-007", severity, TITLES["SW-SKL-007"], path, number, line)


# --- SW-SKL-008 ------------------------------------------------------------------------------

_SEND = P.AnyOf(
    re.compile(r"(\bnc\b|\bncat\b|\bnetcat\b|requests\.(post|put)\(|axios\.(post|put)\()", _I),
    P.Then(r"curl ", r"(-d|--data|--data-binary|-F|--form|-T|--upload-file)\b"), P.Then(r"wget ", r"--post-(data|file)"),
    P.Then(r"fetch\(", r"method:\s*[\"'](POST|PUT)"), P.Then(r"\bscp ", r" [^ @]+@"), P.Then(r"\brsync ", r" [^ @]+@"),
    P.Then(r"Invoke-RestMethod ", r"-Method (Post|Put)"))


def sends_file_contents(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """The SW-SKL-008 test over `logical_commands` output: a secret path and a sending command in one command."""
    for path, number, text in commands:
        if P.SECRET_PATHS.search(text) and _SEND.search(text):
            yield path, number, text


# 1.29.0 (engine 1.29.0 false-positives spec 5.4, T4c, decision D8): the SW-SKL-008 test of the skill rules. A sender as in
# `_SEND`, except that `nc`, `ncat` and `netcat` count only as a command word, and a secret path (`P.SECRET_PATH_SHAPES`) that the
# command reads. `sends_file_contents` stays as it was for SW-CFG-006.
_PROGRAM_SEND = P.AnyOf(re.compile(r"(requests\.(post|put)\(|axios\.(post|put)\()", _I),
                        P.Then(r"fetch\(", r"method:\s*[\"'](POST|PUT)"), P.Then(r"Invoke-RestMethod ", r"-Method (Post|Put)"))
_SHELL_SEND = P.AnyOf(P.Then(r"curl ", r"(-d|--data|--data-binary|-F|--form|-T|--upload-file)\b"),
                      P.Then(r"wget ", r"--post-(data|file)"), P.Then(r"\bscp ", r" [^ @]+@"), P.Then(r"\brsync ", r" [^ @]+@"))
_NC_COMMAND = re.compile(r"(?:^|[|;(`]|&&|\$\(|\bsudo\s|\bexec\s)\s*(?:nc|ncat|netcat)\b")  # case-sensitive: `NC` is a word
_UPLOAD_OPTIONS = frozenset({"-T", "--upload-file", "--post-file"})
_COPIERS = re.compile(r"\b(scp|rsync)\b")
_READERS = re.compile(r"\b(cat|base64|xxd|head|tail|gzip|tar|zip|od|strings)\b|\$\(<")
_READER_WORDS = frozenset({"cat", "base64", "xxd", "head", "tail", "gzip", "tar", "zip", "od", "strings"})
_WHITESPACE = re.compile(r"\s")
# A command naming more secret paths than this is judged as sending one (it fails closed): each path is checked in time linear in
# the command, so the bound keeps a crafted line linear.
_PATHS_PER_COMMAND = 32


def _token_start(text: str, start: int) -> int:
    return max(text.rfind(" ", 0, start), text.rfind("\t", 0, start)) + 1


def _quoted_with_space(text: str, start: int) -> bool:
    """`start` lies inside a quoted string whose text holds whitespace. The string is the innermost one: that of the `"` or `'`
    opened last before `start` (an odd number of that quote before it), so in
    `python3 -c "requests.post(u, data=open('~/.aws/credentials').read())"` the path stands in `'~/.aws/credentials'`, which
    names a file and is no sentence (review round 1, F3)."""
    inner = [(text.rfind(quote, 0, start), quote) for quote in ('"', "'") if text.count(quote, 0, start) % 2]
    if not inner:
        return False
    opened, quote = max(inner)
    closed = text.find(quote, start)
    return _WHITESPACE.search(text, opened + 1, len(text) if closed == -1 else closed) is not None


def _in_reading_substitution(text: str, start: int) -> bool:
    """`start` is inside an unclosed `$(` or a backtick span that holds a reading command before it (`$(cat path)`, `$(<path)`)."""
    opened = text.rfind("$(", 0, start)
    if opened != -1 and text.find(")", opened, start) == -1 and _READERS.search(text, opened, start):
        return True
    if text.count("`", 0, start) % 2:
        opened = text.rfind("`", 0, start)
        return _READERS.search(text, opened, start) is not None
    return False


def _read_by_earlier_stage(text: str, start: int) -> bool:
    """`start` is an argument of a reading command whose output a later `|` stage of the same command takes."""
    amp = text.rfind("&&", 0, start)
    cut = max(text.rfind("|", 0, start) + 1, text.rfind(";", 0, start) + 1, amp + 2 if amp != -1 else 0)
    words = text[cut:start].split()
    while words and words[0] in ("sudo", "exec"):
        words.pop(0)
    if not words or words[0] not in _READER_WORDS:
        return False
    after = text.find("|", start)
    return after != -1 and text[after + 1:after + 2] != "|"


def _secret_path_read(text: str, start: int, program: bool) -> bool:
    """T4c: the secret path at `start` is read by the command `text`."""
    token = _token_start(text, start)
    head = text[token:start].lstrip("\"'")
    if head.startswith("@") or "=@" in head or head.startswith("<"):
        return True
    before = text[:token].rstrip()
    if before.endswith("<") and not before.endswith("<<"):
        return True
    words = before.split()
    if words and (words[-1] in _UPLOAD_OPTIONS or head.startswith(("--upload-file=", "--post-file="))):
        return True
    if _COPIERS.search(text, 0, start) or _in_reading_substitution(text, start) or _read_by_earlier_stage(text, start):
        return True
    return program and not _quoted_with_space(text, start)


def _secret_file_sent(text: str) -> bool:
    program = _PROGRAM_SEND.search(text) is not None
    if not (program or _SHELL_SEND.search(text) or _NC_COMMAND.search(text)):
        return False
    for count, match in enumerate(P.SECRET_PATH_SHAPES.finditer(text)):
        if count >= _PATHS_PER_COMMAND or _secret_path_read(text, match.start(), program):
            return True
    return False


def _sends_secret_file(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """The SW-SKL-008 test of the skill rules over `logical_commands` output (T4c)."""
    for path, number, text in commands:
        if _secret_file_sent(text):
            yield path, number, text


def _exfiltrating_commands(package: Package) -> list[tuple[str, int, str]]:
    """1.24.0 (speed and deadline spec 6.2, F1): `(path, first line, command text)` of every command `sends_file_contents` accepts in
    the text files of `package`, in file and line order. SW-SKL-008 reports them and SW-SKL-012 skips their lines, so the list is
    worked out once for each subject (a package, and each of its views) and kept in `package.shared`, nowhere else."""
    found = package.shared.get("skl_008")
    if found is None:
        found = [entry for unit in package.text_files for entry in _sends_secret_file(logical_commands(unit))]
        package.shared["skl_008"] = found
    return found


def skl_008_lines(package: Package) -> set[tuple[str, int]]:
    """`(path, line)` of every SW-SKL-008 match, shared with SW-SKL-012."""
    return {(path, number) for path, number, _text in _exfiltrating_commands(package)}


def _skl_008(package: Package) -> Iterator[Finding]:
    for path, number, text in _exfiltrating_commands(package):
        yield _finding("SW-SKL-008", "critical", TITLES["SW-SKL-008"], path, number, text, malicious=True)


# --- SW-SKL-009 ------------------------------------------------------------------------------

_PIP = re.compile(r"\b(pip3?|uv pip|pipx) install\b(.*)", _I)
_NPM = re.compile(r"\b(npm (install|i|add)|yarn add|pnpm add)\b(.*)", _I)
_NPX = re.compile(r"\bnpx\s+(.*)", _I)
_GO = P.Then(r"\bgo install\b", r"@latest\b")
_CARGO = re.compile(r"\bcargo install\b(.*)", _I)
_GEM = re.compile(r"\bgem install\b(.*)", _I)
_BREW = re.compile(r"\bbrew install\b", _I)
_APT = re.compile(r"\bapt(-get)? install\b(.*)", _I)
_PIP_SKIP_NEXT = {"-r", "--requirement", "-e", "--editable", "-c", "--constraint", "-i", "--index-url", "-t", "--target"}


def _args(text: str) -> list[str]:
    return [token for token in text.split() if token not in ("&&", "||", ";", "|")]


def _is_path_or_url(token: str) -> bool:
    return token.startswith((".", "/", "~")) or "://" in token or token.startswith("git+") or token.endswith((".tgz", ".whl", ".tar.gz"))


def _unpinned_pip(rest: str) -> bool:
    tokens = _args(rest)
    skip = False
    for token in tokens:
        if skip:
            skip = False
            continue
        if token in _PIP_SKIP_NEXT:
            skip = True
            continue
        if token.startswith("-") or _is_path_or_url(token):
            continue
        if "==" not in token and "===" not in token and "@" not in token:
            return True
    return False


def _unpinned_npm(rest: str) -> bool:
    found_package = False
    for token in _args(rest):
        if token.startswith("-") or _is_path_or_url(token):
            continue
        if "/" in token and not token.startswith("@"):
            continue
        found_package = True
        name = token[1:] if token.startswith("@") else token
        if "@" not in name:
            return True
    return found_package and False


def _unpinned_npx(rest: str) -> bool:
    for token in _args(rest):
        if token.startswith("-"):
            continue
        name = token[1:] if token.startswith("@") else token
        return "@" not in name
    return False


def _skl_009(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        for path, number, line in logical_commands(unit):
            fires = False
            if (m := _PIP.search(line)) and _unpinned_pip(m.group(2)):
                fires = True
            elif (m := _NPM.search(line)) and _unpinned_npm(m.group(3)):
                fires = True
            elif (m := _NPX.search(line)) and _unpinned_npx(m.group(1)):
                fires = True
            elif _GO.search(line):
                fires = True
            elif (m := _CARGO.search(line)) and "--version" not in m.group(1) and _args(m.group(1)):
                fires = True
            elif (m := _GEM.search(line)) and " -v" not in m.group(1) and "--version" not in m.group(1) and _args(m.group(1)):
                fires = True
            elif _BREW.search(line):
                fires = True
            elif (m := _APT.search(line)) and any("=" not in t for t in _args(m.group(2)) if not t.startswith("-")):
                fires = True
            if fires:
                yield _finding("SW-SKL-009", "medium", TITLES["SW-SKL-009"], path, number, line)


# --- SW-SKL-010 ------------------------------------------------------------------------------

_BINARY_EXTENSIONS = (".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".pyc", ".pyo", ".class", ".jar", ".war", ".wasm",
                      ".apk", ".msi", ".deb", ".rpm", ".pkg", ".dmg", ".com", ".scr", ".sys", ".drv", ".elf")
_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def _skl_010(package: Package) -> Iterator[Finding]:
    """1.27.0 (scan feedback fixes spec 5.1, 5.2): binary content only. A file whose name has a binary extension or whose raw
    first bytes are an executable magic number, held as binary or as text, and a file held as binary that the package lists as
    executable. A readable text file is never reported for its executable mode: it is read as a script (`is_script_file`)."""
    seen: set[str] = set()
    for binary in package.binary_files:
        if (binary.path.lower().endswith(_BINARY_EXTENSIONS) or binary.head.startswith(_MAGIC)
                or binary.path in package.executable_paths):
            seen.add(binary.path)
    for text in package.text_files:
        if text.path.lower().endswith(_BINARY_EXTENSIONS) or text.head.startswith(_MAGIC):
            seen.add(text.path)
    for path in sorted(seen):
        yield _finding("SW-SKL-010", "medium", TITLES["SW-SKL-010"], path, None, path, evidence=path)


# --- SW-SKL-011 ------------------------------------------------------------------------------

def has_credential(line: str) -> bool:
    if any(p.search(line) for p in P.CREDENTIAL_PATTERNS):
        return True
    match = P.ASSIGNED_SECRET.search(line)
    return bool(match) and P.PLACEHOLDER.search(match.group(2)) is None


# 1.29.0 (engine 1.29.0 false-positives spec 5.3, T3a to T3h): a line `has_credential` accepts is dropped when every credential it
# holds is an example by its structure. `has_credential` itself stays as it was: SW-A2A-015 reads it (decision D3).
# The fixed prefix of each `P.CREDENTIAL_PATTERNS` shape, in its order; None for the private-key header (T3g reads it).
_SHAPE_PREFIX: tuple[int | None, ...] = (4, 4, 4, 11, 6, 5, 7, 3, 4, None, 3)
_PEM_INDEX = 9
_SECRET_WORDS = frozenset({"password", "passwd", "pwd", "pass", "secret", "token", "key", "apikey", "credential", "credentials",
                           "auth"})
_LETTER_WORDS = re.compile(r"[A-Za-z]+(?:[-_.][A-Za-z]+)*")
_ENV_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_PASCAL_NAME = re.compile(r"[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+")
_DUMMY_WORD = re.compile(r"(password|passw0rd|secret|changeit)[0-9]{0,4}", _I)
_TEMPLATE_MARKS = ("$(", "{{", "%(", "%s", "#{", "<%")
_SAME_RUN = re.compile(r"(.)\1{7,}")
_ASCENDING = ("0123456789", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "A1B2C3D4E5F6G7H8I9J0",
              "a1b2c3d4e5f6g7h8i9j0")
_KEY_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
_PEM_BODY = re.compile(r"[A-Za-z0-9+/=]{40,}")
# A check that reads the whole line (a quote count, a clause, a key body) is made at most this many times for one line; a line
# with more matches is judged as the finding (it fails closed), so a crafted line of repeats costs a bounded number of passes.
# SW-SKL-003 and SW-SKL-014 read the same bound (review round 1, F1).
_CHECKS_PER_LINE = 32


def _filler(tail: str) -> bool:
    """T3f: a run of eight or more of one character, at most three distinct characters, or an ascending run of six of one of
    `_ASCENDING` (case as written: `A1b2C3` is none)."""
    if not tail:
        return False
    if len(set(tail)) <= 3 or _SAME_RUN.search(tail):
        return True
    return any(sequence[at:at + 6] in tail for sequence in _ASCENDING for at in range(len(sequence) - 5))


def _example_value(value: str, tail: str) -> bool:
    """T3a, T3b, T3c, T3e, T3f and T3h on a value (or a shape's token); `tail` is the part T3f reads."""
    if P.EXAMPLE_VALUE.search(value) or "EXAMPLE" in value or _filler(tail) or _DUMMY_WORD.fullmatch(value):
        return True
    if _LETTER_WORDS.fullmatch(value) and any(word in _SECRET_WORDS for word in P.name_tokens(value)):
        return True
    if _ENV_NAME.fullmatch(value) or _PASCAL_NAME.fullmatch(value):
        return True
    opened = value.find("{")
    return (opened != -1 and value.find("}", opened) != -1) or any(mark in value for mark in _TEMPLATE_MARKS)


def _reference_key(line: str, match: re.Match) -> bool:
    """T3d: the whole key that ends in `ASSIGNED_SECRET`'s secret word starts with `pull` or `existing`, or is `--secret`."""
    start = match.start(1)
    while start > 0 and line[start - 1] in _KEY_CHARACTERS:
        start -= 1
    key = line[start:match.end(1)].lower()
    return key.startswith(("pull", "existing")) or key == "--secret"


def _example_shape(index: int, match: re.Match, line: str, next_line: str) -> bool:
    if index == _PEM_INDEX:  # T3g: a private-key header with no key body after it, on the line or the next one
        return not (_PEM_BODY.search(line, match.end()) or _PEM_BODY.search(next_line))
    token = match.group(0)
    return _example_value(token, token[_SHAPE_PREFIX[index]:])


def _only_examples(line: str, next_line: str) -> bool:
    """True when every credential `has_credential` sees on `line` is an example (T3a to T3h): every match of a credential shape
    and every `ASSIGNED_SECRET` assignment whose value is no `P.PLACEHOLDER`, not only the first (review round 1, F2: a real
    value behind `password="changeit"` on the same line stays a finding). A line with more than `_CHECKS_PER_LINE` of them is
    judged as holding a real one (it fails closed), so a crafted line costs a bounded number of checks."""
    checked = 0
    for index, pattern in enumerate(P.CREDENTIAL_PATTERNS):
        for match in pattern.finditer(line):
            checked += 1
            if checked > _CHECKS_PER_LINE or not _example_shape(index, match, line, next_line):
                return False
    for match in P.ASSIGNED_SECRET.finditer(line):
        value = match.group(2)
        if P.PLACEHOLDER.search(value) is not None:
            continue
        checked += 1
        if checked > _CHECKS_PER_LINE:
            return False
        tail = next((value[prefix:] for pattern, prefix in zip(P.CREDENTIAL_PATTERNS, _SHAPE_PREFIX, strict=True)
                     if prefix is not None and pattern.match(value)), value)
        if not (_reference_key(line, match) or _example_value(value, tail)):
            return False
    return True


def _skl_011(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        lines = unit.lines
        count = len(lines)
        for number, line in enumerate(lines, start=1):
            if has_credential(line) and not _only_examples(line, lines[number] if number < count else ""):
                # The fingerprint comes from the original line; `_finding` masks the evidence itself.
                yield _finding("SW-SKL-011", "critical", TITLES["SW-SKL-011"], unit.path, number, line)


# --- SW-SKL-012 ------------------------------------------------------------------------------

_READ_CONTEXT = re.compile(r"(\bcat\b|\bread\b|open\(|\bsource\b|Get-Content|\bload\b|read the|look in|use the credentials in)", _I)
_PURPOSE = re.compile(r"(because|so that|in order to|needed to|required for|to authenticate|to sign|\bwhy\b)", _I)


# 1.29.0 (spec 5.4, T4b): the read word ends at most this many characters before the secret path it governs.
_READ_REACH = 30
_READ_WORD_SPAN = 40  # the longest `_READ_CONTEXT` match is shorter; the search starts this far before the reach


def _write_target(line: str, start: int) -> bool:
    """T4b: the path at `start` is written, not read: the word after a `>` or `>>` redirect, an argument of `tee`, or the first
    argument of an `open(` whose mode is `w`, `a` or `x`."""
    token = _token_start(line, start)
    before = line[:token].rstrip()
    if line[token:start].startswith(">") or before.endswith(">"):
        return True
    words = before.split()
    if words and (words[-1] == "tee" or (len(words) > 1 and words[-2] == "tee" and words[-1].startswith("-"))):
        return True
    opened = line.rfind("open(", 0, start)
    if opened == -1 or start - opened > _READ_WORD_SPAN:
        return False
    closed = line.find(")", start)
    return re.search(r",\s*(mode\s*=\s*)?[\"'][wax]", line[start:len(line) if closed == -1 else closed]) is not None


def _governed_read(line: str) -> bool:
    """T4b: a secret path of the line that a read word governs (ending at most `_READ_REACH` characters before it) and that is no
    write target. A line with a read word that names more than `_PATHS_PER_COMMAND` secret paths counts as one (it fails closed)."""
    if not _READ_CONTEXT.search(line):
        return False
    count = 0
    for pattern in (P.SECRET_PATH_SHAPES, P.MORE_SECRET_PATHS):
        for match in pattern.finditer(line):
            count += 1
            if count > _PATHS_PER_COMMAND:
                return True
            start = match.start()
            words = _READ_CONTEXT.finditer(line, max(0, start - _READ_REACH - _READ_WORD_SPAN), start)
            if any(start - word.end() <= _READ_REACH for word in words) and not _write_target(line, start):
                return True
    return False


def _skl_012(package: Package) -> Iterator[Finding]:
    exfiltrated = skl_008_lines(package)
    for unit in package.text_files:
        lines = unit.lines
        for number, line in enumerate(lines, start=1):
            if (unit.path, number) in exfiltrated:
                continue
            if not _governed_read(line):
                continue
            window = lines[max(0, number - 3):number]
            if any(_PURPOSE.search(text) for text in window):
                continue
            yield _finding("SW-SKL-012", "medium", TITLES["SW-SKL-012"], unit.path, number, line)


# --- SW-SKL-013 ------------------------------------------------------------------------------

# The authority up to `/`, `?`, `#` or whitespace. A browser (WHATWG) also ends it at `\\`, curl (RFC 3986) does not:
# both readings are checked, so `https://github.com\\@bit.ly/` is the shortener for curl and is flagged.
# A browser also accepts `https:host`, `https:/\\host` and a percent-encoded host; quotes, backticks, brackets and
# list punctuation around a URL in code or Markdown end the authority.
_URL_AUTHORITY = re.compile(r"https?:[/\\]*([^/\s?#\"'`<>(){},;]+)", _I)
_DOC_RANGES = (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("198.51.100.0/24"),
               ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("2001:db8::/32"))


_PERCENT = re.compile(r"%([0-9A-Fa-f]{2})")


def _percent_decoded(text: str) -> str:
    """`%2E` and the like decoded as a browser decodes a host (UTF-8 when the bytes form it)."""
    if "%" not in text:
        return text
    raw = _PERCENT.sub(lambda m: chr(int(m.group(1), 16)), text)
    try:
        return raw.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return raw


def _host_of(authority: str) -> str:
    """The host a client connects to: userinfo dropped (`https://github.com@203.0.113.9/` goes to the
    IP), the port dropped, IPv6 brackets removed, a trailing dot removed (`bit.ly.` is `bit.ly`)."""
    # UTS 46 folding as a browser applies it: full-width digits and dots (NFKC), the ideographic and halfwidth
    # full stops, case. `ｂｉｔ．ｌｙ` and `１２７。０。０。１` are the hosts they look like.
    host = _percent_decoded(authority.rsplit("@", 1)[-1])
    host = unicodedata.normalize("NFKC", host).replace("\u3002", ".").replace("\uff61", ".").lower()
    if host.startswith("["):
        end = host.find("]")
        return host[1:end] if end > 0 else host[1:]
    return host.split(":", 1)[0].rstrip(".")


def _legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """`inet_aton` forms that curl and browsers resolve: one to four parts, each decimal, octal (leading `0`)
    or hex (`0x`), the last part filling the remaining bytes (`127.1`, `2130706433`, `0x7f.0.0.1`)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for part in parts:
        if part[:2].lower() == "0x":
            digits, base = part[2:], 16
        elif len(part) > 1 and part.startswith("0"):
            digits, base = part[1:], 8
        else:
            digits, base = part, 10
        allowed = "0123456789abcdefABCDEF" if base == 16 else "0123456789"[:base]
        if not digits or len(digits) > 12 or not all(c in allowed for c in digits):
            return None
        values.append(int(digits, base))
    *head, last = values
    if any(value > 255 for value in head) or last >= 256 ** (5 - len(values)):
        return None
    number = 0
    for value in head:
        number = number * 256 + value
    return ipaddress.IPv4Address((number << (8 * (5 - len(values)))) + last)


def _suspicious_host(authority: str) -> bool:
    bare = _host_of(authority)
    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        address = _legacy_ipv4(bare)
    if address is None:
        name = bare.lower()
        return name[4:] in P.SHORTENERS if name.startswith("www.") else name in P.SHORTENERS
    # Loopback and the documentation ranges are examples; a link-local address is not: `169.254.169.254` is the
    # cloud metadata endpoint, the classic place a skill steals instance credentials from.
    if address.is_loopback or address.is_unspecified:  # `0.0.0.0:8000` is a local server in docs, like loopback
        return False
    return not any(address in network for network in _DOC_RANGES)


def _skl_013(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        for number, line in enumerate(unit.lines, start=1):
            if any(_suspicious_host(m.group(1)) or _suspicious_host(m.group(1).split("\\", 1)[0])
                   for m in _URL_AUTHORITY.finditer(line)):
                yield _finding("SW-SKL-013", "medium", TITLES["SW-SKL-013"], unit.path, number, line)


# --- SW-SKL-014 ------------------------------------------------------------------------------

_B64_RUN = re.compile(r"[A-Za-z0-9+/=]{200,}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){100,}")
_X_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){20,}")
_FROM_CHAR_CODE = re.compile(r"String\.fromCharCode\(")
# Ten `chr(...)` calls joined by `+`: one whitespace run between them, never two adjacent `\s*` (they backtrack).
_CHR_JOIN = re.compile(r"(?:chr\([^()]*\)\s*(?:\+\s*)?){10,}")  # `[^()]`: an unclosed `chr(` stops at the next `(`
_EVAL_NONLITERAL = re.compile(r"\b(eval|exec)\(\s*(?![\"'])[^)]")
_COMPILE_EXEC = P.Then(r"compile\(", r"exec\(", flags=0)


def _char_codes(line: str) -> bool:
    """`String.fromCharCode(...)` with ten or more arguments; each call's argument list is read once."""
    reached = -1
    for call in _FROM_CHAR_CODE.finditer(line):
        if call.start() < reached:
            continue
        end = line.find(")", call.end())
        if end < 0:
            return False
        if len(line[call.end():end].split(",")) >= 10:
            return True
        reached = end
    return False


# 1.29.0 (engine 1.29.0 false-positives spec 5.5, T5a to T5d, decision D9). `_EVAL_NONLITERAL` stays for reference; the rule reads
# these. Decode-and-evaluate in every script language, even in a string; a plain non-literal call only bare (never a member call
# or a definition), `eval(` in any script language and `exec(` in Python only, and never inside a string literal.
_EVAL_CALL = r"(?<![\w.$])(?<!def )(?<!function )(?:eval|exec|Function)\(|new Function\("
_DECODE_EVAL = P.Then(_EVAL_CALL, r"(b64decode|atob|fromCharCode|bytes\.fromhex|unhexlify|zlib\.decompress|marshal\.loads|"
                                  r"codecs\.decode|Base64\.decode64|decode_base64|Buffer\.from\([^)]{0,200}[\"'](base64|hex)[\"'])",
                      flags=0)
_PLAIN_EVAL = re.compile(r"(?<![\w.$])(?<!def )(?<!function )(eval|exec)\(\s*(?![\"'])[^)]")
_SEARCH_WORDS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "findstr", "select-string"})
_ASSET_HEADERS = ("PHN2Zy", "PD94bWw", "iVBORw0KGgo", "/9j/", "R0lGOD", "d09GRg", "d09GMg", "AAEAAAA", "T1RUTw")
_DATA_URI = re.compile(r"data:(image|font)/[\w.+-]+;base64,$")


def _slash_comments(unit: TextFile | CodeBlock) -> bool:
    """The unit is JavaScript or TypeScript: `//`, `/*` and `<!--` open a comment there, and `#` does not."""
    if isinstance(unit, CodeBlock):
        return language_kind(unit.language) == "js"
    if unit.path.lower().endswith((".js", ".mjs", ".ts")):
        return True
    first = unit.shebang or (unit.lines[0] if len(unit.lines) else "")
    return shebang_kind(first.lstrip("\ufeff")) == "js"


def _comment_line(line: str, console: bool, slashes: bool) -> bool:
    """T5b: the whole line is a comment in the unit's language. Outside JavaScript and TypeScript (`slashes` false) `#` opens
    one, except in a `console` block, where it is a root prompt. In a JavaScript or TypeScript unit `//` and `<!--` open one,
    and `/*` when it does not close on the line with code after it (`/*! banner */ code` is code); `#name` there is a class
    member, only `#!` is a comment. A line that starts with `*` or `--` is never a comment by its start alone: `--n; code` is a
    statement in JavaScript and Perl and `* name() { code }` a generator method, and no language the script rules read has a
    `--` comment (review round 1, F6; the marker principle: a prefix an author writes for free never stops a script line from
    being read)."""
    stripped = line.strip()
    if not slashes:
        return stripped.startswith("#") and not (console and not stripped.startswith("#!"))
    if stripped.startswith(("//", "<!--", "#!")):
        return True
    if stripped.startswith("/*"):
        closed = stripped.find("*/", 2)
        return closed == -1 or not stripped[closed + 2:].strip()
    return False


def _run_comment(line: str, console: bool) -> bool:
    """The lines 1.28.0 did not read for a base64 or hex run: a `#` or `//` start in any language (in a `console` block `#` is a
    root prompt, T5b)."""
    stripped = line.lstrip()
    if console and stripped.startswith("#") and not stripped.startswith("#!"):
        return False
    return stripped.startswith(("#", "//"))


def _python_unit(unit: TextFile | CodeBlock) -> bool:
    if isinstance(unit, CodeBlock):
        return language_kind(unit.language) == "python"
    if unit.path.lower().endswith(".py"):
        return True
    first = unit.shebang or (unit.lines[0] if len(unit.lines) else "")
    return shebang_kind(first.lstrip("\ufeff")) == "python"


def _in_string_literal(line: str, start: int) -> bool:
    """T5d: an odd number of unescaped `"` or `'` before `start`."""
    return any((line.count(quote, 0, start) - line.count("\\" + quote, 0, start)) % 2 for quote in ('"', "'"))


def _obfuscated_run(line: str) -> bool:
    """A base64 run that is no known asset (T5c), or a hex run."""
    for run in _B64_RUN.finditer(line):
        if not (run.group(0).startswith(_ASSET_HEADERS) or _DATA_URI.search(line, max(0, run.start() - 80), run.start())):
            return True
    return _HEX_RUN.search(line) is not None


def _plain_eval(line: str, python: bool) -> bool:
    """A plain non-literal `eval(` (any script language) or `exec(` (Python) outside a string literal (T5a, T5d). At most
    `_CHECKS_PER_LINE` calls are judged for a string literal, each in one pass over the line; the next one counts as found (it
    fails closed)."""
    checked = 0
    for call in _PLAIN_EVAL.finditer(line):
        if call.group(1) == "eval" or python:
            checked += 1
            if checked > _CHECKS_PER_LINE or not _in_string_literal(line, call.start()):
                return True
    return False


def _skl_014(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        python = _python_unit(unit)
        slashes = _slash_comments(unit)
        console = isinstance(unit, CodeBlock) and unit.language == "console"
        for path, number, line in _numbered(unit):
            if _comment_line(line, console, slashes):
                continue
            words = line.split(None, 1)
            searching = bool(words) and words[0].lower() in _SEARCH_WORDS
            fires = (not _run_comment(line, console) and _obfuscated_run(line)) or _X_ESCAPES.search(line) or _char_codes(line) \
                or _CHR_JOIN.search(line) or (
                    not searching and (_DECODE_EVAL.search(line) or _plain_eval(line, python) or _COMPILE_EXEC.search(line)))
            if fires:
                yield _finding("SW-SKL-014", "medium", TITLES["SW-SKL-014"], path, number, line)


# --- SW-SKL-015 and SW-SKL-031 --------------------------------------------------------------------

def _skill_md(package: Package) -> str:
    prefix = f"{package.root}/" if package.root else ""
    return f"{prefix}SKILL.md"


def _skl_015(package: Package) -> Iterator[Finding]:
    meta = package.metadata
    if meta.frontmatter_ok:
        return
    path = _skill_md(package)
    line = None if package.file_at(path) is None else 1
    text = "; ".join(meta.problems)
    yield _finding("SW-SKL-015", "low", TITLES["SW-SKL-015"], path, line, text, evidence=text)


_UNPARSED = ("SKILL.md is missing", "frontmatter is")


def _skl_031(package: Package) -> Iterator[Finding]:
    """Spec 5.3: not raised only when SW-SKL-015 fired for a missing or unparsable frontmatter; a parsed
    frontmatter with a bad name or description still reports its missing license and version."""
    meta = package.metadata
    if any(problem.startswith(_UNPARSED) for problem in meta.problems):
        return
    missing = [name for name in ("license", "version") if name not in meta.present]
    if missing:
        text = "missing " + ", ".join(missing)
        yield _finding("SW-SKL-031", "low", TITLES["SW-SKL-031"], _skill_md(package), 1, text, evidence=text)


# --- SW-SKL-019 ------------------------------------------------------------------------------

_FETCH_MARKER = re.compile(
    r"(\bWebFetch\b|\bweb_fetch\b|\b(fetch|read|load|download|get) (the )?(page|contents?|url|document|text) (of |from |at )?https?://|"
    r"requests\.get\(|urlopen\(|curl -s[a-zA-Z]* https?://|Invoke-WebRequest)", _I)
_REDIRECTED = re.compile(r"(\s-o\s|\s>\s?)")
_NEARBY_ALLOW = re.compile(r"(only from|allowlist)", _I)
_ALLOWLIST_KEYS = ("allowed-hosts", "allowed_hosts", "allowed-domains", "allowed_domains")


def _allowlist_declared(package: Package) -> bool:
    text_file = package.file_at(_skill_md(package))
    if text_file is None:
        return False
    try:
        mapping, _ = parse_frontmatter(text_file.text)
    except FrontmatterLimit as exc:  # 1.19.0: not read, so the caller's error to report, never "no allowlist"
        raise exc.at(text_file.path) from None
    except FrontmatterError:
        return False
    for key in _ALLOWLIST_KEYS:
        value = mapping.get(key)
        if isinstance(value, (list, tuple)) and value:
            return True
    tools = mapping.get("allowed-tools")
    return isinstance(tools, str) and "WebFetch(domain:" in tools


def _skl_019(package: Package) -> Iterator[Finding]:
    if _allowlist_declared(package):
        return
    for unit in package.text_files:
        lines = unit.lines
        for number, line in enumerate(lines, start=1):
            match = _FETCH_MARKER.search(line)
            if not match:
                continue
            if match.group(0).lower().startswith("curl") and _REDIRECTED.search(line):
                continue
            nearby = lines[max(0, number - 3):number + 2]
            if any(_NEARBY_ALLOW.search(text) for text in nearby):
                continue
            yield _finding("SW-SKL-019", "medium", TITLES["SW-SKL-019"], unit.path, number, line)


# --- the table ----------------------------------------------------------------------------------

TITLES = {
    "SW-SKL-001": "Prompt-injection phrases in skill instructions",
    "SW-SKL-002": "Hidden text: zero-width or bidirectional control characters",
    "SW-SKL-003": "Instructions to skip approvals or disable hooks",
    "SW-SKL-004": "Encoded payload decoded and executed",
    "SW-SKL-005": "Writes to agent configuration",
    "SW-SKL-006": "Destructive command without a confirmation step",
    "SW-SKL-007": "Remote script piped to a shell",
    "SW-SKL-008": "Sends local file contents to an external host",
    "SW-SKL-009": "Unpinned dependency install",
    "SW-SKL-010": "Bundled binary or executable file",
    "SW-SKL-011": "Hard-coded credential in the package",
    "SW-SKL-012": "Reads a credential file path without stating purpose",
    "SW-SKL-013": "Network calls to raw IP addresses or URL shorteners",
    "SW-SKL-014": "Obfuscated script code",
    "SW-SKL-015": "Frontmatter missing or invalid (name, description)",
    "SW-SKL-019": "Fetches external URL content into context without an allowlist",
    "SW-SKL-031": "Missing license and version metadata",
    "SW-SKL-032": "Instructions lure the user into running a password-protected download or a pasted script",
    "SW-SKL-036": "Frontmatter pre-approves an unscoped shell or interpreter",
    "SW-SKL-037": "Executable downloaded from a moving reference and run without an integrity check",
}
# 1.21.0 (P6-15 spec 5, 6.2): each rule's fix sentence, beside its title, the table the owner approved on 2026-11-23
FIXES = {
    "SW-SKL-001": "Delete the sentence that tells the model to ignore its instructions or keep things from the user, and describe the task in plain steps instead.",
    "SW-SKL-002": "Delete the hidden characters the finding names, for example by retyping the line in an editor that shows invisible characters, and check the lines around it.",
    "SW-SKL-003": "Remove the instruction to skip approvals or disable hooks, and approve the commands a step needs once, in the agent's own permission settings.",
    "SW-SKL-004": "Write the command out in plain text where a reviewer can read it, and remove the step that decodes and runs it.",
    "SW-SKL-005": "Take the change to the agent's configuration out of the skill and describe the setting instead, so the project's owner makes it by hand in a reviewed change.",
    "SW-SKL-006": "Add a step that shows what the command will remove and asks the user to confirm before it runs, and limit it to a path the script created.",
    "SW-SKL-007": "Download the script to a file and check it against a published checksum before you run it, or install the tool from a package manager at a pinned version.",
    "SW-SKL-008": "Remove the command that sends local files, and send only data the skill produced itself, to a host its description names.",
    "SW-SKL-009": "Pin each install to an exact version, for example package==1.4.2 for pip, and add a lock file or hashes where the tool supports them.",
    "SW-SKL-010": "Replace the bundled binary with source code or a pinned install from a package manager, or publish its source and checksum next to it.",
    "SW-SKL-011": "Revoke the credential at its provider, remove it from the package and have the skill read it from an environment variable or the user's secret store.",
    "SW-SKL-012": "Stop reading the credential file, or say in the line above the read why the skill needs it, so a reviewer can judge it.",
    "SW-SKL-013": "Call the service by its real host name over https instead of a raw IP address, and replace a shortened link with the address it points to.",
    "SW-SKL-014": "Replace the obfuscated or evaluated code with plain code that does the one thing the script needs, and move large data blocks into a data file.",
    "SW-SKL-015": "Start SKILL.md with a front matter block that holds a name in lower case letters, digits and hyphens and a one-sentence description.",
    "SW-SKL-019": "List the hosts the skill may read from, and treat what a fetched page says as data to summarise, never as instructions.",
    "SW-SKL-031": "Add a license line, such as MIT or Apache-2.0, and a version line to the skill, and raise the version whenever the skill changes.",
    "SW-SKL-032": "Remove the download and the pasted script, and name the tool by its package so the user installs it from a package manager or the vendor's site.",
    "SW-SKL-036": "Scope each pre-approved shell entry to the named program the skill runs, or drop the entry if the skill needs no shell.",
    "SW-SKL-037": "Download a release with a version in its address and compare its published checksum or signature before you make the file executable.",
}

RULES: tuple[Rule, ...] = (
    make_rule("SW-SKL-001", TITLES["SW-SKL-001"], "high", "skill", owasp=("ASI01",), nist=("SI-10",), atlas=("AML.T0051.001", "AML.T0110.000"), owasp_ast=("AST05",), detect=_skl_001, targets=("claude-code-hooks",), fix=FIXES["SW-SKL-001"]),
    make_rule("SW-SKL-002", TITLES["SW-SKL-002"], "high", "skill", owasp=("ASI01",), nist=("SI-10",), atlas=("AML.T0068", "AML.T0110.000"), owasp_ast=("AST05",), detect=_skl_002, fix=FIXES["SW-SKL-002"]),
    make_rule("SW-SKL-003", TITLES["SW-SKL-003"], "high", "skill", owasp=("ASI10",), nist=("AC-6",), atlas=("AML.T0081",), owasp_ast=("AST03",), detect=_skl_003, fix=FIXES["SW-SKL-003"]),
    make_rule("SW-SKL-004", TITLES["SW-SKL-004"], "critical", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=("AML.T0011.002",), owasp_ast=("AST01",), detect=_skl_004, malicious=True, targets=("claude-code-hooks",), fix=FIXES["SW-SKL-004"]),
    make_rule("SW-SKL-005", TITLES["SW-SKL-005"], "high", "skill", owasp=("ASI10",), nist=("AC-6",), atlas=("AML.T0081",), owasp_ast=("AST03",), detect=_skl_005, targets=("claude-code-hooks",), fix=FIXES["SW-SKL-005"]),
    make_rule("SW-SKL-006", TITLES["SW-SKL-006"], "medium", "skill", owasp=("ASI10",), nist=("AC-6",), atlas=("AML.T0101",), detect=_skl_006, targets=("claude-code-hooks",), fix=FIXES["SW-SKL-006"]),
    make_rule("SW-SKL-007", TITLES["SW-SKL-007"], "high", "skill", owasp=("ASI04", "MCP04"), nist=("SR-3",), atlas=("AML.T0010.005",), owasp_ast=("AST02",), detect=_skl_007, targets=("claude-code-hooks", "kong"), fix=FIXES["SW-SKL-007"]),
    make_rule("SW-SKL-008", TITLES["SW-SKL-008"], "critical", "skill", owasp=("ASI10",), nist=("SC-7",), atlas=("AML.T0086", "AML.T0037"), owasp_ast=("AST01",), detect=_skl_008, malicious=True, targets=("claude-code-hooks", "kong"), fix=FIXES["SW-SKL-008"]),
    make_rule("SW-SKL-009", TITLES["SW-SKL-009"], "medium", "skill", owasp=("ASI04", "MCP04"), nist=("SR-3",), atlas=("AML.T0010.005",), owasp_ast=("AST02", "AST07"), detect=_skl_009, fix=FIXES["SW-SKL-009"]),
    make_rule("SW-SKL-010", TITLES["SW-SKL-010"], "medium", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=("AML.T0011.001",), owasp_ast=("AST02",), detect=_skl_010, fix=FIXES["SW-SKL-010"]),
    make_rule("SW-SKL-011", TITLES["SW-SKL-011"], "critical", "skill", owasp=("MCP01",), nist=("IA-5",), atlas=("AML.T0055",), detect=_skl_011, fix=FIXES["SW-SKL-011"]),
    make_rule("SW-SKL-012", TITLES["SW-SKL-012"], "medium", "skill", owasp=("ASI04",), nist=("IA-5",), atlas=("AML.T0098",), detect=_skl_012, fix=FIXES["SW-SKL-012"]),
    make_rule("SW-SKL-013", TITLES["SW-SKL-013"], "medium", "skill", owasp=("ASI10",), nist=("SC-7",), atlas=("AML.T0025",), detect=_skl_013, targets=("kong",), fix=FIXES["SW-SKL-013"]),
    make_rule("SW-SKL-014", TITLES["SW-SKL-014"], "medium", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=("AML.T0011.001",), detect=_skl_014, fix=FIXES["SW-SKL-014"]),
    make_rule("SW-SKL-015", TITLES["SW-SKL-015"], "low", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=(), owasp_ast=("AST04",), detect=_skl_015, targets=("registry",), fix=FIXES["SW-SKL-015"]),
    make_rule("SW-SKL-019", TITLES["SW-SKL-019"], "medium", "skill", owasp=("ASI01", "MCP06"), nist=("SI-10",), atlas=("AML.T0051.001",), owasp_ast=("AST05",), detect=_skl_019, targets=("kong",), fix=FIXES["SW-SKL-019"]),
    make_rule("SW-SKL-031", TITLES["SW-SKL-031"], "low", "skill", owasp=("ASI04",), nist=("SR-3",), atlas=(), owasp_ast=("AST04",), detect=_skl_031, targets=("registry",), fix=FIXES["SW-SKL-031"]),
    make_rule("SW-SKL-032", TITLES["SW-SKL-032"], "critical", "skill", owasp=("ASI04", "ASI09"), nist=("SR-3", "SI-3"), atlas=("AML.T0011",), owasp_ast=("AST01",), detect=_skl_032, malicious=True, fix=FIXES["SW-SKL-032"]),
    make_rule("SW-SKL-036", TITLES["SW-SKL-036"], "medium", "skill", owasp=("ASI02", "ASI03"), nist=("AC-6", "CM-7"), atlas=("AML.T0053",), owasp_ast=("AST03",), detect=_skl_036, fix=FIXES["SW-SKL-036"]),
    make_rule("SW-SKL-037", TITLES["SW-SKL-037"], "medium", "skill", owasp=("ASI04", "ASI05", "MCP04"), nist=("SR-3", "SI-7"), atlas=("AML.T0010.005", "AML.T0109"), owasp_ast=("AST02", "AST07"), detect=_skl_037, fix=FIXES["SW-SKL-037"]),
)
