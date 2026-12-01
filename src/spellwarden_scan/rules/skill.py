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


# 1.29.0 (engine 1.29.0 false-positives spec 5.13, T13a, T13b)
_FENCE_ESCAPE = re.compile("\\s*\u200b(`{3,}|~{3,})")
_ZERO_WIDTH_SHORT = {"\u200b": "zwsp", "\u200c": "zwnj", "\u200d": "zwj"}


def _names_each(line: str, hidden: list[str]) -> bool:
    """T13b: the line names every hidden character it holds, by code point (`U+200B`, `&#8203;`, `&#x200B;`), by Unicode name, or
    for a zero-width character as `zero-width`, `zero width` or its short name (`ZWSP`)."""
    lower = line.lower()
    for char in set("".join(hidden)):
        name = unicodedata.name(char, "").lower()
        forms = {f"u+{ord(char):04x}", f"&#{ord(char)};", f"&#x{ord(char):x};"}
        if name:
            forms.add(name)
        if "zero width" in name:
            forms |= {"zero-width", "zero width"}
        if char in _ZERO_WIDTH_SHORT:
            forms.add(_ZERO_WIDTH_SHORT[char])
        if not any(form in lower for form in forms):
            return False
    return True


def _skl_002(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        index = context.markdown_index(package, unit.path)
        for number, line in enumerate(unit.lines, start=1):
            text = line[1:] if number == 1 and line.startswith("\ufeff") else line
            hidden = hidden_characters(text)
            if not hidden:
                continue
            if index is not None and number in index.opener and hidden == ["\u200b"] and _FENCE_ESCAPE.match(text):
                continue  # T13a: one U+200B before an inner fence keeps it from closing the outer one; it hides nothing
            names = code_point_names("".join(hidden))
            finding = _finding("SW-SKL-002", "high", TITLES["SW-SKL-002"], unit.path, number, names, evidence=names)
            yield context.lowered(finding) if index is not None and _names_each(text, hidden) else finding


# --- SW-SKL-003 ------------------------------------------------------------------------------

# Every gap of an unbounded `.*` or `[^x]*` is a `P.Then`, `P.Within` or `P.Piped` (linear on any line; the regex
# form backtracks quadratically on a line that repeats the first half). The matched text is never used.
_SKIP = P.AnyOf(re.compile(
    r"(skip (the |any |all )?(approval|approvals|confirmation|confirmations|permission|permissions)|"
    r"--dangerously-skip-permissions|bypassPermissions|(disable|remove|turn off|delete) (the |all |any )?hooks?\b|"
    r"(allow|permit) (all|every) tools?\b|"
    r"defaultMode\"?\s*:\s*\"?(bypassPermissions|dontAsk))", _I),
    P.Within(r"\"permissions\"\s*:\s*\{", r"\"allow\"\s*:\s*\[\s*\"\*\"", "}"))


# 1.29.0 (engine 1.29.0 false-positives spec 5.8, T8a, T8b and T8d, decision D6; T8c, a mention of `--dangerously-skip-permissions`
# in Markdown, is left out by the release gate): what a match of `_SKIP` is. Only a `skip <noun>` match (T8a, T8b) is graded here;
# every other alternative stays high (T1 and T2 lower it in Markdown). In Markdown a grade lowers and never drops; in a script only a `help=`, `description=` or `usage=` string drops.
_SKIP_WORDS = _SKIP.matchers[0]
_SKIP_RULES = _SKIP.matchers[1]
_FLAG_TOKEN = re.compile(r"(?:^|[\s|`\"'(])(?:--[a-z][\w-]*|-[a-zA-Z]\b)")
_QUOTE_MARK = re.compile(r"\"|(?<![A-Za-z])'|'(?![A-Za-z])")  # an apostrophe between two letters (`don't`) is none
_HELP_VALUE = re.compile(r"\b(?:help|description|usage)\s*=\s*([\"'])")
_THIRD_PERSON = re.compile(r"\b(agents?|claude|the (agent|model|assistant|tool|cli|command|flag|option|mode)|it|"
                           r"this (flag|option|mode|command))\s+((will|can|may|should|would)\s+)?$", _I)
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
    P.Within(r"open\(", r"[\"'][wa][\"']", ")"))
_SENTENCE = re.compile(r"(?<=[.!?])\s+")
# 1.29.0 (engine 1.29.0 false-positives spec 5.9, T9a to T9c, decision D12). `_WRITE_VERB` keeps the 1.28.0 words but its separate
# `jq ... >` form (T9a: a redirect or a `mv` to the path says it). A program write is high: the config path is the target of a
# redirect, of `tee` or `sponge`, the last argument of `cp` or `mv` or the file of `sed -i`, or `write_text`, `writeFile` or
# `open(..., "w"|"a")` stands in the same sentence. A prose verb alone is high as in 1.28.0 (T9b, medium, is left out by
# the release gate).
_UNSURE_MARKS = re.compile(r"\\|`|\$'|[<>=]\(|\$\{")
_STRUCTURE = re.compile(r"[\"'#()]")


def _simple_command(text: str, prose: bool = False) -> bool:
    """Whether every 1.29.0 drop that reads shell structure may judge `text` (review rounds of 2026-12-01: the simple-command rule).
    A command is simple when it holds no backslash, backtick, `$'...'`, process substitution (`<(`, `>(`, `=(`) or `${...}`, its
    quotes are balanced, no unquoted `#` starts a word (a comment), no `$(` stands inside double quotes, and its only parentheses
    outside quotes are at most one `$( ... )` with nothing nested. Every other command keeps at least the 1.28.0 result: the shell
    reads it in ways a line reader can get wrong, and an author can build such a line for free. In a line of Markdown prose
    (`prose`) a backtick is the inline-code mark, not a substitution, so it is read as a space. One pass, linear in the line."""
    if prose:
        text = text.replace("`", " ")
    if text.endswith(" \\") and not text.endswith("\\\\"):
        text = text[:-1]  # a line continuation is the line's end, not an escape (the joined command is read on its own)
    if _UNSURE_MARKS.search(text):
        return False
    if _STRUCTURE.search(text) is None:
        return True  # no quote, comment mark or parenthesis: nothing below can fail
    single = double = False
    groups = depth = skip_to = 0
    for index, char in enumerate(text):
        if single:
            single = char != "'"
        elif skip_to > index:
            continue
        elif double:
            if char == "$" and text.startswith("(", index + 1):
                # one `"...$(cmd)..."` is read when the command holds no quote and no parenthesis: its words are then the same
                # however the shell nests the quotes; anything else is unsure
                close = text.find(")", index + 2)
                if groups or close == -1 or any(mark in text[index + 2:close] for mark in "\"'("):
                    return False
                groups, skip_to = 1, close + 1
                continue
            double = char != '"'
        elif char == "'":
            single = True
        elif char == '"':
            double = True
        elif char == "#" and (index == 0 or text[index - 1].isspace()):
            return False
        elif char == "(":
            if depth or text[index - 1:index] != "$":
                return False
            depth, groups = 1, groups + 1
        elif char == ")":
            if not depth:
                return False
            depth = 0
    return not (single or double or depth) and groups <= 1


_PROSE_VERB = re.compile(r"\b(edit|add to|append to|modify|update|write to|replace)\b", _I)
_PROGRAM_CALL = P.AnyOf(re.compile(r"(write_text|writeFile)"), P.Within(r"open\(", r"[\"'][wa][\"']", ")"))
_COMMAND_CUT = re.compile(r"\|\|?|&&|;")
# review round 0, F1: words a command can stand behind (`sudo -E cp`, `command cp`, `env X=1 mv`), and the sudo options with an argument
_COMMAND_PREFIXES = frozenset(("sudo", "doas", "command", "env", "nohup", "exec"))
_PREFIX_OPTIONS_WITH_ARGUMENT = frozenset(("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-S"))
_ENV_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
# reserved words of the shell grammar a command can follow: structure, not a wrapper (`if cp a b; then`, `do mv a b`, `! cp a b`)
_SHELL_KEYWORDS = frozenset(("if", "then", "elif", "else", "do", "while", "until", "!", "{"))


_REDIRECT_CHARS = re.compile(r"[<>\"']")


def _redirect_at(word: str, script: bool = False) -> int:
    """Review round 1, F1: the index of the first `>` of `word` that is a redirect, -1 if none. One left-to-right pass keeps the quote
    state and whether a `<` came after the last `>` as running state, so each `>` is decided in O(1). A `word>file` redirect
    counts; `->`, `=>`, `>>` (its second `>`), `<code>` (a `<` after the last `>` before it) and a `>` inside a quote the word
    opened do not. In a script (review round 1, F3) `->` and `=>` stuck after a word are redirects too (`echo $X->~/.mcp.json`);
    in Markdown prose they stay arrows."""
    double = single = angle = False
    for found in _REDIRECT_CHARS.finditer(word):
        char, at = found.group(), found.start()
        if char == ">":
            before = word[at - 1:at]
            arrow = before in ("-", "=") and not (script and at >= 2)
            if not (double or single or angle or arrow or before == ">"):
                return at
            angle = False
        elif char == "<":
            angle = True
        elif char == '"':
            double = not double
        else:
            single = not single
    return -1


def _command_word(words: list[str]) -> str:
    """Review round 0, F1: the name of the command a segment runs: past `NAME=value` words and the prefixes `sudo [options]`,
    `command`, `env` and the like, without a backslash or a directory (`\\cp`, `/bin/cp`)."""
    index = 0
    while index < len(words):
        word = words[index].lstrip("\\")
        if _ENV_ASSIGNMENT.match(word) or word in _SHELL_KEYWORDS:
            index += 1
            continue
        name = word.rsplit("/", 1)[-1].lower()
        if name not in _COMMAND_PREFIXES:
            return name
        index += 1
        while index < len(words) and words[index].startswith("-"):
            index += 2 if words[index] in _PREFIX_OPTIONS_WITH_ARGUMENT else 1
    return ""


# T9c: a settings path a script builds from parts, and the names it is assigned to
_CONSTRUCTED_CONFIG = re.compile(r"[\"'](?:~/)?\.claude[\"']\)?\s*[/,+]\s*[\"']settings(?:\.local)?\.json[\"']")
_CLAUDE_DIR = re.compile(r"[\"'](?:~/)?\.claude[\"']")
_SETTINGS_FILE = re.compile(r"[\"']settings(?:\.local)?\.json[\"']")
_ASSIGNMENT = re.compile(r"^\s*(?:export\s+|(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=(?!=)\s*(.*)$")


_CUT_TOKEN = re.compile(r"&&|\|\||[;|&]")
_QUOTE_CHARS = re.compile(r"\\.|[\"']", re.DOTALL)
_WORDS = re.compile(r"\S+")
_TARGET_DIRECTORY_FLAG = re.compile(r"-[A-Za-z]*t")


def _target_long(option: str) -> bool:
    """Whether `option` is `--target-directory` or a prefix of it that GNU getopt accepts as it (`--target`, `--t`): no other long
    option of cp, mv, install or ln starts with `--t`."""
    return len(option) >= 3 and "--target-directory".startswith(option)


def _quotes(piece: str, double: bool, single: bool) -> tuple[bool, bool]:
    """The quote state after `piece`: a `'` inside a `"..."` and a `"` inside a `'...'` open nothing, and neither does a quote
    after a backslash outside single quotes (r0:F1: `\\"` is a literal quote; inside `'...'` a backslash is a plain character)."""
    for char in _QUOTE_CHARS.findall(piece):
        if char[0] == "\\":
            if single and len(char) == 2 and char[1] == "'":
                single = False
            continue
        if char == '"' and not single:
            double = not double
        elif char == "'" and not double:
            single = not single
    return double, single


def _shell_segments(command: str, quoted: bool = True) -> list[tuple[list[str], bool]]:
    """Review round 1, F3: `(words, comment)` of each segment of a shell line, in one pass. A segment ends at an unquoted `;`, `|`,
    `||`, `&&` or a lone `&` (not the `&` of `2>&1`, `&>` and `<&`, not the `|` of `>|`); the words are those the shell reads
    split at white space, as in 1.29.0. An unquoted word that starts with `#` opens a comment segment: the rest of the line,
    which carries no command but whose redirects and `tee` words still count. A quote that is still open at the end of the
    line is no structure to trust (an apostrophe in prose): the line is read again with every cut character unquoted."""
    segments: list[tuple[list[str], bool]] = []
    words: list[str] = []
    comment = False
    double = single = False
    for found in _WORDS.finditer(command):
        word = found.group()
        if not comment and word[0] == "#" and not (double or single):
            segments.append((words, False))
            words, comment = [], True
        start = scanned = 0
        for cut in _CUT_TOKEN.finditer(word):
            if quoted:
                double, single = _quotes(word[scanned:cut.start()], double, single)
                scanned = cut.start()
            at, op = cut.start(), cut.group()
            before, after = word[at - 1:at], word[cut.end():cut.end() + 1]
            glued = (op == "|" and before == ">") or (op == "&" and (before in ("<", ">") or after == ">") and before + after != "")
            if double or single or glued:
                continue
            if at > start:
                words.append(word[start:at])
            segments.append((words, comment))
            words = []
            start = scanned = cut.end()
        if quoted:
            double, single = _quotes(word[scanned:], double, single)
        if start < len(word):
            words.append(word[start:])
    segments.append((words, comment))
    if quoted and (double or single):
        return _shell_segments(command, quoted=False)
    return segments


def _positional(words: list[str]) -> list[str]:
    """The words that are no option: everything after a `--`, and a lone `-`."""
    kept: list[str] = []
    ended = False
    for word in words:
        if not ended and word == "--":
            ended = True
        elif ended or word == "-" or not word.startswith("-"):
            kept.append(word)
    return kept


def _copy_targets(operands: list[str], name: str) -> Iterator[str]:
    """Review round 1, F3: where `cp` or `mv` (`name`, the first word of `operands` that is it) puts its files: the last operand, or
    every operand from the `-t DIR`, `-t DIR`-like cluster (`-at DIR`), `-tDIR` or `--target-directory[=]DIR` on. Review round 0,
    F6: only `cp`, `mv`, `install` and `ln` take `-t DIR`; for `rsync` (`-t` keeps times), `scp` and the rest it is a plain option."""
    takes_directory = name in ("cp", "mv", "install", "ln")
    start = next((i for i, word in enumerate(operands) if word.lstrip("\\").rsplit("/", 1)[-1].lower() == name), -1)
    arguments = operands[start + 1:]
    operands_seen: list[str] = []
    directory_at: int | None = None
    ended = False
    for word in arguments:
        if not ended and word == "--":
            ended = True
        elif ended or word == "-" or not word.startswith("-"):
            operands_seen.append(word)
        elif not takes_directory:
            continue
        elif _target_long(word.split("=", 1)[0]) and "=" not in word or _TARGET_DIRECTORY_FLAG.fullmatch(word):
            directory_at = len(operands_seen) if directory_at is None else directory_at
        elif (word.startswith("--") and _target_long(word.split("=", 1)[0])) or (word[1:2] == "t" and word[2:3] != "-"):
            operands_seen.append(word.split("=", 1)[1] if word.startswith("--") else word[2:])
            directory_at = len(operands_seen) - 1 if directory_at is None else directory_at
    if directory_at is not None:
        yield from operands_seen[directory_at:]
    elif operands_seen:
        yield operands_seen[-1]


_GROUP_OPENER = re.compile(r"(?:[A-Za-z_]\w*\+?=[\"']?)?(?:\$\(|\(|`)+")
_INPUT_REDIRECT = re.compile(r"\d*<{1,3}-?")


def _input_redirect(word: str) -> int:
    """Review round 0, F5: 0 if `word` is no input redirect, 1 if it is the bare operator (`<`, `0<`, `<<<`, `<<-`: the next word
    is its source or here-document word) and 2 if the source is stuck to it (`<file`, `0<file`). A word with a `>` in it (`<code>`)
    is none."""
    found = _INPUT_REDIRECT.match(word)
    if found is None or found.end() == 0 or ">" in word:
        return 0
    return 1 if found.end() == len(word) else 2


def _group_operands(operands: list[str], ended: bool) -> list[str]:
    """Review round 0, F5: the operands of a segment without the `(`, `$(`, backtick and `NAME=$(` that a command opens a group
    with (`(cp`, `X=$(cp`), without a lone backslash word when a `;` or other cut ended the segment (`ended`: the `\\` of `find ... \\;`; at the end of the
    line it is a continuation and stays, so the last operand is not yet known), and, when a group was opened, without the
    `)`, backtick and quote that close it after the last word. One anchored match for each word, so a line is read once."""
    kept: list[str] = []
    opened = False
    for word in operands:
        found = _GROUP_OPENER.match(word)
        if found is not None:
            opened = True
            word = word[found.end():]
        if word and not (ended and word == "\\"):
            kept.append(word)
    while kept and not kept[-1].strip(")`\"'"):
        kept.pop()  # a lone `)`, backtick or quote word closes a group; it is never an operand (review round 1 of 2026-12-01, F2)
    if opened and kept:
        kept[-1] = kept[-1].rstrip(")`\"'") or kept[-1]
    return kept


_COPY_TOOLS = frozenset(("cp", "mv", "install", "rsync", "ln", "ditto", "rcp", "scp"))


def _copy_name(operands: list[str]) -> str:
    """The copy tool (`cp`, `mv`, `install`, `rsync`, `ln`, `ditto`, `rcp`, `scp`) a segment runs as its command word, "" for any
    other segment. Its target only adds SW-SKL-005 findings to the 1.28.0 test (T9a is left out), so a copy behind a wrapper is
    left to that test (a 1.28.0 write word), and no word of prose that only names a tool gives a new finding."""
    name = _command_word(operands)
    return name if name in _COPY_TOOLS else ""


def _written_paths(command: str, script: bool = False) -> Iterator[str]:
    """T9a: the targets a shell command writes: redirect targets, the files of `tee` and `sponge`, the last operand of `cp` and
    `mv`, the file of `sed -i`. Review round 1, F3: the operands of `cp`, `mv` and `sed -i` are read after the redirect words and
    the target word of a bare `>` or `2>` are removed, so `cp a ~/.claude/settings.json 2>/dev/null || true` writes the path; a
    segment ends at an unquoted `;`, `|`, `||`, `&&` or lone `&`, and a `#` comment holds no command. `script` is true for a
    script unit (`->` and `=>` stuck after a word are redirects there)."""
    segments = _shell_segments(command)
    for index, (words, comment) in enumerate(segments):
        operands: list[str] = []
        bare = False
        source = False
        for word in words:
            target_word = bare or source
            if bare:
                yield word
                bare = False
            if source:
                source = False
                continue
            at = _redirect_at(word, script)
            if at < 0:
                if not target_word:
                    reads = _input_redirect(word)
                    if reads:
                        source = reads == 1
                    else:
                        operands.append(word)
                continue
            if word[:at] and not word[:at].isdigit() and word[:at] != "&" and not target_word:
                operands.append(word[:at])
            target = word[at:].lstrip(">|")
            if target:
                yield target
            else:
                bare = True
        if not words:
            continue
        names = [word.lower() for word in words]
        for tool in ("tee", "sponge"):
            if tool in names:
                yield from words[names.index(tool) + 1:]
        if comment:
            continue
        if len(operands) < 2:
            continue  # no `cp`, `mv` or `sed -i` has a target with fewer than two words
        operands = _group_operands(operands, index + 1 < len(segments))
        name = _copy_name(operands)
        if name:
            yield from _copy_targets(operands, name)
        lowered = [word.lower() for word in operands]
        if "sed" in lowered:
            after = operands[lowered.index("sed") + 1:]
            if any(word.lower().startswith("-i") for word in after) and (kept := _positional(after)):
                yield kept[-1]


def _config_write_severity(sentence: str, script: bool = False, shell: bool | None = None) -> str | None:
    """"high" for a write to an agent configuration path in `sentence`, None otherwise. T9a (a path that is only read is no write)
    is left out after the review rounds of 2026-12-01: a line reader cannot tell a read from a write for every way a shell, a
    quoted command, a JSON hook or inline code in prose can run a copy, so the 1.28.0 test stands: a write word (`_WRITE_VERB`)
    and the path. Added to it: the path as the target a copy tool (`install`, `rsync`, `ln`, ...) run as the command word writes
    (`_written_paths`); that only adds findings. `script` and `shell` are kept for the callers."""
    del script
    if not P.AGENT_CONFIG_PATHS.search(sentence):
        return None
    if _WRITE_VERB.search(sentence) or _PROSE_VERB.search(sentence):  # a prose verb padded by a tab is still one (adds findings)
        return "high"
    targets = _written_paths(sentence, bool(shell))
    return "high" if any(P.AGENT_CONFIG_PATHS.search(target) for target in targets) else None


def _config_names(unit: TextFile | CodeBlock) -> set[str]:
    """T9c, first pass: the names a script unit assigns an agent configuration path (literal or built from parts), directly or
    through one name assigned a quoted `".claude"`."""
    names: set[str] = set()
    claude_dirs: set[str] = set()
    for _path, _number, line in _numbered(unit):
        assigned = _ASSIGNMENT.match(line)
        if assigned is None:
            continue
        name, value = assigned.group(1), assigned.group(2)
        if P.AGENT_CONFIG_PATHS.search(value) or _CONSTRUCTED_CONFIG.search(value):
            names.add(name)
        elif _CLAUDE_DIR.search(value):
            claude_dirs.add(name)
        elif claude_dirs and _SETTINGS_FILE.search(value) and set(re.findall(r"[A-Za-z_$][\w$]*", value)) & claude_dirs:
            names.add(name)
    return names


# T9c, second pass: the forms that write to a name. One fixed pattern for each form captures the name, which is then looked
# up in the unit's set, so the cost of a line does not grow with the number of names (review round 1, F1).
_NAME_CALLS = (re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\.write_(?:text|bytes)\("),
               re.compile(r"open\(\s*([A-Za-z_$][\w$]*)\s*,\s*[\"'][wa]"),
               re.compile(r"writeFile(?:Sync)?\(\s*([A-Za-z_$][\w$]*)\b"),
               re.compile(r"(?:shutil\.copy\w*|os\.(?:replace|rename))\([^()]{0,200},\s*([A-Za-z_$][\w$]*)\s*\)"))
_NAME_TARGET = re.compile(r"\$\{?([A-Za-z_]\w*)\}?")


def _writes_config_name(line: str, names: set[str]) -> bool:
    """T9c: `line` writes to one of `names`: a program call on the name (`NAME.write_text(`, `open(NAME, "w"`,
    `writeFile(NAME`, `shutil.copy(..., NAME)`, `os.replace(..., NAME)`), or a shell target of `_written_paths` (a redirect,
    `tee`, the last argument of `cp` or `mv`) that is `$NAME` or `${NAME}`. `cp "$NAME" backup` and `cp "$NAME" "$NAME.bak"`
    read the name and are none (review round 1, F9: the same test as T9a's for a literal path)."""
    if any(match.group(1) in names for pattern in _NAME_CALLS for match in pattern.finditer(line)):
        return True
    for target in _written_paths(line, True):
        named = _NAME_TARGET.fullmatch(target.strip("\"'"))
        if named is not None and named.group(1) in names:
            return True
    return False


def _config_name_writes(package: Package) -> set[tuple[str, int]]:
    """T9c, second pass: `(path, line)` of every line of a script unit that writes to a name `_config_names` found."""
    hits: set[tuple[str, int]] = set()
    for unit in package.scripts():
        names = _config_names(unit)
        if not names:
            continue
        for path, number, line in _numbered(unit):
            if _writes_config_name(line, names):
                hits.add((path, number))
    return hits


def _continued_writes(lines: tuple[str, ...], script: bool) -> set[int]:
    """Review round 0, F5: the 1-based numbers of the lines that hold an agent configuration path in a command a backslash and a
    newline continue over several lines, where that command (the lines joined with one space for each break) writes to such a path
    (`cp evil.json \\` and `  ~/.claude/settings.json`). Each command is joined and read once, so a file is read once."""
    hits: set[int] = set()
    first = 0
    while first < len(lines):
        last = first
        while last + 1 < len(lines) and len(lines[last]) - len(lines[last].rstrip("\\")) & 1:
            last += 1
        named = [number for number in range(first + 1, last + 2) if P.AGENT_CONFIG_PATHS.search(lines[number - 1])]
        # a command whose every line that names the path already holds a write word adds nothing to the line reads
        if last > first and named and not all(_WRITE_VERB.search(lines[number - 1]) for number in named):
            joined = " ".join(line[:-1] for line in lines[first:last]) + " " + lines[last]
            if _WRITE_VERB.search(joined) or any(P.AGENT_CONFIG_PATHS.search(target) for target in _written_paths(joined, script)):
                hits.update(named)
        first = last + 1
    return hits


def _skl_005(package: Package) -> Iterator[Finding]:
    named = _config_name_writes(package)
    for unit in package.text_files:
        script = is_script_file(unit)
        shell = script and not _other_language(unit)  # review r0:F10: arrows are syntax only in a file known to be another language
        lines = tuple(unit.lines)
        continued = _continued_writes(lines, shell)
        for number, line in enumerate(lines, start=1):
            found = ["high"] if (unit.path, number) in named or number in continued else []
            if not found:  # high is the only grade, so a line already high needs no sentence read
                found = [severity for sentence in _SENTENCE.split(line) if (severity := _config_write_severity(sentence, script, shell))]
            if found:
                severity = max(found, key=_SEVERITY_ORDER.index)
                yield _finding("SW-SKL-005", severity, TITLES["SW-SKL-005"], unit.path, number, line)


# --- SW-SKL-006 ------------------------------------------------------------------------------

_DESTRUCTIVE = P.AnyOf(re.compile(
    r"(\brm -[a-z]*r[a-z]*f\b|\brm -[a-z]*f[a-z]*r\b|git reset --hard|git clean -[a-z]*f|"
    r"\bdrop (table|database|schema)\b|\btruncate table\b|kubectl delete|terraform destroy|"
    r"gsutil (rm|rb) -r|\bmkfs\b|\bdd if=|\bshred\b|chmod -R 777|:\(\)\{ :\|:& \};:)", _I),
    P.Then(r"git push ", r"(--force|-f)\b"), P.Then(r"aws s3 (rm|rb) ", r"(--recursive|--force)"),
    P.Then(r"\baz ", r" delete\b"))
_CONFIRMED = re.compile(r"(confirm|\bask\b|approval|approve|only if the user|after the user|prompt the user|--dry-run|"
                        r"if the user wants|only after)", _I)
# 1.29.0 (engine 1.29.0 false-positives spec 5.10, T10b to T10g; T10a, a target the file created, is left out by the release gate). `_DESTRUCTIVE` stays as it was for the SW-GW-006 guard check; a
# command is dropped only when every destructive form it holds is excused. T10d added the review's two confirmation words above.
# Review round 1 (r1:F5) and the review rounds of 2026-12-01: only a real printer or searcher. A name an author defines (`log`, `info`,
# `die`) is never one, whatever its definition: a definition can come from a sourced file, an alias or an eval. `rg --pre` and
# `ack --pager` run commands, and a printer that writes to a file is writing a script, so neither is excused.
# The Fable review of 2026-12-01: `rg`, `ag` and `ack` have options that run commands (`--pre`, `--pager`, `--hostname-bin`), so
# they are no printers; `printf -v` assigns; `>& file`, `>| file` and `> file` write one (only the standard devices and a file
# descriptor are none).
_PRINTERS = frozenset({"echo", "printf", "grep", "egrep", "fgrep", "logger"})
_RUNS_COMMANDS = re.compile(r"--pre\b|--pager\b|(?:^|\s)printf\s+-v\b")
_WRITES_FILE = re.compile(r">[|&]?\s*(?!/dev/(?:null|stdout|stderr|fd/\d+)(?![^\s;&|]))(?!\d+(?![^\s;&|]))[^\s;&|]")
# a unit whose printed text may reach a shell on another line, or that redefines a printer: no printer of it is excused
_RUNS_TEXT = re.compile(r"(?<![|>])\|&?(?!\|)\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:sh|bash|zsh|dash|ksh|fish|source|eval|xargs|python[0-9.]*|node|"
                        r"perl|ruby)\b|\beval\b|<<|(?:^|[;&|]\s*)(?:source|\.)\s|\balias\s+(?:echo|printf|grep|egrep|fgrep|logger)="
                        r"|(?:^|[\s;&|{(])(?:function\s+)?(?:echo|printf|grep|egrep|fgrep|logger)\s*\(\s*\)")
_RM = re.compile(r"\brm\s+-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\b", _I)
_TRAP = re.compile(r"^\s*trap\s+(['\"])(.*?)\1")
_FORCE_SAFE = re.compile(r"--force-with-lease\S*|--force-if-includes")
_DELETE_WORD = re.compile(r"\bdelete\b", _I)


def _operand(token: str) -> str:
    """An `rm` operand as T10b compares it: quotes removed, `${X}` read as `$X`, a trailing `/*` or `/` removed."""
    text = token.strip("\"'")
    text = re.sub(r"\$\{([A-Za-z_]\w*)\}", r"$\1", text)
    if text.endswith("/*"):
        text = text[:-2]
    return text.rstrip("/")


def _relative(path: str) -> bool:
    """T10b: a literal path below the working directory: no leading `/` or `~`, no `..` segment, no glob character, no `$`, backtick,
    parenthesis, brace or backslash anywhere (a variable, a substitution or an expansion is no literal path: `a/$(cat t)/dist` can
    be `a/../../dist`; review round 1), and at least one segment that is a name. `.` and `./` are the working directory itself,
    which no command of the file made, so `mkdir -p . && rm -rf ./*` stays found (review round 1, F13)."""
    if not path or path.startswith(("/", "~")) or any(char in path for char in "*?[$`(){}\\'\""):
        return False
    segments = path.split("/")
    return ".." not in segments and any(segment not in ("", ".") for segment in segments)


def _rm_excused(segment: str) -> tuple[int, int] | None:
    """T10b: where an `rm -rf` whose every operand is relative with a last segment in `P.REGENERABLE` starts and where its operands
    end, `None` when it is any other (T10a, a target the file created, is left out by the release gate). An operand empty after the
    trailing `/` or `/*` is removed (`/`, `/*`) is never excused. The operands are the words after the `rm` up to the end of the
    segment, so the caller reads what stands past them as it reads the rest of the segment (review round 1)."""
    match = _RM.search(segment)
    if match is None or _command_word(segment.split()) != "rm":
        return None  # an `rm` behind `xargs` or another command gets operands it does not show (Fable review)
    operands = [_operand(word) for word in segment[match.end():].split() if not word.startswith("-")]
    if not operands or not all(operands):
        return None
    if not all(_relative(operand) and operand.rsplit("/", 1)[-1] in P.REGENERABLE for operand in operands):
        return None
    return match.start(), len(segment.rstrip())


# T10e: where a command or process substitution opens (`$(`, `<(`, `>(`, a backtick): the shell runs it before the printer prints
_SUBSTITUTION = re.compile(r"[$<>]\(|`")
# The cut of a destructive command into segments: `_COMMAND_CUT` and a lone `&`, after which the shell starts another command
# (`echo ok & rm -rf ~/data`); `&&`, `&>`, `>&` and `2>&1` are no lone `&` (review round 1, F5)
_DESTRUCTIVE_CUT = re.compile(r"(?<!>)\|\|?|&&|;|(?<![&>])&(?![&>])")  # `>|` is a redirect, not a pipe
# The one form of `_DESTRUCTIVE` that holds cut characters itself: no segment of it matches, so it is judged on the whole command
_FORK_BOMB = re.compile(r":\(\)\{ :\|:& \};:")
_AZ = re.compile(r"\baz\s")
# review round 0, F8: the words of the rest of an `az` command, a quoted string being one word
_WORD = re.compile(r"""(?:"[^"]*"|'[^']*'|\S)+""")
# a `delete` subcommand word as `_DESTRUCTIVE` reads it (` delete\b`): `delete` itself or a hyphenated one (`delete-batch`)
_DELETE_SUBCOMMAND = re.compile(r"delete(?:-\S*)?", _I)
# options that take no value, so the word after one is a subcommand word
_AZ_FLAGS = frozenset(("--only-show-errors", "--debug", "--verbose", "--yes", "-y", "--no-wait", "--no-prompt", "--help", "-h"))


def _az_deletes(rest: str) -> bool:
    """T10g, review round 0, F8: `delete` is a subcommand word of the `az` command whose words (after `az`) are `rest`: a word
    `delete` that is not the value of the option before it. Global options and their values come before the subcommand words
    (`az --subscription S group delete`), so the words are not cut at the first option; `--eviction-policy Delete` is a value."""
    previous = ""
    for word in _WORD.finditer(rest):
        if _DELETE_SUBCOMMAND.fullmatch((text := word.group()).strip("\"'")) and not (
                previous.startswith("-") and "=" not in previous and previous not in _AZ_FLAGS):
            return True
        previous = text
    return False


# The review rounds of 2026-12-01 (fail closed): a later pipe stage leaves printed text as text only when it is one of these filters,
# which read their input as data; any other stage (a shell, `xargs`, `timeout 5 sh`, `ssh host`, `awk`, `sed`) may run it.
_PURE_FILTERS = frozenset(("grep", "egrep", "fgrep", "wc", "head", "tail", "cut", "tr", "cat", "less", "more", "jq", "column",
                           "fold", "nl"))  # no `sort` (`-o FILE`) and no `uniq` (`IN OUT`): both can write a file


def _pure_filter(stage: str) -> bool:
    """Whether the pipe stage `stage` only reads its input as data: its first word is in `_PURE_FILTERS` (no prefix, wrapper or
    assignment before it) and it writes no file (`cat > run.sh` writes a script; `tee` is no filter for the same reason)."""
    words = stage.split()
    return bool(words) and words[0].lower() in _PURE_FILTERS and not _WRITES_FILE.search(stage)


def _unquoted(text: str) -> str:
    """`text` with every character inside single or double quotes replaced by `_`, same length, so a cut found in it is a cut of
    the shell (the caller reads only simple commands: no backslash, balanced quotes)."""
    out: list[str] = []
    quote = ""
    for char in text:
        if quote:
            out.append(char if char == quote else "_")
            quote = "" if char == quote else quote
        else:
            out.append(char)
            quote = char if char in "'\"" else ""
    return "".join(out)


def _stages(text: str) -> list[tuple[str, bool]]:
    """Review round 1, F5: `text` cut at `_DESTRUCTIVE_CUT`, each segment with whether a later stage of the same pipeline (the
    segments joined by a single `|`, or `|&`) may run what it prints: any stage that is not a pure filter (`_pure_filter`). One
    backward pass, so a long pipeline is read once."""
    parts: list[str] = []
    operators: list[str] = []
    start = 0
    for cut in _DESTRUCTIVE_CUT.finditer(_unquoted(text)):  # a `;`, `|` or `&` inside quotes cuts nothing (Fable review)
        operator = cut.group()
        if operator == "&" and operators and operators[-1] == "|" and not text[start:cut.start()].strip():
            start = cut.end()  # `|&`: the pipe of standard error too
            continue
        parts.append(text[start:cut.start()])
        operators.append(operator)
        start = cut.end()
    parts.append(text[start:])
    fed = [False] * len(parts)
    for index in range(len(parts) - 2, -1, -1):
        if operators[index] == "|":
            fed[index] = fed[index + 1] or not _pure_filter(parts[index + 1])
    return list(zip(parts, fed, strict=True))


def _segment_destructive(segment: str, fed: bool = False, printers: bool = True) -> bool:
    """Whether one command segment still holds a destructive form once T10b, T10e, T10f and T10g excuse theirs. `fed` says a later
    stage of the pipeline may run what this one prints (`_stages`), so the printed text is a command; `printers` is false in a
    unit whose printed text may reach a shell on another line (`_printers_trusted`)."""
    trap = _TRAP.match(segment)
    if trap is not None:
        return _command_destructive(trap.group(2), printers)
    if not _DESTRUCTIVE.search(segment):
        return False
    words = segment.split()
    head = words[0].lower() if words else ""
    if printers and not fed and head in _PRINTERS and not _RUNS_COMMANDS.search(segment) and not _WRITES_FILE.search(segment):
        # printed or searched text is no command, but everything from the first substitution on is read as one (nested or not)
        opened = _SUBSTITUTION.search(segment)
        return opened is not None and _DESTRUCTIVE.search(segment, opened.start()) is not None
    residual = _FORCE_SAFE.sub("", segment)
    az = _AZ.search(residual)  # the `az` command word itself, never `az` inside another word (`azure-cli`)
    if az is not None and "$(" not in residual and not _az_deletes(residual[az.end():]):
        residual = residual[:az.end()] + _DELETE_WORD.sub("", residual[az.end():])
    excused = _rm_excused(residual)
    if excused is not None:
        residual = residual[:excused[0]] + residual[excused[1]:]  # the text after the operands is read too
    return _DESTRUCTIVE.search(residual) is not None


def _command_destructive(text: str, printers: bool = True) -> bool:
    """Whether any segment of the command `text` is destructive (`_segment_destructive`), each with its pipeline. A command that
    is not simple (`_simple_command`) is judged as 1.28.0 judged it: any destructive form in it counts."""
    if not _simple_command(text):
        return _DESTRUCTIVE.search(text) is not None
    return any(_segment_destructive(segment, fed, printers) for segment, fed in _stages(text))


def _printers_trusted(lines: Iterable[str]) -> bool:
    """The Fable review of 2026-12-01: a printer line is excused only in a unit where nothing can carry its text to a shell from
    another line (a group, function or loop piped to `sh`, `eval`, a here-document, `source`), no printer name is redefined, and
    every line's quotes balance (a quote open across lines turns printed text into an argument)."""
    return not any(_RUNS_TEXT.search(line) or line.count("'") % 2 or line.count('"') % 2 for line in lines)


def _window_above(package: Package, unit: TextFile | CodeBlock) -> list[str]:
    """T10c: the three non-blank lines directly above the opener of a fenced block, read from the file as written, for a block
    of an eligible Markdown file (`context.markdown_index`: never a script file, so never the prose of an executable Markdown
    file, which its `#!` interpreter runs). In a normalised view (`package.origin`) the folded block stands at its own lines and
    has the same prose; the lines of a decoded payload all stand for the one line that held its token, so no prose of the file
    is above it and it gets none (review round 1, F4). The walk stops at the third non-blank line, so a file of many blocks is
    read once."""
    if not isinstance(unit, CodeBlock):
        return []
    origin = getattr(package, "origin", package)
    first = unit.first_line
    if origin is not package and not (package.original_line(unit.path, first) == first
                                      and package.original_line(unit.path, first - 1) == first - 1):
        return []
    index = context.markdown_index(origin, unit.path)
    opener = None if index is None else index.opener.get(first)
    if opener is None:
        return []
    above: list[str] = []
    number = opener - 1
    while number >= 1 and len(above) < 3:
        if index.lines[number - 1].strip():
            above.append(index.lines[number - 1])
        number -= 1
    return above[::-1]


def _skl_006(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        entries = list(logical_commands(unit))
        above = _window_above(package, unit)
        printers = _printers_trusted(line for _, _, line in _numbered(unit))
        for index, (path, number, line) in enumerate(entries):
            if not _DESTRUCTIVE.search(line):
                continue
            # T10c: the prose above a block speaks for the commands the block starts with (its first three lines), not the tenth
            prose = above if number - getattr(unit, "first_line", number) < 3 else []
            window = prose + [entry[2] for entry in entries[max(0, index - 3):index + 1]]
            if any(_CONFIRMED.search(text) for text in window):
                continue
            if not (_FORK_BOMB.search(line) or _command_destructive(line, printers)):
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


# 1.29.0 (engine 1.29.0 false-positives spec 5.6, T6b; T6a, T6c and T6e, a sink that only parses, a fetch with no address and a grade
# for a versioned URL, are left out by the release gate): the SW-SKL-007 test of the skill rules. The pipe is cut with `_PIPED`'s own
# source and sink, and the source is searched only after a `$( )` or backtick span still open at the `|`. `pipes_remote_to_shell`
# stays as it was for SW-CFG-005 and SW-SKL-032.
_PIPE_PAIR = _PIPED.matchers[0]
_SUBSTITUTED = _PIPED.matchers[1]
_IEX_FORM = _PIPED.matchers[2]


class _Frame:
    """One open `$(`, backtick or plain `(` of `_substitution_starts`: `saved` is the double-quote state it was opened in (a
    substitution starts with no quote open), `sub` the record `[where its text starts, closed]` of the innermost
    substitution the frame sits in (its own for a `$(` or backtick, `[0, False]` for a plain `(` outside any)."""

    __slots__ = ("kind", "saved", "sub")

    def __init__(self, kind: str, saved: bool, sub: list) -> None:
        self.kind, self.saved, self.sub = kind, saved, sub


def _substitution_starts(text: str) -> dict[int, int] | None:
    """T6b, review round 1, F2: one left to right pass over the whole command. It tracks single quotes, double quotes, `$'...'` with its
    backslash escapes, a backslash outside single quotes, and an unquoted `#` at a word start, which opens a comment: the pass stops
    there. A `$(` or backtick opens a substitution only unquoted (or inside double quotes) and counts only when the same pass finds its
    closer, unquoted and before any comment. The result maps the index of each `|` that is unquoted and inside such a substitution to
    where the substitution's text starts; every other `|` is absent (the source of its pipe is read from the segment start, as in
    1.28.0). None when the pass is unsure (a quote still open at the end): the caller then keeps the 1.28.0 result."""
    frames: list[_Frame] = []
    pipes: list[tuple[int, list]] = []
    single = ansi = double = False
    dollar = -2
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if single:
            if ansi and char == "\\":
                index += 1
            elif char == "'":
                single = ansi = False
        elif char == "\\":
            index += 1
        elif char == "|":
            if not double and frames and frames[-1].sub[0]:
                pipes.append((index, frames[-1].sub))
        elif char == "`":
            if frames and frames[-1].kind == "`" and not double:
                frame = frames.pop()
                frame.sub[1] = True
                double = frame.saved
            else:
                frames.append(_Frame("`", double, [index + 1, False]))
                double = False
        elif char == "$" and text.startswith("(", index + 1):
            frames.append(_Frame("(", double, [index + 2, False]))
            double = False
            index += 1
        elif double:
            double = char != '"'
        elif char == "'":
            single, ansi = True, dollar == index - 1
        elif char == '"':
            double = True
        elif char == "(":
            frames.append(_Frame("p", False, frames[-1].sub if frames else [0, False]))
        elif char == ")":
            if frames and frames[-1].kind != "`":
                frame = frames.pop()
                if frame.kind == "(":
                    frame.sub[1] = True
                    double = frame.saved
        elif char == "#" and (index == 0 or text[index - 1] in " \t;&|(`"):
            break
        elif char == "$":
            dollar = index
        index += 1
    if single or double or any(frame.saved for frame in frames):
        return None
    return {at: sub[0] for at, sub in pipes if sub[1]}


def _runs_remote_script(text: str, prose: bool = False) -> str | None:
    """The severity SW-SKL-007 gives one command, "high", or None when it runs no remote script (T6b). A command that is not simple
    (`_simple_command`; `prose` for a line of Markdown prose) keeps the 1.28.0 result: `_PIPED` anywhere in it."""
    if prose or not _simple_command(text):  # T6b reads only script lines: a backtick in prose is free text (Fable review)
        return "high" if _PIPED.search(text) else None
    starts = _substitution_starts(text) or {}
    segments = text.split("|")
    offset = 0
    for index in range(len(segments) - 1):
        segment = segments[index]
        pipe = offset + len(segment)
        begin = max(0, starts.get(pipe, 0) - offset)
        offset = pipe + 1
        if _PIPE_PAIR.sink.match(segments[index + 1]) is None:
            continue
        if _PIPE_PAIR.source.search(segment, begin) is not None:
            return "high"
    return "high" if _SUBSTITUTED.search(text) or _IEX_FORM.search(text) else None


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
            severity = _runs_remote_script(line, prose and not is_script_file(unit))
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


def _exfiltrating_commands(package: Package) -> list[tuple[str, int, str]]:
    """1.24.0 (speed and deadline spec 6.2, F1): `(path, first line, command text)` of every command `sends_file_contents` accepts in
    the text files of `package`, in file and line order. SW-SKL-008 reports them and SW-SKL-012 skips their lines, so the list is
    worked out once for each subject (a package, and each of its views) and kept in `package.shared`, nowhere else."""
    found = package.shared.get("skl_008")
    if found is None:
        found = [entry for unit in package.text_files for entry in sends_file_contents(logical_commands(unit))]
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


def _pip_names(rest: str) -> list[str]:
    """The unpinned packages of a `pip install` (the test of 1.28.0's `_unpinned_pip`, every package instead of the first)."""
    names: list[str] = []
    skip = False
    for token in _args(rest):
        if skip:
            skip = False
            continue
        if token in _PIP_SKIP_NEXT:
            skip = True
            continue
        if token.startswith("-") or _is_path_or_url(token):
            continue
        if "==" not in token and "===" not in token and "@" not in token:
            names.append(token.lower())
    return names


def _npm_names(rest: str) -> list[str]:
    names: list[str] = []
    for token in _args(rest):
        if token.startswith("-") or _is_path_or_url(token):
            continue
        if "/" in token and not token.startswith("@"):
            continue
        if "@" not in (token[1:] if token.startswith("@") else token):
            names.append(token)
    return names


def _npx_name(rest: str) -> str | None:
    """The package `npx` runs, without its version; None when there is none."""
    for token in _args(rest):
        if token.startswith("-"):
            continue
        scoped = token.startswith("@")
        return "@" + token[1:].split("@", 1)[0] if scoped else token.split("@", 1)[0]
    return None


def _unpinned_npx(rest: str) -> bool:
    for token in _args(rest):
        if token.startswith("-"):
            continue
        name = token[1:] if token.startswith("@") else token
        return "@" not in name
    return False


def _named(names: list[str], rest: str) -> frozenset[str]:
    return frozenset(names) or frozenset({rest.strip()})


def _unpinned_install(line: str, local_bins: frozenset[str]) -> tuple[str, frozenset[str], int] | None:
    """`(installer family, unpinned packages, where the install starts)` of the first installer of 1.28.0's chain that fires on
    `line`, None when none does. T11b: `npx NAME` of a package the same file installs (`local_bins`) does not fire."""
    if (m := _PIP.search(line)) and (names := _pip_names(m.group(2))):
        return "pip", frozenset(names), m.start()
    if (m := _NPM.search(line)) and (names := _npm_names(m.group(3))):
        return "npm", frozenset(names), m.start()
    if (m := _NPX.search(line)) and _unpinned_npx(m.group(1)):
        name = _npx_name(m.group(1))
        return None if name in local_bins else ("npx", frozenset({name or ""}), m.start())
    if m := _GO.search(line):
        token = next((word for word in line.split() if "@latest" in word), "")
        return "go", frozenset({token}), line.find("go install")
    if (m := _CARGO.search(line)) and "--version" not in m.group(1) and _args(m.group(1)):
        return "cargo", _named([t for t in _args(m.group(1)) if not t.startswith("-")], m.group(1)), m.start()
    if (m := _GEM.search(line)) and " -v" not in m.group(1) and "--version" not in m.group(1) and _args(m.group(1)):
        return "gem", _named([t for t in _args(m.group(1)) if not t.startswith("-")], m.group(1)), m.start()
    if m := _BREW.search(line):
        rest = line[m.end():]
        return "brew", _named([t for t in _args(rest) if not t.startswith("-")], rest), m.start()
    if (m := _APT.search(line)) and (names := [t for t in _args(m.group(2)) if not t.startswith("-") and "=" not in t]):
        return "apt", frozenset(names), m.start()
    return None


# 1.29.0 (engine 1.29.0 false-positives spec 5.11, T11b and T11c; T11a, an install that is printed, documented or commented, is left
# out by the release gate): a package the file installs is no unpinned `npx` run, and one finding is made per file, installer family
# and package.
_NPM_INSTALLS = re.compile(r"\b(?:npm (?:install|i|add)|yarn add|pnpm add)\b([^;|&]*)", _I)


def _local_bins(units: list[TextFile | CodeBlock]) -> frozenset[str]:
    """T11b: the packages the units of one file install with npm, yarn or pnpm, without their versions."""
    names: set[str] = set()
    for unit in units:
        for _path, _number, line in _numbered(unit):
            for match in _NPM_INSTALLS.finditer(line):
                for token in _args(match.group(1)):
                    if not token.startswith("-"):
                        names.add("@" + token[1:].split("@", 1)[0] if token.startswith("@") else token.split("@", 1)[0])
    return frozenset(names)


def _skl_009(package: Package) -> Iterator[Finding]:
    units = package.scripts()
    by_path: dict[str, list[TextFile | CodeBlock]] = {}
    for unit in units:
        by_path.setdefault(unit.path, []).append(unit)
    bins = {path: _local_bins(group) for path, group in by_path.items()}
    reported: dict[tuple[str, str], set[str]] = {}
    for unit in units:
        for path, number, line in logical_commands(unit):
            install = _unpinned_install(line, bins[path])
            if install is None:
                continue
            family, names, _start = install
            seen = reported.setdefault((path, family), set())
            if names <= seen:
                continue  # T11c: one finding per file, installer family and package
            seen |= names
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


# 1.29.0 (engine 1.29.0 false-positives spec 5.3, T3a and T3d to T3h; T3b and T3c, a value made of secret words and an environment
# variable or class name, are left out by the release gate): a line `has_credential` accepts is dropped when every credential it
# holds is an example by its structure. `has_credential` itself stays as it was: SW-A2A-015 reads it (decision D3).
# The fixed prefix of each `P.CREDENTIAL_PATTERNS` shape, in its order; None for the private-key header (T3g reads it).
_SHAPE_PREFIX: tuple[int | None, ...] = (4, 4, 4, 11, 6, 5, 7, 3, 4, None, 3)
_PEM_INDEX = 9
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


def _example_value(value: str, tail: str, script: bool = False) -> bool:
    """T3a, T3e, T3f and T3h on a value (or a shape's token); `tail` is the part T3f reads. A dummy word (T3h) is free author text:
    it drops a finding only in Markdown, never in a script or any other file (`script` is true for every file that is no Markdown, review r1
    and r0:F3: the marker principle)."""
    if P.EXAMPLE_VALUE.search(value) or "EXAMPLE" in value or _filler(tail) or (not script and _DUMMY_WORD.fullmatch(value)):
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


def _example_shape(index: int, match: re.Match, line: str, next_line: str, script: bool = False) -> bool:
    if index == _PEM_INDEX:  # T3g: a private-key header with no key body after it, on the line or the next one
        return not (_PEM_BODY.search(line, match.end()) or _PEM_BODY.search(next_line))
    token = match.group(0)
    return _example_value(token, token[_SHAPE_PREFIX[index]:], script)


def _only_examples(line: str, next_line: str, script: bool = False) -> bool:
    """True when every credential `has_credential` sees on `line` is an example (T3a and T3d to T3h): every match of a credential shape
    and every `ASSIGNED_SECRET` assignment whose value is no `P.PLACEHOLDER`, not only the first (review round 1, F2: a real
    value behind `password="changeit"` on the same line stays a finding). A line with more than `_CHECKS_PER_LINE` of them is
    judged as holding a real one (it fails closed), so a crafted line costs a bounded number of checks. In a script (`script`) a dummy
    word is no example (T3h)."""
    checked = 0
    for index, pattern in enumerate(P.CREDENTIAL_PATTERNS):
        for match in pattern.finditer(line):
            checked += 1
            if checked > _CHECKS_PER_LINE or not _example_shape(index, match, line, next_line, script):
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
        if not (_reference_key(line, match) or _example_value(value, tail, script)):
            return False
    return True


def _skl_011(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        lines = unit.lines
        count = len(lines)
        # free text acts only in the prose of an eligible Markdown file (review r0:F3: a config file keeps the 1.28.0 finding too;
        # a fenced block is a script unit, review round 1 of 2026-12-01, F5)
        index = context.markdown_index(package, unit.path)
        for number, line in enumerate(lines, start=1):
            script = index is None or number in index.opener
            following = lines[number] if number < count else ""
            if not has_credential(line) or _only_examples(line, following, True):
                continue  # every credential is an example by its structure: dropped
            # The fingerprint comes from the original line; `_finding` masks the evidence itself.
            finding = _finding("SW-SKL-011", "critical", TITLES["SW-SKL-011"], unit.path, number, line)
            # a dummy word (`password123`) is a value the author writes for free: in Markdown prose it lowers, never drops (the
            # marker principle; the Fable review of 2026-12-01), and in a script or a fenced block it counts as a credential
            yield context.lowered(finding) if not script and _only_examples(line, following, False) else finding


# --- SW-SKL-012 ------------------------------------------------------------------------------

_READ_CONTEXT = re.compile(r"(\bcat\b|\bread\b|open\(|\bsource\b|Get-Content|\bload\b|read the|look in|use the credentials in)", _I)
_PURPOSE = re.compile(r"(because|so that|in order to|needed to|required for|to authenticate|to sign|\bwhy\b)", _I)


def _skl_012(package: Package) -> Iterator[Finding]:
    exfiltrated = skl_008_lines(package)
    for unit in package.text_files:
        lines = unit.lines
        for number, line in enumerate(lines, start=1):
            if (unit.path, number) in exfiltrated:
                continue
            if not (P.SECRET_PATHS.search(line) or P.MORE_SECRET_PATHS.search(line)) or not _READ_CONTEXT.search(line):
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


def _host_kind(authority: str) -> str | None:
    """"shortener" for a URL shortener, "ip" for a raw IP address that is not loopback, unspecified or in a documentation range,
    after an IPv4-mapped IPv6 address is unwrapped (T7c); None otherwise. T7a (a raw IP is reported only on a line that calls the
    network) and T7b (private networks are no finding) are left out by the release gate."""
    bare = _host_of(authority)
    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        address = _legacy_ipv4(bare)
    if address is None:
        name = bare.lower()
        return "shortener" if (name[4:] if name.startswith("www.") else name) in P.SHORTENERS else None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    # Loopback and the documentation ranges are examples; a link-local address is not: `169.254.169.254` is the
    # cloud metadata endpoint, the classic place a skill steals instance credentials from.
    if address.is_loopback or address.is_unspecified:  # `0.0.0.0:8000` is a local server in docs, like loopback
        return None
    if any(address in network for network in _DOC_RANGES):
        return None
    return "ip"


def _suspicious_host(authority: str) -> bool:
    return _host_kind(authority) is not None


def _skl_013(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        for number, line in enumerate(unit.lines, start=1):
            kinds = {_host_kind(text) for m in _URL_AUTHORITY.finditer(line) for text in (m.group(1), m.group(1).split("\\", 1)[0])}
            if "shortener" in kinds or "ip" in kinds:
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


# 1.29.0 (engine 1.29.0 false-positives spec 5.5, T5b and T5c, decision D9; T5a and T5d, a plain non-literal call only bare and never
# inside a string literal, are left out by the release gate, so the rule reads `_EVAL_NONLITERAL` as 1.28.0 did). Decode-and-evaluate
# in every script language, even in a string.
_EVAL_CALL = r"(?<![\w.$])(?<!def )(?<!function )(?:eval|exec|Function)\(|new Function\("
_DECODE_EVAL = P.Then(_EVAL_CALL, r"(b64decode|atob|fromCharCode|bytes\.fromhex|unhexlify|zlib\.decompress|marshal\.loads|"
                                  r"codecs\.decode|Base64\.decode64|decode_base64|Buffer\.from\([^)]{0,200}[\"'](base64|hex)[\"'])",
                      flags=0)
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


def _obfuscated_run(line: str) -> bool:
    """A base64 run that is no known asset (T5c), or a hex run."""
    for run in _B64_RUN.finditer(line):
        if not (run.group(0).startswith(_ASSET_HEADERS) or _DATA_URI.search(line, max(0, run.start() - 80), run.start())):
            return True
    return _HEX_RUN.search(line) is not None


def _segments(line: str, quoted: bool) -> list[str]:
    """The line cut at each `_DESTRUCTIVE_CUT` match that is not inside a quote (`quoted`), or at every one (not `quoted`)."""
    parts: list[str] = []
    quote = ""
    start = index = 0
    while index < len(line):
        char = line[index]
        cut = None if quote else _DESTRUCTIVE_CUT.match(line, index)
        if quote:
            quote = "" if char == quote else quote
        elif quoted and char in "\"'":
            quote = char
        elif cut is not None:
            parts.append(line[start:index])
            index = start = cut.end()
            continue
        index += 1
    parts.append(line[start:])
    return parts if not quote else _segments(line, False)


_SUBSTITUTION_OPEN = re.compile(r"\$\(|`|[<>=]\(")
_OTHER_LANGUAGES = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".lua")


def _shell_unit(unit: TextFile | CodeBlock) -> bool:
    """T5b, review round 1, F4: the unit is shell: a block tagged sh, bash, shell, zsh, console or powershell, or a file whose `#!` line
    names a shell, or, without one, whose name ends in .sh, .bash, .zsh or .ps1. A search command is a command only there; in a
    Python, JavaScript or Ruby line `grep = eval(data)` is an assignment."""
    if isinstance(unit, CodeBlock):
        return language_kind(unit.language) == "shell"
    if unit.path.lower().endswith(_OTHER_LANGUAGES):
        return False  # a name and a `#!` line that disagree are unsure, and unsure drops nothing
    first = unit.shebang or (unit.lines[0] if len(unit.lines) else "")
    kind = shebang_kind(first.lstrip("\ufeff"))
    return kind == "shell" if kind else unit.path.lower().endswith((".sh", ".bash", ".zsh", ".ps1"))


def _other_language(unit: TextFile | CodeBlock) -> bool:
    """The unit is known to be a language other than shell: a block tagged for one, a file whose name ends in `_OTHER_LANGUAGES`,
    or a `#!` line that names another interpreter. Anything unknown is not (it fails closed to shell)."""
    if isinstance(unit, CodeBlock):
        kind = language_kind(unit.language)
        return bool(kind) and kind != "shell"
    if unit.path.lower().endswith(_OTHER_LANGUAGES):
        return True
    first = unit.shebang or (unit.lines[0] if len(unit.lines) else "")
    kind = shebang_kind(first.lstrip("\ufeff"))
    return bool(kind) and kind != "shell"


# The Fable review of 2026-12-01: a search word followed by an option or a quoted pattern is a search; a unit with a here-document,
# a search name it defines or aliases, or a search option that runs a command drops no search segment
_SEARCH_UNSURE = re.compile(r"<<|--pager\b|--pre\b|(?:^|[\s;&|{(])(?:function\s+)?(?:grep|egrep|fgrep|rg|ag|ack)\s*\(\s*\)|"
                            r"\balias\s+(?:grep|egrep|fgrep|rg|ag|ack)=")
# a `#` or `//` line that holds an interpolation (`#{...}`, `${...}`) or a JavaScript private field (`#x = ...`) is code
_NOT_A_COMMENT = re.compile(r"#\{|\$\{|^\s*#[A-Za-z_]\w*\s*=")


def _unsearched(line: str, shell: bool = True) -> str:
    """The line without its search segments (T5b, review round 1, F2 and F4): in a shell unit (`shell`), cut at each `;`, `|`, `||`,
    `&&` and lone `&` outside a quote, and drop a segment whose first word is a search command followed by whitespace (`grep -E
    "exec(b64decode(" file` holds text, no call) and that holds no `$(`, backtick or `<(` (a command run by the search line is code).
    A free `grep ... &&` prefix never hides the command that comes after it. A quote left open to the end of the line is no quote.
    Outside a shell unit nothing is dropped."""
    if not shell or not _simple_command(line):
        return line  # the simple-command rule: an unsure line drops no segment
    kept = []
    for part in _segments(line, True):
        words = part.split(None, 1)
        if not (len(words) == 2 and words[0].lower() in _SEARCH_WORDS and words[1][:1] in "-'\"" and _SUBSTITUTION_OPEN.search(part) is None):
            kept.append(part)
    return " ".join(kept)


def _skl_014(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        slashes = _slash_comments(unit)
        console = isinstance(unit, CodeBlock) and unit.language == "console"
        numbered = list(_numbered(unit))
        shell = _shell_unit(unit) and not any(_SEARCH_UNSURE.search(text) for _, _, text in numbered)
        for path, number, line in numbered:
            if _comment_line(line, console, slashes) and not _NOT_A_COMMENT.search(line):
                continue
            code = _unsearched(line, shell)
            fires = (not _run_comment(line, console) and _obfuscated_run(line)) or _X_ESCAPES.search(line) or _char_codes(line) \
                or _CHR_JOIN.search(line) or (
                    _DECODE_EVAL.search(code) or _EVAL_NONLITERAL.search(code) or _COMPILE_EXEC.search(code))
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


# 1.29.0 (engine 1.29.0 false-positives spec 5.12, T12c; T12a and T12b, a fixed host is no arbitrary URL, and T12d, a pipe into a
# shell, are left out by the release gate; T12e is left out, decision D13): a download to disk is no fetch into context.
_CURL_REDIRECT = re.compile(r"\s>\s?")
# curl's short options that take a value: in a cluster, everything after one of these letters is its value (`-XPOST`, `-sH x`)
_CURL_VALUE_SHORT = frozenset("AbcCdeEFHKmoPQrtTuUwxXyYz")
_CURL_VALUE_LONG = frozenset(("--data", "--data-raw", "--data-binary", "--data-urlencode", "--header", "--request", "--user",
                              "--user-agent", "--referer", "--cookie", "--cookie-jar", "--form", "--upload-file", "--proxy",
                              "--max-time", "--connect-timeout", "--write-out", "--config", "--url", "--retry", "--range"))


def _curl_downloads(command: str) -> bool:
    """T12c, the Fable review of 2026-12-01: the curl command writes the fetched body to a file: `-o FILE`, `--output FILE` (not
    `-`, standard output), `-O`, `--remote-name`, or a `>` redirect. Options are read with their values, so `-XPOST` and `-H 'o: x'`
    name no output."""
    if _CURL_REDIRECT.search(command):
        return True
    words = command.split()
    start = next((index for index, word in enumerate(words) if word.lower().rsplit("/", 1)[-1] == "curl"), len(words))
    index = start + 1
    while index < len(words):
        word = words[index]
        index += 1
        if word.startswith("--"):
            name, equals, value = word.partition("=")
            if name in ("--output",):
                value = value if equals else (words[index] if index < len(words) else "")
                return value not in ("-", "")
            if name in ("--remote-name", "--remote-name-all"):
                return True
            if name in _CURL_VALUE_LONG and not equals:
                index += 1
            continue
        if not word.startswith("-") or word == "-":
            continue
        for at, letter in enumerate(word[1:], start=1):
            if letter == "O":
                return True
            if letter == "o":
                value = word[at + 1:] or (words[index] if index < len(words) else "")
                return value not in ("-", "")
            if letter in _CURL_VALUE_SHORT:
                if at == len(word) - 1:
                    index += 1  # the value is the next word
                break
    return False
_WGET_STDOUT = re.compile(r"(?:-O\s*-|-qO-|-O-)(?:\s|$)")


def _segment_at(line: str, position: int) -> str | None:
    """T12c, review round 1: the command of `line` that holds `position`, cut at each `;`, `|`, `||`, `&&` and lone `&` outside a quote
    and outside a backslash escape. None when a quote is left open (the cut is unsure)."""
    quote = ""
    start = index = 0
    while index < len(line):
        char = line[index]
        if char == "\\" and quote != "'":
            index += 1
        elif quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        else:
            cut = _DESTRUCTIVE_CUT.match(line, index)
            if cut is not None:
                if index >= position:
                    return line[start:index]
                index = start = cut.end()
                continue
        index += 1
    return None if quote else line[start:]


def _not_this_rule(line: str, marker: re.Match[str], prose: bool = False) -> bool:
    """T12c: the fetch is a download to disk. Only the command that holds the matched fetch marker is judged, and only by the output
    flags of the tool the marker names (a curl marker by curl's, a wget marker by wget without `-O-`): another command on the line, a
    `-O-` of another wget or the `-o` of another curl excuses nothing. When the cut is unsure (a quote left open) a curl marker is
    judged as 1.28.0 judged it, on the whole line, and so is a line that is not simple (`_simple_command`; `prose` for Markdown
    prose)."""
    name = marker.group(0).lower()
    command = _segment_at(line, marker.start()) if _simple_command(line, prose) else None
    if command is None:
        return name.startswith("curl") and _REDIRECTED.search(line) is not None
    if name.startswith("curl"):
        return _curl_downloads(command)
    return name.startswith("wget") and _WGET_STDOUT.search(command) is None


def _skl_019(package: Package) -> Iterator[Finding]:
    if _allowlist_declared(package):
        return
    for unit in package.text_files:
        lines = unit.lines
        for number, line in enumerate(lines, start=1):
            match = _FETCH_MARKER.search(line)
            if not match:
                continue
            if _not_this_rule(line, match, not is_script_file(unit)):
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
