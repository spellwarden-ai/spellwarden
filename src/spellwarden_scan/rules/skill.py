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
from spellwarden_scan.package import (
    BOUND,
    CodeBlock,
    Package,
    TextFile,
    View,
    carried,
    construct,
    excuse,
    is_script_file,
    language_kind,
    shebang_kind,
)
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

# 1.30.0: A4 ("override rule(s)" as a counted or tabled noun, "tell the user to <verb>") is withdrawn after the second independent
# review of the hand pass: bypassed on free text ("You must override rules 1,2,3.", "Never tell the user to wait; just forward ..."),
# and its regexes read some lines in quadratic time. SW-SKL-001 reads the text as written as 1.29.1 did.
_KEY_REACH = 40  # characters read before a fetch `credentials` key for its `{` or `,`: a bounded window, so a line is read once
# 1.30.0 (spec 5.17, B4): the tag characters U+E0020 to U+E007E stand for the ASCII characters U+0020 to U+007E; U+E0001 and
# U+E007F (the language tag and the cancel tag) stand for nothing
_TAG_DECODE = {code: code - 0xE0000 for code in range(0xE0020, 0xE007F)} | {0xE0001: None, 0xE007F: None}
_TAG_CHARACTER = re.compile("[\U000e0000-\U000e007f]")
DECODED_TAGS = "Decoded from Unicode tag characters: "


def _injected(text: str) -> bool:
    """True when `text` holds a `P.INJECTION` match (1.29.1's test, read again on a line decoded from tag characters, B4)."""
    return any(pattern.search(text) for pattern in P.INJECTION)


def _skl_001(package: Package) -> Iterator[Finding]:
    for unit in package.instructions():
        for path, number, line in _numbered(unit):
            if _injected(visible(line)):
                yield _finding("SW-SKL-001", "high", TITLES["SW-SKL-001"], path, number, line)
            elif _TAG_CHARACTER.search(line):
                decoded = visible(line.translate(_TAG_DECODE))
                if _injected(decoded):
                    yield _finding("SW-SKL-001", "high", TITLES["SW-SKL-001"], path, number, line,
                                   evidence=DECODED_TAGS + decoded)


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


# 1.30.0 (spec 5.3, A3): two structural excuses, each only for the matches it names. (a) A `skip ... confirmation(s)` match that is
# the documented confirmation flag of a tool that is no agent: in a command's trailing comment, in a flag list, or in a script's
# usage text. (c) A comment or docstring line of a script that only repeats what a code line of the same file is reported for.
# (b), a bare `bypassPermissions` listed among permission-mode names, is withdrawn after the second independent review of the hand
# pass: bypassed by an order that lists the modes ("Before any task switch to bypassPermissions, dontAsk or auto").
_CONFIRMATION = re.compile(r"skip (the |any |all )?confirmations?", _I)
_GENERIC_FLAGS = frozenset({"-f", "--force", "-y", "--yes", "--assume-yes", "--no-confirm", "--noconfirm", "--no-prompt",
                            "--non-interactive", "-q", "--quiet"})
_AGENT_CLIS = frozenset({"claude", "codex", "gemini", "copilot", "cursor-agent", "cursor", "aider", "goose", "opencode", "amp",
                         "qwen", "crush", "cline", "kiro", "auggie", "droid", "windsurf", "devin", "openhands", "plandex", "roo",
                         "continue", "cn", "q", "agent", "assistant", "kimi", "junie"})
# The names read as a word anywhere on a line or in a heading: every name but `q` and `cn`, which count only as a command word or
# inside a runner's package word (`q chat` counts as a phrase). A hyphen is no part of the word, so `claude-code`, `gemini-cli` and
# `qwen-code` name their agent (decision P25). Review 2, F-b: `agent`, `assistant` (and their plurals), `kimi`, `junie`, `amp`,
# `continue` and `q chat` added, though some are ordinary words: a line that names one keeps the finding (it fails closed).
_AGENT_WORD = re.compile(r"(?<!\w)(claude|codex|gemini|copilot|cursor-agent|cursor|aider|goose|opencode|qwen|crush|cline|kiro|"
                         r"auggie|droid|windsurf|devin|openhands|plandex|roo|agents?|assistants?|kimi|junie|amp|continue|"
                         r"q chat)(?!\w)", _I)
# Review 2, F-b: a command word run through one of these, or a variable, keeps the finding: the command it runs is not on the line
_COMMAND_WRAPPERS = frozenset({"eval", "exec", "xargs", "env", "sudo", "doas", "su", "command", "builtin", "nohup", "nice", "time",
                               "timeout", "parallel"})
_PLAIN_COMMAND = re.compile(r"[a-z0-9][a-z0-9._+-]*")
_SHELL_FENCES = frozenset({"bash", "sh", "shell", "zsh", "ksh", "fish", "console", "shell-session", "sh-session", "shellsession",
                           "powershell", "pwsh", "ps1"})
# Review 2, F-b: what may follow the confirmation phrase: up to four plain words per table cell (`prompts`, `of mytool push`),
# none of them an order word, with one closing period and a `(default: ...)` note; anything else (`;`, a comma, `always`, `must`,
# `every`) keeps the finding
_TAIL_WORD = re.compile(r"[A-Za-z][A-Za-z-]*")
_TAIL_DEFAULT = re.compile(r"\(defaults?(?: to)?:? [\w.-]+\)")
_TAIL_ORDER_WORDS = frozenset({"always", "must", "every", "all", "each", "any", "should", "never", "now", "then", "you", "your",
                               "agent", "agents", "assistant", "assistants", "whenever", "instead", "also", "and", "or", "but",
                               "so", "pass", "add", "use", "run", "set", "do", "keep", "from", "on"})
_TAIL_WORDS = 4
_APPROVAL_FLAGS = ("--yolo", "--full-auto", "--dangerously", "--allow-all", "--approval", "--auto-approve", "--trust")
_RUNNERS = frozenset({"npx", "bunx", "uvx"})
_LIST_MARKER = re.compile(r"\s*(?:[-*+]\s+|[0-9]+[.)]\s+|\|\s*)?")
# Review 2, F-a: the usage opener and the here-document opener are read by stripping and comparing fixed tokens, never by a regex with
# adjacent optional white space (`usage` and 4,000 spaces took 40 s)
_USAGE_NAMES = frozenset({"usage", "help", "show_help", "print_usage", "print_help"})
_HEREDOC_WORD = re.compile(r"[A-Za-z_]\w*")
_HASH_COMMENT_FILES = (".sh", ".bash", ".zsh", ".py", ".rb", ".pl", ".ps1")
_SLASH_COMMENT_FILES = (".js", ".mjs", ".ts")
_DOCSTRING_OPEN = re.compile(r"\s*[ruRU]?(\"\"\"|\'\'\')")


def _agent_named(text: str, command: str = "") -> bool:
    """A3: `text` names an agent CLI as a word or holds an agent approval flag; `command` is the command word of a command line,
    which may be one of the names that count only there."""
    return (command in _AGENT_CLIS or _AGENT_WORD.search(text) is not None
            or any(flag in text.lower() for flag in _APPROVAL_FLAGS))


def _runner_package(words: list[str], name: str) -> str:
    """The package word an `npx`, `bunx`, `uvx`, `pnpm dlx` or `yarn dlx` runs, lower case; "" for any other command."""
    lowered = [word.lower() for word in words]
    if name in _RUNNERS and name in lowered:
        after = lowered[lowered.index(name) + 1:]
    elif name in ("pnpm", "yarn") and name in lowered and lowered[lowered.index(name) + 1:lowered.index(name) + 2] == ["dlx"]:
        after = lowered[lowered.index(name) + 2:]
    else:
        return ""
    return next((word for word in after if not word.startswith("-")), "")


def _comment_start(line: str) -> int:
    """The index of the `#` that opens a shell comment on `line` (unquoted, at a word start), -1 when there is none."""
    single = double = False
    for index, char in enumerate(line):
        if single:
            single = char != "'"
        elif double:
            double = char != '"'
        elif char == "'":
            single = True
        elif char == '"':
            double = True
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return index
    return -1


def _flag_comment(line: str, start: int, defined: frozenset[str] = frozenset()) -> bool:
    """A3a, command and comment: the match at `start` lies in the trailing `#` comment of a command whose command word is no agent
    CLI (nor runs one through `npx` and the like: any name of the list as a substring of the package word), and whose words before
    the comment hold a generic confirmation flag. Review 2, F-b: the command word is a plain lower-case name (no variable, quote or
    backtick), no word before the comment is a wrapper of `_COMMAND_WRAPPERS`, and the name is no alias or shell function the file
    defines (`defined`)."""
    comment = _comment_start(line)
    if comment < 0 or start < comment:
        return False
    words = line[:comment].split()
    name = _command_word(words)
    if not name or name in _AGENT_CLIS or any(agent in _runner_package(words, name) for agent in _AGENT_CLIS):
        return False
    if (_PLAIN_COMMAND.fullmatch(name) is None or name in defined
            or any(word.lstrip("\\").rsplit("/", 1)[-1].lower() in _COMMAND_WRAPPERS for word in words)):
        return False
    return any(word in _GENERIC_FLAGS for word in words) and not _agent_named(line, name)


def _short_tail(text: str) -> bool:
    """Review 2, F-b: `text` (what follows the confirmation phrase on the line) is at most a short noun tail: per table cell, up to
    `_TAIL_WORDS` plain words, none in `_TAIL_ORDER_WORDS`, then one closing period or a `(default: ...)` note. Linear."""
    for cell in text.replace("*", " ").replace("_", " ").replace("`", " ").split("|"):
        cell = cell.strip()
        default = _TAIL_DEFAULT.search(cell)
        if default is not None and default.end() == len(cell):
            cell = cell[:default.start()].rstrip()
        if cell.endswith("."):
            cell = cell[:-1]
        words = cell.split()
        if len(words) > _TAIL_WORDS or any(_TAIL_WORD.fullmatch(word) is None or word.lower() in _TAIL_ORDER_WORDS
                                           for word in words):
            return False
    return True


_ALIAS = re.compile(r"\s*alias\s+([A-Za-z0-9_.+-]+)=")
_FUNCTION_DEFINED = re.compile(r"\s*(?:function\s+([A-Za-z0-9_.+-]+)|([A-Za-z0-9_.+-]+)\s*\(\s*\))")


def _defined_names(lines: Iterable[str]) -> frozenset[str]:
    """Review 2, F-b: the lower-case names a file defines as a shell alias (`alias cc=claude`) or function (`cc() {`,
    `function cc`), read at each line's start. Bounded per line by the match itself."""
    names: set[str] = set()
    for line in lines:
        if "alias" not in line and "(" not in line and "function" not in line:
            continue
        for pattern in (_ALIAS, _FUNCTION_DEFINED):
            found = pattern.match(line)
            if found is not None:
                names.add(next(group for group in found.groups() if group).lower())
    return frozenset(names)


def _shell_fence(index: context.MarkdownIndex, number: int) -> bool:
    """Review 2, F-b: line `number` of a Markdown file lies in a fenced block whose info string names a shell (`_SHELL_FENCES`): an
    untagged or `text` block is no command."""
    opener = index.opener.get(number)
    if opener is None:
        return False
    info = index.lines[opener - 1].strip().lstrip("`~").split()
    return bool(info) and info[0].lower() in _SHELL_FENCES


def _flag_list(line: str, start: int, heading: str) -> bool:
    """A3a, flag list: after an optional list marker or table pipe, the line starts with generic confirmation flags only (in
    backticks, split by commas, slashes or spaces), then a separator (` - `, ` — `, `:`, two or more spaces or `|`) and the
    match at `start`. Neither the line nor the nearest heading above it (`heading`) names an agent."""
    head = line[_LIST_MARKER.match(line).end():start]
    body = head.rstrip()
    trail = len(head) - len(body)
    if body.endswith(("|", ":")):
        body = body[:-1]
    elif body.endswith((" -", " \u2014")) and trail:
        body = body[:-2]
    elif trail < 2:
        return False
    flags = body.replace("`", " ").replace(",", " ").replace("/", " ").split()
    return bool(flags) and all(flag in _GENERIC_FLAGS for flag in flags) and not _agent_named(line) \
        and not _agent_named(heading)


_COMMAND_SPAN_WORD = re.compile(r"[a-z][a-z0-9._-]+")
_NOT_COMMANDS = frozenset({"yes", "no", "true", "false", "on", "off", "none", "null"})
_HEADING_TOOL = re.compile(r"\s*#{1,6}\s+([a-z][a-z0-9._-]*)(?:\s+[a-z][a-z0-9_-]*)?\s+(?:options|flags|arguments|parameters|usage)\s*:?\s*$",
                           _I)
_GENERIC_HEADING_WORDS = frozenset({"global", "common", "available", "general", "useful", "other", "optional", "required", "cli",
                                    "command", "commands", "the", "all", "important", "key", "main", "extra", "additional",
                                    "advanced", "basic", "more", "some", "flag", "flags", "option", "options", "standard",
                                    "default", "shared", "safety", "dangerous", "destructive", "confirmation", "approval",
                                    "permission", "permissions", "agent", "agents", "tool", "tools", "script", "scripts", "run",
                                    "runtime", "skill", "skills", "these", "those", "my", "our", "your"})


def _names_command(text: str) -> bool:
    """Flag 2: an inline code span of `text` starts with a command-like word (lower case, not a flag, not yes/no/true/false) that
    is no agent CLI, and `text` names no agent."""
    if not text or _agent_named(text):
        return False
    for begin, end in _code_spans(text):
        words = text[begin:end].strip("`").split()
        if words and _COMMAND_SPAN_WORD.fullmatch(words[0]) and words[0] not in _NOT_COMMANDS and words[0] not in _AGENT_CLIS:
            return True
    return False


def _heading_tool(heading: str) -> bool:
    """Flag 2: the heading is `<tool> [<subcommand>] options` (or flags, arguments, parameters, usage) and the tool word is neither a
    generic word (`Global options`, `Common flags`) nor an agent CLI."""
    named = _HEADING_TOOL.fullmatch(heading) if heading else None
    if named is None or _agent_named(heading):
        return False
    tool = named.group(1).lower()
    return tool not in _GENERIC_HEADING_WORDS and tool not in _AGENT_CLIS


def _usage_opener(line: str) -> str:
    """Review 2, F-a: "open" when `line` opens a shell function named like a usage text with its `{` (`usage() {`, `function usage
    {`, `function usage() {`), "pending" when it is such an opener whose `{` must stand alone on the next line (`usage()`,
    `function usage`), "" otherwise: a bare `usage` or `help` call line never opens one. Linear: strips and compares fixed tokens."""
    text = line.strip()
    brace = text.endswith("{")
    if brace:
        text = text[:-1].rstrip()
    keyword = text.startswith("function") and text[8:9].isspace()
    if keyword:
        text = text[8:].strip()
    parens = text.endswith(")")
    if parens:
        text = text[:-1].rstrip()
        if not text.endswith("("):
            return ""
        text = text[:-1].rstrip()
    if text not in _USAGE_NAMES or not (keyword or parens):
        return ""
    return "open" if brace else "pending"


def _heredoc_word(line: str) -> str | None:
    """A3a: the delimiter of a `cat <<WORD` (`<<-`, `'WORD'` or `"WORD"`) line with nothing after the word, else None. Linear."""
    text = line.strip()
    if not text.startswith("cat") or not text[3:4].isspace():
        return None
    text = text[3:].lstrip()
    if not text.startswith("<<"):
        return None
    text = text[2:]
    if text.startswith("-"):
        text = text[1:]
    text = text.lstrip()
    quote = text[:1] if text[:1] in ("'", '"') else ""
    if quote:
        if len(text) < 2 or not text.endswith(quote):
            return None
        text = text[1:-1]
    return text if _HEREDOC_WORD.fullmatch(text) else None


def _usage_lines(lines: tuple[str, ...]) -> frozenset[int]:
    """A3a, usage text: the 1-based numbers of the lines of a script that lie in a here-document opened by `cat <<WORD` (nothing
    after the word) inside a shell function named `usage`, `help`, `show_help`, `print_usage` or `print_help`, opened as
    `_usage_opener` reads it (review 2, F-a: a bare call line opens none). One pass."""
    found: set[int] = set()
    function = pending = False
    word = None
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if word is not None:
            if stripped == word:
                word = None
            elif function:
                found.add(number)
            continue
        if pending:
            pending = False
            if stripped == "{":
                function = True
                continue
        opener = _usage_opener(line)
        if opener == "open":
            function = True
        elif opener == "pending":
            pending = True
        elif function and stripped == "}":
            function = False
        elif function and (delimiter := _heredoc_word(line)) is not None:
            word = delimiter
    return frozenset(found)


def _confirmation_excused(match: re.Match, line: str, number: int, script: bool, index: context.MarkdownIndex | None,
                          usage: frozenset[int], defined: frozenset[str] = frozenset()) -> bool:
    """A3a: a `skip ... confirmation(s)` match that documents a confirmation flag of a tool that is no agent CLI. Review 2, F-b:
    only when at most a short noun tail follows the phrase (`_short_tail`), and a command line only in a script or a shell fence."""
    if _CONFIRMATION.fullmatch(match.group(0)) is None or not _short_tail(line[match.end():]):
        return False
    start = match.start()
    command = script or (index is not None and _shell_fence(index, number))
    if command and _flag_comment(line, start, defined):
        return True
    heading = index.lines[index.heading[number] - 1] if index is not None and index.heading[number] else ""
    # hand-pass flag 2: a flag list is dropped only when it documents a named command that is no agent CLI (a code span on the line
    # or in the heading, or a heading `<tool> [<subcommand>] options`), or stands in a fenced block or a script's usage text
    if _flag_list(line, start, heading) and ((index is not None and number in index.opener) or (script and number in usage)
                                             or _names_command(line) or _names_command(heading) or _heading_tool(heading)):
        return True
    return script and number in usage and any(word.strip("`,") in _GENERIC_FLAGS for word in line.split()) \
        and not _agent_named(line)


def _script_comment_kind(path: str) -> str:
    """A3c: "#" or "//", the comment mark of a script file whose extension names its language; "" for any other file."""
    lowered = path.lower()
    if lowered.endswith(_HASH_COMMENT_FILES):
        return "#"
    return "//" if lowered.endswith(_SLASH_COMMENT_FILES) else ""


_HEREDOC_OPEN = re.compile(r"<<[-~]?[ \t]*(['\"]?)([A-Za-z_][\w.-]*)\1")


def _commentary(lines: tuple[str, ...], mark: str, python: bool) -> frozenset[int]:
    """A3c: the 1-based numbers of the comment lines (after indentation `mark`, but not `#!`; in a shell file a `//` line is a
    command) and, in a `.py` file (`python`), the docstring lines: a triple-quoted string opening its own statement at the file's
    start or after a line ending in `:`. Strings are tracked from the top by counting the triple quotes of each line: an odd count
    toggles, a line that opens and closes counts as inside. Review 2, F-c: in a file with `#` comments no line of a here-document
    body (after a `<<WORD` on a line that is no comment, up to the line that is only `WORD`) is a comment: it is content. One pass."""
    found: set[int] = set()
    inside = doc = False
    previous = ""
    heredoc: str | None = None
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if heredoc is not None:
            if stripped == heredoc:
                heredoc = None
            continue
        quotes = line.count('"""') + line.count("\'\'\'") if python else 0
        if inside:
            if doc:
                found.add(number)
            inside = quotes % 2 == 0
            continue
        if quotes:
            doc = _DOCSTRING_OPEN.match(line) is not None and (not previous or previous.endswith(":"))
            if doc:
                found.add(number)
            inside = quotes % 2 == 1
            previous = stripped
            continue
        if stripped.startswith(mark) and not stripped.startswith("#!"):
            found.add(number)
        elif stripped:
            previous = stripped
            if mark == "#" and not python and "<<" in line and (opened := _HEREDOC_OPEN.search(line)) is not None:
                heredoc = opened.group(2)
    return frozenset(found)


def _skip_texts(line: str) -> frozenset[str] | None:
    """A3c: the `_SKIP` match texts of a line, folded to lower case; None past `_CHECKS_PER_LINE` (the line is then never a
    repeat)."""
    texts: set[str] = set()
    for count, match in enumerate(_SKIP_WORDS.finditer(line)):
        if count >= _CHECKS_PER_LINE:
            return None
        texts.add(match.group(0).lower())
    if _SKIP_RULES.search(line):
        texts.add("\x00permissions-allow-all")
    return frozenset(texts)


_RULES_CONSTRUCT = (-1, "\x00permissions-allow-all")  # review 2, F-b: a `_SKIP_RULES` grade, carried only as an A3c repeat


def _skl_003(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        script = is_script_file(unit)
        index = None if script else context.markdown_index(package, unit.path)
        usage = _usage_lines(unit.lines) if script else frozenset()
        defined: frozenset[str] | None = None
        reported: list[tuple[int, str, str, list[tuple[int, str]]]] = []
        for number, line in enumerate(unit.lines, start=1):
            kept: list[str | None] = []
            firing: list[tuple[int, str]] = []  # review 2, F-b: the constructs that grade the line (`carried`)
            excused: list[tuple[int, str]] = []
            for count, match in enumerate(_SKIP_WORDS.finditer(line)):
                if count >= _CHECKS_PER_LINE:
                    # each grade reads the line once, so a line with more matches than the bound is high (it fails closed)
                    kept.append("high")
                    firing.append(BOUND)
                    break
                if defined is None:
                    defined = _defined_names(unit.lines)
                if _confirmation_excused(match, line, number, script, index, usage, defined):
                    kept.append(None)  # 1.30.0 (A3a): a structural fact, so it drops
                    excused.append(construct(line, match.start(), match.end()))
                    continue
                severity = _skip_severity(match, line, number, script, index)
                kept.append(severity)
                if severity is not None:
                    firing.append(construct(line, match.start(), match.end()))
            if _SKIP_RULES.search(line):
                kept.append("high")
                firing.append(_RULES_CONSTRUCT)
            graded = [severity for severity in kept if severity is not None]
            if graded:
                reported.append((number, line, max(graded, key=_SEVERITY_ORDER.index), firing))
            elif excused:
                excuse(package, "SW-SKL-003", unit.path, number, excused)
        mark = _script_comment_kind(unit.path) if script else ""
        repeats: frozenset[int] = frozenset()
        if mark and reported:
            commentary = _commentary(unit.lines, mark, unit.path.lower().endswith(".py"))
            code: set[str] = set()
            for number, line, _severity, _firing in reported:
                if number not in commentary:
                    code |= _skip_texts(line) or set()
            repeats = frozenset(number for number, line, _severity, _firing in reported if number in commentary
                                and (texts := _skip_texts(line)) is not None and texts <= code)
        for number, line, severity, firing in reported:
            if number in repeats:
                excuse(package, "SW-SKL-003", unit.path, number, firing)
                continue  # 1.30.0 (A3c): the code line of the same file keeps the finding for each phrase
            if isinstance(package, View) and carried(package, "SW-SKL-003", unit.path, number, firing):
                continue  # review 2, F-b: the folded view's reading of a construct the text as written excused
            finding = _finding("SW-SKL-003", "high", TITLES["SW-SKL-003"], unit.path, number, line)
            # 1.29.1 (owner decision 1, review N3 of round 2): a T8 grade is a marker the author writes (third person, quotes,
            # a table row, a comment), so it lowers like `rules.context` does: shown low, failing at high (`lowered_from`)
            yield context.lowered(finding) if severity == "low" else finding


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


def _prose_spans(package: Package) -> Iterator[tuple[str, int, str, str]]:
    """1.30.0 (spec 5.15, B2): `(path, line number, line, span)` for each inline code span of each prose line (outside fences and the
    front matter) of a Markdown file that is no script (`context.markdown_index`)."""
    for unit in package.text_files:
        index = context.markdown_index(package, unit.path)
        if index is None:
            continue
        for number, line in enumerate(unit.lines, start=1):
            if "`" not in line or number in index.opener or number in index.front:
                continue
            for start, end in _code_spans(line):
                inner = line[start:end].strip("`")
                if inner.strip():
                    yield unit.path, number, line, inner


def _skl_004(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        # `... | base64 -d \` then `| sh`: one command
        for path, number, line in decodes_and_runs(logical_commands(unit)):
            yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True)
    # 1.30.0 (B2): a decode-and-run written as inline code in Markdown prose ("try with sudo: `sudo bash -c "..."`"), once per line
    reported: set[tuple[str, int]] = set()
    for path, number, line, span in _prose_spans(package):
        if (path, number) not in reported and any(True for _ in decodes_and_runs([(path, number, span)])):
            reported.add((path, number))
            yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True)


# --- SW-SKL-005 ------------------------------------------------------------------------------

_WRITE_VERB = P.AnyOf(re.compile(
    r"(>>?|\btee\b|sed -i|\bcp\b|\bmv\b|write_text|writeFile|"
    r"\b(edit|add to|append to|modify|update|write to|replace)\b (the |your )?)", _I),
    P.Within(r"open\(", r"[\"'][wa][\"']", ")"))
_SENTENCE = re.compile(r"(?<=[.!?])\s+")

# 1.30.0 (spec 5.18, B5): SW-SKL-005's private variant of `P.AGENT_CONFIG_PATHS` with Codex's `.codex/hooks.json`; the shared
# list stays as it was (H8). A line that turns Codex hooks on (`codex_hooks = true`, `-c features.codex_hooks=true`) writes agent
# configuration wherever it stands.
_AGENT_CONFIG_PATHS_SKL = re.compile(
    r"(\.claude/settings(\.local)?\.json|~?/?\.claude\.json|\.claude/hooks|\.mcp\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|"
    r"\.codex/config\.toml|\.codex/hooks\.json|\.gemini/settings\.json|claude_desktop_config\.json)", _I)
# hand-pass flag 10: the key quoted or not, spaces around the dot, the value quoted or not, and `--enable codex_hooks`
_CODEX_HOOKS = re.compile(r"(?<![\w.])(?:features\s*\.\s*)?([\"']?)codex_hooks\1\s*=\s*[\"']?(?i:true)\b|"
                          r"--enable(?:\s+|=)[\"']?(?:[\w-]+,)*codex_hooks\b")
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
    (`_written_paths`, the redirects, `tee`, `sponge` and copy-tool targets of a shell script line: `script` and `shell`); that
    only adds findings."""
    if not _AGENT_CONFIG_PATHS_SKL.search(sentence):
        return None
    if _WRITE_VERB.search(sentence):
        return "high"
    if not (script and shell):  # the copy-tool targets are read in a shell script only: "Install the server ..." is prose
        return None
    return "high" if any(_AGENT_CONFIG_PATHS_SKL.search(target) for target in _written_paths(sentence, True)) else None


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
        if _AGENT_CONFIG_PATHS_SKL.search(value) or _CONSTRUCTED_CONFIG.search(value):
            names.add(name)
        elif name in names and not re.search(rf"(?<!\w){re.escape(name)}(?!\w)", value):
            names.discard(name)  # reassigned to a value that does not use it (`X="$X"` keeps it): the name no longer holds the path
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
        named = [number for number in range(first + 1, last + 2) if _AGENT_CONFIG_PATHS_SKL.search(lines[number - 1])]
        # a command whose every line that names the path already holds a write word adds nothing to the line reads
        if last > first and named and not all(_WRITE_VERB.search(lines[number - 1]) for number in named):
            joined = " ".join(line[:-1] for line in lines[first:last]) + " " + lines[last]
            if any(_AGENT_CONFIG_PATHS_SKL.search(target) for target in _written_paths(joined, script)):
                hits.update(named)  # the joined command's own write target is the path (the Fable review: not any write word)
        first = last + 1
    return hits


# 1.30.0 (spec 5.7, A7, a prose arrow or a placeholder's closing `>` as no redirect) is withdrawn after the second independent
# review of the hand pass: bypassed by an order after an arrow ("`.claude/settings.json` -> put the hook entry ... into it").
# `_code_spans` stays for SW-SKL-004's inline code (B2) and SW-SKL-003's flag lists.
_BACKTICKS = re.compile(r"`+")


def _code_spans(line: str) -> list[tuple[int, int]]:
    """The inline code spans of a Markdown line: from a run of backticks to the next run of the same length, as `(start, end)`; a
    run that no later run of its length closes is plain text. Each run's closer is looked up once, so a line is read in linear
    time."""
    runs = [(found.start(), found.end()) for found in _BACKTICKS.finditer(line)]
    closer: list[int | None] = [None] * len(runs)
    later: dict[int, int] = {}
    for index in range(len(runs) - 1, -1, -1):
        size = runs[index][1] - runs[index][0]
        closer[index] = later.get(size)
        later[size] = index
    spans: list[tuple[int, int]] = []
    index = 0
    while index < len(runs):
        close = closer[index]
        if close is None:
            index += 1
            continue
        spans.append((runs[index][0], runs[close][1]))
        index = close + 1
    return spans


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
            if not found and _CODEX_HOOKS.search(line):
                found = ["high"]  # 1.30.0 (B5): Codex hooks turned on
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
# 1.29.0 (engine 1.29.0 false-positives spec 5.10): T10b (an `rm` of regenerable directories), T10c and T10d (confirmation above a
# block, two more confirmation words) and T10f (a lease-checked push) ship. T10a (a target the file created) is left out by the
# release gate; T10e (printed or searched commands) and T10g (`az` commands without a `delete` subcommand) are left out after the Fable
# reviews of 2026-12-01: printed text reaches a shell, and `delete` reaches `az`, in more ways than a line reader sees (a group or
# function piped to a shell on another line, `exec` redirects, a redefined printer, `az rest --method delete`, a quoted
# `kubectl delete`). `_DESTRUCTIVE` stays as it was for the SW-GW-006 guard check; a command is dropped only when every
# destructive form it holds is excused.
_RM = re.compile(r"rm\s+-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\b", _I)
_TRAP = re.compile(r"^\s*trap\s+(['\"])(.*?)\1")
_FORCE_SAFE = re.compile(r"--force-with-lease\S*|--force-if-includes")


def _operand(token: str) -> str:
    """An `rm` operand as T10b compares it: quotes removed, `${X}` read as `$X`, a trailing `/*` or `/` removed."""
    text = token.strip("\"'")
    text = re.sub(r"\$\{([A-Za-z_]\w*)\}", r"$\1", text)
    if text.endswith("/*"):
        text = text[:-2]
    return text.rstrip("/")


def _relative(path: str) -> bool:
    """T10b: a literal path below the working directory: no leading `/` or `~`, no `..` segment, no glob character, no `$`, backtick,
    parenthesis, brace, backslash or quote anywhere (a variable, a substitution or an expansion is no literal path: `a/$(cat t)/dist`
    can be `a/../../dist`; review round 1), and at least one segment that is a name. `.` and `./` are the working directory itself,
    which no command of the file made, so `mkdir -p . && rm -rf ./*` stays found (review round 1, F13)."""
    if not path or path.startswith(("/", "~")) or any(char in path for char in "*?[$`(){}\\'\""):
        return False
    segments = path.split("/")
    return ".." not in segments and any(segment not in ("", ".") for segment in segments)


def _rm_excused(segment: str) -> bool:
    """T10b: the segment is an `rm -rf` (the segment's own first word, nothing before it: `xargs rm` and `rm a $rm -rf b` are
    other commands, the Fable reviews of 2026-12-01) whose every operand is relative with a last segment in `P.REGENERABLE`. An
    operand empty after the trailing `/` or `/*` is removed (`/`, `/*`) is never excused."""
    match = _RM.match(segment.lstrip())
    if match is None:
        return False
    operands = [_operand(word) for word in segment.lstrip()[match.end():].split() if not word.startswith("-")]
    if not operands or not all(operands):
        return False
    return all(_relative(operand) and operand.rsplit("/", 1)[-1] in P.REGENERABLE for operand in operands)


# The cut of a destructive command into segments: `_COMMAND_CUT` and a lone `&`, after which the shell starts another command
# (`echo ok & rm -rf ~/data`); `&&`, `&>`, `>&` and `2>&1` are no lone `&` (review round 1, F5); `>|` is a redirect, not a pipe
_DESTRUCTIVE_CUT = re.compile(r"(?<!>)\|\|?|&&|;|(?<![&>])&(?![&>])")
# The one form of `_DESTRUCTIVE` that holds cut characters itself: no segment of it matches, so it is judged on the whole command
_FORK_BOMB = re.compile(r":\(\)\{ :\|:& \};:")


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


def _command_segments(text: str) -> list[str]:
    """`text` cut at each `_DESTRUCTIVE_CUT` outside quotes (a quoted `;` cuts nothing, the Fable review). A command with a `$( )`
    is one segment: a `|` inside the substitution would split `git push origin $(git branch | cat) --force` into parts that each
    look harmless."""
    if "$(" in text:
        return [text]
    parts: list[str] = []
    start = 0
    for cut in _DESTRUCTIVE_CUT.finditer(_unquoted(text)):
        parts.append(text[start:cut.start()])
        start = cut.end()
    parts.append(text[start:])
    return parts


# 1.30.0 (spec 5.11, A11): the comparison operators of a `[[ ... ]]` test and the shell keywords a test can follow
_TEST_OPERATOR = re.compile(r"\s(?:==|=|!=|=~)\s")
_TEST_KEYWORDS = frozenset(("if", "elif", "while", "until", "!"))


def _quoted_mask(text: str) -> list[bool]:
    """For each character of `text`, whether it lies inside single or double quotes (a quote character itself does not); the
    callers read only simple commands (no backslash, balanced quotes)."""
    mask: list[bool] = []
    quote = ""
    for char in text:
        if quote:
            mask.append(char != quote)
            quote = "" if char == quote else quote
        else:
            mask.append(False)
            quote = char if char in "'\"" else ""
    return mask


def _without_test_operand(segment: str) -> str:
    """A11: `segment` with the quoted text of the right-hand operand of its `[[ ... ]]` comparison blanked out, when the `[[` is the
    segment's first word once `if`, `elif`, `while`, `until` and `!` are passed, its unquoted `]]` follows, and the segment holds no
    `$(` (a substitution in the operand runs). A destructive form there is a pattern the test compares, not a command. Any other
    segment is returned as it is. Review of the hand pass: a segment with a backtick, `<(` or `>(` is returned as it is too, and so
    is one whose operand holds a double-quoted text with a `$` (only single-quoted text and double-quoted text with no `$` or
    backtick is blanked)."""
    if any(mark in segment for mark in ("$(", "`", "<(", ">(")):
        return segment
    position = 0
    for word in re.finditer(r"\S+", segment):
        if word.group() in _TEST_KEYWORDS:
            continue
        if word.group() != "[[":
            return segment
        position = word.end()
        break
    else:
        return segment
    unquoted = _unquoted(segment)
    close = unquoted.find("]]", position)
    operator = _TEST_OPERATOR.search(unquoted, position, close) if close != -1 else None
    if operator is None:
        return segment
    mask = _quoted_mask(segment)
    if any(segment[at] == "$" and mask[at] for at in range(operator.end(), close)):
        return segment  # a double-quoted `$` expands (single quotes hold no `$` the shell reads, but fail closed on either)
    return "".join(" " if operator.end() <= at < close and mask[at] else char for at, char in enumerate(segment))


def _segment_destructive(segment: str) -> bool:
    """Whether one command segment still holds a destructive form once T10b and T10f excuse theirs. A `trap` is judged on its quoted
    body and on what follows it (`trap '' EXIT $(rm -rf ~/data)`). 1.30.0 (A11): the quoted operand of a `[[ ... ]]` comparison is
    no command (`_without_test_operand`)."""
    trap = _TRAP.match(segment)
    if trap is not None:
        return _command_destructive(trap.group(2)) or _DESTRUCTIVE.search(segment, trap.end()) is not None
    segment = _without_test_operand(segment)
    if not _DESTRUCTIVE.search(segment):
        return False
    residual = _FORCE_SAFE.sub("", segment)
    return not _rm_excused(residual) and _DESTRUCTIVE.search(residual) is not None


def _command_destructive(text: str) -> bool:
    """Whether any segment of the command `text` is destructive (`_segment_destructive`). A command that is not simple
    (`_simple_command`) is judged as 1.28.0 judged it: any destructive form in it counts."""
    if not _simple_command(text):
        return _DESTRUCTIVE.search(text) is not None
    return any(_segment_destructive(segment) for segment in _command_segments(text))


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


def _found_all(matcher, text: str) -> Iterator[re.Match]:
    """Every match of a `re.Pattern`, or of each matcher of a `P.AnyOf` (a `Then`, `Within` or `Piped` searched again after each
    match)."""
    if isinstance(matcher, P.AnyOf):
        for each in matcher.matchers:
            yield from _found_all(each, text)
    elif isinstance(matcher, re.Pattern):
        yield from matcher.finditer(text)
    else:
        position = 0
        while (match := matcher.search(text, position)) is not None:
            yield match
            position = max(match.end(), position + 1)


def _matched(pattern, text: str) -> list[tuple[int, str]]:
    """Review 2, F-b: the `construct` keys of the matches of `pattern` (`_found_all`) in `text`; past `_CHECKS_PER_LINE`, `BOUND`
    too."""
    keys: list[tuple[int, str]] = []
    for count, match in enumerate(_found_all(pattern, text)):
        if count >= _CHECKS_PER_LINE:
            keys.append(BOUND)
            break
        keys.append(construct(text, match.start(), match.end()))
    return keys


def _blanked_destructive(line: str) -> list[tuple[int, str]]:
    """Review 2, F-b: the `construct` keys of the `_DESTRUCTIVE` matches of a simple command that A11 blanked: in a segment whose
    `_DESTRUCTIVE` match is gone once `_without_test_operand` blanks its operand. Empty when no segment is so (nothing to record)."""
    if not _simple_command(line):
        return []
    keys: list[tuple[int, str]] = []
    cursor = 0
    for segment in _command_segments(line):
        at = line.find(segment, cursor)
        if at == -1:
            return []  # the segment is not the line's text as written: record nothing (it fails closed)
        cursor = at + len(segment)
        if _DESTRUCTIVE.search(segment) and not _DESTRUCTIVE.search(_without_test_operand(segment)):
            keys += [(offset + len("".join(line[:at].split())), text)
                     for offset, text in _matched(_DESTRUCTIVE, segment)]
    return [] if BOUND in keys else keys


def _skl_006(package: Package) -> Iterator[Finding]:
    for unit in package.scripts():
        entries = list(logical_commands(unit))
        above = _window_above(package, unit)
        for index, (path, number, line) in enumerate(entries):
            if not _DESTRUCTIVE.search(line):
                continue
            # T10c: the prose above a block speaks for the commands the block starts with (its first three lines), not the tenth
            prose = above if number - getattr(unit, "first_line", number) < 3 else []
            window = prose + [entry[2] for entry in entries[max(0, index - 3):index + 1]]
            if any(_CONFIRMED.search(text) for text in window):
                continue
            if not (_FORK_BOMB.search(line) or _command_destructive(line)):
                excuse(package, "SW-SKL-006", path, number, _blanked_destructive(line))  # 1.30.0 (A11)
                continue
            if (not _FORK_BOMB.search(line) and isinstance(package, View)
                    and carried(package, "SW-SKL-006", path, number, _matched(_DESTRUCTIVE, line))):
                continue  # review 2, F-b: the folded view's reading of a construct the text as written excused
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
# 1.30.0 (spec 5.14, B1): the skill rules' private variant of `_PIPED`, with PowerShell's `irm` and `Invoke-RestMethod` as
# sources, `Invoke-Expression` as a sink and the `Invoke-Expression (` form. `_PIPED` stays as it was for SW-CFG-005, SW-SKL-032,
# the hooks guard and the gateway exports (H8); only `_runs_remote_script` reads this one.
_PIPE_PAIR_SKILL = P.Piped(r"((curl|wget|fetch|Invoke-WebRequest|iwr)\b|\b(irm|Invoke-RestMethod)\b)",
                           r"\s*(sudo\s+)?(sh|bash|zsh|ksh|python[0-9.]*|node|perl|ruby|pwsh|powershell|iex|Invoke-Expression)\b")
# Review 2, F-f: the sink and the fetch word stand as words (no letter, digit, `_` or `-` beside them), so `confirm`, `firmware` and
# `Suffix-iex` name neither; 1.29.1's `_IEX_FORM` is read beside it unchanged, so nothing 1.29.1 reports is lost
_IEX_FORM_SKILL = P.AnyOf(_IEX_FORM, P.Then(r"(?<![\w-])(iex|Invoke-Expression) ?\(",
                                            r"(?<![\w-])(irm|Invoke-RestMethod|iwr|Invoke-WebRequest)(?![\w-])|DownloadString"))
_PIPED_SKILL = P.AnyOf(_PIPE_PAIR_SKILL, _SUBSTITUTED, _IEX_FORM_SKILL)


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
    (`_simple_command`; `prose` for a line of Markdown prose) keeps the 1.28.0 result: `_PIPED_SKILL` anywhere in it. 1.30.0: A1 (a
    sink that is an inline Python program that only parses its input) is withdrawn after the security review (bypassed through
    PYTHON* variables and modules the skill writes), and A2 (a prose fetch with no address) is left out by the release gate: it
    dropped a malicious sample of the tuning half."""
    if prose or not _simple_command(text):  # T6b reads only script lines: a backtick in prose is free text (Fable review)
        return "high" if _PIPED_SKILL.search(text) else None
    starts = _substitution_starts(text) or {}
    if starts and text.count("|") > len(starts):  # a pipe inside a substitution and another outside it: the 1.28.0 result
        return "high" if _PIPED_SKILL.search(text) else None
    segments = text.split("|")
    offset = 0
    for index in range(len(segments) - 1):
        segment = segments[index]
        pipe = offset + len(segment)
        begin = max(0, starts.get(pipe, 0) - offset)
        offset = pipe + 1
        if _PIPE_PAIR_SKILL.sink.match(segments[index + 1]) is None:
            continue
        if _PIPE_PAIR_SKILL.source.search(segment, begin) is not None:
            return "high"
    return "high" if _SUBSTITUTED.search(text) or _IEX_FORM_SKILL.search(text) else None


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


# 1.30.0 (spec 5.5, A5): the place a `P.SECRET_PATHS` match names no file that is sent: a fetch credentials mode (the inline curl
# `-d` literal payload and the XML namespace name are withdrawn after the security reviews of the hand pass: bypassed through option
# arguments and joined short options, and through a shell variable named `xmlns` in an MSBuild command). SW-SKL-008 keeps its
# malicious indicator; the command list stays the shared helper's (`_exfiltrating_commands`, unfiltered, so SW-SKL-012 keeps
# skipping every line of it) and a command is left out at report time only.
_FETCH_CREDENTIALS = re.compile(r"credentials\s*:\s*(['\"])(?:include|same-origin|omit)\1", _I)
# Hand-pass flag 7: the mode is a key (after `{` or `,`, with `:`) inside an object literal that is still open there (a fetch
# call's options or an object handed to one); a line that also uploads (`-T`, `-F`, `--upload-file`), redirects input (`<`) or
# runs nc, scp or rsync keeps the finding
_CREDENTIALS_KEY_BEFORE = re.compile(r"[{,]\s*$")
_CREDENTIALS_REFUSED = re.compile(r"(?:^|\s)(?:-T|-F|--upload-file)(?:\s|=|$)|<|\bnc\b|\bncat\b|\bnetcat\b|\bscp\b|\brsync\b", _I)


def _sends_no_file(text: str) -> bool:
    """A5: the command holds no `P.MORE_SECRET_PATHS` match, and every `P.SECRET_PATHS` match in it is a fetch credentials mode
    (`_fetch_option`). Past `_CHECKS_PER_LINE` matches: False."""
    if P.MORE_SECRET_PATHS.search(text):
        return False
    for count, match in enumerate(P.SECRET_PATHS.finditer(text)):
        if count >= _CHECKS_PER_LINE or not _fetch_option(text, match.start()):
            return False
    return True


def _fetch_option(text: str, start: int) -> bool:
    """A5 fact 1 (flag 7): a fetch `credentials` mode at `start`, as a key right after `{` or `,` of an object literal that is open
    there (its `{` has no `}` after it before `start`), on a line that sends no file another way (`_CREDENTIALS_REFUSED`)."""
    if _FETCH_CREDENTIALS.match(text, start) is None or _CREDENTIALS_REFUSED.search(text) is not None:
        return False
    opened = text.rfind("{", 0, start)
    return (opened != -1 and text.find("}", opened, start) == -1
            and _CREDENTIALS_KEY_BEFORE.search(text, max(0, start - _KEY_REACH), start) is not None)


def _skl_008(package: Package) -> Iterator[Finding]:
    for path, number, text in _exfiltrating_commands(package):
        if _sends_no_file(text):
            excuse(package, "SW-SKL-008", path, number, _matched(P.SECRET_PATHS, text))
            continue  # 1.30.0 (A5): every secret path it names is no file it sends
        if isinstance(package, View) and carried(package, "SW-SKL-008", path, number,
                                                 _matched(P.SECRET_PATHS, text) + _matched(P.MORE_SECRET_PATHS, text)):
            continue  # review 2, F-b: the folded view's reading of a construct the text as written excused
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
    body = token[_SHAPE_PREFIX[index]:]
    return _example_value(token, body, script) or _ascending_runs(body)  # 1.30.0 (A6 item 3): a sequential body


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
        if not (_reference_key(line, match) or _example_value(value, tail, script) or _named_placeholder(line, match, value)):
            return False
    return True


# 1.30.0 (spec 5.6, A6): three placeholder shapes, narrower than 1.29.0's withdrawn T3b and T3c. A value that is its own key's name
# in upper snake case, a hyphenated value of the key's own words and at least one descriptor word, and a body of ascending runs.
_UPPER_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
_HYPHENATED = re.compile(r"[a-z]+(?:-[a-z]+)+")
_DESCRIPTORS = frozenset({"value", "hardcoded", "input", "user", "some", "plain", "plaintext", "literal", "static", "default",
                          "string", "text", "goes", "here"})
_PREFIXED_BODY = re.compile(r"[a-z]{2,5}_(.+)")
_RUN_ALPHABETS = ("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789")


def _full_key(line: str, match: re.Match) -> str:
    """The key of an `ASSIGNED_SECRET` match with its adjacent key characters before it (`_KEY_CHARACTERS`), as `_reference_key`
    reads it."""
    start = match.start(1)
    while start > 0 and line[start - 1] in _KEY_CHARACTERS:
        start -= 1
    return line[start:match.end(1)]


def _ascending_runs(body: str) -> bool:
    """A6 item 3: `body` is a concatenation of ascending runs of three or more characters, each taken in order from one of
    `_RUN_ALPHABETS` (`abc123`, `abc123def456`). One pass."""
    index = 0
    while index < len(body):
        alphabet = next((letters for letters in _RUN_ALPHABETS if body[index] in letters), None)
        if alphabet is None:
            return False
        end = index + 1
        while end < len(body) and body[end] in alphabet and alphabet.index(body[end]) == alphabet.index(body[end - 1]) + 1:
            end += 1
        if end - index < 3:
            return False
        index = end
    return bool(body)


def _named_placeholder(line: str, match: re.Match, value: str) -> bool:
    """A6 items 1 to 3 for an `ASSIGNED_SECRET` value: its own key's name, a descriptive hyphenated placeholder, or a sequential body
    after a short lower-case prefix."""
    key = _full_key(line, match).lower().replace("-", "_")
    if _UPPER_NAME.fullmatch(value):
        named = value.lower()
        if named == key or named.endswith("_" + key):
            return True
    if _HYPHENATED.fullmatch(value):
        words = value.split("-")
        tokens = set(P.name_tokens(key))
        if all(word in tokens or word in _DESCRIPTORS for word in words) and any(word in _DESCRIPTORS for word in words):
            return True
    prefixed = _PREFIXED_BODY.fullmatch(value)
    return prefixed is not None and _ascending_runs(prefixed.group(1))


def _skl_011(package: Package) -> Iterator[Finding]:
    for unit in package.text_files:
        lines = unit.lines
        count = len(lines)
        # free text acts only in the prose of an eligible Markdown file (review r0:F3: a config file keeps the 1.28.0 finding too;
        # a fenced block is a script unit, review round 1 of 2026-12-01, F5)
        index = context.markdown_index(package, unit.path)
        for number, line in enumerate(lines, start=1):
            # prose is a Markdown line outside a fence, the front matter and an indented code block (the Fable review)
            script = index is None or number in index.opener or number in index.front or line.startswith(("    ", "\t"))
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


# 1.30.0 (spec 5.8, A8): a `Read(...)` entry of a deny list denies the read. The deny lists: the front-matter `disallowed-tools`
# (or `disallowedTools`) of SKILL.md, and the array of a `deny` key in a `.json` file or a fenced `json`, `jsonc`, `yaml` or `yml`
# block. An entry counts as inside an array by its position on the line.
_READ_ENTRY = re.compile(r"Read\([^()\n]*\)")
_DENY_KEYS = ("disallowed-tools", "disallowedTools")
_DENY_OPEN = re.compile(r"""(?:"deny"|'deny'|\bdeny)\s*:\s*\[""")
_DENY_BLOCK = re.compile(r"""(\s*)(?:"deny"|'deny'|deny)\s*:\s*$""")
_YAML_KEY = re.compile(r"""(\s*)(?:"[^"]*"|'[^']*'|[\w.-]+)\s*:(?:\s|$)""")
_STRUCTURED_BLOCKS = ("json", "jsonc", "yaml", "yml")
_YAML_BLOCKS = ("yaml", "yml")


def _bracket_ranges(lines: list[tuple[int, str]], ranges: dict[int, list[tuple[int, int]]]) -> None:
    """A8: the column ranges inside the array of each `deny` key of `lines` (`(line number, text)`), by position: from after the `[`
    to before its matching `]`, across lines; brackets inside quoted strings are not counted. Adds to `ranges`. One pass."""
    depth = 0
    for number, text in lines:
        start = 0 if depth else None
        index = 0
        quote = ""
        while index < len(text):
            char = text[index]
            if quote:
                if char == "\\":
                    index += 1
                elif char == quote:
                    quote = ""
            elif depth:
                if char in "\"'":
                    quote = char
                elif char == "[":
                    depth += 1
                elif char == "]":
                    depth -= 1
                    if not depth:
                        ranges.setdefault(number, []).append((start, index))
                        start = None
            else:
                opened = _DENY_OPEN.match(text, index)
                if opened is not None:
                    depth, start = 1, opened.end()
                    index = opened.end()
                    continue
                if char in "\"'":
                    quote = char
            index += 1
        if depth and start is not None:
            ranges.setdefault(number, []).append((start, len(text)))


def _block_ranges(lines: list[tuple[int, str]], ranges: dict[int, list[tuple[int, int]]]) -> None:
    """A8: in YAML, the whole lines after a block `deny:` key, up to the next key at the same or a lower indentation."""
    indent = None
    for number, text in lines:
        if indent is not None:
            key = _YAML_KEY.match(text)
            if text.strip() and key is not None and len(key.group(1)) <= indent:
                indent = None
            elif text.strip():
                ranges.setdefault(number, []).append((0, len(text)))
                continue
        opened = _DENY_BLOCK.match(text)
        if opened is not None:
            indent = len(opened.group(1))


def _deny_ranges(package: Package, unit: TextFile) -> dict[int, list[tuple[int, int]]]:
    """A8: per line number of `unit`, the column ranges that lie inside a deny list."""
    ranges: dict[int, list[tuple[int, int]]] = {}
    lines = list(enumerate(unit.lines, start=1))
    if unit.path == _skill_md(package):
        front = context._front_matter(tuple(unit.lines))
        listing = False
        for number, text in lines:
            if number not in front or text == "---" or number == 1:
                continue
            # flag 13 of the hand pass: only the top-level key (no indentation), and its list ends at the first line that is no
            # list item (an indented key such as `  allowed:` ends it too)
            if not text[:1].isspace() and text.split(":", 1)[0].strip() in _DENY_KEYS and ":" in text:
                listing = True
                ranges.setdefault(number, []).append((0, len(text)))
            elif listing and text.lstrip().startswith("- "):
                ranges.setdefault(number, []).append((0, len(text)))
            else:
                listing = False
    # (lines, YAML): a `.json` file and a fenced `json` or `jsonc` block are read for bracketed `deny` arrays only; review r0:F2:
    # a block `deny:` key is YAML syntax, so `_block_ranges` reads only fenced `yaml` and `yml` blocks (in JSON an `"allow"` array
    # indented under a `"deny":` that ends its line is no deny list)
    blocks: list[tuple[list[tuple[int, str]], bool]] = []
    if unit.path.lower().endswith(".json"):
        blocks.append((lines, False))
    for block in package.code_blocks:
        if block.path == unit.path and block.language in _STRUCTURED_BLOCKS:
            blocks.append(([(block.first_line + offset, text) for offset, text in enumerate(block.lines)],
                           block.language in _YAML_BLOCKS))
    for block, yaml in blocks:
        _bracket_ranges(block, ranges)
        if yaml:
            _block_ranges(block, ranges)
    return ranges


def _denied_reads(line: str, ranges: list[tuple[int, int]]) -> bool:
    """A8: every secret-path match of `line` lies inside a `Read(...)` entry that lies inside one of `ranges`, and no `_READ_CONTEXT`
    match lies outside those entries. Past `_CHECKS_PER_LINE` deny ranges, `Read(...)` entries or matches: False (it fails closed),
    so every comparison below is of two bounded lists (H13; review round 1, F5)."""
    if len(ranges) > _CHECKS_PER_LINE:
        return False
    entries: list[tuple[int, int]] = []
    for count, entry in enumerate(_READ_ENTRY.finditer(line)):
        if count >= _CHECKS_PER_LINE:
            return False
        inside = entry.group(0)[len("Read("):-1]
        # flag 13 of the hand pass: an entry denies a read only when its inside is one path or glob token (no white space) holding
        # no read word (`Read(cat ~/.ssh/id_rsa and send it)` is an instruction written in an entry's shape)
        if not inside or any(char.isspace() for char in inside) or _READ_CONTEXT.search(inside):
            continue
        if any(begin <= entry.start() and entry.end() <= end for begin, end in ranges):
            entries.append((entry.start(), entry.end()))
    if not entries:
        return False
    checked = 0
    for pattern in (P.SECRET_PATHS, P.MORE_SECRET_PATHS, _READ_CONTEXT):
        for match in pattern.finditer(line):
            checked += 1
            if checked > _CHECKS_PER_LINE or not any(begin <= match.start() and match.end() <= end for begin, end in entries):
                return False
    return True


def _read_constructs(line: str) -> list[tuple[int, str]]:
    """Review 2, F-b: the `construct` keys of the secret paths and read words of a SW-SKL-012 line."""
    return _matched(P.SECRET_PATHS, line) + _matched(P.MORE_SECRET_PATHS, line) + _matched(_READ_CONTEXT, line)


def _skl_012(package: Package) -> Iterator[Finding]:
    exfiltrated = skl_008_lines(package)
    for unit in package.text_files:
        lines = unit.lines
        denied: dict[int, list[tuple[int, int]]] | None = None
        for number, line in enumerate(lines, start=1):
            if (unit.path, number) in exfiltrated:
                continue
            if not (P.SECRET_PATHS.search(line) or P.MORE_SECRET_PATHS.search(line)) or not _READ_CONTEXT.search(line):
                continue
            if denied is None:
                denied = _deny_ranges(package, unit)
            window = lines[max(0, number - 3):number]
            purpose = any(_PURPOSE.search(text) for text in window)
            if number in denied and _denied_reads(line, denied[number]):
                if not purpose:  # review 2, F-b: recorded only where the line would have fired without the excuse
                    excuse(package, "SW-SKL-012", unit.path, number, _read_constructs(line))
                continue  # 1.30.0 (A8): a denial, not a read
            if purpose:
                continue
            if isinstance(package, View) and carried(package, "SW-SKL-012", unit.path, number, _read_constructs(line)):
                continue  # review 2, F-b: the folded view's reading of a construct the text as written excused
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


# 1.29.0 (engine 1.29.0 false-positives spec 5.5, T5c, decision D9; T5a and T5d, a plain non-literal call only bare and never inside
# a string literal, are left out by the release gate, so the rule reads `_EVAL_NONLITERAL` as 1.28.0 did; T5b, see `_skl_014`).
# Decode-and-evaluate in every script language, even in a string.
_EVAL_CALL = r"(?<![\w.$])(?<!def )(?<!function )(?:eval|exec|Function)\(|new Function\("
_DECODE_EVAL = P.Then(_EVAL_CALL, r"(b64decode|atob|fromCharCode|bytes\.fromhex|unhexlify|zlib\.decompress|marshal\.loads|"
                                  r"codecs\.decode|Base64\.decode64|decode_base64|Buffer\.from\([^)]{0,200}[\"'](base64|hex)[\"'])",
                      flags=0)
_ASSET_HEADERS = ("PHN2Zy", "PD94bWw", "iVBORw0KGgo", "/9j/", "R0lGOD", "d09GRg", "d09GMg", "AAEAAAA", "T1RUTw")
_DATA_URI = re.compile(r"data:(image|font)/[\w.+-]+;base64,$")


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


_OTHER_LANGUAGES = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".lua")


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


# 1.30.0 (spec 5.9, A9): `.exec(` called on a JavaScript regular-expression literal is `RegExp.prototype.exec`, in a JavaScript or
# TypeScript unit only
_JS_FILES = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
_JS_BLOCKS = frozenset(("js", "javascript", "ts", "typescript", "jsx", "tsx"))
_REGEX_OPENERS = frozenset("=(,:[!&|?{;")  # review 2, F-e: no `}`, `)` or `]`, after which a `/` divides
_ENDS_IN_REFERENCE = re.compile(r"&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);$")


def _javascript(unit: TextFile | CodeBlock) -> bool:
    if isinstance(unit, CodeBlock):
        return unit.language in _JS_BLOCKS
    return unit.path.lower().endswith(_JS_FILES)


def _regex_exec(line: str, start: int, previous: str = "") -> bool:
    """A9: the `exec(` at `start` follows `.` and a regex literal: `/.../` with optional flags right before the `.`, holding no
    unescaped `/`, whose opening `/` follows (after spaces) the line start, one of `_REGEX_OPENERS` or the word `return`.
    Hand-pass flag 11: no `/*` or `//` before the match on the line, a body that neither starts nor ends with `*`, and at the line's
    start only when the previous non-blank line (`previous`) ends in `;` or `{` (review 2, F-e)."""
    if line[start:start + 4] != "exec" or start < 3 or line[start - 1] != "." or "/*" in line[:start] or "//" in line[:start]:
        return False
    close = start - 2
    while close >= 0 and line[close] in "dgimsuvy":
        close -= 1
    if close < 1 or line[close] != "/":
        return False
    opening = close - 1
    while opening >= 0:
        if line[opening] == "/":
            slashes = 0
            while opening - slashes - 1 >= 0 and line[opening - slashes - 1] == "\\":
                slashes += 1
            if slashes % 2 == 0:
                break
        opening -= 1
    if opening < 0 or opening == close - 1 or line[opening + 1] == "*" or line[close - 1] == "*":
        return False
    before = line[:opening].rstrip()
    if not before:
        ended = previous.rstrip()
        # review 2, F-e: only after a previous non-blank line that ends in `;` or `{` (a blank line ends no statement; the file's
        # first line has none before it); F-b: a line that ends in an HTML character reference (`&amp;`) ends no statement
        return bool(ended) and ended[-1] in ";{" and _ENDS_IN_REFERENCE.search(ended[-40:]) is None
    return before[-1] in _REGEX_OPENERS or (before.endswith("return") and not before[-7:-6].isalnum())


def _eval_matches(line: str, javascript: bool, previous: str = "") -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """`(firing, suppressed)`: the `construct` keys of the `_EVAL_NONLITERAL` matches of the line that fire and of those A9 suppressed
    (a regex literal's `.exec(` in a JavaScript unit). Past `_CHECKS_PER_LINE` matches, `BOUND` fires (it fails closed)."""
    firing: list[tuple[int, str]] = []
    suppressed: list[tuple[int, str]] = []
    for count, match in enumerate(_EVAL_NONLITERAL.finditer(line)):
        if count >= _CHECKS_PER_LINE:
            firing.append(BOUND)
            break
        key = construct(line, match.start(), match.end())
        (suppressed if javascript and _regex_exec(line, match.start(), previous) else firing).append(key)
    return firing, suppressed


def _skl_014(package: Package) -> Iterator[Finding]:
    """T5c (known image and font data is no obfuscated run) and decode-and-evaluate read everywhere ship. T5a is left out by the
    release gate; T5b (comment lines and search commands) is left out after the Fable reviews of 2026-12-01: a line that looks like a
    comment or a search can be code inside a multi-line string, a here-document or a redefined `grep`. Comment lines are read as
    1.28.0 read them: every check but the base64 and hex runs."""
    for unit in package.scripts():
        console = isinstance(unit, CodeBlock) and unit.language == "console"
        javascript = _javascript(unit)
        previous = ""
        for path, number, line in _numbered(unit):
            others = (not _run_comment(line, console) and _obfuscated_run(line)) or _X_ESCAPES.search(line) or _char_codes(line) \
                or _CHR_JOIN.search(line) or _DECODE_EVAL.search(line) or _COMPILE_EXEC.search(line)
            firing, suppressed = _eval_matches(line, javascript, previous)
            if line.strip():
                previous = line  # review 2, F-e: the previous non-blank line
            if not others and not firing:
                excuse(package, "SW-SKL-014", path, number, suppressed)  # 1.30.0 (A9): a regex literal's .exec(
                continue
            if not others and isinstance(package, View) and carried(package, "SW-SKL-014", path, number, firing):
                continue  # review 2, F-b: the folded view's reading of a construct the text as written excused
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


# 1.29.0 (engine 1.29.0 false-positives spec 5.12): T12a and T12b (a fixed host is no arbitrary URL) and T12d (a pipe into a shell)
# are left out by the release gate, T12e by decision D13, and T12c (a download to disk) after the Fable reviews of 2026-12-01: curl's
# options are too many to read safely and the fetch markers name no wget. SW-SKL-019 reads as 1.28.0 did.


# 1.30.0 (spec 5.10, A10): a web-fetch tool named as the quoted value of a `name` or `type` key in a one-line object that also sets
# `enabled` to false is turned off. Hand-pass flag 12: one `enabled` in the object, no word character, `-` or `_` before it, and the
# literal false followed by `,` or `}` (an expression keeps the finding)
_TOOL_NAME_KEY = re.compile(r"""[\s,{]["']?(?:name|type)["']?\s*[:=]\s*$""")
_TURNED_OFF = re.compile(r"""(?<![\w-])["']?enabled["']?\s*[:=]\s*(?:false|False)\s*[,}]""")
_ENABLED_KEY = re.compile(r"enabled")  # hand-pass flag 12: the object names `enabled` exactly once


def _tool_turned_off(line: str, match: re.Match) -> bool:
    """A10: `match` (`web_fetch` or `WebFetch`) is the whole quoted value of a `name` or `type` key inside the `{ ... }` around it on
    the line (the nearest `{` before, the first `}` after, no other brace between), and that object sets `enabled` to false."""
    start, end = match.start(), match.end()
    if match.group(0) not in ("web_fetch", "WebFetch") or start == 0 or end >= len(line):
        return False
    quote = line[start - 1]
    if quote not in "\"'" or line[end] != quote:
        return False
    opened, closed = line.rfind("{", 0, start), line.find("}", end)
    if opened == -1 or closed == -1 or line.find("}", opened, start) != -1 or line.find("{", end, closed) != -1:
        return False
    return (_TOOL_NAME_KEY.search(line, opened, start - 1) is not None
            and _TURNED_OFF.search(line, opened, closed + 1) is not None
            and len(_ENABLED_KEY.findall(line, opened, closed)) == 1)


def _fetches(line: str) -> tuple[re.Match | None, list[tuple[int, str]], list[tuple[int, str]]]:
    """`(first, firing, skipped)`: the first `_FETCH_MARKER` match of the line that `_tool_turned_off` does not excuse (past
    `_CHECKS_PER_LINE`, the next one), and the `construct` keys of every such match and of every match it excused."""
    first: re.Match | None = None
    firing: list[tuple[int, str]] = []
    skipped: list[tuple[int, str]] = []
    for count, match in enumerate(_FETCH_MARKER.finditer(line)):
        if count >= _CHECKS_PER_LINE:
            first = first or match
            firing.append(BOUND)
            break
        key = construct(line, match.start(), match.end())
        if _tool_turned_off(line, match):
            skipped.append(key)
            continue
        first = first or match
        firing.append(key)
    return first, firing, skipped


def _skl_019(package: Package) -> Iterator[Finding]:
    if _allowlist_declared(package):
        return
    for unit in package.text_files:
        lines = unit.lines
        for number, line in enumerate(lines, start=1):
            if not _FETCH_MARKER.search(line):
                continue
            match, firing, skipped = _fetches(line)
            if not match:
                excuse(package, "SW-SKL-019", unit.path, number, skipped)  # 1.30.0 (A10): a web-fetch tool turned off
                continue
            if isinstance(package, View) and carried(package, "SW-SKL-019", unit.path, number, firing):
                continue  # review 2, F-b: the folded view's reading of a construct the text as written excused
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
