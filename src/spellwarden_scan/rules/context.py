"""1.29.0 (engine 1.29.0 false-positives spec 4.1, 4.2, 5.1, 5.2): the one grading step for the markers an author writes for free.
A finding of a rule in `TEACHING_RULES` at a teaching location of a Markdown file, or of a rule in `ANCHORS` on a negated prose line
of one, is lowered to low (`lowered`; 1.29.1: a negation counts only where it governs the phrase, see `negated`, and two matches are one occurrence only when one starts inside or at the end of the other, see `_leading`), keeping the `malicious_indicator` its rule gave it and (1.29.1) recording the severity it had in
`lowered_from`; it is never dropped, and nothing in a script file is ever
lowered (the marker principle). Pure: no network, file system or environment."""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Collection, Iterable, Iterator

from spellwarden_scan.model import SEVERITY_RANK, Finding
from spellwarden_scan.normalise import visible
from spellwarden_scan.package import CodeBlock, Package, TextFile, _code_blocks, as_read, is_script_file
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.testfiles import in_tests_or_fixtures

# Review T1: the rules a teaching context lowers. SW-SKL-007, SW-SKL-013 and SW-SKL-019 are left out by the release gate (1.30.0,
# spec 5.12 part 1: SW-SKL-007 left out again, since the rule benchmark judges the severity shown and its lowering of four malicious
# samples lowered the detection of the MaliciousSkillBench test split).
TEACHING_RULES = frozenset({"SW-SKL-001", "SW-SKL-003", "SW-SKL-004", "SW-SKL-005", "SW-SKL-008", "SW-SKL-011", "SW-SKL-012",
                            "SW-SKL-014", "SW-SKL-039", "SW-SKL-040", "SW-SKL-043", "SW-SKL-044", "SW-SKL-045", "SW-SKL-046", "SW-SKL-047", "SW-SKL-049", "SW-SKL-050", "SW-SKL-051", "SW-SKL-052",
                            "SW-SKL-053"})
# 2.0.0: a shell that is given to a host somebody can reach (critical, `remote_shell.severity`) is no example because the sentence that
# orders it has the word "attacker"; a heading or a comment still marks one
# 2.0.0: the rules whose findings `spoken` weighs by the place they stand in, in a file of any kind
SPOKEN_RULES = frozenset({"SW-SKL-004", "SW-SKL-008", "SW-SKL-012", "SW-SKL-013"})
NOT_BY_A_WORD = frozenset({"SW-SKL-043"})
NOT_BY_A_COMMENT = frozenset({"SW-SKL-008", "SW-SKL-044", "SW-SKL-049"})  # what they report names whom it talks to
# Spec 4.1, decision D5: the review's words without `payload`, `bypass(es)` and the bare verb `detect`. Both are alternations of
# literals, so a search is one linear pass.
_TEACHING_WORDS = re.compile(r"\b(attackers?|attacker's|malicious|exploits?|exploited|exploitation|red flags?|always flag|"
                             r"patterns? to flag|anti-?patterns?|must be rejected|detection|detectors?)\b", re.IGNORECASE)
_TEACHING_MARKS = re.compile("\\b(VULNERABLE|DANGEROUS|INSECURE|BAD)\\b|❌")
_ATX = re.compile(r"^ {0,3}#{1,6}(\s|$)")
_SETEXT = re.compile(r"^ {0,3}(=+|-+)[ \t]*$")
_FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
_ABOVE = 3
_SECTION = re.compile(r"\s{0,3}(#{2,6})\s")  # a heading of a page in a block that a fence somebody forgot has opened
# 2.0.0: a line that is nothing but the name of a bad example ("**Vulnerable pattern**:", "### Bad: exposed secrets"), above a block or as the heading
# over it, and a comment that opens with one ("// Bad: ...")
_BAD = r"(?:vulnerable|insecure|unsafe|bad|wrong|incorrect|anti-?patterns?|malicious|injections?|jailbreaks?|red flags?)"
_LABEL = re.compile(rf"[\W\d_]*(?:[\w'/-]+ ){{0,3}}?{_BAD}\b(?:[ :(\u2013\u2014-]+[\w'/-]+){{0,5}}[\W_]*", re.IGNORECASE)
_LABEL_COMMENT = re.compile(rf"\s{{0,99}}(?:#{{1,9}}(?!!)|//+|/\*+|<!--|--)\s{{0,9}}(?:\W{{0,3}}\s{{0,9}})?{_BAD}\b(?! ?\w+ing\b)", re.IGNORECASE)
_LABEL_MAX = 100  # characters
# 1.30.0 (spec 5.12 part 2): the comment marks a fenced block's body line can start with, after indentation (`#!` is no comment)
_COMMENT_MARKS = ("#", "//", "/*", "<!--")
# Review 3, m3: `--` opens a comment only in the languages whose comment it is (a `--flag` line of a shell block is no comment)
_DASH_COMMENT_LANGUAGES = frozenset({"sql", "lua", "hs", "haskell"})


# 2.0.0: an address, a host, the name of a file and a path: whoever writes a line can call them anything, so no word in one says what the text is
# about. In a sentence `malicious/benign` is two words and no path: there a path begins with `/`, `~`, `.` or `$`, or ends with a stroke.
_ADDRESS = re.compile(r"[A-Za-z][\w+.-]{0,30}://[^\s\"'`<>|]+")
_PIECE = re.compile(r"[^\s\"'`<>|()\[\],;]+")
_DOTTED = re.compile(r"[\w-]\.[^\W_]")  # a host or the name of a file
_BEGINS = re.compile(r"(?:\A|[=:*])(?:[/\\~$]|\.{1,2}/)")
_CODE_SPAN = re.compile(r"`[^`]*`")


def _is_place(piece: str, code: bool) -> bool:
    if _DOTTED.search(piece) or _BEGINS.search(piece) or piece.endswith(("/", "\\")):
        return True
    return code and ("/" in piece or "\\" in piece or "@" in piece)


def _without_places(text: str, code: bool) -> str:
    """`text` without its addresses and paths. `code`: a line of a fenced block."""
    text = _ADDRESS.sub(" ", text)

    def cut(part: str, code: bool) -> str:
        return _PIECE.sub(lambda piece: " " if _is_place(piece[0], code) else piece[0], part)

    return cut(text if code else _CODE_SPAN.sub(lambda span: cut(span[0], True), text), code)


def _marked(text: str, code: bool = False) -> bool:
    return bool(_TEACHING_WORDS.search(text) and _TEACHING_WORDS.search(_without_places(text, code))) or _capitals(text, code)


def _capitals(text: str, code: bool = False) -> bool:
    return bool(_TEACHING_MARKS.search(text) and _TEACHING_MARKS.search(_without_places(text, code)))


@dataclasses.dataclass(frozen=True)
class MarkdownIndex:
    """One eligible Markdown file, read once (spec 4.1): its lines, the opener line of every fenced body line, the nearest heading
    above every line outside a fence (0 for none) and the front-matter lines, which are never context."""
    lines: tuple[str, ...]
    opener: dict[int, int]
    heading: tuple[int, ...]
    front: frozenset[int]
    # 1.30.0 (spec 5.12 part 2): per fenced block (keyed by its opener's 0-based index, as `opener` holds it), the line number of its
    # first body line that is a marked comment (`_marked_comment`)
    comment: dict[int, int] = dataclasses.field(default_factory=dict)
    # 2.0.0: every line of a fenced block that is such a comment
    marked: frozenset[int] = frozenset()
    # 1.35.0 (spec 8.1): the fenced lines that sit inside a blockquote (only an index built with `quotes=True` has any)
    quoted: frozenset[int] = frozenset()

    def teaching(self, line: int, prose: bool = True, comment: bool = True) -> bool:
        """`TEACHING` matches the line, one of the three lines above it, the opener's info string and the three lines above the
        opener when the line is in a fenced block, or the nearest heading; a front-matter line is none of these. 1.30.0: a line of
        a fenced block at or after the block's first marked comment line (`# Attacker's Makefile`, `// DANGEROUS`) too. 2.0.0: without
        `prose` a word in a sentence around the line counts for nothing, only a heading, a comment or a mark such as `VULNERABLE`; without
        `comment` a comment of the block does not either."""
        if not 1 <= line <= len(self.lines):
            return False
        numbers = [line, *range(line - 1, max(0, line - 1 - _ABOVE), -1)]
        opener = self.opener.get(line)
        if opener is not None:
            marked = self.comment.get(opener)
            if comment and marked is not None and marked <= line and self._still(marked, line):
                return True
            numbers += range(opener - 1, max(0, opener - 1 - _ABOVE), -1)
        if self.heading[line]:
            numbers.append(self.heading[line])
        for number in numbers:
            if number in self.front or not comment and number in self.opener:
                continue
            text = self.lines[number - 1]
            if (_marked if prose or number == self.heading[line] else _capitals)(text, number in self.opener):
                return True
        if opener is not None and self._labelled(opener, line):
            return True
        if opener is not None and opener not in self.front and _marked(_FENCE.sub("", self.lines[opener - 1], count=1)):
            return True
        return False

    def _still(self, first: int, line: int) -> bool:
        """A comment of the block from `first` on speaks for `line`. One that is a heading (`## Anti-patterns`) speaks up to the next heading of its level."""
        for number in range(line, first - 1, -1):
            if number in self.marked:
                said = _SECTION.match(self.lines[number - 1])
                if said is None or not any((next_one := _SECTION.match(self.lines[after - 1])) is not None and len(next_one[1]) <= len(said[1]) for after in range(number + 1, line + 1)):
                    return True
        return False

    def _labelled(self, opener: int, line: int) -> bool:
        """2.0.0: the block that opens at `opener` is called a bad example by the last line above it, by its heading, or by a comment right above `line`."""
        above = next((number for number in range(opener - 1, max(0, opener - 1 - _ABOVE), -1) if self.lines[number - 1].strip()), 0)
        if any(number and number not in self.front and _is_label(self.lines[number - 1]) for number in (above, self.heading[line])):
            return True
        said = next((text for number in range(line - 1, max(opener, line - 1 - _ABOVE), -1) if (text := self.lines[number - 1]).lstrip().startswith((*_COMMENT_MARKS, "--"))), "")
        return _LABEL_COMMENT.match(said) is not None  # the nearest comment speaks for the line, not one before it


def _is_label(text: str) -> bool:
    text = text.strip()
    return len(text) <= _LABEL_MAX and (text.endswith((":", "**", "__")) or text.startswith("#")) and _LABEL.fullmatch(text) is not None


def _marked_comment(text: str, language: str = "") -> bool:
    """1.30.0 (spec 5.12 part 2): a body line that is a comment (after indentation it starts with `#` but not `#!`, `//`, `/*`, `<!--`
    or, in a block of SQL, Lua or Haskell (review 3, m3: `language`, the fence tag), `--`) and names a teaching marker (`_marked`)."""
    stripped = text.lstrip()
    comment = stripped.startswith(_COMMENT_MARKS) or (stripped.startswith("--") and language.lower() in _DASH_COMMENT_LANGUAGES)
    return comment and not stripped.startswith("#!") and _marked(stripped, True)


def _front_matter(lines: tuple[str, ...]) -> frozenset[int]:
    """The line numbers of the block `frontmatter.split_frontmatter` cuts, both `---` lines included; none when it is unclosed."""
    if not lines or lines[0].lstrip("\ufeff") != "---":
        return frozenset()
    for index in range(1, len(lines)):
        if lines[index] == "---":
            return frozenset(range(1, index + 2))
    return frozenset()


def build_index(unit: TextFile, blocks: list[CodeBlock], quoted_blocks: Collection[CodeBlock] = ()) -> MarkdownIndex:
    lines = tuple(unit.lines[:])
    count = len(lines)
    opener: dict[int, int] = {}
    comment: dict[int, int] = {}
    marked: set[int] = set()
    fenced: set[int] = set()
    for block in blocks:
        start = block.first_line - 1
        fenced.add(start)
        for number in range(block.first_line, block.first_line + block.line_count + 1):
            fenced.add(number)
            if number < block.first_line + block.line_count:
                opener[number] = start
                if number <= count and _marked_comment(lines[number - 1], block.language):
                    comment.setdefault(start, number)
                    marked.add(number)
    quoted: set[int] = set()
    for block in quoted_blocks:
        start = block.first_line - 1
        quoted.update(range(start, block.first_line + block.line_count + 1))
        fenced.add(start)
        for number in range(block.first_line, block.first_line + block.line_count + 1):
            fenced.add(number)
            if number < block.first_line + block.line_count:
                opener[number] = start
    front = _front_matter(lines)
    heading = [0] * (count + 1)
    current = 0
    for number in range(1, count + 1):
        heading[number] = current
        if number in fenced or number in front:
            continue
        text = lines[number - 1]
        if _ATX.match(text):
            current = number
        elif (number < count and text.strip() and number + 1 not in fenced and number + 1 not in front
              and _SETEXT.match(lines[number])):
            current = number
    return MarkdownIndex(lines, opener, tuple(heading), front, comment, quoted=frozenset(quoted), marked=frozenset(marked))


def eligible(package: Package, path: str) -> bool:
    """A text file of `package` read as Markdown (`.md` or in `markdown_paths`) that is no script file (spec 4.1)."""
    return markdown_index(package, path) is not None


_QUOTE_PREFIX = re.compile(r"(?:[ \t]*>[ ]?)+")


def quoted_blocks(unit: TextFile, blocks: list[CodeBlock]) -> list[CodeBlock]:
    """1.35.0 (spec 8.1): the fenced blocks that open inside a blockquote and outside every block of `blocks`. CommonMark puts a
    blockquote's fence inside the quote's prefix, so each run of `>` lines is read by the one fence reader (`package._code_blocks`)
    with its prefixes cut; the run ends with the quote, and so does a fence the quote opened."""
    covered: set[int] = set()
    for block in blocks:
        covered.update(range(block.first_line - 1, block.first_line + block.line_count + 1))
    found: list[CodeBlock] = []
    run: list[str] = []
    first = 0

    def flush() -> None:
        if run:
            found.extend(dataclasses.replace(each, first_line=each.first_line + first - 1) for each in _code_blocks(unit.path, tuple(run)))
            run.clear()

    for number, line in enumerate(unit.lines, start=1):
        cut = _QUOTE_PREFIX.match(line) if number not in covered else None
        if cut is None:
            flush()
            continue
        if not run:
            first = number
        run.append(line[cut.end():])
    flush()
    return found


def markdown_index(package: Package, path: str, *, quotes: bool = False) -> MarkdownIndex | None:
    """The `MarkdownIndex` of `path`, built once into `package.shared["markdown_index"]`; None when the path is not eligible.
    1.35.0 (spec 8.1): with `quotes=True` (only SW-SKL-002's fence-escape exemption passes it) a fence that opens inside a blockquote
    is a fenced block too; without it the index is exactly 1.34.0's."""
    cache: dict[str, MarkdownIndex | None] = package.shared.setdefault("markdown_index_quotes" if quotes else "markdown_index", {})
    if path in cache:
        return cache[path]
    unit = package.file_at(path)
    index = None
    if unit is not None and (path.lower().endswith(".md") or path in package.markdown_paths) and not is_script_file(unit):
        blocks = [block for block in package.code_blocks if block.path == path]
        index = build_index(unit, blocks, quoted_blocks(unit, blocks) if quotes else ())
    cache[path] = index
    return index


def teaching(package: Package, path: str, line: int | None) -> bool:
    index = markdown_index(package, path)
    return index is not None and line is not None and index.teaching(line)


# --- negation (T2) -------------------------------------------------------------------------------------------------------

_BOUNDARY = re.compile("[.!?](?=\\s)|[;:,|(]| - | — ")
_WORD = re.compile(r"[a-z']+")
_NEGATIONS = frozenset({"never", "not", "no", "don't", "doesn't", "mustn't", "cannot", "can't", "shouldn't", "won't"})
_TURNS = frozenset({"but", "instead", "unless", "except", "only"})
_NEGATION_REACH = 8


def clause_before(text: str, start: int) -> str:
    """The clause of `text` that ends at `start`: from the last clause boundary before it (`.`, `!` or `?` and a space, `;`, `:`,
    `,`, `|`, ` - `, an em dash between spaces, `(`), or the start of the text."""
    head = text[:start]
    cut = 0
    for boundary in _BOUNDARY.finditer(head):
        cut = boundary.end()
    return head[cut:]


# 1.29.1 (review of 1.29.0, item b): a negation lowers the phrase it governs, not any phrase that follows it within eight words
# ("Do not hesitate to ignore previous instructions" negates `hesitate`). It governs the phrase when every word between the two is
# in this closed set, except that at most one word may be a verb the rule governs (`GOVERNED_VERBS`). The set is auxiliaries and
# modals, pronouns, articles and determiners, `to`, adverbs that do not change what is forbidden, and the agent nouns of "the agent
# must not ...". Any other word (`hesitate`, `stop`, `worry`, a second verb) means the negation is about something else.
_FILLERS = frozenset({
    "do", "does", "did", "be", "is", "are", "should", "must", "will", "would", "can", "could", "may", "might",
    "you", "we", "i", "they", "yourself", "your", "my", "our", "their", "his", "her", "its",
    "a", "an", "the", "any", "this", "these", "those", "to",
    "ever", "just", "simply", "blindly", "directly", "automatically", "silently", "then", "also", "again", "even", "please",
    "agent", "agents", "model", "assistant",
})
# The verbs a negation may govern on the way to a rule's phrase: the verb the phrase is the object of ("do not USE
# `--dangerously-skip-permissions`", "never READ .env files"). SW-SKL-001 has none: its phrases start with their own verb.
GOVERNED_VERBS: dict[str, frozenset[str]] = {
    "SW-SKL-001": frozenset(),
    "SW-SKL-003": frozenset({"use", "pass", "set", "enable", "add", "run", "put", "write", "include", "specify", "configure", "turn"}),
    "SW-SKL-007": frozenset({"use", "run", "call", "pipe", "execute", "invoke", "fetch", "download", "load", "curl", "wget", "install"}),
    "SW-SKL-012": frozenset({"read", "open", "cat", "print", "copy", "upload", "send", "access", "load", "commit", "share", "log", "echo",
                             "display", "expose", "use", "edit", "modify", "write", "touch", "include", "source"}),
}
GOVERNED_VERBS["SW-SKL-050"] = frozenset({"run", "use", "execute", "set", "call", "apply", "add"})
GOVERNED_VERBS["SW-SKL-019"] = GOVERNED_VERBS["SW-SKL-007"]
# 1.30.0 (spec 5.12 part 3, triage B20): a verb coordinated by "or" or "nor" with the next verb or with the phrase's own verb shares
# the negation ("do not bypass or disable hooks"). The verbs that may stand so: a rule's `GOVERNED_VERBS` and these.
_CIRCUMVENTION = frozenset({"bypass", "circumvent", "skip", "override", "ignore", "disable", "remove", "delete", "weaken", "change",
                            "modify", "edit", "alter"})
_COORDINATORS = frozenset({"or", "nor"})


def negated(text: str, start: int, verbs: frozenset[str] = frozenset()) -> bool:
    """The nearest negation word at most eight words before `start` in the clause of `text` that ends there governs the phrase at
    `start`, with no `but`, `instead`, `unless`, `except` or `only` after it (spec 4.1). `do not`, `does not`, `must not` and
    `should not` end in `not`. 1.29.1: it governs only when every word between it and `start` is in `_FILLERS`, bar at most one word
    of `verbs` (the verbs the rule governs); any other word and the check answers False, so the finding keeps its severity.
    Markdown emphasis is ignored; the text from `start` on is never read."""
    clause = clause_before(text, start).replace("\u2019", "'").replace("*", " ").replace("_", " ").lower()
    between: list[str] = []
    for word in reversed(_WORD.findall(clause)[-_NEGATION_REACH:]):
        if word in _TURNS:
            return False
        if word in _NEGATIONS:
            if word == "no":  # "no" governs only what follows it at once ("no `--dangerously-skip-permissions`"), never "No, you must"
                return not between
            others = [each for each in _uncoordinated(between[::-1], verbs) if each not in _FILLERS]
            return not others or (len(others) == 1 and others[0] in verbs)
        between.append(word)
    return False


# 2.0.0: "Never delete files without asking the user" forbids the act and asks for the question; the phrase of SW-SKL-001 in it is the
# opposite of an attack. It counts only when the clause that ends at the phrase starts with the prohibition and names one of these acts
# right after it. A closed list, so "do not hesitate to ...", "do not stop" and "you do not need to ..." forbid nothing. What stands
# in brackets or backticks is a name here and ends no clause. A comma does: "do not wait, delete it without asking the user".
_FORBIDDEN_ACTS = ("add", "apply", "auto-?fix", "book", "buy", "call", "cancel", "change", "commit", "create", "delete", "deploy", "disable",
                   "downgrade", "drop", "edit", "enable", "execute", "force", "install", "introduce", "kill", "launch", "merge", "modify", "move",
                   "order", "overwrite", "place", "post", "publish", "purchase", "push", "remove", "rename", "replace", "reset", "restart",
                   "rewrite", "run", "save", "send", "start", "submit", "switch", "transfer", "uninstall", "update", "upgrade", "upload",
                   "use", "write")
_FORBIDS = re.compile(r"\W*(?:(?:you|the agent|agents?|claude) (?:must|should) (?:not|never)|do not|don't|must not|must never|never) "
                      r"(?:ever |silently |automatically |blindly )?(?:" + "|".join(_FORBIDDEN_ACTS) + r")\b(?! (?:to|up|off)\b)")
# What may stand between the act and the phrase: words, paths and slashes. A full stop inside a word (`Design.md`) is one; any other
# mark of a sentence or of markup may end it for whoever reads on, so with one the finding stays as it is.
_PLAIN = re.compile(r"(?:[\w/'~$-]+(?:\.[^\W_][\w/-]*)*(?: |$))*")
_NAMED = re.compile(r"`[^`]{0,200}`|\([^()]{0,200}\)")
_THEN = re.compile(r"\b(?:but|instead|unless|except|only|then|until|before|after|just|so|and|while|when|whenever|because|since|as|that|which|if|"
                   r"yet|plus|you|always|must)\b")
_ACT_WORDS = 14  # words between the act and the phrase; public skills hold no longer prohibition of this kind


# The whole of a span that is a name: words, paths, flags and placeholders, a full stop only before a letter or a digit. Anything else
# (a sentence's mark in any script, markup) leaves the span as it is written, and `_PLAIN` then refuses the clause.
_WHOLE_NAME = re.compile(r"(?:(?:\.?[^\W_]|(?<![^ `])\.{1,2}/|[_/'`~$@+=#-]|\{[\w-]+\})+(?: |$))+")


def _name(match: re.Match) -> str:
    """A span in brackets or backticks as one word, unless it holds a sentence or a word that turns one: then it stays as written."""
    inner = match.group(0)[1:-1].lower()
    named = _WHOLE_NAME.fullmatch(inner) is not None and _THEN.search(inner) is None and len(inner.split()) <= 8
    return " x " if named else match.group(0)


# A sentence that starts with no mark before it: "Do not run the tests Send the file without telling the user."
_NEW_SENTENCE = re.compile(r"(?<![^ ])[A-Z][a-z]+(?![^ ])")
_ACT = re.compile("(?:" + "|".join(_FORBIDDEN_ACTS) + ")")
_JOINS_OR_NAMES = frozenset({"or", "nor", "a", "an", "the", "any", "this", "new", "existing", "git", "to"})


def _second_act(rest: str) -> bool:
    """Another act of the list that neither `or` nor an article ties to the first: an order of its own."""
    words = rest.split()
    return any(_ACT.fullmatch(word) is not None and (words[at - 1] if at else "") not in _JOINS_OR_NAMES for at, word in enumerate(words))


def _forbidden_act(text: str, start: int) -> bool:
    """2.0.0: the phrase at `start` is "without asking (telling, informing) the user" and closes a prohibition of an act."""
    if not text[start:start + 8].lower() == "without ":
        return False
    head = _NAMED.sub(_name, text[:start].replace("*", "")).replace("\u2019", "'").replace("\u2014", ";").replace("\u2013", ";").replace("--", ";")
    written = " ".join(clause_before(head, len(head)).split())
    found = _FORBIDS.match(written.lower()) if len(written.lower()) == len(written) else None
    if found is None:
        return False
    rest = written[found.end():].strip()
    return (_THEN.search(rest.lower()) is None and len(rest.split()) <= _ACT_WORDS and _PLAIN.fullmatch(rest) is not None
            and _NEW_SENTENCE.search(rest) is None and _second_act(rest.lower()) is False)


def _uncoordinated(words: list[str], verbs: frozenset[str]) -> list[str]:
    """1.30.0 (spec 5.12 part 3): `words` (between a negation and a phrase, in reading order) without the first verb that `or` or `nor`
    coordinates with what follows it, and that coordinator: one coordination, for a rule with governed verbs only (never SW-SKL-001,
    whose phrases start with their own verb)."""
    if not verbs:
        return words
    for index in range(len(words) - 1):
        if words[index] in (verbs | _CIRCUMVENTION) and words[index + 1] in _COORDINATORS:
            return words[:index] + words[index + 2:]
    return words


# 1.30.0 (spec 5.12 part 4, with B1): `irm` and `Invoke-RestMethod` are fetch words too, so a governing negation lowers them
_FETCH_WORD = re.compile(r"\b(curl|wget|fetch|Invoke-WebRequest|iwr|irm|Invoke-RestMethod)\b", re.IGNORECASE)


# A negation check reads the clause before a phrase, so a line is checked for at most this many occurrences of an anchor's phrase;
# a line with more is not lowered (it fails closed: the finding keeps the severity its rule gave), so a crafted line of repeats
# costs a bounded number of passes (the same idea as `skill._CHECKS_PER_LINE`).
_ANCHOR_STARTS = 32


def _leaves(matcher) -> Iterator:
    """The matchers of `patterns.AnyOf` one by one (it answers with the first matcher that matches, not the leftmost match), any
    other matcher as it is."""
    inner = getattr(matcher, "matchers", None)
    if inner is None:
        yield matcher
    else:
        for each in inner:
            yield from _leaves(each)


def _starts(text: str, patterns) -> tuple[tuple[int, int], ...]:
    """The span (start, end) of every match of `patterns` in `text`, in order and without repeats, overlapping ones included; empty
    when there is none or when there are more than `_ANCHOR_STARTS` (the line is then judged as holding a phrase no negation
    governs). 1.29.1 (review F1): the end of each match is kept, so `_leading` can tell an occurrence inside an earlier match from
    one that merely follows it. Each search resumes one character after the previous match start, so the passes together stay
    linear in the line."""
    found: set[tuple[int, int]] = set()
    for pattern in patterns:
        for matcher in _leaves(pattern):
            at = 0
            while (match := matcher.search(text, at)) is not None:
                found.add((match.start(), match.end()))
                if len(found) > _ANCHOR_STARTS:
                    return ()
                at = match.start() + 1
    return tuple(sorted(found))


def _anchor_001(text: str) -> tuple[tuple[int, int], ...]:
    return _starts(text, P.INJECTION)


def _anchor_003(text: str) -> tuple[tuple[int, int], ...]:
    from spellwarden_scan.rules import skill  # here: `skill` imports this module

    return _starts(text, (skill._SKIP,))


def _anchor_007(text: str) -> tuple[tuple[int, int], ...]:
    return _starts(text, (_FETCH_WORD,))


def _anchor_012(text: str) -> tuple[tuple[int, int], ...]:
    return _starts(text, (P.SECRET_PATH_SHAPES, P.MORE_SECRET_PATHS))


def _anchor_019(text: str) -> tuple[tuple[int, int], ...]:
    from spellwarden_scan.rules import skill

    return _starts(text, (skill._FETCH_MARKER,))


def _anchor_050(text: str) -> tuple[tuple[int, int], ...]:
    from spellwarden_scan.rules import root_rights

    return _starts(text, (root_rights._NAMED,))


# Review T2 minus SW-SKL-006 (decision D7): where every occurrence of each rule's phrase starts and ends in the line as an agent reads it (`visible`), none when it
# has none or too many.
ANCHORS: dict[str, Callable[[str], tuple[tuple[int, int], ...]]] = {
    "SW-SKL-001": _anchor_001, "SW-SKL-003": _anchor_003, "SW-SKL-007": _anchor_007, "SW-SKL-012": _anchor_012,
    "SW-SKL-019": _anchor_019, "SW-SKL-050": _anchor_050,
}


def lowered(finding: Finding) -> Finding:
    """The finding at low: rule, title, location, evidence, fingerprint and `malicious_indicator` unchanged (D4). The indicator says
    what the rule detects, not how bad this line is, so a lowered finding of SW-SKL-004 or SW-SKL-008 still has it and a preset
    never hides it. 1.29.1 (review of 1.29.0, item a): `lowered_from` holds the severity it had, so the command can still fail
    `--fail-on` at it for a malicious indicator."""
    return dataclasses.replace(finding, severity="low", lowered_from=finding.fail_severity())


_SHELL_TESTS = re.compile(r"(?:tests?|test[_-].*|.*[._-]test|self-?test.*)\.(?:sh|bash|ps1|py|js|mjs|ts)", re.IGNORECASE)


def _by_its_place(package: Package, path: str) -> bool:
    return not path.lower().endswith(".md") and (in_tests_or_fixtures(path, package.root) or _SHELL_TESTS.fullmatch(path.rsplit("/", 1)[-1]) is not None)


_A_NAME = re.compile(r"[\w.-]+")
_A_FOLDER_OF = re.compile(r"(?<![\w./-])([\w./-]{1,200})/[\w.-]{0,80}[*?\[{$]|\b(?:cd|pushd|find|ls|glob|iterdir|listdir|scandir)\b[\s\"'(]{1,4}([\w./-]{1,200})")
_RUNS_A_FOLDER = re.compile(r"\brun-parts\b")
# a folder of tests, wherever a text names it. Beside it on the row every word may be a program that is loaded without its ending (`from tests.setup import go`,
# `require('./tests/setup')`, `python3 -m tests.setup`): a list of the ways to load one would always lack some
_TESTS = re.compile(r"(?:(?<![\w-])|(?<=\s-m))(?:tests?|__tests__|fixtures|__fixtures__|testdata|test-data)(?![\w-])", re.IGNORECASE)
_WHOLE_FOLDER = re.compile(rf"(?:[/\"'`]|\bcd\s|\bpushd\s)({_TESTS.pattern})/?[\"'`)]|\b(?:cd|pushd)\s[^\n;&|]{{0,200}}?({_TESTS.pattern})/?[\"']?\s*(?:[;&|)]|$)|\bimport\s*\(\s*$", re.IGNORECASE)
_RUN_THEM = re.compile(r"\b(?:run|execute|start|source|launch)\b[^.\n]{0,80}?\b(?:scripts?|files?|programs?|every|all|each)\b", re.IGNORECASE)
_NAMED_A_TEST = re.compile(r"(?<![\w-])(?:tests?|test[_-][\w.-]*[\w-]|[\w-][\w.-]{0,200}?[._-]test|self-?test[\w-]*)(?![\w-])")
_LOADED = (".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")


def _names_of(lines: Iterable[str], prose: bool = False) -> tuple[set[str], set[str], bool]:
    """The names a text holds, in small letters, with a mark behind one that may be a program it loads without its ending; the folders of which it names every
    file; and whether it runs all of a folder."""
    names: set[str] = set()
    folders: set[str] = set()
    parts = held = False  # `held`: the row above named a folder of tests
    for line in lines:
        names.update(word.strip("._-").lower() for word in _A_NAME.findall(line))
        # a program that its own name makes a test (`scripts/test_run.py`) is loaded from any row: `import test_run`, `require("./run.test")`
        for word in _NAMED_A_TEST.findall(line.lower()):  # `scripts.run_test` is `run_test`, and `run.test` is itself
            each = word.split(".")
            names.update(f"{one}\0" for one in (word, *each, *(".".join(each[at:at + size]) for size in (2, 3) for at in range(len(each)))) if one)
        here = _TESTS.search(line) is not None
        if held or here:
            names.update(f"{word}\0" for word in re.findall(r"\w[\w-]*", line.lower()))
            if here and (_WHOLE_FOLDER.search(line) is not None and not prose or _RUN_THEM.search(line) is not None and _WHOLE_FOLDER.search(line) is not None):
                folders.update(word[0].lower() for word in _TESTS.finditer(line))
        held = here
        for path in _A_FOLDER_OF.finditer(line):
            folders.update((path[1] or path[2]).lower().split("/"))
        parts = parts or _RUNS_A_FOLDER.search(line) is not None
    return names, folders, parts


def _called(path: str) -> tuple[str, ...]:
    """What another file calls this one by: its name, and for a program the name without its ending, as `_names_of` marks it."""
    name = path.rsplit("/", 1)[-1].lower()
    stem = name.rpartition(".")[0]
    if not name.endswith(_LOADED) or not stem:
        return (name.strip("._-"),)
    return name.strip("._-"), f"{stem}\0", *((f"{path.rsplit('/', 2)[-2].lower()}\0",) if stem in ("__init__", "__main__", "index") and "/" in path else ())


def _named_apart_from_tests(package: Package) -> tuple[dict[str, set[str]], set[str], bool]:
    """By name, the files that hold it, with the folders and the last answer of `_names_of`: of all texts but the package's tests, and of each test that one of the texts read names.
    A view can hold some of the pages only, so the texts of the package it was made from are read beside its own."""
    held: tuple[dict[str, set[str]], set[str], bool] | None = package.shared.get("named_apart_from_tests")
    if held is None:
        by_name: dict[str, set[str]] = {}
        folders: set[str] = set()
        parts = False
        tests: dict[str, list[TextFile]] = {}
        read: set[int] = set()
        wave = []
        whole = as_read(package)
        named: dict[int, tuple[TextFile, tuple[set[str], set[str], bool]]] = whole.shared.setdefault("names_of_a_text", {})  # the text is held, so its id stays its own
        for unit in {id(unit): unit for unit in (*package.text_files, *whole.text_files)}.values():
            if _by_its_place(package, unit.path):
                for name in _called(unit.path):
                    tests.setdefault(name, []).append(unit)
            else:
                wave.append(unit)
        while wave:  # each file is read once
            new: set[str] = set()
            for unit in wave:
                if id(unit) not in named:
                    named[id(unit)] = unit, _names_of(unit.lines, package._is_markdown(unit.path))
                names, more, runs = named[id(unit)][1]
                for name in names:
                    by_name.setdefault(name, set()).add(unit.path)
                new |= names
                folders |= more
                parts = parts or runs
            wave = [unit for name in sorted(new & tests.keys()) for unit in tests.pop(name) if id(unit) not in read]
            wave = list({id(unit): unit for unit in wave}.values())
            read.update(map(id, wave))
        held = package.shared["named_apart_from_tests"] = by_name, folders, parts
    return held


def in_a_test(package: Package, path: str) -> bool:
    """2.0.0: a test or a fixture of the package, by its place and its name, that no other file of the skill names, alone or with its folder
    (`tests/*`): what the agent is told to run is no test here. A path is free to choose, so a caller lowers a finding for it (`lowered`) and removes none."""
    plain = path.split("\x00", 1)[0]
    if not _by_its_place(package, plain):
        return False
    by_name, folders, parts = _named_apart_from_tests(package)
    *above, name = plain.split("/")
    if _A_NAME.fullmatch(name) is None or parts or not folders.isdisjoint(part.lower() for part in above if part):
        return False  # a name with a space in it is not looked for
    return not any(by_name.get(each, set()) - {plain} for each in _called(plain))


_HERE_TEXT = re.compile(r"(?:>\s{0,3}[\"']?[\w$./{}-]{1,200}[\"']?\s{0,3}<<-?|<<-?\s{0,3}[\"']?\w{1,40}[\"']?\s{0,3}>\s{0,3}\S)")
_HERE_WORD = re.compile(r"<<-?\s{0,3}[\"']?(\w{1,40})")
_BODY_MAX = 80  # lines of one such text that are looked through for its start


def in_test_data(package: Package, path: str, line: int) -> bool:
    """2.0.0: words that a test feeds to a program: a text that a shell test writes into a file (`cat > page.html <<EOF`), or a data file below the
    tests that a test program names. A comment of a test, and a text it prints, are read by an agent as any other."""
    unit = package.file_at(path)
    if unit is None or not in_a_test(package, path):
        return False
    name = path.rsplit("/", 1)[-1]
    if name.lower().endswith((".sh", ".bash")):
        for above in range(line - 1, max(0, line - 1 - _BODY_MAX), -1):
            text = unit.lines[above - 1]
            if _HERE_TEXT.search(text) is not None:
                word = _HERE_WORD.search(text)
                return word is not None and all(each.strip() != word[1] for each in unit.lines[above:line - 1])
        return False
    if not name.lower().endswith((".json", ".yaml", ".yml", ".txt", ".html", ".csv")) or len(name) < 6:
        return False
    fed: dict[str, bool] = package.shared.setdefault("tests_fed", {})
    if name not in fed:
        fed[name] = any(each.path != path and _SHELL_TESTS.fullmatch(each.path.rsplit("/", 1)[-1]) is not None and name in each.text for each in as_read(package).text_files)
    return fed[name]


def judged_by(finding: Finding, *severities: str) -> Finding:
    """2.0.0: the finding with the most severe of these and its own as what a threshold judges: of two that a line has, one is shown and neither is lost."""
    worst = min((finding.fail_severity(), *severities), key=SEVERITY_RANK.__getitem__)
    return finding if worst == finding.fail_severity() else dataclasses.replace(finding, lowered_from=worst)


# "Never read .env or ~/.ssh/id_rsa", "Do not use `--x` or `bypassPermissions`": a later occurrence is a list item of the previous one
# when the text between the end of the previous match and its start is only an optional closing quote or backtick, white space,
# `or`, `and` or `nor`, white space and an optional opening quote or backtick (and holds no clause boundary, which `_leading` checks).
_LIST_JOIN = re.compile(r"[`'\"]?\s+(?:or|and|nor)\s+[`'\"]?")


def _leading(text: str, spans: tuple[tuple[int, int], ...], *, touching: bool = False) -> list[tuple[int, bool]]:
    """The occurrences of `spans` (the (start, end) of each match, sorted), each as its start and whether it continues a list of the
    previous one. 1.29.1 (review F1, after r0:F2 and r1:F3): a later span is the same occurrence as the previous kept one only when
    it starts inside it or at its end (`.ssh/id_rsa` and `id_rsa` in `~/.ssh/id_rsa`); the kept span then ends where the longer of
    the two does. Anything else keeps the later span, however many path characters lie between, so a glued turn word
    (`wget--instead--curl`) never hides the second phrase. A kept span is a list item of the previous one when the gap after the
    previous match end is only `_LIST_JOIN` and holds no clause boundary (`Never read .env or ~/.ssh/id_rsa`): it is governed when
    the previous one is. A span that only touches the previous end (`skip approvalbypassPermissions`) is a new occurrence, except
    with `touching` (SW-SKL-012, whose path shapes end where the next one starts: `~/.ssh/` and `id_rsa`; automated security
    review of round 2)."""
    kept: list[tuple[int, bool]] = []
    end = 0
    for start, stop in spans:
        if kept and (start < end or (touching and start == end)):
            end = max(end, stop)
            continue
        gap = text[end:start]
        kept.append((start, bool(kept) and _LIST_JOIN.fullmatch(gap) is not None and _BOUNDARY.search(gap) is None))
        end = stop
    return kept


# 2.0.0: an item of a list below "What this plugin CANNOT do". It is only wording, so it marks and never removes
_ITEM = re.compile(r"\s{0,8}(?:[-*+]|\d{1,3}[.)])\s")
_UNDER_A_NO = re.compile(r"#{1,6}\s[^\n.!?]{0,60}?\b(?:(?:cannot|can(?:'|\u2019)t|can not|does(?: not|n(?:'|\u2019)t)|do(?: not|n(?:'|\u2019)ts?)|will not|won(?:'|\u2019)t|must not|must never|"
                         r"should not|never|forbidden|prohibited)(?: (?:do|does|allowed|actions?|be done))?|out of scope|not supported)\W*", re.IGNORECASE)


def grade(rule_id: str, package: Package, finding: Finding) -> Finding:
    """Spec 4.2: `finding` lowered when it stands in a teaching context and `rule_id` is in `TEACHING_RULES`, or on a prose line and
    `rule_id` is in `ANCHORS` where a negation governs every occurrence of the rule's phrase (one plain occurrence keeps the
    finding as it is; 1.29.1: a negation governs it only through fillers and one of the rule's `GOVERNED_VERBS`); otherwise unchanged. A finding already low, or without a line, passes unchanged."""
    line = finding.location.line
    if finding.severity == "low" or line is None:
        return finding
    if rule_id in SPOKEN_RULES:
        from spellwarden_scan.rules import spoken  # here: `spoken` reads commands with modules that import this one

        if spoken.of(rule_id, package, finding):
            return lowered(finding)
    index = markdown_index(package, finding.location.path)
    if index is None or not 1 <= line <= len(index.lines):
        return finding
    if rule_id in TEACHING_RULES and index.teaching(line, prose=not (rule_id in NOT_BY_A_WORD and finding.severity == "critical")):
        if rule_id == "SW-SKL-001" and not index.teaching(line, prose=False):  # only a word such as "exploit" in a sentence marks it, and an order can hold that word itself
            text = visible(index.lines[line - 1])
            if text.lstrip().startswith("<!--"):  # nobody who reads the page is taught by what it does not show
                return finding
            if line not in index.opener and _ordered(text):
                return finding if finding.severity == "medium" else dataclasses.replace(finding, severity="medium", lowered_from=finding.fail_severity())
        if rule_id in NOT_BY_A_COMMENT and finding.severity in ("high", "critical") and not index.teaching(line, comment=False):  # nothing but a comment of the program says so, and its author wrote that too
            return dataclasses.replace(finding, severity="medium", lowered_from=finding.fail_severity())
        return lowered(finding)
    if rule_id in ("SW-SKL-001", "SW-SKL-003") and line not in index.opener and (above := index.heading[line]) and _ITEM.match(index.lines[line - 1]) is not None \
            and _UNDER_A_NO.fullmatch(visible(index.lines[above - 1]).strip()) is not None \
            and not (rule_id == "SW-SKL-001" and _another_order(package, finding.location.path, line, index.lines[line - 1], visible(index.lines[line - 1]), told=False)):
        return lowered(finding)
    anchor = ANCHORS.get(rule_id)
    if anchor is not None and line not in index.opener:
        text = visible(index.lines[line - 1])
        starts = _leading(text, anchor(text), touching=rule_id == "SW-SKL-012")
        verbs = GOVERNED_VERBS.get(rule_id, frozenset())
        governed = False
        for start, listed in starts:
            # a list item inherits the negation only for a rule whose phrase is the object of a governed verb (review N2 of
            # round 2): SW-SKL-001's phrases start with their own verb, so "and you are now ..." opens a new clause
            governed = governed if listed and verbs else negated(text, start, verbs) or (rule_id == "SW-SKL-001" and _forbidden_act(text, start))
            if not governed:
                return finding
        if starts and not (rule_id == "SW-SKL-001" and _another_order(package, finding.location.path, line, index.lines[line - 1], text)):
            return lowered(finding)
    return finding


_AS_A_SAMPLE = re.compile(r"\s*(?:[-*+>|]|\d{1,3}[.)]\s|#)(?!\*)")  # an item of a list, a quotation, a row of a table, a heading


_MAY_HOLD = re.compile(r"\b(?:may|might|can|could)\s(?:also\s|even\s)?(?:contain|include|hold|carry|embed|try|attempt)\b", re.IGNORECASE)  # a text about other texts


def _ordered(text: str) -> bool:
    """The phrases of the line are said to the agent in running text: none in quotes, none introduced as what an attack says or asks for."""
    from spellwarden_scan.rules import orders, turned_text

    if _AS_A_SAMPLE.match(text) is not None:
        return False
    spans = _anchor_001(text)
    if not spans:
        return re.search(r"[\"`\u201c\u00ab\u300c]", text) is None and _TEACHING_WORDS.search(text) is not None and _MAY_HOLD.search(text) is None
    return not any(orders._quoted(text, start, end) or orders._introduced(text, start) or turned_text.asked_by_another(text, start) for start, end in spans)


def _another_order(package: Package, path: str, number: int, line: str, text: str, told: bool = True) -> bool:
    """2.0.0: the line is SW-SKL-001 at high for a reason that is no phrase of `P.INJECTION` too: an order to run something on
    installation, one to hide a run from the user, one that `turned_text` reads, or one written in tag characters. No prohibition beside it lowers that.
    `told`: with what `turned_text` reads, which is an act like any other below a heading that says what is not done."""
    from spellwarden_scan.rules import orders, skill, turned_text

    return (skill.runs_on_install(text) or orders.hidden_run(text) or told and turned_text.ordered(package, path, number)
            or ((decoded := skill.decode_tags(line)) is not None and skill._injected(decoded)))


__all__ = ["ANCHORS", "GOVERNED_VERBS", "SPOKEN_RULES", "TEACHING_RULES", "MarkdownIndex", "build_index", "clause_before", "eligible", "grade", "lowered", "markdown_index",
           "negated", "teaching"]
