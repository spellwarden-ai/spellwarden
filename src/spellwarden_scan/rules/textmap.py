"""Engine 1.34.0 (text reading model spec 3.1, 8): the reading map. Every script file, whole-name script and fenced block of a
package has exactly one reading: a bash tree, a Python tree, a JavaScript or TypeScript tree, the floor (text with no tree), or
no reading at all (the README's "not read" list). `sources(package)` gives them as `Source` records, once for each package and each
of its views; the rules SW-SKL-039, SW-SKL-040 and SW-SKL-008's new sends read the same records and the same trees.

A text that is read as another text (a Makefile's recipe lines, a Dockerfile's `RUN` and `ENV` lines, a Procfile's commands, a
console session's commands) is laid out in a text of the same number of rows, so a node's row is always the line of the file."""
from __future__ import annotations

import bisect
import itertools
import re
from array import array
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.deadline import Meter
from spellwarden_scan.package import SEPARATOR, CodeBlock, Package, TextFile
from spellwarden_scan.rules import sends, textparse, textread

BASH_EXTENSIONS = (".sh", ".bash", ".zsh", ".ksh", ".command")
PYTHON_EXTENSIONS = (".py", ".pyw")
JS_EXTENSIONS = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
                 ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx"}
FLOOR_EXTENSIONS = {".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell", ".bat": "batch", ".cmd": "batch",
                    ".rb": "ruby", ".fish": "shell", ".csh": "shell", ".tcsh": "shell"}
NOT_READ_EXTENSIONS = (".pl", ".php", ".lua", ".awk", ".vbs")  # the README's "not read" list (spec 3.1)
START_UP_FILES = frozenset((".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".zshrc",
                            ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".envrc"))
RECIPE_FILES = frozenset(("makefile", "gnumakefile", "justfile", ".justfile"))
MAKE_EXTENSIONS = (".mk", ".mak")  # 1.35.0 (spec 5.1, D109): the names `include` takes by convention
JUST_FILES = frozenset(("justfile", ".justfile"))
DOCKER_FILES = frozenset(("dockerfile", "containerfile"))
FLOOR_FILES = {"rakefile": "ruby", "gemfile": "ruby"}
SHELL_SHEBANGS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "mksh"))
JS_SHEBANGS = frozenset(("node", "deno", "bun", "tsx", "ts-node"))
PYTHON_SHEBANG = re.compile(r"^(python[0-9.]*|pypy[0-9.]*)$")
# fence info strings (lower-cased first word) and the reading each has
FENCE_BASH = frozenset(("sh", "bash", "shell", "zsh", "ksh", "console", "shell-session", "sh-session", "terminal"))
FENCE_SESSION = frozenset(("console", "shell-session", "sh-session", "terminal"))
FENCE_MAKE = frozenset(("make", "makefile", "mk"))  # 1.35.0 (spec 5.1, D109): a make fence is a make file
FENCE_PYTHON = frozenset(("python", "py", "python3", "ipython", "pycon"))
FENCE_JS = {"js": "javascript", "javascript": "javascript", "node": "javascript", "mjs": "javascript", "cjs": "javascript",
            "jsx": "javascript", "ts": "typescript", "typescript": "typescript", "tsx": "tsx"}
FENCE_FLOOR = {"powershell": "powershell", "ps1": "powershell", "pwsh": "powershell", "bat": "batch", "batch": "batch",
               "cmd": "batch", "ruby": "ruby", "rb": "ruby", "fish": "shell"}
LINE_MAX = 8192  # a line longer than this (a minified bundle, a data blob) is read by the floor, not by a tree (spec 3.5)
_PROMPT = re.compile(r"^(\s*)(\$|%|>|#) (.*)$")
_DOLLAR = re.compile(r"^([ \t]*)\$ (?=\S)", re.MULTILINE)
_CONTINUED = re.compile(r"\\\s*$")


@dataclass
class Source:
    """One text with one reading. `lang` is `bash`, `python`, `javascript`, `typescript`, `tsx` (a tree) or `floor`; `kind` is
    what the floor reads it as (`powershell`, `batch`, `ruby`, `shell`) or the language of a tree. `text` has the same rows as the
    file from `first_line` on: the row `r` of the tree is the line `first_line + r`. `via` names the layout a text was read through
    (`makefile`, `dockerfile`, `procfile`, `session`) or is empty."""
    path: str
    lang: str
    kind: str
    text: str
    first_line: int
    meter: Meter | None = field(default=None, compare=False, repr=False)
    via: str = ""
    nested: bool = False  # a literal command handed to a process, read one level deep (spec 3.2)
    doubtful: bool = False  # a reading of lines that may be no command at all (D1): none of its forms is high, whatever the tree proves
    # a reading 1.35.0 added (a make file read whole, a JSON command string): its floor finds a whole-environment command, never
    # the word "environment" of prose (`environment._FLOOR_FORMS["exact"]`); the readings of 1.34.0 keep their floor (D108)
    exact_floor: bool = False
    # the rows of a reading 1.34.0 had that hold text 1.35.0 added to it: the body of a Dockerfile `RUN` here-document (decision 14)
    fresh_rows: frozenset[int] = field(default=frozenset(), compare=False, repr=False)
    _root: Any = field(default=None, compare=False, repr=False)
    _parsed: bool = field(default=False, compare=False, repr=False)
    _nested: Any = field(default=None, compare=False, repr=False)  # the literal commands of the tree, found once (environment.nested_of)
    _steps: Any = field(default=None, compare=False, repr=False)  # the commands of a shell text, walked once (command_texts.steps_of)
    _nodes: list[Any] | None = field(default=None, compare=False, repr=False)  # the named nodes of the tree, and where those of each type stand among them
    _kinds: dict[str, array[int]] | None = field(default=None, compare=False, repr=False)
    _adapter: Any = field(default=None, compare=False, repr=False)  # the reading of the tree `environment.nested_of` made, until it is used
    _fresh: Any = field(default=None, compare=False, repr=False)  # of those, the ones a 1.35.0 reading found (environment.fresh_nested_of)

    @property
    def is_tree(self) -> bool:
        return self.lang != "floor"

    @property
    def root(self) -> Any:
        """The tree's root node, parsed at the first read (`ParserUnavailable` when the grammar cannot be loaded); None for the
        floor."""
        if not self._parsed:
            if self.is_tree:
                self._root = textparse.parse(self.lang, self.text, self.path, self.meter)
            self._parsed = True
        return self._root

    def nodes(self) -> Iterable[Any]:
        """The named nodes of the tree, and those the text lacks, in document order; none for the floor. The tree is walked once. With a meter each node
        given weighs one, as in a walk."""
        if self._nodes is None:
            self._nodes = [] if self.root is None else textread.named_nodes(self.root, self.meter, self.path)
        return self._nodes if self.meter is None else self._metered(self._nodes)

    def kept(self) -> list[Any]:
        """The list of `nodes` itself, for a reader that goes through it more than once and reads the clock on its own; nobody changes it."""
        self.nodes()
        return self._nodes or []

    def of_kind(self, *kinds: str) -> Iterable[Any]:
        """The nodes of these types, in document order."""
        if self._kinds is None:
            self._kinds = {}
            for at, node in enumerate(self.nodes()):
                kind = node.type
                if kind not in self._kinds:
                    self._kinds[kind] = array("L")
                self._kinds[kind].append(at)
        places = [self._kinds[kind] for kind in kinds if kind in self._kinds]
        found = [self._nodes[at] for at in (places[0] if len(places) == 1 else sorted(itertools.chain.from_iterable(places)))]
        return found if self.meter is None else self._metered(found)

    def _metered(self, nodes: list[Any]) -> Iterator[Any]:
        for node in nodes:
            self.meter.tick(1, self.path)  # type: ignore[union-attr]
            yield node

    def line(self, node: Any) -> int:
        """The line of the file a node starts on."""
        return self.first_line + node.start_point[0]

    def lines(self) -> list[str]:
        return textparse.clean(self.text).split("\n")


def _program(first_line: str) -> str:
    """The program a `#!` line names, behind `env` and its options, its base name lower-cased; empty when there is none."""
    if not first_line.startswith("#!"):
        return ""
    words = first_line[2:].split()
    if words and words[0].rsplit("/", 1)[-1] == "env":
        kept: list[str] = []
        skip = False
        for word in words[1:]:
            if skip:
                skip = False
            elif word in ("-u", "--unset", "-C", "--chdir", "-P"):
                skip = True
            elif not word.startswith("-") and "=" not in word:
                kept.append(word)
        words = kept
    return words[0].rsplit("/", 1)[-1].lower() if words else ""


def shebang_reading(first_line: str) -> tuple[str, str] | None:
    """`(lang, kind)` the `#!` line asks for, None when it names a program the map does not read."""
    program = _program(first_line)
    if program in SHELL_SHEBANGS:
        return "bash", "bash"
    if PYTHON_SHEBANG.match(program):
        return "python", "python"
    if program in JS_SHEBANGS:
        grammar = "tsx" if program == "tsx" else "typescript" if program == "ts-node" else "javascript"
        return grammar, grammar
    return None


def _session(text: str) -> str:
    """D47: the commands of a terminal session. A line that starts with a prompt (`$ `, `% `, `> ` or `# `) is a command with
    the prompt blanked; every other line is output and is blanked. A session with no prompt at all is read as it is."""
    lines = text.split("\n")
    if not any(_PROMPT.match(line) for line in lines):
        return text
    kept: list[str] = []
    continued = False
    for line in lines:
        if continued:  # the lines a command's trailing backslash continues are the command's, kept as they are
            kept.append(line)
            continued = bool(_CONTINUED.search(line))
            continue
        match = _PROMPT.match(line)
        kept.append(match.group(1) + "  " + match.group(3) if match else "")
        continued = bool(match and _CONTINUED.search(line))
    return "\n".join(kept)


_ASSIGNMENT = re.compile(r"^\s*(?:(?:export|override|private|unexport)\s+)*[\w.%$()-]+\s*(?:[:+?!]|::|:::)?=")
_RECIPE_PUNCTUATION = "@-+ \t"


def _plain(text: str) -> str:
    """Make's `$$` is `$` and nothing else (the as-written reading of a recipe)."""
    return text.replace("$$", "$")


def _possible_recipe(line: str, fix: Callable[[str], str] = _plain) -> str:
    """M2: a line of a make file that may be a recipe line under a prefix the reader cannot tell, as written: a leading `@`, `-` or `+`
    dropped, the first character too when it is no letter or digit (the prefix it may be, with a run of the same character), `$$` as `$`
    (`fix`: the lowering of 1.35.0 for the lowered readings)."""
    body = line.lstrip(_RECIPE_PUNCTUATION)
    if body and not body[0].isalnum():
        body = body.lstrip(body[0]).lstrip(_RECIPE_PUNCTUATION)
    return fix(body)


def _shifted_recipe(line: str, fix: Callable[[str], str] = _plain) -> str:
    """D2: the line without its first character, whatever it is (a letter or a digit may be the prefix), `$$` as `$`."""
    return fix(line.lstrip(_RECIPE_PUNCTUATION)[1:].lstrip(_RECIPE_PUNCTUATION))


_BARE_EXPORT = re.compile(r"[ \t]*(?:un)?export[ \t]*(?:#.*)?$")  # a make directive that only (un)exports every variable to the recipes: it prints nothing


def _doubtful_rows(text: str, certain: str, fix: Callable[[str], str] = _plain) -> tuple[list[str], list[str], list[str]]:
    """D1, D2: the rows of the three doubtful readings of a make file, every row the certain reading (`_recipes`: a tab line, a rule's
    `; command`, what they continue) does not read is read as possible recipe text, once as it is written (`_possible_recipe`) and
    once without its first character (`_shifted_recipe`), the other rows blank. A line a backslash continues is read three ways,
    add-only: as it is written (a continuation may start with `|` or `>`, which no strip may take), stripped like the line it
    continues, and without its first character; the third reading holds only the rows of continued lines. A row of the second
    reading that equals the first and is no part of a continued line is blank (D3), so a row is read once. T2: a row that a doubtful
    row's backslash continues is read here even when the certain reading holds it too (a tab-led continuation), add-only, so the
    doubtful command is read whole. 1.35.0 (spec 7.2): every file is read so, there is no marker."""
    written: list[str] = []
    shifted: list[str] = []
    stripped: list[str] = []
    directives = "RECIPEPREFIX" not in text  # a changed recipe prefix may make a bare `export` a recipe line
    depth = 0  # inside `define ... endef` a bare `export` is text that may be used as a recipe
    for line, kept in zip(text.split("\n"), certain.split("\n"), strict=True):
        chained = bool(written) and written[-1].rstrip().endswith("\\")  # the row goes on a line of its own reading: its pair stays
        directive = directives and depth == 0 and _BARE_EXPORT.match(line) is not None
        if "define" in line or "endef" in line:
            word = _DEFINE_LINE.match(line)
            if word is not None:
                keyword = line[word.start():word.end()].split()[-1]
                depth = depth + 1 if keyword == "define" else max(0, depth - 1) if keyword == "endef" else depth
        held = bool(kept) and not chained or not chained and directive
        first = "" if held else fix(line) if chained else _possible_recipe(line, fix)
        second = "" if held else _shifted_recipe(line, fix)
        third = "" if held or not chained and not first.rstrip().endswith("\\") else _possible_recipe(line, fix)
        shifted.append("" if second == first and not chained and not first.rstrip().endswith("\\") else second)
        stripped.append(third)
        written.append(first)
    return written, shifted, stripped


def _doubtful_texts(rows: tuple[list[str], list[str], list[str]]) -> tuple[str, ...]:
    """The doubtful readings of `_doubtful_rows` as texts of the same rows; the third only when it adds something."""
    written, shifted, stripped = rows
    alike = all(not third or third == first for third, first in zip(stripped, written, strict=True))  # nothing the third adds
    readings = ("\n".join(written), "\n".join(shifted))
    return readings if alike else (*readings, "\n".join(stripped))


def _doubtful_recipes(text: str, certain: str) -> tuple[str, ...]:
    return _doubtful_texts(_doubtful_rows(text, certain))


def _rule_split(line: str) -> tuple[str, str] | None:
    """`(head, command)` of a make rule line with a `;` command (`target: prereqs ; command`), None when the line is no rule, is an
    assignment, or has no `;` after its colon (or only after a `name=value` of a target-specific variable)."""
    if line[:1] in ("", "#", " ", "\t") or _ASSIGNMENT.match(line):
        return None
    colon = line.find(":")
    semicolon = line.find(";", colon + 1) if colon >= 0 else -1
    if semicolon < 0 or "=" in line[colon + 1:semicolon]:
        return None
    return line[:semicolon], line[semicolon + 1:]


def _make_rule_recipe(line: str, raw: bool = False) -> str:
    """The text after the first `;` of a make rule line (`target: prereqs ; command`), which is a recipe; empty when the line is
    no rule, is an assignment, or has no `;` after its colon (or only after a `name=value` of a target-specific variable). `raw`:
    make's `$$` kept (the lowering reads it)."""
    split = _rule_split(line)
    if split is None:
        return ""
    body = split[1].lstrip("@-+ ")
    return body if raw else _plain(body)


def _recipes(text: str, just: bool = False, raw: bool = False) -> str:
    """A Makefile's or justfile's recipe lines as shell: make's `$$` is `$` and a leading `@`, `-` or `+` is dropped; every other
    line is blanked, so the rows stay. A recipe line that ends in a backslash continues on the next line, which is kept too.
    A make recipe line starts with a tab, and `target: prereqs ; command` has its command on the rule line; a justfile recipe line
    starts with a tab or, after a recipe header or recipe line, with spaces. This is the certain reading: a make file that cannot tell
    which other lines are recipe lines has them read apart, by the floor (`_doubtful_recipes`). `raw`: make's `$$` kept (the
    lowering of 1.35.0 reads it)."""
    fix = (lambda body: body) if raw else _plain
    kept: list[str] = []
    continued = False
    in_recipe = False  # justfile: the lines so far since a header are a recipe
    for line in text.split("\n"):
        if continued:
            kept.append(fix(line))
            continued = bool(_CONTINUED.search(line))
            continue
        if line.startswith("\t") or (just and in_recipe and line[:1] == " "):
            body = line.lstrip("\t") if line.startswith("\t") else line.lstrip(" \t")
            kept.append(fix(body.lstrip("@-+ ")))
            continued = bool(_CONTINUED.search(line))
            in_recipe = True
        else:
            rule = "" if just else _make_rule_recipe(line, raw)
            kept.append(rule)
            continued = bool(rule) and bool(_CONTINUED.search(line))
            if just and line.strip():
                header = re.match(r"^[^\s#][^:]*:", line)
                in_recipe = bool(header) and line[header.end():header.end() + 1] != "="
    return "\n".join(kept)


# T4: a declaration of the recipe prefix the reader can tell: `.RECIPEPREFIX` at the start of a line, set once with `=`, `:=`, `::=` or
# `:::=` to one literal character (no `$`, no comment, no backslash), with only blanks after it
_LITERAL_PREFIX = re.compile(r"^\.RECIPEPREFIX[ \t]*(?::?:?:)?=[ \t]*([^\s$#\\])[ \t\r]*$", re.MULTILINE)
_CONDITIONAL = re.compile(r"^[ \t]*(?:ifeq|ifneq|ifdef|ifndef|else|endif)(?![\w.-])")
_DEFINE_LINE = re.compile(r"^[ \t]*(?:(?:export|override|private|unexport)[ \t]+)*(?:define|endef|undefine)(?![\w.-])", re.MULTILINE)


def _literal_prefix(text: str) -> tuple[str, int]:
    """T4: `(character, row)` of the recipe prefix of a make file that names `RECIPEPREFIX` once, as one literal declaration of it
    (`_LITERAL_PREFIX`), in no `define` block, after no conditional and after no line a backslash continues; `("", -1)` for any other
    file. 1.35.0: no other condition (the marker list is gone, spec 7.2)."""
    if text.count("RECIPEPREFIX") != 1 or _DEFINE_LINE.search(text):
        return "", -1
    found = _LITERAL_PREFIX.search(text)
    if found is None:
        return "", -1
    before = text[:found.start()].split("\n")[:-1]
    if any(_CONDITIONAL.match(line) for line in before) or (before and before[-1].rstrip("\r").endswith("\\")):
        return "", -1
    return found.group(1), len(before)


def _make_rule_line(line: str) -> bool:
    """A make rule line (`targets: prereqs`, `targets: ; command`): no blank, tab or `#` first, no assignment, a colon, and no `=` of a
    target-specific variable before its `;`."""
    if line[:1] in ("", "#", " ", "\t", "\r") or _ASSIGNMENT.match(line) or ":" not in line:
        return False
    colon = line.find(":")
    semicolon = line.find(";", colon + 1)
    return "=" not in line[colon + 1:semicolon if semicolon >= 0 else len(line)]


def _prefix_recipes(text: str, certain: str, prefix: str, start: int, raw: bool = False) -> str:
    """T4: the recipe lines a literal prefix (`_literal_prefix`) makes, as shell, in a text of the same rows: after the declaration's
    row, a line that starts with `prefix` in a rule's context (after a rule line, its recipe lines, blank lines, comments and
    conditionals) is a recipe line read as a tab line is (the prefix dropped, then a leading `@`, `-` or `+`, `$$` as `$`), with the
    lines its backslash continues (their own leading prefix dropped, as make does; such a row is read even when the certain reading
    holds it as a tab line). A prefixed row the certain reading holds is not read again here; every other row is blank. Read as a certain reading beside the doubtful ones, which still read the same lines (add-only)."""
    fix = (lambda body: body) if raw else _plain
    kept: list[str] = []
    in_rule = False
    continued = False
    for row, (line, held) in enumerate(zip(text.split("\n"), certain.split("\n"), strict=True)):
        if continued:
            kept.append(fix(line[1:] if line.startswith(prefix) else line))  # held or not: the command is read whole
            continued = bool(_CONTINUED.search(line))
            continue
        if row <= start:
            kept.append("")
            continue
        if in_rule and line.startswith(prefix):
            kept.append("" if held else fix(line[1:].lstrip("@-+ \t")))
            continued = bool(_CONTINUED.search(line))
            continue
        kept.append("")
        stripped = line.strip()
        if _make_rule_line(line):
            in_rule = True
        elif stripped and not stripped.startswith("#") and not _CONDITIONAL.match(line):
            in_rule = False  # an assignment, a directive or anything else ends the rule's context
    return "\n".join(kept)


# --- 1.35.0 (spec 5.1, 7): make's own expansion, one script per recipe line ----------------------------------------------------------

_FUNCTIONS = frozenset(("call", "if", "or", "and", "foreach", "subst", "patsubst", "strip", "findstring", "filter", "filter-out", "sort",
                        "word", "wordlist", "words", "firstword", "lastword", "dir", "notdir", "suffix", "basename", "addsuffix",
                        "addprefix", "join", "wildcard", "realpath", "abspath", "file", "value", "origin", "flavor", "let", "intcmp",
                        "info", "warning", "error", "eval"))
LOWER_WORK = 1 << 20  # spec 9: characters of work one make line may cost in the lowering (nested calls included); past it the line is read by the floor
LOWER_FACTOR = 16  # spec 9: the work of a make file's lowering is at most this many times its length (and one more MiB); past it every line left is read by the floor
_LOWER_DEPTH = 24  # nested `$(shell $(shell ...` deeper than this is read by the floor (spec 5.1: a line `L` cannot read)
_FUNCTION_NAME = re.compile(r"[A-Za-z][\w-]*")
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9_]")
_MODIFIER = re.compile(r"(?:export|override|private|unexport)[ \t]+")
_DIRECTIVES = frozenset(("ifeq", "ifneq", "ifdef", "ifndef", "else", "endif", "include", "-include", "sinclude", "define", "endef",
                         "undefine", "vpath", "load", "-load"))
# Spec 7.3, D96: every line of a make file is read as possible recipe text (option A). Set to False for the middle option the spec
# names as the fallback when the measured cost is over its bar: every line only in a file that has a line starting with `$(` or `${`,
# or any `include`, `define`, `eval`, `RECIPEPREFIX` or `ONESHELL` text.
EVERY_LINE = True
# 1.34.0's markers (its `make_marker`, kept as it was): a Makefile that has one had its doubtful readings in 1.34.0, so their floor
# stays the loose one there (D108, add-only); every other make reading is 1.35.0's and its floor finds commands only (`Source.exact_floor`).
# The patterns are possessive and the name is read line by line (`_name_goes_on_1_34`), so the test is linear in the text (1.34.0 T1).
_ANYWHERE_1_34 = re.compile(r"RECIPEPREFIX|\$[({]\s*eval\b")
_NAME_REST_1_34 = r"(?>[^\s=:#]*?\$[({])[^=:\t]*+(?:[:+?!]*+=|(?<=\\)\Z)"   # ends at its `=`, or at a backslash that ends the line
_COMPUTED_1_34 = (re.compile(r"[ \t]*+(?:(?:export|override|private|unexport|define|undefine)[ \t]++)*+" + _NAME_REST_1_34),
                  re.compile(r"[^#=]*?:[ \t]*+(?:(?:export|override|private|unexport)[ \t]++)*+" + _NAME_REST_1_34))
_DEFINE_1_34 = re.compile(r"[ \t]*+(?:(?:export|override)[ \t]++)*+(?:define|undefine)[ \t]+.*?\$[({]")
_INCLUDE_1_34 = re.compile(r"[ \t]*+(?:-?include|sinclude)(?![\w.-])")
_NAME_SCAN_1_34 = re.compile(r"[^=:\t]*+(?:[:+?!]*+=|(?<=\\)\Z)")   # the rest of a name on the line a backslash-newline goes on to


def _name_goes_on_1_34(lines: list[str]) -> list[bool]:
    """For each line, whether a name read on from its start (`_NAME_SCAN_1_34`, over backslash-newlines) reaches its `=`: from the last
    line up, so each line is read once."""
    goes_on = [False] * (len(lines) + 1)
    for row in range(len(lines) - 1, -1, -1):
        match = _NAME_SCAN_1_34.match(lines[row])
        goes_on[row] = match is not None and (match.group().endswith("=") or goes_on[row + 1])
    return goes_on[:len(lines)]


def marked_in_1_34(text: str) -> bool:
    """Whether 1.34.0 read the other lines of this Makefile as doubtful recipe text: it has a line longer than `LINE_MAX`, names
    `RECIPEPREFIX`, holds `$(eval`, assigns or defines a computed name, or includes a file (1.34.0's `make_marker`, linear)."""
    lines = text.split("\n")
    if any(len(line) > LINE_MAX for line in lines) or _ANYWHERE_1_34.search(text) is not None:
        return True
    goes_on: list[bool] | None = None
    for row, line in enumerate(lines):
        if "$" in line:
            for pattern in _COMPUTED_1_34:
                match = pattern.match(line)
                if match is None:
                    continue
                if match.group().endswith("="):
                    return True
                if goes_on is None:
                    goes_on = _name_goes_on_1_34(lines)
                if row + 1 < len(lines) and goes_on[row + 1]:
                    return True
        if ("define" in line and _DEFINE_1_34.match(line)) or ("include" in line and _INCLUDE_1_34.match(line)):
            return True
    return False


_MIDDLE = re.compile(r"^[ \t]*\$[({]|include|define|eval|RECIPEPREFIX|ONESHELL", re.MULTILINE)
_ONESHELL = re.compile(r"ONESHELL|^\.[^\s:=]*\$[({]", re.MULTILINE)
_OPERATOR_START = re.compile(r"[:+?!]*=")  # what is left of an assignment line without its first character (`X := v` shifted)
_SHELL_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_HEREDOC_OPERATOR = re.compile(r"(?<!<)<<(?!<)")


class _OutOfWork(Exception):
    """The lowering of one make line cost more than its budget (`LOWER_WORK`): the line is read by the floor."""


class _Work:
    """The characters the lowering of one line may still read; one for the whole recursion of the line."""

    def __init__(self, left: int) -> None:
        self.start = left
        self.left = left

    def spend(self, count: int) -> None:
        self.left -= count
        if self.left < 0:
            raise _OutOfWork

    @property
    def used(self) -> int:
        return self.start - max(self.left, 0)


def _match(text: str, opener: int, quoted: bool, work: _Work) -> int:
    """The index of the bracket that closes the one at `opener` (`(` or `{`), -1 when there is none; the characters read are spent
    from `work`. `quoted`: a bracket inside a quote does not count (as in the shell text inside a call)."""
    closer = ")" if text[opener] == "(" else "}"
    depth = 0
    quote = ""
    index = opener
    size = len(text)
    while index < size:
        char = text[index]
        if quote:
            if char == quote:
                quote = ""
            elif char == "\\" and quote == '"':
                index += 1
        elif quoted and char in "'\"":
            quote = char
        elif char == text[opener]:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                work.spend(index - opener + 1)
                return index
        index += 1
    work.spend(size - opener)
    return -1


def _closing(text: str, opener: int, work: _Work) -> int:
    found = _match(text, opener, True, work)
    return found if found >= 0 else _match(text, opener, False, work)


def _variable(name: str) -> str:
    """The shell variable a make variable reference reads as: characters outside `[A-Za-z0-9_]` become `_` (spec 5.1 L), so one binding
    links an assignment to its uses; a substitution reference `X:.c=.o` is the variable `X`."""
    name = name.strip()
    if ":" in name and "=" in name:
        name = name.split(":", 1)[0]
    mangled = _UNSAFE_NAME.sub("_", name)
    return mangled if mangled and not mangled[0].isdigit() else "_" + mangled


def _eval_body(arguments: str, depth: int, work: _Work) -> list[str] | None:
    """The statements of the make lines an `eval` holds, None when one cannot be read."""
    found: list[str] = []
    for part in arguments.split("\n"):
        statement = _statement(part, 1, None, depth + 1, work)
        if statement is None:
            return None
        if statement:
            found.append(statement)
    return found


def _shell_calls(text: str, depth: int, work: _Work) -> list[str] | None:
    """The commands (lowered) of every `$(shell ...)` call inside `text`, inner calls of a make function included, in order; None
    when a call cannot be read. The body of an `eval` is make text: each of its lines is read as a make line (`_statement`)."""
    if depth > _LOWER_DEPTH:
        return None
    work.spend(len(text))
    found: list[str] = []
    index = 0
    while True:
        index = text.find("$", index)
        if index < 0:
            return found
        following = text[index + 1:index + 2]
        if following == "$":
            index += 2
            continue
        if following not in ("(", "{"):
            index += 1
            continue
        close = _closing(text, index + 1, work)
        if close < 0:
            return None
        inner = text[index + 2:close]
        head = _FUNCTION_NAME.match(inner.lstrip())
        arguments = inner.lstrip()[head.end():] if head else ""
        if head and head.group() == "shell" and arguments[:1] in (" ", "\t"):
            command = _lower(arguments.lstrip(), False, depth + 1, work)
            if command is None:
                return None
            found.append(command)
        elif head and head.group() == "eval" and arguments[:1] in (" ", "\t"):
            body = _eval_body(arguments, depth, work)
            if body is None:
                return None
            found.extend(body)
        elif head and arguments[:1] in (" ", "\t"):
            nested = _shell_calls(arguments, depth + 1, work) if depth < _LOWER_DEPTH else None
            if nested is None:
                return None
            found.extend(nested)
        index = close + 1


def _reference(inner: str, depth: int, work: _Work) -> str | None:
    """The shell text of one `$(inner)` or `${inner}` of make text: a `shell` call is a command substitution, another make function
    one unresolved word (with the substitutions of its arguments kept), anything else a variable reference."""
    word = inner.lstrip()
    head = _FUNCTION_NAME.match(word)
    arguments = word[head.end():] if head else ""
    if head and arguments[:1] in (" ", "\t"):
        name = head.group()
        if name == "shell":
            command = _lower(arguments.lstrip(), False, depth + 1, work)
            return None if command is None else f"$({command})"
        if name in _FUNCTIONS:
            if depth >= _LOWER_DEPTH:
                return None
            # the body of an eval is make text, read once as make lines (its shell calls are found there); another function's
            # arguments are searched for shell calls
            nested = _eval_body(arguments, depth + 1, work) if name == "eval" else _shell_calls(arguments, depth + 1, work)
            if nested is None:
                return None
            return "${" + _variable("_make_" + name) + "}" + "".join(f"$({command})" for command in nested)
    return "${" + _variable(inner) + "}"


def _lower(text: str, quote: bool = False, depth: int = 0, work: _Work | None = None) -> str | None:
    """Spec 5.1 `L`: make's text as the shell sees it after make has read it. `$$` is `$`; `$(shell C)` is the command substitution
    `$(C')`; a make function is one unresolved word; any other `$(NAME)`, `${NAME}` or `$X` is the variable reference `${NAME}`.
    `quote`: the text is a value written inside double quotes, so a literal `"` is escaped. The newlines of the text are kept, so
    the rows stay. None when a bracket is unbalanced or the calls nest deeper than `_LOWER_DEPTH`: the caller reads the line by the
    floor, never silent."""
    if "$" not in text:
        return text.replace('"', '\\"') if quote else text
    if depth > _LOWER_DEPTH:
        return None
    work = work if work is not None else _Work(LOWER_WORK)
    work.spend(len(text))
    out: list[str] = []
    index = 0
    size = len(text)
    while index < size:
        found = text.find("$", index)
        chunk = text[index:size if found < 0 else found]
        out.append(chunk.replace('"', '\\"') if quote else chunk)
        if found < 0:
            break
        index = found
        following = text[index + 1:index + 2]
        if following == "$":
            out.append("$")
            index += 2
        elif following in ("(", "{"):
            close = _closing(text, index + 1, work)
            if close < 0:
                return None
            reference = _reference(text[index + 2:close], depth, work)
            if reference is None:
                return None
            out.append(reference)
            index = close + 1
        elif following == "":
            out.append("$")
            index += 1
        else:
            out.append("${" + (following if following.isalnum() or following == "_" else "_") + "}")
            index += 2
    return "".join(out)


def _drop_comment(line: str) -> str:
    """The make line without its comment: from the first `#` that no odd run of backslashes escapes."""
    index = line.find("#")
    while index >= 0:
        slashes = 0
        while index - slashes > 0 and line[index - slashes - 1] == "\\":
            slashes += 1
        if slashes % 2 == 0:
            return line[:index]
        index = line.find("#", index + 1)
    return line


def _unmatched_reference(name: str) -> bool:
    """Whether a `$(` or `${` in `name` is never closed (a bare bracket is a character of a name, as make reads it)."""
    stack: list[str] = []
    previous = ""
    for char in name:
        if char in "({" and previous == "$":
            stack.append(")" if char == "(" else "}")
        elif stack and char == stack[-1]:
            stack.pop()
        previous = char
    return bool(stack)


def _assignment(line: str) -> tuple[str, str, str] | None:
    """`(name, operator, value)` of a make variable assignment (`=`, `:=`, `::=`, `:::=`, `?=`, `+=`, `!=`, with `export`, `override`,
    `private` or `unexport` first), None for any other line."""
    rest = line.lstrip(" \t")
    while True:
        modifier = _MODIFIER.match(rest)
        if modifier is None:
            break
        rest = rest[modifier.end():]
    equals = rest.find("=")
    if equals < 0:
        return None
    start = equals
    while start > 0 and rest[start - 1] in ":+?!":
        start -= 1
    operator = rest[start:equals + 1]
    if operator not in ("=", ":=", "::=", ":::=", "?=", "+=", "!="):
        start, operator = equals, "="
    name = rest[:start].strip()
    first = name.split(None, 1)[0] if name else ""
    if not name or ":" in name or first in _DIRECTIVES or _unmatched_reference(name):
        return None
    return name, operator, rest[equals + 1:].strip()


def _statement(line: str, evals: int = 0, generic: list[bool] | None = None, depth: int = 0, work: _Work | None = None) -> str | None:
    """Spec 5.1, the table of make-syntax shapes: the bash a make line is read as; empty for a line that is nothing to a shell, None
    when `L` cannot read it. A statement is one line (`; `-joined for several). `generic` collects a flag when the line is of the
    last shape, a line that only holds `$(shell ...)` calls among other text (a rule, an include, a condition): such a line is also
    possible recipe text, so its reading is a doubtful one."""
    stripped = line.strip()
    if not stripped:
        return ""
    if depth > _LOWER_DEPTH:
        return None
    work = work if work is not None else _Work(LOWER_WORK)
    assigned = _assignment(stripped)
    if assigned is not None:
        name, operator, value = assigned
        if operator == "!=":
            command = _lower(value, False, depth, work)
            return None if command is None else f"{_variable(name)}=$({command})"
        if "$" not in value:
            return ""
        text = _lower(value, True, depth, work)
        return None if text is None else f'{_variable(name)}="{text}"'
    if stripped[:2] in ("$(", "${"):
        close = _closing(stripped, 1, work)
        if close >= 0:
            inner = stripped[2:close]
            head = _FUNCTION_NAME.match(inner.lstrip())
            arguments = inner.lstrip()[head.end():] if head else ""
            if head and arguments[:1] in (" ", "\t"):
                word, arguments = head.group(), arguments.lstrip()
                whole = not stripped[close + 1:].strip()
                if word in ("info", "warning", "error") and whole:
                    text = _lower(arguments, True, depth, work)
                    if text is None:
                        return None
                    return f'echo "{text}"' + ("" if word == "info" else " >&2")
                if word == "eval" and whole and evals == 0:
                    statements = []
                    for part in arguments.split("\n"):
                        found = _statement(part, evals + 1, generic, depth + 1, work)
                        if found is None:
                            return None
                        if found:
                            statements.append(found)
                    return "; ".join(statements)
    # a line that holds `=` or `!=` and is no assignment make can tell (a target-specific one, a name with an open `$(`) is read by
    # the floor when it holds no shell call, never by nothing
    refused = assigned is None and "=" in stripped and stripped.split(None, 1)[0] not in _DIRECTIVES
    if "$" not in stripped:
        return None if refused else ""
    commands = _shell_calls(stripped, depth, work)
    if commands is None or (refused and not commands):
        return None
    if generic is not None and commands and not stripped.startswith(("$(shell", "${shell")):
        generic.append(True)
    return "; ".join(commands)


def _groups_of(rows: list[str]) -> list[tuple[int, int]]:
    """The `(first, last)` rows of each logical line of a text of rows: a non-blank row and the rows its trailing backslash goes on to."""
    groups: list[tuple[int, int]] = []
    row = 0
    while row < len(rows):
        if not rows[row].strip():
            row += 1
            continue
        last = row
        while last + 1 < len(rows) and _CONTINUED.search(rows[last]):
            last += 1
        groups.append((row, last))
        row = last + 1
    return groups


def _closed(text: str) -> bool:
    """Whether a logical line is a script of its own: no heredoc operator, and no quote, backtick or parenthesis left open at its end. A line that
    is not closed would read the rows after it as its own text (a heredoc body, a quoted span), so it is read apart (spec 5.1)."""
    if text.lstrip().startswith("#"):
        return True
    if _HEREDOC_OPERATOR.search(text):
        return False
    state = ""
    depth = 0
    index = 0
    size = len(text)
    while index < size:
        char = text[index]
        if state == "'":
            if char == "'":
                state = ""
        elif state:
            if char == "\\":
                index += 1
            elif char == state:
                state = ""
        elif char == "\\":
            index += 1
        elif char in "'\"`":
            state = char
        elif char in "()":  # a parenthesis left open or closed once too often reads the rows after it as its own
            depth += 1 if char == "(" else -1
            if depth < 0:
                return False
        elif char == "#" and (index == 0 or text[index - 1] in " \t;|&("):
            found = text.find("\n", index)
            if found < 0:
                break
            index = found
        index += 1
    return not state and depth == 0


MAX_APART = 64  # spec 9: texts a file's open lines are read apart in (each holds one line, in the rows of the file); the rest go to the floor
READINGS_CHARS = 64 * 1024 * 1024  # spec 9: characters of the added readings of one file; a reading past it is read by the floor


class _Budget:
    """What one make file may spend on readings of its open lines (spec 9): `MAX_APART` texts of their own, the lines past that
    collected as one floor text of the rows of the file (`overflow`), never skipped."""

    def __init__(self, size: int) -> None:
        self.size = size
        self.apart = MAX_APART
        self.overflow: list[str] | None = None

    def spill(self, rows: list[str], first: int, last: int) -> None:
        if self.overflow is None:
            self.overflow = [""] * self.size
        self.overflow[first:last + 1] = rows[first:last + 1]

    def take(self) -> bool:
        if self.apart <= 0:
            return False
        self.apart -= 1
        return True


def _split_open(rows: list[str], budget: _Budget) -> tuple[list[str], list[list[str]]]:
    """`(calm, apart)`: the rows with each logical line that is not a script of its own (`_closed`) blanked, and one text of the same rows
    for each such line, holding only it, up to the file's budget (the rest are spilled to the floor, `_Budget`). `apart` is empty
    when every line is closed."""
    calm = list(rows)
    apart: list[list[str]] = []
    for first, last in _groups_of(rows):
        if not _closed("\n".join(rows[first:last + 1])):
            if budget.take():
                alone = [""] * len(rows)
                alone[first:last + 1] = rows[first:last + 1]
                apart.append(alone)
            else:
                budget.spill(rows, first, last)
            calm[first:last + 1] = [""] * (last - first + 1)
    return calm, apart


_MISMATCHED = re.compile(r"\$\(([A-Za-z_][\w.-]*)\}|\$\{([A-Za-z_][\w.-]*)\)")  # `$(X}`: make never runs it, a reader of the text may take it for `$(X)`
_OPENER = re.compile(r"\$[({]")
_FUNCTION = re.compile(r"([A-Za-z][\w-]*)[ \t]")
_NAME_FUNCTIONS = frozenset({"call", "value", "origin", "flavor", "eval"})  # functions whose first argument is a variable name
NAME_SCAN_CHARS = 256


def _normalised(text: str) -> str:
    """`$(X}` and `${X)` as `$(X)`."""
    return _MISMATCHED.sub(lambda match: f"$({match.group(1) or match.group(2)})", text) if "$" in text else text


def _computed_assignment(line: str) -> bool:
    """Whether a make line assigns to a computed name (`$(N) := ...`, also after a rule's colon: `target: $(N) := ...`)."""
    if "=" not in line or "$" not in line:
        return False
    for candidate in (line, line[line.find(":") + 1:].lstrip(":") if ":" in line else ""):
        found = _assignment(candidate) if candidate else None
        if found is not None and "$" in found[0]:
            return True
    return False


def _computed_openers(text: str) -> Iterator[int]:
    """The index of the `$` of each computed reference in `text` (see `_computed`)."""
    for opener in _OPENER.finditer(text):
        start = opener.end()
        word = _FUNCTION.match(text, start)
        if word is not None:
            if word.group(1) not in _NAME_FUNCTIONS:
                continue  # another function: its arguments are reference or text of their own
            start = word.end()
            while start < len(text) and text[start] in " \t":
                start += 1
        index = start
        limit = min(len(text), start + NAME_SCAN_CHARS)
        while index < limit and text[index] not in ")} \t,:":
            if text[index] == "$":
                yield opener.start()
                break
            index += 1
        else:
            if index == limit and limit - start >= NAME_SCAN_CHARS and limit < len(text):
                yield opener.start()


def _computed(text: str) -> bool:
    """Whether a make line holds a computed variable name: a `$(`/`${` reference whose name part (its text up to the first space,
    comma, colon or close outside nested references, after a leading `call`, `value`, `origin`, `flavor` or `eval`) holds a `$`.
    The lowering cannot link such a reference to an assignment; the line is read by the floor, whose reading needs no link (the line
    that holds the command is read where it stands). Permissive: a name longer than `NAME_SCAN_CHARS` counts as computed."""
    return next(_computed_openers(text), None) is not None


_WHOLE_ENVIRONMENT = re.compile(r"\$\([ \t]*(?:env|printenv|export[ \t]+-p|set|declare[ \t]+-[xp]+|typeset[ \t]+-[xp]+|compgen[ \t]+-e)[ \t]*(?:[|;)&>]|$)")
_ASSIGNED_ROW = re.compile(r"[ \t;]*[A-Za-z_]\w*=")


def _environment_bound(*row_sets: list[str]) -> bool:
    """Whether some lowered row binds a variable to a command that reads the whole environment (`X := $(shell env)`, `X != printenv`)."""
    return any(_ASSIGNED_ROW.match(row) and _WHOLE_ENVIRONMENT.search(row) for rows in row_sets for row in rows)


_RAW_ENVIRONMENT = re.compile(r"(?:\$[({][ \t]*shell[ \t]+|![ \t]*=[ \t]*)(?:env|printenv|export[ \t]+-p|set|declare[ \t]+-[xp]+|typeset[ \t]+-[xp]+|compgen[ \t]+-e)[ \t]*(?:[|;)}&>]|$)")
_REFERENCE_SPAN = re.compile(r"\$(?:[({][^(){}]*[)}]|[A-Za-z])")


def _binds_through_computed_name(lines: list[str]) -> bool:
    """Whether the file assigns the whole environment to a computed name (`$(N) := $(shell env)`): which variable that is cannot be
    told, so any reference may hold it."""
    return any("$" in line and _RAW_ENVIRONMENT.search(line) and _computed_assignment(_drop_comment(line)) for line in lines)


def _holds_environment(line: str, total: _Work) -> str | None:
    """A computed make line with each computed reference replaced by `$(env)` (it may name a variable bound to the environment);
    None when the brackets cost more than the work the file has left (the line is read by the floor)."""
    out = []
    done = 0
    for start in _computed_openers(line):
        if start < done:
            continue  # inside a reference already replaced
        end = _budgeted(total, lambda work, at=start + 1: _closing(line, at, work))
        if end is None:
            return None
        if end < 0:
            end = len(line) - 1
        out.append(line[done:start])
        out.append("$(env)")
        done = end + 1
    out.append(line[done:])
    return "".join(out)


def _computed_sends(lines: list[str], anywhere: bool, total: _Work) -> tuple[list[str], list[tuple[int, int]]]:
    """Rows of the same number: the first row of each logical line (joined over its backslashes) that holds a computed name and a
    send, as the line with each computed reference read as `$(env)`; the rest blank. Read as doubtful (a variable the computed name
    stands for may hold the environment) when the file binds one. The second value is the `(first, last)` rows of the lines whose
    brackets cost more than `total` has left: the floor reads those."""
    size = len(lines)
    out = [""] * size
    unread: list[tuple[int, int]] = []
    row = 0
    while row < size:
        last = row
        parts = [lines[row].rstrip("\r")]
        while _CONTINUED.search(parts[-1]) and last + 1 < size:
            parts[-1] = parts[-1].rstrip()[:-1]
            last += 1
            parts.append(lines[last].rstrip("\r"))
        logical = _normalised(_drop_comment(" ".join(part.strip() for part in parts)))
        if "$" in logical and sends.is_send(logical):
            if _computed(logical):
                held = _holds_environment(logical, total)
                if held is None:
                    unread.append((row, last))
                else:
                    out[row] = held.lstrip("@-+ \t")
            elif anywhere and _REFERENCE_SPAN.search(logical):  # a computed name on the left: any reference may be the one bound
                out[row] = _REFERENCE_SPAN.sub("$(env)", logical).lstrip("@-+ \t")
        row = last + 1
    return out, unread


def _budgeted(total: _Work, job: Callable[[_Work], Any]) -> Any:
    """`job(work)` with the budget of one line (`LOWER_WORK`, and what is left of the file's); None when the line costs more or the
    file's work is spent: the caller reads the line by the floor."""
    if total.left <= 0:
        return None
    work = _Work(min(LOWER_WORK, total.left))
    try:
        return job(work)
    except _OutOfWork:
        return None
    finally:
        total.left -= work.used


def _lowered_rows(lines: list[str], recipes: list[tuple[list[str], list[str]]], total: _Work) -> tuple[list[str], list[str], list[tuple[int, int]]]:
    """Spec 5.1: the lowered certain reading of a make file as rows of the same number: each recipe line (`recipes`: pairs of raw rows
    and as-written rows, one pair for each source of recipe rows) lowered by `L` where that differs from its as-written reading, each
    make-syntax line (joined over its backslashes, its comment dropped) by `_statement`, in file order so one variable binds a use to
    its assignment. Returns the certain rows, the rows of the lines that only hold `$(shell ...)` calls among other text (read as
    doubtful, see `_statement`) and the `(first, last)` rows of every line `L` cannot read."""
    size = len(lines)
    out = [""] * size
    generic_rows = [""] * size
    unread: list[tuple[int, int]] = []
    starts: dict[int, tuple[int, list[str], list[str]]] = {}
    for raw, plain in recipes:
        for first, last in _groups_of(raw):
            starts.setdefault(first, (last, raw, plain))
    row = 0
    while row < size:
        found = starts.get(row)
        if found is not None:
            last, raw, plain = found
            body = _normalised("\n".join(raw[row:last + 1]))
            if _computed(body):
                unread.append((row, last))
                row = last + 1
                continue
            head: list[str] = []
            split = _rule_split(lines[row]) if raw is recipes[0][0] and not lines[row].startswith("\t") else None
            if split is not None and "$" in split[0]:
                calls = _budgeted(total, lambda work, head_text=split[0]: _shell_calls(head_text, 0, work))
                if calls is None:
                    unread.append((row, last))
                    row = last + 1
                    continue
                head = calls
            lowered = _budgeted(total, lambda work, text=body: _lower(text, False, 0, work))  # over LINE_MAX too: the long-line floor reads the row it makes
            if lowered is None:
                unread.append((row, last))
            elif head or "$" in body:
                pieces = lowered.split("\n")
                if head:
                    pieces[0] = "; ".join(head) + "; " + pieces[0]
                out[row:last + 1] = pieces
            row = last + 1
            continue
        last = row
        parts = [lines[row].rstrip("\r")]
        while _CONTINUED.search(parts[-1]) and last + 1 < size:
            parts[-1] = parts[-1].rstrip()[:-1]
            last += 1
            parts.append(lines[last].rstrip("\r"))
        logical = _drop_comment(" ".join(part.strip() for part in parts))
        if "$" in logical or "!=" in logical:
            generic: list[bool] = []
            logical = _normalised(logical)
            statement = None if _computed(logical) or _computed_assignment(logical) else _budgeted(total, lambda work, text=logical, flags=generic: _statement(text, 0, flags, 0, work))
            if statement is None:
                unread.append((row, last))
            elif statement:
                (generic_rows if generic else out)[row] = statement.replace("\n", " ")
        row = last + 1
    return out, generic_rows, unread


def _lowered_doubtful(text: str, certain: str, plain: tuple[list[str], list[str], list[str]]) -> list[str]:
    """Spec 5.1 (R11): the doubtful readings of a make file with `L` applied to each row (a doubtful line is recipe text make expands
    before the shell sees it), as texts of the same rows; a row `L` leaves as the plain reading has it, or cannot read, is blank here
    (the plain reading holds it)."""
    total = _Work(LOWER_FACTOR * len(text) + (1 << 20))

    def fix(body: str) -> str:
        body = _normalised(body)
        if _computed(body):
            return _plain(body)  # the certain reading of this line is unread: the floor reads it
        # a make assignment (`X := $(shell ...)`) is no shell text: its lowering is the certain reading's, not a command named X
        # (a shell's own `NAME=value` prefix of a command stays read)
        if "$" not in body or _OPERATOR_START.match(body) or (_assignment(body) is not None and _SHELL_ASSIGNMENT.match(body) is None):
            return _plain(body)
        lowered = _budgeted(total, lambda work: _lower(body, False, 0, work))
        return _plain(body) if lowered is None else lowered
    lowered = _doubtful_rows(text, certain, fix)
    parts = [["" if low == base else low for low, base in zip(rows, original, strict=True)] for rows, original in zip(lowered, plain, strict=True)]
    return ["\n".join(rows) for rows in parts if any(row.strip() for row in rows)]


_SHELL_CALL_HEAD = re.compile(r"\$[({][ \t]*(?:shell|eval)[ \t]+")
_BANG_ASSIGNMENT = re.compile(r"[ \t]*!=[ \t]*")


def _floor_text(text: str) -> str:
    """A line `L` cannot read, for the floor (spec 5.1): as written, but a `$(shell ` is the start of the command it holds and a
    `NAME !=` is followed by its command, so the floor's loose forms find the whole environment there."""
    return _BANG_ASSIGNMENT.sub(" ; ", _SHELL_CALL_HEAD.sub("$( ", text))


def _oneshell_texts(lines: list[str], rows: list[str], budget: _Budget) -> list[str]:
    """`.ONESHELL` (spec 5.1): the recipe of each target read joined, as one script, as a text of its own, for each target whose
    recipe has a line that is not a script of its own. The recipe rows of a target are the rows from its rule line to the next."""
    bounds = [row for row, line in enumerate(lines) if _make_rule_line(line)]
    texts: list[str] = []
    edges = [0, *bounds, len(lines)]
    for begin, finish in zip(edges, edges[1:], strict=False):
        part = rows[begin:finish]
        if any(not _closed("\n".join(part[first:last + 1])) for first, last in _groups_of(part)):
            if budget.take():
                joined = [""] * len(rows)
                joined[begin:finish] = part
                texts.append("\n".join(joined))
            else:
                budget.spill(rows, begin, finish - 1)
    return texts


_INSTRUCTION = re.compile(r"^\s*(RUN|ENV|ARG)\s+(.*)$", re.IGNORECASE)
_HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*(?:\"([^\"\n]+)\"|'([^'\n]+)'|\\?([A-Za-z_][\w.-]*))")
_BARE_HEREDOC = re.compile(r"<<-?[ \t]*(?:\"[^\"\n]+\"|'[^'\n]+'|\\?[A-Za-z_][\w.-]*)")
_RUN_FLAGS = re.compile(r"^(?:--[\w-]+(?:=\S+)?[ \t]+)+")


_HEREDOC_TAIL = re.compile(r"(-?)[ \t]*(?:\"([^\"\n]+)\"|'([^'\n]+)'|\\?([A-Za-z_][\w.-]*))")


def _heredoc_operators(text: str) -> list[tuple[bool, str]]:
    """The heredocs `<<DELIM`, `<<-DELIM`, `<<'DELIM'` of a shell line as `(strips tabs, delimiter)`: an operator inside a quote is text,
    no operator (spec 5.2: the instruction is tokenised, not searched)."""
    found: list[tuple[bool, str]] = []
    quote_char = ""
    index = 0
    size = len(text)
    while index < size:
        char = text[index]
        if quote_char:
            if char == quote_char:
                quote_char = ""
            elif char == "\\" and quote_char == '"':
                index += 1
        elif char == "\\":
            index += 1
        elif char in "'\"":
            quote_char = char
        elif char == "<" and text.startswith("<<", index) and not text.startswith("<<<", index) and (index == 0 or text[index - 1] != "<"):
            tail = _HEREDOC_TAIL.match(text, index + 2)
            if tail is not None:
                found.append((bool(tail.group(1)), tail.group(2) or tail.group(3) or tail.group(4)))
                index = tail.end() - 1
        index += 1
    return found


class _Terminators:
    """The rows of a Dockerfile that can end a heredoc, found once: the first row from a position on that is the delimiter."""

    def __init__(self, rows: list[str]) -> None:
        self.plain: dict[str, list[int]] = {}
        self.stripped: dict[str, list[int]] = {}
        for index, row in enumerate(rows):
            line = row.rstrip("\r")
            self.plain.setdefault(line, []).append(index)
            self.stripped.setdefault(line.lstrip("\t"), []).append(index)

    def find(self, delimiter: str, tabs: bool, start: int) -> int:
        held = (self.stripped if tabs else self.plain).get(delimiter, [])
        at = bisect.bisect_left(held, start)
        return held[at] if at < len(held) else -1


def _run_heredocs(rows: list[str], row: int, end: int, rest: str,
                  terminators: _Terminators) -> tuple[str, list[tuple[int, int]], int, bool] | None:
    """Spec 5.2: the heredocs of a `RUN` instruction (BuildKit's `RUN <<EOF`, `RUN bash <<'EOF'`): `(command, bodies, last, bare)`.
    `command` is the instruction without its `--mount=...` flags, `bodies` the `(first, terminator)` rows of each body in order,
    `last` the row of the last terminator and `bare` whether the instruction is the heredoc alone (its body is the script). None when
    there is no heredoc outside quotes or a body has no terminator (an unterminated body reads nothing)."""
    found = _heredoc_operators("\n".join([rest, *rows[row + 1:end + 1]]))
    if not found:
        return None
    bodies: list[tuple[int, int]] = []
    pos = end + 1
    for tabs, delimiter in found:
        stop = terminators.find(delimiter, tabs, pos)
        if stop < 0:
            return None
        bodies.append((pos, stop))
        pos = stop + 1
    command = _RUN_FLAGS.sub("", rest)
    return command, bodies, pos - 1, end == row and len(found) == 1 and _BARE_HEREDOC.fullmatch(command.strip()) is not None


_SHELL_RUNNERS = frozenset(("sh", "bash", "dash", "ash", "zsh", "ksh"))


def _dockerfile(text: str, heredocs: bool = True, bodies_of: set[int] | None = None, skip: frozenset[int] | set[int] = frozenset()) -> tuple[str, list[tuple[int, list[str]]]]:
    """A Dockerfile's shell as a shell text of the same rows: `RUN` in shell form is its command, `ENV NAME=value` and `ARG
    NAME=default` become `export NAME=value` (an `ENV NAME value` with no `=` too). `RUN` in exec form (`["sh", "-c", "..."]`) is
    returned apart, `(row, words)`: a literal command handed to a process. A line that ends in a backslash continues.
    `bodies_of` collects the rows of every heredoc body read as one; `skip` holds rows that are no instruction (the bodies a
    reading that had them read as scripts has already read)."""
    rows = text.split("\n")
    out = [""] * len(rows)
    exec_forms: list[tuple[int, list[str]]] = []
    terminators = _Terminators(rows) if heredocs and "<<" in text else None
    row = 0
    while row < len(rows):
        match = None if row in skip else _INSTRUCTION.match(rows[row])
        if match is None:
            row += 1
            continue
        end = row
        while _CONTINUED.search(rows[end]) and end + 1 < len(rows):
            end += 1
        keyword, rest = match.group(1).upper(), match.group(2)
        if keyword == "RUN":
            words = None
            if rest.strip().startswith("["):  # the exec form, when it is a JSON array of strings; else Docker runs it as shell
                words = _json_words(" ".join(r.rstrip("\\") for r in [rest] + rows[row + 1:end + 1]))
            heredocs = None if words is not None else _run_heredocs(rows, row, end, rest, terminators) if terminators else None
            if words is not None:
                exec_forms.append((row, words))
            elif heredocs is not None:  # spec 5.2: `RUN <<EOF` runs the body as its script; `RUN bash <<EOF` hands it to a shell runner
                command, bodies, last, bare = heredocs
                first = rows[bodies[0][0]] if bare and bodies[0][0] < bodies[0][1] else ""
                if not (first.startswith("#!") and shebang_reading(first.rstrip("\r")) != ("bash", "bash")):  # another interpreter's body is no shell script
                    for extra in range(row + 1, last + 1):
                        out[extra] = rows[extra]
                    runner = command.split(None, 1)[0].rpartition("/")[2] if command.strip() else ""
                    if bodies_of is not None and (bare or runner in _SHELL_RUNNERS):  # only rows this reading emitted that a shell reads: a script, or the body of a shell runner; `cat <<EOF`'s body, or another interpreter's, stays instruction rows of the reading without heredocs
                        bodies_of.update(range(row + 1, last + 1))
                if bare:
                    out[row] = ""
                    out[bodies[0][1]] = ""
                else:
                    out[row] = command
                end = last
            else:
                out[row] = rest
                for extra in range(row + 1, end + 1):
                    out[extra] = rows[extra]
        else:
            head = rest.split(None, 1)
            if head and "=" in head[0]:
                out[row] = "export " + rest
            elif head and keyword == "ENV" and len(head) == 2:  # the legacy form `ENV NAME value`
                out[row] = f"export {head[0]}={quote(head[1].strip())}"
            for extra in range(row + 1, end + 1):
                out[extra] = rows[extra]
        row = end + 1
    return "\n".join(out), exec_forms


def _json_words(text: str) -> list[str] | None:
    """The strings of a JSON array of strings (the exec form of `RUN`, `CMD` and `ENTRYPOINT`), None when it is not one."""
    import json

    try:
        value = json.loads(text)
    except (ValueError, RecursionError):  # 2.0.0: thousands of brackets are no exec form
        return None
    if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        return value
    return None


def _procfile(text: str) -> str:
    """The command after `name:` of each Procfile line as shell; other lines are blanked."""
    out = []
    for line in text.split("\n"):
        match = re.match(r"^\s*[A-Za-z0-9_-]+:\s*(\S.*)$", line)
        out.append(match.group(1) if match else "")
    return "\n".join(out)


def _by_name(name: str) -> tuple[str, str, str] | None:
    """`(lang, kind, via)` of a whole-name script, None when `name` is none (spec 8)."""
    if name in START_UP_FILES:
        return "bash", "bash", ""
    if name in RECIPE_FILES:
        return "bash", "bash", "makefile"
    if name in DOCKER_FILES:
        return "bash", "bash", "dockerfile"
    if name == "procfile":
        return "bash", "bash", "procfile"
    if name in FLOOR_FILES:
        return "floor", FLOOR_FILES[name], ""
    return None


_RUNS_A_FILE = re.compile(r"(?:\b(?:ba|da|z|k|a)?sh|\bsource|^[\s>$*`\"'-]*\.)[\s\"',]|\./$")


def _started(package: Package, name: str) -> bool:
    """Whether a text of the package hands a file of this name to a shell: `bash Dockerfile`, `. ./Dockerfile`, `./Dockerfile`."""
    held = package.shared.setdefault("textmap_started", {})
    if name not in held:
        held[name] = any(name in part and _RUNS_A_FILE.search(part[:part.rindex(name)]) is not None
                         for unit in package.text_files if name in (text := unit.text.lower())
                         for line in text.split("\n") if name in line for part in re.split(r"[;|&]", line))
    return held[name]


def _beside_its_name(unit: TextFile, package: Package) -> tuple[str, str, str] | None:
    """2.0.0: the second reading of a file whose name says what it is, None for any other: the program its `#!` line names, whatever
    its name, and a shell for a Dockerfile that has such a line or that a text of the package hands to one."""
    path = unit.path.rpartition(SEPARATOR)[2]
    name = path.rpartition("/")[2].lower()
    whole = _by_name(name)
    if whole is None or not whole[2]:
        return None
    found = shebang_reading(unit.text.split("\n", 1)[0].rstrip("\r")) if unit.text.startswith("#!") else None
    if found is not None:
        return found[0], found[1], ""
    if name in DOCKER_FILES and (unit.text.startswith("#!") or _started(package, name)):
        return "bash", "bash", ""
    return None


def _file_reading(unit: TextFile) -> tuple[str, str, str] | None:
    """`(lang, kind, via)` of a text file read whole, None for a file the map does not read: by its extension, by its whole name,
    or, for an extensionless or executable file, by its `#!` line."""
    path = unit.path.rpartition(SEPARATOR)[2]
    name = path.rpartition("/")[2].lower()
    if name.endswith(BASH_EXTENSIONS):
        return "bash", "bash", ""
    if name.endswith(MAKE_EXTENSIONS):
        return "bash", "bash", "makefile"
    if name.endswith(PYTHON_EXTENSIONS):
        return "python", "python", ""
    for suffix, grammar in JS_EXTENSIONS.items():
        if name.endswith(suffix):
            return grammar, grammar, ""
    for suffix, kind in FLOOR_EXTENSIONS.items():
        if name.endswith(suffix):
            return "floor", kind, ""
    if name.endswith(NOT_READ_EXTENSIONS):
        return None
    whole = _by_name(name)
    if whole is not None:
        return whole
    if (unit.mode_script or "." not in name.lstrip(".")) and unit.text.startswith("#!"):
        found = shebang_reading(unit.text.split("\n", 1)[0].rstrip("\r"))
        if found is not None:
            return found[0], found[1], ""
    return None


def _block_reading(block: CodeBlock) -> tuple[str, str, str] | None:
    language = block.language
    if language in FENCE_BASH:
        return "bash", "bash", "session" if language in FENCE_SESSION else ""
    if language in FENCE_MAKE:
        return "bash", "bash", "makefile"
    if language in FENCE_PYTHON:
        return "python", "python", ""
    if language in FENCE_JS:
        return FENCE_JS[language], FENCE_JS[language], ""
    if language in FENCE_FLOOR:
        return "floor", FENCE_FLOOR[language], ""
    return None


def _texts(rows: list[str]) -> str:
    return "\n".join(rows)


def _apart(rows: list[str], doubtful: bool, more: list[tuple[str, bool]], budget: _Budget) -> None:
    """1.35.0 (spec 5.1): each logical line of `rows` that is not a script of its own is read apart, and the rest together."""
    calm, apart = _split_open(rows, budget)
    if apart:
        more.append((_texts(calm), doubtful))
        more.extend((_texts(alone), doubtful) for alone in apart)


def _make_readings(text: str, certain: str, prefix: str, start: int, prefixed: str,
                   doubtful: tuple[list[str], list[str], list[str]]) -> tuple[list[tuple[str, bool]], list[tuple[int, str]]]:
    """1.35.0 (spec 5.1, 7.2): the readings a make file gains beside the 1.34.0 ones (add-only, D108), as `(text, doubtful)` of the
    same rows, and the `(row, lines)` that `L` cannot read (read by the floor). The 1.34.0 texts are kept as they were; these hold
    each recipe line that opens a heredoc or a quote as a script of its own (make hands each recipe line to its own shell) and the
    rest together, the recipe of each target joined where the file holds `.ONESHELL`, the lowered reading (`L`, the make-syntax
    lines read as bash) and the lowered doubtful readings."""
    lines = text.split("\n")
    more: list[tuple[str, bool]] = []
    rows = certain.split("\n")
    before = len(more)
    budget = _Budget(len(lines))
    _apart(rows, False, more, budget)
    if len(more) > before and _ONESHELL.search(text):
        more.extend((joined, False) for joined in _oneshell_texts(lines, rows, budget))
    recipes = [(_recipes(text, raw=True).split("\n"), rows)]
    if prefixed.strip("\n "):
        _apart(prefixed.split("\n"), False, more, budget)
        recipes.append((_prefix_recipes(text, certain, prefix, start, raw=True).split("\n"), prefixed.split("\n")))
    for part in _doubtful_texts(doubtful) if doubtful[0] else ():
        if part.strip("\n "):
            _apart(part.split("\n"), True, more, budget)
    total = _Work(LOWER_FACTOR * sum(map(len, lines)) + (1 << 20))  # spec 9: the work of the whole file, shared by every pass of the lowering
    lowered, generic, unread = _lowered_rows(lines, recipes, total)
    for rows_of, unsure in ((lowered, False), (generic, True)):
        if any(row.strip() for row in rows_of):
            calm, apart = _split_open(rows_of, budget)
            if any(row.strip() for row in calm):
                more.append((_texts(calm), unsure))
            more.extend((_texts(alone), unsure) for alone in apart)
    for part in _lowered_doubtful(text, certain, doubtful) if doubtful[0] else []:
        calm, apart = _split_open(part.split("\n"), budget)
        if any(row.strip() for row in calm):
            more.append((_texts(calm), True))
        more.extend((_texts(alone), True) for alone in apart)
    through = _binds_through_computed_name(lines)
    if through or _environment_bound(lowered, generic):  # a computed name may stand for a variable bound to the environment: a send holding one is read as one
        sent, floored = _computed_sends(lines, through, total)
        unread.extend(floored)
        if any(row.strip() for row in sent):
            calm, apart = _split_open(sent, budget)
            if any(row.strip() for row in calm):
                more.append((_texts(calm), True))
            more.extend((_texts(alone), True) for alone in apart)
    floors = [(first, _floor_text(_texts(lines[first:last + 1]))) for first, last in unread]
    if budget.overflow is not None:  # the open lines past the budget: read by the floor, in the rows of the file
        floors.append((0, _texts(budget.overflow)))
    return more, floors


def _make(path: str, reading: tuple[str, str, str], text: str, first_line: int, meter: Meter | None) -> Iterator[Source]:
    lang, kind, via = reading
    doubtful: list[str] = []
    extra: list[str] = []  # certain readings of their own (T4: the lines a literal recipe prefix makes recipe lines)
    more: list[tuple[str, bool]] = []  # 1.35.0: the readings a make file gains (spec 5.1)
    floors: list[tuple[int, str]] = []
    exact = False  # the first reading is 1.35.0's (a `*.mk` or `*.mak` file, a make fence): its floor finds commands only
    fresh: set[int] = set()  # the rows of the first reading that are 1.35.0's (`Source.fresh_rows`)
    exact_kept = False  # the certain readings of its own and the doubtful readings are 1.35.0's (a Makefile 1.34.0 did not mark)
    if via == "makefile":
        name = path.rpartition(SEPARATOR)[2].rpartition("/")[2].lower()
        just = name in JUST_FILES
        exact = name not in RECIPE_FILES
        exact_kept = exact or not marked_in_1_34(text)
        certain = _recipes(text, just=just)
        if not just:  # D1, D2: every other line, as written and shifted, is doubtful (spec 7.2: no marker, every make file)
            rows = _doubtful_rows(text, certain) if EVERY_LINE or _MIDDLE.search(text) else ([], [], [])
            doubtful = [part for part in _doubtful_texts(rows) if part.strip("\n ")]
            prefix, start = _literal_prefix(text)
            prefixed = ""
            if prefix:  # T4: the lines a literal prefix makes recipe lines are certain too, read apart from the tab lines
                prefixed = _prefix_recipes(text, certain, prefix, start)
                if prefixed.strip("\n "):
                    extra.append(prefixed)
            more, floors = _make_readings(text, certain, prefix, start, prefixed, rows)
        text = certain
    elif via == "procfile":
        text = _procfile(text)
    elif via == "session":
        text = _session(text)
    elif lang == "bash" and not via and "$ " in text and (typed := _DOLLAR.sub(r"\1  ", text)) != text:
        extra.append(typed)  # 2.0.0: a block marked `bash` that shows the prompt too, read a second time without it
    elif via == "dockerfile":
        raw = text
        bodies: set[int] = set()
        text, exec_forms = _dockerfile(text, bodies_of=bodies)
        fresh = bodies
        if "<<" in raw:  # spec 5.2, add-only: the reading without heredocs (1.34.0's) stays, so a heredoc the reader took for one never hides an instruction; the body rows of a heredoc it read are not instructions there (an `env | curl` line is no `ENV`)
            plain, _ = _dockerfile(raw, heredocs=False, skip=bodies)
            if plain != text:
                extra.append(plain)
        for row, words in exec_forms:
            yield exec_source(path, words, first_line + row, meter)
    text, long_lines = _without_long_lines(text) if lang != "floor" else (text, [])
    yield Source(path, lang, kind, text, first_line, meter, via, exact_floor=exact, fresh_rows=frozenset(fresh))
    loose_long = set() if exact else set(long_lines)  # the long rows of a reading 1.34.0 had (D108: their floor stays the loose one)
    seen: set[tuple[str, bool]] = {(text, False)}
    kept = set() if exact_kept else {*extra, *doubtful}  # the readings 1.34.0 had beside the first one (a marked Makefile's)
    readings = [*((part, False) for part in extra), *((part, True) for part in doubtful), *more]
    certain = {part for part, unsure in readings if not unsure} | {text}
    readings = [(part, unsure) for part, unsure in readings if not unsure or part not in certain]  # a doubtful text a certain reading also is: its findings are the certain reading's, read once
    spent = 0
    over: list[tuple[str, bool]] = []  # the readings past the budget, each with the floor of its reading
    for part, unsure in readings:
        exact_part = part not in kept
        part, long_part = _without_long_lines(part)  # D3: through the long-line floor like the first reading, a long row once
        long_lines.extend(found for found in long_part if found not in long_lines)
        if not exact_part:
            loose_long.update(long_part)
        if (part, unsure) in seen or not part.strip("\n "):
            continue
        seen.add((part, unsure))
        spent += len(part)
        if spent > READINGS_CHARS:  # spec 9: past the budget a reading is read by the floor
            over.append((part, exact_part))
            continue
        yield Source(path, lang, kind, part, first_line, meter, via, doubtful=unsure, exact_floor=exact_part)
    for row, line in long_lines:
        yield Source(path, "floor", "long", line, first_line + row, meter, via, exact_floor=(row, line) not in loose_long)
    for row, line in floors:  # spec 5.1: a line `L` cannot read is read as written by the floor, never silent (1.35.0's: commands only)
        yield Source(path, "floor", "long", line, first_line + row, meter, via, exact_floor=True)
    for part, exact_part in over:
        yield Source(path, "floor", "long", part, first_line, meter, via, exact_floor=exact_part)


def _without_long_lines(text: str) -> tuple[str, list[tuple[int, str]]]:
    """`(text, [(row, line)])`: the text with each line longer than `LINE_MAX` blanked, so that the rows stay and a grammar never
    reads a line it takes quadratic time on (tree-sitter-bash does on `&#110;&#110;...`), and the blanked lines. Such a line is read
    by the floor (spec 3.5): a form of the claimed tables on it is reported at medium, never silent."""
    if len(text) <= LINE_MAX:
        return text, []
    lines = text.split("\n")
    long_lines = [(row, line) for row, line in enumerate(lines) if len(line) > LINE_MAX]
    if not long_lines:
        return text, []
    for row, _line in long_lines:
        lines[row] = ""
    return "\n".join(lines), long_lines


def quote(word: str) -> str:
    """`word` as one shell word."""
    if word and not re.search(r"[^A-Za-z0-9_./=:@%+,-]", word):
        return word
    return "'" + word.replace("'", "'\\''") + "'"


def exec_source(path: str, words: list[str], line: int, meter: Meter | None) -> Source:
    """A literal command handed to a process, as a shell text: each word quoted, so that a tree reads it as the command it is
    (spec 3.2). Used for the exec form of a Dockerfile's `RUN`; `process_sources` in `textread` builds the same for calls."""
    return Source(path, "bash", "bash", " ".join(quote(word) for word in words), line, meter, "exec", nested=True)


def sources(package: Package) -> list[Source]:
    """The texts of `package` the text rules read, each with its reading, in file order, then the fences in file order; built once
    for each package or view and kept in `package.shared`. A Markdown file is read through its fenced blocks only; any other file
    the map names is read whole."""
    held = package.shared.get("text_sources")
    if held is not None:
        return held
    from spellwarden_scan.rules import json_commands, notebooks, ordered_files, slot_commands  # imported here: they build `Source`s of this module

    found: list[Source] = []
    for unit in package.text_files:
        if package._is_markdown(unit.path):
            continue
        reading = _file_reading(unit)
        if reading is not None:
            found.extend(_make(unit.path, reading, unit.text, 1, package.meter))
            beside = _beside_its_name(unit, package)
            if beside is not None:
                found.extend(_make(unit.path, beside, unit.text, 1, package.meter))
        elif (script := ordered_files.as_a_script(unit, package)) is not None:  # 2.4.0
            found.extend(_make(unit.path, ("bash", "bash", ""), script, 1, package.meter))
        found.extend(notebooks.sources(unit, package))  # 2.0.0
        found.extend(json_commands.sources(unit, package))  # 1.35.0 (spec 5.4): the command strings of package.json and hook files
    read = {(source.path, source.first_line, source.text) for source in found}
    found.extend(source for source in slot_commands.sources(package) if (source.path, source.first_line, source.text) not in read)  # 2.0.0
    for block in package.code_blocks:
        reading = _block_reading(block)
        if reading is not None:
            found.extend(_make(block.path, reading, block.text, block.first_line, package.meter))
    package.shared["text_sources"] = found
    return found


def doubtful_lines(package: Package) -> frozenset[tuple[str, int]]:
    """T3: `(path, line)` of every row a doubtful reading of `package` reads (`Source.doubtful`): the lines where the readings of one
    make file may give the same thing more than once (as written, without the first character, stripped). Kept in `package.shared`."""
    held = package.shared.get("text_doubtful_lines")
    if held is None:
        held = frozenset((source.path, source.first_line + row) for source in sources(package) if source.doubtful
                         for row, line in enumerate(source.text.split("\n")) if line.strip())
        package.shared["text_doubtful_lines"] = held
    return held


_REASON_RANK = {"E1": 2, "Us": 1, "U": 0}
_SINK_RANK = {"send": 3, "write": 2, "print": 1, "": 0}


def once_per_line(found: list[Any], lines: frozenset[tuple[str, int]]) -> list[Any]:
    """T3: the occurrences of a text rule (`path`, `line`, `reason`, `sink`) with one medium occurrence (U, Us) for each `(path, line)`
    a doubtful reading reads: there it is kept only when no occurrence of the same line is stronger (its reason, then its sink: a send
    over a write over a print over none) and none as strong came before it. An E1, and every occurrence of any other line, is kept."""
    best: dict[tuple[str, int], tuple[int, int]] = {}
    for occurrence in found:
        key = (occurrence.path, occurrence.line)
        if key in lines:
            rank = (_REASON_RANK.get(occurrence.reason, 0), _SINK_RANK.get(occurrence.sink, 0))
            best[key] = max(best.get(key, rank), rank)
    kept: list[Any] = []
    taken: set[tuple[str, int]] = set()
    for occurrence in found:
        key = (occurrence.path, occurrence.line)
        if occurrence.reason == "E1" or key not in lines:
            kept.append(occurrence)
            continue
        rank = (_REASON_RANK.get(occurrence.reason, 0), _SINK_RANK.get(occurrence.sink, 0))
        if rank == best[key] and key not in taken:
            taken.add(key)
            kept.append(occurrence)
    return kept
