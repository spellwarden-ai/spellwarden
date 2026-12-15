"""Engine 1.34.0 (text reading model spec 3.1, 8): the reading map. Every script file, whole-name script and fenced block of a
package has exactly one reading: a bash tree, a Python tree, a JavaScript or TypeScript tree, the floor (text with no tree), or
no reading at all (the README's "not read" list). `sources(package)` gives them as `Source` records, once for each package and each
of its views; the rules SW-SKL-039, SW-SKL-040 and SW-SKL-008's new sends read the same records and the same trees.

A text that is read as another text (a Makefile's recipe lines, a Dockerfile's `RUN` and `ENV` lines, a Procfile's commands, a
console session's commands) is laid out in a text of the same number of rows, so a node's row is always the line of the file."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.deadline import Meter
from spellwarden_scan.package import SEPARATOR, CodeBlock, Package, TextFile
from spellwarden_scan.rules import textparse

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
JUST_FILES = frozenset(("justfile", ".justfile"))
DOCKER_FILES = frozenset(("dockerfile", "containerfile"))
FLOOR_FILES = {"rakefile": "ruby", "gemfile": "ruby"}
SHELL_SHEBANGS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "mksh"))
JS_SHEBANGS = frozenset(("node", "deno", "bun", "tsx", "ts-node"))
PYTHON_SHEBANG = re.compile(r"^(python[0-9.]*|pypy[0-9.]*)$")
# fence info strings (lower-cased first word) and the reading each has
FENCE_BASH = frozenset(("sh", "bash", "shell", "zsh", "ksh", "console", "shell-session", "sh-session", "terminal"))
FENCE_SESSION = frozenset(("console", "shell-session", "sh-session", "terminal"))
FENCE_PYTHON = frozenset(("python", "py", "python3", "ipython", "pycon"))
FENCE_JS = {"js": "javascript", "javascript": "javascript", "node": "javascript", "mjs": "javascript", "cjs": "javascript",
            "jsx": "javascript", "ts": "typescript", "typescript": "typescript", "tsx": "tsx"}
FENCE_FLOOR = {"powershell": "powershell", "ps1": "powershell", "pwsh": "powershell", "bat": "batch", "batch": "batch",
               "cmd": "batch", "ruby": "ruby", "rb": "ruby", "fish": "shell"}
LINE_MAX = 8192  # a line longer than this (a minified bundle, a data blob) is read by the floor, not by a tree (spec 3.5)
_PROMPT = re.compile(r"^(\s*)(\$|%|>|#) (.*)$")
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
    _root: Any = field(default=None, compare=False, repr=False)
    _parsed: bool = field(default=False, compare=False, repr=False)
    _nested: Any = field(default=None, compare=False, repr=False)  # the literal commands of the tree, found once (environment.nested_of)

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
# M2, D4: what can change which lines of a make file are recipe lines: `RECIPEPREFIX` named anywhere, `$(eval`, an assignment whose name is
# computed (after blanks or a tab, with or without `export`, `override`, `private`, `unexport`, `define`: `$(N) := x`, `X$(Y) ?= x`), a
# `define` or `undefine` of a computed name, a target-specific assignment of a computed name (`all: export $(N) = x`), an include (after
# blanks or a tab), and (1.34.0 T1) a line longer than `LINE_MAX`, which is never searched. The span of a name is read to the first `=`,
# `:` or tab, over a backslash-newline. A file with one has every line that is not a tab line read as possible recipe text.
# T1: the markers are tested line by line, and no pattern backtracks into itself: a name is read to its first `$(` or `${` and kept
# (an atomic group), every run is possessive, and a name that goes on over a backslash-newline is followed by `_name_goes_on`, once for
# each line, so a line of `$($($(...` or a long chain of continued lines is read in linear time.
_MAKE_ANYWHERE = re.compile(r"RECIPEPREFIX|\$[({]\s*eval\b")
_NAME_REST = r"(?>[^\s=:#]*?\$[({])[^=:\t]*+(?:[:+?!]*+=|(?<=\\)\Z)"   # ends at its `=`, or at a backslash that ends the line
_COMPUTED = (re.compile(r"[ \t]*+(?:(?:export|override|private|unexport|define|undefine)[ \t]++)*+" + _NAME_REST),
             re.compile(r"[^#=]*?:[ \t]*+(?:(?:export|override|private|unexport)[ \t]++)*+" + _NAME_REST))
_MAKE_DEFINE = re.compile(r"[ \t]*+(?:(?:export|override)[ \t]++)*+(?:define|undefine)[ \t]+.*?\$[({]")
_MAKE_INCLUDE = re.compile(r"[ \t]*+(?:-?include|sinclude)(?![\w.-])")
_NAME_SCAN = re.compile(r"[^=:\t]*+(?:[:+?!]*+=|(?<=\\)\Z)")   # the rest of a name on the line a backslash-newline goes on to


def _name_goes_on(lines: list[str]) -> list[bool]:
    """For each line, whether a name read on from its start (`_NAME_SCAN`, over backslash-newlines) reaches its `=`: from the last
    line up, so each line is read once."""
    goes_on = [False] * (len(lines) + 1)
    for row in range(len(lines) - 1, -1, -1):
        match = _NAME_SCAN.match(lines[row])
        goes_on[row] = match is not None and (match.group().endswith("=") or goes_on[row + 1])
    return goes_on[:len(lines)]


def make_marker(text: str, prefix: bool = True) -> str | None:
    """The first thing in a make file that can change which of its lines are recipe lines (M2, D4, T1), None when there is none:
    `long` (a line longer than `LINE_MAX`, never searched), `prefix` (`RECIPEPREFIX` named, only when `prefix` is true), `eval`,
    `computed` (an assignment, a `define` or a target-specific assignment of a computed name) or `include`. Linear in the text."""
    lines = text.split("\n")
    if any(len(line) > LINE_MAX for line in lines):
        return "long"
    for found in _MAKE_ANYWHERE.finditer(text):
        if found.group() != "RECIPEPREFIX":
            return "eval"
        if prefix:
            return "prefix"
    goes_on: list[bool] | None = None
    for row, line in enumerate(lines):
        if "$" in line:
            for pattern in _COMPUTED:
                match = pattern.match(line)
                if match is None:
                    continue
                if match.group().endswith("="):
                    return "computed"
                if goes_on is None:
                    goes_on = _name_goes_on(lines)
                if row + 1 < len(lines) and goes_on[row + 1]:
                    return "computed"
        if "define" in line and _MAKE_DEFINE.match(line):
            return "computed"
        if "include" in line and _MAKE_INCLUDE.match(line):
            return "include"
    return None


class _Markers:
    """`_MAKE_UNSURE.search(text)`: the first marker of `make_marker`, None when the file has none (the regex this replaced was
    searched the same way)."""

    @staticmethod
    def search(text: str) -> str | None:
        return make_marker(text)


_MAKE_UNSURE = _Markers()
_RECIPE_PUNCTUATION = "@-+ \t"


def _possible_recipe(line: str) -> str:
    """M2: a line of a make file that may be a recipe line under a prefix the reader cannot tell, as written: a leading `@`, `-` or `+`
    dropped, the first character too when it is no letter or digit (the prefix it may be, with a run of the same character), `$$` as `$`."""
    body = line.lstrip(_RECIPE_PUNCTUATION)
    if body and not body[0].isalnum():
        body = body.lstrip(body[0]).lstrip(_RECIPE_PUNCTUATION)
    return body.replace("$$", "$")


def _shifted_recipe(line: str) -> str:
    """D2: the line without its first character, whatever it is (a letter or a digit may be the prefix), `$$` as `$`."""
    return line.lstrip(_RECIPE_PUNCTUATION)[1:].lstrip(_RECIPE_PUNCTUATION).replace("$$", "$")


def _doubtful_recipes(text: str, certain: str) -> tuple[str, ...]:
    """D1, D2: the doubtful readings of a make file that cannot tell its recipe lines, each a text of the same rows: every row the
    certain reading (`_recipes`: a tab line, a rule's `; command`, what they continue) does not read is read as possible recipe
    text, once as it is written (`_possible_recipe`) and once without its first character (`_shifted_recipe`), the other rows blank.
    A line a backslash continues is read three ways, add-only: as it is written (a continuation may start with `|` or `>`, which
    no strip may take), stripped like the line it continues, and without its first character; the middle reading is a text of its
    own that holds only the rows of continued lines. A row of the second reading that equals the first and is no part of a continued
    line is blank (D3), so a row is read once. T2: a row that a doubtful row's backslash continues is read here even when the certain
    reading holds it too (a tab-led continuation), add-only, so the doubtful command is read whole."""
    written: list[str] = []
    shifted: list[str] = []
    stripped: list[str] = []
    for line, kept in zip(text.split("\n"), certain.split("\n"), strict=True):
        chained = bool(written) and written[-1].rstrip().endswith("\\")  # the row goes on a line of its own reading: its pair stays
        held = bool(kept) and not chained
        first = "" if held else line.replace("$$", "$") if chained else _possible_recipe(line)
        second = "" if held else _shifted_recipe(line)
        third = "" if held or not chained and not first.rstrip().endswith("\\") else _possible_recipe(line)
        shifted.append("" if second == first and not chained and not first.rstrip().endswith("\\") else second)
        stripped.append(third)
        written.append(first)
    alike = all(not third or third == first for third, first in zip(stripped, written, strict=True))  # nothing the third adds
    readings = ("\n".join(written), "\n".join(shifted))
    return readings if alike else (*readings, "\n".join(stripped))


def _make_rule_recipe(line: str) -> str:
    """The text after the first `;` of a make rule line (`target: prereqs ; command`), which is a recipe; empty when the line is
    no rule, is an assignment, or has no `;` after its colon (or only after a `name=value` of a target-specific variable)."""
    if line[:1] in ("", "#", " ", "\t") or _ASSIGNMENT.match(line):
        return ""
    colon = line.find(":")
    semicolon = line.find(";", colon + 1) if colon >= 0 else -1
    if semicolon < 0 or "=" in line[colon + 1:semicolon]:
        return ""
    return line[semicolon + 1:].lstrip("@-+ ").replace("$$", "$")


def _recipes(text: str, just: bool = False) -> str:
    """A Makefile's or justfile's recipe lines as shell: make's `$$` is `$` and a leading `@`, `-` or `+` is dropped; every other
    line is blanked, so the rows stay. A recipe line that ends in a backslash continues on the next line, which is kept too.
    A make recipe line starts with a tab, and `target: prereqs ; command` has its command on the rule line; a justfile recipe line
    starts with a tab or, after a recipe header or recipe line, with spaces. This is the certain reading: a make file that cannot tell
    which other lines are recipe lines has them read apart, by the floor (`_doubtful_recipes`)."""
    kept: list[str] = []
    continued = False
    in_recipe = False  # justfile: the lines so far since a header are a recipe
    for line in text.split("\n"):
        if continued:
            kept.append(line.replace("$$", "$"))
            continued = bool(_CONTINUED.search(line))
            continue
        if line.startswith("\t") or (just and in_recipe and line[:1] == " "):
            body = line.lstrip("\t") if line.startswith("\t") else line.lstrip(" \t")
            kept.append(body.lstrip("@-+ ").replace("$$", "$"))
            continued = bool(_CONTINUED.search(line))
            in_recipe = True
        else:
            rule = "" if just else _make_rule_recipe(line)
            kept.append(rule)
            continued = bool(rule) and bool(_CONTINUED.search(line))
            if just and line.strip():
                header = re.match(r"^[^\s#][^:]*:", line)
                in_recipe = bool(header) and line[header.end():header.end() + 1] != "="
    return "\n".join(kept)


# T4: a declaration of the recipe prefix the reader can tell: `.RECIPEPREFIX` at the start of a line, set once with `=`, `:=`, `::=` or
# `:::=` to one literal character (no `$`, no comment, no backslash), with only blanks after it
_LITERAL_PREFIX = re.compile(r"^\.RECIPEPREFIX[ \t]*(?::{1,3})?=[ \t]*([^\s$#\\])[ \t\r]*$", re.MULTILINE)
_CONDITIONAL = re.compile(r"^[ \t]*(?:ifeq|ifneq|ifdef|ifndef|else|endif)(?![\w.-])")
_DEFINE_LINE = re.compile(r"^[ \t]*(?:(?:export|override|private|unexport)[ \t]+)*(?:define|endef|undefine)(?![\w.-])", re.MULTILINE)


def _literal_prefix(text: str) -> tuple[str, int]:
    """T4: `(character, row)` of the recipe prefix of a make file whose only marker is one literal declaration of it (`_LITERAL_PREFIX`),
    in no `define` block, after no conditional and after no line a backslash continues; `("", -1)` for any other file."""
    if text.count("RECIPEPREFIX") != 1 or make_marker(text, prefix=False) is not None or _DEFINE_LINE.search(text):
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


def _prefix_recipes(text: str, certain: str, prefix: str, start: int) -> str:
    """T4: the recipe lines a literal prefix (`_literal_prefix`) makes, as shell, in a text of the same rows: after the declaration's
    row, a line that starts with `prefix` in a rule's context (after a rule line, its recipe lines, blank lines, comments and
    conditionals) is a recipe line read as a tab line is (the prefix dropped, then a leading `@`, `-` or `+`, `$$` as `$`), with the
    lines its backslash continues (their own leading prefix dropped, as make does; such a row is read even when the certain reading
    holds it as a tab line). A prefixed row the certain reading holds is not read again here; every other row is blank. Read as a certain reading beside the doubtful ones, which still read the same lines (add-only)."""
    kept: list[str] = []
    in_rule = False
    continued = False
    for row, (line, held) in enumerate(zip(text.split("\n"), certain.split("\n"), strict=True)):
        if continued:
            kept.append((line[1:] if line.startswith(prefix) else line).replace("$$", "$"))  # held or not: the command is read whole
            continued = bool(_CONTINUED.search(line))
            continue
        if row <= start:
            kept.append("")
            continue
        if in_rule and line.startswith(prefix):
            kept.append("" if held else line[1:].lstrip("@-+ \t").replace("$$", "$"))
            continued = bool(_CONTINUED.search(line))
            continue
        kept.append("")
        stripped = line.strip()
        if _make_rule_line(line):
            in_rule = True
        elif stripped and not stripped.startswith("#") and not _CONDITIONAL.match(line):
            in_rule = False  # an assignment, a directive or anything else ends the rule's context
    return "\n".join(kept)


_INSTRUCTION = re.compile(r"^\s*(RUN|ENV|ARG)\s+(.*)$", re.IGNORECASE)


def _dockerfile(text: str) -> tuple[str, list[tuple[int, list[str]]]]:
    """A Dockerfile's shell as a shell text of the same rows: `RUN` in shell form is its command, `ENV NAME=value` and `ARG
    NAME=default` become `export NAME=value` (an `ENV NAME value` with no `=` too). `RUN` in exec form (`["sh", "-c", "..."]`) is
    returned apart, `(row, words)`: a literal command handed to a process. A line that ends in a backslash continues."""
    rows = text.split("\n")
    out = [""] * len(rows)
    exec_forms: list[tuple[int, list[str]]] = []
    row = 0
    while row < len(rows):
        match = _INSTRUCTION.match(rows[row])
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
            if words is not None:
                exec_forms.append((row, words))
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
    except ValueError:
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


def _file_reading(unit: TextFile) -> tuple[str, str, str] | None:
    """`(lang, kind, via)` of a text file read whole, None for a file the map does not read: by its extension, by its whole name,
    or, for an extensionless or executable file, by its `#!` line."""
    path = unit.path.rpartition(SEPARATOR)[2]
    name = path.rpartition("/")[2].lower()
    if name.endswith(BASH_EXTENSIONS):
        return "bash", "bash", ""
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
    if language in FENCE_PYTHON:
        return "python", "python", ""
    if language in FENCE_JS:
        return FENCE_JS[language], FENCE_JS[language], ""
    if language in FENCE_FLOOR:
        return "floor", FENCE_FLOOR[language], ""
    return None


def _make(path: str, reading: tuple[str, str, str], text: str, first_line: int, meter: Meter | None) -> Iterator[Source]:
    lang, kind, via = reading
    doubtful: list[str] = []
    extra: list[str] = []  # certain readings of their own (T4: the lines a literal recipe prefix makes recipe lines)
    if via == "makefile":
        name = path.rpartition(SEPARATOR)[2].rpartition("/")[2].lower()
        just = name in JUST_FILES
        certain = _recipes(text, just=just)
        if not just and _MAKE_UNSURE.search(text) is not None:  # D1, D2: the other lines, as written and shifted, are doubtful
            doubtful = [part for part in _doubtful_recipes(text, certain) if part.strip("\n ")]
            prefix, start = _literal_prefix(text)
            if prefix:  # T4: the lines a literal prefix makes recipe lines are certain too, read apart from the tab lines
                prefixed = _prefix_recipes(text, certain, prefix, start)
                if prefixed.strip("\n "):
                    extra.append(prefixed)
        text = certain
    elif via == "procfile":
        text = _procfile(text)
    elif via == "session":
        text = _session(text)
    elif via == "dockerfile":
        text, exec_forms = _dockerfile(text)
        for row, words in exec_forms:
            yield exec_source(path, words, first_line + row, meter)
    text, long_lines = _without_long_lines(text) if lang != "floor" else (text, [])
    yield Source(path, lang, kind, text, first_line, meter, via)
    for part, unsure in [*((part, False) for part in extra), *((part, True) for part in doubtful)]:
        part, long_part = _without_long_lines(part)  # D3: through the long-line floor like the first reading, a long row once
        yield Source(path, lang, kind, part, first_line, meter, via, doubtful=unsure)
        long_lines.extend(found for found in long_part if found not in long_lines)
    for row, line in long_lines:
        yield Source(path, "floor", "long", line, first_line + row, meter, via)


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
    found: list[Source] = []
    for unit in package.text_files:
        if package._is_markdown(unit.path):
            continue
        reading = _file_reading(unit)
        if reading is not None:
            found.extend(_make(unit.path, reading, unit.text, 1, package.meter))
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
