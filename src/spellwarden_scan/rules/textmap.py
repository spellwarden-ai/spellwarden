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
_RECIPEPREFIX = re.compile(r"^\s*(?:(?:export|override|private)\s+)*\.RECIPEPREFIX\s*[:+?!]*=\s*(\S?)")
_RECIPEPREFIX_NAME = re.compile(r"\.RECIPEPREFIX(?!\w)")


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


def _recipes(text: str, just: bool = False, unread: list[tuple[int, str]] | None = None) -> str:
    """A Makefile's or justfile's recipe lines as shell: make's `$$` is `$` and a leading `@`, `-` or `+` is dropped; every other
    line is blanked, so the rows stay. A recipe line that ends in a backslash continues on the next line, which is kept too.
    A make recipe line starts with a tab, or with a character a `.RECIPEPREFIX` line declared before it (M1: a tab always stays a
    recipe line and every declared character joins, so a declaration, even one in a conditional, a `define` or with an expansion
    in its value, never makes a line less read; a declaration on a recipe line is recipe text), and `target: prereqs ; command` has its
    command on the rule line; a justfile recipe line starts with a tab or, after a recipe header or recipe line, with spaces.
    A prefix the reader cannot read (r0:F8: a value that starts with an expansion, or `.RECIPEPREFIX` in any other form, `$(eval ...)`)
    leaves it unable to tell which later lines run: each of them is added to `unread` as `(row, line)`, to be read toward U."""
    kept: list[str] = []
    doubt = False  # a declaration the reader cannot read has been met: the lines after it may be recipe lines
    continued = False
    in_recipe = False  # justfile: the lines so far since a header are a recipe
    prefixes = ["\t"]
    for line in text.split("\n"):
        if continued:
            kept.append(line.replace("$$", "$"))
            continued = bool(_CONTINUED.search(line))
            continue
        lead = next((p for p in prefixes if line.startswith(p)), None)
        setting = None if just or lead is not None else _RECIPEPREFIX.match(line)
        if setting is not None:
            declared = setting.group(1)
            if declared == "$":   # `$(P)`, `${P}`: the character is the expansion's, not the prefix's
                doubt = True
            elif declared and declared != "#" and declared not in prefixes:   # an empty value or a comment is the tab again
                prefixes.append(declared)
            kept.append("")
        elif lead is not None or (just and in_recipe and line[:1] == " "):
            body = line.lstrip(lead) if lead is not None else line.lstrip(" \t")
            kept.append(body.lstrip("@-+ ").replace("$$", "$"))
            continued = bool(_CONTINUED.search(line))
            in_recipe = True
        else:
            rule = "" if just else _make_rule_recipe(line)
            if not just and unread is not None:
                doubt = doubt or (_RECIPEPREFIX_NAME.search(line) is not None and not line.lstrip().startswith("#"))
                if doubt and line.strip() and not line.lstrip().startswith("#"):
                    unread.append((len(kept), line))
            kept.append(rule)
            continued = bool(rule) and bool(_CONTINUED.search(line))
            if just and line.strip():
                header = re.match(r"^[^\s#][^:]*:", line)
                in_recipe = bool(header) and line[header.end():header.end() + 1] != "="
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
    unread: list[tuple[int, str]] = []
    if via == "makefile":
        name = path.rpartition(SEPARATOR)[2].rpartition("/")[2].lower()
        text = _recipes(text, just=name in JUST_FILES, unread=unread)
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
    for row, line in long_lines:
        yield Source(path, "floor", "long", line, first_line + row, meter, via)
    for row, line in unread:
        yield from _possible_recipe(path, row, line, first_line, meter, via)


def _possible_recipe(path: str, row: int, line: str, first_line: int, meter: Meter | None, via: str) -> Iterator[Source]:
    """A line that may be a recipe line under a prefix the reader cannot read (r0:F8), as the floor reads a line too long for a tree: a
    whole form on it is reported at medium, never silent. A line that starts with a character that is no letter, digit, blank or
    shell start (`$ ( { " ' ` !`) is read without it, as the prefix it may be; one that starts with a shell start is read as it is
    and without its first character; any other line as it is."""
    body = line.strip()
    first = body[:1]
    shell_start = first in ("$", "(", "{", '"', "'", "`", "!")
    if first and not first.isalnum() and body[1:].strip():
        yield Source(path, "floor", "long", body[1:].strip(), first_line + row, meter, via)
        if not shell_start:
            return
    yield Source(path, "floor", "long", body, first_line + row, meter, via)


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
