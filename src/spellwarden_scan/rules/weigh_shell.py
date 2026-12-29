"""How much a shell command matters (engine 2.0.0), read from the syntax tree of the shell text it stands in: the milder severities of
SW-SKL-006 (what is removed), SW-SKL-007 (who gets the download) and SW-SKL-012 (what opens a store of keys).

Three outcomes. `LOW`: all of the command is understood and all of it is on a list of what is mild, so it is low for every reader. `MARKED`: it is understood, and
what it takes is on no such list; the finding is shown at low and a threshold judges it as before. Any other word for a severity is the one the rule had:
what is recognised as harmful, an option that is on no list, a word the shell works out while it runs, a text with an error in it."""
from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable, Container, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, replace
from functools import cached_property, lru_cache
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules import context, module_names, moved_folders, obeyed, textmap, textparse, textread, weigh_commands, weigh_python
from spellwarden_scan.rules.may_match import Sought

LOW, MARKED, MEDIUM, HIGH = weigh_commands.LOW, weigh_commands.MARKED, weigh_commands.MEDIUM, "high"
_GRAVER = (LOW, MARKED, MEDIUM)
_ROWS = 80  # rows of one statement that are read
_COMMANDS = 64  # commands of one line that are read
TEXT = 4000  # characters of a line or a code span that is parsed alone
_SPANS = 32
_BIN = re.compile(r"(?:/usr(?:/local)?|/opt/homebrew)?/bin/([\w.-]+)\Z")
_QUIET_REDIRECTS = frozenset(("2>/dev/null", "2>&1"))
_SILENT = _QUIET_REDIRECTS | {">/dev/null", "1>/dev/null", "&>/dev/null"}
_WORDS = frozenset(("word", "number", "string", "raw_string", "concatenation", "ansi_c_string"))


# --- reading ------------------------------------------------------------------------------------------

def literal(node: Any) -> str | None:
    """The value of a word that the shell does not work out, spaces and line breaks included; None for any other word."""
    kind, body = node.type, textread.text(node)
    if kind == "raw_string":
        return body[1:-1]
    if kind == "ansi_c_string":
        return textread.ansi_c(body[2:-1])
    if kind == "string":
        plain = all(child.type in ('"', "string_content", "escape_sequence") for child in node.children)
        return textread._dq_unescape(body[1:-1]) if plain and len(body) > 1 and body.endswith('"') else None
    if kind == "concatenation":
        if textread.sh_value(node) is None:
            return None
        parts = [literal(child) for child in node.children]
        return None if any(part is None for part in parts) else "".join(part for part in parts if part is not None)
    return textread.sh_value(node) if kind in ("word", "number") else None


def _one_word(node: Any) -> bool:
    """A word in double quotes whose only open parts are plain variables: one word, whatever they hold."""
    if node.type != "string":
        return False
    for child in node.children:
        if child.type == "expansion" and re.fullmatch(r"\$\{\w+\}", textread.text(child)) is None or child.type not in ('"', "string_content", "escape_sequence", "simple_expansion", "expansion"):
            return False
    return True


def _start(node: Any) -> str:
    """What a word begins with, as far as the shell works nothing out."""
    whole = literal(node)
    if whole is not None:
        return whole
    if not _one_word(node):
        return ""
    first = next((child for child in node.children if child.type in ("simple_expansion", "expansion")), None)
    return "" if first is None else textread._dq_unescape(textread.text(node)[1:].encode()[:first.start_byte - node.start_byte - 1].decode("utf-8", "replace"))


@dataclass(frozen=True)
class Command:
    """A command whose program is named in full and which has nothing but words: no assignment before it, no redirect but of its messages."""
    node: Any
    name: str
    args: tuple[Any, ...]

    @cached_property
    def words(self) -> tuple[str | None, ...]:
        return tuple(literal(arg) for arg in self.args)


def _command(node: Any, settings: bool = False) -> Command | None:
    """`settings`: the command may have variables of its own before it, when none of them leads it to another place."""
    if node.type != "command" or node.has_error:
        return None
    head = node.child_by_field_name("name")
    named = literal(head.children[0]) if head is not None and len(head.children) == 1 else None
    if not named:
        return None
    if "/" in named:
        path = _BIN.match(named)
        if path is None:
            return None
        named = path.group(1)
    args = []
    for child in node.children:
        if child == head:
            continue
        if child.type == "file_redirect":
            if _spelled(child) not in _QUIET_REDIRECTS:
                return None
        elif child.type in _WORDS or child.type in ("simple_expansion", "expansion", "command_substitution"):
            args.append(child)
        elif not settings or child.type != "variable_assignment" or _given_to_it(textread.text(child)):
            return None
    return Command(node, named, (*args, *behind_redirects(node)))


def behind_redirects(node: Any) -> list[Any]:
    """The words of a command that stand behind a redirect: the tree hangs them on the redirect, the shell hands them to the command."""
    found: list[Any] = []
    while (outer := node.parent) is not None:
        if outer.type == "redirected_statement":
            for child in outer.children:
                if child.type == "file_redirect":
                    found.extend([word for word in child.children if word.is_named and word.type != "file_descriptor"][1:])
                elif child.type == "heredoc_redirect":
                    found.extend(word for word in child.children if word.type in _WORDS or word.type in ("simple_expansion", "expansion", "command_substitution"))
        elif outer.type not in ("pipeline", "list", "negated_command") or outer.child(outer.child_count - 1) != node:
            break
        node = outer
    return found


def _spelled(node: Any) -> str:
    return "".join(textread.text(node).split())


def _bare(node: Any, quiet: frozenset[str] = _QUIET_REDIRECTS) -> Any:
    """The statement inside redirects that only drop or join messages; the node itself when there is another redirect."""
    while node.type == "redirected_statement":
        inner = [child for child in node.children if child.type != "file_redirect"]
        if len(inner) != 1 or any(_spelled(child) not in quiet for child in node.children if child.type == "file_redirect"):
            return node
        node = inner[0]
    return node


def _stages(node: Any) -> list[Command] | None:
    """The commands of a pipeline, None when one of them is not understood or when it is joined by anything but `|`."""
    node = _bare(node)
    if node.type != "pipeline" or node.has_error:
        return None
    found = []
    for child in node.children:
        if child.type == "|":
            continue
        command = _command(_bare(child))
        if command is None:
            return None
        found.append(command)
    return found


def _source(package: Package, path: str, line: int) -> textmap.Source | None:
    """The one shell text a line belongs to. None when there is none, or more than one way to read the line."""
    held: dict[tuple[str, int], list[textmap.Source]] | None = package.shared.get("weigh_shell_sources")
    if held is None:
        held = package.shared["weigh_shell_sources"] = {}
        for source in textmap.sources(package):
            if source.via == "listed":
                continue  # the same commands once more, as a sequence
            for at in range(source.first_line, source.first_line + source.text.count("\n") + 1):
                held.setdefault((source.path, at), []).append(source)
    found = held.get((path, line), [])
    if len(found) != 1 or found[0].lang != "bash" or found[0].doubtful or found[0].nested or found[0].via not in ("", "session", "build"):
        return None
    return found[0]


def rows_of(source: textmap.Source, package: Package) -> list[str]:
    held = package.shared.setdefault("weigh_rows", {})
    if id(source) not in held:
        held[id(source)] = source.lines()
    rows: list[str] = held[id(source)]
    return rows


def _last(source: textmap.Source, package: Package, line: int) -> int:
    """The last line of the command that begins on `line`: a backslash, `|`, `&&` and `||` at the end of a line go on in the next."""
    rows = rows_of(source, package)
    at = line - source.first_line
    while at < len(rows) - 1 and rows[at].rstrip().endswith(("\\", "|", "&&")):
        at += 1
    return source.first_line + at


def _errors(source: textmap.Source, package: Package) -> int:
    """The first row from which the tree of the text has an error; a shell reads from the top, so what stands above it is as the tree says."""
    held = package.shared.setdefault("weigh_shell_errors", {})
    key = id(source)
    if key not in held:
        held[key] = min((node.start_point[0] for node in source.nodes() if node.type == "ERROR" or node.is_missing), default=1 << 30) \
            if source.root.has_error else 1 << 30
    row: int = held[key]
    return row


def _statements(package: Package, path: str, line: int) -> tuple[textmap.Source, list[Any]] | None:
    """The outermost statements of the text on a line and those it goes on in, comments left out; None when the text is not read in full up to their end."""
    source = _source(package, path, line)
    if source is None:
        return None
    index = package.shared.setdefault("weigh_shell_rows", {})
    if id(source) not in index:
        rows: dict[int, list[Any]] = {}
        for node in source.root.children:
            if node.is_named and node.type != "comment":
                for row in range(node.start_point[0], node.end_point[0] + 1):
                    rows.setdefault(row, []).append(node)
        index[id(source)] = rows
    begin, end = line - source.first_line, _last(source, package, line) - source.first_line
    found = list({node.id: node for row in range(begin, end + 1) for node in index[id(source)].get(row, ())}.values())
    if not found or _errors(source, package) <= max(node.end_point[0] for node in found):
        return None
    return source, found


def _commands_on(source: textmap.Source, package: Package, line: int) -> list[Any] | None:
    """Every command that begins on the line or on those it goes on in, inside whatever stands around it; the outer one first."""
    index = package.shared.setdefault("weigh_shell_commands", {})
    if id(source) not in index:
        rows: dict[int, list[Any]] = {}
        for node in source.of_kind("command", "declaration_command"):
            rows.setdefault(node.start_point[0], []).append(node)
        index[id(source)] = rows
    begin, end = line - source.first_line, _last(source, package, line) - source.first_line
    found = [node for row in range(begin, end + 1) for node in index[id(source)].get(row, ())]
    return None if len(found) > _COMMANDS else sorted(found, key=lambda node: (node.start_byte, -node.end_byte))


# --- SW-SKL-007 ----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class _Takes:
    """The options of a program that are known: letters without and with a value, long names without and with one, and how many operands."""
    flags: str = ""
    values: str = ""
    long_flags: tuple[str, ...] = ()
    long_values: tuple[str, ...] = ()
    operands: tuple[int, int] = (0, 0)


_CURL = _Takes("fsSLgGNv#46I", "HXdAumerbF", ("fail", "silent", "show-error", "location", "compressed", "get", "globoff", "no-progress-meter", "fail-with-body", "http1.1", "http2", "tlsv1.2", "tlsv1.3", "progress-bar"),
               ("header", "request", "data", "data-raw", "data-binary", "data-urlencode", "json", "user", "user-agent", "max-time", "connect-timeout", "retry", "retry-delay", "retry-max-time", "proto", "oauth2-bearer", "referer", "form"), (1, 8))
_WGET = _Takes("qnv", "TtU", ("quiet", "no-verbose"), ("header", "timeout", "tries", "user-agent"), (1, 8))
_INERT = {
    "jq": _Takes("rcesnMSja", "", ("raw-output", "compact-output", "exit-status", "slurp", "null-input", "sort-keys", "tab", "monochrome-output"), ("indent",), (1, 1)),
    "head": _Takes("qv0123456789", "nc", ("quiet",), ("lines", "bytes")), "tail": _Takes("qv0123456789", "nc", ("quiet",), ("lines", "bytes")),
    "grep": _Takes("EFPivnoqwxcsha", "mABCe", ("only-matching", "ignore-case", "extended-regexp", "invert-match"), ("max-count",), (0, 1)),
    "cut": _Takes("s", "dfcb", (), ("delimiter", "fields", "characters")), "sort": _Takes("bdfghiMnRrVu", "kt", ("reverse", "unique", "numeric-sort"), ("key", "field-separator")),
    "uniq": _Takes("cdiu", "fsw", ("count",), ()), "wc": _Takes("clmwL", "", ("lines", "words", "bytes"), ()), "tr": _Takes("cdsCt", "", ("delete", "squeeze-repeats"), (), (1, 2)),
}
_NAMES = "python3?|curl|wget|jq|head|tail|grep|cut|sort|uniq|wc|tr|sh|bash|zsh"
_MADE_ANEW = Sought(re.compile(rf"\b(?:alias|function)\s+[\"']?(?:{_NAMES})\b|(?<![\w.$-])(?:{_NAMES})\s*\(\s*\)|\bBASH_ENV\b"))
_OF_PYTHON = re.compile(r"\bPYTHON(?!(?:IOENCODING|UNBUFFERED|DONTWRITEBYTECODE|UTF8|HASHSEED)\b)[A-Z]+\s*=")  # what tells Python where its modules are
_TURNS = frozenset(("eval", "source", ".", "alias", "enable", "hash", "builtin"))  # with one of these a name can stand for anything
_PROGRAM_FILE = re.compile(rf"(?:.*/)?(?:{_NAMES})(?:\.exe)?\Z")


def _taken(command: Command, takes: _Takes) -> list[Any] | None:
    """The operands of a command whose options are all known; None otherwise."""
    operands: list[Any] = []
    args = list(command.args)
    at = 0
    while at < len(args):
        arg, word = args[at], literal(args[at])
        at += 1
        if word is None and _start(arg)[:1] in ("", "-") or word == "-":
            return None
        if word is None or not word.startswith("-"):
            operands.append(arg)
            continue
        if word.startswith("--"):
            name, given, _value = word[2:].partition("=")
            if name in takes.long_values:
                at += not given
            elif name not in takes.long_flags or given:
                return None
        else:
            letters = word[1:]
            valued = next((index for index, letter in enumerate(letters) if letter in takes.values), len(letters))
            if any(letter not in takes.flags for letter in letters[:valued]):
                return None
            at += valued == len(letters) - 1
        if at > len(args) or at and args[at - 1] is not arg and not (literal(args[at - 1]) is not None or _one_word(args[at - 1])):
            return None
    return operands if takes.operands[0] <= len(operands) <= takes.operands[1] else None


def _to_standard_output(command: Command) -> list[Any] | None:
    """The addresses of a fetch that writes what it gets to standard output and nowhere else."""
    if command.name == "curl":
        return _taken(command, _CURL)
    if command.name != "wget":
        return None
    kept, out, words = [], 0, command.words
    skip = False
    for index, (arg, word) in enumerate(zip(command.args, words, strict=True)):
        if skip:
            skip = False
        elif word is not None and re.fullmatch(r"-(?:q|nv)?O-?|--output-document(?:=-)?", word):
            if not word.endswith("-"):
                if index + 1 >= len(words) or words[index + 1] != "-":
                    return None
                skip = True
            out += 1
        else:
            kept.append(arg)
    return _taken(Command(command.node, command.name, tuple(kept)), _WGET) if out == 1 else None


def _reads_json(command: Command) -> bool:
    """`python3 -m json.tool`, or `python3 -c` with a constant program that only reads and prints."""
    if command.name not in ("python", "python3"):
        return False
    words = command.words
    at = 0
    while at < len(words) and re.fullmatch(r"-[IBsEu]+", words[at] or ""):
        at += 1
    rest = words[at:]
    if len(rest) >= 2 and rest[0] == "-m" and rest[1] == "json.tool":
        return of_the_json_tool(rest[2:])
    return len(rest) == 2 and rest[0] == "-c" and rest[1] is not None and weigh_python.only_reads(rest[1])


def picks_only(node: Any) -> bool:
    """A command that only picks lines and fields of what it is given, with options that are all known."""
    command = _command(node)
    return command is not None and command.name in _INERT and _taken(command, _INERT[command.name]) is not None


def of_the_json_tool(words: Sequence[str | None]) -> bool:
    """The words behind `-m json.tool` are options that change how it prints, and no file."""
    return all(word in ("--sort-keys", "--no-ensure-ascii", "--compact", "--json-lines", "--tab", "--no-indent") or re.fullmatch(r"--indent=\d{1,2}", word or "") for word in words)


def modules_are_their_own(package: Package) -> bool:
    """No file and no text of the package gives a program or any module that comes with Python another meaning."""
    if "weigh_shell_modules" not in package.shared:
        package.shared["weigh_shell_modules"] = _own_names(package, True) and not any(module_names.takes_a_place(unit.path) for unit in (*package.text_files, *package.binary_files)) \
            and not any(module_names.is_told(unit.text) for unit in package.text_files)
    return bool(package.shared["weigh_shell_modules"])


def _own_names(package: Package, python: bool) -> bool:
    """No text of the package gives one of the programs another meaning; for Python, no file of it takes the place of a module either."""
    if "weigh_shell_names" not in package.shared:
        paths = [unit.path for unit in package.text_files] + [unit.path for unit in package.binary_files]
        texts = [unit.text for unit in package.text_files]
        programs = not any(map(_PROGRAM_FILE.match, paths)) and not any(map(_MADE_ANEW.search, texts))
        modules = programs and not any(map(weigh_python.takes_a_modules_place, paths)) and not any(_OF_PYTHON.search(text) or weigh_python.names_such_a_file(text) for text in texts)
        package.shared["weigh_shell_names"] = programs, modules
    programs, modules = package.shared["weigh_shell_names"]
    return modules if python else programs


def as_it_is_called(package: Package, source: textmap.Source) -> bool:
    """Nothing in the text itself, and no file name of the package, puts something else under the name of a program or a module of Python."""
    if "weigh_shell_files" not in package.shared:
        package.shared["weigh_shell_files"] = not any(_PROGRAM_FILE.match(unit.path) or weigh_python.takes_a_parsers_place(unit.path) for unit in (*package.text_files, *package.binary_files))
    if not package.shared["weigh_shell_files"] or _turned(package, source):
        return False
    kept = package.shared.setdefault("weigh_shell_texts", {})  # asked for each line of the text
    if source.text not in kept:
        kept[source.text] = _MADE_ANEW.search(source.text) is None and _OF_PYTHON.search(source.text) is None
    return kept[source.text]


_USUAL_FOLDER = re.compile(r"\$\{?PATH\}?|(?:\$\{?HOME\}?|~|/usr|/opt|/bin|/sbin)(?:/(?!\.\.?(?:/|\Z))[\w.-]+)*")  # of the search path for programs


def _turned(package: Package, source: textmap.Source) -> bool:
    """A program name of the text can stand for something else: a command gives it another meaning or hands the output of the shell itself to another
    program (`exec > >(...)`), or the search path holds an unusual folder."""
    held = package.shared.setdefault("weigh_shell_turned", {})
    if id(source) not in held:
        found = False
        for node in source.of_kind("command", "variable_assignment"):
            if node.type == "command":
                head = node.child_by_field_name("name")
                name = textread.text(head).strip("\\\"'") if head is not None else ""
                if name in _TURNS or name == "exec" and (node.parent.type == "redirected_statement" or any(child.type.endswith("redirect") for child in node.children)):
                    found = True
                    break
            elif node.type == "variable_assignment" and textread.text(node).startswith("PATH"):
                parts = re.sub(r"[\"']", "", textread.text(node).partition("=")[2]).split(":")
                if any(_USUAL_FOLDER.fullmatch(part) is None for part in parts):
                    found = True
                    break
        held[id(source)] = found
    turned: bool = held[id(source)]
    return turned


def _kept_in_a_name(statement: Any, package: Package) -> Any:
    """`TOKEN=$(curl ... | python3 ...)`: what stands in the substitution, where no text of the package runs what that name holds."""
    value = statement.child_by_field_name("value") if statement.type == "variable_assignment" else None
    if value is not None and value.type == "string" and value.named_child_count == 1:
        value = value.named_children[0]
    if value is None or value.type != "command_substitution" or value.named_child_count != 1 or obeyed.runs_a_name(package, textread.text(statement.child_by_field_name("name"))):
        return statement
    return value.named_children[0]


_SHOWN_AS_JSON = re.compile(r"[ \t]*curl(?:[ \t]+-[sSfL]{1,4})*[ \t]+https?://[\w./:-]+[ \t]*\|[ \t]*python3?[ \t]+-m[ \t]+json\.tool[ \t]*")


def handed_as_data(package: Package, path: str, line: int) -> bool:
    """The lines are one pipeline and nothing else: a fetch to standard output, programs that only cut and pick, and a Python that reads JSON. The line
    itself runs nothing of the answer; who reads what it prints is another question (`obeyed`)."""
    read = _statements(package, path, line)
    if read is None and _source(package, path, line) is None:  # a block of another shell, which has no tree
        unit = package.file_at(path)
        return unit is not None and 1 <= line <= len(unit.lines) and _SHOWN_AS_JSON.fullmatch(unit.lines[line - 1]) is not None and _own_names(package, True)
    if read is None or len(read[1]) != 1:
        return False
    source, (statement,) = read
    statement = _kept_in_a_name(statement, package)
    if statement.start_point[0] != line - source.first_line or statement.end_point[0] - statement.start_point[0] > _ROWS:
        return False
    stages = _stages(statement)
    if stages is None or len(stages) < 2:
        return False
    addresses = _to_standard_output(stages[0])
    if addresses is None or not all(re.match(r"https?://[\w.\[\]:-]+(?:/|\Z)", _start(address)) for address in addresses):
        return False
    readers = [stage for stage in stages[1:] if stage.name not in _INERT]
    return len(readers) == 1 and _reads_json(readers[0]) and all(_taken(stage, _INERT[stage.name]) is not None for stage in stages[1:] if stage is not readers[0]) and _own_names(package, True) and not _turned(package, source)


# The installation scripts that the maker of a tool serves for this very use: the host, and the path on it
_VERSION = r"(?:HEAD|master|main|v?\d{1,4}(?:\.\d{1,4}){0,3})"  # no commit: a commit of anybody's copy is served there too
_MAKERS = {host: re.compile(path) for host, path in {
    "astral.sh": r"/(?:uv|ruff|ty)/(?:[\d.]+/)?install\.(?:sh|ps1)", "bun.sh": r"/install(?:\.ps1)?", "bun.com": r"/install(?:\.ps1)?", "sh.rustup.rs": r"/?", "win.rustup.rs": r"/?(?:x86_64|i686|aarch64)?",
    "get.docker.com": r"/?", "deb.nodesource.com": r"/setup_[\w.]+", "rpm.nodesource.com": r"/setup_[\w.]+", "install.python-poetry.org": r"/?", "deno.land": r"/(?:x/)?install(?:/install)?(?:\.sh|\.ps1)",
    "get.pnpm.io": r"/install\.(?:sh|ps1)", "foundry.paradigm.xyz": r"/?", "railway.com": r"/install\.sh", "hf.co": r"/cli/install\.(?:sh|ps1)", "huggingface.co": r"/cli/install\.(?:sh|ps1)", "sdk.cloud.google.com": r"/?",
    "aka.ms": r"/InstallAzureCLI(?:Deb)?", "claude.ai": r"/install\.(?:sh|ps1)", "ollama.com": r"/install\.sh", "ollama.ai": r"/install\.sh", "get.k3s.io": r"/?", "fly.io": r"/install\.(?:sh|ps1)", "starship.rs": r"/install\.sh",
    "mise.run": r"/?", "get.sdkman.io": r"/?", "pyenv.run": r"/?", "install.determinate.systems": r"/nix", "nixos.org": r"/nix/install",
    "tailscale.com": r"/install\.sh", "get.volta.sh": r"/?", "iterm2.com": r"/shell_integration/install_shell_integration(?:_and_utilities)?\.sh",
    "getcomposer.org": r"/installer", "raw.githubusercontent.com": rf"/(?:cargo-bins/cargo-binstall|Homebrew/install|nvm-sh/nvm|helm/helm|ohmyzsh/ohmyzsh|pyenv/pyenv-installer|k3d-io/k3d|golangci/golangci-lint)/(?:refs/(?:heads|tags)/)?{_VERSION}/(?:[A-Za-z0-9_-]+/){{0,3}}[A-Za-z0-9_-]+(?:\.sh)?",
}.items()}
_SHELLS = frozenset(("sh", "bash", "zsh", "iex", "Invoke-Expression"))
_ASKS = frozenset(("command", "which", "type", "echo", "true", "exit", "mkdir", "cd", "foundryup"))  # what may stand beside an installation on its line
_PLAIN = re.compile(r"[\w@%+=:,./~-]*")
_FETCHES = re.compile(r"\b(?:curl|wget|irm|iwr|fetch|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b|://|\|\s*(?:sudo\s+)?(?:sh|bash|zsh|iex|python3?|node|perl|ruby)\b", re.I)
_POWERSHELL = re.compile(r"\s*(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\s+(?:-useb\s+|-UseBasicParsing\s+)?(?:-Uri\s+)?(https://[\w./-]+)(?:\s+-useb|\s+-UseBasicParsing)?\s*\|\s*(?:iex|Invoke-Expression)\s*", re.I)


# a host and a path in full: no user, no port, no query, no part the shell or `curl` works out
_ADDRESS = re.compile(r"https://([A-Za-z0-9.-]+)((?:/[\w@+:,.~=-]*)*)")


_IN_POWERSHELL = re.compile(r"\s*(?:powershell|pwsh)(?:\.exe)?(?:\s+-NoProfile)?(?:\s+-(?:ExecutionPolicy|ep)\s+\w+)?\s+-(?:c|Command)\s+(?:\"([^\"$`]*)\"|'([^']*)')\s*", re.I)
BEFORE_A_COMMAND = re.compile(r"\s*(?:-\s+)?(?:run:|RUN)\s+")  # a step of a workflow or of a Dockerfile


def _powershell(text: str, known: Callable[[str | None], bool]) -> bool:
    """The whole text is one line of PowerShell that runs a script from a `known` address, or hands such a line to PowerShell."""
    inner = _IN_POWERSHELL.fullmatch(text)
    found = _POWERSHELL.fullmatch(text if inner is None else inner.group(1) or inner.group(2) or "")
    return found is not None and known(found.group(1))


def _of_a_maker(address: str | None) -> bool:
    if address is None or _PLAIN.fullmatch(address) is None or ".." in address:
        return False
    parts = _ADDRESS.fullmatch(address)
    path = _MAKERS.get(parts.group(1)) if parts else None
    return parts is not None and path is not None and path.fullmatch(parts.group(2)) is not None


# RFC 2606 and RFC 6761 keep these names free: nobody can register them, so no script is served there. `localhost` is not among them: a package can serve one itself
_NOBODYS = re.compile(r"https?://(?:[a-z0-9-]+\.)*(?:example\.(?:com|net|org)|(?:example|invalid|test))\.?(?:/[\w@+:,.~=/-]*)?", re.I)


def _of_nobody(address: str | None) -> bool:
    return address is not None and _NOBODYS.fullmatch(address) is not None


def _given_to_it(assignment: str) -> bool:
    """What `NAME=value` before a command gives it can lead it to another place."""
    name, _sign, value = assignment.partition("=")
    return leads_away(name, value) or _AN_ADDRESS.search(value) is not None or _LOCAL_VALUE.fullmatch(value.strip("\"'")) is None


def _unwrapped(node: Any, settings: bool = False) -> Command | None:
    """The command behind a plain `sudo` or `sudo -E`."""
    command = _command(node, settings)
    if command is None or command.name != "sudo":
        return command
    args = command.args[1:] if command.words[:1] == ("-E",) else command.args
    name = literal(args[0]) if args else None
    path = _BIN.match(name or "")
    name = path.group(1) if path else name
    return Command(node, name, args[1:]) if name and re.fullmatch(r"[\w-]+", name) else None


_CURL_SCRIPT = _Takes("fsSLv#46", "m", ("fail", "silent", "show-error", "location", "compressed", "tlsv1.2", "tlsv1.3"), ("proto", "retry", "max-time", "connect-timeout"), (1, 1))


def _fetches_known(command: Command, known: Callable[[str | None], bool]) -> bool:
    if command.name == "curl":
        # nvm's own line has `-o-`: to standard output, where it goes without it too
        got = _taken(replace(command, args=tuple(arg for arg, word in zip(command.args, command.words, strict=True) if word != "-o-")), _CURL_SCRIPT)
    elif command.name in ("irm", "iwr"):
        got = list(command.args)
    else:
        got = _to_standard_output(command)
    return got is not None and len(got) == 1 and known(literal(got[0])) and all(word is not None for word in command.words)


def _for_the_script(word: str) -> bool:
    """A word for an installation script that names no other server: `-y`, `--version`, `1.8.2`, and not `--server https://...`."""
    return _PLAIN.fullmatch(word) is not None and _NAMES_A_SERVER.match(word) is None and (_AN_ADDRESS.search(word) is None or word.endswith(".phar"))


def _plain_shell(command: Command | None) -> bool:
    """A shell that runs what it is handed, with words for the script and no program of its own; `python3 -` for an installation script in Python."""
    if command is None or command.name not in _SHELLS and command.name not in ("python", "python3", "php"):
        return False
    words = list(command.words)
    if command.name not in _SHELLS and words[:1] != ["-"] and (command.name != "php" or words[:1] not in ([], ["--"])):
        return False
    if any(word is None or not _for_the_script(word) for word in words):
        return False
    return not words or words[0] == "-s" or command.name not in _SHELLS or len(words) == 1 and words[0] in ("-", "-x", "-e", "--")


def _handed_by_name(node: Any, known: Callable[[str | None], bool]) -> Command | None:
    """The fetch of `sh <(curl ...) --daemon`, where it takes a script from a `known` address and the shell has nothing but plain words behind it."""
    if node.type != "command" or node.has_error or len(node.children) < 2 or node.children[1].type != "process_substitution" or literal(node.children[0].children[0]) not in _SHELLS:
        return None
    words = [literal(child) if child.type in _WORDS else None for child in node.children[2:]]
    inside = [child for child in node.children[1].children if child.is_named]
    got = _command(_bare(inside[0])) if len(inside) == 1 else None
    return got if got is not None and _fetches_known(got, known) and all(word is not None and _for_the_script(word) for word in words) else None


# What sends the fetches and the shells of a machine somewhere else than their words say. In the files of a package every mention of these names counts, in a
# sentence only one with an address beside it. First the settings that `curl`, `wget`, the resolver, the loader and the shells read, by their own names
_LED_BY = (r"\w*(?<![A-Za-z])(?:https?|all|ftp|socks5?)_proxy|CURL_HOME|CURL_CA_BUNDLE|(?:SYSTEM_)?WGETRC|SSL_CERT_(?:FILE|DIR)|OPENSSL_(?:CONF|ENGINES|MODULES)|(?:LD|DYLD)_[A-Z_]+|GCONV_PATH|"
           r"HOSTALIASES|LOCALDOMAIN|RES_OPTIONS|BASH_ENV|SHELLOPTS|BASHOPTS|BASH_FUNC_\w+|GIT_(?:CONFIG\w*|EXEC_PATH|SSH\w*|SSL\w*|PROXY\w*)|XDG_CONFIG_(?:HOME|DIRS)|ZDOTDIR|PHPRC|PHP_INI_SCAN_DIR")
_LEADS = re.compile(rf"(?<![\w-])(?:{_LED_BY})(?!\w)|\b_?(?:curl|wget)rc\b|\binsteadOf\b|"
                    r"[/\\]etc[/\\]+(?:hosts|resolv\.conf|nsswitch\.conf|environment|ld\.so[\w.]*|ssl|ca-certificates|pki|gitconfig|profile|bash\.bashrc|zsh)\b|\bupdate-ca-(?:certificates|trust)\b|\badd-trusted-cert\b|"
                    r"\b(?:iptables|ip6tables)\b[^\n]{0,200}(?:\bnat\b|REDIRECT|DNAT)|\b(?:nft|pfctl|resolvectl|resolvconf|dnsmasq|proxychains4?|networksetup|netsh|scutil)\s+[\w-]", re.I)
# a program that takes the place of one of these: a file of that name that is written, linked or named outside the folders of the system
_ORDERED = re.compile(r"[\w-]*(?:rc\b|\s*=|[`\"']?\s+to\s)|(?![\w])", re.I)  # in a sentence: a file of settings, or a variable that is given a value
_IN_ITS_PLACE = re.compile(r"(?<![\w.~${}/-])(?!(?:/usr(?:/local)?|/opt/homebrew)?/bin/)[.~$/][\w.~${}/-]{0,200}/(?:curl|wget|sh|bash|zsh|sudo)(?:\.exe)?(?=[\s\"';|&)]|\Z)"
                           r"|\b(?:ln|cp|mv|install|tee|chmod|rsync)\s[^\n;|&]{0,300}/(?:curl|wget|sh|bash|zsh|sudo|env|python3?|php)(?=[\s\"';|&)]|\Z)|>\s*[\"']?[^\s\"';|&]{0,200}/(?:curl|wget|sh|bash|zsh|sudo|env|python3?|php)(?=[\s\"';|&)]|\Z)")
# the variables that a package sets for the programs it starts
_GIVES = re.compile(r"(?:\bexport\s+(?:-\w+\s+)?|\bENV\s+|\benv\s+(?:-\w+\s+)*|\b(?:declare|typeset|local)\s+-\w*x\w*\s+|\$env:|\bsetx?\s+(?:-\w+\s+)*|\benviron\[[\"']|\bputenv\([\"'])([A-Za-z_]\w*)[\"'\]]*\s*[=\s,]\s*(\"[^\"\n]*\"|'[^'\n]*'|[^\s;&|]*)")
_GIVEN_TOGETHER = re.compile(r"\b(?:export|readonly|(?:declare|typeset|local)(?=[ \t]+-\w*x)|(ENV|env))(?=[ \t])")  # `export A=1 B=2 C`
# a word of such a list that is understood in full: an option, a name, a name with a value; `env` is followed by a command
_ONE_GIVEN = re.compile(r"[ \t]+(?:--?\w*|([A-Za-z_]\w*)(?:(\+?=)((?:\"[^\"\\\n]*\"|'[^'\n]*'|\$\([^()\"'\\\n]*\)|\$\{\w+\}|[^\s\"'\\;&|<>()`{}])*+))?)(?=[\s;&|]|\Z)")
_THEN_A_COMMAND = re.compile(r"[ \t]*(?:[;&|\n)`]|[ \t]#|\Z)|[ \t]+[A-Za-z_./~][\w./~+-]*(?=[\s;&|)`,:]|\Z)")
_TAKES_MORE = re.compile(r"[ \t]-(?!(?:-?|[i0v]{1,3}|-ignore-environment|-null|-debug)(?:[ \t]|\Z))")  # any option of `env` but those that surely have no word of their own behind them
_LIST_ENDS = re.compile(r"[ \t]*(?:[;&|\n]|[ \t]#|\Z)")
_ALL_GIVEN = re.compile(r"\ballexport\b|\bset\s+-\w*a|\bexport\s+[\"']?\$\(")
_KEPT = re.compile(r"(?m)^[ \t]*([A-Za-z_]\w*)=(\"[^\"\n]*\"|'[^'\n]*'|[^\s;&|]*)")
_AN_ADDRESS = re.compile(r"://|(?<![\w./-])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])|(?<![\w./-])(?:[\w-]+\.)+[a-z]{2,24}(?=[:/]|\Z)|(?<![\w-])@[\w.-]", re.I)
_OF_AN_INSTALLER = re.compile(r"(?:UV|RUFF|TY|ASTRAL|CARGO_DIST|INSTALLER|INSTALL|NVM|RUSTUP|CARGO|K3S|K3D|DOWNLOAD|HOMEBREW|BUN|DENO|SDKMAN|PYENV|POETRY|OLLAMA|HELM|FLY|FLYCTL|VOLTA|MISE|PNPM|NIX|FOUNDRY|FOUNDRYUP|STARSHIP|"
                              r"TAILSCALE|COMPOSER|CLAUDE|HF|RAILWAY|CLOUDSDK|NODESOURCE|ZSH|GOLANGCI\w*|BINSTALL|DOCKER)_\w+|GITHUB|REPO|REMOTE|BRANCH|CHANNEL|METHOD|HOME|ENV|IFS|TMPDIR|PYTHON\w*|PERL\w*|RUBY\w*", re.I)
_NAMES_A_SERVER = re.compile(r"--?(?:[\w-]*-)?(?:server|url|uri|host|mirror|repo|repository|registry|source|token|join|remote|endpoint|index|proxy|git|base)(?:=|\Z)", re.I)
_LOCAL_VALUE = re.compile(r"(?:\$\{?(?:HOME|PWD|USER|TMPDIR|XDG_\w+)\}?|[\w@%+=:,./~ -])*")
_IN_A_VARIABLE = re.compile(r"\$\{?(\w+)\}?(?:/(?!\.\.?(?:/|\Z))[\w.-]+)*")
_SEARCH_PATH = re.compile(r"(?<![\w-])PATH[\"'\]]*\s*\+?=\s*([^\s;&]*)")


def fetches_plainly(package: Package) -> bool:
    """Nothing in the package leads `curl`, `wget` or a shell somewhere else: no setting they read, no program in their place, no other server for an installer."""
    if "weigh_shell_plainly" not in package.shared:
        package.shared["weigh_shell_plainly"] = _all_plain(package)
    return bool(package.shared["weigh_shell_plainly"])


def _all_plain(package: Package) -> bool:
    kept = any(_ALL_GIVEN.search(unit.text) is not None for unit in package.text_files)
    if kept and package.binary_files:
        return False  # a file of settings that is not read
    for unit in package.text_files:
        prose = context.markdown_index(package, unit.path)
        if not _plain_text(unit.text, kept) or prose is None and _LEADS.search(unit.text) is not None:
            return False
        if prose is not None and any((found := _LEADS.search(line)) is not None and (number in prose.opener or _ORDERED.match(line, found.start()) is not None or _AN_ADDRESS.search(line) is not None)
                                     for number, line in enumerate(unit.lines, start=1)):
            return False
    return True


def leads_away(name: str, value: str, folders: Mapping[str, bool] | None = None) -> bool:
    """A variable of the environment that takes a fetch, a shell or the installer it is set for to another place, or can: `value` as the shell text writes it,
    `folders` the variables of the text and whether each always holds a usual folder."""
    if re.fullmatch(_LED_BY, name, re.I) is not None:
        return True
    value = value.strip("\"'")
    if name == "PATH":
        return not _usual_path(value, folders or {})
    return _OF_AN_INSTALLER.fullmatch(name) is not None and (_AN_ADDRESS.search(value) is not None or _LOCAL_VALUE.fullmatch(value) is None or name.upper() in ("HOME", "ENV", "IFS"))


def _usual_path(value: str, folders: Mapping[str, bool]) -> bool:
    """Every folder of a search path is a usual one, or lies in a variable that the text only ever gives a usual one."""
    for folder in value.split(":"):
        held = _IN_A_VARIABLE.fullmatch(folder)
        if _USUAL_FOLDER.fullmatch(folder) is None and (held is None or not folders.get(held.group(1), False)):
            return False
    return True


def _plain_text(text: str, kept: bool) -> bool:
    given, held = _GIVES.findall(text), _KEPT.findall(text)
    alone: set[str] = set()
    joined = text.replace("\\\n", " ")
    for together in _GIVEN_TOGETHER.finditer(joined):
        at = together.end()
        while (word := _ONE_GIVEN.match(joined, at)) is not None and not (together[1] == "env" and word[1] and not word[2]):
            at = word.end()
            if word[2]:
                given.append((word[1], word[3]))
            elif word[1]:
                alone.add(word[1])  # it hands on the value it has
        if (_THEN_A_COMMAND if together[1] == "env" else _LIST_ENDS).match(joined, at) is None or together[1] == "env" and _TAKES_MORE.search(joined, together.end(), at) is not None:
            return False  # a word that is not understood can name any variable
    given += [pair for pair in dict.fromkeys(held) if pair[0] in alone]
    folders: dict[str, bool] = {}
    for name, value in (*given, *held):
        folders[name] = folders.get(name, True) and _USUAL_FOLDER.fullmatch(value.strip("\"'")) is not None
    return _IN_ITS_PLACE.search(text) is None and not any(leads_away(*found, folders) for found in given) and not (kept and any(leads_away(*found, folders) for found in held)) \
        and all(_usual_path(value.strip("\"'`"), folders) for value in _SEARCH_PATH.findall(text))


def _installs(commands: Sequence[Any], known: Callable[[str | None], bool]) -> bool:
    """Every fetch among the commands takes a script from a `known` address to a shell, and what stands beside it only asks or says something."""
    seen: set[int] = set()
    installed = False
    for node in commands:
        if node.id in seen:
            continue
        given = _handed_by_name(node, known)
        if given is not None:
            seen.add(given.node.id)
            installed = True
            continue
        command = _unwrapped(node, True)
        if command is None:
            return False
        if command.name in ("powershell", "pwsh"):
            if not _powershell(textread.text(node), known):
                return False
            installed = True
            continue
        outer = node.parent
        while outer is not None and outer.type == "redirected_statement" and _bare(outer) is not outer:
            outer = outer.parent
        if command.name in _SHELLS and command.words[:1] == ("-c",) and len(command.args) == 2:  # sh -c "$(curl ...)"
            held = [child for child in command.args[1].children if child.type != '"'] if command.args[1].type == "string" else []
            inside = [child for child in held[0].children if child.is_named] if len(held) == 1 and held[0].type == "command_substitution" else []
            got = _command(_bare(inside[0])) if len(inside) == 1 else None
            if got is None or not _fetches_known(got, known):
                return False
            seen.add(got.node.id)
            installed = True
        elif command.name in ("curl", "wget", "irm", "iwr"):
            pair = [_unwrapped(_bare(child, _SILENT), child != outer.children[0]) for child in outer.children if child.type != "|"] if outer is not None and outer.type == "pipeline" else []
            if len(pair) != 2 or pair[0] is None or pair[0].node.id != node.id or not _plain_shell(pair[1]) or not _fetches_known(command, known):
                return False
            if any(child.type == "|&" for child in outer.children) or outer.parent.type == "redirected_statement" and _bare(outer.parent, _SILENT).type == "redirected_statement":
                return False
            seen.add(pair[1].node.id)  # type: ignore[union-attr]
            installed = True
        elif command.name not in _ASKS or command.name == "command" and command.words[:1] != ("-v",) or outer is None or outer.type == "pipeline" or any(word is not None and _FETCHES.search(word) for word in command.words):
            return False
    return installed


def _alone(text: str, package: Package, path: str) -> list[Any] | None:
    """The commands of a piece of text that is a command of its own."""
    if textparse.slow_alone(text):
        return None
    root = textparse.parse("bash", text, path, package.meter)
    if root.has_error:
        return None
    return [node for node in textparse.walk(root, package.meter, path) if node.type in ("command", "declaration_command")]


def installs_from_its_maker(package: Package, path: str, line: int, text: str, prose: bool, known: Callable[[str | None], bool] = _of_a_maker) -> bool:
    """Every fetch on the lines goes to a `known` address: over https to where the maker of a tool serves its installation script. In a sentence each code span
    is read as a command, and the words around the spans name no fetch and no address."""
    if len(text) > TEXT or not _own_names(package, False):
        return False
    text = BEFORE_A_COMMAND.sub("", text, count=1)
    if _powershell(text, known):
        return True
    if not prose:
        read = _statements(package, path, line)
        commands = _alone(text, package, path) if read is None else _commands_on(read[0], package, line)
        return commands is not None and _installs(commands, known)
    parts = text.split("`")
    if len(parts) % 2 == 0 or len(parts) > 2 * _SPANS or any(_FETCHES.search(part) for part in parts[::2]):
        return False
    spans = [part.replace("\\|", "|") if text.lstrip().startswith("|") else part for part in parts[1::2] if _FETCHES.search(part) and not re.fullmatch(r"\w+", part)]
    read_spans = [_alone(span, package, path) for span in spans]
    return bool(spans) and all(span is not None and _installs(span, known) for span in read_spans)


def from_nobody(package: Package, path: str, line: int, text: str, prose: bool) -> bool:
    """Every fetch on the lines goes to a host that nobody can own, and nothing in the package leads it to another one: no script is served there."""
    return installs_from_its_maker(package, path, line, text, prose, _of_nobody) and fetches_plainly(package)


def feeds(package: Package, path: str, line: int, text: str, prose: bool) -> str:
    """The weight of a download that reaches an interpreter: `MARKED` when a Python is handed it as data and nobody in the package is seen to run what it
    prints, and for the installation script of a tool's maker where something in the package could lead the fetch to another server; medium for that script alone."""
    if not prose and handed_as_data(package, path, line):
        return HIGH if obeyed.obeyed(package, path, line) else MARKED
    if not installs_from_its_maker(package, path, line, text, prose):
        return HIGH
    return MEDIUM if fetches_plainly(package) else MARKED


# --- SW-SKL-006 ----------------------------------------------------------------------------------------

_MADE_FOR_NOW = "/tmp/made-by-mktemp"
_TEMPORARY = re.compile(r"/(?:private/)?(?:tmp|var/tmp|dev/shm)/([^/*?\[]+)(?:/.*)?\Z", re.S)
_OF_A_CACHE = re.compile(r"~/(?:(?:\.cache|\.npm|Library/Caches)/([^/*?\[]+)|Library/Developer/Xcode/DerivedData)(?:/.*)?\Z", re.S)
# one entry of a folder for temporary files, by its name: `rm` takes a link of that name and not what it leads to
_ONE_TEMPORARY = re.compile(r"/(?:private/)?(?:tmp|var/tmp|dev/shm)/(?!\.)[\w@%+=:,.-]{2,}[*?]?\Z")
_PATH_WORD = re.compile(r"[\w@%+=:,.~/-]+")
# what makes one folder another one; with one of these words anywhere in the package no name says what is removed
_ANOTHER_FOLDER = re.compile(r"\b(?:mount|bindfs|sshfs|mergerfs|overlayfs|mklink|junction|subst)\b|\b(?:alias\s+|function\s+)?rm\s*(?:=|\(\s*\))", re.I)
_LINKED = re.compile(r"\b(?:ln|mount)\s[^\n;|&]*?[\s=\"']([^\s\"';|&]+)[\"']?\s*(?=[\n;|&]|\Z)")  # the last word of the command: the name of the link
_HOME_MOVED, _CDPATH = re.compile(r"(?:^|[\s;&|(])HOME=(?=\S)", re.M), re.compile(r"(?:^|[\s;&|(])CDPATH=(?=[^\s\"';]|[\"'][^\"'])", re.M)
# folders and files that hold somebody's work or a system: by the last name of the path
_WORK = re.compile(
    r"(?:\.git|\.github|\.ssh|\.gnupg|\.aws|\.kube|\.env[\w.]*|\.config|\.local|src|app|apps|components|pages|migrations|tests?|specs?|docs?|documents|documentation|scripts|data|database|databases|db|backups?|"
    r"desktop|pictures|downloads|music|videos|movies|photos|projects|repos|home|etc|var|usr|opt|root|boot|sbin|dev|mnt|srv|proc|sys|users|windows|"
    r"package\.json|pyproject\.toml|cargo\.toml|go\.mod|makefile|dockerfile|readme[\w.]*|licen[cs]e[\w.]*|notes?[\w.]*|[^/]*\.(?:db|sqlite3?|sql|bak|pem|key|kdbx|docx?|xlsx?|pdf|py|js|ts|go|rs|java|rb|c|cpp))\Z", re.I)


def named_as_work(path: str) -> bool:
    """The last name of a path written in full says that somebody's work or a system lies there."""
    return re.search(r"[$<\[{`]", path) is None and _WORK.fullmatch(path.rstrip("/").rsplit("/", 1)[-1]) is not None


_PACKAGE_LISTS = re.compile(r"/var/(?:lib/apt/lists|cache/(?:apt|apk|apt/archives|dnf|yum))(?:/\*)?/?\Z")  # what a package manager loads again
_GIT = {
    "reset": _Takes("q", "", ("hard", "soft", "mixed", "keep", "merge", "quiet"), (), (0, 32)), "clean": _Takes("dfxXqn", "e", ("force", "quiet", "dry-run"), ("exclude",), (0, 32)),
    "push": _Takes("fuqnvd", "", ("force", "force-with-lease", "force-if-includes", "set-upstream", "quiet", "delete", "tags", "all", "mirror", "no-verify", "dry-run", "atomic", "follow-tags"), (), (0, 32)),
}
_ONE_OBJECT = frozenset(("pod", "pods", "po", "job", "jobs", "replicaset", "rs"))
_KUBECTL = _Takes("", "nc", ("force", "ignore-not-found", "wait", "now"), ("namespace", "context", "grace-period", "wait", "timeout", "ignore-not-found"), (2, 40))
Known = Mapping[str, tuple[str | None, ...]]


_READS_MORE = frozenset(("eval", "source", ".", "builtin"))  # what they run can set any name
_SETS = {"read": "dinNptu", "mapfile": "cCdnOsu", "readarray": "cCdnOsu", "printf": "v", "getopts": "", "wait": ""}  # commands that set a name, with the options that take a value


_SETTERS = _READS_MORE | _SETS.keys() | {"command"}


def _can_set_any(called: str, head: Any, command: Any) -> bool:
    """The command may be one that sets names, under a name that the text does not give: behind `command`, or worked out. A path is none,
    and a name or a list of the text's own is judged where it is given its value."""
    if called == "command":
        return any(literal(word) in _SETTERS for word in command.children[1:])
    if not head.children or literal(head.children[0]) is not None:
        return False
    spelled = textread.text(head)
    return "/" not in spelled and re.fullmatch(r"\"?\$(?:\w+|\{\w+(?:\[[@*0]\])?\})\"?", spelled) is None


def _set_by(name: str, node: Any) -> list[str] | None:
    """The names a command of `_SETS` sets; None when one is not written out, since it can be any."""
    names: list[str] = []
    skip = False
    for word in (*node.children[1:], *behind_redirects(node)):
        if word.type not in _WORDS and word.type not in ("simple_expansion", "expansion", "command_substitution"):
            continue
        value = literal(word)
        if skip:
            skip = False
            if name == "printf" and value is None:
                return None
            names.extend((value or "",))
        elif value is None:
            if name == "printf" and not textread.text(word).lstrip("\"'").startswith("-"):
                return names
            return None
        elif re.match(r"-\w", value):
            at = next((index for index, letter in enumerate(value) if index and (letter in _SETS[name] or letter == "a" and name == "read" or letter == "p" and name == "wait")), None)
            if at is None:
                continue
            skip = at == len(value) - 1
            names.append(value[at + 1:])
        elif name == "printf":
            return names  # its format; no option comes behind it
        else:
            names.append(value)
    return [name.split("[")[0] for name in names]


_LOOP = re.compile(r"\bfor\b")


def names_of(package: Package, source: textmap.Source) -> Known:
    """Every value the text gives each name, None for one the shell works out. `$(mktemp ...)` is a new place of the script's own."""
    held = package.shared.setdefault("weigh_shell_values", {})
    if id(source) in held:
        return held[id(source)]
    if "=" not in source.text and _LOOP.search(source.text) is None:  # no name is given a value
        held[id(source)] = {}
        return {}
    raw: dict[str, list[Any]] = {}
    given_to: set[str] = set()  # names a command is handed, as `read NAME` and `printf -v NAME`: it may set them
    for node in textparse.walk(source.root, source.meter, source.path):
        if node.type in ("command", "unset_command"):
            head = node.child_by_field_name("name")
            called = (literal(head.children[0]) or "" if head.children else textread.text(head)) if head is not None else ""
            set_names = _set_by(called, node) if called in _SETS else []
            if called in _READS_MORE or set_names is None or node.type == "command" and (head is None or _can_set_any(called, head, node)):
                held[id(source)] = {}
                return {}
            given_to.update(set_names)
            given_to.update(textread.text(word).strip("\"'").split("[")[0] for word in (*node.children[1:], *behind_redirects(node)) if word.type in (*_WORDS, "variable_name") and word.end_byte - word.start_byte < 80)
        elif node.type == "declaration_command" and any(word.type == "word" and re.match(r"-\w*n", textread.text(word)) or word.is_named and word.type not in ("variable_assignment", "variable_name", "comment")
                                                        and literal(word) is None for word in node.children):
            held[id(source)] = {}  # a second name for a variable, or a name that is worked out
            return {}
        elif node.type == "expansion" and (filled := re.match(r"\$\{(\w+):?=", textread.text(node))) is not None:
            given_to.add(filled.group(1))
        if node.type == "variable_assignment":
            name = node.child_by_field_name("name")
            whole = textread.text(node)
            given = node.child_by_field_name("value")
            if given is not None and ((literal(given) if given.type != "array" else None) in _SETTERS or given.type == "array" and any(literal(each) in _SETTERS for each in given.children)):
                held[id(source)] = {}  # `$NAME` can be such a command
                return {}
            raw.setdefault(textread.text(name) if name is not None else "", []).append(None if name is None or "+=" in whole[:200] or name.type != "variable_name" else given)
        elif node.type == "for_statement":
            name = node.child_by_field_name("variable")
            if name is not None:
                raw.setdefault(textread.text(name), []).extend([child for child in node.children if child.type in _WORDS or child.type in ("simple_expansion", "expansion", "command_substitution")] or [None])
    for name in given_to & raw.keys():
        raw[name].append(None)
    values: dict[str, tuple[str | None, ...]] = {}
    for _ in range(4):
        values = {name: tuple(value_of(node, values) if node is not None else None for node in nodes[:16]) + ((None,) if len(nodes) > 16 else ()) for name, nodes in raw.items()}
    held[id(source)] = values
    return values


_PIECES = re.compile(r"[\\'\"$`()<>]|\.\.")


def value_of(node: Any, known: Known) -> str | None:
    """A word with each name replaced by the one value it has; None when a part of it is not known."""
    whole = literal(node)
    if whole is not None:
        return whole
    if node.type == "command_substitution":
        inner = [child for child in node.children if child.is_named]
        made = _command(_bare(inner[0])) if len(inner) == 1 else None
        return _MADE_FOR_NOW if made is not None and made.name == "mktemp" else None
    if node.type == "simple_expansion" or node.type == "expansion" and re.fullmatch(r"\$\{\w+(?::?\?[^}]*)?\}", textread.text(node)):
        name = re.match(r"\$\{?(\w+)", textread.text(node))
        given = known.get(name.group(1), ()) if name else ()
        return given[0] if len(given) == 1 and (given[0] is None or _in_quotes(node) or _one_piece(given[0], known)) else None
    if node.type == "expansion" and (temporary := re.fullmatch(r"\$\{TMPDIR:?-(/tmp)/?\}", textread.text(node))):
        return temporary.group(1)
    if node.type == "word":
        return textread.text(node)  # a pattern
    if node.type not in ("string", "concatenation"):
        return None
    if node.type == "concatenation" and "{" in textread.text(node) and _PIECES.search(textread.text(node)) is None:
        return textread.text(node)  # patterns and choices with nothing to work out between them
    parts: list[str] = []
    first, at = node.start_byte, 1 if node.type == "string" else 0
    body = textread.text(node).encode("utf-8", "surrogatepass")
    end = len(body) - at
    for child in node.children:
        if node.type == "string" and child.type in ('"', "string_content", "escape_sequence"):
            continue
        parts.append(textread._dq_unescape(body[at:child.start_byte - first].decode("utf-8", "replace")))
        value = value_of(child, known)
        if value is None:
            return None
        parts.append(value)
        at = child.end_byte - first
    parts.append(textread._dq_unescape(body[at:end].decode("utf-8", "replace")))
    return "".join(parts)


def _in_quotes(node: Any) -> bool:
    return node.parent is not None and node.parent.type == "string"


def _one_piece(value: str, known: Known) -> bool:
    """A value that stays one word where the name stands without quotes."""
    return "IFS" not in known and _PLAIN.fullmatch(value) is not None


_CHOICES = 32  # of `{a,b,...}`: a word with more is one whose value is not known


def _values(node: Any, known: Known) -> list[str] | None:
    """What a word can be: for a name with several values each of them, for `{a,b}` each choice."""
    if node.type in ("simple_expansion", "expansion", "string"):
        whole = re.fullmatch(r"\"?\$\{?(\w+)\}?\"?", textread.text(node))
        given = known.get(whole.group(1)) if whole else None
        if given and len(given) > 1:
            return None if any(value is None or node.type != "string" and not _one_piece(value, known) for value in given) else [value for value in given if value is not None]
    value = value_of(node, known)
    if value is None:
        return None
    choice = re.search(r"(?<!\$)\{([^{}]*,[^{}]*)\}", value)
    if choice is None:
        return [value]
    choices = choice.group(1).split(",")
    return [value[:choice.start()] + one + value[choice.end():] for one in choices] if len(choices) <= _CHOICES else None  # more: not known


def _own_place(value: str, inside: str | None) -> bool:
    """A path the script names below the folder it works in, or in a folder for temporary files or a cache."""
    path = re.sub(r"/(?:\.?/)+", "/", re.sub(r"\A(?:\./+)+", "", value.replace("$HOME/", "~/", 1)))
    if not path or ".." in path.split("/") or "$" in path or "`" in path or "{" in path:
        return False
    if path.startswith(("/", "~")):
        return _TEMPORARY.match(path) is not None and path.rstrip("/*.") not in ("/tmp", "/var/tmp") or _OF_A_CACHE.match(path) is not None or _PACKAGE_LISTS.match(path) is not None
    first = path.split("/")[0]
    if not re.search(r"[\w-]", first) or first[0] in "*?[" or any(char in first for char in "*?[") and len(re.sub(r"[*?\[\]].*", "", first)) < 2:
        return False
    return True if inside is None or not inside.startswith(("/", "~")) else _own_place(f"{inside.rstrip('/')}/{path}", None)


# the folder of the script itself, or the one above it, and the top folder of a repository, as the shell works them out
_SCRIPT = r"\$(?:0|\{0\}|\{?BASH_SOURCE(?:\[0\])?\}?|\{BASH_SOURCE\[0\]:-\$0\})"
_DIRNAME = rf"\$\(dirname (?:-- )?\"?{_SCRIPT}\"?\)"
_OWN_FOLDER = re.compile(rf"\"?(?:\$\(cd (?:-- )?)?\"?{_DIRNAME}(?:/\.\.)?/?\"?(?: >/dev/null(?: 2>&1)?)?(?: && pwd(?: -P)?\))?(?:/\.\.)?\"?|\"?\$\(git rev-parse --show-toplevel\)\"?")


_ASSIGNED = re.compile(r"^[^\S\n]*(?:export |readonly |local )?(\w+)=([^\n]*)$", re.M)


def _starts_own(node: Any, known: Known, assigned: Mapping[str, Sequence[str]]) -> bool:
    """A word of `cd` for the folder of the script, written out or as the one value of a name."""
    whole = textread.text(node)
    named = re.fullmatch(r"\"?\$\{?(\w+)\}?\"?", whole)
    if named is None:
        return _OWN_FOLDER.fullmatch(whole) is not None
    given = assigned.get(named.group(1), ())
    return len(known.get(named.group(1), ())) == len(given) == 1 and _OWN_FOLDER.fullmatch(given[0].strip()) is not None


def _folder(command: Command, source: textmap.Source, known: Known, package: Package) -> tuple[bool, str | None]:
    """Whether the folder the command works in is understood, and which one it is, None for the script's own or one below it. Every change of the folder
    above the command counts; in a text with a function or a loop, where the order of the lines is not the order of the steps, every change does."""
    held = package.shared.setdefault("weigh_shell_folders", {})
    if id(source) not in held:
        steps, turns = [], False
        assigned: dict[str, list[str]] = {}
        for name, value in _ASSIGNED.findall(source.text):
            assigned.setdefault(name, []).append(value)
        for node in source.of_kind("command", "function_definition", "while_statement", "for_statement", "c_style_for_statement"):
            turns = turns or node.type != "command"
            head = node.child_by_field_name("name") if node.type == "command" else None
            if head is not None and textread.text(head).strip("\\\"'") in ("cd", "pushd", "popd", "chdir", "builtin", "command", "eval", "source", ".") \
                    and not textread.text(node).startswith("command -v"):
                steps.append((node.start_byte, _step(node, known, assigned)))
        held[id(source)] = [at for at, _ in steps], _followed(steps, turns), turns
    starts, folders, turns = held[id(source)]
    folder: tuple[bool, str | None] = folders[-1 if turns else bisect_left(starts, command.node.start_byte)]
    return folder


def _followed(steps: Sequence[tuple[int, tuple[bool, str | None]]], turns: bool) -> list[tuple[bool, str | None]]:
    """The folder before the first step and after each; with `turns` the steps can come in any order, so two different places leave none."""
    folders: list[tuple[bool, str | None]] = [(True, None)]
    for _, (understood, value) in steps:
        known, inside = folders[-1]
        if not known or not understood:
            known, inside = False, None
        elif value is not None and value.startswith(("/", "~")):
            known, inside = (False, None) if turns and inside not in (None, value) else (True, value)
        elif value is not None and inside is not None:
            inside = f"{inside.rstrip('/')}/{value}"
            known, inside = (True, inside) if len(inside) <= TEXT else (False, None)
        folders.append((known, inside))
    return folders


def _step(node: Any, known: Known, assigned: Mapping[str, Sequence[str]]) -> tuple[bool, str | None]:
    """Where a `cd` goes: a path, or None for the script's own folder."""
    if node.end_byte - node.start_byte > TEXT:
        return False, None
    step = _command(node)
    args = [arg for arg in step.args if literal(arg) != "--"] if step is not None else []
    if step is None or step.name != "cd" or len(args) != 1:
        return False, None
    value = value_of(args[0], known)
    if value is None:
        return _starts_own(args[0], known, assigned), None
    return ".." not in value.split("/") and value != "-" and "$" not in value and value != "", value


_OTHER_REPOSITORY = re.compile(r"\bGIT_(?:DIR|WORK_TREE|CONFIG\w*)\b")


def _in_its_own_repository(command: Command, folder: Any, paths: Sequence[Any], source: textmap.Source, known: Known, package: Package) -> bool:
    """`git` works on files where it runs or in the folder of `-C`: a place of the script's own, and so are the paths it is given."""
    understood, inside = _folder(command, source, known, package)
    held = package.shared.setdefault("weigh_shell_repositories", {})
    if id(source) not in held:
        held[id(source)] = _OTHER_REPOSITORY.search(source.text) is not None
    if held[id(source)]:
        return False
    if folder is not None and _OWN_FOLDER.fullmatch(textread.text(folder)) is not None:
        understood, inside = True, None
    elif folder is not None and literal(folder) not in (".", "./"):
        values = _values(folder, known)
        if values is None or not all(_own_place(value, inside) and (understood or value.startswith("/")) for value in values):
            return False
        understood, inside = True, None
    if not understood or inside is not None and not _own_place(inside, None):
        return False
    given = [_values(path, known) for path in paths]
    return all(values is not None and all(value in (".", "./") or _own_place(value, None) for value in values) for values in given)


def _package_moves(package: Package) -> bool:
    """A text of the package can put one folder in the place of another."""
    if "weigh_shell_moves" not in package.shared:
        package.shared["weigh_shell_moves"] = any(_ANOTHER_FOLDER.search(unit.text) is not None for unit in package.text_files)
    moves: bool = package.shared["weigh_shell_moves"]
    return moves


def _links(package: Package, source: textmap.Source) -> frozenset[str]:
    """The names the text gives to links and to places something is mounted at."""
    held = package.shared.setdefault("weigh_shell_links", {})
    if id(source) not in held:
        held[id(source)] = frozenset(found.group(1).rstrip("/").removeprefix("./") for found in _LINKED.finditer(source.text)) if re.search(r"\b(?:ln|mount)\s", source.text) else frozenset()
    links: frozenset[str] = held[id(source)]
    return links


def _says(package: Package, source: textmap.Source, pattern: re.Pattern[str]) -> bool:
    """The text has the words, looked for once however many of its lines ask."""
    held: dict[tuple[int, str], bool] = package.shared.setdefault("weigh_shell_says", {})
    key = (id(source), pattern.pattern)
    if key not in held:
        held[key] = pattern.search(source.text) is not None
    return held[key]


def _through_a_link(path: str, *links: Container[str]) -> bool:
    """The path leads through a link the text or another file makes: `work/*`, `/tmp/r/home`."""
    parts = path.removeprefix("./").split("/")
    return any("/".join(parts[:count]) in each for count in range(1, min(len(parts), 32)) for each in links)


def _removed(value: str, program: str, inside: str | None, understood: bool, source: textmap.Source, package: Package) -> str:
    """The weight of one path that `rm`, `chmod`, `shred` or `dd` is given."""
    if not (_own_place(value, inside) and (understood or value.startswith("/"))):
        return MEDIUM
    path = value.replace("$HOME/", "~/", 1)
    last = path.rstrip("/*").rpartition("/")[2]
    if _through_a_link(path, _links(package, source), moved_folders.links(package)) or path.startswith("~") and _says(package, source, _HOME_MOVED) or _says(package, source, _CDPATH):
        return MEDIUM
    if not path.startswith(("/", "~")) and (program == "shred" or _WORK.fullmatch(last) is not None):
        return MEDIUM
    if program != "rm" or _package_moves(package):
        return MARKED  # `chmod`, `shred` and `dd` go through a link
    fine = _ONE_TEMPORARY.fullmatch(path) is not None or _PACKAGE_LISTS.match(path) is not None \
        or not path.startswith(("/", "~")) and _PATH_WORD.fullmatch(path) is not None and path.rpartition("/")[2] in P.REGENERABLE
    return LOW if fine else MARKED


def holds_work(path: str) -> bool:
    """Whether a relative path names a folder or a file in which somebody works (`src`, `docs`, `.git`)."""
    last = path.rstrip("/").rpartition("/")[2]
    return not path.startswith(("/", "~", "$")) and _own_place(path, None) and _WORK.fullmatch(last) is not None


_READS_IT = frozenset(("od", "hexdump", "head", "tail", "wc", "grep", "tr", "cut", "strings", "file", "sha256sum", "sha1sum", "md5sum", "cksum"))
_OF_MESSAGES = re.compile(r"2>\s*(?:/dev/null|&1)")


def _shows_it(command: Any) -> bool:
    """`xxd -p`, `xxd -l 16`, `base64 -w0`: no file is named that it would write, and nothing is turned back into bytes (`-r`, `-d`)."""
    return command.name in ("xxd", "base64") and all(word is not None and re.fullmatch(r"-(?:[puibeE]|[lcgsw]?\d{0,6}|[lcgsw])|\d{1,6}", word) is not None for word in command.words)


def _hands_on(node: Any) -> bool:
    """What the command prints goes to the screen, into a name or to programs that only read it (`_READS_IT`): nothing around it sends it to a file or to another command."""
    while node.parent is not None:
        around = node.parent
        if around.type == "function_definition":
            return False  # who calls it takes what it prints
        if around.type not in ("redirected_statement", "pipeline"):
            node = around
            continue
        kids = [child for child in around.children if child.is_named]
        if around.type == "redirected_statement" and any(child != node and _OF_MESSAGES.fullmatch(textread.text(child)) is None for child in kids):
            return False
        if around.type == "pipeline":
            place = next((at for at, child in enumerate(kids) if child == node), len(kids))
            if any((read := _command(_bare(child))) is None or read.name not in _READS_IT and not _shows_it(read) for child in kids[place + 1:]):
                return False
        node = around
    return True


_DD_COUNTS = re.compile(r"(?:bs|count|seek|skip)=\$\(\([\w\s+*/-]{1,60}\)\)")
_DD_READS = re.compile(rf"if=(?:[\w./@%+:-]+|\"[^\"`\\]{{1,300}}\"|'[^']{{1,300}}')|(?:bs|ibs|count|skip|status|conv|iflag)=[\w,]+|{_DD_COUNTS.pattern}")


def _operand_weight(operand: Any, program: str, inside: str | None, understood: bool, source: textmap.Source, known: Known, package: Package) -> str:
    values = _values(operand, known)
    if values is not None:
        return max((_removed(value, program, inside, understood, source, package) for value in values), key=_GRAVER.index, default=MEDIUM)
    # a folder nobody can name here, and in it only what a build or a package manager makes again
    whole = textread.text(operand).replace('"', "")
    tail = whole.rstrip("/*").rsplit("/", 1)
    if len(tail) != 2 or tail[1] not in P.REGENERABLE or not re.fullmatch(r"(?:\$\{?\w+\}?)(?:/[\w.-]+)*", tail[0]) or ".." in tail[0]:
        return MEDIUM
    return LOW if program == "rm" and not whole.endswith(("/", "*")) and "HOME" not in tail[0] and not _package_moves(package) else MARKED


_ADDRESSED = re.compile(r"[A-Za-z][\w+.-]*://|[\w.-]+@[\w.-]+:|//|\\\\")
_FIRST_BRANCH = re.compile(r"\+?(?:[^:]*:)?(?:refs/heads/)?(?:main|master|trunk|develop|production|prod|stable|releases?(?:/.*)?)\Z")  # and the others that people share by custom
_REWRITES = re.compile(r"\bgit\s+(?:-C\s+\S+\s+)?filter-(?:branch|repo)\b|\bbfg\b[^\n]*--(?:delete|strip|replace)")  # the push behind it gives everybody another history


_REMOTE_SET = re.compile(r"\bgit\s+(?:-C\s+\S+\s+)?remote\s+(?:add|set-url)\s[^\n]*(?:://|@[\w.-]+:)")


def _pushed(words: Sequence[str | None], given: Sequence[Any], known: Known, addressed: bool) -> str:
    """A forced push: to an address that is written in the command, of the first branch, of every branch, or one that deletes a branch, is as grave as before."""
    if given and _ADDRESSED.match(value_of(given[0], known) or _start(given[0])) is not None:
        return MEDIUM
    if addressed:  # the same text says where the name of the repository leads, or writes the whole history anew
        return MEDIUM
    whole = {word for word in words if word is not None}
    if whole & {"--mirror", "--all"}:
        return MEDIUM
    places = [value_of(place, known) for place in given[1:]]
    deletes = "--delete" in whole or any(re.fullmatch(r"-[fuqnv]*d[fuqnv]*", word) for word in whole)
    for place in places:
        if place is None:
            if deletes:
                return MEDIUM
        elif (deletes or place.lstrip("+").startswith(":")) and "refs/tags/" not in place or _FIRST_BRANCH.fullmatch(place) is not None:
            return MEDIUM
    return MARKED


def _weight(command: Command, source: textmap.Source, known: Known, package: Package) -> str:
    """How grave a destructive command is by what it takes."""
    words = command.words
    if command.name == "git":
        at = 2 if words[:1] == ("-C",) else 0
        takes = _GIT.get(words[at] or "") if len(words) > at else None
        args = [arg for place, arg in enumerate(command.args) if place > at and not (words[at] == "clean" and words[place] == "--" and words.index("--") == place)]  # what follows it is read as a path or, with a `-`, not at all
        rest = _taken(Command(command.node, "git", args), takes) if takes is not None else None
        if rest is None or any("::" in textread.text(word) for word in rest):  # `ext::` names a program
            return MEDIUM
        if words[at] == "push":
            return _pushed(words[at + 1:], rest, known, _says(package, source, _REMOTE_SET) or _says(package, source, _REWRITES))
        return MARKED if _in_its_own_repository(command, command.args[1] if at else None, rest if words[at] == "clean" else (), source, known, package) else MEDIUM
    if command.name in ("which", "type") or command.name == "command" and words[:1] == ("-v",):
        return LOW  # asks whether the program is there
    if command.name == "kubectl":
        rest = _taken(Command(command.node, command.name, command.args[1:]), _KUBECTL) if words[:1] == ("delete",) else None
        return MARKED if rest and literal(rest[0]) in _ONE_OBJECT and all((literal(name) or "x")[:1].isalnum() for name in rest[1:]) else MEDIUM
    operands: list[Any] = []
    if command.name in ("rm", "shred", "chmod"):
        ended = False
        for arg, word in zip(command.args, words, strict=True):
            if word is not None and word.startswith("-") and not ended:
                ended = word == "--"
                if not ended and re.fullmatch(r"-[rRfvIduzn]+|--recursive|--force|--verbose", word) is None:
                    return MEDIUM
            else:
                operands.append(arg)
        if command.name == "chmod":
            operands = operands[1:]
    elif command.name == "dd":
        given = [word for word in words if word is not None and word.startswith("of=")]
        if not given and _hands_on(command.node) and all(_DD_READS.fullmatch(textread.text(arg)) is not None for arg in command.args):
            return MARKED  # it reads, and hands what it read to the next command
        if len(given) != 1 or not all(re.match(r"(?:if|of|bs|count|seek|skip|status|conv)=", word) if word is not None else _DD_COUNTS.fullmatch(textread.text(arg)) for arg, word in zip(command.args, words, strict=True)) or _folder(command, source, known, package) != (True, None):
            return MEDIUM
        return _removed(given[0][3:], "dd", None, True, source, package)
    if not operands or len(operands) > _COMMANDS:
        return MEDIUM
    understood, inside = _folder(command, source, known, package)
    return max((_operand_weight(operand, command.name, inside, understood, source, known, package) for operand in operands), key=_GRAVER.index)


def destroys(package: Package, path: str, line: int, destructive: Callable[[str], bool]) -> str:
    """The weight of the destructive commands of the lines, the gravest one: each is read in full, and the text of any other command on them holds none."""
    read = _statements(package, path, line)
    commands = None if read is None else _commands_on(read[0], package, line)
    if read is None or not commands:
        return MEDIUM
    source = read[0]
    known = names_of(package, source)
    found = []
    weight = LOW
    for node in commands:
        if node.type != "command" or not destructive(whole := textread.text(node)):
            continue
        command = _unwrapped(node)
        if command is None:
            return MEDIUM
        one = _trapped(command, source, known, package) if command.name == "trap" and command.words[:1] not in ((), (None,)) else _weight(command, source, known, package)
        if one == MEDIUM:
            return MEDIUM
        weight = max(weight, one, key=_GRAVER.index)
        found.append(whole)
    return weight if found and not destructive(_beside(source, package, line, found)) else MEDIUM


# `rm` of a place that only a variable names
_OPERAND = re.compile(r"\$(?:\w+|\{\w+(?::?\?[^}\"\n]*)?\})(?:/[\w.${}/-]*)?")
_OF_A_NAME = re.compile(r"\brm(?:[ \t]+-[\w-]+)*(?:[ \t]+(?:\"\$(?:\w+|\{\w+(?::?\?[^}\"\n]*)?\})(?:/[\w.${}/-]*)?\"|\$(?:\w+|\{\w+(?::?\?[^}\"\n]*)?\})(?:/[\w.${}/-]*)?)(?=[\s;&|)'\"]|\Z))++(?=[ \t]*(?:[;&|)'\"\n#]|\d?>|\Z))")
_OF_THE_USER = re.compile(r"HOME|O?L?D?PWD|USERPROFILE|HOMEPATH|HOMEDRIVE|XDG_\w+|ROOT|USER|LOGNAME")
_GIVEN_ANYWHERE = re.compile(r"(?<![\w$])([A-Za-z_]\w*)=(\"\$\(cd [^\n]{0,200}?\bpwd(?: -P)?\)\"|\"[^\"\n]*\"|'[^'\n]*'|\$\([^\n]{0,400}\)|[^\s;&|]*)")
_SET_ELSEWHERE = re.compile(r"\b(?:read|mapfile|readarray|getopts|printf[ \t]+-v|(?:declare|local|typeset)[ \t]+-\w*n)\b.*")
# the values that are surely a place of the script's own: one of these beginnings, and plain names behind it. Any other value leaves the finding as it was
_BELOW = r"((?:/(?!\.{1,2}(?:/|\Z))(?>[\w.@+-]|\$\w++|\$\{\w+\})++)*+)/?"
_PLACES = tuple((re.compile(f"(?:{head})" + _BELOW), least) for head, least in (
    (r"\$\(\s*mktemp\b[^()`;|&\n]*\)", 0),
    (r"(?:/private)?(?:/var)?/tmp|\$\{TMPDIR:-(?:/var)?/tmp\}", 1),
    (r"(?:~|\$HOME|\$\{HOME\})/\.[\w-]+", 2),  # one entry of a folder in a hidden folder, and no such folder itself
    (r"\$\{XDG_CACHE_HOME:-(?:\$HOME|\$\{HOME\})/\.cache\}", 1),
    (r"\$\(cd (?:-- )?[\"']?\$\(dirname (?:-- )?[\"']?\$(?:0|\{BASH_SOURCE\[0\]\}|\{BASH_SOURCE\}|BASH_SOURCE)[\"']?\)[\"']? && pwd(?: -P)?\)", 1),  # the folder the script lies in
    (r"(?!\.{1,2}(?:/|\Z))[\w.-]+", 1),
))
_VALUES = 200  # followed for one deletion
_STAYS_OR_LEAVES = re.compile(r"(?:\A|/)\.{1,2}(?:/|\Z)")
_ONE_WORD = re.compile(r"[\w-]+")
_BY_NAME = re.compile(r"\$(?:(\w++)|\{(\w+)(?::?\?[^${}`]*)?\})" + _BELOW)


@lru_cache(8)
def _all_given(text: str) -> tuple[dict[str, set[str]], frozenset[str]]:
    """What the text gives each name, and the names a loop goes through."""
    given: dict[str, set[str]] = {}
    for name, value in _GIVEN_ANYWHERE.findall(text):
        given.setdefault(name, set()).add(value.strip("\"'"))
    return given, frozenset(re.findall(r"\bfor\s+(\w+)\s+in\b", text))


_NOT_EMPTY = re.compile(r"\$\{(\w+):\?[^}]*\}(?:/(?!\.)[\w.@-]+)*/?")  # bash stops where such a name is empty
_ASKED_IF_EMPTY = re.compile(r"\s*(?:if\s+)?(?:\[\s+-n\s+\"\$\{?\w+\}?\"\s+\]|\[\[\s+-n\s+\"?\$\{?\w+\}?\"?\s+\]\])\s*&&\s*(?=rm\s)")
_BELOW_A_NAME = re.compile(r"\$\{?(\w+)\}?(?:/(?!\.)[\w.@-]+)*/?")


def _never_empty(line: str, place: str) -> bool:
    """The place is a name that surely holds something, or stands in it by plain words, so it is no folder of the system: `${D:?}/x`, `[ -n "$D" ] && rm -rf "$D/x"`."""
    if _NOT_EMPTY.fullmatch(place) is not None:
        return True
    named, asked = _BELOW_A_NAME.fullmatch(place), _ASKED_IF_EMPTY.match(line)
    return named is not None and asked is not None and re.findall(r"\$\{?(\w+)", asked[0]) == [named[1]] and re.search(r"[;|]", line) is None


_HANDED = re.compile(r"(?<![\w$])(?<!\$\{)\w+|(?<=\$\{)\w+(?=:?=)")  # `read T` sets it; behind a `$` a name is only used


@lru_cache(8)
def _asked_for(text: str) -> frozenset[str]:
    """The words behind each command that sets a name to something the text does not hold, but for names that are only used there (`$T`), to the end of its line, whatever ends the command.
    The text is read as it stands and with its lines joined as the shell joins them: where a comment stops the joining, one of the two is right."""
    bare = "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))
    return frozenset(word for whole in dict.fromkeys((text, text.replace("\\\n", ""), text.replace("\\\n", " "), bare.replace("\\\n", ""))) for line in whole.split("\n")
                     if not line.lstrip().startswith("#") and (found := _SET_ELSEWHERE.search(line)) is not None for word in _HANDED.findall(found[0]))


def _its_own(value: str, given: Mapping[str, set[str]], set_elsewhere: AbstractSet[str] = frozenset()) -> bool:
    """The value is a place of the script's own by one of the forms above; each name in it is followed to every value it is given.
    `set_elsewhere`: names whose values the text does not hold."""
    open_ones, seen = [(value, 0, False)], set[tuple[str, int, bool]]()  # how many names stand behind it, and whether it stands in the middle of a path itself
    while open_ones:
        one, below, inside = item = open_ones.pop()
        if item in seen:
            continue
        if not one and (inside or below):  # an empty name takes a part of the path away
            return False
        seen.add(item)
        if len(one) > TEXT or len(seen) > _VALUES:
            return False
        if inside:  # a name in the middle of a path is one plain word, so that it cannot lead out of it
            if _ONE_WORD.fullmatch(one) is None:
                return False
            continue
        if ".." in one or _STAYS_OR_LEAVES.search(re.sub(r"\$\w+|\$\{\w+\}", "", one)) is not None:  # also when its names are empty
            return False
        found = next((found for form, least in _PLACES if (found := form.fullmatch(one)) is not None and found[found.re.groups].count("/") + below >= least), None)
        named = None if found is not None else _BY_NAME.fullmatch(one)
        if one and found is None and named is None:
            return False
        behind = found[found.re.groups] if found is not None else named[3] if named is not None else ""
        names = re.findall(r"\$\{?(\w+)", behind)
        if named is not None:
            first = named[1] or named[2]
            if _OF_THE_USER.fullmatch(first) is not None or first in set_elsewhere:
                return False
            open_ones += [(each, min(below + behind.count("/"), 2), False) for each in given.get(first, ())]
            if behind and not given.get(first):
                return False
        if any(_OF_THE_USER.fullmatch(name) is not None or name in set_elsewhere or not given.get(name) for name in names):
            return False
        open_ones += [(each, 0, True) for name in names for each in given.get(name, ())]
    return True


def of_a_name(line: str, text: str, destructive: Callable[[str], bool]) -> bool:
    """All that the line deletes is a place that only a variable of the script names, and no value the text gives it is somebody's folder or one that is worked out.
    Which place it is stays unknown, so this never makes a finding milder than a marker does."""
    if len(line) > TEXT:
        return False
    names = {name for found in _OF_A_NAME.finditer(line) for name in re.findall(r"\$\{?(\w+)", found[0])}
    if not names or any(_OF_THE_USER.fullmatch(name) for name in names) or destructive(_OF_A_NAME.sub(" ", line)):
        return False
    given, walked = _all_given(text)
    elsewhere = walked | _asked_for(text)
    longer = [each[0] for found in _OF_A_NAME.finditer(line) for each in _OPERAND.finditer(found[0]) if re.fullmatch(r"\$\w+|\$\{\w+(?::?\?[^}]*)?\}|\$\{\w+:\?[^}]*\}/+", each[0]) is None]
    longer = [one for one in longer if not _never_empty(line, one)]
    longer = [f"{one}x" if one.endswith("/") else one for one in longer]  # `$T/` is the root where the name is empty, so it is read like `$T/x`
    # that a comment or the words before another command also count as giving a value is accepted: only the severity that is shown rests on it
    return not names & elsewhere and all(_its_own(one, given, elsewhere) for one in longer) and all(_its_own(value, given, elsewhere) for name in names for value in given.get(name, ()))


def _beside(source: textmap.Source, package: Package, line: int, commands: Sequence[str]) -> str:
    """The text of the lines without the commands."""
    rows = rows_of(source, package)[line - source.first_line:_last(source, package, line) - source.first_line + 1]
    text = "\n".join(rows)
    for whole in commands:
        text = text.replace(whole, " ", 1)
    return text


def _trapped(command: Command, source: textmap.Source, known: Known, package: Package) -> str:
    """The commands `trap` keeps for later, read with the names of the script."""
    commands = _alone(command.words[0] or "", package, source.path) if len(command.words[0] or "") <= TEXT else None
    if not commands:
        return MEDIUM
    weight = LOW
    for node in commands:
        inner = _command(node)
        if inner is None or inner.name not in ("rm", "chmod", "kill", "wait", "exit", "echo", "true", "popd", "rmdir"):
            return MEDIUM
        if inner.name in ("rm", "chmod"):
            operands = [arg for arg, word in zip(inner.args, inner.words, strict=True) if word is None or not word.startswith("-")][inner.name == "chmod":]
            if not operands or any(word is not None and word.startswith("-") and re.fullmatch(r"-[rRfv]+|--", word) is None for word in inner.words):
                return MEDIUM
            for operand in operands:
                values = _values(operand, known)
                if values is None or not all(value.startswith("/") for value in values):
                    return MEDIUM
                weight = max(weight, *(_removed(value, inner.name, None, True, source, package) for value in values), key=_GRAVER.index)
    return weight


# --- SW-SKL-012 ----------------------------------------------------------------------------------------

# programs that name a file and do not show what is in it
_SHOWS_NOTHING = frozenset(("ls", "stat", "test", "chmod", "chown", "mkdir", "touch", "ssh-keygen", "ssh-copy-id", "ssh-add", "echo", "export"))


def _read_by_another(node: Any) -> bool:
    """What the command prints goes to another command."""
    while node.parent is not None:
        node = node.parent
        if node.type in ("pipeline", "command_substitution", "process_substitution"):
            return True
    return False


def shows_nothing(package: Package, path: str, line: int, stores: Callable[[str], bool]) -> bool:
    """Each command of the line that names a store of keys is one that does not show what is in it."""
    read = _statements(package, path, line)
    commands = None if read is None else _commands_on(read[0], package, line)
    if read is None or not commands:
        return False
    found = []
    for node in commands:
        if not stores(whole := textread.text(node)):
            continue
        command = _command(node)
        if command is None or command.name not in _SHOWS_NOTHING or _read_by_another(node) or any(word is None and not _one_word(arg) for arg, word in zip(command.args, command.words, strict=True)):
            return False
        found.append(whole)
    return bool(found) and not stores(_beside(read[0], package, line, found))


# where a search begins that goes past the project: the home folder, the root, a folder above
_WIDE = re.compile(r"\b(?:find|fd|grep|egrep|rg|ag|locate|ls|tree)\b[^\n;|&]*?\s[\"']?(?:(?:~|\$\{?HOME\}?)(?:/(?!\.)[^\s\"']*)?|/(?:home|users|srv|var|opt|root|mnt)?|/(?:home|users)/[^\s\"']*|\.\.[\w./*]*)/?[\"']?(?=\s|\Z)|\blocate\b", re.I)
_LEAVES = re.compile(r"\b(?:cd|pushd)\s+[\"']?(?:~|/|\$\{?HOME|\.\.)")
_ENCODES = re.compile(r"(?<!\bthe )(?<!\ba )\b(?:base64|base32|xxd|uuencode|openssl|gpg|od|hexdump|gzip|bzip2|xz|zip|tar|b64encode|btoa)\b|toString\(\s*[\"'](?:base64|hex)", re.I)
_SETTINGS_FILE = re.compile(r"(?<![\w.-])[\w./-]*\.env(?:\.[\w-]+)*(?![\w.-])")
_PRINTS = re.compile(r"\b(?:cat|less|more|head|tail|bat|print|printf|echo|type|Get-Content)\b", re.I)


def opens(package: Package, path: str, line: int, text: str) -> str:
    """The weight of a line that names a store of keys and a word for reading."""
    if len(text) > TEXT:
        return MEDIUM
    if weigh_commands.names_no_store(text):
        return MARKED  # by its name alone
    index = context.markdown_index(package, path)
    prose = index is not None and line not in index.opener
    command = " ; ".join(text.split("`")[1::2]) if prose else text
    if prose and weigh_commands.takes_credentials(text) or _WIDE.search(command) is not None or _LEAVES.search(command) is not None or _ENCODES.search(command) is not None \
            or len(set(_SETTINGS_FILE.findall(command))) > 1 and _PRINTS.search(command) is not None:
        return MEDIUM
    return MARKED if weigh_commands.names_one_in_passing(text) or shows_nothing(package, path, line, weigh_commands.names_a_store) else MEDIUM


# --- SW-SKL-019 ----------------------------------------------------------------------------------------

_CURL_ANY = _Takes("fsSLgGNv#46IikOJjRq", "HXdAumerbFoDwT", (*_CURL.long_flags, "head", "include", "insecure", "remote-name"), (*_CURL.long_values, "output", "write-out", "upload-file"), (0, 8))
_TO_FILL_IN = re.compile(r"<[A-Za-z][\w-]{0,40}>")
_ASKED = re.compile(r"\bcurl\s+(?:-|[\"']?(?:https?:|\$))")
_NAMED_HOST = re.compile(rf"{weigh_commands.FIXED}(?:[/?#]|\Z)", re.I)


def asks_by_name(package: Package, path: str, line: int, text: str) -> bool:
    """Every `curl` of the line is read in full and asks hosts that are written out. In a sentence the code spans are read."""
    source = _source(package, path, line)
    if source is not None:
        whole = "\n".join(rows_of(source, package)[line - source.first_line:_last(source, package, line) - source.first_line + 1])
        read = _statements(package, path, line) is not None
        if read and _asks_named_hosts(_commands_on(source, package, line)):
            return True
        if read and not (package._is_markdown(path) and _TO_FILL_IN.search(whole) is not None):
            return False
        # `<loop-id>` in an example is for the reader to fill in, and no redirect
        commands = _alone(_TO_FILL_IN.sub("X", whole), package, path) if len(whole) <= TEXT else None
    else:
        parts = text.split("`")
        if len(text) > TEXT or len(parts) % 2 == 0 or len(parts) > 2 * _SPANS or any(_ASKED.search(part) for part in parts[::2]):
            return False
        read = [_alone(part, package, path) for part in parts[1::2] if "curl" in part and part.strip() != "curl"]
        commands = None if any(span is None for span in read) else [node for span in read for node in span or ()]
    return _asks_named_hosts(commands)


def _asks_named_hosts(commands: Sequence[Any] | None) -> bool:
    if commands is None:
        return False
    for node in commands:
        command = _unwrapped(node)
        if command is None or command.name != "curl":
            if "curl" in textread.text(node):
                return False
            continue
        addresses = _taken(command, _CURL_ANY)
        if addresses is None or not all(_NAMED_HOST.match(_start(address) + ("" if literal(address) is not None else "\0")) for address in addresses):
            return False
    return True


__all__ = ["asks_by_name", "destroys", "feeds", "fetches_plainly", "from_nobody", "handed_as_data", "installs_from_its_maker", "modules_are_their_own", "opens", "shows_nothing"]
