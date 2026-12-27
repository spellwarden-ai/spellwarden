"""2.0.0, for SW-SKL-007: a download that reaches an interpreter further down its pipeline, read from the syntax tree of the shell text.

`skill` finds `curl ... | sh` by its words. Here every other spelling is read: the interpreter with a path or behind `sudo`, `env`, `nohup`
and the like, stages between the two, and interpreters that have no name there. A stage between hands the text on unless it is known to
print something else (`wc`, `sha256sum`) or writes to a file. An interpreter counts when its standard input is its program; one with a
program of its own counts when that program can run what it reads. `eval "$(curl ...)"`, and a line that is nothing but `$(curl ...)`, run it without a pipe."""
from __future__ import annotations

import fnmatch
import re
from bisect import bisect_left
from collections.abc import Iterator, Sequence
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import command_texts, textmap, textparse, textread, weigh_shell

_CANDIDATE = re.compile(r"(?:curl|wget|fetch)(?:\.exe)?\b|(?<![\w./:-])(?:https?|xhs?)[ \t]+\S", re.I)
_ASKS = frozenset(("http", "https", "xh", "xhs"))  # HTTPie and its like: `http GET https://...`
_AN_ADDRESS = re.compile(r"https?://\S|:\d*/\S|[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:/\S*)?\Z", re.I)
_NO_PIPE = re.compile(r"\beval\b|\$\(|`")
_EVALUATED = re.compile(r"(?<![\w.$-])eval\s+[\"']?(?:\$\(|`)")  # on a line of a file that may be no shell text, where a backtick can be anything
_FETCH = frozenset(("curl", "wget", "fetch", "curl.exe", "wget.exe"))
_SHELLS = frozenset(("sh", "bash", "zsh", "ksh", "ksh93", "mksh", "dash", "ash", "rbash", "fish", "csh", "tcsh"))
_STANDARD_INPUT = frozenset(("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"))
# by program: the options that take the next word, the options that bring a program of their own
_READERS: dict[str, tuple[frozenset[str], re.Pattern[str]]] = {
    "python": (frozenset(("-W", "-X", "--check-hash-based-pycs")), re.compile(r"-[A-Za-z]*[cm]")),
    "node": (frozenset(("-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions")), re.compile(r"-[ip]?[ep]\Z|--(?:eval|print)")),
    "perl": (frozenset(("-I",)), re.compile(r"-(?![IMmx])[\w]*[eE]")),
    "ruby": (frozenset(("-I", "-r", "-C", "-E")), re.compile(r"-(?![IrCEKTxWF])[\w]*e")),
    "php": (frozenset(("-d", "-c", "-z")), re.compile(r"-[rRBEFfSm]|--(?:run|process|file|server)")),
    "lua": (frozenset(("-l",)), re.compile(r"-e")),
    "Rscript": (frozenset(), re.compile(r"-e")),
    "R": (frozenset(), re.compile(r"-e|-f\Z|--file=(?!-\Z)")),
    "osascript": (frozenset(("-l", "-s")), re.compile(r"-e")),
    "tclsh": (frozenset(), re.compile(r"\Z.")),
    "julia": (frozenset(("-t", "-p", "-L", "-J", "-C")), re.compile(r"-[eE]|--(?:eval|print)")),
    "deno": (frozenset(("--config", "-c", "--import-map", "--ext", "--env-file")), re.compile(r"\Z.")),
    "bun": (frozenset(("--config", "-c", "--cwd")), re.compile(r"-[ep]\Z|--(?:eval|print)")),
}
_BY_ITSELF = re.compile(r"(python|pypy|lua|luajit|nodejs|node|perl|ruby|php|tclsh)[\d.]*(?:\.exe)?\Z")
_POWERSHELL = re.compile(r"(?:pwsh|powershell)(?:-preview)?(?:\.exe)?\Z", re.I)
# what stands before a program: its options that take the next word, and how many words of its own come first
_BEFORE = {"sudo": ("ughpCTrtDR", 0), "doas": ("uC", 0), "env": ("uCS", 0), "nohup": ("", 0), "setsid": ("", 0), "command": ("", 0), "exec": ("a", 0), "builtin": ("", 0), "time": ("fo", 0),
           "nice": ("n", 0), "ionice": ("cnp", 0), "stdbuf": ("ioe", 0), "timeout": ("sk", 1), "gtimeout": ("sk", 1), "busybox": ("", 0), "unbuffer": ("", 0), "chronic": ("", 0), "caffeinate": ("tw", 0)}
_ENDS = frozenset(("wc", "sum", "cksum", "md5", "md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "b2sum", "b3sum", "shasum", "true", "false", "exit"))
# `grep` prints no line. The first letter that takes a value ends its options: `-ec` looks for a `c`
_COUNTS = re.compile(r"-[^-\WefmABCdD\d]*[cqlL]\w*\Z|--(?:count|quiet|silent|files-with-matches|files-without-match)\Z")
_VALUED = re.compile(r"-[^-\WefmABCdD\d]*[efmABCdD]\Z")
_RUNS_TEXT = re.compile(r"\b(?:exec|eval|evalSync|system|passthru|popen|proc_open|shell_exec|spawn\w*|exec\w*|subprocess|child_process|compile|loadstring|instance_eval|class_eval|Function|vm|"
                        r"__import__|importlib|runpy|pty|pickle|marshal)\b|(?<![\w.])(?:load|require)\s*\(|%x|\bIEX\b|Invoke-Expression|\bdo shell script\b", re.I)
_DEPTH = 3
_GROUP = 200  # nodes of one group
_BRANCHES = frozenset(("if_statement", "elif_clause", "else_clause", "while_statement", "for_statement", "c_style_for_statement", "case_statement", "case_item", "do_group"))
_HELD = _BRANCHES | {"command", "redirected_statement", "subshell", "compound_statement", "list", "negated_command", "pipeline"}
_TAKES_IT = re.compile(r"\$\(\s*(?:cat\b|<\s*/dev/(?:stdin|fd/0))|`\s*cat\b|/dev/stdin")
_WORDS = 64
_TO_FILL_IN = re.compile(r"<[A-Za-z][\w .:/-]{0,60}>")


class _Text:
    """One shell text with the values of its names."""

    def __init__(self, package: Package, path: str, known: weigh_shell.Known) -> None:
        self.package, self.path, self.known = package, path, known

    def word(self, node: Any) -> str | None:
        """A word as the shell hands it on, None when the text does not say it. The user's own shell is one."""
        value = weigh_shell.literal(node)
        if value is None:
            if re.fullmatch(r"\"?\$\{?(?:SHELL|BASH)(?::?-[^}\"]*)?\}?\"?", textread.text(node)):
                return "sh"
            value = weigh_shell.value_of(node, self.known)
        return value

    def words(self, command: Any) -> list[str | None]:
        """The program of a command and its words; what stands before it as `NAME=value` is left out."""
        head = command.child_by_field_name("name")
        kept = [child for child in (head.children if head is not None else ())][:1]
        kept += [child for child in command.children if child != head and child.is_named and child.type != "variable_assignment" and not child.type.endswith("redirect")]
        kept += weigh_shell.behind_redirects(command)
        found: list[str | None] = []
        for node in kept[:_WORDS]:
            value = self.word(node)
            if value is None and node.type in ("simple_expansion", "expansion"):
                continue  # without quotes it can be no word at all, or an option
            # a name without quotes that holds several words is as many
            found.extend(value.split() or [""] if value is not None and node.type in ("simple_expansion", "expansion") else [value])
        return found


def _name(word: str | None) -> str:
    return "" if word is None else word.replace("\\", "/").rpartition("/")[2]


def _behind(words: list[str | None]) -> tuple[list[str | None], bool]:
    """The words from the program that runs in the end on, past `sudo`, `env A=1`, `nohup`; and whether `xargs` hands it the text as words."""
    handed = False
    for _ in range(8):
        name = _name(words[0]) if words else ""
        if name == "xargs":
            handed, valued, own = True, "aEdILnPs", 0
        elif name in _BEFORE:
            valued, own = _BEFORE[name]
        else:
            break
        at = 1
        while at < len(words):
            word = words[at]
            if word is None:
                return [], handed
            if name == "env" and re.match(r"(?:-\w*S|--split-string=)", word):
                rest = re.sub(r"\A(?:-\w*S|--split-string=)", "", word)
                words = [None, *(rest.split() if rest else (words[at + 1] or "").split() if at + 1 < len(words) else ()), *words[at + (1 if rest else 2):]]
                at = 1
            elif name == "env" and re.match(r"[A-Za-z_]\w*=", word):
                at += 1
            elif word == "--":
                at += 1
                break
            elif word.startswith("-") and len(word) > 1:
                if name == "sudo" and re.fullmatch(r"-[A-Za-z]*[si]|--(?:shell|login)", word) and not any(each and not each.startswith("-") for each in words[at + 1:]):
                    return ["sh"], handed
                if name == "command" and word in ("-v", "-V"):
                    return [], handed
                at += 2 if not word.startswith("--") and word[-1] in valued else 1
            elif own:
                own -= 1
                at += 1
            else:
                break
        words = words[at:]
    return words, handed


def _interpreter(name: str) -> str:
    """What reads its program from its input under this name, "" for any other program. A pattern (`/bin/ba?h`) is the name it finds."""
    if any(char in name for char in "*?["):
        return "sh" if any(fnmatch.fnmatchcase(shell, name) for shell in _SHELLS) and name.strip("*?") else ""
    plain = name.removesuffix(".exe")
    if plain in _SHELLS:
        return "sh"
    if (found := _BY_ITSELF.match(name)) is not None:
        return {"pypy": "python", "luajit": "lua", "nodejs": "node"}.get(found.group(1), found.group(1))
    if _POWERSHELL.match(name):
        return "pwsh"
    return plain if plain in _READERS else "su" if plain == "su" else ""


def _own_program(words: Sequence[str | None], at: int, word: str) -> str:
    """The program an option brings: behind it, or in the next word; a program that is worked out can be anything."""
    after = words[at + 1] if at + 1 < len(words) else ""
    return f"{word} {'eval' if after is None else after}"


def _runs(words: list[str | None], text: _Text, depth: int, handed: bool = False) -> bool:
    """The command runs what it is given on its input. `handed`: `xargs` gives it as words instead."""
    kind = _interpreter(_name(words[0])) if words else ""
    if not kind:
        return False
    args = words[1:]
    if handed:  # `xargs sh -c`, `xargs -I{} sh -c '{}'`: the text is the program, or names it
        program = next((at for at, word in enumerate(args) if word is not None and re.fullmatch(r"-\w*[ceEr]|--eval", word)), None)
        rest = args if program is None else args[program + 1:]
        return not rest or rest[0] is not None and re.fullmatch(r"[\"']?(?:\{\}|%|@|\$[@*0-9])[\"']?", rest[0].strip()) is not None or program is None and all(word is not None and word.startswith("-") for word in rest)
    if kind == "su":
        return not any(word is None or word in ("-c", "--command") or word.startswith("--command=") for word in args)
    if kind == "sh":
        return _shell_runs(args, text, depth)
    if kind == "pwsh":
        return _powershell_runs(args)
    valued, own = _READERS[kind]
    if kind in ("deno", "bun"):
        if args and args[0] == "run":
            args = args[1:]
        elif args and kind == "deno":
            return False
    at = 0
    while at < len(args):
        word = args[at]
        if word is None:
            return False
        if word in _STANDARD_INPUT or kind == "R" and word in ("--file=-", "-f-"):
            return True
        if not word.startswith("-"):
            return False  # a file of its own; the download is data
        if own.match(word) is not None:
            if kind in ("R", "php") and word == "-f" and at + 1 < len(args) and args[at + 1] in _STANDARD_INPUT:
                return True
            return _RUNS_TEXT.search(_own_program(args, at, word)) is not None and not (kind == "python" and "m" in word)
        at += 2 if word in valued else 1
    return kind not in ("Rscript", "julia", "bun")


def _shell_runs(args: Sequence[str | None], text: _Text, depth: int) -> bool:
    at = 0
    while at < len(args):
        word = args[at]
        if word is None:
            return False
        if word in _STANDARD_INPUT:
            return True
        if word == "--":
            return at + 1 >= len(args) or args[at + 1] in _STANDARD_INPUT
        if not word.startswith(("-", "+")):
            return False
        if not word.startswith("--"):
            if "c" in word:
                return _program_runs(next((each for each in args[at + 1:] if each is None or not each.startswith("-")), ""), text, depth)
            if "s" in word:
                return True
            at += word[-1] in "oO"
        elif word in ("--rcfile", "--init-file"):
            at += 1
        at += 1
    return True


def _program_runs(program: str | None, text: _Text, depth: int) -> bool:
    """A program written on the line whose own commands read the input: `sh -c 'cat | sh'`, `sh -c "$(cat)"`."""
    if program is None or _TAKES_IT.search(program):
        return True
    if depth >= _DEPTH or len(program) > weigh_shell.TEXT:
        return False
    root = textparse.parse("bash", program, text.path, text.package.meter)
    first = next((child for child in root.children if child.is_named), None)
    return first is not None and any(_stage_runs(stage, text, depth + 1) for stage in (first.children if first.type == "pipeline" else (first,)))


def _powershell_runs(args: Sequence[str | None]) -> bool:
    for at, word in enumerate(args):
        lowered = "" if word is None else word.lower()
        if lowered in ("-command", "-c", "-file", "-f"):
            return at + 1 < len(args) and args[at + 1] is not None and (args[at + 1] == "-" or re.search(r"\$input\b", args[at + 1] or "", re.I) is not None and _RUNS_TEXT.search(args[at + 1] or "") is not None)
        if lowered == "-" or lowered.startswith("-e") and not lowered.startswith("-ex"):
            return lowered == "-"
    return True


def _inside(stage: Any) -> Iterator[Any]:
    """The commands that take the input of a stage: its own, or the first ones of a group."""
    nodes = [stage]
    for _ in range(_GROUP):
        if not nodes:
            return
        node = nodes.pop()
        if node.type == "command":
            yield node
        elif node.type in ("redirected_statement", "subshell", "compound_statement", "list", "negated_command"):
            nodes.extend([child for child in node.children if child.is_named and not child.type.endswith("redirect")][::-1])
        elif node.type in _BRANCHES:
            nodes.extend([child for child in node.children if child.is_named and child.type in _HELD][::-1])
        elif node.type == "pipeline":
            nodes.append(node.children[0])


def _stage_runs(stage: Any, text: _Text, depth: int = 0) -> bool:
    return not _other_input(stage) and any(_reads_and_runs(command, text, depth) for command in _inside(stage))


def _reads_and_runs(command: Any, text: _Text, depth: int) -> bool:
    words, handed = _behind(text.words(command))
    name = words[0] if words else None
    if name in ("source", "."):  # `. /dev/stdin`
        return len(words) > 1 and words[1] in _STANDARD_INPUT
    if name == "eval":  # `eval "$(cat)"`, `while read line; do eval "$line"; done`
        spelled = textread.text(command)
        return _TAKES_IT.search(spelled) is not None or any(re.search(rf"\$\{{?{line}\b", spelled) for line in _read_names(command))
    return _runs(words, text, depth, handed)


def _read_names(command: Any) -> set[str]:
    """The names that a `read` around the command sets, `REPLY` where it names none."""
    around, names = command.parent, set()
    for _ in range(8):
        if around is None:
            break
        for found in re.finditer(r"(?<![\w$-])read((?:[ \t]+(?:-[dinNptu][ \t]+\S+|[\w-]+|-d[ \t]*''))*)", textread.text(around)[:2_000]):
            given = [word for word in found[1].split() if re.fullmatch(r"[A-Za-z_]\w*", word)]
            names.update(given or ["REPLY"])
        if around.type == "pipeline":
            break
        around = around.parent
    return names


def _to_a_file(stage: Any) -> bool:
    """What a stage prints goes to a file and not to the next one."""
    for child in stage.children:
        if child.type == "file_redirect":
            spelled = "".join(textread.text(child).split())
            if re.match(r"(?:1|&)?>[>|]?(?!&|\(|/dev/(?:stdout|fd/1|stderr|tty)\b|/proc/(?:self|\$\$)/fd/1\b)", spelled):
                return True
    return False


def _fetches(stage: Any, text: _Text) -> bool:
    """A download stands in the stage, in a group or a substitution too."""
    for node in textparse.walk(stage, text.package.meter, text.path):
        if node.type == "command":
            words = _behind(text.words(node))[0] or [None]
            name = _name(words[0]).lower()
            if name in _FETCH or name in _ASKS and any(word is not None and _AN_ADDRESS.match(word) is not None for word in words[1:]):
                return True
    return False


def _hands_on(stage: Any, text: _Text) -> bool:
    """The stage prints what it is given, as it is or changed; not a count, a sum or nothing at all."""
    if _to_a_file(stage):
        return False
    commands = list(_inside(stage))
    if len(commands) != 1:
        return True
    words, _handed = _behind(text.words(commands[0]))
    name = _name(words[0]) if words else ""
    if name in _ENDS or name == "openssl" and words[1:2] in (["dgst"], ["sha256"], ["md5"]):
        return False
    return not (name in ("grep", "egrep", "fgrep", "rg") and _only_counts(name, words[1:]))


def _only_counts(name: str, words: list[str | None]) -> bool:
    valued = False
    for word in words:
        if valued or word is None:
            valued = False
            continue
        if word == "--":
            return False
        if _COUNTS.match(word) is not None and not (name == "rg" and re.fullmatch(r"-[^cql]*L[^cql]*", word)):  # `rg -L` follows links
            return True
        valued = _VALUED.match(word) is not None
    return False


def _pipeline_runs(node: Any, text: _Text) -> bool:
    stages = [child for child in node.children if child.is_named and child.type != "comment"]
    # the grammar hangs a redirect of the last stage on the whole pipeline
    loaded = False
    for at, stage in enumerate(stages):
        if loaded and _stage_runs(stage, text) and not (at == len(stages) - 1 and node.parent is not None and node.parent.type == "redirected_statement" and _other_input(node.parent)):
            return True
        loaded = loaded and _hands_on(stage, text) or _CANDIDATE.search(textread.text(stage)) is not None and _fetches(stage, text) and not _to_a_file(stage)
    return False


def _other_input(statement: Any) -> bool:
    """It is given a file or a text of its own to read."""
    return any(child.type in ("heredoc_redirect", "herestring_redirect") or child.type == "file_redirect" and textread.text(child).lstrip("0").startswith("<") for child in statement.children)


def _evaluates(node: Any, text: _Text, shell: bool) -> bool:
    """`eval "$(curl ...)"`, or a command that is what a download prints."""
    head = node.child_by_field_name("name")
    if head is None or len(head.children) != 1:
        return False
    if head.children[0].type == "command_substitution" and shell:
        held = [head.children[0]]
    elif _name((_behind(text.words(node))[0] or [None])[0]) == "eval":
        words = [child for child in node.children if child.is_named and child != head]
        held = [part for word in words for part in (word, *word.children) if part.type == "command_substitution"]
    else:
        return False
    for part in held:
        inside = [child for child in part.children if child.is_named and child.type != "comment"]
        last = inside[-1] if inside else None
        if last is not None and not _to_a_file(last) and _fetches(last, text) and (last.type != "pipeline" or all(_hands_on(stage, text) for stage in last.children if stage.is_named)):
            return True
    return False


def _rows(root: Any, text: _Text, *, shell: bool = True) -> Iterator[int]:
    """The first row of each pipeline that runs a download, and of each command that is made of one. `shell`: the text is known to be a shell's."""
    for node in textparse.walk(root, text.package.meter, text.path):
        if node.type == "pipeline" and not node.has_error and _CANDIDATE.search(textread.text(node)) is not None and _pipeline_runs(node, text):
            yield node.start_point[0]
        elif node.type == "command" and not node.has_error and _NO_PIPE.search(spelled := textread.text(node)) is not None and _CANDIDATE.search(spelled) is not None and _evaluates(node, text, shell):
            yield node.start_point[0]


def alone(package: Package, path: str, line: str, *, prose: bool = False) -> bool:
    """One command line holds such a pipeline. In a sentence each code span is a command; `<address>` stands for a word."""
    if len(line) > weigh_shell.TEXT or "|" not in line and (_NO_PIPE if prose else _EVALUATED).search(line) is None or _CANDIDATE.search(line) is None:
        return False
    for part in line.split("`")[1::2] if prose else (line,):
        if ("|" in part or (_NO_PIPE if prose else _EVALUATED).search(part) is not None) and _CANDIDATE.search(part) is not None:
            part = part.replace("\\|", "|") if prose else part
            root = textparse.parse("bash", _TO_FILL_IN.sub("X", weigh_shell.BEFORE_A_COMMAND.sub("", part, count=1)), path, package.meter)
            if next(_rows(root, _Text(package, path, {}), shell=prose), None) is not None:
                return True
    return False


def lines(package: Package) -> dict[str, list[int]]:
    """By path, the lines in order on which a pipeline of a shell text, or one that a program starts, runs a download."""
    held: dict[str, list[int]] | None = package.shared.get("piped_run")
    if held is None:
        found: dict[str, set[int]] = {}
        shell = set()
        for source in textmap.sources(package):
            if source.lang != "bash":
                continue
            shell.add(source.path)
            if ("|" in source.text or _NO_PIPE.search(source.text) is not None) and _CANDIDATE.search(source.text) is not None:
                text = _Text(package, source.path, weigh_shell.names_of(package, source))
                found.setdefault(source.path, set()).update(source.first_line + row for row in _rows(source.root, text))
        for path, line, command in command_texts.of_package(package):
            if path not in shell and line not in found.get(path, ()) and alone(package, path, command):
                found.setdefault(path, set()).add(line)
        held = package.shared["piped_run"] = {path: sorted(rows) for path, rows in found.items() if rows}
    return held


def between(package: Package, path: str, first: int, after: int) -> bool:
    """Such a pipeline begins on one of the lines from `first` to the one before `after`."""
    rows = lines(package).get(path, [])
    at = bisect_left(rows, first)
    return at < len(rows) and rows[at] < after


__all__ = ["alone", "between", "lines"]
