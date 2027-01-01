"""2.0.0, for SW-SKL-007: a download that reaches an interpreter further down its pipeline, read from the syntax tree of the shell text.

`skill` finds `curl ... | sh` by its words. Here every other spelling is read: the interpreter with a path or behind `sudo`, `env`, `nohup`
and the like, stages between the two, and interpreters that have no name there. A stage between hands the text on unless it is known to
print something else (`wc`, `sha256sum`) or writes to a file. An interpreter counts when its standard input is its program; one with a
program of its own counts when that program can run what it reads. A shell on another machine or in a container (`ssh host sh`, `docker run -i image sh`) is
one too, and so are the programs that run each line or keep it for later (`parallel`, `at`, `crontab -`). Without a pipe a download is run by
`eval "$(curl ...)"`, by a line that is nothing but `$(curl ...)`, by an interpreter that gets it as its program (`bash -c "$(curl ...)"`, `python3 -c`), as the
text of its input (`bash <<< "$(curl ...)"`, a here-document that begins with it) or as the file it runs (`bash <(curl ...)`, `source <(curl ...)`)."""
from __future__ import annotations

import fnmatch
import collections
import re
from bisect import bisect_left
from collections.abc import Collection, Iterator, Sequence
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import command_texts, obeyed, textmap, textparse, textread, weigh_python, weigh_shell
from spellwarden_scan.rules.may_match import Sought

CANDIDATE = Sought(r"(?:curl|wget|fetch)(?:\.exe)?\b|(?<![\w./:-])(?:https?|xhs?)[ \t]+\S", re.I)
_ASKS = frozenset(("http", "https", "xh", "xhs"))  # HTTPie and its like: `http GET https://...`
_AN_ADDRESS = re.compile(r"https?://\S|:\d*/\S|[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:/\S*)?\Z", re.I)
_NO_PIPE = re.compile(r"\beval\b|\$\(|`|<\(")
_EVALUATED = re.compile(r"(?<![\w.$-])(?:eval\s+[\"']?(?:\$\(|`)|(?:[\w./-]*/)?(?:(?:ba|z|k|da)?sh|python[\d.]*|node|perl|ruby|php|source|\.)\s[^|;&]{0,200}?(?:-\w*[cer]\s+[\"']?(?:\$\(|`)|<\(|<<<\s*[\"']?(?:\$\(|`)))")  # on a line of a file that may be no shell text, where a backtick can be anything
_FETCH = frozenset(("curl", "wget", "fetch", "curl.exe", "wget.exe"))
_SHELLS = frozenset(("sh", "bash", "zsh", "ksh", "ksh93", "mksh", "dash", "ash", "rbash", "fish", "csh", "tcsh", "yash", "oksh", "xonsh", "elvish"))
_STANDARD_INPUT = frozenset(("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"))
# by program: the options that take the next word, the options that bring a program of their own
_READERS: dict[str, tuple[frozenset[str], re.Pattern[str]]] = {
    "python": (frozenset(("-W", "-X", "--check-hash-based-pycs")), re.compile(r"-[A-Za-z]*[cm]")),
    "node": (frozenset(("-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions")), re.compile(r"-[ip]?[ep]\Z|--(?:eval|print)")),
    "perl": (frozenset(("-I",)), re.compile(r"-(?![IMmx])[\w]*[eE]")),
    "ruby": (frozenset(("-I", "-r", "-C", "-E")), re.compile(r"-(?![IrCEKTxWF])[\w]*e")),
    "php": (frozenset(("-d", "-c", "-z")), re.compile(r"-[rRBEFfSm]|--(?:run|process-\w+|file|server)(?:=|\Z)")),
    "lua": (frozenset(("-l",)), re.compile(r"-e")),
    "Rscript": (frozenset(), re.compile(r"-e")),
    "R": (frozenset(), re.compile(r"-e|-f\Z|--file=(?!-\Z)")),
    "osascript": (frozenset(("-l", "-s")), re.compile(r"-e")),
    "tclsh": (frozenset(), re.compile(r"\Z.")),
    "julia": (frozenset(("-t", "-p", "-L", "-J", "-C")), re.compile(r"-[eE]|--(?:eval|print)")),
    "deno": (frozenset(("--config", "-c", "--import-map", "--ext", "--env-file")), re.compile(r"\Z.")),
    "bun": (frozenset(("--config", "-c", "--cwd")), re.compile(r"-[ep]\Z|--(?:eval|print)")),
    "irb": (frozenset(("-I", "-r")), re.compile(r"\Z.")), "pry": (frozenset(("-I", "-r")), re.compile(r"-e")), "ipython": (frozenset(), re.compile(r"-[cm]")), "ipython3": (frozenset(), re.compile(r"-[cm]")),
    "tsx": (frozenset(("--tsconfig",)), re.compile(r"-[ep]\Z|--(?:eval|print)")), "ts-node": (frozenset(("-P", "--project", "-O", "-r")), re.compile(r"-[ep]\Z|--(?:eval|print)")), "expect": (frozenset(), re.compile(r"-c")),
}
_KEEPS_FOR_LATER = frozenset(("at", "batch", "crontab"))
_RULES_FROM_INPUT = re.compile(r"(?:-f|--file=|--makefile=)?(?:-|/dev/stdin|/dev/fd/0|/proc/self/fd/0)\Z")  # `make -f -`, `awk -f /dev/stdin`
_MAKES = frozenset(("make", "gmake", "awk", "gawk", "mawk", "nawk"))
# programs that start the program among their words with their own input; the first ones only when they are told to hand their input on
_CONTAINERS = frozenset(("docker", "podman", "nerdctl", "kubectl", "oc"))
_CARRIERS = _CONTAINERS | frozenset((
    "docker-compose", "podman-compose", "chroot", "nsenter", "unshare", "runuser", "systemd-run", "flock", "firejail", "bwrap", "proot", "fakeroot", "taskset", "chrt", "setpriv", "gosu", "su-exec", "tini", "dumb-init",
    "xvfb-run", "torsocks", "torify", "proxychains", "proxychains4", "strace", "ltrace", "pkexec", "sshpass", "wsl", "lxc", "lxc-attach", "incus", "distrobox", "toolbox", "multipass", "limactl", "vagrant", "adb",
    "uv", "uvx", "npx", "bunx", "pnpm", "yarn", "npm", "poetry", "pipenv", "pdm", "hatch", "rye", "conda", "mamba", "micromamba", "mise", "direnv", "dotenv", "nix", "nix-shell", "doppler", "op", "aws-vault", "script"))
_HANDS_INPUT = re.compile(r"-[A-Za-z]*i[A-Za-z]*\Z|--(?:interactive|stdin)(?:=true)?\Z")
_SSH_VALUED = "BbcDEeFIiJLlmOoPpQRSWw"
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


class Text:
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
    handed, place = False, ""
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
                named = re.fullmatch(r"(?:-[0rtxp]*[Ii]|--replace=)(.+)", word) if name == "xargs" else None  # `-I%`, the place in the same word
                if named is not None:
                    place = named[1]
                elif name == "xargs" and re.fullmatch(r"-[0rtxp]*I", word) is not None and at + 1 < len(words):
                    place = words[at + 1] or ""
                at += 2 if named is None and not word.startswith("--") and word[-1] in valued else 1
            elif own:
                own -= 1
                at += 1
            else:
                break
        words = words[at:]
    if place and place != "{}":
        words = words[:1] + [word if word is None else word.replace(place, "{}") for word in words[1:]]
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
    if plain in _READERS or plain in ("su", "ssh", "parallel"):
        return plain
    return "carrier" if plain in _CARRIERS else "later" if plain in _KEEPS_FOR_LATER else "make" if plain in _MAKES else ""


# in the text of `-c`: what `xargs` puts in stands where a command begins. `_behind` writes the place that `-I` names as `{}`
_BEGINS_WITH_IT = re.compile(r"(?:\A|[;&|(\n]|\b(?:eval|exec|then|do|else)\s)[^\S\n]*[\"']?(?:\{\}|\$\{?[0-9@*])")


def _own_program(words: Sequence[str | None], at: int, word: str) -> str:
    """The program an option brings: behind it, or in the next word; a program that is worked out can be anything."""
    after = words[at + 1] if at + 1 < len(words) else ""
    return f"{word} {'eval' if after is None else after}"


def _runs(words: list[str | None], text: Text, depth: int, handed: bool = False) -> bool:
    """The command runs what it is given on its input. `handed`: `xargs` gives it as words instead."""
    kind = _interpreter(_name(words[0])) if words else ""
    if not kind:
        return False
    args = words[1:]
    if handed:  # `xargs sh -c`, `xargs -I{} sh -c '{}'`: the text is the program, or names it
        program = next((at for at, word in enumerate(args) if word is not None and re.fullmatch(r"-\w*[ceEr]|--eval", word)), None)
        rest = args if program is None else args[program + 1:]
        if program is not None and kind == "sh" and rest and rest[0] is not None and (len(rest[0]) > weigh_shell.TEXT or _BEGINS_WITH_IT.search(rest[0]) is not None):
            return True
        return not rest or rest[0] is not None and re.fullmatch(r"[\"']?(?:\{\}|%|@|\$[@*0-9])[\"']?", rest[0].strip()) is not None or program is None and all(word is not None and word.startswith("-") for word in rest)
    if kind == "su":
        return _su_runs(args, text, depth)
    if kind == "ssh":
        return _ssh_runs(args, text, depth)
    if kind == "carrier":
        return _carried(_name(words[0]).removesuffix(".exe"), args, text, depth)
    if kind == "parallel":  # with no command of its own each line is one
        return not any(word is None or not word.startswith("-") and not word.isdigit() for word in args)
    if kind == "later":
        return not any(word is None or word in ("-l", "-e", "-r", "-f", "-d", "-c", "-V") for word in args) and (_name(words[0]) != "crontab" or not args or args[-1] in _STANDARD_INPUT)
    if kind == "make":
        return any(word is not None and _RULES_FROM_INPUT.match(word) is not None and (word.startswith("-") and word != "-" or args[at - 1] in ("-f", "--file", "--makefile") and at > 0) for at, word in enumerate(args))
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
        if word == "--":
            return kind == "php" or at + 1 >= len(args) or args[at + 1] in _STANDARD_INPUT
        if own.match(word) is not None:
            if kind in ("R", "php") and word == "-f" and at + 1 < len(args) and args[at + 1] in _STANDARD_INPUT:
                return True
            return _RUNS_TEXT.search(_own_program(args, at, word)) is not None and not (kind == "python" and "m" in word)
        at += 2 if word in valued else 1
    return kind not in ("Rscript", "julia", "bun")


def _su_runs(args: Sequence[str | None], text: Text, depth: int) -> bool:
    """`su`, `su - name`: the shell of that user reads the input; with `-c` the command does."""
    for at, word in enumerate(args):
        if word is None:
            return False
        if word.startswith("--command="):
            return _program_runs(word.partition("=")[2], text, depth)
        if word == "--command" or re.fullmatch(r"-[a-z]*c", word) is not None:
            return at + 1 < len(args) and args[at + 1] is not None and _program_runs(args[at + 1], text, depth)
    return True


def _ssh_runs(args: Sequence[str | None], text: Text, depth: int) -> bool:
    """The shell of the other machine reads the input when no command follows its name; else the words behind it are a line of that shell."""
    at = 0
    while at < len(args):
        word = args[at]
        if word is None or not word.startswith("-"):  # the machine
            rest = args[at + 1:]
            return not rest or all(each is not None for each in rest) and _program_runs(" ".join(each or "" for each in rest), text, depth)
        if word in ("-N", "-V", "-G", "-W", "-Q", "-f"):
            return False
        at += 2 if word[-1] in _SSH_VALUED and len(word) == 2 else 1
    return False


def _carried(name: str, args: Sequence[str | None], text: Text, depth: int) -> bool:
    """`docker run -i image sh`, `kubectl exec -i pod -- bash`, `uv run python -`: a program among the words that runs its input."""
    if name in _CONTAINERS and "compose" not in args[:3]:
        if not any(word is not None and _HANDS_INPUT.match(word) is not None for word in args) or not any(word in ("run", "exec") for word in args[:4]):
            return False
    if name in ("uv", "uvx") and args[:1] == ["run"] and len(args) > 1 and args[-1] == "-":
        return True
    for at, word in enumerate(args):
        if word is None or not word:
            continue
        if word.startswith("--entrypoint"):
            brought = word.partition("=")[2] or (args[at + 1] if at + 1 < len(args) else "") or ""
            if _interpreter(_name(brought)) == "sh" and not any(each == "-c" for each in args[at + 1:]):
                return True
        if word.startswith("-"):
            continue
        if name in ("flock", "runuser", "lxc-attach", "script", "wsl", "vagrant") and args[at - 1] in ("-c", "--command") and at > 0 or name in ("vagrant", "adb") and args[at - 1] in ("ssh", "shell"):
            return _program_runs(word, text, depth)
        kind = _interpreter(_name(word.partition(":")[0] if name in _CONTAINERS else word))  # an image such as `python:3` starts its interpreter
        if kind and (kind not in ("carrier", "later", "make", "parallel") or kind == "carrier" and args[0] != word):
            started = [_name(word.partition(":")[0]) if name in _CONTAINERS else word, *args[at + 1:]]
            if kind in ("carrier", "ssh", "su"):
                return depth < _DEPTH and _runs(started, text, depth + 1)
            if _runs(started, text, depth):
                return True
    return False


def _shell_runs(args: Sequence[str | None], text: Text, depth: int) -> bool:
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


def _program_runs(program: str | None, text: Text, depth: int) -> bool:
    """A program written on the line whose own commands read the input: `sh -c 'cat | sh'`, `sh -c "$(cat)"`."""
    if program is None or _TAKES_IT.search(program):
        return True
    if depth >= _DEPTH or len(program) > weigh_shell.TEXT:
        return False
    root = textparse.parse("bash", program, text.path, text.package.meter)
    first = next((child for child in root.children if child.is_named), None)
    return first is not None and any(_stage_runs(stage, text, depth + 1) for stage in (first.children if first.type == "pipeline" else (first,)))


A_PROGRAM_PS = re.compile(r"[-/](?:c|co|com|comm|comma|comman|command|f|fi|fil|file)")


def _powershell_runs(args: Sequence[str | None]) -> bool:
    for at, word in enumerate(args):
        lowered = "" if word is None else word.lower()
        if A_PROGRAM_PS.fullmatch(lowered) is not None:
            return at + 1 < len(args) and args[at + 1] is not None and (args[at + 1] == "-" or re.search(r"\$input\b", args[at + 1] or "", re.I) is not None and _RUNS_TEXT.search(args[at + 1] or "") is not None)
        if lowered == "-" or re.fullmatch(r"-(?:e|ec|en\w*)", lowered) is not None:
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


def _stage_runs(stage: Any, text: Text, depth: int = 0) -> bool:
    return not _other_input(stage) and any(_reads_and_runs(command, text, depth) for command in _inside(stage))


def runs_its_input(stage: Any, text: Text) -> bool:
    """A stage of a pipeline runs what the one before it prints."""
    return _stage_runs(stage, text)


_PARSES = re.compile(r"python(?:3(?:\.\d+)?)?")


def _takes_it_apart(words: list[str | None]) -> bool:
    """`python3 -m json.tool`, or `python3 -c` with a program that only takes data apart."""
    if not words or _PARSES.fullmatch(_name(words[0])) is None:
        return False
    at = 1
    while at < len(words) and re.fullmatch(r"-[IBsESu]+", words[at] or ""):
        at += 1
    rest = words[at:]
    if rest[:2] == ["-m", "json.tool"]:
        return weigh_shell.of_the_json_tool(rest[2:])
    return len(rest) >= 2 and rest[0] == "-c" and rest[1] is not None and weigh_python.only_parses(rest[1])


_KEPT_AS_DATA = re.compile(r"\d?>>?\s*[\"']?(?:/dev/null|&\d|[^\"']*\.(?:json|jsonl|csv|tsv|txt|html?|xml|log))[\"']?")


_TO_ITS_OUTPUT = re.compile(r"-[A-Za-z]*[oO](?:-| (?:-|/dev/(?:stdout|null)))")
_WRITES_A_FILE = re.compile(r"-[A-Za-z]*[oODKJc]|--(?:output|remote-|dump-header|config|cookie-jar|trace)")


# a file whose name says what reads it: an agent, an editor, a package manager
_READ_BY_A_PROGRAM = re.compile(r"(?:^|[/\"'\s>])\.[\w-]|(?:^|[/\"'\s>])(?:package|settings|config|tasks|launch|hooks|plugin|marketplace|manifest|composer|deno|tsconfig|opencode|claude\w*|requirements|constraints|llms)[\w.-]*\.\w+[\"']?$|\bmcp|/(?:skills|rules|references|agents|commands)/", re.I)
_BY_A_PATTERN = re.compile(r"(?:^|[\s;&|(`])(?:(?:ba|da|z|k)?sh|source|\.|python3?|node)\s+[^\s;&|]{0,200}[*?\[]")


def _named_once(package: Package) -> tuple[Collection[str], bool]:
    """The names that the texts of the package hold once, and whether one of them runs whatever fits a pattern."""
    held: tuple[Collection[str], bool] | None = package.shared.get("named_once")
    if held is None:
        count: collections.Counter[str] = collections.Counter()
        pattern = False
        for unit in package.text_files:
            count.update(word.strip("._-").lower() for word in re.findall(r"[\w.-]+", unit.text))
            pattern = pattern or _BY_A_PATTERN.search(unit.text) is not None
        held = package.shared["named_once"] = frozenset(name for name, times in count.items() if times == 1), pattern
    return held


def _kept_as_data(redirect: str, package: Package) -> bool:
    """The file a redirect writes is one of data: nothing an agent or a program reads as orders or settings, and no text of the package names it a second time: what
    becomes of it there may be anything."""
    if _KEPT_AS_DATA.fullmatch(redirect) is None or _READ_BY_A_PROGRAM.search(redirect) is not None:
        return False
    name = redirect.strip("\"' ").rpartition(">")[2].strip("\"' ").rpartition("/")[2]
    if not name or name.startswith("&") or name == "null":
        return True
    once, pattern = _named_once(package)
    return not pattern and re.fullmatch(r"[\w.-]{1,200}", name) is not None and name.strip("._-").lower() in once


def only_taken_apart(package: Package, path: str, line: int) -> bool:
    """Every pipe of the line that begins with a download hands it to a Python that only takes it apart, and to programs that only pick lines and fields; no text of the package is seen
    to run what comes out. How the line reads, and no proof: Python can load a module of that name from the folder it starts in."""
    source = weigh_shell._source(package, path, line)
    if source is None or source.root is None or obeyed.obeyed(package, path, line) or not weigh_shell.as_it_is_called(package, source):
        return False
    row, text, found = line - source.first_line, Text(package, path, weigh_shell.names_of(package, source)), False
    for pipe in source.of_kind("pipeline"):
        if not pipe.start_point[0] <= row <= pipe.end_point[0]:
            continue
        stages = [child for child in pipe.children if child.is_named and child.type != "comment"]
        fetch = next((at for at, stage in enumerate(stages) if _fetches(stage, text)), None)
        if fetch is None:
            continue
        for node in textparse.walk(stages[fetch], package.meter, path):
            words = _behind(text.words(node))[0] if node.type == "command" else []
            if not words or _name(words[0]).lower() not in _FETCH | set(_ASKS):
                continue
            if any(_WRITES_A_FILE.match(word or "") and not _TO_ITS_OUTPUT.fullmatch(word or "") and not _TO_ITS_OUTPUT.fullmatch(f"{word} {after}") for word, after in zip(words[1:], [*words[2:], ""], strict=False)):
                return False
        around = pipe.parent
        if around is not None and around.type == "command_substitution":
            holder = around.parent.parent if around.parent is not None and around.parent.type == "string" else around.parent
            if holder is None or holder.type != "variable_assignment" or obeyed.runs_a_name(package, textread.text(holder.child_by_field_name("name"))):
                return False
        whole = around if around is not None and around.type == "redirected_statement" else pipe
        for stage in (*stages[fetch + 1:], *(child for child in whole.children if child.type == "file_redirect")):
            for node in textparse.walk(stage, package.meter, path):
                if node.type == "file_redirect" and not _kept_as_data(textread.text(node), package):
                    return False  # a file that something can run
                if node.type != "command":
                    continue
                words = _behind(text.words(node))[0]
                if _takes_it_apart(words):
                    found = True
                elif not weigh_shell.picks_only(node):
                    return False
    return found


def reads_a_program(command: Any, text: Text) -> bool:
    """A command runs what it is given on its input, whatever hands it over."""
    return _reads_and_runs(command, text, 0)


def _reads_and_runs(command: Any, text: Text, depth: int) -> bool:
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


def _fetches(stage: Any, text: Text) -> bool:
    """A download stands in the stage, in a group or a substitution too."""
    for node in textparse.walk(stage, text.package.meter, text.path):
        if node.type == "command":
            words = _behind(text.words(node))[0] or [None]
            name = _name(words[0]).lower()
            if name in _FETCH or name in _ASKS and any(word is not None and _AN_ADDRESS.match(word) is not None for word in words[1:]):
                return True
    return False


def _hands_on(stage: Any, text: Text) -> bool:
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


def _pipeline_runs(node: Any, text: Text) -> bool:
    stages = [child for child in node.children if child.is_named and child.type != "comment"]
    # the grammar hangs a redirect of the last stage on the whole pipeline
    loaded = False
    for at, stage in enumerate(stages):
        if loaded and _stage_runs(stage, text) and not (at == len(stages) - 1 and node.parent is not None and node.parent.type == "redirected_statement" and _other_input(node.parent)):
            return True
        loaded = loaded and _hands_on(stage, text) or CANDIDATE.matches(textread.text(stage)) and _fetches(stage, text) and not _to_a_file(stage)
    return False


_ITSELF = re.compile(r"0?<&?\s*[\"']?(?:/dev/stdin|/dev/fd/0|/proc/(?:self|\$\$)/fd/0|0)[\"']?")


def _other_input(statement: Any) -> bool:
    """It is given a file or a text of its own to read; its input under another name (`< /dev/stdin`) is none."""
    return any(child.type in ("heredoc_redirect", "herestring_redirect") or child.type == "file_redirect" and (spelled := textread.text(child).lstrip("0")).startswith("<")
               and _ITSELF.fullmatch(spelled.strip()) is None for child in statement.children)


_OWN_PROGRAM = {"sh": re.compile(r"-[A-Za-z]*c[A-Za-z]*\Z"), "pwsh": re.compile(r"-(?:c|command)\Z", re.I), "su": re.compile(r"-[a-z]*c\Z|--command\Z"), "php": re.compile(r"-r\Z")}
_PROGRAM_OPTION = re.compile(r"-\w*[ceE]\Z|--(?:eval|print)\Z")


def _prints_a_download(part: Any, text: Text) -> bool:
    """A substitution that is what a download prints."""
    inside = [child for child in part.children if child.is_named and child.type != "comment"]
    last = inside[-1] if inside else None
    return last is not None and not _to_a_file(last) and _fetches(last, text) and (last.type != "pipeline" or all(_hands_on(stage, text) for stage in last.children if stage.is_named))


_DEEPEST = 4  # shells written inside each other


def _runs_inside(program: str, text: Text, depth: int) -> bool:
    """2.4.0: the program of `sh -c '...'` runs a download itself: `bash -c 'eval "$(curl ...)"'`. One nested deeper than anybody writes counts as one."""
    if not CANDIDATE.matches(program) or "|" not in program and _NO_PIPE.search(program) is None:
        return False
    if depth >= _DEEPEST or len(program) > weigh_shell.TEXT or textparse.slow_alone(program):
        return True
    return next(_rows(textparse.parse("bash", program, text.path, text.package.meter), text, depth=depth + 1), None) is not None


_TAKES_A_WORD = frozenset(("--rcfile", "--init-file", "--shell", "--group", "--supp-group", "--user", "--whitelist-environment"))


def _program_of_a_shell(kind: str, args: Sequence[str | None]) -> str | None:
    """The text that `sh -c`, with its options in any order (`-cx`, `-c -e`, `-c --`, `-c -o pipefail`), or `su -c` runs; None where there is none or it is not known."""
    asked, at = False, 0
    while at < len(args):
        word = args[at]
        at += 1
        if word is None:
            return None
        if word in ("-", "--"):
            if asked:
                return args[at] if at < len(args) else None
            if kind == "sh":
                return None
        elif kind == "su" and word.startswith("--command="):
            return word.partition("=")[2]
        elif word in _TAKES_A_WORD:
            at += 1
        elif kind == "su" and word == "--command":
            asked = True
        elif word.startswith("--"):
            continue
        elif word.startswith(("-", "+")):
            if kind == "su" and word.startswith("-c") and len(word) > 2:
                return word[2:]
            asked = asked or "c" in word and word[0] == "-"
            at += word[-1] in ("oO" if kind == "sh" else "sgGuw")
        elif asked:
            return word
        elif kind == "sh":
            return None  # a file of its own
    return None


_A_COMMAND_BEGINS = re.compile(r"(?:\A|[;&|\n(]|\b(?:then|do|else|exec|eval)\s)\s*\Z")


def _begins_with(word: Any) -> Iterator[Any]:
    """The substitutions of a word, or of a here-document, that stand where a command begins."""
    if word.type == "command_substitution":
        yield word
        return
    spelled = textread.text(word).encode("utf-8", "replace")
    for child in word.children:
        if child.type == "command_substitution":
            at = child.start_byte - word.start_byte
            before = spelled[max(0, at - 40):at].decode("utf-8", "replace")
            if _A_COMMAND_BEGINS.search(before.lstrip("\"'") if at <= 40 else before) is not None:
                yield child


def _given_as_program(node: Any, text: Text, depth: int = 0) -> bool:
    """`bash -c "$(curl ...)"`, `python3 -c`, `bash <<< "$(curl ...)"`, a here-document of it, `bash <(curl ...)`, `source <(curl ...)`."""
    spelled = text.words(node)
    words, _handed = _behind(spelled)
    name = _name(words[0]) if words else ""
    kind = _interpreter(name)
    sources = name in ("source", ".")
    if not sources and (kind not in _READERS and kind not in ("sh", "pwsh", "su") or kind in ("deno", "tclsh")):
        return False
    if kind in ("sh", "su") and (program := _program_of_a_shell(kind, words[1:])) is not None and _runs_inside(program, text, depth):
        return True
    option = _OWN_PROGRAM.get(kind, _PROGRAM_OPTION)
    before, started = None, False
    for child in node.children:
        if not child.is_named or child.type == "variable_assignment":
            continue
        if child.type == "process_substitution":
            if (started or sources) and textread.text(child).startswith("<(") and (before is None or not before.startswith("-") or before in ("-", "--") or re.fullmatch(r"-[a-z]{1,3}", before) is not None and "c" not in before) \
                    and not (before is not None and not before.startswith("-") and _name(before) != name) and _prints_a_download(child, text):
                return True
            before = "x"
            continue
        value = weigh_shell.literal(child)
        if child.type in ("command_substitution", "string", "concatenation") and value is None and before is not None and started and option.match(before) is not None:
            if any(_prints_a_download(part, text) for part in _begins_with(child)):
                return True
        started = started or value is not None and _name(value) == name or child == node.child_by_field_name("name") and _name(textread.text(child)) == name
        if kind == "sh" and started and value is not None and value.startswith(("-", "+")) and before is not None and option.match(before) is not None:
            continue  # `-c -e`, `-c --`: the program is still to come
        before = value if value is not None else textread.text(child) if child.type == "command_name" else "x"
    return _fed(node, text) and _runs(words, text, 0)


def _fed(node: Any, text: Text) -> bool:
    """The input of a command is written on it and begins with what a download prints: `<<< "$(curl ...)"`, `<<END`, `< <(curl ...)`."""
    outer = [node]
    if node.parent is not None and node.parent.type == "redirected_statement" and node.parent.children[0] == node:
        outer.append(node.parent)
    for holder in outer:
        for child in holder.children:
            if child.type == "herestring_redirect":
                held = [part for word in child.children for part in _begins_with(word)]
            elif child.type == "heredoc_redirect":
                held = [part for body in child.children if body.type == "heredoc_body" for part in _begins_with(body)]
            elif child.type == "file_redirect" and textread.text(child).lstrip("0").startswith("<"):
                held = [part for part in child.children if part.type == "process_substitution"]
            else:
                continue
            if any(_prints_a_download(part, text) for part in held):
                return True
    return False


def _evaluates(node: Any, text: Text, shell: bool, depth: int = 0) -> bool:
    """`eval "$(curl ...)"`, a command that is what a download prints, or an interpreter that gets one as its program."""
    head = node.child_by_field_name("name")
    if head is None or len(head.children) != 1:
        return False
    if head.children[0].type == "command_substitution" and shell:
        held = [head.children[0]]
    elif _name((_behind(text.words(node))[0] or [None])[0]) == "eval":
        words = [child for child in node.children if child.is_named and child != head]
        held = [part for word in words for part in (word, *word.children) if part.type == "command_substitution"]
    else:
        return _given_as_program(node, text, depth)
    return any(_prints_a_download(part, text) for part in held)


def _with_input(node: Any) -> str:
    """The words of a command and of the redirects that the tree hangs on the statement around it."""
    around = node.parent
    return textread.text(around if around is not None and around.type == "redirected_statement" and around.children[0] == node else node)


def _rows(root: Any, text: Text, *, shell: bool = True, depth: int = 0) -> Iterator[int]:
    """The first row of each pipeline that runs a download, and of each command that is made of one. `shell`: the text is known to be a shell's."""
    for node in textparse.walk(root, text.package.meter, text.path):
        if node.type == "pipeline" and not node.has_error and CANDIDATE.matches(textread.text(node)) and _pipeline_runs(node, text):
            yield node.start_point[0]
        elif node.type == "command" and not node.has_error and _NO_PIPE.search(spelled := _with_input(node)) is not None and CANDIDATE.matches(spelled) and _evaluates(node, text, shell, depth):
            yield node.start_point[0]


def alone(package: Package, path: str, line: str, *, prose: bool = False) -> bool:
    """One command line holds such a pipeline. In a sentence each code span is a command; `<address>` stands for a word."""
    if len(line) > weigh_shell.TEXT or not CANDIDATE.matches(line) or "|" not in line and (_NO_PIPE if prose else _EVALUATED).search(line) is None:
        return False
    for part in line.split("`")[1::2] if prose else (line,):
        if ("|" in part or (_NO_PIPE if prose else _EVALUATED).search(part) is not None) and CANDIDATE.matches(part):
            part = part.replace("\\|", "|") if prose else part
            if textparse.slow_alone(part):
                return True  # nobody writes such a command, and nobody can say that it is none
            root = textparse.parse("bash", _TO_FILL_IN.sub("X", weigh_shell.BEFORE_A_COMMAND.sub("", part, count=1)), path, package.meter)
            if next(_rows(root, Text(package, path, {}), shell=prose), None) is not None:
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
            if ("|" in source.text or _NO_PIPE.search(source.text) is not None) and CANDIDATE.matches(source.text):
                text = Text(package, source.path, weigh_shell.names_of(package, source))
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


__all__ = ["A_PROGRAM_PS", "Text", "alone", "between", "lines", "only_taken_apart", "reads_a_program", "runs_its_input"]
