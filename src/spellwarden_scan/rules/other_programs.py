"""2.0.0: the commands that a program of another language starts, as text, for the rules that read commands (`command_texts.given`).

Python and JavaScript are read from their trees (`command_texts`). For Go, Rust, Java, Kotlin, Scala, Groovy, C#, PHP, Ruby, Perl, Lua, C, C++, Swift, Dart
and Nim one reader of words is enough: it looks for the calls that start a process, takes the texts between their brackets, puts in the plain names the
file gives a text (`tool := "curl"`), and writes `$name` for whatever it cannot know. `exec.Command("bash", "-c", line)` gives `line`, a list of words
one command with each word quoted where a shell needs it. In PowerShell and batch files each row that starts with a program is a command already.

Every call is read where it stands, also in a comment: each language ends its comments and texts in ways of its own, a slip there would hide what follows,
and a call in a comment that is read costs no more than a look. A name that is given several texts is tried with each. The reading is one pass over the file
and one over each call; both are bounded, and a bound that ends it says where (`past`)."""
from __future__ import annotations

import itertools
import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import TextFile, is_script_file
from spellwarden_scan import known_programs
from spellwarden_scan.deadline import Meter

_KINDS = {".go": "go", ".rs": "rust", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "kotlin", ".groovy": "java", ".gradle": "java", ".cs": "cs", ".php": "php", ".rb": "ruby", ".pl": "perl", ".pm": "perl",
          ".lua": "lua", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".m": "c", ".swift": "swift", ".dart": "dart", ".nim": "nim", ".ps1": "rows", ".psm1": "rows", ".bat": "rows", ".cmd": "rows"}
_CALLS = {
    "go": r"\bexec\.Command(?:Context)?<|\bsyscall\.(?:Exec|ForkExec)<|\bos\.StartProcess<",
    "rust": r"\bCommand::new<",
    "java": r"\bgetRuntime\s?\(\s?\)\s{0,40}\.exec<|\b(?:rt|runtime)\.exec<|\bProcessBuilder<|\bProcess<|\blistOf<(?=[^\n]{0,400}ProcessBuilder)",
    "cs": r"\bProcess\.Start<|\bProcessStartInfo<",
    "php": r"\b(?:exec|system|shell_exec|passthru|popen|proc_open|pcntl_exec)<",
    "ruby": r"\b(?:system|exec|spawn|popen|popen3|popen2e?|capture2e?|capture3|pipeline)\b",
    "perl": r"\b(?:system|exec)\b",
    "lua": r"\b(?:os\.execute|io\.popen)\b",
    "c": r"\b(?:system|popen|_popen|exec[lv]p?e?|posix_spawnp?|WinExec|ShellExecute[AW]?|CreateProcess[AW]?)<",
    "swift": r"\bshell<|\blaunchedProcess<|\bProcess\.run<|\bsystem<",
    "dart": r"\bProcess\.(?:run|runSync|start)<",
    "nim": r"\b(?:execCmd|execCmdEx|execShellCmd|startProcess|execProcess)<",
}
_CALLS["kotlin"] = _CALLS["java"]
_CALLS = {kind: re.compile(text.replace("<", r"(?=[\s(/#])")) for kind, text in _CALLS.items()}  # `<`: the bracket is looked for behind blanks and comments
_TICKS = {"ruby": re.compile(r"`([^`\n]{1,8000})`|%x([{(\[])([^\n]{1,8000}?)[})\]]"), "perl": re.compile(r"`([^`\n]{1,8000})`|\bqx\s?([{(/])([^\n]{1,8000}?)[})/]"), "php": re.compile(r"`([^`\n]{1,8000})`()()")}
_FIELDS = {"cs": re.compile(r"\bFileName\s?=\s?(\"(?:[^\"\\\n]|\\.){1,400}\")[^;]{0,400}?\bArguments\s?=\s?(@?\$?\"(?:[^\"\\\n]|\\.){0,8000}\")"),
           "swift": re.compile(r"\b(?:launchPath\s?=|executableURL\s?=\s?URL\s?\(\s?fileURLWithPath:)\s?(\"(?:[^\"\\\n]|\\.){1,400}\")[^}]{0,600}?\barguments\s?=\s?\[([^\]]{0,8000})\]")}
_CHAIN = re.compile(r"\.(args?|current_dir|env|envs|stdin|stdout|stderr|env_clear)(?=[\s(/])")
_TEXT = {
    "go": r"`(?P<raw>[^`]{0,20000})`|\"(?P<text>(?:[^\"\\\n]|\\.){0,20000})\"",
    "rust": r"r#\"(?P<raw>(?:[^\"]|\"(?!#)){0,20000})\"#|\"(?P<text>(?:[^\"\\]|\\[\s\S]){0,20000})\"",
    "java": r"\"\"\"(?P<raw>(?:[^\"]|\"(?!\"\")){0,20000})\"\"\"|\"(?P<text>(?:[^\"\\\n]|\\.){0,20000})\"",
    "cs": r"@\"(?P<raw>(?:[^\"]|\"\"){0,20000})\"|\$?\"(?P<text>(?:[^\"\\\n]|\\.){0,20000})\"",
    "lua": r"\[\[(?P<raw>(?:[^\]]|\](?!\])){0,20000})\]\]|\"(?P<text>(?:[^\"\\\n]|\\.){0,20000})\"|'(?P<other>(?:[^'\\\n]|\\.){0,20000})'",
    "": r"'(?P<raw>[^'\n]{0,20000})'|\"(?P<text>(?:[^\"\\\n]|\\.){0,20000})\"",
}
_TEXT["kotlin"] = _TEXT["java"]
_TEXT = {kind: re.compile(text) for kind, text in _TEXT.items()}
_NAME = re.compile(r"[$@&]?[A-Za-z_][\w.]{0,120}(?:::\w{1,60}){0,4}")
_GIVEN = {kind: re.compile(rf"(?:^|[;{{\s(])(?:const |var |let |final |static |my |local |our |string |String |auto |val |char |std::string |public |private ){{0,4}}[$]?(?P<name>[A-Za-z_]\w{{0,60}})(?:\[\])?(?:\s?:\s?&?(?:'static )?\w{{1,20}})?\s?(?::=|=)\s?(?:{pattern.pattern})")
          for kind, pattern in _TEXT.items()}
_WORDS = frozenset({"new", "String", "string", "char", "const", "std", "std::string", "CString", "mut", "let", "ref", "NULL", "nullptr", "null", "nil"})
_ESCAPED = re.compile(r"\\([\"'\\$`nrt0])")
_PLACES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0"}
_SLASHED = frozenset({"go", "rust", "java", "kotlin", "cs", "php", "c", "swift", "dart"})  # `//` and `/* */` are comments there
_HASHED = frozenset({"php", "ruby", "perl", "nim"})
_NESTED = frozenset({"rust", "swift", "dart", "kotlin", "nim"})  # a comment there may hold others
_ROW_ENDS = {"php": re.compile(r"[\n\r]|\?>"), "java": re.compile(r"[\n\r]|\\u+000[aAdD]"), "cs": re.compile(r"[\n\r\x85\u2028\u2029]"), "": re.compile(r"[\n\r]")}
_ONE_ROW = re.compile(r"\n")  # Go, Rust, Ruby and Perl go on behind a lone carriage return
_NEW_ROW = frozenset({"go", "rust", "ruby", "perl"})
_BLOCKS = {**dict.fromkeys(_SLASHED, ("/*", "*/")), "nim": ("#[", "]#"), "lua": ("--[", "]")}
_LUA_BLOCK = re.compile(r"--\[(=*)\[")
_NO_BRACKET = {"ruby": re.compile(r"[\"'`\[{:\w%*]"), "perl": re.compile(r"[\"'`$@{\w]"), "lua": re.compile(r"[\"'\[\w]")}  # an argument may follow the name at once
_GIVEN_TEXTS = 8  # texts one name is given that are each tried; of more the last ones are left out
_MIXES = 64  # ways to put the texts of all names of one call together
_LETTER = r"'(?:[^'\\\n]|\\(?:[^\nux]|x[0-9a-fA-F]{1,4}|u\{?[0-9a-fA-F]{1,8}\}?))'"  # one letter: `'"'` opens no text
_LETTERS = frozenset({"go", "rust", "java", "kotlin", "cs", "c", "swift"})
_SHELLS = re.compile(r"(?:^|[/\\])(?:ba|z|k|da|a)?sh(?:\.exe)?$|(?:^|[/\\])cmd(?:\.exe)?$|(?:^|[/\\])(?:powershell|pwsh)(?:\.exe)?$", re.IGNORECASE)
_LINE_NEXT = re.compile(r"-[a-zA-Z]*c|/[cCkK]|-(?:Command|command)")
_ROW = re.compile(r"^\s*(?:&\s*|call\s+|start\s+(?:/\w+\s+){0,3}|@)?[\"']?(?P<name>[A-Za-z][\w.+-]{0,60}?)(?:\.exe)?[\"']?(?=\s|$)", re.IGNORECASE)
_PROGRAMS = frozenset(name.lower() for name in known_programs.NAMES) | {"curl", "wget", "ssh", "rm", "dd", "chmod", "sudo", "sh", "vssadmin", "wbadmin", "bcdedit", "schtasks", "reg", "netsh", "sc", "wevtutil", "tailscale", "launchctl", "xmrig"}
CALLS = 2000  # calls of one file
PARTS = 200  # parts of one call
REACH = 40_000  # characters of one call
ALL = 2_000_000  # characters looked at in all calls of one file
_ONE_LETTER = re.compile(_LETTER)


@dataclass(frozen=True)
class Started:
    line: int
    text: str


class _Names(dict[str, str]):
    """The texts of the names, and which of them were asked for."""

    def __init__(self, given: dict[str, str]) -> None:
        super().__init__(given)
        self.asked: set[str] = set()

    def get(self, name: str, other: str = "") -> str:  # type: ignore[override]
        if name in self:
            self.asked.add(name)
        return super().get(name, other)


class Found(list[Started]):
    """The commands of one file; `past` is the first line a bound ended the reading at, 0 when all was read."""
    past: int = 0


def kind_of(path: str) -> str:
    name = path.lower().rpartition("/")[2]
    return _KINDS.get(name[name.rfind("."):], "") if "." in name else ""


_ENDINGS = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ksh", ".fish", ".psd1", ".vbs", ".r", ".jl", ".ex", ".exs", ".erl", ".hs", ".clj", ".tcl", ".awk")


def is_program(unit: TextFile) -> bool:
    """A program by the ending of its name, by its mode, or by the line it begins with."""
    return kind_of(unit.path) != "" or unit.path.lower().endswith(_ENDINGS) or is_script_file(unit) or unit.text.startswith("#!")


def _plain(text: str) -> str:
    return _ESCAPED.sub(lambda found: _PLACES.get(found[1], found[1]), text)


def _value(found: re.Match[str]) -> str:
    raw = found["raw"]
    return raw if raw is not None else _plain(found["text"] if found["text"] is not None else found.groupdict().get("other") or "")


def _closes(text: str, kind: str) -> dict[int, int]:
    """Where each block comment that opens ends, for the languages where one holds others: one pass over the file."""
    found: dict[int, int] = {}
    if kind in _NESTED:
        opens, ends = _BLOCKS[kind]
        waiting: list[int] = []
        for sign in re.finditer(f"{re.escape(opens)}|{re.escape(ends)}", text):
            if sign[0] == opens:
                waiting.append(sign.start())
            elif waiting:
                found[waiting.pop()] = sign.end()
    return found


def _behind(text: str, at: int, kind: str, closes: dict[int, int]) -> tuple[int, bool]:
    """The place of the next sign of the program from `at` on, behind white space and comments, and whether a bound or a comment without an end stopped
    the look before that."""
    size = min(len(text), at + REACH)
    ends = _ONE_ROW if kind in _NEW_ROW else _ROW_ENDS.get(kind, _ROW_ENDS[""])
    opened, closed = _BLOCKS.get(kind, ("", ""))
    while at < size:
        if text[at].isspace():
            at += 1
        elif opened and text.startswith(opened, at):
            if kind == "lua" and (level := _LUA_BLOCK.match(text, at)) is None:
                row = ends.search(text, at, size)
                at = row.end() if row is not None else size
                continue
            shuts = f"]{level[1]}]" if kind == "lua" else closed
            end = closes.get(at, 0) if kind in _NESTED else text.find(shuts, at + len(opened)) + len(shuts)
            if end < at + len(opened):
                return at, True  # one that has no end hides nothing
            at = end
        elif kind in _SLASHED and text.startswith("//", at) or text[at] == "#" and kind in _HASHED or kind == "lua" and text.startswith("--", at):
            row = ends.search(text, at, size)
            at = row.end() if row is not None else size
        else:
            return at, False
    return at, size < len(text)


def _parts(text: str, start: int, kind: str, names: dict[str, str], closes: dict[int, int]) -> tuple[list[str], int, bool]:
    """The values between the bracket before `start` and its other half, the place behind it, and whether all of them were read. Texts that are added to
    each other are one value; brackets inside, as of a list, only group."""
    pattern, values, depth, at, joins, comments = _TEXT.get(kind, _TEXT[""]), [], 1, start, False, True
    bracket = start > 0 and text[start - 1] in "(["
    end = min(len(text), start + REACH)
    while at < end:
        char = text[at]
        if char in " \t\r" or char == "\n" and bracket:
            at += 1
            continue
        if comments and (char == "/" and kind in _SLASHED and text[at + 1:at + 2] in ("/", "*") or char == "#" and kind in _HASHED and text[at - 1] not in "$&@" or char == "-" and kind == "lua" and text.startswith("--", at)):
            behind, stopped = _behind(text, at, kind, closes)
            comments = not stopped  # after one that could not be read to its end the signs are read as they stand
            at = max(behind, at + 1)
            continue
        if char == "'" and kind in _LETTERS and (letter := _ONE_LETTER.match(text, at)) is not None:
            if joins and values:
                values[-1] += _plain(letter[0][1:-1])
            else:
                values.append(_plain(letter[0][1:-1]))
            at, joins = letter.end(), False
            if len(values) >= PARTS:
                return values, at, False
            continue
        found = pattern.match(text, at)
        if found is not None or (found := _NAME.match(text, at)) is not None:
            value = _value(found) if found.re is pattern else names.get(found[0].lstrip("$@&"), f"${found[0].strip('$@&').replace('.', '_').replace('::', '_')}")
            if found.re is not pattern and found.end() < end and text[found.end()] == "(" and found[0] in ("listOf", "arrayOf", "Arrays.asList", "List.of", "vec", "Seq", "List", "fmt.Sprintf", "format", "String.format", "sprintf", "array", "c_str"):
                at = found.end()
                continue
            if found.re is not pattern and found[0] in _WORDS:
                at = found.end()
                continue
            if joins and values:
                values[-1] += value
            else:
                values.append(value)
            at, joins = found.end(), False
            if len(values) >= PARTS:
                return values, at, False
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth <= 0:
                return values, at + 1, comments
        elif char in ";\n" and not bracket:
            return values, at, comments
        joins = char == "+" or char == "." and kind in ("php", "perl", "lua")
        at += 1
    return values, at, comments and at >= len(text)


def _command(words: list[str]) -> str:
    from spellwarden_scan.rules import textmap  # here: that module reads commands with this one

    if not words:
        return ""
    if words[0].startswith("$"):  # a program nobody knows: what follows `-c` is a line for a shell all the same
        line = next((words[number + 1] for number, word in enumerate(words[:-1]) if re.fullmatch(r"-[a-z]*c", word) is not None), None)
        if line is not None:
            return line
        if all(word.startswith("$") for word in words):
            return ""
    if _SHELLS.search(words[0]) is not None:
        for number, word in enumerate(words[1:], 1):
            if _LINE_NEXT.fullmatch(word) is not None and number + 1 < len(words):
                line = " ".join(words[number + 1:]) if "sh" not in words[0].lower() or "powershell" in words[0].lower() or "pwsh" in words[0].lower() else words[number + 1]
                return line
    return words[0] if len(words) == 1 else " ".join(textmap.quote(word) if not word.startswith("$") else word for word in words)


def _of_rows(text: str) -> Iterator[Started]:
    for number, row in enumerate(text.split("\n"), 1):
        found = _ROW.match(row[:400])
        if found is not None and found["name"].lower() in _PROGRAMS:
            yield Started(number, row.strip().lstrip("&@ ")[:8000])


def of_text(text: str, kind: str, meter: Meter | None = None, path: str = "") -> Found:
    held = Found()

    def looked_at(characters: int) -> None:
        if meter is not None:
            meter.tick(1 + characters, path)

    looked_at(len(text))
    if kind == "rows":
        for count, started in enumerate(_of_rows(text)):
            if count >= CALLS:
                held.past = started.line
                break
            held.append(started)
        return held
    calls, ticks, fields = _CALLS.get(kind), _TICKS.get(kind), _FIELDS.get(kind)
    if calls is None or calls.search(text) is None and (ticks is None or ticks.search(text) is None) and (fields is None or fields.search(text) is None):
        return held
    rows = [found.start() for found in re.finditer("\n", text)]
    closes = _closes(text, kind)
    given_texts: dict[str, list[str]] = {}
    cut = set()  # names with more texts than are tried: the last ones are, and each call that asks for the name says that something was left out
    for given in _GIVEN.get(kind, _GIVEN[""]).finditer(text):
        held_texts = given_texts.setdefault(given["name"], [])
        if (value := _value(given)) not in held_texts:
            held_texts.append(value)
        if len(held_texts) > _GIVEN_TEXTS:
            held_texts.pop(0)
            cut.add(given["name"])

    def line(place: int) -> int:
        return bisect_right(rows, place - 1) + 1

    def opened(place: int) -> tuple[int, bool]:
        """The place behind the bracket of a call, 0 when none follows, and whether that could not be told."""
        at, stopped = _behind(text, place, kind, closes)
        bare = _NO_BRACKET.get(kind)
        return (at + 1, False) if text.startswith("(", at) else (at, False) if bare is not None and bare.match(text, at) is not None else (0, stopped)

    def command_of(call: re.Match[str], begins: int, names: dict[str, str]) -> tuple[str, int, bool]:
        words, end, whole = _parts(text, begins, kind, names, closes)
        for _step in range(PARTS) if kind == "rust" else ():
            behind, stopped = _behind(text, end, kind, closes)
            more = _CHAIN.match(text, behind)
            begins, unclear = opened(more.end()) if more is not None else (0, stopped)
            if more is None or not begins:
                whole = whole and not unclear
                break
            given_words, end, all_of_it = _parts(text, begins, kind, names, closes)
            whole = whole and all_of_it
            words += given_words if more[1] in ("arg", "args") else []
        if kind == "go" and "Context" in call[0]:
            words = words[1:]
        elif kind == "c" and "execl" in call[0]:
            words = words[1:]
        elif kind == "cs" and len(words) == 2 or kind == "swift" and len(words) == 1:
            words = [" ".join(words)] if _SHELLS.search(words[0]) is None else [words[0], *words[1].split(" ", 1)] if len(words) == 2 else words
        return _command(words), end, whole

    spent = 0
    for count, call in enumerate(calls.finditer(text)):
        if count >= CALLS or spent > ALL:
            held.past = held.past or line(call.start())
            break
        begins, stopped = opened(call.end())
        if not begins:
            if stopped:
                held.past, spent = held.past or line(call.start()), spent + REACH
                looked_at(REACH)
            continue
        told: list[str] = []
        used = _Names({name: texts[0] for name, texts in given_texts.items()})
        _first, end, _whole = command_of(call, begins, used)
        asked = sorted(used.asked)
        for number, mix in enumerate(itertools.product(*(given_texts[name] for name in asked))):
            command, end, whole = command_of(call, begins, dict(zip(asked, mix, strict=True)))
            spent += end - call.end()
            looked_at(end - call.end())
            if not whole or number >= _MIXES or spent > ALL or not cut.isdisjoint(asked):
                held.past = held.past or line(call.start())
            if command and command not in told:
                told.append(command)
                held.append(Started(line(call.start()), command[:REACH]))
            if number >= _MIXES or spent > ALL:
                break
    for count, tick in enumerate(ticks.finditer(text) if ticks is not None else ()):
        if count >= CALLS:
            held.past = held.past or line(tick.start())
            break
        held.append(Started(line(tick.start()), tick[1] or tick[3]))
    for count, field in enumerate(fields.finditer(text) if fields is not None else ()):
        if count >= CALLS:
            held.past = held.past or line(field.start())
            break
        words = [_plain(field[1][1:-1]), *([_plain(field[2].lstrip("@$")[1:-1])] if kind == "cs" else [_value(part) for part in _TEXT[""].finditer(field[2])])]
        if kind == "cs" and _SHELLS.search(words[0]) is not None:
            words = [words[0], *words[1].split(" ", 1)]
            words[-1] = words[-1].strip("\"")
        held.append(Started(line(field.start()), _command(words) if kind != "cs" or _SHELLS.search(words[0]) is not None else " ".join(words)))
    return held
