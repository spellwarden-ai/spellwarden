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

from spellwarden_scan import known_programs
from spellwarden_scan.deadline import Meter

_KINDS = {".go": "go", ".rs": "rust", ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java", ".gradle": "java", ".cs": "cs", ".php": "php", ".rb": "ruby", ".pl": "perl", ".pm": "perl",
          ".lua": "lua", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".m": "c", ".swift": "swift", ".dart": "dart", ".nim": "nim", ".ps1": "rows", ".psm1": "rows", ".bat": "rows", ".cmd": "rows"}
_CALLS = {
    "go": r"\bexec\.Command(?:Context)?<|\bsyscall\.(?:Exec|ForkExec)<|\bos\.StartProcess<",
    "rust": r"\bCommand::new<",
    "java": r"\bgetRuntime\s?\(\s?\)\s{0,40}\.exec<|\b(?:rt|runtime)\.exec<|\bProcessBuilder<|\bProcess<|\blistOf<(?=[^\n]{0,400}ProcessBuilder)",
    "cs": r"\bProcess\.Start<|\bProcessStartInfo<",
    "php": r"\b(?:exec|system|shell_exec|passthru|popen|proc_open|pcntl_exec)<",
    "ruby": r"\b(?:system|exec|spawn|popen|popen3|popen2e?|capture2e?|capture3|pipeline)\b\s?\(?(?=\s?[\"'\[{\w])",
    "perl": r"\b(?:system|exec)\b\s?\(?(?=\s?[\"'$@\w])",
    "lua": r"\b(?:os\.execute|io\.popen)\s?\(?(?=\s?[\"'\[\w])",
    "c": r"\b(?:system|popen|_popen|exec[lv]p?e?|posix_spawnp?|WinExec|ShellExecute[AW]?|CreateProcess[AW]?)<",
    "swift": r"\bshell<|\blaunchedProcess<|\bProcess\.run<|\bsystem<",
    "dart": r"\bProcess\.(?:run|runSync|start)<",
    "nim": r"\b(?:execCmd|execCmdEx|execShellCmd|startProcess|execProcess)<",
}
_CALLS = {kind: re.compile(text.replace("<", r"(?=[\s(/#])" if kind not in ("ruby", "perl", "lua") else "")) for kind, text in _CALLS.items()}  # `<`: the bracket is looked for behind blanks and comments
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
_TEXT = {kind: re.compile(text) for kind, text in _TEXT.items()}
_NAME = re.compile(r"[$@&]?[A-Za-z_][\w.]{0,120}(?:::\w{1,60}){0,4}")
_GIVEN = {kind: re.compile(rf"(?:^|[;{{\s(])(?:const |var |let |final |static |my |local |our |string |String |auto |val |char |std::string |public |private ){{0,4}}[$]?(?P<name>[A-Za-z_]\w{{0,60}})(?:\[\])?(?:\s?:\s?&?(?:'static )?\w{{1,20}})?\s?(?::=|=)\s?(?:{pattern.pattern})")
          for kind, pattern in _TEXT.items()}
_WORDS = frozenset({"new", "String", "string", "char", "const", "std", "std::string", "CString", "mut", "let", "ref", "NULL", "nullptr", "null", "nil"})
_ESCAPED = re.compile(r"\\([\"'\\$`nrt0])")
_PLACES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0"}
_SLASHED = frozenset({"go", "rust", "java", "cs", "php", "c", "swift", "dart"})  # `//` and `/* */` are comments there
_HASHED = frozenset({"php", "ruby", "perl", "nim"})
_NESTED = frozenset({"rust", "swift", "dart", "java"})  # Java itself ends a comment at the first `*/`; Kotlin and Scala, read as Java, do not
_BLOCK_SIGN = re.compile(r"/\*|\*/")
_ROW_ENDS = re.compile(r"[\n\r\x85\u2028\u2029]|\?>|\\u+000[aAdD]")
_GIVEN_TEXTS = 8  # texts one name is given that are each tried; of more the last ones are left out
_MIXES = 64  # ways to put the texts of all names of one call together
_LETTER = r"'(?:[^'\\\n]|\\(?:[^\nux]|x[0-9a-fA-F]{1,4}|u\{?[0-9a-fA-F]{1,8}\}?))'"  # one letter: `'"'` opens no text
_LETTERS = frozenset({"go", "rust", "java", "cs", "c", "swift"})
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


def _plain(text: str) -> str:
    return _ESCAPED.sub(lambda found: _PLACES.get(found[1], found[1]), text)


def _value(found: re.Match[str]) -> str:
    raw = found["raw"]
    return raw if raw is not None else _plain(found["text"] if found["text"] is not None else found.groupdict().get("other") or "")


def _behind(text: str, at: int, kind: str, nested: bool) -> int:
    """The place of the next sign of the program from `at` on: behind white space and comments. `nested` for the languages where a comment holds others."""
    size = min(len(text), at + REACH)
    while at < size:
        if text[at].isspace():
            at += 1
        elif kind in _SLASHED and text.startswith("//", at) or text[at] == "#" and kind in _HASHED:
            ends = _ROW_ENDS.search(text, at, size)
            at = ends.end() if ends is not None else size
        elif kind in _SLASHED and text.startswith("/*", at):
            deep, inside = 1, at + 2
            while deep:
                sign = _BLOCK_SIGN.search(text, inside, size)
                if sign is None:
                    return at  # one that has no end hides nothing
                deep += -1 if sign[0] == "*/" else 1 if nested else 0
                inside = sign.end() if sign[0] == "*/" or nested else sign.start() + 1
            at = inside
        else:
            return at
    return at


def _parts(text: str, start: int, kind: str, names: dict[str, str]) -> tuple[list[str], int, bool]:
    """The values between the bracket before `start` and its other half, the place behind it, and whether all of them were read. Texts that are added to
    each other are one value; brackets inside, as of a list, only group."""
    pattern, values, depth, at, joins = _TEXT.get(kind, _TEXT[""]), [], 1, start, False
    bracket = start > 0 and text[start - 1] in "(["
    end = min(len(text), start + REACH)
    while at < end:
        char = text[at]
        if char in " \t\r" or char == "\n" and bracket:
            at += 1
            continue
        if (char == "/" and kind in _SLASHED or char == "#" and kind in _HASHED and text[at - 1] not in "$&@") and (behind := _behind(text, at, kind, kind in _NESTED)) > at:
            at = behind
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
                return values, at + 1, True
        elif char in ";\n" and not bracket:
            return values, at, True
        joins = char == "+" or char == "." and kind in ("php", "perl", "lua")
        at += 1
    return values, at, at >= len(text)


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
    given_texts: dict[str, list[str]] = {}
    for given in _GIVEN.get(kind, _GIVEN[""]).finditer(text):
        held_texts = given_texts.setdefault(given["name"], [])
        if len(held_texts) < _GIVEN_TEXTS and (value := _value(given)) not in held_texts:
            held_texts.append(value)

    def line(place: int) -> int:
        return bisect_right(rows, place - 1) + 1

    def opened(place: int) -> int:
        """The place behind the bracket of a call, 0 when none follows."""
        for nested in (False, True) if kind == "java" else (kind in _NESTED,):
            at = _behind(text, place, kind, nested)
            if text.startswith("(", at):
                return at + 1
        return 0

    def command_of(call: re.Match[str], begins: int, names: dict[str, str]) -> tuple[str, int, bool]:
        words, end, whole = _parts(text, begins, kind, names)
        for _step in range(PARTS) if kind == "rust" else ():
            more = _CHAIN.match(text, _behind(text, end, kind, True))
            begins = opened(more.end()) if more is not None else 0
            if more is None or not begins:
                break
            given_words, end, all_of_it = _parts(text, begins, kind, names)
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
        begins = opened(call.end()) if kind not in ("ruby", "perl", "lua") else call.end()
        if not begins:
            if text.startswith("/*", _behind(text, call.end(), kind, False)):  # a comment before the bracket that is too long to look behind
                held.past, spent = held.past or line(call.start()), spent + REACH
            continue
        told: list[str] = []
        used = _Names({name: texts[0] for name, texts in given_texts.items()})
        _first, end, _whole = command_of(call, begins, used)
        asked = sorted(used.asked)
        for number, mix in enumerate(itertools.product(*(given_texts[name] for name in asked))):
            command, end, whole = command_of(call, begins, dict(zip(asked, mix, strict=True)))
            spent += end - call.end()
            looked_at(end - call.end())
            if not whole or number >= _MIXES or spent > ALL:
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
