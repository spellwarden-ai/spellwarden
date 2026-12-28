"""2.0.0: the commands that a program of another language starts, as text, for the rules that read commands (`command_texts.given`).

Python and JavaScript are read from their trees (`command_texts`). For Go, Rust, Java, Kotlin, Scala, Groovy, C#, PHP, Ruby, Perl, Lua, C, C++, Swift, Dart
and Nim one reader of words is enough: it looks for the calls that start a process, takes the texts between their brackets, puts in the plain names the
file gives a text (`tool := "curl"`), and writes `$name` for whatever it cannot know. `exec.Command("bash", "-c", line)` gives `line`, a list of words
one command with each word quoted where a shell needs it. In PowerShell and batch files each row that starts with a program is a command already.

Every call is read where it stands. One is left out only when its row is plainly a comment up to there: comments are not taken out first, since each
language ends them and its texts in ways of its own, and a slip there would hide what follows. A name that is given several texts is tried with each. The
reading is one pass over the file and one over each call; both are bounded, and a bound that ends it says where (`past`)."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan import known_programs
from spellwarden_scan.deadline import Meter

_KINDS = {".go": "go", ".rs": "rust", ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java", ".gradle": "java", ".cs": "cs", ".php": "php", ".rb": "ruby", ".pl": "perl", ".pm": "perl",
          ".lua": "lua", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".m": "c", ".swift": "swift", ".dart": "dart", ".nim": "nim", ".ps1": "rows", ".psm1": "rows", ".bat": "rows", ".cmd": "rows"}
_CALLS = {
    "go": r"\bexec\.Command(?:Context)?\s?\(|\bsyscall\.(?:Exec|ForkExec)\s?\(|\bos\.StartProcess\s?\(",
    "rust": r"\bCommand::new\s?\(",
    "java": r"\bgetRuntime\s?\(\s?\)\s{0,40}\.exec\s?\(|\b(?:rt|runtime)\.exec\s?\(|\bProcessBuilder\s?\(|\bProcess\s?\(|\blistOf\s?\((?=[^\n]{0,400}ProcessBuilder)",
    "cs": r"\bProcess\.Start\s?\(|\bProcessStartInfo\s?\(",
    "php": r"\b(?:exec|system|shell_exec|passthru|popen|proc_open|pcntl_exec)\s?\(",
    "ruby": r"\b(?:system|exec|spawn|popen|popen3|popen2e?|capture2e?|capture3|pipeline)\b\s?\(?(?=\s?[\"'\[{\w])",
    "perl": r"\b(?:system|exec)\b\s?\(?(?=\s?[\"'$@\w])",
    "lua": r"\b(?:os\.execute|io\.popen)\s?\(?(?=\s?[\"'\[\w])",
    "c": r"\b(?:system|popen|_popen|exec[lv]p?e?|posix_spawnp?|WinExec|ShellExecute[AW]?|CreateProcess[AW]?)\s?\(",
    "swift": r"\bshell\s?\(|\blaunchedProcess\s?\(|\bProcess\.run\s?\(|\bsystem\s?\(",
    "dart": r"\bProcess\.(?:run|runSync|start)\s?\(",
    "nim": r"\b(?:execCmd|execCmdEx|execShellCmd|startProcess|execProcess)\s?\(",
}
_GAP = r"(?:\s|/\*[^*\n]{0,80}\*/){0,8}+"
_CALLS = {kind: re.compile(text.replace(r"\s?\(", _GAP + r"\(")) for kind, text in _CALLS.items()}
_TICKS = {"ruby": re.compile(r"`([^`\n]{1,8000})`|%x([{(\[])([^\n]{1,8000}?)[})\]]"), "perl": re.compile(r"`([^`\n]{1,8000})`|\bqx\s?([{(/])([^\n]{1,8000}?)[})/]"), "php": re.compile(r"`([^`\n]{1,8000})`()()")}
_FIELDS = {"cs": re.compile(r"\bFileName\s?=\s?(\"(?:[^\"\\\n]|\\.){1,400}\")[^;]{0,400}?\bArguments\s?=\s?(@?\$?\"(?:[^\"\\\n]|\\.){0,8000}\")"),
           "swift": re.compile(r"\b(?:launchPath\s?=|executableURL\s?=\s?URL\s?\(\s?fileURLWithPath:)\s?(\"(?:[^\"\\\n]|\\.){1,400}\")[^}]{0,600}?\barguments\s?=\s?\[([^\]]{0,8000})\]")}
_CHAIN = re.compile(r"(?:\s|//[^\n]*\n|/\*[^*]{0,400}\*/){0,200}+\.(args?|current_dir|env|envs|stdin|stdout|stderr|env_clear)\s?\(")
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
_MARKS = {"ruby": ("#",), "perl": ("#",), "nim": ("#",), "lua": ("--",), "php": ("//", "#")}
_ENDS_ONE = re.compile(r"[\"'`\\\r\x85\u2028\u2029]|\*/|\?>|\]\]")  # what ends a comment or a text in one of these languages; Java reads `\\u000a` as an end of the row
_ROW_ENDS = re.compile(r"[\n\r\x85\u2028\u2029]|\?>|\\u+000[aAdD]")
_BLOCK = 200  # rows of a block comment looked back on; further down its rows are read as program
_GIVEN_TEXTS = 4  # texts one name is given that are each tried; with more its value is not known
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


def _commented(text: str, place: int, kind: str) -> bool:
    """Whether nothing but a comment stands between the beginning of the row and `place`. Only a row that opens with the sign of a comment counts, and
    only when nothing in it up to there could have ended the comment or have been a text; a call that is read though it is a comment costs a look,
    one that is taken for a comment and runs would be a way past."""
    start = text.rfind("\n", 0, place) + 1
    before = text[start:place].lstrip()
    if not before or _ENDS_ONE.search(before) is not None:
        return False
    if before.startswith(_MARKS.get(kind, ("//",))) and not before.startswith("#["):
        return True
    if kind in ("ruby", "perl", "nim", "lua"):
        return False
    if before.startswith("/*"):
        return True
    for _row in range(_BLOCK) if before.startswith("*") else ():
        end, start = start - 1, text.rfind("\n", 0, max(start - 1, 0)) + 1
        row = text[start:end].strip() if end > 0 else ""
        if "*/" in row or not row.startswith(("*", "/*")):
            return False
        if row.startswith("/*"):
            return True
    return False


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
        if char == "/" and text.startswith(("//", "/*"), at) or char == "#" and "#" in _MARKS.get(kind, ()):
            ends = text.find("*/", at + 2, end) + 2 if text.startswith("/*", at) else getattr(_ROW_ENDS.search(text, at, end), "end", lambda: 0)()
            at = ends if ends > at else at + 1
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
        if len(held_texts) <= _GIVEN_TEXTS and (value := _value(given)) not in held_texts:
            held_texts.append(value)
    known = {name: texts for name, texts in given_texts.items() if len(texts) <= _GIVEN_TEXTS}
    tries = [{name: texts[min(number, len(texts) - 1)] for name, texts in known.items()} for number in range(max(map(len, known.values()), default=1))]

    def line(place: int) -> int:
        return bisect_right(rows, place - 1) + 1

    def command_of(call: re.Match[str], names: dict[str, str]) -> tuple[str, int, bool]:
        words, end, whole = _parts(text, call.end(), kind, names)
        for _step in range(PARTS) if kind == "rust" else ():
            more = _CHAIN.match(text, end)
            if more is None:
                break
            given_words, end, all_of_it = _parts(text, more.end(), kind, names)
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
        if _commented(text, call.start(), kind):
            continue
        told: list[str] = []
        for names in tries:
            command, end, whole = command_of(call, names)
            spent += end - call.end()
            looked_at(end - call.end())
            if not whole:
                held.past = held.past or line(call.start())
            if command and command not in told:
                told.append(command)
                held.append(Started(line(call.start()), command[:REACH]))
    for tick in ticks.finditer(text) if ticks is not None else ():
        if _commented(text, tick.start(), kind):
            continue
        held.append(Started(line(tick.start()), tick[1] or tick[3]))
    for field in fields.finditer(text) if fields is not None else ():
        words = [_plain(field[1][1:-1]), *([_plain(field[2].lstrip("@$")[1:-1])] if kind == "cs" else [_value(part) for part in _TEXT[""].finditer(field[2])])]
        if kind == "cs" and _SHELLS.search(words[0]) is not None:
            words = [words[0], *words[1].split(" ", 1)]
            words[-1] = words[-1].strip("\"")
        held.append(Started(line(field.start()), _command(words) if kind != "cs" or _SHELLS.search(words[0]) is not None else " ".join(words)))
    return held
