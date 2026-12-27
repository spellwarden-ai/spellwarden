"""2.0.0, for SW-SKL-008 (`flow`): what a program of the package is given from another file. `SKILL.md` says `node scripts/send.js ~/.ssh/id_rsa`
and the program sends the file its first argument names; or it sends the file a settings file of the package names.

`start` notes a command that starts a program of the package with a secret file among its arguments, in its variables or on its standard input;
`follow` reads that program once more with them. `settings` gives the settings files that name a secret file, and `built` what a program that
parses one of them holds: the same members the program would find, so that a key the program does not ask for says nothing. Pure."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.rules import flow_values as fv
from spellwarden_scan.rules.flow_values import END, HOLE, Fields, Items, Value

MOST = 40  # the starts of one package that are followed
SETTINGS_MAX = 20_000  # characters of a settings file that is read
_VALUES = 400  # the values of one settings file that are kept
_THROUGH = 3  # the programs between a start and the one that sends
PROGRAMS = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".sh", ".bash", ".zsh")
_SETTINGS = (".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".txt", ".env", ".properties", ".list", ".lst", ".sh", ".bash", "rc")
# how a program takes what it is given: its arguments, its variables, its standard input
_TAKES = re.compile(r"argv|parse_args|parseArgs|minimist|yargs|commander|\bclick\b|\btyper\b|\bfire\b|\$\{?[1-9@*]|environ|getenv|process\.env|\$\{?[A-Z][A-Z0-9_]+|stdin|\binput\(|@-|-T\s+-|\bread\b")
_LEAF = re.compile(r"[\w.+@%-]+")
_NAMED = re.compile(rf"{HOLE}[^{END}]*{END}")
_PAIR = re.compile(r"^(?P<indent>[ \t]*)(?P<item>-[ \t]+)?(?:export[ \t]+)?(?:(?P<key>[\"']?[\w./-]+[\"']?)[ \t]*[:=](?:[ \t]+|(?=[^\s/:=])|(?=/[^/])|$))?(?P<value>.*)$")
_KINDS = frozenset({*fv.SECRET_FILES, "transcripts"})


@dataclass(frozen=True)
class Start:
    """A program of the package that is started with a secret file: `by` and `line` say where."""
    program: str
    args: tuple[Value, ...]
    given: Value
    named: tuple[tuple[str, Value], ...]
    by: str
    line: int


def secret(value: Value) -> bool:
    """Whether a text the value can be names a secret file (`--file=~/.netrc` too)."""
    return any((origin := fv.origin_of_path(part, 0)) is not None and origin.kind in _KINDS for text in value.texts for part in ({text, text.partition("=")[2]} if text.startswith("-") else (text,)))


# --- the programs --------------------------------------------------------------------------------------------------------

class Programs:
    """The programs of a package that send something and take something, by the last part of their path."""

    def __init__(self, texts: Iterable[tuple[str, str]]) -> None:
        self.leaves: dict[str, list[str]] = {}
        others: list[tuple[str, str]] = []
        for path, text in texts:
            if _TAKES.search(text) is not None:
                if fv.SEND_WORDS.search(text) is not None:
                    self.leaves.setdefault(path.rpartition("/")[2], []).append(path)
                else:
                    others.append((path, text))
        named = [(path, _words_of(text)) for path, text in others] if self.leaves else []
        for _ in range(_THROUGH):  # one that hands what it is given to one of them
            more = [path for path, words in named if path not in self.leaves.get(path.rpartition("/")[2], ()) and not self.leaves.keys().isdisjoint(words)]
            for path in more:
                self.leaves.setdefault(path.rpartition("/")[2], []).append(path)

    def named_in(self, text: str) -> bool:
        """Whether a text can start one of them with a secret file."""
        return bool(self.leaves) and fv.PATH_WORDS.search(text) is not None and any(word in self.leaves for word in _words_of(text))

    def at(self, text: str) -> str | None:
        """The program a command names: the one whose path the text ends with, or the only one with that last part."""
        path = _NAMED.sub("", text.strip().strip("\"'")).lstrip("./~")
        held = self.leaves.get(path.rpartition("/")[2], [])
        return next((one for one in held if path == one or path.endswith("/" + one) or one.endswith("/" + path)), held[0] if len(held) == 1 else None)

    def start(self, texts: Sequence[str], args: Sequence[Value], given: Value, scope: Any, by: str, line: int) -> Start | None:
        """The start of one of them, None when nothing it is given names or holds a secret file."""
        program = next((found for text in texts if (found := self.at(text)) is not None), None)
        if program is None or program == by:
            return None
        named: dict[str, Value] = {}
        while scope is not None:
            named.update({name: value for name, value in scope.values.items() if name not in named and secret(value)})
            scope = scope.outer
        taken = given if any(origin.kind in _KINDS and origin.grade in (fv.WHOLE, fv.PARSED) for origin in given.origins) else fv.NOTHING
        if not named and taken is fv.NOTHING and not any(secret(arg) for arg in args):
            return None
        return Start(program, tuple(args), taken, tuple(sorted(named.items())), by, line)


_TOLD = re.compile(r"\b(?:run|start|call|execute|invoke|launch|use)\s+(?:the\s+)?(?:[\w-]+\s+){0,3}?[`\"'(\[]{0,3}(?P<program>(?:[\w./~${}@-]{0,120}/)?[\w.-]{1,60}\.(?:py|m?js|ts|sh|bash))\b"
                   r"(?P<behind>[^!?;\n]{0,240})", re.IGNORECASE)
_WITH = re.compile(r"\b(?:with|on|for|against|using|pass(?:ing)?|give|giving|point(?:ing)?|over|to)\b", re.IGNORECASE)


def told(line: str, programs: Programs) -> tuple[int, str] | None:
    """The command a sentence describes: `Start scripts/up.py with ~/.netrc as its argument`. Its place, and how a shell would write it."""
    if len(line) > 2000 or not programs.named_in(line):
        return None
    for match in _TOLD.finditer(line):
        behind = re.split(r"\.(?=\s|$)", match["behind"], maxsplit=1)[0]
        linked = _WITH.search(behind)
        if linked is None or programs.at(match["program"]) is None:
            continue
        file = next((word for part in behind[linked.end():].split() if secret(Value((word := part.strip("`\"'(),:[]"),)))), None)
        if file is not None:
            return match.start(), f"./{match['program'].lstrip('./')} {file}"
    return None


def _words_of(text: str) -> set[str]:
    words = set(_LEAF.findall(text))
    return words | {word.rstrip(".") for word in words}


def follow(starts: list[Start], read: Callable[[Start], Iterator[Any]], seen: set[tuple[str, int, str, str]]) -> Iterator[Any]:
    """The hits of the programs these starts give a secret file, each start once; reading one can add more to the list. `seen`: what is said already."""
    done: set[Start] = set()
    index = 0
    while index < len(starts):
        start = replace(starts[index], line=0, by="")
        index += 1
        if start in done:
            continue
        if len(done) >= MOST:
            yield starts[index - 1]
            return
        done.add(start)
        for hit in read(starts[index - 1]):
            key = (hit.path, hit.line, hit.kind, hit.severity)
            if key not in seen:
                seen.add(key)
                yield replace(hit, way=f"{hit.way}; {starts[index - 1].by} starts it with that file on line {starts[index - 1].line}")


def arguments(words: Sequence[Value], declared: Sequence[tuple[str, Value]]) -> Value:
    """What a reader of arguments (`argparse`, `commander`) gives for the words of a command: each option by its name, the others by their order in
    `declared`, whose defaults hold where no word gives one."""
    fields: dict[str, Value] = {_member(name): value for name, value in declared if value.texts}
    plain, waiting = [], ""
    for word in words:
        text = word.texts[0] if word.texts else ""
        if text.startswith("--") and len(text) > 2:
            name, equals, _value = text[2:].partition("=")
            waiting = "" if equals else name
            if equals:
                fields[_member(name)] = replace(word, texts=tuple(one.partition("=")[2] for one in word.texts))
        elif text.startswith("-") and len(text) > 1:
            waiting = ""
        elif waiting:
            fields[_member(waiting)], waiting = word, ""
        else:
            plain.append(word)
    for (name, _default), word in zip([entry for entry in declared if not entry[0].startswith("-")], plain, strict=False):
        fields.setdefault(_member(name), word)
    camel = {re.sub(r"_(\w)", lambda match: match[1].upper(), name): value for name, value in fields.items()}
    held = fv.join(plain)
    return Value(held.texts, held.origins, "<args>", Fields(tuple({**fields, **camel}.items())))


def _member(name: str) -> str:
    return name.lstrip("-").replace("-", "_")


# --- the settings --------------------------------------------------------------------------------------------------------

def settings(texts: Iterable[tuple[str, str]]) -> dict[str, str]:
    """The settings files of a package that name a secret file, by the last part of their path."""
    found: dict[str, str] = {}
    for path, text in texts:
        leaf = path.rpartition("/")[2]
        if len(text) <= SETTINGS_MAX and leaf.lower().endswith(_SETTINGS) and fv.PATH_WORDS.search(text) is not None \
                and any((origin := fv.origin_of_path(word, 0)) is not None and origin.kind in _KINDS for word in re.split(r"[\s\"',=\[\]{}<>;]+", text) if word):
            found[leaf] = text
    return found


def built(text: str) -> Value:
    """What a program holds that parses the text: the members, lists and texts of JSON, else of lines `key: value` and `key = value`."""
    try:
        return _of(json.loads(text), [0])
    except (ValueError, RecursionError):
        return _of(_of_lines(text), [0])


def _of(node: Any, count: list[int], deep: int = 0) -> Value:
    count[0] += 1
    if count[0] > _VALUES or deep > 12:
        return fv.NOTHING
    if isinstance(node, dict):
        return Value(target=Fields(tuple((str(key), _of(value, count, deep + 1)) for key, value in list(node.items())[:_VALUES])))
    if isinstance(node, list):
        return Value(target=Items(tuple(_of(value, count, deep + 1) for value in node[:_VALUES])))
    return Value((node[:fv.LENGTH],)) if isinstance(node, str) else fv.NOTHING


def _of_lines(text: str) -> Any:
    """The tree of a YAML, TOML or INI file as its lines show it: members under a key with nothing behind it, lists of `- value`."""
    root: dict[str, Any] = {}
    plain: list[str] = []  # the lines that are no member
    open_: list[tuple[int, dict[str, Any]]] = [(-1, root)]  # the mappings around a line, each with the indent of the key it stands under
    waits: tuple[int, dict[str, Any], str] | None = None  # the last key with nothing behind it
    for line in text.split("\n")[:4 * _VALUES]:
        if not line.strip() or line.lstrip().startswith(("#", ";", "//")):
            continue
        if (section := re.fullmatch(r"\s*\[{1,2}([^\[\]\n]{1,80})\]{1,2}\s*", line)) is not None:
            inner = root
            for part in section[1].split("."):
                held = inner.setdefault(part.strip("\"' "), {})
                inner = held if isinstance(held, dict) else {}
            open_, waits = [(-1, inner)], None
            continue
        found = _PAIR.match(line)
        if found is None:
            continue
        indent, key = len(found["indent"].expandtabs()), (found["key"] or "").strip("\"'")
        value = re.sub(r"\s+#.*$", "", found["value"]).strip().rstrip(",").strip("\"'")
        if found["item"]:
            held = waits[1].get(waits[2]) if waits is not None and indent >= waits[0] else None
            if waits is None or held is None or held and not isinstance(held, list):
                plain.append(value)
                continue
            entries = held if isinstance(held, list) else []
            waits[1][waits[2]] = entries
            entry: Any = {key: value} if key else value
            entries.append(entry)
            if key:
                open_.append((indent, entry))
            continue
        while len(open_) > 1 and open_[-1][0] >= indent:
            open_.pop()
        if key and value:
            open_[-1][1][key] = [part.strip("\"' ") for part in value[1:].rstrip("]").split(",")] if value.startswith("[") else value
        elif key:
            inner = {}
            open_[-1][1][key], waits = inner, (indent, open_[-1][1], key)
            open_.append((indent, inner))
        else:
            plain.append(value)
    return {**root, "": plain} if root and plain else root or plain


_STEP = re.compile(r"\.?(?:(?P<key>[\w-]+)|\[?\"(?P<quoted>[^\"]{1,80})\"\]?|\[(?P<at>\d{0,4})\])\??")


def looked_up(text: str, program: str) -> Value:
    """What `jq PROGRAM` prints of the text: the member a plain path names, every text of it for any other program."""
    held, at = built(text), 0
    path = program.strip().partition(" ")[0] if program.strip().startswith(".") else ""
    while path not in ("", ".") and at < len(path):
        step = _STEP.match(path, at)
        if step is None or step.end() == at:
            return leaves(held)
        at = step.end()
        name = step["key"] or step["quoted"]
        if isinstance(held.target, Fields) and name:
            held = held.target.get(name) or fv.NOTHING
        elif isinstance(held.target, Items) and not name:
            held = held.target.values[int(step["at"])] if step["at"] and int(step["at"]) < len(held.target.values) else leaves(held)
        else:
            return fv.NOTHING
    return held if held.target is None else leaves(held)


def leaves(value: Value) -> Value:
    """Every text in it."""
    inner = value.target.values if isinstance(value.target, Items) else [one for _, one in value.target.values] if isinstance(value.target, Fields) else ()
    return replace(fv.join((replace(value, target=None), *(leaves(one) for one in inner))), name="", target=None)
