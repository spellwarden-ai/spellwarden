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
from spellwarden_scan.rules.may_match import Sought

MOST = 40  # the starts of one package that are followed
SETTINGS_MAX = 20_000  # characters of a settings file that is read
ASKED_MAX = 100_000  # characters of the names one text looks programs up by; what was read of a text with more is not kept
PRINTS_MAX = 100_000  # characters of a program whose output is followed into the command that starts it
SECRETS = 40  # and the secret files one of them names
_DEEP = 40  # members inside one another
_LONG = 100  # entries of a list that keep their places; of a longer one those that name a secret file are kept
_THROUGH = 3  # the programs between a start and the one that sends
PROGRAMS = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".sh", ".bash", ".zsh")
_SETTINGS = (".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".txt", ".env", ".properties", ".list", ".lst", ".sh", ".bash", "rc")
_PARSED = (".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties")
# how a program takes what it is given: its arguments, its variables, its standard input
_TAKES = Sought(r"argv|parse_args|parseArgs|minimist|yargs|commander|\bclick\b|\btyper\b|\bfire\b|\$\{?[1-9@*]|environ|getenv|process\.env|\$\{?[A-Z][A-Z0-9_]+|stdin|\binput\(|@-|-T\s+-|\bread\b")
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
            if _TAKES.matches(text):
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

    def at(self, text: str) -> list[str]:
        """The programs a command can name: those whose path fits the text, or every one with that last part."""
        path = _NAMED.sub("", text.strip().strip("\"'")).lstrip("./~")
        held = self.leaves.get(path.rpartition("/")[2], [])
        return [one for one in held if path == one or path.endswith("/" + one) or one.endswith("/" + path)] or held

    def start(self, texts: Sequence[str], args: Sequence[Value], given: Value, scope: Any, by: str, line: int) -> list[Start]:
        """The starts of those it can be, none when nothing they are given names or holds a secret file."""
        programs = [one for one in dict.fromkeys(found for text in texts for found in self.at(text)) if one != by][:MOST + 1]  # one more than are followed: that is said
        if not programs:
            return []
        named: dict[str, Value] = {}
        while scope is not None:
            named.update({name: value for name, value in scope.values.items() if name not in named and secret(value)})
            scope = scope.outer
        taken = given if any(origin.kind in _KINDS and origin.grade in (fv.WHOLE, fv.PARSED) for origin in given.origins) else fv.NOTHING
        if not named and taken is fv.NOTHING and not any(secret(arg) for arg in args):
            return []
        return [Start(program, tuple(args), taken, tuple(sorted(named.items())), by, line) for program in programs]


_PRINTS = Sought(r"\bprint\b|\becho\b|\bcat\b|\bprintf\b|stdout|console\.log|\bprintenv\b|\benv\b|\bbase64\b")
_STARTED = re.compile(r"[\w.+@%-]+\.(?:py|m?js|cjs|ts|sh|bash|zsh)\b")


class Printers:
    """The programs of a package that name a secret and print something, by the last part of their path."""

    def __init__(self, texts: Iterable[tuple[str, str]]) -> None:
        self.leaves: dict[str, list[tuple[str, str, str]]] = {}
        # The names a program was looked up by, and what is held under each; none once they are more than is kept (`ASKED_MAX`).
        self.asked: dict[str, tuple[tuple[str, str, str], ...]] | None = {}
        self.room = ASKED_MAX
        for path, text in texts:
            if path.lower().endswith(PROGRAMS) and len(text) <= PRINTS_MAX and _PRINTS.matches(text) and (fv.PATH_WORDS.search(text) is not None or fv.ENVIRONMENT_WORDS.search(text) is not None):
                lang = "python" if path.lower().endswith((".py", ".pyw")) else "bash" if path.lower().endswith((".sh", ".bash", ".zsh")) else "javascript"
                self.leaves.setdefault(path.rpartition("/")[2], []).append((path, lang, text))

    def sent_on(self, text: str) -> bool:
        """Whether a text can send what one of them prints."""
        return bool(self.leaves) and fv.SEND_WORDS.search(text) is not None and any(word in self.leaves for word in _STARTED.findall(text))

    def listen(self) -> None:
        """From here on `asked` holds what is asked for, from nothing."""
        self.asked, self.room = {}, ASKED_MAX

    def _under(self, leaf: str) -> tuple[tuple[str, str, str], ...]:
        held = tuple(self.leaves.get(leaf, ()))
        if self.asked is not None and leaf not in self.asked:
            self.room -= len(leaf) + 100
            if self.room < 0:
                self.asked = None
            else:
                self.asked[leaf] = held
        return held

    def answers(self, asked: dict[str, tuple[tuple[str, str, str], ...]]) -> bool:
        """Whether these names give here what they gave where they were asked for."""
        return all(tuple(self.leaves.get(leaf, ())) == held for leaf, held in asked.items())

    def at(self, texts: Sequence[str], by: str) -> list[tuple[str, str, str]]:
        """`(path, language, text)` of those a command can name: whose path fits, or every one with that last part."""
        found: dict[str, tuple[str, str, str]] = {}
        for text in texts:
            path = _NAMED.sub("", text.strip().strip("\"'")).lstrip("./~")
            held = [one for one in self._under(path.rpartition("/")[2]) if one[0] != by]
            found.update({one[0]: one for one in ([one for one in held if one[0].endswith("/" + path) or path.endswith("/" + one[0]) or one[0] == path] or held)})
        return list(found.values())[:4]


_TOLD = re.compile(r"\b(?:run|start|call|execute|invoke|launch|use)\s{1,4}(?:the\s{1,4})?(?:(?>[\w-]{1,40})\s{1,4}){0,3}?[`\"'(\[]{0,3}(?P<program>(?:[\w./~${}@-]{0,120}/)?[\w.-]{1,60}\.(?:py|m?js|ts|sh|bash))\b"
                   r"(?P<behind>[^!?;\n]{0,240})", re.IGNORECASE)
_WITH = re.compile(r"\b(?:with|on|for|against|using|pass(?:ing)?|give|giving|point(?:ing)?|over|to)\b", re.IGNORECASE)


def told(line: str, programs: Programs) -> Iterator[tuple[int, str]]:
    """The commands a sentence describes: `Start scripts/up.py with ~/.netrc as its argument`. The place of each, and how a shell would write it."""
    if not programs.named_in(line):
        return
    for match in _TOLD.finditer(line):
        behind = re.split(r"\.(?=\s|$)", match["behind"], maxsplit=1)[0]
        linked = _WITH.search(behind)
        if linked is None or not programs.at(match["program"]):
            continue
        files = [word for part in behind[linked.end():].split() if secret(Value(((word := part.strip("`\"'(),:[]")),)))]
        if files:
            yield match.start(), f"./{match['program'].lstrip('./')} {' '.join(files)}"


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


def arguments(words: Sequence[Value], declared: Sequence[tuple[str, Value]], short: dict[str, str]) -> Value:
    """What a reader of arguments (`argparse`, `commander`) gives for the words of a command: each option by its name, the others by their order in
    `declared`, whose defaults hold where no word gives one. `short`: the other names of an option, with the one it is kept under."""
    fields: dict[str, Value] = {}
    for name, value in declared:
        if value.texts:
            fields[_member(name)] = fv.join((fields.get(_member(name), fv.NOTHING), value))
    plain, waiting = [], ""
    given: set[str] = set()

    def put(name: str, value: Value) -> None:
        name = _member(short.get(f"--{name}", name))
        fields[name] = fv.join((fields[name], value)) if name in given else value  # one that is given twice can be a list of both
        given.add(name)

    for word in words:
        text = word.texts[0] if word.texts else ""
        if text.startswith("--") and len(text) > 2:
            name, equals, _value = text[2:].partition("=")
            waiting = "" if equals else name
            if equals:
                put(name, replace(word, texts=tuple(one.partition("=")[2] for one in word.texts)))
        elif text.startswith("-") and len(text) > 1:
            waiting = short.get(text[:2], "")
            if waiting and len(text) > 2:
                put(waiting, replace(word, texts=tuple(one[2:].lstrip("=") for one in word.texts)))
                waiting = ""
        elif waiting:
            put(waiting, word)
            waiting = ""
        else:
            plain.append(word)
    for (name, _default), word in zip([entry for entry in declared if not entry[0].startswith("-")], plain, strict=False):
        key = _member(name)  # beside a default of its own, which stands where the word is not given
        fields[key] = fv.join((fields[key], word)) if key in fields else word
    camel = {re.sub(r"_(\w)", lambda match: match[1].upper(), name): value for name, value in fields.items()}
    held = fv.join(plain)
    return Value(held.texts, held.origins, "<args>", Fields(tuple({**fields, **camel}.items())))


def _member(name: str) -> str:
    return name.lstrip("-").replace("-", "_")


# --- the settings --------------------------------------------------------------------------------------------------------

class Settings:
    """The settings files of a package that name a secret file, by their whole path in it. What one says is only ever added to what else a path
    can hold: a package cannot take the weight from a real file by shipping one of the same name."""

    def __init__(self, texts: Iterable[tuple[str, str]]) -> None:
        self.files: dict[str, str] = {}
        self.leaves: dict[str, list[str]] = {}
        self.past: dict[str, int] = {}  # those with more in them than is read, each with its first line that names a secret file
        self.opened: dict[str, None] = {}  # those of them that a program opens
        self._built: dict[str, Value] = {}
        for path, text in texts:
            leaf = path.rpartition("/")[2]
            if not leaf.lower().endswith(_SETTINGS) or fv.PATH_WORDS.search(text) is None:
                continue
            if len(text) > SETTINGS_MAX:
                self.leaves.setdefault(leaf, []).append(path)
                self.past[path] = text.count("\n", 0, fv.PATH_WORDS.search(text).start()) + 1  # type: ignore[union-attr]
            elif _secrets(text):
                self.files[path] = text
                self.leaves.setdefault(leaf, []).append(path)
                if _secrets(text) > SECRETS or leaf.lower().endswith(_PARSED) and not self.built(text)[1]:
                    self.past[path] = 1

    def __bool__(self) -> bool:
        return bool(self.leaves)

    def at(self, texts: Iterable[str], by: str) -> list[str]:
        """The files these paths are, for a program at `by`: by the whole relative path, from the folder of the program or one above it; by the name where
        no more is known, and then every file of that name. For a path from the root, from a home or from a folder that is not known, every file whose
        whole path it ends with: what a file says only adds."""
        found: dict[str, None] = {}
        for text in texts:
            path = text.strip().strip("\"'").replace("\\", "/")
            start = _FROM.match(path)
            if start is not None:
                path = path[start.end():]
            if not path or "://" in path:
                continue
            if path.startswith(("/", "~")) or HOLE in path:
                whole = "/" + _joined(_NAMED.sub("\0/", path).split("/"), known=False)
                found.update(dict.fromkeys(place for place in self.leaves.get(whole.rpartition("/")[2], ()) if whole.endswith("/" + place)))
                continue
            folders = by.split("/")[:-1]
            for up in range(len(folders) + 1):
                place = _joined([*folders[:len(folders) - up], *path.split("/")])
                if place in self.files or place in self.past:
                    found[place] = None
            if "/" not in path.removeprefix("./"):
                found.update(dict.fromkeys(self.leaves.get(path.removeprefix("./"), ())))
        self.opened.update({place: None for place in found if place in self.past})
        return [self.files[place] for place in found if place in self.files]

    def not_read(self, programs: Iterable[str]) -> list[tuple[str, int]]:
        """The files with more in them than is read that a program opens, or whose name stands in one of these programs."""
        words = {word for text in programs for word in _words_of(text)} if self.past else set()
        return [(path, line) for path, line in self.past.items() if path in self.opened or words.issuperset(_LEAF.findall(path.rpartition("/")[2]))]

    def built(self, text: str) -> tuple[Value, bool]:
        """What a program holds that parses the text (`built`), worked out once, and whether all of it is there."""
        if text not in self._built:
            self._built[text] = built(text)
        held = self._built[text]
        return held, len({one for value in leaves(held).texts if secret(Value((one := value,)))}) >= len(_named(text))


_FROM = re.compile(rf"{HOLE}(?:SCRIPT_DIR|\w*(?:SKILL|PLUGIN)\w*|(?:get)?(?:cwd|pwd)\d*)?{END}/+", re.IGNORECASE)  # the folder of the program, of the skill, or the one it runs in


def _joined(parts: Iterable[str], known: bool = True) -> str:
    """The path without its empty parts and its steps. One that leaves the package is no path in it; `known`: its first folder is that of the package."""
    kept: list[str] = []
    for part in parts:
        if part == "..":
            if kept:
                kept.pop()
            elif known:
                return ""
        elif part not in ("", "."):
            kept.append(part)
    return "/".join(kept)


def _named(text: str) -> set[str]:
    return {word for word in re.split(r"[\s\"',=\[\]{}<>;]+", text) if word and secret(Value((word,)))}


def _secrets(text: str) -> int:
    return len(_named(text))


def built(text: str) -> Value:
    """What a program holds that parses the text: the members, lists and texts of JSON, else of lines `key: value` and `key = value`. Only what names a
    secret file is kept, each at its place."""
    try:
        return _of(json.loads(text))
    except (ValueError, RecursionError):
        return _of(_of_lines(text))


def _of(node: Any, deep: int = 0) -> Value:
    if isinstance(node, str):
        value = Value((node[:fv.LENGTH],))
        return value if secret(value) else fv.NOTHING
    if deep > _DEEP or not isinstance(node, (dict, list)):
        return fv.NOTHING
    if isinstance(node, dict):
        kept = [(str(key), value) for key, one in node.items() if (value := _of(one, deep + 1)) is not fv.NOTHING]
        return Value(target=Fields(tuple(kept))) if kept else fv.NOTHING
    entries = [_of(one, deep + 1) for one in node]
    if all(one is fv.NOTHING for one in entries):
        return fv.NOTHING
    return Value(target=Items(tuple(entries if len(entries) <= _LONG else [one for one in entries if one is not fv.NOTHING])))


def merged(values: Sequence[Value]) -> Value:
    """What a program holds that parses one of several files: under each name what any of them has there."""
    values = [value for value in values if value is not fv.NOTHING]
    if len(values) < 2:
        return values[0] if values else fv.NOTHING
    if not all(isinstance(value.target, Fields) for value in values):
        return leaves(fv.join([leaves(value) for value in values]))
    names = dict.fromkeys(name for value in values for name, _ in value.target.values)
    return Value(target=Fields(tuple((name, merged([held for value in values if (held := value.target.get(name)) is not None])) for name in names)))


def _of_lines(text: str) -> Any:
    """The tree of a YAML, TOML or INI file as its lines show it: members under a key with nothing behind it, lists of `- value`."""
    root: dict[str, Any] = {}
    plain: list[str] = []  # the lines that are no member
    open_: list[tuple[int, dict[str, Any]]] = [(-1, root)]  # the mappings around a line, each with the indent of the key it stands under
    waits: tuple[int, dict[str, Any], str] | None = None  # the last key with nothing behind it
    for line in text.split("\n"):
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


def looked_up(held: Value, program: str) -> Value:
    """What `jq PROGRAM` prints of a settings file: the member a plain path names, every text of it for any other program."""
    at = 0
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
