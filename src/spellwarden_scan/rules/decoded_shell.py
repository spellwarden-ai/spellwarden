"""2.0.0: the commands a shell text decodes, turns round or writes in character codes and then runs, and the program names it puts
together from pieces.

`of(package)` gives one `Decoded` for each place where such a text runs: `eval "$(... | base64 -d)"`, `bash -c`, `bash <<<`, `source <(...)`,
`... | rev | sh`, and a command whose name is the output of another (`$(printf '...') file`), also over a variable, with the text where
the file holds it. `powershell -EncodedCommand` is read in every script and code block. `command_texts.given` hands the texts to the
rules that read commands; SW-SKL-051 reports the places. What a script decodes and does not run is no place."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan import normalise
from spellwarden_scan.package import CodeBlock, Package
from spellwarden_scan.rules import attack_text, command_texts, piped_run, program_values, textmap, textread
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.program_values import CHARS, DECODED, REVERSED

LONG = 100_000  # characters of one text
WORK = 2_000_000  # characters put together for one package
DEPTH = 12  # a text in a text
PLACES = 500  # of one package
JOINED = "joined"  # the name of a program, put together from pieces

# what a program written in a command (`python3 -c`, `awk '...'`) does to a text to make another one of it, in any language
_TURNS = (r"rot[-_]?13|fromhex|hex2bin|unhexlify|a2b_|base_?64_?decode|b(?:16|32|64|85)_?decode|decode_?(?:base)?64|[\"'](?:base64|hex)[\"']|"
          r"\bcodecs\b|decompress|inflate|fromCharCode|fromCodePoint|\batob\b|\bchr\s*\((?!\s*(?:9|10|13|32|34|39|92)\s*\))|\bpack\s*\(?\s*[\"']|"
          r"\bunpack1?\b|\[::-1\]|\breverse\b(?!\s*=)|\bstrrev\b|\btranslate\s*\(|\bmaketrans\b|(?:\b|-[a-zA-Z0-9]{1,32})(?:tr|y)/[^/\n]{1,80}/|%c|\\u\{?[0-9a-fA-F]{2}")
_TURNED = re.compile(_TURNS + r"|\\x[0-9a-fA-F]{2}|\\[0-7]{3}")
_MAY = Sought(re.compile(r"base64|\bxxd\b|openssl|\brev\b|\btr\s|\\x[0-9a-fA-F]|\\0?[0-7]{3}|" + _TURNS))
_NAMES_JOINED = re.compile(r"\$\{?\w{1,60}\}?[\"']{0,2}[$\w]|\w[\"']{0,2}\$\{?\w")
_CODES = re.compile(r"\\(?:x[0-9a-fA-F]{1,2}|0?[0-7]{3}|u[0-9a-fA-F]{1,4})")
_RUNS_C = re.compile(r"-[a-zA-Z]*c|--command")
_RUNS_E = re.compile(r"-[a-zA-Z]*[ce]|--eval")
_OPTION = re.compile(r"-[a-zA-Z-]*")
_WHOLE = re.compile(r"\"?\$\{?([A-Za-z_]\w*)\}?\"?")
_TO = {"base64": re.compile(r"-[a-zA-Z]*[dD][a-zA-Z]*|--decode"), "xxd": re.compile(r"-[a-z]*r[a-z]*")}
_UNPACKS = {"gunzip": "gzip", "zcat": "gzip", "gzip": "gzip"}
_INTERPRETERS = frozenset({"python", "perl", "ruby", "node", "nodejs", "php"})
_AWK = frozenset({"awk", "gawk", "mawk", "nawk"})
# programs an attack starts, and which no honest script has to spell in pieces
_KNOWN = frozenset({"curl", "wget", "bash", "sh", "zsh", "dash", "nc", "ncat", "netcat", "socat", "python", "python3", "perl", "ruby", "php", "node", "eval", "exec", "base64", "openssl", "xxd", "rm", "dd",
                    "chmod", "chown", "sudo", "su", "ssh", "scp", "net", "useradd", "usermod", "powershell", "pwsh", "mkfs", "crontab", "systemctl", "nohup", "kill", "source", "cmd", "certutil"})
_ENCODED = re.compile(r"[\s\"',\[][-/]e(?:c|n(?:c(?:o(?:d(?:e(?:d[a-z]{0,8})?)?)?)?)?)?[\"']?[\s,:=]{1,6}[\"']?([A-Za-z0-9+/]{16,}={0,2})", re.IGNORECASE)
_POWERSHELL = re.compile(r"\b(?:powershell|pwsh)\b", re.IGNORECASE)
_NEAR = 1000  # characters before the option in which its program stands


@dataclass(frozen=True)
class Made:
    """A text and how it was made; None where the file does not hold it. `held` is false where it comes from outside the package."""
    text: str | None
    made: frozenset[str] = frozenset()
    raw: bytes | None = None
    held: bool = True


NOTHING = Made(None, held=False)


@dataclass(frozen=True)
class Decoded:
    source: textmap.Source
    line: int
    statement: str  # as written
    text: str | None  # what runs
    how: str  # DECODED, REVERSED, CHARS or JOINED
    held: bool  # whether the package holds what is decoded
    cut: bool = False  # the text that was decoded is followed by an ellipsis
    data: bool = False  # it is given to a script that is named, which may or may not run it


class _Budget:
    def __init__(self, package: Package) -> None:
        self.package = package
        self.left, self.places = WORK, PLACES
        self.out: dict[tuple[str, int], None] = {}
        self.data: _Budget | None = None

    def for_data(self) -> _Budget:
        """The room of what a named script is given: it takes none from what a shell surely runs."""
        if self.data is None:
            self.data = _Budget(self.package)
            self.data.data = self.data
        return self.data

    def text(self, text: str, path: str, line: int) -> str | None:
        """A text within the bounds; one that is past them is said and not read."""
        self.left -= len(text)
        if len(text) <= LONG and self.left >= 0:
            return text
        self.out[path, line] = None
        return None


def _bytes(made: Made) -> bytes | None:
    return made.raw if made.raw is not None else made.text.encode("utf-8", "replace") if made.text is not None else None


def _decoded(how: str, before: Made, made: frozenset[str]) -> Made:
    data = _bytes(before)
    found = program_values._decode(how, data[:LONG]) if data is not None else None
    raw = found.encode("utf-8", "replace") if isinstance(found, str) else found
    return Made(raw.decode("utf-8", "replace") if raw is not None else None, made, raw, before.held)


_WRITTEN = re.compile(r"[ -~]{6}")


def _as_run(made: Made) -> Made:
    """What a shell is given at the end. A word that is no such text (`default: main`) turns into signs nobody writes: what it stands for is not known then.
    A text of which any stretch can be read stays as it is."""
    text = made.text
    noise = text and ("\ufffd" in text or not all(sign.isprintable() or sign in "\n\r\t" for sign in text)) and _WRITTEN.search(text) is None
    return Made(None, made.made, None, False) if noise else made


def _letters(first: str, second: str) -> dict[int, str] | None:
    """The table of `tr FIRST SECOND`; None for a set that is not written out."""
    sets = []
    for each in (first, second):
        each = re.sub(r"(.)-(.)", lambda found: "".join(map(chr, range(ord(found[1]), min(ord(found[2]), ord(found[1]) + 255) + 1))), each.strip("[]"), flags=re.DOTALL)
        sets.append(each)
    if not sets[0] or not sets[1] or ":" in first + second or "\\" in first + second:
        return None
    return {ord(old): new for old, new in zip(sets[0], sets[1].ljust(len(sets[0]), sets[1][-1]), strict=False)}


class _Text:
    """One shell text: what its substitutions and its variables hold."""

    def __init__(self, place: attack_text.Place, steps: list[attack_text.Step], budget: _Budget) -> None:
        self.place, self.budget = place, budget
        self.by_node = {step.node.id: step for step in reversed(steps)}
        self.names = attack_text._Names(place.source)
        self.memo: dict[int, Made] = {}
        self.functions: dict[str, Any] = {}
        self.given: dict[str, tuple[list[int], list[Any]]] = {}
        assigned = []
        for node in place.source.of_kind("function_definition", "variable_assignment"):
            if node.type == "function_definition" and node.child_by_field_name("name") is not None:
                self.functions[textread.text(node.child_by_field_name("name"))] = node.child_by_field_name("body")
            elif node.type == "variable_assignment" and node.child_by_field_name("value") is not None:
                assigned.append(node)
        for node in sorted(assigned, key=lambda node: node.end_byte):
            ends, values = self.given.setdefault(textread.text(node.child_by_field_name("name")), ([], []))
            ends.append(node.end_byte)
            values.append(node.child_by_field_name("value"))

    def of(self, node: Any, depth: int = 0) -> Made:
        """What a word, a substitution or a pipe gives."""
        held = self.memo.get(node.id)
        if held is None:
            self.memo[node.id] = NOTHING  # a value that is made of itself
            held = self._of(node, depth) if depth < DEPTH else NOTHING
            if held.text is not None and self.budget.text(held.text, self.place.path, self.place.line(node.start_point[0])) is None:
                held = Made(None, held.made, None, held.held)
            self.memo[node.id] = held
        return held

    def _of(self, node: Any, depth: int) -> Made:
        kind = node.type
        if kind in ("command_substitution", "process_substitution"):
            inner = textread.kids(node)
            return self.of(inner[0], depth + 1) if len(inner) == 1 else NOTHING
        if kind == "pipeline":
            before: Made | None = None
            for kid in textread.kids(node):
                before = self._through(kid, before, depth)
            return before or NOTHING
        if kind in ("command", "redirected_statement"):
            return self._through(node, None, depth)
        if kind == "ansi_c_string":
            raw = textread.text(node)[2:-1]
            return _written(raw)
        if kind in ("simple_expansion", "expansion"):
            named = _WHOLE.fullmatch(textread.text(node)) if node.end_byte - node.start_byte < 200 else None
            if named is not None and named[1] in self.given:
                ends, values = self.given[named[1]]
                value = values[max(bisect_right(ends, node.start_byte) - 1, 0)]
                if value.type != "array":
                    found = self.of(value, depth + 1)
                    if found.made or found.text is not None:
                        return found
            return self._plain(node)
        if kind in ("string", "concatenation", "command_name") and node.named_children:
            parts, at = [], None
            if kind == "command_name":
                return self.of(node.named_children[0], depth + 1)
            if all(kid.type not in ("command_substitution", "simple_expansion", "expansion", "ansi_c_string", "string") for kid in node.named_children):
                return self._plain(node)
            for kid in node.children:
                if kid.type == '"':
                    continue
                if at is not None and kid.start_byte > at and kind == "string":
                    parts.append(Made(" "))
                at = kid.end_byte
                parts.append(Made(textread.text(kid)) if kid.type == "string_content" else self.of(kid, depth + 1))
            made = frozenset().union(*(part.made for part in parts))
            size = sum(len(part.text or "") for part in parts)
            text = "".join(part.text or "" for part in parts) if size <= LONG and all(part.text is not None for part in parts) else None
            return Made(text, made, parts[0].raw if len(parts) == 1 else None, all(part.held for part in parts))
        return self._plain(node)

    def _plain(self, node: Any) -> Made:
        resolve = self.names.at(node.start_byte, {}, {})
        value = textread.sh_value(node, resolve) if node.end_byte - node.start_byte <= LONG else None
        return Made(value) if value is not None else NOTHING

    def _words(self, step: attack_text.Step) -> list[Any]:
        return [kid for kid in textread.kids(step.node) if kid.type not in ("command_name", "variable_assignment", "herestring_redirect", "file_redirect")]

    def _fed(self, node: Any, step: attack_text.Step, depth: int) -> Made | None:
        """What a command reads that is written with it: `<<< word` or a here-document."""
        for above in (step.node, node):
            for kid in above.named_children:
                if kid.type == "herestring_redirect" and kid.named_children:
                    return self.of(kid.named_children[-1], depth + 1)
        return Made(step.fed) if step.fed is not None else None

    def _through(self, node: Any, before: Made | None, depth: int) -> Made:
        """The output of one command that is given `before` on its standard input."""
        command = node
        while command.type == "redirected_statement" and command.named_children:
            command = command.named_children[0]
        if command.type == "pipeline":
            return self.of(command, depth + 1)
        step = self.by_node.get(command.id)
        if step is None:
            return NOTHING
        name, words = step.name, step.words
        fed = self._fed(node, step, depth) or before
        if name in ("echo", "printf"):
            return self._printed(step, depth)
        options = [word for word in words if word.startswith("-") and len(word) > 1]
        rest = [word for word in words if word != "-" and not word.startswith("-")]
        if name in self.functions and depth < DEPTH:
            body = self.functions[name]
            inner = textread.kids(body) if body is not None else []
            return self.of(inner[0], depth + 1) if len(inner) == 1 else NOTHING
        source = fed or Made(None, held=bool(rest) and "$" not in rest[-1])
        if name in ("cat", "tee"):
            return source if fed is not None else NOTHING
        if name in _TO and any(_TO[name].fullmatch(word) for word in options):
            if name == "xxd" and not any("p" in word for word in options):
                return Made(None, frozenset({DECODED}), None, source.held)
            if name == "xxd" and source.text is not None:
                source = Made("".join(source.text.split()), source.made)
            return _decoded("base64" if name == "base64" else "hex", source, source.made | {DECODED})
        if name == "openssl" and "-d" in words:
            plain = words[0] in ("base64", "enc") and not any(word.startswith("-") and word not in ("-d", "-a", "-A", "-base64") for word in words)
            return _decoded("base64", source, source.made | {DECODED}) if plain else Made(None, frozenset({DECODED}), None, source.held)
        if name in _UNPACKS and source.made and (name != "gzip" or "-d" in words or "-dc" in words):
            return _decoded(_UNPACKS[name], source, source.made)
        if name == "rev":
            text = "\n".join(line[::-1] for line in source.text.split("\n")) if source.text is not None else None
            return Made(text, source.made ^ {REVERSED}, None, source.held)
        if name == "tr" and fed is not None:
            if len(words) == 2 and options and set(options[0]) <= set("-d"):
                text = source.text.translate({ord(sign): None for sign in textread.ansi_c(words[1])}) if source.text is not None and "[" not in words[1] else None
                return Made(text, source.made, None, source.held)
            table = _letters(*words) if len(words) == 2 and max(map(len, words)) < 200 else None
            if table is not None:
                turned = any(chr(old).isalpha() and new.lower() != chr(old).lower() and new.isalpha() for old, new in table.items())
                return Made(source.text.translate(table) if source.text is not None else None, source.made | ({DECODED} if turned else set()), None, source.held)
        return self._by_a_program(step) or NOTHING

    def _by_a_program(self, step: attack_text.Step) -> Made | None:
        """What a program prints that the command holds (`python3 -c CODE`, `awk CODE`), where that code decodes or turns a text. Every
        word is looked at, since each language has options of its own. The text itself is not worked out."""
        if step.name not in _AWK and step.name.rstrip("0123456789.") not in _INTERPRETERS:
            return None
        code = " ".join(step.words)[:LONG]
        return Made(None, frozenset({DECODED}), None, False) if _TURNED.search(code) is not None else None

    def _printed(self, step: attack_text.Step, depth: int) -> Made:
        parts = [self.of(node, depth + 1) for node in self._words(step)]
        made = frozenset().union(*(part.made for part in parts))
        kept = [part for part in parts if part.text is None or not re.fullmatch(r"-[neE]+", part.text)]
        if made:
            whole = kept[1:] if len(kept) > 1 and kept[0].text is not None and "%" in kept[0].text else kept
            text = " ".join(part.text or "" for part in whole) if all(part.text is not None for part in whole) and sum(len(part.text or "") for part in whole) <= LONG else None
            return Made(text, made, whole[0].raw if len(whole) == 1 else None, all(part.held for part in whole))
        text = attack_text.as_written(step) if all(part.text is not None for part in parts) else None
        if text is None or len(text) > LONG:
            return Made(None, held=all(part.held for part in parts))
        return _written(text) if step.name == "printf" or any(re.fullmatch(r"-[nE]*e[neE]*", word) for word in step.words[:2]) else Made(text)

    # --- what runs ---

    def runs(self, step: attack_text.Step) -> Made | None:
        """The text a command runs, None where it runs none that this module looks for."""
        name, words = step.name, self._words(step)
        base = name.rstrip("0123456789.")
        if name == "eval" and words:
            parts = [self.of(node) for node in words]
            if len(parts) == 1:
                return parts[0]
            text = " ".join(part.text or "" for part in parts) if all(part.text is not None for part in parts) else None
            return Made(text, frozenset().union(*(part.made for part in parts)), None, all(part.held for part in parts))
        if name in ("source", ".") and words:
            return self.of(words[0]) if words[0].type == "process_substitution" else None
        if name in attack_text.SHELLS or name in _POWERSHELLS or base in _INTERPRETERS:
            program = self._program(step)
            if program is not None:
                return self.of(program)
            fed = next((kid.named_children[-1] for kid in step.node.named_children if kid.type == "herestring_redirect" and kid.named_children), None)
            return self.of(fed) if fed is not None and piped_run.reads_a_program(step.node, _Words(self)) else None
        head = step.node.child_by_field_name("name")
        if head is not None and head.named_children and head.named_children[0].type not in ("word", "raw_string"):
            found = self.of(head)
            if found.made and found.text is not None and step.words:
                return Made(f"{found.text} {' '.join(textmap.quote(word) for word in step.words)}", found.made, None, found.held)
            return found
        return None

    def _program(self, step: attack_text.Step) -> Any:
        """The word that an interpreter runs: the one behind `-c`, or `<(...)`. Which options take a value is not asked, and a word that nobody can
        read stops nothing: a word behind an option may be its value, so the search goes on. That finds a program too many sooner than one too few."""
        name, nodes, resolve = step.name, self._words(step), self.names.at(step.node.start_byte, {}, {})
        shell, windows = name in attack_text.SHELLS, name in _POWERSHELLS
        said = [textread.sh_value(node, resolve) or "" for node in nodes]
        head = step.node.child_by_field_name("name")
        own = head is not None and textread.base_name(textread.sh_value(head, resolve) or "").lower().removesuffix(".exe") == name
        start = 0 if own else next((at + 1 for at, word in enumerate(said) if textread.base_name(word).lower().removesuffix(".exe") == name), 0)
        runs = _RUNS_C if shell else piped_run.A_PROGRAM_PS if windows else _RUNS_E
        begins, behind_an_option = ("-", "+", "/") if windows else ("-", "+"), False
        for at in range(start, len(nodes)):
            if nodes[at].type == "process_substitution":
                return nodes[at]
            last = (said[at].split() or [""])[-1]  # `env -S "bash -c"`, `$OPTIONS`
            if runs.fullmatch(last.lower() if windows else last) is not None:
                at += 1
                while at < len(nodes) and said[at][:1] in begins and said[at] != "-":
                    at += 2 if shell and _TAKES_A_NAME.fullmatch(said[at]) is not None else 1
                return nodes[at] if at < len(nodes) and said[at] != "-" else None  # `-Command -` reads its input
            if last and last[:1] not in begins and not behind_an_option:
                return None  # a script of its own
            behind_an_option = last[:1] in begins if last else behind_an_option
        return None

    def pipes(self) -> Iterator[tuple[Any, Made]]:
        """Each stage of a pipeline that runs what the stages before it make, and what that is. `piped_run` knows which command runs its input:
        `env bash`, `sudo -u root sh`, `xargs sh -c`, `while read line; do eval "$line"; done`, a shell in a container."""
        words = _Words(self)
        for node in self.place.source.of_kind("pipeline"):
            before: Made | None = None
            for at, stage in enumerate(textread.kids(node)):
                if at and before is not None and before.made and piped_run.runs_its_input(stage, words):
                    yield stage, before
                    break
                before = self._through(stage, before, 0)

    def files(self) -> dict[str, list[tuple[int, Made]]]:
        """The files a text is decoded into, by the path as it is written: where, and what."""
        found: dict[str, list[tuple[int, Made]]] = {}
        for node in self.place.source.of_kind("file_redirect"):
            above, words = node.parent, [kid for kid in node.named_children if kid.type != "file_descriptor"]
            if above is None or above.type != "redirected_statement" or not words or ">" not in textread.text(node)[:4]:
                continue
            made = self._through(above, None, 0)
            path = self._plain(words[0]).text if made.made else None
            if path:
                found.setdefault(path, []).append((above.end_byte, made))
        return found

    def started(self, step: attack_text.Step, files: dict[str, list[tuple[int, Made]]]) -> list[Made]:
        """What was decoded into the file that this command starts: `bash FILE`, `. FILE`, `FILE`. Every text that was, for which one is there is not asked."""
        head, resolve = step.node.child_by_field_name("name"), self.names.at(step.node.start_byte, {}, {})
        paths = [textread.sh_value(head, resolve)] if head is not None else []
        if step.name in attack_text.SHELLS or step.name in ("source", ".") or step.name.rstrip("0123456789.") in _INTERPRETERS:
            paths.extend(textread.sh_value(node, resolve) for node in self._words(step))
        return [made for path in dict.fromkeys(paths) if path for begins, made in files.get(path, ()) if begins <= step.node.start_byte]

    def joined(self, step: attack_text.Step) -> bool:
        """Whether the name of a program is put together from pieces of which none is a program."""
        head = step.node.child_by_field_name("name")
        inner = head.named_children[0] if head is not None and head.named_children else None
        if inner is None or inner.type not in ("concatenation", "string") or step.name not in _KNOWN or not 1 < len(inner.named_children) < 12:
            return False
        pieces = [self.of(kid).text if kid.type != "string_content" else textread.text(kid) for kid in inner.named_children]
        named = any(kid.type in ("simple_expansion", "expansion") for kid in inner.named_children)
        written = [piece for piece in pieces if piece]
        return named and None not in pieces and len(written) > 1 and "/" not in "".join(written[1:]) and not any(piece.lower() in _KNOWN for piece in written)


_POWERSHELLS = frozenset({"pwsh", "powershell"})
_TAKES_A_NAME = re.compile(r"[-+][a-zA-Z]*[oO]")  # `-o errexit`


class _Words(piped_run.Text):
    """The words of a command as `piped_run` asks for them, with the values this module knows."""

    def __init__(self, text: _Text) -> None:
        super().__init__(text.budget.package, text.place.path, {})
        self.names = text.names

    def word(self, node: Any) -> str | None:
        value = super().word(node)
        return value if value is not None else textread.sh_value(node, self.names.at(node.start_byte, {}, {}))


def _written(raw: str) -> Made:
    """A text with character codes, decoded; `CHARS` where one of them is a letter or a digit."""
    if "\\" not in raw or len(raw) > LONG:
        return Made(raw)
    codes = any(textread.ansi_c(found.group()).isalnum() for found in _CODES.finditer(raw))
    return Made(textread.ansi_c(raw), frozenset({CHARS}) if codes else frozenset())


def _of_source(source: textmap.Source, line: int, budget: _Budget, depth: int = 0) -> Iterator[Decoded]:
    """The places of one shell text, and of the texts it decodes. `line` is the line all of it stands for, 0 for its own lines."""
    if source.root is None or not _MAY.matches(source.text) and _NAMES_JOINED.search(source.text) is None:
        return
    steps, _ended = command_texts.steps_of(source)  # its bound is said by `command_texts`
    places: dict[int, list[attack_text.Step]] = {}
    for step in steps:
        places.setdefault(id(step.place), []).append(step)
    for held in places.values():
        place = held[0].place
        if not _MAY.matches(place.text) and _NAMES_JOINED.search(place.text) is None:
            continue
        data = bool(place.facts.get("for_a_script"))  # `bash a.sh <<< "$(... | base64 -d)"`
        yield from (replace(made, data=data or made.data) for made in _of_place(source, place, held, line, budget.for_data() if data else budget, depth))


def _of_place(source: textmap.Source, place: attack_text.Place, held: list[attack_text.Step], line: int, budget: _Budget, depth: int) -> Iterator[Decoded]:
    text, seen = _Text(place, held, budget), set()
    files = text.files()
    for step in held:
        if step.node.id in seen:
            continue
        seen.add(step.node.id)
        at = line or step.line
        for made in map(_as_run, text.started(step, files)) if files else ():
            yield Decoded(source, at, step.text, made.text, next(mark for mark in (DECODED, REVERSED, CHARS) if mark in made.made), made.held)
            if made.text and depth < command_texts.NESTED:
                yield from _of_source(command_texts._source(made.text, "bash", 1, source.meter, source.path), at, budget, depth + 1)
        made = text.runs(step)
        if made is not None and made.made:
            made = _as_run(made)
            how = next(mark for mark in (DECODED, REVERSED, CHARS) if mark in made.made)
            yield Decoded(source, at, step.text, made.text, how, made.held)
            if made.text and depth < command_texts.NESTED:
                yield from _of_source(command_texts._source(made.text, "bash", 1, source.meter, source.path), at, budget, depth + 1)
        elif text.joined(step):
            yield Decoded(source, at, step.text, " ".join([step.name, *(textmap.quote(word) for word in step.words)]), JOINED, True)
    for stage, made in ((stage, _as_run(made)) for stage, made in text.pipes()):
        inside = next((step for step in held if stage.start_byte <= step.node.start_byte < stage.end_byte), None)
        at = line or place.line(stage.start_point[0] if inside is None else inside.row)
        yield Decoded(source, at, textread.text(stage.parent) if inside is None else inside.text, made.text, next(mark for mark in (DECODED, REVERSED, CHARS) if mark in made.made), made.held)
        if made.text and depth < command_texts.NESTED:
            yield from _of_source(command_texts._source(made.text, "bash", 1, source.meter, source.path), at, budget, depth + 1)


def _powershell(source: textmap.Source, first: int, whole: int, budget: _Budget) -> Iterator[Decoded]:
    """`powershell -EncodedCommand TEXT` on the lines of a text."""
    for found in _ENCODED.finditer(source.text):
        start = source.text.rfind("\n", 0, found.start() + 1) + 1
        if _POWERSHELL.search(source.text, max(start, found.start() - _NEAR), found.start() + 1) is None:
            continue
        line = whole or first + source.text.count("\n", 0, found.start(1))
        data = program_values._decode("base64", found[1][:LONG])
        text = data.decode("utf-16-le", "replace") if data else ""
        if text and all(sign.isprintable() and ord(sign) < 0x3000 or sign in "\r\n\t" for sign in text) and budget.text(text, source.path, line) is not None:
            end = source.text.find("\n", found.end())
            yield Decoded(source, line, source.text[start:end if end >= 0 else None].strip()[:2000], text.replace("\r", ""), DECODED, True, source.text.startswith(("...", "…"), found.end(1)))


def _spans(package: Package) -> Iterator[textmap.Source]:
    """The code spans of Markdown lines that no fenced block holds."""
    fenced = {(block.path, block.first_line + row) for block in package.code_blocks for row in range(block.line_count)}
    for unit in package.text_files:
        if not package._is_markdown(unit.path):
            continue
        for number, line in enumerate(unit.lines, 1):
            if "`" in line and (unit.path, number) not in fenced and len(line) <= textmap.LINE_MAX and (_MAY.search(line) or _POWERSHELL.search(line)):
                for span in attack_text._SPAN.finditer(line):
                    if " " in span.group(2):
                        yield command_texts._source(span.group(2).strip(), "bash", number, package.meter, unit.path)


def in_view(package: Package, made: Decoded) -> bool:
    """Whether the view of decoded texts holds what this place runs: a line of its file spells it in base64, once or in layers."""
    unit = package.file_at(made.source.path)
    if made.how != DECODED or not made.text or unit is None:
        return False
    held = package.shared.setdefault("decoded_payloads", {})
    if unit.path not in held:
        held[unit.path] = {text.strip() for line in unit.lines for text in normalise.payloads(line)}
    return normalise.fold_text(made.text).strip() in held[unit.path]


def of(package: Package, commands: list[tuple[Any, Any]]) -> tuple[list[Decoded], list[tuple[str, int]]]:
    """The places of a package, `commands` being what its programs start, and the places where a bound left something out."""
    budget = _Budget(package)
    found: dict[tuple[str, int, str | None, str, bool], Decoded] = {}
    given: dict[tuple[str, int, str | None, str, bool], Decoded] = {}  # to a named script

    def every() -> Iterator[Decoded]:
        spans = list(_spans(package))
        for source in (*(source for source in textmap.sources(package) if source.lang == "bash"), *spans):
            yield from _of_source(source, 0, budget)
        for each, command in commands:
            if _MAY.search(command.text) or _NAMES_JOINED.search(command.text):
                yield from _of_source(command_texts._source(command.text, "bash", 1, package.meter, each.source.path), command.line, budget)
            if _POWERSHELL.search(command.text):
                yield from _powershell(textmap.Source(each.source.path, "text", "text", command.text, 1, package.meter), 1, command.line, budget)
        for unit in (*package.text_files, *package.code_blocks, *spans):
            if (isinstance(unit, (CodeBlock, textmap.Source)) or not package._is_markdown(unit.path)) and _POWERSHELL.search(unit.text):
                first = unit.first_line if isinstance(unit, (CodeBlock, textmap.Source)) else 1
                yield from _powershell(textmap.Source(unit.path, "text", "text", unit.text, first, package.meter), first, 0, budget)

    try:
        for each in every():
            held = given if each.data else found
            if len(held) >= PLACES:
                budget.out[each.source.path, each.line] = None
                if each.data:
                    continue
                break
            held.setdefault((each.source.path, each.line, each.text, each.how, each.cut), each)
    except program_values.FAULTS:  # a nesting no person writes
        pass
    return list({**given, **found}.values()), list({**budget.out, **budget.for_data().out})
