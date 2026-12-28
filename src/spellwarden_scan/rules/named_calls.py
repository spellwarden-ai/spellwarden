"""2.0.0: the calls of a Python or JavaScript program by the name of what they call, each with where it begins and ends, for readers that ask whether one
thing stands inside another (`exit_writes`, `saved_payload`). Everything is a node of the syntax tree, so nothing on a line hides what stands
beside it, and a question about a stretch of the program is a search in a sorted list, never a copy of its text."""
from __future__ import annotations

import bisect
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.rules import textread
from spellwarden_scan.rules.textmap import Source

_MODE = re.compile(r"[rwaxbtU+]{1,4}")
# The names that a reader asks for. What a program gives another name is kept only where it is one of these, so that a program of a hundred thousand
# names for a hundred thousand others costs no more than its length.
DECODERS = frozenset({"b16decode", "b32decode", "b64decode", "b85decode", "a85decode", "standard_b64decode", "urlsafe_b64decode", "decodebytes", "unhexlify", "a2b_base64", "a2b_hex", "fromhex",
                      "decompress", "decompressSync", "gunzipSync", "inflateSync", "inflateRawSync", "brotliDecompressSync", "unzipSync", "atob"})
STARTERS = frozenset({"system", "popen", "startfile", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnv", "spawnve", "spawnvp", "posix_spawn",
                      "posix_spawnp", "Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput", "create_subprocess_exec", "create_subprocess_shell", "exec", "execSync", "execFile",
                      "execFileSync", "spawn", "spawnSync", "fork", "execa", "run_path", "CDLL", "LoadLibrary", "dlopen"})
JS_WRITES = frozenset({"writeFile", "writeFileSync", "appendFile", "appendFileSync"})
_MODULES = frozenset({"atexit", "weakref", "io", "builtins", "codecs", "os", "shutil", "subprocess", "asyncio", "runpy", "ctypes", "cdll", "ctypes.cdll", "child_process", "process", "pty", "Buffer"})
PLAIN = frozenset({"open", "io.open", "builtins.open", "codecs.open", "os.fdopen"})
_WRITES_BY = frozenset({"write_text", "write_bytes", "chmod"})
_WRITES_OF = {"shutil": frozenset({"copy", "copy2", "copyfile", "copytree", "move"}), "os": frozenset({"rename", "replace", "symlink", "link", "chmod"})}


_ASKED = DECODERS | STARTERS | JS_WRITES | _WRITES_BY | {name for names in _WRITES_OF.values() for name in names} | {"register", "finalize", "open", "fdopen", "from"}


def _asked(whole: str) -> str | None:
    """A name as it is kept: whole where a reader knows its module, without the module where it knows the last part only, None where it knows neither."""
    module, _, last = whole.rpartition(".")
    return whole if whole in _MODULES or last in _ASKED and (not module or module in _MODULES) else "?." + last if last in _ASKED else None


@dataclass(frozen=True)
class Call:
    node: Any
    names: frozenset[str]  # what is called, written out with what the program imports: `atexit.register`; `.write_text` where it belongs to a value
    lasts: frozenset[str]  # the last part of each name: `write_text`
    start: int
    end: int

    @property
    def owner(self) -> Any:
        """What a method belongs to."""
        function = self.node.child_by_field_name("function")
        return function.child_by_field_name("object") if function is not None else None

    def given(self) -> list[Any]:
        held = self.node.child_by_field_name("arguments")
        return [each for each in textread.kids(held) if each.type not in ("comment", "keyword_argument")] if held is not None else []

    def named(self, name: str) -> Any:
        """The value of a keyword of a Python call."""
        held = self.node.child_by_field_name("arguments")
        for each in textread.kids(held) if held is not None else ():
            if each.type == "keyword_argument" and textread.text(each.child_by_field_name("name")) == name:
                return each.child_by_field_name("value")
        return None


class Places:
    """Sorted places of a program."""

    def __init__(self, places: Iterable[int]) -> None:
        self.at = sorted(places)

    def within(self, start: int, end: int) -> bool:
        found = bisect.bisect_left(self.at, start)
        return found < len(self.at) and self.at[found] < end


@dataclass
class Program:
    source: Source
    python: bool = field(init=False)
    also: dict[str, set[str]] = field(init=False, default_factory=dict)  # a name -> all that it is imported as, or is given
    calls: list[Call] = field(init=False, default_factory=list)

    def __post_init__(self) -> None:
        self.python = self.source.lang == "python"
        if self.python:
            self._imports()
        for name, value in self.given():
            dotted = self._dotted(value) if value.type in ("identifier", "attribute", "member_expression") else self._required(value) if value.type == "call_expression" else None
            if dotted is not None and dotted != name:
                self._keep(name, self._written_out(dotted))
        seen: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
        for node in self.source.of_kind("call" if self.python else "call_expression"):
            function = node.child_by_field_name("function")
            if function is None:
                continue
            dotted = self._dotted(function)
            if dotted is None:
                last = function.child_by_field_name("attribute" if self.python else "property")
                dotted = "." + textread.text(last) if last is not None else ""
            if dotted not in seen:
                names = self.whole(dotted)
                seen[dotted] = names, frozenset(name.rpartition(".")[2] for name in names)
            self.calls.append(Call(node, *seen[dotted], node.start_byte, node.end_byte))

    def _keep(self, name: str, wholes: Iterable[str]) -> None:
        held = {asked for whole in wholes if (asked := _asked(whole)) is not None}
        if held:
            self.also.setdefault(name, set()).update(held)
            if self.source.meter is not None:
                self.source.meter.tick(len(held), self.source.path)

    def _written_out(self, dotted: str) -> set[str]:
        first, dot, rest = dotted.partition(".")
        return {dotted, *(known + dot + rest for known in self.also.get(first, ()))}

    def _dotted(self, node: Any) -> str | None:
        return textread.py_dotted(node) if self.python else textread.js_dotted(node)

    def _required(self, node: Any) -> str | None:
        """`child_process` of `require("node:child_process")`."""
        held = node.child_by_field_name("arguments")
        given = textread.kids(held)[:1] if held is not None and textread.js_dotted(node.child_by_field_name("function")) == "require" else []
        return ((textread.js_string(given[0]) if given else None) or "").removeprefix("node:") or None

    def whole(self, dotted: str) -> frozenset[str]:
        """All that a name can stand for, itself included."""
        return frozenset({*self._written_out(dotted), *self.also.get(dotted, ())})

    def _imports(self) -> None:
        for node in self.source.of_kind("import_statement", "import_from_statement"):
            module = node.child_by_field_name("module_name")
            before = textread.text(module) + "." if module is not None else ""
            for each in node.children_by_field_name("name"):
                name, called = (each.child_by_field_name("name"), each.child_by_field_name("alias")) if each.type == "aliased_import" else (each, None)
                whole = before + textread.text(name)
                self._keep(textread.text(called) if called is not None else whole.rpartition(".")[2] if before else whole, (whole,))

    def given(self) -> Iterator[tuple[str, Any]]:
        """`(name, value)` of each plain name that is given a value."""
        for node in self.source.of_kind("assignment", "named_expression", "variable_declarator", "assignment_expression"):
            name = node.child_by_field_name("left") or node.child_by_field_name("name")
            value = node.child_by_field_name("right") or node.child_by_field_name("value")
            if name is not None and value is not None and name.type in ("identifier", "attribute", "member_expression"):
                yield (self._dotted(name) or "").removeprefix("self.").removeprefix("this."), value

    def opens(self, call: Call) -> bool:
        """Whether a call of Python opens a file to write to it: `open(p, "w")`, `p.open("a")`. A mode of `open` that is not written out counts as one
        that does; what else has an `open` of its own (a picture, an archive, a browser) takes no mode in its first place."""
        plain = not call.names.isdisjoint(PLAIN)
        if not plain and "open" not in call.lasts:
            return False
        mode = call.named("mode") or next(iter(call.given()[1:2] if plain else call.given()[:1]), None)
        said = textread.py_string(mode) if mode is not None and mode.type in ("string", "concatenated_string") else None
        if said is None:
            return plain and mode is not None and mode.type in ("identifier", "attribute")
        return _MODE.fullmatch(said) is not None and any(letter in said for letter in "wax+")

    def writes(self, call: Call) -> bool:
        """Whether a call of Python makes or changes a file."""
        return not call.lasts.isdisjoint(_WRITES_BY) or any(name.rpartition(".")[2] in _WRITES_OF.get(name.rpartition(".")[0], ()) for name in call.names) or self.opens(call)
