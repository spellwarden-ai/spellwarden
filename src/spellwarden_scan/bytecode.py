"""Engine 1.33.0 (skill recall spec 7.4 to 7.7): a bounded reader of CPython bytecode caches (`.pyc`) for SW-SKL-041. It reads
the header, walks the marshal stream of the releases it knows without ever unmarshalling it (no `marshal.loads`, no object is
built from the file's bytes), collects each code object's names and constants, and tests them against the shipped source's
tokens (the names test, spec 7.6). Pure: bytes in, facts out. `marshal` is used only to serialise code the engine compiled
itself (`exact_comparison`, evidence only, spec 7.7); `_imp.source_hash` checks hash-based caches (spec 7.5).

A file the reader cannot judge is a `BytecodeRefusal` (a magic outside the table on a shipped candidate, spec D22), which
`package.Package.build` turns into `package.ContentLimit`; this module imports nothing of the package but `_parse_guard`, which
imports nothing of it."""
from __future__ import annotations

import _imp
import ast
import collections
import functools
import heapq
import hashlib
import io
import marshal
import re
import struct
import sys
import tokenize
import warnings
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

from spellwarden_scan._parse_guard import TOO_MANY, LongSource, coding_of, marks_line

# Spec 7.4.2: the final magic number of each release the release job covers, and CPython 3.7 (header reasons only).
MAGIC_RELEASES: dict[int, tuple[int, int]] = {
    3394: (3, 7), 3413: (3, 8), 3425: (3, 9), 3439: (3, 10), 3495: (3, 11), 3531: (3, 12), 3571: (3, 13), 3627: (3, 14),
    3666: (3, 15),
}
BODY_RELEASES = frozenset(release for release in MAGIC_RELEASES.values() if release >= (3, 8))
HEADER_SIZE = 16
# Spec 7.4.2: CPython 2 (20121 to 62211) and 3.0 to 3.6 (3000 to 3393) have no PEP 552 header: SW-SKL-010 only.
_OLD_MAGIC = (range(3000, 3394), range(20121, 62212))
# Spec 12 (provisional, set by the census of spec 11.5): the walker's bounds. Each counts twice over, apart: what the stream
# holds as parsed, and what the walker keeps once shared references are expanded into each code object's constants.
MAX_DEPTH = 200
MAX_OBJECTS = 2_000_000
MAX_STRINGS = 200_000
# The weight the walker ticks the scan's meter with for each object it reads or keeps (spec 10.1: the meter is read per 64 KiB,
# so about once every 1,024 objects).
TICK_WEIGHT = 64
Tick = Callable[[int], None]
# Spec 7.6: a string constant of four characters or more that the source lacks is a divergence; shorter ones are not judged.
MIN_STRING = 4
# Spec 12: the most names and strings the evidence of SW-SKL-041 quotes.
EVIDENCE_ITEMS = 8
# Verification r5 Y15: matched in any letter case, as a case-insensitive file system (the macOS and Windows default) opens them
_TAG = re.compile(r"\.cpython-3(\d{1,2})(?:\.opt-[12])?\.pyc$", re.IGNORECASE)
_OPT = re.compile(r"\.opt-([12])\.pyc$", re.IGNORECASE)
_CO_OPTIMIZED = 0x1
_CO_HAS_DOCSTRING = 0x4000000  # 3.14: a function's first constant is its docstring only with this flag

# Spec 7.6: names the compiler makes that no source token holds, per release (the release job checks the table, spec 11.5).
_COMPILER_NAMES_ALL = frozenset({
    "<module>", "<lambda>", "<listcomp>", "<dictcomp>", "<setcomp>", "<genexpr>", ".0", "__name__", "__doc__", "__module__",
    "__qualname__", "__class__", "__classcell__", "__annotations__", "__builtins__", "return",
})
_COMPILER_NAMES_312 = frozenset({"__annotate__", "__conditional_annotations__", "__static_attributes__", "__firstlineno__",
                                 "__type_params__", "__classdict__", "__classdictcell__", ".type_params", ".generic_base",
                                 ".defaults", ".kwdefaults"})
# Patch round 5 (release census): from 3.10 CPython compiles an f-string of more than 30 parts as `"".join([...])`
# (`compiler_joined_str`, STACK_USE_GUIDELINE 30), so an honest cache names `join` where its source never does.
_COMPILER_NAMES_310 = _COMPILER_NAMES_ALL | {"join"}
COMPILER_NAMES: dict[tuple[int, int], frozenset[str]] = {
    (3, 8): _COMPILER_NAMES_ALL | {"AssertionError"},
    (3, 9): _COMPILER_NAMES_ALL,
    (3, 10): _COMPILER_NAMES_310,
    (3, 11): _COMPILER_NAMES_310,
    (3, 12): _COMPILER_NAMES_310 | _COMPILER_NAMES_312,
    (3, 13): _COMPILER_NAMES_310 | _COMPILER_NAMES_312,
    (3, 14): _COMPILER_NAMES_310 | _COMPILER_NAMES_312 | {"__annotate_func__", "format", ".format"},
    # patch round 5: derived from 3.15's own compiler over its standard library and a probe of constructs, the same as 3.14's
    (3, 15): _COMPILER_NAMES_310 | _COMPILER_NAMES_312 | {"__annotate_func__", "format", ".format"},
}

# Spec 7.5: `_imp.source_hash` with the 3.11 key over a fixed text, as every supported interpreter computes it; a CPython built
# with another hash algorithm computes something else, and then every checked hash "cannot be checked".
_KNOWN_VECTOR = bytes.fromhex("c9a8913bb6fb7128")
_KNOWN_TEXT = b"spellwarden"


def _key(magic: int) -> int:
    return int.from_bytes(magic.to_bytes(2, "little") + b"\r\n", "little")


def _source_hash(magic: int, source: bytes) -> bytes:
    return _imp.source_hash(_key(magic), source)


def hashes_checkable() -> bool:
    """Spec 7.5: the running interpreter computes the known vector, so its hash of a source is the hash CPython checks."""
    try:
        return _source_hash(3495, _KNOWN_TEXT) == _KNOWN_VECTOR
    except (AttributeError, TypeError, ValueError):  # an interpreter without `_imp.source_hash`
        return False


@dataclass(frozen=True)
class BytecodeRefusal:
    """Spec 7.4.2, D22: a shipped candidate whose magic number the reader does not know. `why` is the limit code
    `bytecode_version`; `known` the facts established before it (the magic, the flags word)."""
    path: str
    magic: int
    why: str = "bytecode_version"
    known: tuple[str, ...] = ()


@dataclass(frozen=True)
class Header:
    """The 16 bytes of a PEP 552 header. `release` is None for a magic outside `MAGIC_RELEASES`."""
    magic: int
    release: tuple[int, int] | None
    flags: int
    mtime: int | None
    size: int | None
    source_hash: bytes | None


@dataclass
class CodeFacts:
    """What the walker keeps of one code object: its names, its string and bytes constants (nested tuples and frozensets
    included), its name, qualified name and whether it is a function, and the constant that is its docstring, if any."""
    name: str = ""
    qualname: str = ""
    function: bool = False
    names: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    data: list[bytes] = field(default_factory=list)
    docstring: str | None = None
    code: bytes = b""
    firstlineno: int = 0
    children: list[CodeFacts] = field(default_factory=list)
    consts_shape: list[object] = field(default_factory=list)


@dataclass(frozen=True)
class Body:
    """The walked body: every code object (the module first), the trailing byte count, or `error` when the walk stopped."""
    codes: tuple[CodeFacts, ...] = ()
    trailing: int = 0
    error: str | None = None


class _Stop(Exception):
    """The walk stopped: a malformed or out-of-bounds stream. Never leaves this module."""


_NULL = object()
_PENDING = object()  # a flagged object's reference slot while the object itself is read


@dataclass(frozen=True)
class _Scalar:
    """A constant that is no text, bytes, tuple or code object (`None`, `True`, `False`, `...`, `StopIteration`, an integer, a
    float, a complex number), kept as its marshal type and its bytes so that the exact comparison compares it by value and type
    (spec 7.7; verification r2 V32: `verify=True` against `verify=False` was "equal"). It is never a names-test input."""
    kind: str
    raw: bytes


class _Walker:
    """A bounded reader of one marshal stream of a release in `BODY_RELEASES` (spec 7.4.3). Every object read and every object
    kept when a code object's constants are expanded counts against `MAX_OBJECTS`, every string against `MAX_STRINGS`, and
    ticks `tick` (the scan's deadline meter), whose exceptions leave the walker unchanged. An object referred to more than once
    (marshal's `r` references) is expanded once per code object and shaped once: a tiny stream of shared tuples cannot make the
    walker keep an exponential tree (review r1 F17)."""

    def __init__(self, data: bytes, release: tuple[int, int], tick: Tick | None = None) -> None:
        self.data = data
        self.pos = 0
        self.release = release
        self.refs: list[object] = []
        self.objects = 0
        self.strings = 0
        self.kept_objects = 0
        self.kept_strings = 0
        self.tick = tick
        self.shapes: dict[int, object] = {}
        self.codes: list[CodeFacts] = []

    def _keep(self, item: object) -> None:
        """Counts one object the walker keeps (or shapes) from the constants it read."""
        self.kept_objects += 1
        if self.kept_objects > MAX_OBJECTS:
            raise _Stop(f"more than {MAX_OBJECTS} objects")
        if isinstance(item, str):
            self.kept_strings += 1
            if self.kept_strings > MAX_STRINGS:
                raise _Stop(f"more than {MAX_STRINGS} strings")
        if self.tick is not None:
            self.tick(TICK_WEIGHT)

    def _take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise _Stop("the stream ends early")
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def _int(self) -> int:
        return struct.unpack("<i", self._take(4))[0]

    def _size(self) -> int:
        size = self._int()
        if size < 0:
            raise _Stop("a negative size")
        return size

    def _text(self, raw: bytes, ascii_only: bool) -> str:
        self.strings += 1
        if self.strings > MAX_STRINGS:
            raise _Stop(f"more than {MAX_STRINGS} strings")
        try:
            return raw.decode("ascii" if ascii_only else "utf-8", errors="strict" if ascii_only else "surrogatepass")
        except UnicodeDecodeError as exc:
            raise _Stop("a string that is not valid text") from exc

    def read(self, depth: int = 0) -> object:
        if depth > MAX_DEPTH:
            raise _Stop(f"nested deeper than {MAX_DEPTH}")
        self.objects += 1
        if self.objects > MAX_OBJECTS:
            raise _Stop(f"more than {MAX_OBJECTS} objects")
        if self.tick is not None:
            self.tick(TICK_WEIGHT)
        code = self._take(1)[0]
        flagged, kind = code & 0x80, chr(code & 0x7F)
        slot = None
        if flagged:
            slot = len(self.refs)
            self.refs.append(_PENDING)
        value = self._value(kind, depth)
        if slot is not None:
            self.refs[slot] = value
        return value

    def _sequence(self, count: int, depth: int) -> tuple[object, ...]:
        if count > len(self.data) - self.pos:
            raise _Stop("a sequence longer than the file")
        return tuple(self.read(depth + 1) for _ in range(count))

    def _value(self, kind: str, depth: int) -> object:
        if kind == "0":
            return _NULL
        if kind in "NFTS.":
            return _Scalar(kind, b"")
        if kind == "i":
            return _Scalar(kind, self._take(4))
        if kind == "I":
            return _Scalar(kind, self._take(8))
        if kind == "l":
            digits = self._int()
            return _Scalar(kind, digits.to_bytes(4, "little", signed=True) + self._take(2 * abs(digits)))
        if kind == "f":
            return _Scalar(kind, self._take(self._take(1)[0]))
        if kind == "g":
            return _Scalar(kind, self._take(8))
        if kind == "x":
            real = self._take(self._take(1)[0])
            return _Scalar(kind, real + b"\x00" + self._take(self._take(1)[0]))
        if kind == "y":
            return _Scalar(kind, self._take(16))
        if kind == "s":
            return bytes(self._take(self._size()))
        if kind in "tu":
            return self._text(self._take(self._size()), False)
        if kind in "aA":
            return self._text(self._take(self._size()), True)
        if kind in "zZ":
            return self._text(self._take(self._take(1)[0]), True)
        if kind in "([<>":
            return self._sequence(self._size(), depth)
        if kind == ")":
            return self._sequence(self._take(1)[0], depth)
        if kind == "{" or (kind == "}" and self.release >= (3, 15)):  # `}`: a frozendict (3.15, marshal version 6)
            items: list[object] = []
            while True:
                key = self.read(depth + 1)
                if key is _NULL:
                    return tuple(items)
                items.append(key)
                items.append(self.read(depth + 1))
        if kind == "r":
            index = self._size()
            if index >= len(self.refs):
                raise _Stop("a reference to an object not yet read")
            return self.refs[index]
        if kind == ":" and self.release >= (3, 14):
            return self._sequence(3, depth)
        if kind == "c":
            return self._code(depth)
        raise _Stop(f"an unknown marshal type {kind!r}")

    def _code(self, depth: int) -> CodeFacts:
        facts = CodeFacts()
        self.codes.append(facts)
        modern = self.release >= (3, 11)
        header = [self._int() for _ in range(5 if modern else 6)]
        flags = header[-1]
        facts.function = bool(flags & _CO_OPTIMIZED)
        code = self.read(depth + 1)
        facts.code = code if isinstance(code, bytes) else b""
        consts = self.read(depth + 1)
        names = self.read(depth + 1)
        groups = [names]
        if modern:
            groups.append(self.read(depth + 1))  # localsplusnames
            self.read(depth + 1)  # localspluskinds
        else:
            groups.extend(self.read(depth + 1) for _ in range(3))  # varnames, freevars, cellvars
        self.read(depth + 1)  # filename: skipped (spec 7.4.3)
        name = self.read(depth + 1)
        qualname = self.read(depth + 1) if modern else None
        facts.firstlineno = self._int()
        self.read(depth + 1)  # lnotab or linetable
        if modern:
            self.read(depth + 1)  # exception table
        facts.name = name if isinstance(name, str) else ""
        facts.qualname = qualname if isinstance(qualname, str) else ""
        for group in groups:
            if isinstance(group, tuple):
                facts.names.extend(item for item in group if isinstance(item, str))
        if not isinstance(consts, tuple):
            raise _Stop("constants that are not a tuple")
        self._constants(consts, facts)
        facts.consts_shape = [self._shape(item) for item in consts]
        facts.docstring = self._docstring(consts, facts, flags)
        return facts

    def _constants(self, consts: tuple[object, ...], facts: CodeFacts) -> None:
        """The strings, bytes and nested code objects of a code object's constants, nested tuples and frozensets included. A
        tuple met again (a shared reference) is not expanded again; every item kept is counted (`_keep`)."""
        seen: set[int] = {id(consts)}
        children: set[int] = {id(child) for child in facts.children}
        stack = list(consts)
        while stack:
            item = stack.pop()
            self._keep(item)
            if isinstance(item, str):
                facts.strings.append(item)
            elif isinstance(item, bytes):
                facts.data.append(item)
            elif isinstance(item, CodeFacts):
                if item is not facts and id(item) not in children:
                    children.add(id(item))
                    facts.children.append(item)
            elif isinstance(item, tuple) and id(item) not in seen:
                seen.add(id(item))
                stack.extend(item)

    def _shape(self, item: object) -> object:
        """A comparable form of a constant for the exact comparison: strings and bytes as they are, code objects by name, a
        tuple as the digest of its items' forms (made once per tuple, however often it is referred to), everything else by
        type."""
        if isinstance(item, (str, bytes)):
            return item
        if isinstance(item, CodeFacts):
            return ("code", item.name)
        if isinstance(item, _Scalar):
            return ("scalar", item.kind, item.raw)
        if not isinstance(item, tuple):
            return "other"
        known = self.shapes.get(id(item))
        if known is not None:
            return known
        self._keep(item)
        digest = hashlib.sha256(repr([self._shape(inner) for inner in item]).encode("utf-8", "surrogatepass")).hexdigest()
        self.shapes[id(item)] = shaped = ("tuple", len(item), digest)
        return shaped

    def _docstring(self, consts: tuple[object, ...], facts: CodeFacts, flags: int) -> str | None:
        """The constant that is the code object's docstring (spec 7.6): a function's first constant (3.14: only with
        `CO_HAS_DOCSTRING`); for a module or class body that stores `__doc__`, its first string constant other than its own
        qualified name."""
        if facts.function:
            if self.release >= (3, 14) and not flags & _CO_HAS_DOCSTRING:
                return None
            return consts[0] if consts and isinstance(consts[0], str) else None
        if "__doc__" not in facts.names:
            return None
        # a class body's first constant is the value of its `__qualname__` (every release); a module's is its docstring
        for item in consts[0 if facts.name == "<module>" else 1:]:
            if isinstance(item, str):
                return item
        return None


def _qualify(top: CodeFacts) -> None:
    """Qualified names for releases before 3.11, which do not store them: nested as CPython names them. Walked with a stack in
    the order of the constants, each code object once (a code object referred to from two parents takes the first's name)."""
    stack: list[tuple[CodeFacts, str | None, bool]] = [(top, None, False)]
    seen: set[int] = set()
    while stack:
        code, parent, parent_function = stack.pop()
        if id(code) in seen:
            continue
        seen.add(id(code))
        if not code.qualname:
            if parent is None:
                code.qualname = code.name
            elif parent_function:
                code.qualname = f"{parent}.<locals>.{code.name}"
            else:
                code.qualname = f"{parent}.{code.name}" if parent != "<module>" else code.name
        stack.extend((child, code.qualname, code.function) for child in reversed(code.children))


def release_of(magic: int) -> tuple[int, int] | None:
    return MAGIC_RELEASES.get(magic)


# Verification r7 AA6 (FX6): how far a file that is no `.pyc` but starts with a known magic number is searched for a NUL byte.
# CPython 3.8 to 3.15 run such a file only when byte 16 is a code object followed by an argument count of four NUL bytes, so a
# runnable file always holds one there; text never does (an honest file whose first line is `a`, `U`, `o` or `B` with CR CR LF
# line ends starts with the magic of 3.7 to 3.10)
MAGIC_NUL_REACH = 8192


def compiled_by_magic(data: bytes) -> bool:
    """Verification r6 OQ-V6-2 (the orchestrator's decision, pending owner confirmation) with the security review of the patch
    round and verification r7 AA6 (FX6): whether a file that is no `.pyc` is compiled Python all the same, whatever its flags
    word (`python3 file` runs a file by its magic number, whatever its name; a flags word with bits beyond 0b11 is a fact of
    the evidence, never a reason to skip it). At least 16 bytes and `\\r\\n` after the magic, and either a magic number of a
    release this scanner judges and a NUL byte in the first `MAGIC_NUL_REACH` bytes (text holds none), or an unknown magic
    (no CPython 2 or 3.0 to 3.6 one) followed by what CPython runs: a code object at byte 16 (`c`, with or without the
    reference flag) and an argument count of four NUL bytes. The second is judged as a cache of an unknown release, which
    `read_cache` refuses (`bytecode_version`) when shipped."""
    header = read_header(data)
    if header is None or old_magic(header.magic):
        return False
    if release_of(header.magic) is not None:
        return b"\0" in data[:MAGIC_NUL_REACH]
    return len(data) > 20 and data[16] & 0x7F == 0x63 and data[17:21] == b"\0\0\0\0"


def old_magic(magic: int) -> bool:
    """A magic of CPython 2 or 3.0 to 3.6: no PEP 552 header, judged by SW-SKL-010 only (spec 7.4.2)."""
    return any(magic in span for span in _OLD_MAGIC)


def read_header(data: bytes) -> Header | None:
    """The PEP 552 header, or None when the file is shorter than 16 bytes or its magic does not end in `\\r\\n` (no CPython
    bytecode at all)."""
    if len(data) < HEADER_SIZE or data[2:4] != b"\r\n":
        return None
    magic = int.from_bytes(data[:2], "little")
    flags = int.from_bytes(data[4:8], "little")
    if flags & 0x1:
        return Header(magic, release_of(magic), flags, None, None, bytes(data[8:16]))
    return Header(magic, release_of(magic), flags, int.from_bytes(data[8:12], "little"), int.from_bytes(data[12:16], "little"),
                  None)


def read_body(data: bytes, release: tuple[int, int], *, tick: Tick | None = None) -> Body:
    """The code objects of the body of a cache of `release` (one of `BODY_RELEASES`). A malformed or out-of-bounds stream, a
    bound of spec 12, or a nesting the interpreter's own stack cannot follow (`RecursionError`, `MemoryError`) ends the walk
    with `error` set and no code objects: the caller keeps the header's reason (spec 7.4.3). `tick` is the scan's deadline
    meter: whatever it raises leaves this function unchanged."""
    if release not in BODY_RELEASES:
        return Body(error=f"body not read for CPython {release[0]}.{release[1]}")
    walker = _Walker(data[HEADER_SIZE:], release, tick)
    try:
        top = walker.read()
    except (_Stop, struct.error, IndexError) as exc:
        return Body(error=str(exc) or "the stream ends early")
    except RecursionError:
        return Body(error="nested deeper than this Python's stack allows")
    except MemoryError:
        return Body(error="more than this Python's memory allows")
    if not isinstance(top, CodeFacts):
        return Body(error="the body holds no code object")
    _qualify(top)
    return Body(tuple(walker.codes), len(data) - HEADER_SIZE - walker.pos)


def tag_release(path: str) -> tuple[int, int] | None:
    """The release a `__pycache__` file name's `cpython-3XY` tag names, None for a name without one."""
    match = _TAG.search(path)
    return None if match is None else (3, int(match.group(1)))


def optimisation(path: str) -> int:
    match = _OPT.search(path)
    return 0 if match is None else int(match.group(1))


def hash_state(header: Header, source: bytes) -> str:
    """`matches`, `differs` or `cannot_check` (spec 7.5) for a cache whose flags word has bit 0 set."""
    if header.release is None or header.release < (3, 11) or header.source_hash is None or not hashes_checkable():
        return "cannot_check"
    return "matches" if _source_hash(header.magic, source) == header.source_hash else "differs"


# --- the names test (spec 7.6) --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Vocabulary:
    """What a source vouches for: its NAME tokens outside comments, the values of its string tokens that are not docstrings,
    its docstrings by the qualified name of the definition that carries them (a name defined twice, such as a property's getter
    and setter, holds both), the string constants CPython folds from its
    constants, and the annotation texts CPython stores under `from __future__ import annotations`."""
    names: frozenset[str]
    strings: frozenset[str]
    data: frozenset[bytes]
    docstrings: dict[str, frozenset[str]]


_PREFIX = re.compile(r"^([A-Za-z]*)(['\"])")


@dataclass
class _Words:
    names: set[str] = field(default_factory=set)
    strings: set[str] = field(default_factory=set)
    data: set[bytes] = field(default_factory=set)


_FIELD = "\ue000"  # stands for a replacement field while an f-string's literal text is read


def _segments(text: str, words: _Words, depth: int) -> list[object] | None:
    """One string token as segments: literal values (str or bytes) and `None` for each replacement field of an f-string. The
    names and strings of each field's expression, and the literal text of its format specification, go into `words`. None
    when the token is not a literal, or is one that is not handed to the parser (`_parse_guard`): it then vouches for nothing.
    An f-string is read as the plain string whose text has each field replaced by one private-use character (`{{` and `}}` as
    single braces), then split there."""
    match = _PREFIX.match(text)
    if match is None:
        return None
    prefix = match.group(1)
    if "f" not in prefix.lower():
        if marks_line(text) is not None:
            return None
        try:
            value = ast.literal_eval(text)
        except (SyntaxError, ValueError, MemoryError, RecursionError):
            return None
        return [value] if isinstance(value, (str, bytes)) else None
    plain = prefix.replace("f", "").replace("F", "")
    body = text[len(prefix):]
    quote = body[:3] if body[:3] in ('\"\"\"', "'''") else body[:1]
    inner = body[len(quote):len(body) - len(quote)]
    rebuilt: list[str] = []
    for kind, part in _fstring_parts(inner):
        if kind == "literal":
            rebuilt.append(part)
            continue
        expression, _, spec = _split_field(part)
        stripped = expression.rstrip()
        if stripped.endswith("=") and not stripped.endswith(("==", "!=", "<=", ">=")):
            rebuilt.append(expression)  # `{name=}`: CPython keeps the text up to `=` as a literal before the value
        rebuilt.append(_FIELD)
        _collect(stripped.rstrip("="), words, depth + 1)
        if spec:
            words.strings.add(spec)
            for spec_kind, spec_part in _fstring_parts(spec):
                if spec_kind == "literal":
                    words.strings.add(spec_part)
                else:
                    _collect(_split_field(spec_part)[0], words, depth + 1)
    literal = plain + quote + "".join(rebuilt) + quote
    if marks_line(literal) is not None:  # the text kept of `{name=}` may close the quotes and leave a name behind them
        return None
    try:
        value = ast.literal_eval(literal)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None
    if not isinstance(value, str):
        return None
    out: list[object] = []
    for index, piece in enumerate(value.split(_FIELD)):
        if index:
            out.append(None)
        if piece:
            out.append(piece)
    return out


def _fstring_parts(inner: str) -> list[tuple[str, str]]:
    """The body of an f-string as `("literal", text)` runs (`{{` and `}}` read as single braces) and `("field", text)`
    replacement fields, read at bracket depth 0."""
    parts: list[tuple[str, str]] = []
    run: list[str] = []
    index = 0
    while index < len(inner):
        if inner.startswith("{{", index) or inner.startswith("}}", index):
            run.append(inner[index])
            index += 2
            continue
        if inner[index] == "{":
            if run:
                parts.append(("literal", "".join(run)))
                run = []
            depth, end = 1, index + 1
            while end < len(inner) and depth:
                if inner[end] == "{":
                    depth += 1
                elif inner[end] == "}":
                    depth -= 1
                end += 1
            parts.append(("field", inner[index + 1:end - 1]))
            index = end
            continue
        run.append(inner[index])
        index += 1
    if run:
        parts.append(("literal", "".join(run)))
    return parts


def _split_field(field_text: str) -> tuple[str, str, str]:
    """A replacement field's expression, conversion and format specification: split at the first `!` or `:` outside brackets
    and strings (a `!=` is no conversion)."""
    depth = 0
    quote = ""
    for index, char in enumerate(field_text):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in "'\"":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and char == ":":
            return field_text[:index], "", field_text[index + 1:]
        elif depth == 0 and char == "!" and field_text[index + 1:index + 2] != "=":
            rest = field_text[index + 1:]
            conversion, _, spec = rest.partition(":")
            return field_text[:index], conversion, spec
    return field_text, "", ""


TOKEN_TICK = 512  # tokens read between two ticks of the deadline meter; each tick weighs `TOKEN_TICK * TICK_WEIGHT`


def _tokens(source: str, tick: Tick | None = None) -> list[tokenize.TokenInfo] | None:
    """The tokens of `source`, or None when it does not tokenize. With `tick` (the scan's deadline meter) the meter is ticked
    every `TOKEN_TICK` tokens, so the time limit is honoured inside one source however long it is (verification r2, V26: CPython
    3.12.0 to 3.12.3 take time quadratic in a line's length to tokenize it, gh-119118); whatever `tick` raises propagates."""
    try:
        if tick is None:
            return list(tokenize.generate_tokens(io.StringIO(source).readline))
        tokens: list[tokenize.TokenInfo] = []
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            tokens.append(token)
            if len(tokens) % TOKEN_TICK == 0:
                tick(TOKEN_TICK * TICK_WEIGHT)
        return tokens
    except (tokenize.TokenError, SyntaxError, IndentationError, ValueError, RecursionError, MemoryError):
        return None


_FSTRING_START = getattr(tokenize, "FSTRING_START", -1)
_FSTRING_END = getattr(tokenize, "FSTRING_END", -2)
_TSTRING_START = getattr(tokenize, "TSTRING_START", -3)
_TSTRING_END = getattr(tokenize, "TSTRING_END", -4)
_LAYOUT = frozenset({tokenize.NL, tokenize.COMMENT, tokenize.ENCODING})


@dataclass(frozen=True)
class _Token:
    type: int
    string: str
    start: tuple[int, int]
    end: tuple[int, int]


def _merged(tokens: list[tokenize.TokenInfo], lines: list[str]) -> list[_Token | tokenize.TokenInfo]:
    """The tokens with each 3.12 f-string (FSTRING_START to its FSTRING_END) merged back into one STRING token, as releases
    before 3.12 give it, so every release reads the same tokens (R-SAME)."""
    starts, ends = (_FSTRING_START, _TSTRING_START), (_FSTRING_END, _TSTRING_END)
    if not any(token.type in starts for token in tokens):
        return tokens  # before 3.12, and any source without an f-string: nothing to merge (verification r2, V26: speed)
    merged: list[_Token | tokenize.TokenInfo] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.type in starts:
            depth, end = 0, index
            while end < len(tokens):
                if tokens[end].type in starts:
                    depth += 1
                elif tokens[end].type in ends:
                    depth -= 1
                    if depth == 0:
                        break
                end += 1
            last = tokens[min(end, len(tokens) - 1)]
            merged.append(_Token(tokenize.STRING, _span(lines, token.start, last.end), token.start, last.end))
            index = end + 1
            continue
        merged.append(token)
        index += 1
    return merged


def _span(lines: list[str], start: tuple[int, int], end: tuple[int, int]) -> str:
    if start[0] == end[0]:
        return lines[start[0] - 1][start[1]:end[1]]
    parts = [lines[start[0] - 1][start[1]:]]
    parts.extend(lines[start[0]:end[0] - 1])
    parts.append(lines[end[0] - 1][:end[1]])
    return "".join(parts)


def _joined(groups: list[list[object]]) -> list[object]:
    """Adjacent string tokens as CPython joins them: literal runs at the seams merge, fields stay apart."""
    out: list[object] = []
    for segments in groups:
        for segment in segments:
            if (segment is not None and out and out[-1] is not None and type(out[-1]) is type(segment)):
                out[-1] = out[-1] + segment  # type: ignore[operator]
            else:
                out.append(segment)
    return out


def _add(words: _Words, values: list[object]) -> None:
    for value in values:
        if isinstance(value, str):
            words.strings.add(value)
            if "%" in value:  # 3.11 and later compile `"a %s b" % (x,)` into the pieces between the conversions
                words.strings.update(piece.replace("%%", "%") for piece in _PERCENT.split(value))
        elif isinstance(value, bytes):
            words.data.add(value)


class _TooDeep(Exception):
    """Verification r5 Y23: f-strings nested deeper than `MAX_DEPTH`; the source then vouches for nothing (`vocabulary`)."""


def _collect(expression: str, words: _Words, depth: int) -> None:
    """The names and strings of an f-string field's expression, tokenized on its own. Followed as deep as `MAX_DEPTH`
    (verification r5 Y23: since 3.12, PEP 701, f-strings nest without the four quote kinds' bound); past it `_TooDeep`."""
    if depth > MAX_DEPTH:
        raise _TooDeep
    tokens = _tokens(expression.strip() + "\n")
    if tokens is None:
        return
    lines = io.StringIO(expression.strip() + "\n").readlines()
    group: list[list[object]] = []
    for token in _merged(tokens, lines):
        if token.type == tokenize.STRING:
            segments = _segments(token.string, words, depth)
            if segments is not None:
                group.append(segments)
            continue
        if group:
            _add(words, _joined(group))
            for segments in group:
                _add(words, segments)
            group = []
        if token.type == tokenize.NAME:
            words.names.add(token.string)
    if group:
        _add(words, _joined(group))


def vocabulary(source: str, *, folds: bool = True, tick: Tick | None = None) -> Vocabulary | None:
    """`_vocabulary`, or None when the source's f-strings nest deeper than `MAX_DEPTH` (verification r5 Y23): it then vouches
    for nothing, as a source that does not tokenize."""
    try:
        return _vocabulary(source, folds=folds, tick=tick)
    except (_TooDeep, RecursionError):
        return None


def _vocabulary(source: str, *, folds: bool = True, tick: Tick | None = None) -> Vocabulary | None:
    """The names test's view of `source` (spec 7.6), or None when the source does not tokenize: then it vouches for nothing.
    Read from tokens only, so every release gives the same answer for the same source (R-SAME); the folded constants and the
    annotation texts come from the syntax tree when it parses (`folds`; `names_test` asks for them only when a string of the
    bytecode is not among the tokens' strings, which gives the same answer without a walk of every tree node). `tick` is the
    scan's deadline meter, ticked as the tokens are read and walked."""
    tokens = _tokens(source, tick)
    if tokens is None:
        return None
    lines = io.StringIO(source).readlines()  # as `tokenize` numbers them: split at "\n" only
    merged = [token for token in _merged(tokens, lines) if token.type not in _LAYOUT]
    words = _Words()
    docstrings: dict[str, set[str]] = {}
    scopes: list[tuple[int, str, bool]] = []  # (body indent, qualified name, is a function)
    pending: tuple[str, bool] | None = None  # a definition whose body starts at the next INDENT
    doc_for: str | None = "<module>"  # the qualified name whose docstring the next statement may be
    at_statement = True
    previous = ""
    index = 0
    while index < len(merged):
        token = merged[index]
        if tick is not None and index % (8 * TOKEN_TICK) == 0:
            tick(8 * TOKEN_TICK * TICK_WEIGHT)
        if token.type == tokenize.INDENT:
            if pending is not None:
                scopes.append((token.end[1], pending[0], pending[1]))
                doc_for, pending = pending[0], None
            at_statement = True
            index += 1
            continue
        if token.type == tokenize.DEDENT:
            while scopes and scopes[-1][0] > token.start[1]:
                scopes.pop()
            at_statement, doc_for, pending = True, None, None
            index += 1
            continue
        if token.type == tokenize.NEWLINE:
            at_statement = True
            following = merged[index + 1].type if index + 1 < len(merged) else tokenize.ENDMARKER
            if following != tokenize.INDENT:
                pending = None
                doc_for = None
            index += 1
            continue
        if token.type == tokenize.STRING:
            end = index
            group: list[list[object]] = []
            while end < len(merged) and merged[end].type == tokenize.STRING:
                segments = _segments(merged[end].string, words, 0)
                if segments is not None:
                    group.append(segments)
                end += 1
            joined = _joined(group)
            closing = merged[end].type if end < len(merged) else tokenize.ENDMARKER
            if (at_statement and doc_for is not None and len(joined) == 1 and isinstance(joined[0], str)
                    and closing in (tokenize.NEWLINE, tokenize.ENDMARKER)):
                docstrings.setdefault(doc_for, set()).add(joined[0])
            else:
                _add(words, joined)
                for segments in group:
                    _add(words, segments)
            doc_for, at_statement, previous = None, False, ""
            index = end
            continue
        if token.type == tokenize.NAME:
            words.names.add(token.string)
            if previous in ("def", "class"):
                parent = scopes[-1] if scopes else None
                if parent is None:
                    qualified = token.string
                elif parent[2]:
                    qualified = f"{parent[1]}.<locals>.{token.string}"
                else:
                    qualified = f"{parent[1]}.{token.string}"
                pending = (qualified, previous == "def")
            previous = token.string
        else:
            previous = ""
        doc_for = None if token.type not in (tokenize.ENDMARKER,) else doc_for
        at_statement = False
        index += 1
    if folds:
        _add(words, _folded_and_annotations(source, tick))
    return Vocabulary(frozenset(words.names), frozenset(words.strings), frozenset(words.data),
                      {name: frozenset(texts) for name, texts in docstrings.items()})


def _folded_and_annotations(source: str, tick: Tick | None = None) -> list[object]:
    """String constants CPython folds from the source's constants (`"ab" "cd"` is one token; `"ab" + "cd"`, `"ab" * 2`), and
    the annotation texts stored under `from __future__ import annotations`. Read from the syntax tree when the scanner's
    Python parses the source; nothing otherwise, nor of a source that is not handed to the parser (`_parse_guard`): it vouches
    for less, never for more."""
    if marks_line(source) is not None:
        return []
    try:
        with warnings.catch_warnings():  # a source's `SyntaxWarning` (`1if x`, `"\d"`) is no message of the scanner (fold 4 fuzz)
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    found: list[object] = []
    future = any(isinstance(node, ast.ImportFrom) and node.module == "__future__" and
                 any(alias.name == "annotations" for alias in node.names) for node in tree.body)
    nodes = list(ast.walk(tree))  # breadth first: every node before its children
    parents: dict[int, ast.AST] = {}
    for count, node in enumerate(nodes):
        if tick is not None and count % (8 * TOKEN_TICK) == 0:
            tick(8 * TOKEN_TICK * TICK_WEIGHT)
        if isinstance(node, ast.BinOp):
            parents[id(node.left)] = node
            parents[id(node.right)] = node
        elif isinstance(node, ast.Subscript):
            parents[id(node.value)] = node  # 1.34.0 (spec 10): the subscript keeps the constant it cuts from
        if future:
            for annotation in _annotations(node):
                try:
                    found.append(ast.unparse(annotation))
                except (ValueError, RecursionError):
                    continue
    # Verification r3 W18: each operation folded once, children first (reversed breadth-first order), and only the largest
    # folded value of a chain kept, as CPython keeps only that constant: linear in the source, never one copy per step
    values: dict[int, object] = {}
    try:
        for count, node in enumerate(reversed(nodes)):
            if tick is not None and count % (8 * TOKEN_TICK) == 0:
                tick(8 * TOKEN_TICK * TICK_WEIGHT)
            if isinstance(node, ast.BinOp):
                values[id(node)] = _fold_step(node, values)
            elif isinstance(node, ast.Subscript):
                values[id(node)] = _fold_subscript(node, values, tick)
    except (RecursionError, MemoryError):  # as the other paths of the tree: a fold that cannot run widens nothing (item 19)
        return found
    for node in nodes:
        if isinstance(node, (ast.BinOp, ast.Subscript)):
            value = values.get(id(node))
            parent = parents.get(id(node))
            # Only a folded `+` or `*` above a `+` or `*` hides the value below it (CPython keeps only the largest constant of a
            # chain). A folded subscript never hides its base: 3.8 to 3.13 keep the base of a slice as a constant and slice it at
            # run time, so the base's own folded value stays in the vocabulary (r1:F1); the vocabulary may only widen.
            hidden = isinstance(parent, ast.BinOp) and values.get(id(parent)) is not None
            if isinstance(value, (str, bytes, _Sum)) and not hidden:
                if isinstance(value, _Sum):  # the one constant CPython keeps, joined once (verification r5 Y20)
                    if tick is not None:
                        tick(value.length)
                    value = value.kind().join(value.parts)
                elif tick is not None and isinstance(node, ast.Subscript):
                    tick(len(value))  # a cut of a long constant is as long as the cut
                found.append(value)
    return found


def _annotations(node: ast.AST) -> Iterator[ast.AST]:
    if isinstance(node, ast.AnnAssign):
        yield node.annotation
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if node.returns is not None:
            yield node.returns
        arguments = node.args
        for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs, arguments.vararg, arguments.kwarg):
            if argument is not None and argument.annotation is not None:
                yield argument.annotation


@dataclass
class _Sum:
    """Verification r5 Y20: a sum of string constants being folded, as its parts (joined once, at the end) and its length."""
    parts: collections.deque
    kind: type
    length: int


def _fold_step(node: ast.BinOp, values: dict[int, object]) -> object:
    """CPython's folding of `+` and `*` over string constants, else None, with the operands' folded values already in `values`
    (a constant is its own value). A sum folds whatever its length (verification r5 Y20: CPython bounds `*` at 4,096
    characters, never `+`); it is kept as a `_Sum` whose parts are moved, the smaller into the larger, so a chain of any shape
    costs time near linear in its text. A product of at most 4,096 characters folds, as in CPython."""
    def value(operand: ast.AST) -> object:
        return operand.value if isinstance(operand, ast.Constant) else values.get(id(operand))

    left, right = value(node.left), value(node.right)
    text = (str, bytes)
    if isinstance(node.op, ast.Add):
        left_sum = left if isinstance(left, _Sum) else _Sum(collections.deque([left]), type(left), len(left)) \
            if isinstance(left, text) else None
        right_sum = right if isinstance(right, _Sum) else _Sum(collections.deque([right]), type(right), len(right)) \
            if isinstance(right, text) else None
        if left_sum is None or right_sum is None or left_sum.kind is not right_sum.kind:
            return None
        if len(left_sum.parts) >= len(right_sum.parts):
            left_sum.parts.extend(right_sum.parts)
            left_sum.length += right_sum.length
            return left_sum
        right_sum.parts.extendleft(reversed(left_sum.parts))
        right_sum.length += left_sum.length
        return right_sum
    if isinstance(node.op, ast.Mult):
        left = _joined_sum(left)
        right = _joined_sum(right)
        if isinstance(left, text) and type(right) is int and 0 <= right and len(left) * right <= 4096:
            return left * right
        if isinstance(right, text) and type(left) is int and 0 <= left and len(right) * left <= 4096:
            return right * left
    return None


def _joined_sum(value: object) -> object:
    """A `_Sum` as the one constant CPython keeps; any other value as it is. A sum of more than 4,096 characters stays a `_Sum`
    here (a product of it never folds)."""
    if isinstance(value, _Sum):
        return value.kind().join(value.parts) if value.length <= 4096 else value
    return value


_NOT_AN_INTEGER = object()


SIGNS_MAX = 64  # the unary signs `_integer` reads through; past them an index is not folded (no widening, never a recursion)


def _integer(node: ast.AST | None) -> object:
    """The `int` an index spells as CPython folds it: an `int` or `bool` constant (3.8 to 3.15 fold `"ab"[True]` to `"b"`), or a
    nesting of unary minus and plus on one (`-1`, `--1`, `-+1`); anything else, or more than `SIGNS_MAX` signs, is
    `_NOT_AN_INTEGER`. A loop, not a recursion: a source of thousands of signs must not exhaust the stack (item 19)."""
    negative = False
    for _ in range(SIGNS_MAX + 1):
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            negative ^= isinstance(node.op, ast.USub)
            node = node.operand
            continue
        if isinstance(node, ast.Constant) and type(node.value) in (int, bool):
            return -int(node.value) if negative else int(node.value)
        return _NOT_AN_INTEGER
    return _NOT_AN_INTEGER


def _bound(node: ast.AST | None) -> object:
    """A slice bound as CPython 3.14 and 3.15 fold it: absent or a `None` constant is `None`; an `int` or `bool` constant is its
    integer. A unary minus or plus is no constant when 3.14's compiler builds the slice (`"ab"[-1:]`, `"ab"[+1:]` and
    `"ab"[::-1]` stay unfolded), so it, like anything else, is `_NOT_AN_INTEGER`."""
    if node is None or (isinstance(node, ast.Constant) and node.value is None):
        return None
    if isinstance(node, ast.Constant) and type(node.value) in (int, bool):
        return int(node.value)
    return _NOT_AN_INTEGER


def _fold_subscript(node: ast.Subscript, values: dict[int, object], tick: Tick | None = None) -> object:
    """CPython's folding of a subscript of a string constant, else None: the value is a `str` or `bytes` constant, or a folded `+`
    or `*` (never another subscript: chains are not modelled, spec 10), and the index an integer (3.8 to 3.15) or a slice of
    constant bounds with a step that is not 0 (3.14 and 3.15). Python's own semantics: an out-of-range index does not fold, and
    indexing `bytes` gives an `int`, which is no constant of the vocabulary.

    Both kinds fold whatever the scanner's Python (spec D68): the vocabulary only says what the source vouches for, so a fold
    one release does not make can only widen it, and every Python gives one answer (R-SAME). A folded sum used as the base is
    joined here once, its length charged to the time budget (S-E), and kept joined for the vocabulary."""
    if not isinstance(node.ctx, ast.Load):
        return None
    base = node.value
    if isinstance(base, ast.Constant):
        held = base.value
    elif isinstance(base, ast.BinOp):
        held = values.get(id(base))
        if isinstance(held, _Sum):
            if tick is not None:
                tick(held.length)
            held = held.kind().join(held.parts)
            values[id(base)] = held
    else:
        return None
    if not isinstance(held, (str, bytes)):
        return None
    index = node.slice
    if isinstance(index, ast.Slice):
        lower, upper, step = _bound(index.lower), _bound(index.upper), _bound(index.step)
        if _NOT_AN_INTEGER in (lower, upper, step) or step == 0:
            return None
        return held[lower:upper:step]
    position = _integer(index)
    if position is _NOT_AN_INTEGER or not isinstance(held, str) or not -len(held) <= position < len(held):
        return None
    return held[position]


@dataclass(frozen=True)
class Divergence:
    """The names test's answer (spec 7.6): names and strings of the bytecode the source does not vouch for."""
    names: tuple[str, ...]
    strings: tuple[str, ...]

    @property
    def found(self) -> bool:
        return bool(self.names or self.strings)


_GENERIC = re.compile(r"<generic parameters of ([^<>]+)>")


def _name_present(name: str, words: frozenset[str], compiler: frozenset[str], depth: int = 0) -> bool:
    if name in words or name in compiler:
        return True
    generic = _GENERIC.fullmatch(name)
    if generic is not None:  # 3.12 and later: the scope of a generic definition's type parameters
        return generic.group(1) in words
    if name.startswith("_") and "__" in name[1:]:  # a mangled private name: `_Class__attr`, the class's leading `_` dropped
        owner, _, attribute = name[1:].partition("__")
        if f"__{attribute}" in words and owner in _owners(words):
            return True
    if "." in name and depth == 0:  # a dotted import or a qualified name: every part present, `<locals>` allowed
        return all(part == "<locals>" or _name_present(part, words, compiler, 1) for part in _dotted(name))
    return False


def _dotted(name: str) -> list[str]:
    """The parts of a qualified name, a `<generic parameters of X.y>` part kept whole."""
    parts: list[str] = []
    depth = 0
    run: list[str] = []
    for char in name:
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
        if char == "." and depth == 0:
            parts.append("".join(run))
            run = []
        else:
            run.append(char)
    parts.append("".join(run))
    return parts


_PERCENT = re.compile(r"%[-+ #0]*[0-9]*(?:\.[0-9]*)?[sra]")


def clean_doc(text: str) -> str:
    """CPython 3.13's docstring cleaning at compile time (`_PyCompile_CleanDoc`): tabs expanded, the first line's leading spaces
    removed, and the common indentation of the following non-blank lines removed from each of them."""
    expanded = text.expandtabs()
    lines = expanded.split("\n")
    margins = [len(line) - len(line.lstrip(" ")) for line in lines[1:] if line.strip(" ")]
    margin = min(margins) if margins else 0
    out = [lines[0].lstrip(" ")]
    for line in lines[1:]:
        cut = 0
        while cut < margin and cut < len(line) and line[cut] == " ":
            cut += 1
        out.append(line[cut:])
    return "\n".join(out)


_UNSET = object()


@dataclass
class SourceFacts:
    """Verification r5 Y21: what one source vouches for, worked out once a package however many caches stand for it (the
    decoded text, the tokens' vocabulary, the vocabulary with folded constants, whether this Python parses it, and the body of
    the engine's own compilation by optimisation level). `read_cache` fills it as it needs each part. `refused`: why the source is
    not decoded or its text not handed to the parser (`_parse_guard`), None when it is."""
    text: str | None
    words: object = _UNSET
    folded: object = _UNSET
    readable: bool | None = None
    own: dict[int, object] = field(default_factory=dict)
    refused: str | None = None


def names_test(body: Body, source: str, release: tuple[int, int], *, tick: Tick | None = None,
               facts: SourceFacts | None = None) -> Divergence:
    """Spec 7.6. Every code object of `body` against `source`. A source that does not tokenize vouches for nothing: every name
    and every long string diverges. The strings CPython folds and the annotation texts (`vocabulary(folds=True)`) are looked
    up only when a string is not among the tokens' strings: the answer is the same as with them from the start, and a source
    with no such string costs no walk of its syntax tree (verification r2, V26). `tick` is the scan's deadline meter. `facts`
    (verification r5 Y21) keeps both vocabularies for the next cache of the same source."""
    if facts is not None and facts.words is not _UNSET:
        words = facts.words
    else:
        words = vocabulary(source, folds=False, tick=tick)
        if facts is not None:
            facts.words = words
    found = _divergence(body, words, release, tick)  # type: ignore[arg-type]
    if words is not None and (found.strings):
        if facts is not None and facts.folded is not _UNSET:
            wider = facts.folded
        else:
            extra = _Words()
            _add(extra, _folded_and_annotations(source, tick))
            wider = words
            if extra.strings or extra.data:
                wider = Vocabulary(words.names, words.strings | extra.strings, words.data | extra.data,  # type: ignore[union-attr]
                                   words.docstrings)  # type: ignore[union-attr]
            if facts is not None:
                facts.folded = wider
        if wider is not words:
            found = _divergence(body, wider, release, tick)  # type: ignore[arg-type]
    return found


def _divergence(body: Body, words: Vocabulary | None, release: tuple[int, int], tick: Tick | None) -> Divergence:
    """The names and strings of `body` that `words` does not vouch for, each once, in the order met. Linear in the body
    (verification r3 W18, P91): the found items are kept in dictionaries, not searched in lists, and the meter is ticked every
    `TOKEN_TICK` items inside a code object, so a cache of 200,000 strings ends at the deadline."""
    compiler = COMPILER_NAMES.get(release, _COMPILER_NAMES_ALL)
    names: dict[str, None] = {}
    strings: dict[str, None] = {}
    seen = 0

    def counted() -> None:
        nonlocal seen
        seen += 1
        if tick is not None and seen % TOKEN_TICK == 0:
            tick(TOKEN_TICK * TICK_WEIGHT)

    for code in body.codes:
        if tick is not None:
            tick(TICK_WEIGHT)
        for name in (code.name, code.qualname, *code.names):
            counted()
            if not name or name in names:
                continue
            if words is None or not _name_present(name, words.names, compiler):
                names[name] = None
        for text in code.strings:
            counted()
            if len(text) < MIN_STRING or text in strings:
                continue
            if words is not None:
                if text in words.strings or _name_present(text, words.names, compiler):
                    continue  # a keyword name, an import's `from` list, a qualified name: names used as constants
                if text == code.docstring and code.qualname in words.docstrings:
                    written = words.docstrings[code.qualname]
                    if text in (_cleaned(written) if release >= (3, 13) else written):
                        continue
            strings[text] = None
        for chunk in code.data:
            counted()
            shown = repr(chunk)
            if len(chunk) < MIN_STRING or (words is not None and chunk in words.data):
                continue
            strings.setdefault(shown, None)
    return Divergence(tuple(names), tuple(strings))


@functools.lru_cache(maxsize=256)
def _cleaned(written: frozenset[str]) -> frozenset[str]:
    return frozenset(map(clean_doc, written))


@functools.lru_cache(maxsize=8)
def _owners(words: frozenset[str]) -> frozenset[str]:
    """The words with their leading underscores removed: the class names a mangled private name may carry."""
    return frozenset(word.lstrip("_") for word in words)


# --- the exact comparison (spec 7.7, evidence only) ------------------------------------------------------------------------

RUNNING = (sys.version_info[0], sys.version_info[1])
# The exact comparison is evidence only (spec 7.7): it compiles the source once more, so it runs for sources up to 1 MiB; a
# larger source is still read whole by the names test, which alone decides (verification r2, V26: speed).
EXACT_SOURCE_MAX = 1_048_576


def exact_comparison(body: Body, source: str, release: tuple[int, int], optimize: int, *,
                     tick: Tick | None = None, facts: SourceFacts | None = None) -> str | None:
    """When `release` is the running interpreter's: "equal" or "differs" after compiling `source` and walking the engine's own
    `marshal.dumps` of it with the same walker; None when the releases differ or the source does not compile. Never a verdict
    input (R-SAME). `facts` (verification r5 Y21) keeps the walked compilation for the next cache of the same source."""
    if release != RUNNING or body.error is not None:
        return None
    mine = facts.own.get(optimize) if facts is not None else None
    if mine is None:
        mine = _own_body(source, release, optimize, tick)
        if facts is not None:
            facts.own[optimize] = mine
    if not isinstance(mine, Body):
        return None
    if mine.error is not None or len(mine.codes) != len(body.codes):
        return "differs"
    for theirs, ours in zip(body.codes, mine.codes, strict=True):
        if (theirs.code != ours.code or theirs.names != ours.names or theirs.consts_shape != ours.consts_shape
                or theirs.qualname != ours.qualname):
            return "differs"
    return "equal"


def _own_body(source: str, release: tuple[int, int], optimize: int, tick: Tick | None) -> Body | str:
    """The engine's own compilation of `source`, walked; "no" when it does not compile or is not handed to the compiler
    (`_parse_guard`): there is then no comparison, never an equal one."""
    if marks_line(source) is not None:
        return "no"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compiled = compile(source, "<source>", "exec", dont_inherit=True, optimize=optimize)
        own = marshal.dumps(compiled)
    except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
        return "no"
    return read_body(bytes(HEADER_SIZE) + own, release, tick=tick)


def short(items: Iterable[str]) -> str:
    """At most `EVIDENCE_ITEMS` items, comma-separated, with "and N more" (spec 12)."""
    listed = list(items)
    shown = ", ".join(listed[:EVIDENCE_ITEMS])
    return shown + (f" and {len(listed) - EVIDENCE_ITEMS} more" if len(listed) > EVIDENCE_ITEMS else "")


# --- candidates and one reading per candidate (spec 7.2, 7.3) -------------------------------------------------------------

_CACHE_NAME = re.compile(r"^(?P<dir>(?:.*/)?)__pycache__/(?P<module>[^/]+?)\.(?P<tag>[^./]+)(?:\.opt-[12])?\.pyc$",
                         re.IGNORECASE)


def folded_paths(paths: Iterable[str]) -> dict[str, str]:
    """Each path in lower case to the path (the first in sorted order when two differ only in case): how a case-insensitive
    file system finds a source (verification r5 Y15)."""
    folded: dict[str, str] = {}
    for path in sorted(paths):
        folded.setdefault(path.lower(), path)
    return folded


def candidate(path: str, paths: frozenset[str], on_disk: bool,
              folded: dict[str, str] | None = None) -> tuple[str, str | None] | None:
    """Spec 7.2, the name first: `("cache", source path)` for `<dir>/__pycache__/<module>.cpython-3XY[.opt-N].pyc` whose
    `<dir>/<module>.py` is in `paths`; `("sourceless", None)` for a `.pyc` outside `__pycache__` with no same-name `.py`
    beside it, and for a shipped `__pycache__` CPython cache whose source is missing; None for every other `.pyc` (a PyPy
    tag, a legacy `.pyc` beside its source, an on-disk cache whose source is missing: SW-SKL-010 only, `never_a_form`, unless
    the package's text runs it by path or removes its source: `by_path`, owner decision D54).
    Verification r5 Y15: the cache's name is matched in any letter case and its source found through `folded`
    (`folded_paths(paths)`, built here when not given), as a case-insensitive file system opens them; the legacy test (a
    same-name `.py` beside) stays exact, so a name in another case than its source is still sourceless (toward reporting)."""
    lowered = path.lower()
    if not lowered.endswith(".pyc"):
        return None
    cached = _CACHE_NAME.match(path)
    if cached is not None:
        if not cached.group("tag").lower().startswith("cpython-3"):
            return None
        source = f"{cached.group('dir')}{cached.group('module')}.py"
        if source not in paths:
            source = (folded if folded is not None else folded_paths(paths)).get(source.lower(), "")
        if source:
            return "cache", source
        return None if on_disk else ("sourceless", None)
    if "/__pycache__/" in f"/{lowered}":
        return None
    return None if path[:-4] + ".py" in paths else ("sourceless", None)


def by_path_source(path: str, paths: frozenset[str], folded: dict[str, str] | None = None) -> str | None:
    """Owner decision D54: the source a `.pyc` that `candidate` leaves to SW-SKL-010 stands for: `<dir>/x.py` for a legacy
    `<dir>/x.pyc` and for `<dir>/__pycache__/x.<anything>.pyc` (a non-CPython tag, no tag, an orphan cache), found as
    `candidate` finds a source; None when the package holds none."""
    source = by_path_name(path)
    if source in paths:
        return source
    return (folded if folded is not None else folded_paths(paths)).get(source.lower())


# --- what the package's text says about `.pyc` files (owner decisions D48 and D54) --------------------------------------------
# One closed table, read one line at a time, each search linear in the line (D52: a form outside it is a README residual,
# never a reason to widen). D48's keep (a cache `not_loadable` would drop is kept, `keeps_stale`) applies only when a line holds:
# - an explicit time setter: `touch` with `-d`, `-t`, `-r` (alone or in a cluster of short options), `--date` or `--reference`;
#   the word `utime` anywhere in code that no letter or hyphen runs into, with an `l` or `f` before it and anything after it
#   (`os.utime`, `getattr(os, "utime")`, a `ctypes` call to `utime`, `utimes`, `futimes`, `futimens`, `lutimes`,
#   `utimensat`, `fs.utimesSync`, `os_utime`, Perl's `utime`; not `runtime`, and not a part of a hyphenated name such as a
#   skill called `os-utime-helper`, which is a name, not a call); `git restore-mtime` (or `git-restore-mtime`); `faketime`,
#   `libfaketime` and an `LD_PRELOAD` of it (the coordinator's ruling on the security review of fold 6: rare in honest skills,
#   and each has one purpose);
#   `Set-ItemProperty` with `LastWriteTime` on the same line; `[IO.File]::SetLastWriteTime`; an assignment to `.LastWriteTime`
#   (`(Get-Item f).LastWriteTime = ...`); `SetFileTime`;
# - or a `.pyc` named in a command (`runs_pyc`): a `.pyc` file's name with no glob character in it, anywhere; a word ending
#   `.pyc` or a `__pycache__` path part in the same command as a word that runs or loads Python, written in lower case
#   (`python`, `pypy`, `py`, `runpy`, `importlib`, `imp.`, `marshal`, `exec(`; verification r6 Z12: a command ends at `|`, `&`
#   or the closing backtick of a Markdown code span); `SourcelessFileLoader` or `pycache_prefix` alone.
# Extraction and copies that keep times (`tar -x`, `unzip`, `cp -p`, `rsync -t`) are not in it (plan P-row on D48): after
# extraction a planted cache whose recorded time matches its source is no longer stale, so reason B judges it; before
# extraction the archive's files are shipped, and the shipped keep applies.
# the ignore files whose lines are no command (D48 and D54 read every other text file of the package)
IGNORE_FILES = (".gitignore", ".dockerignore", ".npmignore", ".hgignore", ".gcloudignore", ".prettierignore", ".eslintignore",
                "manifest.in", ".gitattributes")
_WORD_START = r"(?<![\w.])(?<![\w.]-)"
_TIME_SETTERS = re.compile(r"(?<![a-z-])[lf]?utime|\bgit(?:\s+|-)restore-mtime\b|(?<![a-z])(?:lib)?faketime"
                           r"|\bSetLastWriteTime(?:Utc)?\b|\.LastWriteTime(?:Utc)?\s*=(?!=)|\bSetFileTime\b", re.IGNORECASE)
# (a command word, what must follow it, what ends its reach): `touch` with a time option before the next `|`, `;` or `&` of
# the line; `Set-ItemProperty` with `LastWriteTime` anywhere after it on the line (no length bound: verification r5 Y26)
_SETTER_WINDOWS = (
    (re.compile(_WORD_START + r"touch(?:\.exe)?(?=[\s\"'])", re.IGNORECASE),  # verification r6 Z15: also `["touch", "-d", ...]`
     re.compile(r"[\s\"'](?:--date\b|--reference\b|-[A-Za-z]*[dtr])"), re.compile(r"[|;&]")),
    (re.compile(r"\bSet-ItemProperty\b", re.IGNORECASE), re.compile(r"\bLastWriteTime(?:Utc)?\b", re.IGNORECASE), None),
)


def _followed(line: str, word: re.Pattern, follow: re.Pattern, stop: re.Pattern | None) -> bool:
    """Whether a `follow` starts after some `word` (at its last character or later: an option's leading space) and before the
    first `stop` after that word. The first `follow` and the first `stop` after a position are found once and kept while they
    lie ahead of the next word, so each searches the line about once however many words it holds: linear in the line, with no
    bound on the distance (verification r5 Y26)."""
    end = len(line)
    follow_at = stop_at = -1  # -1: not searched yet; `end`: none left
    for match in word.finditer(line):
        here = match.end()
        if follow_at < here - 1:
            found = follow.search(line, here - 1)
            follow_at = end if found is None else found.start()
        if follow_at == end:
            return False
        if stop is None:
            return True
        if stop_at < here:
            cut = stop.search(line, here)
            stop_at = end if cut is None else cut.start()
        if follow_at < stop_at:
            return True
    return False


# verification r6 Z12 with the security review of the patch round: a `__pycache__` path part or a word ending `.pyc`, in the
# same command as a word that runs or loads Python; a command ends at `|`, `&` or the closing backtick of a Markdown code span
# (`;` does not end one: `for f in __pycache__/*; do python3 "$f"; done` is one loop). A `__pycache__` path part starts after
# a space, a separator, a quote, a bracket, a variable (`%~dp0`, `$D`, `${D}`) or `:` (not after `=`: `--ignore=__pycache__`
# is an option) and ends at any boundary (a separator, the end of the word, a quote, `;`, `&`, `)`), in any letter case.
_PYCACHE_PART = r"(?:(?<=[\s/\\\"'`(){}%:$])|^|(?<=~dp0))__pycache__(?![\w-])"
# verification r7 AA9 with its security review: a `.pyc` right after any character but a space names a file (`util.pyc`,
# `*.pyc`, `"$F".pyc`, `'util'.pyc`, `$(dirname "$0")/x.pyc`); one with a space before it ("delete the .pyc files", "write no
# .pyc files") is prose unless it is the first operand of an interpreter (`python3 .pyc`, `_bare_pyc_operand`)
_PYC_WORD = re.compile(r"(?i:" + _PYCACHE_PART + r"|(?<=\S)\.pyc\b)")
_BARE_PYC = re.compile(r"(?i)(?<!\S)[\"'`]?\.pyc\b")
# an interpreter in command position, in any letter case (`python`, `python3`, `python3.12`, `pythonw`, `pypy3`, `py`, each with
# or without `.exe`): followed by the end of the command or by a word that is an argument (an option such as `-3` or `-B`, a
# quote, a variable, a substitution, or a path), never by a plain word or a version (prose: "Python writes ...", "Python 3.12")
# verification r7 AA8, AA9: also a free-threaded or debug build (`python3.13t`, `python3t`, `python3.13-dbg`), the interpreter
# named by a variable (`"$PYTHON"`, `${PYTHON:-python3}`, `${PYTHON:-$HOME/bin/python3}`), and `{}` (find's `-exec`) as an
# argument; `Python (3.10 or later)` is prose, not a PowerShell argument such as `python (gi *)`. The security review: the
# variable's default is read possessively (Python 3.11+, the engine's minimum) and stops at `}`, a space or `${`, so a failed
# lookahead after it never backtracks into it (`${PYTHON:-` repeated, then `}x`, was quadratic)
_ARGUMENT = (r"(?=\s*(?:$|`|[|&;)])|\s+(?:[-\"'`$%./\\~*{]|\((?!\d)|(?!\(|\d+(?:\.\d+)*(?:[\s,;:)]|$))[^\s]*[/\\.]))")
_INTERPRETER = re.compile(
    r"(?i)(?<![\w.$%{-])(?:python(?:w|\d+(?:\.\d+)?t?(?:-dbg)?)?|pypy\d*(?:\.\d+)?|py)(?:\.exe)?(?![\w-])(?!\.\w)" + _ARGUMENT)
_ARGUMENT_AFTER = re.compile(_ARGUMENT)
_RUNS_PYTHON = re.compile(_INTERPRETER.pattern.removeprefix("(?i)").join(("(?i:", ")"))
                          + r"|\brunpy\b|\bimportlib\b|\bimp\s*\.|\bmarshal\b|\bexec\s*\(")
# the third security review of verification r7: the interpreter named by a variable is found by a scanner, not a pattern (a
# pattern rescanned the rest of the line from each `$PYTHON`); its default is read up to this many characters, past which the
# token still counts
VARIABLE_DEFAULT_MAX = 4096
# where an interpreter variable can start (`$PYTHON`, `${PYTHON`, `%PYTHON%`), found by the pattern so that a `$` or `%` that
# starts no such name costs no Python step (verification r9: a 9 MiB line of `$` or `%` read 10 s without a clock read)
_VARIABLE_START = re.compile(r"(?i)\$\{?(?=python)|%(?=python)")


def _python_variables(text: str, start: int = 0) -> Iterator[tuple[int, int]]:
    """The spans of the interpreter named by a variable in `text` from `start` (`$PYTHON`, `"$PYTHON3"`, `${PYTHON}`,
    `${PYTHON:-python3}`, `${PYTHON:=python3}`, `${PYTHON:-$HOME/bin/python3}`, cmd's `%PYTHON%`, any letter case), each
    followed by an argument (`_ARGUMENT`) as an interpreter word is. One forward pass: each `$` and `%` is looked at once and the
    scan goes on past the token, so no position is read twice. A default ends at `}`, a space or a nested `${`, and is read up
    to `VARIABLE_DEFAULT_MAX` characters."""
    size = len(text)
    at = start
    while (found := _VARIABLE_START.search(text, at)) is not None:
        dollar = found.start()
        cursor = dollar + 1
        percent = text[dollar] == "%"  # verification r8 AB6: cmd's `%PYTHON%`
        braced = not percent and text.startswith("{", cursor)
        cursor += braced
        if text[cursor:cursor + 6].upper() != "PYTHON":
            at = dollar + 1
            continue
        cursor += 6
        while cursor < size and (text[cursor].isalnum() or text[cursor] == "_"):
            cursor += 1
        if percent:
            if not text.startswith("%", cursor):
                at = cursor
                continue
            cursor += 1
        capped = False
        if braced:
            # verification r8 AB6: `:=` and `=` assign the default and expand to it, as `:-` and `-` do
            if text.startswith((":-", ":=", "-", "="), cursor):
                cursor += 2 if text[cursor] == ":" else 1
                stop = cursor + VARIABLE_DEFAULT_MAX
                while cursor < size and text[cursor] != "}" and not text[cursor].isspace() \
                        and not text.startswith("${", cursor):
                    if cursor == stop:  # a default past the cap: the token counts, and the scan goes on from here
                        capped = True
                        break
                    cursor += 1
            if text.startswith("}", cursor):
                cursor += 1
        first = dollar - 1 if dollar > 0 and text[dollar - 1] in "\"'" else dollar
        if capped:
            at = cursor
            if first == 0 or not (text[first - 1].isalnum() or text[first - 1] in "_$"):
                yield first, cursor
            continue
        last = cursor + 1 if cursor < size and text[cursor] in "\"'" else cursor
        at = max(cursor, dollar + 1)
        if first > 0 and (text[first - 1].isalnum() or text[first - 1] in "_$"):
            continue
        if last < size and (text[last].isalnum() or text[last] in "_}"):
            continue
        if _ARGUMENT_AFTER.match(text, last) is not None:
            yield first, last


def _interpreters(text: str, start: int = 0) -> Iterator[tuple[int, int]]:
    """The spans of every interpreter in command position in `text` from `start`: an interpreter word (`_INTERPRETER`) or a
    variable that names one (`_python_variables`), in order. Each of the two is read in one pass."""
    return heapq.merge(((found.start(), found.end()) for found in _INTERPRETER.finditer(text, start)),
                       _python_variables(text, start))


def _runs_python(command: str) -> bool:
    """A word that runs or loads Python in `command`: an interpreter (`_interpreters`), `runpy`, `importlib`, `imp.`,
    `marshal` or `exec(`."""
    return _RUNS_PYTHON.search(command) is not None or next(_python_variables(command), None) is not None
_COMMAND_END = re.compile(r"[|&]|(?<=\S)`(?!\w)")
# verification r7 AA8, AA9: where a command ends for the same-command test and a variable `cd`: `|`, `&`, a closing backtick, and
# `;` (not `\;`, find's, and not before `do` or `done`, so a loop of one statement is one command; a loop of more, and any
# other `;`, is read across by `_LOADS_CODE` and `_runs_unnamed` in `runs_pyc`, verification r8 AB4); a pipe into `xargs`,
# `while read`, `ForEach-Object`, `foreach` or `%` hands each line on to the command after it, so the two stay one command
_SEPARATOR = re.compile(r"\|\|?|&&?|(?<=\S)`(?!\w)|(?<!\\);(?!\s*(?:do|done)\b)")
# verification r8 AB4: across `;` (and inside a quoted `-c` program), a part that holds a cache word keeps when it also loads code
# by hand or runs an interpreter whose first operand is no `.py` file (`D=x/__pycache__; python3 "$D"/*`, a loop of two
# statements); `rm -rf __pycache__; python3 scripts/main.py` runs source and keeps nothing
_LOADS_CODE = re.compile(r"\brunpy\b|\bimportlib\b|\bimp\s*\.|\bmarshal\b|\bexec\s*\(")
_HANDS_ON = re.compile(r"(?i)\s*(?:xargs|while\s+read|ForEach-Object|foreach|%)(?![\w-])")
# the security review of the patch round: a `cd` (`pushd`, `Set-Location`, `chdir`) into a `__pycache__` path carries over
# `&&`, `;` and `|` to every later command of the line; one into a path that is only a variable (`cd "$D"`, `cd %D%`) carries
# over to a later interpreter command that names no `.py` file and no module (`-m`, `-c`): `python3 *` there runs a cache
_CHANGES_DIRECTORY = re.compile(r"(?i)(?<![\w.-])(?:cd|pushd|chdir|Set-Location|sl)(?:\.exe)?\s+(?:/d\s+)?")
_CD_PYCACHE = re.compile(r"""(?i)["']?[^\s;&|`]*""" + _PYCACHE_PART)
_CD_VARIABLE = re.compile(r"""["']?(?:\$\{?\w+\}?|%~?\w+%?)["']?(?=[\s;&|`]|$)""")
_LOADER = re.compile(r"\bSourcelessFileLoader\b|(?i:pycache_prefix|PYTHONPYCACHEPREFIX)")
# options of the interpreter that take the next word as their value
_OPTION_VALUE = frozenset({"-X", "-W", "--check-hash-based-pycs"})
_WORD = re.compile(r"\S+")
# a word of a command line ending in `.pyc` or `.py` (not `.pyc.bak`, not `.pyx`): what it names, globs included; a match starts
# only where a word starts, so a long word costs one pass
_NAMED = re.compile(r"""(?<![^\s'"`()<>|;&=,])[^\s'"`()<>|;&=,]*\.py(c?)(?![\w]|\.\w)""", re.IGNORECASE)
_GLOB = re.compile(r"[*?\[\]{}$]")
# verification r8 AB1: a quoted segment that joins the `.pyc` after its closing quote: one word of `_NAMED`'s characters
_QUOTED_NAME = re.compile(r"""[^\s'"`()<>|;&=,]+""")
_REMOVES = re.compile(r"(?i)(?<![\w.-])(?:rm|del|Remove-Item)(?:\.exe)?(?![\w-])|\bos\s*\.\s*remove\b|\bunlink(?:Sync)?\b")


def sets_time(line: str) -> bool:
    """Owner decision D48 as the plan's table words it: the line holds an explicit time setter (above). Linear in the line."""
    return _TIME_SETTERS.search(line) is not None or any(_followed(line, *window) for window in _SETTER_WINDOWS)


def _names(line: str, extension: str) -> list[str]:
    """The names of `.pyc` (`extension` "c") or `.py` ("") files on the line with no glob character, each as its last path
    part in lower case (a `\\` read as `/`)."""
    out = []
    for match in _NAMED.finditer(line):
        if match.group(1).lower() != extension:
            continue
        word = match.group(0)
        start = match.start()
        if word[:1] == "." and start > 0 and line[start - 1] in "'\"":
            # the security review of verification r7: `'util'.pyc`, `"util".pyc` name `util.pyc` (a shell joins the quoted part
            # and the suffix); the opening quote is the nearest one before, so each segment is read once
            opening = line.rfind(line[start - 1], 0, start - 1)
            # verification r8 AB1: only a quoted NAME joins (`'util'.pyc`); the text between two quoted words (`'.py', '.pyc'`)
            # is no name
            if opening >= 0 and _QUOTED_NAME.fullmatch(line, opening + 1, start - 1) is not None:
                word = line[opening + 1:start - 1] + word
        word = word.replace("\\", "/")
        base = word.rpartition("/")[2]
        if len(base) > 3 + len(extension) and not _GLOB.search(base):  # verification r6 Z7: `${CLAUDE_PLUGIN_ROOT}/x.pyc`
            out.append(base.lower())
    return out


def runs_pyc(line: str, tick: Callable[[int], None] | None = None) -> bool:
    """Owner decision D48: the line names a `.pyc` in a command, as the table above words it."""
    lowered = line.lower()
    if "pyc" not in lowered and "sourcelessfileloader" not in lowered:
        return _changes_into_cache(line, tick)  # `cd "$D" && python3 *` (the security review of the patch round)
    if _LOADER.search(line) is not None or _names(line, "c"):
        return True
    return (any((_PYC_WORD.search(part) is not None and _runs_python(part)) or _bare_pyc_operand(part)
                for part in _metered(_commands(line, tick), tick))
            # verification r9: only a part with a `;` in it can add to the test above (one with none is a command of it)
            or any(";" in part and _PYC_WORD.search(part) is not None
                   and (_LOADS_CODE.search(part) is not None or _runs_unnamed(part))
                   for part in _metered(_COMMAND_END.split(line), tick))
            or _changes_into_cache(line, tick))


def _bare_pyc_operand(command: str) -> bool:
    """The security review of verification r7: a `.pyc` with a space before it is the first operand of an interpreter in
    command position (`python3 .pyc`, `python3 -B ".pyc"`): a hidden file named `.pyc` run. Linear: searched once, then the
    words after each interpreter up to the first operand (`_first_operand`)."""
    if _BARE_PYC.search(command) is None:
        return False
    return any(word.lower() == ".pyc" for word in _first_operands(command))


def _first_operands(command: str) -> Iterator[str]:
    """The first operand of each interpreter in command position in `command` (`_first_operand`), in one forward pass: an
    interpreter word that an earlier interpreter's options or operand already covered is no command of its own and is skipped
    (the security review: `"python3 -X " * N + " .pyc"` was read once per interpreter word)."""
    reached = 0
    for begin, end in _interpreters(command):
        if begin < reached:
            continue
        word, reached = _first_operand(command, end)
        if word is not None:
            yield word


def _first_operand(command: str, start: int) -> tuple[str | None, int]:
    """The first word of `command` after `start` that is no option of the interpreter (an option's value skipped), quotes
    stripped, and where it starts; None when the interpreter runs a module or a command (`-m`, `-c`) or has no operand, with
    where the reading stopped."""
    value = False
    for match in _WORD.finditer(command, start):
        # verification r9: a `;` or `)` that ends the word is the shell's (`python3 main.py; echo done`, `(... python3 main.py)`)
        word = match.group(0).rstrip(";)").strip("\"'`")
        if value:
            value = False
            continue
        if word[:2].lower() in ("-m", "-c"):
            return None, match.start()
        if word.startswith("-") and len(word) > 1:
            value = word in _OPTION_VALUE
            continue
        return word or None, match.start()
    return None, len(command)


def _commands(line: str, tick: Callable[[int], None] | None = None) -> list[str]:
    """Verification r7 AA8, AA9: the commands of `line`, cut at `_SEPARATOR`, with a part a pipe hands its lines on to joined to
    the part before it. Linear in the line."""
    parts: list[list[str]] = []  # the pieces of each command, joined once at the end (a `+=` on a growing string is quadratic)
    start = 0
    ticked = 0  # verification r8 AB2: where the last tick of the meter left the line
    joined = False
    for count, found in enumerate(_SEPARATOR.finditer(line), 1):
        if tick is not None and count % METER_COMMANDS == 0:  # the characters read since the last tick, and one a command
            tick(found.end() - ticked + METER_COMMANDS)
            ticked = found.end()
        piece = line[start:found.start()]
        if joined and parts:
            parts[-1].append(piece)
        else:
            parts.append([piece])
        joined = found.group(0) == "|" and _HANDS_ON.match(line, found.end()) is not None
        start = found.end()
    if joined and parts:
        parts[-1].append(line[start:])
    else:
        parts.append([line[start:]])
    return [" ".join(pieces) for pieces in parts]


def _runs_unnamed(command: str) -> bool:
    """Verification r7 AA8, AA9: an interpreter command whose first operand is no `.py` file and that runs no module or command
    (`-m`, `-c`): what runs a cache after a `cd` into a variable path (`python3 *`, `python (gi *)`). `python3 --version` has no
    operand and runs nothing. The words after each interpreter are read one at a time up to the first operand, and the next
    interpreter word is such an operand, so the reads do not overlap: linear in the command."""
    return any(not word.lower().endswith(".py") for word in _first_operands(command))


def _changes_into_cache(line: str, tick: Callable[[int], None] | None = None) -> bool:
    """The security review of the patch round: a `cd` into a `__pycache__` path, then an interpreter later on the line; or a
    `cd` into a variable path, then an interpreter command that names no `.py` file and no module. Linear in the line: each
    `cd` is matched where it stands, and the later commands are searched once from the first such `cd`."""
    for found in _CHANGES_DIRECTORY.finditer(line):
        if _CD_PYCACHE.match(line, found.end()) is not None:
            return next(_interpreters(line, found.end()), None) is not None
        if _CD_VARIABLE.match(line, found.end()) is not None:
            # verification r7 AA8: the `cd` carries over `;` too
            return any(_runs_unnamed(command) for command in _metered(_commands(line[found.end():], tick)[1:], tick))
    return False


METER_COMMANDS = 1024  # verification r8 AB2: commands read between two ticks of the scan's meter


def _metered(commands: Iterable[str], tick: Callable[[int], None] | None) -> Iterator[str]:
    """Verification r8 AB2: `commands` as they are, ticking `tick` with their characters (and one a command) every
    `METER_COMMANDS` commands, so a line of millions of commands reads the clock as other line text does."""
    if tick is None:
        yield from commands
        return
    weight = 0
    for count, command in enumerate(commands, 1):
        weight += len(command) + 1
        if count % METER_COMMANDS == 0:
            tick(weight)
            weight = 0
        yield command


def keeps_stale(line: str, tick: Callable[[int], None] | None = None) -> bool:
    """Owner decision D48: the line holds an explicit time setter or names a `.pyc` in a command. `tick` (verification r8
    AB2) is the scan's meter for the line's path, or None."""
    return sets_time(line) or runs_pyc(line, tick)


@dataclass
class PycCommands:
    """Owner decision D54: the `.pyc` file names the package's text holds in a command (`named`) and the `.py` file names a line
    that removes a file holds (`removed`: `rm`, `del`, `Remove-Item`, `os.remove`, `unlink`), each a last path part in lower
    case. A glob names no file here (README residual)."""
    named: set[str] = field(default_factory=set)
    removed: set[str] = field(default_factory=set)

    def add(self, line: str) -> None:
        lowered = line.lower()
        if ".pyc" in lowered:
            self.named.update(_names(line, "c"))
        if ".py" in lowered and _REMOVES.search(line) is not None:
            self.removed.update(_names(line, ""))

    def runs(self, path: str, source: str) -> bool:
        """Whether the text names the `.pyc` at `path` or removes `source` (its `by_path_source` name, whether or not the
        package holds it)."""
        return path.rpartition("/")[2].lower() in self.named or source.rpartition("/")[2].lower() in self.removed


def by_path_name(path: str) -> str:
    """The source name a `.pyc` stands for (`by_path_source`'s rule), whether or not the package holds it."""
    directory, _, name = path.rpartition("/")
    if directory.lower() == "__pycache__" or directory.lower().endswith("/__pycache__"):
        directory = directory[:-len("__pycache__")].rstrip("/")
        module = name.split(".", 1)[0]
    else:
        module = name[:-4]
    return (f"{directory}/" if directory else "") + module + ".py"


@dataclass(frozen=True)
class CacheReading:
    """One candidate as the reader saw it (spec 7.3 to 7.8): the facts SW-SKL-041 decides its reason from. `loadable` is
    `yes`, `no` or `unknown` under CPython's default check; `hash` is `hash_state` for flags 3 and None otherwise; `divergence`
    is None when the names test did not run; `body_note` says why the body was not read; `exact` is the exact comparison
    (evidence only); `pyc_sha256` and `source_sha256` (of empty bytes for a sourceless file) are the fingerprint inputs.
    `notice` is the message of the notice `bytecode_not_judged` the build adds for an on-disk flags 0 cache this scanner cannot
    judge (spec 7.4.2, D33; review r1 F18), and None otherwise: SW-SKL-041 reports no reason for such a cache.
    Loadability: a cache's flags word, size or hash and tag decide whether import loads it in place of its source; a
    sourceless file with a CPython 3.7 or later magic is loadable whatever its flags word and tag say, because
    `python file.pyc` runs it (spec 7.1, D31; review r1 F33). `kind` is `cache`, `sourceless` or `by_path` (owner decision
    D54: a `.pyc` the package's text runs by path or whose source it removes, loadable as a sourceless file and compared with
    its source when the package holds one)."""
    path: str
    kind: str
    source_path: str | None
    on_disk: bool
    header: Header | None
    tag_agrees: bool
    loadable: str
    hash: str | None
    divergence: Divergence | None
    body_note: str | None
    exact: str | None
    pyc_sha256: str
    source_sha256: str
    notice: str | None = None
    stale_time: bool = False  # D42: on disk, flags 0, the size agrees and only the recorded time differs (`not_loadable`)
    # Why import would not load this cache in place of its source (spec 7.3's `not_loadable` facts, D42), or None. The body of
    # such a cache is still read and compared when its release is known (owner decision D48, verification r4 X12 and X37:
    # SW-SKL-041 keeps it when the package names a `.pyc` or sets or keeps file times, because `python file.pyc` runs a cache
    # whatever its recorded size, time, flags word and tag say)
    unloadable: str | None = None


def _readable_here(text: str, tick: Tick | None = None) -> bool:
    """Whether the running interpreter tokenizes and parses `text`: a source written for a newer release may use syntax this
    one does not have (PEP 701 f-strings and PEP 695 type parameters before 3.12, for example). False too for a source that is not
    handed to the parser (`_parse_guard`)."""
    if marks_line(text) is not None:
        return False
    if _tokens(text, tick) is None:
        return False
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return True


_LINE_ENDS = re.compile(rb"(?<=\n)|(?<=\r)(?!\n)")


def _decoded(source: bytes) -> str | None:
    """The source as CPython's compiler reads it: decoded by its coding line, with `\\r\\n` and a lone `\\r` read as line ends
    (`importlib.util.decode_source`; verification r5 Y22). None when it does not decode (verification r5 Y19: a codec such as
    `undefined` raises a plain `UnicodeError`): the source then vouches for nothing. Raises `LongSource` (`_parse_guard`)."""
    try:
        # verification r6 Z17: a lone `\r` ends a line for the coding line too
        encoding = coding_of(source, _LINE_ENDS.split(source))
        return io.IncrementalNewlineDecoder(None, True).decode(source.decode(encoding), final=True)
    except LongSource:
        raise
    except (SyntaxError, LookupError, UnicodeError, ValueError):
        return None


def read_cache(path: str, data: bytes, kind: str, source_path: str | None, source: bytes | None, *,
               on_disk: bool, tick: Tick | None = None, source_time: int | None = None,
               memo: dict[str, SourceFacts] | None = None) -> CacheReading | BytecodeRefusal:
    """Spec 7.4 to 7.8 for one candidate of `candidate`. A shipped candidate whose magic is outside the table and is no CPython 2
    or 3.0 to 3.6 magic is a `BytecodeRefusal` (D22); on disk it is read from its header and name only (D33).

    R-SAME (review r1 F18): when the cache's release is newer than the running interpreter and the source does not parse here,
    the names test has no answer on this scanner (a scanner running on that release or a later one has it): the cache keeps the
    header's reason, C when shipped (body not compared), and an on-disk flags 0 cache gets `notice` (never B, never the
    `faithful_on_disk` drop), as for a magic this scanner does not know (D33). A source that does not parse on a release equal
    to or newer than the cache's vouches for nothing (spec 7.6). A source that is not handed to the parser of any Python
    (`_parse_guard`) has no names answer on any, so its cache keeps the header's reason, C on disk too, and never a notice alone.
    `tick` is the scan's deadline meter (spec 10.1); whatever it
    raises leaves this function unchanged.

    `source_time` (owner decision D42, spec 25): the whole seconds of the source file's modification time on disk, which the
    command hands over for an on-disk cache. An on-disk timestamp (flags 0) cache whose recorded time differs from it in the
    low 32 bits is not loadable, the test CPython makes before it loads a cache (`int(st_mtime) & 0xFFFFFFFF`), and is marked
    `stale_time`; its body is still read and compared (owner decision D48: SW-SKL-041 keeps a divergent stale cache when the
    package sets a file time or names a `.pyc` in a command). A shipped cache never compares times, because an archive's times
    are the sender's. None (a library caller, or a time the command
    could not read) leaves the size test alone deciding, as before.

    `kind` `by_path` (owner decision D54): a `.pyc` `candidate` leaves to SW-SKL-010 that the package's text runs by path or
    whose source it removes. `python file.pyc` and the sourceless loader run it whatever its header records, so it is loadable
    as a sourceless file is; with a source it is read and compared as a cache is. `memo` (verification r5 Y21) maps a source
    path to its `SourceFacts`, so a source that many caches stand for is read once a package."""
    header = read_header(data)
    source_bytes = source if source is not None else b""
    reading = dict(path=path, kind=kind, source_path=source_path, on_disk=on_disk, header=header, tag_agrees=True,
                   loadable="no", hash=None, divergence=None, body_note=None, exact=None, stale_time=False, unloadable=None,
                   pyc_sha256=hashlib.sha256(data).hexdigest(), source_sha256=hashlib.sha256(source_bytes).hexdigest())
    if header is None or old_magic(header.magic):
        return CacheReading(**reading)
    if header.release is None and not on_disk:
        return BytecodeRefusal(path, header.magic, known=(f"magic number {header.magic}", f"flags word {header.flags}"))
    tagged = tag_release(path)
    reading["tag_agrees"] = tagged is None or header.release is None or tagged == header.release
    if kind == "sourceless" or (kind == "by_path" and source is None):  # `python file.pyc` runs it whatever its flags word
        reading["loadable"] = "yes"                                         # and tag say (spec 7.1, D31, D54)
        return CacheReading(**reading)
    if kind == "by_path":
        reading["loadable"] = "yes"
    elif not reading["tag_agrees"]:
        reading["unloadable"] = "its tag names another Python than its magic number"
    elif header.flags & ~0x3:
        reading["unloadable"] = f"its flags word {header.flags} is invalid"
    elif header.flags == 1:
        reading["loadable"] = "yes"
    elif header.flags == 3:
        reading["hash"] = hash_state(header, source_bytes)
        reading["loadable"] = "no" if reading["hash"] == "differs" else "yes"
        if reading["loadable"] == "no":
            reading["unloadable"] = "its recorded source hash differs"
    else:
        reading["loadable"] = "yes" if header.size == len(source_bytes) % 2**32 else "no"
        if reading["loadable"] == "no":
            reading["unloadable"] = "its recorded source size differs"
        elif on_disk and header.flags == 0 and source_time is not None and header.mtime != source_time % 2**32:
            # D42: CPython recompiles a cache whose recorded source time is not the source's. Flags 2 (never written by
            # CPython) stays reason C on disk, as spec 7.3 lists it: D42 names flags 0 only. D48: the body is still read
            # and compared, because a package that sets the source's time or runs the cache by path makes it load
            reading["loadable"] = "no"
            reading["stale_time"] = True
            reading["unloadable"] = "its recorded source time differs"
    if header.flags == 1 and reading["unloadable"] is None and kind == "cache":
        return CacheReading(**reading)
    # a cache import would not load gets no notice (D33 is about caches import loads), but a stale on-disk cache keeps the notice
    # revision 4 gave it (fold 5 adds no narrowing); its body is read for D48
    timestamp_on_disk = (kind == "cache" and on_disk and header.flags == 0
                         and (reading["unloadable"] is None or reading["stale_time"]))
    if header.release is None:
        reading["body_note"] = "body not read: a newer scanner reads this Python's bytecode"
        if timestamp_on_disk:
            reading["notice"] = (f"{path} is Python bytecode (magic number {header.magic}) of a release this scanner does not "
                                 "read; a newer scanner judges it")
        return CacheReading(**reading)
    body = read_body(data, header.release, tick=tick)
    if body.error is not None:
        reading["body_note"] = body.error if header.release < (3, 8) else f"the body could not be read: {body.error}"
        if timestamp_on_disk and header.release not in BODY_RELEASES:
            reading["notice"] = (f"{path} is CPython {header.release[0]}.{header.release[1]} bytecode, whose body this scanner "
                                 "does not read (header reasons only)")
        return CacheReading(**reading)
    facts = memo.get(source_path) if memo is not None and source_path is not None else None
    if facts is None:
        if tick is not None:
            tick(len(source_bytes))
        try:
            decoded = _decoded(source_bytes)
            facts = SourceFacts(decoded, refused=f"the source holds {TOO_MANY}" if decoded and marks_line(decoded) else None)
        except LongSource as exc:
            facts = SourceFacts(None, refused=str(exc))
        if memo is not None and source_path is not None:
            memo[source_path] = facts
    text = facts.text
    if facts.refused is not None:  # on every Python alike, and no notice in place of the finding: no other scanner reads it
        reading["body_note"] = f"names not compared: {facts.refused}"
        return CacheReading(**reading)
    if text is not None and header.release > RUNNING and facts.readable is None:
        facts.readable = _readable_here(text, tick)
    if text is not None and header.release > RUNNING and not facts.readable:
        cache, here = ".".join(map(str, header.release)), ".".join(map(str, RUNNING))
        reading["body_note"] = (f"names not compared: the source uses syntax Python {here} cannot read (the cache is Python "
                                f"{cache})")
        if timestamp_on_disk:
            reading["notice"] = (f"{path} is Python {cache} bytecode whose source uses syntax the Python running the scanner "
                                 f"({here}) cannot read; the scanner on Python {cache} or later judges it")
        return CacheReading(**reading)
    reading["divergence"] = names_test(body, text if text is not None else "\x00", header.release, tick=tick, facts=facts)
    if text is not None and len(source_bytes) <= EXACT_SOURCE_MAX:
        reading["exact"] = exact_comparison(body, text, header.release, optimisation(path), tick=tick, facts=facts)
    return CacheReading(**reading)
