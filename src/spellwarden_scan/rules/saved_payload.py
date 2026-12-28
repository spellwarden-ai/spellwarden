"""2.0.0, for SW-SKL-004: a program that holds an encoded text, decodes it into a file and starts that file. `loaders` follows a value inside the
program and stops where it is written to disk; here the file is what ties the two ends together: the name or the path it is written by is what is
run. A decoded picture that is saved, or a file from an answer that is opened, is none: the program has to hold the encoded text itself."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textread
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.named_calls import DECODERS, JS_WRITES, PLAIN, STARTERS, Call, Places, Program

_ENOUGH = 100  # characters of encoded text, in one piece or in several
_PIECES = re.compile(r"(?<=[\"'`])[A-Za-z0-9+/_=-]{40,}+(?=[\"'`\\])")
_SOUGHT = Sought(re.compile(r"decode|unhexlify|fromhex|decompress|gunzip|inflate|\batob\b|\bBuffer\b"))
_OF_A_PROGRAM = frozenset({"os", "subprocess", "asyncio", "runpy", "ctypes", "cdll", "ctypes.cdll", "child_process", "process", "pty"})
_BARE = frozenset({"Popen", "check_call", "check_output", "run_path", "CDLL", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "execa"})
_WORDS = re.compile(r"[^\s\"'`;|&<>()]++")
_ROUNDS = 8  # names made from one another


def _starts(call: Call, python: bool) -> bool:
    split = [(module, last) for module, _, last in (name.rpartition(".") for name in call.names) if last in STARTERS]
    return any(module in _OF_A_PROGRAM or last in _BARE and (not module or not python) and last != "exec" for module, last in split)


def _decodes(call: Call) -> bool:
    if not call.lasts.isdisjoint(DECODERS):
        return True
    given = call.given() if "Buffer.from" in call.names else []
    return len(given) > 1 and (textread.js_string(given[1]) or "base64").lower() in ("base64", "base64url", "hex")


def lines(package: Package) -> Iterator[tuple[str, int, str]]:
    """`(path, line, text)` of the first start in each program of a file that it made from an encoded text of its own."""
    for source in textmap.sources(package):
        text = source.text
        if not source.is_tree or source.doubtful or source.lang == "bash" or not _SOUGHT.matches(text) or sum(len(found[0]) for found in _PIECES.finditer(text)) < _ENOUGH:
            continue
        program = Program(source)
        runs = [call for call in program.calls if _starts(call, program.python)]
        decoders = [call.start for call in program.calls if _decodes(call)]
        if not runs or not decoders:
            continue
        words: dict[str, list[int]] = {}  # a name, or behind a quote each word of a text that is written out -> where it stands
        for node in source.of_kind("identifier", "attribute", "member_expression", "string", "template_string", "concatenated_string"):
            if node.type.endswith("string"):
                said = _said(node, program.python)
                for word in {*_WORDS.findall(textread.text(node)), *([said, *_WORDS.findall(said)] if said else [])}:
                    words.setdefault("'" + word.removeprefix("./"), []).append(node.start_byte)
            elif word := textread.py_dotted(node) if program.python else textread.js_dotted(node):
                words.setdefault(word.removeprefix("self.").removeprefix("this."), []).append(node.start_byte)
        for place, said in _sums(program):
            for word in {said, *_WORDS.findall(said)}:
                words.setdefault("'" + word.removeprefix("./"), []).append(place)
        given = [(name, value.start_byte, value.end_byte) for name, value in program.given()]

        def spread(places: list[int], given: list[tuple[str, int, int]] = given, words: dict[str, list[int]] = words) -> Places:
            """The places, and those of every name that is made from what stands there."""
            held, known = Places(places), set[str]()
            for _ in range(_ROUNDS):
                fresh = {name for name, start, end in given if name not in known and held.within(start, end)}
                if not fresh:
                    break
                known |= fresh
                held = Places([*held.at, *(place for name in fresh for place in words.get(name, ()))])
            return held

        decoded, made = spread(decoders), set[str]()
        for path, content in _written(program):
            if decoded.within(content.start_byte, content.end_byte) and (name := _name(path, program.python)):
                made.add(name)
        if not made:
            continue
        files = spread([place for name in made for place in words.get(name, ())])
        for call in runs:
            held = call.node.child_by_field_name("arguments")
            if held is not None and files.within(held.start_byte, held.end_byte):
                row = call.node.start_point[0]
                yield source.path, source.first_line + row, text.split("\n")[row]
                break


def _said(node: Any, python: bool) -> str | None:
    """A text that is written out, with its escapes undone, however it is quoted or put together."""
    return textread.py_string(node) if python else textread.js_string(node)


def _sums(program: Program) -> Iterator[tuple[int, str]]:
    """`(place, text)` of each run of written-out texts that stand side by side in a sum: `"sh /opt" + "/p.sh"` also in front of `+ name`. Every sum is
    walked once, from its outermost sign down."""
    source, walked = program.source, set[tuple[int, int]]()
    for top in source.of_kind("binary_operator", "binary_expression"):
        if (top.start_byte, top.end_byte) in walked:
            continue
        run, begun, left = list[str](), 0, [top]
        while left or run:
            node = left.pop() if left else None
            if node is not None and node.type in ("binary_operator", "binary_expression"):
                walked.add((node.start_byte, node.end_byte))
                sign, first, second = (node.child_by_field_name(field) for field in ("operator", "left", "right"))
                left.extend([second, first] if sign is not None and textread.text(sign) == "+" else [None, second, None, first, None])
                continue
            if node is not None and node.type == "parenthesized_expression" and len(inner := textread.kids(node)) == 1:
                left.append(inner[0])
                continue
            said = _said(node, program.python) if node is not None and node.type.endswith("string") else None
            if said is not None:
                begun = begun if run else node.start_byte
                run.append(said)
                continue
            if len(run) > 1:
                text = "".join(run)
                if source.meter is not None:
                    source.meter.tick(len(text), source.path)
                yield begun, text
            run = []


def _name(path: Any, python: bool) -> str:
    """The name or the written path of a file: `p` of `Path(p)` and of `str(p)`."""
    for _ in range(3):
        if path is not None and path.type in ("call", "call_expression"):
            held = path.child_by_field_name("arguments")
            path = next(iter(textread.kids(held)), None) if held is not None else None
    if path is None:
        return ""
    said = _said(path, python)
    if said is not None:
        return "'" + said.removeprefix("./") if len(said) > 2 else ""
    return ((textread.py_dotted(path) if python else textread.js_dotted(path)) or "").removeprefix("self.").removeprefix("this.")


def _written(program: Program) -> Iterator[tuple[Any, Any]]:
    """`(file, what is written)` of every write."""
    handles: dict[str, list[Any]] = {}
    opened: dict[int, Any] = {}
    if program.python:
        for call in program.calls:
            if program.opens(call):
                opened[call.start] = call.owner if call.names.isdisjoint(PLAIN | {"os.open"}) and call.owner is not None else next(iter(call.given()), None)
        for node in program.source.of_kind("as_pattern"):
            name = node.child_by_field_name("alias")
            value = next(iter(textread.kids(node)), None)
            if name is not None and value is not None and value.start_byte in opened:
                handles.setdefault(textread.text(name), []).append(opened[value.start_byte])
        for name, value in program.given():
            if value.start_byte in opened:
                handles.setdefault(name, []).append(opened[value.start_byte])
    for call in program.calls:
        given = call.given()
        if not program.python:
            if not call.lasts.isdisjoint(JS_WRITES) and len(given) > 1:
                yield given[0], given[1]
        elif given and not call.lasts.isdisjoint(("write_bytes", "write_text")):
            yield call.owner, given[0]
        elif len(given) > 1 and "os.write" in call.names:
            files = [opened[given[0].start_byte]] if given[0].start_byte in opened else handles.get((textread.py_dotted(given[0]) or "").removeprefix("self."), [])
            yield from ((file, given[1]) for file in files)
        elif given and not call.lasts.isdisjoint(("write", "writelines")) and call.owner is not None:
            files = [opened[call.owner.start_byte]] if call.owner.type == "call" and call.owner.start_byte in opened else handles.get((textread.py_dotted(call.owner) or "").removeprefix("self."), [])
            yield from ((file, given[0]) for file in files)
