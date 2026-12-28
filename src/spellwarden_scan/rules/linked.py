"""2.0.0: a program together with the modules of the package that it imports, as one text. A value that one file reads and another sends has its way only
there; the readers that follow a value (`flow`) or look for both ends (`both_ends`) take such a text like any other.

`programs` gives one text for each program that no other file of the package imports, its modules first and each with its rows. An import of a module of
the package is taken out, `a.get` stands as `get`, and a name that two of the files define has a number behind it in one of them. `Linked.place` says
which file and line a row is. Python, JavaScript and TypeScript."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap

FILES = 60  # of one program
LETTERS = 600_000  # of one program
ALL = 3_000_000  # of all programs of a package
_ENDINGS = (".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_IMPORTS = re.compile(r"\bimport\b|\brequire\s*\(|\bexport\b[^\n]{0,200}\bfrom\b")
_OWN = re.compile(r"\bexports\.\w+\s*\(")  # a program that uses what it hands on
_LINES = re.compile(r"\b(lines?) (\d+(?:, \d+)*)")


@dataclass(frozen=True)
class Linked:
    path: str
    source: textmap.Source
    places: tuple[tuple[str, int], ...]  # the file and the line of each row
    past: bool  # a bound left one of its files out

    def place(self, line: int) -> tuple[str, int]:
        return self.places[min(max(line, 1), len(self.places)) - 1]

    def said(self, way: str, path: str) -> str:
        """A sentence with the lines of this text, with those of the files."""
        def one(found: re.Match[str]) -> str:
            places = [self.place(int(number)) for number in found[2].split(", ")]
            return f"{found[1]} " + ", ".join(str(line) if at == path else f"{line} of {at}" for at, line in places)
        return _LINES.sub(one, way)


@dataclass
class _File:
    """What one file defines at its outermost level, what it takes from the others, and the changes that join it to them."""
    path: str
    source: textmap.Source
    text: bytes
    names: set[str] = field(default_factory=set)
    given: set[str] = field(default_factory=set)  # those that JavaScript hands on by `exports.a = ...`
    needs: list[str] = field(default_factory=list)
    taken: list[tuple[Any, str, tuple[str, ...], list[tuple[str, str]]]] = field(default_factory=list)  # the node, a name for the module, its files, `(name, name here)`
    script: bool = False  # JavaScript or TypeScript
    whole: bool = False  # `module.exports = ...` or `export default ...`: the module is a value


def _text(node: Any) -> str:
    return node.text.decode("utf-8", "replace") if node is not None and node.text is not None else ""


def _folder(path: str) -> list[str]:
    return path.split("/")[:-1]


def _joined(parts: Iterable[str]) -> str | None:
    kept: list[str] = []
    for part in parts:
        if part == "..":
            if not kept:
                return None
            kept.pop()
        elif part not in ("", "."):
            kept.append(part)
    return "/".join(kept)


class _Package:
    def __init__(self, sources: Iterable[textmap.Source]) -> None:
        self.sources = {source.path: source for source in sources}
        self.leaves: dict[str, list[str]] = {}
        for path in self.sources:
            self.leaves.setdefault(path.rpartition("/")[2], []).append(path)
        self.files: dict[str, _File | None] = {}

    def _python(self, by: str, module: str) -> list[str]:
        """The files `module` can be for a program at `by`: below its folder or one above it, else wherever the path ends so (`sys.path`)."""
        dots = len(module) - len(module.lstrip("."))
        parts = module.lstrip(".").split(".") if module.lstrip(".") else []
        folder = _folder(by)
        if dots:
            base = folder[:len(folder) - dots + 1]
            tries = [[*base, *parts]] if dots <= len(folder) + 1 else []
        else:
            tries = [[*folder[:up], *parts] for up in range(len(folder), -1, -1)]
        for one in tries:
            for path in ("/".join(one) + ".py", "/".join([*one, "__init__.py"])):
                if path in self.sources and path != by:
                    return [path]
        if dots or not parts:
            return []
        end = "/".join(parts)
        return [path for leaf, whole in ((parts[-1] + ".py", end + ".py"), ("__init__.py", end + "/__init__.py")) for path in self.leaves.get(leaf, ())
                if path != by and path.endswith("/" + whole)][:4]

    def _script(self, by: str, module: str) -> list[str]:
        if not module.startswith("."):
            return []
        whole = _joined([*_folder(by), *module.split("/")])
        if whole is None:
            return []
        stem = re.sub(r"\.[cm]?jsx?$", "", whole)
        for path in (whole, *(f"{one}{ending}" for one in (whole, stem, f"{whole}/index") for ending in _ENDINGS[2:])):
            if path in self.sources and path != by:
                return [path]
        return []

    def file(self, path: str) -> _File | None:
        if path not in self.files:
            source = self.sources[path]
            self.files[path] = None
            if source.root is not None:
                made = _File(path, source, source.text.encode("utf-8", "surrogatepass"), script=source.lang != "python")
                (self._read_script if made.script else self._read_python)(made)
                made.needs = list(dict.fromkeys(need for _node, _name, files, _names in made.taken for need in files))
                self.files[path] = made
        return self.files[path]

    # --- Python ---------------------------------------------------------------------------------------------------------

    def _read_python(self, file: _File) -> None:
        for node in file.source.root.named_children:
            inner = node.child_by_field_name("definition") if node.type == "decorated_definition" else node
            if inner is not None and inner.type in ("function_definition", "class_definition"):
                file.names.add(_text(inner.child_by_field_name("name")))
            elif node.type == "expression_statement" and node.named_children and node.named_children[0].type == "assignment":
                left = node.named_children[0].child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    file.names.add(_text(left))
        for node in file.source.of_kind("import_statement", "import_from_statement"):
            if node.type == "import_statement":
                for part in node.named_children:
                    module = _text(part.child_by_field_name("name") if part.type == "aliased_import" else part)
                    found = self._python(file.path, module)
                    if found:
                        file.taken.append((node, _text(part.child_by_field_name("alias")) if part.type == "aliased_import" else module, tuple(found), []))
                continue
            origin = node.child_by_field_name("module_name")
            module = _text(origin)
            found = self._python(file.path, module)
            names = []
            for part in node.named_children:
                if part == origin or part.type not in ("dotted_name", "aliased_import"):
                    continue
                name = _text(part.child_by_field_name("name") if part.type == "aliased_import" else part)
                here = _text(part.child_by_field_name("alias")) if part.type == "aliased_import" else name
                below = self._python(file.path, f"{module}{'' if module.endswith('.') else '.'}{name}")
                if below:
                    file.taken.append((node, here, tuple(below), []))
                else:
                    names.append((name, here))
            if found:
                file.taken.append((node, "", tuple(found), names))

    # --- JavaScript and TypeScript --------------------------------------------------------------------------------------------

    def _read_script(self, file: _File) -> None:
        for node in file.source.root.named_children:
            inner = node.child_by_field_name("declaration") if node.type == "export_statement" else node
            if inner is None:
                continue
            if inner.type in ("function_declaration", "class_declaration", "generator_function_declaration"):
                file.names.add(_text(inner.child_by_field_name("name")))
            elif inner.type in ("lexical_declaration", "variable_declaration"):
                file.names.update(_text(name) for each in inner.named_children if each.type == "variable_declarator" and (name := each.child_by_field_name("name")) is not None and name.type == "identifier")
        for node in file.source.of_kind("assignment_expression"):
            left = node.child_by_field_name("left")
            if left is not None and left.type == "member_expression" and _text(left.child_by_field_name("object")) in ("exports", "module.exports"):
                file.given.add(_text(left.child_by_field_name("property")))
        file.names |= file.given
        file.whole = re.search(rb"\bmodule\.exports\s*=[^=]|\bexport\s+default\b", file.text) is not None
        for node in file.source.of_kind("import_statement", "export_statement"):
            origin = node.child_by_field_name("source")
            found = self._script(file.path, _text(origin).strip("\"'`")) if origin is not None else []
            if not found:
                continue
            names, module, stack = [], "", list(node.named_children)
            while stack:
                part = stack.pop()
                if part.type in ("import_specifier", "export_specifier"):
                    name = _text(part.child_by_field_name("name"))
                    names.append((name, _text(part.child_by_field_name("alias")) or name))
                elif part.type == "namespace_import":
                    module = next((_text(each) for each in part.named_children if each.type == "identifier"), "")
                elif part.type == "identifier" and part.parent is not None and part.parent.type == "import_clause":
                    names.append(("default", _text(part)))
                else:
                    stack.extend(part.named_children)
            file.taken.append((node, module, tuple(found), names))
        for node in file.source.of_kind("call_expression"):
            function, given = node.child_by_field_name("function"), node.child_by_field_name("arguments")
            if function is None or given is None or _text(function) not in ("require", "import") or not given.named_children:
                continue
            found = self._script(file.path, _text(given.named_children[0]).strip("\"'`"))
            if not found:
                continue
            holder = node.parent
            while holder is not None and holder.type in ("await_expression", "parenthesized_expression"):
                holder = holder.parent
            name = holder.child_by_field_name("name") if holder is not None and holder.type == "variable_declarator" else None
            file.taken.append((node, _text(name) if name is not None and name.type == "identifier" else "", tuple(found), []))


def _default(at: int) -> str:
    return f"module_{at}_"


def _edits(file: _File, at: int, numbers: dict[str, int], files: dict[str, _File], other: dict[tuple[str, str], str]) -> Iterator[tuple[int, int, str]]:
    """`(start, end, text)` for each place of a file that is written otherwise in the joined text."""
    modules: dict[str, str] = {}  # what a module is called here
    gone: dict[tuple[int, int], list[str]] = {}
    calls = set()
    for node, module, found, names in file.taken:
        there = [one for one in found if one in files]
        if not there:
            continue
        one = files[there[0]]
        if node.type == "call_expression":
            yield node.start_byte, node.end_byte, _default(numbers[one.path])  # one name, however often it is asked for: `_link` writes what it holds once
            calls.add((node.start_byte, node.end_byte))
            continue
        if module:
            modules[module] = one.path
        said = gone.setdefault((node.start_byte, node.end_byte), [])
        for name, here in names:
            if file.script and (name == "default" or one.whole and name not in one.names):
                said.append(f"var {here} = {_default(numbers[one.path])}{'' if name == 'default' else '.' + name}")
            elif (true := other.get((one.path, name), name)) != (mine := other.get((file.path, here), here)):
                said.append(f"{'var ' if file.script else ''}{mine} = {true}")
    for (start, end), said in gone.items():
        yield start, end, ("; ".join(said) or ("" if file.script else "pass")) + "\n" * file.text.count(b"\n", start, end)
    mine = {name: new for (path, name), new in other.items() if path == file.path}
    done: set[tuple[int, int]] = set()
    if modules or file.script:
        for node in file.source.of_kind("attribute", "member_expression"):
            held, key = node.child_by_field_name("object"), node.child_by_field_name("attribute" if not file.script else "property")
            if held is None or key is None:
                continue
            what = _text(held)
            if what in modules:
                name = _text(key)
                there = modules[what]
                new = f"{_default(numbers[there])}.{name}" if files[there].whole and name not in files[there].names else other.get((there, name), name)
            elif file.script and what in ("exports", "module.exports"):
                new = other.get((file.path, _text(key)), _text(key))
            elif file.script and what == "module" and _text(key) == "exports":
                new = _default(at)
            else:
                continue
            if node.parent is not None and node.parent.type in ("attribute", "member_expression") and _text(node) in modules or what == "module" and node.parent is not None and node.parent.type == "member_expression":
                continue
            done.add((held.start_byte, held.end_byte))
            yield node.start_byte, node.end_byte, new
    if file.script:
        for node in file.source.of_kind("export_statement"):
            if (node.start_byte, node.end_byte) in gone:
                continue
            inner = node.child_by_field_name("declaration") or node.child_by_field_name("value")
            if inner is None:
                yield node.start_byte, node.end_byte, "\n" * file.text.count(b"\n", node.start_byte, node.end_byte)
                continue
            head = file.text[node.start_byte:inner.start_byte]
            yield node.start_byte, inner.start_byte, (f"var {_default(at)} = " if b"default" in head else "") + "\n" * head.count(b"\n")
    if mine:
        for node in file.source.of_kind("identifier", "shorthand_property_identifier"):
            name = _text(node)
            if name in mine and (node.start_byte, node.end_byte) not in done:
                if node.parent is not None and node.parent.type == "keyword_argument" and node.parent.child_by_field_name("name") == node:
                    continue
                yield node.start_byte, node.end_byte, mine[name] if node.type == "identifier" else f"{name}: {mine[name]}"


def _written(file: _File, edits: Iterable[tuple[int, int, str]]) -> str:
    out, at = [], 0
    for start, end, text in sorted(edits, key=lambda edit: (edit[0], -edit[1])):
        if start < at:  # inside a place that is written anew
            continue
        out.extend((file.text[at:start], text.encode("utf-8", "surrogatepass")))
        at = end
    out.append(file.text[at:])
    return b"".join(out).decode("utf-8", "replace")


def _joins(held: _Package, root: str) -> tuple[list[_File], bool]:
    """A program and what it needs, each file behind what it needs itself; and whether a bound left one out."""
    order: list[_File] = []
    seen: set[str] = set()
    done: set[str] = set()
    size, past, circle = 0, False, False
    pending: list[tuple[str, bool]] = [(root, False)]
    while pending:
        path, ready = pending.pop()
        file = held.file(path)
        if file is None:
            continue
        if ready:
            done.add(path)
            order.append(file)
            continue
        if path in seen:
            circle = circle or path not in done
            continue
        seen.add(path)
        size += len(file.text)
        if len(seen) > FILES or size > LETTERS:
            past = True
            if path != root:
                continue
        pending.append((path, True))
        pending.extend((need, False) for need in reversed(file.needs))
    return (order * 2 if circle and 2 * size <= LETTERS else order), past  # files that need each other: once more, when all names are there


def programs(package: Package) -> tuple[Linked, ...]:
    """The joined programs of the package, made once for each package or view."""
    made: tuple[Linked, ...] | None = package.shared.get("linked_programs")
    if made is None:
        made = package.shared["linked_programs"] = tuple(_programs(package))
    return made


def _programs(package: Package) -> Iterator[Linked]:
    by_path: dict[str, list[textmap.Source]] = {}
    for source in textmap.sources(package):
        if source.is_tree and not source.doubtful and source.lang != "bash" and source.path.lower().endswith(_ENDINGS):
            by_path.setdefault(source.path, []).append(source)
    held = _Package(each[0] for each in by_path.values() if len(each) == 1 and each[0].first_line == 1)
    importers = [path for path in held.sources if _IMPORTS.search(held.sources[path].text) is not None]
    needed: set[str] = set()
    for path in importers:
        file = held.file(path)
        needed.update(file.needs if file is not None else ())
    own = {path for path in held.sources if _OWN.search(held.sources[path].text) is not None and (file := held.file(path)) is not None and file.script and file.given}
    if not needed and not own:
        return
    covered: set[str] = set()
    left = ALL
    for path in [*(one for one in importers if one not in needed), *(one for one in importers if one in needed), *sorted(own)]:  # the second: files that import each other
        if path in covered:
            continue
        order, past = _joins(held, path)
        covered.update(file.path for file in order)
        if len(order) < 2 and path not in own:
            continue
        size = sum(len(file.text) for file in order)
        left -= size
        if package.meter is not None:
            package.meter.tick(4 * size, path)
        if left < 0:
            yield Linked(path, held.sources[path], ((path, 1),), True)
            return
        yield _link(package, path, order, past)


def _link(package: Package, path: str, order: list[_File], past: bool) -> Linked:
    files = {file.path: file for file in order}
    numbers = {file.path: at for at, file in enumerate(order, 1)}
    first: dict[str, str] = {}
    other: dict[tuple[str, str], str] = {}
    for file in order:
        for name in sorted(file.names):
            if first.setdefault(name, file.path) != file.path:
                other[file.path, name] = f"{name}_{numbers[file.path]}_"
    asked = {found[0] for file in order for node, _module, found, _names in file.taken if node.type == "call_expression"}
    rows: list[str] = []
    places: list[tuple[str, int]] = []
    for file in order:
        text = _written(file, _edits(file, numbers[file.path], numbers, files, other)).split("\n")
        rows.extend(text)
        places.extend((file.path, line) for line in range(1, len(text) + 1))
        if file.path in asked and not file.whole:
            rows.append(f"var {_default(numbers[file.path])} = {{" + ", ".join(f"{name}: {other.get((file.path, name), name)}" for name in sorted(file.given or file.names)) + "};")
            places.append((file.path, len(text)))
    lang = next((file.source.lang for file in order if file.source.lang in ("typescript", "tsx")), order[-1].source.lang)
    return Linked(path, textmap.Source(path, lang, lang, "\n".join(rows), 1, package.meter), tuple(places), past)
