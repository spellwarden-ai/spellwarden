"""1.49.0: a payload that a script holds as encoded text, decodes and runs, read over the whole file. SW-SKL-004's own test reads
one command at a time, so a script that decodes on one line and runs the result on another passed it. `loader_lines` follows the
value: an encoded literal of the file (`_ENOUGH` characters or more, in one piece or in several), through assignments, calls and
returns, into a decoder, and from there into something that runs code. Only a value that provably comes from such a literal and was
decoded is reported; a file that merely holds an encoded text, a decoder and an `eval` is not.

JavaScript, TypeScript and Python are read, on the syntax trees of `textparse`. Every node of a tree has one state, nothing, encoded
or decoded, that only grows, and passes it to its parent and to the uses of the name it is bound to, so the reading is linear in the
size of the file. It has no recursion. A name is looked up in its scope, since a bundled file uses the same short names for
everything.

What it does not follow: a payload read from another file or from the network, a value written to disk and started from there, and a
name built at run time."""
from __future__ import annotations

import heapq
import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.deadline import Meter
from spellwarden_scan.rules import textparse

_ENOUGH = 200  # characters of encoded text (or bytes written as numbers or escapes, four characters each) that make a payload
_PIECE = 40  # a shorter literal is a word or a name, not a piece of an encoded text
_ENCODED, _DECODED = 1, 2

_RUN = re.compile(r"[A-Za-z0-9+/_=-]{200,}")
_WHOLE = re.compile(r"[A-Za-z0-9+/_=\s-]*\Z")
_ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}|\\[0-7]{3}")
_QUOTED = re.compile(r"[\"'`]([A-Za-z0-9+/_=-]{40,})[\"'`\\]")
_NUMBERS = re.compile(r"(?:\b(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){49}")

JAVASCRIPT = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript",
              ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx"}
PYTHON = {".py": "python", ".pyw": "python"}

_JS_DECODES = re.compile(r"\batob\b|[\"'`](?:base64url|base64|hex)[\"'`]|(?i:inflate|gunzip|unzip|decompress)|fromCharCode|"
                         r"fromCodePoint|Uint8Array|Buffer")
_JS_RUNS = re.compile(r"\beval\b|\bFunction\b|runIn(?:This|New)?Context|compileFunction|\bScript\b|\b_compile\b|\bexecSync\b|"
                      r"\bexecFile|\bspawn|\bexec\b|data:")
_PY_DECODES = re.compile(r"decode|unhexlify|fromhex|decompress|\bbytes\b|\bbytearray\b|\bchr\b|marshal")
_PY_RUNS = re.compile(r"\bexec\b|\beval\b|FunctionType|\bsubprocess\b|\bos\s*\.\s*(?:system|popen)")

_JS_DECODERS = frozenset({"atob", "inflateSync", "inflateRawSync", "gunzipSync", "unzipSync", "brotliDecompressSync",
                          "zstdDecompressSync", "inflate", "inflateRaw", "gunzip", "ungzip", "unzip", "brotliDecompress",
                          "decompress", "decompressSync", "decompressFromBase64", "fromCharCode", "fromCodePoint", "Uint8Array",
                          "Buffer"})
_JS_ENCODINGS = re.compile(r"[\"'`](?:base64url|base64|hex)[\"'`]\Z")
_JS_RUNNERS = frozenset({"eval", "Function", "runInThisContext", "runInNewContext", "runInContext", "compileFunction", "Script",
                         "_compile"})
_JS_STARTERS = frozenset({"execSync", "execFile", "execFileSync", "spawn", "spawnSync"})  # `exec` only as a plain name
_PY_DECODERS = frozenset({"b64decode", "standard_b64decode", "urlsafe_b64decode", "b32decode", "b16decode", "b85decode",
                          "a85decode", "decodebytes", "decodestring", "unhexlify", "a2b_base64", "a2b_hex", "fromhex", "decompress",
                          "bytes", "bytearray", "chr", "loads"})
_PY_STARTERS = frozenset({"system", "popen", "run", "Popen", "call", "check_call", "check_output", "getoutput",
                          "getstatusoutput"})

_FUNCTIONS = frozenset({"function_declaration", "function_expression", "function", "arrow_function", "method_definition",
                        "generator_function", "generator_function_declaration", "function_definition", "lambda"})
_SCOPES = _FUNCTIONS | {"program", "module", "statement_block", "for_statement", "for_in_statement", "catch_clause"}
# what a value does not pass through: a statement is no value, and a comparison or a test says something about one
_STOPS = frozenset({"program", "module", "statement_block", "expression_statement", "block", "class_body", "class_declaration",
                    "class_definition", "if_statement", "while_statement", "for_statement", "for_in_statement", "switch_statement",
                    "try_statement", "lexical_declaration", "variable_declaration", "comparison_operator", "not_operator",
                    "return_statement", "formal_parameters", "parameters", "type_annotation", "export_statement", "import_statement",
                    "with_statement", "do_statement", "else_clause", "elif_clause", "decorator", "statement"})
_COMPARES = frozenset({"==", "===", "!=", "!==", "<", ">", "<=", ">=", "in", "instanceof"})
_NO_VALUE = frozenset({"length", "byteLength", "size"})
_STRINGS = frozenset({"string", "template_string"})
_ARRAYS = frozenset({"array", "list", "tuple"})
_NAMES = frozenset({"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"})
_CALLS = frozenset({"call_expression", "call", "new_expression"})
_MEMBERS = frozenset({"member_expression", "attribute", "subscript_expression", "subscript"})
_ADDS = frozenset({"augmented_assignment_expression", "augmented_assignment"})
_ASSIGNS = _ADDS | {"assignment_expression", "assignment", "for_in_statement", "for_statement", "for_in_clause"}
_DECLARING = _FUNCTIONS | {"variable_declarator", "for_in_statement", "catch_clause", "assignment", "augmented_assignment",
                           "for_statement", "for_in_clause", "named_expression", "as_pattern_target", "global_statement",
                           "nonlocal_statement"}
_JOINS = _ARRAYS | {"binary_expression", "binary_operator", "parenthesized_expression", "concatenated_string", "call_expression",
                    "call", "arguments", "argument_list"} | _MEMBERS
_CLASSES = frozenset({"class_declaration", "class", "class_definition"})
_SELVES = frozenset({"this", "self", "cls"})
_MEASURES = frozenset({"len", "isinstance", "print"})
# of a pattern, the field that holds what it binds; and the patterns whose every part binds
_PATTERN_PART = {"assignment_pattern": "left", "object_assignment_pattern": "left", "pair_pattern": "value",
                 "default_parameter": "name", "typed_default_parameter": "name", "required_parameter": "pattern",
                 "optional_parameter": "pattern", "variable_declarator": "name"}
_PATTERNS = frozenset({"array_pattern", "object_pattern", "rest_pattern", "pattern_list", "tuple_pattern", "list_pattern",
                       "list_splat_pattern", "dictionary_splat_pattern", "as_pattern_target", "parenthesized_expression",
                       "formal_parameters", "parameters", "lambda_parameters", "variable_declaration", "lexical_declaration"})


def _written(node: Any) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _worth(text: str) -> bool:
    """The file holds enough encoded text to be worth a syntax tree."""
    if _RUN.search(text) or _NUMBERS.search(text):
        return True
    total = 0
    for piece in _QUOTED.finditer(text):
        total += len(piece[1])
        if total >= _ENOUGH:
            return True
    escapes = 0
    for _ in _ESCAPE.finditer(text):
        escapes += 4
        if escapes >= _ENOUGH:
            return True
    return False


class _Reading:
    """One file. The tree is walked once, for its scopes and for lists of the few kinds of node that matter; from then on only what
    an encoded text reaches is looked at (`_onward`), so a large bundle with one such text in it costs little more than its parse."""

    def __init__(self, root: Any, python: bool, meter: Meter | None, path: str) -> None:
        self.python = python
        self.meter = meter
        self.path = path
        self.nodes: list[Any] = []
        self.parent: list[int] = []
        self.scope: list[int] = []  # the index of the innermost scope node a node stands in
        self.at: dict[int, int] = {}  # node id -> index
        self.names: dict[int, set[str]] = {}
        self.function: dict[int, int] = {}  # scope index -> the function scope it lies in
        self.outside: set[tuple[int, str]] = set()  # `global x` and `nonlocal x` of Python
        self.strings: list[int] = []
        self.arrays: list[int] = []
        self.declaring: list[int] = []
        self.functions_at: list[int] = []
        self.identifiers: dict[bytes, list[int]] = {}
        self.members: list[int] = []
        self.weight: dict[int, int] = {}
        self.sums: dict[tuple[int, str], int] = {}
        self.state: dict[Any, int] = {}
        self.functions: dict[tuple[int, str], list[int]] = {}
        self.methods: dict[str, list[int]] = {}
        self.member_uses: dict[tuple[int, str], list[int]] | None = None
        self.classes: dict[int, int] = {}
        self.name_uses: dict[str, dict[tuple[int, str], list[int]]] = {}
        self._read(root)

    # -- the tree -------------------------------------------------------------------------------------------------------

    def _tick(self, weight: int = 1) -> None:
        if self.meter is not None:
            self.meter.tick(weight, self.path)

    def _read(self, root: Any) -> None:
        nodes, parents, scopes, at = self.nodes, self.parent, self.scope, self.at
        stack: list[tuple[Any, int, int]] = [(root, -1, 0)]
        while stack:
            node, parent, scope = stack.pop()
            index = len(nodes)
            if not index & 1023:
                self._tick(1024)
            nodes.append(node)
            parents.append(parent)
            scopes.append(scope)
            at[node.id] = index
            kind = node.type
            if kind in _NAMES:
                self.identifiers.setdefault(node.text, []).append(index)
                continue
            if kind in _STRINGS:
                self.strings.append(index)
                if kind == "string" and not self.python:
                    continue
            elif kind in _SCOPES:
                self.function[index] = index if kind in _FUNCTIONS or parent < 0 else self.function.get(scope, 0)
                self.names[index] = set()
                if kind in _FUNCTIONS:
                    self.functions_at.append(index)
                if kind in _DECLARING:
                    self.declaring.append(index)
                scope = index
            elif kind in _DECLARING:
                self.declaring.append(index)
            elif kind in _MEMBERS:
                self.members.append(index)
            elif kind in _ARRAYS:
                self.arrays.append(index)
            children = node.named_children
            children.reverse()
            stack.extend([(child, index, scope) for child in children])

    def _index(self, node: Any) -> int | None:
        return self.at.get(node.id) if node is not None else None

    def _bound(self, target: Any) -> list[Any]:
        """The names a pattern binds: every identifier of it that is no default value and no key."""
        found, stack = [], [target]
        while stack:
            node = stack.pop()
            if node is None:
                continue
            kind = node.type
            if kind in ("identifier", "shorthand_property_identifier_pattern"):
                found.append(node)
            elif kind in _PATTERN_PART:
                stack.append(node.child_by_field_name(_PATTERN_PART[kind]))
            elif kind == "typed_parameter":
                stack.extend(node.named_children[:1])
            elif kind in _PATTERNS:
                stack.extend(node.named_children)
        return found

    def _declare(self, index: int) -> None:
        node, scope = self.nodes[index], self.scope[index]
        kind = node.type
        inner = self.function.get(scope, 0)
        if kind in _FUNCTIONS:
            name = node.child_by_field_name("name")
            if name is not None and name.type == "identifier":
                self.names[inner if self.python else scope].add(_written(name))
            listed = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
            if listed is not None:
                self.names[index].update(_written(found) for found in self._bound(listed))
        elif self.python:
            if kind in ("global_statement", "nonlocal_statement"):
                self.outside.update((inner, _written(child)) for child in node.named_children)
                return
            target = node.child_by_field_name("name") if kind == "named_expression" else \
                node if kind == "as_pattern_target" else node.child_by_field_name("left")
            if target is not None:
                self.names[inner].update(_written(found) for found in self._bound(target))
        elif kind == "variable_declarator":
            holder = self.nodes[self.parent[index]]
            where = inner if holder.type == "variable_declaration" else scope
            self.names[where].update(_written(found) for found in self._bound(node.child_by_field_name("name")))
        elif kind == "for_in_statement" and node.child_by_field_name("kind") is not None:
            self.names[index].update(_written(found) for found in self._bound(node.child_by_field_name("left")))
        elif kind == "catch_clause" and node.child_by_field_name("parameter") is not None:
            self.names[index].update(_written(found) for found in self._bound(node.child_by_field_name("parameter")))

    def _key(self, scope: int, name: str) -> tuple[int, str]:
        """The scope that declares `name` as seen from `scope`; an undeclared name belongs to the whole file."""
        here = scope
        while here > 0:
            if name in self.names[here] and (here, name) not in self.outside:
                return here, name
            here = self.scope[here]
        return 0, name

    def _name_function(self, index: int) -> None:
        """What the function at `index` can be called by: its own name, the variable or the member it is assigned to."""
        node = self.nodes[index]
        name = node.child_by_field_name("name")
        above = self.nodes[self.parent[index]] if self.parent[index] >= 0 else None
        if name is not None and name.type == "identifier":
            self.functions.setdefault(self._key(self.scope[index], _written(name)), []).append(index)
            if self.python:
                self.methods.setdefault(_written(name), []).append(index)
        elif name is not None:
            self.methods.setdefault(_written(name), []).append(index)
        if above is None:
            return
        target = above.child_by_field_name("name") if above.type == "variable_declarator" else \
            above.child_by_field_name("left") if above.type in ("assignment_expression", "assignment") else None
        if target is not None and target.type == "identifier":
            self.functions.setdefault(self._key(self.scope[index], _written(target)), []).append(index)
        elif target is not None and target.type == "member_expression":
            self.methods.setdefault(_written(target.child_by_field_name("property")), []).append(index)
        elif above.type == "pair":
            self.methods.setdefault(_written(above.child_by_field_name("key")), []).append(index)

    # -- encoded text ---------------------------------------------------------------------------------------------------

    def weigh(self) -> bool:
        """The characters of encoded text in each value: a literal's own, and the sum of the pieces that a `+`, a list or a row of
        literals puts together. A child has a higher index than its parent, so the highest index first is children first. Returns
        whether any value holds `_ENOUGH`."""
        for index in self.strings:
            own = self._literal(_written(self.nodes[index]))
            if own:
                self.weight[index] = own
        for index in self.arrays:
            node = self.nodes[index]
            if node.named_child_count * 4 >= _ENOUGH:
                count = sum(child.type in ("number", "integer") for child in node.named_children)
                if count * 4 >= _ENOUGH:
                    self.weight[index] = count * 4
        waiting = [-index for index in self.weight]
        heapq.heapify(waiting)
        while waiting:
            index = -heapq.heappop(waiting)
            self._tick()
            above = self.parent[index]
            if above >= 0:
                holder = self.nodes[above]
                if holder.type in _JOINS:
                    if above not in self.weight:
                        heapq.heappush(waiting, -above)
                    self.weight[above] = self.weight.get(above, 0) + self.weight[index]
                elif holder.type in _ADDS and self._is(holder, "right", index):  # `text += "..."`, put together line by line
                    for name in self._target(holder.child_by_field_name("left"), self.scope[above]):
                        self.sums[name] = self.sums.get(name, 0) + self.weight[index]
        return any(weight >= _ENOUGH for weight in (*self.weight.values(), *self.sums.values()))

    def _literal(self, text: str) -> int:
        if self.python:
            text = text.lstrip("rRbBuUfF")
        body = text.strip("\"'`")
        if len(body) < _PIECE:
            return 0
        if _WHOLE.match(body):
            return len(body)
        if self.python and (escapes := 4 * sum(1 for _ in _ESCAPE.finditer(body))) >= _PIECE:
            return escapes
        return _ENOUGH if _RUN.search(body) else 0

    # -- where a state goes ---------------------------------------------------------------------------------------------

    def _is(self, holder: Any, name: str, index: int) -> bool:
        child = holder.child_by_field_name(name)
        return child is not None and self.at.get(child.id) == index

    def _target(self, node: Any, scope: int) -> list[tuple[int, str]]:
        """The names a value assigned to `node` belongs to; `a.b = x` is the name `a.b`, never all of `a`."""
        if node is None:
            return []
        if node.type in _MEMBERS:
            name = self._member(node, scope)
            return [name] if name is not None else []
        return [self._key(scope, _written(found)) for found in self._bound(node)]

    def _member(self, node: Any, scope: int) -> tuple[int, str] | None:
        """The name `a.b` or `a["b"]`, for a plain `a`."""
        held = node.child_by_field_name("object") or node.child_by_field_name("value")
        name = node.child_by_field_name("property") or node.child_by_field_name("attribute") \
            or node.child_by_field_name("index") or node.child_by_field_name("subscript")
        if held is None or name is None or held.type not in ("identifier", "this"):
            return None
        holder = _written(held)
        owner = self._class_of(scope) if holder in _SELVES else self._key(scope, holder)[0]
        return owner, holder + "." + _written(name).strip("\"'`")

    def _class_of(self, scope: int) -> int:
        """The class a scope lies in, or the whole file: what `this` and `self` stand for."""
        passed, here = [], scope
        while here > 0 and here not in self.classes and self.nodes[here].type not in _CLASSES:
            passed.append(here)
            here = self.parent[here]
        found = self.classes.get(here, max(here, 0))
        for index in passed:
            self.classes[index] = found
        return found

    def _called(self, node: Any) -> tuple[Any, str, bool]:
        """`(callee, its last name, whether it is a plain name)` of a call or a `new`."""
        callee = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        while callee is not None and callee.type in ("parenthesized_expression", "sequence_expression") and callee.named_child_count:
            callee = callee.named_children[-1]  # `(0, eval)(x)`
        if callee is None:
            return None, "", False
        if callee.type in ("member_expression", "attribute"):
            return callee, _written(callee.child_by_field_name("property") or callee.child_by_field_name("attribute")), False
        return callee, _written(callee) if callee.type in ("identifier", "import") else "", True

    @staticmethod
    def _arguments(node: Any) -> list[Any]:
        listed = node.child_by_field_name("arguments")
        return [] if listed is None else [child for child in listed.named_children if child.type != "comment"]

    def _onward(self, source: Any) -> Iterator[Any]:
        """What takes the state of `source`: a node (its index) or a name (its scope and text)."""
        if isinstance(source, tuple):
            yield from self._used(source)
            return
        node, above, scope = self.nodes[source], self.parent[source], self.scope[source]
        if node.type in _FUNCTIONS:  # its state is what it gives back
            name = node.child_by_field_name("name")
            if name is not None and name.type == "identifier":
                yield self._key(scope, _written(name))
        if above < 0:
            return
        holder = self.nodes[above]
        kind = holder.type
        if kind in ("return_statement", "yield_expression", "yield") or (kind == "expression_list" and self.nodes[
                self.parent[above]].type == "return_statement"):
            yield self.function.get(scope, 0)
        if kind in ("arrow_function", "lambda") and self._is(holder, "body", source):
            yield above
        elif kind == "variable_declarator" and self._is(holder, "value", source):
            yield from self._target(holder.child_by_field_name("name"), scope)
        elif kind in _ASSIGNS and self._is(holder, "right", source):
            yield from self._target(holder.child_by_field_name("left"), above if above in self.names else scope)
        elif kind == "named_expression" and self._is(holder, "value", source):
            yield from self._target(holder.child_by_field_name("name"), scope)
        elif kind == "as_pattern" and holder.named_child_count > 1 and holder.named_children[0].id == node.id:
            yield from self._target(holder.named_children[-1], scope)
        elif kind == "pair" and self._is(holder, "value", source):
            yield from self._entry(above, _written(holder.child_by_field_name("key")))
        elif node.type == "shorthand_property_identifier":
            yield from self._entry(source, _written(node))
        elif kind in ("arguments", "argument_list"):
            yield from self._passed(self.nodes[self.parent[above]], node, scope)
        elif kind == "keyword_argument" and self._is(holder, "value", source):
            listed = self.parent[above]
            if listed >= 0 and self.nodes[listed].type == "argument_list":
                yield from self._passed(self.nodes[self.parent[listed]], holder, scope)
        elif kind in _CALLS and node.type in ("member_expression", "attribute"):  # `list.map(x => ...)`
            yield from self._callbacks(holder)
        # a value is part of the value it stands in
        if kind not in _STOPS and kind not in _FUNCTIONS and not self._apart(node, holder):
            yield above

    def _entry(self, index: int, key: str) -> Iterator[tuple[int, str]]:
        """`{key: value}` given to a name `a` is the name `a.key`: one entry of an object says nothing about the others."""
        written = self.parent[index]
        above = self.parent[written] if written >= 0 else -1
        if above < 0:
            return
        holder = self.nodes[above]
        target = holder.child_by_field_name("name") if holder.type == "variable_declarator" else \
            holder.child_by_field_name("left") if holder.type in _ASSIGNS else None
        if target is not None and target.type == "identifier":
            name = _written(target)
            yield self._key(self.scope[above], name)[0], name + "." + key.strip("\"'`")

    def _used(self, key: tuple[int, str]) -> Iterator[int]:
        """The places that name `key`."""
        owner, name = key
        if "." in name:
            if self.member_uses is None:
                self.member_uses = {}
                for index in self.members:
                    self._tick()
                    found = self._member(self.nodes[index], self.scope[index])
                    if found is not None:
                        self.member_uses.setdefault(found, []).append(index)
            yield from self.member_uses.get(key, ())
            return
        if name not in self.name_uses:  # once per name: a bundle uses a short one in thousands of scopes
            grouped: dict[tuple[int, str], list[int]] = {}
            for index in self.identifiers.get(name.encode("utf-8", "surrogatepass"), ()):
                self._tick()
                if self.nodes[index].type != "shorthand_property_identifier_pattern":
                    grouped.setdefault(self._key(self.scope[index], name), []).append(index)
            self.name_uses[name] = grouped
        yield from self.name_uses[name].get(key, ())

    def _apart(self, node: Any, holder: Any) -> bool:
        """`node` is written inside `holder` and is no part of its value: a key, a condition, a side of a comparison, an argument of
        a call that only measures, or the size of something."""
        kind = holder.type
        if kind == "ternary_expression":
            return node.id == holder.child_by_field_name("condition").id
        if kind == "binary_expression":
            operator = _written(holder.child_by_field_name("operator"))
            return operator in _COMPARES or (operator == "&&" and holder.child_by_field_name("left").id == node.id)
        if kind == "sequence_expression":  # `a, b` is `b`
            return holder.named_children[-1].id != node.id
        if kind in ("arguments", "argument_list"):  # what a function of this file gives back is that function's own state
            return bool(self._reached(self.nodes[self.parent[self.at[holder.id]]], self.scope[self.at[holder.id]]))
        if kind == "unary_expression":
            return True
        if kind in ("object", "dictionary"):  # `_entry` names what an entry is
            return True
        if kind in ("pair", "keyword_argument"):
            key = holder.child_by_field_name("key") or holder.child_by_field_name("name")
            return key is not None and key.id == node.id
        if kind in ("member_expression", "attribute"):
            name = holder.child_by_field_name("property") or holder.child_by_field_name("attribute")
            return name is not None and (name.id == node.id or _written(name) in _NO_VALUE)
        if kind in ("subscript_expression", "subscript"):
            held = holder.child_by_field_name("object") or holder.child_by_field_name("value")
            return held is None or held.id != node.id
        if kind in ("variable_declarator", "for_in_clause"):
            return True
        if kind in _ASSIGNS or kind == "named_expression":
            value = holder.child_by_field_name("right") or holder.child_by_field_name("value")
            return value is None or value.id != node.id
        if kind in _CALLS:
            callee, name, _plain = self._called(holder)
            # `WebAssembly` runs no script
            return name in _MEASURES or (callee is not None and _written(callee).startswith("WebAssembly."))
        return False

    def _passed(self, call: Any, argument: Any, scope: int) -> Iterator[tuple[int, str]]:
        """An argument of a call to a function of this file is that function's parameter; beside a function written as an argument it
        is that one's (`run(text, code => ...)`)."""
        if call.type not in _CALLS:
            return
        plain = self._called(call)[2]
        position = next((place for place, other in enumerate(self._arguments(call)) if other.id == argument.id), None)
        keyword = _written(argument.child_by_field_name("name")) if argument.type == "keyword_argument" else None
        for function in self._reached(call, scope):
            names = self._parameters(function)
            if self.python and not plain and names and names[0] and names[0][0][1] in ("self", "cls"):
                names = names[1:]
            if keyword is not None:
                yield from (bound for row in names for bound in row if bound[1] == keyword)
            elif position is not None and position < len(names):
                yield from names[position]
        if argument.type not in _FUNCTIONS:
            yield from self._callbacks(call)

    def _reached(self, call: Any, scope: int) -> list[int]:
        """The functions of this file that a call calls."""
        if call.type not in _CALLS:
            return []
        callee, name, plain = self._called(call)
        if callee is not None and callee.type in _FUNCTIONS:
            return [self.at[callee.id]]
        if plain:
            return self.functions.get(self._key(scope, name), []) if name else []
        found = self.methods.get(name, []) if name else []
        return found if len(found) == 1 else []  # a name several objects use says nothing about which one is called

    def _callbacks(self, call: Any) -> Iterator[tuple[int, str]]:
        for argument in self._arguments(call):
            if argument.type in _FUNCTIONS:
                for row in self._parameters(self.at[argument.id]):
                    yield from row

    def _parameters(self, function: int) -> list[list[tuple[int, str]]]:
        node = self.nodes[function]
        listed = node.child_by_field_name("parameters")
        single = node.child_by_field_name("parameter")
        each = [single] if single is not None else [] if listed is None else \
            [child for child in listed.named_children if child.type != "comment"]
        return [[(function, _written(found)) for found in self._bound(child)] for child in each]

    # -- the answer -----------------------------------------------------------------------------------------------------

    def _decodes(self, node: Any) -> bool:
        if node.type not in _CALLS:
            return False
        callee, name, _plain = self._called(node)
        if self.python:
            if name == "decode":  # `codecs.decode(x, "hex")`, not `x.decode("utf-8")`
                return _written(callee).startswith("codecs.")
            return name in _PY_DECODERS
        if name in _JS_DECODERS or (name == "from" and _written(callee.child_by_field_name("object")) in ("Buffer", "Uint8Array")):
            return True
        return name not in ("toString", "digest") and any(
            argument.type == "string" and _JS_ENCODINGS.match(_written(argument)) for argument in self._arguments(node))

    def settle(self) -> None:
        """Every state, from the encoded texts on. A state only grows, so each node is passed on at most twice."""
        for index in self.declaring:
            self._tick()
            self._declare(index)
        for index in self.functions_at:
            self._tick()
            self._name_function(index)
        if not self.weigh():
            return
        waiting: list[Any] = []

        def raise_to(target: Any, state: int) -> None:
            held = self.state.get(target, 0)
            if held < state:
                if state == _ENCODED and isinstance(target, int) and self._decodes(self.nodes[target]):
                    state = _DECODED
                self.state[target] = state
                waiting.append(target)

        for found in (self.weight, self.sums):
            for target, weight in found.items():
                if weight >= _ENOUGH:
                    raise_to(target, _ENCODED)
        while waiting:
            source = waiting.pop()
            state = self.state[source]
            for target in self._onward(source):
                self._tick()
                raise_to(target, state)

    def runs(self) -> Iterator[int]:
        """The line of every call that runs a decoded value."""
        for index, state in self.state.items():
            if state != _DECODED or not isinstance(index, int) or self.parent[index] < 0:
                continue
            listed = self.nodes[self.parent[index]]
            if listed.type not in ("arguments", "argument_list"):
                continue
            node = self.nodes[self.parent[self.parent[index]]]
            if node.type in _CALLS and any(argument.id == self.nodes[index].id for argument in self._judged(node)):
                yield node.start_point[0] + 1

    def _judged(self, node: Any) -> list[Any]:
        """The arguments of a call that it runs as code or as a command."""
        callee, name, plain = self._called(node)
        arguments = self._arguments(node)
        if self.python:
            if name == "FunctionType" or (name in ("exec", "eval") and (plain or _written(callee).startswith(
                    ("builtins.", "__builtins__.")))):
                return arguments[:1]
            if name in _PY_STARTERS and not plain and _written(callee).split(".")[0] in ("os", "subprocess"):
                return [argument for argument in arguments[:1] if argument.type != "keyword_argument"]
            return []
        if name == "Function":
            return arguments
        if name in _JS_RUNNERS or name == "import":
            return arguments[:1]
        return arguments[:2] if name in _JS_STARTERS or (name == "exec" and plain) else []


def grammar_of(path: str) -> str | None:
    """The grammar `loader_lines` reads a file of this name with, or None."""
    suffix = path[path.rfind("."):].lower() if "." in path.rpartition("/")[2] else ""
    return JAVASCRIPT.get(suffix) or PYTHON.get(suffix)


def can_hold(path: str, content: bytes) -> bool:
    """Whether a file can hold such a payload at all, from its text alone: what a caller asks before it keeps a file."""
    grammar = grammar_of(path)
    return grammar is not None and _candidate(content.decode("utf-8", "replace"), grammar == "python")


def _candidate(text: str, python: bool) -> bool:
    decodes, runs = (_PY_DECODES, _PY_RUNS) if python else (_JS_DECODES, _JS_RUNS)
    return decodes.search(text) is not None and runs.search(text) is not None and _worth(text)


def loader_lines(text: str, grammar: str, path: str, meter: Meter | None = None) -> list[int]:
    """The lines of `text` that run a payload the text itself holds encoded, sorted, each once."""
    python = grammar == "python"
    if not _candidate(text, python):
        return []
    reading = _Reading(textparse.parse(grammar, text, path, meter), python, meter, path)
    reading.settle()
    return sorted(set(reading.runs()))


__all__ = ["JAVASCRIPT", "PYTHON", "can_hold", "grammar_of", "loader_lines"]
