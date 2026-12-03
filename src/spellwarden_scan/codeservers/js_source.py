"""MCP servers declared in JavaScript and TypeScript source (engine 1.31.0, spec 6.2 to 6.4), parsed with tree-sitter, which is
imported here at the first JS/TS file and nowhere else (spec 4.2). tree-sitter recovers from syntax errors: a file whose error
regions name no declaration class and lie in no declaration is read (such a region cannot hide a declaration or a part of one);
a region that names a class, lies inside a declaration or a value one uses, or splits one (the class on the line beside it
outside a declaration read whole, or called in the wrong form), makes the file unread. Pure: the parser reads the bytes it is
given."""
from __future__ import annotations

import bisect
import re
from collections import Counter
from typing import Any

from spellwarden_scan.codeservers import _entries as E
from spellwarden_scan.codeservers._values import COMPUTED, Arr, EnvText, Obj
from spellwarden_scan.deadline import Deadline

MAX_HOPS = 8  # names followed to resolve one value (spec 6.3)
MAX_DEPTH = 64  # nesting of a literal read; deeper is computed
MAX_VALUE_ITEMS = 1_000_000  # items the values of one file expand to through names; past it the file is unread (security flag 1)
DECLARATION_NAMES = ("MultiServerMCPClient", "MCPAdapter", "MCPServerStdio", "MCPServerStreamableHttp", "MCPServerSSE",
                     "hostedMcpTool")
# module -> (framework, the declarations it exports); `@openai/agents` re-exports `@openai/agents-core`
_MODULES: dict[str, tuple[str, tuple[str, ...]]] = {
    "@langchain/mcp-adapters": ("@langchain/mcp-adapters", ("MultiServerMCPClient", "MCPAdapter")),
    "@openai/agents": ("@openai/agents", ("MCPServerStdio", "MCPServerStreamableHttp", "MCPServerSSE", "hostedMcpTool")),
    "@openai/agents-core": ("@openai/agents", ("MCPServerStdio", "MCPServerStreamableHttp", "MCPServerSSE", "hostedMcpTool")),
}
_TRANSPORTS = {"stdio": "stdio", "http": "http", "sse": "sse"}  # `@langchain/mcp-adapters` 2.x accepts these three only
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_WRAPPERS = ("parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression")
# What changes a value in place (plan decision P14): the Array methods that do, and the functions that change the object given as
# their first argument. A name declared once and changed so, by a property assignment or by `delete`, is computed.
_MUTATORS = frozenset({"push", "pop", "shift", "unshift", "splice", "sort", "reverse", "fill", "copyWithin"})
_OBJECT_MUTATORS = frozenset({"Object.assign", "Object.defineProperty", "Object.defineProperties", "Object.setPrototypeOf",
                              "Reflect.set", "Reflect.defineProperty", "Reflect.deleteProperty", "Reflect.setPrototypeOf"})
# What a value may be passed to without being changed (security flag 2): any other call may change an object or an array it is
# given, so a name declared once with one and passed to it is computed
_READING_FUNCTIONS = frozenset({
    "console.log", "console.info", "console.warn", "console.error", "console.debug", "console.dir", "console.table",
    "JSON.stringify", "String", "Number", "Boolean", "Array.isArray", "Array.from", "Object.keys", "Object.values",
    "Object.entries", "structuredClone", "parseInt", "parseFloat", "encodeURIComponent", "isNaN"})
_READING_METHODS = frozenset({"join", "includes", "indexOf", "startsWith", "endsWith", "concat", "slice", "toString", "get",
                              "has", "debug", "info", "warn", "error", "log"})
_LANGUAGES: dict[str, Any] = {}
_IDENTIFIERS = frozenset({"identifier", "property_identifier", "shorthand_property_identifier",
                          "shorthand_property_identifier_pattern", "type_identifier", "private_property_identifier"})
_IDENTIFIER_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})")


class _TooLarge(Exception):
    """The values of one file expand through once-declared names past `MAX_VALUE_ITEMS` items: unread (security flag 1)."""


class _Expired(Exception):
    """The scan's deadline passed while one file was read (r1:F2): the file is unread, never half judged."""


class _Unread(Exception):
    """A value that a declaration uses holds a part the parser could not read; `line` is where the value starts."""

    def __init__(self, line: int) -> None:
        super().__init__(line)
        self.line = line


def _parser(path: str):
    import tree_sitter  # here, not at the top: `import spellwarden_scan` never loads the C extension (spec 4.2)

    suffix = path.rsplit(".", 1)[-1].lower()
    kind = "typescript" if suffix in ("ts", "mts", "cts") else "tsx" if suffix == "tsx" else "javascript"
    if kind not in _LANGUAGES:
        if kind == "javascript":
            import tree_sitter_javascript

            _LANGUAGES[kind] = tree_sitter.Language(tree_sitter_javascript.language())
        else:
            import tree_sitter_typescript

            grammar = tree_sitter_typescript.language_typescript if kind == "typescript" else tree_sitter_typescript.language_tsx
            _LANGUAGES[kind] = tree_sitter.Language(grammar())
    return tree_sitter.Parser(_LANGUAGES[kind])


def framework_of(module: str) -> str | None:
    """The framework module `module` names, itself or a subpath of it (`@openai/agents/realtime`), else None."""
    for name in _MODULES:
        if module == name or module.startswith(name + "/"):
            return name
    return None


def _line(node) -> int:
    return node.start_point[0] + 1


def _text(node) -> str:
    """A node's text; an identifier's with its escapes undone (`MCPServer\\u0053tdio` is `MCPServerStdio`, r1:F5)."""
    text = node.text.decode("utf-8", "replace")
    if "\\" in text and node.type in _IDENTIFIERS:
        return _IDENTIFIER_ESCAPE.sub(lambda match: _codepoint(match.group(1) or match.group(2)), text)
    return text


def _dotted(node) -> str:
    """`Object.assign` of a member chain, each name with its escapes undone."""
    node = _unwrap(node)
    if node is not None and node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return f"{_dotted(node.child_by_field_name('object'))}.{_text(prop) if prop is not None else ''}"
    return _text(node) if node is not None else ""


def _unescape(sequence: str) -> str:
    body = sequence[1:]
    if body[:1] in _ESCAPES and len(body) == 1:
        return _ESCAPES[body]
    if body.startswith("u{") and body.endswith("}"):
        return _codepoint(body[2:-1])
    if body[:1] in ("u", "x") and len(body) > 1:
        return _codepoint(body[1:])
    if body.startswith(("\n", "\r", " ", " ")):
        return ""  # a line continuation
    return body


def _codepoint(digits: str) -> str:
    try:
        return chr(int(digits, 16))
    except (ValueError, OverflowError):
        return ""


def _unwrap(node):
    while node is not None and node.type in (*_WRAPPERS, "type_assertion"):
        named = node.named_children
        if not named:
            return None
        node = named[-1] if node.type == "type_assertion" else named[0]
    return node


def _string(node) -> str:
    parts: list[str] = []
    for child in node.children:
        if child.type == "string_fragment":
            parts.append(_text(child))
        elif child.type == "escape_sequence":
            parts.append(_unescape(_text(child)))
        elif child.type == "html_character_reference":
            parts.append(_text(child))
    return "".join(parts)


def _module_of(call) -> str | None:
    """The module a `require("m")` or `import("m")` call names, when it is one literal string."""
    function = call.child_by_field_name("function")
    arguments = call.child_by_field_name("arguments")
    if function is None or arguments is None or not (function.type == "import" or _text(function) == "require"):
        return None
    named = arguments.named_children
    return _string(named[0]) if len(named) == 1 and named[0].type == "string" else None


def _roots(node) -> list[str]:
    """The names a value passed to a call hands over: itself, the name a member or subscript chain starts at, and the same
    inside an array or object literal (a shorthand property included)."""
    node = _unwrap(node)
    if node is None:
        return []
    while node is not None and node.type in ("member_expression", "subscript_expression"):
        node = _unwrap(node.child_by_field_name("object"))
    if node is None:
        return []
    if node.type in ("identifier", "shorthand_property_identifier"):
        return [_text(node)]
    if node.type in ("array", "object", "spread_element"):
        return [name for child in node.named_children for name in _roots(child)]
    if node.type == "pair":
        return _roots(node.child_by_field_name("value"))
    return []


def _walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _pattern_names(node) -> list[str]:
    """The names a destructuring pattern, a parameter list or an assignment target binds (a superset: a default value's names
    count too, which only leaves a name unresolved)."""
    if node is None:
        return []
    if node.type in ("identifier", "shorthand_property_identifier_pattern"):
        return [_text(node)]
    return [_text(child) for child in _walk(node) if child.type in ("identifier", "shorthand_property_identifier_pattern")]


class _Module:
    def __init__(self, root, deadline: Deadline | None = None) -> None:
        self.counts: Counter[str] = Counter()
        self.values: dict[str, Any] = {}  # name -> the initializer of its one `const`/`let`/`var` declaration
        self.origins: dict[str, set[tuple[str, str | None]]] = {}  # name -> {(module, export or None for the module)}
        self.imported: Counter[str] = Counter()
        self.imports = False
        self.calls: list[Any] = []  # `new X(...)` and `f(...)`, in file order
        self.errors: list[Any] = []  # ERROR and MISSING nodes
        self.changed: set[str] = set()  # the names whose value the file changes in place
        self.bindings: list[tuple[int, int]] = []  # the bytes of every import statement and `require`/`import()` declarator
        self.links: list[tuple[list[str], Any]] = []  # (names bound, the expression they are bound from)
        self.pending: list[tuple[Any, Any]] = []  # `const { X: Y } = ns`: (the pattern, `ns`), resolved after the walk
        self.spent = 0  # the items read so far, a name's value counted each time it is used (security flag 1)
        self.memo: dict[tuple[str, int, int], tuple[Any, int]] = {}  # (name, hops, depth) -> its value and its items
        self.dynamic = False  # the file calls `eval` or holds a `with` statement: no name is known to hold its literal
        for index, node in enumerate(_walk(root)):
            if index % 4096 == 0:
                _check(deadline)
            self._visit(node)
        for pattern, value in self.pending:  # names destructured from a namespace of a framework module (r1:F4)
            module = self._namespace(value)
            if module in _MODULES:
                self._destructured(pattern, module, counted=True)
        self.suspects = self._suspects()
        for call in self.calls:
            self._passed(call)
        for name in sorted(self.changed):  # a change through another name of the same value or a part of it (`const b = a`
            value = _unwrap(self.values.get(name))  # or `const b = a.k`, then `b.x = v`; security flag 2)
            while value is not None and value.type in ("identifier", "member_expression", "subscript_expression"):
                while value is not None and value.type in ("member_expression", "subscript_expression"):
                    value = _unwrap(value.child_by_field_name("object"))
                if value is None or value.type != "identifier" or _text(value) in self.changed:
                    break
                self.changed.add(_text(value))
                value = _unwrap(self.values.get(_text(value)))

    def _origin(self, name: str, module: str, export: str | None, counted: bool = False) -> None:
        if not counted:
            self.counts[name] += 1
        self.imported[name] += 1
        self.origins.setdefault(name, set()).add((module, export))

    def _visit(self, node) -> None:
        kind = node.type
        if kind == "ERROR" or node.is_missing:
            self.errors.append(node)
        if kind == "import_statement":
            self.bindings.append((node.start_byte, node.end_byte))
            source = node.child_by_field_name("source")
            module = _string(source) if source is not None else ""
            framework = framework_of(module)
            self.imports = self.imports or framework is not None
            for clause in (child for child in node.children if child.type == "import_clause"):
                for part in clause.children:
                    if part.type == "identifier":
                        self._origin(_text(part), framework or module, None)
                    elif part.type == "namespace_import":
                        for name in part.named_children:
                            self._origin(_text(name), framework or module, None)
                    elif part.type == "named_imports":
                        for spec in part.named_children:
                            if spec.type != "import_specifier":
                                continue
                            name, alias = spec.child_by_field_name("name"), spec.child_by_field_name("alias")
                            export = _string(name) if name.type == "string" else _text(name)
                            self._origin(_text(alias or name), framework or module, export)
        elif kind == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            required = _unwrap(value)
            if required is not None and required.type == "await_expression":
                required = _unwrap(required.named_children[0]) if required.named_children else None
            module = _module_of(required) if required is not None and required.type == "call_expression" else None
            if module is not None:
                self.bindings.append((node.start_byte, node.end_byte))
                framework = framework_of(module) or module
                if name.type == "identifier":
                    self._origin(_text(name), framework, None)
                elif name.type == "object_pattern":
                    self._destructured(name, framework)
            elif name.type == "identifier":
                self.counts[_text(name)] += 1
                if value is not None:
                    self.values[_text(name)] = value
                    self.links.append(([_text(name)], value))
            else:
                self.counts.update(_pattern_names(name))
                if value is not None:
                    self.links.append((_pattern_names(name), value))
                    if name.type == "object_pattern" and required is not None and required.type == "identifier":
                        self.pending.append((name, required))
        elif kind == "call_expression":
            module = _module_of(node)
            if module is not None:
                self.imports = self.imports or framework_of(module) is not None
            else:
                self.calls.append(node)
                function, arguments = _unwrap(node.child_by_field_name("function")), node.child_by_field_name("arguments")
                if function is not None and function.type == "member_expression":
                    method = function.child_by_field_name("property")
                    if method is not None and _text(method) in _MUTATORS:
                        self._change(function.child_by_field_name("object"))
                    elif _dotted(function) in _OBJECT_MUTATORS and arguments is not None and arguments.named_children:
                        self._change(arguments.named_children[0])
        elif kind == "new_expression":
            self.calls.append(node)
        elif kind in ("formal_parameters", "catch_clause"):
            self.counts.update(_pattern_names(node.child_by_field_name("parameter") if kind == "catch_clause" else node))
        elif kind == "arrow_function" and node.child_by_field_name("parameter") is not None:
            self.counts.update(_pattern_names(node.child_by_field_name("parameter")))
        elif kind in ("function_declaration", "generator_function_declaration", "class_declaration", "function_expression",
                      "class", "generator_function", "abstract_class_declaration"):
            name = node.child_by_field_name("name")
            if name is not None:
                self.counts[_text(name)] += 1
                heritage = next((child for child in node.children if child.type == "class_heritage"), None)
                if heritage is not None:  # `class S extends MCPServerStdio`: S may stand for the class
                    self.links.append(([_text(name)], heritage))
        elif kind in ("assignment_expression", "augmented_assignment_expression"):
            left = node.child_by_field_name("left")
            if left is not None and left.type in ("identifier", "object_pattern", "array_pattern"):
                self.counts.update(_pattern_names(left))
                right = node.child_by_field_name("right")
                if right is not None:
                    self.links.append((_pattern_names(left), right))
            else:
                self._change(left)  # `a.b = v`, `a[k] += v`
        elif kind == "update_expression":
            argument = node.child_by_field_name("argument")
            if argument is not None and argument.type == "identifier":
                self.counts[_text(argument)] += 1
            else:
                self._change(argument)  # `a.n++`
        elif kind == "unary_expression":
            operator = node.child_by_field_name("operator")
            if operator is not None and _text(operator) == "delete":
                self._change(node.child_by_field_name("argument"))
        elif kind == "with_statement":
            self.dynamic = True
        elif kind == "for_in_statement":
            self.counts.update(_pattern_names(node.child_by_field_name("left")))
            right = node.child_by_field_name("right")
            if right is not None:
                self.links.append((_pattern_names(node.child_by_field_name("left")), right))

    def _passed(self, call) -> None:
        """A value passed to a call that may change it is changed (security flag 2): any call but a declaration and the readers
        above. A direct `eval` makes every name computed."""
        function = _unwrap(call.child_by_field_name("constructor" if call.type == "new_expression" else "function"))
        arguments = call.child_by_field_name("arguments")
        if function is None or arguments is None:
            return
        if function.type == "identifier" and _text(function) == "eval" and not self.counts["eval"]:
            self.dynamic = True
        if _dotted(function) in _READING_FUNCTIONS:
            return
        if function.type == "member_expression":
            method = function.child_by_field_name("property")
            if method is not None and _text(method) in _READING_METHODS:
                return
        try:
            if self.callee(function) is not None or self.possible_forms(function):
                return
        except _Unread:
            pass
        for argument in arguments.named_children:
            self.changed.update(_roots(argument))

    def _change(self, node) -> None:
        """Marks the name a member or subscript chain starts at (`a` of `a.b[c].d`) as changed in place."""
        node = _unwrap(node)
        while node is not None and node.type in ("member_expression", "subscript_expression"):
            node = _unwrap(node.child_by_field_name("object"))
        if node is not None and node.type == "identifier":
            self.changed.add(_text(node))

    def _destructured(self, pattern, framework: str, counted: bool = False) -> None:
        """The names `const { X: Y } = require(m)` binds to the exports of `m`; `counted` when the walk has counted them already
        (a pattern destructured from a namespace name, resolved after the walk)."""
        for part in pattern.named_children:
            if part.type == "shorthand_property_identifier_pattern":
                self._origin(_text(part), framework, _text(part), counted)
            elif part.type == "pair_pattern":
                key, value = part.child_by_field_name("key"), part.child_by_field_name("value")
                if value is not None and value.type == "identifier":
                    self._origin(_text(value), framework, _string(key) if key.type == "string" else _text(key), counted)
                elif not counted:
                    self.counts.update(_pattern_names(value))
            elif not counted:
                self.counts.update(_pattern_names(part))

    def callee(self, node, hops: int = 0) -> tuple[str, str] | None:
        """`(framework, form)` of a declaration class or function `node` names through the imports, or through a name declared
        once with an expression that names one (`const Stdio = MCPServerStdio`, `require(m).MCPServerStdio`), followed through
        at most `MAX_HOPS` names (r1:F4)."""
        node = _unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            name = _text(node)
            origin = self._imported(name)
            if origin is None:
                if self._alias(name) and hops < MAX_HOPS:
                    return self.callee(self.initializer(name), hops + 1)
                return None
            if origin[1] is None:
                return None
            module, export = origin
        elif node.type == "member_expression":
            prop = node.child_by_field_name("property")
            module = self._namespace(node.child_by_field_name("object"), hops)
            if module is None or prop is None:
                return None
            export = _text(prop)
        else:
            return None
        known = _MODULES.get(module)
        return (known[0], export) if known is not None and export in known[1] else None

    def _alias(self, name: str) -> bool:
        """A name declared once with an initializer that no import binds: it stands for its initializer."""
        return not self.origins.get(name) and self.counts[name] == 1 and name in self.values

    def _namespace(self, node, hops: int = 0) -> str | None:
        """The module an expression stands for as a whole: a namespace or default import, `require(m)`, `await import(m)`, or a
        name declared once with one of those."""
        node = _unwrap(node)
        if node is not None and node.type == "await_expression":
            node = _unwrap(node.named_children[0]) if node.named_children else None
        if node is None:
            return None
        if node.type == "call_expression":
            module = _module_of(node)
            return None if module is None else framework_of(module) or module
        if node.type != "identifier":
            return None
        name = _text(node)
        origin = self._imported(name)
        if origin is not None:
            return origin[0] if origin[1] is None else None
        if self._alias(name) and hops < MAX_HOPS:
            return self._namespace(self.initializer(name), hops + 1)
        return None

    def _suspects(self) -> dict[str, set[str]]:
        """The names that may stand for a declaration class without naming one statically (r1:F4): bound, by any binding, from
        an expression that names one other than as the class of a `new` or the function of a call (`env ? A : B`, `[A]`
        destructured, `class S extends A`, a name assigned twice), or from a name that may. Their forms, propagated through the
        names once each."""
        direct: dict[str, set[str]] = {}
        readers: dict[str, set[str]] = {}
        for names, source in self.links:
            forms: set[str] = set()
            mentioned: set[str] = set()
            self._mentions(source, forms, mentioned)
            for name in names:
                if forms:
                    direct.setdefault(name, set()).update(forms)
                for other in mentioned:
                    readers.setdefault(other, set()).add(name)
        work = list(direct)
        while work:
            name = work.pop()
            for reader in readers.get(name, ()):
                new = direct[name] - direct.get(reader, set())
                if new:
                    direct.setdefault(reader, set()).update(new)
                    work.append(reader)
        return direct

    def _mentions(self, source, forms: set[str], mentioned: set[str]) -> None:
        """The declaration classes `source` names and the names it mentions, except as the class of a `new` or the function of a
        call (their result is a server, not the class) and inside a function or a class body."""
        stack = [source]
        while stack:
            node = stack.pop()
            if node.type in ("arrow_function", "function_expression", "function", "generator_function", "class_body",
                             "statement_block"):
                continue
            if node.type in ("call_expression", "new_expression"):
                arguments = node.child_by_field_name("arguments")
                if arguments is not None:
                    stack.append(arguments)
                continue
            if node.type in ("identifier", "member_expression"):
                try:
                    found = self.callee(node)
                except _Unread:
                    found = None
                if found is not None:
                    forms.add(found[1])
                if node.type == "identifier":
                    mentioned.add(_text(node))
            stack.extend(node.children)

    def possible_forms(self, callee) -> set[str]:
        """The declaration classes a callee that names none statically may stand for (empty when it may stand for none): a name
        that may (r1:F4), an import of one beside another binding of the same name (r0:F5), and a callee with a class's own name
        whose origin is not clear (a parameter, a module not followed; security flag 3)."""
        callee = _unwrap(callee)
        forms: set[str] = set()
        if callee is None:
            return forms
        if callee.type == "identifier":
            name = _text(callee)
            forms.update(self.suspects.get(name, ()))
            forms.update(export for module, export in self.origins.get(name, ())
                         if module in _MODULES and export in _MODULES[module][1])
            tail = name
        elif callee.type == "member_expression":
            base, prop = _unwrap(callee.child_by_field_name("object")), callee.child_by_field_name("property")
            tail = _text(prop) if prop is not None else None
            if base is not None and base.type == "identifier" and tail is not None:
                forms.update(tail for module, export in self.origins.get(_text(base), ())
                             if export is None and module in _MODULES and tail in _MODULES[module][1])
        else:
            return forms
        if tail in DECLARATION_NAMES:
            forms.add(tail)
        return forms

    def local_names(self) -> list[str]:
        """The names the file binds to a declaration of a framework module (`MCPServerStdio as Stdio`) or to the module itself
        (a namespace, a default import, a whole-module `require`, where `x.MCPServerStdio` is possible). A name bound to another
        export (`Agent`, `run`) declares no server, so an error region that names it hides none (r1:F3)."""
        return sorted(name for name, origins in self.origins.items()
                      if any(module in _MODULES and (export is None or export in _MODULES[module][1])
                             for module, export in origins))

    def _imported(self, name: str) -> tuple[str, str | None] | None:
        origins = self.origins.get(name, set())
        if len(origins) == 1 and self.imported[name] == self.counts[name]:
            return next(iter(origins))
        return None

    def resolvable(self, name: str) -> bool:
        return self.counts[name] == 1 and name in self.values and name not in self.changed and not self.dynamic

    def initializer(self, name: str):
        """The initializer of a name `resolvable` accepts. One that holds an ERROR or MISSING node was read in part only, so the
        declaration that uses it cannot be judged and the file is unread (`_Unread`, plan decision P5)."""
        node = self.values[name]
        if node.has_error:
            raise _Unread(_line(node))
        return node

    def target(self, node, hops: int = 0):
        node = _unwrap(node)
        while node is not None and node.type == "identifier" and self.resolvable(_text(node)) and hops < MAX_HOPS:
            node, hops = _unwrap(self.initializer(_text(node))), hops + 1
        return node

    def value(self, node, hops: int = 0, depth: int = 0) -> Any:
        """The value an expression stands for (spec 6.3). A name's value is read once for each number of names followed and
        depth, and reused; every item counts, a reused value with all its items, so a value that expands to more than
        `MAX_VALUE_ITEMS` items through names is `_TooLarge` in bounded time (security flag 1)."""
        self.spent += 1
        if self.spent > MAX_VALUE_ITEMS:
            raise _TooLarge
        node = _unwrap(node)
        if node is None or depth > MAX_DEPTH:
            return COMPUTED
        kind = node.type
        if kind == "string":
            return _string(node)
        if kind == "number":
            return _number(_text(node))
        if kind in ("true", "false"):
            return kind == "true"
        if kind in ("null", "undefined"):
            return None
        if kind == "template_string":
            return self._template(node, hops)
        if kind == "array":
            return Arr([COMPUTED if item.type == "spread_element" else self.value(item, hops, depth + 1)
                        for item in node.named_children if item.type != "comment"], _line(node))
        if kind == "object":
            return self._object(node, hops, depth)
        if kind == "identifier":
            name = _text(node)
            if name == "undefined":
                return None
            if self.resolvable(name) and hops < MAX_HOPS:
                return self._named(name, hops + 1, depth)
            return COMPUTED
        read = self._environment(node)
        return COMPUTED if read is None else read

    def _named(self, name: str, hops: int, depth: int) -> Any:
        key = (name, hops, depth)
        if key in self.memo:
            value, items = self.memo[key]
            self.spent += items
            if self.spent > MAX_VALUE_ITEMS:
                raise _TooLarge
            return value
        before = self.spent
        value = self.value(self.initializer(name), hops, depth)
        self.memo[key] = (value, self.spent - before)
        return value

    def _object(self, node, hops: int, depth: int) -> Any:
        mapping = Obj(_line(node))
        for part in node.named_children:
            if part.type == "comment":
                continue
            if part.type == "pair":
                key = part.child_by_field_name("key")
                if key.type == "property_identifier":
                    name = _text(key)
                elif key.type == "string":
                    name = _string(key)
                elif key.type == "number":
                    name = _text(key)
                else:
                    return COMPUTED  # a computed key
                mapping[name] = self.value(part.child_by_field_name("value"), hops, depth + 1)
                mapping.lines[name] = _line(key)
            elif part.type == "shorthand_property_identifier":
                name = _text(part)
                mapping[name] = (self._named(name, hops + 1, depth + 1)
                                 if self.resolvable(name) and hops < MAX_HOPS else COMPUTED)
                mapping.lines[name] = _line(part)
            elif part.type == "method_definition":
                name_node = part.child_by_field_name("name")
                mapping[_text(name_node)] = COMPUTED
                mapping.lines[_text(name_node)] = _line(part)
            else:
                return COMPUTED  # a spread (`...base`) or anything else
        return mapping

    def _template(self, node, hops: int) -> Any:
        """A template literal of literal text and environment reads is a string with `${NAME}` for each read; any other part
        makes it computed."""
        parts: list[str] = []
        read = False
        for child in node.children:
            if child.type == "string_fragment":
                parts.append(_text(child))
            elif child.type == "escape_sequence":
                parts.append(_unescape(_text(child)))
            elif child.type == "template_substitution":
                inner = child.named_children[0] if child.named_children else None
                value = self.value(inner, hops) if inner is not None else COMPUTED
                if not isinstance(value, EnvText):
                    return COMPUTED
                parts.append(str(value))
                read = True
        return EnvText("".join(parts)) if read else "".join(parts)

    def _environment(self, node) -> Any:
        """`process.env.X` and `process.env["X"]` (a `!` is unwrapped before): `${X}`; None when `node` is no environment read.
        A `process` the file binds itself is not the environment."""
        if node.type == "member_expression":
            base, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
            key = _text(prop) if prop is not None else None
        elif node.type == "subscript_expression":
            base, index = node.child_by_field_name("object"), _unwrap(node.child_by_field_name("index"))
            key = _string(index) if index is not None and index.type == "string" else None
        else:
            return None
        base = _unwrap(base)
        if base is None or base.type != "member_expression" or self.counts["process"]:
            return None
        owner, field = _unwrap(base.child_by_field_name("object")), base.child_by_field_name("property")
        if owner is None or owner.type != "identifier" or _text(owner) != "process" or field is None or _text(field) != "env":
            return None
        return EnvText(f"${{{key}}}") if key is not None and _ENV_NAME.fullmatch(key) else COMPUTED


def _number(text: str) -> Any:
    try:
        return int(text.replace("_", ""), 0)
    except ValueError:
        try:
            return float(text.replace("_", ""))
        except ValueError:
            return COMPUTED


class _Reader:
    def __init__(self, module: _Module) -> None:
        self.module = module
        self.collector = E.Collector()

    def declaration(self, call, framework: str, form: str) -> None:
        line = _line(call)
        arguments = call.child_by_field_name("arguments")
        named = [item for item in arguments.named_children if item.type != "comment"] if arguments is not None else []
        if not named:
            return
        if named[0].type == "spread_element":
            self.collector.add(framework, form, line, [], ["the options"])
            return
        options = self.module.value(named[0])
        if options is COMPUTED:
            self.collector.add(framework, form, line, [], ["the options"])
            return
        if not isinstance(options, Obj):
            return
        if form in ("MultiServerMCPClient", "MCPAdapter"):
            self._adapter(framework, form, line, options)
        elif form == "hostedMcpTool":
            self.collector.add(framework, form, line,
                               [E.hosted(E.label(options.get("serverLabel")), line, options, url_key="serverUrl")])
        elif form == "MCPServerStdio":
            self._stdio(framework, form, line, options, self.module.target(named[0]))
        else:
            init = options.get("requestInit")
            headers = COMPUTED if init is COMPUTED else init.get("headers") if isinstance(init, Obj) else None
            transport = "sse" if form == "MCPServerSSE" else "http"
            self.collector.add(framework, form, line,
                               [E.remote(E.label(options.get("name")), line, options, transport, headers)])

    def _adapter(self, framework: str, form: str, line: int, options: Obj) -> None:
        """`config.servers`, else `config.mcpServers`, else the object as a flat map whose server values are objects with
        `command`, `url`, `transport` or `type` (the three shapes `@langchain/mcp-adapters` 2.x accepts)."""
        if "servers" in options or "mcpServers" in options:
            servers = options["servers"] if "servers" in options else options["mcpServers"]
        else:
            servers = Obj(options.line)
            for name, value in options.items():
                # a computed value may be a server (the client's own options are literals or sit beside `mcpServers`): it is
                # named as not read, never passed over
                if value is COMPUTED or (isinstance(value, Obj)
                                         and any(key in value for key in ("command", "url", "transport", "type"))):
                    servers[name] = value
                    servers.lines[name] = options.lines[name]
        if servers is COMPUTED:
            self.collector.add(framework, form, line, [], ["the server map"])
            return
        if not isinstance(servers, Obj):
            return
        found, left_out = [], []
        for name, conn in servers.items():
            if conn is COMPUTED:
                left_out.append(f"the server {name}")
            elif isinstance(conn, Obj):
                found.append(E.connection(name, servers.lines[name], conn, keys=("transport", "type"), table=_TRANSPORTS))
        self.collector.add(framework, form, line, found, left_out)

    def _stdio(self, framework: str, form: str, line: int, options: Obj, node) -> None:
        name = E.label(options.get("name"))
        if "fullCommand" not in options:
            self.collector.add(framework, form, line, [E.stdio(name, line, options)])
            return
        computed: list[str] = []
        tokens = self._full_command(node)
        if tokens is None:
            computed.append("fullCommand")
            tokens = []
        kept: list[str] = []
        for index, (token, touched) in enumerate(tokens):
            if touched:
                computed.append("command" if index == 0 else f"args from args[{index - 1}] on")
                break
            kept.append(token)
        server = E.Server(name=name, line=line, transport="stdio", command=kept[0] if kept and kept[0] else None,
                          args=tuple(kept[1:]), env=E.strings(options.get("env"), "env", computed), entry=options,
                          computed=computed)
        self.collector.add(framework, form, line, [server])

    def _full_command(self, node) -> list[tuple[str, bool]] | None:
        """The tokens of `fullCommand`, split on single spaces as the SDK splits them (`.split(' ')`), each with whether a
        computed part touches it; None when the value is neither a string nor a template literal."""
        node = self.module.target(node)
        if node is None or node.type != "object":
            return None
        value_node = None
        for part in node.named_children:
            key = part.child_by_field_name("key") if part.type == "pair" else None
            if key is not None and (_string(key) if key.type == "string" else _text(key)) == "fullCommand":
                value_node = self.module.target(part.child_by_field_name("value"))
        if value_node is None:
            return None
        if value_node.type == "string":
            return [(token, False) for token in _string(value_node).split(" ")]
        if value_node.type != "template_string":
            return None
        tokens: list[tuple[str, bool]] = [("", False)]
        for child in value_node.children:
            if child.type in ("string_fragment", "escape_sequence"):
                text = _text(child) if child.type == "string_fragment" else _unescape(_text(child))
            elif child.type == "template_substitution":
                inner = child.named_children[0] if child.named_children else None
                value = self.module.value(inner) if inner is not None else COMPUTED
                if not isinstance(value, EnvText):
                    tokens[-1] = (tokens[-1][0], True)
                    continue
                text = str(value)
            else:
                continue
            pieces = text.split(" ")
            tokens[-1] = (tokens[-1][0] + pieces[0], tokens[-1][1])
            tokens.extend((piece, False) for piece in pieces[1:])
        return tokens


def _error_rows(errors) -> list[tuple[int, int]]:
    """The 0-based line spans of the error regions (a MISSING node's region is its parent), sorted and merged."""
    spans = sorted({(region.start_point[0], region.end_point[0])
                    for region in (error if not error.is_missing else (error.parent or error) for error in errors)})
    merged: list[list[int]] = []
    for first, last in spans:
        if merged and first <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    return [(first, last) for first, last in merged]


def _line_starts(content: bytes) -> list[int]:
    return [0, *(match.end() for match in re.finditer(rb"\n", content))]


def _region_names(content: bytes, errors, local: list[str], deadline: Deadline | None) -> tuple[int, str] | None:
    """`(line, name)` of the first error region whose lines name a declaration class or a local name of a framework import, else
    None. Every region is judged on its whole lines: a declaration whose arguments the parser could not read ends just before the
    region (`new MCPServerStdio({ a: "x" ;` leaves `new MCPServerStdio` outside it), and a name the file imports from a framework
    module under another name (`as Stdio`, a namespace, a destructured name) is as good as the class name. The spans of the
    regions are merged first and each merged span is searched once with one pattern, so the time is linear in the file's size
    however many regions it holds (r1:F2)."""
    starts = _line_starts(content)
    pattern = _names_pattern(local)
    for index, (first, last) in enumerate(_error_rows(errors)):
        if index % 256 == 0:
            _check(deadline)
        end = _line_end(content, starts, last)
        match = pattern.search(content, starts[first], end)
        if match is None and b"\\u" in content[starts[first]:end]:  # a name written with escapes (r1:F5)
            match = pattern.search(_unescaped(content[starts[first]:end]))
        if match is not None:
            return first + 1, match.group(0).decode("utf-8", "replace")
    return None


def _unescaped(span: bytes) -> bytes:
    """A span of source with the escapes of its identifiers undone."""
    text = span.decode("utf-8", "replace")
    return _IDENTIFIER_ESCAPE.sub(lambda match: _codepoint(match.group(1) or match.group(2)), text).encode("utf-8", "replace")


def _line_end(content: bytes, starts: list[int], row: int) -> int:
    return starts[row + 1] if row + 1 < len(starts) else len(content)


def _neighbour_names(content: bytes, root, errors, local: list[str], accounted: list[tuple[int, int]],
                     deadline: Deadline | None) -> tuple[int, str] | None:
    """`(line of the region, name)` when the nearest line that is not blank before or after an error region names a declaration
    class or a local name of a framework import outside what the reader accounts for (r1:F1): an error region can split a
    declaration (`const s = new` / a conflict marker / `MCPServerStdio({...})`), leaving the class on the next line in a form
    the reader passes over. A name in an import, in the class of a declaration read whole, in a comment, in a string or in a
    type is accounted for. Each line between two regions is looked at at most twice, so the time stays linear."""
    starts = _line_starts(content)
    rows = _error_rows(errors)
    pattern = re.compile(rb"(?<![\w$])(?:" + b"|".join(re.escape(name.encode("utf-8"))
                                                        for name in (*DECLARATION_NAMES, *local)) + rb")(?![\w$])")
    accounted = sorted(accounted)
    begins = [start for start, _end in accounted]

    def blank(row: int) -> bool:
        return not content[starts[row]:_line_end(content, starts, row)].strip()

    def named(row: int) -> str | None:
        end = _line_end(content, starts, row)
        if b"\\u" in content[starts[row]:end] and (match := pattern.search(_unescaped(content[starts[row]:end]))):
            if pattern.search(content, starts[row], end) is None:  # only spelled with escapes: not placed in the tree, counted
                return match.group(0).decode("utf-8", "replace")
        for match in pattern.finditer(content, starts[row], end):
            at = bisect.bisect_right(begins, match.start()) - 1
            if at >= 0 and accounted[at][1] >= match.end():
                continue
            node = root.named_descendant_for_byte_range(match.start(), match.end())
            if node is not None and node.type in ("comment", "string_fragment", "type_identifier"):
                continue
            return match.group(0).decode("utf-8", "replace")
        return None

    for index, (first, last) in enumerate(rows):
        if index % 256 == 0:
            _check(deadline)
        floor = rows[index - 1][1] if index else -1
        ceiling = rows[index + 1][0] if index + 1 < len(rows) else len(starts)
        before = first - 1
        while before > floor and blank(before):
            before -= 1
        after = last + 1
        while after < ceiling and blank(after):
            after += 1
        for row in (before, after):
            if floor < row < ceiling and (name := named(row)) is not None:
                return first + 1, name
    return None


def _names_pattern(local: list[str]) -> re.Pattern[bytes]:
    """One pattern for the declaration names (anywhere, a superset) and the local names (as whole identifiers)."""
    names = b"|".join(re.escape(name.encode()) for name in DECLARATION_NAMES)
    if local:
        names += rb"|(?<![\w$])(?:" + b"|".join(re.escape(name.encode("utf-8")) for name in local) + rb")(?![\w$])"
    return re.compile(names)


def _check(deadline: Deadline | None) -> None:
    if deadline is not None and deadline.expired():
        raise _Expired


def read_js(path: str, content: bytes, deadline: Deadline | None = None) -> E.SourceRead:
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return E.refused("not_utf8")
    try:
        _check(deadline)
        tree = _parser(path).parse(content)
        module = _Module(tree.root_node, deadline)
        local = module.local_names()
        declarations, wrong, maybe = [], [], []
        for index, call in enumerate(sorted(module.calls, key=lambda node: node.start_byte)):
            if index % 256 == 0:
                _check(deadline)
            target = call.child_by_field_name("constructor" if call.type == "new_expression" else "function")
            found = module.callee(target) if target is not None else None
            if found is None:
                forms = module.possible_forms(target) if target is not None else set()
                if forms:  # the class is known at run time only: named, never passed over (r1:F4)
                    maybe.append((call, forms))
                continue
            # a class is constructed with `new`; `hostedMcpTool` is a function that returns an object, so it gives the same
            # object with `new` or without. A class called without `new` throws before any server exists.
            if call.type != "new_expression" and found[1] != "hostedMcpTool":
                wrong.append((call, found[1]))
            else:
                declarations.append((call, found))
        if module.errors:
            named = _region_names(content, module.errors, local, deadline)
            if named is not None:
                return E.refused("error_region", named[0], f"a part the parser could not read names {named[1]}")
            accounted = [*module.bindings, *(
                (target.start_byte, target.end_byte) for call, _found in declarations
                if call.child_by_field_name("arguments") is not None and not call.has_error
                for target in [call.child_by_field_name("constructor" if call.type == "new_expression" else "function")])]
            named = _neighbour_names(content, tree.root_node, module.errors, local, accounted, deadline)
            if named is not None:
                return E.refused("error_region", named[0], f"the line beside a part the parser could not read names {named[1]}")
            if wrong:  # an error region may have split `new` from the class (r1:F1)
                call, form = wrong[0]
                return E.refused("error_region", _line(call), f"{form} is called without `new` in a file the parser could not "
                                                              "read whole")
        if not module.imports:
            return E.SourceRead(imports=False, document=None, computed=())
        reader = _Reader(module)
        for call, found in sorted([*declarations, *maybe], key=lambda item: item[0].start_byte):
            if isinstance(found, set):
                reader.collector.add("", " or ".join(sorted(found)), _line(call), [], ["the declaration class"])
                continue
            if module.errors and call.child_by_field_name("arguments") is None:
                return E.refused("error_region", _line(call), f"the arguments of {found[1]} could not be read")
            if call.has_error:  # an ERROR or MISSING node inside the declaration: a server or a field of it may be lost there
                return E.refused("error_region", _line(call), f"a part of this {found[1]} declaration could not be read")
            reader.declaration(call, *found)
    except _Unread as unread:
        return E.refused("error_region", unread.line, "a value that a declaration uses holds a part the parser could not read")
    except RecursionError:
        return E.refused("too_deep", None, "nested too deeply for the reader")
    except _Expired:
        return E.refused("time_limit", None, "the scan's time limit was reached while this file was read")
    except _TooLarge:
        return E.refused("too_deep", None, f"its values expand through names to more than {MAX_VALUE_ITEMS:,} items")
    return reader.collector.result(path, content, imports=True)
