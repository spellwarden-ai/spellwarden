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
from spellwarden_scan.codeservers import _values
from spellwarden_scan.codeservers._values import COMPUTED, Arr, EnvText, Obj, SourceTexts, number
from spellwarden_scan.codeservers.projects import js_bytes
from spellwarden_scan.deadline import Deadline

MAX_HOPS = 8  # names followed to resolve one value (spec 6.3)
MAX_DEPTH = 64  # nesting of a literal read; deeper is computed
MAX_VALUE_ITEMS = 1_000_000  # items the values of one file expand to through names; past it the file is unread (security flag 1)
MAX_NESTING = 4_096  # levels of the syntax tree; deeper is unread (`too_deep`, review F1)
CHECK_EVERY = 256  # steps of the reader's work between two reads of the scan's deadline (review F1)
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
MAX_USE_DEPTH = 100  # expressions a use of a name is followed out through; past it the use may change the value
# A name declared once with an object or an array holds its literal only when the file provably never changes it (plan decision
# P14, security flags 2 and 7): every use of the name, and of each name a part of it is bound to (`const b = a.k`, `const { k } =
# a`, `for (const c of Object.values(a))`), must only read it. A use reads when it ends in a test, a comparison, a template, an
# expression statement, an export, a declaration or one of the readers below; a property assigned or deleted, a method not
# listed, a value returned, stored in an object or handed to any other call may change it. A string or a number cannot change.
# Methods that change no array or string (their result may hold a part of the value)
_ACCESSORS = frozenset({
    "at", "concat", "endsWith", "entries", "includes", "indexOf", "join", "keys", "lastIndexOf", "slice",
    "startsWith", "toString", "values", "charAt", "charCodeAt", "codePointAt", "localeCompare", "match", "normalize", "padEnd",
    "padStart", "repeat", "replace", "replaceAll", "search", "split", "substring", "toLowerCase", "toUpperCase", "trim",
    "trimEnd", "trimStart", "toLocaleLowerCase", "toLocaleUpperCase", "hasOwnProperty"})
# Array methods that hand each item to an inline callback, whose parameters then hold a part of the value; those that return
# items (the rest return a boolean, a number or nothing)
_CALLBACK_METHODS = frozenset({"forEach", "map", "filter", "some", "every", "find", "findIndex", "findLast", "findLastIndex",
                               "flatMap"})
_CALLBACK_PARTS = frozenset({"map", "filter", "find", "findLast", "flatMap"})
_FUNCTIONS = ("arrow_function", "function_expression", "function")
_SCOPES = (*_FUNCTIONS, "function_declaration", "generator_function_declaration", "method_definition", "generator_function",
           "program")  # what a `return` returns from
# Readers by dotted name, honoured only while the file does not bind the name the chain starts at (`console`, `JSON`, ...):
# those that return none of the value, and those that return a part of it
_READING_FUNCTIONS = frozenset({
    "console.log", "console.info", "console.warn", "console.error", "console.debug", "console.dir", "console.table",
    "JSON.stringify", "String", "Number", "Boolean", "Array.isArray", "Object.keys", "structuredClone", "parseInt",
    "parseFloat", "encodeURIComponent", "isNaN"})
_PASSING_FUNCTIONS = frozenset({"Object.values", "Object.entries", "Array.from"})
# Methods that read their arguments on a string or an array literal (`concat` of an array returns its items)
_LITERAL_READERS = frozenset({"includes", "indexOf", "lastIndexOf", "join", "startsWith", "endsWith", "concat"})
# Names and properties that run text as code (security flag 7): with one in the file no name is known to hold its literal
_CODE_NAMES = frozenset({"eval", "Function"})
_BINDING_PARENTS = frozenset({
    "formal_parameters", "required_parameter", "optional_parameter", "rest_pattern", "object_pattern", "array_pattern",
    "pair_pattern", "import_specifier", "import_clause", "namespace_import", "catch_clause", "function_declaration",
    "generator_function_declaration", "class_declaration", "abstract_class_declaration", "function_expression",
    "generator_function", "class", "update_expression"})
_LANGUAGES: dict[str, Any] = {}
_IDENTIFIERS = frozenset({"identifier", "property_identifier", "shorthand_property_identifier",
                          "shorthand_property_identifier_pattern", "type_identifier", "private_property_identifier"})
_IDENTIFIER_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})")


class _TooLarge(Exception):
    """The values of one file expand through once-declared names past `MAX_VALUE_ITEMS` items: unread (security flag 1). Also the
    source text of its computed parts past `MAX_SOURCE_TEXT` (review F4), with that reason."""


class _Expired(Exception):
    """The scan's deadline passed while one file was read (r1:F2): the file is unread, never half judged."""


class _TooDeep(Exception):
    """The syntax tree is nested more than `MAX_NESTING` levels deep: unread (review F1)."""


class _Unread(Exception):
    """A value that a declaration uses holds a part the parser could not read; `line` is where the value starts."""

    def __init__(self, line: int) -> None:
        super().__init__(line)
        self.line = line


def _parser(path: str, grammar: str | None = None):
    import tree_sitter  # here, not at the top: `import spellwarden_scan` never loads the C extension (spec 4.2)

    suffix = path.rsplit(".", 1)[-1].lower()
    kind = grammar or ("typescript" if suffix in ("ts", "mts", "cts") else "tsx" if suffix == "tsx" else "javascript")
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
        named = [child for child in node.named_children if child.type != "comment"]  # `(/* c */ X)` is X (review F9)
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


def _specifier(node) -> str | None:
    """A module written as one literal: a string, or a template literal without a substitution (review F2)."""
    if node.type == "string":
        return _string(node)
    if node.type == "template_string" and not any(child.type == "template_substitution" for child in node.children):
        return "".join(_text(child) if child.type == "string_fragment" else _unescape(_text(child))
                       for child in node.children if child.type in ("string_fragment", "escape_sequence"))
    return None


def _module_of(call) -> str | None:
    """The module a `require("m")` or `import("m")` call names, when it is one literal (comments beside it skipped: the
    bundlers' magic comments, review F2)."""
    function = call.child_by_field_name("function")
    arguments = call.child_by_field_name("arguments")
    if function is None or arguments is None or not (function.type == "import" or _text(function) == "require"):
        return None
    named = [child for child in arguments.named_children if child.type != "comment"]
    return _specifier(named[0]) if len(named) == 1 else None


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
        self.changed: set[str] = set()  # the names whose value the file may change in place
        self.uses: list[Any] = []  # every identifier and shorthand property, a use or a binding
        self._exports_only: bool | None = None  # the file only assigns to `module.exports` and `exports.NAME`
        self.bindings: list[tuple[int, int]] = []  # the bytes of every import statement and `require`/`import()` declarator
        self.links: list[tuple[list[str], Any]] = []  # (names bound, the expression they are bound from)
        self.pending: list[tuple[Any, Any]] = []  # `const { X: Y } = ns`: (the pattern, `ns`), resolved after the walk
        self.spent = 0  # the items read so far, a name's value counted each time it is used (security flag 1)
        self.memo: dict[tuple[str, int, int], tuple[Any, int]] = {}  # (name, hops, depth) -> its value and its items
        self.dynamic = False  # the file names `eval` or `Function` or holds a `with`: no name is known to hold its literal
        self.deadline = deadline
        self.texts = SourceTexts(self._joined, lambda: _TooLarge(
            f"the source text of its computed values passes {_values.MAX_SOURCE_TEXT // 2**20} MiB"))
        self.steps = 0  # the reader's steps so far: the deadline is read every `CHECK_EVERY` of them, in every loop (review F1)
        # Built once in the walk, so no step climbs `node.parent`, which tree-sitter answers by descending from the root (review
        # F1): the parent of each named node, the function each `return` returns from, and every node that holds `this` or `super`
        self.parents: dict[Any, Any] = {}
        self.functions: dict[Any, Any] = {}
        self.with_this: set[Any] = set()
        self.long_strings: list[Any] = []  # strings and templates over more than one line (review F7)
        self.with_arguments: set[Any] = set()  # the functions (not arrows) whose body reads `arguments` (review F9)
        self.new_calls: set[Any] = set()  # calls TypeScript split from a `new` by a comment: `new // c` / `X(...)` (review F9)
        stack = [(root, 0, root, root)]
        while stack:
            node, depth, scope, own = stack.pop()  # `own`: the nearest function that binds `arguments` (not an arrow)
            self._tick()
            if depth > MAX_NESTING:
                raise _TooDeep
            kind = node.type
            if kind in _SCOPES:
                scope = node
                if kind != "arrow_function":
                    own = node
            if kind == "identifier" and node.text == b"arguments":
                self.with_arguments.add(own)
            elif kind == "identifier" and node.text == b"new":
                self._split_new(node)
            elif kind == "return_statement":
                self.functions[node] = scope
            elif kind in ("this", "super"):
                self._holds_this(node)
            elif kind in ("string", "template_string") and node.start_point[0] != node.end_point[0]:
                self.long_strings.append(node)
            self._visit(node)
            children = node.children
            for child in reversed(children):
                if child.is_named or child.is_missing:
                    self.parents[child] = node
                stack.append((child, depth + 1, scope, own))
        for pattern, value in self.pending:  # names destructured from a namespace of a framework module (r1:F4)
            module = self._namespace(value)
            if module in _MODULES:
                self._destructured(pattern, module, counted=True)
        self.suspects = self._suspects()
        self.dynamic = self.dynamic or any(self._tick() or self._runs_text(call) for call in self.calls) or any(
            self._tick() or (_text(node) in _CODE_NAMES and not self.counts[_text(node)] and not self._binding(node))
            for node in self.uses)
        self._find_changes()

    def _tick(self) -> None:
        """One step of the reader's work; every `CHECK_EVERY` steps the scan's deadline is read (review F1)."""
        self.steps += 1
        if self.steps % CHECK_EVERY == 0:
            _check(self.deadline)

    def _split_new(self, name) -> None:
        """TypeScript reads `new // comment` then `X(...)` on the next line as the name `new` ending a statement and a call; the
        runtime reads one `new X(...)`, and `new` is no name a program can bind. The call is recorded as constructed (review
        F9)."""
        statement, steps = name, 0
        while statement is not None and steps < 8 and (self.parents.get(statement) is None or
                                                        self.parents[statement].type not in ("program", "statement_block")):
            statement, steps = self.parents.get(statement), steps + 1
        if statement is None or self.parents.get(statement) is None:
            return
        last = statement  # the statement's last token, comments and `;` left out: descended, never walked whole
        while last is not None and last.children:
            kept = [child for child in last.children if child.type not in ("comment", ";")]
            last = kept[-1] if kept else None
        if last != name:
            return
        following = statement.next_named_sibling
        while following is not None and following.type == "comment":
            following = following.next_named_sibling
        expression = following.named_children[0] if following is not None and following.type == "expression_statement" \
            and following.named_children else None
        if expression is not None and expression.type == "call_expression":
            self.new_calls.add(expression)

    def _holds_this(self, node) -> None:
        """Mark `node`'s ancestors as holding `this` or `super`, up to the first one already marked: each node once."""
        node = self.parents.get(node)
        while node is not None and node not in self.with_this:
            self.with_this.add(node)
            node = self.parents.get(node)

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
            for clause in (child for child in node.children if child.type == "import_require_clause"):
                # TypeScript `import agents = require("@openai/agents")`: the name is the whole module (review F2)
                source = clause.child_by_field_name("source")
                module = _string(source) if source is not None else ""
                framework = framework_of(module)
                self.imports = self.imports or framework is not None
                for name in (part for part in clause.named_children if part.type == "identifier"):
                    self._origin(_text(name), framework or module, None)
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
        elif kind == "update_expression":
            argument = node.child_by_field_name("argument")
            if argument is not None and argument.type == "identifier":
                self.counts[_text(argument)] += 1
        elif kind in ("identifier", "shorthand_property_identifier"):
            self.uses.append(node)  # `eval` or `Function` among them is judged after the walk: the file may bind its own
        elif kind == "property_identifier" and _text(node) in _CODE_NAMES and self.parents.get(node) is not None and \
                self.parents[node].type == "member_expression":
            self.dynamic = True  # `globalThis.eval`, `window.Function`
        elif kind == "subscript_expression" and self._code_subscript(node):
            self.dynamic = True  # `window["eval"]`, `globalThis[name]`
        elif kind == "with_statement":
            self.dynamic = True
        elif kind == "for_in_statement":
            self.counts.update(_pattern_names(node.child_by_field_name("left")))
            right = node.child_by_field_name("right")
            if right is not None:
                self.links.append((_pattern_names(node.child_by_field_name("left")), right))

    @staticmethod
    def _code_subscript(node) -> bool:
        """`x["eval"]` or `x["Function"]`, and the global object read by a computed key (`globalThis[name]`); a global object the
        file binds itself is caught too, which only leaves names unresolved."""
        index = _unwrap(node.child_by_field_name("index"))
        if index is not None and index.type == "string" and _string(index) in _CODE_NAMES:
            return True
        base = _unwrap(node.child_by_field_name("object"))
        return base is not None and base.type == "identifier" and _text(base) in ("globalThis", "window", "self", "global") \
            and not (index is not None and index.type in ("string", "number"))

    def _runs_text(self, call) -> bool:
        """`setTimeout` or `setInterval` given a string, which a browser runs as code."""
        function = _unwrap(call.child_by_field_name("function"))
        arguments = call.child_by_field_name("arguments")
        if call.type != "call_expression" or function is None or function.type != "identifier" or arguments is None:
            return False
        name = _text(function)
        first = next((item for item in arguments.named_children if item.type != "comment"), None)
        return name in ("setTimeout", "setInterval") and not self.counts[name] and first is not None and \
            _unwrap(first) is not None and _unwrap(first).type in ("string", "template_string")

    def _find_changes(self) -> None:
        """The names whose value the file may change (security flags 2 and 7): a name with a use that may change it, bound to a
        name holding the value or a part of it that may be changed, or declared with a literal whose own code runs on a read
        (`this` in a getter, `toJSON` or `toString`). `eval` and `Function` are the builtins only while the file binds neither."""
        unsafe: set[str] = set()
        held: dict[str, set[str]] = {}
        for node in self.uses:
            self._tick()
            if self._binding(node):
                continue
            reads, holders = self._use(node)
            name = _text(node)
            if not reads:
                unsafe.add(name)
            for holder in holders:
                held.setdefault(holder, set()).add(name)
        for name, value in self.values.items():
            self._tick()
            literal = _unwrap(value)
            if literal is not None and literal.type in ("object", "array") and literal in self.with_this:
                unsafe.add(name)
        work = list(unsafe)
        while work:
            self._tick()
            for source in held.get(work.pop(), ()):
                if source not in unsafe:
                    unsafe.add(source)
                    work.append(source)
        self.changed = {name for name in unsafe if not self._immutable(name)}

    def _immutable(self, name: str) -> bool:
        """A string, number, boolean, null, template or environment read: no use can change it."""
        value = _unwrap(self.values.get(name))
        if value is None:
            return False
        return value.type in ("string", "number", "true", "false", "null", "template_string") or \
            self._environment(value) is not None

    def _binding(self, node) -> bool:
        """`node` binds its name (a declaration, a parameter, a pattern, an import, an assignment's target) rather than use it."""
        parent = self.parents.get(node)
        if parent is None or node.type != "identifier":
            return False
        kind = parent.type
        if kind in _BINDING_PARENTS:
            return True
        field = {"variable_declarator": "name", "assignment_expression": "left", "augmented_assignment_expression": "left",
                 "for_in_statement": "left", "assignment_pattern": "left", "arrow_function": "parameter"}.get(kind)
        return field is not None and parent.child_by_field_name(field) == node

    def _use(self, node) -> tuple[bool, list[str]]:
        """`(reads, holders)` for one use of a name: whether it provably only reads the value, followed out through the
        expressions that hold the value or a part of it (a property, an accessor's result, an array or object literal, a
        spread), and the names it is bound to on the way, whose own uses decide in turn."""
        holders: list[str] = []
        name = _text(node)
        for _ in range(MAX_USE_DEPTH):
            self._tick()
            parent = self.parents.get(node)
            if parent is None:
                return True, holders
            kind = parent.type
            if kind in (*_WRAPPERS, "type_assertion", "array", "object", "spread_element", "sequence_expression"):
                pass
            elif kind in ("member_expression", "subscript_expression"):
                if parent.child_by_field_name("object") != node:
                    return False, holders  # the value used as a key
                outer = self.parents.get(parent)
                while outer is not None and outer.type in _WRAPPERS:
                    outer = self.parents.get(outer)
                called = outer is not None and outer.type == "call_expression" and \
                    _unwrap(outer.child_by_field_name("function")) == parent
                if called:
                    prop = parent.child_by_field_name("property")
                    method = _text(prop) if kind == "member_expression" and prop is not None else None
                    if method in _CALLBACK_METHODS:
                        callback = self._callback(outer)
                        if callback is None:
                            return False, holders  # a callback not written inline, or a `this` argument
                        holders.extend(callback)
                        if method not in _CALLBACK_PARTS:
                            return True, holders
                    elif method not in _ACCESSORS:
                        return False, holders  # a method that may change it
                    parent = outer
                elif outer is not None and self._target(outer, parent):
                    return False, holders  # a property assigned, deleted or counted up
            elif kind == "pair":
                if parent.child_by_field_name("value") != node:
                    return False, holders
            elif kind == "ternary_expression":
                if parent.child_by_field_name("condition") == node:
                    return True, holders
            elif kind == "binary_expression":
                operator = parent.child_by_field_name("operator")
                text = _text(operator) if operator is not None else ""
                if text not in ("&&", "||", "??"):
                    if text == "instanceof":
                        right = _unwrap(parent.child_by_field_name("right"))
                        builtin = right is not None and right.type == "identifier" and not self.counts[_text(right)]
                        return parent.child_by_field_name("left") == node and builtin, holders
                    return True, holders  # a comparison or arithmetic: a primitive, through the literal's own methods only
            elif kind == "unary_expression":
                operator = parent.child_by_field_name("operator")
                return operator is None or _text(operator) != "delete", holders
            elif kind == "template_substitution":
                template = self.parents.get(parent)
                call = self.parents.get(template) if template is not None else None
                if call is not None and call.type == "call_expression" and call.child_by_field_name("arguments") == template:
                    return False, holders  # a tagged template hands the value to its tag function (review F9)
                return True, holders
            elif kind in ("expression_statement", "type_query", "export_statement", "export_specifier"):
                return True, holders
            elif kind in ("if_statement", "while_statement", "do_statement", "for_statement"):
                return parent.child_by_field_name("condition") == node, holders
            elif kind in ("variable_declarator", "assignment_expression", "augmented_assignment_expression",
                          "for_in_statement"):
                if parent.child_by_field_name("value" if kind == "variable_declarator" else "right") != node:
                    return False, holders
                target = parent.child_by_field_name("name" if kind == "variable_declarator" else "left")
                if kind == "augmented_assignment_expression":
                    operator = parent.child_by_field_name("operator")
                    if operator is None or _text(operator) not in ("||=", "&&=", "??="):
                        return True, holders  # `s += value`: a primitive
                if target is not None and self._exports(target):
                    return True, holders  # `module.exports = ...`: handed to other modules, as `export` is
                if target is None or target.type not in ("identifier", "object_pattern", "array_pattern"):
                    return False, holders  # stored in another object
                holders.extend(_pattern_names(target))
                return True, holders
            elif kind in ("arrow_function", "return_statement"):
                function = parent if kind == "arrow_function" else self.functions.get(parent)
                if kind == "arrow_function" and parent.child_by_field_name("body") != node:
                    return False, holders  # a default value
                call = self._callback_call(function)
                if call is None or name not in (self._callback(call) or ()):
                    return False, holders  # returned to a caller, or a value other than the item the method gave
                method = _text(_unwrap(call.child_by_field_name("function")).child_by_field_name("property"))
                if method not in _CALLBACK_PARTS:
                    return True, holders  # `some`, `every`, `forEach`, `findIndex`: a test of what the callback returns
                parent = call
            elif kind == "arguments":
                call = self.parents.get(parent)
                if call is None or call.type not in ("call_expression", "new_expression"):
                    return False, holders
                verdict = self._call(call, parent)
                if verdict != "part":
                    return verdict == "reads", holders
                parent = call
            else:
                return False, holders  # called, constructed, returned, yielded, awaited, thrown, a default, a field ...
            node = parent
        return False, holders

    def _callback(self, call) -> list[str] | None:
        """The parameter names of the one inline function `call` is given (`items.map((item, index, all) => ...)`), else None;
        None too for a function that reads `arguments`, which holds the items whatever its parameters (review F9)."""
        arguments = call.child_by_field_name("arguments")
        given = [item for item in arguments.named_children if item.type != "comment"] if arguments is not None and \
            arguments.type == "arguments" else []
        function = _unwrap(given[0]) if len(given) == 1 else None
        if function is None or function.type not in _FUNCTIONS or function in self.with_arguments:
            return None
        parameters = function.child_by_field_name("parameters") or function.child_by_field_name("parameter")
        return _pattern_names(parameters) if parameters is not None else []

    def _callback_call(self, function):
        """The call `function` is the one inline callback of (`items.map(function)`, a method of `_CALLBACK_METHODS`), else None:
        what a callback returns goes to the method, what any other function returns goes to its caller."""
        if function is None or function.type not in _FUNCTIONS:
            return None
        outer = self.parents.get(function)
        while outer is not None and outer.type in _WRAPPERS:
            outer = self.parents.get(outer)
        call = self.parents.get(outer) if outer is not None and outer.type == "arguments" else None
        if call is None or call.type != "call_expression" or self._callback(call) is None:
            return None
        member = _unwrap(call.child_by_field_name("function"))
        prop = member.child_by_field_name("property") if member is not None and member.type == "member_expression" else None
        return call if prop is not None and _text(prop) in _CALLBACK_METHODS else None

    def _exports(self, target) -> bool:
        """`target` is `module.exports`, `module.exports.NAME` or `exports.NAME`, and the file only ever assigns to those: then
        the value is handed to other modules, which this reader does not follow, as with `export`. A file that reads them back
        (`module.exports.servers.url = ...`) may change the value through them in the file itself."""
        if self._exports_only is None:
            self._exports_only = all(self._export_target(node) is not None for node in self.uses
                                     if _text(node) in ("module", "exports") and not self.counts[_text(node)])
        return self._exports_only and self._export_target(target, assigned=False) is not None

    def _export_target(self, node, assigned: bool = True):
        """The member `module.exports`, `module.exports.NAME` or `exports.NAME` that `node` starts (or is, with `assigned`
        False) when it is the target of an assignment, else None."""
        node = _unwrap(node)
        if node is not None and node.type == "identifier":
            if not assigned:
                return None
            chain = self.parents.get(node)
            if chain is None:
                return None
            if _text(node) == "module":
                prop = chain.child_by_field_name("property") if chain.type == "member_expression" else None
                if prop is None or _text(prop) != "exports":
                    return None
                above = self.parents.get(chain)
                if above is not None and above.type == "member_expression" and above.child_by_field_name("object") == chain:
                    chain = above
            elif chain.type != "member_expression" or chain.child_by_field_name("object") != node:
                return None
            outer = self.parents.get(chain)
            return chain if outer is not None and outer.type == "assignment_expression" and \
                outer.child_by_field_name("left") == chain else None
        if node is None or node.type != "member_expression":
            return None
        inner = _unwrap(node.child_by_field_name("object"))
        while inner is not None and inner.type == "member_expression":
            inner = _unwrap(inner.child_by_field_name("object"))
        if inner is None or inner.type != "identifier" or _text(inner) not in ("module", "exports") or self.counts[_text(inner)]:
            return None
        return self._export_target(inner)

    @staticmethod
    def _target(outer, member) -> bool:
        kind = outer.type
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            return outer.child_by_field_name("left") == member
        if kind == "update_expression":
            return True
        if kind == "unary_expression":
            operator = outer.child_by_field_name("operator")
            return operator is not None and _text(operator) == "delete"
        return kind in ("object_pattern", "array_pattern", "pair_pattern", "for_in_statement") and \
            outer.child_by_field_name("right") != member

    def _call(self, call, arguments) -> str:
        """What a call does with a value among its `arguments`: "reads" (a declaration, a reader), "part" (it returns the value
        or a part of it) or "may change"."""
        function = _unwrap(call.child_by_field_name("constructor" if call.type == "new_expression" else "function"))
        if function is None:
            return "may change"
        try:
            if self.callee(function) is not None or self.possible_forms(function):
                return "reads"
        except _Unread:
            return "may change"
        given = [item for item in arguments.named_children if item.type != "comment"]
        dotted = _dotted(function)
        root = function
        while root is not None and root.type == "member_expression":
            root = _unwrap(root.child_by_field_name("object"))
        if root is not None and root.type == "identifier" and not self.counts[_text(root)]:
            if dotted == "JSON.stringify" and len(given) > 1 and _unwrap(given[1]) is not None and \
                    _unwrap(given[1]).type not in ("null", "undefined", "array", "number", "string"):
                return "may change"  # a replacer function is given every part
            if dotted in _READING_FUNCTIONS:
                return "reads"
            if dotted in _PASSING_FUNCTIONS and len(given) == 1:
                return "part"
        if function.type == "member_expression":
            prop, receiver = function.child_by_field_name("property"), _unwrap(function.child_by_field_name("object"))
            if prop is not None and _text(prop) in _LITERAL_READERS and receiver is not None:
                literal = receiver.type
                if literal == "identifier" and self.counts[_text(receiver)] == 1:
                    value = _unwrap(self.values.get(_text(receiver)))
                    literal = value.type if value is not None and value.type in ("string", "template_string") else literal
                if literal in ("string", "template_string"):
                    return "reads"
                if receiver.type == "array":
                    return "part" if _text(prop) == "concat" else "reads"
        return "may change"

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
        elif node.type == "subscript_expression":  # `oa["MCPServerStdio"]` (review F9)
            index = _unwrap(node.child_by_field_name("index"))
            module = self._namespace(node.child_by_field_name("object"), hops)
            export = _specifier(index) if index is not None else None
            if module is None or export is None:
                return None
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
            self._tick()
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
            self._tick()
            name = work.pop()
            for reader in readers.get(name, ()):
                new = direct[name] - direct.get(reader, set())
                if new:
                    direct.setdefault(reader, set()).update(new)
                    work.append(reader)
        return direct

    def _mentions(self, source, forms: set[str], mentioned: set[str]) -> None:
        """The declaration classes `source` names and the names it mentions, except as the class of a `new` or the function of a
        call (their result is a server, not the class) and inside a function or a class body. A binding inside `source` (`a = b =
        A`, `class S extends class T extends A {}`) is a link of its own, so it is read as the names it binds and not walked
        again: each part of the file is walked once (review F1)."""
        stack = [source]
        while stack:
            node = stack.pop()
            self._tick()
            if node is not source and node.type in ("assignment_expression", "augmented_assignment_expression"):
                left = node.child_by_field_name("left")
                if left is not None and left.type in ("identifier", "object_pattern", "array_pattern"):
                    mentioned.update(_pattern_names(left))
                    continue
            if node is not source and node.type == "class" and node.child_by_field_name("name") is not None and \
                    any(child.type == "class_heritage" for child in node.children):
                mentioned.add(_text(node.child_by_field_name("name")))
                continue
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
        elif callee.type == "subscript_expression":  # `oa[kind]`: any declaration of the module (review F9)
            index = _unwrap(callee.child_by_field_name("index"))
            if index is not None and _specifier(index) is not None:
                tail = _specifier(index)
            else:
                module = self._namespace(callee.child_by_field_name("object"))
                base = _unwrap(callee.child_by_field_name("object"))
                modules = {module} if module is not None else {
                    origin for origin, export in self.origins.get(_text(base), ()) if export is None} \
                    if base is not None and base.type == "identifier" else set()
                forms.update(form for name in modules if name in _MODULES for form in _MODULES[name][1])
                return forms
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
        self._tick()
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
            parts = [item for item in node.named_children if item.type != "comment"]
            items = Arr([COMPUTED if item.type == "spread_element" else self.value(item, hops, depth + 1) for item in parts],
                        _line(node))
            for index, item in enumerate(parts):
                if items[index] is COMPUTED:
                    items.sources[index] = self.source(item)
            return items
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

    def source(self, node):
        """How to get the SHA-256 of the source text of a computed expression, through the names it resolves to, as its tokens
        joined by one space (comments left out), so spacing is no change; it enters the declaration's hash (review F4), written
        once per node and only when the entry is hashed."""
        def digest() -> str:
            target = self.target(node) if node is not None and node.type == "identifier" else node
            if node is not None and node.type == "shorthand_property_identifier" and self.resolvable(_text(node)):
                target = self.target(self.initializer(_text(node)))
            return self.texts.digest(target) if target is not None else ""

        return digest

    def _joined(self, target) -> str:
        tokens = []
        for leaf in _walk(target):
            self._tick()  # the deadline is read as the text is written (review F4)
            if not leaf.children and leaf.type != "comment":
                tokens.append(_text(leaf))
        return " ".join(tokens)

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
                if name == "__proto__":
                    return COMPUTED  # sets the object's prototype: its members are inherited, not read (review F9)
                mapping[name] = self.value(part.child_by_field_name("value"), hops, depth + 1)
                mapping.lines[name] = _line(key)
                if mapping[name] is COMPUTED:
                    mapping.sources[name] = self.source(part.child_by_field_name("value"))
            elif part.type == "shorthand_property_identifier":
                name = _text(part)
                mapping[name] = (self._named(name, hops + 1, depth + 1)
                                 if self.resolvable(name) and hops < MAX_HOPS else COMPUTED)
                mapping.lines[name] = _line(part)
                if mapping[name] is COMPUTED:
                    mapping.sources[name] = self.source(part)
            elif part.type == "method_definition":
                name_node = part.child_by_field_name("name")
                mapping[_text(name_node)] = COMPUTED
                mapping.lines[_text(name_node)] = _line(part)
                mapping.sources[_text(name_node)] = self.source(part)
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
    """A number literal; one the reader cannot convert (a BigInt `1n`, an integer past `MAX_INT_BITS`) is computed (review F6)."""
    try:
        return number(int(text.replace("_", ""), 0))
    except (ValueError, OverflowError):
        try:
            return float(text.replace("_", ""))
        except (ValueError, OverflowError):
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


def _error_rows(errors, parents: dict) -> list[tuple[int, int]]:
    """The 0-based line spans of the error regions (a MISSING node's region is its parent), sorted and merged."""
    spans = sorted({(region.start_point[0], region.end_point[0])
                    for region in (error if not error.is_missing else (parents.get(error) or error) for error in errors)})
    merged: list[list[int]] = []
    for first, last in spans:
        if merged and first <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    return [(first, last) for first, last in merged]


def _line_starts(content: bytes) -> list[int]:
    return [0, *(match.end() for match in re.finditer(rb"\n", content))]


def _region_names(content: bytes, errors, parents: dict, local: list[str], deadline: Deadline | None) -> tuple[int, str] | None:
    """`(line, name)` of the first error region whose lines name a declaration class or a local name of a framework import, else
    None. Every region is judged on its whole lines: a declaration whose arguments the parser could not read ends just before the
    region (`new MCPServerStdio({ a: "x" ;` leaves `new MCPServerStdio` outside it), and a name the file imports from a framework
    module under another name (`as Stdio`, a namespace, a destructured name) is as good as the class name. The spans of the
    regions are merged first and each merged span is searched once with one pattern, so the time is linear in the file's size
    however many regions it holds (r1:F2)."""
    starts = _line_starts(content)
    pattern = _names_pattern(local)
    for index, (first, last) in enumerate(_error_rows(errors, parents)):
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


def _neighbour_names(content: bytes, root, errors, parents: dict, local: list[str], accounted: list[tuple[int, int]],
                     deadline: Deadline | None) -> tuple[int, str] | None:
    """`(line of the region, name)` when the nearest line that is not blank before or after an error region names a declaration
    class or a local name of a framework import outside what the reader accounts for (r1:F1): an error region can split a
    declaration (`const s = new` / a conflict marker / `MCPServerStdio({...})`), leaving the class on the next line in a form
    the reader passes over. A name in an import, in the class of a declaration read whole, in a comment, in a string or in a
    type is accounted for. Each line between two regions is looked at at most twice, so the time stays linear."""
    starts = _line_starts(content)
    rows = _error_rows(errors, parents)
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
                # a class called inside a string beside an error region: the recovery may have swallowed a declaration into
                # the string (review F7), so only a mention without a call is accounted for
                if not (node.type == "string_fragment" and _CALLED.match(content, match.end())):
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


def _string_names(content: bytes, strings, rows: list[tuple[int, int]], local: list[str],
                  deadline: Deadline | None) -> tuple[int, str] | None:
    """`(line, name)` when a string or template over more than one line that overlaps or borders an error region calls a
    declaration class or a local name of a framework import (`MCPServerStdio(`): tree-sitter's recovery can read the lines
    from an unclosed backtick to the next one as one template, so the declarations between them sit inside a string while
    the error region lies at its end (review F7)."""
    if not strings or not rows:
        return None
    pattern = re.compile(rb"(?<![\w$])(?:" + b"|".join(re.escape(name.encode("utf-8")) for name in (*DECLARATION_NAMES, *local))
                         + rb")\s*\(")
    firsts = [first for first, _last in rows]
    searched = -1  # the end of the last string searched: a template inside it was searched with it, so each byte is searched once
    for index, node in enumerate(strings):
        if index % CHECK_EVERY == 0:
            _check(deadline)
        start, end = node.start_point[0], node.end_point[0]
        at = bisect.bisect_right(firsts, end + 1) - 1  # the last region that starts at or before the row after the string
        if node.end_byte <= searched or at < 0 or rows[at][1] < start - 1:
            continue
        searched = node.end_byte
        match = pattern.search(content, node.start_byte, node.end_byte)
        if match is not None:
            return _line(node), match.group(0).rstrip(b"( \t\r\n").decode("utf-8", "replace")
    return None


_CALLED = re.compile(rb"\s*\(")


def _names_pattern(local: list[str]) -> re.Pattern[bytes]:
    """One pattern for the declaration names (anywhere, a superset) and the local names (as whole identifiers)."""
    names = b"|".join(re.escape(name.encode()) for name in DECLARATION_NAMES)
    if local:
        names += rb"|(?<![\w$])(?:" + b"|".join(re.escape(name.encode("utf-8")) for name in local) + rb")(?![\w$])"
    return re.compile(names)


def _check(deadline: Deadline | None) -> None:
    if deadline is not None and deadline.expired():
        raise _Expired


def read_js(path: str, content: bytes, deadline: Deadline | None = None, *, text: bytes | None = None,
            grammar: str | None = None) -> E.SourceRead:
    """The declarations of one JavaScript or TypeScript file. `text` is the source to parse when it is not `content` itself
    (a notebook's joined code cells, review F10), `grammar` (`javascript`, `typescript`) the grammar when the path's suffix
    does not say it; the document's hash is always `content`'s."""
    original = content
    content = js_bytes(content) if text is None else text  # a UTF-16 file with a byte-order mark, as UTF-8 (review F9)
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return E.refused("not_utf8")
    try:
        _check(deadline)
        tree = _parser(path, grammar).parse(content)
        module = _Module(tree.root_node, deadline)
        local = module.local_names()
        declarations, wrong, maybe = [], [], []
        for index, call in enumerate(sorted(module.calls, key=lambda node: node.start_byte)):
            if index % CHECK_EVERY == 0:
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
            if call.type != "new_expression" and found[1] != "hostedMcpTool" and call not in module.new_calls:
                wrong.append((call, found[1]))
            else:
                declarations.append((call, found))
        if module.errors:
            named = _region_names(content, module.errors, module.parents, local, deadline)
            if named is not None:
                return E.refused("error_region", named[0], f"a part the parser could not read names {named[1]}")
            accounted = [*module.bindings, *(
                (target.start_byte, target.end_byte) for call, _found in declarations
                if call.child_by_field_name("arguments") is not None and not call.has_error
                for target in [call.child_by_field_name("constructor" if call.type == "new_expression" else "function")])]
            named = _neighbour_names(content, tree.root_node, module.errors, module.parents, local, accounted, deadline)
            if named is not None:
                return E.refused("error_region", named[0], f"the line beside a part the parser could not read names {named[1]}")
            named = _string_names(content, module.long_strings, _error_rows(module.errors, module.parents), local, deadline)
            if named is not None:
                return E.refused("error_region", named[0], f"a string beside a part the parser could not read calls {named[1]}")
            if wrong:  # an error region may have split `new` from the class (r1:F1)
                call, form = wrong[0]
                return E.refused("error_region", _line(call), f"{form} is called without `new` in a file the parser could not "
                                                              "read whole")
        if not module.imports and not maybe:
            return E.SourceRead(imports=False, document=None, computed=())
        # a callee with a declaration class's own name is named in the notice even when no framework import was recognised
        # (a module of the project, a form of import this reader does not know): never passed over in silence (review F2)
        reader = _Reader(module)
        for index, (call, found) in enumerate(sorted([*declarations, *maybe], key=lambda item: item[0].start_byte)):
            if index % CHECK_EVERY == 0:
                _check(deadline)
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
    except _TooDeep:
        return E.refused("too_deep", None, f"nested more than {MAX_NESTING:,} levels deep")
    except _Expired:
        return E.refused("time_limit", None, "the scan's time limit was reached while this file was read")
    except _TooLarge as large:
        reason = str(large) or f"its values expand through names to more than {MAX_VALUE_ITEMS:,} items"
        return E.refused("too_deep", None, reason)
    return reader.collector.result(path, original, imports=module.imports)
