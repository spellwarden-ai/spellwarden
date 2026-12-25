"""1.49.0: a payload that a script holds as encoded text, decodes and runs, read over the whole file. SW-SKL-004's own test reads
one command at a time, so a script that decodes on one line and runs the result on another passed it. `loader_lines` follows the
value: an encoded literal of the file (`_ENOUGH` characters or more, in one piece or in several), through assignments, calls and
returns, into a decoder, and from there into something that runs it. Only a value that provably comes from such a literal and was
decoded is reported; a file that merely holds an encoded text, a decoder and an `eval` is not. Nor is a command that is given a
decoded value to work on (`git tag <hash>`): a command counts when the whole of it was decoded, or when it is an interpreter told
to run the value (`node -e`, `python -c`, its standard input).

JavaScript, TypeScript and Python are read, on a tree of numbers (`compact`). Every node and every name has one state, which only
grows, and passes it to the value it is part of and to the uses of the name it is bound to. What a call needs to know (its
arguments, the functions it can reach) is worked out once for it, so the reading follows the size of the file. It has no recursion.
A name is looked up in its scope, since a bundled file uses the same short names for everything.

What it does not follow: a payload read from another file or from the network, a value written to disk and started from there, one
sent to an interpreter that already runs, pieces shorter than `_PIECE` characters, and a name built at run time."""
from __future__ import annotations

import heapq
import itertools
import re
from array import array
from collections.abc import Iterator

from spellwarden_scan.deadline import Meter, TimeLimit
from spellwarden_scan.package import shebang_kind
from spellwarden_scan.rules.compact import CompactTree

_ENOUGH = 200  # characters of encoded text (or bytes written as numbers or escapes, four characters each) that make a payload
_PIECE = 40  # a shorter literal is a word or a name, not a piece of an encoded text
# the states of a value: encoded text; a text that holds a decoded piece among words of the script; decoded
_ENCODED, _PART, _DECODED = 1, 2, 3
_FEW = 8  # functions of one name, and callbacks of one call, that are told apart; past it the name says nothing

_RUN = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{40,}")
_WHOLE = re.compile(r"[A-Za-z0-9+/_=-]*\Z")
_ASCII85 = re.compile(r"[!-~]*\Z")
_HEX = re.compile(r"[0-9a-fA-F]*\Z")
_BASE32 = re.compile(r"[A-Z2-7]*=*\Z")
_ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}|\\[0-7]{3}")
_ESCAPED = re.compile(r"[bBuU]?[\"'`]{1,3}(?:(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){40}|(?:\\x[0-9a-fA-F]{2}[^\\]?){50})")
_NUMBERS = re.compile(r"(?<![\w.])(?:(?:0[xX])?[0-9a-fA-F]{1,3}\s{0,40},\s{0,40}){49}")  # fifty numbers of a byte each

JAVASCRIPT = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript",
              ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx"}
PYTHON = {".py": "python", ".pyw": "python"}
_SHEBANGS = {"js": "javascript", "python": "python"}

_JS_DECODES = re.compile(r"\batob\b|[\"'`](?:base64url|base64|hex)[\"'`]|(?i:inflate|gunzip|unzip|decompress)|fromCharCode|"
                         r"fromCodePoint|Uint8Array|Buffer|;base64,|decrypt|\\x")
_JS_RUNS = re.compile(r"\beval\b|Function\b|runIn(?:This|New)?Context|compileFunction|\bScript\b|\b_compile\b|\bexecSync\b|"
                      r"\bexecFile|\bspawn|\bexec\b|data:|\bWorker\b|\.constructor\b")
_PY_DECODES = re.compile(r"\\x|decrypt|decode|unhexlify|a2b_|fromhex|decompress|\bbytes\b|\bbytearray\b|\bchr\b|marshal")
_PY_RUNS = re.compile(r"\bexec\b|\beval\b|FunctionType|subprocess|\b(?:system|popen|exec[lv][pe]{0,2})\b")

_JS_DECODERS = frozenset({"atob", "inflateSync", "inflateRawSync", "gunzipSync", "unzipSync", "brotliDecompressSync",
                          "zstdDecompressSync", "inflate", "inflateRaw", "gunzip", "ungzip", "unzip", "brotliDecompress",
                          "decompress", "decompressSync", "decompressFromBase64", "decrypt", "fromCharCode", "fromCodePoint"})
_ENCODING = re.compile(r"[\"'`](?:base64url|base64|hex)[\"'`]\Z")
_PY_ENCODING = re.compile(r"[bBrR]?[\"'](?:base64|base_64|hex|hex_codec|zlib|zip|bz2|rot13|rot_13)[\"']\Z")
_NO_DECODER = frozenset({"toString", "digest", "write", "writeFile", "writeFileSync", "end", "update_hash"})
_JS_RUNNERS = frozenset({"runInThisContext", "runInNewContext", "runInContext", "compileFunction", "_compile"})
_JS_GLOBALS = frozenset({"", "window", "globalThis", "global", "self", "top"})
_JS_FUNCTIONS = frozenset({"Function", "AsyncFunction", "GeneratorFunction"})
_JS_WHOLE = frozenset({"execSync", "exec"})  # the first argument is a command line
# `db.execSync` and `world.spawn` run no program: the holder is Node's module, or has the name everybody gives it
_PROCESSES = frozenset({"", "child_process", "childProcess", "cp", "child", "Bun"})
_JS_LISTED = frozenset({"execFile", "execFileSync", "spawn", "spawnSync"})  # a program and its arguments
_PY_DECODERS = frozenset({"b64decode", "standard_b64decode", "urlsafe_b64decode", "b32decode", "b16decode", "b85decode",
                          "a85decode", "decodebytes", "decodestring", "unhexlify", "a2b_base64", "a2b_hex", "fromhex", "decompress", "decrypt",
                          "chr"})
_PY_LOADERS = frozenset({"marshal", "pickle", "dill", "cloudpickle"})
_PY_WHOLE = frozenset({"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                       "asyncio.create_subprocess_shell"})
_PY_LISTED = frozenset({"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"})
_PY_ARGV = frozenset({"os.execv", "os.execve", "os.execvp", "os.execvpe"})  # a program, then a list that starts with its name
_PY_WORDS = frozenset({"os.execl", "os.execle", "os.execlp", "os.execlpe"})
_PY_CODE = frozenset({"exec", "eval", "builtins.exec", "builtins.eval", "__builtins__.exec", "__builtins__.eval"})
_PROGRAM = r"(?:[\w./\\:-]*[/\\])?(?:node|nodejs|bun|deno|python[0-9.]*|py|pypy3?|(?:ba|z|da|k)?sh|perl|ruby|php|pwsh|powershell|cmd)(?:\.exe)?"
_INTERPRETER = re.compile(rf"{_PROGRAM}\Z", re.IGNORECASE)
_INTERPRETER_NAMED = re.compile(r"(?:^|\.)(?:execPath|argv0|executable)\Z|node|python|bash|(?:^|[._])sh(?:$|[._])|(?i:shell)", re.IGNORECASE)
_NO_PROGRAM = re.compile(r"(?:-|-s|--|/dev/stdin|-[a-bd-df-oq-zA-Z]{1,4}|--input-type=\w+|--no-warnings)\Z")  # flags that name no code
_FLAG = re.compile(r"(?:-\w*[ce]|-p|-pe|--eval|--print|-Command|-EncodedCommand|/c|eval)\Z", re.IGNORECASE)
_TOLD = re.compile(rf"(?:^|[\s;&|(]){_PROGRAM}\s[^;&|]{{0,200}}?(?:-\w*[ce]|--eval|-Command|-EncodedCommand|/c)\s*(?:\$?[\"'])?\Z", re.IGNORECASE)
_CODE_ADDRESS = re.compile(rb"[\"'`]data:(?:text|application)/(?:javascript|ecmascript|typescript)")
_DATA_HEAD = re.compile(r"data:(?:text|application)/(?:javascript|ecmascript|typescript)[^,]{0,60};base64,\Z")
_DATA_CODE = re.compile(r"[\"'`]data:(?:text|application)/(?:javascript|ecmascript|typescript)[^,]{0,60};base64,[A-Za-z0-9+/_=%-]{200}")

_FUNCTIONS = frozenset({"function_declaration", "function_expression", "function", "arrow_function", "method_definition",
                        "generator_function", "generator_function_declaration", "function_definition", "lambda"})
_BLOCKS = frozenset({"program", "module", "statement_block", "for_statement", "for_in_statement", "catch_clause"})
_CLASSES = frozenset({"class_declaration", "class", "class_definition"})
# what a value does not pass through: a statement is no value, and a comparison or a test says something about one
_STOPS = _BLOCKS | _CLASSES | {
    "expression_statement", "block", "class_body", "if_statement", "while_statement", "switch_statement", "try_statement",
    "lexical_declaration", "variable_declaration", "comparison_operator", "not_operator", "return_statement", "formal_parameters",
    "parameters", "type_annotation", "export_statement", "import_statement", "with_statement", "do_statement", "else_clause",
    "elif_clause", "decorator", "statement", "unary_expression", "object", "dictionary", "variable_declarator", "for_in_clause",
    "ERROR", "assignment_pattern", "default_parameter", "typed_default_parameter", "field_definition", "public_field_definition"}
_COMPARES = frozenset({"==", "===", "!=", "!==", "<", ">", "<=", ">=", "in", "instanceof"})
_NO_VALUE = frozenset({"length", "byteLength", "size", "digest", "hexdigest", "test", "startswith", "startsWith", "endswith",
                       "endsWith", "includes", "indexOf"})
_MEASURES = frozenset({"len", "isinstance", "print", "sha1", "sha256", "sha512", "md5", "write", "writeFile", "writeFileSync"})
_STRINGS = frozenset({"string", "template_string"})
_CODE_IN_TEXT = frozenset({"template_substitution", "interpolation"})
_JOINS = frozenset({"join", "bytes", "bytearray", "fromCharCode", "fromCodePoint", "Uint8Array", "from", "concat", "exec", "eval"})
_LOOPS = frozenset({"for_in_statement", "for_statement", "for_in_clause"})
_TAKEN = frozenset({"join", "decode", "pop", "shift", "at", "reduce", "toString", "forEach", "slice", "values", "copy"})
_ADD_TO = frozenset({"push", "append", "unshift", "extend"})
_ARRAYS = frozenset({"array", "list", "tuple"})
_LISTED = frozenset({"arguments", "argument_list"})
_NAMES = frozenset({"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"})
_CALLS = frozenset({"call_expression", "call", "new_expression"})
_DOTTED = frozenset({"member_expression", "attribute"})
_INDEXED = frozenset({"subscript_expression", "subscript"})
_ADDS = frozenset({"augmented_assignment_expression", "augmented_assignment"})
_BINARY = frozenset({"binary_expression", "binary_operator"})
_ASSIGNS = _ADDS | {"assignment_expression", "assignment", "for_in_statement", "for_statement", "for_in_clause"}
# a node that binds a name to a value: the field of what is bound, the field of the value
_BINDS = {"variable_declarator": ("name", "value"), "named_expression": ("name", "value"), "assignment_pattern": ("left", "right"),
          "default_parameter": ("name", "value"), "typed_default_parameter": ("name", "value"),
          "field_definition": ("property", "value"), "public_field_definition": ("name", "value"),
          "required_parameter": ("pattern", "value"), "optional_parameter": ("pattern", "value"),
          **{kind: ("left", "right") for kind in _ASSIGNS}}
_DECLARING = _FUNCTIONS | {"variable_declarator", "for_in_statement", "for_statement", "catch_clause", "assignment", "augmented_assignment",
                           "for_in_clause", "named_expression", "as_pattern_target", "global_statement",
                           "nonlocal_statement", "import_statement", "import_from_statement"}
_SUMS = _ARRAYS | _LISTED | _STRINGS | _CODE_IN_TEXT | _BINARY | _CALLS | _DOTTED | _INDEXED | {"parenthesized_expression", "concatenated_string"}
_SELVES = frozenset({"this", "self", "cls"})
_PASSED_ON = frozenset({"apply", "call", "bind"})
_PATTERNS = frozenset({"array_pattern", "object_pattern", "rest_pattern", "pattern_list", "tuple_pattern", "list_pattern",
                       "list_splat_pattern", "dictionary_splat_pattern", "as_pattern_target", "parenthesized_expression",
                       "formal_parameters", "parameters", "lambda_parameters", "variable_declaration", "lexical_declaration",
                       "typed_parameter"})
# of a pattern, the field that holds what it binds
_PATTERN_PART = {"assignment_pattern": "left", "object_assignment_pattern": "left", "pair_pattern": "value",
                 "default_parameter": "name", "typed_default_parameter": "name", "required_parameter": "pattern",
                 "optional_parameter": "pattern"}

Name = tuple[int, str]  # a name and the scope that declares it
Place = tuple[int, int, None]  # the parameter of a function at a position, or all of them at -1
MAX_FOLLOWED = 300_000  # entries of objects followed from name to name: a file with more is not read (`programs_unread`)


def _encoded(run: str) -> bool:
    """A run of letters and digits that looks like encoded text: hexadecimal, base32, or base64. A rule of dashes has few signs; a
    piece under `_ENOUGH` characters has both cases and digits, which a path or a long name seldom has."""
    signs = set(run)
    if len(signs) < 14:
        return len(signs) >= 8 and _HEX.match(run) is not None
    return len(run) >= _ENOUGH or _HEX.match(run) is not None or any(c.isdigit() for c in signs) and any(
        c.isupper() for c in signs) and (any(c.islower() for c in signs) or _BASE32.match(run) is not None)


def _worth(text: str) -> bool:
    """The file holds enough encoded text to be worth a syntax tree."""
    total = 0
    for piece in _RUN.finditer(text):
        if _encoded(piece[0]):
            total += len(piece[0])
            if total >= _ENOUGH:
                return True
    escapes = 0
    for _ in _ESCAPE.finditer(text):
        escapes += 4
        if escapes >= _ENOUGH:
            return True
    if "85decode" in text:
        return True
    return _NUMBERS.search(text) is not None


class _Reading:
    """One file. The tree is gone over once for its scopes and names; from then on only what an encoded text reaches is looked at
    (`_onward`), so a large bundle with one such text in it costs little more than its tree."""

    def __init__(self, tree: CompactTree, python: bool, meter: Meter | None, path: str) -> None:
        self.tree, self.python, self.meter, self.path = tree, python, meter, path
        self.scope = array("I")  # the innermost scope node a node stands in
        self.names: dict[int, set[str]] = {0: set()}  # scope -> what it declares
        self.outside: dict[int, dict[str, int]] = {}  # `global x` (0) and `nonlocal x` (-1) of a Python function
        self.function: dict[int, int] = {0: 0}  # scope -> the function it lies in
        self.scopes: list[int] = [0]
        self.identifiers: list[int] = []
        self.by_name: dict[str, list[int]] = {}
        self.strings: list[int] = []
        self.lists: list[int] = []
        self.declaring: list[int] = []
        self.functions_at: list[int] = []
        self.members: list[int] = []
        self.given: list[int] = []  # assignments that declare nothing (JavaScript)
        self.calls: list[int] = []
        self.owner: dict[int, int] = {}  # identifier -> the scope that declares its name
        self.aliases: dict[Name, str | int] = {}  # a name -> what it was imported as, or the node of its value
        self.functions: dict[Name, list[int]] = {}
        self.methods: dict[str, list[int]] = {}
        self.weight: dict[int, int] = {}
        self.sums: dict[Name, int] = {}
        self.state: dict[int | Name | Place | tuple[int], int] = {}
        self.raw = False  # the file holds bytes written as numbers or escapes
        # each worked out once, when first asked for
        self._uses: dict[str, dict[Name, list[int]]] = {}
        self._member_uses: dict[Name, list[int]] | None = None
        self._method_calls: dict[str, list[int]] | None = None
        self._addresses: frozenset[bytes] | None = None
        self._classes: dict[int, int] = {}
        self._targets: dict[int, list[int]] = {}
        self._called: dict[int, str] = {}
        self._callees: dict[int, int] = {}
        self._keys_of: dict[int, dict[str, list[int]]] = {}
        self._handed: dict[Name, tuple[list[int], list[int]]] = {}
        self.unpacked: dict[Name, list[Name]] = {}  # `const {p} = o`: `o.p` -> `p`
        self.followed = 0
        self._joins: dict[Name, bool] = {}
        self._flags: dict[Name, bool] = {}
        self.grown: set[Name] = set()  # lists that a decoded value was added to: arguments of a command, or pieces of a text
        self.keys: dict[Name, str] = {}  # the key of an object that a name was taken from: `pythonPath` for `{pythonPath: c}`
        self.words: dict[Name, str] = {}  # a name that was given a short text (`const sh = "bash"`)
        self._rows: dict[int, list[list[Name]]] = {}
        self._worded: dict[int, bool] = {}
        self._named: dict[int, set[Name]] = {}
        self._read()

    def _tick(self, weight: int = 1) -> None:
        if self.meter is not None:
            self.meter.tick(weight, self.path)

    # -- the tree -------------------------------------------------------------------------------------------------------

    def _read(self) -> None:
        tree, scope = self.tree, self.scope
        kinds = [(kind in _NAMES, kind in _FUNCTIONS or kind in _BLOCKS, kind in _FUNCTIONS, kind in _DECLARING, kind in _STRINGS,
                  kind in _ARRAYS or kind in _LISTED, kind in _DOTTED or kind in _INDEXED, kind in _CALLS, kind == "assignment_expression")
                 for kind in tree.kind_names]
        plain = [not any(row) for row in kinds]
        for index in range(len(tree)):
            if not index & 1023:
                self._tick(1024)
            number = tree.kinds[index]
            above = tree.parents[index] if index else 0
            # a scope's children stand in it, the scope itself in the one around it
            scope.append(above if above in self.names and index else scope[above] if index else 0)
            if plain[number]:
                continue
            is_name, is_scope, is_function, declares, is_string, is_list, is_member, is_call, is_given = kinds[number]
            if is_name:
                self.identifiers.append(index)
            if is_scope and index:
                self.names[index] = set()
                self.scopes.append(index)
                self.function[index] = index if is_function else self.function[scope[index]]
            if is_function:
                self.functions_at.append(index)
            if declares:
                self.declaring.append(index)
            if is_string:
                self.strings.append(index)
            if is_list:
                self.lists.append(index)
            if is_member:
                self.members.append(index)
            if is_call:
                self.calls.append(index)
            if is_given:
                self.given.append(index)

    def _bound(self, target: int) -> list[int]:
        """The names a pattern binds: every identifier of it that is no default value and no key."""
        found, stack = [], [target]
        while stack:
            index = stack.pop()
            if index < 0:
                continue
            kind = self.tree.kind(index)
            if kind in ("identifier", "shorthand_property_identifier_pattern"):
                found.append(index)
            elif kind in _PATTERN_PART:
                stack.append(self.tree.child(index, _PATTERN_PART[kind]))
            elif kind in _PATTERNS:
                stack.extend(child for child in self.tree.children(index) if self.tree.field(child) != "type")
        return found

    def _declare(self, index: int) -> None:
        tree, scope = self.tree, self.scope[index]
        kind = tree.kind(index)
        inner = self.function[scope]
        if kind in _FUNCTIONS:
            name = tree.child(index, "name")
            if name >= 0 and tree.kind(name) == "identifier":
                self.names[inner if self.python else scope].add(tree.text(name))
            for listed in (tree.child(index, "parameters"), tree.child(index, "parameter")):
                if listed >= 0:
                    self.names[index].update(tree.text(found) for found in self._bound(listed))
        elif kind in ("import_statement", "import_from_statement"):
            self._import(index)
        elif kind in ("global_statement", "nonlocal_statement"):
            place = 0 if kind == "global_statement" else -1
            self.outside.setdefault(inner, {}).update((tree.text(child), place) for child in tree.children(index))
        elif self.python or kind == "variable_declarator":
            target = index if kind == "as_pattern_target" else tree.child(index, _BINDS[kind][0]) if kind in _BINDS else -1
            where = inner if self.python or tree.kind(tree.parent(index)) == "variable_declaration" else scope
            self.names[where].update(tree.text(found) for found in self._bound(target))
        elif kind == "for_in_statement" and tree.child(index, "kind") >= 0:
            self.names[index].update(tree.text(found) for found in self._bound(tree.child(index, "left")))
        elif kind == "catch_clause":
            self.names[index].update(tree.text(found) for found in self._bound(tree.child(index, "parameter")))

    def _import(self, index: int) -> None:
        """The names an import binds, each with the dotted name it stands for."""
        tree = self.tree
        where = self.function[self.scope[index]]
        bound: list[tuple[str, str]] = []
        if self.python:
            module = tree.child(index, "module_name")
            prefix = tree.text(module, 200) + "." if module >= 0 else ""
            for child in tree.children(index):
                if tree.field(child) != "name":
                    continue
                if tree.kind(child) == "aliased_import":
                    bound.append((tree.text(tree.child(child, "alias"), 200), prefix + tree.text(tree.child(child, "name"), 200)))
                elif prefix:
                    bound.append((tree.text(child, 200), prefix + tree.text(child, 200)))
                else:  # `import a.b` binds `a`
                    first = tree.text(child, 200).split(".")[0]
                    bound.append((first, first))
        else:
            module = _module(tree.text(source, 200)) if (source := tree.child(index, "source")) >= 0 else ""
            waiting = [child for child in tree.children(index) if tree.kind(child) == "import_clause"]
            while waiting:
                here = waiting.pop()
                for child in tree.children(here):
                    kind = tree.kind(child)
                    if kind == "identifier":
                        bound.append((tree.text(child), module))
                    elif kind == "import_specifier":
                        name, alias = tree.child(child, "name"), tree.child(child, "alias")
                        bound.append((tree.text(alias if alias >= 0 else name), f"{module}.{tree.text(name, 200)}"))
                    elif kind in ("named_imports", "namespace_import"):
                        waiting.append(child)
        for name, stands_for in bound:
            self.names[where].add(name)
            self.aliases.setdefault((where, name), stands_for)

    def _resolve(self) -> None:
        """The declaring scope of every identifier, in one pass over the scopes and the identifiers in document order: each name has
        the stack of the open scopes that declare it. An undeclared name belongs to the whole file."""
        tree, texts = self.tree, {}
        stacks: dict[str, list[int]] = {}
        opened: list[tuple[int, list[str]]] = []
        for index in heapq.merge(self.scopes, self.identifiers):
            self._tick()
            while opened and opened[-1][0] <= index:
                for name in opened.pop()[1]:
                    stacks[name].pop()
            if index in self.names:
                declared = self.names[index]
                outside = self.outside.get(index, {})
                pushed = [name for name in declared if name not in outside]
                for name in pushed:
                    stacks.setdefault(name, []).append(index)
                for name, place in outside.items():
                    if place == 0:
                        stacks.setdefault(name, []).append(0)
                        pushed.append(name)
                opened.append((tree.ends[index], pushed))
                continue
            raw = tree.data[tree.starts[index]:tree.stops[index]]
            name = texts.get(raw)
            if name is None:
                name = texts[raw] = raw.decode("utf-8", "replace")
            held = stacks.get(name)
            self.owner[index] = held[-1] if held else 0
            self.by_name.setdefault(name, []).append(index)

    def _key(self, identifier: int) -> Name:
        return self.owner.get(identifier, 0), self.tree.text(identifier)

    def _name_function(self, index: int) -> None:
        """What the function at `index` can be called by: its own name, the variable or the member it is assigned to."""
        tree, name, above = self.tree, self.tree.child(index, "name"), self.tree.parent(index)
        if name >= 0 and tree.kind(name) == "identifier":
            # the name stands inside the function's own node, and is declared around it
            scope = self.function[self.scope[index]] if self.python else self.scope[index]
            self.functions.setdefault((scope, tree.text(name)), []).append(index)
            if self.python:
                self.methods.setdefault(tree.text(name), []).append(index)
        elif name >= 0:
            self.methods.setdefault(tree.text(name), []).append(index)
        if above < 0:
            return
        kind = tree.kind(above)
        if kind in _BINDS and tree.field(index) == _BINDS[kind][1]:
            target = tree.child(above, _BINDS[kind][0])
            if target >= 0 and tree.kind(target) == "identifier":
                self.functions.setdefault(self._key(target), []).append(index)
            elif target >= 0 and tree.kind(target) in _DOTTED:
                self.methods.setdefault(tree.text(tree.child(target, "property", "attribute"), 200), []).append(index)
            elif target >= 0 and kind in ("field_definition", "public_field_definition"):
                self.methods.setdefault(tree.text(target, 200), []).append(index)
        elif kind == "pair":
            self.methods.setdefault(tree.text(tree.child(above, "key"), 200), []).append(index)

    # -- what a call calls ----------------------------------------------------------------------------------------------

    def _dotted(self, index: int) -> str:
        """The dotted name a callee stands for, imports and aliases put in: `cp.execSync` is `child_process.execSync`. A part that is
        no name is `?`."""
        tree, parts, hops = self.tree, [], 0
        while index >= 0 and hops < 12:
            hops += 1
            kind = tree.kind(index)
            if kind in ("parenthesized_expression", "sequence_expression", "await_expression", "non_null_expression"):  # `(0, eval)`
                below = tree.children(index)
                index = below[-1] if below else -1
            elif kind in _DOTTED:
                parts.append(tree.text(tree.child(index, "property", "attribute"), 200))
                index = tree.child(index, "object")
                if parts[-1] == "constructor" and self._makes_functions(index):
                    parts[-1] = "Function"
                    break
            elif kind in _INDEXED:
                name = tree.child(index, "index", "subscript")
                parts.append(tree.text(name, 200).strip("\"'`") if name >= 0 and tree.kind(name) == "string" else "?")
                index = tree.child(index, "object", "value")
            elif kind in _NAMES:
                stands_for = self.aliases.get(self._key(index))
                if isinstance(stands_for, int):
                    index = stands_for
                    continue
                parts.append(tree.text(index, 200) if stands_for is None else stands_for)
                break
            elif kind in ("call_expression", "call"):
                parts.append(self._module_of(index))
                break
            else:
                parts.append(kind if kind in ("import", "this") else "?")
                break
        return ".".join(reversed(parts))

    def _makes_functions(self, index: int) -> bool:
        """`(async () => {}).constructor` and `Object.getPrototypeOf(async function () {}).constructor` are `Function`."""
        tree = self.tree
        for _ in range(8):
            kind = tree.kind(index) if index >= 0 else ""
            if kind == "parenthesized_expression":
                index = next(iter(tree.children(index)), -1)
            elif kind == "call_expression" and tree.text(tree.child(index, "function"), 25) == "Object.getPrototypeOf":
                index = next(iter(self._arguments(index)), -1)
            else:
                return kind in _FUNCTIONS
        return False

    def _module_of(self, call: int) -> str:
        """What a call that loads a module or a member gives: `require("a")`, `import("a")`, `__import__("a")`, `getattr(a, "b")`; `?`
        for any other call."""
        tree = self.tree
        callee = tree.child(call, "function")
        name, listed = tree.text(callee, 100), self._arguments(call)
        if not listed or callee < 0:
            return "?"
        if self.python and name == "getattr" and len(listed) > 1 and tree.kind(listed[0]) == "identifier" \
                and tree.kind(listed[1]) == "string":
            stands_for = self.aliases.get(self._key(listed[0]))
            holder = stands_for if isinstance(stands_for, str) else tree.text(listed[0], 200)
            return f"{holder}.{self._words(listed[1])[:200]}"
        loads = name in ("__import__", "importlib.import_module", "import_module") if self.python else (
            name in ("require", "import") or name.endswith(".require") or name.startswith("createRequire("))
        if loads and tree.kind(listed[0]) == "string":
            return _module(tree.text(listed[0], 200).lstrip("bBrRuU") if self.python else tree.text(listed[0], 200))
        if name.rpartition(".")[2] == "promisify":  # `promisify(exec)` runs what `exec` runs
            return self._dotted(listed[0]) if tree.kind(listed[0]) not in _CALLS else "?"
        return "?"

    def _callee(self, call: int) -> int:
        """The callee of a call or a `new`, out of its brackets."""
        index = self._callees.get(call)
        if index is None:
            tree = self.tree
            index = tree.child(call, "function", "constructor")
            while index >= 0 and tree.kind(index) in ("parenthesized_expression", "sequence_expression"):
                self._tick()
                below = tree.children(index)
                index = below[-1] if below else -1
            self._callees[call] = index
        return index

    def _name(self, call: int) -> str:
        found = self._called.get(call)
        if found is None:
            found = self._called[call] = self._dotted(self._callee(call))
        return found

    def _arguments(self, call: int) -> list[int]:
        listed = self.tree.child(call, "arguments")
        return self.tree.children(listed) if listed >= 0 else []

    def _reached(self, call: int) -> list[int]:
        """The functions of this file that a call calls; none for a name that too many functions have."""
        found = self._targets.get(call)
        if found is None:
            callee = self._callee(call)
            kind = self.tree.kind(callee) if callee >= 0 else ""
            if kind in _FUNCTIONS:
                found = [callee]
            elif kind in _NAMES:
                found = self.functions.get(self._key(callee), [])
            elif kind in _DOTTED:  # a name several objects use says nothing about which one is called
                found = self.methods.get(self.tree.text(self.tree.child(callee, "property", "attribute"), 200), [])
                found = found if len(found) == 1 else []
            else:
                found = []
            self._targets[call] = found = found if len(found) <= _FEW else []
        return found

    def _library(self, name: str) -> bool:
        """A decoder or a runner by its full name: `cp.exec(text)` is Node's, whatever method of that name a class of the file has.
        Such a call is followed both ways, into the function of the file and as the library's."""
        holder, last = _split(name)
        if last in _PASSED_ON and holder and not self.python:  # `eval.call(null, text)`
            name = holder
            holder, last = _split(name)
        elif not holder:
            return False
        if holder in (("self", "cls") if self.python else ("this",)):
            return False
        return self._decoder(name.split(".")) or (not self.python and (last == "Buffer" or (last == "from" and _split(holder)[1] == "Buffer"))) or self._runs(name) != ""

    def _runs(self, name: str) -> str:
        """What the call of this name runs: "code", its first argument; "command", a command line; "program", a program with its
        arguments in a list; "listed", the same for an object nothing is known about, when there is such a list; "words", the same as arguments of the call; "argv" and "argv words", those after the program's own path; "address", a module; "worker"; or "" for nothing."""
        holder, last = _split(name)
        if self.python:
            return ("code" if name in _PY_CODE or last == "FunctionType" else "command" if name in _PY_WHOLE
                    else "program" if name in _PY_LISTED else "argv" if name in _PY_ARGV else "argv words" if name in _PY_WORDS else "words" if name == "asyncio.create_subprocess_exec" else "")
        if last in _JS_RUNNERS or (last == "Script" and holder == "vm") or (
                (last == "eval" or last in _JS_FUNCTIONS) and holder in _JS_GLOBALS):
            return "code"
        if last in _JS_WHOLE and holder in _PROCESSES:
            return "command"
        return "program" if last in _JS_LISTED and holder in _PROCESSES else "listed" if last in _JS_LISTED else "address" if name == "import" else "worker" if last == "Worker" else ""

    def _parameters(self, function: int) -> list[list[Name]]:
        rows = self._rows.get(function)
        if rows is None:
            rows = self._rows[function] = [[(function, self.tree.text(found)) for found in self._bound(child)]
                                           for child in self._listed(function)]
        return rows

    def _listed(self, function: int) -> list[int]:
        single, listed = self.tree.child(function, "parameter"), self.tree.child(function, "parameters")
        return [single] if single >= 0 else self.tree.children(listed) if listed >= 0 else []

    def _keywords(self, function: int) -> set[Name]:
        """The parameters a call can name."""
        found = self._named.get(function)
        if found is None:
            found = self._named[function] = {row[0] for row in self._parameters(function) if len(row) == 1}
        return found

    # -- encoded text ---------------------------------------------------------------------------------------------------

    def _weigh(self) -> bool:
        """The characters of encoded text in each value: a literal's own, and the sum of the pieces that a `+`, a list or several
        assignments put together. Two rounds: the literals, then the names that hold pieces. Returns whether any value holds
        `_ENOUGH`."""
        tree = self.tree
        dense = b"85decode" in tree.data
        for index in self.strings:
            own = self._literal(index, dense)
            if own:
                self.weight[index] = own
        for index in self.lists:
            if tree.ends[index] - index > _ENOUGH // 4:
                self._tick(tree.ends[index] - index)
                numbers = [tree.text(child, 8) for child in tree.children(index) if tree.kind(child) in ("number", "integer")]
                count = len(numbers) - numbers.count("0")  # the zeros of a table or a matrix are no text
                if count * 4 >= _ENOUGH:
                    self.weight[index] = count * 4
                    self.raw = True
        fresh = dict(self.weight)
        for _ in range(2):
            named = self._add_up(fresh)
            fresh = {}
            for key in named:
                if _PIECE <= self.sums[key] < _ENOUGH:
                    for use in self._used(key):
                        fresh[use] = self.sums[key]
            for use, own in fresh.items():
                self.weight[use] = self.weight.get(use, 0) + own
        return any(weight >= _ENOUGH for weight in (*self.weight.values(), *self.sums.values()))

    def _add_up(self, fresh: dict[int, int]) -> set[Name]:
        """Passes new weights to the values around them and to the names these are given to. A child has a higher index than its
        parent, so the highest index first is children first."""
        tree, named = self.tree, set()
        waiting = [-index for index in fresh]
        heapq.heapify(waiting)
        while waiting:
            index = -heapq.heappop(waiting)
            self._tick()
            above = tree.parent(index)
            if above < 0:
                continue
            kind = tree.kind(above)
            if kind in _SUMS and not (kind in _CALLS and tree.field(index) != "arguments" and tree.kind(index) not in _DOTTED):
                if above not in fresh:
                    heapq.heappush(waiting, -above)
                    fresh[above] = 0
                fresh[above] += fresh[index]
                self.weight[above] = self.weight.get(above, 0) + fresh[index]
                if kind in _LISTED and tree.kind(callee := self._callee(tree.parent(above))) in _DOTTED and tree.text(
                        tree.child(callee, "property", "attribute"), 8) in _ADD_TO:
                    names = self._target(tree.child(callee, "object"))
                    for name in names:
                        self.sums[name] = self.sums.get(name, 0) + fresh[index]
                        named.add(name)
            elif kind in _BINDS and tree.field(index) == _BINDS[kind][1]:
                for name in self._target(tree.child(above, _BINDS[kind][0])):
                    self.sums[name] = self.sums.get(name, 0) + fresh[index]
                    named.add(name)
            elif kind == "pair" and tree.field(index) == "value":
                for name in self._entry(above, tree.text(tree.child(above, "key"), 200)):
                    self.sums[name] = self.sums.get(name, 0) + fresh[index]
                    named.add(name)
        return named

    def _literal(self, index: int, dense: bool) -> int:
        tree = self.tree
        below = tree.children(index)
        if below:  # a text with code in it: its own words only
            return max((len(run) for child in below if tree.kind(child) in ("string_fragment", "string_content")
                        for run in _RUN.findall(tree.text(child)) if len(run) >= _ENOUGH and _encoded(run)), default=0)
        if tree.stops[index] - tree.starts[index] < _PIECE:
            return 0
        body = tree.text(index)
        if self.python:
            body = body.lstrip("rRbBuUfF")
        body = body.strip("\"'`")
        if "\n" in body:
            body = "".join([line.strip().removesuffix("\\").rstrip() for line in body.split("\n")])
        body = body.strip()
        if len(body) < _PIECE:
            return 0
        if _WHOLE.match(body):
            return len(body) if _encoded(body) else 0
        escapes = 4 * sum(1 for _ in _ESCAPE.finditer(body))
        if escapes >= _PIECE:
            self.raw = True
            return escapes
        if dense and len(body) >= _ENOUGH and _ASCII85.match(body) and len(set(body)) >= 40:
            return len(body)
        return max((len(run) for run in _RUN.findall(body) if len(run) >= _ENOUGH and _encoded(run)), default=0)

    # -- names ----------------------------------------------------------------------------------------------------------

    def _target(self, index: int) -> list[Name]:
        """The names a value assigned to the node belongs to; `a.b = x` is the name `a.b`, never all of `a`, and `a[0] = x` is `a`."""
        if index < 0:
            return []
        tree, kind = self.tree, self.tree.kind(index)
        if kind in _INDEXED:
            held, name = tree.child(index, "object", "value"), tree.child(index, "index", "subscript")
            if held >= 0 and tree.kind(held) == "identifier" and name >= 0 and tree.kind(name) in ("number", "integer", "identifier"):
                return [self._key(held)]
        if kind in _DOTTED or kind in _INDEXED:
            member = self._member(index)
            return [member] if member is not None else []
        if kind in ("property_identifier", "private_property_identifier"):  # a field of a class
            return [(self._class_of(index), "this." + tree.text(index))]
        names = [self._key(found) for found in self._bound(index)]
        if self.python and kind == "identifier" and (body := self._body_of_class(index)) >= 0:
            names.append((body, "self." + tree.text(index)))
            own = tree.child(body, "name")
            if own >= 0:
                names.append((self.owner.get(own, 0), f"{tree.text(own, 200)}.{tree.text(index, 200)}"))
        return names

    def _body_of_class(self, index: int) -> int:
        """The class whose body assigns the name at `index`, -1 when it is no class attribute."""
        above = index
        for kind in ("assignment", "expression_statement", "block", "class_definition"):
            above = self.tree.parent(above)
            if above < 0 or self.tree.kind(above) != kind:
                return -1
        return above

    def _member(self, index: int) -> Name | None:
        """The name `a.b`, `a["b"]` or `a.b.c`, for a plain `a`."""
        tree, parts = self.tree, []
        while len(parts) < 4 and (tree.kind(index) in _DOTTED or tree.kind(index) in _INDEXED):
            name = tree.child(index, "property", "attribute", "index", "subscript")
            if name < 0:
                return None
            parts.append(tree.text(name, 200).strip("\"'`"))
            index = tree.child(index, "object", "value")
            if index < 0:
                return None
        if tree.kind(index) not in ("identifier", "this") or not parts:
            return None
        holder = tree.text(index, 200)
        if holder in _SELVES:
            return self._class_of(index), ".".join(("this" if holder == "this" else "self", *reversed(parts)))
        return self.owner.get(index, 0), ".".join((holder, *reversed(parts)))

    def _class_of(self, index: int) -> int:
        """The class a node lies in, or the whole file: what `this` and `self` stand for."""
        passed, here = [], index
        while here > 0 and here not in self._classes and self.tree.kind(here) not in _CLASSES:
            passed.append(here)
            here = self.tree.parent(here)
        found = self._classes.get(here, max(here, 0))
        self._tick(len(passed))
        for step in passed:
            self._classes[step] = found
        return found

    def _entry(self, pair: int, key: str) -> Iterator[Name]:
        """`{key: value}` given to a name `a` is the name `a.key`: one entry of an object says nothing about the others."""
        tree, path = self.tree, [key.strip("\"'`")]
        here = tree.parent(pair)
        while here >= 0 and len(path) < 4:
            above = tree.parent(here)
            if above < 0:
                return
            kind = tree.kind(above)
            if kind == "pair":
                path.append(tree.text(tree.child(above, "key"), 200).strip("\"'`"))
                here = tree.parent(above)
                continue
            path.reverse()
            if kind in _BINDS and tree.field(here) == _BINDS[kind][1]:
                yield from self._entry_of(tree.child(above, _BINDS[kind][0]), path)
            elif kind in _LISTED and tree.kind(tree.parent(above)) in _CALLS:
                call, place = tree.parent(above), tree.positions[here]
                for function in self._reached(call):
                    rows = self._rows_of(call, function)
                    if place < len(rows):
                        listed = self._listed(function)[place - len(rows)]
                        yield from self._entry_of(listed, path)
            return

    def _entry_of(self, target: int, path: list[str]) -> Iterator[Name]:
        """The names an entry of an object gets when `target` is given the object: `a.b` of a name `a`, and what `{b: c}` binds."""
        waiting = [(target, 0)]
        while waiting:
            self._tick()
            target, at = waiting.pop()
            kind = self.tree.kind(target) if target >= 0 else ""
            if kind in _PATTERN_PART:
                waiting.append((self.tree.child(target, _PATTERN_PART[kind]), at))
            elif kind == "object_pattern" and at < len(path):
                waiting.extend((bound, at + 1) for bound in self._pattern_keys(target).get(path[at], ()))
            elif kind == "object_pattern" or kind == "shorthand_property_identifier_pattern":
                yield from ((owner, ".".join((name, *path[at:]))) for owner, name in map(self._key, self._bound(target)))
            elif kind not in _PATTERNS and kind not in _INDEXED:
                yield from ((owner, ".".join((name, *path[at:]))) for owner, name in self._target(target))

    def _pattern_keys(self, pattern: int) -> dict[str, list[int]]:
        """What stands in `{a, b: c}` at each key."""
        found = self._keys_of.get(pattern)
        if found is None:
            tree, found = self.tree, {}
            for part in tree.children(pattern):
                self._tick()
                whole = tree.kind(part) == "pair_pattern"
                key = tree.child(part, "key") if whole else tree.child(part, "left") if tree.kind(part) in _PATTERN_PART else part
                bound = tree.child(part, "value") if whole else key
                if key >= 0 and bound >= 0 and tree.kind(key) != "rest_pattern":
                    found.setdefault(tree.text(key, 200).strip("\"'`"), []).append(bound)
            self._keys_of[pattern] = found
        return found

    def _used(self, key: Name) -> list[int]:
        """The places that name `key`."""
        name = key[1]
        if "." in name:
            if self._member_uses is None:
                self._member_uses = {}
                for index in self.members:
                    self._tick()
                    found = self._member(index)
                    if found is not None:
                        self._member_uses.setdefault(found, []).append(index)
            return self._member_uses.get(key, [])
        if name not in self._uses:  # once per name: a bundle uses a short one in thousands of scopes
            grouped: dict[Name, list[int]] = {}
            for index in self.by_name.get(name, ()):
                self._tick()
                if self.tree.kind(index) != "shorthand_property_identifier_pattern":
                    grouped.setdefault((self.owner[index], name), []).append(index)
            self._uses[name] = grouped
        return self._uses[name].get(key, [])

    # -- where a state goes ---------------------------------------------------------------------------------------------

    def _onward(self, source: int | Name | Place | tuple[int], state: int) -> Iterator[tuple[int | Name | Place | tuple[int], int]]:
        """What takes a state from `source`, a node, a name or `(call,)`, the callbacks of a call, and which state it takes."""
        if isinstance(source, tuple):
            if len(source) == 1:
                yield from (((function, -1, None), state) for function in self._callbacks(source[0]))
            elif len(source) == 3:
                rows = self._parameters(source[0])
                yield from ((name, state) for row in (rows if source[1] < 0 else rows[source[1]:source[1] + 1]) for name in row)
            else:
                yield from ((use, state) for use in self._used(source))
                yield from ((name, state) for name in self.unpacked.get(source, ()))
                base, _, rest = source[1].partition(".")
                if rest and base not in _SELVES:
                    names, members = self._passed((source[0], base))
                    # `h.c = o` takes `o.k` and no deeper entry: `a.b = a` would never end
                    for target in names if "." in rest else itertools.chain(names, members):
                        for name in self._entry_of(target, rest.split(".")):
                            self.followed += 1
                            if self.followed > MAX_FOLLOWED:
                                raise TimeLimit(self.tree.path, "syntax_trees")
                            yield name, state
            return
        tree, above = self.tree, self.tree.parent(source)
        if above < 0:
            return
        if tree.kind(source) in _FUNCTIONS:  # its state is what it gives back
            yield from ((call, state) for call in self._calls_of(source, above))
            return
        kind, field = tree.kind(above), tree.field(source)
        if kind in ("return_statement", "yield_expression", "yield") or (
                kind == "expression_list" and tree.kind(tree.parent(above)) == "return_statement"):
            function = self.function[self.scope[source]]
            if function:
                yield function, state
        elif kind in ("arrow_function", "lambda"):
            if field == "body":
                yield above, state
        elif kind in _BINDS:
            if field == _BINDS[kind][1]:
                yield from ((name, state) for name in self._target(tree.child(above, _BINDS[kind][0])))
                if kind in ("assignment_expression", "named_expression", "assignment"):  # `a = b = text`
                    yield above, state
        elif kind == "as_pattern":
            if tree.positions[source] == 0:
                yield from ((name, state) for name in self._target(tree.children(above)[-1]))
        elif kind == "pair":
            if field == "value":
                yield from ((name, state) for name in self._entry(above, tree.text(tree.child(above, "key"), 200)))
        elif tree.kind(source) == "shorthand_property_identifier":
            yield from ((name, state) for name in self._entry(source, tree.text(source)))
        elif kind in _LISTED:
            callee = self._callee(tree.parent(above)) if tree.kind(tree.parent(above)) in _CALLS else -1
            if state != _ENCODED and callee >= 0 and tree.kind(callee) in _DOTTED and tree.text(
                    tree.child(callee, "property", "attribute"), 8) in _ADD_TO:
                for name in self._target(tree.child(callee, "object")):
                    if self._joined(name) or self._flagged(name):
                        self.grown.add(name)
                        yield name, state
            yield from self._given(tree.parent(above), above, source, state)
        elif kind == "keyword_argument":
            if field == "value" and tree.kind(tree.parent(above)) in _LISTED:
                yield from self._given(tree.parent(tree.parent(above)), tree.parent(above), above, state)
        elif kind in _FUNCTIONS or kind in _STOPS:
            return
        elif not self._apart(source, above, kind, field):
            if kind in _CALLS and tree.kind(source) in _DOTTED:  # `list.map(x => ...)`
                yield (above,), state
            yield above, self._mixed(source, above, kind, state)

    def _calls_of(self, function: int, above: int) -> Iterator[int]:
        """The calls that give back what a function returns, and the calls it is handed to (`list.map(decode)`)."""
        tree = self.tree
        while tree.kind(above) == "parenthesized_expression":
            function, above = above, tree.parent(above)
        if tree.kind(above) in _CALLS or tree.kind(above) in _LISTED:
            yield above
        name = tree.child(function, "name")
        keys: list[Name] = []
        if name >= 0 and tree.kind(name) == "identifier":
            keys.append((self.function[self.scope[function]] if self.python else self.scope[function], tree.text(name)))
        if tree.kind(above) in _BINDS:
            target = tree.child(above, _BINDS[tree.kind(above)][0])
            if target >= 0 and tree.kind(target) == "identifier":
                keys.append(self._key(target))
        for key in keys:
            if len(self.functions.get(key, ())) <= _FEW:
                for use in self._used(key):
                    holder = tree.parent(use)
                    if tree.kind(holder) in _CALLS or tree.kind(holder) in _LISTED:
                        yield holder
        method = tree.text(name, 200) if name >= 0 and (self.python or tree.kind(name) != "identifier") else ""
        if method and len(self.methods.get(method, ())) == 1:
            if self._method_calls is None:
                self._method_calls = {}
                for call in self.calls:
                    self._tick()
                    callee = tree.child(call, "function", "constructor")
                    if callee >= 0 and tree.kind(callee) in _DOTTED:
                        self._method_calls.setdefault(tree.text(tree.child(callee, "property", "attribute"), 200), []).append(call)
            yield from self._method_calls.get(method, ())

    def _joined(self, name: Name) -> bool:
        """The list of this name is put together to one text, `o.join("")`, `"".join(o)`, `bytes(o)`, or an element is taken from it,
        `o.pop()`, `o[0]`. A list that is only handed on, such as the arguments of a command, says nothing about its elements."""
        found = self._joins.get(name)
        if found is None:
            tree, found = self.tree, False
            for use in self._used(name):
                self._tick()
                above = tree.parent(use)
                if tree.kind(above) in _DOTTED:
                    found = tree.text(tree.child(above, "property", "attribute"), 12) in (
                        ("join", "decode") if "." in name[1] else _TAKEN)  # of a member any part of a program may take one
                elif tree.kind(above) in _INDEXED:
                    found = tree.field(use) in ("object", "value")
                elif tree.kind(above) in _LOOPS:  # `for (const piece of o)`
                    found = tree.field(use) == "right"
                else:
                    if tree.kind(above) in ("spread_element", "list_splat"):
                        above = tree.parent(above)
                    call = tree.parent(above) if tree.kind(above) in _LISTED else -1
                    found = call >= 0 and tree.kind(call) in _CALLS and self._name(call).rpartition(".")[2] in _JOINS
                if found:
                    break
            self._joins[name] = found
        return found

    def _passed(self, name: Name) -> tuple[list[int], list[int]]:
        """What an object is given to as a whole: `b = a`, and the parameter of a function that is called with `a`. An entry of
        the object is an entry of those."""
        found = self._handed.get(name)
        if found is None:
            tree, seen = self.tree, set()
            for use in self._used(name):
                self._tick()
                above = tree.parent(use)
                kind = tree.kind(above)
                if kind in _BINDS and tree.field(use) == _BINDS[kind][1]:
                    target = tree.child(above, _BINDS[kind][0])
                    if target >= 0:
                        seen.add(target)
                elif kind in _LISTED and tree.kind(tree.parent(above)) in _CALLS:
                    for function in self._reached(tree.parent(above)):
                        place, rows = tree.positions[use], self._rows_of(tree.parent(above), function)
                        if place < len(rows):
                            seen.add(self._listed(function)[place - len(rows)])
            targets = sorted(seen)
            found = self._handed[name] = ([at for at in targets if tree.kind(at) not in _DOTTED],
                                          [at for at in targets if tree.kind(at) in _DOTTED])
        return found

    def _callbacks(self, call: int) -> Iterator[int]:
        """The functions of the file that a call is handed: they get what the call works on."""
        tree, seen = self.tree, 0
        for argument in self._arguments(call):
            if tree.kind(argument) == "keyword_argument":  # `Thread(target=run, args=(text,))`
                argument = tree.child(argument, "value")
            kind = tree.kind(argument)
            functions = [argument] if kind in _FUNCTIONS else self.functions.get(self._key(argument), []) if kind == "identifier" else []
            if functions and len(functions) <= _FEW and seen < _FEW:
                seen += 1
                yield from functions

    def _given(self, call: int, listed: int, argument: int, state: int) -> Iterator[tuple[int | Name | Place | tuple[int], int]]:
        """An argument of a call to a function of this file is that function's parameter; of any other call, it is part of the call's
        value, and the functions written beside it get it too (`run(text, code => ...)`)."""
        tree = self.tree
        if call < 0 or tree.kind(call) not in _CALLS:
            yield listed, state
            return
        reached = self._reached(call)
        name = self._name(call)
        if not reached or self._library(name):
            if name.rpartition(".")[2] in _MEASURES or name.startswith("WebAssembly."):
                return
            yield (call,), state
            yield listed, self._formatted(call, state) if name.endswith(".format") else state
        if not reached:
            return
        keyword = tree.text(tree.child(argument, "name"), 200) if tree.kind(argument) == "keyword_argument" else None
        for function in reached:
            if keyword is not None:
                if (function, keyword) in self._keywords(function):
                    yield (function, keyword), state
            else:
                skipped = len(self._parameters(function)) - len(self._rows_of(call, function))
                yield (function, tree.positions[argument] + skipped, None), state

    def _rows_of(self, call: int, function: int) -> list[list[Name]]:
        """The parameters a call fills: without the `self` of a Python method."""
        rows = self._parameters(function)
        if self.python and rows and rows[0] and rows[0][0][1] in ("self", "cls") and self.tree.kind(self._callee(call)) in _DOTTED:
            return rows[1:]
        return rows

    def _apart(self, source: int, above: int, kind: str, field: str) -> bool:
        """`source` is written inside `above` and is no part of its value: a key, a condition, a side of a comparison, or the size of
        something."""
        tree = self.tree
        if kind == "ternary_expression":
            return field == "condition"
        if kind == "conditional_expression":  # Python: value, condition, value
            return tree.positions[source] == 1
        if kind in _BINARY:
            sign = tree.signs.get(above, "")
            return sign in _COMPARES or (sign == "&&" and field == "left")
        if kind == "sequence_expression":  # `a, b` is `b`
            return not tree.last(source)
        if kind in _DOTTED:
            return field != "object" or tree.text(tree.child(above, "property", "attribute"), 12) in _NO_VALUE
        if kind in _INDEXED:
            return field not in ("object", "value")
        if kind in _CALLS:
            return field == "type_arguments"
        return False

    # -- a decoded value among the script's own words -------------------------------------------------------------------

    def _mixed(self, source: int, above: int, kind: str, state: int) -> int:
        """The state of a text that `source` is put into. A command that names a decoded value is the script's own command (`_PART`),
        unless the words before the value tell an interpreter to run it."""
        if state == _PART:
            return state
        tree = self.tree
        if state == _ENCODED:  # `"data:text/javascript;base64," + text`: the address decodes it
            before = -1
            if kind in _BINARY and tree.field(source) == "right":
                before = tree.child(above, "left")
            elif kind == "template_substitution" and tree.positions[above]:
                before = tree.children(tree.parent(above))[tree.positions[above] - 1]
            return _DECODED if before >= 0 and _DATA_HEAD.search(self._words(before)[-120:]) else state
        if kind in _BINARY:
            if tree.signs.get(above) not in ("+", "%"):
                return state
            left = tree.field(source) == "right"
            other = tree.child(above, "left" if left else "right")
            for _ in range(4):  # the words next to the value: the end of what stands before it
                if other >= 0 and tree.kind(other) in _BINARY:
                    other = tree.child(other, "right")
            if other < 0 or tree.kind(other) not in _STRINGS:
                return state
            words = self._words(other)
            return state if not words.strip() or (left and _TOLD.search(words[-300:])) else _PART
        if kind in ("template_substitution", "interpolation"):
            before = tree.positions[above]
            whole = tree.parent(above)
            words = self._words(tree.children(whole)[before - 1]) if before else ""
            return state if not self._has_words(whole) or _TOLD.search(words[-300:]) else _PART
        if kind in _ARRAYS:
            row, place = tree.children(above), tree.positions[source]
            first = row[0]
            if not self._has_words(above):  # `[tool, name]` gives a program a value; `[text, text]` is made of what was decoded
                holds = tree.parent(above)
                if not self.python and tree.kind(holds) == "variable_declarator":  # `const args = [file, name]`, for a program
                    self.grown.update(self._target(tree.child(holds, "name")))
                return state if place == 0 or first in self.state else _PART
            flagged = place > 0 and tree.kind(row[place - 1]) in _STRINGS and _FLAG.match(self._words(row[place - 1])) is not None
            starts = self._interprets(first) or (tree.kind(first) in _STRINGS and self._words(first).startswith("-")) or (
                not self.python and tree.kind(first) not in _STRINGS)  # in JavaScript the program stands before the list
            return state if flagged and starts else _PART
        return state

    def _formatted(self, call: int, state: int) -> int:
        held = self.tree.child(self._callee(call), "object")
        if state != _DECODED or held < 0 or self.tree.kind(held) not in _STRINGS:
            return state
        words = self._words(held)
        return state if _TOLD.search(words.partition("{")[0][-300:]) or not re.sub(r"\{\w*\}", "", words).strip() else _PART

    def _words(self, index: int) -> str:
        """The text of a literal without its quotes, its first and last 400 characters when it is long."""
        tree = self.tree
        if tree.stops[index] - tree.starts[index] > 1000:
            text = tree.text(index, 400) + tree.data[tree.stops[index] - 400:tree.stops[index]].decode("utf-8", "replace")
        else:
            text = tree.text(index)
        if tree.kind(index) not in _STRINGS:
            return text
        return (text.lstrip("rRbBuUfF") if self.python else text).strip("\"'`")

    def _has_words(self, index: int) -> bool:
        """The list or the text holds words of the script's own beside its values."""
        found = self._worded.get(index)
        if found is None:
            found = self._worded[index] = any(
                (self.tree.kind(child) in _STRINGS or self.tree.kind(child) in ("string_fragment", "string_content"))
                and self._words(child).strip() != "" and child not in self.state for child in self.tree.children(index))
        return found

    def _interprets(self, index: int) -> bool:
        """The program a list or a call starts is an interpreter, by its name or by the name of the variable that holds it."""
        tree = self.tree
        if tree.kind(index) in _STRINGS:
            return _INTERPRETER.match(self._words(index)) is not None
        if tree.kind(index) in _NAMES and (text := self.words.get(self._key(index))) is not None:
            return _INTERPRETER.match(text) is not None
        name = self._dotted(tree.child(index, "function") if tree.kind(index) in _CALLS else index)
        return _INTERPRETER_NAMED.search(name) is not None or (
            tree.kind(index) in _NAMES and any(_INTERPRETER_NAMED.search(own) is not None for own in (
                tree.text(index, 200), self.keys.get(self._key(index), ""))))

    # -- the answer -----------------------------------------------------------------------------------------------------

    def _decodes(self, call: int) -> bool:
        tree = self.tree
        name = self._name(call)
        parts = name.split(".")
        if parts[-1] in _PASSED_ON and len(parts) > 1 and not self.python:
            parts.pop()
        arguments = self._arguments(call)[:_FEW]
        if self._decoder(parts):
            return True
        if parts[-1] in _NO_DECODER:
            return False
        texts = [tree.text(argument, 16) for argument in arguments if tree.kind(argument) == "string"]
        if self.python:
            if any(_PY_ENCODING.match(text) for text in texts):
                return True
        elif parts[-1] in ("from", "Buffer") and "Buffer" in parts:  # with another encoding, or none, it turns text into bytes
            return any(_ENCODING.match(text) for text in texts) or (
                len(arguments) > 1 and tree.kind(arguments[1]) not in _STRINGS) or (self.raw and len(arguments) == 1)
        elif any(_ENCODING.match(text) for text in texts):
            return True
        # `list.map(String.fromCharCode)`, `map(chr, numbers)`
        return any(self._decoder(self._dotted(argument).split(".")) for argument in arguments
                   if tree.kind(argument) in _DOTTED or tree.kind(argument) == "identifier")

    def _decoder(self, parts: list[str]) -> bool:
        last = parts[-1]
        if self.python:
            return last in _PY_DECODERS or (last in ("loads", "load") and parts[0] in _PY_LOADERS) \
                or (last in ("bytes", "bytearray") and len(parts) == 1 and self.raw) or parts[:-1] == ["codecs"] and last == "decode"
        return last in _JS_DECODERS or (self.raw and (last == "Uint8Array" or parts[-2:] == ["Uint8Array", "from"]))

    def settle(self) -> bool:
        """Every state, from the encoded texts on. A state only grows, so each node is passed on at most three times. Returns whether
        anything was decoded."""
        tree = self.tree
        for index in self.declaring:
            self._tick()
            self._declare(index)
        self._resolve()
        for index in self.functions_at:
            self._tick()
            self._name_function(index)
            for part in () if self.python else self._listed(index):
                part = tree.child(part, "pattern", "left") if tree.kind(part) in _PATTERN_PART else part
                if part >= 0 and tree.kind(part) == "object_pattern":  # `function run({python: c})`
                    for key, bound in self._pattern_keys(part).items():
                        for name in (name for node in bound for name in self._entry_of(node, [])):
                            self.keys.setdefault(name, key)
        for index in sorted((*self.declaring, *self.given)):
            self._tick()
            self._alias(index)
        heavy = self._weigh()
        waiting: list[int | Name | Place | tuple[int]] = []

        def raise_to(target: int | Name | Place | tuple[int], state: int) -> None:
            held = self.state.get(target, 0)
            if held < state:
                if state == _ENCODED and isinstance(target, int) and tree.kind(target) in _CALLS and self._decodes(target):
                    state = _DECODED
                self.state[target] = state
                waiting.append(target)

        if self.raw:  # `"\x65\x76..."`: the language decodes it
            for index in self.strings:
                if index in self.weight and _ESCAPED.match(tree.text(index, 400)):
                    raise_to(index, _DECODED)
        if not self.python and b";base64," in tree.data:
            for index in self.strings:
                if _DATA_CODE.match(tree.text(index, 400)):
                    raise_to(index, _DECODED)
        if heavy:
            for found in (self.weight, self.sums):
                for target, weight in found.items():
                    if weight >= _ENOUGH:
                        raise_to(target, _ENCODED)
        while waiting:
            source = waiting.pop()
            for target, state in self._onward(source, self.state[source]):
                self._tick()
                raise_to(target, state)
        return any(state != _ENCODED for state in self.state.values())

    def _alias(self, index: int) -> None:
        """`d = base64.b64decode`, `const {execSync: run} = require("child_process")`: the name stands for what it was given."""
        tree, kind = self.tree, self.tree.kind(index)
        if kind not in ("variable_declarator", "assignment", "assignment_expression"):
            return
        target, value = tree.child(index, _BINDS[kind][0]), tree.child(index, _BINDS[kind][1])
        if target < 0 or value < 0:
            return
        if tree.kind(value) == "await_expression":  # `await import("a")`
            value = next(iter(tree.children(value)), value)
        shape = tree.kind(value)
        if tree.kind(target) == "identifier":
            if shape in _DOTTED or shape == "identifier" or (shape in _CALLS and self._module_of(value) != "?"):
                self.aliases.setdefault(self._key(target), value)
            elif shape == "string" and tree.stops[value] - tree.starts[value] <= 60:
                self.words.setdefault(self._key(target), self._words(value))
        elif tree.kind(target) == "object_pattern":
            module = self._module_of(value) if shape in _CALLS else self._dotted(value) if shape in _NAMES or shape in _DOTTED else "?"
            holder = self._member(value) if shape in _DOTTED else self._key(value) if shape in _NAMES else None
            for key, bound in self._pattern_keys(target).items():
                for name in (name for part in bound for name in self._entry_of(part, [])):
                    self.keys.setdefault(name, key)
                    if module != "?":
                        self.aliases.setdefault(name, f"{module}.{key}")
                    if holder is not None:
                        self.unpacked.setdefault((holder[0], f"{holder[1]}.{key}"), []).append(name)

    def runs(self) -> set[int]:
        """The lines of the calls that run a decoded value."""
        tree, calls = self.tree, set()
        for source, state in self.state.items():
            if state == _ENCODED:
                continue
            if isinstance(source, tuple):
                if len(source) == 1:
                    calls.add(source[0])
                continue
            above = tree.parent(source)
            if above >= 0 and tree.kind(above) in ("keyword_argument", "spread_element"):
                above = tree.parent(above)
            elif above >= 0 and tree.kind(above) == "pair":  # `spawnSync("node", {input: text})`
                above = tree.parent(tree.parent(above))
            if above >= 0 and tree.kind(above) in _LISTED and tree.kind(tree.parent(above)) in _CALLS:
                calls.add(tree.parent(above))
        found = set()
        for call in calls:
            self._tick(8)
            if self._judged(call):
                found.add(tree.line(call))
        return found

    def _held(self, index: int) -> int:
        """The state of an argument, through `*`, `...` and `name=`."""
        if self.tree.kind(index) in ("keyword_argument", "spread_element", "list_splat"):
            index = self.tree.children(index)[-1] if self.tree.children(index) else index
        return self.state.get(index, 0)

    def _judged(self, call: int) -> bool:
        """The call runs a decoded value as code, as a command, or by an interpreter."""
        tree = self.tree
        name, arguments = self._name(call), self._arguments(call)
        if self._reached(call) and name not in ("eval", "exec", "Function") and not self._library(name):
            return False  # a function of the file, read as what it is; an `eval` the file defines may be there for show
        holder, _, last = name.rpartition(".")
        if last in _PASSED_ON and holder and not self.python:  # `eval.call(null, text)`; `subprocess.call` is a runner itself
            holder, _, last = holder.rpartition(".")
            name = f"{holder}.{last}" if holder else last
            code = arguments
        else:
            code = arguments[:1]
        if (call,) in self.state and self.state[(call,)] != _ENCODED:  # `text.then(eval)`, `map(exec, texts)`
            for argument in arguments[:_FEW]:
                if tree.kind(argument) == "keyword_argument":  # `Thread(target=exec, args=(text,))`
                    argument = tree.child(argument, "value")
                if tree.kind(argument) in _DOTTED or tree.kind(argument) == "identifier":
                    handed = self._runs(self._dotted(argument))
                    if handed == "code" or (handed == "command" and self.state[(call,)] == _DECODED):
                        return True
        runs = self._runs(name)
        if runs == "code":
            return any(self._held(argument) >= _PART for argument in (arguments if last in _JS_FUNCTIONS else code))
        if not self.python and runs in ("command", "program") and not holder and self._declared(call):
            return False  # an `exec` that a caller or another module gives
        if runs == "command":
            return any(self._held(argument) == _DECODED for argument in code) or (
                not self.python and len(arguments) > 1 and self._reads_program(self._line(arguments[0])) and self._input(arguments[1]))
        if runs in ("words", "argv words"):
            return self._told(arguments[1:] if runs == "argv words" else arguments)
        if runs == "argv":
            return self._started(arguments[1:2])
        if runs == "address":  # of a path it is any module; the code itself stands in a `data:` address, or in a `blob:` one
            return any((self._held(argument) >= _PART and self._has(b"data:")) or (
                self._held(argument) == _DECODED and self._has(b"createObjectURL")) for argument in code)
        if runs == "worker":
            return len(arguments) > 1 and re.search(r"\beval\s*:\s*true", tree.text(arguments[1], 1000)) is not None \
                and self._held(arguments[0]) >= _PART
        if runs == "listed":  # `d.spawn(c, ["-c", text])`, as a bundle writes it
            listed = arguments[1] if len(arguments) > 1 else -1
            callee = tree.child(listed, "function") if listed >= 0 and tree.kind(listed) == "call_expression" else -1
            if callee >= 0 and tree.kind(callee) in _DOTTED and tree.text(tree.child(callee, "property"), 8) == "concat":
                listed = tree.child(callee, "object")  # `["-c", text].concat(more)`
            return listed >= 0 and tree.kind(listed) in _ARRAYS and self._interprets(arguments[0]) \
                and self._held(listed) == _DECODED and self._has_words(listed)
        if runs != "program":
            return False
        if self.python:
            return self._started(arguments)
        if any(self._held(argument) == _DECODED for argument in code):
            return True
        if len(arguments) < 2 or not self._interprets(arguments[0]):
            return False
        # a list with no words of its own names a file or a value, and tells the interpreter nothing
        listed = arguments[1]
        if self._held(listed) == _DECODED and (self._has_words(listed) if tree.kind(listed) in _ARRAYS else not self._grown(listed)):
            return True
        if tree.kind(listed) == "object":
            return self._input(listed)
        return len(arguments) > 2 and self._reads_program(self._line(listed)) and self._input(arguments[2])

    def _declared(self, call: int) -> bool:
        """The plain name a call calls is one the file declares: a parameter, a variable, a class."""
        callee = self._callee(call)
        if callee < 0 or self.tree.kind(callee) not in _NAMES:
            return False
        owner, name = self._key(callee)
        return name in self.names.get(owner, ()) and (owner, name) not in self.aliases

    def _grown(self, index: int) -> bool:
        """The list of this name got values, or was written with values, and no flag that tells an interpreter to run the next one."""
        return self.tree.kind(index) in _NAMES and (name := self._key(index)) in self.grown and not self._flagged(name)

    def _flagged(self, name: Name) -> bool:
        """The list of this name holds the words that make an interpreter run what follows: `args = ["-e"]`, `args.unshift("-e")`; in
        Python with the interpreter itself, `args = ["python", "-c"]`."""
        found = self._flags.get(name)
        if found is None:
            tree, flag, starts = self.tree, False, not self.python
            for use in self._used(name):
                self._tick()
                above = tree.parent(use)
                kind, call = tree.kind(above), tree.parent(above)
                words: list[int] = []
                if kind in _BINDS and tree.field(use) == _BINDS[kind][0]:
                    value = tree.child(above, _BINDS[kind][1])
                    words = tree.children(value) if value >= 0 and tree.kind(value) in _ARRAYS else []
                    starts = starts or (bool(words) and self._interprets(words[0]))
                elif kind in _DOTTED and call >= 0 and tree.kind(call) in _CALLS and self._callee(call) == above:
                    for word in self._arguments(call):  # `args.push("-e")`, `args.extend(["-c", text])`
                        words.extend(tree.children(word) if tree.kind(word) in _ARRAYS else (word,))
                self._tick(len(words))
                flag = flag or any(tree.kind(word) in _STRINGS and _FLAG.match(self._words(word)) for word in words)
                if flag and starts:
                    break
            found = flag and starts
            self._flags[name] = found
        return found

    def _has(self, sign: bytes) -> bool:
        """The file builds addresses of code: with `data:`, or with `createObjectURL`."""
        if self._addresses is None:
            self._addresses = frozenset(sign for sign, found in (
                (b"data:", _CODE_ADDRESS.search(self.tree.data) is not None),
                (b"createObjectURL", b"createObjectURL" in self.tree.data)) if found)
        return sign in self._addresses

    def _line(self, index: int) -> list[str] | None:
        """The words of a command line or of a list of literals; None for anything else."""
        tree = self.tree
        if tree.kind(index) in _STRINGS:
            return self._words(index).split() if tree.stops[index] - tree.starts[index] < 200 else None
        if tree.kind(index) not in _ARRAYS or len(tree.children(index)) > 20:
            return None
        row = tree.children(index)
        return [self._words(child) for child in row] if all(tree.kind(child) in _STRINGS for child in row) else None

    def _reads_program(self, words: list[str] | None) -> bool:
        """An interpreter started with these words reads its program from the standard input: they name no file and no code. A command
        line names the interpreter first."""
        if words is None:
            return False
        if words and _INTERPRETER.match(words[0]):
            words = words[1:]
        return all(_NO_PROGRAM.match(word) for word in words)

    def _input(self, index: int) -> bool:
        """The options of a started interpreter hand it a decoded `input`."""
        tree = self.tree
        return tree.kind(index) == "object" and any(
            tree.kind(entry) == "pair" and tree.text(tree.child(entry, "key"), 9).strip("\"'") == "input"
            and self.state.get(tree.child(entry, "value"), 0) >= _PART for entry in tree.children(index))

    def _started(self, arguments: list[int]) -> bool:
        """`subprocess.run` and the like: the command, its first argument or `args=`, or what `input=` hands an interpreter."""
        tree = self.tree
        named = {tree.text(tree.child(argument, "name"), 20): argument for argument in arguments
                 if tree.kind(argument) == "keyword_argument"}
        command = arguments[0] if arguments and tree.kind(arguments[0]) != "keyword_argument" else named.get("args", -1)
        if command < 0:
            return False
        if tree.kind(command) == "keyword_argument":
            command = tree.child(command, "value")
        if self._held(command) == _DECODED:
            return not self._grown(command)
        if "input" not in named or self._held(named["input"]) < _PART:
            return False
        if tree.kind(command) in _ARRAYS:
            row = tree.children(command)
            return bool(row) and self._interprets(row[0]) and all(
                tree.kind(child) in _STRINGS and _NO_PROGRAM.match(self._words(child)) for child in row[1:20]) and len(row) <= 20
        words = self._line(command)
        return bool(words) and _INTERPRETER.match(words[0]) is not None and self._reads_program(words)

    def _told(self, arguments: list[int]) -> bool:
        """A program and its arguments, written as arguments of one call."""
        return bool(arguments) and self._interprets(arguments[0]) and any(
            self._held(argument) == _DECODED and self.tree.kind(before) in _STRINGS and _FLAG.match(self._words(before))
            for before, argument in itertools.pairwise(arguments))


def _module(text: str) -> str:
    """The module a `require` or an `import` names, without quotes and without `node:`."""
    return text.strip("\"'`").removeprefix("node:")


def _split(name: str) -> tuple[str, str]:
    holder, _, last = name.rpartition(".")
    return holder, last


def grammar_of(path: str) -> str | None:
    """The grammar `loader_lines` reads a file of this name with, or None."""
    suffix = path[path.rfind("."):].lower() if "." in path.rpartition("/")[2] else ""
    return JAVASCRIPT.get(suffix) or PYTHON.get(suffix)


def grammar_of_script(path: str, content: bytes) -> str | None:
    """`grammar_of`, and for a name without an extension the grammar its `#!` line asks for."""
    if (grammar := grammar_of(path)) is not None or "." in path.rpartition("/")[2][1:] or not content.startswith(b"#!"):
        return grammar
    return _SHEBANGS.get(shebang_kind(content[:200].partition(b"\n")[0].decode("utf-8", "replace")))


def can_hold(grammar: str, content: bytes) -> bool:
    """Whether a program can hold such a payload at all, from its text alone: what a caller asks before it keeps a file."""
    return _candidate(content.decode("utf-8", "replace"), grammar == "python")


def _candidate(text: str, python: bool) -> bool:
    decodes, runs = (_PY_DECODES, _PY_RUNS) if python else (_JS_DECODES, _JS_RUNS)
    return decodes.search(text) is not None and runs.search(text) is not None and _worth(text)


def loader_lines(text: str, grammar: str, path: str, meter: Meter | None = None) -> list[int]:
    """The lines of `text` that run a payload the text itself holds encoded, sorted, each once."""
    python = grammar == "python"
    if not _candidate(text, python):
        return []
    reading = _Reading(CompactTree(grammar, text, path, meter), python, meter, path)
    return sorted(reading.runs()) if reading.settle() else []


__all__ = ["JAVASCRIPT", "PYTHON", "can_hold", "grammar_of", "grammar_of_script", "loader_lines"]
