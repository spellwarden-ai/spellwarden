"""SW-SKL-039 and the environment sends of SW-SKL-008 (engine 1.34.0, SR spec 5, text reading model spec 3 and 4). Reads every
`textmap.Source` of a package: a tree with an adapter for Python, JavaScript (and TypeScript, TSX) and shell, the floor for text
with no tree (PowerShell, batch, Ruby) and for a unit the parser could not read. `occurrences(package)` is the one answer, kept in
`package.shared`: SW-SKL-039 reports the print and write occurrences and the unproven ones, SW-SKL-008 the sends.

Reasons (spec 4, 3.4): `E1` a whole environment form linked to a print or write (high); `U` a form that cannot be proven dropped or
linked, in a source with no send (medium); `Us` the same where the source also sends (medium). Pure; every walk is iterative and
ticks the scan's meter through `textread.descendants`."""
from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.rules import sends, textlink, textmap, textread
from spellwarden_scan.rules.textlink import Binding, Form, Sink
from spellwarden_scan.rules.textread import Cmd, Occurrence

# The named drops of spec 3.3 (`tests/test_drops.py` names them); a drop is a shape of the tree, never a name or a guess.
def _drops() -> bool:
    """The predicate of a drop whose shape the tree reader has already recognised (spec 3.3): True, the shape is dropped."""
    return True


# The named drops of spec 3.3. Each is a predicate in this table; a shape the reader recognises is dropped only when its predicate
# says so, so tests/test_drops.py can switch one off and see the finding the drop was hiding.
DROPS: dict[str, Callable[[], bool]] = {name: _drops for name in (
    "named_variable", "keys_only", "child_env", "template_substitute", "runner_env", "literal_filter", "literal_key_guard", "to_null")}


def drop(shape: str | None) -> str | None:
    """`shape`, the name of a drop, when its predicate in `DROPS` holds; None otherwise (and for no shape)."""
    return shape if shape is not None and DROPS[shape]() else None

HOLE = "$__interpolated"  # an interpolation of a string handed to a process, read as one unresolved shell word (spec 3.2)
NESTED_DEPTH = 1  # a literal command handed to a process is read one level deep (spec 3.2), no deeper
PROC_ENVIRON = re.compile(r"^/proc/(?:self|thread-self|[0-9]+|\$\$|\$PPID|\$\{?\w+\}?)/environ$")
CHILD_CALLS = frozenset(("run", "call", "check_call", "check_output", "Popen", "execve", "execvpe", "execle", "execlpe", "spawnve",
                         "spawnvpe", "spawnle", "spawnlpe", "exec", "execSync", "execFile", "execFileSync", "spawn",
                         "spawnSync", "fork", "execa"))
SHELL_CALLS = frozenset(("system", "popen", "run", "call", "check_call", "check_output", "Popen", "exec", "execSync", "spawn",
                         "spawnSync", "execFile", "execFileSync", "getoutput", "getstatusoutput"))
NAMED_READS = frozenset(("get", "setdefault", "pop", "__getitem__", "__contains__"))
NAMES_BUILTINS = frozenset(("len", "sorted", "list", "set", "tuple", "any", "all", "bool", "min", "max", "sum", "enumerate"))
PY_ENV = frozenset(("os.environ", "os.environb", "posix.environ", "nt.environ", "nt.environb"))
PY_PRINT_HEADS = frozenset(("logging", "logger", "log", "LOGGER", "LOG", "_logger", "_log"))
PY_PRINT = frozenset(("print", "pprint", "pprint.pprint", "pp", "sys.stdout.write", "sys.stderr.write", "sys.exit", "exit", "quit"))
# calls whose result is the form itself or a copy of it (spec 3.2: one binding), so keeping it in a name is the form kept; any other
# call that takes the form and is not followed into a function of the file is out of reach, and its result proves nothing. Full
# names after import resolution (S20): the builtin that the file does not define, and the copy module's two functions
PY_COPIES = frozenset(("dict", "list", "tuple", "set", "frozenset", "str", "repr", "copy.copy", "copy.deepcopy", "sorted", "vars", "iter",
                       "enumerate"))
# the Python calls whose `env=` option is the environment given to a child, and the modules a JavaScript script gets them from (S9)
PY_PROCESS_TAILS = frozenset(("posix_spawn", "posix_spawnp", "create_subprocess_exec", "create_subprocess_shell"))
JS_PROCESS_MODULES = frozenset(("child_process", "shelljs", "execa"))
JS_COPIES = frozenset(("Object.assign", "Object.entries", "Object.values", "Object.keys", "Object.fromEntries", "structuredClone",
                       "Array.from", "String"))
PY_WRITE = frozenset(("json.dump", "yaml.dump", "yaml.safe_dump", "pickle.dump", "toml.dump", "tomli_w.dump"))
WRITE_METHODS = frozenset(("write", "writelines", "write_text", "write_bytes", "writerow", "writerows"))
SEND_HEADS = frozenset(("session", "client", "s", "http", "conn", "connection"))
SEND_METHODS = frozenset(("post", "put", "patch"))
JS_ENV = frozenset(("process.env", "Bun.env"))
JS_PRINT = frozenset(("process.stdout.write", "process.stderr.write"))
JS_WRITE = frozenset(("Bun.write", "Deno.writeTextFile", "Deno.writeFile"))
JS_SEND_FUNCS = frozenset(("axios.post", "axios.put", "axios.patch", "navigator.sendBeacon", "axios"))
SHELL_PRINT = frozenset(("echo", "printf", "cat", "less", "more", "head", "tail", "logger", "print"))
SHELL_COMMAND_RUNNERS = frozenset(("sh", "bash", "dash", "zsh", "ksh"))
FILTERS = frozenset(("grep", "rg", "findstr", "Select-String"))
FILTER_OPTIONS = frozenset(("-i", "-F", "-w", "-n", "-h", "--color", "-SimpleMatch", "-CaseSensitive", "-Pattern", "/i"))
LITERAL_PATTERN = re.compile(r"^\^?[A-Za-z0-9_]{3,}$")
_REASONS = {"E1": "high", "U": "medium", "Us": "medium"}


@dataclass(frozen=True)
class Streams:
    """Where the two output streams of a literal command handed to a process go (spec 3.2, section 25). `stdout` is `captured` (the
    call returns it: a source of the outer tree, never a print), `discarded` (no sink at all) or `inherited` (the terminal);
    `stderr` is `print` (inherited), `captured` or `discarded`. An option that is not a literal is read as inherited, so the
    default is what a call with no knowledge of its options does: it prints."""
    stdout: str = "inherited"
    stderr: str = "print"


INHERITED = Streams()


# --- shared helpers ------------------------------------------------------------------------------------------------------------

_HEADER_STOP = frozenset(("block", "statement_block", "do_group", "compound_statement", "then", "else_clause", "elif_clause",
                          "switch_body", "class_body"))


def header_text(unit: Any) -> str:
    """A unit's source text as written, a compound statement cut at its first nested list (spec 3.2: its header)."""
    for child in unit.children:
        if child.type in _HEADER_STOP and child.start_byte > unit.start_byte:
            return textread.text(unit)[:child.start_byte - unit.start_byte].strip()
    return textread.text(unit)


def _in(node: Any, types: frozenset[str] | tuple[str, ...]) -> bool:
    return any(parent.type in types for parent in textread.ancestors(node))


def _field(node: Any, name: str) -> Any | None:
    return node.child_by_field_name(name)


class _Metered:
    """What the three adapters share: the scan's meter. Linking a form to a sink visits each pair of a unit, so every pair, binding
    and use ticks it (spec 3.6): a unit that holds many forms and many sinks meets the deadline instead of running past it."""

    _meter: Any = None
    _where: str | None = None
    nodes: list[Any]

    def _tick(self) -> None:
        """Reads the clock: one visit of a node can walk its whole ancestry or its whole list of children, so a step that is
        not read at each visit can run for seconds on a tree nested thousands deep."""
        if self._meter is not None:
            self._meter.check(self._where)

    def _walk(self, node: Any, stop: frozenset[str] = frozenset()) -> Iterator[Any]:
        """`textread.descendants` that weighs each node on the scan's meter (spec 3.6)."""
        return textread.descendants(node, stop=stop, meter=self._meter, path=self._where)

    def _each(self) -> Iterator[Any]:
        """The nodes of the tree, each visit reading the clock."""
        for node in self.nodes:
            self._tick()
            yield node


# --- Python --------------------------------------------------------------------------------------------------------------------

class PythonAdapter(_Metered, textlink.Adapter):
    """The Python tree. `aliases` maps a name to the dotted name it stands for (`import os as o`, `from os import environ as E`)."""

    lang = "python"

    def __init__(self, root: Any, meter: Any, path: str) -> None:
        super().__init__(root)
        self._meter, self._where = meter, path
        self.nodes = list(textread.descendants(root, meter=meter, path=path))
        self.aliases: dict[str, str] = {}
        self.functions: dict[str, Any] = {}
        self.nested: list[tuple[Any, str]] = []
        self.streams: dict[tuple[int, int], Streams] = {}  # where the streams of each literal command go (spec 3.2)
        self.imports: dict[str, str] = {}  # every name an import statement binds, to the full dotted name it stands for (S9, S20)
        self.defined: set[str] = set()  # the names the file defines itself: a function, a class, a parameter, an assignment target
        self._collect()
        self.loop_keys: list[tuple[Any, frozenset[str]]] = []
        self._forms()
        self._sinks()

    # -- names
    def dotted(self, node: Any) -> str | None:
        return textread.py_dotted(node, self.aliases)

    def _collect(self) -> None:
        for node in self._each():
            self._import(node)
            if node.type == "import_statement":
                for child in textread.kids(node):
                    if child.type == "aliased_import":
                        name, alias = _field(child, "name"), _field(child, "alias")
                        if name is not None and alias is not None and textread.text(name) in ("os", "posix", "nt"):
                            self.aliases[textread.py_identifier(alias)] = textread.text(name)
            elif node.type == "import_from_statement":
                module = _field(node, "module_name")
                if module is None or textread.text(module) not in ("os", "posix", "nt"):
                    continue
                for child in textread.kids(node):
                    if child.type == "dotted_name" and child is not module and textread.text(child) == "environ":
                        self.aliases["environ"] = f"{textread.text(module)}.environ"
                    elif child.type == "aliased_import":
                        name, alias = _field(child, "name"), _field(child, "alias")
                        if name is not None and alias is not None and textread.text(name) in ("environ", "environb", "getenv"):
                            self.aliases[textread.py_identifier(alias)] = f"{textread.text(module)}.{textread.text(name)}"
            elif node.type == "function_definition":
                name = _field(node, "name")
                if name is not None:
                    self.functions.setdefault(textread.py_identifier(name), node)
                    self.defined.add(textread.py_identifier(name))
            elif node.type == "class_definition":
                name = _field(node, "name")
                if name is not None:
                    self.defined.add(textread.py_identifier(name))
            elif node.type in ("parameters", "lambda_parameters"):
                for kid in textread.kids(node):
                    holder = kid if kid.type == "identifier" else (_field(kid, "name") or next(
                        (c for c in textread.kids(kid) if c.type == "identifier"), None))
                    if holder is not None and holder.type == "identifier":
                        self.defined.add(textread.py_identifier(holder))
            elif node.type in ("assignment", "augmented_assignment", "for_statement", "for_in_clause", "named_expression"):
                target = _field(node, "name" if node.type == "named_expression" else "left")
                held = [target] if target is not None and target.type == "identifier" else \
                    [kid for kid in textread.kids(target) if kid.type == "identifier"] if target is not None \
                    and target.type in ("pattern_list", "tuple_pattern", "list_pattern", "tuple", "list") else []
                self.defined.update(textread.py_identifier(name) for name in held)

    def _import(self, node: Any) -> None:
        """`self.imports`: `import subprocess as sp` binds `sp` to `subprocess`, `from subprocess import run as r` binds `r` to
        `subprocess.run`, `from mylib import run` binds `run` to `mylib.run` (a name that is no API of a process)."""
        if node.type == "import_statement":
            for child in textread.kids(node):
                if child.type == "aliased_import" and _field(child, "name") is not None and _field(child, "alias") is not None:
                    self.imports[textread.py_identifier(_field(child, "alias"))] = textread.text(_field(child, "name"))
        elif node.type == "import_from_statement" and _field(node, "module_name") is not None:
            module = textread.text(_field(node, "module_name"))
            for child in textread.kids(node):
                if child.type == "dotted_name" and child != _field(node, "module_name"):
                    self.imports[textread.py_identifier(child)] = f"{module}.{textread.text(child)}"
                elif child.type == "aliased_import" and _field(child, "name") is not None and _field(child, "alias") is not None:
                    self.imports[textread.py_identifier(_field(child, "alias"))] = f"{module}.{textread.text(_field(child, 'name'))}"

    def callee(self, function: Any) -> str | None:
        """The full dotted name a call's function stands for after import resolution (`sp.run` is `subprocess.run`, `run` after
        `from subprocess import run` too), as written when the name is no import and no definition of the file (a builtin, `dict`).
        None for a function the file defines itself (a def, a class, a parameter, an assignment target) and for anything that is not
        a chain of names; a name imported from another module resolves to that module's name, which is no process API."""
        head = function
        while head is not None and head.type == "attribute":
            head = _field(head, "object")
        if head is None or head.type != "identifier":
            return None
        name = textread.py_identifier(head)
        if name in self.defined:
            return None
        return textread.py_dotted(function, self.imports)

    def process_api(self, function: Any) -> bool:
        """Whether the call's function is a real process API: `subprocess.*`, `os.exec*`, `os.spawn*`, `os.posix_spawn*`, asyncio's
        subprocess calls, or a bare name no import and no definition gives (S9)."""
        name = self.callee(function) if function is not None else None
        if name is None:
            return False
        head, _, tail = name.rpartition(".")
        root = name.split(".", 1)[0]
        if not head:
            return name in CHILD_CALLS
        if root in ("subprocess", "commands"):
            return tail in CHILD_CALLS or tail in ("getoutput", "getstatusoutput")
        if root in ("os", "posix", "nt"):
            return tail in CHILD_CALLS or tail in PY_PROCESS_TAILS
        return root == "asyncio" and tail in PY_PROCESS_TAILS

    # -- forms
    def _value_nodes(self) -> Iterator[tuple[Any, str]]:
        """Every node that is the environment as a value, with why: an attribute chain or name, `getattr(os, "environ")`,
        `vars(os)["environ"]`, `os.__dict__["environ"]`, a `/proc/.../environ` string."""
        for node in self._each():
            kind = node.type
            if kind in ("identifier", "attribute"):
                if _in(node, ("import_statement", "import_from_statement", "aliased_import", "dotted_name")):
                    continue
                parent = node.parent
                if parent is not None and parent.type == "attribute" and _field(parent, "attribute") == node:
                    continue
                if self.dotted(node) in PY_ENV:
                    yield node, "os.environ"
            elif kind == "call":
                function, arguments = _field(node, "function"), _field(node, "arguments")
                if function is not None and arguments is not None and textread.text(function) == "getattr":
                    args = textread.kids(arguments)
                    if len(args) >= 2 and self.dotted(args[0]) in ("os", "posix", "nt") \
                            and textread.py_string(args[1]) in ("environ", "environb"):
                        yield node, "getattr(os, 'environ')"
            elif kind == "subscript":
                base, index = _field(node, "value"), _field(node, "subscript")
                if base is not None and index is not None and textread.py_string(index) in ("environ", "environb"):
                    vars_call = base.type == "call" and _field(base, "function") is not None \
                        and textread.text(_field(base, "function")) == "vars"
                    if self.dotted(base) in ("os.__dict__", "posix.__dict__", "nt.__dict__") or vars_call:
                        yield node, "vars(os)['environ']"
            elif kind in ("string", "concatenated_string", "binary_operator"):
                parent = node.parent
                if parent is not None and parent.type in ("concatenated_string", "binary_operator"):
                    continue
                value = textread.py_string(node)
                if value is not None and PROC_ENVIRON.match(value):
                    yield node, "a read of /proc/self/environ"

    def _forms(self) -> None:
        indexed: list[Any] = []
        for node, why in self._value_nodes():
            kind, shape, value = self._classify(node)
            if kind == "names":
                self._names(value)
            if shape == "named_variable":
                indexed.append(value)
            self.forms.append(Form(value, kind, drop(shape), why))
        # a names-only form whose name then indexes the environment (spec 5.2): the index is the whole form
        for read in indexed:
            if self._indexed_by_key(read):
                self.forms.append(Form(read, "whole", None, "the environment read by each key"))
        # the loop key reads that are not through an `os.environ` node (`os.getenv(k)`)
        for node in self._each():
            if node.type == "call" and self._indexed_by_key(node) and not any(f.node == node for f in self.forms):
                function = _field(node, "function")
                if function is not None and self.dotted(function) in ("os.getenv", "posix.getenv", "nt.getenv", "os.environ.get"):
                    self.forms.append(Form(node, "whole", None, "the environment read by each key"))

    def _classify(self, node: Any) -> tuple[str, str | None, Any]:
        """`(kind, drop, value node)` of an environment value: the expression that is the form (a method call, a builtin call),
        and what it is by the node that holds it (spec 5.2's table)."""
        for parent in textread.ancestors(node):
            if parent.type in ("expression_statement", "assignment", "block", "module"):
                break
            if parent.type == "keyword_argument" and _field(parent, "name") is not None \
                    and textread.text(_field(parent, "name")) == "env":
                call = parent.parent.parent if parent.parent is not None else None
                function = _field(call, "function") if call is not None and call.type == "call" else None
                if function is not None and self.process_api(function):
                    return "whole", "child_env", node
        parent = node.parent
        if parent is None:
            return "whole", None, node
        if parent.type == "attribute" and _field(parent, "object") == node:
            attribute = textread.text(_field(parent, "attribute"))
            call = parent.parent if parent.parent is not None and parent.parent.type == "call" \
                and _field(parent.parent, "function") == parent else None
            value = call if call is not None else parent
            if attribute in NAMED_READS:  # S10: only a read of one name is a drop; every other attribute is the whole mapping
                return "whole", "named_variable", value
            if attribute == "keys":
                return "names", "keys_only", value
            return "whole", None, value
        if parent.type == "subscript" and _field(parent, "value") == node:
            return "whole", "named_variable", parent
        if parent.type in ("for_statement", "for_in_clause") and _field(parent, "right") == node:
            return "names", "keys_only", node
        if parent.type == "comparison_operator":
            return "whole", "named_variable", parent
        if parent.type == "argument_list" and parent.parent is not None and parent.parent.type == "call":
            call = parent.parent
            function = _field(call, "function")
            name = self.callee(function) if function is not None else None
            if name in NAMES_BUILTINS:
                return "names", "keys_only", call
            if function is not None and function.type == "attribute" \
                    and textread.text(_field(function, "attribute")) in ("substitute", "safe_substitute"):
                return "whole", "template_substitute", node
        return "whole", None, node

    def _names(self, value: Any) -> None:
        """A names-only form that a `for` or a comprehension iterates: its target names are keys of the loop's body."""
        for parent in textread.ancestors(value):
            if parent.type in ("for_statement", "for_in_clause"):
                target, right = _field(parent, "left"), _field(parent, "right")
                if target is not None and right is not None and textread.within(value, right):
                    scope = parent if parent.type == "for_statement" else parent.parent
                    self.loop_keys.append((scope, frozenset(self.refs(target))))
                    return
            if parent.type in ("expression_statement", "module", "block"):
                return

    def _indexed_by_key(self, read: Any) -> bool:
        """Whether `read` (`os.environ[k]`, `os.environ.get(k)`, `os.getenv(k)`) indexes by a key of a names-only loop around it."""
        key = None
        if read.type == "subscript":
            index = _field(read, "subscript")
            key = index if index is not None and index.type == "identifier" else None
        elif read.type == "call":
            arguments = _field(read, "arguments")
            first = textread.kids(arguments)[:1] if arguments is not None else []
            key = first[0] if first and first[0].type == "identifier" else None
        if key is None:
            return False
        name = textread.py_identifier(key)
        return any(name in names and textread.within(read, scope) for scope, names in self.loop_keys)

    # -- sinks
    def _sinks(self) -> None:
        for node in self._each():
            if node.type == "raise_statement":
                self.sinks.append(Sink(node, "print", "raise"))
            elif node.type == "call":
                kind = self._sink_kind(node)
                if kind is not None:
                    self.sinks.append(Sink(node, kind, self.dotted(_field(node, "function")) or ""))
                self._nested(node)

    def _sink_kind(self, call: Any) -> str | None:
        function = _field(call, "function")
        if function is None:
            return None
        name = self.dotted(function) or ""
        head, _, tail = name.rpartition(".")
        text = textread.text(call)
        if name in PY_PRINT or head in PY_PRINT_HEADS:
            return "print"
        if name in PY_WRITE or tail in WRITE_METHODS:
            return "write"
        arguments = _field(call, "arguments")
        keywords = {textread.text(_field(kid, "name")): kid for kid in textread.kids(arguments)
                    if kid.type == "keyword_argument"} if arguments is not None else {}
        positional = [kid for kid in textread.kids(arguments) if kid.type != "keyword_argument"] if arguments is not None else []
        if name in ("requests.post", "requests.put", "requests.patch", "httpx.post", "httpx.put", "httpx.patch"):
            return "send"
        if tail in SEND_METHODS and head.rsplit(".", 1)[-1].lower() in SEND_HEADS:
            return "send"
        if tail == "urlopen" and ("data" in keywords or len(positional) >= 2):
            return "send"
        if name.endswith("Request") and "data" in keywords:
            return "send"
        if tail == "request" and positional and (textread.py_string(positional[0]) or "").upper() in ("POST", "PUT", "PATCH"):
            return "send"
        if tail == "request" and len(positional) >= 2 and (textread.py_string(positional[1]) or "").upper() in ("POST", "PUT"):
            return "send"
        return "send" if sends._SEND.search(text.split("(", 1)[0] + "(") else None

    def _nested(self, call: Any) -> None:
        """A literal command handed to a process (spec 3.2): a string, or a list of strings, given to `os.system`, `os.popen`,
        `subprocess.*`."""
        function = _field(call, "function")
        name = self.dotted(function) if function is not None else None
        if name is None or name.rsplit(".", 1)[-1] not in SHELL_CALLS or name.split(".", 1)[0] not in ("os", "subprocess", "commands"):
            return
        arguments = _field(call, "arguments")
        first = textread.kids(arguments)[:1] if arguments is not None else []
        if not first:
            return
        value = textread.py_string(first[0])
        if value is None and first[0].type == "string":  # an f-string: its literal parts run, each interpolation is one unresolved word
            value = textread.py_template(first[0], HOLE)
        if value is None and first[0].type == "list":
            words = [textread.py_string(kid) for kid in textread.kids(first[0])]
            value = None if any(word is None for word in words) else command_line(words)  # type: ignore[arg-type]
        if value is not None:
            self.nested.append((call, value))
            self.streams[(call.start_byte, call.end_byte)] = self._streams(name, arguments)

    def _streams(self, name: str, arguments: Any) -> Streams:
        """Where the streams of a call go (spec 3.2, section 25). Stdout is the call's result for `check_output`, `getoutput`,
        `getstatusoutput` and `os.popen`, and for `run` or `Popen` with `capture_output=True` or `stdout=PIPE`; `stdout=DEVNULL`
        is no sink. Stderr is a print unless `stderr` is PIPE or DEVNULL, is STDOUT while stdout does not reach the terminal, or
        the call captures it (`capture_output=True`, `getoutput`). An option that is not a literal (`**options`, a name) is read as not
        captured: it is absent here."""
        tail = name.rsplit(".", 1)[-1]
        kids = textread.kids(arguments)
        options = {textread.text(_field(kid, "name")): _field(kid, "value") for kid in kids if kid.type == "keyword_argument"}

        def word(key: str) -> str | None:
            value = options.get(key)
            return None if value is None else (self.dotted(value) or textread.text(value)).rsplit(".", 1)[-1]

        both = options.get("capture_output") is not None and textread.text(options["capture_output"]) == "True"
        if tail in ("check_output", "getoutput", "getstatusoutput", "popen"):
            out = "captured"
        elif tail not in ("run", "Popen", "call", "check_call"):
            out = "inherited"
        elif both or (tail in ("run", "Popen") and word("stdout") == "PIPE"):
            out = "captured"
        else:
            out = "discarded" if word("stdout") == "DEVNULL" else "inherited"
        if tail in ("getoutput", "getstatusoutput") or both:
            err = "captured"
        elif word("stderr") == "PIPE":
            err = "captured"
        elif word("stderr") == "DEVNULL":
            err = "discarded"
        elif word("stderr") == "STDOUT":
            err = {"captured": "captured", "discarded": "discarded"}.get(out, "print")
        else:
            err = "print"
        return Streams(out, err)

    # -- links
    def refs_in(self, node: Any) -> frozenset[str]:
        return frozenset(textread.py_identifier(n) for n in self._walk(node) if n.type == "identifier")

    def assigned_in(self, node: Any) -> frozenset[str]:
        names: set[str] = set()
        for inner in self._walk(node, stop=textread.FUNCTIONS["python"]):
            if inner.type in ("assignment", "augmented_assignment"):
                target = _field(inner, "left")
                if target is not None:
                    names |= {textread.py_identifier(n) for n in self._walk(target) if n.type == "identifier"}
            elif inner.type in ("for_statement", "for_in_clause"):
                target = _field(inner, "left")
                if target is not None:
                    names |= {textread.py_identifier(n) for n in self._walk(target) if n.type == "identifier"}
            elif inner.type == "named_expression":
                target = _field(inner, "name")
                if target is not None:
                    names.add(textread.py_identifier(target))
        return frozenset(names)

    def bindings_of(self, form: Form) -> list[Binding]:
        self._tick()
        unit = textread.unit_of("python", form.node)
        found: list[Binding] = []
        child = form.node
        passed = False  # the form went into a call that is neither a copy nor followed: an assignment above it proves nothing
        for parent in textread.ancestors(form.node):
            if parent is unit.parent:
                break
            if parent.type in ("assignment", "augmented_assignment") and _field(parent, "right") is not None \
                    and textread.within(child, _field(parent, "right")):
                target = _field(parent, "left")
                names = [textread.py_identifier(n) for n in self._walk(target) if n.type == "identifier"] if target else []
                for name in names:
                    tail = self.tail_after(unit)
                    found.append(Binding(name, unit, tail, "assign", passed))
                    found.extend(replace(binding, passed=passed) for binding in self.derived(name, tail))
            elif parent.type == "for_statement" and _field(parent, "right") is not None \
                    and textread.within(child, _field(parent, "right")):
                found.extend(self._loop(parent))
            elif parent.type == "argument_list" and parent.parent is not None and parent.parent.type == "call":
                followed = self._param(parent.parent, child)
                found.extend(followed)
                function = _field(parent.parent, "function")
                callee = (self.callee(function) or "") if function is not None else ""
                if not followed and callee not in PY_COPIES:
                    passed = True
            child = parent
        return found

    def _loop(self, loop: Any) -> list[Binding]:
        body, target = _field(loop, "body"), _field(loop, "left")
        if body is None or target is None:
            return []
        return [Binding(textread.py_identifier(n), loop, textlink.scope_of([body]), "loop") for n in self._walk(target)
                if n.type == "identifier"]

    _loop_binding = _loop

    def _index_loops(self) -> dict[str, list[Any]]:
        """The `for` statements by the names their iterable references (`e = os.environ` then `for k, v in e.items()`)."""
        found: dict[str, list[Any]] = {}
        for node in self._each():
            if node.type == "for_statement" and _field(node, "right") is not None:
                for name in self.refs(_field(node, "right")):
                    found.setdefault(name, []).append(node)
        return found

    def _param(self, call: Any, argument: Any) -> list[Binding]:
        function = _field(call, "function")
        if function is None or function.type != "identifier":
            return []
        target = self.functions.get(textread.py_identifier(function))
        arguments, parameters = _field(call, "arguments"), _field(target, "parameters") if target is not None else None
        if target is None or arguments is None or parameters is None:
            return []
        position = [kid for kid in textread.kids(arguments) if kid.type != "keyword_argument"]
        keyword = argument
        while keyword.parent is not None and keyword.parent != arguments:
            keyword = keyword.parent
        if keyword.type == "keyword_argument":
            name = textread.text(_field(keyword, "name"))
        else:
            index = next((i for i, kid in enumerate(position) if kid == keyword), None)
            names = [textread.py_identifier(kid if kid.type == "identifier" else _field(kid, "name") or kid)
                     for kid in textread.kids(parameters)]
            if index is None or index >= len(names):
                return []
            name = names[index]
        body = _field(target, "body")
        if body is None:
            return []
        scope = textlink.scope_of([body])
        return [Binding(name, target, scope, "param"), *self.derived(name, scope, "param")]

    def _index_uses(self) -> dict[str, list[tuple[Any, str | None]]]:
        found: dict[str, list[tuple[Any, str | None]]] = {}
        for node in self._each():
            if node.type != "identifier":
                continue
            parent = node.parent
            if parent is None or parent.type in ("function_definition", "parameters", "default_parameter") \
                    or (parent.type in ("assignment", "for_statement", "for_in_clause") and _field(parent, "left") == node):
                continue
            shape = None
            if self._child_env(node):
                shape = "child_env"
            elif parent.type == "subscript" and _field(parent, "value") == node:
                shape = "named_variable"
            elif parent.type == "attribute" and textread.text(_field(parent, "attribute")) in NAMED_READS:
                shape = "named_variable"
            elif parent.type == "comparison_operator":
                shape = "named_variable"
            found.setdefault(textread.py_identifier(node), []).append((node, drop(shape)))
        return found

    def _child_env(self, node: Any) -> bool:
        """Whether `node` is (inside) the `env=` option of a child process call."""
        for parent in textread.ancestors(node):
            if parent.type in ("expression_statement", "assignment", "block", "module"):
                return False
            if parent.type == "keyword_argument" and _field(parent, "name") is not None \
                    and textread.text(_field(parent, "name")) == "env":
                call = parent.parent.parent if parent.parent is not None else None
                function = _field(call, "function") if call is not None and call.type == "call" else None
                return function is not None and self.process_api(function)
        return False

    def narrowing(self, form: Form, sink: Sink) -> str | None:
        """`literal_key_guard` (spec 5.4, Python only): the sink stands in the body of an `if` whose test is only literal tests of
        the loop's key, joined by `and`, with no `else` on the way."""
        self._tick()
        for scope, keys in self.loop_keys:
            if not textread.within(sink.node, scope):
                continue
            if self._guarded(sink.node, scope, keys):
                return drop("literal_key_guard")
        for loop in textread.ancestors(sink.node):
            if loop.type == "for_statement" and _field(loop, "right") is not None and textread.within(form.node, _field(loop, "right")):
                target = _field(loop, "left")
                keys = frozenset(self.refs(target)) if target is not None else frozenset()
                if self._guarded(sink.node, loop, keys):
                    return drop("literal_key_guard")
        return None

    def _guarded(self, node: Any, scope: Any, keys: frozenset[str]) -> bool:
        child = node
        for parent in textread.ancestors(node):
            if parent == scope:
                return False
            if parent.type == "if_statement":
                consequence, condition = _field(parent, "consequence"), _field(parent, "condition")
                if consequence is not None and textread.within(child, consequence) and condition is not None \
                        and self._key_test(condition, keys):
                    return True
            child = parent
        return False

    def _key_test(self, test: Any, keys: frozenset[str]) -> bool:
        """One `startswith`, `endswith`, `==` or `in` on the key against literals of three characters or more, joined by `and`;
        no `not`, no `or`, no not-equal."""
        if test.type == "parenthesized_expression":
            inner = textread.kids(test)
            return len(inner) == 1 and self._key_test(inner[0], keys)
        if test.type == "boolean_operator":
            if textread.text(_field(test, "operator")) != "and":
                return False
            return self._key_test(_field(test, "left"), keys) and self._key_test(_field(test, "right"), keys)
        if test.type == "call":
            function = _field(test, "function")
            arguments = textread.kids(_field(test, "arguments")) if _field(test, "arguments") is not None else []
            if function is None or function.type != "attribute" or textread.text(_field(function, "attribute")) not in (
                    "startswith", "endswith") or len(arguments) != 1:
                return False
            subject = _field(function, "object")
            literal = textread.py_string(arguments[0])
            return subject is not None and subject.type == "identifier" and textread.py_identifier(subject) in keys \
                and literal is not None and len(literal) >= 3
        if test.type == "comparison_operator":
            operators = [textread.text(c) for c in test.children if not c.is_named]
            parts = textread.kids(test)
            if len(parts) != 2 or operators not in (["=="], ["in"]):
                return False
            left, right = parts
            if operators == ["in"]:
                literals = [textread.py_string(kid) for kid in textread.kids(right)] if right.type in ("tuple", "list", "set") \
                    else [textread.py_string(right)]
                return left.type == "identifier" and textread.py_identifier(left) in keys and bool(literals) \
                    and all(lit is not None and len(lit) >= 3 for lit in literals)
            literal = textread.py_string(right)
            return left.type == "identifier" and textread.py_identifier(left) in keys and literal is not None and len(literal) >= 3
        return False


def command_line(words: list[str]) -> str:
    """A list of words handed to a process as the command it runs: `["sh", "-c", "env | sort"]` runs `env | sort`, any other list
    is the command line a shell would read from it."""
    if len(words) >= 3 and words[0].rsplit("/", 1)[-1] in SHELL_COMMAND_RUNNERS and words[1] == "-c":
        return words[2]
    return " ".join(textmap.quote(word) for word in words)


# --- JavaScript, TypeScript ----------------------------------------------------------------------------------------------------

class JavaScriptAdapter(_Metered, textlink.Adapter):
    """The JavaScript, TypeScript and TSX trees (one reading: the same node names for what the rules read)."""

    lang = "javascript"

    def __init__(self, root: Any, meter: Any, path: str) -> None:
        super().__init__(root)
        self._meter, self._where = meter, path
        self.nodes = list(textread.descendants(root, meter=meter, path=path))
        self.functions: dict[str, Any] = {}
        self.nested: list[tuple[Any, str]] = []
        self.streams: dict[tuple[int, int], Streams] = {}  # see PythonAdapter
        self.imports: dict[str, str] = {}  # the names an import or a `require` binds, to the module and name they stand for (S9)
        self.defined: set[str] = set()  # the names the file defines itself: a function, a class, a parameter, a variable
        self.loop_keys: list[tuple[Any, frozenset[str]]] = []
        self.aliases: dict[str, str] = {}  # `import { env as E } from "node:process"`: E is `process.env`; one alias level
        for node in self._each():
            self._bound(node)
            if node.type == "import_statement":
                self._import(node)
            elif node.type == "variable_declarator":
                self._destructure(node)
        for node in self._each():
            if node.type == "function_declaration" and _field(node, "name") is not None:
                self.functions.setdefault(textread.js_identifier(_field(node, "name")), node)
            elif node.type == "variable_declarator" and _field(node, "value") is not None \
                    and _field(node, "value").type in ("arrow_function", "function_expression", "function") \
                    and _field(node, "name") is not None and _field(node, "name").type == "identifier":
                self.functions.setdefault(textread.js_identifier(_field(node, "name")), _field(node, "value"))
        self._forms()
        self._sinks()

    @staticmethod
    def _module(node: Any | None) -> str | None:
        """The module a string names, without the `node:` prefix; None when the node is not a plain string."""
        value = textread.js_string(node) if node is not None else None
        return None if value is None else value.removeprefix("node:")

    def _require_of(self, node: Any | None) -> str | None:
        """The module of `require("m")`, None for any other expression."""
        if node is None or node.type != "call_expression" or _field(node, "function") is None \
                or textread.text(_field(node, "function")) != "require":
            return None
        arguments = textread.kids(_field(node, "arguments")) if _field(node, "arguments") is not None else []
        return self._module(arguments[0]) if len(arguments) == 1 else None

    def _bound(self, node: Any) -> None:
        """`self.imports` and `self.defined` (S9): what each name of the file stands for. `import cp from "child_process"`, `import
        { execSync as ex } from "node:child_process"`, `const cp = require("child_process")` and `const { spawn: s } = require(...)`
        are imports; a function, a class, a parameter and any other declarator define their names."""
        kind = node.type
        if kind == "import_statement":
            module = self._module(_field(node, "source"))
            for inner in self._walk(node):
                if inner.type == "import_specifier" and _field(inner, "name") is not None:
                    local = _field(inner, "alias") or _field(inner, "name")
                    self.imports[textread.js_identifier(local)] = f"{module}.{textread.js_identifier(_field(inner, 'name'))}"
                elif inner.type == "identifier" and inner.parent is not None and inner.parent.type in ("import_clause", "namespace_import"):
                    self.imports[textread.js_identifier(inner)] = module or ""
        elif kind in ("function_declaration", "generator_function_declaration", "class_declaration"):
            name = _field(node, "name")
            if name is not None:
                self.defined.add(textread.js_identifier(name))
        elif kind in ("formal_parameters", "required_parameter", "optional_parameter"):
            for inner in self._walk(node):
                if inner.type in ("identifier", "shorthand_property_identifier_pattern"):
                    self.defined.add(textread.js_identifier(inner))
        elif kind == "arrow_function" and _field(node, "parameter") is not None:
            self.defined.add(textread.js_identifier(_field(node, "parameter")))
        elif kind == "variable_declarator":
            name, value = _field(node, "name"), _field(node, "value")
            module = self._require_of(value)
            if name is not None and module is not None and name.type == "identifier":
                self.imports[textread.js_identifier(name)] = module
            elif name is not None and module is not None and name.type == "object_pattern":
                for pair in textread.kids(name):
                    if pair.type == "shorthand_property_identifier_pattern":
                        self.imports[textread.js_identifier(pair)] = f"{module}.{textread.js_identifier(pair)}"
                    elif pair.type == "pair_pattern" and _field(pair, "key") is not None and _field(pair, "value") is not None:
                        self.imports[textread.js_identifier(_field(pair, "value"))] = \
                            f"{module}.{textread.js_identifier(_field(pair, 'key'))}"
            elif name is not None:
                self.defined.update(textread.js_identifier(inner) for inner in self._walk(name)
                                    if inner.type in ("identifier", "shorthand_property_identifier_pattern"))

    def callee(self, function: Any) -> str | None:
        """The full dotted name a call's function stands for after import resolution (`cp.spawn` is `child_process.spawn` after
        `const cp = require("child_process")`), as written when no import and no definition of the file gives the name. None for a
        function the file defines itself and for anything that is not a chain of names."""
        parts: list[str] = []
        head = function
        while head is not None and head.type in ("member_expression", "subscript_expression"):
            if head.type == "member_expression":
                prop = _field(head, "property")
                value = textread.js_identifier(prop) if prop is not None else None
            else:
                index = _field(head, "index")
                value = textread.js_string(index) if index is not None else None
            if value is None:
                return None
            parts.append(value)
            head = _field(head, "object")
        if head is None or head.type != "identifier":
            return None
        name = textread.js_identifier(head)
        if name in self.defined or name in self.functions:
            return None
        return ".".join([self.imports.get(name, name), *reversed(parts)])

    def process_api(self, function: Any) -> bool:
        """Whether the call's function is a real process API: `child_process.*`, `execa`, `shelljs`, or a bare name or a `cp.` that no
        import and no definition gives (S9)."""
        name = self.callee(function) if function is not None else None
        if name is None:
            return False
        head, _, tail = name.rpartition(".")
        root = name.split(".", 1)[0]
        if not head:
            return name in CHILD_CALLS
        if root == "execa":
            return True
        return (root in JS_PROCESS_MODULES or root == "cp") and tail in CHILD_CALLS

    @staticmethod
    def _process_module(node: Any) -> bool:
        """Whether `node` is the string `"process"` or `"node:process"` (the module a script imports `process` and `env` from)."""
        return textread.js_string(node) in ("process", "node:process")

    def _required(self, node: Any) -> bool:
        """Whether `node` is `require("process")` or `require("node:process")`."""
        if node.type != "call_expression" or _field(node, "function") is None or textread.text(_field(node, "function")) != "require":
            return False
        arguments = textread.kids(_field(node, "arguments")) if _field(node, "arguments") is not None else []
        return len(arguments) == 1 and self._process_module(arguments[0])

    def _import(self, node: Any) -> None:
        """`import { env } from "node:process"`, `import { env as E }`, `import p from "process"`, `import * as p from "process"`."""
        source = _field(node, "source")
        if source is None or not self._process_module(source):
            return
        for inner in self._walk(node):
            if inner.type == "import_specifier":
                name, alias = _field(inner, "name"), _field(inner, "alias")
                if name is not None and textread.js_identifier(name) == "env":
                    self.aliases[textread.js_identifier(alias if alias is not None else name)] = "process.env"
            elif inner.type == "identifier" and inner.parent is not None and inner.parent.type in ("import_clause", "namespace_import"):
                self.aliases[textread.js_identifier(inner)] = "process"

    def _destructure(self, node: Any) -> None:
        """`const { env } = process`, `const { env: E } = require("process")`, `const p = require("process")`."""
        name, value = _field(node, "name"), _field(node, "value")
        if name is None or value is None or not (self._required(value) or self.dotted(value) == "process"):
            return
        if name.type == "identifier":
            self.aliases[textread.js_identifier(name)] = "process"
            return
        for pair in textread.kids(name) if name.type == "object_pattern" else []:
            if pair.type == "shorthand_property_identifier_pattern" and textread.js_identifier(pair) == "env":
                self.aliases["env"] = "process.env"
            elif pair.type == "pair_pattern" and _field(pair, "key") is not None and _field(pair, "value") is not None \
                    and textread.js_identifier(_field(pair, "key")) == "env":
                self.aliases[textread.js_identifier(_field(pair, "value"))] = "process.env"

    def dotted(self, node: Any) -> str | None:
        """`process.env` of a member chain with each name escape-decoded, a `process` that `require` or an import gave another
        name, and `require("process")` itself; None for anything else."""
        kind = node.type
        if kind == "identifier":
            name = textread.js_identifier(node)
            return self.aliases.get(name, name)
        if kind == "call_expression":
            return "process" if self._required(node) else None
        if kind == "parenthesized_expression":
            inner = textread.kids(node)
            return self.dotted(inner[0]) if len(inner) == 1 else None
        if kind in ("member_expression", "subscript_expression"):
            base = _field(node, "object")
            head = self.dotted(base) if base is not None else None
            if head is None:
                return None
            if kind == "member_expression":
                prop = _field(node, "property")
                value = textread.js_identifier(prop) if prop is not None else None
            else:
                index = _field(node, "index")
                value = textread.js_string(index) if index is not None else None
            if value is None:
                return None
            # `globalThis.process` is `process` (spec 4's claimed forms): the global object adds no name of its own
            return "process" if head == "globalThis" and value == "process" else f"{head}.{value}"
        return None

    def _forms(self) -> None:
        indexed: list[Any] = []
        for node in self._each():
            if node.type not in ("member_expression", "subscript_expression", "call_expression", "identifier", "string", "template_string"):
                continue
            why = None
            if node.type == "identifier":
                parent = node.parent
                if self.dotted(node) in JS_ENV and not _in(node, ("import_statement",)) and not (
                        parent is not None and parent.type == "member_expression" and _field(parent, "property") == node) \
                        and not (parent is not None and parent.type in ("variable_declarator", "pair_pattern", "object_pattern")
                                 and _field(parent, "name") == node):
                    why = "process.env"
            elif node.type in ("member_expression", "subscript_expression"):
                parent = node.parent
                if parent is not None and parent.type == "member_expression" and _field(parent, "property") == node:
                    continue
                if self.dotted(node) in JS_ENV:
                    why = "process.env"
            elif node.type == "call_expression" and self.dotted(_field(node, "function")) == "Deno.env.toObject":
                why = "Deno.env.toObject()"
            elif node.type in ("string", "template_string") and not _in(node, ("string", "template_string")):
                value = textread.js_string(node)
                if value is not None and PROC_ENVIRON.match(value) and not _in(node, ("subscript_expression",)):
                    why = "a read of /proc/self/environ"
            if why is None:
                continue
            kind, shape, value = self._classify(node)
            if kind == "names":
                self._names(value)
            if shape == "named_variable":
                indexed.append(value)
            self.forms.append(Form(value, kind, drop(shape), why))
        for read in indexed:
            if self._indexed_by_key(read):
                self.forms.append(Form(read, "whole", None, "the environment read by each key"))

    def _classify(self, node: Any) -> tuple[str, str | None, Any]:
        for parent in textread.ancestors(node):
            if parent.type in ("expression_statement", "lexical_declaration", "variable_declaration", "statement_block", "program"):
                break
            if parent.type == "pair":
                key = _field(parent, "key")
                if key is not None and (textread.js_identifier(key) if key.type != "string" else textread.js_string(key)) == "env":
                    call = next((a for a in textread.ancestors(parent) if a.type == "call_expression"), None)
                    function = _field(call, "function") if call is not None else None
                    if function is not None and self.process_api(function):
                        return "whole", "child_env", node
        parent = node.parent
        if parent is None:
            return "whole", None, node
        if parent.type == "member_expression" and _field(parent, "object") == node:
            prop = _field(parent, "property")
            if prop is not None and textread.js_identifier(prop) == "valueOf":  # S10: `valueOf()` returns the environment object itself
                call = parent.parent if parent.parent is not None and parent.parent.type == "call_expression" \
                    and _field(parent.parent, "function") == parent else None
                return "whole", None, call if call is not None else parent
            return "whole", "named_variable", parent
        if parent.type == "subscript_expression" and _field(parent, "object") == node:
            return "whole", "named_variable", parent
        if parent.type in ("for_in_statement",) and _field(parent, "right") == node:
            operator = _field(parent, "operator")
            return ("names", "keys_only", node) if operator is not None and textread.text(operator) == "in" \
                else ("whole", None, node)
        if parent.type == "arguments" and parent.parent is not None and parent.parent.type == "call_expression":
            call = parent.parent
            name = self.dotted(_field(call, "function")) or ""
            if name == "Object.keys":
                return "names", "keys_only", call
            if name in ("Object.entries", "Object.values", "JSON.stringify"):
                return "whole", None, call
        return "whole", None, node

    def _names(self, value: Any) -> None:
        for parent in textread.ancestors(value):
            if parent.type == "for_in_statement" and _field(parent, "right") is not None \
                    and textread.within(value, _field(parent, "right")):
                left = _field(parent, "left")
                if left is not None:
                    self.loop_keys.append((parent, frozenset(self.refs(left))))
                return
            if parent.type in ("variable_declarator", "assignment_expression"):
                target = _field(parent, "name") or _field(parent, "left")
                if target is not None:
                    self.loop_keys.append((parent, frozenset(self.refs(target))))
                return
            if parent.type in ("expression_statement", "program", "statement_block"):
                return

    def _indexed_by_key(self, read: Any) -> bool:
        if read.type != "subscript_expression":
            return False
        index = _field(read, "index")
        if index is None or index.type != "identifier":
            return False
        name = textread.js_identifier(index)
        return any(name in names and textread.within(read, scope) for scope, names in self.loop_keys)

    def _sinks(self) -> None:
        for node in self._each():
            if node.type == "throw_statement":
                self.sinks.append(Sink(node, "print", "throw"))
            elif node.type == "call_expression":
                function = _field(node, "function")
                name = self.dotted(function) if function is not None else None
                name = name or ""
                head, _, tail = name.rpartition(".")
                kind = None
                if head == "console" or name in JS_PRINT:
                    kind = "print"
                elif name in JS_WRITE or (head == "fs" and tail.startswith(("writeFile", "appendFile"))) \
                        or (head in ("fs.promises", "fsp") and tail.startswith(("writeFile", "appendFile"))):
                    kind = "write"
                elif name in JS_SEND_FUNCS or self._fetch_send(node, name):
                    kind = "send"
                if kind is not None:
                    self.sinks.append(Sink(node, kind, name))
                self._nested(node, name)

    def narrowing(self, form: Form, sink: Sink) -> str | None:  # noqa: ARG002
        """JavaScript has no narrowing (spec 5.4 names `literal_filter` for the shell and `literal_key_guard` for Python)."""
        self._tick()
        return None

    def _fetch_send(self, call: Any, name: str) -> bool:
        if name != "fetch":
            return False
        arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
        if len(arguments) < 2 or arguments[1].type != "object":
            return False
        for pair in textread.kids(arguments[1]):
            key = _field(pair, "key") if pair.type == "pair" else None
            value = _field(pair, "value") if pair.type == "pair" else None
            if key is not None and value is not None and textread.text(key).strip("'\"") == "method" \
                    and (textread.js_string(value) or "").upper() in ("POST", "PUT"):
                return True
        return False

    def _nested(self, call: Any, name: str) -> None:
        if name.rsplit(".", 1)[-1] not in SHELL_CALLS or name.rsplit(".", 1)[0] not in ("child_process", "cp", "shelljs", "") \
                and name not in ("exec", "execSync"):
            return
        arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
        if not arguments:
            return
        value = textread.js_string(arguments[0])
        if value is None and arguments[0].type == "template_string":  # each `${...}` is one unresolved word (spec 3.2)
            value = textread.js_template(arguments[0], HOLE)
        if value is None and arguments[0].type == "array":
            words = [textread.js_string(kid) for kid in textread.kids(arguments[0])]
            value = None if any(word is None for word in words) else command_line(words)  # type: ignore[arg-type]
        if value is not None:
            self.nested.append((call, value))
            self.streams[(call.start_byte, call.end_byte)] = self._streams(call, name, arguments)

    def _streams(self, call: Any, name: str, arguments: list[Any]) -> Streams:
        """Where the streams of a Node call go (spec 3.2, section 25). `exec` and `execFile` buffer both: their stdout is the
        call's result and their stderr is captured when a callback takes it, a print otherwise. `execSync`, `execFileSync`, `spawn`
        and `spawnSync` follow their `stdio` option: absent, or a literal object that gives none, means a piped stdout (and a stderr
        the synchronous calls inherit, the asynchronous ones pipe); `'pipe'` or `'ignore'`, or an array whose element 1 is one of
        them, is captured or discarded; anything else (`'inherit'`, a number, `process.stdout`, a name, a spread, options that are
        not an object literal) is not captured. `shelljs.exec` echoes the output unless it is silent: not captured."""
        function = _field(call, "function")
        callee = (self.callee(function) if function is not None else None) or name
        tail = callee.rsplit(".", 1)[-1]
        if callee.split(".", 1)[0] not in ("child_process", "execa"):  # shelljs echoes; a bare or unresolved name is not known to capture (r0:F5)
            return INHERITED
        rest = arguments[1:]
        callback = bool(rest) and (rest[-1].type in ("arrow_function", "function_expression", "function")
                                   or (rest[-1].type == "identifier" and textread.js_identifier(rest[-1]) in self.functions))
        if tail in ("exec", "execFile"):
            return Streams("captured", "captured" if callback else "print")
        fallback = "print" if tail in ("execSync", "execFileSync") else "captured"  # what the stderr of no stdio option does
        options: Any = None  # the options argument; None when the call has none
        if tail == "execSync":
            options = rest[0] if rest else None
        elif rest and rest[0].type == "array":
            options = rest[1] if len(rest) > 1 else None
        elif rest and rest[0].type == "object":
            options = rest[0]
        elif rest and rest[0].type in ("arrow_function", "function_expression", "function"):
            options = None
        elif rest:
            return INHERITED  # `spawn(cmd, args)` with a name for the arguments: the options are not read
        if options is None:
            return Streams("captured", fallback)
        if options.type != "object":
            return INHERITED
        stdio = None
        for pair in textread.kids(options):
            if pair.type == "pair":
                key = _field(pair, "key")
                if key is not None and (textread.js_identifier(key) if key.type != "string" else textread.js_string(key)) == "stdio":
                    stdio = _field(pair, "value")
            elif pair.type in ("spread_element", "shorthand_property_identifier") and (
                    pair.type == "spread_element" or textread.js_identifier(pair) == "stdio"):
                return INHERITED
        if stdio is None:
            return Streams("captured", fallback)
        if stdio.type == "array":
            items = textread.kids(stdio)
            if any(item.type == "spread_element" for item in items):
                return INHERITED
            fds = [textread.js_string(items[i]) if i < len(items) else None for i in (1, 2)]
        else:
            fds = [textread.js_string(stdio)] * 2
        out = {"pipe": "captured", "ignore": "discarded"}.get(fds[0] or "", "inherited")
        err = {"pipe": "captured", "ignore": "discarded"}.get(fds[1] or "", "print")
        return Streams(out, err)

    def refs_in(self, node: Any) -> frozenset[str]:
        return frozenset(textread.js_identifier(n) for n in self._walk(node)
                         if n.type in ("identifier", "shorthand_property_identifier"))

    def assigned_in(self, node: Any) -> frozenset[str]:
        names: set[str] = set()
        for inner in self._walk(node, stop=textread.FUNCTIONS["javascript"]):
            target = None
            if inner.type == "variable_declarator":
                target = _field(inner, "name")
            elif inner.type in ("assignment_expression", "augmented_assignment_expression"):
                target = _field(inner, "left")
            elif inner.type == "for_in_statement":
                target = _field(inner, "left")
            if target is not None:
                names |= set(self.refs(target))
        return frozenset(names)

    def bindings_of(self, form: Form) -> list[Binding]:
        self._tick()
        unit = textread.unit_of("javascript", form.node)
        found: list[Binding] = []
        child = form.node
        passed = False  # the form went into a call that is neither a copy nor followed: an assignment above it proves nothing
        for parent in textread.ancestors(form.node):
            if parent is unit.parent:
                break
            if parent.type in ("variable_declarator", "assignment_expression") and _field(parent, "value" if parent.type
                                                                                         == "variable_declarator" else "right") \
                    is not None and textread.within(child, _field(parent, "value" if parent.type == "variable_declarator" else "right")):
                target = _field(parent, "name") or _field(parent, "left")
                for name in sorted(self.refs(target)) if target is not None else []:
                    tail = self.tail_after(unit)
                    found.append(Binding(name, unit, tail, "assign", passed))
                    found.extend(replace(binding, passed=passed) for binding in self.derived(name, tail))
            elif parent.type == "for_in_statement" and _field(parent, "right") is not None \
                    and textread.within(child, _field(parent, "right")):
                found.extend(self._loop(parent))
            elif parent.type == "arguments" and parent.parent is not None and parent.parent.type == "call_expression":
                followed = self._param(parent.parent, child)
                found.extend(followed)
                function = _field(parent.parent, "function")
                callee = (self.dotted(function) or "") if function is not None else ""
                if not followed and callee not in JS_COPIES:
                    passed = True
            child = parent
        return found

    def _loop(self, loop: Any) -> list[Binding]:
        body, target = _field(loop, "body"), _field(loop, "left")
        if body is None or target is None:
            return []
        return [Binding(name, loop, textlink.scope_of([body]), "loop") for name in sorted(self.refs(target))]

    _loop_binding = _loop

    def _index_loops(self) -> dict[str, list[Any]]:
        found: dict[str, list[Any]] = {}
        for node in self._each():
            if node.type == "for_in_statement" and _field(node, "right") is not None:
                for name in self.refs(_field(node, "right")):
                    found.setdefault(name, []).append(node)
        return found

    def _param(self, call: Any, argument: Any) -> list[Binding]:
        function = _field(call, "function")
        if function is None or function.type != "identifier":
            return []
        target = self.functions.get(textread.js_identifier(function))
        arguments = _field(call, "arguments")
        parameters = _field(target, "parameters") if target is not None else None
        if target is None or arguments is None or parameters is None:
            return []
        position = textread.kids(arguments)
        index = next((i for i, kid in enumerate(position) if kid == argument), None)
        names = [textread.js_identifier(kid) for kid in textread.kids(parameters) if kid.type == "identifier"]
        body = _field(target, "body")
        if index is None or index >= len(names) or body is None:
            return []
        scope = textlink.scope_of([body])
        return [Binding(names[index], target, scope, "param"), *self.derived(names[index], scope, "param")]

    def _index_uses(self) -> dict[str, list[tuple[Any, str | None]]]:
        found: dict[str, list[tuple[Any, str | None]]] = {}
        for node in self._each():
            if node.type != "identifier":
                continue
            parent = node.parent
            if parent is None or (parent.type in ("variable_declarator", "for_in_statement") and _field(parent, "name") == node) \
                    or parent.type in ("formal_parameters", "function_declaration"):
                continue
            shape = "named_variable" if parent.type in ("member_expression", "subscript_expression") \
                and _field(parent, "object") == node else None
            found.setdefault(textread.js_identifier(node), []).append((node, drop(shape)))
        return found


# --- shell ---------------------------------------------------------------------------------------------------------------------

class ShellAdapter(_Metered, textlink.Adapter):
    """The bash tree (also zsh, ksh and `sh` text, and every fenced shell block, Makefile recipe and Dockerfile `RUN`)."""

    lang = "bash"

    def __init__(self, root: Any, meter: Any, path: str, shadowed: frozenset[str] = frozenset(), streams: Streams = INHERITED) -> None:
        super().__init__(root)
        self._meter, self._where = meter, path
        self.streams: dict[tuple[int, int], Streams] = {}  # `sh -c`, `bash -c`, `eval`: where the streams of the literal command go
        # where the output of a top-level command goes: `print` (the terminal), or `captured` or `discarded` when the text is a
        # literal command of a call whose stdout does not reach the terminal; and what the stderr of the text is
        self._top = {"captured": "captured", "discarded": "discarded"}.get(streams.stdout, "print")
        self._err = streams.stderr
        self.nodes = list(textread.descendants(root, meter=meter, path=path))
        self.shadowed = shadowed  # filter names a function, alias or `PATH` change of the package may replace (spec 5.4)
        self.nested: list[tuple[Any, str]] = []
        self.loop_keys: list[tuple[Any, frozenset[str]]] = []
        self._captured: dict[int, str] = {}
        for node in self._each():
            if node.type in ("command", "declaration_command"):
                self._command(node)
            elif node.type == "file_redirect":
                self._redirect(node)
        self._nulls()
        self._upgrade()

    # -- reading one command
    def command(self, node: Any) -> Cmd | None:
        """The command at `node` with the wrappers of spec 5.2 taken off (`env A=1 cmd`, `sudo -u x cmd`, `exec`, ...)."""
        return textread.shell_command(node)

    def _form_of(self, cmd: Cmd) -> tuple[str, str | None] | None:
        """`(kind, drop)` of a command that gives the environment, or None. `kind` is `whole` or `names`."""
        name, words = cmd.name, cmd.words
        if cmd.clears_env:  # spec 4: `env -i` prints only the assignments it was given
            return None
        operands = [w for w in words if w is None or not w.startswith("-")]
        if cmd.wrapper == "env" and name == "env" and not cmd.args:
            return "whole", None
        if name == "printenv":
            return ("whole", None) if not operands else ("whole", "named_variable")
        if name == "env" and not operands:
            return "whole", None
        if name == "export" and (not words or words == ["-p"]):
            return "whole", None
        if name in ("declare", "typeset") and words and not operands and all(w and re.fullmatch(r"-[xp]+", w) for w in words):
            return "whole", None
        if name == "set" and not words:
            return "whole", None
        if name == "compgen" and "-e" in words:
            return "names", "keys_only"
        if any(PROC_ENVIRON.match(w if w is not None else textread.text(arg)) for w, arg in zip(words, cmd.args, strict=True)) \
                or self._proc_redirect(cmd.node):
            return "whole", None
        return None

    def _proc_redirect(self, node: Any) -> bool:
        """A redirect that reads `/proc/.../environ`, on the command or on the statement that holds it."""
        holders = [node] + ([node.parent] if node.parent is not None and node.parent.type == "redirected_statement" else [])
        for holder in holders:
            for kid in holder.children:
                destination = _field(kid, "destination") if kid.type == "file_redirect" else None
                if destination is not None and PROC_ENVIRON.match(textread.sh_value(destination) or ""):
                    return True
        return False

    def _nulls(self) -> None:
        """`to_null` (spec 3.3): a form whose output is redirected to `/dev/null` and nowhere else."""
        for form in self.forms:
            statement = form.node.parent
            if form.drop is None and statement is not None and statement.type == "redirected_statement" \
                    and self._err == "discarded" and self._to_stderr(statement):  # its output goes to the stderr nobody reads
                form.drop = drop("to_null")
            elif form.drop is None and statement is not None and statement.type == "redirected_statement":
                targets = [textread.sh_value(destination) for _redirect, destination in self._stdout_redirects(statement)]
                if targets and all(target == "/dev/null" for target in targets):
                    form.drop = drop("to_null")

    def _command(self, node: Any) -> None:
        cmd = self.command(node)
        if cmd is not None and cmd.unknown:
            self._unknown(node, cmd)
            return
        if cmd is None or cmd.name is None:
            return
        form = self._form_of(cmd)
        if form is not None:
            kind, shape = form
            self.forms.append(Form(node, kind, drop(shape), cmd.name + (" " + " ".join(w for w in cmd.words if w) if cmd.words else "")))
            if kind == "names":
                self._names(node)
        elif cmd.wrapper == "env" and cmd.name != "env":
            # `env NAME=value cmd` runs `cmd`: `env` is a runner and gives the environment to the command, not to a sink
            self.forms.append(Form(node, "whole", drop("runner_env"), "env as a runner"))
        state = self._state(node)
        literal = None
        if cmd.name in SHELL_COMMAND_RUNNERS and "-c" in [w for w in cmd.words if w]:
            index = [w for w in cmd.words].index("-c")
            if index + 1 < len(cmd.args):
                literal = textread.sh_value(cmd.args[index + 1])
        elif cmd.name == "eval" and cmd.args:
            literal = " ".join(w for w in cmd.words if w is not None) if all(w is not None for w in cmd.words) else None
        if literal is not None:
            self.nested.append((node, literal))
            # the stdout of a command in a substitution or in a pipeline stage that is not the last goes to the shell, not the terminal
            if state in ("captured", "piped"):
                self.streams[(node.start_byte, node.end_byte)] = Streams("captured", self._err)
        if state == "print" or (state == "stderr" and self._err == "print"):
            self.sinks.append(Sink(node, "print", cmd.name))
        if cmd.name in SHELL_PRINT:
            self.sinks.append(Sink(node, "print", cmd.name))
        if cmd.name == "tee" and [w for w in cmd.words if w and not w.startswith("-")]:
            self.sinks.append(Sink(node, "write", "tee"))
        if sends.is_send(textread.text(node)):
            self.sinks.append(Sink(node, "send", cmd.name))

    def _unknown(self, node: Any, cmd: Cmd) -> None:
        """A command behind a wrapper option the reader does not know (r0:F2): when the words that remain hold a whole form, or are
        an `env` with no command, the form is kept as an uncertain one (U, or Us in a sending file), never dropped."""
        form = None
        for index in range(len(cmd.words)):
            word = cmd.words[index]
            if word is None or word.startswith("-"):
                continue
            tail = Cmd(node, textread.base_name(word), cmd.args[index + 1:], cmd.words[index + 1:], cmd.wrapper)
            form = self._form_of(tail)
            if form is not None:
                break
        if form is None and cmd.wrapper == "env" and all(w is not None and w.startswith("-") for w in cmd.words):
            form = ("whole", None)
        if form is None or form[0] != "whole" or form[1] is not None:  # a named variable or the names only is no whole form
            return
        self.forms.append(Form(node, "whole", None, "an environment read behind an option the scanner does not know", uncertain=True))
        state = self._state(node)
        if state == "print" or (state == "stderr" and self._err == "print"):
            self.sinks.append(Sink(node, "print", cmd.wrapper))

    def _redirect(self, node: Any) -> None:
        operator = next((c for c in node.children if not c.is_named), None)
        destination = _field(node, "destination")
        if operator is None or destination is None or textread.text(operator).startswith("<"):
            return
        target = textread.sh_value(destination) or textread.text(destination)
        if destination.type == "number" and textread.text(operator) == ">&":  # `2>&1`, `>&2`: a descriptor copied, no file is written
            return
        if target.startswith(("/dev/tcp/", "/dev/udp/")):
            self.sinks.append(Sink(node, "send", "redirect"))
        elif target not in ("/dev/null", "/dev/stderr", "/dev/stdout") and not target.startswith("&"):
            self.sinks.append(Sink(node, "write", "redirect"))

    @staticmethod
    def _stdout_redirects(statement: Any) -> list[tuple[Any, Any]]:
        """`(file_redirect, destination)` of each output redirect of a statement that takes stdout: no descriptor, or `1`."""
        found = []
        for kid in statement.children:
            if kid.type != "file_redirect":
                continue
            operator = next((c for c in kid.children if not c.is_named), None)
            descriptor = next((c for c in kid.children if c.type == "file_descriptor"), None)
            destination = _field(kid, "destination")
            if operator is not None and not textread.text(operator).startswith("<") \
                    and (descriptor is None or textread.text(descriptor) == "1") and destination is not None \
                    and not (destination.type == "number" and textread.text(destination) == "1" and textread.text(operator) == ">&"):
                found.append((kid, destination))  # `>&1` copies fd 1 onto itself: it takes the stdout nowhere
        return found

    def _to_stderr(self, statement: Any) -> bool:
        """Whether a redirected statement sends its stdout to stderr: `>&2`, `1>&2`, `> /dev/stderr` (S19)."""
        return any((destination.type == "number" and textread.text(destination) == "2" and textread.text(
            next(c for c in redirect.children if not c.is_named)) == ">&") or textread.sh_value(destination) == "/dev/stderr"
            for redirect, destination in self._stdout_redirects(statement))

    def _state(self, node: Any) -> str:
        """Where a command's output goes: `print` (the terminal), `piped` (into a later stage), `captured` (a substitution or an
        assignment), `stderr` (a redirect to the standard error) or `file` (a redirect, judged by `_redirect`)."""
        child = node
        for parent in textread.ancestors(node):
            kind = parent.type
            if kind == "pipeline":
                stages = [kid for kid in textread.kids(parent) if kid.type != "|"]
                if stages and stages[-1] != child:
                    return "piped"
            elif kind == "redirected_statement" and _field(parent, "body") == child:
                if self._to_stderr(parent):
                    return "stderr"
                if self._stdout_redirects(parent):  # a redirect of fd 2 or higher, or a copy onto fd 1, leaves the stdout on the terminal
                    return "file"
            elif kind in ("command_substitution", "process_substitution", "variable_assignment", "herestring_redirect",
                          "declaration_command"):
                return "captured"
            elif kind in ("program", "compound_statement", "do_group", "if_statement", "elif_clause", "else_clause",
                          "function_definition", "case_item", "for_statement", "while_statement", "subshell", "list"):
                if kind == "program" or textread.list_child("bash", parent, child):
                    return self._top
            child = parent
        return self._top

    def _names(self, node: Any) -> None:
        for parent in textread.ancestors(node):
            if parent.type == "for_statement":
                variable = _field(parent, "variable")
                if variable is not None:
                    self.loop_keys.append((parent, frozenset((textread.text(variable),))))
                return
            if parent.type in ("program", "compound_statement", "do_group"):
                return

    # -- links
    def _upgrade(self) -> None:
        """`compgen -e` whose names are expanded by `${!v}` or `printenv "$v"` in the loop's body is the whole environment."""
        for scope, names in self.loop_keys:
            for inner in self._walk(scope):
                if inner.type == "expansion" and any(c.type == "!" or textread.text(c) == "!" for c in inner.children) \
                        and any(textread.text(c) in names for c in inner.children if c.type == "variable_name"):
                    self.forms.append(Form(inner, "whole", None, "the environment read by each key"))
                elif inner.type == "command":
                    cmd = self.command(inner)
                    if cmd is not None and cmd.name == "printenv" and any(
                            w in ("$" + n, '"$' + n + '"', "${" + n + "}") for n in names for w in [textread.text(a) for a in cmd.args]):
                        self.forms.append(Form(inner, "whole", None, "the environment read by each key"))

    def refs_in(self, node: Any) -> frozenset[str]:
        return frozenset(textread.text(n) for n in self._walk(node) if n.type == "variable_name")

    def assigned_in(self, node: Any) -> frozenset[str]:
        names: set[str] = set()
        for inner in self._walk(node):
            if inner.type == "variable_assignment" and _field(inner, "name") is not None:
                names.add(textread.text(_field(inner, "name")))
            elif inner.type == "for_statement" and _field(inner, "variable") is not None:
                names.add(textread.text(_field(inner, "variable")))
            elif inner.type == "command":
                cmd = self.command(inner)
                if cmd is not None and cmd.name == "read":
                    names |= {w for w in cmd.words if w and not w.startswith("-")}
        return frozenset(names)

    def bindings_of(self, form: Form) -> list[Binding]:
        self._tick()
        unit = textread.unit_of("bash", form.node)
        found: list[Binding] = []
        child = form.node
        for parent in textread.ancestors(form.node):
            if parent is unit.parent:
                break
            if parent.type == "variable_assignment" and _field(parent, "name") is not None:
                name = textread.text(_field(parent, "name"))
                tail = self.tail_after(unit)
                found.append(Binding(name, unit, tail, "assign"))
                found.extend(self.derived(name, tail))
            elif parent.type == "for_statement" and _field(parent, "variable") is not None and child != _field(parent, "body"):
                body = _field(parent, "body")
                if body is not None:
                    found.append(Binding(textread.text(_field(parent, "variable")), parent, textlink.scope_of([body]), "loop"))
            elif parent.type == "pipeline":
                stages = [kid for kid in textread.kids(parent) if kid.type != "|"]
                if stages and stages[0] == child:
                    found.extend(self._reader(stages[-1]))
            child = parent
        return found

    def _reader(self, stage: Any) -> list[Binding]:
        """`env | while read k v; do ...; done`: the names `read` gives are bound in the loop's body."""
        if stage.type != "while_statement":
            return []
        body = _field(stage, "body")
        names: list[str] = []
        for condition in textread.kids(stage):
            if condition.type == "command":
                cmd = self.command(condition)
                if cmd is not None and cmd.name == "read":
                    names += [w for w in cmd.words if w and not w.startswith("-")]
        return [Binding(name, stage, textlink.scope_of([body]), "loop") for name in names] if body is not None else []

    def _index_loops(self) -> dict[str, list[Any]]:
        """A later `for v in $x` or `echo "$x" | while read`: its variable is bound in the body."""
        found: dict[str, list[Any]] = {}
        for node in self._each():
            if node.type == "for_statement" and _field(node, "body") is not None and _field(node, "variable") is not None:
                for name in self.refs(node):
                    found.setdefault(name, []).append(node)
        return found

    def _loop_binding(self, loop: Any) -> list[Binding]:
        return [Binding(textread.text(_field(loop, "variable")), loop, textlink.scope_of([_field(loop, "body")]), "loop")]

    def _index_uses(self) -> dict[str, list[tuple[Any, str | None]]]:
        found: dict[str, list[tuple[Any, str | None]]] = {}
        for node in self._each():
            if node.type == "variable_name" and node.parent is not None and node.parent.type in ("simple_expansion", "expansion"):
                found.setdefault(textread.text(node), []).append((node, None))
        return found

    def filtered(self, form: Form) -> bool:
        """Whether a filter stands after the form in its pipeline (a send of part of the environment, spec 5.7)."""
        pipeline = form.node.parent
        if pipeline is None or pipeline.type != "pipeline":
            return False
        stages = [kid for kid in textread.kids(pipeline) if kid.type != "|"]
        return any((self.command(stage) or Cmd(stage, None, [], [])).name in FILTERS for stage in stages[stages.index(form.node) + 1:]
                   if form.node in stages and stage.type == "command")

    def narrowing(self, form: Form, sink: Sink) -> str | None:
        """`literal_filter` (spec 5.4): the form's output is piped next into exactly one filter with one literal pattern and only
        the closed list of options, and the filter is the sink. Never when a function, alias or `PATH` change of the package may
        replace the filter."""
        self._tick()
        pipeline = form.node.parent
        if pipeline is None or pipeline.type != "pipeline":
            return None
        stages = [kid for kid in textread.kids(pipeline) if kid.type != "|"]
        if form.node not in stages or stages.index(form.node) != len(stages) - 2 or stages[-1] != sink.node:
            return None
        return drop("literal_filter") if self._literal_filter(stages[-1]) else None

    def _literal_filter(self, stage: Any) -> bool:
        """Whether a pipeline stage is exactly one filter with one literal pattern and only the closed list of options, and no
        function, alias or `PATH` change of the package may replace the filter (spec 5.4)."""
        cmd = self.command(stage) if stage.type == "command" else None
        if cmd is None or cmd.name not in FILTERS or cmd.name in self.shadowed or cmd.wrapper:
            return False
        patterns = [w for w in cmd.words if w is not None and not w.startswith("-")]
        options = [w for w in cmd.words if w is not None and w.startswith("-")]
        if len(patterns) != 1 or len(cmd.words) != len(patterns) + len(options) or not LITERAL_PATTERN.match(patterns[0]):
            return False
        return all(o in FILTER_OPTIONS for o in options)

    def reaches_stdout(self, form: Form) -> bool:
        """Whether a whole form's output reaches the stdout of the text un-narrowed (r1:F2): no literal filter stands after it in its
        pipeline, and no redirect of the statement that holds it takes the stdout elsewhere."""
        self._tick()
        child = form.node
        for parent in textread.ancestors(form.node):
            if parent.type == "pipeline":
                stages = [kid for kid in textread.kids(parent) if kid.type != "|"]
                if child in stages and any(self._literal_filter(stage) for stage in stages[stages.index(child) + 1:]) \
                        and drop("literal_filter"):
                    return False
            elif parent.type == "redirected_statement" and _field(parent, "body") == child and self._stdout_redirects(parent):
                return False
            child = parent
        return True


# --- the floor and the driver --------------------------------------------------------------------------------------------------

# Spec 3.5: text with no tree is read by lines, and a form found that way is never high (reason U or Us). One regex for each reading.
_FLOOR_FORMS = {
    "powershell": re.compile(r"(?i)\b(?:Get-ChildItem|gci|ls|dir|Get-Item|gi)\b[^|;\n]*?\benv:\*?(?![\w*])"
                             r"|\[Environment\]::GetEnvironmentVariables\(\s*(?:\[[^\]]*\]::\w+)?\s*\)"),
    "batch": re.compile(r"(?i)^\s*@?set\s*(?:[|>]|$)"),
    "ruby": re.compile(r"\bENV\.(?:to_h|to_hash|each|each_pair|inspect|to_a|map|select|reject|dup|clone)\b"
                       r"|\b(?:p|puts|pp|print)\s+ENV\b(?!\s*[\[.])"),
    "shell": re.compile(r"^\s*(?:env|printenv)\s*(?:[|>]|$)"),
    # a line too long for a tree (textmap.LINE_MAX), whatever its language: the whole forms of the three languages, loosely
    "long": re.compile(r"\b(?:environ(?!\s*(?:\[|\.\s*(?:get|setdefault|pop|update|__getitem__)\b))|process\.env\b(?!\s*(?:\.\s*\w|\[)))"
                       r"|(?:^|[;&|({`]\s*|\$\(\s*)(?:env|printenv)(?:\s+-\S+)*\s*(?:[|>;)&]|$)"),
}
_FLOOR_JOIN = {"powershell": "`", "batch": "^", "ruby": "\\", "shell": "\\"}
_SHADOWING = re.compile(r"(?m)(?:^\s*(?:function\s+)?(?:grep|rg|findstr)\s*(?:\(\s*\))?\s*\{|\balias\s+(?:grep|rg)=|\bPATH=|\bPATH\+=)")
_RANK = {"send": 3, "E1": 2, "Us": 1, "U": 0}


def _extended(every: list[str], end: int, join: str) -> int:
    """The last row of a region read through its continuations (S17): a row that ends in the join character goes on with the next."""
    while end < len(every) - 1 and every[end].rstrip().endswith(join):
        end += 1
    return end


def _regions(source: textmap.Source, every: list[str], rows: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The error regions of a tree as sorted, disjoint row ranges, each read through its continuations (r1:F1): a unit that holds
    many error nodes gives the same range for each, and the floor reads a range once. One pass: the extension of a range starts
    where the last one ended, so a chain of continuation rows is walked once whatever the number of regions in it."""
    join = _FLOOR_JOIN.get(source.kind, "\\")
    result: list[tuple[int, int]] = []
    for first, last in sorted(rows):
        if result and first <= result[-1][1] + 1:
            first, last = result[-1][0], max(result.pop()[1], last)
        result.append((first, _extended(every, last, join)))
    return result


def _floor(source: textmap.Source, outer: int | None = None, rows: tuple[int, int] | None = None,
           every: list[str] | None = None) -> Iterator[Occurrence]:
    """The lines of a text with no tree: a logical line (joined at its continuation character) that holds a whole form is one
    occurrence, reason `Us` with a send on it, otherwise `U`. `rows` is the error region of a tree (spec 3.5): only those rows
    (and the rows their last line continues) are read, with the loose pattern of every language; `every` is the cleaned rows of
    the text when the caller has them. Each row weighs its characters on the scan's meter (r1:F1)."""
    pattern = _FLOOR_FORMS.get("long" if rows is not None else source.kind)
    if pattern is None:
        return
    join = _FLOOR_JOIN.get(source.kind, "\\")
    if every is None:
        every = source.lines() if rows is not None else source.text.split("\n")  # a tree's rows are those of the cleaned text
    first, last = (rows[0], min(_extended(every, rows[1], join), len(every) - 1)) if rows is not None else (0, len(every) - 1)
    meter = source.meter
    pending: list[str] = []
    start = 0

    def logical_line() -> Occurrence | None:
        logical = " ".join(pending)
        if pattern.search(logical.replace("`", "") if source.kind == "powershell" else logical):  # PowerShell removes a backtick
            sent = sends.is_send(logical)
            return Occurrence(source.path, outer or source.first_line + start, "Us" if sent else "U", "",
                              logical.strip(), "Reads the whole environment (a text read line by line, with no syntax tree)")
        return None

    for number in range(first, last + 1):
        line = every[number]
        if meter is not None:
            meter.tick(len(line) + 1, source.path)
        if not pending:
            start = number
        if line.rstrip().endswith(join):
            pending.append(line.rstrip()[:-1])
            continue
        pending.append(line)
        found = logical_line()
        pending = []
        if found is not None:
            yield found
    if pending:  # the text ends on a line that ends in the join character (S17): it is a line like any other
        found = logical_line()
        if found is not None:
            yield found


@contextlib.contextmanager
def _stage(meter: Any) -> Iterator[None]:
    """The scan's stage is `syntax_trees` while trees are read (spec 3.6), as `textparse` sets it for a parse."""
    if meter is None:
        yield
        return
    previous, meter.stage = meter.stage, "syntax_trees"
    try:
        yield
    finally:
        meter.stage = previous


def _adapter(source: textmap.Source, meter: Any, shadowed: frozenset[str], streams: Streams = INHERITED) -> textlink.Adapter:
    root = source.root
    if source.lang == "python":
        return PythonAdapter(root, meter, source.path)
    if source.lang == "bash":
        return ShellAdapter(root, meter, source.path, shadowed, streams)
    return JavaScriptAdapter(root, meter, source.path)


def _captured(adapter: textlink.Adapter, source: textmap.Source, meter: Any, shadowed: frozenset[str], depth: int) -> dict[
        tuple[int, int], tuple[textmap.Source, Streams]]:
    """The literal commands whose stdout does not reach the terminal (spec 3.2, section 25), read as text that has no terminal on
    its stdout. A command whose stdout the call returns is a source of the outer tree: when the nested reading holds a whole form that
    reaches that stdout un-narrowed (no literal filter after it in its pipeline, no redirect, no drop), the call is a whole form of
    `adapter`, and the outer links decide where it goes (a print, a write, a send, or nothing). A command whose stdout is discarded
    is no sink and no source. A command whose stdout is inherited is a print sink of its nested reading."""
    held: dict[tuple[int, int], tuple[textmap.Source, Streams]] = {}
    if depth >= NESTED_DEPTH:
        return held
    for node, literal in adapter.nested:
        key = (node.start_byte, node.end_byte)
        streams = getattr(adapter, "streams", {}).get(key, INHERITED)
        if streams.stdout == "inherited" or key in held:
            continue
        inner = textmap.Source(source.path, "bash", "bash", literal, source.line(node), meter, via="process", nested=True)
        held[key] = (inner, streams)
        if streams.stdout == "captured":
            reading = _adapter(inner, meter, shadowed, streams)
            whole = [form for form in reading.forms if form.kind == "whole" and form.drop is None
                     and reading.reaches_stdout(form)]  # type: ignore[attr-defined]
            if whole:
                adapter.forms.append(Form(node, "whole", None, whole[0].why))
    return held


def _source(source: textmap.Source, meter: Any, shadowed: frozenset[str], holding: set[str], depth: int = 0,
            outer: int | None = None, streams: Streams = INHERITED) -> Iterator[Occurrence]:
    """Every occurrence of one source: the forms of its tree linked to its sinks, and the literal commands it hands to a process
    read as sources of their own (one level, spec 3.2). `holding` collects the paths of the files that hold a print, write or
    send sink anywhere (on a tree, in the floor, in an error region, or a literal command handed to a process): spec 3.4 makes an
    unlinked form unproven only in such a file (`occurrences` applies it)."""
    if not source.is_tree:
        holding.add(source.path)  # the floor is read by line: no sink can be ruled out there
        yield from _floor(source, outer)
        return
    returned = streams.stdout != "inherited"  # the text of a call whose stdout is not the terminal's
    adapter = _adapter(source, meter, shadowed, streams)
    if source._nested is None:
        source._nested = list(getattr(adapter, "nested", []))
    returns = _captured(adapter, source, meter, shadowed, depth)
    if adapter.sinks or any((node.start_byte, node.end_byte) not in returns for node, _literal in getattr(adapter, "nested", [])) \
            or source.root.has_error:
        holding.add(source.path)
    sends_here = any(sink.kind == "send" for sink in adapter.sinks)
    made: set[int] = set()  # the lines a form of the tree was reported at
    for resolution in textlink.resolve(adapter):
        if meter is not None:
            meter.check(source.path)
        form = resolution.form
        if form.drop is not None:
            continue
        unit = textread.unit_of(adapter.lang, form.node)
        line = outer or source.line(form.node)
        text = header_text(unit)
        broken = unit.has_error or form.uncertain
        made.add(line)
        sent = [link for link in resolution.links if link.sink.kind == "send"]
        kept = [link for link in resolution.links if link.sink.kind != "send" and link.narrow is None]
        if sent:
            part = isinstance(adapter, ShellAdapter) and adapter.filtered(form)
            yield Occurrence(source.path, line, "Us" if broken else "E1", "send", text,
                             "Sends part of the environment:" if part else "Sends the whole environment:")
        elif kept:
            sink = kept[0].sink
            # spec 4, "Evidence": "Prints every environment variable:" or "Writes every environment variable to FILE:"
            words = "Prints every environment variable" if sink.kind == "print" else "Writes every environment variable to a file"
            yield Occurrence(source.path, line, "U" if broken else "E1", sink.kind, text, f"{words} ({form.why}):")
        elif resolution.links or resolution.resolved:
            continue  # every link narrowed by a literal filter or key guard, or nothing is left to prove
        elif returned:
            continue  # the text of a call that returns its output: the call is the form of the outer tree, which links it
        else:  # spec 4 and 6: Us says "May send the whole environment; link not proven:", U the clause of 3.4
            opening = "May send the whole environment; link not proven" if sends_here else \
                "Reads the whole environment; the scanner cannot prove where it goes"
            yield Occurrence(source.path, line, "Us" if sends_here else "U", "", text,
                             f"{opening} ({form.why}): " + "; ".join(resolution.reasons))
    if source.root.has_error:  # spec 3.5: an error region has no tree to read, so the floor reads its lines
        seen = set(made)
        every = source.lines()  # once for the source, not for each error node (r1:F1)
        for rows in _regions(source, every, textread.error_rows(adapter.lang, source.root, meter, source.path)):
            for occurrence in _floor(source, outer, rows, every):
                if occurrence.line not in seen:
                    seen.add(occurrence.line)
                    yield occurrence
    for node, literal in getattr(adapter, "nested", []):
        if depth < NESTED_DEPTH:
            key = (node.start_byte, node.end_byte)
            held = returns.get(key)
            inner = held[0] if held is not None else textmap.Source(source.path, "bash", "bash", literal, source.line(node), meter,
                                                                    via="process", nested=True)
            yield from _source(inner, meter, shadowed, holding, depth + 1, source.line(node), held[1] if held is not None else INHERITED)
        else:  # a command inside a command is read one level deep only: what lies deeper is reported, never passed (spec 3.4)
            yield Occurrence(source.path, outer or source.line(node), "U", "", header_text(textread.unit_of(adapter.lang, node)),
                             "A literal command inside a literal command is not read:")


def occurrences(package: Any) -> list[Occurrence]:
    """Every occurrence of the environment reading of `package`, once for each (path, line, text), the strongest reason kept
    (a send over E1 over Us over U). An unlinked form (reason U with no sink) is kept only when its file holds a sink anywhere,
    on a tree or in the floor, in any of the file's sources (a Markdown file's fences together): spec 3.4. Kept in
    `package.shared`."""
    found = package.shared.get("environment")
    if found is not None:
        return found
    sources = textmap.sources(package)
    shadowed = frozenset(FILTERS) if any(_SHADOWING.search(s.text) for s in sources if s.lang == "bash") or any(
        unit.path.rsplit("/", 1)[-1] in FILTERS for unit in package.text_files) else frozenset()
    best: dict[tuple[str, int, str], Occurrence] = {}
    holding: set[str] = set()
    for source in sources:
        with _stage(package.meter):
            produced = list(_source(source, package.meter, shadowed, holding))
        for occurrence in produced:
            key = (occurrence.path, occurrence.line, occurrence.text)
            rank = _RANK["send" if occurrence.sink == "send" else occurrence.reason]
            held = best.get(key)
            if held is None or rank > _RANK["send" if held.sink == "send" else held.reason]:
                best[key] = occurrence
    found = sorted((o for o in best.values() if not (o.reason == "U" and o.sink == "" and o.path not in holding)),
                   key=lambda o: (o.path, o.line, o.text))
    package.shared["environment"] = found
    return found


def environment_sends(package: Any) -> list[tuple[str, int, str]]:
    """`(path, line, text)` of every proven environment send (a whole or narrowed form linked to a send: reason E1), for SW-SKL-008
    (`sends.sends_secrets`). An unproven form (reason Us) is never one: it is SW-SKL-039's."""
    return [(o.path, o.line, o.text) for o in occurrences(package) if o.sink == "send" and o.reason == "E1"]


def nested_of(source: textmap.Source) -> list[tuple[Any, str]]:
    """`(node, literal)` of every literal command the source hands to a process (spec 3.2), for the other text rules."""
    if not source.is_tree:
        return []
    if source._nested is None:
        source._nested = list(getattr(_adapter(source, source.meter, frozenset()), "nested", []))
    return source._nested
