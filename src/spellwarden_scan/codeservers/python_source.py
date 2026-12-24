"""MCP servers declared in Python source (engine 1.31.0, spec 6.2 to 6.4): the file is parsed with the standard `ast` under the
running interpreter, never imported or run. Imports resolve the declaration classes (aliases and attribute chains included),
names bound exactly once in the file and never changed in place resolve to their value, environment reads are references, and
every other value is computed. Pure."""
from __future__ import annotations

import ast
import copy
import re
import warnings
from collections import Counter
from collections.abc import Sequence
from typing import Any

from spellwarden_scan._parse_guard import TOO_MANY, marks_line
from spellwarden_scan.codeservers import _entries as E
from spellwarden_scan.codeservers import _values
from spellwarden_scan.codeservers._values import COMPUTED, MAX_INT_BITS, Arr, EnvText, Obj, SourceTexts, number
from spellwarden_scan.deadline import Deadline

MAX_HOPS = 8  # names followed to resolve one value (spec 6.3); past it the value is computed
MAX_VALUE_ITEMS = 1_000_000  # items the values of one file expand to through names; past it the file is unread (security flag 1)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# The declaration classes by the dotted path they are imported from: (framework, form)
FORMS: dict[str, tuple[str, str]] = {
    "langchain_mcp_adapters.MultiServerMCPClient": ("langchain-mcp-adapters", "MultiServerMCPClient"),
    "langchain_mcp_adapters.client.MultiServerMCPClient": ("langchain-mcp-adapters", "MultiServerMCPClient"),
    "langchain.mcp.MCPAdapter": ("langchain", "MCPAdapter"),
    **{f"agents.mcp{module}.{form}": ("openai-agents", form)
       for module in ("", ".server") for form in ("MCPServerStdio", "MCPServerSse", "MCPServerStreamableHttp")},
    "agents.HostedMCPTool": ("openai-agents", "HostedMCPTool"),
    "agents.tool.HostedMCPTool": ("openai-agents", "HostedMCPTool"),
}
FORM_NAMES = frozenset(form for _framework, form in FORMS.values())
FRAMEWORK_MODULES = ("langchain_mcp_adapters", "langchain.mcp", "agents")
# `MultiServerMCPClient`'s `transport` values (langchain-mcp-adapters 0.3.2 `create_session`), and FastMCP's (`MCPAdapter`)
_ADAPTER_TRANSPORTS = {"stdio": "stdio", "sse": "sse", "streamable_http": "http", "streamable-http": "http", "http": "http",
                       "websocket": "unknown"}
_FASTMCP_TRANSPORTS = {"stdio": "stdio", "http": "http", "streamable-http": "http", "sse": "sse"}


class _TooLarge(Exception):
    """The values of one file expand through once-bound names to more than `MAX_VALUE_ITEMS` items (`a = [x, x]`, `b = [a, a]`,
    ...): what the declarations are given was not read, so the file is unread (security flag 1). Also the source text of its
    computed parts past `MAX_SOURCE_TEXT` (review F4), with that reason."""


class _Expired(Exception):
    """The scan's deadline passed while one file was read (r1:F2): the file is unread, never half judged."""


def _check(deadline: Deadline | None) -> None:
    if deadline is not None and deadline.expired():
        raise _Expired


MAX_USE_DEPTH = 100  # expressions a use of a name is followed out through; past it the use may change the value
# A name bound once to a list or a dict holds its literal only when the file provably never changes it (plan decision P14,
# security flags 2 and 6): every use of the name, and of each name a part of it is bound to (`b = a["k"]`, `for c in a.values()`),
# must only read it. A use reads when it ends in a test, a comparison with literals, an f-string, an expression statement, a
# declaration or one of the readers below; an item or attribute assigned or deleted, a method not listed, a value returned,
# stored in an object or handed to any other call may change it. A string, a number or an environment read cannot be changed.
# Methods that change no list, dict, tuple or string (their result may hold a part of the value)
_ACCESSORS = frozenset({
    "get", "keys", "values", "items", "copy", "count", "index", "capitalize", "casefold", "center", "encode", "endswith",
    "expandtabs", "find", "format", "isalnum", "isalpha", "isascii", "isdecimal", "isdigit", "isidentifier", "islower",
    "isnumeric", "isprintable", "isspace", "istitle", "isupper", "join", "ljust", "lower", "lstrip", "partition",
    "removeprefix", "removesuffix", "replace", "rfind", "rindex", "rjust", "rpartition", "rsplit", "rstrip", "split",
    "splitlines", "startswith", "strip", "swapcase", "title", "upper", "zfill"})
# Builtins (when the file does not bind the name) that read what they are given and return none of it; those that return a part
# of it (a copy, an iterator); and the functions by origin that do each
_READING_BUILTINS = frozenset({"print", "len", "str", "repr", "bool", "int", "float", "format", "hasattr", "id", "hash", "ascii",
                               "callable", "any", "all"})
_PASSING_BUILTINS = frozenset({"list", "tuple", "dict", "set", "frozenset", "reversed", "enumerate", "zip", "iter"})
_ORDERING_BUILTINS = frozenset({"sorted", "min", "max", "sum"})  # they compare or add items: readers of a dict's keys only
_READING_FUNCTIONS = frozenset({"json.dumps", "json.dump", "copy.deepcopy", "os.getenv", "os.environ.get", "pathlib.Path",
                                "pprint.pprint", "pprint.pformat", "shlex.join", "shlex.quote"})
_PASSING_FUNCTIONS = frozenset({"copy.copy"})
# A logger's methods read their arguments only on a logger the file provably holds: `logging` itself, `logging.getLogger(...)`
# or a name bound only to it, and loguru's `logger`; `str.join` and `str.format` only on a string literal
_LOGGER_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "critical", "exception", "log"})
_LOGGERS = frozenset({"logging", "loguru.logger"})
# What reads or rebinds the module's names by their text, or reaches its namespace, a frame or a module object: with one in the
# file no name is known to hold its literal (security flags 2 and 6)
_NAMESPACE_NAMES = frozenset({"globals", "locals", "vars", "exec", "eval", "__import__", "__builtins__"})
_NAMESPACE_ATTRIBUTES = frozenset({"f_globals", "f_locals", "f_back", "__globals__", "__builtins__", "__traceback__",
                                   "tb_frame", "gi_frame", "cr_frame", "ag_frame", "__getattribute__"})
_NAMESPACE_ORIGINS = frozenset({
    "__main__", "sys.modules", "sys._getframe", "sys.exc_info", "sys.exception", "sys.last_traceback", "sys.last_exc",
    "inspect.currentframe", "inspect.stack", "inspect.trace", "inspect.getouterframes", "inspect.getinnerframes",
    "inspect.getmodule", "inspect.getattr_static", "importlib.import_module", "importlib.__import__", "importlib.reload",
    "gc.get_objects", "gc.get_referrers", "gc.get_referents", "operator.attrgetter", "traceback.walk_stack",
    "traceback.walk_tb"})
_ATTRIBUTE_BUILTINS = frozenset({"getattr", "setattr", "delattr"})


def _inert(node: ast.expr) -> bool:
    """A literal string, number or tuple of them: nothing a value meets in it can run code."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Tuple):
        return all(_inert(item) for item in node.elts)
    return isinstance(node, ast.JoinedStr) and all(isinstance(part, ast.Constant) for part in node.values)


def _display(node: ast.expr) -> bool:
    """A list, tuple, set or dict display or a constant: `+` or `|` with one builds a new value, calling no code of the other."""
    return isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.Constant))


def framework_module(module: str) -> bool:
    return any(module == name or module.startswith(name + ".") for name in FRAMEWORK_MODULES)


def _targets(node: ast.AST) -> list[str]:
    """The names an assignment target binds."""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [name for item in node.elts for name in _targets(item)]
    if isinstance(node, ast.Starred):
        return _targets(node.value)
    return []


class _Module:
    """One parsed module: its bindings, its imports and the reading of its values."""

    def __init__(self, tree: ast.Module, deadline: Deadline | None = None) -> None:
        self.counts: Counter[str] = Counter()  # every binding of a name, anywhere in the file
        self.values: dict[str, ast.expr] = {}  # the value of a name bound by `NAME = expr` or `NAME: T = expr`
        self.origins: dict[str, set[str]] = {}  # the dotted paths an import binds a name to
        self.imported: Counter[str] = Counter()  # the bindings of a name that are imports
        self.imports = False  # a framework module is imported
        self.changed: set[str] = set()  # the names whose value the file may change in place
        self.links: list[tuple[list[str], list[ast.expr]]] = []  # (names bound, the expressions they are bound from)
        self.assigned: dict[str, list[ast.expr]] = {}  # name -> the values of its `NAME = expr` and `NAME: T = expr` bindings
        self.parents: dict[ast.AST, ast.AST] = {}
        self.spent = 0  # the items read so far, a name's value counted each time it is used (security flag 1)
        self.memo: dict[tuple[str, int], tuple[Any, int]] = {}  # (name, hops) -> its value and the items it expands to
        self.dynamic = False  # the file reads or rebinds its names by their text (`globals()`, `exec`): no name resolves
        self.augmented: set[str] = set()  # the names an augmented assignment binds: `a += b` may change a's value in place
        self.deadline = deadline
        self.texts = SourceTexts(self._unparsed, lambda: _TooLarge(
            f"the source text of its computed values passes {_values.MAX_SOURCE_TEXT // 2**20} MiB"))
        uses: list[ast.Name] = []
        references: list[ast.expr] = []
        for index, node in enumerate(ast.walk(tree)):
            if index % 4096 == 0:
                _check(deadline)
            self._bind(node)
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
            if isinstance(node, ast.Name):
                references.append(node)
                if isinstance(node.ctx, ast.Load):
                    uses.append(node)
            elif isinstance(node, (ast.Attribute, ast.Call)):
                references.append(node)
        self.suspects = self._suspects()
        for index, node in enumerate(references):
            if index % 4096 == 0:
                _check(deadline)
            if self._reaches_namespace(node):
                self.dynamic = True
                break
        self._uses(uses, deadline)

    def _count(self, names: list[str]) -> None:
        self.counts.update(names)

    def _bind(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self._count(_targets(target))
            self.links.append(([name for target in node.targets for name in _targets(target)], [node.value]))
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.values[node.targets[0].id] = node.value
                self.assigned.setdefault(node.targets[0].id, []).append(node.value)
        elif isinstance(node, ast.AnnAssign):
            self._count(_targets(node.target))
            if node.value is not None:
                self.links.append((_targets(node.target), [node.value]))
            if isinstance(node.target, ast.Name) and node.value is not None:
                self.values[node.target.id] = node.value
                self.assigned.setdefault(node.target.id, []).append(node.value)
        elif isinstance(node, (ast.AugAssign, ast.For, ast.AsyncFor, ast.comprehension, ast.NamedExpr)):
            self._count(_targets(node.target))
            if isinstance(node, ast.AugAssign):
                self.augmented.update(_targets(node.target))
            source = node.iter if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) else node.value
            self.links.append((_targets(node.target), [source]))
        elif isinstance(node, ast.ClassDef):
            self._count([node.name])
            self.links.append(([node.name], [*node.bases, *(keyword.value for keyword in node.keywords)]))
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            self._count(_targets(node.optional_vars))
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                self._count(_targets(target))
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self._count(list(node.names))
        elif isinstance(node, ast.arg):
            self._count([node.arg])
        elif isinstance(node, ast.MatchMapping) and node.rest is not None:
            self._count([node.rest])
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            self._import(node)
        elif not isinstance(node, ast.alias) and isinstance(getattr(node, "name", None), str):
            self._count([node.name])  # a def, class, except handler, match capture or type parameter

    def _reaches_namespace(self, node: ast.expr) -> bool:
        """`node` reads or rebinds the module's names by their text or reaches its namespace (security flags 2 and 6): a name
        of `_NAMESPACE_NAMES` the file does not bind, wherever it stands (`g = globals`), but `vars(x)`; the same through the
        `builtins` module, or that module itself handed on (`getattr(builtins, "exec")`); a module object, a frame or a
        function's globals (`sys.modules`, `__import__`, `importlib.import_module`, `__main__`, `f.__globals__`,
        `sys._getframe().f_globals`); and `getattr`, `setattr` or `delattr` with a name that is not a literal or names one."""
        parent = self.parents.get(node)
        if isinstance(node, ast.Name) and node.id in _NAMESPACE_NAMES and self.counts[node.id] == 0:
            return not (node.id == "vars" and isinstance(parent, ast.Call) and parent.func is node and parent.args)
        if isinstance(node, ast.Attribute) and node.attr in _NAMESPACE_ATTRIBUTES:
            return True
        if isinstance(node, ast.Call):
            func = node.func
            if not (isinstance(func, ast.Name) and func.id in _ATTRIBUTE_BUILTINS and self.counts[func.id] == 0):
                return False
            if len(node.args) < 2 or node.keywords:
                return True
            name = node.args[1]
            return not (isinstance(name, ast.Constant) and isinstance(name.value, str)) or \
                name.value in _NAMESPACE_ATTRIBUTES or name.value in _NAMESPACE_NAMES
        origin = self.origin(node)
        if origin is None:
            return False
        if origin in _NAMESPACE_ORIGINS:
            return True
        head, _, rest = origin.partition(".")
        if head not in ("builtins", "__builtin__"):
            return False
        if rest:
            return rest.split(".")[0] in _NAMESPACE_NAMES
        return not (isinstance(parent, ast.Attribute) and parent.value is node)  # the module handed on, not `builtins.x`

    def _uses(self, uses: list[ast.Name], deadline: Deadline | None) -> None:
        """The names whose value the file may change (security flags 2 and 6): a name with a use that may change it, or bound
        to a name holding the value or a part of it that may be changed. A string, number or environment read never changes.
        An augmented assignment to a name (`alias += [...]`, `alias |= {...}`, in any scope or a class body) may change in place
        the value the name holds (`list.__iadd__`, `dict.__ior__`), so it is a use that may change it (security flag 8); one to
        an item or an attribute (`alias["k"] += ...`) is a store through the name's own use."""
        unsafe: set[str] = set(self.augmented)
        held: dict[str, set[str]] = {}  # a name -> the names whose value or a part of it it is bound to
        for index, node in enumerate(uses):
            if index % 4096 == 0:
                _check(deadline)
            reads, holders = self._use(node)
            if not reads:
                unsafe.add(node.id)
            for holder in holders:
                held.setdefault(holder, set()).add(node.id)
        work = list(unsafe)
        while work:
            for source in held.get(work.pop(), ()):
                if source not in unsafe:
                    unsafe.add(source)
                    work.append(source)
        self.changed = {name for name in unsafe if not self._immutable(name)}

    def _immutable(self, name: str) -> bool:
        value = self.values.get(name)
        if isinstance(value, (ast.Constant, ast.JoinedStr)):
            return True
        if isinstance(value, ast.Subscript):
            return self.origin(value.value) == "os.environ"
        return isinstance(value, ast.Call) and self.origin(value.func) in ("os.getenv", "os.environ.get")

    def _use(self, node: ast.expr) -> tuple[bool, list[str]]:
        """`(reads, holders)` for one use of a name: whether it provably only reads the value, followed out through the
        expressions that hold the value or a part of it (an item, an accessor's result, a list or dict display, a copy), and the
        names it is bound to on the way (`b = a["k"]`, `for c in a.values()`), whose own uses decide in turn."""
        holders: list[str] = []
        for _ in range(MAX_USE_DEPTH):
            parent = self.parents.get(node)
            if parent is None:
                return True, holders
            if isinstance(parent, ast.Subscript):
                if parent.value is not node or not isinstance(parent.ctx, ast.Load):
                    return False, holders  # an item assigned or deleted, or the value used as a key
            elif isinstance(parent, ast.Attribute):
                call = self.parents.get(parent)
                if not (parent.attr in _ACCESSORS and isinstance(parent.ctx, ast.Load) and isinstance(call, ast.Call)
                        and call.func is parent):
                    return False, holders  # a method that may change it, a bound method handed on, an attribute set
                parent = call
            elif isinstance(parent, (ast.List, ast.Tuple, ast.Set, ast.Starred, ast.BoolOp, ast.ListComp, ast.SetComp,
                                     ast.GeneratorExp, ast.DictComp)):
                pass
            elif isinstance(parent, ast.Dict):
                if not any(value is node for value in parent.values):
                    return False, holders
            elif isinstance(parent, ast.IfExp):
                if parent.test is node:
                    return True, holders
            elif isinstance(parent, ast.NamedExpr):
                if self._in_class(parent):
                    return False, holders
                holders.append(parent.target.id)
            elif isinstance(parent, ast.BinOp):
                other = parent.right if parent.left is node else parent.left
                if isinstance(parent.op, ast.Mod) and parent.right is node and isinstance(other, ast.Constant) \
                        and isinstance(other.value, str):
                    return True, holders  # `"%s" % value`
                if not _display(other):
                    return False, holders
            elif isinstance(parent, ast.Compare):
                if all(isinstance(op, (ast.Is, ast.IsNot)) for op in parent.ops):
                    return True, holders
                return all(_inert(item) for item in (parent.left, *parent.comparators) if item is not node), holders
            elif isinstance(parent, (ast.UnaryOp, ast.FormattedValue, ast.Expr, ast.Assert, ast.If, ast.While)):
                return True, holders
            elif isinstance(parent, ast.comprehension):
                if parent.iter is node:
                    return self._bound(parent.target, parent, holders), holders
                return any(test is node for test in parent.ifs), holders
            elif isinstance(parent, (ast.For, ast.AsyncFor)):
                return parent.iter is node and self._bound(parent.target, parent, holders), holders
            elif isinstance(parent, (ast.Assign, ast.AnnAssign)):
                if parent.value is not node:
                    return False, holders
                targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
                return all(self._bound(target, parent, holders) for target in targets), holders
            elif isinstance(parent, (ast.Call, ast.keyword)):
                argument = node
                if isinstance(parent, ast.keyword):
                    argument, parent = parent, self.parents.get(parent)
                    if not isinstance(parent, ast.Call):
                        return False, holders
                elif parent.func is node:
                    return False, holders
                verdict = self._call(parent, argument)
                if verdict != "part":
                    return verdict == "reads", holders
            else:
                return False, holders  # returned, yielded, awaited, a default, a context manager, a match subject ...
            node = parent
        return False, holders

    def _in_class(self, node: ast.AST) -> bool:
        """`node` binds in a class body, where a name is an attribute of the class, not a variable."""
        parent = self.parents.get(node)
        while parent is not None and not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Module)):
            if isinstance(parent, ast.ClassDef):
                return True
            parent = self.parents.get(parent)
        return False

    def _bound(self, target: ast.expr, binding: ast.AST, holders: list[str]) -> bool:
        """The value or a part of it bound to `target`: names and unpacked names hold it; an item or an attribute of another
        object, or a name in a class body, may hand it on."""
        if isinstance(target, (ast.Tuple, ast.List)):
            return all(self._bound(item, binding, holders) for item in target.elts)
        if isinstance(target, ast.Starred):
            return self._bound(target.value, binding, holders)
        if isinstance(target, ast.Name) and (isinstance(binding, ast.comprehension) or not self._in_class(binding)):
            holders.append(target.id)
            return True
        return False

    def _call(self, call: ast.Call, argument: ast.AST) -> str:
        """What a call does with the value it is given as `argument` (a positional, starred or keyword argument): "reads" (a
        declaration, a reader), "part" (it returns the value or a part of it) or "may change"."""
        func = call.func
        if self.form(func) is not None or self.possible_forms(func):
            return "reads"
        if isinstance(func, ast.Name) and self.counts[func.id] == 0:
            name = func.id
            if name in _READING_BUILTINS or (name == "type" and len(call.args) == 1 and not call.keywords):
                return "reads"
            if name == "isinstance" and len(call.args) == 2 and call.args[0] is argument and not call.keywords:
                kinds = call.args[1].elts if isinstance(call.args[1], ast.Tuple) else [call.args[1]]
                builtin = all(isinstance(kind, ast.Name) and self.counts[kind.id] == 0 for kind in kinds)
                return "reads" if builtin else "may change"
            if name in _PASSING_BUILTINS and (name != "iter" or len(call.args) == 1) and \
                    all(keyword is argument or _inert(keyword.value) for keyword in call.keywords):
                return "part"
            if name in _ORDERING_BUILTINS and len(call.args) == 1 and not call.keywords and isinstance(argument, ast.Name) \
                    and self.counts[argument.id] == 1 and isinstance(self.values.get(argument.id), ast.Dict):
                return "reads"  # a dict's keys are literal strings
            return "may change"
        origin = self.origin(func)
        if origin in _READING_FUNCTIONS and not any(keyword.arg == "cls" for keyword in call.keywords) and \
                (origin != "copy.deepcopy" or (len(call.args) == 1 and not call.keywords)):
            return "reads"
        if origin in _PASSING_FUNCTIONS and len(call.args) == 1 and not call.keywords:
            return "part"
        if isinstance(func, ast.Attribute):
            if func.attr in _LOGGER_METHODS and self._logger(func.value):
                return "reads"
            if func.attr in ("join", "format") and self._text(func.value):
                return "reads"
        return "may change"

    def _logger(self, node: ast.expr) -> bool:
        """`node` is provably a logger: `logging`, loguru's `logger`, `logging.getLogger(...)` or a name bound only to it."""
        if self.origin(node) in _LOGGERS:
            return True
        if isinstance(node, ast.Call):
            return self.origin(node.func) == "logging.getLogger"
        if isinstance(node, ast.Name):
            values = self.assigned.get(node.id, [])
            return bool(values) and len(values) == self.counts[node.id] and \
                all(isinstance(value, ast.Call) and self.origin(value.func) == "logging.getLogger" for value in values)
        return False

    def _text(self, node: ast.expr) -> bool:
        """`node` is provably a string: a literal, an f-string or a name bound once to a literal string."""
        if isinstance(node, ast.Name) and self.counts[node.id] == 1:
            node = self.values.get(node.id, node)
        return isinstance(node, ast.JoinedStr) or (isinstance(node, ast.Constant) and isinstance(node.value, str))

    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        for alias in node.names:
            if isinstance(node, ast.Import):
                bound = alias.asname or alias.name.split(".")[0]
                origin = alias.name if alias.asname else alias.name.split(".")[0]
                module = alias.name
            elif alias.name == "*":  # binds names not listed here: a class's own name is then a callee of unclear origin,
                # and any name bound before it may be rebound (`from local_settings import *`), so no name holds its literal
                # (review F5), as with `globals()`
                self.dynamic = True
                self.imports = self.imports or (not node.level and node.module is not None and framework_module(node.module))
                continue
            elif node.level or node.module is None:
                continue
            else:
                bound = alias.asname or alias.name
                origin = module = f"{node.module}.{alias.name}"
            if framework_module(module):
                self.imports = True
            self.counts[bound] += 1
            self.imported[bound] += 1
            self.origins.setdefault(bound, set()).add(origin)

    def origin(self, node: ast.expr, hops: int = 0) -> str | None:
        """The dotted path an expression names through the imports (`mcp.MCPServerStdio` with `from agents import mcp` is
        `agents.mcp.MCPServerStdio`), when every binding of its first name is an import of one path, or when its first name is
        bound once to an expression that names one (`Stdio = MCPServerStdio`, `m = mcp`), followed through at most `MAX_HOPS`
        names (r1:F4)."""
        if isinstance(node, ast.Attribute):
            base = self.origin(node.value, hops)
            return None if base is None else f"{base}.{node.attr}"
        if isinstance(node, ast.Name):
            origins = self.origins.get(node.id, set())
            if len(origins) == 1 and self.imported[node.id] == self.counts[node.id]:
                return next(iter(origins))
            if not origins and self.counts[node.id] == 1 and node.id in self.values and hops < MAX_HOPS:
                return self.origin(self.values[node.id], hops + 1)
        attribute = self._getattr(node)
        if attribute is not None and isinstance(attribute[1], ast.Constant) and isinstance(attribute[1].value, str):
            base = self.origin(attribute[0], hops)  # `getattr(agents.mcp, "MCPServerStdio")` (review F9)
            return None if base is None else f"{base}.{attribute[1].value}"
        return None

    def _getattr(self, node: ast.expr) -> tuple[ast.expr, ast.expr] | None:
        """`(object, name)` of a call of the builtin `getattr` with two arguments, else None."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and \
                self.counts["getattr"] == 0 and len(node.args) == 2 and not node.keywords and \
                not any(isinstance(item, ast.Starred) for item in node.args):
            return node.args[0], node.args[1]
        return None

    def form(self, node: ast.expr) -> tuple[str, str] | None:
        """`(framework, form)` of the declaration class an expression names, else None."""
        return FORMS.get(self.origin(node) or "")

    def _suspects(self) -> dict[str, set[str]]:
        """The names that may stand for a declaration class without naming one statically (r1:F4): bound, by any binding, from
        an expression that names one other than as the function of a call (`A if env else B`, `partial(A, ...)`, `[A]` looped
        over, a subclass `class S(A)`), or from a name that may. Their forms, propagated through the names once each."""
        direct: dict[str, set[str]] = {}
        readers: dict[str, set[str]] = {}  # a name -> the names bound from an expression that mentions it
        for names, sources in self.links:
            forms: set[str] = set()
            mentioned: set[str] = set()
            for source in sources:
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

    def _mentions(self, source: ast.expr, forms: set[str], mentioned: set[str]) -> None:
        """The declaration classes `source` names and the names it mentions, except as the function of a call (the result of
        `MCPServerStdio(...)` is a server, not the class) and inside a lambda."""
        stack: list[ast.AST] = [source]
        while stack:
            node = stack.pop()
            if isinstance(node, ast.Lambda):
                continue
            if isinstance(node, ast.Call):
                stack.extend(node.args)
                stack.extend(keyword.value for keyword in node.keywords)
                continue
            if isinstance(node, (ast.Name, ast.Attribute)):
                found = self.form(node)
                if found is not None:
                    forms.add(found[1])
                if isinstance(node, ast.Name):
                    mentioned.add(node.id)
            stack.extend(ast.iter_child_nodes(node))

    def possible_forms(self, callee: ast.expr) -> set[str]:
        """The declaration classes a callee that names none statically may stand for (empty when it may stand for none): a name
        that may (r1:F4), an import of one beside another binding of the same name (`try:` an import, `except:` a fallback;
        r0:F5), and a callee with a class's own name whose origin is not clear (a star import, a parameter, a project module
        not followed; security flag 3)."""
        attribute = self._getattr(callee)
        if attribute is not None:  # `getattr(agents.mcp, kind)`: any declaration of that module (review F9)
            bases = {self.origin(attribute[0])} | self._possible_origins(attribute[0])
            return {form for path, (_framework, form) in FORMS.items() if path.rsplit(".", 1)[0] in bases}
        forms = set(self.suspects.get(callee.id, ())) if isinstance(callee, ast.Name) else set()
        forms.update(FORMS[path][1] for path in self._possible_origins(callee) if path in FORMS)
        tail = callee.id if isinstance(callee, ast.Name) else callee.attr if isinstance(callee, ast.Attribute) else None
        if tail in FORM_NAMES:
            forms.add(tail)
        return forms

    def _possible_origins(self, node: ast.expr) -> set[str]:
        """Every dotted path an expression may name through any import of its first name."""
        if isinstance(node, ast.Attribute):
            return {f"{base}.{node.attr}" for base in self._possible_origins(node.value)}
        if isinstance(node, ast.Name):
            return set(self.origins.get(node.id, ()))
        return set()

    def resolvable(self, name: str) -> bool:
        return self.counts[name] == 1 and name in self.values and name not in self.changed and not self.dynamic

    def target(self, node: ast.expr, hops: int = 0) -> ast.expr:
        """The expression a once-assigned name stands for, followed through at most `MAX_HOPS` names."""
        while isinstance(node, ast.Name) and self.resolvable(node.id) and hops < MAX_HOPS:
            node, hops = self.values[node.id], hops + 1
        return node

    def value(self, node: ast.expr, hops: int = 0) -> Any:
        """The value an expression stands for (spec 6.3). A name's value is read once for each number of names followed and
        reused (the values are never changed after they are read), and every item counts, a reused value with all its items,
        so a value that expands to more than `MAX_VALUE_ITEMS` items through names raises `_TooLarge` in bounded time."""
        self.spent += 1
        if self.spent > MAX_VALUE_ITEMS:
            raise _TooLarge
        if isinstance(node, ast.Constant):
            literal = node.value
            if isinstance(literal, (int, float)) and not isinstance(literal, bool):
                return number(literal)  # an integer past `MAX_INT_BITS` is computed (review F6)
            return literal if literal is None or isinstance(literal, (str, bool)) else COMPUTED
        if isinstance(node, (ast.List, ast.Tuple)):
            items = Arr([COMPUTED if isinstance(item, ast.Starred) else self.value(item, hops) for item in node.elts],
                        node.lineno)
            for index, item in enumerate(node.elts):
                if items[index] is COMPUTED:
                    items.sources[index] = self.source(item)
            return items
        if isinstance(node, ast.Dict):
            mapping = Obj(node.lineno)
            for key, item in zip(node.keys, node.values, strict=True):
                if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
                    return COMPUTED  # a `**` merge or a key that is not a literal string
                mapping[key.value] = self.value(item, hops)
                mapping.lines[key.value] = key.lineno
                if mapping[key.value] is COMPUTED:
                    mapping.sources[key.value] = self.source(item)
            return mapping
        if isinstance(node, ast.Name):
            if self.resolvable(node.id) and hops < MAX_HOPS:
                return self._named(node.id, hops + 1)
            return COMPUTED
        if isinstance(node, ast.JoinedStr):
            return self._fstring(node, hops)
        read = self._environment(node, hops)
        return COMPUTED if read is None else read

    def source(self, node: ast.expr):
        """How to get the SHA-256 of the source text of a computed expression, through the names it resolves to (`URL` bound once
        to an f-string is the f-string), as `ast.unparse` writes it, so spacing is no change; it enters the declaration's hash
        (review F4), written once per node and only when the entry is hashed."""
        return lambda: self.texts.digest(self.target(node))

    def _unparsed(self, target: ast.expr) -> str:
        for index, _node in enumerate(ast.walk(target)):  # the deadline is read as the text is written (review F4)
            if index % 256 == 0:
                _check(self.deadline)
        try:
            return ast.unparse(target)
        except ValueError:  # an integer Python will not write in decimal: written in hexadecimal, which has no digit limit
            return ast.unparse(_HexIntegers().visit(copy.deepcopy(target)))

    def _named(self, name: str, hops: int) -> Any:
        key = (name, hops)
        if key in self.memo:
            value, items = self.memo[key]
            self.spent += items
            if self.spent > MAX_VALUE_ITEMS:
                raise _TooLarge
            return value
        before = self.spent
        value = self.value(self.values[name], hops)
        self.memo[key] = (value, self.spent - before)
        return value

    def _fstring(self, node: ast.JoinedStr, hops: int) -> Any:
        """An f-string of literal text and environment reads is a string with `${NAME}` for each read; any other part makes it
        computed."""
        parts: list[str] = []
        read = False
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                parts.append(part.value)
                continue
            if isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None:
                value = self.value(part.value, hops)
                if isinstance(value, EnvText):
                    parts.append(str(value))
                    read = True
                    continue
            return COMPUTED
        return EnvText("".join(parts)) if read else "".join(parts)

    def _environment(self, node: ast.expr, hops: int) -> Any:
        """`os.environ["X"]`, `os.environ.get("X"[, default])` and `os.getenv("X"[, default])` (also through `from os import
        environ, getenv`): `${X}`, or the literal default the read falls back to; None when `node` is no environment read."""
        if isinstance(node, ast.Subscript) and self.origin(node.value) == "os.environ":
            key = self.value(node.slice, hops)
            return EnvText(f"${{{key}}}") if _env_key(key) else COMPUTED
        if not isinstance(node, ast.Call) or self.origin(node.func) not in ("os.getenv", "os.environ.get"):
            return None
        if any(isinstance(item, ast.Starred) for item in node.args) or len(node.args) not in (1, 2):
            return COMPUTED
        default_node = node.args[1] if len(node.args) == 2 else None
        for keyword in node.keywords:
            if keyword.arg != "default" or default_node is not None:
                return COMPUTED
            default_node = keyword.value
        key = self.value(node.args[0], hops)
        if not _env_key(key):
            return COMPUTED
        default = None if default_node is None else self.value(default_node, hops)
        if default is None:
            return EnvText(f"${{{key}}}")
        return EnvText(default) if isinstance(default, str) and not isinstance(default, EnvText) else COMPUTED


class _HexIntegers(ast.NodeTransformer):
    def visit_Constant(self, node: ast.Constant) -> ast.AST:  # noqa: N802 (the visitor's own name)
        if isinstance(node.value, int) and not isinstance(node.value, bool) and node.value.bit_length() > MAX_INT_BITS:
            return ast.Name(id=hex(node.value))
        return node


def _env_key(key: Any) -> bool:
    return isinstance(key, str) and not isinstance(key, EnvText) and _ENV_NAME.fullmatch(key) is not None


def _argument(call: ast.Call, index: int, keyword: str) -> tuple[ast.expr | None, bool]:
    """`(node, unknown)`: the argument at `index` or named `keyword`; `unknown` when a `*args` or `**kwargs` may hold it."""
    for item in call.keywords:
        if item.arg == keyword:
            return item.value, False
    starred = [position for position, item in enumerate(call.args) if isinstance(item, ast.Starred)]
    if starred and starred[0] <= index:
        return None, True
    if index < len(call.args):
        return call.args[index], False
    return None, bool(starred) or any(item.arg is None for item in call.keywords)


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((item.value for item in call.keywords if item.arg == name), None)


class _Reader:
    def __init__(self, module: _Module, line_of) -> None:
        self.module = module
        self.line_of = line_of
        self.collector = E.Collector()

    def declaration(self, call: ast.Call, framework: str, form: str) -> None:
        line = self.line_of(call.lineno)
        if form == "MultiServerMCPClient":
            self._map(call, framework, form, line, "connections", keys=("transport",), table=_ADAPTER_TRANSPORTS)
        elif form == "MCPAdapter":
            self._adapter(call, framework, form, line)
        elif form == "HostedMCPTool":
            node, unknown = _argument(call, 0, "tool_config")

            def hosted(obj: Obj) -> E.Server:
                return E.hosted(E.label(obj.get("server_label")), line, obj, url_key="server_url")

            self._single(framework, form, line, node, unknown, "tool_config", hosted)
        else:
            node, unknown = _argument(call, 0, "params")
            name_node = _keyword(call, "name")
            name = E.label(self.module.value(name_node)) if name_node is not None else None
            transport = {"MCPServerStdio": "stdio", "MCPServerSse": "sse"}.get(form, "http")

            def params(obj: Obj) -> E.Server:
                if transport == "stdio":
                    return E.stdio(name, line, obj)
                return E.remote(name, line, obj, transport, obj.get("headers"))

            self._single(framework, form, line, node, unknown, "params", params)

    def _single(self, framework: str, form: str, line: int, node, unknown: bool, what: str, build) -> None:
        value = COMPUTED if unknown else self.module.value(node) if node is not None else None
        if value is COMPUTED:
            self.collector.add(framework, form, line, [], [what])
        elif isinstance(value, Obj):
            self.collector.add(framework, form, line, [build(value)])

    def _servers(self, framework: str, form: str, line: int, servers: Any, **shape) -> None:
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
                found.append(E.connection(name, self.line_of(servers.lines[name]), conn, **shape))
        self.collector.add(framework, form, line, found, left_out)

    def _map(self, call: ast.Call, framework: str, form: str, line: int, keyword: str, **shape) -> None:
        node, unknown = _argument(call, 0, keyword)
        if unknown:
            self.collector.add(framework, form, line, [], ["the server map"])
        elif node is not None:
            self._servers(framework, form, line, self.module.value(node), **shape)

    def _adapter(self, call: ast.Call, framework: str, form: str, line: int) -> None:
        """`MCPAdapter(target)`: a URL (HTTP), a `Path` (stdio, the path the command) or a map `{"mcpServers": {...}}`."""
        node, unknown = _argument(call, 0, "target")
        if unknown:
            self.collector.add(framework, form, line, [], ["the target"])
            return
        if node is None:
            return
        target = self.module.target(node)
        if isinstance(target, ast.Call) and self.module.origin(target.func) == "pathlib.Path":
            path = self.module.value(target.args[0]) if len(target.args) == 1 and not target.keywords else COMPUTED
            if not isinstance(path, str) or not path:
                self.collector.add(framework, form, line, [], ["the target"])
                return
            obj = Obj(line)
            obj["command"] = path
            self.collector.add(framework, form, line, [E.Server(None, line, "stdio", command=str(path), entry=obj)])
            return
        value = self.module.value(node)
        if isinstance(value, str) and value:
            obj = Obj(line)
            obj["url"] = value
            self.collector.add(framework, form, line, [E.Server(None, line, "http", url=str(value), entry=obj)])
        elif value is COMPUTED:
            self.collector.add(framework, form, line, [], ["the target"])
        elif isinstance(value, Obj):
            self._servers(framework, form, line, value.get("mcpServers"), keys=("transport", "type"),
                          table=_FASTMCP_TRANSPORTS, auth=True)


def read_python(path: str, content: bytes, text: str, lines: Sequence[int] | None = None,
                deadline: Deadline | None = None) -> E.SourceRead:
    """The declarations of one Python module. `text` is its source (for a notebook, the joined code cells), `lines` maps each
    line of `text` to the file's line (None: the same line). A source that does not parse, or a tree too deep for the reader, is
    the error `syntax` or `too_deep` (spec 6.2); one that is not handed to the parser (`_parse_guard`) is `syntax` too."""
    line_of = (lambda line: lines[line - 1] if 0 < line <= len(lines) else line) if lines is not None else (lambda line: line)
    try:
        _check(deadline)
        if (marked := marks_line(text)) is not None:
            return E.refused("syntax", line_of(marked), f"{TOO_MANY}, too many for a name")
        with warnings.catch_warnings():
            # The parser warns about an invalid escape and prints the raw source line; the reader reports a read, not the file.
            warnings.simplefilter("ignore")
            tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError) as exc:  # the parse only: an error of the reader itself is no syntax error (review F6)
        line = getattr(exc, "lineno", None)
        detail = getattr(exc, "msg", None) or str(exc)
        return E.refused("syntax", line_of(line) if isinstance(line, int) else None, detail)
    except (RecursionError, MemoryError):
        return E.refused("too_deep", None, "nested too deeply for the parser")
    except _Expired:
        return E.refused("time_limit", None, "the scan's time limit was reached while this file was read")
    try:
        module = _Module(tree, deadline)
        reader = _Reader(module, line_of)
        calls = sorted((node for node in ast.walk(tree) if isinstance(node, ast.Call)),
                       key=lambda node: (node.lineno, node.col_offset))
        for index, call in enumerate(calls):
            if index % 256 == 0:
                _check(deadline)
            form = module.form(call.func)
            if form is not None:
                reader.declaration(call, *form)
            elif forms := module.possible_forms(call.func):  # the class is known at run time only: named, never passed over,
                # also in a file with no framework import (`from app.servers import MCPServerStdio`, review F2)
                reader.collector.add("", " or ".join(sorted(forms)), line_of(call.lineno), [], ["the declaration class"])
    except (RecursionError, MemoryError):
        return E.refused("too_deep", None, "nested too deeply for the reader")
    except _Expired:
        return E.refused("time_limit", None, "the scan's time limit was reached while this file was read")
    except _TooLarge as large:
        reason = str(large) or f"its values expand through names to more than {MAX_VALUE_ITEMS:,} items"
        return E.refused("too_deep", None, reason)
    return reader.collector.result(path, content, imports=module.imports)
