"""MCP servers declared in Python source (engine 1.31.0, spec 6.2 to 6.4): the file is parsed with the standard `ast` under the
running interpreter, never imported or run. Imports resolve the declaration classes (aliases and attribute chains included),
names bound exactly once in the file and never changed in place resolve to their value, environment reads are references, and
every other value is computed. Pure."""
from __future__ import annotations

import ast
import re
import warnings
from collections import Counter
from collections.abc import Sequence
from typing import Any

from spellwarden_scan.codeservers import _entries as E
from spellwarden_scan.codeservers._values import COMPUTED, Arr, EnvText, Obj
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
# The methods that change a list or a dict in place: a name bound once to a literal list or dict and changed by one of them, by
# an item assignment or by `del` holds another value when the declaration runs, so it is computed (plan decision P14)
_MUTATORS = frozenset({"append", "extend", "insert", "remove", "pop", "clear", "sort", "reverse", "update", "setdefault",
                       "popitem", "__setitem__", "__delitem__"})


class _TooLarge(Exception):
    """The values of one file expand through once-bound names to more than `MAX_VALUE_ITEMS` items (`a = [x, x]`, `b = [a, a]`,
    ...): what the declarations are given was not read, so the file is unread (security flag 1)."""


class _Expired(Exception):
    """The scan's deadline passed while one file was read (r1:F2): the file is unread, never half judged."""


def _check(deadline: Deadline | None) -> None:
    if deadline is not None and deadline.expired():
        raise _Expired


# What a value may be passed to without being changed (security flag 2): any other call may change a list or a dict it is given,
# so a name bound once to one and passed to it is computed. The builtins below (when the file does not bind the name), these
# functions by origin, and the methods by name (a logger's, `str.join`, `str.format`, `dict.get`) only read what they are given.
_READING_BUILTINS = frozenset({
    "print", "len", "str", "repr", "bool", "int", "float", "list", "tuple", "dict", "set", "frozenset", "sorted", "reversed",
    "enumerate", "zip", "iter", "type", "id", "hash", "any", "all", "min", "max", "sum", "format", "getattr", "hasattr",
    "callable", "isinstance", "issubclass", "range", "ascii"})
_READING_FUNCTIONS = frozenset({"json.dumps", "json.dump", "copy.copy", "copy.deepcopy", "os.getenv", "os.environ.get",
                                "pathlib.Path", "pprint.pprint", "pprint.pformat", "shlex.join", "shlex.quote"})
_READING_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "critical", "exception", "log", "join", "format",
                              "get", "startswith", "endswith", "count", "index"})
# Calls that read or rebind the module's names by their text: with one in the file, no name is known to hold its literal
_NAMESPACE_CALLS = frozenset({"globals", "locals", "exec", "eval"})


def _roots(node: ast.expr) -> list[str]:
    """The names a value passed to a call hands over: itself, the name a subscript or attribute chain starts at, and the same
    inside a list, tuple, set or dict literal."""
    if isinstance(node, (ast.Subscript, ast.Attribute)):
        while isinstance(node, (ast.Subscript, ast.Attribute)):
            node = node.value
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Starred):
        return _roots(node.value)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [name for item in node.elts for name in _roots(item)]
    if isinstance(node, ast.Dict):
        return [name for item in node.values for name in _roots(item)]
    return []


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
        self.changed: set[str] = set()  # the names whose value the file changes in place
        self.links: list[tuple[list[str], list[ast.expr]]] = []  # (names bound, the expressions they are bound from)
        self.spent = 0  # the items read so far, a name's value counted each time it is used (security flag 1)
        self.memo: dict[tuple[str, int], tuple[Any, int]] = {}  # (name, hops) -> its value and the items it expands to
        self.dynamic = False  # the file reads or rebinds its names by their text (`globals()`, `exec`): no name resolves
        calls: list[ast.Call] = []
        for index, node in enumerate(ast.walk(tree)):
            if index % 4096 == 0:
                _check(deadline)
            self._bind(node)
            self._change(node)
            if isinstance(node, ast.Call):
                calls.append(node)
        self.suspects = self._suspects()
        for call in calls:
            self._passed(call)
        for name in sorted(self.changed):  # a change through another name of the same value or a part of it (`b = a` or
            value = self.values.get(name)  # `b = a["k"]`, then `b[k] = v`; security flag 2)
            while isinstance(value, (ast.Name, ast.Subscript, ast.Attribute)):
                while isinstance(value, (ast.Subscript, ast.Attribute)):
                    value = value.value
                if not isinstance(value, ast.Name) or value.id in self.changed:
                    break
                self.changed.add(value.id)
                value = self.values.get(value.id)

    def _count(self, names: list[str]) -> None:
        self.counts.update(names)

    def _bind(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self._count(_targets(target))
            self.links.append(([name for target in node.targets for name in _targets(target)], [node.value]))
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.values[node.targets[0].id] = node.value
        elif isinstance(node, ast.AnnAssign):
            self._count(_targets(node.target))
            if node.value is not None:
                self.links.append((_targets(node.target), [node.value]))
            if isinstance(node.target, ast.Name) and node.value is not None:
                self.values[node.target.id] = node.value
        elif isinstance(node, (ast.AugAssign, ast.For, ast.AsyncFor, ast.comprehension, ast.NamedExpr)):
            self._count(_targets(node.target))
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

    def _change(self, node: ast.AST) -> None:
        """A name whose value is changed in place, at any depth: an item or attribute of it assigned or deleted (`X[k] = v`,
        `X[k][j] += v`, `del X[k]`), or a list or dict method that changes it called on it (`X.append(v)`, `X[k].update(m)`)."""
        if isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            base = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATORS:
            base = node.func.value
        else:
            return
        while isinstance(base, (ast.Subscript, ast.Attribute)):
            base = base.value
        if isinstance(base, ast.Name):
            self.changed.add(base.id)

    def _passed(self, call: ast.Call) -> None:
        """A value passed to a call that may change it is changed (security flag 2): any call but a declaration and the readers
        above. A call of `globals()`, `locals()`, `vars()`, `exec` or `eval` makes every name computed."""
        func = call.func
        if isinstance(func, ast.Name) and self.counts[func.id] == 0:
            if func.id in _NAMESPACE_CALLS or (func.id == "vars" and not call.args):
                self.dynamic = True
            if func.id in _READING_BUILTINS:
                return
        if isinstance(func, ast.Attribute) and func.attr in _READING_METHODS:
            return
        if self.origin(func) in _READING_FUNCTIONS or self.form(func) is not None or self.possible_forms(func):
            return
        for argument in [*call.args, *(keyword.value for keyword in call.keywords)]:
            self.changed.update(_roots(argument))

    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        for alias in node.names:
            if isinstance(node, ast.Import):
                bound = alias.asname or alias.name.split(".")[0]
                origin = alias.name if alias.asname else alias.name.split(".")[0]
                module = alias.name
            elif node.level or node.module is None:
                continue
            elif alias.name == "*":  # binds names not listed here: a class's own name is then a callee of unclear origin
                self.imports = self.imports or framework_module(node.module)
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
            return literal if literal is None or isinstance(literal, (str, bool, int, float)) else COMPUTED
        if isinstance(node, (ast.List, ast.Tuple)):
            return Arr([COMPUTED if isinstance(item, ast.Starred) else self.value(item, hops) for item in node.elts],
                       node.lineno)
        if isinstance(node, ast.Dict):
            mapping = Obj(node.lineno)
            for key, item in zip(node.keys, node.values, strict=True):
                if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
                    return COMPUTED  # a `**` merge or a key that is not a literal string
                mapping[key.value] = self.value(item, hops)
                mapping.lines[key.value] = key.lineno
            return mapping
        if isinstance(node, ast.Name):
            if self.resolvable(node.id) and hops < MAX_HOPS:
                return self._named(node.id, hops + 1)
            return COMPUTED
        if isinstance(node, ast.JoinedStr):
            return self._fstring(node, hops)
        read = self._environment(node, hops)
        return COMPUTED if read is None else read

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
    the error `syntax` or `too_deep` (spec 6.2)."""
    line_of = (lambda line: lines[line - 1] if 0 < line <= len(lines) else line) if lines is not None else (lambda line: line)
    try:
        _check(deadline)
        with warnings.catch_warnings():
            # The parser warns about an invalid escape and prints the raw source line; the reader reports a read, not the file.
            warnings.simplefilter("ignore")
            tree = ast.parse(text, filename=path)
        module = _Module(tree, deadline)
        if not module.imports:
            return E.SourceRead(imports=False, document=None, computed=())
        reader = _Reader(module, line_of)
        calls = sorted((node for node in ast.walk(tree) if isinstance(node, ast.Call)),
                       key=lambda node: (node.lineno, node.col_offset))
        for index, call in enumerate(calls):
            if index % 256 == 0:
                _check(deadline)
            form = module.form(call.func)
            if form is not None:
                reader.declaration(call, *form)
            elif forms := module.possible_forms(call.func):  # the class is known at run time only: named, never passed over
                reader.collector.add("", " or ".join(sorted(forms)), line_of(call.lineno), [], ["the declaration class"])
    except (SyntaxError, ValueError) as exc:
        line = getattr(exc, "lineno", None)
        detail = getattr(exc, "msg", None) or str(exc)
        return E.refused("syntax", line_of(line) if isinstance(line, int) else None, detail)
    except (RecursionError, MemoryError):
        return E.refused("too_deep", None, "nested too deeply for the parser")
    except _Expired:
        return E.refused("time_limit", None, "the scan's time limit was reached while this file was read")
    except _TooLarge:
        return E.refused("too_deep", None, f"its values expand through names to more than {MAX_VALUE_ITEMS:,} items")
    return reader.collector.result(path, content, imports=True)
