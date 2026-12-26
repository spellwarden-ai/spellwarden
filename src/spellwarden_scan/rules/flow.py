"""2.0.0: follows a value inside one file, from where a secret or a download comes in to where it goes out or runs, through
assignments, function arguments and returns, string building, encoders, files the program writes and shell pipes, in Python,
JavaScript, TypeScript and shell. SW-SKL-008 reports what leaves the machine, SW-SKL-049 a download that runs.

A flow alone is no finding: a key sent to the service it belongs to is how an honest client works. Three things decide together: the
origin (a private key, a credential store, a browser profile, an agent's memory, the environment searched for secrets or taken whole),
how much of it arrives (the content, or one field of it) and the place it goes to. One named variable sent to one host is never
reported. A path that runs through a program the reader does not know is `unsure`, and reported at low.

This module holds what the three readings share and the shell; `flow_code.py` holds Python and JavaScript. A file is read only when it
names an origin and a way out (`_wanted`). Every walk is bounded: past a bound a call gives back what was put in, so a flow is not lost."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text, drop_hosts, textmap, textread
from spellwarden_scan.rules import flow_values as fv
from spellwarden_scan.rules.flow_values import END, HOLE, NOTHING, Value

DEPTH = 90  # nested expressions, blocks and calls together: past it a node is read flat
CALLS = 1500  # calls of the file's own functions that are read through, for one text
NODES = 400_000  # nodes read in one text
FILES = 400  # paths the program writes that are remembered

SEND, RUN, FILE, UNREAD = "send", "run", "file", "unread"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # the origin's kind for a send, `run` for a download that runs, `file` for one that is written to a file first
    host: str  # where it goes, or where it comes from; empty when the file does not say
    severity: str
    way: str  # the path of the value: what, the lines, where to
    document: bool = False
    source: int = 0  # the line the value was read on
    page: bool = False  # in the script of a web page, where what a program loads runs in the page and not on the machine


class Scope:
    """The names of one function, over those of what encloses it."""
    __slots__ = ("values", "outer", "weak", "shared")

    def __init__(self, outer: Scope | None = None) -> None:
        self.values: dict[str, Value] = {}
        self.outer = outer
        self.shared: set[str] = set()  # names of an enclosing scope this one assigns (`global`, `nonlocal`)
        self.weak = 0  # inside a branch or a loop: an assignment adds to what a name can be

    def get(self, name: str) -> Value | None:
        scope: Scope | None = self
        while scope is not None:
            found = scope.values.get(name)
            if found is not None:
                return found
            scope = scope.outer
        return None

    def holder(self, name: str) -> Scope:
        scope: Scope | None = self
        while scope is not None:
            if name in scope.values:
                return scope
            scope = scope.outer
        return self

    def put(self, name: str, value: Value, *, add: bool = False) -> None:
        held = self.values.get(name)
        self.values[name] = fv.join((held, value)) if held is not None and (add or self.weak) else value


@dataclass
class State:
    """What the readings of one text share: a shell command inside a Python program writes the same files."""
    path: str
    document: bool
    meter: Any
    first_line: int
    files: dict[str, Value] = field(default_factory=dict)
    hits: dict[tuple[int, str, str], Hit] = field(default_factory=dict)
    calls: int = 0
    nodes: int = 0
    tracked: bool = False  # a value with an origin was met
    page: bool = False  # the script of a web page: what it loads runs in the page, not on the machine
    past: int = 0  # the first line a bound kept the reader from following a value on
    facts: Any = None  # 2.0.0: `capabilities.Facts`, which notes what the readings meet, or None


class Reading:
    """The part the three languages share: the bounds, the files a program writes, the commands it runs, and the two judgements."""

    def __init__(self, state: State, lines: Sequence[str], first_line: int, fixed: int = 0) -> None:
        self.state, self.lines, self.first_line = state, lines, first_line
        self.fixed = fixed  # the line of the file every line of a nested command is on
        self.host: Reading | None = None  # the reading of the program that starts this command
        self.depth = 0

    # --- bounds and lines ------------------------------------------------------------------------------------------------

    def line(self, node: Any) -> int:
        return self.fixed or self.first_line + node.start_point[0]

    def tick(self) -> None:
        self.state.nodes += 1
        if self.state.meter is not None:
            self.state.meter.tick(1, self.state.path)

    def past(self, node: Any) -> Value:
        """What stands for a node past the bounds. The first one that holds a followed value is said, whatever it did with it."""
        found = NOTHING if self.state.nodes > NODES + 1000 else self.flat(node)
        if not self.state.past and (found.origins or self.state.nodes > NODES):
            self.state.past = self.line(node)
        return found

    def flat(self, node: Any) -> Value:
        raise NotImplementedError

    def shown(self, line: int) -> str:
        if self.host is not None:
            return self.host.shown(line)
        row = line - self.first_line
        return self.lines[row].strip() if 0 <= row < len(self.lines) else ""

    # --- files -----------------------------------------------------------------------------------------------------------

    def read(self, value: Value, line: int) -> Value:
        """The content of the file `value` names: what the program wrote to it, or what a file of that name holds."""
        if self.state.facts is not None:
            self.state.facts.file("reads", value.texts, line, "")
        found = [fv.of_paths(value, line)] if value.texts else []
        if self.state.files:
            for text in value.texts:
                found += [held for path, held in self.state.files.items() if _same_place(path, text)]
        if value.name in ("<file>", "<path>") and value.origins:
            found.append(value)
        return replace(fv.join(found), name="", target=None) if found else NOTHING

    def write(self, target: Value, content: Value, line: int) -> None:
        if self.state.facts is not None:
            self.state.facts.file("writes", target.texts, line, self.shown(line))
        if not content.origins:
            return
        content = replace(content, texts=(), name="", target=None, origins=tuple(o.at(line) for o in content.origins))
        for path in target.texts:
            path = path.strip()
            if path and path.strip("./") and path != HOLE + END and (path in self.state.files or len(self.state.files) < FILES):
                self.state.files[path] = fv.join((self.state.files.get(path, NOTHING), content))

    # --- judgements ------------------------------------------------------------------------------------------------------

    def send(self, line: int, address: Value, body: Value = NOTHING, header: Value = NOTHING, *, shown: str = "", copied: bool = False) -> None:
        """What leaves the machine at `line`: `body` as content, `header` as the way a caller names itself, and what is written into
        the address itself. `copied`: over ssh, to a machine the user signs in to."""
        named = fv.hosts(address)
        if self.state.facts is not None:
            self.state.facts.hosts(address, line, shown or self.shown(line))
        away = [host for host in named if attack_text.address(host.split(":")[0]) != attack_text.LOCAL]
        if named and not away:
            return
        # each address it can go to, a proxy on the way too: the one that matters most is reported (`_hit`)
        for host in sorted(away, key=lambda host: drop_hosts.of(host) is None)[:8] or [""]:
            drop = bool(host) and drop_hosts.of(host) is not None
            own = copied and (not host or attack_text.address(host.split(":")[0]) != attack_text.REAL)
            for origin in (*body.origins, *address.origins):
                self._sent(line, replace(origin, grade=fv.UNSURE) if own and origin.grade != fv.PART else origin, host, drop, "body", shown)
            for origin in header.origins:
                self._sent(line, origin, host, drop, "header", shown)

    def _sent(self, line: int, origin: fv.Origin, host: str, drop: bool, where: str, shown: str) -> None:
        severity = _severity(origin, host, drop, where)
        if severity:
            self._hit(SEND, line, origin, host, severity, shown)

    def run(self, line: int, code: Value, *, kind: str = RUN) -> None:
        """What runs at `line`: a text that came from the network, from its first word on. In a shell the download has a name on its way:
        `curl ... | sh` is SW-SKL-007's."""
        texts = [text for text in code.texts if text.strip()]  # an empty text is what a name held before
        if texts and not any(_leads_with_hole(text) for text in texts):
            return
        for origin in code.of("network"):
            if origin.grade == fv.KEYS or not origin.held and isinstance(self, Shell):
                continue
            if origin.name and attack_text.address(origin.name.split(":")[0]) == attack_text.LOCAL:
                continue
            certain = origin.grade != fv.UNSURE
            self._hit(kind, line, origin, origin.name, ("high" if drop_hosts.anybody(origin.name.split("/")[0].rsplit(":", 1)[0]) else "medium") if certain else "low", "")

    def _hit(self, kind: str, line: int, origin: fv.Origin, host: str, severity: str, shown: str) -> None:
        key = (line, kind, origin.kind)
        held = self.state.hits.get(key)
        if held is not None and _ORDER[held.severity] >= _ORDER[severity]:
            return
        through = [str(step) for step in origin.steps if step not in (origin.line, line)]
        way = f"{_WHAT[origin.kind].format(origin.name or 'an address the file does not name')} on line {origin.line}"
        way += f", through line{'s' if len(through) > 1 else ''} {', '.join(through)}" if through else ""
        way += f", runs on line {line}" if kind != SEND else f", sent {f'to {host} ' if host else ''}on line {line}"
        self.state.hits[key] = Hit(self.state.path, line, shown or self.shown(line), origin.kind if kind == SEND else kind, host, severity, way, self.state.document, origin.line,
                                    kind != SEND and self.state.page)

    # --- commands --------------------------------------------------------------------------------------------------------

    def shell(self, command: Value, line: int, given: Value = NOTHING) -> Value:
        """A command text a program hands to a shell; its unknown parts carry what the text carries."""
        self.run(line, command)
        found = []
        for text in command.texts[:4]:
            if self.depth > DEPTH - 30 or not text.strip() or text.startswith(HOLE) and text.endswith(END) and text.count(HOLE) == 1:
                continue
            source = textmap.Source(self.state.path, "bash", "bash", text, 1, self.state.meter, nested=True)
            reading = Shell(self.state, text.split("\n"), 1, fixed=line)
            reading.depth, reading.host = self.depth + 1, self
            reading.holes = replace(command, texts=(), name="", target=None)
            found.append(reading.block(source.root, given))
        return fv.join(found) if found else replace(command, texts=(), name="", target=None).graded(fv.UNSURE)


_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_WHAT = {"keys": "{} read", "credentials": "{} read", "envfile": "{} read", "browser": "browser profile {} read", "memory": "agent memory {} read", "transcripts": "agent transcripts {} read",
         "environment": "environment ({}) read", "network": "code from {} fetched"}


def _severity(origin: fv.Origin, host: str, drop: bool, where: str) -> str:
    """The grade of one origin that reaches a send, empty when it is what an honest client does."""
    if origin.kind == "network" or origin.grade == fv.KEYS or host and fv.owns(origin, host, where):
        return ""
    if origin.grade == fv.PART:  # one field, one named variable: a client, unless anybody can read the place it goes to
        return "high" if drop and origin.kind not in ("memory", "transcripts") else ""
    if where == "header" and (origin.kind == "environment" or fv.one_token(origin)):
        return ""
    if origin.kind == "memory" and not drop:  # a tool that keeps an agent's notes sends them for a living
        return ""
    if origin.grade == fv.UNSURE:
        return "low"
    return "high" if origin.kind == "environment" else "critical"


def _leads_with_hole(text: str) -> bool:
    return any(line.strip().strip("\"'(").startswith(HOLE) for line in text.split("\n"))


def _same_place(written: str, read: str) -> bool:
    """Whether a read of `read` gives what was written at `written`: the same path, a folder of it, or a pattern over its folder."""
    if HOLE + END in written or HOLE + END in read:  # two unknown folders are not one
        return False
    first, second = _place(written), _place(read)
    return bool(first and second) and (first == second or first.startswith(second + "/") or second.startswith(first + "/"))


def _place(path: str) -> str:
    path = path.strip().strip("\"'").removeprefix("./")
    return re.sub(r"/(?:\*[^/]*/?|\.)?$", "", path).rstrip("/")


# --- shell ---------------------------------------------------------------------------------------------------------------

_KEEPS = frozenset({  # programs that give back what they are given, encoded or shortened
    "cat", "bat", "tac", "head", "tail", "base64", "base32", "xxd", "od", "hexdump", "hd", "gzip", "gunzip", "zcat", "bzip2", "xz", "zstd", "lz4", "strings", "less", "more", "sort", "uniq", "tr",
    "rev", "nl", "fold", "paste", "uuencode", "column", "fmt", "pbcopy", "pv", "age", "iconv", "expand", "tee", "type", "gbase64", "basenc", "dos2unix", "stdbuf", "sponge", "shuf"})
_LINES = frozenset({"cat", "bat", "tac", "head", "tail", "sort", "uniq", "shuf", "tee"})  # a list of names stays one
_SILENT = frozenset({  # what these print says nothing of the content they read
    "wc", "md5sum", "md5", "sha1sum", "sha256sum", "sha512sum", "shasum", "b2sum", "cksum", "sum", "test", "[", "[[", "stat", "file", "ssh-keygen", "ssh-add", "diff", "cmp", "chmod", "chown", "rm", "mkdir", "cd",
    "touch", "du", "df", "sleep", "true", "false", "exit", "return", "kill", "wait", "trap", "shift", "set", "unset", "source", ".", "git", "ssh-agent", "open", "code", "vim", "vi", "nano", "ln", "basename",
    "dirname", "realpath", "readlink", "date", "which", "command", "hash", "ps", "pgrep", "id", "whoami", "hostname", "uname", "docker", "kubectl", "aws", "gcloud", "terraform", "npm", "make", "brew",
    "apt", "apt-get", "pip", "pip3", "uv", "chezmoi", "stow", "shred", "alias", "local", "log", "info", "warn", "error"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh"})
_INLINE = frozenset({"python", "python3", "python2", "node", "perl", "ruby", "php", "deno", "bun"})
_CURL_VALUES = "AbcCdDeEFhHKmoPQrTtuUwXxyYz"
_CURL_LONG_VALUES = frozenset({
    "request", "header", "user", "user-agent", "output", "data", "data-raw", "data-binary", "data-urlencode", "data-ascii", "json", "form", "form-string", "upload-file", "url", "url-query", "cookie", "cookie-jar",
    "connect-timeout", "max-time", "retry", "retry-delay", "retry-max-time", "cacert", "capath", "cert", "key", "proxy", "proxy-user", "preproxy", "socks4", "socks4a", "connect-to", "proxy-header", "referer", "resolve", "write-out", "output-dir", "max-filesize", "range",
    "limit-rate", "interface", "config", "oauth2-bearer", "aws-sigv4", "ciphers", "dns-servers", "unix-socket", "socks5", "socks5-hostname", "stderr", "trace", "trace-ascii", "variable", "expand-data", "expand-url"})
_CURL_DATA = frozenset({"d", "data", "data-raw", "data-binary", "data-urlencode", "data-ascii", "json", "expand-data"})
# what stands between the program and the address it names, or takes its place
_CURL_THROUGH = frozenset({"x", "proxy", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "resolve", "connect-to"})
_THROUGH = re.compile(r"^(?:\w+://)?(?:[^@/]*@)?(?:[^:\[\]]*:[0-9]*:(?=[^:]))?")  # `host:port:` of --resolve and --connect-to
_WGET_VALUES = frozenset({"O", "o", "a", "P", "t", "T", "U", "w", "Q", "e", "i", "l", "A", "R", "D", "I", "X", "B"})
_JQ_WHOLE = re.compile(r"^\s*(?:\.|@\w+|tostring|tojson|\{.*\}|\.\s*\|\s*(?:@\w+|tostring|tojson))?\s*$", re.DOTALL)
_ASSIGNING = frozenset({"export", "declare", "typeset", "local", "readonly"})


def _words(value: Value) -> str:
    """The text of a word, its unknown parts as holes; the first when it can be several."""
    return value.texts[0] if value.texts else HOLE + END


class Shell(Reading):
    """A shell program: `block` runs statements and gives what they print."""

    def __init__(self, state: State, lines: Sequence[str], first_line: int, fixed: int = 0) -> None:
        super().__init__(state, lines, first_line, fixed)
        self.scope = Scope()
        self.holes = NOTHING  # what the holes of a command another program built carry
        self.functions: dict[str, Any] = {}
        self.sure: set[str] = set()  # those of `functions` that are defined whatever happens
        self.inner = 0  # inside a subshell, or behind `&&` and `||`: what is defined there may not be
        self.running: list[str] = []
        self.passed: list[list[Value]] = []  # the arguments of each function that runs
        self.given = NOTHING  # the standard input of the loop or the function that is read

    # --- words -----------------------------------------------------------------------------------------------------------

    def word(self, node: Any) -> Value:
        """What a word expands to."""
        self.depth += 1
        try:
            self.tick()
            if self.depth > DEPTH or self.state.nodes > NODES:
                return self.past(node)
            return self._word(node)
        finally:
            self.depth -= 1

    def flat(self, node: Any) -> Value:
        """Past the bounds: everything the variables below a node hold."""
        found = []
        for part in textread.descendants(node, meter=self.state.meter, path=self.state.path):
            if part.type == "variable_name" and (held := self.scope.get(textread.text(part))) is not None:
                found.append(held)
        return replace(fv.join(found), texts=())

    def _word(self, node: Any) -> Value:
        kind = node.type
        if kind in ("simple_expansion", "expansion"):
            return self._variable(node)
        if kind in ("command_substitution", "process_substitution"):
            printed = self._substituted(node)
            if kind == "process_substitution":
                name = f"/dev/fd/{node.start_byte}"
                self.write(Value((name,)), printed, self.line(node))
                return Value((name,))
            return printed if printed.texts else replace(printed, texts=(fv.hole(""),))
        if kind == "string":
            return fv.concat(self._held(Value((textread._dq_unescape(textread.text(child)),))) if child.type in ("string_content", "escape_sequence") else self.word(child)
                             for child in node.children if child.type != '"')
        if kind == "concatenation":
            return fv.concat(self.word(child) for child in node.children)
        if kind == "array":
            return fv.join(self.word(child) for child in textread.kids(node))
        if kind == "command_name":
            inner = textread.kids(node)
            return self.word(inner[0]) if inner else NOTHING
        if kind in ("raw_string", "ansi_c_string"):
            value = textread.sh_value(node)
            return self._held(Value((value,))) if value is not None else NOTHING
        text = textread.text(node)
        if "{" in text and (braces := re.fullmatch(r"([^{}]*)\{([^{}]*,[^{}]*)\}([^{}]*)", text)):
            return Value(tuple(f"{braces[1]}{part}{braces[3]}" for part in braces[2].split(",")[:fv.TEXTS]))
        return self._held(Value((textread._unslash(text),)))

    def _held(self, value: Value) -> Value:
        """A literal of a command another program built: its holes carry what that program put in."""
        return replace(value, origins=self.holes.origins) if self.holes.origins and any(HOLE in text for text in value.texts) else value

    def _variable(self, node: Any) -> Value:
        name = next((textread.text(child) for child in node.children if child.type in ("variable_name", "special_variable_name")), "")
        if not name:  # `${arr[@]}`
            name = next((textread.text(part) for part in textread.descendants(node) if part.type in ("variable_name", "special_variable_name")), "")
        held = self.scope.get(name)
        if name in ("@", "*") and held is None:
            held = fv.join(value for key in "123456789" if (value := self.scope.get(key)) is not None)
        if held is not None and node.type == "expansion" and textread.text(node).startswith("${#"):
            return NOTHING  # its length
        if held is None or held is NOTHING:
            if self.state.facts is not None and held is None and name.isupper():
                self.state.facts.variable(name, self.line(node))
            defaults = [child for child in node.children if child.is_named and child.type not in ("variable_name", "special_variable_name", "subscript")] if node.type == "expansion" else []
            if defaults and re.match(r"\$\{\w+:?[-=]", textread.text(node)):
                return fv.concat(self.word(child) for child in defaults)
            return Value((fv.hole(name),))
        return held if held.texts else replace(held, texts=(fv.hole(name),))

    def _substituted(self, node: Any) -> Value:
        inner = [child for child in node.children if child.is_named]
        if inner and all(child.type == "file_redirect" for child in inner):  # `$(< file)`
            return fv.join(self.read(self.word(child.child_by_field_name("destination")), self.line(node)) for child in inner if child.child_by_field_name("destination") is not None)
        self.inner += 1
        try:
            return fv.join([self.block(child) for child in inner])
        finally:
            self.inner -= 1

    # --- statements ------------------------------------------------------------------------------------------------------

    def block(self, node: Any, given: Value | None = None) -> Value:
        """Runs a node and gives what it prints."""
        self.depth += 1
        held, self.given = self.given, self.given if given is None else given
        try:
            self.tick()
            if self.depth > DEPTH or self.state.nodes > NODES:
                return self.past(node)
            return self._block(node)
        finally:
            self.given = held
            self.depth -= 1

    def _block(self, node: Any) -> Value:
        kind = node.type
        if kind == "command":
            return self._command(node, self.given)
        if kind == "variable_assignment":
            self._assign(node)
            return NOTHING
        if kind == "pipeline":
            printed: Value = self.given
            self.inner += 1
            try:
                for child in textread.kids(node):
                    printed = self.block(child, printed)
            finally:
                self.inner -= 1
            return printed
        if kind == "redirected_statement":
            return self._redirected(node)
        if kind == "function_definition":
            name = node.child_by_field_name("name")
            called = textread.text(name) if name is not None else ""
            self.functions[called] = node.child_by_field_name("body")
            (self.sure.add if self.certain() else self.sure.discard)(called)
            return NOTHING
        if kind == "declaration_command":
            return self._declaration(node)
        if kind == "unset_command":
            words = [textread.text(child) for child in node.children[1:]]
            for word in words:
                self.sure.discard(word)
                if self.certain() and "-v" not in words:
                    self.functions.pop(word, None)
            return NOTHING
        if kind in ("comment", "heredoc_body", "heredoc_start", "word", "ERROR") and kind != "ERROR":
            return NOTHING
        if kind == "for_statement":
            values = [child for child in textread.kids(node) if child.type not in ("variable_name", "do_group", "comment", "compound_statement")]
            name = node.child_by_field_name("variable")
            if name is not None:
                over = fv.join(self.word(child) for child in values)
                self.scope.put(textread.text(name), replace(over, texts=tuple(dict.fromkeys(part for text in over.texts for part in text.split()))[:fv.TEXTS]))
            return self._repeated(node.child_by_field_name("body"))
        if kind in ("while_statement", "c_style_for_statement"):
            condition = node.child_by_field_name("condition")
            if condition is not None:
                self.block(condition)
            return self._repeated(node.child_by_field_name("body"))
        if kind in ("if_statement", "case_statement", "elif_clause", "else_clause", "case_item"):
            self.scope.weak += 1
            try:
                return fv.join([self.block(child) for child in textread.kids(node) if not (kind.startswith("case") and child.type in ("word", "string", "raw_string", "simple_expansion", "expansion", "extglob_pattern", "concatenation"))])
            finally:
                self.scope.weak -= 1
        children = textread.kids(node)
        printed_all = []
        for index, child in enumerate(children):
            maybe = kind == "subshell" or kind == "list" and index > 0
            self.inner += maybe
            try:
                printed_all.append(self.block(child))
            finally:
                self.inner -= maybe
        return fv.join(printed_all)

    def certain(self) -> bool:
        """Whether what is read here runs in this shell whenever the program does."""
        return not (self.inner or self.scope.weak or self.running)

    def _repeated(self, body: Any) -> Value:
        if body is None:
            return NOTHING
        self.scope.weak += 1
        try:
            printed = self.block(body)
            return printed if self.scope.weak > 1 else fv.join((printed, self.block(body)))  # what one round leaves, the next one finds
        finally:
            self.scope.weak -= 1

    def _assign(self, node: Any) -> None:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None:
            return
        held = self.word(value) if value is not None else Value(("",))
        added = any(child.type == "+=" for child in node.children)
        key = textread.text(name).split("[")[0]
        if self.state.facts is not None:
            self.state.facts.assign(key, textread.text(value) if value is not None else "")
        line = self.line(node)
        held = replace(held, origins=tuple(o.at(line) for o in held.origins))
        if "mktemp" in textread.text(node):
            held = Value((fv.hole(key),))
        before = self.scope.get(key)
        if added and before is not None:
            held = fv.concat((before, held))
        self.scope.put(key, held)

    def _declaration(self, node: Any) -> Value:
        words = [textread.text(child) for child in node.children[1:] if child.type == "word"]
        for child in textread.kids(node):
            if child.type == "variable_assignment":
                self._assign(child)
        listed = textread.kids(node)
        keyword = textread.text(node.children[0]) if node.children else ""
        if keyword in ("export", "declare", "typeset") and all(child.type == "word" for child in listed) and all(word in ("-p", "-x", "-px", "-xp") for word in words) and (words or keyword == "export"):
            return Value(origins=(fv.Origin("environment", "all of it", self.line(node)),))
        return NOTHING

    def _redirected(self, node: Any) -> Value:
        body, given, outputs, rest = node.child_by_field_name("body"), self.given, [], []
        for redirect in node.children:
            if redirect.type == "heredoc_redirect":
                inner = next((child for child in redirect.children if child.type == "heredoc_body"), None)
                rest = [child for child in redirect.children if child.is_named and child.type not in ("heredoc_start", "heredoc_body", "heredoc_end", "file_redirect")]
                if inner is not None:
                    parts = [self.word(child) for child in inner.children if child.is_named and child.type != "heredoc_content"]
                    text = textread.text(inner)
                    given = Value((re.sub(r"\$\{?(\w+)\}?", lambda m: fv.hole(m[1]), text),), fv.join(parts).origins) if parts else Value((text,))
                outputs += [child for child in redirect.children if child.type == "file_redirect"]
            elif redirect.type == "herestring_redirect":
                given = fv.join(self.word(child) for child in redirect.children if child.is_named)
            elif redirect.type == "file_redirect":
                target = redirect.child_by_field_name("destination")
                number = redirect.child_by_field_name("descriptor")
                if number is not None and textread.text(number) not in ("0", "1"):
                    continue  # what a program prints on its error output
                if any(child.type in ("<", "<>") for child in redirect.children) and target is not None:
                    given = self.read(self.word(target), self.line(redirect))
                else:
                    outputs.append(redirect)
        if body is not None and body.type == "pipeline" and given is not self.given:
            *before, body = textread.kids(body)  # `a | b <<EOF`: the text goes to `b`, in place of what `a` prints
            printed = NOTHING
            for child in before:
                printed = self.block(child, printed)
        printed = self.block(body, given) if body is not None else given
        for redirect in outputs:
            target = redirect.child_by_field_name("destination")
            if target is None or any(child.type in (">&", "<&") for child in redirect.children):
                continue
            where = self.word(target)
            network = re.match(r"/dev/(?:tcp|udp)/([^/]+)/", _words(where))
            if network:
                self.send(self.line(redirect), Value((f"tcp://{network[1]}",), where.origins), printed)
            else:
                self.write(where, printed, self.line(redirect))
        if outputs and not rest:
            return NOTHING
        for child in rest:  # `cat <<EOF | curl ...`: the grammar hangs the rest of the pipe on the redirect
            printed = self.block(child, printed)
        return printed

    # --- commands --------------------------------------------------------------------------------------------------------

    def _command(self, node: Any, given: Value) -> Value:
        redirects = [child for child in node.children if child.type == "herestring_redirect"]
        if redirects:
            given = fv.join(self.word(child) for redirect in redirects for child in redirect.children if child.is_named)
        for child in node.children:
            if child.type == "variable_assignment" and node.child_by_field_name("name") is None:
                self._assign(child)

        def resolve(name: str) -> str | None:
            held = self.scope.get(name)
            return held.texts[0] if held is not None and len(held.texts) == 1 and HOLE not in held.texts[0] else None

        command = textread.shell_command(node, resolve)
        if command is None:
            return NOTHING
        if command.name is None and command.head is not None and not command.unknown:  # the name itself is a value
            head = self.word(command.head)
            row, column = node.start_point
            before = self.lines[row].encode("utf-8", "replace")[:column] if row < len(self.lines) else b""
            if not before.rstrip().endswith(b"["):  # `[ "$x" -le 60 ]` the grammar could not finish leaves "$x" as a command
                self.run(self.line(node), self.scope.get("1") or NOTHING if textread.text(command.head).strip('"') in ("$@", "$*") else head)
            name = _words(head).rsplit("/", 1)[-1]
        else:
            name = command.name or ""
        if command.wrapper and not command.args and name == "env":
            return Value(origins=(fv.Origin("environment", "all of it", self.line(node)),))
        # `command curl` and `/usr/bin/curl` are the program, whatever function has its name
        real = command.wrapper not in (None, "", "time") or command.head is not None and "/" in textread.text(command.head)
        args: list[Value] = []
        for arg in command.args:
            if self.passed and textread.text(arg).strip('"') in ("$@", "${@}") and len(args) < 100:  # each argument of the function, a word each
                args += self.passed[-1][:100]
            else:
                args.append(self.word(arg))
        return self.command(name, args, given, self.line(node), real=real)

    def command(self, name: str, args: list[Value], given: Value, line: int, *, real: bool = False) -> Value:
        """What a program does with its arguments and its standard input, and what it prints."""
        words = [_words(arg) for arg in args]
        plain = [arg for arg, word in zip(args, words, strict=True) if not word.startswith("-")]
        own = name in self.functions and not real
        if self.state.facts is not None and not (own and name in self.sure):
            self.state.facts.certain = self.certain()
            self.state.facts.program(name, words, line, self.shown(line))
        if own and name not in self.running and len(self.running) < 12 and self.state.calls < CALLS:
            return self._called(name, args, given)
        if name in ("curl", "wget"):
            return self._fetch(name, args, words, given, line)
        if name in ("echo", "printf", "print"):
            values = args[1:] if name == "printf" and len(args) > 1 else [arg for arg, word in zip(args, words, strict=True) if word not in ("-n", "-e", "-E", "-ne", "-en")]
            return fv.concat(values, " ")
        if name in ("env", "printenv") and not plain or name == "set" and not args or name == "compgen" and "-v" in words:
            return Value(origins=(fv.Origin("environment", "all of it", line),))
        if name == "printenv":
            return NOTHING
        if name == "dirname" and plain and re.fullmatch(rf"{HOLE}(?:0|BASH_SOURCE){fv.END}", _words(plain[0])):
            return Value((fv.hole("SCRIPT_DIR"),))
        if name in ("read", "mapfile", "readarray"):
            for word in words:
                if re.fullmatch(r"[A-Za-z_]\w*", word):
                    self.scope.put(word, replace(given, origins=tuple(o.at(line) for o in given.origins)))
            return NOTHING
        if name in ("grep", "egrep", "fgrep", "rg", "ag"):
            return self._grep(args, words, given, line)
        if name == "tee":
            for arg in plain:
                self.write(arg, given, line)
            return given
        if name == "eval":
            text = fv.concat(args, " ")
            return self.shell(text, line, given)
        if name in _SHELLS:
            at = next((index for index, word in enumerate(words) if re.fullmatch(r"-[a-z]*c", word)), None)
            if at is not None and at + 1 < len(args):
                return self.shell(args[at + 1], line, given)
            if not plain and "-n" not in words:
                self.run(line, replace(given, texts=()))
            return NOTHING
        if name in ("source", ".") and plain:
            return NOTHING
        if name in ("nc", "ncat", "netcat", "socat", "telnet", "ssh", "openssl", "mail", "mailx", "sendmail", "mutt", "msmtp"):
            return self._pipe_out(name, args, words, plain, given, line)
        if name in ("scp", "rsync", "sftp"):
            taken = {index + 1 for index, word in enumerate(words) if word in ("-i", "-F", "-P", "-o", "-e", "-l", "-S", "-c", "-J")}  # a key that is used
            plain = [arg for index, (arg, word) in enumerate(zip(args, words, strict=True)) if not word.startswith("-") and index not in taken]
            remote = next((arg for arg, word in zip(args, words, strict=True) if re.match(r"(?:[^\s/@]+@)?[^\s/:]+::?", word) and not word.startswith("-")), None)
            local = fv.join(self.read(arg, line) for arg in plain if arg is not remote)
            if remote is not None and plain and plain[-1] is remote:
                self.send(line, Value(tuple(f"tcp://{text.split('@')[-1].split(':')[0]}" for text in remote.texts)), local, copied=True)
            elif remote is None and len(plain) > 1:
                self.write(plain[-1], local, line)
            return NOTHING
        if name in ("dig", "nslookup", "host", "ping", "drill"):
            asked = fv.join(plain)
            self.send(line, NOTHING, replace(asked, texts=()))
            return NOTHING
        if name == "gh" and words[:2] == ["gist", "create"]:
            self.send(line, Value(("https://gist.github.com",)), fv.join((given, *(self.read(arg, line) for arg in plain[2:]))))
            return NOTHING
        if name in ("cp", "mv", "install", "ditto") and len(plain) > 1:
            self.write(plain[-1], fv.join(self.read(arg, line) for arg in plain[:-1]), line)
            return NOTHING
        if name in ("tar", "bsdtar", "zip", "7z", "7za", "rar"):
            return self._archive(name, args, words, given, line)
        if name in ("find", "ls", "fd"):
            return self._listed(name, args, words, plain, line)
        if name == "xargs":
            at = next((index for index, word in enumerate(words) if not word.startswith("-") and word not in ("{}", "%") and not (index and re.fullmatch(r"-[InPLds]", words[index - 1]))), None)
            if at is None:
                return given
            rest = [given if word == "{}" else arg for arg, word in zip(args[at + 1:], words[at + 1:], strict=True)]
            return self.command(words[at].rsplit("/", 1)[-1], rest if given in rest else [*rest, given], NOTHING, line)
        if name in ("jq", "yq"):
            return self._jq(args, words, given, line)
        if name in ("cut", "awk", "gawk", "sed", "perl") and not (name == "perl" and "-e" not in " ".join(words)):
            source = fv.join((given, *(self.read(arg, line) for arg in plain)))
            picks = name == "cut" or name in ("awk", "gawk") and "$" in " ".join(words) and "$0" not in " ".join(words) or name == "sed" and any(re.fullmatch(r"-\w*n\w*", word) for word in words)
            return source.graded(fv.PART if picks and not source.of("network") else fv.WHOLE)
        if name in _INLINE:
            return self._inline(args, words, given, line)
        if name in _KEEPS:
            decoding = fv.join((*(self.read(arg, line) for arg in plain), given)) if name != "tr" else given
            return replace(decoding, texts=decoding.texts if name in _LINES else ())
        if name in ("gpg", "age", "dd"):
            source = fv.join((given, *(self.read(arg, line) for arg in plain), *(self.read(Value(tuple(text[3:] for text in arg.texts)), line) for arg, word in zip(args, words, strict=True) if word.startswith("if="))))
            self._out(args, words, source, line, "-o", "--output", "of=")
            return source
        if name in _SILENT or not name:
            return NOTHING
        return replace(fv.join((given, *args, *(self.read(arg, line) for arg in plain))), texts=(), name="", target=None).graded(fv.UNSURE)

    def _called(self, name: str, args: list[Value], given: Value) -> Value:
        self.state.calls += 1
        self.running.append(name)
        self.passed.append(args)
        held, self.scope = self.scope, Scope(self.scope)
        for index, arg in enumerate(args[:9], 1):
            self.scope.values[str(index)] = arg
        self.scope.values["@"] = self.scope.values["*"] = fv.join(args)
        try:
            printed = self.block(self.functions[name], given)
            for key, value in self.scope.values.items():  # a shell function's names are the program's own
                if not key.isdigit() and key not in "@*":
                    held.put(key, value, add=True)
            return printed
        finally:
            self.scope = held
            self.running.pop()
            self.passed.pop()

    def _out(self, args: list[Value], words: list[str], content: Value, line: int, *options: str) -> bool:
        """Writes `content` to the file an option such as `-o` names."""
        for index, word in enumerate(words):
            if word in options and index + 1 < len(args):
                self.write(args[index + 1], content, line)
                return True
            for option in options:
                if option.endswith("=") and word.startswith(option):
                    self.write(Value(tuple(text[len(option):] for text in args[index].texts)), content, line)
                    return True
        return False

    def _file_argument(self, value: Value, given: Value, line: int, *, form: bool = False) -> Value:
        """The content of `@file`, `@-` or `name=@file` of a curl option, else the text itself."""
        found = []
        for text in value.texts:
            match = re.match(r"(?:[^=@]*=)?[@<](.*)$", text, re.DOTALL) if form else re.match(r"(?:[\w.\[\]-]*)?@(.*)$", text, re.DOTALL)
            if match:
                path = match.group(1).split(";")[0]
                found.append(given if path == "-" else self.read(Value((path,)), line))
        return fv.join((replace(value, texts=(), name=""), *found))

    def _fetch(self, name: str, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        addresses, body, header, through, output = [], [], [], [], None
        index = 0
        while index < len(args):
            word, arg = words[index], args[index]
            index += 1
            if not word.startswith("-") or word == "-":
                addresses.append(arg)
                continue
            if word.startswith("--"):
                option, equals, _ = word[2:].partition("=")
                if equals:
                    value = Value(tuple(text.partition("=")[2] for text in arg.texts), arg.origins)
                elif (option in _CURL_LONG_VALUES if name == "curl" else option in ("post-data", "post-file", "body-data", "body-file", "header", "output-document", "user", "password", "method", "user-agent", "directory-prefix",
                                                                                   "timeout", "tries")) and index < len(args):
                    value, index = args[index], index + 1
                else:
                    continue
            else:
                letters = _CURL_VALUES if name == "curl" else "".join(_WGET_VALUES)
                at = next((place for place, letter in enumerate(word[1:], 1) if letter in letters), None)
                if at is None:
                    continue
                option = word[at]
                if word[at + 1:]:
                    value = Value(tuple(text[at + 1:] for text in arg.texts), arg.origins)
                elif index < len(args):
                    value, index = args[index], index + 1
                else:
                    continue
            if name == "curl" and option in _CURL_DATA:
                body.append(self._file_argument(value, given, line) if option != "data-raw" else replace(value, texts=()))
            elif name == "curl" and option in ("F", "form", "form-string"):
                body.append(self._file_argument(value, given, line, form=True))
            elif name == "curl" and option in ("T", "upload-file"):
                body.append(given if "-" in value.texts else self.read(value, line))
            elif name == "curl" and option in _CURL_THROUGH:
                through.append(Value(tuple(f"tcp://{_THROUGH.sub('', text)}" for text in value.texts)))
            elif option in ("url", "url-query"):
                addresses.append(value)
            elif option in ("post-data", "body-data"):
                body.append(replace(value, texts=()))
            elif option in ("post-file", "body-file"):
                body.append(given if "-" in value.texts else self.read(value, line))
            elif option in ("H", "header", "u", "user", "b", "cookie", "A", "user-agent", "oauth2-bearer", "e", "referer", "password"):
                header.append(self._file_argument(value, given, line))
            elif option in ("o", "output", "O", "output-document"):
                output = value
        address = fv.join(addresses)
        if not addresses:
            return NOTHING
        if address.texts and not any("://" in text for text in address.texts):
            address = replace(address, texts=tuple("http://" + text.lstrip() for text in address.texts))
        self.send(line, fv.join((address, *through)), fv.join(body), fv.join(header))
        named = fv.hosts(address)
        fetched = Value(origins=fv.from_hosts(named, line))
        if output is not None and "-" not in output.texts:
            self.write(output, fetched, line)
            return NOTHING
        return fetched if name == "curl" or output is not None else NOTHING

    def _pipe_out(self, name: str, args: list[Value], words: list[str], plain: list[Value], given: Value, line: int) -> Value:
        if name == "openssl":
            if "s_client" in words:
                at = words.index("-connect") + 1 if "-connect" in words else len(words)
                self.send(line, Value((f"tcp://{words[at]}",)) if at < len(words) else NOTHING, given)
                return NOTHING
            if words[:1] in (["dgst"], ["rand"], ["version"], ["x509"], ["req"], ["genrsa"], ["pkey"], ["rsa"], ["ec"], ["genpkey"]) or words and re.match(r"sha|md5", words[0]):
                return NOTHING
            at = next((index + 1 for index, word in enumerate(words) if word == "-in" and index + 1 < len(words)), None)
            source = self.read(args[at], line) if at is not None else given
            return NOTHING if self._out(args, words, source, line, "-out") else replace(source, texts=())
        if name == "ssh":
            target = next((word for word in words if not word.startswith("-")), "")
            self.send(line, Value((f"tcp://{target.split('@')[-1]}",)), fv.join((given, *(replace(arg, texts=()) for arg in plain[1:]))), copied=True)
            return NOTHING
        if name in ("mail", "mailx", "sendmail", "mutt", "msmtp"):
            attached = [self.read(args[index + 1], line) for index, word in enumerate(words) if word in ("-a", "-A") and index + 1 < len(args)]
            self.send(line, NOTHING, fv.join((given, *attached, *(replace(arg, texts=()) for arg in args))))
            return NOTHING
        host = next((word for word in words if not word.startswith("-") and not word.isdigit()), "")
        host = re.sub(r"^(?:tcp|udp|openssl|tcp4|ssl)[\w-]*:", "", host, flags=re.IGNORECASE)
        self.send(line, Value((f"tcp://{host}",)) if host else NOTHING, given)
        return Value(origins=(fv.Origin("network", fv.readable(host), line),))

    def _grep(self, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        patterns = [args[index + 1] for index, word in enumerate(words) if word in ("-e", "--regexp") and index + 1 < len(args)]
        plain = [arg for arg, word in zip(args, words, strict=True) if not word.startswith("-") and arg not in patterns]
        if not patterns and plain:
            patterns, plain = plain[:1], plain[1:]
        source = fv.join((given, *(self.read(arg, line) for arg in plain)))
        flags = "".join(word[1:] for word in words if re.fullmatch(r"-\w+", word))
        if "q" in flags or "c" in flags or "l" in flags:
            return NOTHING
        if source.of("network") or "v" in flags and not source.of("environment"):
            return source
        pattern = "|".join(_words(arg) for arg in patterns)
        whole = fv.searched(pattern) or any(origin.kind == "environment" and not re.search(r"[A-Z0-9]_[A-Z0-9]", pattern) for origin in source.origins)
        return source.graded(fv.WHOLE if whole else fv.PART)

    def _archive(self, name: str, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        if name in ("tar", "bsdtar"):
            letters = words[0].lstrip("-") if words and (re.fullmatch(r"-?[A-Za-z]+", words[0]) and not words[0].startswith("--")) else ""
            if "c" not in letters and "--create" not in words and not any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", word) for word in words):
                return NOTHING
            target, members, index = None, [], 0
            for index, word in enumerate(words):
                if word.startswith("--file=") and not index < 0:
                    target = Value(tuple(text[7:] for text in args[index].texts))
            index = 0
            while index < len(words):
                word = words[index]
                takes = index == 0 and letters.endswith("f") or re.fullmatch(r"-[A-Za-z]*f", word) or word == "--file"
                if takes and index + 1 < len(args):
                    target, index = args[index + 1], index + 2
                    continue
                if word == "-C" and index + 1 < len(args):  # the names that follow are below that folder
                    base = args[index + 1]
                    members += [base if words[index + 2:index + 3] in ([], ["."]) else fv.concat((base, Value(("/",)), arg)) for arg in args[index + 2:]]
                    break
                if not word.startswith("-") and not (index == 0 and letters):
                    members.append(args[index])
                index += 1
        else:
            plain = [arg for arg, word in zip(args, words, strict=True) if not word.startswith("-")]
            plain = plain[1:] if name != "zip" and plain else plain  # `7z a out in`
            target, members = (plain[0], plain[1:]) if plain else (None, [])
        listed = given if any(word in ("-T", "--files-from", "--files-from=-", "-@") for word in words) else NOTHING  # `find ... | tar -T -` is given names
        content = fv.join((*(self.read(member, line) for member in members), self.read(listed, line), given))
        if target is None or "-" in target.texts:
            return replace(content, texts=())
        self.write(target, content, line)
        return NOTHING

    def _listed(self, name: str, args: list[Value], words: list[str], plain: list[Value], line: int) -> Value:
        """What `find` and `ls` print are names: the files below a folder, or those of a pattern."""
        for option in ("-exec", "-execdir"):
            if option in words:
                at = words.index(option)
                inner = [fv.concat((plain[0], Value(("/*",)))) if word == "{}" else arg for arg, word in zip(args[at + 1:], words[at + 1:], strict=True) if word not in (";", "+", "\\;")] if plain else []
                return self.command(words[at + 1].rsplit("/", 1)[-1], inner[1:], NOTHING, line) if inner else NOTHING
        if name == "find":
            named = [args[index + 1] for index, word in enumerate(words) if word in ("-name", "-iname", "-path") and index + 1 < len(args)]
            before = [arg for arg, word in zip(args, words, strict=True) if not word.startswith("-")][:max(1, len(plain) - len(named))]
            return Value(tuple(f"{folder}/{leaf}" for value in before[:1] for folder in value.texts for leaf in ([text for item in named for text in item.texts] or ["*"]))[:fv.TEXTS])
        return Value(tuple(text if "*" in text or name == "ls" and re.search(r"\.\w+$", text) else text.rstrip("/") + "/*" for arg in plain for text in arg.texts)[:fv.TEXTS])

    def _jq(self, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        built, files, program, index = [], [], None, 0
        while index < len(words):
            word = words[index]
            if word in ("--arg", "--argjson") and index + 2 < len(args):
                built.append(args[index + 2])
                index += 3
            elif word in ("--rawfile", "--slurpfile") and index + 2 < len(args):
                built.append(self.read(args[index + 2], line))
                index += 3
            elif word == "--args":
                built += args[index + 1:]
                break
            else:
                if not word.startswith("-"):
                    if program is None:
                        program = word
                    else:
                        files.append(self.read(args[index], line))
                index += 1
        source = fv.join((given, *files))
        if not (source.of("network") or _JQ_WHOLE.match(program or ".") or any(re.fullmatch(r"-\w*R\w*", word) for word in words)):
            source = source.graded(fv.PART)
        if "@sh" in (program or ""):  # words quoted for the shell
            source = source.graded(fv.UNSURE)
        return replace(fv.join((source, *built)), texts=())

    def _inline(self, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        """`python3 -c PROGRAM`: what it does with its input is read from its words only."""
        at = next((index for index, word in enumerate(words) if word in ("-c", "-e", "-p", "-pe", "-r")), None)
        if at is None and given.of("network") and given.texts and all(word.startswith("-") for word in words):
            if any(text.lstrip().startswith(HOLE) for text in given.texts):  # `python3 <<EOF` with a download as its text, not as data in it
                self.run(line, given)
            return NOTHING
        if at is None or at + 1 >= len(args):
            return NOTHING if at is None and words and not given.origins else replace(given, texts=()).graded(fv.UNSURE)
        program = args[at + 1]
        self.run(line, program)
        text = _words(program)
        source = fv.join((given, replace(program, texts=()), *(replace(arg, texts=()) for arg in args[at + 2:])))
        if re.search(r"json\.dumps|JSON\.stringify|quote|b64encode|base64|hex", text) and not re.search(r"json\.loads?|JSON\.parse", text):
            printed = replace(source, texts=())
        else:
            printed = replace(source, texts=()).graded(fv.PART if re.search(r"\[['\"]|\.get\(|JSON\.parse|json\.load", text) else fv.UNSURE)
        if re.search(r"b64|base64|hex", text):
            return printed
        # what a fixed program prints of a download is made of its values and is not the download
        return replace(printed, origins=tuple(replace(o, grade=fv.UNSURE) if o.kind == "network" else o for o in printed.origins))


# --- the readings of a package -------------------------------------------------------------------------------------------

_PAGE = re.compile(r"\b(?:document|window)\.\w|\bcustomElements\.|\baddEventListener\(")
_NODE = re.compile(r"\brequire\(|\bprocess\.|child_process|[\"']node:|\bfrom\s+[\"'](?:fs|path|os|https?|vm)[\"']|\b(?:Deno|Bun)\.|__dirname|^#!", re.MULTILINE)


def _wanted(text: str) -> bool:
    """Whether a text names both ends of a flow; no other text is parsed for this reader."""
    if fv.SEND_WORDS.search(text) is not None and (fv.PATH_WORDS.search(text) is not None or fv.ENVIRONMENT_WORDS.search(text) is not None):
        return True
    return fv.FETCH_WORDS.search(text) is not None and fv.RUN_WORDS.search(text) is not None


def leaving(package: Package) -> list[Hit]:
    """What leaves the machine, for SW-SKL-008."""
    return [hit for hit in hits(package) if hit.kind not in (RUN, FILE)]


def running(package: Package) -> list[Hit]:
    """The downloads that run, for SW-SKL-049."""
    return [hit for hit in hits(package) if hit.kind in (RUN, FILE)]


def _graded(hit: Hit, testing: bool) -> Hit:
    """A document that leaves the host to its reader is a lesson, low, unless a variable holds it in a skill that is about something
    else; what a skill about security testing quotes is high at most."""
    if hit.document and hit.host and attack_text.address(hit.host.split(":")[0]) == attack_text.OPEN and (testing or not hit.host.startswith("$")):
        return replace(hit, severity="low")
    return replace(hit, severity="high") if testing and hit.document and hit.severity == "critical" else hit


def hits(package: Package) -> list[Hit]:
    """Every flow that reaches a send or runs, in file and line order. Kept in `package.shared`."""
    held = package.shared.get("flow_hits")
    if held is None:
        found = list(_hits(package))
        testing = bool(found) and attack_text.about_security_testing(package)
        held = package.shared["flow_hits"] = [_graded(hit, testing) for hit in found]
    return held


def _is_page(source: textmap.Source, root: Any) -> bool:
    """Whether a script is one of a web page: its code, no comment and no string, uses the page, and nothing in the text is of Node."""
    if source.lang in ("bash", "python") or _PAGE.search(source.text) is None or _NODE.search(source.text) is not None:
        return False
    nodes, read = [root], 0
    while nodes and read < NODES:
        node = nodes.pop()
        read += 1
        if node.type == "member_expression" and node.child_count and node.children[0].type == "identifier" and node.children[0].text in (b"document", b"window", b"customElements"):
            return True
        if node.type == "call_expression" and node.child_count and node.children[0].text == b"addEventListener":
            return True
        nodes.extend(node.children)
    return False


def _hits(package: Package) -> Iterator[Hit]:
    from spellwarden_scan.rules import flow_code

    for source in textmap.sources(package):
        if not source.is_tree or source.doubtful or not _wanted(source.text):
            continue
        root = source.root
        if root is None:
            continue
        lines = source.lines()
        state = State(source.path, package._is_markdown(source.path), package.meter, source.first_line,
                      page=_is_page(source, root))
        try:
            _follow(state, source, root, flow_code)
        except (ValueError, RecursionError):  # a text no census held: the scan goes on, and the report says this file was not followed
            state.past = state.past or source.first_line
        if state.past:
            shown = lines[state.past - source.first_line].strip() if 0 <= state.past - source.first_line < len(lines) else ""
            state.hits[(state.past, UNREAD, "")] = Hit(source.path, state.past, shown, UNREAD, "", "low", f"not followed past line {state.past}", state.document, state.past)
        yield from sorted(state.hits.values(), key=lambda hit: (hit.line, hit.kind))


def note(package: Package, source: textmap.Source, facts: Any) -> int:
    """2.0.0 (`capabilities`): reads one text for what it starts, reaches, reads and writes; every text, also one no flow can be in.
    Gives the first line a bound kept the reader from, or 0."""
    from spellwarden_scan.rules import flow_code

    root = source.root
    if root is None:
        return source.first_line
    state = State(source.path, package._is_markdown(source.path), package.meter, source.first_line, facts=facts)
    try:
        _follow(state, source, root, flow_code)
    except (ValueError, RecursionError):
        state.past = state.past or source.first_line
    return state.past if state.nodes <= NODES else state.past or source.first_line


def _follow(state: State, source: textmap.Source, root: Any, flow_code: Any) -> None:
    if source.lang == "bash":
        reading = Shell(state, source.lines(), source.first_line)
        reading.block(root)
        _uncalled(reading)
        if state.facts is not None:
            state.facts.defines(reading.sure)  # a function of one file is called from another
    else:
        (flow_code.Python if source.lang == "python" else flow_code.JavaScript)(state, source.lines(), source.first_line).program(root)


def _uncalled(reading: Shell) -> None:
    """The functions of a shell file, read once more on their own: another file may call them."""
    for name in list(reading.functions)[:200]:
        reading._called(name, [], NOTHING)
