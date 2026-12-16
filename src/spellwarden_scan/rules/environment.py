"""SW-SKL-039 and the environment sends of SW-SKL-008 (engine 1.34.0, SR spec 5, text reading model spec 3 and 4). Reads every
`textmap.Source` of a package: a tree with an adapter for Python, JavaScript (and TypeScript, TSX) and shell, the floor for text
with no tree (PowerShell, batch, Ruby) and for a unit the parser could not read. `occurrences(package)` is the one answer, kept in
`package.shared`: SW-SKL-039 reports the print and write occurrences and the unproven ones, SW-SKL-008 the sends.

Reasons (spec 4, 3.4): `E1` a whole environment form linked to a print or write; `U` a form that cannot be proven dropped or
linked, in a source with no send; `Us` the same where the source also sends. The severities are SW-SKL-039's (`REASON_SEVERITY`
there): since 1.34.0 U and Us are low and E1 is withdrawn into them (D92), so this module still tells E1 apart. Pure; every walk is iterative and
ticks the scan's meter through `textread.descendants`."""
from __future__ import annotations

import contextlib
import contextvars
import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.rules import patterns as P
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
    "named_variable", "keys_only", "child_env", "template_substitute", "runner_env", "literal_filter", "literal_key_guard", "to_null",
    "quiet_stage")}


def drop(shape: str | None) -> str | None:
    """`shape`, the name of a drop, when its predicate in `DROPS` holds; None otherwise (and for no shape)."""
    return shape if shape is not None and DROPS[shape]() else None

HOLE = "$__interpolated"  # an interpolation of a string handed to a process, read as one unresolved shell word (spec 3.2)
ELEMENT = "$__element"  # an element of a Node spawn's arguments array that is no literal, or a spread (X12): a word of unknown count and text
NESTED_DEPTH = 1  # a literal command handed to a process is read one level deep (spec 3.2), no deeper
PROC_ENVIRON = re.compile(r"^/proc/(?:self|thread-self|[0-9]+|\$\$|\$PPID|\$\{?\w+\}?)/environ$")
CHILD_CALLS = frozenset(("run", "call", "check_call", "check_output", "Popen", "execve", "execvpe", "execle", "execlpe", "spawnve",
                         "spawnvpe", "spawnle", "spawnlpe", "exec", "execSync", "execFile", "execFileSync", "spawn",
                         "spawnSync", "fork", "execa"))
SHELL_CALLS = frozenset(("system", "popen", "run", "call", "check_call", "check_output", "Popen", "exec", "execSync", "spawn",
                         "spawnSync", "execFile", "execFileSync", "getoutput", "getstatusoutput"))
NAMED_READS = frozenset(("get", "setdefault", "pop", "__getitem__", "__contains__"))
# the environment's methods that change it and give nothing back (X13): called, they read no value, so they are no form
MUTATING_METHODS = frozenset(("update", "clear", "__setitem__", "__delitem__"))
# the modules whose `from M import *` is read as subprocess's or os's own names; any other module may bind a bare name (X8)
WILDCARD_PROCESS_MODULES = frozenset(("subprocess", "os"))
# the modules whose plain import the reader needs by name to resolve what a call stands for (`subprocess.run`, `copy.copy`)
MODULE_HEADS = frozenset(("subprocess", "os", "posix", "nt", "commands", "asyncio", "copy"))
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
JS_BOUND_VALUES = 16  # the values of one name that a pipe's destination follows; past it the destination is unsure (B4)
JS_PROCESS_MODULES = frozenset(("child_process", "shelljs", "execa"))
JS_COPIES = frozenset(("Object.assign", "Object.entries", "Object.values", "Object.keys", "Object.fromEntries", "structuredClone",
                       "Array.from", "String"))
PY_WRITE = frozenset(("json.dump", "yaml.dump", "yaml.safe_dump", "pickle.dump", "toml.dump", "tomli_w.dump"))
WRITE_METHODS = frozenset(("write", "writelines", "write_text", "write_bytes", "writerow", "writerows"))
SEND_HEADS = frozenset(("session", "client", "s", "http", "conn", "connection"))
SEND_METHODS = frozenset(("post", "put", "patch"))
JS_ENV = frozenset(("process.env", "Bun.env"))
JS_PRINT = frozenset(("process.stdout.write", "process.stderr.write"))
JS_TERMINAL = frozenset(("process.stdout", "process.stderr"))  # what a stream is piped to to be printed (X4)
JS_NET_MODULES = frozenset(("net", "tls", "http", "https", "http2"))  # the modules whose connect and request calls open a connection (N4)
JS_NET_CALLS = frozenset(("connect", "createConnection", "request"))
JS_PIPELINES = frozenset(("pipeline", "stream.pipeline", "stream.promises.pipeline", "streamPromises.pipeline", "promises.pipeline"))
JS_EVENT_METHODS = frozenset(("on", "once", "addListener", "prependListener"))  # the calls that give a stream's data to a handler
PY_STREAM_CONSTANTS = {"subprocess.PIPE": "PIPE", "subprocess.DEVNULL": "DEVNULL", "subprocess.STDOUT": "STDOUT"}  # X9
JS_WRITE = frozenset(("Bun.write", "Deno.writeTextFile", "Deno.writeFile"))
JS_SEND_FUNCS = frozenset(("axios.post", "axios.put", "axios.patch", "navigator.sendBeacon", "axios"))
# spec 5.3: Node's HTTP clients, by the module a name stands for, and a closed list of libraries by their package name (a list a
# reviewed pull request changes, as the accepted hosts are). A library counts only where the file imports or requires it.
JS_HTTP_SENDS = frozenset(("http.request", "https.request", "http2.request", "http.get", "https.get"))
JS_HTTP_LIBRARIES = frozenset((
    "got", "got.post", "got.put", "got.patch", "ky", "ky.post", "ky.put", "ky.patch", "superagent.post", "superagent.put",
    "request.post", "request.put", "needle.post", "needle.put", "undici.request", "undici.fetch"))
# spec 5.3: the methods whose callback takes the elements of the receiver (and `Array.from(X, fn)`)
JS_CALLBACK_METHODS = frozenset(("forEach", "map", "flatMap", "filter", "reduce", "reduceRight", "some", "every", "find", "findLast"))
# 1.35.0 release census: the methods whose inline callback, a test of the key alone (`_key_test`), holds what it is given (a truth
# value comes out); any other callback, and any callback of a file that writes a prototype, gives it on (fail closed)
JS_TEST_METHODS = frozenset(("filter", "some", "every", "find", "findLast"))
# 1.35.0 release census: whether the package lets callbacks be narrowed at all (`_narrowable`), set by `occurrences` for its own
# readings; any other reading narrows nothing (fail closed)
_NARROWING: contextvars.ContextVar[bool] = contextvars.ContextVar("narrowing", default=False)
# what in any JavaScript or TypeScript text of the package may change what a test or a callback method does (a prototype, a
# property definition, a proxy, a reflection), or hide a name from the reader (an escape in a name, a string that spells `proto`)
_UNNARROWABLE = re.compile(r"prototype|__proto__|getprototypeof|setprototypeof|defineproperty|definegetter|reflect\.|proxy",
                           re.IGNORECASE)
_JS_ESCAPE = re.compile(r"\\[ux]", re.IGNORECASE)  # anywhere: a name the reader would read otherwise than the runtime
_JS_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_JS_DYNAMIC = re.compile(r"\b(?:arguments|eval|Function|with)\b")
_JS_EQUALS = frozenset(("===", "!==", "==", "!="))
JS_FUNCTION_NODES = ("arrow_function", "function_expression", "function")
SHELL_PRINT = frozenset(("echo", "printf", "cat", "less", "more", "head", "tail", "logger", "print"))
SHELL_COMMAND_RUNNERS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "mksh"))
# the names `_form_of` can read a whole form from (a command whose name the reader cannot resolve is tried under each word)
_FORM_NAMES = frozenset(("printenv", "env", "export", "declare", "typeset", "set", "compgen"))
FILTERS = frozenset(("grep", "rg", "findstr", "Select-String"))
# the stages that pass the lines of a pipeline on whole (X6): a literal filter behind them still narrows the output; behind any
# other stage (`base64`, `tr`, `sed`, `cut`) it does not
LINE_KEEPERS = frozenset(("grep", "head", "tail", "sort", "uniq", "cat"))
FILTER_OPTIONS = frozenset(("-i", "-F", "-w", "-n", "-h", "--color", "-SimpleMatch", "-CaseSensitive", "-Pattern", "/i"))
LITERAL_PATTERN = re.compile(r"^\^?[A-Za-z0-9_]{3,}$")
# `quiet_stage`: a last stage that prints none of the lines it is given, only a status or a count (`grep -q`, `grep -c`, `rg -l`,
# `wc -l`). Per program: the short letters that silence it, those that take a value (the rest of the cluster or the next word),
# the other short letters it has, the long options that silence it, those that take the next word as a value, and its other long
# options. A letter or a long option outside these lists is no proof (it may take the next word, `-q` included).
QUIET_STAGES = {
    "grep": ("qclL", "efmABCdD", "iyFEGPwxvsnhHobaIrRzZUuTV",
             {"--quiet", "--silent", "--count", "--files-with-matches", "--files-without-match"},
             {"--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context", "--directories", "--devices",
              "--label", "--include", "--exclude", "--exclude-from", "--exclude-dir", "--binary-files", "--group-separator"},
             {"--ignore-case", "--no-ignore-case", "--fixed-strings", "--extended-regexp", "--basic-regexp", "--perl-regexp",
              "--word-regexp", "--line-regexp", "--invert-match", "--no-messages", "--line-number", "--no-filename",
              "--with-filename", "--only-matching", "--null-data", "--null", "--text", "--recursive",
              "--dereference-recursive", "--byte-offset", "--initial-tab", "--no-group-separator"}),
    "rg": ("qcl", "efmABCgtTMjrE", "iSsFwxvnNHIoaLuUzPz0",
           {"--quiet", "--count", "--count-matches", "--files-with-matches", "--files-without-match"},
           {"--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context", "--glob", "--type",
            "--type-not", "--max-columns", "--threads", "--replace", "--encoding", "--iglob"},
           {"--ignore-case", "--case-sensitive", "--smart-case", "--fixed-strings", "--word-regexp", "--line-regexp",
            "--invert-match", "--line-number", "--no-line-number", "--no-filename", "--with-filename", "--only-matching",
            "--text", "--follow", "--unrestricted", "--hidden", "--no-ignore", "--null", "--pcre2", "--multiline"}),
    "wc": ("lcwmL", "", "", {"--lines", "--bytes", "--chars", "--words", "--max-line-length"}, set(), set()),
}


# `quiet_stage`: the options a line keeper between the form and the quiet stage may have, a closed list (an allowlist, so an
# abbreviated long option such as `--out=F`, `-o`, `--compress-program` or a second operand is no proof). Per program: its short
# letters with no value, its short letters that take a value, its long options with no value, its long options with a value.
KEEPER_OPTIONS = {
    "sort": ("bdfghinMRrsuVz", "kt", {"--ignore-leading-blanks", "--dictionary-order", "--ignore-case", "--general-numeric-sort",
                                       "--human-numeric-sort", "--ignore-nonprinting", "--month-sort", "--numeric-sort",
                                       "--random-sort", "--reverse", "--version-sort", "--stable", "--unique",
                                       "--zero-terminated"}, {"--key", "--field-separator"}),
    "uniq": ("cdDiuz", "fsw", {"--count", "--repeated", "--ignore-case", "--unique", "--zero-terminated"},
             {"--skip-fields", "--skip-chars", "--check-chars"}),
    "cat": ("AbeEnstTuv", "", {"--show-all", "--number-nonblank", "--show-ends", "--number", "--squeeze-blank", "--show-tabs",
                               "--show-nonprinting"}, set()),
    "head": ("qvz", "nc", {"--quiet", "--silent", "--verbose", "--zero-terminated"}, {"--lines", "--bytes"}),
    "tail": ("qvz", "nc", {"--quiet", "--silent", "--verbose", "--zero-terminated"}, {"--lines", "--bytes"}),
}


def _passes_lines(name: str, words: list[str]) -> bool:
    """`quiet_stage`: whether a line keeper's words are all on its closed list, with no operand but `-` (stdin): then it only
    passes the lines on. `--`, an option off the list or a file operand is no proof."""
    if name not in KEEPER_OPTIONS:
        return False
    plain, valued, plain_long, valued_long = KEEPER_OPTIONS[name]
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "-":
            continue
        if word.startswith("--"):
            option = word.split("=", 1)[0]
            if option in valued_long:
                index += 0 if "=" in word else 1
            elif option not in plain_long or "=" in word:
                return False
        elif word.startswith("-") and len(word) > 1:
            if name in ("head", "tail") and word[1:].isdigit():
                continue  # `head -5`
            for position, letter in enumerate(word[1:], 1):
                if letter in valued:
                    index += 0 if position < len(word) - 1 else 1
                    break
                if letter not in plain:
                    return False
        else:
            return False  # a file operand (or `uniq IN OUT`'s OUT)
    return True


def _silent_words(name: str, words: list[str]) -> bool:
    """`quiet_stage`: whether these words of `name` (a key of QUIET_STAGES) prove that it prints none of the lines it reads. `wc`
    prints counts whatever its options are, so for it the options need only be its own; `grep` and `rg` need a silencing option
    that no earlier option takes as its value."""
    quiet_letters, valued_letters, other_letters, quiet_long, valued_long, other_long = QUIET_STAGES[name]
    quiet = name == "wc"
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            break
        if word.startswith("--"):
            option = word.split("=", 1)[0]
            if option in quiet_long:
                quiet = True
            elif option in valued_long:
                index += 0 if "=" in word else 1
            elif option not in other_long:
                return False
        elif word.startswith("-") and len(word) > 1:
            for position, letter in enumerate(word[1:], 1):
                if letter in quiet_letters:
                    quiet = True
                elif letter in valued_letters:
                    index += 0 if position < len(word) - 1 else 1
                    break
                elif letter not in other_letters:
                    return False
    return quiet
# a redirect's target as the shell opens it: the names of a standard stream (opened at the time of the redirect, so they are the
# stream as it stands then), and an opening on the network (a descriptor opened that way, `exec 3<>/dev/tcp/HOST/PORT`)
_STREAM_NAMES = {"/dev/stdin": 0, "/dev/stdout": 1, "/dev/stderr": 2}
_FD_PATH = re.compile(r"^/(?:dev|proc/self)/fd/(\d+)$")
_NET_FD = re.compile(r"(?<![\w$])(\d+)[ \t]*(?:<>|>>|>|<)[ \t]*[\"']?/dev/(?:tcp|udp)/")
_REDIRECT_HOLDERS = frozenset(("redirected_statement", "command", "function_definition", "heredoc_redirect"))
# a descriptor that is a copy of another one (`exec 4>&3`, `4<&3`, `4>&3-`, `4>/dev/fd/3`, `4>/proc/self/fd/3`): it is on the network when
# the one it copies is, whatever the order of the lines (N6)
_FD_COPY = re.compile(r"(?<![\w$])(\d+)[ \t]*(?:[<>]&[ \t]*(\d+)-?|(?:<>|>>|>|<)[ \t]*[\"']?/(?:dev|proc/self)/fd/(\d+))(?![\w$/])")
_NET_NAMED_FD = re.compile(r"\{\w+\}[ \t]*(?:<>|>>|>|<)[ \t]*[\"']?/dev/(?:tcp|udp)/")


@dataclass(frozen=True)
class Streams:
    """Where the two output streams of a literal command handed to a process go (spec 3.2, section 25). `stdout` is `captured` (the
    call returns it: a source of the outer tree, never a print), `discarded` (no sink at all) or `inherited` (the terminal);
    `stderr` is `print` (inherited), `captured` or `discarded`. An option that is not a literal is read as inherited, so the
    default is what a call with no knowledge of its options does: it prints."""
    stdout: str = "inherited"
    stderr: str = "print"


INHERITED = Streams()


@dataclass
class CallForm(Form):
    """A call that returns the output of the literal command it runs, which is a whole environment form (spec 3.2, section 25): the
    value of the call (a returned string, the `.stdout` and `.stderr` of its result, the parameters of a Node callback, the streams
    of a spawned process) is the whole form, and whatever the outer tree does with it links as it would for the environment itself.
    A use of a name bound to it is never a named read (`child.stdout`, `out.toString()` read the value, not one variable): where it
    cannot be followed it is reported toward U, never dropped (X3, X4)."""


@dataclass
class RequestSink(Sink):
    """A call of one of Node's HTTP clients or a listed library (spec 5.3): its `env` option is the environment given to nothing."""


class DoubtfulSink(Sink):
    """A print or a write of a command whose name the reader cannot resolve (an unknown wrapper option, an expansion in the name
    position, X2): the command may print nothing at all, so a form linked only to it is never high (U), and never dropped."""


STAGE_WALK_MAX = 64  # the pipeline stages one walk back from a shell fed on its standard input passes (spec 9)


# --- the send test of a command, with its text read once (spec 6) ----------------------------------------------------------------

def _gates(matcher: Any) -> list[re.Pattern] | None:
    """For each way `matcher` can match, a pattern its first mandatory part must satisfy, made context-free (the `\\b` of a word
    boundary dropped, which only widens it) and wrapped in a lookahead so that overlapping starts are all found. None when a
    matcher is of a kind or a shape this does not know: the caller then asks `sends.is_send` of every command, as before."""
    if isinstance(matcher, P.AnyOf):
        found: list[re.Pattern] = []
        for inner in matcher.matchers:
            part = _gates(inner)
            if part is None:
                return None
            found.extend(part)
        return found
    if isinstance(matcher, re.Pattern):
        first = matcher
    elif isinstance(matcher, P.Then):
        first = matcher.parts[0]
    elif isinstance(matcher, P.Within):
        first = matcher.opener
    elif isinstance(matcher, P.Piped):
        first = matcher.source
    else:
        return None
    source = first.pattern
    if not isinstance(source, str) or re.search(r"\\\\|\\[ABZzGg]|\(\?[<=!#P]|\^|\$|\[", source):
        return None
    return [re.compile("(?=(?:" + source.replace("\\b", "") + "))", first.flags)]


def _send_gates() -> list[re.Pattern] | None:
    found: list[re.Pattern] = []
    for matcher in (sends._SEND, sends._MORE_SEND):
        part = _gates(matcher)
        if part is None:
            return None
        found.extend(part)
    return found


_SEND_GATES = _send_gates()


# --- shared helpers ------------------------------------------------------------------------------------------------------------

_HEADER_STOP = frozenset(("block", "statement_block", "do_group", "compound_statement", "then", "else_clause", "elif_clause",
                          "switch_body", "class_body"))


def header_text(unit: Any) -> str:
    """A unit's source text as written, a compound statement cut at its first nested list (spec 3.2: its header)."""
    for child in unit.children:
        if child.type in _HEADER_STOP and child.start_byte > unit.start_byte:
            return textread.text(unit)[:child.start_byte - unit.start_byte].strip()
    return textread.text(unit)


def _field(node: Any, name: str) -> Any | None:
    return node.child_by_field_name(name)


class Aids:
    """Spec 6: the climbing aids of one tree, built once for it: the parent index (at the first need) and the memo `unit_of`
    records the units it finds in. A `Source` and every adapter read from it share one."""

    def __init__(self, root: Any, meter: Any = None, path: str | None = None) -> None:
        self.root, self.meter, self.path = root, meter, path
        self.memo: dict = {}
        self._index: dict[int, Any] | None = None

    @property
    def index(self) -> dict[int, Any]:
        if self._index is None:
            self._index = textread.parent_index(self.root, self.meter, self.path)
        return self._index


def aids_of(source: textmap.Source, meter: Any = None) -> Aids:
    """The aids of `source`'s tree, made at the first ask and kept on the source."""
    found = getattr(source, "_aids", None)
    if found is None:
        found = Aids(source.root, meter if meter is not None else source.meter, source.path)
        source._aids = found  # type: ignore[attr-defined]
    return found


class _Metered:
    """What the three adapters share: the scan's meter. Linking a form to a sink visits each pair of a unit, so every pair, binding
    and use ticks it (spec 3.6): a unit that holds many forms and many sinks meets the deadline instead of running past it."""

    _meter: Any = None
    _where: str | None = None
    _aids: Aids | None = None
    nodes: list[Any]
    lang: str
    root: Any

    def _aid(self) -> Aids:
        if self._aids is None:
            self._aids = Aids(self.root, self._meter, self._where)
        return self._aids

    def _up(self, node: Any) -> Any:
        """The parent of `node`, from the tree's parent index (spec 6)."""
        return textread.up(node, self._aid().index)

    def _ancestors(self, node: Any) -> Iterator[Any]:
        return textread.ancestors(node, self._aid().index)

    def _within(self, node: Any, outer: Any) -> bool:
        return textread.within(node, outer, self._aid().index)

    def unit(self, node: Any) -> Any:
        aids = self._aid()
        return textread.unit_of(self.lang, node, aids.memo, aids.index)

    _unit = unit

    def _in(self, node: Any, types: frozenset[str] | tuple[str, ...]) -> bool:
        """Whether a parent of `node` has one of `types`. Asked of every node of a tree, so the answer is kept for each node the
        climb passes: a node's answer is its parent's type or the parent's answer (spec 6)."""
        memo = self._aid().memo
        path: list[Any] = []
        answer = False
        current = node
        while True:
            held = memo.get(("in", types, current.id))
            if held is not None:
                answer = held
                break
            parent = self._up(current)
            if parent is None:
                break
            path.append(current)
            if parent.type in types:
                answer = True
                break
            current = parent
        for passed in path:
            memo[("in", types, passed.id)] = answer
        return answer

    def _tick(self) -> None:
        """Reads the clock: one visit of a node can walk its whole ancestry or its whole list of children, so a step that is
        not read at each visit can run for seconds on a tree nested thousands deep."""
        if self._meter is not None:
            self._meter.check(self._where)

    def _walk(self, node: Any, stop: frozenset[str] = frozenset()) -> Iterator[Any]:
        """`textread.descendants` that weighs each node on the scan's meter (spec 3.6)."""
        return textread.descendants(node, stop=stop, meter=self._meter, path=self._where)

    _send_starts: list[int] | None = None

    def _is_send(self, node: Any) -> bool:
        """`sends.is_send` of the command's text. A command's text holds the text of every command nested in it, so asking each
        of N nested commands scans N times the text (spec 6): the places where a send can start are found once for the tree
        (`_SEND_GATES`: every send needs one of them), and a command with none inside it is no send without a scan."""
        if _SEND_GATES is not None:
            if self._send_starts is None:
                raw = textread.text(self.root)
                self._send_starts = sorted({m.start() for gate in _SEND_GATES for m in gate.finditer(raw)}) if raw.isascii() else []
                self._send_exact = not raw.isascii()
            if not self._send_exact:
                at = bisect_left(self._send_starts, node.start_byte - self.root.start_byte)
                if at == len(self._send_starts) or self._send_starts[at] >= node.end_byte - self.root.start_byte:
                    return False
        return sends.is_send(textread.text(node))

    _send_exact = True

    def _fold(self, node: Any, cache: dict[int, frozenset[str]], own: Any) -> frozenset[str]:
        """The union of `own(n)` over `node` and every node under it, found bottom-up and kept for each node in `cache`: nested
        forms that each ask for their own subtree share the work, so the sum is linear in the nodes and not in their sizes
        (spec 6). Each new node weighs one on the meter, as a walk of it does."""
        found = cache.get(node.id)
        if found is not None:
            return found
        stack = [(node, False)]
        while stack:
            current, done = stack.pop()
            if current.id in cache:
                continue
            kids = current.children
            if not done:
                if self._meter is not None:
                    self._meter.tick(1, self._where)
                stack.append((current, True))
                stack.extend((kid, False) for kid in reversed(kids) if kid.id not in cache)
                continue
            parts = [part for part in [own(current), *(cache[kid.id] for kid in kids)] if part]
            cache[current.id] = parts[0] if len(parts) == 1 else frozenset().union(*parts)
        return cache[node.id]

    def _each(self) -> Iterator[Any]:
        """The nodes of the tree, each visit reading the clock."""
        for node in self.nodes:
            self._tick()
            yield node


# --- Python --------------------------------------------------------------------------------------------------------------------

class PythonAdapter(_Metered, textlink.Adapter):
    """The Python tree. `aliases` maps a name to the dotted name it stands for (`import os as o`, `from os import environ as E`)."""

    lang = "python"

    def __init__(self, root: Any, meter: Any, path: str, aids: Aids | None = None) -> None:
        super().__init__(root)
        self._meter, self._where, self._aids = meter, path, aids
        self.nodes = list(textread.descendants(root, meter=meter, path=path))
        self.aliases: dict[str, str] = {}
        self.functions: dict[str, Any] = {}
        self.nested: list[tuple[Any, str]] = []
        self.streams: dict[tuple[int, int], Streams] = {}  # where the streams of each literal command go (spec 3.2)
        self.imports: dict[str, str] = {}  # every name an import statement binds, to the full dotted name it stands for (S9, S20)
        self.defined: set[str] = set()  # the names the file defines itself: a function, a class, a parameter, a binding of any kind
        self.wildcard_calls: set[tuple[int, int]] = set()  # the forms handed to a builtin that a foreign wildcard import may rebind (r0:F6)
        self.wildcards: set[str] = set()  # the modules of every `from M import *` (X8)
        self.value_names: set[str] = set()  # the names that hold the value of a captured call (`CallForm`): no use of them is a drop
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
                    if child.type == "dotted_name":  # `import run` binds `run`, `import a.b` binds `a` (X8)
                        head = textread.text(child).split(".", 1)[0].strip()
                        if head not in MODULE_HEADS:
                            self.defined.add(head)
                    elif child.type == "aliased_import":
                        name, alias = _field(child, "name"), _field(child, "alias")
                        if name is not None and alias is not None and textread.text(name) in ("os", "posix", "nt"):
                            self.aliases[textread.py_identifier(alias)] = textread.text(name)
            elif node.type == "import_from_statement":
                module = _field(node, "module_name")
                if module is not None and any(kid.type == "wildcard_import" for kid in textread.kids(node)):
                    self.wildcards.add(textread.text(module))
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
            elif node.type == "as_pattern_target":  # `with open(f) as run`, `except E as run` (X8)
                self.defined.update(textread.py_identifier(kid) for kid in self._targets(node))
            elif node.type == "global_statement":
                self.defined.update(textread.py_identifier(kid) for kid in textread.kids(node) if kid.type == "identifier")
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

    def _targets(self, target: Any) -> Iterator[Any]:
        """The names a binding target holds: the identifier itself, or those of a tuple or list; an attribute or subscript target
        binds no name."""
        pending = [target]
        while pending:
            current = pending.pop()
            if current.type == "identifier":
                yield current
            elif current.type in ("as_pattern_target", "tuple", "list", "pattern_list", "tuple_pattern", "list_pattern",
                                  "list_splat_pattern", "parenthesized_expression"):
                pending.extend(textread.kids(current))

    def callee(self, function: Any, strict: bool = True) -> str | None:
        """The full dotted name a call's function stands for after import resolution (`sp.run` is `subprocess.run`, `run` after
        `from subprocess import run` too), as written when the name is no import and no definition of the file (a builtin, `dict`).
        None for a function the file defines itself (a def, a class, a parameter, a binding of any kind), for a bare name a wildcard
        import of another module may bind (X8) and for anything that is not a chain of names; a name imported from another module resolves to that module's name, which is no process API.
        `strict=False` reads the imports only and asks for no proof about the bindings of the file: it is for a reading, which may only
        be added to (N1); a drop asks for the strict name."""
        head = function
        while head is not None and head.type == "attribute":
            head = _field(head, "object")
        if head is None or head.type != "identifier":
            return None
        name = textread.py_identifier(head)
        if strict and name in self.defined:
            return None
        if strict and head is function and name not in self.imports and not self.wildcards <= WILDCARD_PROCESS_MODULES:
            return None  # a bare name that `from M import *` may have bound is no API of subprocess or os (X8)
        return textread.py_dotted(function, self.imports)

    def _wildcard_builtin(self, function: Any) -> bool:
        """Whether `function` is a bare builtin name that the file does not define or import and that only a foreign wildcard import
        keeps `callee` from resolving (r0:F6): the call may be the builtin or a name the other module binds, so it is doubtful."""
        if function.type != "identifier":
            return False
        name = textread.py_identifier(function)
        return name in NAMES_BUILTINS and name not in self.defined and name not in self.imports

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
                if self._in(node, ("import_statement", "import_from_statement", "aliased_import", "dotted_name")):
                    continue
                parent = self._up(node)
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
                parent = self._up(node)
                if parent is not None and parent.type in ("concatenated_string", "binary_operator"):
                    continue
                value = textread.py_string(node)
                if value is not None and PROC_ENVIRON.match(value):
                    yield node, "a read of /proc/self/environ"

    def _forms(self) -> None:
        indexed: list[Any] = []
        for node, why in self._value_nodes():
            if self._mutation(node):
                continue
            kind, shape, value = self._classify(node)
            if kind == "names":
                self._names(value)
            if shape == "named_variable":
                indexed.append(value)
            self.forms.append(Form(value, kind, drop(shape), why, uncertain=(value.start_byte, value.end_byte) in self.wildcard_calls))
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

    def _mutation(self, node: Any) -> bool:
        """Whether the environment at `node` is only the object of a call that changes it and reads no value (X13): `update`,
        `clear`, `__setitem__`, `__delitem__`, and `popitem` whose result is unused. The method itself, named and not called
        (`print(os.environ.update)`), is not this: the repr of a bound method holds the mapping. A `pop` or a `setdefault` is a
        named read (`named_variable`)."""
        method = self._up(node)
        if method is None or method.type != "attribute" or _field(method, "object") != node:
            return False
        call = self._up(method)
        if call is None or call.type != "call" or _field(call, "function") != method:
            return False
        name = textread.text(_field(method, "attribute"))
        return name in MUTATING_METHODS or (name == "popitem" and self._up(call) is not None and self._up(call).type == "expression_statement")

    def _classify(self, node: Any) -> tuple[str, str | None, Any]:
        """`(kind, drop, value node)` of an environment value: the expression that is the form (a method call, a builtin call),
        and what it is by the node that holds it (spec 5.2's table)."""
        for parent in self._ancestors(node):
            if parent.type in ("expression_statement", "assignment", "block", "module"):
                break
            if parent.type == "keyword_argument" and _field(parent, "name") is not None \
                    and textread.text(_field(parent, "name")) == "env":
                call = self._up(self._up(parent)) if self._up(parent) is not None else None
                function = _field(call, "function") if call is not None and call.type == "call" else None
                if function is not None and self.process_api(function):
                    return "whole", "child_env", node
        parent = self._up(node)
        if parent is None:
            return "whole", None, node
        if parent.type == "attribute" and _field(parent, "object") == node:
            attribute = textread.text(_field(parent, "attribute"))
            call = self._up(parent) if self._up(parent) is not None and self._up(parent).type == "call" \
                and _field(self._up(parent), "function") == parent else None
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
        if parent.type == "argument_list" and self._up(parent) is not None and self._up(parent).type == "call":
            call = self._up(parent)
            function = _field(call, "function")
            name = self.callee(function) if function is not None else None
            if name in NAMES_BUILTINS:
                return "names", "keys_only", call
            if name is None and function is not None and self._wildcard_builtin(function):
                self.wildcard_calls.add((node.start_byte, node.end_byte))  # r0:F6: handed to a builtin a foreign wildcard may rebind, toward U
            if function is not None and function.type == "attribute" \
                    and textread.text(_field(function, "attribute")) in ("substitute", "safe_substitute"):
                return "whole", "template_substitute", node
        return "whole", None, node

    def _names(self, value: Any) -> None:
        """A names-only form that a `for` or a comprehension iterates: its target names are keys of the loop's body."""
        for parent in self._ancestors(value):
            if parent.type in ("for_statement", "for_in_clause"):
                target, right = _field(parent, "left"), _field(parent, "right")
                if target is not None and right is not None and self._within(value, right):
                    scope = parent if parent.type == "for_statement" else self._up(parent)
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
        return any(name in names and self._within(read, scope) for scope, names in self.loop_keys)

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
        if not name and function.type == "attribute":  # `open(path, "w").write(data)`: the method of what a call returns
            tail = textread.text(_field(function, "attribute"))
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
        # N1, a reading: the call is read when the strict name, the name after the imports whatever the file binds, or the plain
        # text says process API (the file may bind `subprocess` or `run` elsewhere, and the position is not asked)
        name = next((n for n in ((self.callee(function), self.callee(function, strict=False), self.dotted(function))
                                 if function is not None else ()) if n is not None and self._shell_call(n)), None)
        if name is None:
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

    @staticmethod
    def _shell_call(name: str) -> bool:
        """Whether a dotted name is a call that hands its first argument to a shell: `os.system`, `subprocess.run`, `commands.getoutput`."""
        return name.rsplit(".", 1)[-1] in SHELL_CALLS and name.split(".", 1)[0] in ("os", "subprocess", "commands")

    def _streams(self, name: str, arguments: Any) -> Streams:
        """Where the streams of a call go (spec 3.2, section 25). Stdout is the call's result for `check_output`, `getoutput`,
        `getstatusoutput` and `os.popen`, and for `run` or `Popen` with `capture_output=True` or `stdout=PIPE`; `stdout=DEVNULL`
        is no sink. Stderr is a print unless `stderr` is PIPE or DEVNULL, is STDOUT while stdout does not reach the terminal, or
        the call captures it (`capture_output=True`, `getoutput`). An option that is not a literal (`**options`, a name) is read as not
        captured: it is absent here. `stdout=` and `stderr=` count only as subprocess's own constants (X9)."""
        tail = name.rsplit(".", 1)[-1]
        kids = textread.kids(arguments)
        options = {textread.text(_field(kid, "name")): _field(kid, "value") for kid in kids if kid.type == "keyword_argument"}

        def word(key: str) -> str | None:
            """`PIPE`, `DEVNULL` or `STDOUT` for a value that resolves through the imports to subprocess's constant and is no name
            the file defines; `other` for any other value (X9); None when the option is absent."""
            value = options.get(key)
            if value is None:
                return None
            full = self.callee(value) if value.type in ("identifier", "attribute") else None
            return PY_STREAM_CONSTANTS.get(full or "", "other")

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
        unit = self._unit(form.node)
        found: list[Binding] = []
        child = form.node
        holder = unit.parent  # a fresh node object, so `is` below is as 1.34.0 read it (it never holds); read once, not at each step
        passed = False  # the form went into a call that is neither a copy nor followed: an assignment above it proves nothing
        for parent in self._ancestors(form.node):
            if parent is holder:
                break
            if parent.type in ("assignment", "augmented_assignment") and _field(parent, "right") is not None \
                    and self._within(child, _field(parent, "right")):
                target = _field(parent, "left")
                names = [textread.py_identifier(n) for n in self._walk(target) if n.type == "identifier"] if target else []
                for name in names:
                    tail = self.tail_after(unit)
                    found.append(Binding(name, unit, tail, "assign", passed))
                    found.extend(replace(binding, passed=passed) for binding in self.derived(name, tail))
            elif parent.type == "for_statement" and _field(parent, "right") is not None \
                    and self._within(child, _field(parent, "right")):
                found.extend(self._loop(parent))
            elif parent.type == "argument_list" and self._up(parent) is not None and self._up(parent).type == "call":
                followed = self._param(self._up(parent), child)
                found.extend(followed)
                function = _field(self._up(parent), "function")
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
        while self._up(keyword) is not None and self._up(keyword) != arguments:
            keyword = self._up(keyword)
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
            parent = self._up(node)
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
            if textread.py_identifier(node) in self.value_names:  # the value of a call: no use of it reads one variable
                shape = None
            found.setdefault(textread.py_identifier(node), []).append((node, drop(shape)))
        return found

    def value_unused(self, form: Form) -> bool:
        """Whether the value of the call that is `form` is thrown away: the call stands alone as a statement."""
        parent = self._up(form.node)
        while parent is not None and parent.type in ("await", "parenthesized_expression"):
            parent = self._up(parent)
        return parent is not None and parent.type == "expression_statement"

    def _child_env(self, node: Any) -> bool:
        """Whether `node` is (inside) the `env=` option of a child process call."""
        for parent in self._ancestors(node):
            if parent.type in ("expression_statement", "assignment", "block", "module"):
                return False
            if parent.type == "keyword_argument" and _field(parent, "name") is not None \
                    and textread.text(_field(parent, "name")) == "env":
                call = self._up(self._up(parent)) if self._up(parent) is not None else None
                function = _field(call, "function") if call is not None and call.type == "call" else None
                return function is not None and self.process_api(function)
        return False

    def narrowing(self, form: Form, sink: Sink) -> str | None:
        """`literal_key_guard` (spec 5.4, Python only): the sink stands in the body of an `if` whose test is only literal tests of
        the loop's key, joined by `and`, with no `else` on the way."""
        self._tick()
        for scope, keys in self.loop_keys:
            if not self._within(sink.node, scope):
                continue
            if self._guarded(sink.node, scope, keys):
                return drop("literal_key_guard")
        for loop in self._ancestors(sink.node):
            if loop.type == "for_statement" and _field(loop, "right") is not None and self._within(form.node, _field(loop, "right")):
                target = _field(loop, "left")
                keys = frozenset(self.refs(target)) if target is not None else frozenset()
                if self._guarded(sink.node, loop, keys):
                    return drop("literal_key_guard")
        return None

    def _guarded(self, node: Any, scope: Any, keys: frozenset[str]) -> bool:
        child = node
        for parent in self._ancestors(node):
            if parent == scope:
                return False
            if parent.type == "if_statement":
                consequence, condition = _field(parent, "consequence"), _field(parent, "condition")
                if consequence is not None and self._within(child, consequence) and condition is not None \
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


def command_line(words: list[str | None], hole: str = HOLE) -> str:
    """A list of words handed to a process as the command it runs: `["sh", "-c", "env | sort"]` runs `env | sort`, any other list
    is the command line a shell would read from it. A word that is not a literal (None) is one unresolved word, as an
    interpolation is (spec 3.2)."""
    if len(words) >= 3 and words[0] is not None and words[0].rsplit("/", 1)[-1] in SHELL_COMMAND_RUNNERS and words[1] == "-c" \
            and words[2] is not None:
        return words[2]
    return " ".join(hole if word is None else textmap.quote(word) for word in words)


# --- JavaScript, TypeScript ----------------------------------------------------------------------------------------------------

class JavaScriptAdapter(_Metered, textlink.Adapter):
    """The JavaScript, TypeScript and TSX trees (one reading: the same node names for what the rules read)."""

    lang = "javascript"

    def __init__(self, root: Any, meter: Any, path: str, aids: Aids | None = None) -> None:
        super().__init__(root)
        self._meter, self._where, self._aids = meter, path, aids
        self.nodes = list(textread.descendants(root, meter=meter, path=path))
        self.functions: dict[str, Any] = {}
        self.nested: list[tuple[Any, str]] = []
        self.doubtful: set[tuple[int, int]] = set()  # the nested commands that hold a hole of unknown text (X12): never high
        self.streams: dict[tuple[int, int], Streams] = {}  # see PythonAdapter
        self.imports: dict[str, str] = {}  # the names an import or a `require` binds, to the module and name they stand for (S9)
        self.defined: set[str] = set()  # the names the file defines itself: a function, a class, a parameter, a variable
        self.loop_keys: list[tuple[Any, frozenset[str]]] = []
        self.aliases: dict[str, str] = {}  # `import { env as E } from "node:process"`: E is `process.env`; one alias level
        # 1.35.0 release census: the functions a `const { env: E } = process` is declared in (a bundle reuses short names in each
        # module), None once one is of the file's own scope: a callback over E outside them is no callback over the environment
        self._alias_homes: dict[str, list[Any] | None] = {}
        self.value_names: set[str] = set()  # the names that hold the value of a captured call (`CallForm`): no use of them is a drop
        self._streamed: dict[str, list[tuple[Any, bool]]] | None = None
        self._destinations: dict[str, str | None] = {}  # what each name is as the destination of a pipe, read once (B4)
        self._values: dict[str, list[Any]] | None = None  # the values each name is bound to (N4)
        self._receivers: dict[str, list[Any]] | None = None  # the callback-method calls whose receiver is a name (spec 5.3)
        # the callbacks over the names of the environment: function id -> (function, method, whether a `filter` before it in the
        # chain keeps literal keys only)
        self._keyed: dict[int, tuple[Any, bool]] = {}
        self._narrow = _NARROWING.get()  # the package's answer (`_narrowable`); False outside `occurrences`
        self._form_starts: tuple[list[int], list[Form]] | None = None  # the forms by start byte, for a search by position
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
                elif inner.type == "identifier" and self._up(inner) is not None and self._up(inner).type in ("import_clause", "namespace_import"):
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

    def callee(self, function: Any, strict: bool = True) -> str | None:
        """The full dotted name a call's function stands for after import resolution (`cp.spawn` is `child_process.spawn` after
        `const cp = require("child_process")`), as written when no import and no definition of the file gives the name. None for a
        function the file defines itself and for anything that is not a chain of names. `strict=False` asks for no proof about the
        definitions of the file: it is for a reading, which may only be added to (N1), never for a drop."""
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
        if head is not None and not strict:  # a reading: `require("child_process").exec` is `child_process.exec` in place (B1)
            while head.type == "parenthesized_expression" and len(textread.kids(head)) == 1:
                head = textread.kids(head)[0]
            module = self._require_of(head)
            if module is not None:
                return ".".join([module, *reversed(parts)])
        if head is None or head.type != "identifier":
            return None
        name = textread.js_identifier(head)
        if strict and (name in self.defined or name in self.functions):
            return None
        return ".".join([self.imports.get(name, name), *reversed(parts)])

    def process_api(self, function: Any, strict: bool = True) -> bool:
        """Whether the call's function is a real process API: `child_process.*`, `execa`, `shelljs`, or a bare name or a `cp.` that no
        import and no definition gives (S9). `strict=False` is the reading of the imports alone (N1)."""
        name = self.callee(function, strict) if function is not None else None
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
            elif inner.type == "identifier" and self._up(inner) is not None and self._up(inner).type in ("import_clause", "namespace_import"):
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
            else:
                continue
            alias = "env" if pair.type == "shorthand_property_identifier_pattern" else textread.js_identifier(_field(pair, "value"))
            home = next((outer for outer in self._ancestors(node) if outer.type in textread.FUNCTIONS["javascript"]), None)
            homes = self._alias_homes.setdefault(alias, [])
            if home is None:  # declared in the file's own scope: every use is the environment
                self._alias_homes[alias] = None
            elif homes is not None:
                homes.append(home)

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
                parent = self._up(node)
                if self.dotted(node) in JS_ENV and not self._in(node, ("import_statement",)) and not (
                        parent is not None and parent.type == "member_expression" and _field(parent, "property") == node) \
                        and not (parent is not None and parent.type in ("variable_declarator", "pair_pattern", "object_pattern")
                                 and _field(parent, "name") == node):
                    why = "process.env"
            elif node.type in ("member_expression", "subscript_expression"):
                parent = self._up(node)
                if parent is not None and parent.type == "member_expression" and _field(parent, "property") == node:
                    continue
                if self.dotted(node) in JS_ENV:
                    why = "process.env"
            elif node.type == "call_expression" and self.dotted(_field(node, "function")) == "Deno.env.toObject":
                why = "Deno.env.toObject()"
            elif node.type in ("string", "template_string") and not self._in(node, ("string", "template_string")):
                value = textread.js_string(node)
                if value is not None and PROC_ENVIRON.match(value) and not self._in(node, ("subscript_expression",)):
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
                keyed = self._keyed_callback(read)
                if keyed is None:  # a key of a loop (1.34.0), or of a callback whose result the read reaches
                    self.forms.append(Form(self._returned_through(read), "whole", None, "the environment read by each key"))
                elif keyed:  # the keys of the callback passed a `filter` that keeps literal keys only: named variables
                    self.forms.append(Form(read, "whole", drop("literal_key_guard"), "the environment read by each key"))

    def _keyed_callback(self, read: Any) -> bool | None:
        """1.35.0 release census: whether a read by key in a callback over the environment's names reads named variables (True:
        `literal_key_guard`) or the environment (None, as 1.34.0 reads a key of a loop). True only when the read's own function is an
        inline callback whose receiver is the result of a `filter` keeping literal keys only (`_callback_keys`), the key is one of
        its parameters, the callback never writes or declares that name again, and the file writes no prototype."""
        index = _field(read, "index")
        name = textread.js_identifier(index) if index is not None else ""
        scopes = [scope for scope, names in self.loop_keys if name in names and self._within(read, scope)]
        if not scopes or any(scope.id not in self._keyed for scope in scopes) or self._prototypes():
            return None
        function, guarded = self._keyed[max(scopes, key=lambda scope: scope.start_byte).id]  # the innermost callback
        home = next((outer for outer in self._ancestors(read) if outer.type in textread.FUNCTIONS["javascript"]), None)
        if not guarded or home != function or name not in self._params_of(function) or self._rebinds(function, name) \
                or self._dynamic(function):
            return None
        return True

    def _dynamic(self, function: Any) -> bool:
        """Whether a name may change without a write the reader sees: `arguments`, `eval`, `Function` or a `with` statement in the
        callback or in the function that holds its chain (the whole text, comments and strings too: fail closed)."""
        holder = next((outer for outer in self._ancestors(function) if outer.type in textread.FUNCTIONS["javascript"]), function)
        return any(_JS_DYNAMIC.search(textread.text(node)) is not None for node in (function, holder))

    def _rebinds(self, function: Any, name: str) -> bool:
        """Whether the body of `function` writes `name` or declares it again: an assignment, an update, a declaration, a pattern, a
        loop variable, a parameter of a nested function or a `catch`. Iterative over the body."""
        body = _field(function, "body")
        for node in self._walk(body) if body is not None else ():
            if node.type not in ("identifier", "shorthand_property_identifier_pattern") or textread.js_identifier(node) != name:
                continue
            parent = self._up(node)
            kind = parent.type if parent is not None else ""
            if kind in ("assignment_expression", "augmented_assignment_expression") and _field(parent, "left") == node:
                return True
            if kind in ("update_expression", "formal_parameters", "array_pattern", "object_pattern", "pair_pattern",
                        "assignment_pattern", "rest_pattern", "catch_clause", "arrow_function", "object_assignment_pattern",
                        "required_parameter", "optional_parameter") \
                    or kind.endswith("_pattern") \
                    or (kind == "variable_declarator" and _field(parent, "name") == node) \
                    or (kind == "for_in_statement" and _field(parent, "left") == node):
                return True
        return False

    def _prototypes(self) -> bool:
        """Whether no callback of this reading may be narrowed: the package holds what may change a test or a callback method, or
        a text the pre-pass did not read (`_narrowable`), or the reading is not one of `occurrences`."""
        return not self._narrow

    def _classify(self, node: Any) -> tuple[str, str | None, Any]:
        for parent in self._ancestors(node):
            if parent.type in ("expression_statement", "lexical_declaration", "variable_declaration", "statement_block", "program"):
                break
            if parent.type == "pair":
                key = _field(parent, "key")
                if key is not None and (textread.js_identifier(key) if key.type != "string" else textread.js_string(key)) == "env":
                    call = next((a for a in self._ancestors(parent) if a.type == "call_expression"), None)
                    function = _field(call, "function") if call is not None else None
                    if function is not None and self.process_api(function):
                        return "whole", "child_env", node
        parent = self._up(node)
        if parent is None:
            return "whole", None, node
        if parent.type == "member_expression" and _field(parent, "object") == node:
            prop = _field(parent, "property")
            if prop is not None and textread.js_identifier(prop) == "valueOf":  # S10: `valueOf()` returns the environment object itself
                call = self._up(parent) if self._up(parent) is not None and self._up(parent).type == "call_expression" \
                    and _field(self._up(parent), "function") == parent else None
                return "whole", None, call if call is not None else parent
            return "whole", "named_variable", parent
        if parent.type == "subscript_expression" and _field(parent, "object") == node:
            return "whole", "named_variable", parent
        if parent.type in ("for_in_statement",) and _field(parent, "right") == node:
            operator = _field(parent, "operator")
            return ("names", "keys_only", node) if operator is not None and textread.text(operator) == "in" \
                else ("whole", None, node)
        if parent.type == "arguments" and self._up(parent) is not None and self._up(parent).type == "call_expression":
            call = self._up(parent)
            name = self.dotted(_field(call, "function")) or ""
            if name == "Object.keys":
                return "names", "keys_only", call
            if name in ("Object.entries", "Object.values", "JSON.stringify"):
                return "whole", None, call
        return "whole", None, node

    def _at_home(self, node: Any) -> bool:
        """Whether a name that stands for the environment by `const { env: E } = process` is within a function that declares it
        (`_alias_homes`); `process.env` itself, an import and a declaration of the file's own scope are everywhere."""
        name = textread.js_identifier(node) if node.type == "identifier" else ""
        homes = self._alias_homes.get(name)
        return homes is None or any(self._within(node, home) for home in homes)

    def _names(self, value: Any) -> None:
        # the callbacks (1.35.0) over a name the environment has outside the function that gives it are none of the environment's
        if self._at_home(self._names_receiver(value)):
            self._callback_keys(self._chain_calls(value))
        for parent in self._ancestors(value):
            if parent.type == "for_in_statement" and _field(parent, "right") is not None \
                    and self._within(value, _field(parent, "right")):
                left = _field(parent, "left")
                if left is not None:
                    self.loop_keys.append((parent, frozenset(self.refs(left))))
                return
            if parent.type in ("variable_declarator", "assignment_expression"):
                target = _field(parent, "name") or _field(parent, "left")
                if target is not None:
                    self.loop_keys.append((parent, frozenset(self.refs(target))))
                    if target.type == "identifier" and self._at_home(self._names_receiver(value)):  # one binding:
                        # `const keys = Object.keys(process.env); keys.forEach(k => ...)`
                        self._callback_keys(self._receiver_calls(textread.js_identifier(target)))
                return
            if parent.type in ("expression_statement", "program", "statement_block"):
                return

    def _names_receiver(self, value: Any) -> Any:
        """The node of the environment in a names-only form: the argument of `Object.keys(...)`, else the form itself."""
        arguments = _field(value, "arguments") if value.type == "call_expression" else None
        inner = textread.kids(arguments) if arguments is not None else []
        return inner[0] if len(inner) == 1 else value

    def _indexed_by_key(self, read: Any) -> bool:
        if read.type != "subscript_expression":
            return False
        index = _field(read, "index")
        if index is None or index.type != "identifier":
            return False
        name = textread.js_identifier(index)
        return any(name in names and self._within(read, scope) for scope, names in self.loop_keys)

    # --- callbacks over the environment (spec 5.3 item 1): the loop link with the callback's parameter as the loop variable -----

    def _callback_functions(self, call: Any) -> list[Any]:
        """The functions (inline, or a function of the file named by the argument) that a call of a callback method (`forEach`,
        `map`, `reduce`, ...) or `Array.from(X, fn)` is given."""
        function = _field(call, "function")
        arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
        if function is None:
            return []
        if function.type == "member_expression" and _field(function, "property") is not None \
                and textread.js_identifier(_field(function, "property")) in JS_CALLBACK_METHODS:
            given = arguments
        elif self.dotted(function) == "Array.from":
            given = arguments[1:2]
        else:
            return []
        found = []
        for argument in given:
            if argument.type in JS_FUNCTION_NODES:
                found.append(argument)
            elif argument.type == "identifier" and textread.js_identifier(argument) in self.functions:
                found.append(self.functions[textread.js_identifier(argument)])
        return found

    def _params_of(self, function: Any) -> frozenset[str]:
        """Every name the parameters of a function declare (a pattern, a default and a rest included: any of them may hold an element)."""
        names: set[str] = set()
        single = _field(function, "parameter")
        parameters = _field(function, "parameters")
        for root in [single] if single is not None else (textread.kids(parameters) if parameters is not None else []):
            for inner in (root, *self._walk(root)):
                if inner.type in ("identifier", "shorthand_property_identifier_pattern"):
                    names.add(textread.js_identifier(inner))
        return frozenset(names)

    def _chain_calls(self, node: Any) -> list[Any]:
        """The calls of a callback method that `node` is the receiver of (or the first argument of, for `Array.from`), through
        a chain of method calls (`.filter(...).map(...)`), a copy of the list and a parenthesis."""
        found: list[Any] = []
        current = node
        while True:
            self._tick()
            parent = self._up(current)
            if parent is None:
                return found
            if parent.type in ("parenthesized_expression", "await_expression", "non_null_expression", "as_expression",
                               "satisfies_expression"):
                current = parent
            elif parent.type == "member_expression" and _field(parent, "object") == current:
                call = self._up(parent)
                if call is None or call.type != "call_expression" or _field(call, "function") != parent:
                    return found
                if self._callback_functions(call):
                    found.append(call)
                current = call
            elif parent.type == "arguments" and self._up(parent) is not None and self._up(parent).type == "call_expression":
                call = self._up(parent)
                name = self.dotted(_field(call, "function")) or ""
                if name == "Array.from" and textread.kids(parent)[:1] == [current]:
                    if self._callback_functions(call):
                        found.append(call)
                    current = call
                elif name in JS_COPIES:
                    current = call
                else:
                    return found
            else:
                return found

    def _receiver_calls(self, name: str) -> list[Any]:
        """The calls of a callback method whose receiver is the name `name` (`keys.forEach(...)`), found once for the tree."""
        if self._receivers is None:
            self._receivers = {}
            for node in self._each():
                function = _field(node, "function") if node.type == "call_expression" else None
                base = _field(function, "object") if function is not None and function.type == "member_expression" else None
                if base is not None and base.type == "identifier" and self._callback_functions(node):
                    self._receivers.setdefault(textread.js_identifier(base), []).append(node)
        return self._receivers.get(name, [])

    def _callback_keys(self, calls: list[Any]) -> None:
        """Each callback's parameters, and the names one binding copies them to in its body, are the keys of the environment over
        the callback (`loop_keys`), so a read `process.env[k]` there is the environment read by each key. `calls` are in the order
        of the chain: a callback whose receiver is the result of a `filter` that keeps literal keys only (or of a `filter` of
        such a result) is marked so (`_keyed`); a call on any other receiver is not, so each chain has its own guard."""
        literal: set[int] = set()  # the calls whose result holds literal keys only
        for call in calls:
            method = self._method_of(call)
            guarded = self._receiver_of(call) in literal
            for function in self._callback_functions(call):
                if self._within(function, call):  # a named callback is never narrowed (it may be declared twice, reassigned, shadowed)
                    self._keyed[function.id] = (function, guarded)
                names = set(self._params_of(function))
                body = _field(function, "body")
                for inner in self._walk(body) if body is not None else ():
                    value, target = (_field(inner, "value"), _field(inner, "name")) if inner.type == "variable_declarator" \
                        else (None, None)
                    if value is not None and target is not None and target.type == "identifier" and value.type == "identifier" \
                            and textread.js_identifier(value) in names:
                        names.add(textread.js_identifier(target))
                self.loop_keys.append((function, frozenset(names)))
            if method == "filter" and (guarded or self._key_test_callback(call, True)):
                literal.add(call.id)

    def _key_test_callback(self, call: Any, guard: bool) -> bool:
        """Whether `call`'s callback is one inline function that only tests the key (`_key_test`): its parameter a plain name or an
        array pattern of plain names (`([key]) =>`, the value never used), no default, no rest; its body one expression or one
        `return`. With `guard`, the test also keeps literal keys only."""
        arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
        function = arguments[0] if len(arguments) == 1 and arguments[0].type in JS_FUNCTION_NODES else None
        key = self._key_param(function) if function is not None else None
        body = _field(function, "body") if function is not None else None
        if body is not None and body.type == "statement_block":
            kids = textread.kids(body)
            returned = textread.kids(kids[0]) if len(kids) == 1 and kids[0].type == "return_statement" else []
            body = returned[0] if len(returned) == 1 else None
        return key is not None and body is not None and self._key_test(body, key, guard, 0)

    def _key_param(self, function: Any) -> str | None:
        """The key's name of a callback of one parameter: `k =>`, `(k) =>`, `function (k)`, or `([k, v]) =>` (an entry; only `k` may
        be used), with a TypeScript type or not; None for anything else (a default, `?`, a rest, an object pattern, two parameters)."""
        single = _field(function, "parameter")
        parameters = _field(function, "parameters")
        roots = [single] if single is not None else (textread.kids(parameters) if parameters is not None else [])
        if len(roots) != 1:
            return None
        root = roots[0]
        if root.type == "required_parameter":  # TypeScript: a pattern and a type only (a default, `?` or a modifier: None)
            kids = textread.kids(root)
            pattern = _field(root, "pattern")
            if pattern is None or any(kid != pattern and kid.type != "type_annotation" for kid in kids):
                return None
            root = pattern
        if root.type == "identifier":
            return textread.js_identifier(root)
        names = textread.kids(root) if root.type == "array_pattern" else []
        if not names or any(name.type != "identifier" for name in names):
            return None
        body = _field(function, "body")
        others = {textread.js_identifier(name) for name in names[1:]}
        if body is None or any(node.type == "identifier" and textread.js_identifier(node) in others for node in self._walk(body)):
            return None  # the value of the entry is used
        return textread.js_identifier(names[0])

    def _key_test(self, test: Any, key: str, guard: bool, depth: int) -> bool:
        """The allowlist of a test of the key `key`: `key === "lit"` (`!==`, `==`, `!=`), `key.startsWith("lit")`, `key.endsWith(
        "lit")`, `["a", "b"].includes(key)`, `/re/.test(key)` of a regex literal, joined by `&&`, `||`, `!` and parentheses; nothing
        else (no other name, call, member, assignment or function). With `guard` (the test keeps literal keys only): no `!`, no
        `!==`/`!=`, `||` only of two guards, `&&` of a guard and a test, literals of three characters or more, and a regex that is a
        literal prefix whole (`^NAME`, flags `i` or `u` only). Bounded by depth (fail closed past it)."""
        self._tick()
        if depth > 32:
            return False
        kind = test.type
        if kind == "parenthesized_expression":
            inner = textread.kids(test)
            return len(inner) == 1 and self._key_test(inner[0], key, guard, depth + 1)
        if kind == "unary_expression":
            operator, argument = _field(test, "operator"), _field(test, "argument")
            return not guard and operator is not None and textread.text(operator) == "!" and argument is not None \
                and self._key_test(argument, key, guard, depth + 1)
        if kind == "binary_expression":
            operator = textread.text(_field(test, "operator")) if _field(test, "operator") is not None else ""
            left, right = _field(test, "left"), _field(test, "right")
            if left is None or right is None:
                return False
            if operator == "||" or (operator == "&&" and not guard):
                return self._key_test(left, key, guard, depth + 1) and self._key_test(right, key, guard, depth + 1)
            if operator == "&&":  # a guard on either side, the other side a test of the key all the same
                return self._key_test(left, key, False, depth + 1) and self._key_test(right, key, False, depth + 1) \
                    and (self._key_test(left, key, True, depth + 1) or self._key_test(right, key, True, depth + 1))
            if operator in _JS_EQUALS and (not guard or operator in ("===", "==")):
                return any(self._is_key(one, key) and self._literal(other, guard) for one, other in ((left, right), (right, left)))
            return False
        if kind != "call_expression":
            return False
        function = _field(test, "function")
        arguments = textread.kids(_field(test, "arguments")) if _field(test, "arguments") is not None else []
        if function is None or function.type != "member_expression" or len(arguments) != 1:
            return False
        subject, method = _field(function, "object"), textread.js_identifier(_field(function, "property"))
        argument = arguments[0]
        if subject is None:
            return False
        if method == "startsWith" or (method == "endsWith" and not guard):  # a suffix (`KEY`, `TOKEN`) sweeps a family: no guard
            return self._is_key(subject, key) and self._literal(argument, guard)
        if method == "includes" and subject.type == "array":
            items = textread.kids(subject)
            return self._is_key(argument, key) and bool(items) and all(self._literal(item, guard) for item in items)
        if method == "test" and subject.type == "regex" and self._is_key(argument, key):
            pattern, flags = _field(subject, "pattern"), _field(subject, "flags")
            return not guard or (pattern is not None and textread.text(pattern).startswith("^")
                                 and LITERAL_PATTERN.match(textread.text(pattern)) is not None
                                 and (flags is None or set(textread.text(flags)) <= {"i", "u"}))
        return False

    @staticmethod
    def _is_key(node: Any, key: str) -> bool:
        return node.type == "identifier" and textread.js_identifier(node) == key

    @staticmethod
    def _literal(node: Any, guard: bool) -> bool:
        """A plain string literal (no template); for a guard, of three characters or more."""
        value = textread.js_string(node) if node.type == "string" else None
        return value is not None and (not guard or len(value) >= 3)

    def leaves(self, binding: Binding) -> bool:
        """1.35.0 release census: whether a callback parameter takes the value out of its callback. It does not only for the key of
        an inline `filter`, `some`, `every`, `find` or `findLast` callback that tests the key alone (`_key_test_callback`), in a file
        that names no prototype; any other callback, a named one, and any other use leave (fail closed: the form is unproven)."""
        function = binding.unit
        holder = self._up(function) if function is not None and function.type in JS_FUNCTION_NODES else None
        call = self._up(holder) if holder is not None and holder.type == "arguments" else None
        if call is None or call.type != "call_expression" or self._method_of(call) not in JS_TEST_METHODS or self._prototypes():
            return True
        return not (self._key_test_callback(call, False) and binding.name == self._key_param(function))

    def _receiver_of(self, call: Any) -> int | None:
        """The id of the node a call of a callback method is made on (`x` of `x.forEach(...)`, the first argument of `Array.from`),
        through a parenthesis; None for anything else."""
        function = _field(call, "function")
        if function is None:
            return None
        if function.type == "member_expression":
            receiver = _field(function, "object")
        else:
            arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
            receiver = arguments[0] if arguments and self.dotted(function) == "Array.from" else None
        while receiver is not None and receiver.type == "parenthesized_expression" and len(textread.kids(receiver)) == 1:
            self._tick()
            receiver = textread.kids(receiver)[0]
        return receiver.id if receiver is not None else None

    def _method_of(self, call: Any) -> str:
        """The name of the callback method a call is (`filter`, `map`, ...), `Array.from`, or the empty string."""
        function = _field(call, "function")
        if function is not None and function.type == "member_expression" and _field(function, "property") is not None:
            return textread.js_identifier(_field(function, "property"))
        return "Array.from" if function is not None and self.dotted(function) == "Array.from" else ""

    def _callback_params(self, call: Any) -> list[Binding]:
        """The bindings the parameters of a callback give the form that is the receiver of `call`, over the callback's body. A
        parameter links the sinks of the body that use it and never resolves the form (D108: its other bindings decide, as in
        1.34.0); a use that takes its value out of the callback makes the form unproven (`Binding.callback`, `leaves`)."""
        found: list[Binding] = []
        for function in self._callback_functions(call):
            body = _field(function, "body")
            if body is None:
                continue
            scope = textlink.scope_of([body])
            for name in sorted(self._params_of(function)):
                found.extend(replace(binding, callback=True) for binding in
                             (Binding(name, function, scope, "param"), *self.derived(name, scope, "param")))
        return found

    def _returned_through(self, read: Any) -> Any:
        """Spec 5.3: the value a callback returns is a use that links to the sink that holds the call
        (`console.log(Object.keys(process.env).map(k => { return process.env[k]; }).join())`). A read in the `return` of a
        callback's block body stands, for linking, at the top of the call chain that holds the callback; any other read stands
        where it is."""
        returned = False
        between = False  # a call stands between the read and the return: it may be a sink of its own, which the read links to in place
        for parent in self._ancestors(read):
            if parent.type in ("call_expression", "new_expression") and not returned:
                between = True
            elif parent.type == "return_statement":
                returned = not between
                if between:
                    return read
            elif parent.type in textread.FUNCTIONS["javascript"]:
                call = self._up(self._up(parent)) if self._up(parent) is not None and self._up(parent).type == "arguments" else None
                if not returned or call is None or call.type != "call_expression" or parent not in self._callback_functions(call):
                    return read
                top = call
                while True:
                    outer = self._up(top)
                    if outer is not None and outer.type in ("parenthesized_expression", "await_expression"):
                        top = outer
                    elif outer is not None and outer.type == "member_expression" and _field(outer, "object") == top \
                            and self._up(outer) is not None and self._up(outer).type == "call_expression" \
                            and _field(self._up(outer), "function") == outer:
                        top = self._up(outer)
                    else:
                        return top
        return read

    def _forms_within(self, node: Any) -> list[Form]:
        """The forms that stand inside `node` (by position: the forms are sorted once)."""
        if self._form_starts is None:
            ordered = sorted(self.forms, key=lambda form: form.node.start_byte)
            self._form_starts = ([form.node.start_byte for form in ordered], ordered)
        starts, ordered = self._form_starts
        found = []
        for form in ordered[bisect_left(starts, node.start_byte):]:
            if form.node.start_byte >= node.end_byte:
                break
            if form.node.end_byte <= node.end_byte:
                found.append(form)
        return found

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
                elif self._piped_to(function, node) is not None:
                    kind = self._piped_to(function, node)
                elif name in JS_WRITE or (head == "fs" and tail.startswith(("writeFile", "appendFile"))) \
                        or (head in ("fs.promises", "fsp") and tail.startswith(("writeFile", "appendFile"))):
                    kind = "write"
                elif name in JS_SEND_FUNCS or self._fetch_send(node, name):
                    kind = "send"
                if kind is not None:
                    self.sinks.append(Sink(node, kind, name))
                self.sinks.extend(self._request_sinks(node, function))
                self.sinks.extend(self._pipeline_sinks(name, node))
                self._nested(node, name)

    def _http_client(self, call: Any) -> bool:
        """Spec 5.3 item 2: whether `call` is a call of one of Node's HTTP clients (`https.request`, `http.get`, a name bound to the
        module, an import of the member) or of a listed library the file imports or requires under its package name. A reading
        added to the sinks (N1): the imports are read as `callee(strict=False)` reads them."""
        function = _field(call, "function") if call.type == "call_expression" else None
        name = self.callee(function, strict=False) if function is not None else None
        if name is None:
            return False
        if name in JS_HTTP_SENDS:
            return True
        if name not in JS_HTTP_LIBRARIES:
            return False
        head = function
        while head is not None and head.type in ("member_expression", "subscript_expression"):
            head = _field(head, "object")
        # an import or a `require` binds the head, or the package is required in place (`require("got").post(...)`)
        return head is not None and (head.type == "call_expression" or textread.js_identifier(head) in self.imports)

    def _socket_send(self, function: Any) -> bool:
        """`NAME.send(X)` of a name the file binds to `new XMLHttpRequest()` or `new WebSocket(...)` (spec 5.3)."""
        base = _field(function, "object")
        if base is None or base.type != "identifier":
            return False
        for value in self._bound_values().get(textread.js_identifier(base), ())[:JS_BOUND_VALUES]:
            self._tick()
            constructor = _field(value, "constructor") if value.type == "new_expression" else None
            if constructor is not None and textread.text(constructor) in ("XMLHttpRequest", "WebSocket"):
                return True
        return False

    def _request_sinks(self, call: Any, function: Any) -> list[Sink]:
        """The sinks spec 5.3 item 2 adds for one call: an HTTP client's call (the value in the URL, the options, a header or the
        body), `.write(X)` and `.end(X)` of the object such a call returns (in place, or in a name bound to it: one binding), and
        `.send(X)` of an `XMLHttpRequest` or a `WebSocket` held in a name."""
        if function is None:
            return []
        self._tick()
        if self._http_client(call):
            held = self._forms_within(call)
            if held and all(self._env_option(form.node, call) for form in held):
                return []  # the environment is only an `env` option, which gives it to nothing: no send (1.34.0's reading, unchanged)
            return [RequestSink(call, "send", self.callee(function, strict=False) or "")]
        if function.type != "member_expression" or _field(function, "property") is None:
            return []
        method = textread.js_identifier(_field(function, "property"))
        base = _field(function, "object")
        if method in ("write", "end") and base is not None:
            if base.type == "call_expression":
                held = [base]
            elif base.type == "identifier":
                held = [value for value in self._bound_values().get(textread.js_identifier(base), ())[:JS_BOUND_VALUES]
                        if value.type == "call_expression"]
            else:
                held = []
            if any(self._http_client(value) for value in held):
                return [Sink(call, "send", f"{self.callee(function, strict=False) or method}")]
        elif method == "send" and self._socket_send(function):
            return [Sink(call, "send", "send")]
        return []

    def _piped_to(self, function: Any, call: Any) -> str | None:
        """What `STREAM.pipe(DESTINATION)` makes of the stream (N4, X4): see `_destination`; None for any other call, and for a pipe
        into a destination the reader cannot name, which it cannot follow."""
        if function is None or function.type != "member_expression" or _field(function, "property") is None \
                or textread.js_identifier(_field(function, "property")) != "pipe":
            return None
        arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
        return self._destination(arguments[0]) if arguments else None

    def _bound_values(self) -> dict[str, list[Any]]:
        """Each name the file binds with `const NAME = VALUE`, `let` or `var` or `NAME = VALUE`, to the values it is bound to."""
        if self._values is None:
            self._values = {}
            for node in self._each():
                if node.type == "variable_declarator":
                    target, value = _field(node, "name"), _field(node, "value")
                elif node.type == "assignment_expression":
                    target, value = _field(node, "left"), _field(node, "right")
                else:
                    continue
                if target is not None and value is not None and target.type == "identifier":
                    self._values.setdefault(textread.js_identifier(target), []).append(value)
        return self._values

    def _destination(self, node: Any) -> str | None:
        """`print` for `process.stdout` or `process.stderr`, `write` for `fs.createWriteStream(...)`, `send` for a connection that
        `net`, `tls`, `http` or `https` opens (`net.connect(...)`, `https.request(...)`, also on `require('net')`), in place or in a name
        the file binds to one; None for anything else, a name that is bound to nothing the reader knows included (it cannot be
        followed). Each call reads the clock; a name is read once, over the names it leads to (a visited set breaks `s = s`), and at
        most `JS_BOUND_VALUES` values of a name are followed: past that, or on a cycle that holds no destination, the answer is None,
        which is U."""
        self._tick()
        if self.dotted(node) in JS_TERMINAL:
            return "print"
        if node.type == "identifier":  # a name the file binds to a destination (N4): read where it is bound, wherever that is
            return self._named_destination(textread.js_identifier(node))
        inner = _field(node, "function") if node.type == "call_expression" else None
        if inner is None or inner.type != "member_expression" or _field(inner, "property") is None:
            return None
        method = textread.js_identifier(_field(inner, "property"))
        if method == "createWriteStream":
            return "write"
        base = _field(inner, "object")
        if method in JS_NET_CALLS and base is not None:
            module = self.dotted(base)
            if base.type == "call_expression" and _field(base, "function") is not None \
                    and textread.text(_field(base, "function")) == "require":
                held = textread.kids(_field(base, "arguments")) if _field(base, "arguments") is not None else []
                module = (textread.js_string(held[0]) or "").removeprefix("node:") if len(held) == 1 else None
            if module in JS_NET_MODULES:
                return "send"
        return None

    def _named_destination(self, name: str) -> str | None:
        """What the values a name is bound to are as destinations, following the names among them once each (a visited set), the
        first `JS_BOUND_VALUES` values of each; the strongest of `send`, `write` and `print` that any of them is, else None. When a
        name has more values than that and one past them may be a destination (see `_past_cap`), only a send found among those
        followed is an answer: anything else is None (E2), so a truncated reading is never kept as a definite print or write."""
        if name in self._destinations:
            return self._destinations[name]
        found: set[str | None] = set()
        seen, todo, truncated = {name}, [name], False
        while todo:
            bound = self._bound_values().get(todo.pop(), ())
            # E2: a value past the cap may be any destination: a name bound to something, or a destination in place, is unsure (each
            # is looked at once and never followed, so the cost stays the length of the list)
            truncated = truncated or any(self._past_cap(value, seen) for value in bound[JS_BOUND_VALUES:])
            for value in bound[:JS_BOUND_VALUES]:
                self._tick()
                if value.type == "identifier":
                    held = textread.js_identifier(value)
                    if held not in seen:
                        seen.add(held)
                        todo.append(held)
                else:
                    found.add(self._destination(value))
        kind = next((kind for kind in ("send", "write", "print") if kind in found), None)
        if truncated and kind != "send":  # E2: past the cap only a send, the strongest, is certain; anything weaker is unsure (U)
            kind = None
        self._destinations[name] = kind
        return kind

    def _past_cap(self, value: Any, seen: set[str]) -> bool:
        """E2: whether a value of a name past `JS_BOUND_VALUES` may be a destination: a name the file binds to anything, not one
        already followed, or a value that is a destination in place. A name bound to nothing is no destination."""
        self._tick()
        if value.type == "identifier":
            held = textread.js_identifier(value)
            return held not in seen and bool(self._bound_values().get(held))
        return self._destination(value) is not None

    def _pipeline_sinks(self, name: str, call: Any) -> list[Sink]:
        """`pipeline(SOURCE, ...DESTINATIONS, callback)` of `stream` or `stream/promises` pipes into each destination it names (N4)."""
        if name not in JS_PIPELINES or _field(call, "arguments") is None:
            return []
        found = {self._destination(argument) for argument in textread.kids(_field(call, "arguments"))[1:]}
        return [Sink(call, kind, name) for kind in ("print", "write", "send") if kind in found]

    def narrowing(self, form: Form, sink: Sink) -> str | None:
        """JavaScript has no narrowing of its own (spec 5.4 names `literal_filter` for the shell and `literal_key_guard` for
        Python). One link of spec 5.3 is narrowed out: a form that is the value of an `env` option of an HTTP client's call, which
        gives the environment to nothing (the link only; any other sink of the form still links it, D108)."""
        self._tick()
        if isinstance(sink, RequestSink) and self._within(form.node, sink.node) and self._env_option(form.node, sink.node):
            return "request_env"
        return None

    def _env_option(self, node: Any, call: Any) -> bool:
        """Whether `node` is the value of an `env` option of `call`: the value of a pair keyed `env` of an object literal that is a
        direct argument of `call`, and nothing else (an `env` key deeper in the arguments, or a form outside the call, is no option)."""
        pair = self._up(node)
        key = _field(pair, "key") if pair is not None and pair.type == "pair" else None
        if key is None or _field(pair, "value") != node \
                or (textread.js_string(key) if key.type == "string" else textread.js_identifier(key)) != "env":
            return False
        literal = self._up(pair)
        arguments = self._up(literal) if literal is not None and literal.type == "object" else None
        return arguments is not None and arguments.type == "arguments" and self._up(arguments) == call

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

    def _promise_of(self, function: Any) -> Any | None:
        """The call `promisify(F)` that `function` is, written in place (`util.promisify(cp.exec)`) or in the one name the file binds
        it to (`const run = promisify(exec)`); a maker is any function whose last member is `promisify`, whatever its object
        (`require("util").promisify`, `(0, util.promisify)`); None for any other function."""
        if function is None:
            return None
        if function.type == "identifier":
            for value in self._bound_values().get(textread.js_identifier(function), ()):
                if value.type == "call_expression" and (inner := self._promise_of(value)) is not None:
                    return inner
            return None
        if function.type != "call_expression":
            return None
        maker = _field(function, "function")
        while maker is not None and maker.type in ("parenthesized_expression", "sequence_expression") and textread.kids(maker):
            maker = textread.kids(maker)[-1]  # the value of a parenthesis or a sequence is its last member
        if maker is None:
            return None
        if maker.type == "member_expression":
            last = _field(maker, "property")
            last = textread.js_identifier(last) if last is not None else None
        elif maker.type == "subscript_expression":
            last = _field(maker, "index")
            last = textread.js_string(last) if last is not None else None
        else:
            last = (self.callee(maker, strict=False) or self.dotted(maker) or "").rsplit(".", 1)[-1]
        arguments = textread.kids(_field(function, "arguments")) if _field(function, "arguments") is not None else []
        return function if last == "promisify" and len(arguments) == 1 else None

    def _promisified(self, function: Any) -> Any | None:
        """The function `promisify(F)` makes a promise of, for a call of it written in place (`util.promisify(cp.exec)('env')`) or of
        a name the file binds to it (`const run = promisify(exec)`), None for any other function (N4). A reading only: nothing is
        dropped for it."""
        made = self._promise_of(function)
        return textread.kids(_field(made, "arguments"))[0] if made is not None else None

    def _promisified_proven(self, function: Any) -> bool:
        """Whether the file's own imports prove `function` to be `promisify(exec)` of `util` and `child_process` (B2): the maker is
        `promisify` of the module `util` and the function it promisifies is `exec` or `execFile` of `child_process`, each by an
        import or a `require` that gives the name, and the name `function` is bound to nothing else. Only then is a promisified call
        whose value is kept nowhere a value that was read by nobody; any other is unsure."""
        if function is not None and function.type == "identifier":
            if len(self._bound_values().get(textread.js_identifier(function), ())) != 1:
                return False
        made = self._promise_of(function)
        if made is None:
            return False
        maker, inner = _field(made, "function"), textread.kids(_field(made, "arguments"))[0]
        made_by, run = self.callee(maker) if maker is not None else None, self.callee(inner)
        return made_by == "util.promisify" and run is not None and run.rsplit(".", 1)[-1] in ("exec", "execFile") \
            and run.split(".", 1)[0] == "child_process" and self._imported(maker) and self._imported(inner)

    def _imported(self, function: Any) -> bool:
        """Whether the head name of a chain of members is one an import or a `require` of the file gives."""
        head = function
        while head is not None and head.type in ("member_expression", "subscript_expression"):
            head = _field(head, "object")
        return head is not None and head.type == "identifier" and textread.js_identifier(head) in self.imports

    def _nested(self, call: Any, name: str) -> None:
        function = _field(call, "function")
        name = name or (self.callee(function, strict=False) if function is not None else None) or ""  # `require("child_process").exec` (B1)
        promisified = self._promisified(function)
        if promisified is not None:  # `promisify(exec)('env')` reads the call `exec('env')`, whose output is the promise's value (N4)
            function, name = promisified, self.dotted(promisified) or self.callee(promisified, strict=False) or ""
        known = name.rsplit(".", 1)[-1] in SHELL_CALLS and (name.rsplit(".", 1)[0] in ("child_process", "cp", "shelljs", "")
                                                           or name in ("exec", "execSync"))
        resolved = function is not None and self.process_api(function, strict=False) \
            and (self.callee(function, strict=False) or "").rsplit(".", 1)[-1] in SHELL_CALLS  # N1: a reading, whatever the file binds
        if not (known or resolved):  # a name no import gives is read by its text; an alias of child_process by what it resolves to
            return
        arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
        if not arguments:
            return
        value = textread.js_string(arguments[0])
        if value is not None and len(arguments) > 1 and arguments[1].type == "array" \
                and ((self.callee(function, strict=False) if function is not None else None) or name).rsplit(".", 1)[-1] in (
                    "spawn", "spawnSync", "execFile", "execFileSync"):
            # the elements of the arguments array are the words after the command (X12); an element that is no literal, and a
            # spread (which may hold none or many words, `-c` and its payload among them), is a hole: the command is read with it
            # and never passed over, toward U
            words: list[str | None] = [value]
            words += [None if kid.type == "spread_element" else textread.js_string(kid) for kid in textread.kids(arguments[1])]
            value = command_line(words, ELEMENT)
            if None in words and not (len(words) >= 3 and words[0].rsplit("/", 1)[-1] in SHELL_COMMAND_RUNNERS and words[1] == "-c"
                                      and words[2] is not None):  # a literal payload of `sh -c` is the command: what follows it is $0 and up
                self.doubtful.add((call.start_byte, call.end_byte))
        elif value is None and arguments[0].type == "template_string":  # each `${...}` is one unresolved word (spec 3.2)
            value = textread.js_template(arguments[0], HOLE)
        if value is None and arguments[0].type == "array":
            words = [textread.js_string(kid) for kid in textread.kids(arguments[0])]
            value = None if any(word is None for word in words) else command_line(words)
        if value is not None:
            self.nested.append((call, value))
            self.streams[(call.start_byte, call.end_byte)] = self._streams(call, name, arguments, promisified)

    def _streams(self, call: Any, name: str, arguments: list[Any], function: Any = None) -> Streams:
        """Where the streams of a Node call go (spec 3.2, section 25). `exec` and `execFile` buffer both: their stdout is the
        call's result and their stderr is captured when a callback takes it, a print otherwise. `execSync`, `execFileSync`, `spawn`
        and `spawnSync` follow their `stdio` option: absent, or a literal object that gives none, means a piped stdout (and a stderr
        the synchronous calls inherit, the asynchronous ones pipe); `'pipe'` or `'ignore'`, or an array whose element 1 is one of
        them, is captured or discarded; anything else (`'inherit'`, a number, `process.stdout`, a name, a spread, options that are
        not an object literal) is not captured. `shelljs.exec` echoes the output unless it is silent: not captured."""
        promisified = function is not None  # the function a promise is made of: the stdout and the stderr are its value
        function = function if promisified else _field(call, "function")
        callee = (self.callee(function) if function is not None else None) or name
        tail = callee.rsplit(".", 1)[-1]
        if promisified:
            return Streams("captured", "captured") if tail in ("exec", "execFile") else INHERITED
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
            if pair.type == "comment":
                continue
            if pair.type == "pair":
                key = _field(pair, "key")
                if key is None or key.type not in ("property_identifier", "string"):
                    return INHERITED  # a computed key, a number: any key that is not a plain name or string may be `stdio` (X10)
                if (textread.js_identifier(key) if key.type != "string" else textread.js_string(key)) == "stdio":
                    stdio = _field(pair, "value")
            elif pair.type == "shorthand_property_identifier" and textread.js_identifier(pair) != "stdio":
                continue
            else:  # a spread, a method, an accessor, a shorthand `stdio`: not read, as a name is not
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
        names: set[str] = set()
        for inner in self._walk(node):
            if inner.type in ("identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"):
                names.add(textread.js_identifier(inner))
            elif inner.type == "member_expression":
                read = self._stream_read(inner)
                if read is not None:
                    names.add(read)
        return frozenset(names)

    @staticmethod
    def _stream_read(node: Any) -> str | None:
        """The name under which `NAME.stdout.read` or `NAME.stderr.read` (and `NAME.read`, of a stream held in a name) is the data a
        process handler reads (B3): the reference of a read is one more name beside the identifiers of the node, so a binding of the
        data of a handler can be the read and not the whole process; None for any other member."""
        prop, base = _field(node, "property"), _field(node, "object")
        if prop is None or base is None or textread.js_identifier(prop) != "read":
            return None
        if base.type == "identifier":
            return f"{textread.js_identifier(base)}.read"
        stream, owner = _field(base, "property") if base.type == "member_expression" else None, _field(base, "object") \
            if base.type == "member_expression" else None
        if stream is None or owner is None or owner.type != "identifier" or textread.js_identifier(stream) not in ("stdout", "stderr"):
            return None
        return f"{textread.js_identifier(owner)}.{textread.js_identifier(stream)}.read"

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

    def _callback(self, call: Any) -> tuple[Any | None, bool]:
        """`(function, given)` of the callback of an `exec` or `execFile` call: the function (an inline one, or a function of the
        file the last argument names) and whether the call has a callback argument at all, one the reader may not know (a name
        no function of the file has, a member, a call)."""
        function = _field(call, "function")
        callee = (self.callee(function) if function is not None else None) or ""
        arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
        if callee.rsplit(".", 1)[-1] not in ("exec", "execFile") or len(arguments) < 2:
            return None, False
        last = arguments[-1]
        if last.type in ("arrow_function", "function_expression", "function"):
            return last, True
        if last.type == "identifier" and textread.js_identifier(last) in self.functions:
            return self.functions[textread.js_identifier(last)], True
        return None, last.type not in ("object", "array", "string", "template_string", "number", "null", "undefined", "true", "false")

    def _callback_bindings(self, call: Any) -> list[Binding]:
        """The second and third parameter of the callback of an `exec` or `execFile` call hold the stdout and the stderr (X4): each
        is bound to the call's whole value, over the body of the callback. A later parameter that is a rest, a pattern or has a
        default is bound by every name it holds, and the `arguments` object by its own name when the body reads it, since the
        output may be held under any of them."""
        function, _given = self._callback(call)
        parameters = _field(function, "parameters") if function is not None else None
        body = _field(function, "body") if function is not None else None
        if parameters is None or body is None:
            return []
        names: set[str] = set()
        for index, kid in enumerate(textread.kids(parameters)[1:], start=1):
            pattern = _field(kid, "pattern") if kid.type in ("required_parameter", "optional_parameter") else kid
            if pattern is not None and pattern.type == "identifier" and kid.type != "optional_parameter":
                if index <= 2:
                    names.add(textread.js_identifier(pattern))
            else:
                names |= set(self.refs(kid))
        if "arguments" in self.refs(body):
            names.add("arguments")
        scope = textlink.scope_of([body])
        found: list[Binding] = []
        for name in sorted(names):
            found.extend([Binding(name, function, scope, "param"), *self.derived(name, scope, "param")])
        return found

    def _handlers(self, binding: Binding) -> list[Binding]:
        """`NAME.stdout.on("data", (chunk) => ...)` and `NAME.stderr.once(...)` of a name that holds a spawned process, and `stdout.on(...)`
        of the name `stdout` or `stderr` that holds it (a destructured stream): the first parameter of the handler (an inline function,
        or a function of the file) holds the stream's data (X4). A handler with no parameter, and a `readable` handler, read the data
        with `.read()`: the name is bound over the handler's body too, where a read of it is the data (N4)."""
        found: list[Binding] = []
        if self._streamed is None:  # one pass for every name: the identifiers that are the object of `.stdout` or `.stderr`
            self._streamed = {}
            for node in self._each():
                if node.type == "identifier" and self._up(node) is not None and self._up(node).type == "member_expression" \
                        and _field(self._up(node), "object") == node and _field(self._up(node), "property") is not None:
                    member = textread.js_identifier(_field(self._up(node), "property"))
                    if member in ("stdout", "stderr"):
                        self._streamed.setdefault(textread.js_identifier(node), []).append((node, False))
                    elif member in JS_EVENT_METHODS and textread.js_identifier(node) in ("stdout", "stderr"):
                        self._streamed.setdefault(textread.js_identifier(node), []).append((node, True))
        for use, direct in self._streamed.get(binding.name, ()):
            self._tick()
            if binding.scope.unit_at(use.start_byte, use.end_byte) is None:
                continue
            stream = use if direct else self._up(use)
            method = self._up(stream) if stream is not None else None
            call = self._up(method) if method is not None else None
            if stream is None or (not direct and (stream.type != "member_expression" or _field(stream, "object") != use
                                                  or textread.js_identifier(_field(stream, "property")) not in ("stdout", "stderr"))) \
                    or method is None or method.type != "member_expression" or _field(method, "object") != stream \
                    or textread.js_identifier(_field(method, "property")) not in JS_EVENT_METHODS \
                    or call is None or call.type != "call_expression" or _field(call, "function") != method:
                continue
            arguments = textread.kids(_field(call, "arguments")) if _field(call, "arguments") is not None else []
            handler = arguments[-1] if len(arguments) >= 2 else None
            if handler is not None and handler.type == "identifier":
                handler = self.functions.get(textread.js_identifier(handler))
            parameters = _field(handler, "parameters") if handler is not None else None
            first = _field(handler, "parameter") if handler is not None else None  # an arrow function of one bare parameter
            first = first if first is not None else (textread.kids(parameters)[:1] or [None])[0] if parameters is not None else None
            body = _field(handler, "body") if handler is not None else None
            if body is None:
                continue
            scope = textlink.scope_of([body])
            event = textread.js_string(arguments[0]) if arguments else None
            if first is None or event == "readable":
                if event is None or event in ("readable", "data"):
                    if event is None or not self._only_reads(body, binding.name, direct):
                        # an event the reader cannot read may be any: the name is the data, as before; and so is a handler that
                        # reaches the process by any other way than a read it knows (E7: `c['stdout'].read()`, `s = c.stdout`)
                        found.append(Binding(binding.name, handler, scope, "param"))
                        for alias, stream in self._aliases(body, binding.name, direct):  # `const s = c.stdout`: s and s.read()
                            held = [alias, f"{alias}.read"] if stream else [alias, f"{alias}.stdout.read", f"{alias}.stderr.read"]
                            found.extend(Binding(name, handler, scope, "param") for name in held)
                    reads = [f"{binding.name}.read"] if direct else [f"{binding.name}.stdout.read", f"{binding.name}.stderr.read"]
                    for read in reads:  # B3: a handler without a parameter reads its data with `.read()`, and that read is the data
                        found.extend([Binding(read, handler, scope, "param"), *self.derived(read, scope, "param")])
                # any other event of a handler with no parameter (`end`, `close`, `error`) holds no data of the process
            for name in sorted(self.refs(first)) if first is not None else []:
                found.extend([Binding(name, handler, scope, "param"), *self.derived(name, scope, "param")])
        return found

    def _aliases(self, body: Any, name: str, direct: bool) -> list[tuple[str, bool]]:
        """E7: `(alias, stream)` for each name a handler's body binds to the process held in `name` (`const p = c`) or to one of
        its streams (`const s = c.stdout`, or `const s = stdout` of a destructured stream): `stream` says which, one level only."""
        found: list[tuple[str, bool]] = []
        for inner in self._walk(body):
            if inner.type == "variable_declarator":
                target, value = _field(inner, "name"), _field(inner, "value")
            elif inner.type == "assignment_expression":
                target, value = _field(inner, "left"), _field(inner, "right")
            else:
                continue
            if target is None or value is None or target.type != "identifier":
                continue
            if value.type == "identifier" and textread.js_identifier(value) == name:
                found.append((textread.js_identifier(target), direct))
            elif not direct and value.type == "member_expression" and _field(value, "object") is not None \
                    and _field(value, "object").type == "identifier" and textread.js_identifier(_field(value, "object")) == name \
                    and _field(value, "property") is not None and textread.js_identifier(_field(value, "property")) in ("stdout", "stderr"):
                found.append((textread.js_identifier(target), True))
        return found

    def _only_reads(self, body: Any, name: str, direct: bool) -> bool:
        """E7: whether every reference to `name` in a handler's body is a read the reader knows (`NAME.stdout.read()`,
        `NAME.stderr.read()`, or `NAME.read()` of a stream held in the name) or a member of the process that holds no data
        (`pid`, `exitCode`, `killed`, `signalCode`, `connected`). Only then does the read alone stand for the data."""
        for inner in self._walk(body):
            if inner.type not in ("identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern") \
                    or textread.js_identifier(inner) != name:
                continue
            member = self._up(inner)
            if inner.type != "identifier" or member is None or member.type != "member_expression" or _field(member, "object") != inner \
                    or _field(member, "property") is None:
                return False
            prop = textread.js_identifier(_field(member, "property"))
            if not direct and prop in ("pid", "exitCode", "killed", "signalCode", "connected"):
                continue
            read = member if direct else self._up(member)
            if not direct and prop not in ("stdout", "stderr"):
                return False
            if direct and prop != "read":
                return False
            if not direct and (read is None or read.type != "member_expression" or _field(read, "object") != member
                               or _field(read, "property") is None or textread.js_identifier(_field(read, "property")) != "read"):
                return False
            call = self._up(read)
            if call is None or call.type != "call_expression" or _field(call, "function") != read:
                return False
        return True

    def value_unused(self, form: Form) -> bool:
        """Whether nothing is done with the value of the call that is `form`: it stands alone as a statement, and it has no callback
        that takes its output (a callback the reader can read, whose parameters for the output are not given, takes none)."""
        parent = self._up(form.node)
        while parent is not None and parent.type in ("await_expression", "parenthesized_expression"):
            parent = self._up(parent)
        if parent is None or parent.type != "expression_statement":
            return False
        function = _field(form.node, "function")
        if self._promisified(function) is not None and not self._promisified_proven(function):
            return False  # a promisified call that the imports do not prove is unsure: an `await` that keeps nothing is no proof (B2)
        function, given = self._callback(form.node)
        return not self._callback_bindings(form.node) if function is not None else not given

    def bindings_of(self, form: Form) -> list[Binding]:
        self._tick()
        unit = self._unit(form.node)
        found: list[Binding] = self._callback_bindings(form.node) if isinstance(form, CallForm) else []
        child = form.node
        holder = unit.parent  # as in the Python reader: a fresh node object, read once
        passed = False  # the form went into a call that is neither a copy nor followed: an assignment above it proves nothing
        for parent in self._ancestors(form.node):
            if parent is holder:
                break
            if parent.type in ("variable_declarator", "assignment_expression") and _field(parent, "value" if parent.type
                                                                                         == "variable_declarator" else "right") \
                    is not None and self._within(child, _field(parent, "value" if parent.type == "variable_declarator" else "right")):
                target = _field(parent, "name") or _field(parent, "left")
                for name in sorted(self.refs(target)) if target is not None else []:
                    tail = self.tail_after(unit)
                    found.append(Binding(name, unit, tail, "assign", passed))
                    found.extend(replace(binding, passed=passed) for binding in self.derived(name, tail))
                    for call in self._receiver_calls(name) if len(tail) else []:  # `entries.forEach(([k, v]) => ...)` after it
                        if tail.first_start <= call.start_byte and call.end_byte <= tail.last_end:
                            found.extend(self._callback_params(call))
            elif parent.type == "for_in_statement" and _field(parent, "right") is not None \
                    and self._within(child, _field(parent, "right")):
                found.extend(self._loop(parent))
            elif parent.type == "arguments" and self._up(parent) is not None and self._up(parent).type == "call_expression":
                followed = self._param(self._up(parent), child)
                found.extend(followed)
                function = _field(self._up(parent), "function")
                callee = (self.dotted(function) or "") if function is not None else ""
                if callee == "Array.from" and textread.kids(parent)[:1] == [child]:
                    found.extend(self._callback_params(self._up(parent)))
                if not followed and callee not in JS_COPIES:
                    passed = True
            elif parent.type == "call_expression" and child.type == "member_expression" and _field(parent, "function") == child:
                found.extend(self._callback_params(parent))  # the form is the receiver of `.forEach(fn)`, `.reduce(fn, init)`, ...
            child = parent
        if isinstance(form, CallForm):  # the data events of a spawned process that is kept in a name
            for binding in [kept for kept in found if kept.kind == "assign" and not kept.passed]:
                found.extend(self._handlers(binding))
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
            parent = self._up(node)
            if parent is None or (parent.type in ("variable_declarator", "for_in_statement") and _field(parent, "name") == node) \
                    or parent.type in ("formal_parameters", "function_declaration"):
                continue
            if (parent.type in ("rest_pattern", "array_pattern", "object_pattern") or (
                    parent.type == "assignment_pattern" and _field(parent, "left") == node)) and self._in(node, ("formal_parameters",)):
                continue  # a name a parameter pattern declares is no use of it
            shape = "named_variable" if parent.type in ("member_expression", "subscript_expression") \
                and _field(parent, "object") == node and textread.js_identifier(node) not in self.value_names else None
            found.setdefault(textread.js_identifier(node), []).append((node, drop(shape)))
        return found


# --- shell ---------------------------------------------------------------------------------------------------------------------

# A shell fed its script on standard input (spec 5.2): the option walk of a shell runner. Short letters that take no value, the
# letters that take the next word, the long options with and without a value; anything else is read as standard input (fail closed).
_STDIN_FLAGS = frozenset("abefhiklmnprstuvxBCDEHILPTZ")
_STDIN_VALUE_LETTERS = frozenset("oO")
_STDIN_LONG_FLAGS = frozenset(("norc", "noprofile", "login", "posix", "restricted", "verbose", "debugger", "dump-strings",
                               "dump-po-strings", "noediting", "nolineediting", "pretty-print", "no-rcs", "no-profile"))
_STDIN_LONG_VALUES = frozenset(("rcfile", "init-file"))
_STDIN_OPERANDS = frozenset(("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"))
_HEREDOC_ESCAPE = re.compile(r"\\([$`\\\n])")  # what an unquoted heredoc resolves: `\$`, `` \` ``, `\\` and `\<newline>`
_ECHO_OPTIONS = re.compile(r"-[neE]+")
_PRINTF_PARTS = re.compile(r"(%%|%[sb])")


def _has_expansion(node: Any) -> bool:
    """Whether a double-quoted string holds an expansion or a substitution (anything but its text and escapes)."""
    return any(kid.type not in ('"', "string_content", "escape_sequence") for kid in node.children)


class ShellAdapter(_Metered, textlink.Adapter):
    """The bash tree (also zsh, ksh and `sh` text, and every fenced shell block, Makefile recipe and Dockerfile `RUN`)."""

    lang = "bash"

    def __init__(self, root: Any, meter: Any, path: str, shadowed: frozenset[str] = frozenset(), streams: Streams = INHERITED,
                 aids: Aids | None = None) -> None:
        super().__init__(root)
        self._meter, self._where, self._aids = meter, path, aids
        self.streams: dict[tuple[int, int], Streams] = {}  # `sh -c`, `bash -c`, `eval`: where the streams of the literal command go
        # where the output of a top-level command goes: `print` (the terminal), or `captured` or `discarded` when the text is a
        # literal command of a call whose stdout does not reach the terminal; and what the stderr of the text is
        self._top = {"captured": "captured", "discarded": "discarded"}.get(streams.stdout, "print")
        self._err = streams.stderr
        self.nodes = list(textread.descendants(root, meter=meter, path=path))
        self.shadowed = shadowed  # filter names a function, alias or `PATH` change of the package may replace (spec 5.4)
        self.nested: list[tuple[Any, str]] = []
        self.doubtful: set[tuple[int, int]] = set()  # the nested commands read behind a name the reader cannot resolve (X2)
        self.loop_keys: list[tuple[Any, frozenset[str]]] = []
        self._captured: dict[int, str] = {}
        self._pipe_last: dict[int, Any] = {}
        self._walk_cut = False
        self.cut_runners: list[Any] = []  # the shell runners whose piped script lies past STAGE_WALK_MAX stages
        self._refs_memo: dict[int, frozenset[str]] = {}  # spec 6: the names read and assigned under each node, found once
        self._assigned_memo: dict[int, frozenset[str]] = {}
        self._routing: dict[int, tuple[dict[int, str], dict[int, tuple[str, str]]]] = {}
        self._call_sites: dict[str, list[Any]] | None = None  # E5: the commands that may call each name, found once
        self._call_unknown = False  # E5: a command whose name the reader cannot resolve stands in the text
        text = textread.text(root)
        self._net_fds = self._net_closure(text)  # descriptors the text opens on the network, and each copy of one (X1, N6)
        self._net_named = _NET_NAMED_FD.search(text) is not None  # `exec {fd}<>/dev/tcp/...`: a descriptor chosen at run time
        self._holder: dict[int, Any] = {}  # the node that holds each redirect, read going down: `node.parent` walks up from the root
        self._proc_holders: set[int] = set()  # the holders of a redirect that reads `/proc/.../environ`, found once going down
        for node in self._each():
            if node.type in _REDIRECT_HOLDERS:
                for kid in node.children:
                    if kid.type == "file_redirect":
                        self._holder[kid.id] = node
                        destination = _field(kid, "destination")
                        if destination is not None and PROC_ENVIRON.match(textread.sh_value(destination) or ""):
                            body = _field(node, "body") if node.type == "redirected_statement" else None
                            self._proc_holders.update((node.id,) if body is None else (node.id, body.id))  # and the command it holds
            if node.type in ("command", "declaration_command"):
                self._command(node)
            elif node.type == "file_redirect":
                self._redirect(node)
        self._nulls()
        self._upgrade()
        self._carry()
        self._calls()

    def _net_closure(self, text: str) -> frozenset[int]:
        """The descriptors the text opens on `/dev/tcp` or `/dev/udp` and the descriptors it copies from one of those, however long the
        chain and in whatever order its lines stand (a copy only adds: a descriptor that is not named here is a write)."""
        copies: dict[int, list[int]] = {}
        for target, dup, path in _FD_COPY.findall(text):
            self._tick()
            copies.setdefault(int(dup or path), []).append(int(target))
        found = {int(number) for number in _NET_FD.findall(text)}
        pending = list(found)
        while pending:
            self._tick()
            for target in copies.get(pending.pop(), ()):
                if target not in found:
                    found.add(target)
                    pending.append(target)
        return frozenset(found)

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
        if name in ("printenv", "env") and any(w is None and ELEMENT in textread.text(arg) for w, arg in zip(words, cmd.args, strict=True)):
            return "whole", None  # X12: an element of a spawn array the reader cannot name may be no name, or an option: the whole form, toward U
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
        return node.id in self._proc_holders

    def _carry(self) -> None:
        """N5: a form inside a group, a loop or a branch is in a unit of its own, so the sinks of the statement that encloses it (the
        redirects of `{ env; } > f`, the other stages of `{ env; } | curl`, the command that holds `$( { env; } )`) are not in its
        unit. Each of them is added as a sink of the form too, so the two are linked as they are for a form that stands alone in
        the statement. The walk ends at the function whose body holds the form: the reader does not follow a call into it (the
        redirect of its definition and those of its calls are added by `_functions`), and at an assignment or a declaration: the
        value goes into the variable, which `bindings_of` follows, and not to the redirects and pipes of the groups around it (A3).
        The sinks are indexed once by position, before any is added, and what an enclosing pipeline or redirect carries is computed
        once for each of them (A4), so each form costs the length of the walk and not the file."""
        at: dict[tuple[int, int], list[Sink]] = {}
        for sink in self.sinks:
            at.setdefault((sink.node.start_byte, sink.node.end_byte), []).append(sink)
        order = sorted(at)
        starts = [start for start, _end in order]
        piped: dict[tuple[int, int], list[Sink]] = {}    # (pipeline, the stage that holds the form) -> the sinks of the other stages
        redirected: dict[int, list[Sink]] = {}            # redirected statement -> the sinks of its redirects
        referenced: dict[int, frozenset[str]] = {}        # E1: a group -> the names its text expands (`$x`, `${x`)
        for form in [form for form in self.forms if form.drop is None]:
            self._tick()
            crossed, child, carried = False, form.node, []
            # E1 (add-only): the walk stops at an assignment (A3), and goes on past it only for the groups that read the name it
            # binds; a form whose output a redirect puts on fd 2 inside the substitution leaves the substitution, as before A3
            descriptor, leaves, bound = 1, False, None
            for parent in self._ancestors(form.node):
                kind = parent.type
                if kind == "function_definition":  # A5: what the definition redirects is what its body writes, at every call
                    carried += [sink for kid in parent.children if kid.type == "file_redirect"
                                for sink in at.get((kid.start_byte, kid.end_byte), [])]
                if kind in ("program", "function_definition"):
                    break
                if kind in ("command_substitution", "process_substitution") and bound is None and not leaves:
                    leaves = descriptor == 2
                elif kind == "redirected_statement" and bound is None and _field(parent, "body") == child:
                    where = self._routes(parent)[0][descriptor]
                    descriptor = 2 if where == "err" else 1 if where == "out" else descriptor
                if kind in ("variable_assignment", "declaration_command") and not leaves:
                    if bound is not None:
                        child = parent
                        continue
                    name = _field(parent, "name") if kind == "variable_assignment" else None
                    if name is None:
                        break
                    bound = textread.text(name)
                if textread.list_child("bash", parent, child):
                    crossed = True
                elif bound is not None and kind in ("pipeline", "redirected_statement") \
                        and not self._expands(parent, bound, referenced):
                    pass  # E1: a group that never reads the variable takes nothing of the form
                elif crossed and kind == "pipeline":
                    held = piped.get((parent.id, child.id))
                    if held is None:
                        held = piped[(parent.id, child.id)] = []
                        for key in order[bisect_left(starts, parent.start_byte):bisect_right(starts, parent.end_byte)]:
                            self._tick()
                            if key[1] <= parent.end_byte and not (child.start_byte <= key[0] and key[1] <= child.end_byte):
                                held += at[key]
                    carried += held
                elif crossed and kind == "redirected_statement" and _field(parent, "body") == child:
                    held = redirected.get(parent.id)
                    if held is None:
                        held = redirected[parent.id] = [sink for kid in parent.children if kid.type == "file_redirect"
                                                        for sink in at.get((kid.start_byte, kid.end_byte), [])]
                    carried += held
                elif crossed and kind == "command" and bound is None:
                    carried += at.get((parent.start_byte, parent.end_byte), [])
                child = parent
            if not carried:
                continue
            have = {sink.kind for sink in at.get((form.node.start_byte, form.node.end_byte), [])}
            for sink in sorted(carried, key=lambda kept: isinstance(kept, DoubtfulSink)):  # a certain sink before a doubtful one
                if sink.kind not in have:
                    have.add(sink.kind)
                    self.sinks.append(replace(sink, node=form.node))

    def _expands(self, group: Any, name: str, memo: dict[int, frozenset[str]]) -> bool:
        """E1: whether the text of `group` expands the variable `name` anywhere (`$x`, `${x`, `${#x`, `${!x`), read once per group."""
        names = memo.get(group.id)
        if names is None:
            self._tick()
            names = memo[group.id] = frozenset(re.findall(r"\$(?:\{[#!]?)?([A-Za-z_]\w*)", textread.text(group)))
        return name in names

    def _calls(self) -> None:
        """A5 (add-only): the redirects of a statement that calls a function by its plain name (`f > /dev/tcp/h/80`) are sinks of
        the forms in the body of the function (the reader does not follow the call, spec 3.3, so its own reading of the body knows
        nothing of them). One sink of each kind is kept for each name, the certain one first, so a form costs no more than the
        walk to its function."""
        at: dict[tuple[int, int], list[Sink]] = {}
        for sink in self.sinks:
            at.setdefault((sink.node.start_byte, sink.node.end_byte), []).append(sink)
        calls: dict[str, dict[str, Sink]] = {}
        for node in self._each():
            body = _field(node, "body") if node.type == "redirected_statement" else None
            name = _field(body, "name") if body is not None and body.type == "command" else None
            word = textread.sh_value(name) if name is not None else None
            if not word:
                continue
            for kid in node.children:
                if kid.type == "file_redirect":
                    for sink in at.get((kid.start_byte, kid.end_byte), []):
                        held = calls.setdefault(word, {})
                        if sink.kind not in held or (isinstance(held[sink.kind], DoubtfulSink) and not isinstance(sink, DoubtfulSink)):
                            held[sink.kind] = sink
        if not calls:
            return
        for form in [form for form in self.forms if form.drop is None]:
            self._tick()
            for parent in self._ancestors(form.node):
                if parent.type == "function_definition":
                    held = calls.get(textread.text(_field(parent, "name")) if _field(parent, "name") is not None else "", {})
                    have = {sink.kind for sink in at.get((form.node.start_byte, form.node.end_byte), [])}
                    self.sinks.extend(replace(sink, node=form.node) for kind, sink in held.items() if kind not in have)
                    break

    def _nulls(self) -> None:
        """`to_null` (spec 3.3): a form whose output, once the redirects of the statements that enclose it are applied left to right
        (its own, then those of the group, the loop or the branch it stands in, N5), ends in `/dev/null`, or in the stderr nobody
        reads (X5)."""
        for form in self.forms:
            if form.drop is None:
                state = self._state(form.node)
                if state == "stderr" and self._err == "discarded" and self._called_elsewhere(form.node):
                    continue  # E5: a call of the function that holds the form may route its stderr anywhere: the calls come first
                if state == "null" or (state == "stderr" and self._err == "discarded"):
                    form.drop = drop("to_null")

    def _called_elsewhere(self, node: Any) -> bool:
        """E5: whether `node` stands in the body of a function that the text calls in a statement whose stderr does not end in the
        stderr nobody reads or in `/dev/null` (`f 2>/dev/tcp/h/80`, `f 2>&1`, `{ f; } 2>log`): the redirects of the calls are
        applied before those of the definition and of the body, so the stderr state of the text alone proves nothing there. A
        call inside a function body, or one the reader cannot place, is never proof of a drop. It fails closed: a call is found by
        its plain name and by the name a wrapper runs (`command f`, `exec f`, `sudo f`, ...), a word of what `eval` or a shell
        runner is given counts as a call of that name, and a command whose name the reader cannot resolve (`$x`, `"$(...)"`) may
        be any function, so none is proven dropped."""
        function = next((parent for parent in self._ancestors(node) if parent.type == "function_definition"), None)
        name = _field(function, "name") if function is not None else None
        if name is None:
            return False
        if self._call_sites is None:
            self._call_sites = {}
            for inner in self._each():
                if inner.type != "command":
                    continue
                word = _field(inner, "name")
                found = {textread.sh_value(word) if word is not None else None}
                cmd = self.command(inner)
                if cmd is None or cmd.unknown or cmd.name is None or None in found:
                    self._call_unknown = True  # a name the reader cannot resolve may be the function
                    continue
                found.add(cmd.name)
                if cmd.name == "eval" or cmd.name in SHELL_COMMAND_RUNNERS:  # `eval f`, `sh -c 'f'`: each word may be a call
                    found.update(re.findall(r"[^\s;&|()<>'\"`$]+", " ".join(w if w is not None else textread.text(a)
                                                                           for w, a in zip(cmd.words, cmd.args, strict=True))))
                for value in found:
                    self._call_sites.setdefault(value or "", []).append(inner)
        if self._call_unknown:
            return True
        for call in self._call_sites.get(textread.text(name), ()):
            self._tick()
            if any(parent.type == "function_definition" for parent in self._ancestors(call)):
                return True
            if self._state(call, 2) not in ("stderr", "null"):
                return True
        return False

    def _command(self, node: Any) -> None:
        cmd = self.command(node)
        if cmd is None:
            return
        if cmd.unknown or cmd.name is None:  # X2: a name the reader cannot resolve is still read, toward U
            self._opaque(node, cmd)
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
        c_option = next((i for i, w in enumerate(cmd.words) if w is not None and re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", w)), None)
        if cmd.name in SHELL_COMMAND_RUNNERS and c_option is not None:  # `-c` or a cluster that holds it, `-ec` (as `_runner_literal`)
            if c_option + 1 < len(cmd.args):
                literal = textread.sh_value(cmd.args[c_option + 1])
        elif cmd.name == "eval" and cmd.args:
            literal = " ".join(w for w in cmd.words if w is not None) if all(w is not None for w in cmd.words) else None
        if literal is not None:
            self._nest(node, literal, state)
        else:  # spec 5.2: the script comes on standard input, from a literal producer or a literal process substitution
            for script in self._script_texts(node, cmd, c_option):
                self._nest(node, script, state)
        if state == "print" or (state == "stderr" and self._err == "print"):
            self.sinks.append(Sink(node, "print", cmd.name))
        if self._net_terminal(state):  # N6: the text opened fd 1 on the network (`exec 1<>/dev/tcp/...`): the terminal is the peer
            self.sinks.append(Sink(node, "send", cmd.name))
        if cmd.name in SHELL_PRINT:
            self.sinks.append(Sink(node, "print", cmd.name))
        if cmd.name == "tee" and [w for w in cmd.words if w and not w.startswith("-")]:
            self.sinks.append(Sink(node, "write", "tee"))
        if self._is_send(node):
            self.sinks.append(Sink(node, "send", cmd.name))

    def _nest(self, node: Any, literal: str, state: str, doubtful: bool = False) -> None:
        """A literal command handed to a shell runner: it is read as a source of its own (one level), and where its stdout goes
        into the shell (a substitution, a pipeline stage that is not the last) it is the whole call's stream, not the terminal's."""
        self.nested.append((node, literal))
        if doubtful:
            self.doubtful.add((node.start_byte, node.end_byte))
        if state in ("captured", "piped"):
            self.streams[(node.start_byte, node.end_byte)] = Streams("captured", self._err)

    # -- spec 5.2: a shell fed its script on standard input
    def _script_texts(self, node: Any, cmd: Cmd, c_option: int | None) -> list[str]:
        """The literal scripts a command hands to a shell that the reader can read (spec 5.2), each read one level as `sh -c` is: the
        text of a heredoc or a here-string on a shell runner, the literal output of the producer piped into it, a literal process
        substitution it or `source` is given, and the literal output of the `$(P)` of `eval "$(P)"` and `sh -c "$(P)"`. A script that
        is not literal (a file, `curl -s URL`, a variable) is not read here and not claimed."""
        self._tick()
        name = cmd.name
        if name == "eval":
            return self._substituted(cmd.args[0], True) if len(cmd.args) == 1 else []
        if name in ("source", "."):
            return self._process_texts(cmd.args[0]) if cmd.args else []
        if name not in SHELL_COMMAND_RUNNERS:
            return []
        if c_option is not None:  # `-c "$(P)"`
            return self._substituted(cmd.args[c_option + 1], False) if c_option + 1 < len(cmd.args) else []
        kind, index = self._stdin_walk(cmd.words, cmd.args)
        if kind == "operand":
            return self._process_texts(cmd.args[index]) if index < len(cmd.args) else []
        redirect = self._stdin_redirect(node)
        if redirect is not None:
            text = self._redirect_text(redirect)
            return [] if text is None else [text]
        self._walk_cut = False
        previous = self._previous_stage(node)
        found = self._produced(previous) if previous is not None else []
        if self._walk_cut:  # the walk back stopped at STAGE_WALK_MAX: the script is unknown, reported (U) at the runner
            self.cut_runners.append(node)
        return found

    @staticmethod
    def _stdin_walk(words: list[str | None], args: list[Any]) -> tuple[str, int]:
        """`("stdin", index)` when the runner reads its script from standard input, `("operand", index)` when the first operand
        (the script file or a process substitution) is at `index`: the options are walked as the shell walks them, an option that
        is not known or a word that cannot be resolved before the operands reads standard input (spec 5.2)."""
        index, count, positional = 0, len(words), False
        while index < count:
            word = words[index]
            if word is None:
                if args[index].type == "process_substitution":
                    break
                return "stdin", index
            if word == "--":
                index += 1
                break
            if word == "-" or len(word) < 2 or word[0] not in "-+":
                break
            if word.startswith("--"):
                option, equals, _value = word[2:].partition("=")
                if option in _STDIN_LONG_VALUES:
                    index += 1 if equals else 2
                elif option in _STDIN_LONG_FLAGS:
                    index += 1
                else:
                    return "stdin", index
                continue
            needs = 0
            for letter in word[1:]:
                if letter in _STDIN_VALUE_LETTERS:
                    needs += 1
                elif letter in _STDIN_FLAGS:
                    positional = positional or (letter == "s" and word[0] == "-")
                else:
                    return "stdin", index
            index += 1 + needs
        if positional or index >= count:
            return "stdin", index
        if words[index] in _STDIN_OPERANDS:
            return "stdin", index
        return "operand", index

    def _stdin_redirect(self, node: Any) -> Any | None:
        """The redirect that decides what the command reads on standard input: the last of its heredocs, here-strings and `<` files
        (a `<` file is data, so its node stands for "not literal"). A heredoc is attached to the statement that holds the command
        (the tree puts it on the `redirected_statement`, on the last stage when the body is a pipeline)."""
        found = [kid for kid in node.children if kid.type in ("herestring_redirect", "file_redirect")]
        parent = self._up(node)
        if parent is not None and parent.type == "pipeline":
            holder = self._up(parent)
            stages = [kid for kid in parent.children if kid.is_named]
            if holder is not None and holder.type == "redirected_statement" and stages and stages[-1].id == node.id:
                found += [kid for kid in holder.children if kid.type in ("heredoc_redirect", "file_redirect")]
        elif parent is not None and parent.type == "redirected_statement":
            found += [kid for kid in parent.children if kid.type in ("heredoc_redirect", "file_redirect")]
        chosen = None
        for kid in sorted(found, key=lambda each: each.start_byte):
            if kid.type == "file_redirect":
                match = re.match(r"\s*(\d*)\s*<(?!<)", textread.text(kid))
                if match is None or match.group(1) not in ("", "0"):
                    continue  # an output redirect, or an input redirect of another descriptor
            elif any(sub.type == "file_descriptor" and textread.text(sub) != "0" for sub in kid.children):
                continue
            chosen = kid
        return chosen

    def _redirect_text(self, redirect: Any) -> str | None:
        """The text a heredoc or a here-string gives (spec 5.2); None for a `<` file or a form the reader cannot take."""
        if redirect.type == "heredoc_redirect":
            body = next((kid for kid in redirect.children if kid.type == "heredoc_body"), None)
            start = next((kid for kid in redirect.children if kid.type == "heredoc_start"), None)
            if start is None:
                return None
            text = textread.text(body) if body is not None else ""
            if any(kid.type == "<<-" for kid in redirect.children):  # `<<-` strips the leading tabs of every line
                text = "\n".join(line.lstrip("\t") for line in text.split("\n"))
            if any(letter in textread.text(start) for letter in "'\"\\"):
                return text  # a quoted delimiter: as written
            return _HEREDOC_ESCAPE.sub(lambda match: "" if match.group(1) == "\n" else match.group(1), text)
        if redirect.type == "herestring_redirect":
            words = [kid for kid in redirect.children if kid.is_named and kid.type != "file_descriptor"]
            if len(words) != 1:
                return None
            word = words[0]
            if word.type == "string" and _has_expansion(word):
                parts = ["" if kid.type == '"' else textread._dq_unescape(textread.text(kid)) if kid.type in ("string_content", "escape_sequence")
                         else textread.text(kid) for kid in word.children]
                return "".join(parts) + "\n"
            value = textread.sh_value(word)
            return (textread.text(word) if value is None else value) + "\n"
        return None

    def _previous_stage(self, node: Any) -> Any | None:
        """The stage that feeds the standard input of `node` through a pipe: the stage before it in its pipeline, and, for the first
        stage the tree puts after a heredoc (`cat <<EOF | bash`), the command that holds the heredoc."""
        current = node
        for _ in range(STAGE_WALK_MAX):
            self._tick()
            parent = self._up(current)
            if parent is None:
                return None
            if parent.type == "pipeline":
                stages = [kid for kid in parent.children if kid.is_named]
                position = next((i for i, kid in enumerate(stages) if kid.id == current.id), 0)
                if position > 0:
                    return self._last_stage(stages[position - 1])
                current = parent
                continue
            if parent.type == "heredoc_redirect" and self._up(parent) is not None and self._up(parent).type == "redirected_statement":
                body = self._up(parent).child_by_field_name("body")
                return None if body is None else self._last_stage(body)
            return None
        self._walk_cut = True
        return None

    @staticmethod
    def _last_stage(stage: Any) -> Any:
        while stage.type == "pipeline":
            named = [kid for kid in stage.children if kid.is_named]
            if not named:
                break
            stage = named[-1]
        return stage

    def _produced(self, stage: Any, depth: int = 0) -> list[str]:
        """The literal text a stage writes to standard output (spec 5.2): `echo` and `printf` of literal words, `cat` of a heredoc or a
        here-string (or of the literal stage before it). Alternatives are given where `echo` of a backslash differs between shells
        (bash keeps it, dash resolves it): both are read. An empty list is a text the reader does not know."""
        self._tick()
        if depth >= STAGE_WALK_MAX:  # a chain of `cat -` stages is followed this far, then the text is not known (U)
            self._walk_cut = True
            return []
        stage = self._last_stage(stage)
        command = stage
        if stage.type == "redirected_statement":
            command = stage.child_by_field_name("body")
            for kid in stage.children:
                if kid.type == "file_redirect" and not re.match(r"\s*2\s*>", textread.text(kid)):
                    return []  # the output of the command goes elsewhere
            if command is None:
                return []
            command = self._last_stage(command)
        if command.type != "command":
            return []
        cmd = self.command(command)
        if cmd is None or cmd.unknown or cmd.name is None or any(word is None for word in cmd.words):
            return []
        words: list[str] = [word for word in cmd.words if word is not None]
        if cmd.name == "echo":
            newline = True
            while words and _ECHO_OPTIONS.fullmatch(words[0]):
                newline = newline and "n" not in words[0]
                escapes = "e" in words[0] and not words[0].endswith("E")
                words = words[1:]
                if escapes:
                    return [textread.ansi_c(" ".join(words)) + ("\n" if newline else "")]
            text = " ".join(words) + ("\n" if newline else "")
            return [text, textread.ansi_c(text)] if "\\" in text else [text]
        if cmd.name == "printf":
            if words and words[0] == "--":
                words = words[1:]
            return [] if not words or words[0].startswith("-") else self._printf(words[0], words[1:])
        if cmd.name == "cat" and all(word == "-" for word in words):
            redirect = self._stdin_redirect(command)
            if redirect is not None:
                text = self._redirect_text(redirect)
                return [] if text is None else [text]
            previous = self._previous_stage(command)
            return self._produced(previous, depth + 1) if previous is not None else []
        return []

    @staticmethod
    def _printf(format_: str, arguments: list[str]) -> list[str]:
        """The output of `printf` whose format holds only literal text, `%%`, `%s` and `%b` (no other conversion is literal)."""
        parts = _PRINTF_PARTS.split(format_)
        if any("%" in part for part in parts[::2]):
            return []
        slots = sum(1 for part in parts[1::2] if part != "%%")
        rounds = 1 if slots == 0 else max(1, -(-len(arguments) // slots))
        out, taken = [], 0
        for _ in range(rounds):
            for position, part in enumerate(parts):
                if position % 2 == 0:
                    out.append(textread.ansi_c(part))
                elif part == "%%":
                    out.append("%")
                else:
                    value = arguments[taken] if taken < len(arguments) else ""
                    taken += 1
                    out.append(value if part == "%s" else textread.ansi_c(value))
        return ["".join(out)]

    def _substituted(self, argument: Any, split: bool) -> list[str]:
        """The literal output of the `$(P)` that is the whole of an argument: `"$(P)"`, or `$(P)` (as `eval` joins its words)."""
        substitution = argument
        if argument.type == "string":
            inner = [kid for kid in argument.children if kid.type != '"']
            if len(inner) != 1:
                return []
            substitution = inner[0]
        elif not split:
            return []
        if substitution.type != "command_substitution":
            return []
        stages = [kid for kid in substitution.children if kid.is_named]
        if len(stages) != 1:
            return []
        out = [text.rstrip("\n") for text in self._produced(stages[0])]
        if argument.type != "string":
            out = [" ".join(text.split()) for text in out]
        return out

    def _process_texts(self, argument: Any) -> list[str]:
        """The literal output of a process substitution `<(P)` (spec 5.2); any other command is remote or unknown text."""
        if argument.type != "process_substitution" or not textread.text(argument).startswith("<("):
            return []
        stages = [kid for kid in argument.children if kid.is_named]
        return self._produced(stages[0]) if len(stages) == 1 else []

    def _opaque(self, node: Any, cmd: Cmd) -> None:
        """A command whose name the reader cannot resolve: behind a wrapper option it does not know (`sudo --zzz ...`, r0:F2), or
        an expansion in the name position (`$X ...`, X2). What remains of it is still read, and never passed over:
        - the words that follow are tried as commands for a whole environment form, which is kept as an uncertain one (U, or Us
          in a sending file), and a shell runner among them (`sh -c`, `bash -c`, `eval`) hands its literal command to the nested
          reading, which reports toward U for the same reason;
        - the sinks of the node are found as for any command: a send is whatever its text says it is, a print or a write is
          doubtful (it may be a command that prints nothing), so a form linked only to it is never high."""
        words, state = cmd.words, self._state(node)
        literal = self._runner_literal(cmd)
        found = None
        for index, word in enumerate(words if literal is None else ()):  # the words of a runner's command are read as its own text
            self._tick()
            if word is None or word.startswith("-") or textread.base_name(word) not in _FORM_NAMES:
                continue
            found = self._form_of(Cmd(node, textread.base_name(word), cmd.args[index + 1:], words[index + 1:], cmd.wrapper))
            if found is None and textread.base_name(word) == "env" and self._env_prints(cmd.args[index + 1:], words[index + 1:]):
                found = ("whole", None)  # N3: `env FOO=1` and `env -u HOME` have no command to run: they print the environment
            if found is not None:
                break
        if found is None and cmd.wrapper == "env" and all(w is not None and w.startswith("-") for w in words):
            found = ("whole", None)
        if found is None and any(PROC_ENVIRON.match(w if w is not None else textread.text(arg)) for w, arg in zip(words, cmd.args, strict=True)):
            found = ("whole", None)  # N3: the path may hold an expansion (`/proc/$PID/environ`) and stands beside a runner's literal too
        if found is None and self._proc_redirect(node):
            found = ("whole", None)
        if found is not None and found[0] == "whole" and found[1] is None:  # a named variable or the names only is no whole form
            self.forms.append(Form(node, "whole", None, "an environment read behind a name the scanner cannot resolve", uncertain=True))
        if literal is not None:
            self._nest(node, literal, state, doubtful=True)
        else:
            for index, word in enumerate(words):  # a runner behind a name or an option the reader does not know (spec 5.2, fail closed)
                if word is not None and textread.base_name(word) in SHELL_COMMAND_RUNNERS:
                    rest = Cmd(node, textread.base_name(word), cmd.args[index + 1:], words[index + 1:], cmd.wrapper)
                    for script in self._script_texts(node, rest, None):
                        self._nest(node, script, state, doubtful=True)
                    break
        names = {textread.base_name(w) for w in words if w is not None and not w.startswith("-")}
        if state == "print" or (state == "stderr" and self._err == "print") or names & SHELL_PRINT:
            self.sinks.append(DoubtfulSink(node, "print", cmd.wrapper))
        if "tee" in names and [w for w in words if w and not w.startswith("-")][1:]:
            self.sinks.append(DoubtfulSink(node, "write", "tee"))
        if self._net_terminal(state):  # A7: the same reading as for a command whose name is known
            self.sinks.append(Sink(node, "send", cmd.wrapper))
        if self._is_send(node):
            self.sinks.append(Sink(node, "send", cmd.wrapper))

    def _net_terminal(self, state: str) -> bool:
        """A7: whether the output of a command that goes to the terminal (`print`) goes to the network, because the text opened fd 1 on
        `/dev/tcp` or `/dev/udp` (N6). One reading for a command whose name is known and for one that is not."""
        return state == "print" and 1 in self._net_fds

    def _standard(self, number: int, fds: dict[int, str]) -> str:
        """A7: the target a redirect gives a copy of descriptor `number` (see `_routes`): what the statement made of it, and for a
        standard descriptor that the text opened on the network, that descriptor as it was given (`fdN`, a send), whether the
        redirect names it as `>&N`, as `/dev/fd/N` or `/proc/self/fd/N` or as `/dev/stdin`, `/dev/stdout` or `/dev/stderr`."""
        tag = fds.get(number, f"fd{number}")
        if number <= 2 and number in self._net_fds and tag == ("in", "out", "err")[number]:
            return f"fd{number}"  # N6
        return tag

    @staticmethod
    def _env_prints(args: list[Any], words: list[str | None]) -> bool:
        """Whether an `env` with these words after it runs no command, so it prints the environment: its options, the values of
        those that take one and its assignments are all there is. An option the reader does not know is read as one too (toward U)."""
        index, clears, _spliced_args, spliced_words, unknown = textread._take_options("env", args, words)
        return not clears and (unknown or index >= len(spliced_words))

    @staticmethod
    def _runner_literal(cmd: Cmd) -> str | None:
        """The literal command of the first shell runner among the words of a command the reader cannot resolve: the operand of its
        `-c` (a cluster of short options that holds a `c` counts, `-ec`), or what `eval` is given joined by spaces."""
        for index, word in enumerate(cmd.words):
            name = textread.base_name(word) if word is not None else ""
            if name in SHELL_COMMAND_RUNNERS:
                for after, option in enumerate(cmd.words[index + 1:], index + 1):
                    if option is not None and re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", option):
                        return textread.sh_value(cmd.args[after + 1]) if after + 1 < len(cmd.args) else None
                return None
            if name == "eval":
                rest = cmd.words[index + 1:]
                return " ".join(rest) if rest and all(w is not None for w in rest) else None  # type: ignore[arg-type]
        return None

    def _redirect(self, node: Any) -> None:
        """The sink a redirect makes (spec 3.2, section 25): a write when it opens a file or copies onto a descriptor of 3 or more
        (X1), a send when it opens `/dev/tcp` or `/dev/udp` or copies onto a descriptor the text opened there. A copy onto fd 1 or 2
        and a redirect to `/dev/null` are no sink."""
        holder = self._holder.get(node.id) or self._up(node)
        kind, tag = self._routes(holder)[1].get(node.id, ("", "")) if holder is not None else ("", "")
        if tag == "net":
            if kind == "open":
                self.sinks.append(Sink(node, "send", "redirect"))
        elif tag in ("file", "unknown"):
            if kind == "open":  # a copy of a file that its own redirect opened is the same write
                self.sinks.append(Sink(node, "write", "redirect"))
        elif tag.startswith("fd"):  # a descriptor the statement did not open: the text may have opened it
            net = self._net_named if tag == "fd?" else int(tag[2:]) in self._net_fds
            self.sinks.append(Sink(node, "send" if net else "write", "redirect"))

    def _routes(self, holder: Any) -> tuple[dict[int, str], dict[int, tuple[str, str]]]:
        """`(fds, redirects)` of the statement (or the command) `holder`: where each descriptor of the statement ends once its
        redirects are applied left to right as the shell does (X5, X7), and, for each redirect node, `(how, target)`. A target is
        `out` or `err` (the statement's own stdout and stderr, whatever its surroundings make of them), `in`, `null`, `file`, `net`
        (an opening on /dev/tcp or /dev/udp), `unknown` (a file named by an expansion), `fdN` (descriptor N, as the statement was
        given it) or `fd?` (a descriptor named by an expansion). `how` is `open` for a redirect to a file and `dup` for a copy of a
        descriptor. `/dev/stdout`, `/dev/stderr` and `/dev/fd/N` name the descriptor as it stands when the redirect is made."""
        found = self._routing.get(holder.id)
        if found is not None:
            return found
        fds: dict[int, str] = {0: "in", 1: "out", 2: "err"}
        redirects: dict[int, tuple[str, str]] = {}
        for kid in holder.children:
            if kid.type != "file_redirect":
                continue
            self._tick()
            operator = next((c for c in kid.children if not c.is_named), None)
            destination = _field(kid, "destination")
            if operator is None or destination is None or textread.text(operator).startswith("<"):
                continue
            op = textread.text(operator)
            descriptor = next((c for c in kid.children if c.type == "file_descriptor"), None)
            named = textread.text(descriptor) if descriptor is not None else None
            if named is not None and not named.isdigit():  # a descriptor tree-sitter recovered empty or garbled (`}\\ 2>&1`):
                descriptor, unread = None, True            # it may be stdout or stderr, so the redirect moves both
            else:
                unread = False
            value = textread.sh_value(destination)
            number = re.fullmatch(r"(\d+)-?", value) if op == ">&" and value is not None else None
            targets = [2, 1] if unread or op.startswith("&>") or (op == ">&" and descriptor is None and number is None
                                                                   and value is not None) else \
                [int(textread.text(descriptor)) if descriptor is not None else 1]
            if op == ">&" and number is None and value is None:  # `>&$fd`: a descriptor chosen at run time
                how, tag = "dup", "fd?"
            elif number is not None:
                how = "dup"
                source = int(number.group(1))
                tag = self._standard(source, fds)
            else:
                how, tag = "open", self._target(value, fds)
            for fd in targets:
                fds[fd] = tag
            redirects[kid.id] = (how, tag)
        found = self._routing[holder.id] = (fds, redirects)
        return found

    def _target(self, path: str | None, fds: dict[int, str]) -> str:
        """The target a redirect to the file `path` gives a descriptor (see `_routes`); None is a file named by an expansion."""
        if path is None:
            return "unknown"
        if path == "/dev/null":
            return "null"
        if path.startswith(("/dev/tcp/", "/dev/udp/")):
            return "net"
        named = _FD_PATH.match(path)
        number = int(named.group(1)) if named is not None else _STREAM_NAMES.get(path)
        return self._standard(number, fds) if number is not None else "file"

    def _state(self, node: Any, descriptor: int = 1) -> str:
        """Where a command's output goes: `print` (the terminal), `piped` (into a later stage), `captured` (a substitution or an
        assignment), `stderr` (a redirect to the standard error), `null` (a redirect to /dev/null) or `file` (any other redirect,
        judged by `_redirect`). The walk goes up through every group, loop and branch that encloses the command (N5): its output is
        the output of the statement it stands in, whatever redirect or pipe that statement has. A function body is the exception: it
        runs where it is called, and the reader does not follow the call; the redirects of its definition are applied to it (A5).
        An output that a redirect put on the standard error goes on as the standard error of the statements around it (A6): it
        is what `2>&1` makes of it, a pipe does not take it, and only the outermost route of descriptor 2 decides where it ends.
        `descriptor` 2 walks the stderr of `node` instead (E5: where a call sends the stderr of the function it calls)."""
        child = node
        for parent in self._ancestors(node):
            kind = parent.type
            if kind == "pipeline" and descriptor == 1:
                if parent.id not in self._pipe_last:  # the last stage of a pipeline, found once (a long pipeline is asked about at each stage)
                    stages = [kid for kid in textread.kids(parent) if kid.type != "|"]
                    self._pipe_last[parent.id] = stages[-1] if stages else None
                last = self._pipe_last[parent.id]
                if last is not None and last != child:
                    return "piped"
            elif kind in ("redirected_statement", "function_definition") and _field(parent, "body") == child:
                where = self._routes(parent)[0][descriptor]  # where the descriptor ends once the redirects are applied
                if where == "err":                           # (a redirect of another descriptor or a copy onto itself leaves it)
                    descriptor = 2
                elif where == "out":
                    descriptor = 1
                elif where == "null":
                    return "null"
                elif where != ("out", "err")[descriptor - 1]:
                    return "file"
                if kind == "function_definition":  # the body runs where it is called: the redirects of the definition are the last
                    break
            elif kind in ("command_substitution", "process_substitution", "variable_assignment", "herestring_redirect",
                          "declaration_command") and descriptor == 1:
                return "captured"
            elif kind == "program":
                break
            child = parent
        return self._top if descriptor == 1 else "stderr"

    def _names(self, node: Any) -> None:
        for parent in self._ancestors(node):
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
        return self._fold(node, self._refs_memo, lambda n: frozenset((textread.text(n),)) if n.type == "variable_name" else frozenset())

    def _assigns(self, inner: Any) -> frozenset[str]:
        """The names the node itself assigns (not the ones under it)."""
        if inner.type == "variable_assignment" and _field(inner, "name") is not None:
            return frozenset((textread.text(_field(inner, "name")),))
        if inner.type == "for_statement" and _field(inner, "variable") is not None:
            return frozenset((textread.text(_field(inner, "variable")),))
        if inner.type == "command":
            cmd = self.command(inner)
            if cmd is not None and cmd.name == "read":
                return frozenset(w for w in cmd.words if w and not w.startswith("-"))
        return frozenset()

    def assigned_in(self, node: Any) -> frozenset[str]:
        return self._fold(node, self._assigned_memo, self._assigns)

    def bindings_of(self, form: Form) -> list[Binding]:
        self._tick()
        unit = self._unit(form.node)
        found: list[Binding] = []
        child = form.node
        for parent in self._ancestors(form.node):
            if parent == self._up(unit):  # the list that holds the unit: a group, a loop body or a branch is left for the statement that holds it
                outer = self._unit(parent) if parent.type != "program" else parent
                if outer == parent or outer.type == "function_definition":  # (N5), but never into the function that holds a body
                    break
                unit = outer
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
            if node.type == "variable_name" and self._up(node) is not None and self._up(node).type in ("simple_expansion", "expansion"):
                found.setdefault(textread.text(node), []).append((node, None))
        return found

    def filtered(self, form: Form) -> bool:
        """Whether a filter stands after the form in its pipeline (a send of part of the environment, spec 5.7)."""
        pipeline = self._up(form.node)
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
        pipeline = self._up(form.node)
        if pipeline is None or pipeline.type != "pipeline":
            return None
        stages = [kid for kid in textread.kids(pipeline) if kid.type != "|"]
        if form.node not in stages or stages.index(form.node) == len(stages) - 1:
            return None
        if self._silent(stages[-1]) and self._keep_lines(stages[stages.index(form.node) + 1:-1]):
            # the form's lines end in the last stage; only a sink on the way could receive them, and none stands there
            on_the_way = {stage.id for stage in stages[stages.index(form.node):-1]}
            middle = {stage.id for stage in stages[stages.index(form.node) + 1:-1]}
            # a line keeper on the way that the reader counts as a print (`head`, `tail`, `cat`) prints into the pipe, not out:
            # its words are on the closed list (`_keep_lines`), so it has no redirect or file of its own
            piped_print = sink.kind == "print" and sink.node.id in middle
            if piped_print or not any(node.id in on_the_way for node in (sink.node, *self._ancestors(sink.node))):
                return drop("quiet_stage")
        if stages.index(form.node) != len(stages) - 2 or stages[-1] != sink.node:
            return None
        return drop("literal_filter") if self._literal_filter(stages[-1]) else None

    def _keep_lines(self, stages: list[Any]) -> bool:
        """`quiet_stage`: whether every stage between the form and the quiet stage only passes lines on (`LINE_KEEPERS` under
        their plain names, no wrapper, nothing of the package's that may replace them). Any other stage (`awk`, `sed`, `perl`,
        `xargs`, a shell, an unknown command) may print, write or send the lines itself, so it is no proof."""
        for stage in stages:
            cmd = self.command(stage) if stage.type == "command" else None
            if cmd is None or cmd.name not in LINE_KEEPERS or cmd.name in self.shadowed or cmd.wrapper or cmd.unknown \
                    or self._by_path(stage) or any(word is None for word in cmd.words) \
                    or any(kid.type.endswith("redirect") for kid in textread.descendants(stage)):
                return False  # a redirect of its own (`head > f`, `cat 2>&1 >f`) may take its lines out of the pipe
            if cmd.name != "grep" and not _passes_lines(cmd.name, cmd.words):  # type: ignore[arg-type]
                return False  # grep writes nothing; the others only with the options of their closed list
        return True

    def _silent(self, stage: Any) -> bool:
        """`quiet_stage`: whether a pipeline's last stage is a `grep`, `rg` or `wc` that prints none of the lines it reads (see
        `_silent_words`), under its plain name, with no wrapper, and with nothing in the package that may replace it."""
        cmd = self.command(stage) if stage.type == "command" else None
        if cmd is None or cmd.name not in QUIET_STAGES or cmd.name in self.shadowed or cmd.wrapper or cmd.unknown \
                or self._by_path(stage) or any(word is None for word in cmd.words):
            return False
        return _silent_words(cmd.name, cmd.words)  # type: ignore[arg-type]

    @staticmethod
    def _by_path(stage: Any) -> bool:
        """A2: whether the command word of a stage, as written, holds a `/` (`./sort`, `scripts/grep`): a program of the package or
        of a directory the text names, never the filter or the line keeper the plain name stands for."""
        name = _field(stage, "name") if stage.type == "command" else None
        return name is not None and "/" in textread.text(name)

    def _literal_filter(self, stage: Any) -> bool:
        """Whether a pipeline stage is exactly one filter with one literal pattern and only the closed list of options, and no
        function, alias or `PATH` change of the package may replace the filter (spec 5.4)."""
        cmd = self.command(stage) if stage.type == "command" else None
        if cmd is None or cmd.name not in FILTERS or cmd.name in self.shadowed or cmd.wrapper or self._by_path(stage):
            return False
        patterns = [w for w in cmd.words if w is not None and not w.startswith("-")]
        options = [w for w in cmd.words if w is not None and w.startswith("-")]
        if len(patterns) != 1 or len(cmd.words) != len(patterns) + len(options) or not LITERAL_PATTERN.match(patterns[0]):
            return False
        return all(o in FILTER_OPTIONS for o in options)

    def _narrowed_by(self, stages: list[Any]) -> bool:
        """Whether the stages that follow a form narrow it (X6): a literal filter stands right after it, or after stages that keep
        the lines intact (`LINE_KEEPERS`, none of them a function, alias or program of the package's own). A stage that changes
        the lines ends the search: what a filter behind it keeps is no part of the environment's lines."""
        for stage in stages:
            self._tick()
            if self._literal_filter(stage):
                return True
            cmd = self.command(stage) if stage.type == "command" else None
            if cmd is None or cmd.name not in LINE_KEEPERS or cmd.name in self.shadowed or cmd.wrapper or cmd.unknown \
                    or self._by_path(stage):
                return False
        return False

    def reaches_stdout(self, form: Form) -> bool:
        """Whether a whole form's output reaches the stdout of the text un-narrowed (r1:F2): no literal filter stands after it in its
        pipeline, and no redirect of the statement that holds it takes the stdout elsewhere."""
        self._tick()
        child = form.node
        for parent in self._ancestors(form.node):
            if parent.type == "pipeline":
                stages = [kid for kid in textread.kids(parent) if kid.type != "|"]
                if child in stages and self._narrowed_by(stages[stages.index(child) + 1:]) and drop("literal_filter"):
                    return False
            elif parent.type == "redirected_statement" and _field(parent, "body") == child and self._routes(parent)[0][1] != "out":
                return False
            child = parent
        return True

    def reaches_stderr(self, form: Form) -> bool:
        """Whether a whole form's output reaches the stderr of the text (X3): the redirects of the statement that holds it end
        its stdout in the stderr (`env >&2`, `env 1>&2`, `env > /dev/stderr`). A literal filter after it narrows the stdout only."""
        self._tick()
        child = form.node
        for parent in self._ancestors(form.node):
            if parent.type == "redirected_statement" and _field(parent, "body") == child:
                where = self._routes(parent)[0][1]
                if where != "out":
                    return where == "err"
            elif parent.type == "pipeline":
                stages = [kid for kid in textread.kids(parent) if kid.type != "|"]
                if stages and stages[-1] != child:  # the stdout of a stage goes into the next one
                    return False
            elif parent.type in ("command_substitution", "process_substitution", "variable_assignment", "herestring_redirect",
                                 "declaration_command"):
                return False
            child = parent
        return False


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
    # the same forms for a reading 1.35.0 added (`Source.exact_floor`: a make file read whole, a JSON command string): `environ` is
    # the name (`os.environ`, `environb`, `/proc/self/environ`), never the start of a word of prose ("environment", "environments")
    "exact": re.compile(r"\b(?:environb?(?!\w)(?!\s*(?:\[|\.\s*(?:get|setdefault|pop|update|__getitem__)\b))"
                        r"|process\.env\b(?!\s*(?:\.\s*\w|\[)))"
                        r"|(?:^|[;&|({`]\s*|\$\(\s*)(?:env|printenv)(?:\s+-\S+)*\s*(?:[|>;)&]|$)"),
}
_FLOOR_JOIN = {"powershell": "`", "batch": "^", "ruby": "\\", "shell": "\\"}
# Shell text that may replace the filter a pipeline names (X11), each read as "every filter may be something else here": a function
# of any body (`grep() { ...; }`, `grep() ( ... )`, `grep() [[ ... ]]`, `grep() (( ... ))`, `function grep ...`), the builtins that
# change what a name runs (`hash`, `enable`, `export -f`, any `alias`), and an assignment to what picks the program or its options
_NEXT = r"(?:^|[;&|({`]|\b(?:then|do|else)\b)[ \t]*"  # horizontal blanks only: a run of blank lines must not be rescanned from each
_STAGES = "|".join(sorted(FILTERS - {"Select-String"} | LINE_KEEPERS | set(QUIET_STAGES)))  # the names of the filters and of the stages that keep lines
_PROSE = "of|code|codes|and|or|for|from|to|in|on|at|by|is|are|was|were|be|the|a|an|that|this|which|with|control|tree|files|available"
_SHADOWING = re.compile(
    rf"(?m)(?:{_NEXT}(?:function[ \t]+)?(?:{_STAGES})[ \t]*(?:\([ \t]*\))?[ \t]*\{{"
    # A1: no position is asked of what follows, so it is found after a quote, an assignment, `eval`, `command`, `builtin` or an
    # escape too, in a command of any language and in prose. The builtins that change what a name runs are found as the words
    # they are (`alias`, `hash`, `enable`, `unalias`: a word of prose gives the filter up, which only reads more); a function
    # (or `function`) of a filter's name with its parentheses plain or escaped, `export -f`, a file or a substitution that `source`
    # or `.` runs (a path or `<(` after any blank or quote, and any word at a command position), and the assignments that pick the
    # program or its options.
    r"|\b(?:alias|hash|enable|unalias)\b"
    rf"|(?<![\w.$-])(?:function[ \t]+)?(?:{_STAGES})[ \t]*\\?\([ \t]*\\?\)"
    rf"|(?<![\w.$-])function[ \t]+(?:{_STAGES})\b"
    rf"|{_NEXT}(?:source|\.)[ \t]+\S"
    r"|(?<![\w.$/-])(?:source|\.)[ \t]+[./~$<]"
    # E3: `source` or `.` and any word after it, a quote included, after any blank, quote, `eval`, `command`, `builtin` or
    # assignment prefix; only the plain prose of `source of`, `source code` and their like is left out, and for `.` an option or an
    # operator after it (`find . -name`, `ls . | wc`: the current directory, no word that `.` could run)
    rf"|(?<![\w.$/-])source[ \t]+(?!(?:{_PROSE})(?:[ \t,;:!?)]|\.(?:[ \t]|$)|$))\S"
    r"|(?<![^\s'\"`;&|(){}=])\.[ \t]+[^\s|&;)<>#-]"
    r"|\bexport[ \t]+(?:-\w+[ \t]+)*-\w*f"
    r"|\b(?:PATH|RIPGREP_CONFIG_PATH|GREP_OPTIONS|BASH_ENV)\+?=)")
_SHIPPED = FILTERS | LINE_KEEPERS | frozenset(QUIET_STAGES)  # A2: a file of the package, of any kind, with one of these names may be what a pipeline stage runs
_RANK = {"send": 3, "E1": 2, "Us": 1, "U": 0}
_SHIPPED_NAMES = frozenset(name.lower() for name in _SHIPPED)
_RUNNABLE_SUFFIX = re.compile(r"(?i)\.(?:exe|bat|cmd|com|ps1)$")


def _shipped(path: str) -> bool:
    """E6: whether a file of the package may be what a pipeline stage runs for a filter or a line keeper: its base name is one of
    their names in any case, with a trailing `.exe`, `.bat`, `.cmd`, `.com` or `.ps1` taken off (`GREP.exe`, `bin/sort.cmd`)."""
    return _RUNNABLE_SUFFIX.sub("", path.rsplit("/", 1)[-1]).lower() in _SHIPPED_NAMES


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
    key = "long" if rows is not None else source.kind
    pattern = _FLOOR_FORMS.get("exact" if key == "long" and source.exact_floor else key)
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
    aids = aids_of(source, meter)
    if source.lang == "python":
        return PythonAdapter(root, meter, source.path, aids)
    if source.lang == "bash":
        return ShellAdapter(root, meter, source.path, shadowed, streams, aids)
    return JavaScriptAdapter(root, meter, source.path, aids)


def _captured(adapter: textlink.Adapter, source: textmap.Source, meter: Any, shadowed: frozenset[str], depth: int) -> dict[
        tuple[int, int], tuple[textmap.Source, Streams]]:
    """The literal commands whose streams do not both reach the terminal (spec 3.2, section 25), read as text whose stdout and
    stderr are what the call makes of them. A command whose stdout or stderr the call returns is a source of the outer tree: when
    the nested reading holds a whole form that reaches that stream un-narrowed (no literal filter after it in its pipeline on the
    stdout, no redirect that takes it elsewhere, no drop), the call is a whole form of `adapter`, and the outer links decide where
    it goes (a print, a write, a send, or nothing) (X3). A stream that is discarded is no sink and no source. A stdout that is
    inherited is a print sink of its nested reading, and so is a stderr that is not captured or discarded."""
    held: dict[tuple[int, int], tuple[textmap.Source, Streams]] = {}
    if depth >= NESTED_DEPTH:
        return held
    for node, literal in adapter.nested:
        key = (node.start_byte, node.end_byte)
        streams = getattr(adapter, "streams", {}).get(key, INHERITED)
        if streams == INHERITED or key in held:
            continue
        inner = textmap.Source(source.path, "bash", "bash", literal, source.line(node), meter, via="process", nested=True,
                               exact_floor=source.exact_floor)
        held[key] = (inner, streams)
        if streams.stdout == "captured" or streams.stderr == "captured":
            reading = _adapter(inner, meter, shadowed, streams)
            whole = [form for form in reading.forms if form.kind == "whole" and form.drop is None and (
                (streams.stdout == "captured" and reading.reaches_stdout(form))  # type: ignore[attr-defined]
                or (streams.stderr == "captured" and reading.reaches_stderr(form)))]  # type: ignore[attr-defined]
            doubtful = key in getattr(adapter, "doubtful", ())  # read behind a name the reader cannot resolve (X2): never high
            if whole and isinstance(adapter, (PythonAdapter, JavaScriptAdapter)):
                call = CallForm(node, "whole", None, whole[0].why)
                adapter.forms.append(call)
                adapter.value_names.update(binding.name for binding in adapter.bindings_of(call))
            elif whole:
                adapter.forms.append(Form(node, "whole", None, whole[0].why, uncertain=doubtful))
    return held


def _source(source: textmap.Source, meter: Any, shadowed: frozenset[str], holding: set[str], depth: int = 0,
            outer: int | None = None, streams: Streams = INHERITED, doubt: bool = False) -> Iterator[Occurrence]:
    """Every occurrence of one source: the forms of its tree linked to its sinks, and the literal commands it hands to a process
    read as sources of their own (one level, spec 3.2). `holding` collects the paths of the files that hold a print, write or
    send sink anywhere (on a tree, in the floor, in an error region, or a literal command handed to a process): spec 3.4 makes an
    unlinked form unproven only in such a file (`occurrences` applies it). `doubt` is a source read behind a name the reader cannot
    resolve (X2), or a source of lines that may be no command (`Source.doubtful`, D1): none of its forms is high."""
    doubt = doubt or source.doubtful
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
        unit = adapter._unit(form.node)
        line = outer or source.line(form.node)
        text = header_text(unit)
        broken = unit.has_error or form.uncertain or doubt
        made.add(line)
        sent = [link for link in resolution.links if link.sink.kind == "send" and link.narrow != "request_env"]
        kept = [link for link in resolution.links if link.sink.kind != "send" and link.narrow is None]
        if sent:
            part = isinstance(adapter, ShellAdapter) and adapter.filtered(form)
            yield Occurrence(source.path, line, "Us" if broken else "E1", "send", text,
                             "Sends part of the environment:" if part else "Sends the whole environment:")
        elif kept:
            sink = kept[0].sink
            # a print or a write by a command the reader cannot resolve proves nothing (X2): U, unless another sink is certain
            doubtful = all(isinstance(link.sink, DoubtfulSink) for link in kept)
            # spec 4, "Evidence": "Prints every environment variable:" or "Writes every environment variable to FILE:"
            words = "Prints every environment variable" if sink.kind == "print" else "Writes every environment variable to a file"
            yield Occurrence(source.path, line, "U" if broken or doubtful else "E1", sink.kind, text, f"{words} ({form.why}):")
        elif any(link.narrow != "request_env" for link in resolution.links) or resolution.resolved:
            continue  # every link narrowed by a literal filter or key guard, or nothing is left to prove
        elif returned or (streams.stderr == "captured" and isinstance(adapter, ShellAdapter) and adapter.reaches_stderr(form)):
            continue  # the text of a call that returns its output: the call is the form of the outer tree, which links it
        else:  # spec 4 and 6: Us says "May send the whole environment; link not proven:", U the clause of 3.4
            if isinstance(form, CallForm) and not adapter.value_unused(form):  # type: ignore[attr-defined]
                holding.add(source.path)  # a value that goes where the reader cannot follow it is never dropped (X4)
            opening = "May send the whole environment; link not proven" if sends_here else \
                "Reads the whole environment; the scanner cannot prove where it goes"
            yield Occurrence(source.path, line, "Us" if sends_here else "U", "", text,
                             f"{opening} ({form.why}): " + "; ".join(resolution.reasons))
    for node in getattr(adapter, "cut_runners", ()):
        holding.add(source.path)
        yield Occurrence(source.path, outer or source.line(node), "U", "", header_text(adapter._unit(node)),
                         "The script on its standard input comes through more pipeline stages than the reader follows:")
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
                                                                    via="process", nested=True, exact_floor=source.exact_floor)
            yield from _source(inner, meter, shadowed, holding, depth + 1, source.line(node), held[1] if held is not None else INHERITED,
                               doubt or key in getattr(adapter, "doubtful", ()))
        else:  # a command inside a command is read one level deep only: what lies deeper is reported, never passed (spec 3.4)
            yield Occurrence(source.path, outer or source.line(node), "U", "", header_text(adapter._unit(node)),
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
    shadowed = _SHIPPED if any(_SHADOWING.search(s.text) for s in sources) or any(
        _shipped(unit.path) for unit in (*package.text_files, *package.binary_files)) else frozenset()
    best: dict[tuple[str, int, str], Occurrence] = {}
    holding: set[str] = set()
    with _stage(package.meter):
        narrowable = _narrowable(package, sources)
    narrowing = _NARROWING.set(narrowable)
    try:
        found = _occurrences(package, sources, shadowed, best, holding)
    finally:
        _NARROWING.reset(narrowing)
    package.shared["environment"] = found
    return found


def _narrowable(package: Any, sources: list[textmap.Source]) -> bool:
    """1.35.0 release census: whether callbacks over the environment's names may be narrowed anywhere in the package. Never when a
    JavaScript or TypeScript file of the package was not read as a whole tree (a binary file, the floor, an error region), or any
    JavaScript or TypeScript text of it (a file or a fence) holds, in any case, `prototype`, `__proto__`, `getPrototypeOf`,
    `setPrototypeOf`, `defineProperty`, `defineGetter`, `Reflect.` or `Proxy`, a string that spells `proto`, a `\\u` or `\\x`
    escape anywhere, or a write through a computed member (`X["a" + b] = ...`, `X[k].y = ...`; only `X[name] = ...` and
    `X[0] = ...` are plain). One walk of each tree (the meter ticks it)."""
    if any(unit.path.lower().endswith(_JS_EXTENSIONS) for unit in package.binary_files):
        return False
    for source in sources:
        if textread.family(source.lang) != "javascript":
            if source.path.lower().endswith(_JS_EXTENSIONS):
                return False  # a JavaScript file read by the floor: not read as a tree
            continue
        if _UNNARROWABLE.search(source.text) is not None or _JS_ESCAPE.search(source.text) is not None:
            return False
        root = source.root
        if root is None or root.has_error:
            return False
        for node in textread.descendants(root, meter=package.meter, path=source.path):
            if node.type in ("string", "template_string") and "proto" in textread.text(node).lower():
                return False
            if node.type in ("assignment_expression", "augmented_assignment_expression") and not _plain_write(_field(node, "left")):
                return False
    return True


def _plain_write(target: Any) -> bool:
    """Whether the target of a JavaScript assignment is a name, a pattern, a member of a plain chain, or `X[name]` / `X[0]` with no
    computed member under it."""
    outer = True
    while target is not None and target.type in ("member_expression", "subscript_expression", "parenthesized_expression"):
        if target.type == "subscript_expression":
            index = _field(target, "index")
            if not outer or index is None or index.type not in ("identifier", "number"):
                return False
        if target.type != "parenthesized_expression":
            outer = False
        target = _field(target, "object") if target.type != "parenthesized_expression" else (textread.kids(target) or [None])[0]
    return True


def _occurrences(package: Any, sources: list[textmap.Source], shadowed: frozenset[str], best: dict[tuple[str, int, str], Occurrence],
                 holding: set[str]) -> list[Occurrence]:
    for source in sources:
        produced: list[Occurrence] = []
        with _stage(package.meter):
            try:
                for occurrence in _source(source, package.meter, shadowed, holding):
                    produced.append(occurrence)
            except RecursionError:  # a nesting the interpreter cannot follow: what the reader did not reach is unknown (U), not a crash
                holding.add(source.path)
                produced.append(Occurrence(source.path, source.first_line, "U", "", "(nesting too deep to read)",
                                           "The text nests too deeply for the reader; the scanner cannot prove where the environment goes:"))
        for occurrence in produced:
            key = (occurrence.path, occurrence.line, occurrence.text)
            rank = _RANK["send" if occurrence.sink == "send" else occurrence.reason]
            held = best.get(key)
            if held is None or rank > _RANK["send" if held.sink == "send" else held.reason]:
                best[key] = occurrence
    return sorted((o for o in best.values() if not (o.reason == "U" and o.sink == "" and o.path not in holding)),
                  key=lambda o: (o.path, o.line, o.text))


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
