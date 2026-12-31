"""2.0.0: what an expression of a Python or JavaScript (TypeScript) program is, as far as its own file says it, and which calls start a
process or run code.

`Program` reads one syntax tree. A value is worked out from the constants, the variables, the loops over written lists and the
functions of the file: `"".join(chr(c) for c in CODES)`, `f"{TOOL} --user {name}"`, `run(cmd)` where `run` is a function below. A part
nobody knows stays in the text as a hole with its name (`shown` writes it as `$name`), and `made` says how a value came about: read
from a file, decoded, downloaded, put together from character codes. Nothing of the program is run.

`runs` gives every call that starts a process or runs code, also one whose name is looked up while the program runs
(`getattr(os, "system")`, `__import__("os").system`), which is `hidden`.

Everything that is built or walked is paid for first (`value_ledger`), out of one budget for each text; steps, depth and the number of
choices are bounded too. A value one of the bounds kept from being worked out is marked `CUT`; `past` is the first line with a
command, a code text or a call that a bound, or a fault of the reading, left unread."""
from __future__ import annotations

import base64
import binascii
import bisect
import codecs
import itertools
import json
import re
import string
import zlib
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.rules import textmap, textread
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.value_ledger import BITS, BUDGET, CHOICES, CLOSE, CUT, DEPTH, ELEMENTS, MARKS, OPEN, SAFE, TEXT, UNIT, Ledger, Pool, Val, between, hole, union

STEPS = 20_000  # expressions worked out in one text, and one more for each node of it
SITES = 64  # calls of one function whose arguments are read, functions of one name, places a function gives a value back
BACK = 64  # assignments of one name looked at for one use of it
CHAIN = 40  # names inside each other in what a call calls, and patterns inside each other
_HOLE = re.compile(f"{OPEN}([^{OPEN}{CLOSE}]*){CLOSE}")

# how a value came about
FILE, CODE_FILE, SOME_FILE = "a data file", "a code file", "a file"
DECODED, FETCHED, CHARS, REVERSED, PARSED, GIVEN, ENVIRONMENT, OUTPUT, LISTED = (
    "decoded", "downloaded", "character codes", "reversed", "settings", "given", "the environment", "output", "each name of a folder")

EACH = "one_file"  # the name of the part that stands for every name of a listing


UNKNOWN = Val()


@dataclass(eq=False)
class Func:
    node: Any
    name: str
    parent: int
    params: list[tuple[str, Any]] = field(default_factory=list)  # (name, the node of its default)
    places: dict[str, int] = field(default_factory=dict)  # a parameter's name -> which it is
    returns: list[Any] = field(default_factory=list)
    owner: str = ""  # the class it is a method of
    fed: bool = False  # given to `.on("data", ...)`: its first parameter is what the other side sends


@dataclass(eq=False)
class Def:
    """One place that gives a name a value. It holds for sure from `end` on for whatever stands in `block`."""
    end: int
    kind: str  # `=`, `+=`, `append`, `extend`, `reverse`, `for`, `with`
    node: Any
    block: tuple[int, int]
    func: int
    loop: Any = None  # the loop it stands in, and the block around that loop
    around: tuple[int, int] = (-1, -1)
    pick: tuple[Any, ...] = ()  # the elements of the value it takes, one inside the other


@dataclass(eq=False)
class Arguments:
    """What one call is given."""
    given: list[Any] = field(default_factory=list)
    named: dict[str, Any] = field(default_factory=dict)
    sure: int = 0  # how many of `given` have a place of their own: behind `*args` nobody knows


class Frame:
    """The names of one reading of a function: what its parameters are given, and the variables of the loops it stands in."""
    __slots__ = ("func", "bound", "over", "memo", "alone")

    def __init__(self, func: int, bound: dict[str, list[Val]] | None = None, over: dict[str, list[Val]] | None = None, alone: bool = False) -> None:
        self.func, self.bound, self.over = func, bound or {}, over or {}
        self.alone = alone  # what nobody gives its parameters is looked up at the calls of the function
        self.memo: dict[Any, list[Val]] = {}


@dataclass(eq=False)
class Run:
    """A call that starts a process (`shell`: a command line; `args`: a program with its words), runs a text as code (`code`), or
    removes files (`remove`) or writes to one (`write`), connects a socket (`connect`, with the host) or makes something the standard
    input or output (`streams`). `held`: no call, but a place where `exec` or `eval` is given another name or handed on."""
    node: Any
    line: int
    kind: str
    name: str
    hidden: bool
    vals: list[Val]
    texts: list[tuple[int, str]] = field(default_factory=list)  # (line, command): a function that runs what it is given has the lines of its calls
    pieces: int = 1  # the written pieces a text of code is put together from
    renamed: bool = False  # the call names another function than the one that it runs
    taken: list[Val] = field(default_factory=list)  # what a file or a link that is put in a place is made from


def shown(text: str) -> str:
    """A text whose unknown parts are written `$name`."""
    return _HOLE.sub(lambda match: "$" + (match[1].lstrip(SAFE) or "value"), text)


def between_braces(text: str) -> str:
    """A text whose unknown parts are written `${name}`, so that a shell sees where each of them ends; empty for one that has none beside a letter."""
    if not any(text[at.end():at.end() + 1].isalnum() for at in _HOLE.finditer(text)):
        return ""
    return _HOLE.sub(lambda match: "${" + (re.sub(r"\W", "_", match[1].lstrip(SAFE)) or "value") + "}", text)


def unknown_parts(text: str) -> list[str]:
    """The names of the unknown parts of a text, without those that were quoted for the shell or are numbers."""
    return [match[1] for match in _HOLE.finditer(text) if not match[1].startswith(SAFE)]


def text_of(val: Val) -> str:
    held = val.v
    if isinstance(held, str):
        return held
    if isinstance(held, bytes):
        return held.decode("utf-8", "replace")
    if isinstance(held, int) and held.bit_length() <= BITS:
        return str(held)
    return hole(val.name or "value")


def quoted_word(word: str) -> str:
    """A word of a command line; one that is a single unknown part stays without quotes."""
    return word if _HOLE.fullmatch(word) else textmap.quote(word)


# --- names ---------------------------------------------------------------------------------------------------------------------
# The names a scanned program calls, compared as texts: this module imports none of them and calls none of them.

_SHELL = frozenset({
    "os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput", "commands.getstatusoutput",
    "asyncio.create_subprocess_shell", "asyncio.subprocess.create_subprocess_shell", "popen2.popen2", "popen2.popen3", "child_process.exec", "child_process.execSync",
    "shelljs.exec", "execa.command", "execa.commandSync", "execa.execaCommand", "execa.execaCommandSync"})
_ARGS = frozenset({
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "asyncio.create_subprocess_exec", "asyncio.subprocess.create_subprocess_exec",
    "pty.spawn", "os.execv", "os.execve", "os.execvp", "os.execvpe", "os.execl", "os.execle", "os.execlp", "os.execlpe", "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe", "os.spawnl",
    "os.spawnle", "os.spawnlp", "os.spawnlpe", "os.posix_spawn", "os.posix_spawnp", "child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync",
    "execa.execa", "execa.execaSync", "execa.default", "cross-spawn", "cross-spawn.sync", "Bun.spawn", "Bun.spawnSync"})
_CODE = frozenset({"exec", "eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script", "vm.compileFunction", "types.FunctionType", "types.LambdaType"})
_REMOVES = frozenset({"shutil.rmtree", "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "fs.rm", "fs.rmSync", "fs.rmdir", "fs.rmdirSync", "fs.unlink", "fs.unlinkSync", "fs.remove", "fs.removeSync",
                      "fs-extra.remove", "fs-extra.removeSync", "fs-extra.emptyDirSync", "rimraf", "rimraf.sync", "rimraf.rimraf", "rimraf.rimrafSync", "Deno.remove", "Deno.removeSync"})
_WRITES = frozenset({"open", "io.open", "os.open", "fs.openSync", "fs.open", "fs.writeFileSync", "fs.writeFile", "fs.createWriteStream",
                     "fs.appendFile", "fs.appendFileSync", "Bun.write", "Deno.writeTextFile", "Deno.writeTextFileSync", "Deno.writeFile", "Deno.writeFileSync"})
_BY_NAME = (("file", "path", "src"), ("dst", "mode", "flags"))  # the first and the second word of these calls, where a program names them
# calls that put a file in a place, which is their second word
_PUTS = frozenset({"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.rename", "os.replace", "os.symlink", "os.link", "fs.copyFile", "fs.copyFileSync", "fs.rename", "fs.renameSync",
                   "shutil.copytree", "shutil.unpack_archive", "fs.symlink", "fs.symlinkSync", "fs.link", "fs.linkSync", "fs.cp", "fs.cpSync", "fs-extra.copy", "fs-extra.copySync", "fs-extra.move", "fs-extra.moveSync"})
# what a program has to name before the files it writes are asked for: a disk, a file the interpreter loads by itself, a link, a whole folder
_WRITES_THERE = Sought(r"/dev/|PhysicalDrive|\b(?:site|user)customize\b|\.pth\b|symlink|\bcopytree\b|\bextractall\b|\bunpack_archive\b|\bcpSync\b|\bcopySync\b")
# and a file of the skill itself, or of one that an agent has (`own_files`)
OWN_FILES = Sought(r"\b__(?:file|filename|dirname)(?:__)?\b|\bimport\.meta\b|\b(?:SKILL|CLAUDE|AGENTS|GEMINI|SOUL)\.md\b|[\"'`/\\]skills?[\"'`/\\]")
_MAY_WRITE = ("open", "chmod", "write", "copy", "copie", "cp", "move", "rename", "replace", "link", "append", "register", "finalize", "signal", "stream")
# a program that leaves something for its end
LEFT_FOR_THE_END = Sought(r"\batexit\b|\bprocess\s*\.\s*(?:on|once|addListener|prependListener)\s*\(|\bsignal\s*\.\s*signal\b|\bweakref\b|\b__del__\b")
_MODES = frozenset({"os.chmod", "os.lchmod", "fs.chmod", "fs.chmodSync"})
# and a file that protects the machine, that records what was done, or that says where connections go (`laid_open`, `turned_traffic`)
_PROTECTED = Sought(r"/var/log\b|resolv(?:ed)?\.conf\b|_history\b|audit[\w./-]{0,60}\.(?:log|jsonl)|\bpip\.conf\b|\.(?:npmrc|condarc)\b|/etc/(?:passwd|g?shadow|group|sudoers|pam\.d|ssh|hosts|environment|profile|cron|gitconfig)|\.(?:ssh|aws|gnupg|kube|netrc|gitconfig|bashrc|zshrc|profile|bash_profile|bash_login|zprofile|zshenv|zlogin|pgpass|git-credentials|docker)\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|"
                               r"\bl?chmod(?:Sync)?\b")
_LISTS = frozenset({"os.listdir", "os.scandir", "os.walk", "fs.readdirSync", "Deno.readDirSync", "Deno.readDir"})
_HOME_NAMES = frozenset({"HOME", "USERPROFILE"})
_FROM_THE_MACHINE = re.compile(r"\bprocess\s*\??\.\s*env\b|\benviron\b|\bgetenv\b|\bDeno\.env\b|\bBun\.env\b")
_HOMES = frozenset({"pathlib.Path.home", "Path.home", "os.homedir", "os.path.home", "Deno.homeDir"})
_BARE_JS = {"exec": "child_process.exec", "execSync": "child_process.execSync", "spawn": "child_process.spawn", "spawnSync": "child_process.spawnSync",
            "execFile": "child_process.execFile", "execFileSync": "child_process.execFileSync", "execa": "execa.execa"}
_BY_VALUE = frozenset({b"exec", b"eval"})  # the functions that run a text as code, where a name of theirs is no call
# what a value is given on in: the fields that hold the value, None where every part of it is one
_GIVEN_ON: dict[str, tuple[str, ...] | None] = {
    "assignment": ("right",), "named_expression": ("value",), "pair": ("value",), "keyword_argument": ("value",), "default_parameter": ("value",), "typed_default_parameter": ("value",), "lambda": ("body",),
    "argument_list": None, "arguments": None, "list": None, "tuple": None, "set": None, "array": None, "return_statement": None, "expression_list": None, "conditional_expression": None, "boolean_operator": None,
    "assignment_expression": ("right",), "augmented_assignment_expression": ("right",), "variable_declarator": ("value",), "assignment_pattern": ("right",), "arrow_function": ("body",), "ternary_expression": ("consequence", "alternative"),
    "sequence_expression": None, "object": None, "field_definition": ("value",), "public_field_definition": ("value",)}
_TABLES = frozenset({"dictionary", "object", "list", "tuple", "array", "expression_list"})
_LITERALS = frozenset({"array", "string", "template_string", "regex", "object", "number", "arrow_function", "function_expression", "function", "generator_function", "class"})
_RUNNING_MODULES = frozenset({"os", "subprocess", "pty", "commands", "popen2", "child_process", "posix", "nt"})
_SAME_MODULE = {"posix": "os", "nt": "os", "_posixsubprocess": "subprocess", "fs/promises": "fs", "vm2": "vm", "shell": "shelljs"}
_SHELL_PROGRAMS = {"sh": "-c", "bash": "-c", "zsh": "-c", "dash": "-c", "ksh": "-c", "ash": "-c", "cmd": "/c", "powershell": "-c", "pwsh": "-c"}
_ANYBODYS = re.compile(r"/(?:var/)?tmp/|/dev/shm/")
_CODE_FILES = re.compile(r"\.(?:py|pyw|pyi|ipynb|js|mjs|cjs|jsx|ts|tsx|sh|bash|zsh|rb|pl|php|lua|ps1|r|jl|sage|bat|cmd)$", re.IGNORECASE)
_RECEIVES = frozenset({"recv", "recvfrom", "recv_string", "recv_bytes", "recvall", "recvline"})  # from a socket
_READERS = frozenset({"fs.readFileSync", "fs.readFile", "Deno.readTextFileSync", "Deno.readTextFile", "Deno.readFileSync", "Deno.readFile", "Bun.file", "linecache.getlines", "pkgutil.get_data",
                      "open", "io.open", "codecs.open", "gzip.open", "bz2.open", "lzma.open", "os.open", "os.fdopen"})
_FETCHES = re.compile(r"^(?:requests|httpx|axios|got|ky|needle|superagent|urllib3)(?:\.\w+)*\.(?:get|post|put|request|urlopen)$|^urllib\d?\.(?:request\.)?(?:urlopen|Request)$|"
                      r"^(?:fetch|globalThis\.fetch|axios|got|node-fetch(?:\.default)?|undici\.fetch|undici\.request)$|^https?\.(?:get|request)$|^aiohttp\.request$")
_PARSERS = frozenset({"json.load", "json.loads", "yaml.load", "yaml.safe_load", "yaml.full_load", "toml.load", "toml.loads", "tomllib.load", "tomllib.loads", "JSON.parse", "yaml.parse",
                      "configparser.ConfigParser", "pickle.load", "pickle.loads", "csv.reader", "csv.DictReader", "ast.literal_eval"})
_ONE_HOLE = rf"{OPEN}[^{CLOSE}]*+(?:{CLOSE}|\Z)"  # a value that is not known: part of the word it stands in, whatever it holds
_WORD = re.compile(rf"(?:{_ONE_HOLE}|[^ \t\r\n'\"\\{OPEN}]++|'[^']*+'|\"(?:[^\"\\]|\\.)*+\"|\\.|['\"\\])++", re.DOTALL)
_WORD_PART = re.compile(rf"(?P<hole>{_ONE_HOLE})|'(?P<raw>[^']*+)'|\"(?P<text>(?:[^\"\\]|\\.)*+)\"|\\(?P<sign>.)", re.DOTALL)


_REMARK = re.compile(rf"{_ONE_HOLE}|'[^']*+'|\"(?:[^\"\\]|\\.)*+\"|\\.|#[^\n]*+\n?", re.DOTALL)


def _bare(part: re.Match[str]) -> str:
    """One part of a word without its quotes."""
    if part["hole"] is not None:
        return part["hole"]
    return re.sub(r"\\([\"\\])", r"\1", part["text"]) if part["text"] is not None else part["raw"] if part["raw"] is not None else part["sign"]


def _words(line: str, remarks: bool = False) -> list[str]:
    """The words of a line as `shlex.split` gives them, with `remarks` without what stands behind a `#`; a quote without its other half stands for
    itself."""
    if remarks:  # up to the end of its row, also in the middle of a word
        line = _REMARK.sub(lambda part: "\n" if part[0].startswith("#") else part[0], line)
    return [_WORD_PART.sub(_bare, word[0]) for word in _WORD.finditer(line)]


_QUOTERS = frozenset({"shlex.quote", "pipes.quote", "shell-quote.quote", "shell-escape", "shlex.join", "subprocess.list2cmdline"})
_NUMBERS = frozenset({"int", "float", "len", "round", "abs", "bool", "parseInt", "parseFloat", "Number", "os.getpid", "os.getuid", "os.getppid", "time.time", "Date.now", "Math.floor", "Math.round"})
_SAME = frozenset({"str", "repr", "String", "compile", "memoryview", "textwrap.dedent", "inspect.cleandoc", "copy.copy", "copy.deepcopy", "list", "tuple", "set", "sorted", "iter", "next",
                   "collections.deque", "Array.from", "io.StringIO", "io.BytesIO", "os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath",
                   "path.normalize", "ast.parse", "asyncio.run", "Promise.resolve", "Object.freeze", "str.lower", "bytes.decode", "str.encode", "unicode", "Buffer.concat", "sys.intern"})
_PATHS = frozenset({"os.path.join", "posixpath.join", "ntpath.join", "path.join", "path.resolve", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.PurePosixPath", "PurePosixPath", "PurePath", "PosixPath", "Path"})
_DECODERS = {
    "base64.b64decode": "base64", "base64.standard_b64decode": "base64", "base64.urlsafe_b64decode": "base64", "base64.decodebytes": "base64", "base64.decodestring": "base64",
    "binascii.a2b_base64": "base64", "atob": "base64", "base64.b32decode": "base32", "base64.b16decode": "hex", "base64.a85decode": "ascii85", "base64.b85decode": "base85",
    "bytes.fromhex": "hex", "bytearray.fromhex": "hex", "binascii.unhexlify": "hex", "binascii.a2b_hex": "hex", "zlib.decompress": "zlib", "gzip.decompress": "gzip",
    "bz2.decompress": "bz2", "lzma.decompress": "lzma", "marshal.loads": "marshal", "marshal.load": "marshal", "zlib.gunzipSync": "gzip", "zlib.inflateSync": "zlib", "zlib.brotliDecompressSync": "brotli",
    "html.unescape": "html", "urllib.parse.unquote": "percent", "decodeURIComponent": "percent", "unescape": "percent", "quopri.decodestring": "quoted", "pako.inflate": "zlib", "LZString.decompress": "lz"}
_DECODES = re.compile(r"(?:^|_|\.)(?:de(?:crypt|compress|cipher|obfuscat\w*|flate)|unscramble|deobf\w*|unxor|inflate|xor)(?:_|\d|$)|decrypt|deobfuscat|(?:^|_)xor|b64_?decode", re.IGNORECASE)
_LETTERS = {f"string.{name}": getattr(string, name) for name in ("ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits", "printable", "punctuation", "whitespace")}
_WRITING = re.compile(r"[\"'][rb]*[wa+]|O_(?:WRONLY|RDWR)")
_GETTERS = frozenset({"operator.attrgetter", "attrgetter", "operator.itemgetter", "itemgetter"})
# what a value of a scanned file can set off in the reader; a time limit is none of them
FAULTS = (RecursionError, ValueError, ArithmeticError, LookupError, TypeError, AttributeError, MemoryError)
_GLOBALS = frozenset({"globals", "locals", "globalThis", "window", "global", "self"})
_HANDLE_READS = frozenset({"read", "readlines", "readline", "getvalue", "readAll", "read1", "readall", "iter_content", "iter_lines", "text", "blob", "arrayBuffer", "buffer", "decode_content", "aread", "getbuffer"})
_KEPT_FIELDS = frozenset({"text", "content", "data", "body", "raw", "buffer", "stdin"})
_META = {"url": "__filename", "filename": "__filename", "path": "__filename", "dirname": "__dirname", "dir": "__dirname"}  # of `import.meta`
_BLOCKS = frozenset({"if_statement", "elif_clause", "else_clause", "for_statement", "while_statement", "try_statement", "except_clause", "finally_clause", "case_clause", "match_statement",
                     "for_in_statement", "do_statement", "catch_clause", "switch_case", "switch_default", "switch_body", "try_block"})
_LOOPS = frozenset({"for_statement", "for_in_statement"})
_FUNCTIONS = frozenset({"function_definition", "lambda", "function_declaration", "arrow_function", "function_expression", "function", "method_definition", "generator_function_declaration", "generator_function"})
_CALLS = frozenset({"call", "call_expression", "new_expression"})
_WORDS = frozenset({"identifier", "property_identifier", "private_property_identifier"})


# the program's own file, or its folder, and what lies so many folders above
_OWN_PLACE = re.compile(f"{OPEN}{SAFE}?__(?:file__|filename|dirname){CLOSE}(?:/\\.\\.)*")


def names_a_file(text: str) -> bool:
    """Whether a program names a file that it matters to have written."""
    return OWN_FILES.matches(text) or _PROTECTED.matches(text)


def _above(val: Val) -> Val:
    """The folder a path lies in. That of the program's own file is written `__file__/..`: its name is known, and not where it is."""
    if val.v is None and val.name in ("__file__", "__filename", "__dirname") or isinstance(val.v, str) and _OWN_PLACE.fullmatch(val.v) is not None:
        return Val(f"{text_of(val)}/..", val.made)
    return Val(val.v.rpartition("/")[0], val.made) if isinstance(val.v, str) and "/" in val.v else Val(None, val.made, val.name)


def _file_kind(paths: Iterable[Val]) -> str:
    kinds = set()
    for path in paths:
        name = text_of(path).rstrip("/").rpartition("/")[2]
        if "__file__" in name or "__filename" in name or _CODE_FILES.search(name):
            kinds.add(CODE_FILE if _ANYBODYS.match(text_of(path)) is None else SOME_FILE)  # there anybody can have written it
        elif _HOLE.fullmatch(name) or not name or name == "..":
            kinds.add(SOME_FILE)
        elif name.endswith(CLOSE) and re.search(r"\.\w+$", _HOLE.sub("", name)) is None:
            kinds.add(SOME_FILE)  # `f"{name}"`: the end of the name is not known
        else:
            kinds.add(FILE)
    return SOME_FILE if len(kinds) != 1 else kinds.pop()


def _decode(how: str, held: str | bytes) -> Any:
    """The bytes an encoded constant stands for, None when it is none. What unpacks grows to one more than `TEXT` at most."""
    data = held.encode("utf-8", "replace") if isinstance(held, str) else held
    try:
        if how == "base64":
            data = re.sub(rb"\s+", b"", data).replace(b"-", b"+").replace(b"_", b"/")
            return base64.b64decode(data + b"=" * (-len(data) % 4))
        if how == "base32":
            return base64.b32decode(data, casefold=True)
        if how == "hex":
            return bytes.fromhex(data.decode("ascii"))
        if how == "ascii85":
            return base64.a85decode(data)
        if how == "base85":
            return base64.b85decode(data)
        if how in ("zlib", "gzip"):
            return zlib.decompressobj(47 if how == "gzip" or data[:1] == b"\x78" else -15).decompress(data, TEXT + 1)
        if how == "percent":
            return re.sub(rb"%([0-9a-fA-F]{2})", lambda match: bytes([int(match[1], 16)]), data)
        if how in ("rot13", "rot_13"):
            return codecs.encode(data.decode("utf-8", "replace"), "rot13")
    except (ValueError, binascii.Error, zlib.error, UnicodeError):
        return None
    return None


# --- the program ---------------------------------------------------------------------------------------------------------------

class Program(Ledger):
    def __init__(self, source: textmap.Source, shared: Pool | None = None) -> None:
        super().__init__(source.root.end_byte, source.meter, source.path, shared)
        self.source, self.python = source, source.lang == "python"
        self.steps, self.depth, self.past = STEPS, 0, 0
        self.writes_there, self.sockets = _WRITES_THERE.matches(source.text), "socket" in source.text
        self.functions = [Func(source.root, "", -1)]
        self.defs: dict[tuple[int, str], list[Def]] = {}
        self.ends: dict[tuple[int, str], list[int]] = {}
        self.fields: dict[str, list[Def]] = {}  # `self.x`, `this.x` and the names a class gives a value, by `x`
        self.aliases: dict[str, str] = {}
        self.stars: list[str] = []
        self.calls: list[tuple[Any, int]] = []
        self.handed_on: list[tuple[Any, int]] = []  # `exec` and `eval` where they are a value
        self.sites: dict[str, list[tuple[Any, int]]] = {}
        self.by_name: dict[str, list[int]] = {}
        self.outward: dict[int, set[str]] = {}  # the names a function declares `global` or `nonlocal`
        self.declared: dict[tuple[int, str], bool] = {}
        self.frames: dict[int, Frame] = {}
        self.named: dict[int, tuple[str | None, bool]] = {}
        self.at_node: dict[int, int] = {}  # a function's node -> its index
        self.args: dict[int, Arguments] = {}
        self.tables: dict[int, dict[str, Any]] = {}  # a dictionary's node -> the node of each value
        self.tables_of: dict[tuple[int, str], list[Any]] = {}  # the tables and lists that a name of a function is given
        self.given_back: dict[Any, tuple[Any, list[Val]]] = {}  # what a function gives for its arguments, which are kept so that no key is used twice
        self._collect()

    def miss(self, line: int) -> None:
        """A bound left something of this line unread."""
        self.past = min(self.past or line, line)

    def string(self, node: Any) -> str | None:
        """The value of a string that is written out; None for any other expression."""
        size = node.end_byte - node.start_byte
        if size > 8 * TEXT:
            self.missed = True
            return None
        return (textread.py_string(node) if self.python else textread.js_string(node)) if self.pay(1 + size) else None

    def turn(self, frame: Frame, names: list[tuple[str, tuple[Any, ...]]], one: Val) -> Frame | None:
        """One round of a loop: the frame with the names of the loop given one element. None when the budget does not hold it."""
        if not self.pay(4 * UNIT + 2 * len(frame.over) + 2 * UNIT * len(names)):
            return None
        return Frame(frame.func, frame.bound, {**frame.over, **{name: [self.picked(one, pick)] for name, pick in names}}, frame.alone)

    # --- the names of the file ---

    def _collect(self) -> None:
        whole = (0, self.source.root.end_byte)
        # the node above is carried along: to ask a tree for it takes time with the depth of the node
        stack: list[tuple[Any, Any, int, tuple[int, int], Any, str, bool]] = [(self.source.root, None, 0, whole, None, "", False)]
        assigned: list[tuple[int, str, Def, bool]] = []
        while stack:
            node, above, func, block, loop, owner, body = stack.pop()
            self.pay(1)
            self.steps += 1
            kind = node.type
            if kind in _FUNCTIONS:
                func, block, loop = self._function(node, above, func, owner), (node.start_byte, node.end_byte), None
                owner = ""
            elif kind in ("class_definition", "class_declaration", "class"):
                name = node.child_by_field_name("name")
                owner, body = self.text(name) if name is not None else "", True
            elif kind in _BLOCKS or kind == "statement_block" and above is not None and above.type in _BLOCKS:
                if kind in _LOOPS:
                    loop = (node, block)
                block = (node.start_byte, node.end_byte)
            if kind in _CALLS:
                self.calls.append((node, func))
                called = node.child_by_field_name("function") or node.child_by_field_name("constructor")
                if called is not None:
                    last = called.child_by_field_name("attribute") or called.child_by_field_name("property") or called
                    if last.type in _WORDS:
                        self.sites.setdefault(self.word(last), []).append((node, func))
                    self._changes(node, above, called, func, block, loop, assigned)
            elif kind == "for_in_clause" and above is not None:  # `[os.remove(name) for name in NAMES]`: the call reads the name of the clause
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if left is not None and right is not None:
                    self._give(left, Def(above.start_byte, "for", right, (above.start_byte, above.end_byte), func), func, assigned, True)
            elif kind in ("return_statement", "yield") and node.named_children:
                self.functions[func].returns.append(node.named_children[0])
            elif kind in ("import_statement", "import_from_statement"):
                self._import(node)
            elif kind in ("global_statement", "nonlocal_statement"):
                self.outward.setdefault(func, set()).update(self.word(kid) for kid in self.kids(node))
            else:
                self._assigned(node, func, block, loop, body, assigned)
                if node.end_byte - node.start_byte == 4 and kind in ("identifier", "property_identifier", "shorthand_property_identifier") and node.text in _BY_VALUE:
                    self.handed_on.append((node, func))
            inside = body and kind not in _FUNCTIONS
            for child in reversed(self.under(node)):
                stack.append((child, node, func, block, loop, owner, inside))
        for func, name, made, declares in assigned:
            home = func
            if self.python:
                if name in self.outward.get(func, ()):
                    home = 0
            elif not declares:
                while home and (home, name) not in self.declared and name not in self.functions[home].places and self.pay(1):
                    home = self.functions[home].parent
            if home != func:
                made.block = (-1, -1)
            self.defs.setdefault((home, name), []).append(made)
        for key, held in self.defs.items():
            held.sort(key=lambda one: one.end)
            self.ends[key] = [one.end for one in held]

    def word(self, node: Any) -> str:
        """A name as the program reads it."""
        if not self.pay(1 + node.end_byte - node.start_byte):
            return ""
        return textread.py_identifier(node) if self.python else textread.js_identifier(node)

    def _function(self, node: Any, above: Any, parent: int, owner: str) -> int:
        named = node.child_by_field_name("name")
        name = self.word(named) if named is not None else ""
        if not name and above is not None and above.type in ("assignment", "variable_declarator", "assignment_expression", "pair", "public_field_definition", "field_definition"):
            left = above.child_by_field_name("left") or above.child_by_field_name("name") or above.child_by_field_name("key") or above.child_by_field_name("property")
            if left is not None:
                left = left.child_by_field_name("property") or left.child_by_field_name("attribute") or left
                name = self.word(left) if left.type in _WORDS else ""
        made = Func(node, name, parent, owner=owner)
        if not self.python and above is not None and above.type == "arguments" and above.named_child_count == 2:
            first = above.named_children[0]
            made.fed = first.type == "string" and first.end_byte - first.start_byte < 12 and self.text(first)[1:-1] in ("data", "message")
        held = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        kids = ([held] if held.type == "identifier" else self.kids(held)) if held is not None else []
        for kid in kids:
            default = kid.child_by_field_name("value") or (kid.child_by_field_name("right") if kid.type == "assignment_pattern" else None)
            inner = kid.child_by_field_name("name") or kid.child_by_field_name("left") or kid.child_by_field_name("pattern") or (
                kid.named_children[0] if kid.type in ("typed_parameter", "list_splat_pattern", "dictionary_splat_pattern", "rest_pattern") and kid.named_children else kid)
            if kid.type in ("comment", "keyword_separator", "positional_separator"):
                continue
            word = self.word(inner) if inner.type == "identifier" else ""
            made.params.append((word if "splat" not in kid.type and kid.type != "rest_pattern" else "", default))
        if self.python and owner and node.type == "function_definition" and made.params and made.params[0][0] in ("self", "cls"):
            made.params.pop(0)
        for index, (each, _default) in enumerate(made.params):
            made.places.setdefault(each, index)
        body = node.child_by_field_name("body")
        if body is not None and body.type not in ("block", "statement_block"):
            made.returns.append(body)
        self.functions.append(made)
        at = self.at_node[node.id] = len(self.functions) - 1
        if name:
            self.by_name.setdefault(name, []).append(at)
        return at

    def _import(self, node: Any) -> None:
        if self.python:
            module = node.child_by_field_name("module_name")
            head = "".join(self.text(module).split())[:200] if module is not None else ""
            for kid in self.kids(node):
                if kid == module:
                    continue
                if kid.type == "wildcard_import":
                    self.stars.append(head)
                    continue
                name, alias = kid.child_by_field_name("name") or kid, kid.child_by_field_name("alias")
                whole = "".join(self.word(name).split())[:200]
                full = f"{head}.{whole}" if head else whole
                if alias is not None:
                    self.aliases[self.word(alias)] = full
                elif head:
                    self.aliases[whole] = full
                else:
                    self.aliases[whole.split(".")[0]] = whole.split(".")[0]
            return
        source = node.child_by_field_name("source")
        module = _module(self.string(source) or "") if source is not None else ""
        for kid in textread.descendants(node, meter=self.meter, path=self.path):
            if kid.type == "import_specifier":
                name, alias = kid.child_by_field_name("name"), kid.child_by_field_name("alias")
                self.aliases[self.word(alias or name)] = f"{module}.{self.word(name)}"
            elif kid.type == "namespace_import" and kid.named_children:
                self.aliases[self.word(kid.named_children[0])] = module
            elif kid.type == "import_clause":
                for each in self.kids(kid):
                    if each.type == "identifier":
                        self.aliases[self.word(each)] = module

    def _give(self, pattern: Any, made: Def, func: int, assigned: list[Any], declares: bool, body: bool = False, pick: tuple[Any, ...] = ()) -> None:
        """A name, or the names of a pattern, on the left of a value."""
        stack = [(pattern, pick)]
        while stack:
            left, pick = stack.pop()
            kind = left.type
            if not self.pay(UNIT + len(pick)) or len(pick) > CHAIN:
                self.miss(self.source.line(left))
                continue
            each = Def(made.end, made.kind, made.node, made.block, made.func, made.loop, made.around, pick)
            if kind in ("identifier", "shorthand_property_identifier_pattern"):
                if kind != "identifier" and not pick:
                    each.pick = (self.word(left),)
                name = self.word(left)
                if declares and not self.python:
                    self.declared[func, name] = True
                assigned.append((func, name, each, declares))
                if body:
                    self.fields.setdefault(name, []).append(each)
            elif kind in ("attribute", "member_expression"):
                last = left.child_by_field_name("attribute") or left.child_by_field_name("property")
                if last is not None:
                    self.fields.setdefault(self.word(last), []).append(each)
            elif kind in ("subscript", "subscript_expression"):
                held = left.child_by_field_name("subscript") or left.child_by_field_name("index")
                key = self.string(held) if held is not None and held.type == "string" else None
                if key is not None:
                    self.fields.setdefault(key, []).append(each)
            elif kind in ("pattern_list", "tuple_pattern", "list_pattern", "array_pattern", "tuple", "list"):
                stack.extend((kid, (*pick, at)) for at, kid in enumerate(self.kids(left)))
            elif kind == "object_pattern":
                for kid in self.kids(left):
                    if kid.type == "pair_pattern":
                        key, value = kid.child_by_field_name("key"), kid.child_by_field_name("value")
                        if key is not None and value is not None:
                            stack.append((value, (*pick, self.word(key))))
                    elif kid.type == "object_assignment_pattern" and kid.named_children:
                        stack.append((kid.named_children[0], (*pick, self.word(kid.named_children[0]))))
                    elif kid.type == "shorthand_property_identifier_pattern":
                        stack.append((kid, (*pick, self.word(kid))))
            elif kind in ("parenthesized_expression", "as_pattern_target", "assignment_pattern") and left.named_children:
                stack.append((left.named_children[0], pick))

    def _assigned(self, node: Any, func: int, block: tuple[int, int], loop: Any, body: bool, assigned: list[Any]) -> None:
        kind = node.type
        if kind in ("assignment", "variable_declarator", "assignment_expression", "named_expression", "public_field_definition", "field_definition"):
            left = node.child_by_field_name("left") or node.child_by_field_name("name") or node.child_by_field_name("property")
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            if left is not None and right is not None:
                self._give(left, Def(node.end_byte, "=", right, block, func, *(loop or (None, (-1, -1)))), func, assigned, kind == "variable_declarator", body)
            elif left is not None and kind == "variable_declarator" and left.type == "identifier":
                self.declared[func, self.word(left)] = True
        elif kind in ("augmented_assignment", "augmented_assignment_expression"):
            left, right, operator = (node.child_by_field_name(name) for name in ("left", "right", "operator"))
            if left is not None and right is not None and operator is not None and self.text(operator) == "+=":
                self._give(left, Def(node.end_byte, "+=", right, block, func, *(loop or (None, (-1, -1)))), func, assigned, False)
        elif kind in _LOOPS:
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            inner = node.child_by_field_name("body")
            if left is not None and right is not None and inner is not None:
                self._give(left, Def(inner.start_byte, "for", right, (inner.start_byte, inner.end_byte), func), func, assigned, True)
        elif kind == "as_pattern" and len(node.named_children) > 1:
            self._give(node.named_children[1], Def(node.end_byte, "with", node.named_children[0], block, func, *(loop or (None, (-1, -1)))), func, assigned, True)

    def _changes(self, node: Any, above: Any, called: Any, func: int, block: tuple[int, int], loop: Any, assigned: list[Any]) -> None:
        """`parts.append(x)` and the like give the list they work on another value."""
        method, held = called.child_by_field_name("attribute") or called.child_by_field_name("property"), called.child_by_field_name("object")
        if method is None or held is None:
            return
        how = {"append": "append", "push": "append", "extend": "extend", "reverse": "reverse", "write": "append"}.get(self.word(method))
        args = self.arguments(node)[0] if how is not None else []
        if how is not None and (args or how == "reverse") and above is not None and above.type == "expression_statement":
            self._give(held, Def(node.end_byte, how, args[0] if args else node, block, func, *(loop or (None, (-1, -1)))), func, assigned, False)

    def arguments(self, call: Any) -> tuple[list[Any], dict[str, Any]]:
        held = self.handed(call)
        return held.given, held.named

    def handed(self, call: Any) -> Arguments:
        """The arguments of a call, walked once."""
        found = self.args.get(call.id)
        if found is not None:
            return found
        found = self.args[call.id] = Arguments()
        held = call.child_by_field_name("arguments")
        if held is None:
            return found
        if held.type != "argument_list" and held.type != "arguments":  # `"".join(x for x in y)`, a tagged template
            found.given, found.sure = [held], 1
            return found
        sure = True
        for kid in self.kids(held):
            if kid.type == "keyword_argument":
                found.named[self.word(kid.child_by_field_name("name"))] = kid.child_by_field_name("value")
            elif kid.type != "comment":
                sure = sure and kid.type not in ("list_splat", "spread_element")
                found.sure += sure
                found.given.append(kid)
        return found

    # --- the value of a name ---

    def frame(self, func: int) -> Frame:
        held = self.frames.get(func)
        if held is None:
            held = self.frames[func] = Frame(func, alone=True)
        return held

    def lookup(self, name: str, position: float, frame: Frame) -> list[Val] | None:
        """What `name` holds at a place of the text; None when the file gives it no value."""
        if name in frame.over:
            return frame.over[name]
        func, at = frame.func, position
        while True:
            held = frame if func == frame.func else self.frame(func)
            found, sure = self._before(func, name, at, held)
            if not sure:
                index = self.functions[func].places.get(name)
                if index is not None:
                    return self.several([*found, *self._parameter(func, index, self.functions[func].params[index][1], held)])
            if found:
                return self.several(found)
            if func == 0:
                return None
            func, at = self.functions[func].parent, float("inf")

    def _before(self, func: int, name: str, position: float, frame: Frame) -> tuple[list[Val], bool]:
        defs = self.defs.get((func, name))
        if not defs:
            return [], False
        last = bisect.bisect_right(self.ends[func, name], position) - 1
        inside = position != float("inf")
        if last < 0:  # read above every line that gives it a value: in a loop, or by a function that runs later
            last = min(len(defs), 8) - 1
            inside = False
        found: list[Val] = []
        for back in range(BACK + 1):
            if last - back < 0:
                return found, False
            if back == BACK:
                return [*found, self.stop()], False
            made = defs[last - back]
            if made.kind == "for" and inside and not made.block[0] <= position <= made.block[1] and back < last:
                continue  # behind the loop, and something else gave it a value
            found += self.given(func, name, last - back, frame)
            whole = self.functions[func].node
            block = made.around if made.loop is not None and made.loop.start_byte == made.block[0] and ("rounds", func, name, last - back) in frame.memo else made.block
            if block[0] <= position < block[1] if inside else block in ((0, self.source.root.end_byte), (whole.start_byte, whole.end_byte)):
                return found, True
        return found, False

    def given(self, func: int, name: str, at: int, frame: Frame) -> list[Val]:
        """The value one assignment gives."""
        made = self.defs[func, name][at]
        key = ("def", func, name, at)
        if key in frame.memo:
            return frame.memo[key]
        if made.kind in ("+=", "append", "extend", "reverse"):  # the ones before it first: a long row of them is no nesting
            first = at
            while first and self.defs[func, name][first - 1].kind in ("+=", "append", "extend", "reverse") and ("def", func, name, first - 1) not in frame.memo:
                first -= 1
            for before in range(first, at):
                self._give_one(func, name, before, frame)
        return self._give_one(func, name, at, frame)

    def _give_one(self, func: int, name: str, at: int, frame: Frame) -> list[Val]:
        key = ("def", func, name, at)
        held = frame.memo.get(key)
        if held is not None:
            return held
        made = self.defs[func, name][at]
        frame.memo[key] = [Val(name=name)]
        if made.kind in ("=", "with"):
            found = [self.picked(val, made.pick) for val in self.value(made.node, frame)]
        elif made.kind == "for":
            found = [self.picked(each, made.pick) for val in self.value(made.node, frame) for each in self.elements(val, CHOICES)]
        else:
            found = self._grown(func, name, at, frame, made)
        found = frame.memo[key] = self.several([self.fitting(Val(val.v, val.made, val.name or name)) for val in found])
        return found

    def _grown(self, func: int, name: str, at: int, frame: Frame, made: Def) -> list[Val]:
        """`text += piece`, `parts.append(piece)`, once for each round of a loop over a written list."""
        before = self._before(func, name, self.ends[func, name][at] - 1, frame)[0] if at else []
        if not before:
            index = self.functions[func].places.get(name)
            before = self._parameter(func, index, self.functions[func].params[index][1], frame) if index is not None else []
        before = before or [Val("" if made.kind == "+=" else (), name=name)]
        if made.kind == "reverse":
            return [self._reversed(val) for val in before]
        rounds = self._rounds(made, frame) if made.loop is not None else None
        if rounds == [] and self.missed:
            return [self.stop(union(before), name)]
        if rounds:  # every round of it runs
            frame.memo["rounds", func, name, at] = []
        pieces = [self.value(made.node, turn)[0] for turn in rounds] if rounds else None
        found = []
        for val in before:
            for piece in ([None] if pieces is not None else self.value(made.node, frame)):
                parts = pieces if pieces is not None else [piece]
                if made.kind == "append":
                    if isinstance(val.v, tuple):
                        found.append(self.row(itertools.chain(val.v, parts), val.made | union(parts)))
                    else:
                        found.append(Val(None, union([val, *parts]), val.name))
                elif made.kind == "extend" or isinstance(val.v, tuple):
                    grown = (each for part in [val, *parts] for each in (part.v if isinstance(part.v, tuple) else (part,)))
                    found.append(self.row(grown, union([val, *parts])) if isinstance(val.v, tuple) else Val(None, union([val, *parts]), val.name))
                else:
                    found.append(self._joined([val, *parts]))
        return found

    def _rounds(self, made: Def, frame: Frame) -> list[Frame] | None:
        """One frame for each round of the loop a statement stands in, when the file says what it goes over; none when a bound ends it."""
        left, right = made.loop.child_by_field_name("left"), made.loop.child_by_field_name("right")
        if left is None or right is None:
            return None
        over = self.value(right, frame)[0]
        each = self.elements(over, ELEMENTS) if over.v is not None else []
        names = self.names(left)
        if not each or not names:
            return None
        found = []
        for one in each:
            turn = self.turn(frame, names, one)
            if turn is None:
                return []
            found.append(turn)
        return found

    def names(self, pattern: Any) -> list[tuple[str, tuple[int, ...]]]:
        found, stack = [], [(pattern, ())]
        while stack:
            node, pick = stack.pop()
            if not self.pay(UNIT + len(pick)) or len(pick) > CHAIN:
                self.missed = True
                break
            if node.type == "identifier":
                found.append((self.word(node), pick))
            elif node.type in ("pattern_list", "tuple_pattern", "list_pattern", "array_pattern", "lexical_declaration", "variable_declarator"):
                more = node.type.endswith(("pattern", "list"))
                stack.extend((kid, (*pick, at) if more else pick) for at, kid in enumerate(self.kids(node)))
        return found

    def _parameter(self, func: int, index: int, default: Any, frame: Frame) -> list[Val]:
        name = self.functions[func].params[index][0]
        if name in frame.bound:
            return frame.bound[name]
        made = [Val(name=name, made=frozenset({FETCHED if index == 0 and self.functions[func].fed else GIVEN}))]
        if not frame.alone:
            return made
        key = ("parameter", func, index)
        if key in frame.memo:
            return frame.memo[key]
        frame.memo[key] = made
        found = []
        sites = self.called_at(func)
        if len(sites) > SITES:
            found.append(self.stop())
        for site, around in sites[:SITES]:
            node = self.argument(site, func, index)
            if node is not None:
                found += self.value(node, self.frame(around))
        if index == 0 and (over := self._each_of(func)) is not None:
            found += [each for val in self.value(over, self.frame(self.functions[func].parent)) if isinstance(val.v, tuple) for each in self.elements(val, CHOICES)]
        if default is not None:
            found += self.value(default, self.frame(self.functions[func].parent))
        frame.memo[key] = self.several(found) or made
        return frame.memo[key]

    def _each_of(self, func: int) -> Any:
        """The list a function is given for: `NAMES` in `NAMES.forEach(name => ...)`. None for no such call."""
        around = self.functions[func].node.parent if not self.python else None
        call = around.parent if around is not None and around.type == "arguments" and around.named_children[0].id == self.functions[func].node.id else None
        function = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
        if function is None or function.type != "member_expression" or self.word(function.child_by_field_name("property")) not in ("forEach", "map", "flatMap"):
            return None
        return function.child_by_field_name("object")

    def called_at(self, func: int) -> list[tuple[Any, int]]:
        held = self.functions[func]
        name = held.owner if held.name in ("__init__", "constructor") and held.owner else held.name
        sites = [site for site in self.sites.get(name, []) if self._calls(site[0], held)] if name else []
        return sites

    def _calls(self, site: Any, held: Func) -> bool:
        """Whether a call by the last name of a function can be one of it: `subprocess.run(x)` calls no `run` of the file."""
        called = site.child_by_field_name("function") or site.child_by_field_name("constructor")
        if called.type not in ("attribute", "member_expression"):
            return True
        owner = called.child_by_field_name("object")
        name = self.word(owner) if owner is not None and owner.type == "identifier" else ""
        return name not in self.aliases and _normal(name) not in _RUNNING_MODULES and (bool(held.owner) or not self.python)

    def argument(self, site: Any, func: int, index: int) -> Any:
        held = self.handed(site)
        name = self.functions[func].params[index][0]
        return held.named[name] if name in held.named else held.given[index] if index < held.sure else None

    def bound(self, site: Any, func: int, frame: Frame) -> dict[str, list[Val]] | None:
        """What a call gives the parameters of a function; a name that is given nothing is missing. None when a bound ends it."""
        found = {}
        for index, (param, default) in enumerate(self.functions[func].params):
            if not self.pay(UNIT):
                return None
            each = self.argument(site, func, index)
            if each is not None:
                found[param] = self.value(each, frame)
            elif default is not None:
                found[param] = self.value(default, self.frame(self.functions[func].parent))
        return found

    # --- the value of an expression ---

    def label(self, node: Any) -> str:
        """What an unknown value is called: its own text when that is short, and else what it calls."""
        for _level in range(CHAIN):
            if node is None or node.end_byte - node.start_byte <= 80:
                break
            node = node.child_by_field_name("function")
        else:
            return "value"
        return re.sub(r"\W+", "_", self.text(node)).strip("_")[:60] or "value" if node is not None else "value"

    def _pieces(self, node: Any, names: bool = False) -> int:
        """How many written texts an expression puts together, 20 at most; with `names` the names of texts count too."""
        count, stack = 0, [node]
        for _step in range(300):
            if not stack or count >= 20:
                break
            node = stack.pop()
            if node.type in ("string", "template_string") and (put := [kid for kid in self.kids(node) if kid.type in ("interpolation", "template_substitution")]):
                stack.extend(inner for kid in put[:300] for inner in self.kids(kid)[:1])
            elif node.type in ("string", "template_string") or names and _step and node.type == "identifier":
                count += 1
            elif node.type in _CALLS:
                stack.extend(self.arguments(node)[0][:300])
                function = node.child_by_field_name("function")
                stack.extend([function] if function is not None and function.type != "identifier" else [])
            elif node.type in ("binary_operator", "binary_expression", "concatenated_string", "parenthesized_expression", "list", "array"):
                stack.extend(self.kids(node)[:300])
            elif node.type in ("attribute", "member_expression"):
                stack.append(node.child_by_field_name("object"))
        return max(1, count)

    def value(self, node: Any, frame: Frame) -> list[Val]:
        if node is None:
            return [UNKNOWN]
        held = frame.memo.get(node.id)
        if held is not None:
            return held
        name = self.label(node)
        self.steps -= 1
        if self.steps <= 0 or self.depth >= DEPTH or not self.pay(UNIT):
            return [self.stop(name=name)]
        frame.memo[node.id] = [Val(name=name)]
        self.depth += 1
        try:
            found = self.several(map(self.fitting, self._value(node, frame))) or [Val(name=name)]
        finally:
            self.depth -= 1
        frame.memo[node.id] = found
        return found

    def _value(self, node: Any, frame: Frame) -> list[Val]:
        kind = node.type
        if kind in ("string", "template_string", "concatenated_string"):
            return self._string(node, frame)
        if kind in ("integer", "number", "float"):
            try:
                return [Val(int(self.text(node).replace("_", ""), 0))] if node.end_byte - node.start_byte < 30 else [UNKNOWN]
            except ValueError:
                return [UNKNOWN]
        if kind in ("identifier", "shorthand_property_identifier"):
            name = self.word(node)
            found = self.lookup(name, node.start_byte, frame)
            return found if found is not None else [Val(name=name)]
        if kind in ("binary_operator", "binary_expression", "boolean_operator"):
            return self._binary(node, frame)
        if kind in ("list", "tuple", "array", "set", "expression_list"):
            return self._list([kid for kid in self.kids(node) if kid.type != "comment"], frame, node.named_child_count > ELEMENTS)
        if kind in ("dictionary", "object"):
            return [self._mapping(node, frame)]
        if kind in ("parenthesized_expression", "await", "await_expression", "non_null_expression", "as_expression", "satisfies_expression", "type_assertion", "list_splat", "spread_element",
                    "expression_statement"):
            return self.value(node.named_children[0], frame) if node.named_children else [UNKNOWN]
        if kind in ("conditional_expression", "ternary_expression"):
            first = node.child_by_field_name("consequence") or node.named_children[0]
            other = node.child_by_field_name("alternative") or node.named_children[-1]
            return [*self.value(first, frame), *self.value(other, frame)]
        if kind in ("named_expression", "assignment_expression"):
            return self.value(node.child_by_field_name("value") or node.child_by_field_name("right"), frame)
        if kind == "unary_operator" or kind == "unary_expression":
            held = self.value(node.named_children[-1], frame)[0] if node.named_children else UNKNOWN
            return [Val(-held.v, held.made)] if isinstance(held.v, int) and node.children[0].type == "-" else [Val(None, held.made, held.name)]
        if kind in ("list_comprehension", "generator_expression", "set_comprehension"):
            return [self._comprehension(node, frame)]
        if kind in ("subscript", "subscript_expression"):
            return self._subscript(node, frame)
        if kind in ("attribute", "member_expression"):
            return self._attribute(node, frame)
        if kind in _CALLS:
            return self._call(node, frame)
        return [Val(name=self.label(node))]

    def _string(self, node: Any, frame: Frame) -> list[Val]:
        if node.type == "concatenated_string":
            return self.joined([self.value(kid, frame) for kid in self.kids(node) if kid.type != "comment"])
        plain = self.string(node)
        if plain is not None:
            plain = _plain(plain)
            return [Val(plain.encode("latin-1", "replace") if self.python and re.match(rb"[rR]?[bB]", node.children[0].text or b"") else plain)]
        parts: list[list[Val]] = []
        for kid in self.kids(node, every=True):
            if kid.type in ("interpolation", "template_substitution"):
                inner = kid.child_by_field_name("expression") or (kid.named_children[0] if kid.named_children else None)
                parts.append(self.value(inner, frame))
            elif kid.type in ("string_content", "string_fragment", "escape_sequence", "escape_interpolation"):
                raw = self.text(kid)
                raw = textread.py_string_part(kid) if self.python else textread.js_unescape(raw)
                parts.append([Val(_plain(raw.replace("{{", "{").replace("}}", "}") if self.python else raw))])
        return self.joined(parts, texts=True)

    def joined(self, parts: list[list[Val]], *, texts: bool = False) -> list[Val]:
        """Values one after the other, for each choice of their parts; past `CHOICES` of them one part at a time changes."""
        count = 1
        for part in parts:
            count *= len(part)
            if count > CHOICES:
                break
        first = [part[0] for part in parts]
        if count == 1:
            return [self._joined(first, texts=texts)]
        if count <= CHOICES:
            rows: Iterable[Sequence[Val]] = itertools.product(*parts)
        else:
            rows = itertools.chain([first], ([*first[:at], other, *first[at + 1:]] for at, part in enumerate(parts) for other in part[1:]))
        found = []
        for row in rows:
            if len(found) >= CHOICES or not self.pay(len(row)):
                return [*found, self.stop()]
            found.append(self._joined(row, texts=texts))
        return found if count <= CHOICES else [*found, self.stop()]

    def _joined(self, parts: Sequence[Val], *, texts: bool = False) -> Val:
        """Values added up: numbers, lists, bytes, or texts."""
        if len(parts) == 1 and not texts:
            return parts[0]
        made = union(parts)
        if not texts:
            if all(isinstance(part.v, int) for part in parts):
                return self.fitting(Val(sum(part.v for part in parts), made))
            if any(isinstance(part.v, tuple) for part in parts):
                return self.row((each for part in parts for each in (part.v if isinstance(part.v, tuple) else (part,))), made, parts[0].name)
            if all(isinstance(part.v, bytes) for part in parts):
                return self.blob((part.v for part in parts), made, parts[0].name)
            if all(part.v is None for part in parts):
                return Val(None, made, parts[0].name)
        return self.built(map(text_of, parts), made)

    def _binary(self, node: Any, frame: Frame) -> list[Val]:
        held = node.child_by_field_name("operator")
        operator = held.type if held is not None else ""
        if operator == "+":
            parts, left = [], node
            while left.type == node.type and left.child_by_field_name("operator").type == "+" and self.pay(UNIT):
                parts.append(left.child_by_field_name("right"))
                left = left.child_by_field_name("left")
            parts.append(left)
            return self.joined([self.value(part, frame) for part in reversed(parts)])
        left, right = self.value(node.child_by_field_name("left"), frame), self.value(node.child_by_field_name("right"), frame)
        if operator in ("||", "??", "&&", "and", "or"):
            return [*left, *right]
        one, two = left[0], right[0]
        made = one.made | two.made
        if isinstance(one.v, int) and isinstance(two.v, int):
            made = made | {CHARS} if operator == "^" else made
            if max(one.v.bit_length(), two.v.bit_length()) > BITS or operator == "<<" and two.v > BITS:
                return [self.stop(made)]
            if operator in ("<<", ">>") and two.v < 0 or operator in ("%", "//") and two.v == 0:
                return [Val(None, made)]
            try:
                value = {"^": lambda: one.v ^ two.v, "-": lambda: one.v - two.v, "*": lambda: one.v * two.v, "%": lambda: one.v % two.v, "//": lambda: one.v // two.v, "&": lambda: one.v & two.v,
                         "|": lambda: one.v | two.v, ">>": lambda: one.v >> two.v, "<<": lambda: one.v << two.v}.get(operator, lambda: None)()
            except (OverflowError, ValueError):
                value = None
            return [self.fitting(Val(value, made))]
        if operator == "%" and any(isinstance(val.v, (str, bytes)) for val in left):
            return [self._percent(val, other) for val, other in itertools.islice(itertools.product(left, right), CHOICES + 1)]
        if operator == "/":  # a path
            return self.joined([left, [Val("/")], right], texts=True) if any(isinstance(val.v, str) for val in (*left, *right)) else [Val(None, made, one.name)]
        if operator == "*":
            for text, times in ((one.v, two.v), (two.v, one.v)):
                if isinstance(text, (str, bytes, tuple)) and isinstance(times, int):
                    if not text or times <= 0:
                        return [Val(text[:0], made)]
                    again = itertools.repeat(text, min(times, TEXT + 1))
                    return [self.row(itertools.chain.from_iterable(again), made) if isinstance(text, tuple) else self.built(again, made) if isinstance(text, str) else self.blob(again, made)]
        return [Val(None, made | {DECODED} if operator == "^" else made, one.name)]

    def _list(self, kids: list[Any], frame: Frame, cut: bool = False) -> list[Val]:
        held = [(kid, self.value(kid, frame)) for kid in kids]
        first: list[Val] = []
        spots: list[tuple[int, list[Val]]] = []
        for kid, vals in held:
            if kid.type in ("list_splat", "spread_element"):
                first += self.elements(vals[0], ELEMENTS) if vals[0].v is not None else [vals[0]]
                continue
            if len(vals) > 1:
                spots.append((len(first), vals[1:]))
            first.append(vals[0])
        if cut:
            first.append(self.stop())
        found = [self.row(first)]
        for at, others in spots:
            for other in others:
                if len(found) >= CHOICES:
                    return [*found, self.stop()]
                found.append(self.row(itertools.chain(itertools.islice(first, at), [other], itertools.islice(first, at + 1, None))))
        return found

    def _mapping(self, node: Any, frame: Frame) -> Val:
        found: dict[Any, Val] = {}
        for kid in self.kids(node):
            if kid.type == "pair":
                key, value = kid.child_by_field_name("key"), kid.child_by_field_name("value")
                name = self.word(key) if key.type == "property_identifier" else self.value(key, frame)[0].v
                if isinstance(name, (str, int)):
                    found[name] = self.value(value, frame)[0]
            elif kid.type == "shorthand_property_identifier":
                found[self.word(kid)] = self.value(kid, frame)[0]
        return Val(found, union(found.values()) | (frozenset({CUT}) if node.named_child_count > ELEMENTS else frozenset()))

    def elements(self, val: Val, most: int) -> list[Val]:
        """What a loop over a value gives; for one nobody knows the same value once."""
        held = val.v
        if not isinstance(held, (tuple, dict, bytes)) and (not isinstance(held, str) or OPEN in held):
            return [Val(None, val.made, val.name)]
        row = self.take(held if isinstance(held, tuple) else (Val(each) for each in held) if isinstance(held, dict) else (Val(each, val.made) for each in held), most, 2 * UNIT)
        return row if len(row) == len(held) else [*row, self.stop()]

    def picked(self, val: Val, pick: tuple[Any, ...]) -> Val:
        for key in pick:
            held = val.v
            if isinstance(held, dict) and key in held:
                val = held[key]
            elif isinstance(held, tuple) and isinstance(key, int) and -len(held) <= key < len(held):
                val = held[key]
            else:
                val = Val(None, val.made, key if isinstance(key, str) else val.name)
        return val

    def _comprehension(self, node: Any, frame: Frame) -> Val:
        body = node.child_by_field_name("body") or node.named_children[0]
        clauses = [kid for kid in self.kids(node) if kid.type == "for_in_clause"]
        frames = [frame]
        for clause in clauses:
            left, right = clause.child_by_field_name("left"), clause.child_by_field_name("right")
            names = self.names(left) if left is not None else []
            more = []
            for each in frames:
                over = self.value(right, each)[0]
                for one in self.elements(over, ELEMENTS):
                    turn = self.turn(each, names, one) if len(more) < ELEMENTS else None
                    if turn is None:
                        return self.stop(over.made, over.name)
                    more.append(turn)
                if over.v is None:  # how often nobody knows
                    made = self.value(body, more[-1])[0].made if more else frozenset()
                    return Val(None, over.made | made, over.name)
            frames = more
        return self.row(self.value(body, each)[0] for each in frames)

    def _subscript(self, node: Any, frame: Frame) -> list[Val]:
        name, _hidden = self.callee(node, frame)
        if name is not None and name.startswith(("os.environ.", "process.env.")):
            return [Val(name=name.rpartition(".")[2], made=frozenset({ENVIRONMENT}))]
        owner = node.child_by_field_name("value") or node.child_by_field_name("object")
        key = node.child_by_field_name("subscript") or node.child_by_field_name("index")
        if self.python and key is not None and key.type == "integer" and owner.type == "attribute" and self.word(owner.child_by_field_name("attribute")) == "parents":
            held, steps = self.value(owner.child_by_field_name("object"), frame), int(self.text(key)) if re.fullmatch(r"\d", self.text(key)) else CHAIN
            for _step in range(steps + 1 if steps < CHAIN else 0):
                held = [_above(val) for val in held]
            return held if steps < CHAIN else [Val(name="parents")]
        held = self.value(owner, frame)
        if key is None:
            return [Val(None, held[0].made, held[0].name)]
        if key.type == "slice":
            return [self._slice(val, key, frame) for val in held]
        keys = self.value(key, frame)
        found: list[Val] = []
        for val in held:
            for each in keys:
                if isinstance(val.v, dict):
                    found += ([val.v[each.v]] if isinstance(each.v, (str, int)) and each.v in val.v else itertools.islice(val.v.values(), CHOICES + 1) if each.v is None else
                              [Val(None, val.made & {CUT}, text_of(each)[:60])])
                elif isinstance(val.v, (tuple, str, bytes)) and isinstance(each.v, int) and -len(val.v) <= each.v < len(val.v):
                    one = val.v[each.v]
                    found.append(one if isinstance(one, Val) else Val(one, val.made))
                elif isinstance(val.v, tuple) and each.v is None:
                    found += val.v[:CHOICES + 1]
                else:
                    found.append(Val(None, val.made, each.v[:60] if isinstance(each.v, str) else val.name))
                if len(found) > CHOICES or not self.pay(UNIT):
                    return [*found, self.stop()]
        return found

    def _slice(self, val: Val, node: Any, frame: Frame) -> Val:
        bounds: list[Any] = [None, None, None]
        at = 0
        for kid in self.kids(node, every=True):
            if kid.type == ":":
                at += 1
            elif kid.is_named and at < 3:
                bounds[at] = self.value(kid, frame)[0].v
                if not isinstance(bounds[at], int):
                    return Val(None, val.made, val.name)
        back = bounds[2] is not None and bounds[2] < 0
        made = val.made | {REVERSED} if back else val.made
        if isinstance(val.v, (tuple, bytes)) or isinstance(val.v, str) and OPEN not in val.v:
            return self._cut_out(val, slice(*bounds), made) if bounds[2] != 0 else Val(None, made, val.name)
        return Val(None, made, val.name)

    def _cut_out(self, val: Val, part: slice, made: frozenset[str]) -> Val:
        """A part of a text, of bytes or of a list."""
        size = len(range(*part.indices(len(val.v))))
        return Val(val.v[part], made, val.name) if self.pay(size + 1) else self.stop(made, val.name)

    def _reversed(self, val: Val) -> Val:
        if isinstance(val.v, (tuple, bytes)) or isinstance(val.v, str) and OPEN not in val.v:
            return self._cut_out(val, slice(None, None, -1), val.made | {REVERSED})
        return Val(None, val.made | {REVERSED}, val.name)

    def _attribute(self, node: Any, frame: Frame) -> list[Val]:
        name, _hidden = self.callee(node, frame)
        last = self.word(node.child_by_field_name("attribute") or node.child_by_field_name("property") or node)
        if name is not None:
            if name in _LETTERS:
                return [Val(_LETTERS[name])]
            if name.startswith(("process.env.", "os.environ.")):
                return [Val(name=last, made=frozenset({ENVIRONMENT}))]
            if name in ("sys.argv", "process.argv", "sys.stdin", "process.stdin"):
                return [Val(name=last, made=frozenset({GIVEN}))]
            if name in ("os.sep", "path.sep"):
                return [Val("/")]
        owner = node.child_by_field_name("object")
        if not self.python and last in _META and self.text(owner) == "import.meta":
            return [Val(name=_META[last])]
        held = self.value(owner, frame)
        if any(isinstance(val.v, dict) and last in val.v for val in held):
            return [val.v[last] for val in held if isinstance(val.v, dict) and last in val.v]
        if last in self.fields:
            key = ("field", last)
            root = self.frame(0)
            if key not in root.memo:
                root.memo[key] = [Val(name=last)]
                held = [self.picked(val, made.pick) for made in self.fields[last][-CHOICES:] for val in self.value(made.node, self.frame(made.func))]
                root.memo[key] = self.several([*held, *([self.stop()] if len(self.fields[last]) > CHOICES else [])])
            return root.memo[key]
        if last in ("parent", "name", "stem") and isinstance(held[0].v, str):
            above, _slash, end = held[0].v.rpartition("/")
            if _OWN_PLACE.fullmatch(held[0].v) is not None:
                return [_above(val) if last == "parent" else Val(None, val.made, last) for val in held]
            return [Val(above if last == "parent" else end if last == "name" else end.rpartition(".")[0] or end, held[0].made)]
        if last == "path" and LISTED in held[0].made:  # of an entry of `os.scandir`
            return held
        if last in _KEPT_FIELDS:
            return [Val(val.v, val.made, val.name) for val in held]
        if last in ("stdout", "stderr") and OUTPUT in held[0].made:
            return held
        return [Val(None, held[0].made & {PARSED, GIVEN, FETCHED, ENVIRONMENT, CUT}, last)]

    # --- calls ---

    def _call(self, node: Any, frame: Frame) -> list[Val]:
        function = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        given, named = self.arguments(node)
        name, _hidden = self.callee(function, frame)
        label = self.label(function) if function is not None else ""
        first = self.value(given[0], frame) if given else []

        def unknown(*made: str, of: Iterable[Val] = ()) -> list[Val]:
            return [Val(None, union(of) | frozenset(made), label)]

        if name is not None:
            if name in ("chr", "unichr", "String.fromCharCode", "String.fromCodePoint", "String.fromCharCode.apply", "String.fromCharCode.call"):
                codes = given[1:] if name.endswith((".apply", ".call")) else given
                row = [each for kid in codes for val in self.value(kid, frame)[:1] for each in (self.elements(val, ELEMENTS) if isinstance(val.v, tuple) else [val])]
                if row and all(isinstance(each.v, int) and 0 <= each.v < 0x110000 for each in row):
                    return [self.built((_plain(chr(each.v)) for each in row), union(row) | {CHARS})]
                return unknown(CHARS, of=row)
            if name == "ord" and first and isinstance(first[0].v, str) and len(first[0].v) == 1:
                return [Val(ord(first[0].v), first[0].made)]
            if name in ("bytes", "bytearray", "Uint8Array", "Uint8Array.from", "Buffer.from", "Buffer", "array.array") and first:
                return [self._bytes(val, given, frame, name) for val in first]
            if name in _DECODERS or name == "codecs.decode":
                return [self._decoded(val, _DECODERS.get(name) or str(self.value(given[1], frame)[0].v if len(given) > 1 else "").lower().removesuffix("_codec")) for val in first or [UNKNOWN]]
            if name == "reversed":
                return [self._reversed(val) for val in first]
            if name == "map" and len(given) > 1:
                return [self._mapped(given[0], self.value(given[1], frame)[0], frame)]
            if name in ("zip", "enumerate", "range", "Object.entries"):
                return self._rows(name, [self.value(kid, frame)[0] for kid in given])
            if name in _QUOTERS and first:
                return [self.built(between(map(_quoted, val.v), " ") if isinstance(val.v, tuple) else [_quoted(val)], val.made) for val in first]
            if name in ("shlex.split", "string-argv", "shell-quote.parse") and first:
                return [cut for val in first for cut in self._words_of(val)]
            if name in _NUMBERS:
                held = first[0].v if first else None
                if isinstance(held, str) and re.fullmatch(r"\s*-?\d{1,18}\s*", held):
                    return [Val(int(held))]
                return [Val(held)] if isinstance(held, int) and name != "len" else [Val(hole(first[0].name or "number" if first else "number", True))]
            if name in _PATHS:
                return self._path([self.value(kid, frame) for kid in given])
            if name in ("os.path.dirname", "path.dirname", "os.path.basename", "path.basename") and first:
                if name.endswith("dirname"):
                    return [_above(val) for val in first]
                return [Val(val.v.rpartition("/")[2], val.made) if isinstance(val.v, str) and "/" in val.v else Val(None, val.made, val.name) for val in first]
            if name in ("url.fileURLToPath", "fileURLToPath") and first:
                return first
            if name == "URL" and len(given) > 1:
                base = self.value(given[1], frame)
                if all(_OWN_PLACE.fullmatch(text_of(val)) is not None for val in base):
                    return self._path([[_above(val) for val in base], first])
            if name in _READERS or name == "urllib.request.urlretrieve":
                return unknown(FETCHED if "url" in name else _file_kind(first))
            if _FETCHES.search(name):
                return unknown(FETCHED)
            if name in _PARSERS:
                return [self._parsed(name, val) for val in first] if first else unknown(PARSED)
            if name in ("json.dumps", "JSON.stringify") and first:
                return [self.built([json.dumps(val.v)], val.made) if isinstance(val.v, str) and OPEN not in val.v else Val(None, val.made, val.name) for val in first]
            if name in ("os.environ.get", "os.getenv", "getenv"):
                default = given[1] if len(given) > 1 else named.get("default")
                key = text_of(first[0]) if first and isinstance(first[0].v, str) else "variable"
                return [Val(name=key, made=frozenset({ENVIRONMENT})), *(self.value(default, frame) if default is not None else [])]
            if name in ("input", "raw_input", "prompt"):
                return unknown(GIVEN)
            if name in _HOMES:
                return [Val("~")]
            if name in ("glob.glob", "glob.iglob") and first:
                return [Val((self.built([re.sub(r"\*+", hole(EACH), val.v)], val.made | {LISTED}),)) if isinstance(val.v, str) else Val(None, val.made, val.name) for val in first]
            if name in _LISTS and first:  # the names of a folder: one stands for all of them
                each = Val(hole(EACH), frozenset({LISTED}))
                if name == "os.walk":
                    return [Val((Val((val, Val((each,)), Val((each,)))),)) for val in first]
                return [Val((self.built([text_of(val), "/", hole(EACH)], val.made | {LISTED}) if name == "os.scandir" else each,)) for val in first]
            if name in _SAME and first:
                return first
            if name in _SHELL or name in _ARGS:
                return unknown(OUTPUT)
        local = self._local(function, node, frame)
        if local is not None:
            return local
        method = function.child_by_field_name("attribute") or function.child_by_field_name("property") if function is not None else None
        if method is not None:
            return self._method(self.word(method), function.child_by_field_name("object"), given, named, frame, label)
        if _DECODES.search(label):
            return unknown(DECODED, of=first)
        return [Val(None, union(first) & {FETCHED, DECODED, CHARS, REVERSED, CUT}, label)]

    def _local(self, function: Any, node: Any, frame: Frame) -> list[Val] | None:
        """What a function of the file gives back for these arguments."""
        last = (function.child_by_field_name("attribute") or function.child_by_field_name("property") or function) if function is not None else None
        while last is not None and last.type == "parenthesized_expression" and last.named_children and self.pay(UNIT):
            last = last.named_children[0]
        if last is None:
            return None
        if last.type in _FUNCTIONS:  # `(lambda x: ...)(y)`
            places = [self.at_node[last.id]] if last.id in self.at_node else []
        else:
            places = self.by_name.get(self.word(last), []) if last.type in _WORDS else []
        found: list[Val] = [self.stop()] if len(places) > SITES else []
        for at in places[-SITES:]:
            held = self.functions[at]
            if not held.returns:
                continue
            bound = self.bound(node, at, frame)
            if bound is None or not self.pay(UNIT * (len(held.params) + sum(map(len, bound.values())))):
                return [*found, self.stop(name=held.name)]
            bound = {param: bound.get(param) or [Val(name=param)] for param, _default in held.params}
            key = (at, tuple(tuple((_key(val), val.made, val.name) for val in vals) for vals in bound.values()))
            if key not in self.given_back:
                self.given_back[key] = bound, [Val(name=held.name)]  # a function that calls itself ends here
                inner = Frame(at, bound)
                self.given_back[key] = bound, self.several([*(val for back in held.returns[:SITES] for val in self.value(back, inner)), *([self.stop()] if len(held.returns) > SITES else [])])
            found += self.given_back[key][1]
        if not found:
            return None
        if _DECODES.search(self.word(last)[:80] if last.type not in _FUNCTIONS else "") and all(val.v is None for val in found):
            return [val.plus(DECODED) for val in found]
        return found

    def _mapped(self, function: Any, over: Val, frame: Frame) -> Val:
        """A function used on each element of a list."""
        name, _hidden = self.callee(function, frame)
        places = [self.at_node[function.id]] if function.id in self.at_node else self.by_name.get(self.word(function), [])[-1:] if function.type in _WORDS else []
        row = []
        for one in self.elements(over, ELEMENTS):
            if name == "chr" or name == "String.fromCharCode":
                row.append(Val(chr(one.v) if isinstance(one.v, int) and 0 <= one.v < 0x110000 else None, one.made | {CHARS}, one.name))
            elif name in ("str", "String"):
                row.append(Val(text_of(one), one.made))
            elif places:
                if not self.pay(4 * UNIT):
                    return self.stop(over.made, over.name)
                held = self.functions[places[0]]
                inner = Frame(places[0], {held.params[0][0]: [one]} if held.params else {})
                row.append(self.value(held.returns[0], inner)[0] if held.returns else UNKNOWN)
            elif name in ("int", "ord"):
                row.append(Val(int(one.v) if isinstance(one.v, str) and re.fullmatch(r"\d{1,9}", one.v) else ord(one.v) if name == "ord" and isinstance(one.v, str) and len(one.v) == 1 else None, one.made))
            else:
                row.append(Val(None, one.made, one.name))
        if over.v is None:
            return Val(None, over.made | union(row), over.name)
        return self.row(row, over.made | union(row))

    def _rows(self, name: str, vals: list[Val]) -> list[Val]:
        if name == "range":
            if vals and all(isinstance(val.v, int) for val in vals) and (len(vals) < 3 or vals[2].v):
                span = range(*(val.v for val in vals[:3]))
                row = self.row(map(Val, itertools.islice(span, ELEMENTS)))
                return [row if not span[ELEMENTS:] else self.stop()]
            return [UNKNOWN]
        if name == "Object.entries":
            return [self._pairs(vals[0]) if vals and isinstance(vals[0].v, dict) else UNKNOWN]
        if not vals or any(val.v is None for val in vals):
            return [Val(None, union(vals), vals[0].name if vals else "")]
        rows = [self.elements(val, ELEMENTS) for val in vals[:1 if name == "enumerate" else None]]
        pairs = zip(map(Val, itertools.count()), rows[0], strict=False) if name == "enumerate" else zip(*rows, strict=False)
        if not self.pay(UNIT * (1 + len(rows)) * min(map(len, rows))):
            return [self.stop(union(vals), vals[0].name)]
        return [self.row(map(Val, pairs), union(vals))]

    def _pairs(self, val: Val) -> Val:
        """The names and values of a dictionary, two and two."""
        return self.row((Val((Val(key), each)) for key, each in val.v.items()), val.made) if self.pay(4 * UNIT * len(val.v)) else self.stop(val.made, val.name)

    def _path(self, parts: list[list[Val]]) -> list[Val]:
        if not parts:
            return [Val(".")]
        joined: list[list[Val]] = []
        for part in parts:
            joined += [[Val("/")], part] if joined else [part]
        return self.joined(joined, texts=True)

    def _bytes(self, val: Val, given: list[Any], frame: Frame, name: str) -> Val:
        if isinstance(val.v, tuple):
            row = val.v
            if CUT in val.made or not self.pay(len(row)):
                return Val(None, val.made | {CHARS}, val.name)
            if row and all(isinstance(each.v, int) and 0 <= each.v < 256 for each in row):
                return Val(bytes(each.v for each in row), val.made | {CHARS})
            return Val(None, val.made | {CHARS}, val.name) if row else Val(b"")
        if name.startswith("Buffer") and len(given) > 1:
            how = self.value(given[1], frame)[0].v
            if how in ("base64", "base64url", "hex"):
                return self._decoded(val, "hex" if how == "hex" else "base64")
        return Val(val.v.encode("utf-8", "replace") if isinstance(val.v, str) and OPEN not in val.v else val.v if isinstance(val.v, bytes) else None, val.made, val.name)

    def _decoded(self, val: Val, how: str) -> Val:
        if how in ("utf-8", "utf8", "ascii", "latin-1", "latin1", "utf-16", ""):
            return val
        held = val.v if not isinstance(val.v, str) or OPEN not in val.v else None
        if not isinstance(held, (str, bytes)):
            return Val(None, val.made | {DECODED}, val.name)
        if not self.pay((2 if how not in ("zlib", "gzip") else 1) * len(held)) or how in ("zlib", "gzip") and not self.pay(TEXT // 20):
            return self.stop(val.made | {DECODED}, val.name)
        found = _decode(how, held)
        if how in ("zlib", "gzip") and found is not None:
            if len(found) > TEXT or not self.pay(len(found)):
                return self.stop(val.made | {DECODED}, val.name, found[:TEXT])
        return Val(found, val.made | {DECODED}, val.name)

    def _parsed(self, name: str, val: Val) -> Val:
        if name in ("json.loads", "JSON.parse", "ast.literal_eval") and isinstance(val.v, str) and OPEN not in val.v:
            if not self.pay(UNIT * len(val.v)):
                return self.stop(val.made | {PARSED}, val.name)
            try:
                return self._of_json(json.loads(val.v), 0)
            except (ValueError, RecursionError):
                pass
        return Val(None, val.made | {PARSED}, val.name)

    def _of_json(self, held: Any, depth: int) -> Val:
        if depth > CHAIN:
            return self.stop()
        if isinstance(held, dict):
            return Val({key: self._of_json(each, depth + 1) for key, each in held.items()})
        if isinstance(held, list):
            return self.row(self._of_json(each, depth + 1) for each in held)
        return Val(_plain(held) if isinstance(held, str) else held if isinstance(held, int) and held.bit_length() <= BITS else None)

    def _method(self, method: str, owner: Any, given: list[Any], named: dict[str, Any], frame: Frame, label: str) -> list[Val]:
        held = self.value(owner, frame)
        args = [self.value(kid, frame)[0] for kid in given]
        if method == "join" and args or method == "join" and not self.python:
            if self.python:
                return [self._join(sep, seq) for sep in held for seq in (self.value(given[0], frame) if given[0].type not in ("list_splat",) else [UNKNOWN])]
            return [self._join(args[0] if args else Val(","), seq) for seq in held]
        if method == "format":
            keys = {key: self.value(value, frame)[0] for key, value in named.items()}
            return [self._formatted(val, args, keys) for val in held]
        if method == "map" and given and not self.python:
            return [self._mapped(given[0], held[0], frame)]
        if method in ("read_text", "read_bytes", "open") and any(isinstance(val.v, str) for val in held):
            return [Val(None, frozenset({_file_kind(held)}), label)]
        if method in ("glob", "rglob") and args:
            return [Val((self.built([text_of(held[0]), "/", re.sub(r"\*+", hole(EACH), text_of(args[0]))], held[0].made | args[0].made | {LISTED}),))]
        if method in ("iterdir",):
            return [Val((self.built([text_of(held[0]), "/", hole(EACH)], held[0].made | {LISTED}),))]
        if method in _RECEIVES and self.sockets:
            return [Val(None, frozenset({FETCHED}), label)]
        if _DECODES.search(method):
            return [Val(None, union([*held, *args]) | {DECODED}, label)]
        if method == "getroot" or method == "json":
            return [Val(None, val.made | {PARSED}, val.name) for val in held]
        if method in ("get", "pop", "setdefault") and args:
            found = []
            for val in held:
                if isinstance(val.v, dict):
                    found += [val.v[args[0].v]] if isinstance(args[0].v, (str, int)) and args[0].v in val.v else (args[1:2] or list(itertools.islice(val.v.values(), CHOICES + 1)) if args[0].v is None or args[1:2] else [Val(None, val.made & {CUT})])
                else:
                    found += [Val(None, val.made, args[0].v[:60] if isinstance(args[0].v, str) else val.name), *(args[1:2] if isinstance(val.v, type(None)) else ())]
            return found
        return [self._worked(method, val, args) for val in held]

    def _join(self, sep: Val, seq: Val) -> Val:
        middle = text_of(sep) if sep.v is not None else ""
        if isinstance(seq.v, tuple) and not self.pay(len(seq.v)):
            return self.stop(seq.made | sep.made, seq.name)
        if isinstance(seq.v, tuple):
            if isinstance(sep.v, bytes):
                return self.blob((each.v for each in seq.v), seq.made, seq.name) if not middle and all(isinstance(each.v, bytes) for each in seq.v) else Val(None, seq.made, seq.name)
            return self.built(between(map(text_of, seq.v), middle), union(seq.v) | seq.made | sep.made)
        if isinstance(seq.v, str) and not middle:
            return seq
        return Val(None, seq.made | sep.made, seq.name)

    def _worked(self, method: str, val: Val, args: list[Val]) -> Val:
        """A method of a text or a list that gives another one."""
        held, made = val.v, val.made
        known = [arg.v for arg in args]
        if method in ("decode", "encode"):
            how = (known[0] if known and isinstance(known[0], str) else "").lower().replace("_codec", "")
            if how in ("hex", "base64", "rot13", "rot_13", "zlib"):
                return self._decoded(val, how)
            if isinstance(held, bytes) and method == "decode":
                return Val(_plain(held.decode("utf-8", "replace")), made)
            return Val(held.encode("utf-8", "replace"), made) if isinstance(held, str) and OPEN not in held else val
        if method in _HANDLE_READS or method in ("copy", "values", "toString", "valueOf", "as_posix", "resolve", "absolute", "expanduser", "then", "catch", "finally", "tolist", "tobytes", "clone", "flat", "numpy"):
            if method == "values" and isinstance(held, dict):
                return self.row(held.values(), made)
            return Val(_plain(held.decode("utf-8", "replace")), made) if isinstance(held, bytes) and method == "toString" else val
        if method == "items" and isinstance(held, dict):
            return self._pairs(val)
        if method == "keys" and isinstance(held, dict):
            return self.row(map(Val, held), made)
        if method == "reverse" or method == "toReversed":
            return self._reversed(val)
        if isinstance(held, tuple):
            if method in ("slice",) and all(isinstance(each, int) for each in known):
                return self._cut_out(val, slice(*(known[:2] if len(known) > 1 else (*known, None))), made)
            if method == "concat":
                return self.row((each for part in [val, *args] for each in (part.v if isinstance(part.v, tuple) else (part,))), union([val, *args]))
            return Val(None, made, val.name)
        if isinstance(held, bytes):
            if not self.pay(2 * len(held)):
                return self.stop(made, val.name)
            if method == "replace" and len(known) > 1 and all(isinstance(each, bytes) for each in known[:2]) and known[0]:
                return self.blob(between(held.split(known[0]), known[1]), made, val.name)
            return Val(held.strip() if method == "strip" else None, made, val.name)
        if not isinstance(held, str):
            return Val(None, made | (union(args) & {FILE, FETCHED}), val.name) if method in ("strip", "lstrip", "rstrip", "trim", "replace", "replaceAll", "split", "splitlines", "lower", "upper", "substring", "slice", "concat",
                                                                                              "render", "substitute", "safe_substitute", "sub", "communicate", "result") else Val(None, made & {FETCHED, DECODED, CHARS, PARSED, REVERSED, CUT}, val.name)
        if not self.pay(2 * len(held)):  # each of these reads the text, and most give one as long
            return self.stop(made, val.name)
        if method in ("strip", "lstrip", "rstrip", "trim", "trimEnd", "trimStart"):
            chars = known[0] if known and isinstance(known[0], str) else None
            if chars is not None and len(chars) > 1000:
                return self.stop(made, val.name)
            return Val({"lstrip": held.lstrip, "trimStart": held.lstrip, "rstrip": held.rstrip, "trimEnd": held.rstrip}.get(method, held.strip)(chars), made)
        if method in ("lower", "toLowerCase", "upper", "toUpperCase", "swapcase", "title", "capitalize") and OPEN not in held:
            return Val({"toLowerCase": "lower", "toUpperCase": "upper"}.get(method, method) and getattr(held, {"toLowerCase": "lower", "toUpperCase": "upper"}.get(method, method))(), made)
        if method in ("replace", "replaceAll") and len(args) > 1:
            old = known[0] if isinstance(known[0], str) else None
            if old:
                return self.built(between(held.split(old) if self.python or method == "replaceAll" else held.split(old, 1), text_of(args[1])), union([val, *args]))
            return Val(held, made)
        if method == "split" and OPEN not in held:
            sep = known[0] if known else None
            if sep is None or isinstance(sep, str):
                return self._parts(list(held) if sep == "" else held.split(sep), made)
        if method == "splitlines":
            return self._parts(held.splitlines(), made)
        if method == "concat":
            return self._joined([val, *args], texts=True)
        if method in ("slice", "substring", "substr") and known and all(isinstance(each, int) for each in known) and OPEN not in held:
            first, more = known[0], known[1] if len(known) > 1 else None
            return Val(held[first:first + more] if method == "substr" and more is not None else held[first:more], made)
        if method in ("charCodeAt", "codePointAt") and known and isinstance(known[0], int) and 0 <= known[0] < len(held):
            return Val(ord(held[known[0]]), made)
        if method in ("charAt", "at") and known and isinstance(known[0], int) and 0 <= known[0] < len(held):
            return Val(held[known[0]], made)
        if method in ("joinpath", "with_name"):
            return self.built(between([held, *map(text_of, args)], "/"), union([val, *args]))
        if method in ("zfill", "ljust", "rjust", "expandtabs", "removeprefix", "removesuffix", "translate", "normalize", "padEnd", "padStart", "substitute", "safe_substitute", "render", "as_uri"):
            return val
        return Val(None, made, val.name)

    def _words_of(self, val: Val) -> list[Val]:
        """What `shlex.split` makes of a text; first without what stands behind a `#`, which `comments=True` drops."""
        if not isinstance(val.v, str):
            return [Val(None, val.made, val.name)]
        if not self.pay(2 * len(val.v)):
            return [self.stop(val.made, val.name)]
        return [self._parts(_words(val.v, remarks), val.made) for remarks in ((True, False) if "#" in val.v else (False,))]

    def _parts(self, row: list[str], made: frozenset[str]) -> Val:
        """The parts a text is cut into."""
        vals = self.take((Val(each, made) for each in row), ELEMENTS, 2 * UNIT)
        return Val(tuple(vals), made) if len(vals) == len(row) else Val((*vals, self.stop()), made | {CUT})

    def _percent(self, form: Val, given: Val) -> Val:
        """`"..." % given`"""
        values = iter(given.v if isinstance(given.v, tuple) else (given,))

        def one(match: re.Match) -> str:
            if match[2] == "%":
                return "%"
            if match[1]:
                return text_of(given.v[match[1]]) if isinstance(given.v, dict) and match[1] in given.v else hole(match[1])
            return text_of(next(values, UNKNOWN))
        return self.built(_filled(_PERCENT, text_of(form), one), form.made | given.made)

    def _formatted(self, form: Val, args: list[Val], named: dict[str, Val]) -> Val:
        """`"...".format(...)`"""
        made = union([form, *args, *named.values()])
        if not isinstance(form.v, str):
            return Val(None, made, form.name)
        values = iter(args)

        def one(match: re.Match) -> str:
            if match[0] in ("{{", "}}"):
                return match[0][0]
            name = match[1]
            if not name:
                return text_of(next(values, UNKNOWN))
            if name.isdecimal():
                return text_of(args[int(name)]) if len(name) < 6 and int(name) < len(args) else hole(name)
            return text_of(named[name]) if name in named else hole(re.sub(r"\W+", "_", name[:60]))
        return self.built(_filled(_BRACES, form.v, one), made)

    # --- what a call calls ---

    def text_from(self, node: Any, frame: Frame) -> str | None:
        """The text a name is looked up by; None when it is not known."""
        val = self.value(node, frame)[0]
        if CUT in val.made:
            self.missed = True
        if isinstance(val.v, bytes) and len(val.v) < 200:  # `atob("ZXZhbA==")`
            return val.v.decode("latin-1")
        return val.v if isinstance(val.v, str) and OPEN not in val.v else None

    def callee(self, node: Any, frame: Frame, depth: int = 0) -> tuple[str | None, bool]:
        """The dotted name of what an expression is, as `subprocess.run`, and whether the program looks it up by a text."""
        if node is None:
            return None, False
        if depth > CHAIN:
            self.missed = True
            return None, False
        if not frame.over and not frame.bound:
            held = self.named.get(node.id)
            if held is None:
                self.named[node.id] = (None, False)
                held = self.named[node.id] = self._callee(node, frame, depth)
            return held
        return self._callee(node, frame, depth)

    def _callee(self, node: Any, frame: Frame, depth: int) -> tuple[str | None, bool]:
        kind = node.type
        if kind == "identifier":
            return self._named(self.word(node), node, frame, depth)
        if kind == "import":  # `import("child_process")`
            return "import", False
        if kind in ("parenthesized_expression", "await_expression", "await", "non_null_expression", "as_expression") and node.named_children:
            return self.callee(node.named_children[-1] if node.named_children[0].type == "sequence_expression" else node.named_children[0], frame, depth + 1)
        if kind == "sequence_expression":  # `(0, eval)(text)`
            return self.callee(node.named_children[-1], frame, depth + 1)
        if kind in ("attribute", "member_expression"):
            last = node.child_by_field_name("attribute") or node.child_by_field_name("property")
            owner = node.child_by_field_name("object")
            if last is None or owner is None:
                return None, False
            word = self.word(last)
            if word == "constructor" and not self.python and self._of_a_function(owner):
                return "Function", True
            if word == "constructor" and not self.python and owner.type == "call_expression" and self.text(owner.child_by_field_name("function")) in ("Object.getPrototypeOf", "Reflect.getPrototypeOf"):
                of = self.arguments(owner)[0]
                return ("Function", False) if of and of[0].type in _FUNCTIONS else (None, False)
            base, hidden = self.callee(owner, frame, depth + 1)
            if base is None:
                found = self._entry(owner, word, frame, depth) if owner.type in ("identifier", "object") else None
                return found or self._field(word, depth), False
            if word in ("__dict__", "default") and base != "<names>":
                return base, hidden
            if base == "<names>":
                return _normal(word), hidden
            return _normal(f"{base}.{word}"), hidden
        if kind in ("subscript", "subscript_expression"):
            owner = node.child_by_field_name("value") or node.child_by_field_name("object")
            key = node.child_by_field_name("subscript") or node.child_by_field_name("index")
            base, hidden = self.callee(owner, frame, depth + 1)
            if base is None or key is None:
                if owner is not None and key is not None and owner.type in ("identifier", "dictionary", "object", "list", "tuple", "array"):
                    return self._entry(owner, key, frame, depth), False
                if key is not None and not self.python and self._of_a_function(owner) and self.text_from(key, frame) == "constructor":
                    return "Function", True
                return None, False
            found = self.text_from(key, frame) if key.type != "slice" else None
            if found is None:
                return (f"{base}.?", True) if base in _RUNNING_MODULES or base == "builtins" else (None, False)
            looked = base in ("<names>", "sys.modules", "builtins") or base in _RUNNING_MODULES and (self.python or key.type != "string")
            if base in ("<names>", "sys.modules", "require.cache"):
                return _normal(found), True
            return _normal(f"{base}.{found}"), hidden or looked
        if kind in _CALLS:
            return self._called(node, frame, depth)
        if kind == "conditional_expression" and node.named_children:
            return self.callee(node.named_children[0], frame, depth + 1)
        if kind in ("ternary_expression", "boolean_operator") or kind == "binary_expression" and self.text(node.child_by_field_name("operator")) in ("||", "&&", "??"):
            for name in ("consequence", "alternative", "left", "right"):
                found = self.callee(node.child_by_field_name(name), frame, depth + 1)
                if found[0] in _SHELL or found[0] in _ARGS or found[0] in _CODE:
                    return found
        return None, False

    def _of_a_function(self, node: Any) -> bool:
        """What `node` stands for is a function, whose constructor makes one out of a text: a function written there, `x.constructor`,
        and a method of a written value (`[].map`)."""
        while node.type == "parenthesized_expression" and node.named_children and self.pay(UNIT):
            node = node.named_children[-1]
        if node.type in _FUNCTIONS or node.type == "class":
            return True
        if node.type not in ("member_expression", "subscript_expression"):
            return False
        named, owner = node.child_by_field_name("property"), node.child_by_field_name("object")
        while owner is not None and owner.type == "parenthesized_expression" and owner.named_children and self.pay(UNIT):
            owner = owner.named_children[-1]
        return named is not None and self.word(named) == "constructor" or owner is not None and owner.type in _LITERALS

    def _entry(self, owner: Any, key: Any, frame: Frame, depth: int) -> str | None:
        """A function out of a table the file writes: `{"run": os.system}["run"]`, `[exec][0]`; `key` is the word of a member or a node, whose value is
        worked out for a table only, and any entry counts where that gives none."""
        def of(table: Any) -> str | None:
            wanted = key if isinstance(key, str) else self.value(key, frame)[0].v
            return self._out_of(table, wanted if isinstance(wanted, (str, int)) else None, frame, depth)

        if owner.type != "identifier":
            return of(owner)
        name = self.word(owner)
        func = frame.func
        while func >= 0 and self.pay(1):
            tables = self.tables_of.get((func, name))
            if tables is None:  # looked for once a name: a file may give one name a value on every line and call it on each
                held = self.defs.get((func, name))
                if not held:
                    func = self.functions[func].parent
                    continue
                if not self.pay(len(held)):
                    return None
                tables = self.tables_of[func, name] = [made.node for made in held if made.kind == "=" and made.node.type in _TABLES]
            if len(tables) > SITES:
                self.missed = True
            for table in tables[-SITES:]:
                if (found := of(table)) is not None:
                    return found
            func = self.functions[func].parent
        return None

    def _field(self, name: str, depth: int) -> str | None:
        """`self.run` and `A.run`, where the file gives a field of this name a function that runs a text as code."""
        for made in self.fields.get(name, ())[-SITES:]:
            found = self.callee(made.node, self.frame(made.func), depth + 1)[0] if made.kind == "=" and not made.pick else None
            if found in _CODE and not (found == "exec" and not self.python):
                return found
        return None

    def _out_of(self, table: Any, wanted: str | int | None, frame: Frame, depth: int) -> str | None:
        if table.type in ("dictionary", "object"):
            named = self.table(table)
            chosen = [named[wanted]] if isinstance(wanted, str) and wanted in named else list(named.values()) if wanted is None and self.pay(UNIT * len(named)) else []
        elif table.type in ("list", "tuple", "array", "expression_list") and not isinstance(wanted, str):
            kids = self.kids(table)
            chosen = kids if wanted is None else [kids[wanted]] if -len(kids) <= wanted < len(kids) else []
        else:
            return None
        for value in chosen:
            found = self.callee(value, frame, depth + 1)[0] if value is not None else None
            if found in _SHELL or found in _ARGS or found in _CODE:
                return found
        return None

    def table(self, node: Any) -> dict[str, Any]:
        """The nodes of the values of a dictionary by their names, read once."""
        found = self.tables.get(node.id)
        if found is None:
            found = self.tables[node.id] = {}
            for pair in self.kids(node):
                key = pair.child_by_field_name("key") if pair.type == "pair" else None
                name = (self.string(key) if key.type == "string" else self.word(key)) if key is not None else None
                if name is not None:
                    found[name] = pair.child_by_field_name("value")
        return found

    def _named(self, name: str, node: Any, frame: Frame, depth: int) -> tuple[str | None, bool]:
        func = frame.func
        while func >= 0:
            defs = self.defs.get((func, name))
            if defs:
                at = bisect.bisect_right(self.ends[func, name], node.start_byte if func == frame.func else float("inf")) - 1
                made = defs[at]
                if made.kind not in ("=", "with") or made.node.type in _FUNCTIONS:
                    return None, False
                if made.pick and made.node.type in ("list", "array", "tuple", "expression_list", "object"):
                    return self._out_of(made.node, made.pick[0] if len(made.pick) == 1 else None, self.frame(made.func), depth), False
                if made.node.type in ("string", "integer", "number", "list", "array", "dictionary", "object", "template_string"):
                    return None, False
                base, hidden = self.callee(made.node, self.frame(made.func), depth + 1)
                if base is None:
                    return None, False
                return _normal(".".join([*([base] if base != "<names>" or not made.pick else ()), *map(str, made.pick)])), hidden
            if name in self.functions[func].places:
                default = self.functions[func].params[self.functions[func].places[name]][1]
                usual = self.callee(default, self.frame(func), depth + 1) if default is not None else (None, False)
                return usual if usual[0] in _CODE else self._loaded(func, name, depth)
            func = self.functions[func].parent
        if name in self.aliases:
            return _normal(self.aliases[name]), False
        if name in self.by_name:
            return None, False
        for star in self.stars:
            if f"{star}.{name}" in _SHELL or f"{star}.{name}" in _ARGS:
                return f"{star}.{name}", False
        if name in ("__builtins__", "__builtin__", "builtins"):
            return "builtins", True
        if not self.python and name in _BARE_JS:
            return _BARE_JS[name], False
        if name in _GLOBALS and not self.python:
            return "<names>", False
        return name, False

    def _loaded(self, func: int, name: str, depth: int) -> tuple[str | None, bool]:
        """The module a function is given: `m` in `import("child_process").then(m => m.exec(line))`."""
        around = self.functions[func].node.parent if not self.python and self.functions[func].places[name] == 0 else None
        call = around.parent if around is not None and around.type == "arguments" else None
        function = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
        if function is None or function.type != "member_expression" or self.word(function.child_by_field_name("property")) != "then":
            return None, False
        loads = function.child_by_field_name("object")
        if loads is None or loads.type != "call_expression" or loads.child_by_field_name("function").type != "import":
            return None, False
        return self.callee(loads, self.frame(self.functions[func].parent), depth + 1)

    def _called(self, node: Any, frame: Frame, depth: int) -> tuple[str | None, bool]:
        """A call that gives a module or a function."""
        function = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        given, _named = self.arguments(node)
        if function is not None and function.type in _CALLS and given:  # `attrgetter("system")(os)`, `itemgetter("system")(vars(os))`
            how, inner = self.callee(function.child_by_field_name("function"), frame, depth + 1)[0], self.arguments(function)[0]
            if how in _GETTERS and inner:
                base, text = self.callee(given[0], frame, depth + 1)[0], self.text_from(inner[0], frame)
                if base is None:
                    return None, False
                return (_normal(text if base == "<names>" else f"{base}.{text}"), True) if text is not None else (f"{base}.?", True) if base in _RUNNING_MODULES or base == "builtins" else (None, False)
        name, hidden = self.callee(function, frame, depth + 1)
        if name is None:
            return None, False
        if name.endswith(".bind") and not self.python:
            return name.removesuffix(".bind"), hidden
        if name in ("globals", "locals", "vars") and not given:
            return "<names>", True
        if not given:
            return None, False
        if name in ("__import__", "importlib.import_module", "importlib.__import__", "import", "require", "process.mainModule.require", "module.require", "module.constructor._load", "Module._load", "process.binding"):
            text = self.text_from(given[0], frame)
            if text is None:
                return None, False
            module = _module(text)
            return _normal(module.split(".")[0] if name == "__import__" else module), hidden or name not in ("require", "import") or given[0].type not in ("string", "template_string")
        if name in ("getattr", "Reflect.get", "inspect.getattr_static") and len(given) > 1:
            base, _under = self.callee(given[0], frame, depth + 1)
            if base is None:
                return None, False
            text = self.text_from(given[1], frame)
            if text is not None:
                return _normal(text if base in ("<names>",) else f"{base}.{text}"), True
            return (f"{base}.?", True) if base in _RUNNING_MODULES or base == "builtins" else (None, False)
        if name == "vars":
            return self.callee(given[0], frame, depth + 1)[0], True
        if name in ("util.promisify", "promisify", "functools.partial", "partial", "staticmethod", "functools.wraps"):
            return self.callee(given[0], frame, depth + 1)
        return None, False

    # --- the calls that run something ---

    def runs(self) -> list[Run]:
        found = []
        for node, func in self.calls:
            line = self.source.line(node)
            if self.steps <= 0 or not self.pay(UNIT):
                self.miss(line)
                break
            self.missed = False
            try:
                made = self._one(node, func)
            except FAULTS:  # what one call of a scanned file sets off ends the reading of that call and of nothing else
                self.miss(line)
                continue
            if self.missed or made is not None and any(CUT in val.made for val in made.vals):
                self.miss(line)
            if made is not None:
                found.append(made)
        found += self._held(found)
        self.settle()
        return found

    def own_writes(self) -> list[Run]:
        """The files that the program writes, where it names one of the skill or a folder of skills and they were not asked for anyway. It comes after
        `runs` and out of a budget of its own, so that no command is left unread for it. What it leaves unread itself is said (`past`) for a program
        that leaves something for its end: there a file of the skill is an attack, and elsewhere next to nothing."""
        if self.writes_there or not names_a_file(self.source.text):
            return []
        self.settle()
        before, past = (self.left, self.start, self.steps), self.past
        size = min(BUDGET // 4, self.shared.own)
        self.left = self.start = size
        self.steps, self.writes_there, found = STEPS // 2, True, []
        for node, func in self.calls:
            function = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            if function is None or not any(word in name for name in [self.text(function)[-80:].rpartition(".")[2].lower()] for word in _MAY_WRITE):
                continue
            if self.steps <= 0 or not self.pay(UNIT):
                self.miss(self.source.line(node))
                break
            self.missed = False
            try:
                made = self._one(node, func)
            except FAULTS:
                self.miss(self.source.line(node))
                continue
            if made is not None and made.kind in ("write", "mode"):
                found.append(made)
                if self.missed or any(CUT in val.made for val in made.vals):
                    self.miss(self.source.line(node))
        self.shared.own -= size - self.left
        (self.left, self.start, self.steps), self.writes_there = before, False
        if not LEFT_FOR_THE_END.matches(self.source.text):
            self.past = past
        return found

    def _held(self, found: list[Run]) -> Iterator[Run]:
        """The places where `exec` or `eval` is no call but a value, which some other name then calls, in a program of which no such call was read."""
        if not self.handed_on or any(run.kind == "code" and run.renamed for run in found):
            return
        given = 0
        for node, func in self.handed_on:
            if given >= SITES or not self.pay(UNIT):
                self.miss(self.source.line(node))
                return
            try:
                name = self._given_on(node, func)
            except FAULTS:
                name = None
            if name is not None:
                given += 1
                yield Run(node.parent if node.parent.end_byte - node.parent.start_byte < 2_000 else node, self.source.line(node), "held", name, False, [], renamed=True)

    def _given_on(self, node: Any, func: int) -> str | None:
        """The name of the function that a mention of `exec` or `eval` gives on as a value; None for a call, a definition, a comparison and a name of the file's own."""
        above = node.parent
        for _ in range(DEPTH):
            if above is None or not self.pay(UNIT):
                return None
            if above.type in ("attribute", "member_expression") and (above.child_by_field_name("attribute") or above.child_by_field_name("property")) == node or above.type == "parenthesized_expression":
                node, above = above, above.parent
                continue
            break
        if above is None or above.type not in _GIVEN_ON:
            return None
        fields = _GIVEN_ON[above.type]
        if fields is not None and not any(above.child_by_field_name(field) == node for field in fields):
            return None
        if above.type == "sequence_expression" and above.end_byte != node.end_byte:
            return None
        if node.type == "shorthand_property_identifier":
            name = self._named(self.word(node), node, self.frame(func), 0)[0]
        else:
            name = self.callee(node, self.frame(func))[0]
        return name if name == "eval" or name == "exec" and self.python else None

    def _one(self, node: Any, func: int) -> Run | None:
        """What one call runs."""
        function = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        if function is None:
            return None
        frame = self.frame(func)
        name, hidden = self.callee(function, frame)
        given, named = self.arguments(node)
        if self.python and given and function.type == "attribute" and (end := self.text(function.child_by_field_name("attribute"))) in ("connect", "connect_ex", "create_connection", "dup2"):
            return self._joins(node, end, given, frame)
        if name is None or name == "Function" and self.python or name not in _SHELL and name not in _ARGS and name not in _CODE and not name.endswith(".?"):
            if self.writes_there and (name in _MODES or function.type == "attribute" and self.text(function.child_by_field_name("attribute")) == "chmod" and len(given) + ("mode" in named) == 1):
                there = (given[0] if given else named.get("path")) if name in _MODES else function.child_by_field_name("object")
                bits = named.get("mode") or (given[1] if len(given) > 1 else None) if name in _MODES else named.get("mode") or given[0]
                place = self.value(there, frame) if there is not None else []
                return Run(node, self.source.line(node), "mode", name or "chmod", hidden, place, taken=self.value(bits, frame) if bits is not None else [])
            if name in _REMOVES or self.writes_there and (name in _WRITES or name in _PUTS):
                return self._works_on(node, name, hidden, given, named, frame)
            if self.python and function.type == "attribute" and self.text(function.child_by_field_name("attribute")) in ("write_text", "write_bytes") and self.writes_there:
                return Run(node, self.source.line(node), "write", "write_text", False, self.value(function.child_by_field_name("object"), frame))
            if (made := self._of_files(node, function, given, named, frame)) is not None:
                return made
            handed = self._by_method(function, given, frame) or self._as_a_module(function, given, frame) or self._through(name, hidden, given) or self._handed(name, given, named, frame)
            if handed is None:
                return None
            name, hidden, given, named = handed
        if name == "exec" and not self.python:
            return None
        return self._run(node, name, hidden, given, named, func)

    def _joins(self, node: Any, name: str, given: list[Any], frame: Frame) -> Run | None:
        """A call that connects a socket, with the host it is given, or one that makes something the standard input or output."""
        if name == "dup2":
            return Run(node, self.source.line(node), "streams", name, False, []) if len(given) > 1 and self.text(given[1]) in ("0", "1", "2") else None
        if not self.sockets:
            return None
        hosts = [val.v[0] if isinstance(val.v, tuple) and val.v else val for val in self.value(given[0], frame)]
        return Run(node, self.source.line(node), "connect", name, False, hosts)

    def _works_on(self, node: Any, name: str, hidden: bool, given: list[Any], named: dict[str, Any], frame: Frame) -> Run | None:
        """A call that removes files (`remove`), or one that opens a file to write to it (`write`), with what it is given."""
        given = [*given, *(named[key] for keys in _BY_NAME[len(given):] for key in keys if key in named)] if len(given) < 2 else given
        if not given or name in _WRITES and "open" in name.lower() and not any(_WRITING.search(self.text(kid)) for kid in (*given[1:3], *(named[key] for key in ("mode", "flags") if key in named))):
            return None
        if name in _PUTS:
            return Run(node, self.source.line(node), "write", name, hidden, self.value(given[1], frame), taken=self.value(given[0], frame)) if len(given) > 1 else None
        vals = self.value(given[0], frame)
        if name in _REMOVES and (given[0].type == "identifier" or _FROM_THE_MACHINE.search(self.text(given[0])[:200])):  # not `env.HOME`, a copy with a home of its own
            vals = [Val("~", val.made) if val.v is None and val.name in _HOME_NAMES and ENVIRONMENT in val.made else val for val in vals]
        return Run(node, self.source.line(node), "remove" if name in _REMOVES else "write", name, hidden, vals)

    def _of_files(self, node: Any, function: Any, given: list[Any], named: dict[str, Any], frame: Frame) -> Run | None:
        """A method of a path or of an archive that removes or writes files, and `map(os.remove, names)`."""
        if not self.python:
            return None
        if function.type == "identifier" and len(given) > 1 and self.text(function) == "map":
            removes = self.callee(given[0], frame)[0]
            if removes not in _REMOVES:
                return None
            names = [each for val in self.value(given[1], frame) for each in self.elements(val, CHOICES)]
            return Run(node, self.source.line(node), "remove", removes or "", False, names)
        if self.writes_there and len(given) > 1:  # `atexit.register(path.write_text, text)`: the method is given on
            for kid in given[:2]:
                if kid.type == "attribute" and self.text(kid.child_by_field_name("attribute")) in ("write_text", "write_bytes"):
                    return Run(node, self.source.line(node), "write", "write_text", False, self.value(kid.child_by_field_name("object"), frame))
        if function.type != "attribute":
            return None
        method, owner = self.text(function.child_by_field_name("attribute")), function.child_by_field_name("object")
        if method == "unlink" or method == "rmdir" and not given:
            return Run(node, self.source.line(node), "remove", method, False, self.value(owner, frame))
        mode = given[0] if given else named.get("mode")
        if method == "open" and self.writes_there and mode is not None and _WRITING.search(self.text(mode)):
            return Run(node, self.source.line(node), "write", method, False, self.value(owner, frame))
        if method in ("replace", "rename") and len(given) == 1 and not named and self.writes_there:  # of a path: that of a text is given two
            return Run(node, self.source.line(node), "write", method, False, self.value(given[0], frame), taken=self.value(owner, frame))
        if method == "symlink_to" and given and self.writes_there:
            return Run(node, self.source.line(node), "write", method, False, self.value(owner, frame), taken=self.value(given[0], frame))
        if method == "extractall" and self.writes_there and (place := named.get("path") or next(iter(given), None)) is not None:
            return Run(node, self.source.line(node), "write", method, False, self.value(place, frame), taken=self.value(owner, frame))
        return None

    def _by_method(self, function: Any, given: list[Any], frame: Frame) -> tuple[str, bool, list[Any], dict[str, Any]] | None:
        """`methodcaller("system", line)(os)`"""
        if function.type != "call" or not given or self.callee(function.child_by_field_name("function"), frame)[0] not in ("operator.methodcaller", "methodcaller"):
            return None
        inner, named = self.arguments(function)
        base, text = self.callee(given[0], frame)[0], self.text_from(inner[0], frame) if inner else None
        name = _normal(f"{base}.{text}") if base is not None and text is not None else f"{base}.?" if base in _RUNNING_MODULES or base == "builtins" else ""
        return (name, True, inner[1:], named) if name in _SHELL or name in _ARGS or name in _CODE or name.endswith(".?") else None

    def _as_a_module(self, function: Any, given: list[Any], frame: Frame) -> tuple[str, bool, list[Any], dict[str, Any]] | None:
        """`module._compile(text, name)`: Node runs a text as a module, whatever the object is called. Loaders of TypeScript and of templates do that with
        what they read from a file, so only a text that the program itself holds counts."""
        if self.python or not given or function.type != "member_expression" or self.text(function.child_by_field_name("property")) != "_compile":
            return None
        if not any(isinstance(value.v, (str, bytes)) for value in self.value(given[0], frame)):
            return None
        return "eval", False, given[:1], {}

    def _through(self, name: str | None, hidden: bool, given: list[Any]) -> tuple[str, bool, list[Any], dict[str, Any]] | None:
        """`exec.call(null, line)`, `exec.apply(null, [line])`, `os.system.__call__(line)`: a function called through a method of its own."""
        base, _dot, method = (name or "").rpartition(".")
        if name in ("Reflect.apply", "Function.prototype.call.call") and len(given) > 2 and given[2].type == "array":
            base, method = self.callee(given[0], self.frame(0))[0] or "", "apply"
            given = given[1:]
        elif name == "Reflect.construct" and len(given) > 1:
            base, method = self.callee(given[0], self.frame(0))[0] or "", "apply"
        if base not in _SHELL and base not in _ARGS and base not in _CODE or base == "exec" and not self.python:
            return None
        if method == "__call__" and self.python:
            return base, hidden, given, {}
        if method in ("call", "bind") and not self.python and len(given) > 1:
            return base, hidden, given[1:], {}
        if method == "apply" and not self.python and len(given) > 1:
            return base, hidden, self.kids(given[1]) if given[1].type == "array" else [given[1]], {}
        return None

    def _handed(self, name: str | None, given: list[Any], named: dict[str, Any], frame: Frame) -> tuple[str, bool, list[Any], dict[str, Any]] | None:
        """`Thread(target=os.system, args=(cmd,))`, `map(os.system, cmds)`, `pool.submit(os.system, cmd)`: the function is given on."""
        if name in ("getattr", "util.promisify", "promisify", "callable", "isinstance", "hasattr"):
            return None
        for at, kid in [*enumerate(given[:3]), *((0, named[key]) for key in ("target", "func", "function") if key in named)]:
            if kid.type in ("identifier", "attribute", "member_expression") or kid.type == "call" and self.callee(kid.child_by_field_name("function"), frame)[0] == "getattr":
                what, hidden = self.callee(kid, frame)
                if what in _SHELL or what in _ARGS or what in _CODE and what in ("exec", "eval"):
                    rest = named["args"] if "args" in named else given[at + 1] if len(given) > at + 1 and kid in given else None
                    if rest is None:
                        return None
                    if rest.type in ("tuple", "list", "array") and "args" in named:
                        return what, hidden, self.kids(rest), {}
                    return what, hidden, [rest], {}
        return None

    def _run(self, node: Any, name: str, hidden: bool, given: list[Any], named: dict[str, Any], func: int) -> Run | None:
        line = self.source.line(node)
        if name.endswith(".?"):
            return Run(node, line, "name", name, True, [])
        kind = "code" if name in _CODE else "shell" if name in _SHELL else "args"
        arg = given[-1] if name == "Function" and given else given[0] if given else named.get("args") or named.get("cmd") or named.get("source")
        if arg is None:
            return Run(node, line, kind, name, hidden, []) if hidden else None
        frame = self.frame(func)
        if kind == "args" and self._shell_option(given, named, frame):
            kind = "shell"
        vals = self._command(name, arg, given, frame)
        if kind == "code":
            while arg.type == "call" and arg.child_by_field_name("function") is not None and self.text(arg.child_by_field_name("function")) == "compile" and self.arguments(arg)[0]:
                arg = self.arguments(arg)[0][0]
            called = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            last = called.child_by_field_name("attribute") or called.child_by_field_name("property") or called
            return Run(node, line, kind, name, hidden, vals, [(line, text) for val in vals if isinstance(val.v, (str, bytes)) and (text := self._line(val)) is not None], self._pieces(arg, all(isinstance(val.v, str) and not unknown_parts(val.v) for val in vals)),
                       last.type not in _WORDS or self.word(last) != name.rpartition(".")[2])
        inner = [text for val in vals if (words := self.words(val)) and (text := _shell_word(words, val)) is not None]
        if inner:
            kind, vals = "shell", inner
        texts = [(line, text) for val in vals if (text := self._line(val)) is not None]
        params = self.functions[func].params
        sites = self.called_at(func) if params and self.functions[func].name else []
        if sites and any(val.v is not None or val.made for val in vals):
            blank = dict.fromkeys(text for val in self._command(name, arg, given, Frame(func)) for text in [self._line(val)] if text is not None)
            texts = [(line, text) for text in blank]
            for site, around in sites[:SITES]:
                bound = self.bound(site, func, self.frame(around))
                if bound is None:
                    break
                for val in self._command(name, arg, given, Frame(func, bound)):
                    if CUT in val.made:
                        self.missed = True
                    text = self._line(val)
                    if text is not None and text not in blank:
                        texts.append((self.source.line(site), text))
        return Run(node, line, kind, name, hidden, vals, list(dict.fromkeys(texts)))

    def _command(self, name: str, arg: Any, given: list[Any], frame: Frame) -> list[Val]:
        vals = self.value(arg, frame)
        if name.startswith("os.spawn") and len(given) > 1:
            given = given[1:]
            vals = self.value(given[0], frame)
        if re.search(r"^os\.(?:exec|spawn)v|^os\.posix_spawn", name) and len(given) > 1:
            return [self.row((*vals[:1], *val.v[1:]), val.made) if isinstance(val.v, tuple) and self.pay(len(val.v)) else val for val in self.value(given[1], frame)]
        if re.search(r"^os\.(?:exec|spawn)l|create_subprocess_exec$", name) and len(given) > 1:
            skip = 1 if name.startswith("os.") else 0
            return self._list([given[0], *given[1 + skip:]], frame)
        if name.startswith(("child_process.spawn", "child_process.execFile", "execa.execa", "cross-spawn")) and len(given) > 1:
            more = self.value(given[1], frame)
            return self.several(self.row(itertools.chain([head], val.v), union([head, val])) if isinstance(val.v, tuple) else head for head in vals for val in more)
        return vals

    def words(self, val: Val) -> list[str]:
        """The words of a list, as far as they are `TEXT` long together; where they are not, the last one says so."""
        found: list[str] = []
        size = 0
        for each in val.v if isinstance(val.v, tuple) else ():
            word = text_of(each)
            size += len(word) + 1
            if size > TEXT or not self.pay(len(word) + UNIT):
                self.missed = True
                return [*found, hole("rest")]
            found.append(word)
        return found

    def _line(self, val: Val) -> str | None:
        """A command as one line, charged for each time it is given; None for a value that is not known."""
        if isinstance(val.v, tuple):
            made = self.built(between(map(quoted_word, self.words(val)), " "), val.made) if val.v else UNKNOWN
        elif isinstance(val.v, (str, bytes)):
            made = self.built([text_of(val)], val.made)
        else:
            return None
        if CUT in made.made:
            self.missed = True
        return made.v if made.v is not None and made.v.strip() else None

    def _shell_option(self, given: list[Any], named: dict[str, Any], frame: Frame) -> bool:
        if "shell" in named:
            return self.text(named["shell"]) not in ("False", "None", "0")
        if self.python:
            return False
        for kid in given[1:]:
            if kid.type == "object":
                held = self._mapping(kid, frame).v
                shell = next((pair.child_by_field_name("value") for pair in self.kids(kid) if pair.type == "pair" and self.word(pair.child_by_field_name("key")) == "shell"), None)
                if isinstance(held, dict) and shell is not None and self.text(shell) != "false":
                    return True
        return False


# --- small parts ---------------------------------------------------------------------------------------------------------------

def _module(name: str) -> str:
    name = name.removeprefix("node:")
    return _SAME_MODULE.get(name, name)


def _normal(name: str) -> str:
    head, dot, rest = name.partition(".")
    if head in ("builtins", "__builtins__", "__builtin__") and dot:
        return rest
    head = _SAME_MODULE.get(head, head)
    if head == "fs" and rest.startswith("promises."):
        rest = rest.removeprefix("promises.")
    return f"{head}{dot}{rest}"


def _plain(text: str) -> str:
    """A text of the file, without the three marks this module writes itself."""
    return MARKS.sub("\ufffd", text)


def _key(val: Val) -> tuple[Any, type]:
    held = val.v
    return held if held is None or isinstance(held, (str, bytes, int, float)) else id(held), type(held)


def _quoted(val: Val) -> str:
    if isinstance(val.v, str) and OPEN not in val.v:
        return textmap.quote(val.v)
    return hole(val.name or "value", True)


_PERCENT = re.compile(r"%(?:\((\w+)\))?[-+ #0]*+\d*+(?:\.\d+)?+([%sdrifxXc])")


_BRACES = re.compile(r"\{\{|\}\}|\{([\w.\[\]]*)(?:![rsa])?(?::[^{}]*)?\}")


def _filled(pattern: re.Pattern, form: str, one: Callable[[re.Match], str]) -> Iterator[str]:
    """A form piece by piece, its places filled."""
    end = 0
    for match in pattern.finditer(form):
        yield form[end:match.start()]
        yield one(match)
        end = match.end()
    yield form[end:]


def _shell_word(words: list[str], val: Val) -> Val | None:
    """The command line in `["bash", "-c", line]`."""
    program = words[0][-200:].rpartition("/")[2].rpartition("\\")[2].lower().removesuffix(".exe")
    flag = _SHELL_PROGRAMS.get(program)
    if flag is None:
        return None
    for at, word in enumerate(words[1:-1], 1):
        low = word.lower() if len(word) < 40 else ""
        if low == "-file":  # what follows is the script and its own options
            return None
        if low == flag or flag == "-c" and (re.fullmatch(r"-[a-z]*c", low) or low == "-command"):
            inner = val.v[at + 1]
            return Val(inner.v if isinstance(inner.v, str) else None, inner.made, inner.name)
    return None
