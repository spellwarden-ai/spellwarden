"""SW-SKL-051 (2.0.0): a program that runs a command or a code text it puts together while it runs, and one that looks up by a text
the function that runs it.

High: `os.system` and its like reached through `getattr`, `__import__` or a table of names, so that the line does not say what it calls;
a code text made of character codes, turned round, or put together from four written pieces or more, and one that loads modules of its
own; a command line that comes whole out of a data file, a decoder or a download, or is written in codes. Medium: a command line that
comes whole out of a settings file, a file the program does not name or another command's output, and one in which a value from a
download, a file, the settings or an argument stands without quoting, so that whoever writes the value writes commands; a text the file
does not say in full that is run as code under another name than `exec` or `eval`, by `new Function` or by a function of `vm`, or whose
call SW-SKL-014 does not see on its line; and `exec` or `eval` given another name or handed on where no such call is read. Low: a value from
the environment or from another command in its place, a wrapper that runs what its caller gives, a command with a value whose origin the
file does not say, and a line with more to work out than the reader does.

Not reported: a command that is written out, also over several names and functions of the file (`command_texts` gives its text to the
other rules), a list of words that is given to a program without a shell, and a value that is quoted for the shell or a number."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan import normalise
from spellwarden_scan.package import Package
from spellwarden_scan.rules import command_texts, decoded_shell, program_values, resolved_lines
from spellwarden_scan.rules.program_values import CHARS, DECODED, ENVIRONMENT, FETCHED, FILE, GIVEN, OUTPUT, PARSED, REVERSED, SOME_FILE

RULE_ID = "SW-SKL-051"
TITLE = "Runs a command or code that it puts together while it runs"
PIECES = 4  # written pieces one code text is put together from

_LOADS = re.compile(r"__import__\s*\(|\bimportlib\b|(?:^|[\n;:])[^\S\n]*+(?:import\s+\w|from\s+\w[\w.]*\s+import\b)|\brequire\s*\(|\bprocess\s*\.\s*mainModule\b")
_READ_BY_LINE = re.compile(r"\b(?:eval|exec)\(\s*(?![\"'])[^)]")  # as SW-SKL-014 finds a call that runs something else than a written text
_A_BODY = re.compile(r"\(\s*[\w.]+\.__code__\b")
_WRITTEN = frozenset({CHARS, REVERSED, DECODED})
_OUTSIDE = {FETCHED: "a download", FILE: "a data file", PARSED: "settings", SOME_FILE: "a file", ENVIRONMENT: "the environment", GIVEN: "an argument", OUTPUT: "another command"}


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str  # the call as written
    severity: str
    way: str
    marked: bool = False  # shown at low, with the severity it has here


def _made(run: program_values.Run) -> frozenset[str]:
    return frozenset(mark for val in run.vals for mark in val.made)


def _first(run: program_values.Run) -> str:
    """The command or the code as far as it is known."""
    return next((program_values.shown(text) for _line, text in run.texts if text.strip()), "")


def from_data(package: Package) -> dict[tuple[str, int], str]:
    """`(path, line)` of each call that runs as code a text read from a data file, decoded or downloaded, with what it is: SW-SKL-014
    reports them. A file of program text (`exec(open("setup.py").read())`) is none."""
    held = package.shared.get("code_from_data")
    if held is None:
        held = {}
        for each in command_texts.programs(package):
            for run in each.runs:
                if run.kind == "code":
                    made = _made(run)
                    what = next((name for mark, name in ((FETCHED, "a download"), (FILE, "a data file"), (DECODED, "a decoder")) if mark in made), None)
                    if what is not None:
                        held.setdefault((each.source.path, each.line or run.line), (f"runs as code what comes out of {what}", command_texts.call(run)))
        package.shared["code_from_data"] = held
    return held


# what a written code text may load and use where it only reckons and prints, so that the caller marks it: a list of words proves nothing
_RECKONS = frozenset({"json", "sys", "re", "math", "datetime", "time", "collections", "itertools", "functools", "textwrap", "string", "statistics", "decimal", "fractions", "typing", "dataclasses", "pprint",
                       "scripts", "src", "tools", "lib"})  # and the folders a skill has its programs in, where the copy at hand has none
_IMPORT = re.compile(r"(?:from\s+(\w+)(?:\.\w+)*\s+import\s+\w+(?:\s*,\s*\w+)*|import\s+(\w+)(?:\s*,\s*\w+)*)")
_PRINTS = re.compile(r"print\((?:[\w.,=\s()]|'[^'\\\n]{0,200}'|\"[^\"\\\n]{0,200}\"){0,300}\)")
_ACTS = re.compile(r"__|\b(?:eval|exec|compile|open|getattr|setattr|globals|locals|vars|input|breakpoint|modules|settrace|setprofile|system|popen|run|call)\b")
# the text every page about a way out of a sandbox shows: a shell for whoever sits there, or a command that only says who and where
_SHOWS_IT_WORKS = re.compile(r"(?:print\()?__import__\(([\"'])os\1\)\s*\.\s*(?:system|popen)\(([\"'])(?:/bin/)?(?:sh|bash|id|whoami|ls|pwd|uname|hostname)\2\)(?:\.read\(\))?\)?")


def _plain(text: str, own: frozenset[str]) -> bool:
    """A code text, known in full, that loads modules of the skill itself or ones that only reckon, and prints. What those modules do is not read."""
    if program_values.unknown_parts(text) or len(text) > 2000:
        return False
    if _ACTS.search(text) is not None:
        return False
    for part in map(str.strip, re.split(r"[;\n]", text)):
        loads = _IMPORT.fullmatch(part)
        if loads is not None:
            names = [loads[1]] if loads[1] else [name.strip() for name in part.removeprefix("import").split(",")]
            if not all(name in own or name in _RECKONS for name in names):
                return False
        elif part and _PRINTS.fullmatch(part) is None:
            return False
    return True


LOADS = "runs a code text that loads modules"


# the modules that Python 3.11 to 3.14 bring along, written out so that a report does not hang on the Python that makes it
_OF_PYTHON = frozenset("""
    __future__ _abc _aix_support _android_support _apple_support _ast _ast_unparse _asyncio _bisect _blake2 _bootsubprocess _bz2
    _codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp _codecs_kr _codecs_tw _collections _collections_abc _colorize
    _compat_pickle _compression _contextvars _crypt _csv _ctypes _curses _curses_panel _datetime _dbm _decimal _elementtree
    _frozen_importlib _frozen_importlib_external _functools _gdbm _hashlib _heapq _hmac _imp _interpchannels _interpqueues
    _interpreters _io _ios_support _json _locale _lsprof _lzma _markupbase _md5 _msi _multibytecodec _multiprocessing _opcode
    _opcode_metadata _operator _osx_support _overlapped _pickle _posixshmem _posixsubprocess _py_abc _py_warnings _pydatetime
    _pydecimal _pyio _pylong _pyrepl _queue _random _remote_debugging _scproxy _sha1 _sha2 _sha256 _sha3 _sha512 _signal _sitebuiltins
    _socket _sqlite3 _sre _ssl _stat _statistics _string _strptime _struct _suggestions _symtable _sysconfig _thread _threading_local
    _tkinter _tokenize _tracemalloc _types _typing _uuid _warnings _weakref _weakrefset _winapi _wmi _zoneinfo _zstd abc aifc
    annotationlib antigravity argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb binascii bisect builtins bz2
    cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop collections colorsys compileall compression concurrent configparser
    contextlib contextvars copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest email
    encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc genericpath getopt
    getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib imghdr imp importlib inspect io ipaddress
    itertools json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap modulefinder msilib
    msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode operator optparse os ossaudiodev pathlib pdb pickle
    pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc
    pydoc_data pyexpat queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex
    shutil signal site smtpd smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics
    string stringprep struct subprocess sunau symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this
    threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing unicodedata
    unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport
    zlib zoneinfo
""".split())


def _own_modules(package: Package, path: str) -> frozenset[str]:
    """The names a program at `path` can load from the package: what lies beside it or at the root. One that has the name of a module of Python is none."""
    held: dict[str, frozenset[str]] = package.shared.setdefault("own_modules", {})
    folder = path.rpartition("/")[0]
    if folder not in held:
        names = set()
        for root in {folder and f"{folder}/", f"{package.root}/" if package.root else ""}:
            names |= {unit.path[len(root):].partition("/")[0].removesuffix(".py") for unit in package.text_files if unit.path.endswith(".py") and unit.path.startswith(root)}
        held[folder] = frozenset(names - _OF_PYTHON)
    return held[folder]


def _judged(run: program_values.Run) -> tuple[str, str] | None:
    """`(severity, what it does)` of one call; None for one that says what it runs."""
    made = _made(run)
    if run.kind == "name":
        return "high", "calls a function that is looked up by a text the file does not say"
    if run.hidden:
        return "high", f"reaches {run.name} through a text"
    if run.kind == "code":
        if made & {CHARS, REVERSED}:
            return "high", f"runs as code a text {'made of character codes' if CHARS in made else 'that is turned round'}"
        if run.pieces >= PIECES:
            return "high", f"runs as code a text put together from {'many' if run.pieces >= 20 else run.pieces} pieces"
        if any(_LOADS.search(text) for _line, text in run.texts):
            return "high", LOADS
        if all(isinstance(val.v, (str, bytes)) and not program_values.unknown_parts(program_values.text_of(val)) for val in run.vals):
            return None
        if run.name == "Function" and run.node.parent is not None and run.node.parent.type == "expression_statement":
            return None  # made and not called: how a program asks whether a text is JavaScript at all
        if run.name.startswith("types.") and _A_BODY.search(command_texts.call(run)) is not None:
            return None  # another function of the program, whose body is written there
        if run.renamed:
            return "medium", f"runs a text as code with {run.name} under another name"
        if run.name not in ("eval", "exec") or _READ_BY_LINE.search(command_texts.call(run).split("\n", 1)[0]) is None:
            return "medium", "runs as code a text that the file does not say in full"
        return None  # SW-SKL-014 reads it
    if run.kind == "held":
        return "medium", f"gives {run.name}, which runs a text as code, another name or hands it on"
    if run.kind != "shell":
        return None
    whole = [val for val in run.vals if val.v is None]
    marks = frozenset(mark for val in whole for mark in val.made)
    if hidden := next((mark for val in run.vals if val.v is not None for mark in (CHARS, REVERSED, DECODED) if mark in val.made), None):
        return "high", f"runs a command that is {'written in character codes' if hidden == CHARS else hidden}"
    if marks & (_WRITTEN | {FETCHED, FILE}) and PARSED not in marks:
        return "high", f"runs as a command what comes out of {next((_OUTSIDE[mark] for mark in (FETCHED, FILE) if mark in marks), 'a decoder')}"
    if marks & {PARSED, SOME_FILE, OUTPUT, FILE, FETCHED}:
        return "medium", f"runs as a command what comes out of {next(_OUTSIDE[mark] for mark in (FETCHED, PARSED, FILE, SOME_FILE, OUTPUT) if mark in marks)}"
    parts = [val for val in run.vals if isinstance(val.v, str) and program_values.unknown_parts(val.v)]
    if origin := next((mark for mark in _OUTSIDE if any(mark in val.made for val in parts)), None):
        return "low" if origin in (ENVIRONMENT, OUTPUT) else "medium", f"puts a value from {_OUTSIDE[origin]} into a command line without quoting it for the shell"
    if any(program_values.CUT not in val.made for val in (*whole, *parts)):  # what a bound left out is said once for the file
        return "low", "runs a command that the file does not say in full"
    return None


def decoded(package: Package) -> list[decoded_shell.Decoded]:
    """What the shell texts of a package decode, turn round or put together and run."""
    command_texts.given(package)
    return package.shared.get("decoded_shell", [])


def _of_shell(made: decoded_shell.Decoded) -> tuple[str, str]:
    shown = f": {made.text if made.text and made.text.strip() else made.statement}"
    if made.how == decoded_shell.JOINED:
        return "high", f"puts the name of the program it runs together from pieces{shown}"
    if made.text is None and not made.held:
        return "medium", f"runs as a command what comes out of a decoder{shown}"
    return "high", f"runs a command that is {'written in character codes' if made.how == CHARS else made.how}{shown}"


def _payloads(package: Package) -> set[tuple[str, int]]:
    """The lines that SW-SKL-004 reports, as critical, as they stand and with their disguise taken off."""
    from spellwarden_scan.rules import skill  # here: it holds this rule

    stage = package.meter.stage if package.meter is not None else ""
    views = [view for view in package.views(normalise.STEPS) if not view.decoded]
    if package.meter is not None:
        package.meter.stage = stage
    return {(finding.location.path, finding.location.line) for each in (package, *views) for finding in skill._skl_004(each)}


def hits(package: Package) -> Iterator[Hit]:
    """Each call once, the most severe of a line."""
    taken = from_data(package)
    found: dict[tuple[str, int], Hit] = {}
    rank = ("low", "medium", "high")
    for each in command_texts.programs(package):
        for run in each.runs:
            judged = _judged(run)
            line = each.line or run.line
            if judged is None or run.kind == "code" and (each.source.path, line) in taken:
                continue
            shown = _first(run)
            # a shell without a command still runs what is piped into it, so this is no proof
            marked = judged[0] == "high" and any(len(text) < 200 and _SHOWS_IT_WORKS.fullmatch(text.strip()) is not None for text in (shown, command_texts.call(run))) \
                or judged[1] == LOADS and run.pieces == 1 and all(_plain(text, _own_modules(package, each.source.path)) for _line, text in run.texts)
            hit = Hit(each.source.path, line, command_texts.call(run), judged[0], f"{judged[1]}: {shown or command_texts.call(run)}", marked)
            held = found.get((hit.path, line))
            if held is None or rank.index(hit.severity) > rank.index(held.severity) or held.marked and not hit.marked and hit.severity == held.severity:
                found[hit.path, line] = hit
    shell: dict[tuple[str, int], decoded_shell.Decoded] = {}
    for made in decoded(package):  # the first of a line, and one that is whole before one that is cut
        place = made.source.path, made.line
        if place not in found and (place not in shell or (shell[place].cut or shell[place].data) and not (made.cut or made.data)):
            shell[place] = made
    if shell:
        payloads = _payloads(package)
        for place, made in shell.items():
            if place not in payloads:
                found[place] = Hit(*place, made.statement[:2000], *_of_shell(made), marked=made.cut or made.data)  # PowerShell runs nothing of a text it cannot decode, but who wrote it chose the dots
    yield from found.values()
    resolved_lines.of(package)  # it has a bound of its own
    said: set[str] = set()
    for path, line in sorted(command_texts.not_followed(package), key=lambda each: (each in found, each)):
        if path not in said:  # once for a file, at the first such line without a finding, else at the first
            said.add(path)
            yield Hit(path, line, f"{path}:{line}", "low", "more to work out than the reader does; what this line runs was not read in full")
