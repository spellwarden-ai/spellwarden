"""2.0.0: a program written the plain way, as one more reading of it (`Package.views`): `import requests as r`, `from requests import get`, `g = requests.get` and
`getattr(requests, "get")` all as `requests.get`, and a text that is put together from written pieces as one text on the row where it begins. The rows keep their numbers.
The program as it stands is always read first: what cannot be written plainly here is read as it is. A name that stands for several things gives a reading for each."""
from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from spellwarden_scan.deadline import Meter
from spellwarden_scan.rules import program_values, other_texts, textparse, textread

_JS = {".js": "javascript", ".cjs": "javascript", ".mjs": "javascript", ".jsx": "javascript", ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx"}
_SHEBANG = re.compile(r"#!.*\b(?:python[\d.]*|pypy\d*)\b")
_STARTED = re.compile(r"\b(node|bun|deno|ruby|perl|php|lua|pwsh)\b")
OF_BLOCKS = {"python": "python", "python3": "python", "py": "python", "javascript": "javascript", "js": "javascript", "node": "javascript", "typescript": "typescript",
             "ts": "typescript", **other_texts.BLOCKS}
READINGS = 4  # of one program, where its names stand for more than one thing
_MEANINGS = 50  # of one name, among which the nearest are looked for
_DEEP = 60  # a text in a text in a text
_LETTERS = 2_000_000  # that the texts of one program may have together, beside four times its own
_NAME = 120  # letters of a name written in full
# Modules whose functions the rules look for by their full name. The functions of any other keep the name the program gives them.
_SAID_IN_FULL = {
    "os": "system popen remove unlink rmdir removedirs getenv putenv dup2 fork setsid execv execve execvp execl execlp spawnl spawnv startfile chmod kill listdir walk",
    "subprocess": "run call Popen check_call check_output getoutput getstatusoutput", "requests": "get post put patch delete head request Session", "httpx": "get post put stream Client",
    "urllib.request": "urlopen urlretrieve Request build_opener", "urllib": "request parse", "urllib2": "urlopen Request", "http.client": "HTTPConnection HTTPSConnection",
    "socket": "socket create_connection gethostname gethostbyname", "shutil": "rmtree copy copy2 copyfile copytree move make_archive", "base64": "b64decode b64encode b32decode b85decode",
    "platform": "node uname platform system", "getpass": "getuser getpass", "codecs": "decode encode open", "zlib": "decompress compress", "marshal": "loads load", "pickle": "loads load",
    "importlib": "import_module", "runpy": "run_path run_module", "builtins": "exec eval compile __import__ getattr open", "ctypes": "", "aiohttp": "", "binascii": "", "gzip": "",
    "smtplib": "SMTP SMTP_SSL", "ftplib": "FTP", "paramiko": "", "pty": "spawn", "pexpect": "", "winreg": "", "keyring": "get_password", "browser_cookie3": "", "pyperclip": "paste",
    "pynput": "", "pynput.keyboard": "Listener", "pyautogui": "screenshot", "mss": "mss", "PIL.ImageGrab": "grab", "boto3": "client", "websocket": "", "websockets": "connect",
    "telnetlib": "Telnet", "asyncio": "create_subprocess_shell create_subprocess_exec open_connection", "multiprocessing": "", "threading": "", "tempfile": "", "zipfile": "",
    "tarfile": "", "cryptography.fernet": "Fernet", "Crypto.Cipher": "", "dns.resolver": "", "psutil": "", "signal": "", "atexit": "register", "site": "", "sys": "argv stdin", "webbrowser": "open",
    "uuid": "getnode"}
# What `from json import *` gives of the modules that programs use beside those: with it the values can be followed.
_TAKEN_WHOLE = {
    "json": "dump dumps load loads", "pathlib": "Path PurePath", "urllib.parse": "quote quote_plus unquote urlencode urljoin urlparse", "time": "sleep time", "re": "compile findall match search sub",
    "glob": "glob iglob", "io": "BytesIO StringIO", "hashlib": "md5 sha1 sha256 sha512", "random": "choice randint random", "datetime": "date datetime timedelta", "string": "ascii_letters",
    "typing": "Any Dict List Optional", "os.path": "basename dirname exists expanduser isdir isfile join"}
_AS_IT_IS = frozenset({"environ", "path", "sep", "PathLike"})  # the rules read these without the name of their module too
_PLACES = ("interpolation", "template_substitution")
_SUMS = ("binary_operator", "binary_expression")
_MADE = frozenset({*_SUMS, "concatenated_string", "call", "call_expression", "subscript", "string", "template_string"})
_DOTTED = re.compile(r"\w+(?:\.\w+)*")


@dataclass(frozen=True)
class Plain:
    """The readings of one program, and the row where there was more to work out than is worked out (None: everything was)."""

    texts: tuple[str, ...]
    cut: int | None
    last: tuple[dict[int, int], ...] = ()  # of each reading: the last row of a text that stood over several, by the row where it begins


def kinds_of(path: str, first: str) -> tuple[str, ...]:
    """The languages a program can be in: what its name says, and what its first row says when that is another."""
    name = path.lower()
    found = ["python"] if name.endswith((".py", ".pyw")) else [next((kind for ending, kind in (*_JS.items(), *other_texts.ENDINGS.items()) if name.endswith(ending)), None)]
    if _SHEBANG.match(first) is not None:
        found.append("python")
    for word in _STARTED.findall(first[:500]) if first.startswith("#!") else ():
        found.append({"node": "javascript", "bun": "javascript", "deno": "typescript", "pwsh": "powershell"}.get(word, word))
    return tuple(dict.fromkeys(kind for kind in found if kind is not None))


def _roots(name: str) -> list[str]:
    """`a`, `a.b` and `a.b.c` of `a.b.c`."""
    parts = name.split(".")
    return [".".join(parts[:count]) for count in range(1, len(parts) + 1)]


def _place(number: str) -> int:
    """`7` of `{7}` and `{007}`; a number of more digits than a program has values is a place no value has."""
    digits = number.lstrip("0")
    return int(digits or "0") if len(digits) < 9 else 1_000_000_000


def _held(node: Any) -> list[Any]:
    return [kid for kid in node.named_children if kid.type != "comment"] if node is not None else []


class _Texts:
    """The text that an expression of written texts makes, None for any other. Each expression is worked out once."""

    def __init__(self, kind: str, size: int) -> None:
        self.python = kind == "python"
        self.room = _LETTERS + 4 * size
        self.cut: int | None = None
        self._known: dict[tuple[int, int, str], str | None] = {}

    def stop(self, node: Any) -> None:
        if self.cut is None:
            self.cut = node.start_point[0] + 1

    def of(self, node: Any, deep: int = 0) -> str | None:
        while node.type == "parenthesized_expression" and len(held := _held(node)) == 1:
            node = held[0]
        if node.type not in _MADE:
            return None
        key = (node.start_byte, node.end_byte, node.type)
        if key in self._known:
            return self._known[key]
        if deep > _DEEP or self.room <= 0:
            self.stop(node)
            return None
        value = self._work_out(node, deep)
        self.room -= len(value) if value is not None else 1
        self._known[key] = value
        return value

    def _work_out(self, node: Any, deep: int) -> str | None:
        kind = node.type
        if kind in ("string", "template_string"):
            return self._literal(node, deep)
        if kind == "concatenated_string":
            return self._all(_held(node), deep, "")
        if kind in _SUMS:
            row = self.summed(node)
            return self._all(row, deep, "") if len(row) > 1 else self._percent(node, deep)
        if kind in ("call", "call_expression"):
            return self._call(node, deep)
        return self._backwards(node, deep)

    def _list(self, nodes: list[Any], deep: int) -> list[str] | None:
        found: list[str] = []
        for node in nodes:
            value = self.of(node, deep + 1)
            if value is None:
                return None
            found.append(value)
        return found

    def _all(self, nodes: list[Any], deep: int, between: str) -> str | None:
        found = self._list(nodes, deep)
        if found is None or len(between) * len(found) + sum(map(len, found)) > self.room:
            return None
        return between.join(found)

    def summed(self, node: Any) -> list[Any]:
        """The parts of `a + b + c`, without recursion: a sum can have more parts than Python has frames."""
        row: list[Any] = []
        while node.type in _SUMS and (sign := node.child_by_field_name("operator")) is not None and textread.text(sign) == "+":
            row.append(node.child_by_field_name("right"))
            node = node.child_by_field_name("left")
        return [each for each in (node, *reversed(row)) if each is not None]

    def _percent(self, node: Any, deep: int) -> str | None:
        sign, left, right = (node.child_by_field_name(field) for field in ("operator", "left", "right"))
        if not self.python or sign is None or left is None or right is None or textread.text(sign) != "%":
            return None
        first = self.of(left, deep + 1)
        given = self._list(_held(right) if right.type == "tuple" else [right], deep) if first is not None else None
        if first is None or given is None:
            return None
        pieces = first.split("%s")
        return self._filled(pieces, given) if "%" not in "".join(pieces) else None

    def _filled(self, pieces: list[str], given: list[str]) -> str | None:
        if len(pieces) != len(given) + 1 or sum(map(len, pieces)) + sum(map(len, given)) > self.room:
            return None
        return "".join(piece + put for piece, put in zip(pieces, [*given, ""], strict=True))

    def _literal(self, node: Any, deep: int) -> str | None:
        if not any(kid.type in _PLACES for kid in node.children):
            return textread.py_string(node) if self.python and b"f" not in _prefix(node) else self._f_string(node, deep) if self.python else textread.js_string(node)
        return self._f_string(node, deep)

    def _f_string(self, node: Any, deep: int) -> str | None:
        """`f"{'a'}b"` and `` `${"a"}b` ``."""
        found: list[str] = []
        raw = b"r" in _prefix(node)
        for kid in node.children:
            if kid.type in _PLACES:
                held = _held(kid)
                value = self.of(held[0], deep + 1) if len(held) == 1 else None
                if value is None:
                    return None
                found.append(value)
            elif kid.type in ("string_content", "string_fragment", "escape_sequence"):
                if self.python:
                    found.append((textread.text(kid) if raw else textread.py_string_part(kid)).replace("{{", "{").replace("}}", "}"))
                else:
                    found.append(textread.js_unescape(textread.text(kid)))
        return "".join(found)

    def _call(self, node: Any, deep: int) -> str | None:
        function = node.child_by_field_name("function")
        if function is None or function.type not in ("attribute", "member_expression"):
            return None
        whose, handed = function.child_by_field_name("object"), _held(node.child_by_field_name("arguments"))
        name = textread.text(function.child_by_field_name("attribute" if self.python else "property"))
        if whose is None or name not in ("join", "format", "replace", "replaceAll", "concat"):
            return None
        if name == "join":
            if (turned := self._turned(handed[0] if self.python else whose, whose if self.python else handed[0], deep) if len(handed) == 1 else None) is not None:
                return turned
            row, between = (handed[0], whose) if self.python and len(handed) == 1 else (whose, handed[0]) if len(handed) == 1 else (whose, None)
            if between is None or row.type not in ("list", "tuple", "array"):
                return None
            middle = self.of(between, deep + 1)
            return None if middle is None else self._all(_held(row), deep, middle)
        start = self.of(whose, deep + 1)
        values = self._list(handed, deep) if start is not None else None
        if start is None or values is None:
            return None
        if name == "format":
            pieces = re.split(r"\{[0-9]*\}", start)
            numbers = [each[1:-1] for each in re.findall(r"\{[0-9]*\}", start)]
            places = [_place(number) if number else at for at, number in enumerate(numbers)]
            if "{" in "".join(pieces) or any(place >= len(values) for place in places):
                return None
            return self._filled(pieces, [values[place] for place in places])
        if name == "concat":
            return self._filled(["", *[""] * len(values)], values) and start + "".join(values)
        if len(values) != 2 or not values[0] or start.count(values[0]) * len(values[1]) > self.room:
            return None
        return start.replace(*values, -1 if self.python or name == "replaceAll" else 1)

    def _turned(self, row: Any, between: Any, deep: int) -> str | None:
        """`"".join(reversed("ba"))`, `"ba".split("").reverse().join("")` and `[..."ba"].reverse().join("")`."""
        if row.type != ("call" if self.python else "call_expression") or self.of(between, deep + 1) != "":
            return None
        function, handed = row.child_by_field_name("function"), _held(row.child_by_field_name("arguments"))
        if function is None or self.python and (textread.text(function) != "reversed" or len(handed) != 1):
            return None
        if self.python:
            held = self.of(handed[0], deep + 1)
            return None if held is None else held[::-1]
        letters = function.child_by_field_name("object")
        if handed or function.type != "member_expression" or textread.text(function.child_by_field_name("property")) != "reverse" or letters is None:
            return None
        if letters.type == "array" and len(spread := _held(letters)) == 1 and spread[0].type == "spread_element" and len(_held(spread[0])) == 1:
            held = self.of(_held(spread[0])[0], deep + 1)
            return None if held is None else held[::-1]
        cut = letters.child_by_field_name("function") if letters.type == "call_expression" else None
        if cut is None or cut.type != "member_expression" or textread.text(cut.child_by_field_name("property")) != "split":
            return None
        at = _held(letters.child_by_field_name("arguments"))
        whose = cut.child_by_field_name("object")
        held = self.of(whose, deep + 1) if whose is not None and len(at) == 1 and self.of(at[0], deep + 1) == "" else None
        return None if held is None else held[::-1]

    def _backwards(self, node: Any, deep: int) -> str | None:
        cut, value = node.child_by_field_name("subscript"), node.child_by_field_name("value")
        if cut is None or value is None or cut.type != "slice" or "".join(textread.text(cut).split()) != "::-1":
            return None
        held = self.of(value, deep + 1)
        return None if held is None else held[::-1]


def _prefix(node: Any) -> bytes:
    return node.children[0].text.lower().rstrip(b"'\"`") if node.children else b""


class _Names:
    """What the names of a Python program stand for when that is a module or a function of one, by the place where they are given it."""

    def __init__(self, nodes: list[Any], texts: _Texts) -> None:
        self.texts = texts
        self.given: dict[str, dict[str, list[int]]] = {}  # of each name, where it is given each of its meanings
        self.imports: dict[tuple[int, int], str] = {}  # the place of `requests as r`, and how it is written plainly
        self.modules: set[str] = set()
        self._known: dict[tuple[int, int, int], str | None] = {}
        self.finished = False  # every name was seen, so what an expression stands for is worked out once
        self.beside: dict[tuple[int, int], str] = {}
        self.stars: dict[tuple[int, int], str] = {}  # `from os import *`, written `import os`
        for node in nodes:  # in the order of the program
            if node.type in ("import_statement", "import_from_statement"):
                self._import(node)
            elif node.type in ("assignment", "named_expression"):
                left, right = (node.child_by_field_name(a) or node.child_by_field_name(b) for a, b in (("left", "name"), ("right", "value")))
                if left is not None and right is not None and left.type in ("identifier", "attribute") and right.type in ("identifier", "attribute", "call", "subscript"):
                    whole = self.whole(right)
                    if whole is not None and any(each in self.modules or each in _SAID_IN_FULL for each in _roots(whole)):
                        self._keep(textread.text(left), node.end_byte, whole)
        self.finished = True
        self._known.clear()

    def _keep(self, name: str, place: int, whole: str) -> None:
        if name != whole and len(whole) <= _NAME:
            self.given.setdefault(name, {}).setdefault(whole, []).append(place)

    def _import(self, node: Any) -> None:
        module = node.child_by_field_name("module_name")
        for kid in node.children_by_field_name("name"):
            name, called = textread.text(kid), None
            if kid.type == "aliased_import":
                name, called = textread.text(kid.child_by_field_name("name")), textread.text(kid.child_by_field_name("alias"))
                self.imports[kid.start_byte, kid.end_byte] = name
            if module is None:
                self.modules.add(name)
                self._keep(called or name, node.end_byte, name)
            elif module.type == "dotted_name":
                whole = f"{textread.text(module)}.{name}"
                if whole in _SAID_IN_FULL:  # `from urllib import request`
                    self.modules.add(whole)
                if called is not None or textread.text(module) in _SAID_IN_FULL and name not in _AS_IT_IS:
                    self._keep(called or name, node.end_byte, whole)
                    if textread.text(module) in _SAID_IN_FULL:  # its names are written `sys.argv`, so the row says `import sys` too
                        self.beside[node.start_byte, node.end_byte] = f"import {textread.text(module)}; "
        if module is not None and any(kid.type == "wildcard_import" for kid in node.children):
            whole = textread.text(module)
            names = _SAID_IN_FULL.get(whole) or _TAKEN_WHOLE.get(whole)
            if names is not None:
                self.modules.add(whole)
                self.stars[node.start_byte, node.end_byte] = f"import {whole}"
                for name in names.split():
                    self._keep(name, node.end_byte, f"{whole}.{name}")

    def said(self, name: str, place: int, reading: int = 0) -> str | None:
        """What a name stands for at a place: what it was given last before it; for a further reading what it was given before that, then what it is given later."""
        given = self.given.get(name)
        if given is None:
            return None
        order: list[tuple[bool, int, str]] = []
        for whole, places in itertools.islice(given.items(), _MEANINGS):  # a name with more is told as not read in full (`readings`)
            at = bisect.bisect_right(places, place)
            order.append((False, -places[at - 1], whole) if at else (True, places[0], whole))
        order.sort()
        return order[min(reading, len(order) - 1)][2]

    def readings(self) -> int:
        return max(map(len, self.given.values()), default=1)

    def whole(self, node: Any, reading: int = 0, deep: int = 0) -> str | None:
        """`requests.get` for each way to say it, None for what is no module and no function of one."""
        key = (node.start_byte, node.end_byte, reading)
        if key not in self._known or not self.finished:
            self._known[key] = self._work_out(node, reading, deep)
        return self._known[key]

    def _work_out(self, node: Any, reading: int, deep: int) -> str | None:
        parts: list[str] = []
        while node is not None and len(parts) <= _DEEP:
            if node.type == "parenthesized_expression" and len(held := _held(node)) == 1:
                node = held[0]
                continue
            if node.type in ("identifier", "attribute"):
                name = textread.text(node) if node.end_byte - node.start_byte <= _NAME else ""
                known = self.said(name, node.start_byte, reading) or (name if name in self.modules else None)
                if known is not None:
                    return self._joined(known, parts)
                if node.type == "identifier":
                    return None
                parts.append(textread.text(node.child_by_field_name("attribute")))
                node = node.child_by_field_name("object")
                continue
            if node.type == "call" and deep <= _DEEP:
                known = self._called(node, reading, deep)
            elif node.type == "subscript" and deep <= _DEEP:
                known = self._taken(node, reading, deep)
            else:
                return None
            return None if known is None else self._joined(known, parts)
        return None

    def _joined(self, known: str, parts: list[str]) -> str | None:
        name = ".".join([known, *reversed(parts)])
        return name if len(name) <= _NAME else None

    def _called(self, node: Any, reading: int, deep: int) -> str | None:
        function, handed = node.child_by_field_name("function"), _held(node.child_by_field_name("arguments"))
        if function is None or not handed:
            return None
        name = self.whole(function, reading, deep + 1) or (textread.text(function) if function.type == "identifier" else "")
        if name in ("__import__", "builtins.__import__", "importlib.import_module", "importlib.__import__", "import_module"):
            return self._word(handed[0])
        if name in ("getattr", "builtins.getattr") and len(handed) in (2, 3):
            held, member = self.whole(handed[0], reading, deep + 1), self._word(handed[1])
            return f"{held}.{member}" if held is not None and member is not None else None
        return None

    def _taken(self, node: Any, reading: int, deep: int) -> str | None:
        """`sys.modules["os"]`, `vars(os)["system"]`, `os.__dict__["system"]`."""
        value, places = node.child_by_field_name("value"), node.children_by_field_name("subscript")
        word = self._word(places[0]) if value is not None and len(places) == 1 else None
        if word is None:
            return None
        if value.type == "call" and textread.text(value.child_by_field_name("function")) == "vars" and len(handed := _held(value.child_by_field_name("arguments"))) == 1:
            held = self.whole(handed[0], reading, deep + 1)
        else:
            named = self.whole(value, reading, deep + 1) or ""
            if named == "sys.modules":
                return word
            held = named.removesuffix(".__dict__") if named.endswith(".__dict__") else None
        return f"{held}.{word}" if held else None

    def _word(self, node: Any) -> str | None:
        name = self.texts.of(node)
        return name if name is not None and len(name) <= _NAME and _DOTTED.fullmatch(name) is not None else None


def _is_use(node: Any) -> bool:
    """A name that is read here: not the name of a member, of an argument handed over by name, of what is given a value, or of an import."""
    above = node.parent
    if above is None:
        return True
    if above.type == "attribute":
        return above.child_by_field_name("object") == node
    if above.type in ("keyword_argument", "assignment", "named_expression", "function_definition", "class_definition", "default_parameter"):
        return above.child_by_field_name("name") != node and above.child_by_field_name("left") != node
    return above.type not in ("aliased_import", "dotted_name", "parameters", "lambda_parameters", "typed_parameter", "global_statement", "nonlocal_statement")


def _written(value: str) -> str | None:
    """A text as one literal of one row; None when it holds what no literal of one row can."""
    if any(0xD800 <= ord(letter) < 0xE000 for letter in value):
        return None
    made = value.replace("\\", "\\\\")
    for letter, sign in (("\n", "\\n"), ("\r", "\\r"), ("\0", "\\x00"), ("\x0b", "\\x0b"), ("\x0c", "\\x0c"), ("\x85", "\\x85"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        made = made.replace(letter, sign)
    mark = "'" if '"' in made and "'" not in made else '"'
    return mark + made.replace(mark, "\\" + mark) + mark


class _Edits:
    """What is written in place of which bytes; no two overlap."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.starts: list[int] = []
        self.made: dict[int, tuple[int, bytes]] = {}

    def covers(self, start: int) -> bool:
        at = bisect.bisect_right(self.starts, start) - 1
        return at >= 0 and start < self.made[self.starts[at]][0]

    def put(self, start: int, end: int, text: str) -> None:
        new = text.encode("utf-8", "surrogatepass")
        if new != self.data[start:end]:
            bisect.insort(self.starts, start)
            self.made[start] = end, new + b"\n" * self.data.count(b"\n", start, end)

    def last(self) -> dict[int, int]:
        rows: dict[int, int] = {}
        at = row = 0
        for start in self.starts:
            row += self.data.count(b"\n", at, start)
            at = start
            if (more := self.data.count(b"\n", start, self.made[start][0])) and self.made[start][1].strip():
                rows[row + 1] = max(rows.get(row + 1, 0), row + 1 + more)
        return rows

    def text(self) -> str:
        out: list[bytes] = []
        at = 0
        for start in self.starts:
            end, put = self.made[start]
            out += (self.data[at:start], put)
            at = end
        out.append(self.data[at:])
        return b"".join(out).decode("utf-8", "surrogatepass")


def _reading(nodes: list[Any], data: bytes, texts: _Texts, names: _Names | None, reading: int) -> _Edits:
    edits = _Edits(data)
    seen: set[tuple[int, int]] = set()  # where a sum ends that is part of one already read: `a + b` of `a + b + c`
    for node in nodes:
        start, end = node.start_byte, node.end_byte
        if edits.covers(start):
            continue
        if names is not None and (start, end) in names.stars:
            edits.put(start, end, names.stars[start, end])
        elif names is not None and (start, end) in names.beside:
            edits.put(start, start, names.beside[start, end])
        elif names is not None and node.type == "aliased_import":
            if (start, end) in names.imports:
                edits.put(start, end, names.imports[start, end])
        elif node.type in _SUMS and (start, end) in seen:
            continue
        elif node.type in _SUMS and len(row := texts.summed(node)) > 1:
            seen.update((start, part.end_byte) for part in row[1:])
            for run in _runs(row, texts):
                if (put := _written(run[2])) is not None:
                    edits.put(run[0], run[1], put)
        elif node.type in _MADE and (node.type not in ("string", "template_string") or any(kid.type in _PLACES for kid in node.children)):
            value = texts.of(node)
            put = _written(value) if value is not None else names.whole(node, reading) if names is not None and node.type in ("call", "subscript") else None
            if put is not None:
                edits.put(start, end, put)
        elif node.type == "escape_sequence":
            if (put := _as_a_sign(node, texts.python)) is not None:
                edits.put(start, end, put)
        elif names is None and node.type in ("identifier", "property_identifier") and "\\u" in (name := textread.text(node)):
            if re.fullmatch(r"[A-Za-z_$][\w$]*", put := textread.js_unescape(name)):  # `ev\\u0061l`
                edits.put(start, end, put)
        elif names is not None and names.given and node.type in ("identifier", "attribute") and end - start <= _NAME:
            put = names.said(textread.text(node), start, reading)
            if put is not None and _is_use(node):
                edits.put(start, end, put)
    return edits


_CODED = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|U[0-9A-Fa-f]{8}|N\{[^{}]{1,80}\}|[0-7]{1,3})")


def _as_a_sign(node: Any, python: bool) -> str | None:
    """`c` of `\\x63`: an escape that stands for a sign that everybody types as it is."""
    raw = textread.text(node)
    if _CODED.fullmatch(raw) is None:
        return None
    sign = chr(int(raw[1:], 8)) if raw[1:].isdigit() else textread.py_string_part(node) if python else textread.js_unescape(raw)
    if len(sign) != 1 or not " " <= sign <= "~":
        return None
    if sign in "\\'\"" or not python and sign in "$`":
        return "\\" + sign
    if python and sign in "{}":
        whole = node.parent
        while whole is not None and whole.type != "string":
            whole = whole.parent
        return sign * 2 if whole is not None and b"f" in _prefix(whole) else sign
    return sign


def _runs(row: list[Any], texts: _Texts) -> Iterator[tuple[int, int, str]]:
    """The neighbours in a sum that are texts, put together: `x + "a" + "b"` holds `"ab"`."""
    held: list[tuple[Any, str]] = []
    for part in (*row, None):
        value = texts.of(part) if part is not None else None
        if value is not None:
            held.append((part, value))
            continue
        if len(held) > 1:
            yield held[0][0].start_byte, held[-1][0].end_byte, "".join(value for _part, value in held)
        held = []


def plain(kind: str, source: str, path: str, meter: Meter | None = None) -> Plain:
    """The program written plainly: no reading when that changes nothing. What sets off a fault here is told as not read in full, and what the program gives as it stands is kept."""
    try:
        return _plain(kind, source, path, meter)
    except program_values.FAULTS:
        return Plain((), 1)


def _plain(kind: str, source: str, path: str, meter: Meter | None) -> Plain:
    data = source.encode("utf-8", "surrogatepass")
    if not data.strip():
        return Plain((), None)
    if "\r" in source:  # the parser would see other rows than these
        return Plain((), 1)
    if kind in other_texts.WAYS:
        if meter is not None:
            meter.tick(len(source), path)
        read, cut = other_texts.words(kind, source)
        return Plain(tuple(each.text for each in read), cut, tuple(each.last for each in read))
    root = textparse.parse(kind, source, path, meter)
    nodes = list(textparse.walk(root, meter, path))
    texts = _Texts(kind, len(source))
    names = _Names(nodes, texts) if kind == "python" else None
    most = names.readings() if names is not None else 1
    found: list[str] = []
    last: list[dict[int, int]] = []
    for reading in range(min(most, READINGS)):
        if meter is not None:
            meter.tick(len(nodes), path)
        edits = _reading(nodes, data, texts, names, reading)
        if edits.starts and (made := edits.text()) not in found:
            found.append(made)
            last.append(edits.last())
    return Plain(tuple(found), texts.cut if most <= READINGS else texts.cut or 1, tuple(last))
