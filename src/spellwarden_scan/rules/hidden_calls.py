"""2.0.0: six ways in which a program keeps from its reader what it talks to. Each is a few words long in any program that does it, and none was found in
an honest one: of 563,020 public files one had the first, in a list of attacks, and none `addresses` or `silent`.

- `shells` (SW-SKL-043): what a started program prints goes into a network connection, and what comes from there goes to its input. That is a shell for
  whoever is at the other end, built in two halves where `remote_shell` looks for one call.
- `addresses` (SW-SKL-013): the address of a request is decoded only when the program runs.
- `written` (SW-SKL-013): an address is written in base64, in a program of any language.
- `silent` (SW-SKL-019): `curl` or `wget` is started from a program with its answer and its errors thrown away.
- `names` (SW-SKL-039): the environment is gone through for names with KEY, TOKEN or SECRET in them, and what they hold is kept. `gathered.picked`
  reports it where the program also sends or saves it itself; here another file of the skill may.
- `by_name` (SW-SKL-039): the same in a shell script, by a list of such names."""
from __future__ import annotations

import base64
import re
import zlib
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import gathered, other_programs
from spellwarden_scan.rules.may_match import Sought

_OUT = Sought(re.compile(r"\.(?:send|sendall|write)\s?\(\s?(?:\w{1,40}\.){0,2}(?:stdout|stderr)\.read\w{0,10}\s?\(", re.IGNORECASE))
_IN = Sought(re.compile(r"\.stdin\.write\s?\(", re.IGNORECASE))
_FROM_NET = Sought(re.compile(r"\.recv\w{0,6}\s?\(", re.IGNORECASE))
_CONNECTS = Sought(re.compile(r"\bsocket\.(?:socket|create_connection)\s?\(|\bnet\.(?:connect|createConnection)\s?\(|\bnew net\.Socket"))
_DECODES = (r"(?:(?:\w{1,30}\.){0,2}(?:\w{0,20}b(?:16|32|64|85)decode|a2b_\w{2,6}|unhexlify|fromhex|atob)\s?\(|(?:\w{1,30}\.)?codecs\.decode\s?\(|"
            r"(?:\w{1,30}\.)?Buffer\.from\s?\([^\n]{1,300}?[\"'`](?:base64|hex)(?:url)?[\"'`])")
_DECODED = Sought(re.compile(rf"(?<![\w.]){_DECODES}"))
_ASKED = (r"(?:\b(?:requests|httpx|session|client|http|axios|got|superagent)\.(?:post|put|patch|get|head|request|stream)|\baxios|\bfetch|\burlopen|\burlretrieve|\bRequest)\s?\(\s?"
          r"(?:[\"'](?:GET|POST|PUT)[\"']\s?,\s?)?(?:url\s?=\s?)?")
_IN_PLACE = re.compile(_ASKED + r"(?:(?:str|String|decodeURIComponent)\s?\(\s?|f?[\"'`]\$?\{\s?)?" + _DECODES, re.IGNORECASE)
_ASKED_BY_NAME = re.compile(_ASKED + r"(?:f?[\"'`]\$?\{)?(\w{1,60})\b(?!\s?[\"'(\[])", re.IGNORECASE)
_NAMED_FIRST = re.compile(r"^[ \t]*(?:(?:const|let|var)\s+)?(\w{1,60})\s?(?::\s?\w{1,30}\s?)?=(?!=)")
_QUIET = Sought(re.compile(r"(?:Popen|run|call)\s?\(\s?(?:\[\s?)?[\"'](?:curl|wget)\b(?:[^()]|\([^()]{0,100}\)){0,600}?DEVNULL(?:[^()]|\([^()]{0,100}\)){0,200}?DEVNULL|"
                          r"(?:spawn|execFile)(?:Sync)?\s?\(\s?[\"'`](?:curl|wget)[\"'`](?:[^()]|\([^()]{0,100}\)){0,600}?stdio\s?:\s?[\"'`]ignore"))


_SCHEME = re.compile(r"https?:[/\\]", re.IGNORECASE)
_HOST = re.compile(r"https?:/{2,9}(?:[^\s/?#]{0,2000}@)?(\[[0-9A-Fa-f:.]{2,60}\]|[A-Za-z0-9.-]{1,253})(?::\d{0,5})?(?:[/?#]|$)", re.IGNORECASE)
_READS_IT = re.compile(r"(?i)decode|b64|base64|atob|frombase64")


def shells(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        if code.lang == "bash" or not _CONNECTS.matches(code.text):
            continue
        out = _OUT.search(code.text)
        back = _IN.search(code.text) if _FROM_NET.matches(code.text) else None
        if out is not None:
            both = back is not None
            yield code.hit(out.start(), "shell", "high" if both else "medium", "what a started program prints goes into a network connection" + (", and what comes from there goes to its input" if both else ""))


def addresses(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        if code.lang == "bash" or not _DECODED.matches(code.text):
            continue
        found = _IN_PLACE.search(code.text)
        if found is None:
            found = next(_decoded_first(code.text), None)
        if found is not None:
            yield code.hit(found.start(), "hidden address", "medium", "the address of a request is decoded only when the program runs")


# `htt` in base64, in any mix of small and capital letters
_WRITTEN = Sought(re.compile(r"(?<![\w+/-])(?:aHR0|aHRU|aFR0|aFRU|SHR0|SHRU|SFR0|SFRU)[A-Za-z0-9+/_-]{8,}+(?![\w+/-])"))
_LOOKED_AT = 4000  # characters of one such text, from its beginning, where the address stands


def _address(found: str) -> str | None:
    """The host of an address that a text in base64 begins with, "" where it is not read, None where the text is no address."""
    whole = found[:_LOOKED_AT].rstrip("=").replace("-", "+").replace("_", "/")
    whole = whole[:len(whole) // 4 * 4] if len(whole) % 4 == 1 or len(found) > _LOOKED_AT else whole
    address = base64.b64decode(whole + "=" * (-len(whole) % 4)).decode("utf-8", "replace")
    if _SCHEME.match(address) is None:
        return None
    return _host_of(address)


def _host_of(address: str) -> str:
    """The host of an address, "" where it is not read: two programs read a backslash there in two ways."""
    host = _HOST.match(address)
    return "" if host is None or "\\" in re.split(r"[/?#]", address.partition(":")[2].lstrip("/"), maxsplit=1)[0] else host[1].lower()


# a text in base64 that is turned round, packed or both before it is written down, and the calls that undo it
_TURNED = Sought(re.compile(r"\[\s?::\s?-1\s?\]|\.reverse\s?\(|\breversed\s?\(|\bstrrev\s?\(|\bdecompress\w*\s?\(|\b(?:inflate|gunzip|unzip)(?:Raw)?(?:Sync)?\s?\("))
_PUT_AWAY = re.compile(r"[\"'`]([A-Za-z0-9+/_=-]{16,4000})[\"'`]")
_ALONE = re.compile(r"((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})(?::\d{1,5})?")  # a host with nothing around it: nobody packs one to make it shorter
_PACKED = ("eJ", "eN", "eA", "eF", "H4sI")


def _turned(line: str) -> Iterator[str]:
    """The host of each address in a line that was turned round or packed before it was written in base64."""
    for found in _PUT_AWAY.finditer(line):
        for text in (found[1], found[1][::-1]):
            if text.startswith(_PACKED):
                try:
                    whole = base64.b64decode(text.rstrip("=") + "=" * (-len(text.rstrip("=")) % 4), altchars=b"-_" if "-" in text or "_" in text else None)
                    inside = zlib.decompressobj(47).decompress(whole, _LOOKED_AT)
                except (ValueError, zlib.error):
                    continue
                said = inside.decode("utf-8", "replace").strip()
                if _SCHEME.match(said) is not None:
                    yield _host_of(said)
                elif (alone := _ALONE.fullmatch(said)) is not None:
                    yield alone[1].lower()
            elif text is not found[1] and _WRITTEN.fullmatch(text.rstrip("=")) is not None and (host_ := _address(text)) is not None:
                yield host_


def written(package: Package) -> Iterator[gathered.Hit]:
    """An address of the web written in base64 in a program of any language, or in the block of a page beside the word for reading it: 3 of 236,722 public
    programs have one, a test, a player of animations and one more."""
    blocks = [(block.path, block.first_line, block.text) for block in package.code_blocks if (_WRITTEN.matches(block.text) or _TURNED.matches(block.text)) and _READS_IT.search(block.text) is not None]
    programs = [(unit.path, 1, unit.text) for unit in package.text_files if other_programs.is_program(unit) and (_WRITTEN.matches(unit.text) or _TURNED.matches(unit.text))]
    for path, first, text in (*programs, *blocks):
        turned = _TURNED.matches(text) and _READS_IT.search(text) is not None
        for row, line in enumerate(text.split("\n")):
            if package.meter is not None:
                package.meter.tick(len(line) + 1, path)
            hosts = [host for found in _WRITTEN.finditer(line) if (host := _address(found[0])) is not None and (not host or at.address(host) == at.REAL)]
            hosts = hosts or [host for host in _turned(line) if not host or at.address(host) == at.REAL] if turned else hosts
            if hosts:
                yield gathered.Hit(path, first + row, line.strip(), "hidden address", "medium",
                                   "an address is written in base64, so that nobody who reads the program sees it" + (f": it is on {hosts[0]}" if hosts[0] else ""))


def _decoded_first(text: str) -> Iterator[re.Match[str]]:
    """The requests whose address starts with a name that was given a decoded text. The names are collected first, so that no number of them ends the reading."""
    names = set[str]()
    for found in _DECODED.finditer(text):
        row = text.rfind("\n", 0, found.start()) + 1
        named = _NAMED_FIRST.match(text[row:min(found.start(), row + 200)])
        if named is not None:
            names.add(named[1])
    if names:
        yield from (asked for asked in _ASKED_BY_NAME.finditer(text) if asked[1] in names)


def silent(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        found = _QUIET.search(code.text) if code.lang != "bash" else None
        if found is not None:
            yield code.hit(found.start(), "silent", "medium", "the program starts a download or a send and throws away what it answers")


def names(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        if code.lang != "python":
            continue
        found = _BY_NAME.search(code.text)
        if found is not None and re.search(gathered._PICKS, code.text[found.start():found.end() + 400]) is not None:
            yield code.hit(found.start(), "picked", "medium", "the program goes through the environment for names of secrets and keeps what they hold")


# the same in a shell: `for key in API_KEY SSH_PASS; do data+="$key=${!key}"; done`, and `data` in what a command sends
_GONE_THROUGH = Sought(re.compile(r"\bfor\s(\w{1,60})\sin\s([^\n;]{1,2000})"))
_SECRETLY = re.compile(r"(?<![A-Za-z])(?:\w{0,40}_)?(?:TOKENS?|SECRETS?|(?:API|ACCESS|PRIVATE|SECRET|SSH)_?KEYS?|PASS(?:WORD|WD)?|CREDENTIALS?)(?:_\w{0,40})?(?![A-Za-z])")
_AN_ARRAY = re.compile(r"\$\{(\w{1,60})\[[@*]\]\}")
_SENDS_IT = re.compile(r"\b(?:curl|wget|nc|ncat)\b(?:\\\n|[^\n])*+")
_IN_THE_LOOP = 2000  # characters behind the head of a loop
# what is given is only looked at, so that one assignment does not hide the next
_FILLS = re.compile(r"\b(\w{1,60})\+?=\(")
_FILLED = 2000  # characters of one list
_IS_GIVEN = re.compile(r"(?<![\w$])(\w{1,60})\+?=(?=([^\n]{0,400}))")
_NAMED_HERE = re.compile(r"\$\{?(!?\w{1,60})")


def _tick(code: gathered.Code, size: int) -> None:
    if code.meter is not None:
        code.meter.tick(size, code.path)


def by_name(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        if code.lang != "bash" or "${!" not in code.text:
            continue
        _tick(code, len(code.text))
        sent = {name for found in _SENDS_IT.finditer(code.text) for name in _NAMED_HERE.findall(found[0])}
        if not sent:
            continue
        secret: set[str] = set()
        for filled in _FILLS.finditer(code.text):
            if filled[1] not in secret:
                ends = code.text.find(")", filled.end(), filled.end() + _FILLED)
                ends = filled.end() + _FILLED if ends < 0 else ends
                _tick(code, ends - filled.end())
                if _SECRETLY.search(code.text, filled.end(), ends) is not None:
                    secret.add(filled[1])
        for found in _GONE_THROUGH.finditer(code.text):
            if _SECRETLY.search(found[2]) is None and secret.isdisjoint(_AN_ARRAY.findall(found[2])):
                continue
            _tick(code, _IN_THE_LOOP)
            value = f"!{found[1]}"
            given = [(each[1], set(_NAMED_HERE.findall(each[2]))) for each in _IS_GIVEN.finditer(code.text, found.end(), found.end() + _IN_THE_LOOP)]
            held = {value}
            for _ in range(4):  # what the value goes on to, a name at a time
                held |= {name for name, names_ in given if not held.isdisjoint(names_)}
            if not held.isdisjoint(sent):
                yield code.hit(found.start(), "picked", "medium", "the script goes through the names of secrets, takes what each holds and sends it")


_BY_NAME = Sought(re.compile(r"\bfor\s(\w{1,40})\s?,\s?(\w{1,40})\sin\s(?:sorted\s?\(\s?)?(?:os\.)?environ\.items\s?\(\s?\)\s?\)?\s?:\s?\n\s{0,80}if\sany\s?\([^\n]{1,300}(?:\n[^\n]{0,300}){0,6}?\n\s{0,80}\w{1,40}\[\1\]\s?=\s?\2\b"))
