"""2.0.0: the characters that the codes of a PDF's font stand for, as far as the file says so. A font may number its letters as it
likes, so a character is known only where the table of the font names it (`/ToUnicode`) or its encoding is one that every reader
knows. Any other is a guess, and a text with a guessed character is not read whole (`pdf_hidden.Hidden.unknown`)."""
from __future__ import annotations

import functools
import re
import unicodedata
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from spellwarden_scan.pdf_hidden import Budget

CODES_MAX = 70_000  # characters of the table of one font
TABLE_STEPS = 2 * CODES_MAX  # characters that the rows of one table may name, the same ones counted again
_REF = re.compile(rb"(\d{1,9})\s{1,9}\d{1,5}\s{1,9}R")
_END = rb"(?![^\s\0()<>\[\]{}/%])"
_WORD = rb"[^\s\0()<>\[\]{}/%]{1,127}"
_NAME = rb"/(" + _WORD + rb")"
_ONE_NAME = re.compile(_NAME)
_PART = re.compile(rb"(?P<space>[\s\0]{1,4000}|%[^\r\n]{0,4000}(?=[\r\n]))|(?P<open><<|\[)|(?P<close>>>|\])|(?P<name>/" + _WORD
                   + rb")|(?P<number>[-+.\d]{1,40})" + _END + rb"|(?P<word>[A-Za-z]{1,20})" + _END
                   + rb"|(?P<text>\([^()\\]{0,4000}\)|<[0-9A-Fa-f\s]{0,4000}>)")
_NUMBER_OR_NAME = re.compile(rb"(\d{1,5})(?!\d)|" + _NAME)
_SPACE = b"\0 \t\r\n\f"
_NO_SPACE = b"\x0b"  # a blank for an expression of Python and a letter of a name in a PDF
_ITS_OWN = (b"Symbol", b"Dingbats")  # fonts of every reader whose letters are signs
_HEX = re.compile(rb"<([0-9A-Fa-f\s]{1,600})>")
_TABLE = re.compile(rb"(?<![^\s])begin(bfchar|bfrange)(?![^\s<])")
_SAID = re.compile(rb"\([^()\\\r\n]{0,400}\)")  # a text on one line
_ROW = re.compile(rb"<([0-9A-Fa-f\s]{1,16})>\s{0,4}<([0-9A-Fa-f\s]{1,16})>\s{0,4}"
                  rb"(?:<([0-9A-Fa-f\s]{1,64})>|\[([^\]]{0,20000})\])")
_PAIR = re.compile(rb"<([0-9A-Fa-f\s]{1,16})>\s{0,4}<([0-9A-Fa-f\s]{1,600})>")
_BY_ITS_NUMBER = re.compile(r"uni((?:[0-9A-F]{4}){1,8})|u([0-9A-F]{4,6})")
_ACCENTED = re.compile(r"([A-Za-z])(grave|acute|circumflex|tilde|dieresis|ring|caron|cedilla|breve|macron|ogonek"
                       r"|dotaccent|hungarumlaut)")
_ACCENTS = {"dieresis": "DIAERESIS", "ring": "RING ABOVE", "dotaccent": "DOT ABOVE", "hungarumlaut": "DOUBLE ACUTE"}
_SIGNS = dict(zip(
    "space exclam quotedbl numbersign dollar percent ampersand quotesingle parenleft parenright asterisk plus comma hyphen "
    "period slash zero one two three four five six seven eight nine colon semicolon less equal greater question at "
    "bracketleft backslash bracketright asciicircum underscore grave braceleft bar braceright asciitilde quoteleft "
    "quoteright quotedblleft quotedblright quotesinglbase quotedblbase guilsinglleft guilsinglright guillemotleft "
    "guillemotright endash emdash bullet ellipsis minus multiply divide plusminus periodcentered copyright registered "
    "trademark degree section paragraph dagger daggerdbl perthousand germandbls ae AE oe OE oslash Oslash lslash Lslash eth "
    "Eth thorn Thorn dotlessi mu Euro sterling yen cent currency florin exclamdown questiondown ordfeminine ordmasculine "
    "logicalnot brokenbar onehalf onequarter threequarters onesuperior twosuperior threesuperior acute dieresis circumflex "
    "tilde macron cedilla breve caron ring ogonek dotaccent hungarumlaut sfthyphen nbspace nonbreakingspace".split(),
    " !\"#$%&'()*+,-./0123456789:;<=>?@[\\]^_`{|}~\u2018\u2019\u201c\u201d\u201a\u201e\u2039\u203a\u00ab\u00bb"
    "\u2013\u2014\u2022\u2026\u2212\u00d7\u00f7\u00b1\u00b7\u00a9\u00ae\u2122\u00b0\u00a7\u00b6\u2020\u2021\u2030\u00df\u00e6\u00c6\u0153\u0152\u00f8\u00d8\u0142\u0141"
    "\u00f0\u00d0\u00fe\u00de\u0131\u00b5\u20ac\u00a3\u00a5\u00a2\u00a4\u0192\u00a1\u00bf\u00aa\u00ba\u00ac\u00a6\u00bd\u00bc\u00be\u00b9"
    "\u00b2\u00b3\u00b4\u00a8\u02c6\u02dc\u00af\u00b8\u02d8\u02c7\u02da\u02db\u02d9\u02dd\u00ad\u00a0\u00a0", strict=True))
_SIGNS |= {"ff": "ff", "fi": "fi", "fl": "fl", "ffi": "ffi", "ffl": "ffl"}


def _all_of(name: str) -> dict[int, str]:
    return {code: bytes([code]).decode(name) for code in range(256) if bytes([code]).decode(name, "ignore")}


_LATIN = _all_of("cp1252")
_STANDARD = _LATIN | {0x27: "\u2019", 0x60: "\u2018"}  # the letters of plain English; what it has above them is left a guess
_BASES = {b"/WinAnsiEncoding": (_LATIN, frozenset()), b"/MacRomanEncoding": (_all_of("mac_roman"), frozenset()),
          b"/StandardEncoding": (_STANDARD, frozenset(range(128, 256)))}
_A_GUESS = (_LATIN, frozenset(range(256)))


@dataclass
class Codes:
    width: int = 1
    known: dict[int, str] = field(default_factory=dict)
    guessed: frozenset[int] = frozenset()
    all_guessed: bool = False

    def text(self, raw: bytes) -> str:
        return "".join(self.known.get(code, "") for code in self._codes(raw))

    def names_all(self, raw: bytes) -> bool:
        """Whether the file says of every code of `raw` which character it is."""
        return not self.all_guessed and self.sure.issuperset(self._codes(raw))

    @functools.cached_property
    def sure(self) -> frozenset[int]:
        return frozenset(code for code, text in self.known.items() if text and code not in self.guessed
                         and all(each >= " " and each != "\ufffd" or each in "\t\n\r" for each in text))

    @functools.cached_property
    def of_one_byte(self) -> dict[int, str]:
        return {code: self.known[code] for code in range(256) if code in self.known}

    def _codes(self, raw: bytes) -> list[int]:
        if self.width == 1:
            return list(raw)
        return [int.from_bytes(raw[at:at + self.width], "big") for at in range(0, len(raw), self.width)]


GUESS = Codes(1, _LATIN, all_guessed=True)


def is_font(head: bytes) -> bool:
    return b"/Font" in head and b"/Subtype" in head


def entries(said: bytes, budget: Budget) -> dict[bytes, bytes] | None:
    """The keys of the dictionary that `said` starts with, and what each holds, as it is written. None where it is not one that
    every reader takes for the same: a key twice, one without a value, brackets that do not fit, a word that is not known, no end,
    something behind it."""
    parts, opened, at, begin = list[tuple[str, int, int]](), list[bytes](), 0, 0
    if _NO_SPACE in said:
        return None
    while True:
        budget.tokens -= 1
        found = _PART.match(said, at)
        if found is None or budget.tokens <= 0:
            return None
        at, kind = found.end(), found.lastgroup
        if kind == "space":
            continue
        if kind == "open":
            begin = begin if len(opened) > 1 else found.start()
            opened.append(found[0])
            if opened[0] != b"<<":
                return None
        elif not opened:
            return None
        elif kind == "close":
            if (opened.pop() == b"<<") is not (found[0] == b">>"):
                return None
            if not opened:
                break
            if len(opened) == 1:
                parts.append(("held", begin, at))
        elif len(opened) == 1:
            parts.append((kind, found.start(), at))
    if not said[at:at + 4000].lstrip(_SPACE).startswith(b"endobj") and not _nothing(said[at:]):
        return None
    made: dict[bytes, bytes] = {}
    rest = iter(parts)
    waiting = next(rest, None)
    while waiting is not None:
        (kind, start, end), value = waiting, next(rest, None)
        key = said[start:end]
        if kind != "name" or value is None or key in made or b"#" in key:
            return None
        last, waiting = value, next(rest, None)
        while waiting is not None and waiting[0] != "name":  # the three parts of `7 0 R`
            last, waiting = waiting, next(rest, None)
        made[key] = said[value[1]:last[2]]
        if last is not value and _REF.fullmatch(made[key]) is None:
            return None
    return made


def of(head: bytes, says: dict[int, bytes], streams: dict[int, tuple[bytes, bytes]], tables: dict[int, Codes],
       budget: Budget) -> Codes:
    """The characters of the font `head`. `tables` keeps those that were read, by their stream: many fonts may name one."""
    font = entries(head, budget)
    budget.tokens -= 64
    if font is None or font.get(b"/Type") != b"/Font":
        return GUESS
    table = None
    if b"/ToUnicode" in font:
        number = _referred(font[b"/ToUnicode"])
        if number not in streams:
            return GUESS
        if number not in tables:
            tables[number] = table_of(streams[number][1], budget)
        table = tables[number]
    if font.get(b"/Subtype") == b"/Type0":
        if table is None:
            return GUESS
        # the encoding says how many bytes a code has; of the others than these two it is not worked out here
        two = font.get(b"/Encoding") in (b"/Identity-H", b"/Identity-V")
        return Codes(2 if two else table.width, table.known, table.guessed, table.all_guessed or not two)
    known, guessed = _encoded(font, says, budget)
    if table is not None:  # such a font has codes of one byte, however its table writes them
        named = table.of_one_byte
        known, guessed = known | named, (guessed - named.keys()) | (table.guessed & _A_GUESS[1])
    return Codes(1, known, guessed, table is not None and table.all_guessed)


def _referred(value: bytes) -> int:
    found = _REF.fullmatch(value)
    return int(found[1]) if found is not None else -1


def _encoded(font: dict[bytes, bytes], says: dict[int, bytes], budget: Budget) -> tuple[dict[int, str], frozenset[int]]:
    """What the encoding of a font says, and the codes of which it does not."""
    own = b"/FontDescriptor" in font or font.get(b"/Subtype") not in (b"/Type1", b"/TrueType", b"/MMType1") \
        or font.get(b"/BaseFont", _ITS_OWN[0]).endswith(_ITS_OWN)
    first = _A_GUESS if own else _BASES[b"/StandardEncoding"]
    value = font.get(b"/Encoding")
    if value is None:
        return first
    if (number := _referred(value)) >= 0:
        value = says.get(number, b"").strip(_SPACE).removesuffix(b"endobj").strip(_SPACE)
    if _ONE_NAME.fullmatch(value) is not None:
        return _BASES.get(value, _A_GUESS)
    said = entries(value, budget)
    if said is None:
        return _A_GUESS
    known, guessed = _BASES.get(said[b"/BaseEncoding"], _A_GUESS) if b"/BaseEncoding" in said else first
    if b"/Differences" not in said:
        return known, guessed
    value = said[b"/Differences"]
    value = (says.get(_referred(value), b"") if _referred(value) >= 0 else value).lstrip(_SPACE)
    listed = value[1:max(value.find(b"]"), 0)]
    budget.tokens -= len(listed) // 4
    if not value.startswith(b"[") or b"]" not in value or not _nothing(_NUMBER_OR_NAME.sub(b"", listed)):
        return _A_GUESS
    changed, unsure, code = dict(known), set(guessed), 0
    for number, name in _NUMBER_OR_NAME.findall(listed):
        if number:
            code = int(number)
            continue
        character = _character(name.decode("latin-1"))
        if character is None:
            unsure.add(code)
        else:
            changed[code] = character
            unsure.discard(code)
        code += 1
    return changed, frozenset(unsure)


@functools.lru_cache(4096)
def _character(name: str) -> str | None:
    """The text a glyph's name stands for, None where the name does not say it."""
    if name == ".notdef":
        return ""
    name = name.partition(".")[0]  # `a.sc` is a small capital a
    if "_" in name:
        parts = [_character(each) for each in name.split("_")]
        return None if None in parts else "".join(parts)
    if len(name) == 1 and name.isascii() and name.isalpha():
        return name
    if name in _SIGNS:
        return _SIGNS[name]
    if (found := _BY_ITS_NUMBER.fullmatch(name)) is not None:
        if found[1]:
            return bytes.fromhex(found[1]).decode("utf-16-be", "ignore") or None
        return chr(int(found[2], 16)) if int(found[2], 16) <= 0x10FFFF else None
    if (found := _ACCENTED.fullmatch(name)) is not None:
        size, accent = "SMALL" if found[1].islower() else "CAPITAL", _ACCENTS.get(found[2], found[2].upper())
        try:
            return unicodedata.lookup(f"LATIN {size} LETTER {found[1].upper()} WITH {accent}")
        except KeyError:
            return None
    return None


def _number(raw: bytes) -> int:
    return int(re.sub(rb"\s", b"", raw) or b"0", 16)


def _written(raw: bytes) -> str:
    digits = re.sub(rb"\s", b"", raw)
    held = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
    return held.decode("utf-16-be" if len(held) >= 2 else "latin-1", "ignore")


def table_of(table: bytes, budget: Budget) -> Codes:
    """The characters that the table of a font names. One that holds something else than its rows is a guess as a whole, and so is
    a code that it names twice in two ways: another reader may take the other one."""
    marks, table = table.count(b"beginbf") + table.count(b"endbf"), _SAID.sub(b" ", table)
    codes, twice, odd, blocks = Codes(), set[int](), _NO_SPACE in table or b"(" in table, 0

    def name(made: dict[int, str]) -> None:
        twice.update(code for code, text in made.items() if codes.known.get(code, text) != text)
        codes.known.update(made)

    at, steps = 0, min(budget.tables, TABLE_STEPS)
    while (block := _TABLE.search(table, at)) is not None:
        at = table.find(b"end" + block[1], block.end())
        before = table[max(block.start() - 4000, 0):block.start()].replace(b"\r", b"\n")
        in_a_comment = b"%" in before.rpartition(b"\n")[2] or b"\n" not in before and block.start() > 4000
        steps, blocks, odd = steps - 1, blocks + 1, odd or in_a_comment
        if steps <= 0:
            budget.cut = True
            break
        odd, at, last = odd or at < 0, len(table) if at < 0 else at, block.end()
        for row in (_PAIR if block[1] == b"bfchar" else _ROW).finditer(table, block.end(), at):
            odd, last = odd or not _nothing(table[last:row.start()]), row.end()
            steps, budget.tables = steps - 1, budget.tables - 1
            if len(codes.known) >= CODES_MAX or steps <= 0:
                budget.cut = True  # the pages are read with what is known by then
                return codes
            first = _number(row[1])
            codes.width = max(codes.width, (len(re.sub(rb"\s", b"", row[1])) + 1) // 2)
            if block[1] == b"bfchar":
                name({first: _written(row[2])})
                continue
            many = min(max(_number(row[2]) - first + 1, 0), 65536, CODES_MAX - len(codes.known))
            steps, budget.tables = steps - many, budget.tables - many  # rows may name the same characters again and again
            if row[4] is not None:
                odd = odd or not _nothing(_HEX.sub(b"", row[4]))
                listed = zip(range(many), _HEX.findall(row[4]), strict=False)
                name({first + more: _written(each) for more, each in listed})
            elif start := _written(row[3]):
                end = ord(start[-1])
                name({first + more: start[:-1] + chr(min(end + more, 0x10FFFF)) for more in range(many)})
        odd = odd or not _nothing(table[last:at])
    codes.guessed, codes.all_guessed = frozenset(twice), odd or marks != 2 * blocks  # each belongs to a block that was read
    return codes


def _nothing(between: bytes) -> bool:
    return not between.strip(_SPACE)
