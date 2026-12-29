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
_REF = rb"(\d{1,9})\s{1,4}\d{1,5}\s{1,4}R"
_TO_UNICODE = re.compile(rb"/ToUnicode\s{1,4}" + _REF)
_WIDE = re.compile(rb"/Subtype\s{0,4}/Type0\b")
_OWN_LETTERS = re.compile(rb"/FontDescriptor\b|/Subtype\s{0,4}/Type3\b|/BaseFont\s{0,4}/[^\s/]{0,60}(?:Symbol|Dingbats)")
_ENCODING = re.compile(rb"/Encoding\s{0,4}(?:/(\w{1,40})|" + _REF + rb"|(<<))")
_TWO_BYTES = re.compile(rb"/Encoding\s{0,4}/Identity-[HV]\b")
_BASE = re.compile(rb"/BaseEncoding\s{0,4}/(\w{1,40})")
_ONLY_A_NAME = re.compile(rb"\s{0,9}/(\w{1,40})\s{0,9}(?:endobj|\Z)")
_DIFFERENT = re.compile(rb"/Differences\s{0,4}(?:\[([^\]]{0,20000})\]|" + _REF + rb")")
_LIST = re.compile(rb"\s{0,9}\[([^\]]{0,20000})\]")
_NUMBER_OR_NAME = re.compile(rb"(\d{1,5})|/([^\s()<>\[\]{}/%]{1,60})")
_HEX = re.compile(rb"<([0-9A-Fa-f\s]{1,600})>")
_TABLE = re.compile(rb"begin(bfchar|bfrange)")
_ROW = re.compile(rb"<([0-9A-Fa-f\s]{1,16})>\s{0,4}<([0-9A-Fa-f\s]{1,16})>\s{0,4}"
                  rb"(?:<([0-9A-Fa-f\s]{1,64})>|\[([^\]]{0,20000})\]?)")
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
_BASES = {b"WinAnsiEncoding": (_LATIN, frozenset()), b"MacRomanEncoding": (_all_of("mac_roman"), frozenset()),
          b"StandardEncoding": (_STANDARD, frozenset(range(128, 256)))}
_EVERY = frozenset(range(65536))
_A_GUESS = (_LATIN, _EVERY)


@dataclass
class Codes:
    width: int = 1
    known: dict[int, str] = field(default_factory=dict)
    guessed: frozenset[int] = frozenset()

    def text(self, raw: bytes) -> str:
        return "".join(self.known.get(code, "") for code in self._codes(raw))

    def names_all(self, raw: bytes) -> bool:
        """Whether the file says of every code of `raw` which character it is."""
        return self.sure.issuperset(self._codes(raw))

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


GUESS = Codes(1, *_A_GUESS)


def is_font(head: bytes) -> bool:
    return b"/Font" in head and b"/Subtype" in head


def of(head: bytes, says: dict[int, bytes], streams: dict[int, tuple[bytes, bytes]], tables: dict[int, Codes],
       budget: Budget) -> Codes:
    """The characters of the font `head`. `tables` keeps those that were read, by their stream: many fonts may name one."""
    if _said_twice(head) or b"/DescendantFonts" not in head and head.count(b"/Subtype") > 1:
        return GUESS
    named, table = _TO_UNICODE.search(head), None
    if named is not None and int(named[1]) in streams:
        number = int(named[1])
        if number not in tables:
            tables[number] = table_of(streams[number][1], budget)
        table = tables[number]
    if _WIDE.search(head) is not None:
        if table is None:
            return GUESS
        # the encoding says how many bytes a code has; of the others than this one it is not worked out here
        two = _TWO_BYTES.search(head) is not None
        return Codes(2, table.known, table.guessed) if two else Codes(table.width, table.known, _EVERY)
    known, guessed = _encoded(head, says, budget)
    if table is not None:  # such a font has codes of one byte, however its table writes them
        known, guessed = known | table.of_one_byte, (guessed - table.of_one_byte.keys()) | table.guessed & _EVERY
    return Codes(1, known, _EVERY if table is None and b"/ToUnicode" in head else guessed)


def _said_twice(said: bytes) -> bool:
    """Whether another reader may take another value than the first one: a key that stands there twice, or a comment."""
    return b"%" in said or any(said.count(key) > 1 for key in (b"/ToUnicode", b"/Encoding", b"/BaseEncoding", b"/Differences"))


def _encoded(head: bytes, says: dict[int, bytes], budget: Budget) -> tuple[dict[int, str], frozenset[int]]:
    """What the encoding of a font says, and the codes of which it does not."""
    found = _ENCODING.search(head)
    first = _A_GUESS if _OWN_LETTERS.search(head) is not None else _BASES[b"StandardEncoding"]
    if found is None:
        return first
    said = head if found[3] else says.get(int(found[2]), b"") if found[2] else b""
    alone = _ONLY_A_NAME.match(said) if found[2] else None
    name = found[1] or (alone[1] if alone is not None else None)
    if name is not None:
        return _BASES.get(name, _A_GUESS)
    if _said_twice(said):
        return _A_GUESS
    base = _BASE.search(said)
    known, guessed = _BASES.get(base[1], _A_GUESS) if base is not None else first if said else _A_GUESS
    if b"/Differences" not in said:
        return known, guessed
    budget.tokens -= len(said) // 4
    listed = _DIFFERENT.match(said, said.find(b"/Differences"))
    if listed is not None and listed[2]:
        listed = _LIST.match(says.get(int(listed[2]), b""))
    if listed is None:
        return _A_GUESS
    budget.tokens -= len(listed[1]) // 4
    changed, unsure, code = dict(known), set(guessed), 0
    for number, each in _NUMBER_OR_NAME.findall(listed[1]):
        if number:
            code = int(number)
            continue
        character = _character(each.decode("latin-1"))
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
    codes, twice, odd = Codes(), set[int](), False

    def name(made: dict[int, str]) -> None:
        twice.update(code for code, text in made.items() if codes.known.get(code, text) != text)
        codes.known.update(made)

    at, steps = 0, min(budget.tables, TABLE_STEPS)
    while (block := _TABLE.search(table, at)) is not None:
        at = table.find(b"end" + block[1], block.end())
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
                listed = zip(range(many), _HEX.findall(row[4]), strict=False)
                name({first + more: _written(each) for more, each in listed})
            elif start := _written(row[3]):
                end = ord(start[-1])
                name({first + more: start[:-1] + chr(min(end + more, 0x10FFFF)) for more in range(many)})
        odd = odd or not _nothing(table[last:at])
    codes.guessed = _EVERY if odd else frozenset(twice)
    return codes


def _nothing(between: bytes) -> bool:
    return not between.strip(b"\0 \t\r\n\f")
