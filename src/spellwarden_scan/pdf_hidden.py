"""2.0.0: the text of a PDF, in two parts: what a person who opens it sees, and what it holds and does not show (white, in the
invisible mode, smaller than a point, or outside the page). An agent that reads the file gets both. What this reader leaves out
stays a stated limit (`document_text_not_read`): an encrypted file, a filter it does not know, a font without a table of its
characters, the text in a picture, and what lies past its bounds; that a text stands below a picture or a filled box is not seen.
Pure: bytes in, text out."""
from __future__ import annotations

import base64
import binascii
import functools
import itertools
import re
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace

from spellwarden_scan import pdf_fonts

CERTAIN, LIKELY, SHOWN = "hidden text", "text that may be hidden", "text"  # what the package calls the parts
FILE_MAX = 32 * 2**20  # bytes of one PDF
DECODED_MAX = 64 * 2**20  # bytes the streams of all PDFs of a package may take when they are unpacked
TOKENS_MAX = 2_000_000  # tokens of the pages of all of them, and one for four characters of a text
TEXT_KEPT = 200_000  # characters of hidden text of all of them
SHOWN_KEPT = 1_000_000  # and of the text they show
OBJECTS_MAX = 50_000
STRING_MAX = 70_000  # bytes of one text in brackets; the format allows 32,767
TABLES_MAX = 4_000_000  # the same of all tables of a package
SHARE = 4  # one PDF takes at most this part of what is left for all of them
HEAD_MAX = 100_000  # bytes of an object in which another one with its resources is looked for
DRAWN_MAX = 2_000  # pieces drawn by one stream
PLACES_MAX = 8  # places of one piece
NEAR_MAX = 24  # objects in which the name of a piece is looked for
PARENTS_MAX = 64  # steps from a page to the one that holds its box
NEST_MAX = 28  # graphics states kept inside each other, as the format allows

OBJECT = re.compile(rb"(?<!\d)(\d{1,9})[\s]{1,4}\d{1,5}[\s]{1,4}obj\b")
_STREAM = re.compile(rb"\bstream\r?\n")
_FILTER = re.compile(rb"/Filter\s{0,4}(?:\[([^\]]{0,200})\]|(/\w{1,20}))")
_NAMED = re.compile(rb"/([^\s()<>\[\]{}/%]{1,60})\s{1,4}(\d{1,9})\s{1,4}\d{1,5}\s{1,4}R")
_HELD_HERE = re.compile(rb"/([^\s()<>\[\]{}/%]{1,60})\s{0,4}<<")
_BOXED = {name: re.compile(rb"/" + name + rb"\s{0,4}(?:(\d{1,9})\s{1,4}\d{1,5}\s{1,4}R|(\[[^\]]{0,200}\]))")
          for name in (b"MediaBox", b"CropBox", b"BBox")}
_MATRIX = re.compile(rb"/Matrix\s{0,4}\[([-+\d.\s]{11,300})\]")
_HELD_BY = re.compile(rb"/(?:Resources|XObject|Parent|Font)\s{0,4}(\d{1,9})\s{1,4}\d{1,5}\s{1,4}R")
_PARENT = re.compile(rb"/Parent\s{0,4}(\d{1,9})\s{1,4}\d{1,5}\s{1,4}R")
_BOX = re.compile(rb"\[\s{0,4}(-?[\d.]{1,40})\s{1,4}(-?[\d.]{1,40})\s{1,4}(-?[\d.]{1,40})\s{1,4}(-?[\d.]{1,40})")
_OBJECTS_IN = re.compile(rb"/Type\s{0,4}/ObjStm\b")
_CONTENTS = re.compile(rb"/Contents\s{0,4}(?:\[([^\]]{0,20000})|(\d{1,9}\s{1,4}\d{1,5}\s{1,4}R))")
_REFERENCE = re.compile(rb"(\d{1,9})\s{1,4}\d{1,5}\s{1,4}R")
_ON_A_PAGE = re.compile(rb"/Subtype\s{0,4}/Form\b")
_FIRST = re.compile(rb"/First\s{1,4}(\d{1,9})")
_TOKEN = re.compile(rb"(?P<space>[\s\0]+|%[^\r\n]*)|(?P<string>\()|(?P<hex><[0-9A-Fa-f\s]*>)|(?P<name>/[^\s()<>\[\]{}/%]*)"
                    rb"|(?P<number>[+-]?(?:\d+\.?\d*|\.\d+))|(?P<word>[A-Za-z'\"][A-Za-z0-9*]*)|(?P<other>.)", re.DOTALL)
_PIECE = re.compile(rb"[^()\\]+|\\(?:[0-7]{1,3}|\r\n|.)|[()]", re.DOTALL)
_ESCAPED = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"", b"f": b"", b"\n": b"", b"\r": b"", b"\r\n": b""}
_LOCKED = re.compile(rb"/Encrypt\s{0,4}(?:\d{1,9}\s{1,4}\d{1,5}\s{1,4}R|<<)")
_BY_NUMBER = re.compile(rb"#(3[0-9]|[46][1-9A-Fa-f]|[57][0-9Aa])")
_NO_LETTER = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_PICTURE_ENDS = re.compile(rb"\sEI\b")
_PICTURE = re.compile(rb"/Subtype\s{0,4}/Image\b")
_ORDINARY = (b"FlateDecode", b"Fl", b"ASCII85Decode", b"A85", b"ASCIIHexDecode", b"AHx")


_Box = tuple[float, float, float, float]
_Matrix = tuple[float, ...]
_Place = tuple[_Matrix, _Box]
_ANY: _Box = (-1e9, -1e9, 1e9, 1e9)
_SAME: _Matrix = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
_NOWHERE: _Box = (1e9, 1e9, -1e9, -1e9)
_LETTER: _Box = (0, 0, 612, 792)  # what readers take for a page that names no size


class _Past(Exception):
    """One of the bounds was reached."""


@dataclass
class Budget:
    """What the PDFs of one package may cost together. What is left out for it stays the stated limit."""
    decoded: int = DECODED_MAX
    tokens: int = TOKENS_MAX
    kept: int = TEXT_KEPT
    shown: int = SHOWN_KEPT
    tables: int = TABLES_MAX
    cut: bool = False  # whether a table was not read to its end
    unknown: bool = False  # whether a page draws a character that no table of its font names

    def share(self) -> Budget:
        """What one PDF may take, so that a large one leaves something for the next."""
        return Budget(self.decoded // SHARE, self.tokens // SHARE, self.kept // SHARE, self.shown // SHARE, self.tables // SHARE)

    def pay(self, had: Budget, left: Budget) -> None:
        self.decoded -= had.decoded - left.decoded
        self.tokens -= had.tokens - left.tokens
        self.kept -= had.kept - left.kept
        self.shown -= had.shown - left.shown
        self.tables -= had.tables - left.tables


@dataclass(frozen=True)
class _State:
    page: tuple[float, ...] = (1, 0, 0, 1, 0, 0)
    white: bool = False
    mode: int = 0
    size: float = 12.0
    font: str = ""


def _times(one: tuple[float, ...], other: tuple[float, ...]) -> tuple[float, ...]:
    a, b, c, d, e, f = one
    g, h, i, j, k, m = other
    return a * g + b * i, a * h + b * j, c * g + d * i, c * h + d * j, e * g + f * i + k, e * h + f * j + m


def _unpacked(head: bytes, raw: bytes, budget: Budget) -> bytes | None:
    """The bytes of a stream, None where one of its filters is not read (a picture, mostly)."""
    found = _FILTER.search(head)
    names = re.findall(rb"/(\w+)", found[1] or found[2] or b"") if found is not None else []
    if any(name not in _ORDINARY for name in names):
        return None
    for name in names:
        try:
            if name in (b"FlateDecode", b"Fl"):
                raw = zlib.decompressobj().decompress(raw, max(budget.decoded, 1))
            elif name in (b"ASCII85Decode", b"A85"):
                raw = base64.a85decode(raw.partition(b"~>")[0].strip().removeprefix(b"<~"))
            else:
                digits = re.sub(rb"[^0-9A-Fa-f]", b"", raw.partition(b">")[0])
                raw = binascii.unhexlify(digits + b"0" * (len(digits) % 2))
        except (zlib.error, ValueError, binascii.Error):
            return None
        budget.decoded -= len(raw)
        if budget.decoded <= 0:
            raise _Past
    return raw


def _string(data: bytes, at: int) -> tuple[bytes, int]:
    """The bytes of the text in brackets whose opening one ends at `at`, and where it ends. One without an end
    takes what is read of it."""
    made, deep = [], 1
    for piece in _PIECE.finditer(data, at, at + STRING_MAX):
        raw = piece[0]
        if raw == b"(":
            deep += 1
        elif raw == b")":
            deep -= 1
            if not deep:
                return b"".join(made), piece.end()
        elif raw[:1] == b"\\":
            raw = raw[1:]
            raw = bytes([int(raw, 8) & 255]) if raw[:1] in b"01234567" else _ESCAPED.get(raw, raw)
        made.append(raw)
    return b"".join(made), min(at + STRING_MAX, len(data))


def _is_white(numbers: list[float]) -> bool:
    if len(numbers) == 4:
        return max(numbers) <= 0.03
    return len(numbers) in (1, 3) and min(numbers) >= 0.97


def _outside(place: _Matrix, box: _Box) -> bool:
    left, low, right, high = box
    return not (left - 20 <= place[4] <= right + 20 and low - 20 <= place[5] <= high + 20)


def _scale(place: _Matrix) -> float:
    return abs(place[0] * place[3] - place[1] * place[2]) ** 0.5


class _Page:
    """The hidden text of one stream that draws text."""

    def __init__(self, data: bytes, fonts: Callable[[str], list[pdf_fonts.Codes]], places: list[_Place], budget: Budget,
                 clip: _Box | None = None) -> None:
        self.data, self.fonts, self.places, self.budget = data, fonts, places, budget
        self.clip = clip or _ANY  # what a piece that stands on a page of another shows of itself
        self.drawn: list[tuple[bytes, _Matrix]] = []  # the pieces that are drawn here, each with its place
        self.state = _State()
        self.above: list[_State] = []
        self.line = self.at = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
        self.lead = 0.0
        self.made: list[tuple[str, bool | None]] = []  # each with whether nothing below it can make it seen; None: it is shown
        self.painted = clip is not None
        self.box_drawn = False

    def hidden(self) -> tuple[bool, bool]:
        """Whether text drawn now is hidden, and whether that is certain: white on a filled box or a picture can be seen, and the
        invisible mode over a picture is the text of a scanned page."""
        state, place = self.state, _times(self.at, self.state.page)
        shown = [(_times(place, outer), box) for outer, box in self.places]
        gone = [_outside(there, box) or abs(state.size) * _scale(there) < 1.01 for there, box in shown]
        away = all(gone) or _outside(place, self.clip)
        return state.white or state.mode in (3, 7) or away or any(gone), away or not self.painted

    def show(self, raw: bytes) -> None:
        hidden, certain = self.hidden()
        if not raw or not hidden and self.budget.shown <= 0:
            return
        fonts = self.fonts(self.state.font)
        self.budget.tokens -= len(raw) * len(fonts) // 4 + len(self.places) // 2
        texts = [codes.text(raw) for codes in fonts]
        text = max(texts, key=lambda each: sum(map(str.isalnum, each)))
        self.budget.unknown |= len(set(texts)) > 1 or not all(codes.names_all(raw) for codes in fonts)
        text = text.encode("utf-8", "ignore").decode("utf-8").replace("\ufeff", "")  # a table can name half a character
        if hidden:
            self.budget.kept -= len(text)
            if self.budget.kept <= 0:
                raise _Past
        else:
            self.budget.shown -= len(text)
            self.budget.cut |= self.budget.shown <= 0
        self.made.append((text, certain if hidden else None))

    def move(self, x: float, y: float) -> None:
        self.line = self.at = _times((1, 0, 0, 1, x, y), self.line)
        self.made.append(("\n" if y else " ", False))

    def read(self) -> None:
        at, given, numbers = 0, [], []
        inside = False
        while at < len(self.data):
            self.budget.tokens -= 1
            if self.budget.tokens <= 0:
                raise _Past
            token = _TOKEN.match(self.data, at)
            at, kind = token.end(), token.lastgroup
            if kind == "space":
                continue
            if kind == "string":
                begin = at
                raw, at = _string(self.data, at)
                self.budget.tokens -= (at - begin) // 4
                given.append(raw)
            elif kind == "hex":
                digits = re.sub(rb"\s", b"", token[0][1:-1])
                given.append(bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii")))
            elif kind == "name":
                given.append(_plain(token[0][1:181])[:60].decode("latin-1"))
            elif kind == "number":
                number = float(token[0][:20])
                given.append(number)
                if not inside:
                    numbers.append(number)
            elif kind == "other":
                inside = token[0] == b"[" or inside and token[0] != b"]"
            else:
                if token[0] == b"ID":  # the bytes of a picture that stands in the page
                    self.painted = True
                    end = _PICTURE_ENDS.search(self.data, at)
                    at = end.end() if end is not None else len(self.data)
                else:
                    self.carry_out(token[0].decode("latin-1"), given[-400_000:], numbers[-6:])
                given, numbers = [], []

    def carry_out(self, word: str, given: list, numbers: list[float]) -> None:
        if word == "q":
            if len(self.above) < NEST_MAX * 4:
                self.above.append(self.state)
        elif word == "Q":
            if self.above:
                self.state = self.above.pop()
        elif word == "cm" and len(numbers) == 6:
            self.state = replace(self.state, page=_times(tuple(numbers), self.state.page))
        elif word in ("g", "rg", "k", "sc", "scn"):
            self.state = replace(self.state, white=_is_white(numbers))
        elif word == "cs":
            self.state = replace(self.state, white=False)
        elif word == "Tr" and numbers:
            self.state = replace(self.state, mode=int(numbers[-1]))
        elif word == "Tf" and numbers:
            self.state = replace(self.state, size=numbers[-1], font=next((each for each in given if isinstance(each, str)), ""))
        elif word in ("Do", "sh"):
            self.painted = True
            if word == "Do" and given and isinstance(given[-1], str) and len(self.drawn) < DRAWN_MAX:
                self.drawn.append((given[-1].encode("latin-1"), self.state.page))
        elif word == "re" and len(numbers) >= 4:
            self.box_drawn = self.box_drawn or min(abs(numbers[-1]), abs(numbers[-2])) >= 8
        elif word in ("l", "c", "v", "y"):
            self.box_drawn = True
        elif word in ("f", "F", "f*", "B", "B*", "b", "b*"):
            self.painted, self.box_drawn = self.painted or self.box_drawn and not self.state.white, False
        elif word in ("S", "s", "n"):
            self.box_drawn = False
        elif word == "BT":
            self.line = self.at = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
            self.made.append(("\n", False))
        elif word == "Tm" and len(numbers) == 6:
            self.made.append(("\n" if numbers[5] != self.line[5] else " ", False))
            self.line = self.at = tuple(numbers)
        elif word == "TL" and numbers:
            self.lead = numbers[-1]
        elif word in ("Td", "TD") and len(numbers) >= 2:
            self.lead = -numbers[-1] if word == "TD" else self.lead
            self.move(numbers[-2], numbers[-1])
        elif word == "T*":
            self.move(0, -self.lead or -1)
        elif word in ("Tj", "TJ", "'", '"'):
            if word in ("'", '"'):
                self.move(0, -self.lead or -1)
            for each in given:
                if isinstance(each, bytes):
                    self.show(each)
                elif isinstance(each, float) and word == "TJ" and each < -180 and self.made:
                    self.made.append((" ", False))


def _plain(said: bytes) -> bytes:
    """`said` with the letters and digits of its names that are written by their number, `/Fm#30`, as they are read."""
    return _BY_NUMBER.sub(lambda found: bytes([int(found[1], 16)]), said) if b"#" in said else said


def _pieces(data: bytes, budget: Budget, tick: Callable[[int], None] | None) -> Iterator[tuple[int, bytes, bytes | None]]:
    """Each object: its number, what it says, and the bytes of its stream."""
    starts = []
    for found in OBJECT.finditer(data):
        if len(starts) >= OBJECTS_MAX:
            raise _Past
        starts.append((found.end(), int(found[1]), found.start()))
    for index, (begin, number, _start) in enumerate(starts):
        end = starts[index + 1][2] if index + 1 < len(starts) else len(data)
        stream = _STREAM.search(data, begin, end)
        if stream is None:
            yield number, _plain(data[begin:min(end, begin + 200_000)]), None
            continue
        head, last = _plain(data[begin:min(stream.start(), begin + 200_000)]), data.rfind(b"endstream", stream.end(), end)
        if tick is not None:
            tick(end - begin)
        raw = _unpacked(head, data[stream.end():last if last >= 0 else end], budget)
        if raw is None:
            yield number, head, None  # `_drawn` says so where a page needs it
            continue
        if _OBJECTS_IN.search(head) is None:
            yield number, head, raw
            continue
        first = _FIRST.search(head)
        numbers = [int(each) for each in re.findall(rb"\d{1,9}", raw[:int(first[1])])] if first is not None else []
        places = list(zip(numbers[::2], numbers[1::2], strict=False))
        for at, (inner, place) in enumerate(places[:OBJECTS_MAX]):
            base, following = int(first[1]) + place, int(first[1]) + places[at + 1][1] if at + 1 < len(places) else len(raw)
            said = raw[base:max(base, min(following, base + 200_000))]
            budget.decoded -= len(said)  # two may name the same place
            if budget.decoded <= 0:
                raise _Past
            yield inner, _plain(said), None


_DRAWS = re.compile(rb"\b(?:BT|Do)\b")


@dataclass(frozen=True)
class Hidden:
    """The text a PDF does not show, a line for each line of it: `certain` where nothing on the page can make it seen, `likely`
    elsewhere. `cut` says that a bound ended the reading, `unknown` that its pages draw characters nothing in it names."""
    certain: str = ""
    likely: str = ""
    shown: str = ""
    cut: bool = False
    unknown: bool = False
    pictures: bool = False


def _pages(streams: dict[int, tuple[bytes, bytes]], says: dict[int, bytes], budget: Budget) -> Iterator[tuple[int, bytes, _Box]]:
    """Each page with what it draws and the paper it is drawn on: the parts of one page's contents together."""
    asked = set[int]()
    pages, boxes, papers = list[tuple[int, list[int]]](), dict[int, _Box](), dict[tuple[bytes, int], _Box | None]()
    for page, head in says.items():
        found = _CONTENTS.search(head)
        numbers = [int(each) for each in _REFERENCE.findall(found[1] or found[2] or b"")] if found is not None else []
        if len(numbers) == 1 and numbers[0] not in streams and numbers[0] not in asked:  # a list that is an object of its own
            asked.add(numbers[0])
            numbers = [int(each) for each in _REFERENCE.findall(says.get(numbers[0], b""))] or numbers
        parts = [number for number in dict.fromkeys(numbers) if number in streams]
        budget.cut |= len(parts) < len(dict.fromkeys(numbers))  # a filter that is not read, or an object that is not there
        if parts:
            paper = _paper(page, says, papers)
            pages.append((page, [number for number in parts if number not in boxes]))
            for number in parts:  # on the paper of every page that draws it: what one of them leaves out is hidden there
                boxes[number] = paper if number not in boxes else _within(boxes[number], paper)
    for page, parts in pages:
        if parts:
            paper = functools.reduce(_within, (boxes[number] for number in parts))
            yield page, b"\n".join(streams[number][1] for number in parts), paper


def _drawn(streams: dict[int, tuple[bytes, bytes]], says: dict[int, bytes], budget: Budget) -> Iterator[_Page]:
    """Each stream that draws text, ready to be read: the pages, then the pieces that stand on them, each at the places where it
    is drawn. No other stream draws text (a picture, a font, a table)."""
    pieces = {number: head for number, (head, _raw) in streams.items() if _ON_A_PAGE.search(head) is not None}
    budget.cut |= any(number not in pieces and _ON_A_PAGE.search(head) is not None for number, head in says.items())
    places: dict[int, list[_Place]] = {}  # of the pieces that are still to be read
    done, rest, held_by = set[int](), iter(pieces), dict[int, dict[bytes, list[int]]]()
    unread = set[tuple[int, bytes]]()  # the names whose object is written in place, or is neither a piece nor a font
    links, answers = dict[int, list[int]](), dict[tuple[int, bytes, bool], list[int]]()
    tables, letters = dict[int, pdf_fonts.Codes](), dict[int, pdf_fonts.Codes]()  # by the stream of a table, by the font
    anywhere: dict[bytes, list[int]] = {}  # the fonts by any name that the file gives them

    def look(number: int) -> None:
        head = says.get(number, b"")
        budget.tokens -= len(head) // 16 + 1
        named = held_by[number] = {}
        for each in _HELD_HERE.findall(head):
            unread.add((number, each))
        for each, inner in _NAMED.findall(head):
            if int(inner) in pieces or pdf_fonts.is_font(says.get(int(inner), b"")):
                named.setdefault(each, []).append(int(inner))
            else:
                unread.add((number, each))
        links[number] = list(dict.fromkeys(int(each) for each in _HELD_BY.findall(head[:HEAD_MAX])))

    def called(owner: int, name: bytes, fonts: bool = False) -> list[int]:
        """The pieces, or the fonts, that `name` may stand for in the page or piece `owner`: all that its resources and those
        above it give the name."""
        budget.tokens -= 1
        if budget.tokens <= 0:
            raise _Past
        if (owner, name, fonts) not in answers:
            near, found = [owner], list[int]()
            for number in near:  # grows while it is read
                if number not in held_by:
                    look(number)
                found += [each for each in held_by[number].get(name, ()) if (each in pieces) is not fonts]
                budget.unknown |= fonts and (number, name) in unread  # it may be another font that is meant
                more = [each for each in links[number] if each not in near]
                near += more[:NEAR_MAX - len(near)]
                budget.cut |= len(near) >= NEAR_MAX and bool(more)
            found = list(dict.fromkeys(found))
            budget.cut |= not found and not fonts or len(found) > PLACES_MAX
            answers[owner, name, fonts] = found[:PLACES_MAX]
        return answers[owner, name, fonts]

    def written_in(owner: int) -> Callable[[str], list[pdf_fonts.Codes]]:
        """The fonts of the page or piece `owner` by their names. Where its resources do not name one, what the rest of the file
        calls so is tried, and what comes of it is a guess."""
        known: dict[str, list[pdf_fonts.Codes]] = {}

        def fonts(name: str) -> list[pdf_fonts.Codes]:
            if name not in known:
                raw = name.encode("latin-1")
                numbers = called(owner, raw, fonts=True)
                known[name] = [] if numbers else [pdf_fonts.GUESS]
                for number in numbers or named_anywhere(raw):
                    if number not in letters:
                        letters[number] = pdf_fonts.of(says[number], says, streams, tables, budget)
                    known[name].append(letters[number])
            return known[name]

        return fonts

    def named_anywhere(name: bytes) -> list[int]:
        if not anywhere:
            anywhere[b""] = []
            for head in says.values():
                budget.tokens -= len(head) // 64 + 1
                if budget.tokens <= 0:
                    raise _Past
                for each, number in _NAMED.findall(head):
                    held = anywhere.setdefault(each, [])
                    if len(held) < PLACES_MAX and int(number) not in held and pdf_fonts.is_font(says.get(int(number), b"")):
                        held.append(int(number))
        return anywhere.get(name, [])

    def read(owner: int, page: _Page) -> Iterator[_Page]:
        yield page
        for name, inner in page.drawn:
            meant = called(owner, name) if pieces else []
            for number in meant:
                own = _matrix(pieces[number])
                # of several it may be another one that is drawn
                for outer, box in [*page.places, *([(_SAME, _NOWHERE)] if len(meant) > 1 else [])]:
                    place = (_times(_times(own, inner), outer), box)
                    held = places.setdefault(number, []) if number not in done else []
                    if number in done or len(held) > PLACES_MAX:
                        budget.cut = True
                    elif place not in held:  # one more than are kept: then it may be hidden there
                        held.append(place if len(held) < PLACES_MAX else (_SAME, _NOWHERE))

    for owner, raw, paper in _pages(streams, says, budget):
        yield from read(owner, _Page(raw, written_in(owner), [(_SAME, paper)], budget))
    while (number := next(iter(places), None) or next((each for each in rest if each not in done), None)) is not None:
        done.add(number)
        box = _box_of(b"BBox", number, says)
        where = places.pop(number, [(_SAME, _ANY), (_SAME, _NOWHERE)])  # one that nothing draws may be hidden
        yield from read(number, _Page(streams[number][1], written_in(number), where, budget, box or _ANY))


def _matrix(head: bytes) -> _Matrix:
    found = _MATRIX.search(head)
    numbers = tuple(map(_float, found[1].split())) if found is not None else ()
    return numbers if len(numbers) == 6 else _SAME


def hidden_text(data: bytes, tick: Callable[[int], None] | None = None, budget: Budget | None = None) -> Hidden:
    """The hidden text of the PDF `data`; empty where there is none or where it is not read."""
    whole, made = budget or Budget(), []
    budget, had = whole.share(), whole.share()
    if len(data) > FILE_MAX or min(budget.decoded, budget.tokens, budget.kept) <= 0:
        return Hidden(cut=True)
    says: dict[int, bytes] = {}
    try:
        streams: dict[int, tuple[bytes, bytes]] = {}
        for number, head, raw in _pieces(data, budget, tick):
            says[number] = head
            if raw is not None:
                streams[number] = (head, raw)
        budget.cut |= _LOCKED.search(data) is not None  # its texts are no texts without the key
        for page in _drawn(streams, says, budget):
            if _DRAWS.search(page.data) is not None:
                made.append(page.made)
                if tick is not None:
                    tick(len(page.data))
                page.read()
    except (_Past, OverflowError):
        budget.cut = True
    whole.pay(had, budget)
    return Hidden(_lines(made, True), _lines(made, False), _lines(made, None), budget.cut, budget.unknown,
                  any(_PICTURE.search(head) for head in says.values()))


def _lines(made: list[list[tuple[str, bool | None]]], certain: bool | None) -> str:
    texts = ("".join(text for text, sure in page if text in ("\n", " ") or sure is certain) for page in made)
    lines = (re.sub(r"[^\S\n]+", " ", _NO_LETTER.sub("", line)).strip() for text in texts for line in text.split("\n"))
    return "\n".join(line for line in lines if line)


def _within(one: _Box, other: _Box) -> _Box:
    return max(one[0], other[0]), max(one[1], other[1]), min(one[2], other[2]), min(one[3], other[3])


def _paper(page: int, says: dict[int, bytes], papers: dict[tuple[bytes, int], _Box | None]) -> _Box:
    """What the page `page` shows: its sheet, letter paper without one, and of it the part that is left when it is cut."""
    sheet, cut = (_inherited(page, says, name, papers) for name in (b"MediaBox", b"CropBox"))
    paper = sheet or _LETTER
    left, low, right, high = shown = _within(paper, cut or _ANY)
    # a cut that leaves nothing is not made; one put together from several boxes that differ is another matter
    return paper if (left >= right or low >= high) and cut is not None and cut[0] < cut[2] and cut[1] < cut[3] else shown


def _inherited(page: int, says: dict[int, bytes], name: bytes, papers: dict[tuple[bytes, int], _Box | None]) -> _Box | None:
    """The box `name` of a page, or that of the nearest of the pages it belongs to."""
    way, number = list[int](), page
    while number in says and (name, number) not in papers and len(way) < PARENTS_MAX:
        way.append(number)
        papers[name, number] = None  # a ring of parents ends here
        if (box := _box_of(name, number, says)) is not None:
            papers[name, number] = box
            break
        parent = _PARENT.search(says[number])
        if parent is None:
            break
        number = int(parent[1])
    held = papers.get((name, number))
    papers.update({(name, each): held for each in way})
    return held


def _box_of(name: bytes, number: int, says: dict[int, bytes]) -> _Box | None:
    """The box `name` that an object gives. Where it gives several that differ, nobody can say what is shown: nothing is."""
    named = itertools.islice(_BOXED[name].finditer(says[number]), 8)
    boxes = [box for found in named if (box := _box(found[2] or says.get(int(found[1]), b"")[:400])) is not None]
    return None if not boxes else boxes[0] if len(set(boxes)) == 1 else functools.reduce(_within, [*boxes, _NOWHERE])


def _box(raw: bytes) -> _Box | None:
    found = _BOX.search(raw)
    if found is None:
        return None
    x, y, right, high = map(_float, found.groups())
    return (min(x, right), min(y, high), max(x, right), max(y, high)) if x != right and y != high else None


def _float(raw: bytes) -> float:
    try:
        return float(raw)
    except ValueError:
        return 0.0
