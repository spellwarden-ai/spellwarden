"""The texts of a tool's input schema and their places. Pure (tests/test_pure.py).

Since 1.46.0. A client hands a model the whole input schema of a tool, so every text in it can carry an instruction: every
string value, whatever key holds it, and every member name. `schema_texts` gives them in an order that does not depend on the
server, each with its path; `schema_location` writes a path into the location of a finding, `shown_place` into its evidence.

A server chose the schema. 16 KiB can nest 8,000 levels, so nothing here calls itself, and a `SchemaText` builds its path only
when asked: a path for every text would cost the depth once for each of them. A member name can hold a credential or a control
character, so a place is masked and cleaned before anybody sees it. The location is part of a finding's fingerprint: a change to
how it is written, to `evidence.mask_member` or to `normalise.SHOWS_NOTHING` moves the fingerprints that baselines hold."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.evidence import mask_member
from spellwarden_scan.normalise import SHOWS_NOTHING

LOCATION_MAX = 1000  # characters of a location
HASH_DIGITS = 12

Path = tuple[str | int, ...]  # a member's name as text, the number of an array's item as a number

_CUT = "..."
_BETWEEN = " > "  # between two names of a shown place
_REPLACED = "\ufffd"
_NOT_SHOWN = re.compile(f"{SHOWS_NOTHING.pattern}|[\\x00-\\x1f\\x7f-\\x9f\\u2028\\u2029\\ud800-\\udfff]")
_HASHED = re.compile(re.escape(_CUT) + f"[0-9a-f]{{{HASH_DIGITS}}}")


class _Place:
    """One step of a path and the place that holds it. It compares and prints as an object, not by its content: a chain of these
    is as long as the schema is deep, and a generated comparison would call itself for each link."""
    __slots__ = ("parent", "step")

    def __init__(self, parent: _Place | None, step: str | int) -> None:
        self.parent = parent
        self.step = step


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class SchemaText:
    """A text of a schema as the server wrote it. `name` is True for a member's name; its path is then the member's own. Two are
    equal when text, kind and path are, compared as one flat tuple."""
    text: str
    name: bool
    _place: _Place | None

    def path(self) -> Path:
        steps: list[str | int] = []
        place = self._place
        while place is not None:
            steps.append(place.step)
            place = place.parent
        return tuple(reversed(steps))

    def is_choice(self) -> bool:
        """Whether the text is a value of an `enum`, or a `const`, which is an `enum` of one value. It builds no path."""
        place = self._place
        if self.name or place is None:
            return False
        return place.step == "const" or self._item_of("enum")

    def can_repeat(self) -> bool:
        """Whether the text stands where a schema names one of its members or choices again: in `required`, as a `default` or in
        `examples`. It builds no path."""
        place = self._place
        if self.name or place is None:
            return False
        return place.step == "default" or self._item_of("required") or self._item_of("examples")

    def _item_of(self, key: str) -> bool:
        place = self._place
        return place is not None and isinstance(place.step, int) and place.parent is not None and place.parent.step == key

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SchemaText):
            return NotImplemented
        return (self.text, self.name) == (other.text, other.name) and self.path() == other.path()

    def __hash__(self) -> int:
        return hash((self.text, self.name, self.path()))

    def __repr__(self) -> str:
        return f"SchemaText(text={self.text!r}, name={self.name!r}, path={self.path()!r})"


def _member_order(member: tuple[object, object]) -> tuple[str, str]:
    """By the code points of the name. JSON has text names only; the type keeps `1` and `"1"` of a caller's dictionary apart."""
    return str(member[0]), type(member[0]).__name__


def _says_something(text: str) -> bool:
    return bool(text) and not text.isspace()


def schema_texts(schema: object) -> Iterator[SchemaText]:
    """Every string value and every member name in `schema`, depth first: the members of an object by the code points of their
    names, each name before what its value holds, the items of an array by their number. An empty text and one of white space
    are left out, and so is a value equal to its own name: it says nothing new, at the same place. A value that is no object is
    read the same way, and one that holds no text gives nothing."""
    pending: list[tuple[object, _Place | None]] = [(schema, None)]
    while pending:
        value, place = pending.pop()
        if place is not None and isinstance(place.step, str) and _says_something(place.step):
            yield SchemaText(place.step, True, place)
        if isinstance(value, str):
            if _says_something(value) and (place is None or value != place.step):
                yield SchemaText(value, False, place)
        elif isinstance(value, dict):
            members = sorted(value.items(), key=_member_order, reverse=True)  # the last one pushed is the first one read
            pending.extend((held, _Place(place, str(name))) for name, held in members)
        elif isinstance(value, (list, tuple)):
            pending.extend((value[index], _Place(place, index)) for index in range(len(value) - 1, -1, -1))


def _escaped(name: str) -> str:
    return name.replace("~", "~0").replace("/", "~1")


def pointer(path: Path) -> str:
    """`path` as a JSON pointer (RFC 6901), the names as the server wrote them: for a hash, never for a report."""
    return "".join(f"/{_escaped(str(step))}" for step in path)


def cleaned(text: str) -> str:
    """`text` with U+FFFD for every character that shows nothing, every control character, every line or paragraph separator and
    every surrogate, so that it can neither hide a character, start a line nor turn the text around it. Every Python gives
    the same."""
    return _NOT_SHOWN.sub(_REPLACED, text)


def shown_name(name: str) -> str:
    """The name of a tool or a member as a report may show it: masked (`evidence.mask_member`), then cleaned. A character that
    shows nothing can break a credential up, and then a mask finds only a part of it. So the name is masked without such
    characters too, and the form that shows less is given."""
    shown = cleaned(mask_member(name))
    whole = cleaned(name).replace(_REPLACED, "")
    if whole == name:
        return shown
    joined = mask_member(whole)
    return joined if _letters_shown(joined) < _letters_shown(shown) else shown


def _letters_shown(text: str) -> int:
    return len(text) - text.count(_REPLACED) - text.count("*")


def _shown_step(step: str | int) -> str:
    """Each name of a place is masked by itself: the mask for a run of letters and digits would take a whole pointer for one
    credential."""
    return str(step) if isinstance(step, int) else shown_name(step)


def _tool_part(name: str) -> str:
    """`tool_schema:<name>#`. A `#` in the name is written `%23` and a `%` `%25`, so the first `#` of a location ends the name."""
    return f"tool_schema:{name.replace('%', '%25').replace('#', '%23')}#"


def schema_location(tool: str, path: Path) -> str:
    """`tool_schema:<tool>#<pointer>`, the location of a finding, a form no other place has: the tool's name and the names of the
    path masked and cleaned, then escaped. One over `LOCATION_MAX` is cut to it. One that was cut, or that shows a name otherwise
    than the server wrote it, ends with `...` and a hash of the location as written, and so does one that ends that way as
    written. So two places differ, unless what both show and the digits of both hashes are the same."""
    shown_tool = shown_name(tool)
    parts, as_written = [_tool_part(shown_tool)], shown_tool == tool
    length = len(parts[0])
    for step in path:
        if length > LOCATION_MAX:  # it will be cut before this name: masking it would change nothing
            break
        shown = _shown_step(step)
        as_written = as_written and shown == str(step)
        parts.append(f"/{_escaped(shown)}")
        length += len(parts[-1])
    location = "".join(parts)
    if length <= LOCATION_MAX and as_written and _HASHED.fullmatch(location, max(0, length - len(_CUT) - HASH_DIGITS)) is None:
        return location
    digits = hashlib.sha256((_tool_part(tool) + pointer(path)).encode("utf-8", "surrogatepass")).hexdigest()[:HASH_DIGITS]
    return location[:LOCATION_MAX - len(_CUT) - HASH_DIGITS] + _CUT + digits


def shown_place(path: Path, limit: int) -> str:
    """The place as evidence shows it: `properties > mode > enum > 0`, the names masked and cleaned. One longer than `limit` is
    `...` and its end, which says more about a place than its start."""
    names: list[str] = []
    length = -len(_BETWEEN)
    for step in reversed(path):
        names.append(_shown_step(step))
        length += len(_BETWEEN) + len(names[-1])
        if length > limit:  # the names before this one are cut off
            break
    place = _BETWEEN.join(reversed(names))
    return place if len(place) <= limit else _CUT + place[len(place) - (limit - len(_CUT)):]


__all__ = ["HASH_DIGITS", "LOCATION_MAX", "Path", "SchemaText", "cleaned", "pointer", "schema_location", "schema_texts",
           "shown_name", "shown_place"]
