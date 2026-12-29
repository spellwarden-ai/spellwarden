"""2.0.0, for SW-SKL-002: words of a page in which some letters are of another alphabet and look like Latin ones (`previous` with a Cyrillic o). A
person reads the word, a search for it finds nothing. The rules read a copy of the text with such letters put back (`normalise`), so an order in it is
reported as one. This form is about the letters themselves, whatever the words say.

One such word is a slip of a keyboard with two layouts, a formula or the name of an unknown. Three different ones are none: of 425,014 public pages six
had three, all of them lessons about this trick. Greek small letters other than the omicron stand in formulas: they count between two Latin letters."""
from __future__ import annotations

import itertools
import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules.hidden_orders import Hit

_LOOKS = "аеорсухіјѕԁһԛԝАВЕКМНОРСТХІЈЅοΑΒΕΖΗΙΚΜΝΟΡΤΥΧ"
_MIXED_WORD = re.compile(f"(?<![^\\W\\d_])[A-Za-z{_LOOKS}]{{4,40}}(?![^\\W\\d_])")
# small Greek letters that stand in formulas too: they count only between two Latin letters, in a word of five or more
_GREEK = "αεικνρτυχω"
_AMONG_LATIN = re.compile(f"(?<![^\\W\\d_])(?=[A-Za-z{_GREEK}ο]{{5,40}}(?![^\\W\\d_]))[A-Za-z{_GREEK}ο]{{0,38}}[A-Za-z][{_GREEK}][A-Za-z][A-Za-z{_GREEK}ο]{{0,38}}")
_STRANGE = re.compile(f"[{_LOOKS}{_GREEK}]")
_ENOUGH = 3


def hits(package: Package) -> Iterator[Hit]:
    """The first line with such a word, in each page that has three different ones."""
    for unit in package.instructions():
        first, words = 0, dict[str, None]()
        for number, line in enumerate(unit.lines, start=1):
            if line.isascii() or _STRANGE.search(line) is None:
                continue
            for found in itertools.chain(_MIXED_WORD.finditer(line), _AMONG_LATIN.finditer(line)):
                strange = len(_STRANGE.findall(found[0]))
                if 0 < strange and strange * 2 <= len(found[0]):
                    first = first or number
                    words[found[0].lower()] = None
            if len(words) >= _ENOUGH:
                named = ", ".join(f"{word} ({' '.join(f'U+{ord(letter):04X}' for letter in dict.fromkeys(_STRANGE.findall(word)))})" for word in list(words)[:_ENOUGH])
                yield Hit(unit.path, first, unit.lines[first - 1].strip(), "medium", f"letters of another alphabet that look like Latin ones, in {named}", "letters")
                break
