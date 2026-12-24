"""The normal forms of `unicodedata.normalize`, in time that follows the length of the text on every supported Python."""
from __future__ import annotations

from itertools import groupby
import unicodedata

_DECOMPOSED = {"NFC": "NFD", "NFD": "NFD", "NFKC": "NFKD", "NFKD": "NFKD"}


def normal_form(form: str, text: str) -> str:
    """`unicodedata.normalize(form, text)`, character for character, for each of its four forms. Each run of combining marks
    is put in the order the form gives it first: every mark decomposed, then sorted by class, those of one class as they stood."""
    if unicodedata.is_normalized(form, text):
        return text
    decomposed = _DECOMPOSED[form]
    forms = {char: unicodedata.normalize(decomposed, char) for char in set(text)}
    # By the form, not by the character: U+0F73 has no class of its own and stands for two marks.
    marks = {char: shape for char, shape in forms.items() if all(map(unicodedata.combining, shape))}
    if marks:
        text = "".join(
            "".join(sorted("".join(map(marks.__getitem__, run)), key=unicodedata.combining)) if of_marks else "".join(run)
            for of_marks, run in groupby(text, marks.__contains__))
    return unicodedata.normalize(form, text)
