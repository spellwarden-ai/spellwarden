"""Lines and numbers of any length are read in a time that grows with them, and as the readers of Python read short ones."""
import html
import random
import re
import shlex
import time

import pytest

from spellwarden_cli import closed_folders
from spellwarden_scan import containers, manifests, normalise, split_words
from spellwarden_scan.rules import slot_commands

OLD_COMMENT = re.compile(r"(^|\s+)#.*$")


def _words(reader, text):
    try:
        return reader(text)
    except ValueError:
        return ValueError


@pytest.mark.parametrize("text", ["", " ", "a b", "'a b' c", "a''b", "''", '"" x', '"a\\"b"', '"a\\b"', "a\\ b", "a\\", "'a", '"a\\"', "'a\\'b", 'a"b c"d\'e\'', "a\u00a0b", "a\x0bb", "a\nb",
                                  "\\\n", '"\\\n"', "#a b", "a;b|c"])
def test_words_are_those_of_shlex(text):
    assert _words(split_words.split, text) == _words(shlex.split, text)


def test_words_of_random_lines_are_those_of_shlex():
    dice = random.Random(20270101)
    for _ in range(20_000):
        text = "".join(dice.choice(["a", "b", " ", "\t", "\n", "'", '"', "\\", "#", "$", "\u00e9", "\x0c"]) for _ in range(dice.randint(0, 14)))
        assert _words(split_words.split, text) == _words(shlex.split, text), repr(text)


def test_a_comment_is_cut_where_pip_cuts_it():
    dice = random.Random(20270102)
    for _ in range(20_000):
        text = "".join(dice.choice(["a", " ", "\t", "#", "\x1f", "\u00a0", "b#"]) for _ in range(dice.randint(0, 10)))
        assert manifests._COMMENT.sub("", text).strip() == OLD_COMMENT.sub("", text).strip(), repr(text)
        assert text.lstrip().startswith("#") == (OLD_COMMENT.match(text) is not None), repr(text)


def test_short_references_are_those_of_html():
    dice = random.Random(20270103)
    for _ in range(20_000):
        text = "".join(dice.choice(["&#", "&#x", "0", "00", "6", "5", "9", "1114111", ";", "&amp;", "&", "a", "x"]) for _ in range(dice.randint(0, 12)))
        assert normalise.unescaped(text) == html.unescape(text), repr(text)


LONG = [("&#" + "0" * 5000 + "65;", "A"), ("&#" + "1" * 5000 + ";", "\ufffd"), ("&#" + "0" * 5000 + ";", "\ufffd"), ("&#x" + "0" * 5000 + "41;", "A")]


@pytest.mark.parametrize("written, read", LONG, ids=["zeros in front", "a long number", "zeros alone", "hexadecimal"])
def test_a_number_of_any_length_is_read(written, read):
    assert normalise.unescaped(f"a{written}b") == f"a{read}b"
    assert closed_folders.plain(f"a{written}b") == f"a{read}b".lower()
    page = f"<plist><dict><key>ProgramArguments</key><array><string>{written}</string></array></dict></plist>"
    assert list(slot_commands._of_plist(page)) == list(slot_commands._of_plist(page.replace(written, read)))


def test_a_document_reads_a_reference_with_any_number_of_zeros():
    written = "&#" + "0" * 5000 + "65;"
    assert containers._unescape(written) == "A" and not containers._undecoded(written)
    assert containers._undecoded("&#" + "0" * 5000 + "0;")


def _read(text):
    return manifests.read_manifest("requirements.txt", text.encode(), as_format="requirements")


@pytest.mark.parametrize("line", [
    pytest.param(lambda size: "-r " + "../" * (size // 3), id="a long word"), pytest.param(lambda size: '-r "' + "a" * size + '"', id="a long word in quotes"),
    pytest.param(lambda size: "six" + " " * size + "x", id="white space"), pytest.param(lambda size: "six" + "\t" * size + "x#", id="white space and a mark"),
    pytest.param(lambda size: "-r " + "''" * (size // 2), id="empty quotes"), pytest.param(lambda size: "-r " + "\\a" * (size // 2), id="backslashes")])
def test_a_long_line_is_read_at_once(line):
    text = line(1_000_000)
    start = time.perf_counter()
    _read(text)
    assert time.perf_counter() - start < 3.0
