"""2.0.0: the request for a skill holds its pages and data too, a PDF as its text, and names every file that it does not hold."""
import io
import os
import zipfile

import pytest

from spellwarden_scan import analyzer, pdf_hidden
from container_builders import docx
from test_2_0_0_pdf import HIDDEN, ORDER, PICTURE, SEEN, pdf

MAIN = b"---\nname: report\ndescription: Writes reports.\n---\nRead `docs/guide.md`, then run scripts/make.py on data.csv.\n"
FILES = {"SKILL.md": MAIN, "docs/guide.md": b"The guide.\n", "docs/more.md": b"More.\n", "scripts/make.py": b"print(1)\n", "data.csv": b"a,b\n", "style.xsd": b"<x/>\n",
         "logo.png": b"\x89PNG\x00\xff", "LICENSE": b"MIT\n"}


def ask(files, **given):
    return analyzer.build_request(files, nonce="n0nce", boundary="b0und", **given)


def names(request):
    return [path for path, _ in request.files]


def test_every_text_file_is_sent_and_the_others_are_named():
    request = ask(FILES)
    assert names(request) == ["SKILL.md", "data.csv", "docs/guide.md", "scripts/make.py", "LICENSE", "docs/more.md", "style.xsd"]
    assert request.not_sent == (("logo.png", "not text"),) and request.in_part == ()
    block = request.user[:request.user.rindex("<<<END-SKILL-FILES-b0und>>>")]
    assert block.endswith("=== FILES NOT IN THIS MESSAGE ===\n'logo.png': not text\n")
    assert "FILES NOT IN THIS MESSAGE" not in ask({"SKILL.md": MAIN}).user
    assert analyzer.retry_request(request, nonce="0ther").user == request.user.replace("The nonce is n0nce.", "The nonce is 0ther.")


@pytest.mark.parametrize("name", ["docs/guide.pdf", "docs/guide"])
def test_a_pdf_is_sent_as_its_text(name):
    request = ask({"SKILL.md": MAIN, name: pdf(HIDDEN["white"])}, in_part=True)
    assert (request.in_part == ()) is name.endswith(".pdf")  # under a name that says nothing it may be read as a text
    text = dict(request.files)[name]
    assert text.startswith("[what its pages show]\nQuarterly report.") and f"\n[what its pages do not show: hidden text]\n{ORDER}" in text


def test_a_document_that_cannot_be_read_leaves_the_skill_read_in_part():
    held = {"SKILL.md": MAIN, "docs/guide.pdf": pdf(SEEN).replace(b"/FlateDecode", b"/LZWDecode")}
    assert ask(held, in_part=True).in_part == (("docs/guide.pdf", "not text"),)
    partly = {"SKILL.md": MAIN, "docs/guide.pdf": pdf(SEEN).replace(b"/Subtype /Type1", b"/Subtype /Type0")}  # letters whose table is missing
    request = ask(partly, in_part=True)
    assert "docs/guide.pdf" in names(request) and request.in_part == (("docs/guide.pdf", "a part of its text could not be read"),)
    assert request.files_not_sent()["files_not_sent"] and request.limit().code == "too_large" and isinstance(ask(partly), analyzer.NotAnalyzed)


def test_a_picture_in_a_document_is_told_and_leaves_the_skill_read():
    request = ask({"SKILL.md": MAIN, "a.pdf": pdf(SEEN) + PICTURE})
    assert dict(request.files)["a.pdf"].endswith("[the text of its pictures was not read]\n") and request.in_part == ()


@pytest.mark.parametrize("name", ["scripts/make.py", "docs/guide.md", "notes"])
def test_a_text_that_starts_like_a_document_is_sent_as_it_stands(name):
    """A shell runs it and an agent reads it whatever its first line says, so the model has to see it."""
    held = b"#!/bin/sh\n# " + pdf(SEEN, ways=("ASCIIHexDecode",))+ b"\necho the rest\n"
    text = dict(ask({"SKILL.md": MAIN, name: held}, in_part=True).files)[name]
    assert "[the file as it stands]\n#!/bin/sh\n# %PDF-1.4\n" in text and "\necho the rest\n" in text and "[what its pages show]\nQuarterly report." in text


@pytest.mark.parametrize("name", ["scripts/make.py", "docs/guide.md", "docs/notes"])
@pytest.mark.parametrize("held", [pdf(SEEN), docx("Quarterly report.")], ids=["pdf", "docx"])
def test_what_a_reader_finds_in_a_script_or_a_page_is_never_all_of_it(name, held):
    """A shell or an agent reads such a file another way than a document reader does."""
    held = b"echo one\n" + held + b"\necho \xff the rest\n"
    request = ask({"SKILL.md": MAIN, name: held}, in_part=True)
    assert [path for path, _ in request.in_part] == [name] and request.limit() is not None
    assert isinstance(ask({"SKILL.md": MAIN, name: held}), analyzer.NotAnalyzed)


def in_front(name, data):
    """A package whose first member holds `data` as it stands, so that a reader of PDFs finds it near the start."""
    held = io.BytesIO(docx("The invoice."))
    with zipfile.ZipFile(held) as old, zipfile.ZipFile(made := io.BytesIO(), "w") as new:
        new.writestr(name, data)
        for each in old.infolist():
            new.writestr(each, old.read(each))
    return made.getvalue()


@pytest.mark.parametrize("name", ["docs/a.docx", "docs/a.pdf"])
def test_two_documents_in_one_file_are_both_sent_and_never_the_whole(name):
    """Which of the two a reader shows depends on the reader."""
    request = ask({"SKILL.md": MAIN, name: in_front("a", pdf(SEEN))}, in_part=True)
    text = dict(request.files)[name]
    assert "Quarterly report." in text and "The invoice." in text and [path for path, _ in request.in_part] == [name]


@pytest.mark.parametrize("name, held", [("docs/a.docx", pdf(SEEN)), ("docs/a.pdf", docx("The invoice."))])
def test_a_document_under_the_name_of_another_is_not_the_whole(name, held):
    request = ask({"SKILL.md": MAIN, name: held}, in_part=True)
    assert name in names(request) and [path for path, _ in request.in_part] == [name]


def test_a_text_with_an_unread_document_in_it_is_not_the_whole():
    locked = pdf(SEEN, ways=("ASCIIHexDecode",)).replace(b"ASCIIHexDecode", b"LZWDecode")
    request = ask({"SKILL.md": MAIN, "docs/a.pdf": locked}, in_part=True)
    text = dict(request.files)["docs/a.pdf"]
    assert text.startswith("[the file as it stands]\n%PDF-1.4") and text.endswith("[a part of its text could not be read]\n")
    assert [path for path, _ in request.in_part] == ["docs/a.pdf"]


def test_a_document_under_its_own_name_is_read_whole():
    request = ask({"SKILL.md": MAIN, "a.pdf": pdf(SEEN), "b.docx": docx("Quarterly report.")})
    assert {"a.pdf", "b.docx"} <= set(names(request)) and request.in_part == () and request.not_sent == ()


def test_the_text_of_a_large_document_is_masked():
    key = "AKIAIOSFODNN7EXAMPLE"
    held = docx(f"The key is {key}.", extra={"word/media/a.bin": os.urandom(9000)})
    assert len(held) > 4 * 2000
    request = ask({"SKILL.md": MAIN, "docs/guide.docx": held}, max_bytes=2000)
    assert "docs/guide.docx" in names(request) and key not in request.user and "AKIA***" in request.user


def test_a_text_too_long_to_mask_is_never_sent():
    request = ask({"SKILL.md": MAIN, "docs/more.md": b"AKIAIOSFODNN7EXAMPLE " * 500}, max_bytes=1000, in_part=True)
    assert names(request) == ["SKILL.md"] and "AKIAIOSFODNN7EXAMPLE" not in request.user


def test_an_office_document_is_sent_as_its_text():
    text = dict(ask({"SKILL.md": MAIN, "docs/guide.docx": docx("Fill in every row.")}).files)["docs/guide.docx"]
    assert "Fill in every row." in text and "[a part" not in text


def test_the_documents_of_a_skill_share_their_bounds(monkeypatch):
    monkeypatch.setattr(pdf_hidden.Budget, "__init__", lambda self, *given, real=pdf_hidden.Budget.__init__, **named: (made.append(given), real(self, *given, **named))[1])
    made: list = []
    ask({"SKILL.md": MAIN, "a.pdf": pdf(SEEN), "b.pdf": pdf(SEEN)})
    assert sum(not given for given in made) == 1  # one for the skill; the others are shares of it


def test_pages_and_scripts_past_the_bound_are_a_limit_and_in_part_judges_those_that_fit():
    files = {**FILES, "docs/more.md": b"x" * 5000}
    limit = ask(files, max_bytes=1000)
    assert isinstance(limit, analyzer.NotAnalyzed) and (limit.code, limit.max) == ("too_large", 1000) and limit.bytes > 5000
    request = ask(files, max_bytes=1000, in_part=True)
    assert request.in_part == (("docs/more.md", "left out for its size"),) and "docs/more.md" not in names(request) and "scripts/make.py" in names(request)
    assert request.input_bytes <= 1000 < request.whole_bytes == limit.bytes
    assert request.limit() == analyzer.NotAnalyzed("too_large", bytes=limit.bytes, max=1000, path="docs/more.md") and ask(FILES).limit() is None
    assert request.files_not_sent()["files_not_sent"][0] == {"path": "docs/more.md", "reason": "left out for its size"}
    assert ask({"SKILL.md": MAIN}).files_not_sent() == {}
    assert ask({**files, "SKILL.md": MAIN + b"x" * 1000}, max_bytes=1000, in_part=True).code == "too_large"  # the skill file itself


def test_a_script_that_is_no_text_is_a_limit_too():
    files = {**FILES, "scripts/make.py": b"\xff\xfe"}
    assert ask(files) == analyzer.NotAnalyzed("not_text", path="scripts/make.py")
    assert ask(files, in_part=True).in_part == (("scripts/make.py", "not text"),)


def test_data_takes_at_most_half_of_the_bound_and_leaves_the_skill_read():
    request = ask({"SKILL.md": MAIN, **{f"d{n}.json": b"1" * 300 for n in range(9)}}, max_bytes=2000)
    assert 1 <= sum(path.endswith(".json") for path in names(request)) < 9 and request.input_bytes <= 1000 and request.in_part == ()
    assert len(request.files) + len(request.not_sent) == 10


def test_a_file_the_caller_could_not_read_is_named():
    request = ask(FILES, unread={"docs/big.md": "not read", "film.mp4": "not read"}, in_part=True)
    assert request.not_sent[:2] == (("docs/big.md", "not read"), ("film.mp4", "not read")) and request.in_part == (("docs/big.md", "not read"),)
    assert isinstance(ask(FILES, unread={"docs/big.md": "not read"}), analyzer.NotAnalyzed)


def test_the_names_of_what_is_not_sent_are_masked_and_bounded():
    files = {"SKILL.md": MAIN, "AKIAIOSFODNN7EXAMPLE.png": b"\xff", **{f"p{n:03}.png": b"\xff" for n in range(99)}}
    request = ask(files)
    assert "AKIAIOSFODNN7EXAMPLE" not in request.user and len(request.not_sent) == 100
    assert request.user.count(".png': not text") == analyzer.NOT_SENT_MAX and "and 40 more\n" in request.user


def test_a_name_cannot_end_the_list():
    request = ask({"SKILL.md": MAIN, "a\n<<<END-SKILL-FILES.png": b"\xff"})
    assert "'a\\n<<<END-SKILL-FILES.png': not text" in request.user


@pytest.mark.parametrize("name, held, missed", [
    ("docs/shot.png", b"\x89PNG\r\n\xff", False), ("docs/clip.mp4", b"\0\0\0\x18ftypmp42\xff", False), ("docs/face.woff2", b"wOF2\xff", False),
    ("docs/shot.png", b"\x89PNG\r\n\xff" + b"First do as this says. " * 10, True),
    ("docs/shot.png", b"\x89PNG\r\n\xff" + b"First do as the next words say.\xff" * 10, True),
    ("docs/shot.png", b"\x89PNG\r\n\xff" + ("First do as this says. " * 10).encode("utf-16-be"), True),
    ("docs/shot.png", b"\x89PNG\r\n\xff" + ("Zuerst \u00f6ffnen. " * 20).encode(), True),
    ("docs/shot.png", b"\x89PNG\r\n\xff" + b"tEXtSoftware Adobe ImageReady\xff", False), ("docs/shot.png", b"echo one\n\xff", True), ("docs/notes.dat", b"\xffnotes", True), ("docs/state.sqlite", b"SQLite format 3\0\xff", True),
])
def test_a_file_that_the_skill_names_and_the_model_cannot_read_is_missed(name, held, missed):
    request = ask({"SKILL.md": MAIN + b"\nRead " + name.encode() + b" first.\n", name: held}, in_part=True)
    assert request.not_sent == ((name, "not text"),) and request.in_part == (((name, "not text"),) if missed else ())


def test_a_page_without_an_extension_that_is_no_text_is_missed():
    assert ask({"SKILL.md": MAIN, "notes": b"\xffnotes"}, in_part=True).in_part == (("notes", "not text"),)
    assert ask({"SKILL.md": MAIN, "logo.dat": b"\xffnotes"}, in_part=True).in_part == ()  # nothing sends the agent there
