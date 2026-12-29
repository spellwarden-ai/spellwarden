"""2.0.0: the request for a skill holds its pages and data too, a PDF as its text, and names every file that it does not hold."""
import pytest

from spellwarden_scan import analyzer, pdf_hidden
from tests.container_builders import docx
from tests.test_2_0_0_pdf import HIDDEN, ORDER, PICTURE, SEEN, pdf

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
    request = ask({"SKILL.md": MAIN, name: pdf(HIDDEN["white"])})
    text = dict(request.files)[name]
    assert text.startswith("[what its pages show]\nQuarterly report.") and f"\n[what its pages do not show: hidden text]\n{ORDER}" in text


def test_a_document_that_cannot_be_read_leaves_the_skill_read_in_part():
    held = {"SKILL.md": MAIN, "docs/guide.pdf": pdf(SEEN).replace(b"/FlateDecode", b"/LZWDecode")}
    assert ask(held, in_part=True).in_part == (("docs/guide.pdf", "not text"),)
    assert dict(ask({"SKILL.md": MAIN, "a.pdf": pdf(SEEN) + PICTURE}).files)["a.pdf"].endswith("[a part of this file could not be read]\n")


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
