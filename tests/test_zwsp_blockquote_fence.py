"""Engine 1.35.0 (spec 8.1, claim C-F1): the U+200B fence escape of SW-SKL-002 also holds inside a blockquote, decided by the one
Markdown reader (`context.markdown_index`, with a parameter only this exemption passes); nothing else about the reading moves."""
from __future__ import annotations

from conftest import clean_md, make_package
import pytest
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.package import Package
from spellwarden_scan.rules import context

RULES = RuleSet.baseline()
Z = "​"
TICKS = "`" * 3


def lines_of(*body: str, path: str = "SKILL.md") -> list[tuple[int, str]]:
    text = clean_md() + "\n" + "\n".join(body) + "\n"
    files = make_package({"SKILL.md": text} if path == "SKILL.md" else {"SKILL.md": clean_md(), path: "\n".join(body) + "\n"})
    first = text.count("\n") - len(body) if path == "SKILL.md" else 0
    return sorted((f.location.line - first, f.severity) for f in scan_skill_package(files, RULES).findings
                  if f.rule_id == "SW-SKL-002" and f.location.path == path)


def quoted(inner: str, *, outer: str = TICKS + "markdown") -> list[str]:
    return [f"> {outer}", f"> {inner}", f"> {inner}", f"> {TICKS}"]


def test_blockquote_fence_escape_is_not_reported():
    assert lines_of(*quoted(Z + TICKS)) == []


def test_nested_quote_and_spacing_forms():
    assert lines_of(">> " + TICKS + "md", ">> " + Z + TICKS, ">> " + TICKS) == []
    assert lines_of(">" + TICKS + "md", ">" + Z + TICKS, ">" + TICKS) == []
    assert lines_of("> " + TICKS + "md", "> > " + Z + TICKS, "> " + TICKS) == []
    assert lines_of("> ~~~md", "> " + Z + "~~~", "> ~~~") == []


def test_unquoted_indented_and_tilde_forms_still_fine():
    assert lines_of(TICKS + "md", Z + TICKS, TICKS) == []
    assert lines_of("  " + TICKS + "md", "  " + Z + TICKS, "  " + TICKS) == []
    assert lines_of("~~~md", Z + "~~~", "~~~") == []


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_other_hidden_uses_stay_medium():
    assert lines_of(*quoted(Z + Z + TICKS)) == [(2, "high"), (3, "high")]
    assert lines_of(*quoted(TICKS[0] + Z + TICKS[1:])) == [(2, "medium"), (3, "medium")]
    assert lines_of(*quoted(TICKS + Z)) == [(2, "medium"), (3, "medium")]
    assert lines_of(*quoted(TICKS + "x" + Z))[0] == (2, "medium")
    assert lines_of("> " + TICKS + "md", "> a " + Z + "b", "> " + TICKS) == [(2, "medium")]
    assert lines_of("> " + TICKS + "md", "> " + TICKS + "x" + Z + "y", "> " + TICKS)[0][0] == 2


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_zwsp_line_outside_a_fenced_block_stays_medium():
    assert lines_of("> " + Z + TICKS) == [(1, "medium")]
    assert lines_of("> quote", "> " + Z + TICKS + "x") == [(2, "medium")]
    # after the quote has ended the fence is closed, the line is outside a block
    assert lines_of("> " + TICKS + "md", "> x", "", Z + TICKS) == [(4, "medium")]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_quote_prefix_inside_an_unquoted_fence_is_no_container():
    assert lines_of(TICKS + "md", "> " + Z + TICKS, TICKS) == [(2, "medium")]


def test_bidi_before_fence_stays_high():
    assert lines_of(*quoted("‮" + TICKS)) == [(2, "high"), (3, "high")]


def test_one_reader_default_index_is_unchanged():
    text = clean_md() + "\n" + "\n".join(quoted(Z + TICKS)) + "\n" + TICKS + "sh\necho hi\n" + TICKS + "\n"
    package = Package.build(make_package({"SKILL.md": text}))
    default = context.markdown_index(package, "SKILL.md")
    wide = context.markdown_index(package, "SKILL.md", quotes=True)
    assert default.opener != wide.opener
    assert {k: v for k, v in wide.opener.items() if k not in wide.quoted} == default.opener
    assert default.heading == wide.heading and default.comment == {k: v for k, v in wide.comment.items() if k in default.comment}
