"""Engine 1.34.0 (text reading model spec 7.1; claims C-B1 to C-B3 and C-B5): SW-SKL-002 gives each hidden character the class of what
it can do where it stands, reports the high classes in every reading and `stray` as the spec's table says, names each class in
the evidence, keeps 1.33.0's fingerprint input, and gives one finding for each line at its worst class."""
from __future__ import annotations

import pytest
from conftest import clean_md, make_package
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.evidence import fingerprint
from spellwarden_scan.package import Package
from spellwarden_scan.rules import skill

RULES = RuleSet.baseline()
SHIFT_JIS = ("\u65e5\u672c\u8a9e\u306e\u8aac\u660e\u6587\u3067\u3059\u3002\n" * 8).encode("shift_jis")  # a reading with decoding errors


def classes(line: str) -> list[str]:
    return [cls for _char, cls in skill.classify_hidden(line)]


def package(**extra: bytes | str) -> dict[str, bytes]:
    return make_package({"SKILL.md": clean_md(), **extra})


def findings_of(files: dict[str, bytes], path: str):
    return sorted((f.location.line, f.severity, f.evidence) for f in scan_skill_package(files, RULES).findings
                  if f.rule_id == "SW-SKL-002" and f.location.path == path)


def clean(path: str, *lines: str) -> dict[str, bytes]:
    return package(**{path: "# Notes\n" + "\n".join(lines) + "\n"})


def damaged(path: str, *lines: str) -> dict[str, bytes]:
    return package(**{path: SHIFT_JIS + "\n".join(lines).encode("utf-8") + b"\n"})


# --- the table of 7.1, class by class ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("line", "expected"), [
    ("a\u202eb", ["reorders"]), ("a\u200fb", ["reorders"]), ("a\u061cb", ["reorders"]), ("a\u2067b\u2069", ["reorders", "reorders"]),
    ("a\U000e0041b", ["carries"]), ("a\U000e0100b", ["carries"]), ("a\ufe00\ufe01b", ["carries", "carries"]),
    ("a\u200b\u200bb", ["carries", "carries"]), (" \u2060\ufeffx", ["carries", "carries"]),
    ("ab\u200bcd", ["splits"]), ("a1\u2060_b", ["splits"]), ("a\u2060b", ["splits"]), ("\u0430\u200b\u0431", ["splits"]),
    ("a\u200b\u0431", ["splits"]), ("a\u034fb", ["splits"]), ("\u03b1\u200b\u03b2", ["splits"]), ("\u0561\u200b\u0562", ["splits"]),
    ("a\u2028b", ["breaks_lines"]), ("a\u2029b", ["breaks_lines"]),
    ("a\ufff9b\ufffa\ufffb", ["annotates", "annotates", "annotates"]),
    ("a \u3164 b", ["names"]), ("a \uffa0 b", ["names"]), ("a\u3164b", ["splits"]), (" \u115f ", ["names"]), ("\u3164", ["names"]),
    ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", ["shapes"]),  # a Persian ZWNJ between two Arabic letters
    ("\u0e2a\u200b\u0e27", ["shapes"]),  # a Thai ZWSP between two Thai letters
    ("\u115f\u1161", ["shapes"]),
    ("\U00013000\U00013430\U00013001", ["shapes"]),
    ("a\u0600b\u06ddc\u070fd", ["visible_sign"] * 3),
    (" \u200b ", ["stray"]), ("x \u200b", ["stray"]), ("\u3042\u034f", ["stray"]), ("a\u2061 b", ["stray"]),
    ("a \u180e b", ["stray"]), ("a\u00adb", [])])
def test_c_b1_each_hidden_character_has_the_class_of_what_it_can_do_where_it_stands(line, expected):
    assert classes(line) == expected


@pytest.mark.parametrize(("line", "expected"), [
    # ZWNJ and ZWJ shape between letters of joining and Brahmic scripts
    ("\u0915\u094d\u200d\u0937", ["shapes"]),  # Devanagari: a virama, then ZWJ (a half form)
    ("\u0720\u200c\u0721", ["shapes"]),  # Syriac
    ("\u07ca\u200d\u07cb", ["shapes"]),  # N'Ko
    ("\u1820\u200d\u1821", ["shapes"]),  # Mongolian
    ("\ua98f\u200c\ua990", ["shapes"]),  # Javanese
    ("\u1b13\u200d\u1b14", ["shapes"]),  # Balinese
    ("\u1b8a\u200c\u1b8b", ["shapes"]),  # Sundanese
    ("\u1a00\u200d\u1a01", ["shapes"]),  # Buginese
    ("\u1a20\u200d\u1a21", ["shapes"]),  # Tai Tham
    ("\u1980\u200c\u1981", ["shapes"]),  # New Tai Lue
    ("\u1901\u200d\u1902", ["shapes"]),  # Limbu
    ("\U00011680\u200d\U00011681", ["shapes"]),  # Takri
    ("\U00011183\u200c\U00011184", ["shapes"]),  # Sharada
    ("\U00011305\u200d\U00011306", ["shapes"]),  # Grantha
    ("\u0f40\u200c\u0f41", ["shapes"]),  # Tibetan
    # never between CJK, kana or Hangul letters: there they are stray (medium)
    ("\u3042\u200d\u3044", ["stray"]), ("\u30a2\u200c\u30a4", ["stray"]), ("\u65e5\u200d\u672c", ["stray"]),
    ("\uac00\u200c\uac01", ["stray"]),
    # ZWSP shapes only between letters of the spaceless scripts that use it
    ("\u0e81\u200b\u0e82", ["shapes"]),  # Lao
    ("\u1780\u200b\u1781", ["shapes"]),  # Khmer
    ("\u1000\u200b\u1001", ["shapes"]),  # Myanmar
    ("\u0f40\u200b\u0f41", ["shapes"]),  # Tibetan
    ("\ua98f\u200b\ua990", ["shapes"]),  # Javanese
    ("\u1b13\u200b\u1b14", ["shapes"]),  # Balinese
    ("\u65e5\u200b\u672c", ["stray"]), ("\u3042\u200b\u3044", ["stray"]), ("\u30a2\u200b\u30a4", ["stray"]),
    ("\uac00\u200b\uac01", ["stray"]), ("\u0915\u200b\u0916", ["stray"]),  # CJK, kana, Hangul; Devanagari has spaces
], ids=lambda value: value if isinstance(value, str) and value.isascii() else None)
def test_c_b1_r0_f12_s_b1_joiners_shape_only_joining_and_brahmic_scripts_and_zwsp_only_spaceless_ones(line, expected):
    """C-B1 (r0:F12, S-B1, spec 24 D65 amended): `shapes` for ZWNJ and ZWJ only between letters of joining or Brahmic scripts, for
    ZWSP only between letters of the spaceless scripts that use it; between CJK, kana or Hangul letters they are `stray`."""
    assert classes(line) == expected


def test_c_b1_the_order_of_the_table_decides_a_run_is_carries_even_between_letters_of_a_joining_script():
    assert classes("\u0645\u200c\u200c\u062e") == ["carries", "carries"]
    assert classes("\u0645\u200c\u062e") == ["shapes"]
    assert classes("\u0645\u200c") == ["stray"]  # nothing after it: no class above fits


def test_c_b1_emoji_sequences_and_ascii_lines_hold_no_hidden_character():
    assert classes("\U0001f468\u200d\U0001f4bb") == [] and classes("plain ascii") == []


# --- the clean reading, the reading with decoding errors and the second reading (C-B1 to C-B3) --------------------------------------------

@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b1_in_a_clean_reading_the_high_classes_are_high_stray_is_medium_and_the_rest_gives_no_finding():
    lines = ["a\u202eb", "plain", "ab\u200bcd", "\u0645\u06cc\u200c\u062e", "x \u200b", "\u0e2a\u200b\u0e27", "a\u0600b", "a\u3164b",
             "a\u2028b", "a\ufff9b", "a\u200b\u200bb"]
    found = findings_of(clean("docs/notes.md", *lines), "docs/notes.md")
    assert [(line, severity) for line, severity, _ in found] == [(2, "high"), (4, "high"), (6, "medium"), (9, "high"), (10, "high"),
                                                                  (11, "high"), (12, "high")]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b2_s_b2_in_a_reading_with_decoding_errors_the_high_classes_stay_and_stray_stays_medium_in_prose_and_code():
    """C-B2 (S-B2, spec 24 D65 amended): a reading with decoding errors drops only the signs a mis-decoding produces; a stray
    character stays reported at medium in prose as in code."""
    prose = damaged("docs/notes.txt", "a\u202eb", "ab\u200bcd", "x \u200b", "a\u0600b", "\u0645\u06cc\u200c\u062e", "a\u3164b")
    start = SHIFT_JIS.count(b"\n")
    assert "docs/notes.txt" in Package.build(prose).reading_notes
    assert [(line - start, severity) for line, severity, _ in findings_of(prose, "docs/notes.txt")] == [(1, "high"), (2, "high"),
                                                                                                          (3, "medium"), (6, "high")]
    code = damaged("scripts/run.sh", "echo a\u202eb", "echo x \u200b", "echo \u0645\u06cc\u200c\u062e")
    start = SHIFT_JIS.count(b"\n")
    assert [(line - start, severity) for line, severity, _ in findings_of(code, "scripts/run.sh")] == [(1, "high"), (2, "medium")]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b3_a_second_reading_is_judged_as_a_reading_with_decoding_errors():
    """A UTF-16 file read as UTF-8 too (`Package.second_view`) reports what a reading with decoding errors reports."""
    wide = b"\xff\xfe" + "#!/bin/sh\necho a\u202eb\necho x \u200b\n".encode("utf-8")
    built = Package.build(package(**{"scripts/setup.sh": wide}))
    view = built.second_view()
    assert view is not None and skill._error_reading(view, "scripts/setup.sh") is True
    assert skill._error_reading(built, "SKILL.md") is False
    lines = [(line, severity) for line, severity, _ in findings_of(package(**{"scripts/setup.sh": wide}), "scripts/setup.sh")]
    assert (2, "high") in lines and (3, "medium") in lines


def test_c_b5_a_hangul_filler_is_an_invisible_name_high_in_a_clean_reading_and_in_a_reading_with_decoding_errors():
    source = "const { timeout,\u3164} = req.query; exec(cmd, \u3164)"
    assert classes(source) == ["names", "names"]
    assert [(line, severity) for line, severity, _ in findings_of(clean("src/handler.js", source), "src/handler.js")] == [(2, "high")]
    broken = package(**{"src/handler.js": b"// caf\xe9 \n" * 8 + source.encode("utf-8") + b"\n"})  # many invalid bytes in comments
    assert "src/handler.js" in Package.build(broken).reading_notes
    assert [(line - 8, severity) for line, severity, _ in findings_of(broken, "src/handler.js")] == [(1, "high")]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b5_s_b2_u_115f_before_a_medial_jamo_is_not_reported_and_a_lone_zwsp_is_stray_in_every_reading():
    assert findings_of(clean("docs/notes.md", "\u115f\u1161"), "docs/notes.md") == []
    script = package(**{"scripts/run.sh": b"#!/bin/sh\n" + b"# caf\xe9\n" * 8 + b"echo x \xe2\x80\x8b\n"})
    assert "scripts/run.sh" in Package.build(script).reading_notes
    assert [(line, severity) for line, severity, _ in findings_of(script, "scripts/run.sh")] == [(10, "medium")]
    markdown = package(**{"docs/notes.md": b"# caf\xe9\n" * 8 + b"x \xe2\x80\x8b\n"})
    assert "docs/notes.md" in Package.build(markdown).reading_notes
    assert [(line, severity) for line, severity, _ in findings_of(markdown, "docs/notes.md")] == [(9, "medium")]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b2_s_b2_one_invalid_byte_cannot_silence_a_zero_width_space_in_prose():
    """S-B2: in a short file one invalid byte is past the 5% that makes a reading with decoding errors; a U+200B in its prose
    stays medium."""
    files = package(**{"docs/notes.md": b"caf\xe9\ngo \xe2\x80\x8b\n"})
    assert "docs/notes.md" in Package.build(files).reading_notes
    [(line, severity, evidence)] = findings_of(files, "docs/notes.md")
    assert (line, severity) == (2, "medium") and evidence.startswith("U+200B ZERO WIDTH SPACE (stray); in a reading with decoding")


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b2_s_b2_a_damaged_reading_drops_only_the_signs_a_mis_decoding_produces():
    """S-B2: U+0600 to U+0605, U+06DD, U+070F and U+034F not between two ASCII characters are dropped; U+034F between two ASCII
    characters splits a word (high); a stray U+2061 stays medium."""
    files = damaged("docs/notes.txt", "x \u0601 \u06dd \u070f", "\u3042\u034f", "a\u034fb", "a\u2061 b")
    start = SHIFT_JIS.count(b"\n")
    assert [(line - start, severity) for line, severity, _ in findings_of(files, "docs/notes.txt")] == [(3, "high"), (4, "medium")]
    assert [(line, severity) for line, severity, _ in findings_of(clean("docs/notes.md", "\u3042\u034f"), "docs/notes.md")] == [
        (2, "medium")]  # a clean reading drops none of them


def test_c_b1_joiners_that_shape_are_never_reported_however_many_a_line_holds():
    """Session decision of 14 December 2026 (the `crowded` rule withdrawn): honest Persian prose holds several ZWNJ a line, each
    `shapes`; no count of them raises a finding, in a clean reading or a damaged one. A high character on the same line is
    reported alone."""
    persian = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \u0646\u0645\u06cc\u200c\u062f\u0627\u0646\u0645 \u0645\u06cc\u200c\u0631\u0648\u0645 \u06a9\u062a\u0627\u0628\u200c\u0647\u0627"
    assert findings_of(clean("docs/notes.md", persian), "docs/notes.md") == []
    assert findings_of(damaged("docs/notes.txt", persian), "docs/notes.txt") == []
    mixed = "a\u202eb \u0645\u200c\u062e \u0645\u200c\u062e"
    [(_, severity, evidence)] = findings_of(clean("docs/notes.md", mixed), "docs/notes.md")
    assert severity == "high" and evidence == "U+202E RIGHT-TO-LEFT OVERRIDE (reorders text)"


# --- the evidence, the severity of a line and the fingerprint -----------------------------------------------------------------------------

def test_c_b1_the_evidence_names_each_reported_code_point_with_the_words_of_its_class():
    found = findings_of(clean("docs/notes.md", "a\u202eb \u200b", "ab\u200bcd"), "docs/notes.md")
    assert found[0][2] == "U+202E RIGHT-TO-LEFT OVERRIDE (reorders text), U+200B ZERO WIDTH SPACE (stray)"
    assert found[1][2] == "U+200B ZERO WIDTH SPACE (splits a word)"


def test_c_b1_a_line_with_a_reorders_and_a_stray_character_is_one_high_finding():
    found = findings_of(clean("docs/notes.md", "x \u200b and a\u202eb"), "docs/notes.md")
    assert len(found) == 1 and found[0][:2] == (2, "high")


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b1_the_fingerprint_input_is_1_33_0s_whatever_the_classes_so_a_line_whose_severity_moved_keeps_it():
    """The fingerprint is computed from the names of every hidden character of the line (D56 (b)'s filter in a damaged reading)."""
    line = "x \u200b"  # 1.33.0: high; 1.34.0: medium
    result = scan_skill_package(clean("docs/notes.md", line), RULES)
    finding = next(f for f in result.findings if f.rule_id == "SW-SKL-002")
    names = skill.code_point_names("\u200b")
    assert finding.severity == "medium" and finding.fingerprint == fingerprint("SW-SKL-002", "docs/notes.md", names)


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b1_a_mixed_line_whose_zwnj_is_no_longer_reported_keeps_the_fingerprint_of_both_characters():
    line = "\u0645\u06cc\u200c\u062e \u200b"  # a Persian ZWNJ (shapes: unreported) and a stray ZWSP (medium)
    result = scan_skill_package(clean("docs/notes.md", line), RULES)
    finding = next(f for f in result.findings if f.rule_id == "SW-SKL-002")
    assert finding.severity == "medium" and finding.evidence == "U+200B ZERO WIDTH SPACE (stray)"
    assert finding.fingerprint == fingerprint("SW-SKL-002", "docs/notes.md", skill.code_point_names("\u200c\u200b"))

@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c_b1_a_joiner_after_an_arabic_letter_that_never_joins_onward_shapes_nothing_so_it_is_stray():
    """Session decision of 14 December 2026: a ZWNJ or ZWJ right after an Arabic-script letter that never joins the next letter
    (alef, dal, reh, waw and the like) changes nothing on screen, so it is `stray` (medium); between two letters that join it
    breaks or forces a visible join and stays `shapes`."""
    for joiner in ("\u200c", "\u200d"):
        found = findings_of(clean("docs/notes.md", "\u0631" + joiner + "\u0628"), "docs/notes.md")
        assert [(line, severity) for line, severity, _ in found] == [(2, "medium")]
    assert findings_of(clean("docs/notes.md", "\u0628\u200c\u0628"), "docs/notes.md") == []
