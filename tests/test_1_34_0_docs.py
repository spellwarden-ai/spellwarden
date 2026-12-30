"""Engine 1.34.0 (text reading model spec 15, wave W4): the README, the CHANGELOG, the ROADMAP, CONTRIBUTING and the benchmark README
say what the text rules read and what stays unread, the limits and error codes of the syntax trees, the `package_sources` setting,
the guard's organisation mode and the connected-run exception, and the upload contract revision. Each test names the claim it pins.
Plain English: no em dash, no en dash, no exclamation mark in the new text."""
from __future__ import annotations

from pathlib import Path

from manual import manual

ROOT = Path(__file__).resolve().parents[1]


def read(name: str) -> str:
    return " ".join((ROOT / name).read_text(encoding="utf-8").replace("\r\n", "\n").split())


README = " ".join(manual().split())
CHANGELOG, ROADMAP, CONTRIBUTING, BENCHMARKS = (read(n) for n in ("CHANGELOG.md", "ROADMAP.md", "CONTRIBUTING.md",
                                                                  "benchmarks/README.md"))


def entry() -> str:
    return CHANGELOG[CHANGELOG.index("## 1.34.0 ("):CHANGELOG.index("## 1.33.0 (")]


def test_w4_the_readme_says_what_the_three_rules_read_and_what_they_do_not():
    for words in ("Those later rules are in 1.34.0.", "SW-SKL-039 reports a skill that prints, writes or sends every environment variable",
                  "SW-SKL-040 reports a skill that changes where packages install from",
                  "SW-SKL-040 reports reason U", "Both rules are low in 1.34.0",
                  "so it is not a reason of its own and its findings are reported as U or Us",
                  "SW-SKL-008 is as in 1.33.0",
                  "a line longer than 8,192 characters are read by line with no tree (the floor): a form found that way is never high",
                  "Not read by these rules: Perl, PHP, Lua, awk, VBScript and every other language",
                  "a second alias level, two bindings, class attributes, decorators, calls into another file or module",
                  "conda, apt, yum, Homebrew, Maven, Gradle, Bun and Docker registries"):
        assert words in README, words


def test_w4_the_readme_says_the_limits_and_the_error_code_of_the_trees():
    for words in ("Since 1.34.0 the syntax trees follow the same rule.", "the stage `syntax_trees`",
                  "A scan with no `--time-limit` still gives each parse 5 seconds of its own",
                  "A grammar that cannot be loaded ends the scan with the error `parser_unavailable` (exit 2)",
                  "Free-threaded builds of Python (3.13t, 3.14t) are not supported",
                  "pinned to exact versions", "takes at most 100 entries; more is a usage error (exit 2)"):
        assert words in README, words


def test_w4_the_readme_documents_package_sources_and_its_precedence_and_the_compatibility_cost():
    for words in ("the key `package_sources` lists the package sources your organisation accepts",
                  "A host matches exactly, never as a suffix, and a path prefix matches whole path segments.",
                  "it never accepts an integrity check that is turned off",
                  "`--package-source URL` (repeatable) and `SPELLWARDEN_PACKAGE_SOURCES` (entries separated by commas) override the key",
                  "`scan --user` reads no settings", "after `source_times`", "a scanner up to 1.33.x ends with exit 2 on it",
                  "`parser_unavailable` and `signature_check_unavailable`", "upload contract, scanner 1.34.0 revision",
                  "`SW-DEP-002` counts as malicious in the catalog curation gate"):
        assert words in README, words


def test_w4_the_readme_documents_the_guard_organisation_mode_and_the_connected_run_exception():
    for words in ("`spellwarden guard --org-pins`", "stale, still enforced, for up to 90 days", "`--report`, only with `--org-pins`",
                  "`spellwarden pins pull --org SLUG`", "there is one exception to \"without either\": a connected run",
                  "An explicit off wins over `--osv`, `--osv-db` and the policy.", "`RecordSource`"):
        assert words in README, words


def test_w4_the_changelog_entry_says_the_three_rules_the_withdrawn_reasons_and_the_new_codes():
    text = entry()
    for words in ("74 rules (72 and SW-SKL-039, SW-SKL-040)",
                  # the measured severities (spec 14.2, 14.3, D92): both rules low, E1 folded into U and Us, SW-SKL-008 as in 1.33.0
                  "is low and ships with reason U only", "No finding of the rule fails a default CI run",
                  "it is withdrawn as a reason and its findings are reported as U or Us, never silently",
                  "SW-SKL-008 is as in 1.33.0, title and fix included",
                  "both parts are switched off; a sent whole environment is SW-SKL-039 reason Us",
                  "`tree-sitter-bash` 0.25.1 and `tree-sitter-python` 0.25.0 are pinned to exact versions",
                  "New error code `parser_unavailable`", "`signature_check_unavailable`", "`package_sources_accepted`",
                  "Scanners up to 1.33.x end with exit 2 on the key", "`SW-DEP-002` counts as malicious"):
        assert words in text, words


def test_w4_roadmap_contributing_and_the_benchmark_readme_follow():
    assert "since 1.34.0 it reads shell, Python, JavaScript and TypeScript as programs" in ROADMAP
    assert "names every form it drops in a table, `DROPS`" in CONTRIBUTING and "a change of a pin is a reviewed change" in CONTRIBUTING
    # review round 1, F7: the Python versions CONTRIBUTING names are the versions `.github/workflows/check.yml` requires
    assert "Python 3.11, 3.12, 3.13 and 3.14; a Linux job on the Python 3.15 pre-release runs too and may fail" in CONTRIBUTING
    assert "The text rules of 1.34.0 (SW-SKL-039 and SW-SKL-040) are low and do not raise them." in BENCHMARKS


def test_w4_the_new_text_is_plain():
    new = [entry(), CHANGELOG[:0]]
    for character in ("—", "–", "!"):
        assert character not in new[0], character


def test_w4_the_readme_no_longer_says_cpython_slices_are_not_modelled():
    """C-W4 (spec 15, run 1 leftover): the constant subscripts and slices of cached bytecode are folded, so the old residual goes."""
    assert "does not model yet" not in README
    assert "which the source comparison models since 1.34.0" in README


def test_w4_the_readme_and_the_changelog_list_the_withdrawn_reasons_of_sw_skl_040_as_not_in_1_34_0():
    """C-W4 (spec 15, measurement outcome M2a): only reason U ships; each other reason is named as not in 1.34.0 with its cause."""
    for text in (README, entry()):
        assert "Not separate reasons in 1.34.0, each" in text and "too few occurrences to measure" in text
        # the 1.34.0 review (2026-12-15): their shapes are still reported, as reason U
        assert "Their shapes are still reported, as reason U" in text and "integrity check turned off" in text
        for reason in ("R1p", "R1c", "R2", "R3", "R4", "R4a", "R5", "merged reason R1"):
            assert reason in text, reason


def test_w4_the_hidden_character_classes_and_the_amendments_of_spec_24_are_documented():
    """C-W4 (spec 15 and 24): where a joiner or a zero-width space shapes text, three invisible characters on a line, and the
    signs a damaged reading drops."""
    for words in ("only between letters of a joining script", "Brahmic script", "a script written without spaces",
                  "three or more invisible characters", "U+0600 to U+0605, U+06DD, U+070F"):
        assert words in README, words
    for words in ("a joiner shapes text only between letters of a joining or Brahmic script", "three or more invisible characters",
                  "U+0600 to U+0605, U+06DD, U+070F"):
        assert words in entry(), words


def test_w4_the_changelog_covers_the_record_source_the_organisation_pins_location_and_the_connected_exception():
    """C-W4 (spec 15 and 24: E2, E3, E6, E7, E8, D82, D83): the entry names each of them."""
    text = entry()
    for words in ("the record source of a dependency lookup is a protocol", "never from `XDG_CONFIG_HOME` or `APPDATA`",
                  "the one exception to \"no network call without `--osv` or `--osv-db`\"", "`osv_lookup_incomplete`",
                  "pulls the organisation pins after every successful upload"):
        assert words in text, words
