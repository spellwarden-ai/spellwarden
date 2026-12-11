"""Engine 1.33.0 (skill recall spec 15, claim C59; review r1 F22, F24, F25; owner decision D49): the README documents what the two
new rules read and what is left unread: every `ContentLimit` code in "Limits", the two notices that show content not judged, the
residual of spec 7.8, the documents not read, the report keys `member`, `member_line`, `on_disk` and `unlisted`; CONTRIBUTING holds
the design-target sentence and who grants `verified`; the CHANGELOG names the measurement plumbing and says SW-SKL-008 is unchanged.
Plain English: no em dash, no en dash."""
from __future__ import annotations

from pathlib import Path

from spellwarden_scan.package import CONTENT_LIMITS

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CONTRIBUTING = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")


def section(heading: str) -> str:
    start = README.index(heading)
    end = README.find("\n### ", start + len(heading))
    return " ".join(README[start:end if end != -1 else len(README)].split())


def paragraph(text: str, opening: str) -> str:
    start = text.index(opening)
    end = text.find("\n\n", start)
    return " ".join(text[start:end if end != -1 else len(text)].split())


def test_limits_name_every_content_limit_and_what_is_not_read():
    limits = paragraph(README, "Since 1.33.0 the readers of compiled Python, archives and documents follow the same rule.")
    for code in CONTENT_LIMITS:
        assert f"`{code}`" in limits, code
    for words in ("a ZIP archive over 10 MiB or with more than 100,000 directory entries, whatever its name",
                  "An honestly named ZIP whose directory does not read is not opened and is no error",
                  "`archive_members_not_read`", "`bytecode_not_judged`", "under `scan --user`, remove the file or the skill",
                  "`docProps/core.xml`", "PDF, RTF, `.doc`, `.xls`, `.ppt`, iWork files and images are not read as text at all",
                  "reported by SW-SKL-010 at medium only"):
        assert words in limits, words
    assert "Since 1.33.0 the readers" in section("### Limits")
    for character in ("—", "–"):
        assert character not in limits


def test_schemas_name_the_new_report_keys():
    schemas = section("### Schemas and compatibility")
    for key in ("`location.member`", "`location.member_line`", "`on_disk`", "`unlisted`", "`document_text_not_read`"):
        assert key in schemas, key


def test_contributing_holds_the_design_target_and_who_grants_verified():
    work = paragraph(CONTRIBUTING, "Keep the benchmark's test sets out of rule work.")
    assert "the four Trail of Bits skills (a design target since 2026-12-04, opened for the 1.33.0 rules" in work
    assert "the private set of harmless variants that replaces the Trail of Bits skills are test sets" in work
    # verification r2 V26: the design target is opened, never copied (D2)
    assert "no file or passage of them goes into a fixture, a test or the community corpus" in work
    measured = paragraph(CONTRIBUTING, "A rule that is not a skill rule is measured on a set of its own")
    assert "it is released as `verified` only when the owner grants it for that rule in the owner's own message" in measured
    assert "No contributor or reviewer can grant it" in measured


def test_the_changelog_names_the_measurement_plumbing_and_the_two_rules_only():
    release = " ".join(CHANGELOG[CHANGELOG.index("## 1.33.0"):CHANGELOG.index("## 1.32.0")].split())
    assert "### Measurement" in release and "`--expect-found SET=SEVERITY`" in release
    assert "Rules version 2026.12.7 (72 rules)" in release and "SW-SKL-008 is unchanged" in release
    assert "SW-SKL-039" not in release and "SW-SKL-040" not in release and "package_sources" not in release


def test_r3_the_owner_decisions_d40_to_d42_and_the_linked_cache_are_documented():
    """Plan revision 3 (spec 25): D40's residual on an older Python, D41's binary documents and their notice, D42's stale on-disk
    cache, and the linked `__pycache__` of verification r2 V1."""
    limits = paragraph(README, "Since 1.33.0 the readers of compiled Python, archives and documents follow the same rule.")
    for words in ("`document_text_not_read`", "never an error", "`.xlsb`",
                  "The GitHub Action, the GitLab component and the hosted scanner run the newest Python the package supports",
                  "a timestamp cache whose recorded source time is not its source file's time is one Python no longer loads",
                  "A symbolic link to a `__pycache__` directory is followed when its target is inside the scanned folder",
                  "a link to a `.pyc` file when its target is inside the scanned folder (inside the home folder under `scan --user`)"):
        assert words in limits, words
    assert "`document_text_not_read`" in section("### Schemas and compatibility")


def test_r3_the_changelog_names_d40_to_d42():
    """Plan revision 3 (spec 25): the CHANGELOG lines of D40 to D42."""
    entry = " ".join(CHANGELOG[CHANGELOG.index("## 1.33.0"):CHANGELOG.index("## 1.32.0")].split())
    for words in ("`bytecode_not_judged` and exits 0", "recorded source time is not its source file's time",
                  "`document_text_not_read`"):
        assert words in entry, words


def test_r5_the_owner_decisions_d43_d48_and_the_fold_5_limits_are_documented():
    """Plan revisions 4 and 5-split (spec 26, D49): D43's programs, D48's keep as fold 5 reads it (verification r4 X12, X37: any
    named time tool or `.pyc`, other spellings pass), the document behind the compound-file signature (X11), and the limits
    verification r4 X41 and BC B9 found missing: embedded objects, phonetic runs, declared members and the format's own files,
    and a file under a binary document's name that does not start as its format."""
    rules = paragraph(README, "Since 1.33.0 two skill rules read what the 1.32.0 rules did not.")
    for words in ("SW-SKL-041 reports Python bytecode", "SW-SKL-042 reports a ZIP archive", "in the member's first 64 bytes",
                  "come in a later release under their own specification"):
        assert words in rules, words
    limits = paragraph(README, "Since 1.33.0 the readers of compiled Python, archives and documents follow the same rule.")
    for words in ("sets a file's time on purpose or names a `.pyc` in a command", "Anything else keeps nothing, and that is a stated residual",
                  "`python file.pyc` checks only the magic number", "a body the scanner could not read keeps it, as reason C",
                  "is read as the document its directory says, members and text included", "embedded objects",
                  "the phonetic runs of a workbook's strings", "are not read as members",
                  "a file under such a name that does not start as its format is read as text with no notice",
                  "A program (a file that starts with ELF, PE or Mach-O magic) is a container only when an extractor could open it",
                  "no more than 131,072 bytes before its end",
                  "flat OpenDocument files", "A ZIP whose directory points two entries at one local header is not opened"):
        assert words in limits, words
    entry = " ".join(CHANGELOG[CHANGELOG.index("## 1.33.0"):CHANGELOG.index("## 1.32.0")].split())
    for words in ("sets a file's time on purpose", "the README states the residual",
                  "(`.thmx`) as a document with no text", "`gzip` and `uv` are judged by SW-SKL-010",
                  "takes longer"):
        assert words in entry, words


def test_fold_6_the_d48_table_d53_d54_d55_and_the_verification_r5_limits_are_documented():
    """Plan revision 6 (P147 on D48: the residual in plain words; D53, D54, D55; verification r5 Y8 to Y11, Y14, Y16, Y17, Y25)."""
    limits = paragraph(README, "Since 1.33.0 the readers of compiled Python, archives and documents follow the same rule.")
    for words in ("`touch` with `-d`, `-t`, `-r`, `--date` or `--reference`", "is not in the list on purpose",
                  "after unpacking, a planted cache whose recorded time matches its source is no longer stale",
                  "before unpacking, the files are inside an archive the skill ships",
                  "or whose source the text removes (`rm`, `del`, `Remove-Item`, `os.remove`, `unlink`), is read and judged whatever its name",
                  "in any letter case", "a Go program that embeds its time-zone data", "`git restore-mtime`; `faketime`, `libfaketime` or an `LD_PRELOAD` of it",
                  "an on-disk stale cache made loadable by copying a shipped source with its times kept", "text on a slide master or layout",
                  "which is how Office stores a password-protected file", "a document type declaration that has an internal subset",
                  "a character reference the reader cannot decode", "which `unzip` repairs and lists", "costs 64 bytes",
                  "A member larger than its header says", "then \"and N more\""):
        assert words in limits, words
    reads = paragraph(README, "Since 1.33.0 every listing also reads the compiled Python files of a skill")
    for words in ("outside an installed-skill location", "The installed-skill locations are",
                  "SW-SKL-010 reports every `.pyc` it lists at medium", "Other files in `__pycache__` are not read"):
        assert words in reads, words
    assert "U+FFFD written in a file no longer counts" in README
    assert "such a file is also read as UTF-8, as a shell or a tool that ignores the mark reads it" in README
    assert "each judged by the context of its own reading" in README  # second security review of fold 6
    entry = " ".join(CHANGELOG[CHANGELOG.index("## 1.33.0"):CHANGELOG.index("## 1.32.0")].split())
    for words in ("`bytecode_version`, exit 2", "gains a medium finding for each cache", "never for the character U+FFFD",
                  "131,072 bytes", "whose source it removes", "`git restore-mtime`, `faketime`", "read as UTF-8 too"):
        assert words in entry, words
