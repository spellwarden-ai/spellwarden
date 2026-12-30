"""What 1.42.0 prints, as digests, for engine 1.43.0: a run that does not ask for the attestation format writes the same
bytes and exits with the same code as 1.42.0. `tests/golden/1.42.0/digests.json` holds, for every fixture repository and the
two fixture roots that carry presets and escapes, the exit code and the SHA-256 of each of the seven report formats, with the
scanner version and the rules version they print set to placeholders.

It must be run on the tree of 1.42.0, before any change to `src/`: a record made after a change would prove nothing, so it
refuses any other scanner version. Run it from the repository root and commit the file on its own:

    uv run --locked python tests/golden/record_1_42_0.py

`tests/test_golden_1_42_0.py` computes the same digests on the tree it runs in and compares them."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).resolve().parent / "1.42.0" / "digests.json"
RECORDED_VERSION = "1.42.0"
EXTRA_ROOTS = ("tests/golden/1.13.0/repo", "fixtures/presets", "fixtures/html-escape")
# The JSON, SARIF, Markdown, HTML and CycloneDX reports print the scanner's version and the rules version: both are set to
# placeholders before hashing, as `record_1_39_0.py` does, so the record still holds when the release moves the version on.
PLACEHOLDER_VERSION, PLACEHOLDER_RULES = "0.0.0", "0000.00.0"
RECORDED_RULES_VERSION = "2026.12.20"
if str(ROOT / "tests" / "golden") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests" / "golden"))
if str(ROOT / "tests") not in sys.path:
    sys.path.append(str(ROOT / "tests"))  # golden_new_rules; last, so `import conftest` in tests/cli stays its own


def roots() -> list[str]:
    """Every fixture repository (`fixtures/repos/<name>/repo`) and the extra roots, as repository-relative POSIX paths."""
    found = sorted(path.relative_to(ROOT).as_posix() for path in (ROOT / "fixtures" / "repos").glob("*/repo"))
    return [*found, *EXTRA_ROOTS]


def normalised(fmt: str, data: bytes) -> bytes:
    """The report with the scanner version and the rules version of the tree it was made on set to placeholders, and a SARIF
    report without the descriptors of the rules 1.47.0 added."""
    import fixture_reports
    from golden_new_rules import ADDED_SINCE_1_47_0, with_1_33_0_titles, without_new_rules

    from spellwarden_scan import RULES_VERSION, __version__

    text = fixture_reports.as_version(fmt, data, __version__, PLACEHOLDER_VERSION).decode("utf-8")
    for template in fixture_reports.RULES_TEMPLATES:
        text = text.replace(template.format(RULES_VERSION), template.format(PLACEHOLDER_RULES))
    if fmt == "cyclonedx":  # no template covers its property, so the record holds the rules version 1.42.0 printed there
        text = text.replace(f'"value": "{RULES_VERSION}"', f'"value": "{RECORDED_RULES_VERSION}"')
    if fmt == "sarif":  # its rule table lists every rule: the descriptors of the rules added since are taken out
        text = without_new_rules("report.sarif", text, ADDED_SINCE_1_47_0)
    return with_1_33_0_titles(text).encode("utf-8")  # 2.0.0 gave SW-SKL-008 its wider title


def report_digests(extra: tuple[str, ...] = ()) -> dict[str, dict[str, str]]:
    """The exit code and the digest of each report format (normalised) for each root; `extra` is added to the scan's
    arguments."""
    import fixture_reports

    found: dict[str, dict[str, str]] = {}
    with tempfile.TemporaryDirectory() as scratch:
        for index, source in enumerate(roots()):
            repo = fixture_reports.build_repo(source, Path(scratch) / f"repo{index}")
            code, reports = fixture_reports.render(repo, Path(scratch) / f"out{index}", formats=fixture_reports.ALL_FORMATS,
                                                   extra=extra)
            found[source] = {"exit_code": str(code),
                             **{fmt: hashlib.sha256(normalised(fmt, data)).hexdigest() for fmt, data in sorted(reports.items())}}
    return found


def digests() -> dict:
    return {"recorded_with": RECORDED_VERSION, "reports": report_digests()}


if __name__ == "__main__":
    from spellwarden_scan import __version__

    if __version__ != RECORDED_VERSION:
        sys.exit(f"this records {RECORDED_VERSION}; the tree is {__version__}")
    GOLDEN.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN.write_text(json.dumps(digests(), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {GOLDEN.relative_to(ROOT)}")
