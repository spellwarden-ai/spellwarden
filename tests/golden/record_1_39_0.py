"""What 1.39.0 reports, as digests, for engine 1.40.0 (claim: every report that does not have one of the shapes the release
changes is 1.39.0's, but for the scanner version and the rules version). `tests/golden/1.39.0/digests.json` holds, for the
tree it was recorded on:

* the SHA-256 of every finding of every fixture (`tests/golden_record.py`, the skill fixtures and the probe fixtures);
* the SHA-256 of the probe result and the requests sent, for each recorded exchange under `tests/recorded/`;
* the SHA-256 of the JSON, SARIF, Markdown and text reports of two fixture repositories, the scanner version and the rules
  version printed in them set to a placeholder.

It must be run on the tree of 1.39.0, before any change to `src/`: a record made after a change would prove nothing, so it
refuses any other scanner version. Run it from the repository root and commit the file on its own:

    uv run --locked python tests/golden/record_1_39_0.py

`tests/test_golden_1_39_0.py` computes the same digests on the tree it runs in and compares them."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).resolve().parent / "1.39.0" / "digests.json"
RECORDED_VERSION = "1.39.0"
PLACEHOLDER_VERSION, PLACEHOLDER_RULES = "0.0.0", "0000.00.0"
REPORT_ROOTS = ("tests/golden/1.13.0/repo", "fixtures/presets")
REPORT_FORMATS = (("json", "report.json"), ("sarif", "report.sarif"), ("markdown", "report.md"), ("text", "report.txt"))
ENDPOINT = "https://mcp.example/mcp"
NOW = "2026-12-19T00:00:00Z"
for directory in (ROOT / "tests", ROOT / "tests" / "golden"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
if str(ROOT / "tests" / "cli") not in sys.path:
    sys.path.append(str(ROOT / "tests" / "cli"))


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def finding_digest() -> dict:
    import golden_record

    from rule_facts import ADDED_SINCE_2_0_0

    # the two skills of SW-SKL-032 name an address at a paste site, which 2.0.0 reports at low, and the negative one of SW-SKL-037
    # starts two downloads whose checksum it compares, which 2.0.0 reports at low; no other old fixture has a new finding
    rows = [row for row in golden_record.entries(frozenset(ADDED_SINCE_2_0_0))
            if not (row["rule_id"] == "SW-SKL-048" and row["fixture"].startswith("skills/SW-SKL-032/"))
            and not (row["rule_id"] == "SW-SKL-049" and row["fixture"].startswith("skills/SW-SKL-037/negative"))]
    return {"count": len(rows), "sha256": _sha(golden_record.render(rows).encode("utf-8"))}


def probe_digests() -> dict[str, dict]:
    from fake_net import FakeFetcher, load_exchanges

    from spellwarden_cli.probe import probe

    found = {}
    for path in sorted((ROOT / "tests" / "recorded").glob("probe_*.json")):
        fetcher = FakeFetcher(load_exchanges(path.stem))
        result = probe(fetcher, ENDPOINT, release="golden", now_iso=NOW)
        sent = [[r["method"], r["url"], r["body"].get("method") if isinstance(r["body"], dict) else None] for r in fetcher.requests]
        found[path.stem] = {"result": _sha(_canonical(result.to_dict())), "requests": _sha(_canonical(sent))}
    return found


def normalised(fmt: str, data: bytes) -> bytes:
    """The report with the scanner version and the rules version of the tree it was made on set to placeholders, and a SARIF
    report without the descriptors of the rules 1.47.0 added."""
    import fixture_reports
    from golden_new_rules import ADDED_SINCE_1_47_0, with_1_33_0_titles, without_new_rules

    from spellwarden_scan import RULES_VERSION, __version__

    text = fixture_reports.as_version(fmt, data, __version__, PLACEHOLDER_VERSION).decode("utf-8")
    for template in fixture_reports.RULES_TEMPLATES:
        text = text.replace(template.format(RULES_VERSION), template.format(PLACEHOLDER_RULES))
    if fmt == "sarif":  # its rule table lists every rule: the descriptors of the rules added since are taken out
        text = without_new_rules("report.sarif", text, ADDED_SINCE_1_47_0)
    return with_1_33_0_titles(text).encode("utf-8")  # 2.0.0 gave SW-SKL-008 its wider title


def report_digests() -> dict[str, dict[str, str]]:
    import fixture_reports

    found: dict[str, dict[str, str]] = {}
    with tempfile.TemporaryDirectory() as scratch:
        for index, source in enumerate(REPORT_ROOTS):
            repo = fixture_reports.build_repo(source, Path(scratch) / f"repo{index}")
            code, reports = fixture_reports.render(repo, Path(scratch) / f"out{index}", formats=REPORT_FORMATS)
            found[source] = {"exit_code": str(code), **{fmt: _sha(normalised(fmt, data)) for fmt, data in reports.items()}}
    return found


def digests() -> dict:
    return {"recorded_with": RECORDED_VERSION, "findings": finding_digest(), "probes": probe_digests(),
            "reports": report_digests()}


if __name__ == "__main__":
    from spellwarden_scan import __version__

    if __version__ != RECORDED_VERSION:
        sys.exit(f"this records {RECORDED_VERSION}; the tree is {__version__}")
    GOLDEN.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN.write_text(json.dumps(digests(), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {GOLDEN.relative_to(ROOT)}")
