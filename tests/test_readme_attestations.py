"""The README's section on signed attestations (1.43.0) says what the code does: its statuses, exit codes, limits, addresses and
file names are the code's, and the usage line names every option of the command."""
from __future__ import annotations

import argparse
import re
from pathlib import Path

from spellwarden_scan import attestation as att

from spellwarden_cli import attestations_live, main, verify_judge, verify_statements

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
HEADING = "### Signed attestations\n"


def section() -> str:
    start = README.index(HEADING)
    return README[start:README.index("\n### ", start + len(HEADING))]


def verify_options() -> set[str]:
    parser = main.build_parser()
    commands = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    return {option for action in commands.choices["verify"]._actions for option in action.option_strings if option.startswith("--")}


def test_the_usage_block_and_the_section_name_every_option_of_the_command():
    usage = README[README.index("spellwarden verify [PATH]"):README.index("spellwarden rules [--format")]
    for option in verify_options() - {"--help"}:
        assert option in usage and option in section(), option


def test_every_status_and_its_exit_code_are_in_the_table():
    text = section()
    rows = {match.group(1): match.group(2) for match in re.finditer(r"^\| `(\w+)` \| .* \| (\d) \|$", text, re.M)}
    assert {status: int(code) for status, code in rows.items()} == verify_judge.EXIT


def test_every_reason_of_an_invalid_statement_is_named():
    text = section()
    assert [reason for reason in verify_statements.REASON_WORDS if f"`{reason}`" not in text] == []


def test_the_addresses_limits_and_codes_are_the_codes():
    text = section()
    for needle in (attestations_live.KEYS_URL, attestations_live.STATUS_URL, "schemas/verify.schema.json",
                   "schemas/attestation-status.schema.json", ".spellwarden/attestations", "*.sigstore.json",
                   "Signature checked outside Spellwarden, by you", att.SCAN_PREDICATE_TYPE, att.SCAN_INCOMPLETE_PREDICATE_TYPE,
                   ".../admission/v1",
                   f"at most {attestations_live.STATUS_CALLS} times", f"{attestations_live.ANSWER_BYTES // 1024} KiB",
                   f"{attestations_live.REQUEST_SECONDS:.0f} seconds", f"{attestations_live.TOTAL_SECONDS:.0f} seconds",
                   "1,000 items", "20 files", "2,000 files", "64 MiB"):
        assert needle in text or needle in README, needle
    assert verify_statements.FILES_MAX == 2000 and verify_statements.BYTES_MAX == 64 * 2**20 and att.SUBJECTS_MAX == 1000
    assert verify_judge.MOST_NAMED == 20 and attestations_live.STATUS_CALLS == 200
    for code in ("keyless_not_checked", "trusted_statement_form", "verify_no_statements", "verify_too_many",
                 "verify_keys_unreadable", "attestations_inside_content", "signature_check_unavailable", "findings_outside_items",
                 "files_outside_digest", "line_endings_differ", "attested_at_other_commit", "tools_not_compared",
                 "online_key_ignored", "attestation_superseded", "status_unavailable", "admitted_by_allow_entry",
                 "attestation_too_many_subjects", "attestation_no_subjects", "verify_no_items", "ignored_by_git",
                 "nested_repository", "not_known", "attested_tools_incomplete", "attested_remote_not_read", "ignored_not_opened",
                 "ignored_not_covered", "attestation_record_ended", "attestation_key_not_published"):
        assert f"`{code}`" in text, code


def test_the_subject_names_of_the_table_are_the_kinds_a_statement_has():
    text = section()
    for kind in att.ITEM_KINDS:
        assert f"`{kind}:" in text or kind == "upload" or kind in ("plugin", "marketplace"), kind
    assert "`plugin:SOURCE`, `marketplace:SOURCE`" in text


def test_the_other_sections_say_the_same_things():
    assert "`attestation` | since 1.43.0" in README
    assert "`spellwarden verify` (since 1.43.0) uses the same four codes" in README
    assert "Since 1.43.0 `spellwarden verify` follows the same rule." in README
    assert "spellwarden hash PATH [--json] [--write FILE]" in README
    assert "attestation-status" in README and "(`verify`)" in README


def test_no_em_dash_no_exclamation_mark_in_the_new_text():
    text = section() + CHANGELOG[:CHANGELOG.index("\n## 1.42.0")]
    assert not any(char in text for char in "\u2014\u2013!")


def test_the_changelog_entry_says_no_rule_and_no_output_changed():
    entry = CHANGELOG[CHANGELOG.index("## 1.43.0 (2026-12-21)\n"):CHANGELOG.index("\n## 1.42.0")]
    assert CHANGELOG.index("## 1.43.1 (2026-12-21)\n") < CHANGELOG.index("## 1.43.0 (2026-12-21)\n")  # 1.43.1 sits above it
    assert "No rule changes" in entry and "No change to any existing output" in entry and "70+ rules" in entry


def test_the_schemas_the_section_names_exist():
    for name in ("attestation-scan-v1", "attestation-scan-incomplete-v1", "attestation-admission-v1", "attestation-keys",
                 "attestation-status", "verify"):
        assert (ROOT / "schemas" / f"{name}.schema.json").exists(), name
        assert name in README, name

