"""The README and the changelog on runtime traces (runtime traces spec 4.8, 11.3): the section names the command and
every dialect, record kind and content kind the code has, the command list carries the command's usage line, the
1.7.0 entry says that scan results, exports and rules are 1.6.0's, and the new text holds no dash characters and no
exclamation marks."""
from __future__ import annotations

from dataclasses import fields
from pathlib import Path

from spellwarden_scan.otel import CONTENT_KINDS, DIALECTS, RECORD_KINDS, OTEL_NAMES, Record

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
USAGE = "spellwarden otel normalise PATH --signal traces|logs [--encoding auto|protobuf|json] [--content] [--max-records N] [--max-bytes N]"


def section() -> str:
    start = README.index("## What Spellwarden keeps from your telemetry")
    return README[start:README.index("## Versions", start)]


def entry() -> str:
    return CHANGELOG[CHANGELOG.index("## 1.7.0"):CHANGELOG.index("## 1.6.0")]


def test_the_section_shows_the_command_and_the_tables():
    text = section()
    assert USAGE in text
    for name in DIALECTS + RECORD_KINDS + CONTENT_KINDS:
        assert f"`{name}`" in text, name
    for name in ("DIALECTS", "RECORD_KINDS", "CONTENT_KINDS", "DEFAULT_LIMITS", "Record", "ResourceInfo"):
        assert f"`{name}`" in text, name


def test_the_section_names_the_hosted_endpoint_now_that_it_is_live():
    # The hosted receiver passed its production check on 2026-10-29 (code runtime traces spec, section 18), so the
    # section names it; the 1.7.0 entry, released before it, still does not.
    text = section()
    assert "`https://otel.spellwarden.ai`" in text
    assert "`/v1/traces` and `/v1/logs`" in text and "`x-api-key`" in text
    assert "will accept" not in text
    assert "otel.spellwarden.ai" not in entry()


def test_the_command_list_has_the_usage_line():
    commands = README[README.index("## The `spellwarden` command"):README.index("### What a scan reads")]
    assert USAGE in commands


def test_the_changelog_has_the_1_7_0_entry_above_1_6_0():
    assert CHANGELOG.index("## 1.7.0") < CHANGELOG.index("## 1.6.0")
    text = entry()
    for name in OTEL_NAMES:
        assert f"`{name}`" in text, name
    for phrase in ("spellwarden otel normalise", "those of 1.6.0", "2026.10.6", "opentelemetry-proto"):
        assert phrase in text, phrase


def test_the_new_text_has_no_dash_characters_and_no_exclamation_marks():
    for text in (section(), entry()):
        assert "–" not in text and "—" not in text and "!" not in text


def a2a_entry() -> str:
    """The section agent-to-agent calls came with: `Unreleased` until the release gives it its number."""
    heading = "\n## 1.47.0 (" if "\n## 1.47.0 (" in CHANGELOG else "\n## Unreleased\n"
    start = CHANGELOG.index(heading)
    return CHANGELOG[start:CHANGELOG.index("\n## ", start + len(heading))]


def test_the_section_names_the_fields_of_a_delegation_record():
    text = section()
    names = [field.name for field in fields(Record) if field.name.startswith("a2a_")] + ["agent_id", "agent_version"]
    assert len(names) == 10
    for name in names:
        assert f"`{name}`" in text, name
    delegation = next(line for line in text.split("\n") if line.startswith("- **More fields of a `delegation` record**"))
    for phrase in ("appears more than once", "as sent", "an agent id that is shaped like an email address is replaced by a hash"):
        assert phrase in delegation, phrase
    assert "the span that called the gateway" not in text


def test_the_changelog_says_which_spans_change():
    text = a2a_entry()
    for name in ("openinference.span.kind", "a2a.method.name", "kong.a2a.operation", "delegation"):
        assert f"`{name}`" in text, name
    assert not any(char in text for char in "\u2014\u2013!")
