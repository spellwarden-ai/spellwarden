"""1.45.0: the notice `archive_not_read` (an archive of a format the scanner does not open) in the reports. The Markdown report
names it under "Not judged:", between the errors and the findings in tests, a list it shares with `probe_not_judged` and
`a2a_card_not_checked`; the SARIF, Code Quality and CycloneDX reports do not change with it; the JSON and HTML reports show it as they
show every notice."""
from __future__ import annotations

import json
import re
from dataclasses import replace

import pytest
from attestation_support import TestKey, schema_problems
from homes import isolate, make_home
from html_checks import inert_problems, missing_from_html
from test_html_report import make, report_of
from verify_support import hosted, key_file, scan_statement, skill_files, statuses, verify, write_signed

from spellwarden_cli.output import FORMATS, json_out
from spellwarden_cli.output.markdown import NOT_JUDGED
from spellwarden_cli.report import NOTICE_CODES, Notice, mark_in_tests

GZIP = b"\x1f\x8b\x08\x00" + bytes(12)
PLAIN = b"\x00\x01\x02\x03"  # held as binary, and no archive format starts with these bytes
HEADING = "**Not judged:**"
SAID = "Archives the scanner does not open (1, shown, not judged): "


def notice(path: str = "skills/deploy", names: str = "skills/deploy/tools.tar.gz") -> Notice:
    return Notice("archive_not_read", path, SAID + names)


def markdown(notices=(), **more) -> str:
    return FORMATS["markdown"](report_of([make()], notices=notices, **more))


def listed(text: str) -> list[str]:
    """The lines between the heading "Not judged:" and the empty line that ends its list."""
    lines = text.split("\n")
    start = lines.index(HEADING)
    assert lines[start + 1] == ""
    return lines[start + 2:lines.index("", start + 2)]


def test_the_markdown_report_lists_it_and_only_it():
    sibling = Notice("archive_members_not_read", "skills/deploy", "Archive members listed by path only: kit.zip")
    text = markdown([sibling, notice()])
    assert listed(text) == [f"- archive_not_read `skills/deploy`: {SAID}skills/deploy/tools.tar.gz"]
    assert "archive_members_not_read" not in text and "kit.zip" not in text


def test_the_list_stands_between_the_errors_and_the_findings_in_tests():
    report = report_of([make(), make(path="tests/skills/setup/run.sh")], notices=[notice()],
                       errors=[Notice("unreadable", "AGENTS.md", "larger than 10 MiB")])
    text = FORMATS["markdown"](replace(report, findings=mark_in_tests(report.findings)))
    places = [text.index(part) for part in ("- unreadable `AGENTS.md`", HEADING, "<details>")]
    assert places == sorted(places)


def test_a_markdown_report_without_the_notice_has_no_such_list():
    """The list is the only thing the notice adds, so removing it gives the report of a run without the notice."""
    plain = markdown()
    assert HEADING not in plain
    assert markdown([notice()]).replace(f"{HEADING}\n\n{listed(markdown([notice()]))[0]}\n\n", "") == plain


def test_no_other_notice_brings_the_list():
    others = [Notice(code, "skills/deploy", "said") for code in sorted(set(NOTICE_CODES) - set(NOT_JUDGED))]
    assert HEADING not in markdown(others)


@pytest.mark.parametrize(("count", "rows"), [(25, 25), (27, 26)])
def test_more_than_25_are_counted_in_the_markdown_report(count, rows):
    lines = listed(markdown([notice(f"skills/s{n:02}") for n in range(count)]))
    assert len(lines) == rows
    assert lines[24].startswith("- archive_not_read `skills/s24`: ")
    assert lines[25:] == (["- and 2 more in the JSON report"] if count == 27 else [])


@pytest.mark.parametrize("width", [1, 7, 30, 100])
def test_a_long_list_of_names_is_cut_between_two_names_and_keeps_its_count(width):
    names = [f"{'n' * width}{n:03}.gz" for n in range(100)]
    said = SAID.replace("(1,", "(100,")
    line, = listed(markdown([Notice("archive_not_read", "skills/deploy", said + ", ".join(names))]))
    message = line.removeprefix("- archive_not_read `skills/deploy`: ")
    assert len(message) <= 200 and message.startswith(said)
    shown = message.removeprefix(said).removesuffix(", and more in the JSON report").split(", ")
    assert message.endswith(", and more in the JSON report") and shown == names[:len(shown)]
    assert len(message) + len(names[0]) + 2 > 200  # not one name fewer than fit


def test_one_name_longer_than_the_line_is_cut_in_the_name():
    line, = listed(markdown([notice(names="n" * 300 + ".gz")]))
    message = line.removeprefix("- archive_not_read `skills/deploy`: ")
    assert len(message) == 200 and message.endswith("n...")


def test_a_hostile_name_stays_inside_its_code_span():
    hostile = "a`b|<img src=x>](https://x.example)\n::error::\x07\u202e"
    line, = listed(markdown([notice(f"skills/{hostile}", f"{hostile}.gz")]))
    where, message = re.fullmatch(r"- archive_not_read ``(.*?)``: (.*)", line).groups()
    assert where == "skills/a`b|<img src=x>](https://x.example)\\n::error::\\x07\\u{202E}"
    assert "a\\`b\\|&lt;img src=x&gt;\\](https://x.example)" in message
    assert "<" not in message and "\x07" not in line and "\u202e" not in line


@pytest.mark.parametrize("name", ["sarif", "gitlab-codequality", "cyclonedx"])
def test_sarif_code_quality_and_cyclonedx_do_not_change(name):
    assert FORMATS[name](report_of([make()], notices=[notice()])) == FORMATS[name](report_of([make()]))


def test_the_json_and_html_reports_hold_it_and_the_exit_code_stays():
    report, plain = report_of([], notices=[notice()]), report_of([])
    data = json.loads(json_out.render(report))
    assert [(row["code"], row["path"], row["message"]) for row in data["notices"]] == [
        ("archive_not_read", "skills/deploy", SAID + "skills/deploy/tools.tar.gz")]
    page = FORMATS["html"](report)
    assert missing_from_html(page, data) == [] and inert_problems(page) == []
    assert report.exit_code() == plain.exit_code() == 0


# --- through the command -----------------------------------------------------------------------------------------------------

def repo_with(make_repo, base, content: bytes):
    """A repository whose skill `deploy` holds `content` in `tools.tar.gz`."""
    return make_repo(base, {**skill_files("deploy"), "skills/deploy/tools.tar.gz": content})


def scan(run_cli, target, fmt: str, *args: str, env=None) -> tuple[int, str]:
    code, out, err = run_cli(["scan", *([str(target)] if target else []), "--format", fmt, "--no-telemetry", *args], env=env)
    assert out, err
    return code, out


def archive_rows(report: dict) -> list[dict]:
    return [row for row in report["notices"] if row["code"] == "archive_not_read"]


def test_the_json_text_and_html_reports_show_the_notice_and_the_exit_code_stays(make_repo, run_cli, tmp_path):
    with_archive, without = (repo_with(make_repo, tmp_path / name, content) for name, content in (("a", GZIP), ("b", PLAIN)))
    code, out = scan(run_cli, with_archive, "json", "--fail-on", "low")
    plain_code, plain_out = scan(run_cli, without, "json", "--fail-on", "low")
    report, plain = json.loads(out), json.loads(plain_out)
    row, = archive_rows(report)
    assert (row["path"], row["message"]) == ("skills/deploy", SAID + "skills/deploy/tools.tar.gz")
    assert archive_rows(plain) == [] and code == plain_code
    assert {**report, "notices": [], "verdicts": []} == {**plain, "notices": [], "verdicts": []}  # the findings and all the rest
    assert [one["verdicts"][0]["read_in_full"] for one in (report, plain)] == [False, True]
    assert scan(run_cli, with_archive, "json")[0] == 0
    for fmt in ("text", "html", "markdown"):
        shown = scan(run_cli, with_archive, fmt)[1]
        assert "archive_not_read" in shown and "tools.tar.gz" in shown, fmt


def test_the_scan_statement_carries_the_code(make_repo, run_cli, tmp_path):
    item, plain = (scan_statement(run_cli, repo_with(make_repo, tmp_path / name, content), tmp_path)
                   for name, content in (("a", GZIP), ("b", PLAIN)))
    assert schema_problems(item) == [] and item["predicateType"] == plain["predicateType"]
    assert item["predicateType"].endswith("/scan/v1")
    (row,), (plain_row,) = item["predicate"]["items"], plain["predicate"]["items"]
    assert row["notices"] == [{"code": "archive_not_read", "class": "content"}]
    assert row["result"] == plain_row["result"]


def test_verify_keeps_its_answer_and_names_the_code(make_repo, run_cli, tmp_path):
    key, answers = TestKey(), []
    for name, content in (("a", GZIP), ("b", PLAIN)):
        repo, directory = repo_with(make_repo, tmp_path / name / "repo", content), tmp_path / name / "attestations"
        write_signed(directory, hosted(scan_statement(run_cli, repo, tmp_path)), key)
        answers.append(verify(run_cli, repo, directory, key_file(tmp_path, key)))
    (code, report), (plain_code, plain) = answers
    assert code == plain_code and statuses(report) == statuses(plain) == {"skills/deploy": "verified"}
    said, plain_said = ([row["message"] for row in answer["items"][0]["notices"] if row["code"] == "content_not_judged"]
                        for answer in (report, plain))
    assert len(said) == 1 and "archive_not_read" in said[0]
    assert plain_said == []


def test_a_workstation_scan_shows_it(run_cli, tmp_path, monkeypatch):
    home = make_home(tmp_path, "linux")
    env = isolate(monkeypatch, home, "linux")
    (home / ".claude" / "skills" / "deploy" / "tools.tar.gz").write_bytes(GZIP)
    row, = archive_rows(json.loads(scan(run_cli, None, "json", "--user", env=env)[1]))
    assert (row["path"], row["message"]) == ("~/.claude/skills/deploy", SAID + "~/.claude/skills/deploy/tools.tar.gz")
    assert "archive_not_read" in scan(run_cli, None, "text", "--user", env=env)[1]


def test_an_instruction_file_shows_it(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {".cursor/rules/x.mdc": GZIP})
    row, = archive_rows(json.loads(scan(run_cli, repo, "json")[1]))
    assert (row["path"], row["message"]) == (".cursor/rules/x.mdc", SAID + ".cursor/rules/x.mdc")
    assert f"- archive_not_read `.cursor/rules/x.mdc`: {SAID}.cursor/rules/x.mdc" in scan(run_cli, repo, "markdown")[1]


def test_a_disguised_archive_is_still_unreadable(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {**skill_files("deploy"), "skills/deploy/notes.txt": GZIP})
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry"])
    report = json.loads(out)
    assert code == 2, err
    assert [(row["code"], row["path"]) for row in report["errors"]] == [("unreadable", "skills/deploy/notes.txt")]
    assert "archive_not_read" not in [row["code"] for row in report["notices"]]
