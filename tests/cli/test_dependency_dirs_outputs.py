"""2.3.0: the notice `dependency_dir_skipped`, which names the dependency folders a scan left out: its words, and how each output
shows it. Every output has it once. GitLab Code Quality gives it a check of its own only where it is the only thing to say, so an
issue that was there without it keeps its name and its fingerprint; the Markdown report cuts a long line between two names."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import jsonschema
import pytest
from html_checks import inert_problems, missing_from_html
from test_archive_not_read_reports import listed
from test_html_report import make, report_of
from test_outputs import sarif_validator

from spellwarden_cli import connected, dependency_folders, escape, report as report_module
from spellwarden_cli.nested_repositories import named
from spellwarden_cli.output import FORMATS, attestation, codequality
from spellwarden_cli.report import Notice

SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
CODE = "dependency_dir_skipped"
CHECK = "spellwarden-dependency-folders"
ONE = ("1 dependency folder was not read (`--dependency-folders`, or `dependency_folders: true` in .spellwarden/config.yml, "
       "reads it): ")
THREE = ("3 dependency folders were not read (`--dependency-folders`, or `dependency_folders: true` in .spellwarden/config.yml, "
         "reads them): ")
USER = "(`spellwarden scan --dependency-folders FOLDER` reads one by itself): "
MORE = ", and more in the JSON report"
NONE_NAMED = ": named in the JSON report"


def skipped(*folders: str, partly=frozenset(), user: bool = False) -> Notice:
    notice = dependency_folders.skipped_notice(folders, partly, user=user)
    assert notice is not None
    return notice


def names_of(message: str) -> str:
    return message.partition("): ")[2]


def issues(*notices: Notice, findings=()) -> list[dict]:
    return json.loads(FORMATS["gitlab-codequality"](report_of(findings, notices=notices)))


def line_of(notice: Notice) -> str:
    """The notice's message as the Markdown report shows it, with the escapes taken out again."""
    line, = listed(FORMATS["markdown"](report_of([make()], notices=[notice])))
    assert line.startswith(f"- {CODE}: ")
    text = line.removeprefix(f"- {CODE}: ").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    return re.sub(r"\\([^\w\s]|_)", r"\1", text)


# --- the words ---------------------------------------------------------------------------------------------------------------

def test_the_message_for_one_folder_and_for_several():
    assert dependency_folders.skipped_notice([], frozenset(), user=False) is None
    assert dependency_folders.skipped_notice([], frozenset(), user=True) is None
    assert skipped("node_modules") == Notice(CODE, "", ONE + "node_modules")
    three = ("a/node_modules", "b/.venv", "c/venv")
    assert skipped(*three) == Notice(CODE, "", THREE + "a/node_modules, b/.venv, c/venv")
    user_one, user_three = f"1 dependency folder was not read {USER}", f"3 dependency folders were not read {USER}"
    assert skipped("node_modules", user=True) == Notice(CODE, "", user_one + "node_modules")
    assert skipped(*three, user=True) == Notice(CODE, "", user_three + "a/node_modules, b/.venv, c/venv")
    assert [len(words) for words in (ONE, THREE, user_one, user_three)] == [127, 131, 103, 105]


@pytest.mark.parametrize(("count", "end"), [(50, ""), (51, ", and 1 more"), (60, ", and 10 more"), (1234, ", and 1,184 more")])
def test_the_folders_are_sorted_and_fifty_are_named(count, end):
    folders = [f"p{number:04}/node_modules" for number in range(count)]
    message = skipped(*reversed(folders), folders[0]).message  # in any order, and one of them twice
    assert message.startswith(f"{count:,} dependency folders were not read (")
    assert names_of(message) == ", ".join(folders[:50]) + end
    assert dependency_folders.NAMED_MAX == 50


def test_the_folders_can_come_from_an_iterator_and_a_folder_given_twice_is_one():
    assert dependency_folders.skipped_notice(iter(["venv", "venv"]), (), user=False) == skipped("venv")


def test_a_folder_read_in_part_says_so():
    message = skipped("a b/venv", "c/.venv", "d/venv", partly={"a b/venv", "d/venv", "elsewhere/venv"}).message
    assert message == THREE + "'a b/venv' (in part), c/.venv, d/venv (in part)"


@pytest.mark.parametrize(("folder", "shown"), [
    ("a b/node_modules", "'a b/node_modules'"),
    ("a\nb/node_modules", "'a\\nb/node_modules'"),
    ("a'b/node_modules", "\"a'b/node_modules\""),
    ("a, b/node_modules", "'a, b/node_modules'"),
    ("~/.claude/rules/node_modules", "'~/.claude/rules/node_modules'"),
    ("n" * 120 + "/venv", "n" * 100 + "..."),
])
def test_a_name_that_is_not_plain_is_quoted(folder, shown):
    assert skipped(folder).message == ONE + shown


# --- the lists of codes ------------------------------------------------------------------------------------------------------

def test_the_code_stands_in_the_lists_of_every_output_and_is_uploaded():
    codes = report_module.NOTICE_CODES
    assert codes.count(CODE) == 1 and codes[codes.index(CODE) - 1] == "dependency_folder"
    assert report_module.EVERY_OUTPUT_NOTICES.count(CODE) == 1
    for other in (attestation.REMOTE_NOTICES, attestation.OUTPUT_NOTICES, connected.LOCAL_NOTICES,
                  report_module.ADVISORY_NOTICES, report_module.DELEGATION_NOTICES):
        assert CODE not in other


# --- GitLab Code Quality -----------------------------------------------------------------------------------------------------

def test_code_quality_has_a_check_of_its_own_only_for_this_notice_alone():
    notice = skipped("a b/node_modules")
    assert codequality.DEPENDENCY_FOLDERS_CHECK == CHECK
    assert issues(notice) == [{
        "description": escape.codequality(notice.message), "check_name": CHECK, "severity": "info",
        "fingerprint": hashlib.sha256(CHECK.encode()).hexdigest(), "location": {"path": "", "lines": {"begin": 1}}}]


def test_code_quality_adds_a_line_to_the_first_finding():
    findings, notice = [make(), make("SW-CFG-003", ".mcp.json", 4, "npx some-server")], skipped("node_modules")
    first, *rest = issues(findings=findings)
    first["description"] += "\n" + escape.codequality(notice.message)
    assert issues(notice, findings=findings) == [first, *rest] and len(rest) == 1


@pytest.mark.parametrize(("other", "check"), [("probe_not_judged", "spellwarden-probe"),
                                              ("a2a_policy_missing", "spellwarden-delegation"),
                                              ("advisories_live", "spellwarden-advisories")])
def test_code_quality_keeps_the_check_and_the_fingerprint_beside_another_notice(other, check):
    beside, notice = Notice(other, "", "said by another check"), skipped("node_modules")
    (before,), (after,) = issues(beside), issues(beside, notice)
    assert before["check_name"] == check
    assert {**after, "description": ""} == {**before, "description": ""}
    assert sorted(after["description"].split("\n")) == sorted([before["description"], escape.codequality(notice.message)])


# --- Markdown ----------------------------------------------------------------------------------------------------------------

def test_the_markdown_line_has_no_empty_path():
    others = [Notice("archive_not_read", "skills/deploy", "Archives the scanner does not open (1, shown, not judged): kit.gz"),
              Notice("probe_not_judged", "mcp:files", "2 of 9 tools were not judged")]
    notice = skipped("a/node_modules", "b/.venv", "c/venv")
    before = listed(FORMATS["markdown"](report_of([make()], notices=others)))
    after = listed(FORMATS["markdown"](report_of([make()], notices=[*others, notice])))
    line, = [row for row in after if row not in before]
    assert line == f"- {CODE}: {escape.markdown(notice.message)}"
    assert [row for row in after if row != line] == before and len(before) == 2


def test_the_markdown_line_names_the_folders_that_fit():
    folders = [f"pp{number:02}/.venv" for number in range(12)]
    message, line = skipped(*folders).message, line_of(skipped(*folders))
    assert {len(folder) for folder in folders} == {10} and len(message) > 200
    shown = names_of(line).removesuffix(MORE).split(", ")
    assert line.endswith(MORE) and shown and shown == folders[:len(shown)]
    assert len(line) <= 200 < len(line) + len(folders[0]) + 2  # not one name fewer than fit


def test_the_markdown_line_is_whole_up_to_200_characters():
    for width in (200, 201):
        notice = skipped("n" * (width - len(ONE)))
        assert len(notice.message) == width
        assert line_of(notice) == (notice.message if width == 200 else ONE.removesuffix(": ") + NONE_NAMED)


@pytest.mark.parametrize("folders", [
    [f"{letter * 36}/venv" for letter in "abc"],  # 41 characters each
    ["n" * 100],
    ["n" * 120],
    ["a, " * 40 + "/venv"],  # quoted, and cut without its closing mark
    ["a, " * 40 + "/venv", "b c/venv"],  # the next mark in the message opens the name behind it
    ["\\', " * 40 + '"/venv', "b c/venv"],
])
def test_the_markdown_line_names_none_where_the_first_does_not_fit(folders):
    message = skipped(*folders).message
    assert line_of(skipped(*folders)) == message.partition("): ")[0] + ")" + NONE_NAMED


@pytest.mark.parametrize(("folders", "kept"), [
    (["a/venv", "b, c, d, e, f, g, h, i, j, k, l/venv", "n" * 50], "a/venv"),  # the cut would fall inside the quoted name
    (["a, b/venv", "c" * 90], "'a, b/venv'"),
    (["a', \", b/venv", "c" * 90], "'a\\', \", b/venv'"),
    (["a/venv", "b, " * 40, "c d/venv"], "a/venv"),
    (["a): b, c/venv", "d" * 90], "'a): b, c/venv'"),
    (["a b/venv", "c" * 90], "'a b/venv' (in part)"),
])
def test_the_markdown_line_is_cut_between_two_names(folders, kept):
    notice = skipped(*folders, partly={"a b/venv"})
    assert line_of(notice) == notice.message.partition("): ")[0] + "): " + kept + MORE


@pytest.mark.parametrize("user", [False, True])
def test_the_markdown_line_never_ends_in_half_a_name(user):
    """Names of every length around the cut, plain and quoted: what is shown is always the first names as `named` writes them."""
    for width in range(1, 110):
        for middle in ("b" * width, "b, " * (width // 3) + "b", "'\", " * (width // 4) + "b"):
            folders = sorted({"a/venv", middle, "c d/venv", "e" * 80})
            notice = skipped(*folders, user=user)
            line, start = line_of(notice), notice.message.partition("): ")[0] + ")"
            whole = [f"{start}: {', '.join(map(named, folders[:count]))}{MORE}" for count in range(1, len(folders))]
            fits = [one for one in whole if len(one) <= 200]
            assert line == (fits[-1] if fits else start + NONE_NAMED), folders


# --- every format ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["text", "json", "sarif", "html", "cyclonedx"])
def test_every_format_shows_the_notice_once(name):
    notice = skipped("a/node_modules", "b/.venv", "c/venv")
    report = report_of([make()], notices=[notice])
    text = FORMATS[name](report)
    assert text.count("3 dependency folders were not read") == 1
    if name == "json":
        data = json.loads(text)
        jsonschema.validate(data, SCHEMA)
        assert data["notices"] == [{"code": CODE, "path": "", "message": notice.message}]
    elif name == "sarif":
        document = json.loads(text)
        sarif_validator().validate(document)
        said, = document["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        assert said["level"] == "note" and said["message"]["text"] == notice.message
    elif name == "html":
        assert missing_from_html(text, json.loads(FORMATS["json"](report))) == [] and inert_problems(text) == []
    elif name == "cyclonedx":
        held = [row for row in json.loads(text)["metadata"]["properties"] if row["name"].endswith(CODE)]
        assert [row["value"] for row in held] == [notice.message]
    else:
        assert CODE in text
    assert report.exit_code() == report_of([make()]).exit_code()


def test_the_notice_on_unclean_text_names_its_own_check():
    text = Notice("text_not_clean_utf8", "", "Not clean UTF-8, judged in repaired readings too, save as UTF-8 (1 file): skills/x/SKILL.md")
    for notices in ([text], [text, skipped("node_modules")], [skipped("node_modules"), text]):
        issue, = issues(*notices)
        assert (issue["check_name"], issue["severity"]) == ("spellwarden-text", "info")
    issue, = issues(text, Notice("reference_not_judged", "", "one"))
    assert issue["check_name"] == codequality.PROBE_CHECK
