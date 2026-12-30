"""The three formats a CI signer reads (`attestation-predicate`, `attestation-type`, `attestation-subjects`): parts of the one
statement a run builds, so they always agree with the format `attestation`; when none of them is written; what the command says;
the refusals; and that a run without them prints what it printed."""
from __future__ import annotations

import copy
import dataclasses
import json
import os
import re

import pytest
from test_attestation_output import GOLDEN, RECORDER, fixture_reports
from verify_support import AS_OF, skill_files

from spellwarden_scan import attestation as att
from spellwarden_scan import jcs_canonicalize

from spellwarden_cli.output import FORMATS
from spellwarden_cli.output import attestation as output

pytestmark = pytest.mark.usefixtures("fails_at_high")

FOUR = ("attestation", "attestation-predicate", "attestation-type", "attestation-subjects")
SUBJECT_LINE = re.compile(r"[0-9a-f]{64}  \S.*")
INSECURE = {".mcp.json": json.dumps({"mcpServers": {"plain": {"url": "http://plain.example.com/mcp"}}})}
UNIDENTIFIED = ".mcp.json#plain has no stable digest (insecure), so the attestation does not cover it."


def written(run_cli, repo, directory, *formats: str, args=()):
    """`(exit code, {format: bytes or None}, stderr lines)` of a scan that writes each of `formats`, in that order, to a file."""
    asked: list[str] = []
    for fmt in formats:
        (directory / fmt).unlink(missing_ok=True)
        asked += ["--format", fmt, "--output", str(directory / fmt)]
    code, _out, err = run_cli(["scan", str(repo), "--no-telemetry", "--as-of", AS_OF, *asked, *args])
    files = {fmt: (directory / fmt).read_bytes() if (directory / fmt).exists() else None for fmt in formats}
    return code, files, err.splitlines()


def plain_code(run_cli, repo) -> int:
    return run_cli(["scan", str(repo), "--no-telemetry", "--as-of", AS_OF])[0]


def subjects_text(statement: dict) -> str:
    return "".join(f"{subject['digest']['sha256']}  {subject['name']}\n" for subject in statement["subject"])


def assert_parts_of(statement: dict, files: dict) -> None:
    assert files["attestation-predicate"] == jcs_canonicalize(statement["predicate"])
    assert files["attestation-type"] == (statement["predicateType"] + "\n").encode("utf-8")
    assert files["attestation-subjects"] == subjects_text(statement).encode("utf-8")


def said(lines: list[str], code: str) -> list[str]:
    return [line for line in lines if line.startswith(f"spellwarden: {code}: ")]


@pytest.fixture
def two_skills(make_repo, tmp_path):
    return make_repo(tmp_path / "repo", skill_files("deploy", "notes"))


@pytest.fixture
def builds(monkeypatch):
    """The statements the command built, in order, each made by the real `attestation.build`."""
    made: list[output.Built] = []
    real = output.build

    def counted(*args, **kwargs):
        made.append(real(*args, **kwargs))
        return made[-1]

    monkeypatch.setattr(output, "build", counted)
    return made


def test_the_command_and_the_writer_name_the_same_four_formats():
    assert output.STATEMENT_FORMATS == FOUR
    assert [fmt for fmt in FORMATS if fmt.startswith("attestation")] == list(FOUR)


def test_the_help_and_the_unknown_format_error_name_the_three(run_cli):
    code, out, _err = run_cli(["scan", "--help"])
    assert code == 0 and all(re.search(rf"\b{fmt}\b(?!-)", re.sub(r"-\s+", "-", out)) for fmt in FOUR)
    code, _out, err = run_cli(["scan", "--format", "attestation-digest"])
    assert code == 2 and f"is not one of {', '.join(sorted(FORMATS))}" in err
    assert all(f"{fmt}, " in err for fmt in FOUR)


# --- the four agree ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("source", RECORDER.roots())
def test_the_formats_agree_with_the_statement_for_every_fixture(source, tmp_path, run_cli):
    repo = fixture_reports.build_repo(source, tmp_path / "repo")
    code, files, lines = written(run_cli, repo, tmp_path, *FOUR)
    assert code == plain_code(run_cli, repo), lines
    if files["attestation"] is None:
        assert set(files.values()) == {None} and len(said(lines, "attestation_no_subjects")) == 1
        return
    statement = json.loads(files["attestation"])
    assert json.loads(files["attestation-predicate"]) == statement["predicate"]
    assert_parts_of(statement, files)
    assert (files["attestation-type"] == b"https://spellwarden.ai/attestations/scan/v1\n") == (code != 2)


@pytest.mark.parametrize("fmt", FOUR)
def test_each_format_can_be_asked_for_alone(fmt, two_skills, tmp_path, run_cli, builds):
    code, files, lines = written(run_cli, two_skills, tmp_path, fmt)
    assert code == 0, lines
    (built,) = builds
    assert files[fmt] == output.text_of(built, fmt).encode("utf-8") and files[fmt]
    assert [row["name"] for row in built.statement["subject"]] == ["skill:skills/deploy", "skill:skills/notes"]


@pytest.mark.parametrize("on_stdout", FOUR)
def test_the_order_of_the_formats_does_not_matter_and_one_may_go_to_stdout(on_stdout, two_skills, tmp_path, run_cli, builds):
    asked: list[str] = []
    for fmt in reversed(FOUR):
        asked += ["--format", fmt] if fmt == on_stdout else ["--format", fmt, "--output", str(tmp_path / fmt)]
    code, out, err = run_cli(["scan", str(two_skills), "--no-telemetry", "--as-of", AS_OF, *asked])
    assert code == 0, err
    files = {fmt: out.encode("utf-8") if fmt == on_stdout else (tmp_path / fmt).read_bytes() for fmt in FOUR}
    statement = json.loads(files["attestation"])
    assert_parts_of(statement, files)
    assert len(builds) == 1 and statement == builds[0].statement
    assert not (tmp_path / on_stdout).exists() and f"wrote the {on_stdout} report" not in err


def test_the_statement_is_built_once(two_skills, tmp_path, run_cli, builds):
    _code, files, _lines = written(run_cli, two_skills, tmp_path, "attestation-type", "json", "attestation", "attestation-subjects",
                                   "text", "attestation-predicate")
    assert len(builds) == 1 and None not in files.values()
    times = {json.loads(files["attestation"])["predicate"]["scanned_at"], json.loads(files["attestation-predicate"])["scanned_at"]}
    assert times == {builds[0].statement["predicate"]["scanned_at"]}


@pytest.mark.parametrize("fmt", FOUR)
def test_a_format_rendered_from_a_report_is_the_text_of_its_statement(fmt, two_skills, tmp_path, run_cli, monkeypatch):
    from spellwarden_cli import run

    reports = []
    real = run.scan
    monkeypatch.setattr(run, "scan", lambda options: reports.append((options, real(options))) or reports[-1][1])
    written(run_cli, two_skills, tmp_path, fmt)
    ((options, report),) = reports
    assert options.attestation is True
    when = "2026-12-21T10:00:00Z"
    text = FORMATS[fmt](report, scanned_at=when)
    assert text == output.text_of(output.build(report, scanned_at=when), fmt)


# --- what is written, and when nothing is -----------------------------------------------------------------------------------

def test_an_incomplete_scan_writes_the_incomplete_type_and_keeps_exit_2(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {**skill_files("big"), "skills/big/data.txt": b"a" * (10 * 1024 * 1024 + 1)})
    code, files, lines = written(run_cli, repo, tmp_path, *FOUR)
    assert code == 2
    assert files["attestation-type"] == b"https://spellwarden.ai/attestations/scan-incomplete/v1\n"
    assert json.loads(files["attestation"])["predicateType"] == att.SCAN_INCOMPLETE_PREDICATE_TYPE
    assert json.loads(files["attestation-predicate"])["items"][0]["result"] == "incomplete"
    assert len(said(lines, "attestation_incomplete_type")) == 1


@pytest.mark.parametrize("quiet", [(), ("--quiet",)])
def test_above_the_limit_none_of_the_four_is_written(quiet, make_repo, run_cli, tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "repo", skill_files("a", "b", "c"))
    plain = plain_code(run_cli, repo)
    monkeypatch.setattr(att, "SUBJECTS_MAX", 2)
    code, files, lines = written(run_cli, repo, tmp_path, "attestation-type", "json", "attestation", "attestation-predicate",
                                 "attestation-subjects", args=quiet)
    assert code == plain and json.loads(files["json"])["exit_code"] == plain
    assert [files[fmt] for fmt in FOUR] == [None] * 4
    assert len(said(lines, "attestation_too_many_subjects")) == 1
    assert not any("wrote the attestation" in line for line in lines)


@pytest.mark.parametrize("quiet", [(), ("--quiet",)])
def test_a_file_of_an_earlier_run_is_removed_when_nothing_is_written(quiet, make_repo, run_cli, tmp_path, monkeypatch):
    """Left there, the next step would sign it as this run's. A directory at the path is no statement and stays."""
    repo = make_repo(tmp_path / "repo", skill_files("a", "b", "c"))
    monkeypatch.setattr(att, "SUBJECTS_MAX", 2)
    asked: list[str] = []
    for fmt in FOUR:
        (tmp_path / fmt).write_bytes(b"earlier")
        asked += ["--format", fmt, "--output", str(tmp_path / fmt)]
    code, _out, err = run_cli(["scan", str(repo), "--no-telemetry", "--as-of", AS_OF, *quiet, *asked])
    assert code == 0 and "attestation_too_many_subjects" in err
    assert not [fmt for fmt in FOUR if (tmp_path / fmt).exists()]
    assert len(said(err.splitlines(), "attestation_file_removed")) == len(FOUR)
    (tmp_path / "attestation").mkdir()
    code, _out, err = run_cli(["scan", str(repo), "--no-telemetry", "--as-of", AS_OF,
                               "--format", "attestation", "--output", str(tmp_path / "attestation")])
    assert code == 0 and (tmp_path / "attestation").is_dir() and "attestation_file_removed" not in err


def test_with_no_item_none_is_written(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", INSECURE)
    plain = plain_code(run_cli, repo)
    code, files, lines = written(run_cli, repo, tmp_path, *FOUR, "json")
    assert code == plain and files.pop("json") is not None and set(files.values()) == {None}
    assert len(said(lines, "attestation_no_subjects")) == 1
    assert said(lines, "attestation_unidentified") == [f"spellwarden: attestation_unidentified: {UNIDENTIFIED}"]


# --- what the command says --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("order", [FOUR, tuple(reversed(FOUR)), FOUR[1:]])
def test_the_messages_are_printed_once_and_quiet_leaves_them_out(order, make_repo, run_cli, tmp_path):
    files = {**skill_files("a", "big"), **INSECURE, "skills/big/data.txt": b"a" * (10 * 1024 * 1024 + 1)}
    repo = make_repo(tmp_path / "repo", files)
    code, _files, lines = written(run_cli, repo, tmp_path, *order)
    incomplete = "spellwarden: attestation_incomplete_type: " + output.INCOMPLETE_TYPE.format(
        type="https://spellwarden.ai/attestations/scan-incomplete/v1")
    wrote = "spellwarden: attestation_written: " + output.WRITTEN.format(file=tmp_path / "attestation", n=2, m=1)
    shared = [incomplete, f"spellwarden: attestation_unidentified: {UNIDENTIFIED}"]
    # the shared lines follow the first file; the line about the statement's own file is there when that file was asked for
    first = [wrote, *shared] if order[0] == "attestation" else [*shared, wrote] if "attestation" in order else shared
    assert code == 2 and lines == [*first, *(f"spellwarden: wrote the {fmt} report to {tmp_path / fmt}" for fmt in order)]
    code, files, lines = written(run_cli, repo, tmp_path, *order, args=("--quiet",))
    assert code == 2 and lines == [] and None not in files.values()


@pytest.mark.parametrize("empty", [False, True])
def test_the_statement_alone_asked_for_twice_says_everything_for_each_file(empty, make_repo, run_cli, tmp_path):
    """As 1.44.0 did: only a run that also asks for a part of the statement says it once."""
    repo = make_repo(tmp_path / "repo", {**({} if empty else skill_files("a")), **INSECURE})
    twice = [part for name in ("one", "two") for part in ("--format", "attestation", "--output", str(tmp_path / name))]
    lines = run_cli(["scan", str(repo), "--no-telemetry", "--as-of", AS_OF, *twice])[2].splitlines()
    assert len(said(lines, "attestation_unidentified")) == 2
    assert len(said(lines, "attestation_no_subjects")) == (2 if empty else 0)
    assert (tmp_path / "one").exists() is (tmp_path / "two").exists() is (not empty)
    if not empty:
        one, two = (re.sub(rb'"\d{4}-\d\d-\d\dT[^"]{1,40}"', b'""', (tmp_path / name).read_bytes()) for name in ("one", "two"))  # each says when it was written
        assert one == two


@pytest.mark.parametrize("fmt", FOUR)
@pytest.mark.parametrize(("flag", "words"), [("--user", "scans a repository and cannot be used with --user"),
                                             ("--staged", "describes the files of a commit and cannot be used with --staged")])
def test_the_formats_are_refused_for_a_workstation_and_for_the_index(flag, words, fmt, tmp_path, run_cli):
    target = tmp_path / "out"
    later = [other for other in FOUR if other != fmt][0]  # the message names the first of the four that was given
    code, out, err = run_cli(["scan", flag, "--format", "json", "--output", str(tmp_path / "json"), "--format", fmt, "--output",
                              str(target), "--format", later, "--output", str(tmp_path / "later")])
    assert (code, out, err.splitlines()) == (2, "", [f"spellwarden: --format {fmt} {words}"])
    assert list(tmp_path.iterdir()) == []


# --- the subjects file ------------------------------------------------------------------------------------------------------

def test_the_subjects_file_is_sha256sum_text_with_lf_only(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", skill_files("deploy", "two words", "zażółć"))
    _code, files, _lines = written(run_cli, repo, tmp_path, "attestation-subjects")
    raw = files["attestation-subjects"]
    assert b"\r" not in raw and raw.endswith(b"\n") and not raw.endswith(b"\n\n")
    lines = raw.decode("utf-8").split("\n")[:-1]
    assert all(SUBJECT_LINE.fullmatch(line) for line in lines)
    assert [line[66:] for line in lines] == ["skill:skills/deploy", "skill:skills/two words", "skill:skills/zażółć"]


def with_first_name(built: output.Built, name: str) -> output.Built:
    statement = copy.deepcopy(built.statement)
    statement["subject"][0]["name"] = name
    return dataclasses.replace(built, statement=statement)


@pytest.mark.parametrize("name", ["skill:a\nb", "skill:a\rb", "skill:a\r\n" + "0" * 64 + "  skill:b", "skill:a\n"])
def test_a_name_with_a_line_break_is_refused(name):
    built = output.Built({"subject": [{"name": "skill:a", "digest": {"sha256": "a" * 64}}], "predicate": {}, "predicateType": "t"},
                         "{}", 1, (), False)
    assert output.text_of(built, "attestation-subjects") == "a" * 64 + "  skill:a\n"
    with pytest.raises(ValueError, match="line break"):
        output.text_of(with_first_name(built, name), "attestation-subjects")


def test_a_name_that_is_not_one_of_the_four_has_no_text():
    with pytest.raises(KeyError):
        output.text_of(output.Built({}, "", 0, (), False), "json")


def test_a_refused_name_writes_none_of_the_four_and_ends_as_an_internal_error(two_skills, run_cli, tmp_path, monkeypatch):
    real = output.build
    monkeypatch.setattr(output, "build", lambda *args, **kwargs: with_first_name(real(*args, **kwargs), "skill:a\nskill:b"))
    code, files, lines = written(run_cli, two_skills, tmp_path, "json", *FOUR)
    assert code == 2
    assert len(lines) == 1 and lines[0].startswith("spellwarden: internal error: ValueError: ")
    assert json.loads(files.pop("json"))["exit_code"] == 0 and set(files.values()) == {None}


# --- a run without them -----------------------------------------------------------------------------------------------------

@pytest.mark.usefixtures("weighed_as_1_49_0")  # 2.0.0 lowered some severities (tests/weights_1_49_0.py)
def test_a_run_without_them_is_what_it_was(monkeypatch):
    def refused(*_args, **_kwargs):
        raise AssertionError("a run that asks for no statement built one")

    monkeypatch.setattr(output, "build", refused)
    assert RECORDER.report_digests() == GOLDEN


def test_a_report_this_run_wrote_to_the_same_path_is_not_removed(make_repo, run_cli, tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "repo", skill_files("a", "b", "c"))
    monkeypatch.setattr(att, "SUBJECTS_MAX", 2)
    both = str(tmp_path / "out.json")
    code, _out, err = run_cli(["scan", str(repo), "--no-telemetry", "--as-of", AS_OF, "--format", "json", "--output", both,
                               "--format", "attestation", "--output", both])
    assert code == 0 and "attestation_file_removed" not in err
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["exit_code"] == 0


def test_an_earlier_file_that_cannot_be_removed_is_an_ordinary_error(make_repo, run_cli, tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "repo", skill_files("a", "b", "c"))
    monkeypatch.setattr(att, "SUBJECTS_MAX", 2)
    earlier = tmp_path / "earlier.json"
    earlier.write_bytes(b"earlier")
    real = os.unlink

    def refuse(path, *args, **kwargs):
        if str(path) == str(earlier):
            raise PermissionError(13, "no")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", refuse)
    code, _out, err = run_cli(["scan", str(repo), "--no-telemetry", "--as-of", AS_OF, "--format", "attestation", "--output",
                               str(earlier)])
    assert code == 2 and "cannot remove" in err and "internal error" not in err
