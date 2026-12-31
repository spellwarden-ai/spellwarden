"""The upload carries the notice `dependency_dir_skipped`: in the results upload of a connected scan as one more entry of
`report.notices`, masked and cut like every message, and in the workstation upload as its code with an empty path. No body has
a new field."""
from __future__ import annotations

from pathlib import Path

import pytest
from conftest import credential, scan_json, write_tree
from homes import isolate, make_home
from test_connected_upload import (DROPPED_BY_THE_SERVER, LIMITS, env_of, normalised, notice, posts, repo_of, report_dict,
                                   serve, unlisted_fields, validate_fields)
from test_workstation import answered, upload_env

from spellwarden_cli import connected

CODE = "dependency_dir_skipped"
OPTION = "`--dependency-folders`, or `dependency_folders: true` in .spellwarden/config.yml, reads"
KIT = {"web/node_modules/kit/a.js": "let a = 1;\n"}
IGNORE = {".gitignore": "node_modules/\n"}


def sent(run_cli, fake, at: Path) -> tuple[dict, dict]:
    """The JSON report of a connected scan of `at`, and the one body it uploaded."""
    fake.requests.clear()
    fake._answers.clear()
    serve(fake)
    code, report, _, err = scan_json(run_cli, at, env_of())
    assert code == 0, err
    (request,) = posts(fake)
    return report, request[3]


def long_folders(at: Path, *more: str) -> None:
    folders = [f"package-with-a-rather-long-name-{number:02}" for number in range(60 - len(more))]
    write_tree(at, {f"{folder}/node_modules/a.js": "let a = 1;\n" for folder in (*more, *folders)})


@pytest.mark.parametrize("kind", ["plain", "ignored"])
def test_the_upload_holds_the_notice_without_a_path(kind, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    if kind == "plain":
        repo = tmp_path / "repo"
        write_tree(repo, KIT)
    else:
        repo = repo_of(make_repo, tmp_path, IGNORE)
        write_tree(repo, KIT)
    report, body = sent(run_cli, fake, repo)
    (entry,) = [entry for entry in body["report"]["notices"] if entry["code"] == CODE]
    assert entry == {"code": CODE, "path": None, "message": f"1 dependency folder was not read ({OPTION} it): web/node_modules"}
    assert entry["message"] == notice(report, CODE)["message"]
    assert validate_fields(body) == []
    assert unlisted_fields(body) <= DROPPED_BY_THE_SERVER, unlisted_fields(body) - DROPPED_BY_THE_SERVER


def test_a_long_notice_is_cut_behind_the_way_out(run_cli, tmp_path, api_double):
    fake, _ = api_double
    secret = credential("swk")
    repo = tmp_path / "repo"
    long_folders(repo, f"0-{secret}")  # sorted first, so the cut keeps it
    report, body = sent(run_cli, fake, repo)
    message = notice(body["report"], CODE)["message"]
    assert len(notice(report, CODE)["message"]) > 300
    assert len(message) == 300 and message.endswith("...")
    assert message.startswith(f"60 dependency folders were not read ({OPTION} them): ")
    assert secret not in message and "***" in message
    assert validate_fields(body) == []


def test_nothing_else_in_the_body_changes(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = repo_of(make_repo, tmp_path, IGNORE)
    _, without = sent(run_cli, fake, repo)
    write_tree(repo, KIT)
    _, holding = sent(run_cli, fake, repo)
    added = [entry for entry in holding["report"]["notices"] if entry not in without["report"]["notices"]]
    assert [entry["code"] for entry in added] == [CODE]
    holding["report"]["notices"].remove(added[0])
    assert normalised(holding) == normalised(without)


def test_the_list_of_notices_is_cut_as_for_any_code():
    notices = [{"code": "nested_repository", "path": f"n{number}", "message": "m"} for number in range(60)]
    notices.insert(10, {"code": CODE, "path": "", "message": "m"})
    body, _, cut = connected.reduce_report(report_dict(notices=notices), LIMITS)
    assert [entry["code"] for entry in body["notices"]] == [entry["code"] for entry in notices[:50]]
    assert cut == ["notices"]


def test_a_workstation_upload_lists_the_code(run_cli, tmp_path, monkeypatch, api_double):
    fake, _ = api_double
    home = make_home(tmp_path, "linux")

    def uploaded_body() -> dict:
        fake.requests.clear()
        fake._answers.clear()
        answered(fake)
        code, _, err = run_cli(["scan", "--user", "--upload", "--device-label", "Laptop", "--as-of", "2026-11-14"],
                               env={**isolate(monkeypatch, home, "linux"), **upload_env(monkeypatch, home)})
        assert code == 1, err  # the findings of the fixture home decide the exit code
        (body,) = [request[3] for request in fake.requests if request[0] == "POST"]
        return body

    without = uploaded_body()
    (home / ".claude" / "skills" / "kit" / "venv").mkdir(parents=True)
    write_tree(home, {".claude/skills/kit/SKILL.md": "---\nname: kit\ndescription: Formats a report.\n---\n\nRun it.\n"})
    holding = uploaded_body()
    assert [entry for entry in holding["notices"] if entry["code"] == CODE] == [{"code": CODE, "path": ""}]
    assert CODE not in [entry["code"] for entry in without["notices"]]
    assert holding["notices_total"] == len(holding["notices"]) == without["notices_total"] + 1
    assert set(holding) == set(without)
