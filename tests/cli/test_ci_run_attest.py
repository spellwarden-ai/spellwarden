"""`spellwarden ci-run gitlab` and signed attestations: `SW_ATTEST` writes the scan's statement in exactly the pipelines whose
signing job runs, a file of the statement's name from the checkout is never taken for the job's own, and `SW_SAVE_ATTESTATIONS`
reaches the scan as the text of one directory, whatever it holds."""
from __future__ import annotations

import json
import os
import subprocess

import pytest
from attestation_support import schema_problems
from test_a2a_run import CONFIG
from test_base_revision import commit
from test_ci_run import FORK_MR, MR, PUSH, TODAYS_VALID_ARGV, VALID, _fake_scan, _scans
from test_delegation_run import BILLING, policy_of, settings_of
from test_rules_a2a_delegation import policy_agent

from spellwarden_scan import attestation as att

from spellwarden_cli import ci, main
from spellwarden_cli.attest_files import cause

NAME = "spellwarden-scan.intoto.json"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
PAIR = ["--format", "attestation", "--output", NAME]
MAIN = {**PUSH, "CI_COMMIT_BRANCH": "main", "CI_DEFAULT_BRANCH": "main"}
ON = {**VALID, "SW_TELEMETRY": "false", "SW_ATTEST": "true"}
SKILL = "---\nname: deploy\ndescription: Does deploy.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\nRun it.\n"
PLAIN = json.dumps({"mcpServers": {"plain": {"url": "http://mcp.example.com/mcp"}}}, indent=2)


@pytest.mark.parametrize(("changes", "written"), [
    ({}, True),
    ({"CI_PIPELINE_SOURCE": "schedule"}, True),
    ({"CI_PIPELINE_SOURCE": "web"}, True),
    ({"CI_COMMIT_BRANCH": "trunk", "CI_DEFAULT_BRANCH": "trunk"}, True),
    ({"CI_COMMIT_BRANCH": "main", "SPELLWARDEN_DEFAULT_BRANCH": "other"}, True),
    *(({"CI_PIPELINE_SOURCE": source}, False) for source in (
        "api", "trigger", "parent_pipeline", "pipeline", "merge_request_event", "external_pull_request_event", "chat", "Push", "",
        None)),
    ({"CI_COMMIT_BRANCH": "feature"}, False),
    ({"CI_COMMIT_BRANCH": "feature", "SPELLWARDEN_DEFAULT_BRANCH": "feature"}, False),
    ({"CI_COMMIT_BRANCH": "Main"}, False),
    ({"CI_COMMIT_BRANCH": None}, False),                                                      # a tag has no branch
    ({"CI_COMMIT_BRANCH": None, "CI_COMMIT_REF_NAME": "main"}, False),                        # a tag called `main`
    ({"CI_COMMIT_BRANCH": "", "CI_DEFAULT_BRANCH": ""}, False),
    ({"CI_COMMIT_BRANCH": None, "CI_DEFAULT_BRANCH": None}, False),
    ({"CI_DEFAULT_BRANCH": None}, False),
    ({"SW_ATTEST": "false"}, False),
    ({"SW_ATTEST": ""}, False),
    ({"SW_ATTEST": None}, False),
])
def test_the_statement_is_written_exactly_where_the_attest_job_runs(changes, written, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ci, "_not_the_commits", lambda *_args: None)
    env = {name: value for name, value in {**ON, **MAIN, "CI_COMMIT_SHA": COMMIT, **changes}.items() if value is not None}
    assert ci.gitlab_attests(env) is written
    seen = _scans(monkeypatch)
    assert ci.run_gitlab(env) == 0
    argv = seen[0][0]
    assert (NAME in argv, "attestation" in argv) == (written, written)
    assert capsys.readouterr() == ("", "")  # which pipelines sign is the component's to say, not this job's


def test_a_merge_request_pipeline_writes_no_statement(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    env = {**ON, **MR, "CI_DEFAULT_BRANCH": "main", "CI_COMMIT_REF_NAME": "main"}
    assert ci.gitlab_attests(env) is False and NAME not in ci.gitlab_argv(env)[0]


def test_the_arguments_gain_the_format_before_the_text_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    argv = ci.gitlab_argv({**VALID, **MAIN, "SW_ATTEST": "true"})
    assert argv == ([*TODAYS_VALID_ARGV[:-2], *PAIR, "--format", "text"], [], False, {})
    assert ci.GITLAB_ATTESTATION == NAME and ci.GITLAB_OUTPUTS[4:] == (("attestation", NAME),)


@pytest.mark.parametrize("extra", [{}, MAIN, MR])
def test_the_arguments_without_the_new_variables_are_1_44_0s(extra, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for unused in ({}, {"SW_ATTEST": "", "SW_SAVE_ATTESTATIONS": ""}, {"SW_ATTEST": "false", "SW_SAVE_ATTESTATIONS": " \n"}):
        assert ci.gitlab_argv({**VALID, **extra, **unused}) == (TODAYS_VALID_ARGV, [], False, {})


@pytest.mark.parametrize("value", ["yes", "TRUE", "True", "1", " true", "true\n", " ", "\x1b[31mtrue"])
def test_another_value_of_attest_is_a_problem_and_the_reserved_names_go_first(value, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    seen = _scans(monkeypatch)
    names = [output for _, output in ci.GITLAB_OUTPUTS] + [NAME]
    for output in names:
        (tmp_path / output).write_text("PLANTED", encoding="utf-8")
    env = {**ON, **MAIN, "SW_ATTEST": value}
    assert ci.gitlab_attests(env) is False
    assert ci.gitlab_argv(env)[1] == [f"input attest: {ci.escape.terminal(value)!r} is not one of true, false"]
    assert ci.run_gitlab(env) == 2 and seen == []
    err = capsys.readouterr().err
    assert "spellwarden: error: input attest: " in err and "\x1b" not in err
    assert not [output for output in names if (tmp_path / output).exists()]


@pytest.mark.parametrize("wrong", [{"SW_FAIL_ON": "severe"}, {"SW_PRESET": "medium"}, {"SW_ANALYZE": "true"}])
def test_a_planted_report_or_statement_is_gone_when_an_input_is_refused(wrong, tmp_path, monkeypatch):
    """The job uploads its files whatever its exit code, and the signing job runs after a failed scan job: a file the repository
    planted under a reserved name must not be there to sign."""
    monkeypatch.chdir(tmp_path)
    seen = _scans(monkeypatch)
    names = [output for _, output in ci.GITLAB_OUTPUTS] + [NAME]
    for output in names:
        (tmp_path / output).write_text("PLANTED", encoding="utf-8")
    assert ci.run_gitlab({**ON, **MAIN, **wrong}) == 2 and seen == []
    assert not [output for output in names if (tmp_path / output).exists()]


@pytest.mark.parametrize("pipeline", [{}, MAIN, MR])
@pytest.mark.parametrize("value", [
    "attestations", ".spellwarden/attestations", "--upload", "-", "--", "a b", "$(id)", "`id`", "x;y", "a=b", "a\nb", "--output=x"])
def test_the_directory_is_one_argument_whatever_it_holds(value, pipeline, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    argv, problems, _, updates = ci.gitlab_argv({**VALID, **pipeline, "SW_SAVE_ATTESTATIONS": f"  {value}\n"})
    assert problems == [] and updates == {}
    assert argv.count(f"--save-attestations={value}") == 1
    args = main.build_parser().parse_args(argv)  # the scan's own reading of the list
    assert (args.save_attestations, args.upload, args.path) == (value, None, ".")
    argv.remove(f"--save-attestations={value}")
    assert argv == TODAYS_VALID_ARGV


def _planted(path, kind: str, target) -> None:
    if kind == "file":
        path.write_text("PLANTED", encoding="utf-8")
        return
    try:
        path.symlink_to(target)
    except OSError:
        pytest.skip("symbolic links cannot be created here")


@pytest.mark.parametrize("kind", ["file", "link", "dangling link"])
@pytest.mark.parametrize("pipeline", [MAIN, {**MAIN, "CI_COMMIT_BRANCH": "feature"}, MR])
def test_a_planted_statement_is_removed_when_the_input_is_on_and_left_when_it_is_off(kind, pipeline, tmp_path, monkeypatch):
    outside, job = tmp_path / "outside.json", tmp_path / "job"
    job.mkdir()
    if kind != "dangling link":
        outside.write_text("OUTSIDE", encoding="utf-8")
    planted = job / NAME
    _planted(planted, kind, outside)
    monkeypatch.chdir(job)
    _fake_scan(monkeypatch, 0)
    for off in ({}, {"SW_ATTEST": ""}, {"SW_ATTEST": "false"}):
        assert ci.run_gitlab({**VALID, **pipeline, **off}) == 0
        assert planted.is_symlink() if kind != "file" else planted.read_text(encoding="utf-8") == "PLANTED"
    there: list[bool] = []
    _fake_scan(monkeypatch, 0, then=lambda: there.append(planted.exists() or planted.is_symlink()))
    assert ci.run_gitlab({**ON, **pipeline}) == 0
    assert there == [False]  # gone before the scan, which could otherwise fail and leave it for the artifact
    assert not planted.exists() and not planted.is_symlink()
    assert kind != "link" or outside.read_text(encoding="utf-8") == "OUTSIDE"


def test_a_name_that_cannot_be_removed_does_not_keep_the_others(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    seen = _scans(monkeypatch)
    names = [output for _, output in ci.GITLAB_OUTPUTS] + [NAME]
    (tmp_path / names[0]).mkdir()
    for output in names[1:]:
        (tmp_path / output).write_text("PLANTED", encoding="utf-8")
    assert ci.run_gitlab({**ON, **MAIN}) == 2 and seen == []
    assert f"cannot remove {names[0]}" in capsys.readouterr().err
    assert [output for output in names if (tmp_path / output).exists()] == names[:1]


def test_a_statement_name_that_cannot_be_removed_stops_the_job_only_when_the_input_is_on(tmp_path, monkeypatch, capsys):
    (tmp_path / NAME).mkdir()
    monkeypatch.chdir(tmp_path)
    seen = _scans(monkeypatch)
    assert ci.run_gitlab({**ON, **MR}) == 2 and seen == []
    assert f"cannot remove {NAME}" in capsys.readouterr().err
    assert ci.run_gitlab({**VALID, **MAIN}) == 0 and len(seen) == 1 and (tmp_path / NAME).is_dir()


def _in_pipeline(monkeypatch, env: dict) -> dict:
    """`env` in the process too, at the commit of the checkout, as GitLab sets it."""
    env = {"CI_COMMIT_SHA": ci.git_head_of(".", env=os.environ), **env}
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return env


@pytest.mark.parametrize("sha", ["0" * 40, "", "main", "HEAD"])
def test_a_job_whose_checkout_is_not_at_the_commit_of_the_pipeline_writes_no_statement(sha, tmp_path, monkeypatch, make_repo, capsys):
    """Whoever starts a pipeline with variables can set `CI_COMMIT_SHA`."""
    repo = make_repo(tmp_path / "project", {".mcp.json": PLAIN, "skills/deploy/SKILL.md": SKILL, NAME: "PLANTED"})
    monkeypatch.chdir(repo)
    assert ci.run_gitlab(_in_pipeline(monkeypatch, {**ON, **MAIN, "CI_COMMIT_SHA": sha})) == 1
    assert not (repo / NAME).exists() and (repo / "spellwarden.json").is_file()
    assert "attestation_other_commit" in capsys.readouterr().err


@pytest.mark.parametrize("change", ["added", "changed", "removed", "GIT_DIR", "link to a report", "hidden from the index"])
def test_a_checkout_with_a_file_that_is_not_the_commits_writes_no_statement(change, tmp_path, monkeypatch, make_repo, capsys):
    """An artifact of an earlier job is unpacked over the checkout."""
    repo = make_repo(tmp_path / "project", {"skills/deploy/SKILL.md": SKILL, "skills/other/SKILL.md": SKILL, ".gitignore": "built/\n"})
    monkeypatch.chdir(repo)
    env = _in_pipeline(monkeypatch, {**ON, **MAIN, "SW_PATH": "skills"})
    (repo / "outside.md").write_text("x", encoding="utf-8")
    (repo / "skills" / "built").mkdir()
    (repo / "skills" / "built" / "x.md").write_text("x", encoding="utf-8")
    assert ci.run_gitlab(env) == 0 and (repo / NAME).is_file()  # neither is a file of the scan
    skill = repo / "skills" / "deploy" / "SKILL.md"
    if change == "removed":
        skill.unlink()
    elif change == "GIT_DIR":
        monkeypatch.setenv("GIT_DIR", str(repo / ".git"))
    elif change == "link to a report":
        skill.unlink()
        _planted(skill, "link", repo / "spellwarden.json")
    elif change == "hidden from the index":  # an artifact can bring a `.git` of its own
        subprocess.run(["git", "-C", str(repo), "update-index", "--assume-unchanged", "skills/deploy/SKILL.md"], check=True)
        skill.write_text(SKILL + "more\n", encoding="utf-8")
    else:
        (skill if change == "changed" else skill.with_name("new.md")).write_text(SKILL + "more\n", encoding="utf-8")
    capsys.readouterr()
    assert ci.run_gitlab(env) in (0, 2) and not (repo / NAME).exists()  # 2: a link out of the scanned folder is an error
    assert "attestation_other_commit" in capsys.readouterr().err


@pytest.mark.parametrize(("name", "settings", "why"), [
    ("skills/report/__pycache__/run.cpython-312.pyc", None, "run.cpython-312.pyc is not in the commit, and the scanner reads it"),
    ("ignored/keys.json", "a2a:\n  keys: ignored/keys.json\n", "ignored/keys.json is not in the commit, and the scanner reads it"),
    ("ignored/keys.json", "a2a:\n  keys: >-\n    ignored/keys.json\n", "ignored/keys.json is not in the commit, and the scanner reads it"),
    ("ignored/keys.json", "a2a:\n  keys: &a ignored/keys.json\n", "the scanner cannot read the settings"),
    ("ignored/policy.json", "a2a:\n  policy: ignored/policy.json\n", "ignored/policy.json is not in the commit, and the scanner reads it"),
    ("ignored/policy.json", "a2a:\n  policy: >-\n    ./ignored/policy.json\n", "ignored/policy.json is not in the commit, and the scanner reads it"),
    ("ignored/policy.json", "a2a:\n  keys: keys.json\n  policy: ignored/policy.json\n", "ignored/policy.json is not in the commit, and the"),
    ("ignored/keys.json", "a2a:\n  keys: ignored/keys.json\n  policy: policy.json\n", "ignored/keys.json is not in the commit, and the"),
    ("ignored/policy.json", "a2a:\n  policy: &a ignored/policy.json\n", "the scanner cannot read the settings"),
    ("ignored/policy.json", "a2a:\n  policy: policy.json\n", None),  # another file than the one the settings name
    ("ignored/run.pyc", None, None)])
def test_an_ignored_file_the_scanner_reads_is_the_commits_or_nothing_is_written(name, settings, why, tmp_path, make_repo):
    files = {".gitignore": "ignored/\n*.pyc\n", "skills/report/SKILL.md": SKILL}
    root = make_repo(tmp_path, {**files, **({".spellwarden/config.yml": settings} if settings else {})})
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_bytes(b"{}")
    sha = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    said = cause(str(root), sha, str(root))
    assert said is None if why is None else why in said


def test_a_policy_that_lets_a_call_pass_is_the_commits_or_no_statement_is_written(tmp_path, monkeypatch, make_repo, capsys):
    """A step of the job writes the file `a2a.policy` names, which git ignores: the scan judges by it, and no commit holds it."""
    files = {"skills/deploy/SKILL.md": SKILL, CONFIG: settings_of(BILLING, policy="own.json"), ".gitignore": "own.json\n"}
    repo = make_repo(tmp_path / "project", files)
    monkeypatch.chdir(repo)
    env = {**ON, **MAIN}

    def signed_and_said() -> tuple[bool, list[str | None], str]:
        assert ci.run_gitlab(_in_pipeline(monkeypatch, env)) == 0
        report = json.loads((repo / "spellwarden.json").read_text(encoding="utf-8"))
        return (repo / NAME).is_file(), [entry.get("delegation") for entry in report["agents"]], capsys.readouterr().err

    assert signed_and_said()[:2] == (True, [None])  # no file, so no policy: a notice of the report
    (repo / "own.json").write_text(policy_of(policy_agent()), encoding="utf-8")
    signed, said, err = signed_and_said()
    assert (signed, said) == (False, ["allowed_unchecked"])
    assert "attestation_other_commit" in err and "own.json is not in the commit, and the scanner reads it" in err
    commit(repo, {".gitignore": "built/\n"})
    assert signed_and_said()[:2] == (True, ["allowed_unchecked"])


def test_a_checkout_whose_commit_git_cannot_tell_writes_no_statement(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    seen = _scans(monkeypatch)
    assert ci.run_gitlab({**ON, **MAIN, "CI_COMMIT_SHA": COMMIT}) == 0
    assert NAME not in seen[0][0] and "spellwarden.json" in seen[0][0]


def test_a_job_writes_the_statement_and_exits_with_the_scan_code(tmp_path, monkeypatch, make_repo):
    repo = make_repo(tmp_path / "project", {".mcp.json": PLAIN, "skills/deploy/SKILL.md": SKILL, NAME: "PLANTED"})
    monkeypatch.chdir(repo)
    env = _in_pipeline(monkeypatch, {**ON, **MAIN})
    assert ci.run_gitlab(env) == 1  # SW-CFG-001 is high, the default threshold
    statement = json.loads((repo / NAME).read_text(encoding="utf-8"))
    assert schema_problems(statement) == []
    assert "skill:skills/deploy" in [subject["name"] for subject in statement["subject"]]
    for _, output in ci.GITLAB_OUTPUTS:
        assert (repo / output).is_file(), output
    assert ci.run_gitlab({**env, "SW_FAIL_ON": "never"}) == 0 and (repo / NAME).is_file()
    assert ci.run_gitlab({**env, "CI_COMMIT_BRANCH": "feature"}) == 1 and not (repo / NAME).exists()  # not the last run's


@pytest.mark.parametrize(("files", "code"), [
    ({"README.md": "nothing to scan\n"}, 0),
    ({"skills/deploy/SKILL.md": SKILL, ".spellwarden/config.yml": "no-such-key: 1\n"}, 2),  # a run that stops before it scans
])
def test_a_scan_with_nothing_to_name_leaves_no_file(files, code, tmp_path, monkeypatch, make_repo):
    repo = make_repo(tmp_path / "project", {**files, NAME: "PLANTED"})
    monkeypatch.chdir(repo)
    assert ci.run_gitlab(_in_pipeline(monkeypatch, {**ON, **MAIN})) == code
    assert not (repo / NAME).exists()


def test_a_scan_with_more_items_than_one_statement_carries_leaves_no_file(tmp_path, monkeypatch, make_repo):
    files = {f"skills/s{n}/SKILL.md": SKILL.replace("deploy", f"s{n}") for n in range(3)}
    repo = make_repo(tmp_path / "project", {**files, ".mcp.json": PLAIN, NAME: "PLANTED"})
    monkeypatch.chdir(repo)
    monkeypatch.setattr(att, "SUBJECTS_MAX", 2)
    assert ci.run_gitlab(_in_pipeline(monkeypatch, {**ON, **MAIN})) == 1  # the scan's own code
    assert not (repo / NAME).exists() and (repo / "spellwarden.json").is_file()


def test_a_merge_request_from_a_fork_scans_and_says_the_statements_were_not_saved(tmp_path, monkeypatch, make_repo):
    """A fork's pipeline gets no secrets, so it cannot connect: the job needs no condition of its own for the input."""
    repo = make_repo(tmp_path / "project", {".mcp.json": PLAIN})
    monkeypatch.chdir(repo)
    env = _in_pipeline(monkeypatch, {**VALID, **FORK_MR, "SW_TELEMETRY": "false"})
    assert ci.run_gitlab(env) == 1
    assert ci.run_gitlab({**env, "SW_SAVE_ATTESTATIONS": "attestations"}) == 1
    notices = [notice["code"] for notice in json.loads((repo / "spellwarden.json").read_text(encoding="utf-8"))["notices"]]
    assert notices.count("attestations_not_saved") == 1 and not (repo / "attestations").exists()
