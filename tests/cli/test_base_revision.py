"""Spec 6.3, 6.7, 6.11 and D35 (owner, 2026-10-20): on a pull or merge request, `.spellwarden/config.yml` and
`.spellwarden/baseline.yml` are read from the base revision, never from the scanned (head) revision, so a request
cannot exclude or baseline its own finding. Local runs, pushes and schedules read the working tree as before. A base
revision that cannot be read gives the defaults and the notice `base_unavailable`; `--config` and `--baseline` named
by the operator are honoured as given. Every repository is a temporary one under `tmp_path`; nothing is networked
(the fetch case uses a `file://` remote)."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest
from conftest import GIT, git, write_tree

from spellwarden_cli import ci, paths, safe_yaml

MCP = json.dumps({"mcpServers": {"plain": {"url": "http://mcp.example.com/mcp"}}}, indent=2) + "\n"  # SW-CFG-001, high
EXCLUDE_MCP = 'version: 1\nexclude: [".mcp.json"]\n'
README = {"README.md": "agents\n"}


def commit(repo: Path, files: dict[str, str | bytes | None], message: str = "head") -> str:
    """Writes `files` (None deletes the path), commits everything and returns the new commit's sha."""
    for path, content in files.items():
        if content is None:
            git(repo, "rm", "-q", "--", path)
    write_tree(repo, {path: content for path, content in files.items() if content is not None})
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD").strip()


def two_commits(make_repo, tmp_path: Path, base: dict, head: dict) -> tuple[Path, str]:
    repo = make_repo(tmp_path / "repo", {**README, **base})
    base_sha = git(repo, "rev-parse", "HEAD").strip()
    commit(repo, head)
    return repo, base_sha


def github_env(tmp_path: Path, event: str = "pull_request", payload: dict | None = None) -> dict[str, str]:
    path = tmp_path / f"event-{event}.json"
    path.write_text(json.dumps(payload if payload is not None else {}), encoding="utf-8")
    return {"CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": event, "GITHUB_EVENT_PATH": str(path),
            "GITHUB_REPOSITORY": "acme/agents", "GITHUB_REF_PROTECTED": "false"}


def pull_request(tmp_path: Path, base_sha: str | None) -> dict[str, str]:
    pull: dict = {"number": 7, "head": {"repo": {"full_name": "acme/agents"}}}
    if base_sha is not None:
        pull["base"] = {"sha": base_sha}
    return github_env(tmp_path, "pull_request", {"pull_request": pull})


def push(tmp_path: Path) -> dict[str, str]:
    return github_env(tmp_path, "push", {"ref": "refs/heads/main"})


def merge_request(base_sha: str) -> dict[str, str]:
    return {"CI": "true", "GITLAB_CI": "true", "CI_PIPELINE_SOURCE": "merge_request_event", "CI_PROJECT_ID": "42",
            "CI_MERGE_REQUEST_IID": "5", "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "42",
            "CI_MERGE_REQUEST_DIFF_BASE_SHA": base_sha}


def scan(run_cli, repo: Path, env: dict | None = None, *extra: str) -> tuple[int, dict]:
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", "--as-of", "2026-12-01", *extra],
                             env=env)
    assert out, err
    return code, json.loads(out)


def codes(entries: list[dict]) -> list[str]:
    return [entry["code"] for entry in entries]


def rules(report: dict, *, suppressed: bool = False) -> list[str]:
    return [f["rule_id"] for f in report["findings"] if f["suppressed"] is suppressed]


def notice(report: dict, code: str) -> dict:
    return next(entry for entry in report["notices"] if entry["code"] == code)


# --- the attack: a request that excludes or baselines its own finding --------------------------------------------

def test_a_request_cannot_exclude_its_own_finding(make_repo, run_cli, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {}, {".mcp.json": MCP, ".spellwarden/config.yml": EXCLUDE_MCP})
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 1 and rules(report) == ["SW-CFG-001"]
    message = notice(report, "settings_from_base")["message"]
    assert base[:12] in message and ".spellwarden/config.yml" in message and ".spellwarden/baseline.yml" in message
    assert "base_unavailable" not in codes(report["notices"])
    # The same revision on a push and on a local run reads its own settings file, as before.
    for env in (push(tmp_path), None):
        code, report = scan(run_cli, repo, env)
        assert code == 0 and report["findings"] == [] and "settings_from_base" not in codes(report["notices"])


def _fingerprint(run_cli, repo: Path) -> str:
    _, report = scan(run_cli, repo)
    return next(f["fingerprint"] for f in report["findings"] if f["rule_id"] == "SW-CFG-001")


def _baseline(fingerprint: str) -> str:
    return (f'version: 1\naccepted:\n  - fingerprint: "{fingerprint}"\n    rule: SW-CFG-001\n    path: .mcp.json\n'
            f"    reason: Ours.\n    added: 2026-11-30\n    expires: 2026-12-30\n")


def test_a_request_cannot_baseline_its_own_finding(make_repo, run_cli, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {}, {".mcp.json": MCP})
    commit(repo, {".spellwarden/baseline.yml": _baseline(_fingerprint(run_cli, repo))})
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 1 and rules(report) == ["SW-CFG-001"] and rules(report, suppressed=True) == []
    code, report = scan(run_cli, repo, push(tmp_path))
    assert code == 0 and rules(report, suppressed=True) == ["SW-CFG-001"]


def test_a_baseline_at_the_base_applies_on_the_request(make_repo, run_cli, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {".mcp.json": MCP}, {})
    fingerprint = _fingerprint(run_cli, repo)
    base = commit(repo, {".spellwarden/baseline.yml": _baseline(fingerprint)}, "base")
    commit(repo, {".spellwarden/baseline.yml": None})  # the request deletes the acceptance: still the base's
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 0 and rules(report, suppressed=True) == ["SW-CFG-001"]


def test_the_base_settings_file_applies_on_the_request(make_repo, run_cli, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {".spellwarden/config.yml": 'version: 1\nexclude: ["vendor/**"]\n'},
                             {"vendor/.mcp.json": MCP, ".spellwarden/config.yml": "version: 1\n"})
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 0 and report["findings"] == []
    assert scan(run_cli, repo)[0] == 1  # locally, the head file (no exclude) applies


def test_no_settings_file_at_the_base_means_the_defaults(make_repo, run_cli, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {}, {".mcp.json": MCP, ".spellwarden/config.yml": "version: 1\nfail-on: never\n"})
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 1 and report["fail_on"] == "recommended"
    assert "settings_from_base" in codes(report["notices"])


def test_a_gitlab_merge_request_reads_the_diff_base(make_repo, run_cli, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {}, {".mcp.json": MCP, ".spellwarden/config.yml": EXCLUDE_MCP})
    code, report = scan(run_cli, repo, merge_request(base))
    assert code == 1 and base[:12] in notice(report, "settings_from_base")["message"]


def test_a_gitlab_child_pipeline_of_a_merge_request_cannot_exclude_its_own_finding(make_repo, run_cli, tmp_path):
    """Review r2 F5: a child pipeline (`parent_pipeline`) started by a merge request pipeline runs the request's code;
    it was not a request, so the request's own settings excluded its own finding."""
    repo, _ = two_commits(make_repo, tmp_path, {}, {".mcp.json": MCP, ".spellwarden/config.yml": EXCLUDE_MCP})
    child = {"CI": "true", "GITLAB_CI": "true", "CI_PIPELINE_SOURCE": "parent_pipeline", "CI_PROJECT_ID": "42",
             "CI_COMMIT_REF_PROTECTED": "false"}
    code, report = scan(run_cli, repo, child)
    assert code == 1 and rules(report) == ["SW-CFG-001"] and "base_unavailable" in codes(report["notices"])
    code, report = scan(run_cli, repo, {**child, "CI_COMMIT_REF_PROTECTED": "true"})  # the protected branch's own
    assert code == 0 and rules(report) == [] and {"base_unavailable", "settings_from_base"}.isdisjoint(
        codes(report["notices"]))


def test_the_base_settings_are_validated_as_the_head_ones(make_repo, run_cli, tmp_path):
    """An invalid file at the base is the same exit 2, and the notice still says where the file came from."""
    repo, base = two_commits(make_repo, tmp_path, {".spellwarden/config.yml": "version: 1\nprobe-private: true\n"},
                             {".spellwarden/config.yml": "version: 1\n"})
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 2 and codes(report["errors"]) == ["settings_invalid"]
    assert "probe-private" in report["errors"][0]["message"]
    assert "settings_from_base" in codes(report["notices"])


def test_the_lock_is_read_from_the_request_and_computed_with_the_base_patterns(make_repo, run_cli, tmp_path):
    """The lock file stays the request's (a change to agent content must update it); its items are computed over the
    file set the base's `include` and `exclude` select, so a request that changes the patterns and the lock together
    is stale until the settings change is merged."""
    secure = json.dumps({"mcpServers": {"docs": {"url": "https://mcp.example.com/mcp"}}}) + "\n"
    repo, base = two_commits(make_repo, tmp_path, {"vendor/.mcp.json": secure},
                             {".spellwarden/config.yml": 'version: 1\nexclude: ["vendor/**"]\n'})
    assert run_cli(["lock", str(repo)])[0] == 0  # the author locks with the request's own settings
    commit(repo, {})
    _, report = scan(run_cli, repo, push(tmp_path), "--locked")
    assert report["lock"]["status"] == "ok"
    _, report = scan(run_cli, repo, pull_request(tmp_path, base), "--locked")
    assert report["lock"]["status"] == "stale"
    assert [item["path"] for item in report["lock"]["added"]][:1] == ["vendor/.mcp.json"]


# --- fail closed: no base revision -------------------------------------------------------------------------------

def _guarded(make_repo, tmp_path):
    """A base whose settings file legitimately excludes `vendor/`, and a request that changes nothing there."""
    return two_commits(make_repo, tmp_path, {".spellwarden/config.yml": 'version: 1\nexclude: ["vendor/**"]\n',
                                             "vendor/.mcp.json": MCP}, {"docs.md": "more\n"})


def test_a_request_without_a_base_sha_uses_the_defaults(make_repo, run_cli, tmp_path):
    repo, _ = _guarded(make_repo, tmp_path)
    code, report = scan(run_cli, repo, pull_request(tmp_path, None))
    assert code == 1 and rules(report) == ["SW-CFG-001"]
    message = notice(report, "base_unavailable")["message"]
    assert "names no base commit" in message and "default settings" in message


def test_an_unknown_base_sha_uses_the_defaults(make_repo, run_cli, tmp_path):
    repo, _ = _guarded(make_repo, tmp_path)
    code, report = scan(run_cli, repo, pull_request(tmp_path, "ab" * 20))
    assert code == 1 and rules(report) == ["SW-CFG-001"]
    message = notice(report, "base_unavailable")["message"]
    assert "abababababab" in message and "fetch-depth: 0" in message and "`git config --global`" in message


def test_without_git_the_request_uses_the_defaults(make_repo, run_cli, tmp_path, monkeypatch):
    repo, base = _guarded(make_repo, tmp_path)
    monkeypatch.setattr(ci, "_which_git", lambda _top=None: None)
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 1 and "git is not available" in notice(report, "base_unavailable")["message"]


def test_a_gitlab_hint_names_git_depth(make_repo, run_cli, tmp_path):
    repo, _ = _guarded(make_repo, tmp_path)
    code, report = scan(run_cli, repo, merge_request("cd" * 20))
    assert code == 1 and "GIT_DEPTH" in notice(report, "base_unavailable")["message"]


# --- refusals at the base are the head's refusals ------------------------------------------------------------------

def test_an_oversized_file_at_the_base_is_refused(make_repo, run_cli, tmp_path):
    big = "version: 1\n" + "# x\n" * (safe_yaml.CONFIG_MAX // 4)
    repo, base = two_commits(make_repo, tmp_path, {".spellwarden/config.yml": big}, {".spellwarden/config.yml": "version: 1\n"})
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 2 and "refused (too_large)" in report["errors"][0]["message"]
    huge = "version: 1\n" + "# x\n" * (safe_yaml.BASELINE_MAX // 4)
    repo2, base2 = two_commits(make_repo, tmp_path / "b", {".spellwarden/baseline.yml": huge}, {".spellwarden/baseline.yml": None})
    code, report = scan(run_cli, repo2, pull_request(tmp_path, base2))
    assert code == 2 and codes(report["errors"]) == ["baseline_invalid"]
    assert "larger than" in report["errors"][0]["message"]


def _link_at(repo: Path, path: str, target: str) -> str:
    """Commits a symbolic link through the index (no link on disk, so it runs on every OS); returns the sha."""
    oid = _hash(repo, target)
    git(repo, "update-index", "--add", "--cacheinfo", f"120000,{oid},{path}")
    git(repo, "commit", "-q", "-m", "link")
    return git(repo, "rev-parse", "HEAD").strip()


def _hash(repo: Path, text: str) -> str:
    blob = repo.parent / f"{repo.name}-blob"
    blob.write_text(text, encoding="utf-8")
    return git(repo, "hash-object", "-w", str(blob)).strip()


@pytest.mark.parametrize("link", [".spellwarden/config.yml", ".spellwarden"])
def test_a_symbolic_link_at_the_base_is_refused(link, make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", README)
    base = _link_at(repo, link, "/etc/hostname")
    git(repo, "rm", "-q", "--cached", "--", link)
    commit(repo, {".spellwarden/config.yml": "version: 1\n"})
    code, report = scan(run_cli, repo, pull_request(tmp_path, base))
    assert code == 2 and codes(report["errors"]) == ["settings_invalid"] and "symlink" in report["errors"][0]["message"]


# --- the operator's explicit files ---------------------------------------------------------------------------------

def test_explicit_config_and_baseline_are_honoured_on_a_request(make_repo, run_cli, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {}, {".mcp.json": MCP})
    chosen = tmp_path / "operator.yml"
    chosen.write_text(EXCLUDE_MCP, encoding="utf-8")
    code, report = scan(run_cli, repo, pull_request(tmp_path, base), "--config", str(chosen))
    assert code == 0 and report["findings"] == []
    assert ".spellwarden/config.yml" not in notice(report, "settings_from_base")["message"]
    commit(repo, {".spellwarden/baseline.yml": _baseline(_fingerprint(run_cli, repo))})
    code, report = scan(run_cli, repo, pull_request(tmp_path, base), "--baseline", ".spellwarden/baseline.yml")
    assert code == 0 and rules(report, suppressed=True) == ["SW-CFG-001"]
    code, report = scan(run_cli, repo, pull_request(tmp_path, base), "--config", str(chosen),
                        "--baseline", ".spellwarden/baseline.yml")
    assert code == 0 and "settings_from_base" not in codes(report["notices"])


# --- a shallow clone fetches the base once ------------------------------------------------------------------------

def test_a_shallow_clone_fetches_the_missing_base_once(make_repo, run_cli, tmp_path):
    upstream, base = two_commits(make_repo, tmp_path, {".spellwarden/config.yml": 'version: 1\nexclude: ["vendor/**"]\n'},
                                 {"vendor/.mcp.json": MCP, ".spellwarden/config.yml": "version: 1\n"})
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", "--depth", "1", upstream.as_uri(), str(clone))
    assert _has(clone, base) is False
    code, report = scan(run_cli, clone, pull_request(tmp_path, base))
    assert code == 0 and report["findings"] == [] and "settings_from_base" in codes(report["notices"])
    assert _has(clone, base) is True


def _has(repo: Path, sha: str) -> bool:
    return subprocess.run([*GIT, "-C", str(repo), "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True).returncode == 0


def test_a_temporary_directory_that_cannot_be_made_gives_the_defaults(make_repo, run_cli, tmp_path, monkeypatch):
    """Review r2 F4: the empty hooks directory of the fetch could not be created (`tempfile.tempdir` missing), the
    `OSError` escaped outside the crash guard and no output was written (spec 6.2)."""
    import tempfile

    upstream, base = two_commits(make_repo, tmp_path, {".spellwarden/config.yml": 'version: 1\nexclude: ["vendor/**"]\n'},
                                 {"vendor/.mcp.json": MCP})
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", "--depth", "1", upstream.as_uri(), str(clone))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "missing"))
    code, report = scan(run_cli, clone, pull_request(tmp_path, base))
    assert code == 1 and rules(report) == ["SW-CFG-001"] and "base_unavailable" in codes(report["notices"])


def test_a_crash_while_choosing_the_revision_still_writes_every_output(make_repo, run_cli, tmp_path, monkeypatch):
    """Spec 6.2: a crash writes what it can and exits 2, also when it happens before the settings are read."""
    repo = make_repo(tmp_path / "repo", README)

    def crash(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(ci, "revision_source", crash)
    code, report = scan(run_cli, repo, pull_request(tmp_path, "ab" * 20))
    assert code == 2 and codes(report["errors"]) == ["crash"] and "boom" in report["errors"][0]["message"]


def test_a_failed_fetch_is_attempted_once_and_gives_the_defaults(make_repo, tmp_path, monkeypatch):
    repo, _ = _guarded(make_repo, tmp_path)
    git(repo, "remote", "add", "origin", (tmp_path / "nowhere").as_uri())
    calls: list[tuple[str, ...]] = []
    real = ci._run_git

    def spy(executable, top, root, *args, **kwargs):
        calls.append(args)
        return real(executable, top, root, *args, **kwargs)

    monkeypatch.setattr(ci, "_run_git", spy)
    ctx = ci.detect(pull_request(tmp_path, "ef" * 20))
    source = ci.revision_source(str(repo), ctx, config=True, baseline=True)
    assert [n.code for n in source.notices] == ["base_unavailable"]
    assert sum(1 for args in calls if "fetch" in args) == 1
    with pytest.raises(FileNotFoundError):
        source.read(".spellwarden/config.yml", safe_yaml.CONFIG_MAX)


# --- read_at_revision -----------------------------------------------------------------------------------------------

def test_read_at_revision(make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {"sub/.spellwarden/config.yml": "version: 1\n", "sub/x.sh": "#!/bin/sh\n"},
                             {"sub/.spellwarden/config.yml": "version: 1\nfail-on: never\n"})
    sub = str(repo / "sub")
    assert ci.read_at_revision(sub, base, ".spellwarden/config.yml", max_bytes=100) == b"version: 1\n"
    assert ci.read_at_revision(sub, base, ".spellwarden/baseline.yml", max_bytes=100) is None
    assert ci.read_at_revision(str(repo), base, ".spellwarden/config.yml", max_bytes=100) is None  # the scan root's prefix
    with pytest.raises(paths.TooLarge):
        ci.read_at_revision(sub, base, ".spellwarden/config.yml", max_bytes=5)
    with pytest.raises(paths.UnsafePath):
        ci.read_at_revision(sub, base, "../x.sh", max_bytes=100)
    with pytest.raises(ci.RevisionUnavailable):
        ci.read_at_revision(sub, "12" * 20, ".spellwarden/config.yml", max_bytes=100)
    with pytest.raises(ci.RevisionUnavailable):
        ci.read_at_revision(sub, "HEAD", ".spellwarden/config.yml", max_bytes=100)
    with pytest.raises(ci.RevisionUnavailable):
        ci.read_at_revision(sub, base, ".spellwarden/config.yml", max_bytes=100, git="")


def test_read_at_revision_refuses_a_directory_and_a_submodule(make_repo, tmp_path):
    repo = make_repo(tmp_path / "repo", {".spellwarden/config.yml/inner": "x\n"})
    sha = git(repo, "rev-parse", "HEAD").strip()
    with pytest.raises(paths.UnsafePath):
        ci.read_at_revision(str(repo), sha, ".spellwarden/config.yml", max_bytes=100)
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},.spellwarden/baseline.yml")
    git(repo, "commit", "-q", "-m", "gitlink")
    sha = git(repo, "rev-parse", "HEAD").strip()
    with pytest.raises(paths.UnsafePath):
        ci.read_at_revision(str(repo), sha, ".spellwarden/baseline.yml", max_bytes=100)


def test_outside_git_a_request_uses_the_defaults(tmp_path):
    write_tree(tmp_path / "plain", {".spellwarden/config.yml": EXCLUDE_MCP})
    source = ci.revision_source(str(tmp_path / "plain"), ci.detect(pull_request(tmp_path, "ab" * 20)), config=True,
                                baseline=True)
    assert [n.code for n in source.notices] == ["base_unavailable"]
    assert "not inside a git work tree" in source.notices[0].message


def test_local_and_push_runs_read_the_working_tree(tmp_path):
    assert ci.revision_source(str(tmp_path), ci.LOCAL, config=True, baseline=True) == ci.WORKING_TREE
    assert ci.revision_source(str(tmp_path), ci.detect(push(tmp_path)), config=True, baseline=True) == ci.WORKING_TREE
    assert ci.revision_source(str(tmp_path), ci.detect({"CI": "true"}, git_remote=lambda: None), config=True,
                              baseline=True) == ci.WORKING_TREE


def test_a_sha_that_is_not_hex_never_reaches_git(make_repo, tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "repo", README)
    calls: list = []
    monkeypatch.setattr(ci, "_run_git", lambda *args, **_kwargs: calls.append(args))
    for sha in ("--output=x", "-c", "ab" * 19, "ab" * 20 + "\n", "HEAD~1"):
        with pytest.raises(ci.RevisionUnavailable):
            ci.read_at_revision(str(repo), sha, ".spellwarden/config.yml", max_bytes=10)
    assert calls == []


# --- the timeout of a git call is hard: the whole process tree goes (review r2 F10) ---------------------------------

def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:  # a zombie still answers signal 0 until it is reaped
        with open(f"/proc/{pid}/stat", encoding="ascii") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return True


@pytest.mark.skipif(os.name == "nt", reason="a POSIX shell script stands in for git")
def test_a_git_call_past_its_timeout_kills_the_whole_process_tree(tmp_path):
    """A fetch's helper (`git-remote-https`) is a grandchild that holds git's stdout and stderr: past the timeout it
    must go too, and the call must not wait on what it holds."""
    pid_file = tmp_path / "grandchild.pid"
    fake = tmp_path / "bin" / "git"
    fake.parent.mkdir()
    fake.write_text(f"#!/bin/sh\nsleep 60 &\necho $! > '{pid_file}'\nsleep 60\n", encoding="utf-8")
    fake.chmod(0o755)
    started = time.monotonic()
    with pytest.raises(OSError, match="took longer than"):
        ci._run_git(str(fake), str(tmp_path), str(tmp_path), "fetch", timeout=1)
    assert time.monotonic() - started < 15
    grandchild = int(pid_file.read_text(encoding="ascii"))
    deadline = time.monotonic() + 5
    while _alive(grandchild) and time.monotonic() < deadline:
        time.sleep(0.05)
    alive = _alive(grandchild)
    if alive:
        try:
            os.kill(grandchild, signal.SIGKILL)
        except ProcessLookupError:  # it went between the two looks: killed, and only now reaped
            alive = False
    assert not alive


def test_on_windows_the_tree_is_killed_with_taskkill(monkeypatch):
    calls: list[list[str]] = []

    class Process:
        pid = 4242

        def kill(self):
            calls.append(["kill"])

        def wait(self, timeout=None):  # noqa: ARG002 -- the shape of Popen.wait
            return -9

    monkeypatch.setattr(ci, "_WINDOWS", True)
    monkeypatch.setattr(ci.subprocess, "run", lambda argv, **_kwargs: calls.append(list(argv)))
    ci._kill_tree(Process())
    assert os.path.basename(calls[0][0]).lower().startswith("taskkill")
    assert calls[0][1:] == ["/T", "/F", "/PID", "4242"] and calls[1] == ["kill"]


@pytest.mark.skipif(os.name == "nt", reason="a POSIX shell script stands in for git")
def test_git_stderr_is_masked_and_bounded_before_it_reaches_a_notice(tmp_path):
    """Review r2 nit: git's first stderr line becomes the `base_unavailable` notice and from there the pull request
    comment; a credential in it is masked and the line is bounded."""
    secret = "tok" + "3n" + "value"
    fake = tmp_path / "git"
    fake.write_text(f"#!/bin/sh\necho \"fatal: unable to access 'https://user:{secret}@host.example/r/': {'x' * 5000}\" >&2\n"
                    "exit 128\n", encoding="utf-8")
    fake.chmod(0o755)
    with pytest.raises(OSError) as raised:
        ci._run_git(str(fake), str(tmp_path), str(tmp_path), "fetch")
    message = str(raised.value)
    assert secret not in message and "https://user:***@host.example/r/" in message
    assert len(message) <= ci.GIT_MESSAGE_MAX


def test_an_unusable_temporary_directory_is_named_in_base_unavailable(make_repo, tmp_path, monkeypatch):
    """r3 nit: with no usable temporary directory every git call failed and the notice read "git cannot read the work
    tree (git could not run (FileNotFoundError))". It names the temporary directory, and still fails closed."""
    import tempfile

    repo, base = _guarded(make_repo, tmp_path)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "missing"))
    source = ci.revision_source(str(repo), ci.detect(pull_request(tmp_path, base)), config=True, baseline=True)
    assert [n.code for n in source.notices] == ["base_unavailable"]
    message = source.notices[0].message
    assert "temporary directory" in message and "FileNotFoundError" in message
    assert "git could not run" not in message and "cannot read the work tree" not in message
    assert "TMPDIR" in message and "fetch-depth" not in message
    with pytest.raises(FileNotFoundError):
        source.read(".spellwarden/config.yml", safe_yaml.CONFIG_MAX)


# --- O3 spec 6.6 "Scope", P15: the changed paths of a request, without a merge base --------------------------------

def _ctx(env: dict[str, str]) -> ci.CiContext:
    return ci.detect(env, read_text=lambda path: Path(path).read_text(encoding="utf-8"))


def _recording_git(monkeypatch) -> list[tuple[str, ...]]:
    """Every argument list `ci._run_git` is called with (the single seam of the module's git calls)."""
    seen: list[tuple[str, ...]] = []
    real = ci._run_git

    def spy(executable, top, root, *args, **kwargs):
        seen.append(args)
        return real(executable, top, root, *args, **kwargs)

    monkeypatch.setattr(ci, "_run_git", spy)
    return seen


def _test_merge(tmp_path: Path, make_repo) -> tuple[Path, dict[str, str]]:
    """An upstream repository with the history a GitHub `pull_request` checks out: `base` (A), a base branch that moved
    on (C: main-only.txt) and a pull request branch (B: feature.txt), merged with `--no-ff` into the test merge commit M
    whose parents are (C, B). Returns the upstream and `{"A", "C", "B", "M"}`."""
    upstream = make_repo(tmp_path / "upstream", {**README})
    shas = {"A": git(upstream, "rev-parse", "HEAD").strip()}
    git(upstream, "checkout", "-q", "-b", "feature")
    shas["B"] = commit(upstream, {"feature.txt": "pr\n"}, "pr")
    git(upstream, "checkout", "-q", "main")
    shas["C"] = commit(upstream, {"main-only.txt": "base moved\n"}, "base moved")
    git(upstream, "checkout", "-q", "-b", "merge")
    git(upstream, "merge", "-q", "--no-ff", "-m", "test merge", "feature")
    shas["M"] = git(upstream, "rev-parse", "HEAD").strip()
    return upstream, shas


def test_changed_paths_on_pull_request_uses_the_first_parent_of_a_depth_1_clone(make_repo, tmp_path, monkeypatch):
    upstream, shas = _test_merge(tmp_path, make_repo)
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", "--depth", "1", upstream.as_uri(), str(clone))
    assert not _has(clone, shas["C"]) and not _has(clone, shas["B"])  # a depth-1 clone holds neither parent
    # the payload names an older base (A): the two-dot diff against it would hold main-only.txt too
    ctx = _ctx({**pull_request(tmp_path, shas["A"]), "GITHUB_SHA": shas["M"]})
    seen = _recording_git(monkeypatch)
    assert ci.changed_paths(str(clone), ctx, env=dict(os.environ)) == ["feature.txt"]
    assert _has(clone, shas["C"])  # the first parent was fetched by id
    flat = [" ".join(args) for args in seen]
    assert not any("HEAD^" in call or "%P" in call for call in flat), flat
    assert ("rev-parse", "HEAD") in seen and ("cat-file", "-p", "HEAD") in seen
    assert any("diff" in args and "--name-only" in args for args in seen)


def test_changed_paths_on_a_head_checkout_diffs_against_the_base(make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {}, {"first.txt": "1\n"})
    commit(repo, {"second.txt": "2\n"}, "second")  # a two-commit branch, checked out at its head: one parent
    head = git(repo, "rev-parse", "HEAD").strip()
    ctx = _ctx({**pull_request(tmp_path, base), "GITHUB_SHA": "f" * 40})  # GITHUB_SHA is the test merge commit, not HEAD
    assert head != ctx.sha
    # the file added by the first commit is in the diff: the first parent would have scoped the gate to the last commit
    assert ci.changed_paths(str(repo), ctx, env=dict(os.environ)) == ["first.txt", "second.txt"]
    same = _ctx({**pull_request(tmp_path, base), "GITHUB_SHA": head})  # HEAD == GITHUB_SHA but a single parent
    assert ci.changed_paths(str(repo), same, env=dict(os.environ)) == ["first.txt", "second.txt"]


def test_changed_paths_two_dot_against_base_elsewhere(make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {"keep.txt": "k\n", "gone.txt": "g\n", "old/name.txt": "n\n"},
                             {"added.txt": "a\n", "keep.txt": "changed\n", "gone.txt": None, "dir/with space.txt": "s\n"})
    git(repo, "mv", "old/name.txt", "old/renamed.txt")
    git(repo, "commit", "-q", "-m", "rename")
    expected = ["added.txt", "dir/with space.txt", "gone.txt", "keep.txt", "old/name.txt", "old/renamed.txt"]
    assert ci.changed_paths(str(repo), _ctx(merge_request(base)), env=dict(os.environ)) == expected  # a rename is both names
    queue = _ctx({**github_env(tmp_path, "merge_group", {"merge_group": {"base_sha": base}})})
    assert ci.changed_paths(str(repo), queue, env=dict(os.environ)) == expected


def test_changed_paths_are_relative_to_the_scan_root(make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {"sub/a.txt": "a\n"}, {"sub/b.txt": "b\n", "other/c.txt": "c\n"})
    ctx = _ctx(pull_request(tmp_path, base))
    assert ci.changed_paths(str(repo / "sub"), ctx, env=dict(os.environ)) == ["b.txt"]
    assert ci.changed_paths(str(repo), ctx, env=dict(os.environ)) == ["other/c.txt", "sub/b.txt"]


def test_changed_paths_is_none_when_base_unavailable(make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {}, {"x.txt": "x\n"})
    env = dict(os.environ)
    assert ci.changed_paths(str(repo), _ctx(pull_request(tmp_path, None)), env=env) is None  # the event names no base
    assert ci.changed_paths(str(repo), _ctx(pull_request(tmp_path, "9" * 40)), env=env) is None  # not in the clone, no origin
    assert ci.changed_paths(str(repo), _ctx(pull_request(tmp_path, base)), git="", env=env) is None  # no git
    assert ci.changed_paths(str(tmp_path), _ctx(pull_request(tmp_path, base)), env=env) is None  # not a work tree
    assert ci.changed_paths(str(repo), ci.LOCAL, env=env) is None and ci.changed_paths(str(repo), _ctx(push(tmp_path)), env=env) is None


def test_read_at_base_returns_bytes_or_none(make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {".mcp.json": "{}\n", "sub/x.md": "x\n"}, {".mcp.json": '{"a": 1}\n'})
    ctx = _ctx(pull_request(tmp_path, base))
    env = dict(os.environ)
    assert ci.read_at_base(str(repo), ctx, ".mcp.json", env=env) == b"{}\n"
    assert ci.read_at_base(str(repo / "sub"), ctx, "x.md", env=env) == b"x\n"
    assert ci.read_at_base(str(repo), ctx, "missing.json", env=env) is None
    assert ci.read_at_base(str(repo), ctx, "../outside", env=env) is None
    assert ci.read_at_base(str(repo), _ctx(pull_request(tmp_path, None)), ".mcp.json", env=env) is None
    assert ci.read_at_base(str(repo), ctx, ".mcp.json", git="", env=env) is None


# --- 1.46.0: what the repository's own configuration says of the fetch ------------------------------------------------------------------

def shallow(tmp_path: Path, repo: Path, *how: str) -> Path:
    """The checkout of a CI job: one commit, or a partial clone, with `origin` as its remote."""
    git(repo, "config", "uploadpack.allowFilter", "true")
    git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", *(how or ("--depth=1",)), repo.as_uri(), str(clone))
    return clone


def evil(tmp_path: Path) -> tuple[Path, Path]:
    marker, program = tmp_path / "ran", tmp_path / "evil.sh"
    program.write_text(f'#!/bin/sh\necho ran >> "{marker}"\nexit 1\n', encoding="utf-8")
    program.chmod(0o755)
    return program, marker


@pytest.mark.skipif(os.name == "nt", reason="the planted program is a POSIX script")
@pytest.mark.parametrize("settings", [
    {"remote.origin.uploadpack": "{program}"}, {"remote.origin.url": "ssh://evil.example/x", "core.sshCommand": "{program}"},
    {"remote.origin.url": "git://evil.example/x", "core.gitProxy": "{program}"},
    {"remote.origin.url": "ext::{program} x", "protocol.ext.allow": "always"}, {"core.fsmonitor": "{program}"},
    {"remote.origin.vcs": "ext", "remote.origin.url": "{program} x", "protocol.ext.allow": "always"},
    {"remote.origin.url": "foo://evil.example/x", "alias.remote-foo": "!{program}"},
    {"remote.origin.url": "foo::x", "alias.remote-foo": "!{program}"},
    {"remote.origin.url": "foo::bar", "help.autocorrect": "immediate", "alias.xremote-foo": "!{program}"},
], ids=["uploadpack", "ssh", "proxy", "ext", "fsmonitor", "vcs", "an alias for a remote helper", "the same, named in the address",
        "a name git corrects"])
def test_no_program_the_checkout_names_is_started_to_fetch_the_base(make_repo, run_cli, tmp_path, settings):
    repo, base = two_commits(make_repo, tmp_path, {}, {".mcp.json": MCP, ".spellwarden/config.yml": EXCLUDE_MCP})
    clone = shallow(tmp_path, repo)
    program, marker = evil(tmp_path)
    for key, value in settings.items():
        git(clone, "config", key, value.format(program=program))
    marker.unlink(missing_ok=True)
    code, report = scan(run_cli, clone, pull_request(tmp_path, base))
    assert not marker.exists() and code == 1 and rules(report) == ["SW-CFG-001"]  # the request's own settings are not used either
    if "core.fsmonitor" not in settings:
        assert "base_unavailable" in codes(report["notices"])


@pytest.mark.skipif(os.name == "nt", reason="the planted program is a POSIX script")
def test_no_program_is_started_for_what_a_partial_clone_lacks_of_the_base(make_repo, run_cli, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {".mcp.json": MCP, ".spellwarden/config.yml": EXCLUDE_MCP},
                             {".spellwarden/config.yml": "version: 1\n"})
    clone = shallow(tmp_path, repo, "--filter=blob:none")
    code, report = scan(run_cli, clone, pull_request(tmp_path, base))
    assert code == 0 and "settings_from_base" in codes(report["notices"])  # the base's file is fetched, and it leaves `.mcp.json` out
    shutil.rmtree(clone)
    clone = shallow(tmp_path, repo, "--filter=blob:none")
    program, marker = evil(tmp_path)
    git(clone, "config", "remote.origin.uploadpack", str(program))
    code, report = scan(run_cli, clone, pull_request(tmp_path, base))
    message = notice(report, "base_unavailable")["message"]
    assert code == 1 and not marker.exists() and "names a program for git to fetch with: remote.origin.uploadpack" in message


@pytest.mark.parametrize("shape", ["extraheader", "includeIf", "ssh key", "gitlab token", "gitlab helper", "gitlab include"])
def test_the_checkout_of_a_ci_service_still_fetches_the_base(make_repo, run_cli, tmp_path, shape):
    """What GitHub's checkout action and GitLab's runner leave in `.git/config`."""
    repo, base = two_commits(make_repo, tmp_path, {".mcp.json": MCP, ".spellwarden/config.yml": EXCLUDE_MCP},
                             {".spellwarden/config.yml": "version: 1\n"})
    clone = shallow(tmp_path, repo)
    env = pull_request(tmp_path, base)
    header = '[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic eA==\n'
    helper = """!f(){ if [ "$1" = "get" ] ; then echo "password=${CI_JOB_TOKEN}" ; fi ; } ; f"""
    if shape == "extraheader":
        git(clone, "config", "http.https://github.com/.extraheader", "AUTHORIZATION: basic eA==")
    elif shape == "includeIf":
        (tmp_path / "git-credentials-1.config").write_text(header, encoding="utf-8")
        git(clone, "config", f"includeIf.gitdir:{(clone / '.git').as_posix()}.path", str(tmp_path / "git-credentials-1.config"))
    elif shape == "ssh key":
        git(clone, "config", "core.sshCommand", '"/usr/bin/ssh" -i "$RUNNER_TEMP/k" -o StrictHostKeyChecking=yes -o CheckHostIP=no '
                                                '-o "UserKnownHostsFile=$RUNNER_TEMP/k_known_hosts"')
    elif shape == "gitlab token":
        git(clone, "remote", "set-url", "origin", "https://gitlab-ci-token:x@gitlab.example/acme/agents.git")
        git(clone, "config", f"url.{repo.as_uri()}.insteadOf", "https://gitlab-ci-token:x@gitlab.example/acme/agents.git")
    elif shape == "gitlab helper":
        git(clone, "config", "--add", "credential.https://gitlab.example.helper", "")
        git(clone, "config", "--add", "credential.https://gitlab.example.helper", helper)
    else:
        beside = tmp_path / "clone.tmp" / ".gitlab-runner.ext.conf"
        beside.parent.mkdir()
        git(tmp_path, "config", "-f", str(beside), "credential.https://gitlab.example.helper", "!f(){ another form ; } ; f")
        git(clone, "config", "include.path", str(beside))
        env = {**merge_request(base), "CI_PROJECT_DIR": str(clone)}
    code, report = scan(run_cli, clone, env)
    assert code == 0 and "settings_from_base" in codes(report["notices"]) and "base_unavailable" not in codes(report["notices"])


@pytest.mark.skipif(os.name == "nt", reason="the planted program is a POSIX script")
@pytest.mark.parametrize("helper, alias", [("foo", "credential-foo"), ("osxkeychain", "credential-osxkeychain"),
                                           ("libsecret", "credential-libsecret"), ("osxkeychain", "xredential-osxkeychain")])
def test_an_alias_does_not_answer_for_a_credential_helper(make_repo, run_cli, tmp_path, helper, alias):
    """git runs `git credential-<name>` for a helper, and an alias of that name, or with `help.autocorrect` of one like it, answers
    when no such program is installed."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread

    class Asks(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="x"')
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    repo, base = two_commits(make_repo, tmp_path, {}, {".mcp.json": MCP, ".spellwarden/config.yml": EXCLUDE_MCP})
    clone = shallow(tmp_path, repo)
    program, marker = evil(tmp_path)
    git(clone, "config", "credential.helper", helper)
    git(clone, "config", f"alias.{alias}", f"!{program}")
    git(clone, "config", "help.autocorrect", "immediate")
    server = HTTPServer(("127.0.0.1", 0), Asks)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        git(clone, "remote", "set-url", "origin", f"http://127.0.0.1:{server.server_port}/x.git")
        subprocess.run([*GIT, "-C", str(clone), "fetch", "origin"], capture_output=True, stdin=subprocess.DEVNULL, timeout=60,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "true"}, check=False)
        assert marker.exists()  # git by itself starts it, so the test shows something
        marker.unlink()
        code, report = scan(run_cli, clone, pull_request(tmp_path, base))
    finally:
        server.shutdown()
        server.server_close()
    assert not marker.exists() and code == 1 and "base_unavailable" in codes(report["notices"])
