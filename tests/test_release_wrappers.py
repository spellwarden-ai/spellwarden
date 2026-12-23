"""Spec 7.5: `scripts/release-wrappers.py` prepares the wrapper release branches after checking the manifest
against PyPI and the registry, and with `--tag` creates signed tags only on merged commits whose pipelines passed.
It never pushes. git, gh and docker are faked; nothing here opens a socket or runs a subprocess."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
spec = importlib.util.spec_from_file_location("release_wrappers", SCRIPTS / "release-wrappers.py")
rw = importlib.util.module_from_spec(spec)
sys.modules["release_wrappers"] = rw  # dataclasses look their module up while the class is created
spec.loader.exec_module(rw)

V = "1.0.0"
WHEEL = "a" * 64
SDIST = "b" * 64
DIGEST = "sha256:" + "c" * 64
ACTION_SHA = "d" * 40
GITLAB_SHA = "e" * 40
DEPS = "# from uv export\npyyaml==6.0.2 \\\n    --hash=sha256:" + "1" * 64 + "\n"
TEMPLATE = ('spec:\n  inputs:\n    stage:          {default: test}\n'
            '    image:          {default: "registry.gitlab.com/spellwarden-ai/scan/scanner-test:0.3.0"}\n---\n')

ACTION_README = """      - uses: spellwarden-ai/scan@<sha>  # v0.9.1
pipx run spellwarden==0.9.1 lock
git -c gpg.ssh.allowedSignersFile=allowed_signers verify-tag v0.9.1
"""
GITLAB_README = """  - component: gitlab.com/spellwarden-ai/scan/scan@0.9.1
`component: $CI_SERVER_FQDN/<your group>/scan/scan@0.9.1`. The ping
pipx run spellwarden==0.9.1 baseline add
Include the component by a full version (`@0.9.1`), not by `~latest`.
git -c gpg.ssh.allowedSignersFile=allowed_signers verify-tag 0.9.1
"""
FACTS = """The input `attest` needs `v0.9.1` or later, and `preset` needs 0.9.1 or later (0.9.0 has neither).
It loads `actions/attest` with the Action from `v0.9.1` on. Since 0.9.1 `spellwarden` 0.9.1 reads more.
| `v0.9.1` | runs `spellwarden` 0.9.1 |
| `0.9.0` | runs `spellwarden` 0.9.0 |
      - uses: actions/checkout@<sha>  # v0.9.1
      - uses: spellwarden-ai/scan@0123456789012345678901234567890123456789  # v0.9.1
Include it by a full version (`@0.9.1` or later).
"""


class Fake:
    """Answers commands by their longest matching prefix and records every call."""

    def __init__(self, answers: dict[tuple[str, ...], tuple[int, str]]):
        self.answers = answers
        self.calls: list[list[str]] = []

    def __call__(self, cmd, cwd=None):  # noqa: ARG002 (the runner's signature)
        self.calls.append(list(cmd))
        best = None
        for prefix, answer in self.answers.items():
            if tuple(cmd[:len(prefix)]) == prefix and (best is None or len(prefix) > len(best[0])):
                best = (prefix, answer)
        return best[1] if best else (0, "")


def _manifest():
    return json.dumps({"version": V, "wheel_sha256": WHEEL, "sdist_sha256": SDIST, "image_digest": DIGEST,
                       "action_commit": None, "component_commit": None})


def _pypi(wheel=WHEEL):
    return {"urls": [
        {"filename": f"spellwarden-{V}-py3-none-any.whl", "packagetype": "bdist_wheel", "digests": {"sha256": wheel}},
        {"filename": f"spellwarden-{V}.tar.gz", "packagetype": "sdist", "digests": {"sha256": SDIST}}]}


def _dirs(tmp_path):
    engine, action, gitlab = (tmp_path / n for n in ("spellwarden-oss", "scan-action", "scan-gitlab"))
    (engine / "docker").mkdir(parents=True)
    (engine / "docker" / "requirements.deps.txt").write_text(DEPS)
    (engine / "allowed_signers").write_text("# header\nowner@example.invalid namespaces=\"git\" ssh-ed25519 AAAA\n")
    (action / "fixtures" / "clean").mkdir(parents=True)
    (action / "fixtures" / "clean" / "expect.json").write_text('{"exit_code": 0}\n')
    (action / "requirements.txt").write_text("old\n")
    (gitlab / "templates").mkdir(parents=True)
    (gitlab / "templates" / "scan.yml").write_text(TEMPLATE)
    (action / "README.md").write_text(ACTION_README + FACTS)
    (gitlab / "README.md").write_text(GITLAB_README + FACTS)
    return engine, action, gitlab


def _ctx(tmp_path, runner, http):
    engine, action, gitlab = _dirs(tmp_path)
    return rw.Context(version=V, engine=engine, action=action, gitlab=gitlab, runner=runner, http=http)


PREPARE_OK = {
    ("gh", "release", "download"): (0, _manifest()),
    ("docker", "buildx", "imagetools", "inspect"): (0, json.dumps({"digest": DIGEST})),
    ("git", "status", "--porcelain"): (0, ""),
    ("git", "rev-parse", "--verify", "--quiet", f"refs/heads/release/{V}"): (1, ""),
}


def test_action_requirements_pins_the_wheel_and_pyyaml():
    text = rw.action_requirements(V, WHEEL, rw.deps_lines(DEPS))
    assert text.splitlines()[0].startswith("# Written by")
    assert f"spellwarden=={V} \\\n    --hash=sha256:{WHEEL}\n" in text
    assert "pyyaml==6.0.2" in text and "# from uv export" not in text


def test_set_component_image_replaces_the_one_default():
    new = rw.set_component_image(TEMPLATE, f"ghcr.io/spellwarden-ai/spellwarden:{V}@{DIGEST}")
    assert f'image:          {{default: "ghcr.io/spellwarden-ai/spellwarden:{V}@{DIGEST}"}}' in new
    assert new.count("ghcr.io") == 1 and "scanner-test" not in new
    with pytest.raises(rw.ReleaseError):
        rw.set_component_image("spec:\n  inputs: {}\n", "x")
    with pytest.raises(rw.ReleaseError):
        rw.set_component_image(TEMPLATE + TEMPLATE, "x")


def test_the_examples_of_a_readme_name_the_release_and_what_came_with_a_version_stays():
    for readme in (ACTION_README, GITLAB_README):
        assert rw.set_readme_examples(readme + FACTS, "1.46.0") == readme.replace("0.9.1", "1.46.0") + FACTS
        assert rw.set_readme_examples(readme, "0.9.1") == readme
    with pytest.raises(rw.ReleaseError, match="README"):
        rw.set_readme_examples(FACTS, "1.46.0")


def test_an_example_never_moves_to_a_lower_version():
    """A fix of an older line, released after a newer one."""
    for readme in (ACTION_README, GITLAB_README):
        newer = readme.replace("0.9.1", "0.10.0")
        assert rw.set_readme_examples(newer, "0.9.2") == newer


def test_a_readme_without_an_example_stops_the_run_before_any_file_is_written(tmp_path):
    for name, untouched, content in (("action", "requirements.txt", "old\n"), ("gitlab", "templates/scan.yml", TEMPLATE)):
        ctx = _ctx(tmp_path / name, Fake(PREPARE_OK), lambda _url: _pypi())
        (getattr(ctx, name) / "README.md").write_text(FACTS)
        with pytest.raises(rw.ReleaseError, match="README"):
            rw.prepare(ctx)
        assert (getattr(ctx, name) / untouched).read_text() == content


def test_prepare_moves_the_readme_examples_and_commits_them(tmp_path):
    runner = Fake(PREPARE_OK)
    ctx = _ctx(tmp_path, runner, lambda _url: _pypi())
    rw.prepare(ctx)
    assert (ctx.action / "README.md").read_text() == ACTION_README.replace("0.9.1", V) + FACTS
    assert (ctx.gitlab / "README.md").read_text() == GITLAB_README.replace("0.9.1", V) + FACTS
    assert ["git", "add", "-A", "--", "requirements.txt", "README.md"] in runner.calls


def test_prepare_writes_both_files_on_release_branches_and_pushes_nothing(tmp_path):
    runner = Fake(PREPARE_OK)
    ctx = _ctx(tmp_path, runner, lambda _url: _pypi())
    printed = rw.prepare(ctx)
    assert f"sha256:{WHEEL}" in (ctx.action / "requirements.txt").read_text()
    assert f"spellwarden:{V}@{DIGEST}" in (ctx.gitlab / "templates" / "scan.yml").read_text()
    switches = [c for c in runner.calls if c[:3] == ["git", "switch", "-c"]]
    assert switches == [["git", "switch", "-c", f"release/{V}", "origin/main"]] * 2
    assert not any("push" in c for c in runner.calls)
    assert any(f"push -u origin release/{V}" in line for line in printed)


def test_prepare_retires_the_test_image_and_recopies_the_fixtures(tmp_path):
    runner = Fake(PREPARE_OK)
    ctx = _ctx(tmp_path, runner, lambda _url: _pypi())
    (ctx.gitlab / "ci" / "test-image").mkdir(parents=True)
    (ctx.gitlab / "ci" / "test-image" / "Dockerfile").write_text("FROM x\n")
    (ctx.gitlab / "ci" / "fixture-pipeline.yml").write_text(
        "include:\n  - component: x\n    inputs:\n      telemetry: false\n"
        "      image: $CI_REGISTRY_IMAGE/scanner-test:$CI_COMMIT_SHA  # the pre-1.0 test image of this commit; 1.0.0 removes this line\n")
    printed = rw.prepare(ctx)
    assert ["git", "rm", "-r", "-q", "ci/test-image"] in runner.calls
    assert (ctx.gitlab / "ci" / "fixture-pipeline.yml").read_text() == "include:\n  - component: x\n    inputs:\n      telemetry: false\n"
    assert ["git", "add", "-A", "--", "templates/scan.yml", "README.md", "ci/fixture-pipeline.yml", "fixtures"] in runner.calls
    for copy in (ctx.gitlab / "fixtures", ctx.engine / "fixtures" / "repos"):
        assert (copy / "clean" / "expect.json").read_text() == '{"exit_code": 0}\n'
    assert any("fixtures/repos" in line and "commit" in line for line in printed)


def test_equal_fixtures_are_left_alone(tmp_path):
    ctx = _ctx(tmp_path, Fake(PREPARE_OK), lambda _url: _pypi())
    for copy in (ctx.gitlab / "fixtures", ctx.engine / "fixtures" / "repos"):
        (copy / "clean").mkdir(parents=True)
        (copy / "clean" / "expect.json").write_text('{"exit_code": 0}\n')
    runner = ctx.runner
    printed = rw.prepare(ctx)
    assert ["git", "add", "-A", "--", "templates/scan.yml", "README.md"] in runner.calls
    assert not any(c[:2] == ["git", "rm"] for c in runner.calls)
    assert not any("fixtures/repos" in line for line in printed)


def test_a_byte_code_cache_is_no_fixture_difference(tmp_path):
    source, target = tmp_path / "source", tmp_path / "target"
    for root in (source, target):
        (root / "clean").mkdir(parents=True)
        (root / "clean" / "expect.json").write_text('{"exit_code": 0}\n')
    (source / "__pycache__").mkdir()
    (source / "__pycache__" / "make_repo.cpython-312.pyc").write_bytes(b"\x00")
    assert rw.sync_fixtures(source, target) is False
    (source / "clean" / "expect.json").write_text('{"exit_code": 1}\n')
    assert rw.sync_fixtures(source, target) is True
    assert not (target / "__pycache__").exists()


def test_prepare_refuses_a_pypi_hash_that_differs_from_the_manifest(tmp_path):
    ctx = _ctx(tmp_path, Fake(PREPARE_OK), lambda _url: _pypi(wheel="f" * 64))
    with pytest.raises(rw.ReleaseError, match="PyPI"):
        rw.prepare(ctx)


def test_prepare_refuses_an_image_digest_that_differs(tmp_path):
    answers = {**PREPARE_OK, ("docker", "buildx", "imagetools", "inspect"): (0, json.dumps({"digest": "sha256:" + "9" * 64}))}
    with pytest.raises(rw.ReleaseError, match="image"):
        rw.prepare(_ctx(tmp_path, Fake(answers), lambda _url: _pypi()))


def test_prepare_refuses_a_dirty_wrapper_checkout(tmp_path):
    answers = {**PREPARE_OK, ("git", "status", "--porcelain"): (0, " M action.yml\n")}
    with pytest.raises(rw.ReleaseError, match="uncommitted"):
        rw.prepare(_ctx(tmp_path, Fake(answers), lambda _url: _pypi()))


def _tag_answers(overrides: dict | None = None):
    answers = {
        ("gh", "release", "download"): (0, _manifest()),
        ("git", "config", "--get", "spellwarden.tagSigningKey"): (0, "/keys/spellwarden_tags.pub\n"),
        ("git", "fetch"): (0, ""),
        ("git", "rev-parse", "origin/main"): (0, ACTION_SHA + "\n"),
        ("git", "show", "origin/main:requirements.txt"): (0, f"spellwarden=={V} \\\n    --hash=sha256:{WHEEL}\n"),
        ("git", "show", "origin/main:templates/scan.yml"): (0, f'image: {{default: "ghcr.io/spellwarden-ai/spellwarden:{V}@{DIGEST}"}}'),
        ("git", "rev-parse", "--verify", "--quiet"): (1, ""),
        ("gh", "api"): (0, "build\tcompleted\tsuccess\nlint\tcompleted\tsuccess\n"
                              "pull-request-cases\tcompleted\tskipped\nbase-settings (pull request)\tcompleted\tskipped\n"),
    }
    answers.update(overrides or {})
    return answers


def _gitlab_http(status="success"):
    return lambda _url: [{"id": 7, "sha": GITLAB_SHA, "status": status}]


def test_tag_creates_signed_tags_on_passed_commits_and_pushes_nothing(tmp_path):
    runner = Fake(_tag_answers())
    printed = rw.tag(_ctx(tmp_path, runner, _gitlab_http()))
    # Only the tag commands use SSH, with the dedicated key; the repositories' own commit signing is left alone.
    ssh = ["git", "-c", "gpg.format=ssh", "-c", "user.signingkey=/keys/spellwarden_tags.pub", "tag"]
    tags = [c for c in runner.calls if c[:6] == ssh and "-s" in c]
    assert [c[6:] for c in tags] == [
        ["-s", f"v{V}", "-m", f"spellwarden {V}", ACTION_SHA],
        ["-f", "-s", "v1", "-m", f"spellwarden v1, currently {V}", ACTION_SHA],
        ["-s", V, "-m", f"spellwarden {V}", ACTION_SHA],
    ]
    assert any(c[:5] == ["git", "-c", f"gpg.ssh.allowedSignersFile={tmp_path / 'spellwarden-oss' / 'allowed_signers'}",
                         "-c", "gpg.minTrustLevel=fully"]
               for c in runner.calls)
    assert not any("push" in c for c in runner.calls)
    assert f"git -C {tmp_path / 'scan-action'} push --force origin v1" in printed


def test_tag_refuses_a_failed_check_run(tmp_path):
    runner = Fake(_tag_answers({("gh", "api"): (0, "build\tcompleted\tfailure\n")}))
    with pytest.raises(rw.ReleaseError, match="check run"):
        rw.tag(_ctx(tmp_path, runner, _gitlab_http()))
    assert not any(c[:2] == ["git", "tag"] for c in runner.calls)


@pytest.mark.parametrize("runs", [
    "", "build\tcompleted\tcancelled\n", "build\tcompleted\ttimed_out\n", "build\tcompleted\taction_required\n",
    "build\tin_progress\t\n", "only-pr\tcompleted\tskipped\n",
])
def test_tag_refuses_check_runs_that_did_not_all_pass(runs, tmp_path):
    # Skipped and neutral runs pass (a push skips the pull-request-only jobs), but not alone, and nothing else does.
    runner = Fake(_tag_answers({("gh", "api"): (0, runs)}))
    with pytest.raises(rw.ReleaseError, match="check run"):
        rw.tag(_ctx(tmp_path, runner, _gitlab_http()))
    assert not any(c[:2] == ["git", "tag"] for c in runner.calls)


def test_tag_refuses_a_gitlab_pipeline_that_did_not_pass(tmp_path):
    with pytest.raises(rw.ReleaseError, match="pipeline"):
        rw.tag(_ctx(tmp_path, Fake(_tag_answers()), _gitlab_http("failed")))


def test_tag_refuses_without_an_ssh_signing_key(tmp_path):
    runner = Fake(_tag_answers({("git", "config", "--get", "spellwarden.tagSigningKey"): (1, "")}))
    with pytest.raises(rw.ReleaseError, match="spellwarden.tagSigningKey"):
        rw.tag(_ctx(tmp_path, runner, _gitlab_http()))


def test_tag_refuses_a_main_that_does_not_pin_the_release(tmp_path):
    runner = Fake(_tag_answers({("git", "show", "origin/main:requirements.txt"): (0, "spellwarden==0.3.0\n")}))
    with pytest.raises(rw.ReleaseError, match="requirements.txt"):
        rw.tag(_ctx(tmp_path, runner, _gitlab_http()))


def test_tag_refuses_an_existing_release_tag(tmp_path):
    runner = Fake(_tag_answers({("git", "rev-parse", "--verify", "--quiet"): (0, ACTION_SHA)}))
    with pytest.raises(rw.ReleaseError, match="exists"):
        rw.tag(_ctx(tmp_path, runner, _gitlab_http()))


# --- the three fixture trees (O3 plan P13) ------------------------------------------------------------------------------
# `release-wrappers.py` copies scan-action/fixtures over scan-gitlab/fixtures and this repository's fixtures/repos, so
# before a release the three trees are byte-equal. The connected fixtures (`connected/`, `make_repo.py`, `check.py` and the
# `connected` variant in `findings/expect.json`, which `release.yml` runs) are committed here first and reach the wrappers in O3 Tasks 26 and 27: until a checkout holds `connected/`, it has not
# received the 1.2.0 fixtures, and comparing it would only repeat that it is behind.

FIXTURES = SCRIPTS.parents[0] / "fixtures" / "repos"


def _fixture_gap(own: Path, other: Path) -> str | None:
    """Why `other` is not compared with `own` (a reason to skip), or None when it is."""
    if not other.is_dir():
        return f"no checkout at {other}"
    if (own / "connected").is_dir() and not (other / "connected").is_dir():
        return f"{other} has not received the 1.2.0 fixtures yet (no connected/): O3 Tasks 26 and 27 copy them"
    if (own / "a2a").is_dir() and not (other / "a2a").is_dir():  # O4: the a2a case reaches the wrappers in O4 Task 14
        return f"{other} has not received the 1.3.0 fixtures yet (no a2a/): O4 Task 14 copies them"
    return None


@pytest.mark.parametrize("sibling", ["scan-action", "scan-gitlab"])
def test_fixtures_repos_equals_each_wrapper_checkout_that_has_the_1_2_0_fixtures(sibling):
    other = FIXTURES.parents[2] / sibling / "fixtures"
    reason = _fixture_gap(FIXTURES, other)
    if reason is not None:
        pytest.skip(reason)
    own, theirs = rw._tree(FIXTURES), rw._tree(other)
    assert sorted(own) == sorted(theirs)
    assert [path for path in own if own[path] != theirs[path]] == []


def test_a_sibling_is_compared_when_it_holds_the_connected_fixtures_and_skipped_before(tmp_path):
    own, other = tmp_path / "own", tmp_path / "other"
    (own / "connected").mkdir(parents=True)
    assert _fixture_gap(own, tmp_path / "absent") is not None            # no checkout: nothing to compare
    other.mkdir()
    assert "has not received" in _fixture_gap(own, other)               # a checkout from before 1.2.0: skipped, with a reason
    (other / "connected").mkdir()
    assert _fixture_gap(own, other) is None                             # it has them: the trees must be equal
    (own / "connected").rmdir()
    other_without = tmp_path / "older"
    other_without.mkdir()
    assert _fixture_gap(own, other_without) is None                     # nothing connected to receive: compared as ever


def test_a_sibling_without_the_a2a_case_is_skipped_until_o4_task_14_copies_it(tmp_path):
    own, other = tmp_path / "own", tmp_path / "other"
    (own / "a2a").mkdir(parents=True)
    other.mkdir()
    assert "1.3.0 fixtures" in _fixture_gap(own, other)                 # a checkout from before 1.3.0: skipped, with a reason
    (other / "a2a").mkdir()
    assert _fixture_gap(own, other) is None                             # it has the case: the trees must be equal
