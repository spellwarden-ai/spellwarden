"""Engine 1.30.1 (spec 5.1.4 to 5.1.9; claims A2, A3, A4, A7, A8): from a real tree on disk with a real relative symbolic link,
discovery and `skill_identity.skill_hashes` give the hosted registry's golden pairs; the connected gate identifies a skill with an
accepted directory link by the folded identity (a skill with no link keeps its 1.30.0 identity) and calls a link it cannot hash
`unhashable`, naming it; the lock keeps its 1.30.0 form, which already covers the files behind the link; and under `--analyze` an
entry reports the folded identity while the cache stays keyed by the hash of the package's files."""
from __future__ import annotations

import json
import os
import re
import types

import pytest
from conftest import write_tree
from fake_model import FakeModel, completion

from spellwarden_scan import analyzer
from spellwarden_scan.identity import PackageHashes, package_files, package_sha256

from spellwarden_cli import analysis, connected, skill_identity
from spellwarden_cli.discover import discover
from spellwarden_cli.files import list_files
from spellwarden_cli.settings import Settings

SKILL = b"---\nname: x\ndescription: A test skill\nversion: 1.0.0\nlicense: MIT\n---\nRead the plan and summarise it.\n"
INNER = b"---\nname: inner\ndescription: An inner skill\nversion: 1.0.0\nlicense: MIT\n---\nList the steps.\n"
GOLDEN = {"skills/x/SKILL.md": SKILL, "skills/x/refs/c.md": b"See the plan.\n", "skills/x/inner/SKILL.md": INNER,
          "README.md": b"repo\n"}
PAIRS = {
    "golden": ("b248f12aa501480c6c5243ab84c33afb2360a16b93d58c918b80e0b3b379285d",
               "8f94ce61f09029017709b8f63da4732d6412f2b089060fb1e9762995d1b50356"),
    "golden+agents": ("7d27e2c6bc72c9491bcf5c0cb34bb0e72e0cb62d22b45ce770be0fcf2a218ef3",
                      "cc7c11f9567b57a7c44c5f9a3addd075669269e2740eea2da17574034b18b05a"),
    "changed+agents": ("2cc9e6739c728b15a1e22fc7f6413ac9b43d8aade93f84f02c0fbe795ef20465",
                       "2cc5db9f362d489f837ffe247843fcd1cdd689f5f6905a963a7db479dd912305"),
    "nested+link": ("087077b1affb38389203af26bd55e31982b2a0b09d7c6a5534a9bf2ccd44ca57",
                    "8f94ce61f09029017709b8f63da4732d6412f2b089060fb1e9762995d1b50356"),
}
LOCK_GOLDEN_AGENTS = "8dec57efd8be7755b395396e6daa5e08f0124da485d931eda0cd09ed763dccd1"  # the 1.30.0 lock item of skills/x
KEY = "sk-test-" + "0123456789abcdefghijABCDEFGHIJ0123456789"


def _symlink(target: str, link) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links cannot be created here")


def _tree(base, files: dict[str, bytes], links: dict[str, str]):
    write_tree(base, files)
    for link, target in links.items():
        _symlink(target, base.joinpath(*link.split("/")))
    return base


def _found(base):
    return discover(list_files(str(base), Settings(), git=""))


def _skill(found, path: str = "skills/x"):
    return next(skill for skill in found.skills if skill.path == path)


@pytest.mark.parametrize("case, files, links", [
    ("golden", GOLDEN, {}),
    ("golden+agents", GOLDEN, {"skills/x/.agents/skills": "../refs"}),
    ("changed+agents", {**GOLDEN, "skills/x/refs/c.md": b"See the plan, changed.\n"}, {"skills/x/.agents/skills": "../refs"}),
    ("nested+link", {**GOLDEN, "skills/x/inner/notes/n.md": b"note\n"}, {"skills/x/inner/shared": "notes"}),
])
def test_a2_a_real_tree_with_a_real_link_gives_the_golden_pairs(case, files, links, tmp_path):
    found = _found(_tree(tmp_path / "repo", files, links))
    assert found.errors == ()
    assert skill_identity.skill_hashes(found, _skill(found)) == PackageHashes(*PAIRS[case])


def test_a2_discovery_keeps_the_directory_each_accepted_link_names(tmp_path):
    found = _found(_tree(tmp_path / "repo", GOLDEN, {"skills/x/.agents/skills": "../refs"}))
    skill = _skill(found)
    assert skill.links == {"skills/x/.agents/skills": b"../refs"}
    assert skill.directories == {"skills/x/.agents/skills": "skills/x/refs"}


def test_a2_the_same_skill_at_the_top_of_a_tree(tmp_path):
    top = {path[len("skills/x/"):]: content for path, content in GOLDEN.items() if path.startswith("skills/x/")}
    found = _found(_tree(tmp_path / "repo", top, {".agents/skills": "../refs"}))
    assert found.errors == ()
    assert skill_identity.skill_hashes(found, _skill(found, ".")) == PackageHashes(*PAIRS["golden+agents"])


def _candidates(found, base):
    return {candidate.path: candidate for candidate in connected._skill_candidates(found, types.SimpleNamespace(root=str(base),
                                                                                                                env={}), None)}


def test_a3_the_connected_gate_identifies_a_linked_skill_by_the_folded_identity(tmp_path):
    base = _tree(tmp_path / "linked", GOLDEN, {"skills/x/.agents/skills": "../refs"})
    candidate = _candidates(_found(base), base)["skills/x"]
    assert candidate.identity == PAIRS["golden+agents"][1] and candidate.reason is None and candidate.label is None
    plain = _tree(tmp_path / "plain", GOLDEN, {})
    candidate = _candidates(_found(plain), plain)["skills/x"]
    assert candidate.identity == PAIRS["golden"][1] and candidate.reason is None


def test_a3_a_skill_with_no_link_keeps_its_1_30_0_identity(tmp_path):
    files = {"skills/a/SKILL.md": SKILL, "skills/a/scripts/run.sh": b"echo hi\n", "skills/a/b/SKILL.md": INNER}
    base = _tree(tmp_path / "repo", files, {})
    found = _found(base)
    for path, candidate in _candidates(found, base).items():
        skill = _skill(found, path)
        root = "" if skill.path == "." else skill.path
        assert candidate.identity == package_sha256(package_files(skill.files, root, skill.nested).files), path


def test_a4_a_link_the_identity_leaves_uncovered_makes_the_skill_unhashable_naming_it(tmp_path):
    base = _tree(tmp_path / "repo", GOLDEN, {"skills/x/.DS_Store": "refs"})
    found = _found(base)
    assert found.errors == () and _skill(found).links == {"skills/x/.DS_Store": b"refs"}
    candidate = _candidates(found, base)["skills/x"]
    assert candidate.identity is None and candidate.reason == "unhashable" and candidate.label == "x (skills/x/.DS_Store)"


def test_a7_the_lock_keeps_its_form_and_goes_stale_behind_the_link(tmp_path, run_cli):
    base = _tree(tmp_path / "repo", {**GOLDEN, "skills/x/more/d.md": b"More.\n"}, {"skills/x/.agents/skills": "../refs"})
    assert run_cli(["lock", str(base)])[0] == 0
    lock = json.loads((base / ".spellwarden" / "lock.json").read_text(encoding="utf-8"))
    (item,) = [entry for entry in lock["items"] if entry["path"] == "skills/x"]
    assert item["sha256"] != LOCK_GOLDEN_AGENTS  # skills/x/more/d.md is a member too
    assert run_cli(["lock", str(base), "--check"])[0] == 0
    (base / "skills" / "x" / "refs" / "c.md").write_bytes(b"See the plan, changed.\n")
    code, out, _ = run_cli(["lock", str(base), "--check"])
    assert code == 3 and "changed skill skills/x" in out
    assert run_cli(["lock", str(base)])[0] == 0
    os.remove(base / "skills" / "x" / ".agents" / "skills")
    _symlink("../more", base / "skills" / "x" / ".agents" / "skills")
    code, out, _ = run_cli(["lock", str(base), "--check"])
    assert code == 3 and "changed skill skills/x" in out


def test_a7_the_golden_tree_locks_to_the_1_30_0_value(tmp_path, run_cli):
    base = _tree(tmp_path / "repo", GOLDEN, {"skills/x/.agents/skills": "../refs"})
    assert run_cli(["lock", str(base)])[0] == 0
    lock = json.loads((base / ".spellwarden" / "lock.json").read_text(encoding="utf-8"))
    assert [entry["sha256"] for entry in lock["items"] if entry["path"] == "skills/x"] == [LOCK_GOLDEN_AGENTS]


def _answer(_handler, body):
    user = body["messages"][1]["content"]
    nonce = re.search(r"The nonce is ([0-9a-f]+)\.", user).group(1)
    categories = [{"id": c, "verdict": "none", "confidence": "low", "summary": "Nothing.", "spans": []} for c in analyzer.CATEGORIES]
    return 200, {"Content-Type": "application/json"}, completion(json.dumps({"nonce": nonce, "categories": categories,
        "overall": {"verdict": "ordinary", "confidence": "high", "summary": "Nothing."}}))


@pytest.fixture
def model():
    server = FakeModel(_answer)
    yield server
    server.close()


def _analyze(run_cli, base, out, server, cache) -> dict:
    report = out / "report.json"
    code, _, err = run_cli(["scan", str(base), "--no-telemetry", "--quiet", "--as-of", "2026-12-04", "--analyze",
                            "--model-endpoint", server.url, "--model", "test-model", "--analyze-cache", str(cache),
                            "--format", "json", "--output", str(report)], env={"SPELLWARDEN_MODEL_KEY": KEY})
    assert code in (0, 1), err
    return {entry["skill"]: entry for entry in json.loads(report.read_text(encoding="utf-8"))["analysis"]}


def test_a8_an_analysis_entry_reports_the_folded_identity_and_the_cache_keeps_its_key(tmp_path, run_cli, model):
    base = _tree(tmp_path / "repo", GOLDEN, {"skills/x/.agents/skills": "../refs"})
    cache = tmp_path / "cache"
    first = _analyze(run_cli, base, tmp_path / "a", model, cache)["skills/x"]
    assert first["status"] == "analyzed" and first["package_sha256"] == PAIRS["golden+agents"][1] and first["cached"] is False
    assert os.path.isfile(analysis.cache_path(str(cache), PAIRS["golden"][1], "test-model"))
    second = _analyze(run_cli, base, tmp_path / "b", model, cache)["skills/x"]
    assert second["cached"] is True and second["package_sha256"] == PAIRS["golden+agents"][1]


def test_a8_without_a_link_the_entry_is_1_30_0_s(tmp_path, run_cli, model):
    base = _tree(tmp_path / "repo", GOLDEN, {})
    entry = _analyze(run_cli, base, tmp_path / "a", model, tmp_path / "cache")["skills/x"]
    assert entry["package_sha256"] == PAIRS["golden"][1]


def test_a8_a_refused_link_reports_null_and_the_skill_is_still_analysed(tmp_path, run_cli, model):
    base = _tree(tmp_path / "repo", GOLDEN, {"skills/x/.DS_Store": "refs"})
    entry = _analyze(run_cli, base, tmp_path / "a", model, tmp_path / "cache")["skills/x"]
    assert entry["package_sha256"] is None and entry["status"] == "analyzed"
