"""Engine 1.29.0 (false-positives spec 5.15, T15; claim C23): SW-CFG-009 gives a semver tag with no `sha` low, always names the ref
in its evidence, and judges a `git-subdir` source, whose lock item and item details stay what 1.28.0 wrote."""
from __future__ import annotations

import json

from spellwarden_cli import details, lockfile
from spellwarden_cli.discover import discover
from spellwarden_cli.files import list_files
from spellwarden_cli.settings import Settings
from spellwarden_scan import RuleSet, scan_agent_config
from spellwarden_scan.agentconfig import parse_document

RULES = RuleSet.baseline()
SHA = "0123456789abcdef0123456789abcdef01234567"
SUBDIR = {"source": "git-subdir", "url": "https://github.com/o/mono.git", "path": "plugins/sub", "ref": "v1.2.3", "sha": SHA}
# The item 1.28.0 (`bc2ba02`) wrote for the plugin `sub` of `SUBDIR`: the `other:` string, `pin` and `ref` null
ITEM_1_28_0 = {"kind": "plugin", "path": ".claude-plugin/marketplace.json#sub",
               "source": 'other:{"path":"plugins/sub","ref":"v1.2.3","sha":"' + SHA + '","source":"git-subdir",'
                         '"url":"https://github.com/o/mono.git"}', "pin": None, "ref": None}


def cfg_009(*sources: dict) -> list[tuple[str, str]]:
    plugins = [{"name": f"p{index}", "source": source} for index, source in enumerate(sources)]
    document = parse_document("marketplace", ".claude-plugin/marketplace.json", json.dumps({"name": "m", "plugins": plugins}).encode())
    return [(f.severity, f.evidence) for f in scan_agent_config([document], RULES).findings if f.rule_id == "SW-CFG-009"]


def test_c23_a_semver_tag_is_low_a_branch_is_medium_and_the_evidence_names_the_ref():
    assert cfg_009({"source": "github", "repo": "acme/tool", "ref": "v1.2.3"}) == [
        ("low", "p0: github:acme/tool ref=v1.2.3 (no declared commit pin)")]
    assert cfg_009({"source": "github", "repo": "acme/tool", "ref": "refs/tags/2.0.0-rc.1"})[0][0] == "low"
    assert cfg_009({"source": "github", "repo": "acme/tool", "ref": "main"}) == [
        ("medium", "p0: github:acme/tool ref=main (no declared commit pin)")]
    assert cfg_009({"source": "github", "repo": "acme/tool"}) == [("medium", "p0: github:acme/tool ref=(none) (no declared commit pin)")]


def test_c23_a_git_subdir_source_is_judged():
    assert cfg_009({**SUBDIR, "sha": None, "ref": None})[0][0] == "medium"
    assert cfg_009({key: value for key, value in SUBDIR.items() if key != "sha"}) == [
        ("low", "p0: git-subdir:https://github.com/o/mono.git ref=v1.2.3 (no declared commit pin)")]
    assert cfg_009(SUBDIR) == []


def test_c23_the_lock_item_and_the_details_of_a_git_subdir_plugin_are_1_28_0_s(make_repo, tmp_path, run_cli):
    repo = make_repo(tmp_path / "repo", {".claude-plugin/marketplace.json": json.dumps(
        {"name": "acme", "plugins": [{"name": "sub", "source": SUBDIR}]})})
    found = discover(list_files(str(repo), Settings()))
    assert [item for item in lockfile.compute_lock(found)["items"] if item["kind"] == "plugin"] == [ITEM_1_28_0]
    assert details.item_details(found)[".claude-plugin/marketplace.json#sub"] == {"marketplace_item": ".claude-plugin/marketplace.json"}
    assert run_cli(["lock", str(repo)])[0] == 0
    written = json.loads((repo / ".spellwarden" / "lock.json").read_text(encoding="utf-8"))
    assert ITEM_1_28_0 in written["items"]
    assert run_cli(["lock", str(repo), "--check"])[0] == 0
