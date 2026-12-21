"""The identities of an attestation: what a run can name by digest (skills, servers, commands, plugins, marketplaces, local plugin
folders, agent cards), in which digest form, and why the rest cannot be named."""
from __future__ import annotations

import hashlib
import json
from datetime import date
from types import SimpleNamespace

from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire
from conftest import write_tree

from spellwarden_scan import jcs_canonicalize
from spellwarden_scan.identity import plugin_identity_digest, server_identity

from spellwarden_cli import identities, run, skill_identity
from spellwarden_cli.discover import discover
from spellwarden_cli.files import list_files
from spellwarden_cli.report import AgentReport
from spellwarden_cli.settings import A2a, Settings

SKILL = "---\nname: {name}\ndescription: Does {name}.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\nRun it.\n"
PIN = "ab" * 20
OTHER_PIN = "cd" * 20
URL = "https://tools.example.com/mcp"


def mcp(servers: dict) -> str:
    return json.dumps({"mcpServers": servers}, indent=2) + "\n"


def settings_json(markets: dict) -> str:
    return json.dumps({"extraKnownMarketplaces": markets}, indent=2) + "\n"


def market(repo: str, sha: str) -> dict:
    return {"source": {"source": "github", "repo": repo, "sha": sha}}


def identify(tmp_path, files: dict, *, probes=None, agents=()):
    root = write_tree(tmp_path / "repo", files)
    found = discover(list_files(str(root), Settings(), git=""))
    options = run.ScanOptions(root=str(root), settings=Settings(), as_of=date(2026, 12, 21), env={})
    return found, identities.statement_identities(found, options, probes or {}, agents)


def by_kind(result, kind: str):
    return [row for row in result.items if row.kind == kind]


def test_a_skill_is_named_by_its_package_digest(tmp_path):
    found, result = identify(tmp_path, {"skills/x/SKILL.md": SKILL.format(name="x"), "skills/x/refs/a.md": "See the plan.\n"})
    (row,) = by_kind(result, "skill")
    assert row.subject == "skill:skills/x"
    assert row.name == "x"
    assert row.digest_form == "spellwarden-package-v1"
    assert row.digest == skill_identity.skill_hashes(found, found.skills[0]).package_sha256
    assert row.keys == ("skills/x",)
    assert result.unidentified == ()


def test_an_unprobed_server_is_named_by_its_address(tmp_path):
    _, result = identify(tmp_path, {".mcp.json": mcp({"tools": {"url": URL}})})
    (row,) = by_kind(result, "mcp-server")
    assert row.subject == f"mcp-server:{server_identity(URL)}"
    assert row.digest == server_identity(URL)
    assert row.digest_form == "spellwarden-server-v1"
    assert row.tools is None
    assert row.name == "tools"


def test_a_probed_server_is_named_by_the_tool_list_it_read(tmp_path):
    listing = SimpleNamespace(digest="e" * 64, kinds={"tools": SimpleNamespace(complete=True)}, kind_hashes=lambda: {"tools": "f" * 64})
    probes = {".mcp.json#tools": SimpleNamespace(item=".mcp.json#tools", status="probed", listing=listing)}
    _, result = identify(tmp_path, {".mcp.json": mcp({"tools": {"url": URL}})}, probes=probes)
    (row,) = by_kind(result, "mcp-server")
    assert row.subject == f"mcp-server:{server_identity(URL)}"
    assert row.digest == "e" * 64
    assert row.digest_form == "spellwarden-tools-v1"
    assert row.tools == {"read": ["tools"], "complete": {"tools": True}, "kind_hashes": {"tools": "f" * 64}}


def test_a_server_that_two_files_declare_is_one_item_with_both_entries(tmp_path):
    _, result = identify(tmp_path, {".mcp.json": mcp({"tools": {"url": URL}}), "sub/.mcp.json": mcp({"other": {"url": URL}})})
    (row,) = by_kind(result, "mcp-server")
    assert sorted(row.keys) == [".mcp.json#tools", "sub/.mcp.json#other"]
    assert len(row.entries) == 2


def test_a_server_declared_in_framework_code_is_named_like_one_declared_in_a_file(tmp_path):
    package = '{"name": "sw-fixture", "dependencies": {"@openai/agents": "^0.3.0"}}\n'
    agent = ('import { MCPServerStreamableHttp } from "@openai/agents";\n'
             f'export const docs = new MCPServerStreamableHttp({{ name: "docs", url: "{URL}" }});\n')
    found, result = identify(tmp_path, {"package.json": package, "agent.mjs": agent})
    assert found.code_documents
    (row,) = by_kind(result, "mcp-server")
    assert row.subject == f"mcp-server:{server_identity(URL)}"
    assert row.keys == ("agent.mjs#docs",)


def test_a_skill_says_which_files_its_digest_counts_where_its_folder_is_and_what_it_nests(tmp_path):
    files = {"skills/x/SKILL.md": SKILL.format(name="x"), "skills/x/refs/a.md": "See the plan.\n", "skills/x/.DS_Store": "junk",
             "skills/x/inner/SKILL.md": SKILL.format(name="inner")}
    _, result = identify(tmp_path, files)
    (row,) = [row for row in by_kind(result, "skill") if row.name == "x"]
    assert row.folder == "skills/x"
    assert row.counted == ("SKILL.md", "refs/a.md")
    assert row.nested == ("skills/x/inner",)
    assert row.lf_digest is None


def test_a_skill_with_crlf_text_files_also_has_the_digest_of_its_lf_form(tmp_path):
    crlf = {"skills/x/SKILL.md": SKILL.format(name="x").replace("\n", "\r\n"), "skills/x/blob.bin": b"a\r\n\x00b\r\n"}
    lf = {"skills/x/SKILL.md": SKILL.format(name="x"), "skills/x/blob.bin": b"a\r\n\x00b\r\n"}
    _, with_crlf = identify(tmp_path / "crlf", crlf)
    _, plain = identify(tmp_path / "lf", lf)
    (row,) = by_kind(with_crlf, "skill")
    (reference,) = by_kind(plain, "skill")
    assert row.digest != reference.digest
    assert row.lf_digest == reference.digest  # a file with a NUL byte keeps its line endings


def test_a_plugin_folder_says_where_it_is_and_which_files_its_digest_counts(tmp_path):
    listing = {"name": "m", "plugins": [{"name": "p", "source": "./plugins/p"}]}
    files = {".claude-plugin/marketplace.json": json.dumps(listing) + "\n",
             "plugins/p/.claude-plugin/plugin.json": json.dumps({"name": "p", "version": "1.0.0"}) + "\n"}
    _, result = identify(tmp_path, files)
    (row,) = by_kind(result, "plugin-dir")
    assert row.folder == "plugins/p" and row.counted == (".claude-plugin/plugin.json",) and row.nested == ()


def test_a_pinned_command_is_named_by_the_digest_of_its_identity(tmp_path):
    _, result = identify(tmp_path, {".mcp.json": mcp({"git": {"command": "uvx", "args": ["mcp-server-git==0.6.2"]}})})
    (row,) = by_kind(result, "mcp-command")
    assert row.digest_form == "spellwarden-command-v1"
    assert row.digest == hashlib.sha256(row.identity.encode("utf-8")).hexdigest()
    assert row.subject == "mcp-command:.mcp.json#git"


def test_a_guarded_and_an_unguarded_entry_of_one_command_have_one_digest(tmp_path):
    plain = {"command": "uvx", "args": ["mcp-server-git==0.6.2"]}
    guarded = {"command": "spellwarden", "args": ["guard", "--item", "b/.mcp.json#git", "--", "uvx", "mcp-server-git==0.6.2"]}
    _, result = identify(tmp_path, {"a/.mcp.json": mcp({"git": plain}), "b/.mcp.json": mcp({"git": guarded})})
    rows = by_kind(result, "mcp-command")
    assert [row.scope for row in rows] == [("a/.mcp.json#git",), ("b/.mcp.json#git",)]
    assert rows[0].digest == rows[1].digest and result.unidentified == ()


def test_a_command_that_is_not_pinned_has_no_digest_and_says_why(tmp_path):
    _, result = identify(tmp_path, {".mcp.json": mcp({"git": {"command": "npx", "args": ["some-server"]}})})
    assert by_kind(result, "mcp-command") == []
    assert result.unidentified == (("mcp-command", ".mcp.json#git", "unpinned"),)


def test_what_the_gate_cannot_name_is_listed_with_its_reason_and_is_no_subject(tmp_path):
    servers = {"hosted": {"type": "http", "url": "https://${HOST}/mcp"}, "plain": {"type": "http", "url": "http://tools.example.com/mcp"},
               "mirror": {"command": "uvx", "args": ["mcp-server-git==0.6.2"]}, "loose": {"command": "npx", "args": ["some-server"]}}
    files = {".mcp.json": mcp(servers), "pip.conf": "[global]\nindex-url = https://pip.example.com/simple\n"}
    _, result = identify(tmp_path, files)
    assert result.items == ()
    assert dict(((kind, item), reason) for kind, item, reason in result.unidentified) == {
        ("mcp-server", ".mcp.json#hosted"): "unresolved", ("mcp-server", ".mcp.json#plain"): "insecure",
        ("mcp-command", ".mcp.json#mirror"): "resolver_override", ("mcp-command", ".mcp.json#loose"): "unpinned"}


def test_a_marketplace_pinned_at_a_commit_is_named_by_its_git_identity(tmp_path):
    _, result = identify(tmp_path, {".claude/settings.json": settings_json({"acme": market("acme/tools", PIN)})})
    (row,) = by_kind(result, "marketplace")
    assert row.subject.startswith("marketplace:")
    assert row.digest_form == "spellwarden-git-identity-v1"
    assert row.digest == plugin_identity_digest(row.identity)
    assert row.commit == PIN


def test_one_name_at_two_commits_gets_a_suffix_from_each_digest(tmp_path):
    files = {".claude/settings.json": settings_json({"acme": market("acme/tools", PIN)}),
             "sub/.claude/settings.json": settings_json({"acme": market("acme/tools", OTHER_PIN)})}
    _, result = identify(tmp_path, files)
    rows = by_kind(result, "marketplace")
    assert len(rows) == 2
    for row in rows:
        assert row.subject.endswith(f"@{row.digest[:12]}")
    assert len({row.subject for row in rows}) == 2


def test_a_plugin_folder_is_named_by_its_package_digest(tmp_path):
    listing = {"name": "m", "plugins": [{"name": "p", "source": "./plugins/p"}]}
    files = {".claude-plugin/marketplace.json": json.dumps(listing) + "\n",
             "plugins/p/.claude-plugin/plugin.json": json.dumps({"name": "p", "version": "1.0.0"}) + "\n",
             "plugins/p/skills/s/SKILL.md": SKILL.format(name="s")}
    found, result = identify(tmp_path, files)
    rows = by_kind(result, "plugin-dir")
    assert [row.subject for row in rows] == ["plugin-dir:plugins/p"]
    assert rows[0].digest_form == "spellwarden-package-v1"
    assert rows[0].keys == ("plugins/p",)
    assert len(found.plugin_dirs) == 1


def test_a_repository_card_is_named_by_the_digest_of_its_bytes(tmp_path):
    body = card_bytes(clean_card())
    agent = AgentReport("a2a-card:.well-known/agent-card.json", "repository", "well_known", "checked")
    _, result = identify(tmp_path, {".well-known/agent-card.json": body}, agents=[agent])
    (row,) = by_kind(result, "agent-card")
    assert row.subject == "agent-card:.well-known/agent-card.json"
    assert row.digest == hashlib.sha256(body).hexdigest()
    assert row.digest_form == "file-sha256-v1"


def test_a_card_that_was_not_checked_has_no_digest_and_says_why(tmp_path):
    agent = AgentReport("a2a-agent:https://agent.example.com/", "remote", "base", "skipped", skip_reason="needs_probe")
    _, result = identify(tmp_path, {"README.md": "x\n"}, agents=[agent])
    assert by_kind(result, "agent-card") == []
    assert result.unidentified == (("agent-card", "https://agent.example.com/", "needs_probe"),)


def test_a_remote_card_is_named_by_the_canonical_form_of_the_card_as_parsed(tmp_path, monkeypatch):
    card = clean_card()
    wire = Wire(monkeypatch, {"https://agent.example.com/.well-known/agent-card.json":
                              (200, {"Content-Type": "application/json"}, card_bytes(card))})
    root = write_tree(tmp_path / "repo", {"README.md": "x\n"})
    options = run.ScanOptions(root=str(root), settings=Settings(probe=True, a2a=A2a(agents=("https://agent.example.com/",))),
                              as_of=date(2026, 12, 21), env={})
    report = run.scan(options)
    assert wire.urls == ["https://agent.example.com/.well-known/agent-card.json"]
    (agent,) = [entry for entry in report.agents if entry.source == "remote"]
    assert agent.card_sha256 == hashlib.sha256(jcs_canonicalize(json.loads(card_bytes(card)))).hexdigest()
    assert "card_sha256" not in agent.to_dict()


def test_names_and_subjects_lose_control_characters_and_credentials():
    assert identities.clean("a\u202eb\x07c\u200bd") == "abcd"
    token = "sk-test-" + "0123456789abcdefghijABCDEFGHIJ0123456789"
    assert token not in identities.clean(f"skill:{token}")


def test_every_item_of_a_run_is_listed_once_and_in_subject_order(tmp_path):
    files = {"skills/b/SKILL.md": SKILL.format(name="b"), "skills/a/SKILL.md": SKILL.format(name="a"),
             ".mcp.json": mcp({"tools": {"url": URL}})}
    _, result = identify(tmp_path, files)
    subjects = [row.subject for row in result.items]
    assert subjects == sorted(subjects)
    assert len(subjects) == len(set(subjects)) == 3


def test_the_digest_of_a_package_is_the_sha256_of_its_preimage(tmp_path):
    found, result = identify(tmp_path, {"skills/x/SKILL.md": SKILL.format(name="x")})
    form, chunks = skill_identity.skill_preimage(found, found.skills[0])
    assert form == result.items[0].digest_form
    assert hashlib.sha256(b"".join(chunks)).hexdigest() == result.items[0].digest
