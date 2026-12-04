"""Engine 1.31.0 (spec 5.4; claim A12): `launched_packages` reads the packages and images a server's launch names with the
launcher grammar of SW-CFG-003, pinned or not, and marks the word after an unknown option as ambiguous; SW-CFG-003's findings
over its own fixtures do not change."""
from __future__ import annotations

import pytest
from conftest import CONFIG_FIXTURES, config_documents, load_config_fixture

from spellwarden_scan.model import McpServerEntry
from spellwarden_scan.rules import RuleSet
from spellwarden_scan.rules.config import LaunchedPackage, launch_requirement_files, launched_packages
from spellwarden_scan.scan import scan_agent_config


def entry(command: str, *args: str) -> McpServerEntry:
    return McpServerEntry("s", 3, "stdio", None, command, tuple(args), {}, {}, "0" * 64)


def short(packages) -> list[tuple[str, str, str | None, bool]]:
    return [(p.ecosystem, p.name, p.version, p.ambiguous) for p in packages]


@pytest.mark.parametrize("command, args, expected", [
    ("npx", ("-y", "sw-fixture-left@1.2.0"), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("npx", ("@sw-fixture/scoped@2.0.0-beta.1",), [("npm", "@sw-fixture/scoped", "2.0.0-beta.1", False)]),
    ("npx", ("sw-fixture-left@latest",), [("npm", "sw-fixture-left", None, False)]),
    ("npx", ("sw-fixture-evil",), [("npm", "sw-fixture-evil", None, False)]),
    ("bunx", ("sw-fixture-left@1.2.0",), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("pnpx", ("sw-fixture-left@1.2.0",), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("npm", ("exec", "--", "sw-fixture-left@1.2.0"), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("pnpm", ("dlx", "sw-fixture-left@1.2.0"), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("yarn", ("dlx", "sw-fixture-left@1.2.0"), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("bun", ("x", "sw-fixture-left@1.2.0"), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("npx", ("-p", "sw-fixture-left@1.2.0", "sw-fixture-bin"), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("npx", ("--package=sw-fixture-left@1.2.0", "run-it"), [("npm", "sw-fixture-left", "1.2.0", False)]),
    ("uvx", ("sw-fixture-left==1.2.0",), [("PyPI", "sw-fixture-left", "1.2.0", False)]),
    ("uvx", ("sw-fixture-left@1.2.0",), [("PyPI", "sw-fixture-left", "1.2.0", False)]),
    ("uvx", ("sw-fixture-left[fast]===1.2.0",), [("PyPI", "sw-fixture-left", "1.2.0", False)]),
    ("uvx", ("--from", "sw-fixture-left==1.2.0", "left-cli"), [("PyPI", "sw-fixture-left", "1.2.0", False)]),
    ("uvx", ("--with", "sw-fixture-extra==0.1.0", "sw-fixture-left"),
     [("PyPI", "sw-fixture-extra", "0.1.0", False), ("PyPI", "sw-fixture-left", None, False)]),
    ("uv", ("tool", "run", "sw-fixture-left>=1"), [("PyPI", "sw-fixture-left", None, False)]),
    ("pipx", ("run", "--spec", "sw-fixture-left==1.2.0", "left"), [("PyPI", "sw-fixture-left", "1.2.0", False)]),
    ("docker", ("run", "-i", "--rm", "example.com/sw-fixture/image:1.0"), [("docker", "example.com/sw-fixture/image", "1.0", False)]),
    ("npx", ("./local-server",), []),
    ("npx", ("github:example/sw-fixture",), []),
    ("uvx", ("git+https://example.com/x.git",), []),
    ("node", ("server.js",), []),
])
def test_each_launcher(command, args, expected):
    assert short(launched_packages(entry(command, *args))) == expected


def test_every_word_after_an_unknown_option_is_ambiguous():
    # 1.31.0 review osv M2: either word may be the option's value, so neither is sent to OSV.dev
    found = launched_packages(entry("npx", "--unknown-flag", "s3cr3tTokenValue", "sw-fixture-left@1.2.0"))
    assert short(found) == [("npm", "s3cr3tTokenValue", None, True), ("npm", "sw-fixture-left", "1.2.0", True)]
    assert all(isinstance(package, LaunchedPackage) and package.launcher == "npx" for package in found)


@pytest.mark.parametrize("command, args", [
    ("sh", ("-c", "npx -y sw-fixture-left@1.2.0")), ("bash", ("-c", "cd /srv && npx -y sw-fixture-left@1.2.0")),
    ("env", ("TOKEN=x", "npx", "sw-fixture-left@1.2.0")), ("cmd", ("/c", "npx", "-y", "sw-fixture-left@1.2.0")),
])
def test_one_wrapper_level_is_read(command, args):
    assert short(launched_packages(entry(command, *args))) == [("npm", "sw-fixture-left", "1.2.0", False)]


def test_with_requirements_names_a_file():
    assert launch_requirement_files(entry("uvx", "--with-requirements", "reqs/extra.txt", "sw-fixture-left")) == ("reqs/extra.txt",)
    assert launch_requirement_files(entry("npx", "sw-fixture-left")) == ()


def test_sw_cfg_003_findings_over_its_fixtures_are_unchanged():
    rules = RuleSet.baseline()
    for side, expected in (("positive", True), ("negative", False)):
        files, document = load_config_fixture("SW-CFG-003", side)
        result = scan_agent_config(config_documents(files), rules)
        found = {(f.rule_id, f.location.path, f.location.line) for f in result.findings}
        assert found == {(f["rule_id"], f["path"], f.get("line")) for f in document["findings"]}
        assert any(f.rule_id == "SW-CFG-003" for f in result.findings) == expected
    assert (CONFIG_FIXTURES / "SW-CFG-003").is_dir()
