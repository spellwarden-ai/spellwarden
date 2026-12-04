"""Engine 1.31.0 spec 6.10 and claim B17: wrapping a server in `spellwarden guard` does not hide its command. SW-CFG-003 and the
packages a server launches judge the command after `--` at its own field, the guard is no wrapper level, and the registry
gate's command identity is that of the command the guard starts, through one guard level. A guard behind another program is
judged as that program by the configuration rules and has no identity (D34, security flags 1 and 5). The documents are inline: the golden records hash the trees under fixtures/config (plan decision P5)."""
from __future__ import annotations

import json

from spellwarden_scan import RuleSet, identity, parse_mcp_config
from spellwarden_scan.rules import config
from spellwarden_scan.scan import scan_agent_config

GUARD = ["guard", "--item", ".mcp.json#s", "--"]


def document(entry: dict):
    return parse_mcp_config(".mcp.json", json.dumps({"mcpServers": {"s": entry}}, indent=2).encode("utf-8"))


def entry_of(entry: dict):
    (server,) = document(entry).servers
    return server


def launches(entry: dict) -> list[tuple[str, str]]:
    return [(field, value) for _launcher, field, value, _shown in config._unpinned_launches(entry_of(entry))]


def findings(entry: dict) -> list:
    return [finding for finding in scan_agent_config([document(entry)], RuleSet.baseline()).findings
            if finding.rule_id == "SW-CFG-003"]


def test_sw_cfg_003_judges_the_command_inside_a_guard_line_at_its_own_field():
    plain = {"command": "npx", "args": ["-y", "pkg"]}
    guarded = {"command": "spellwarden", "args": [*GUARD, "npx", "-y", "pkg"]}
    assert launches(plain) == [("args[1]", "pkg")]
    assert launches(guarded) == [("args[6]", "pkg")]
    (one,), (two,) = findings(plain), findings(guarded)
    assert (one.evidence, one.severity) == (two.evidence, two.severity)


def test_a_wrapper_inside_a_guard_line_is_read_and_the_guard_is_no_level():
    entry = {"command": "spellwarden", "args": [*GUARD, "sh", "-c", "npx -y pkg@latest"]}
    ((_launcher, field, value, shown),) = config._unpinned_launches(entry_of(entry))
    assert (field, value) == ("args[6]", "pkg@latest") and shown.endswith("(via sh -c)")


def test_other_spellings_of_the_program_and_a_hidden_guard():
    assert launches({"command": "C:\\Tools\\spellwarden.exe", "args": [*GUARD, "npx", "-y", "pkg"]}) == [("args[6]", "pkg")]
    assert launches({"command": "/usr/local/bin/spellwarden", "args": ["guard", "--item=x", "--", "uvx", "tool"]}) == [
        ("args[4]", "tool")]
    hidden = {"command": "uvx", "args": ["spellwarden", "guard", "--item", "x", "--", "npx", "-y", "pkg"]}
    assert launches(hidden) == [("args[0]", "spellwarden")]  # judged as `uvx spellwarden`, not read through


def test_the_launched_packages_read_through_a_guard_line():
    packages = config.launched_packages(entry_of({"command": "spellwarden", "args": [*GUARD, "npx", "-y", "orders-mcp@1.4.2"]}))
    assert [(package.field, package.ecosystem, package.name, package.version) for package in packages] == [
        ("args[6]", "npm", "orders-mcp", "1.4.2")]


def test_a_guard_line_has_the_identity_of_the_command_it_starts():
    inner = identity.command_identity("npx", ["-y", "orders-mcp@1.4.2"], {})
    assert inner.identity is not None
    for program in ("spellwarden", "/usr/bin/spellwarden", "C:\\Tools\\spellwarden.exe", "spellwarden.cmd"):
        assert identity.command_identity(program, [*GUARD, "npx", "-y", "orders-mcp@1.4.2"], {}) == inner
    assert identity.command_identity("C:\\Tools\\Spellwarden.exe", [*GUARD, "npx", "-y", "orders-mcp@1.4.2"], {}) != inner
    assert identity.command_identity("spellwarden", ["guard", "--", "npx"], {}).reason == "unresolved"  # a hidden guard
    assert identity.command_identity("spellwarden", [*GUARD, "${CMD}"], {}).reason == "unresolved"
    assert identity.command_identity("uvx", ["spellwarden", "guard", "--item", "x", "--", "npx"], {}).identity != inner.identity


def test_sw_cfg_015_reads_the_bind_mount_inside_a_guard_line_at_its_own_field():
    image = "mcp/everything@sha256:" + "a" * 64
    inner = ["docker", "run", "-i", "--rm", "-v", "/:/host", image]
    plain = {"command": "docker", "args": inner[1:]}
    guarded = {"command": "spellwarden", "args": [*GUARD, *inner]}

    def hits(entry: dict) -> list:
        return [finding for finding in scan_agent_config([document(entry)], RuleSet.baseline()).findings
                if finding.rule_id == "SW-CFG-015"]

    (one,), (two,) = hits(plain), hits(guarded)
    assert one.evidence == "s: args[4] is a bind mount of the filesystem root"
    assert two.evidence == "s: args[9] is a bind mount of the filesystem root"  # the same argument, `-v`'s value, in the entry's args
    assert (one.severity, one.location) == (two.severity, two.location)
    # a guard behind another program is judged as that program: no read through it
    hidden = {"command": "uvx", "args": ["spellwarden", "guard", "--item", "x", "--", *inner]}
    assert hits(hidden) == []


def test_the_identity_reads_through_exactly_one_guard_level():
    """Security flag 5: a guard inside a guard line, at any depth, has no identity (`unresolved`, as `lock --approve` refuses
    it), and no depth of nesting raises."""
    inner = ["npx", "-y", "orders-mcp@1.4.2"]
    nested = ["guard", "--item", "x", "--", "spellwarden", *GUARD, *inner]
    assert identity.command_identity("spellwarden", nested, {}).reason == "unresolved"
    deep = list(inner)
    for _level in range(3000):
        deep = ["spellwarden", "guard", "--item", "x", "--", *deep]
    assert identity.command_identity(deep[0], deep[1:], {}).reason == "unresolved"
    hidden_inside = [*GUARD, "uvx", "spellwarden==1.31.0", "guard", "--item", "x", "--", *inner]
    assert identity.command_identity("spellwarden", hidden_inside, {}).reason == "unresolved"


def test_a_lookalike_program_never_takes_the_identity_of_the_command_after_its_double_dash():
    inner = identity.command_identity("npx", ["-y", "orders-mcp@1.4.2"], {})
    for program in ("Spellwarden-evil", "spellwarden.sh", "./tools/spellwarden-guard", "SPELLWARDEN", "Spellwarden.exe"):
        found = identity.command_identity(program, [*GUARD, "npx", "-y", "orders-mcp@1.4.2"], {})
        assert found != inner and found.identity is None, program


def test_a_hidden_guard_has_no_identity():
    """Security flag 1, at the registry gate: a launch that names spellwarden and then guard but is no guard line is neither
    read through nor identified as the program that starts it."""
    for command, args in (("uvx", ["spellwarden==1.31.0", "guard", "--item", "x", "--", "npx", "-y", "orders-mcp@1.4.2"]),
                          ("pipx", ["run", "--spec", "spellwarden==1.31.0", "spellwarden", "guard", "--", "npx"]),
                          ("spellwarden", ["guard", "--", "npx"]), ("SPELLWARDEN", [*GUARD, "npx"])):
        assert identity.command_identity(command, args, {}) == identity.CommandIdentity(None, "unresolved"), command
