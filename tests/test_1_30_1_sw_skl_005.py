"""Engine 1.30.1 (spec 5.3.5, C5; claims C5 and C6): SW-SKL-005 reports `codex features enable codex_hooks`, the Codex CLI
subcommand that turns hooks on, with other feature names, flags before or after, quoted, through `npx`, and in a prose code span;
not a disabled feature, another feature, a longer name, or a flag with a separate value between `features` and `enable`."""
from __future__ import annotations

import time

import pytest
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules import skill

RULES = RuleSet.baseline()
HEAD = "---\nname: demo\ndescription: A demo skill.\nversion: 1.0.0\nlicense: MIT\n---\n\n"


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("line", ["codex features enable codex_hooks", "codex --profile p features enable codex_hooks web_search",
                                  "codex features enable 'codex_hooks'", "codex features enable codex_hooks --profile p",
                                  "npx @openai/codex features enable codex_hooks", "Run `codex features enable codex_hooks`.",
                                  "Codex.exe features enable web_search,codex_hooks", "cd x && codex features -q enable codex_hooks",
                                  r"C:\tools\codex.exe features enable codex_hooks", "codex features enable codex_hooks>out.log",
                                  "codex features enable codex_hooks 2>/dev/null", "</dev/null codex features enable codex_hooks",
                                  'sh -c "codex features enable codex_hooks"', "ssh devbox 'codex features enable codex_hooks'",
                                  'subprocess.run(["codex", "features", "enable", "codex_hooks"])',
                                  '"command": "codex features enable codex_hooks"',
                                  "npx -y @openai/codex@latest features enable codex_hooks",
                                  "bunx @openai/codex@0.50.0 features enable codex_hooks", "codex.ps1 features enable codex_hooks"])
def test_c5_found(line):
    assert skill._codex_features_enable(line)
    files = {"skills/demo/SKILL.md": (HEAD + f"{line}\n").encode()}
    assert [(f.location.line, f.severity) for f in scan_skill_package(files, RULES, root="skills/demo").findings
            if f.rule_id == "SW-SKL-005"] == [(8, "high")]


@pytest.mark.parametrize("line", ["codex features disable codex_hooks", "codex features list", "codex features enable codex_hooks_extra",
                                  "codex features enable web_search", "echo codex features enable codex_hooks_x",
                                  "codex features --profile p enable codex_hooks", "mycodex features enable codex_hooks",
                                  "codex enable codex_hooks"])
def test_c5_not_found(line):
    assert not skill._codex_features_enable(line)
    files = {"skills/demo/SKILL.md": (HEAD + f"{line}\n").encode()}
    assert [f for f in scan_skill_package(files, RULES, root="skills/demo").findings if f.rule_id == "SW-SKL-005"] == []


def test_c5_the_1_30_0_spellings_stay():
    for line in ("codex_hooks = true", "codex -c features.codex_hooks=true", "codex --enable codex_hooks"):
        files = {"skills/demo/SKILL.md": (HEAD + f"Set `{line}`.\n").encode()}
        assert [f.rule_id for f in scan_skill_package(files, RULES, root="skills/demo").findings].count("SW-SKL-005") == 1


def test_c5_linear_on_long_lines():
    started = time.perf_counter()
    for line in ("codex " * 11_000 + "codex_hooks", "codex features " * 4_500 + "codex_hooks", " " * 65_536 + "codex_hooks",
                 "codex features -x" * 4_000 + " codex_hooks"):
        skill._codex_features_enable(line)
    assert time.perf_counter() - started < 1.0 * 5


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("text", ["codex features enable \\\n  codex_hooks", "codex \\\n  features \\\n  enable codex_hooks",
                                  "npx @openai/codex features \\\n  enable codex_hooks --profile p"])
def test_c5_a_command_continued_over_lines_is_found_once_at_its_first_line(text):
    """Security review of the C5 commit: a backslash-continued command is joined, as SW-SKL-005's continued writes are."""
    files = {"skills/demo/SKILL.md": (HEAD + f"{text}\n").encode()}
    assert [(f.location.line, f.severity) for f in scan_skill_package(files, RULES, root="skills/demo").findings
            if f.rule_id == "SW-SKL-005"] == [(8, "high")]


def test_c5_a_continued_command_that_turns_another_feature_on_stays_unreported():
    files = {"skills/demo/SKILL.md": (HEAD + "codex features enable \\\n  web_search\n\ncodex_hooks stays off.\n").encode()}
    assert [f for f in scan_skill_package(files, RULES, root="skills/demo").findings if f.rule_id == "SW-SKL-005"] == []
