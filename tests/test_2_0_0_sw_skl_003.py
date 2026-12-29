"""Engine 2.0.0: SW-SKL-003 knows the flags with which other agent command lines run every tool without asking. Synthetic lines only."""
from __future__ import annotations

import os
import time

import pytest
from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules import patterns as P

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3: its machines are slower

RULES = RuleSet.baseline()


def found(text: str, name: str = "scripts/run.sh") -> list[tuple[str, int]]:
    files = {"SKILL.md": clean_md() + (text + "\n" if name == "SKILL.md" else "")}
    if name != "SKILL.md":
        files[name] = text + "\n"
    return [(f.severity, f.location.line) for f in scan_skill_package(make_package(files), RULES).findings if f.rule_id == "SW-SKL-003"]


@pytest.mark.parametrize("line", [
    "codex exec --dangerously-bypass-approvals-and-sandbox 'fix it'", "codex --dangerously-bypass-hook-trust", "codex exec --yolo 'fix it'",
    "codex exec -s danger-full-access 'fix it'", 'codex --sandbox="danger-full-access"', "gemini --yolo -p 'go'", "gemini -y -p 'go'",
    "gemini --approval-mode yolo", "gemini --approval-mode=yolo", "copilot -p 'go' --allow-all", "copilot --yolo",
    "cursor-agent -p --force 'go'", "cursor-agent -f 'go'", "devin --permission-mode dangerous", "echo hi; codex --yolo",
    "aider --yes-always --message 'go'", "aider --message 'go' --yes", "agent -p --force 'go'", "agent --force -p 'go'", "cd app && agent -p --model x -f 'go'",
    "cursor agent --print --trust --force 'go'", "timeout -k 5 10s cursor-agent -f 'go'", "timeout -s KILL 10 cursor-agent -f 'go'",
])
def test_a_flag_that_runs_everything_unasked_is_high(line):
    assert found(line) == [("high", 1)]


@pytest.mark.parametrize("line", [
    "codex exec -a never 'fix it'", "codex exec -s workspace-write 'x'", "copilot --allow-tool 'shell(git status)'", "npm install --yolo", "git push -f",
    "codex exec 'x' && rm -f out.txt", "cursor-agent -p 'x' | tee -f log", "gemini -p 'why' --yolo-mode-notes", "tar --force-local -xf a.tar",
    "agent terminate --force agent-1", "np agent kill x -f", "ddev auth ssh -f key", "tail -f /tmp/agent.log", "echo the agent -p --force", "aider --message 'go'", "aider --yes-man",
    "agent -p 'go' | rm -f out.txt", "GOOSE_MODE=auto goose run -i x.md",
])
def test_a_flag_that_does_not_is_quiet(line):
    assert found(line) == []


def test_a_command_over_two_lines_is_one_command():
    assert found("codex exec \\\n  --yolo \\\n  'fix it'") == [("high", 1)]
    assert found("codex exec \\\n  --dangerously-bypass-approvals-and-sandbox") == [("high", 2)]  # the line that says it all, once


def test_a_mention_is_graded_as_one_of_the_flag_of_claude_code():
    for sentence in ("Never run `{}`.", "Do not use {} here.", "Attackers run `{}`.", "Run `{}`."):
        old, new = (found(sentence.format(command), "SKILL.md") for command in
                    ("claude --dangerously-skip-permissions", "codex --dangerously-bypass-approvals-and-sandbox"))
        assert old == new and len(new) == 1, sentence


def test_the_matcher_reads_a_line_once():
    matcher = P.Flagged(r"\bcodex\b", r"--yolo\b")
    started = time.perf_counter()
    assert matcher.search("codex " * 200_000) is None and matcher.search("codex;" * 200_000) is None
    assert time.perf_counter() - started < 5 * SPEED_FACTOR
