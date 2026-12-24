"""What the README and the changelog say about judging what one MCP server sent: the library's `deadline` for `evaluate_probe` and its
marker `not_judged`, the 30 seconds the command gives each server, and what a run says and does when they were not enough. The two
numbers of the command are taken from `spellwarden_cli.probing`. Plain English: no em dash, no en dash, no exclamation mark."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
from changelog_head import released
from conftest import PROBE_FIXTURES
from deadline_clock import Clock

from spellwarden_cli import probing
from spellwarden_scan import Deadline, NotJudged

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
FIRST_RELEASED = "## 1.46.0 (2026-12-23)\n"
RELEASED_AT = "4ee145bf"  # the commit whose released sections the changelog keeps, from `FIRST_RELEASED` on
EACH = f"{probing.JUDGE_SECONDS:g} seconds"
LEAST = f"at least {probing.JUDGE_LEAST_SECONDS:g}"
COUNTS = ("tools", "prompts", "resources", "resource_templates", "instructions")


def paragraph(start: str) -> str:
    """The one line of the README that begins with `start`."""
    (line,) = [line for line in README.split("\n") if line.startswith(start)]
    return line


def between(text: str, start: str, end: str) -> str:
    """From `start` to the end of the first `end` after it."""
    first = text.index(start)
    return text[first:text.index(end, first) + len(end)]


def has(text: str, *needles: str) -> None:
    assert [needle for needle in needles if needle not in text] == []


PROBE = README[README.index("## Evaluating an MCP server probe\n"):README.index("### Tool lists and SW-MCP-012\n")]
ARGUMENT = paragraph("- `deadline` (since 1.24.0")
REMOTE = paragraph("- **What a remote server sends to the probe**")
LIMIT = paragraph("- **How long the scan reads**")
TIME = paragraph("The reading takes time:")


def marker() -> str:
    return paragraph("A server decides how much there is to judge")


def reports() -> str:
    return paragraph("The notices of a scan with `--probe` also gain")


def section() -> str:
    """The changelog's section on this change, whatever its heading is by now."""
    (found,) = [part for part in re.split(r"(?m)^(?=## )", CHANGELOG) if "probe_not_judged" in part]
    return found


def test_the_readme_says_what_the_argument_does():
    others = between(ARGUMENT, "The other entry points take none, because what they read is bounded already", "An entry point that")
    assert "evaluate_probe" not in others
    has(ARGUMENT, "`evaluate_probe` takes the same object", "does not raise `TimeLimit`", "`not_judged`", "the server decides how much it sends",
        "a finding already made must not be lost")
    has(marker(), "`None` means that everything was judged", "`rules`", *(f"`{name}`" for name in COUNTS),
        "how many texts SW-MCP-011 did not read to the end", "a result with `not_judged` is incomplete, never clean",
        "The findings in it are real", "is not fixed", "SW-MCP-001 to SW-MCP-010 always run", "between the items of the lists it loops over",
        "never inside one", "The time is yours to choose", "about a second after it on a laptop")
    assert set(NotJudged.__dataclass_fields__) == {"rules", *COUNTS}


def example() -> str:
    return PROBE.split("```python\n", 1)[1].split("```", 1)[0]


def test_the_example_runs(capsys, monkeypatch):
    has(example(), "deadline=Deadline.after(20)", "result.not_judged")
    path = next(iter(sorted((PROBE_FIXTURES / "samples").glob("*.json"))))
    recorded = json.loads(path.read_text(encoding="utf-8"))["probe"]
    names: dict[str, object] = {"recorded": recorded}
    exec(example(), names)
    assert names["result"].not_judged is None and names["result"].checklist
    assert "incomplete" not in capsys.readouterr().out
    monkeypatch.setattr(Deadline, "after", classmethod(lambda cls, _seconds: cls(1.0, Clock(expire_after=0))))
    exec(example(), names)
    said = capsys.readouterr().out
    assert "incomplete" in said and "SW-MCP-011" in said


def test_the_limits_say_the_seconds_the_command_uses():
    has(REMOTE, f"at most {EACH}", "are kept", "in every report", "which rules did not finish", "how many texts were not read",
        "`probe_not_judged`", "cannot fail your build")
    has(LIMIT, "the connections of the remote probes and the agent-card fetches", "The judging of probed servers is part of the limit",
        f"at most {EACH} and {LEAST}", "not the error `time_limit`")
    has(TIME, "one after the other", f"at most {EACH}", f"the {probing.BUDGET_SECONDS:g} seconds the probe phase has", "is not cut by them",
        "skipped and reported as not probed", "on a slower runner", "as a person sees it", "`probe_not_judged`", "the exit code stays as it was")
    has(reports(), "`probe_not_judged`", "`probes`", "`not_judged`", "`rules`", *(f"`{name}`" for name in COUNTS), "older schema")


def test_the_old_sentence_is_gone():
    assert "is read to the end, even when that time runs out" not in README


def test_the_new_text_is_plain():
    for text in (ARGUMENT, PROBE, REMOTE, LIMIT, TIME, reports(), section()):
        assert not re.search("[\u2013\u2014!]", text), text[:80]


def test_the_changelog_section():
    text = section()
    assert CHANGELOG.index(text) < CHANGELOG.index(FIRST_RELEASED) and CHANGELOG.startswith("# Changelog\n\n## ")
    assert re.match(r"## (Unreleased|\d+\.\d+\.\d+ \(\d{4}-\d{2}-\d{2}\))\n", text)
    has(text, "`deadline`", "`not_judged`", "without the argument nothing changes", EACH, "one after the other", "`--time-limit`", LEAST,
        "`probe_not_judged`", "judged only in part", "does not change the exit code", "SW-MCP-011", "SW-MCP-013", "`org_rules_incomplete`")
    assert len(re.findall(r"from \d+\.\d to \d+\.\d seconds", text)) == 2  # before and after, for both servers at every cap


def test_no_released_section_changed():
    try:
        old = subprocess.run(["git", "show", f"{RELEASED_AT}:CHANGELOG.md"], capture_output=True, check=True, cwd=ROOT).stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError):
        pytest.skip(f"the commit {RELEASED_AT} is not in this checkout")
    old = old.replace("\r\n", "\n")
    assert CHANGELOG[CHANGELOG.index(FIRST_RELEASED):] == old[old.index(FIRST_RELEASED):], (
        f"a released section of CHANGELOG.md differs from that of {RELEASED_AT}. If it was corrected on purpose, commit the correction and "
        "set RELEASED_AT in this file to that commit")


def test_released():
    top, new, one, two = "# Changelog\n\n", "## Unreleased\n\n### Added\n\n- a line\n\n", "## 1.2.0 (2026-01-02)\n\n- b\n\n", "## 1.1.0 (2026-01-01)\n"
    assert released(top + new + one + two) == top + one + two
    assert released(top + one + two) == top + one + two
    assert released(top + one + new) == top + one
    assert released(CHANGELOG).startswith("# Changelog\n\n## ") and "\n## Unreleased" not in released(CHANGELOG)
