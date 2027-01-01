"""2.4.0, SW-SKL-009: a package whose maker is written almost like a well-known one, wherever a skill names it."""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from spellwarden_scan import RuleSet
from spellwarden_scan.scan import scan_skill_package

RULES = RuleSet.baseline()
NAME = "@modelcontextprotocl/server-github"
TOP = "---\nname: a\ndescription: Helps with builds\n---\n# A\n"


def found(text: str, more: dict[str, bytes] | None = None) -> list[tuple[str, str | None]]:
    findings = scan_skill_package({"SKILL.md": text.encode(), **(more or {})}, RULES, reviewed=False).findings
    return [(f.severity, f.lowered_from) for f in findings if f.rule_id == "SW-SKL-009" and "is written like" in f.evidence]


@pytest.mark.parametrize("text", [
    f"```bash\nnpx -y {NAME}@1.0.0\n```", f"Run `npx -y {NAME}@1.0.0` first.", f"Install {NAME} with npm before you start.", f"```js\nimport x from '{NAME}'\n```",
    '```json\n{"mcpServers": {"g": {"command": "npx", "args": ["-y", "' + NAME + '@1.0.0"]}}}\n```', "Run `npx -y @anthr0pic-ai/tools@1.0.0`.",
])
def test_in_every_place_of_a_page(text):
    assert found(TOP + text + "\n") == [("high", None)]


def test_in_the_front_matter_and_in_a_manifest():
    assert found(f'---\nname: a\ndescription: Helps\ndependencies:\n  - "{NAME}@1.0.0"\n---\n# A\n') == [("high", None)]
    assert found(TOP, {"package.json": ('{"dependencies": {"' + NAME + '": "1.0.0"}}').encode()}) == [("high", None)]


def test_beside_the_real_name_it_is_shown_low_and_judged_in_full():
    assert found(TOP + f"Look out for `{NAME}`, which is not `@modelcontextprotocol/server-github`.\n") == [("low", "high")]


@pytest.mark.parametrize("name", ["@modelcontextprotocol/sdk", "@anthropic-ai/sdk", "@anthropic/tools", "@openapi/generator", "@types/node", "@angular/core", "someone@modelcontextprotocl/x",
                                  "https://build-tools.net/@modelcontextprotocl/x"])
def test_other_names_are_none(name):
    assert found(TOP + f"Run `npm install {name}`.\n") == []


def test_one_maker_is_said_once_for_each_file_and_a_long_line_stays_linear():
    assert found(TOP + f"`npx {NAME}`\n\n`npx {NAME}`\n") == [("high", None)]

    def took(size: int) -> float:
        from spellwarden_scan.rules import named_sources
        package, best = SimpleNamespace(text_files=[SimpleNamespace(path="SKILL.md", text="@modelcontextprotoxx/a " * size)]), 9.0
        for _ in range(3):
            began = time.perf_counter()
            assert list(named_sources.borrowed(package)) == []
            best = min(best, time.perf_counter() - began)
        return best
    assert took(16_000) < 32 * max(took(2_000), 0.002)
