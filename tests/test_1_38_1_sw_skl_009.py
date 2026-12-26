"""Engine 1.38.1 (final review of 1.38.0, findings 2, 3 and 7): C2 is withdrawn and SW-SKL-009 reads an `npm install` line as
1.37.0 read it. 1.38.0 ended the packages of an install at a shell separator and judged the commands after it; a second install
behind a command that runs its arguments (`bun run npm install evil-pkg`), an unpinned install before the first one, and quoted
names then read differently from 1.37.0. Measured, C2 cleared no harmless skill on any benchmark set at the severity CI judges.
Synthetic lines only."""
from __future__ import annotations

import subprocess

import pytest
from conftest import as_of_1_39_0, clean_md, make_package
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules import skill

RULES = RuleSet.baseline()


def scripted(*lines: str) -> list[tuple[str, int]]:
    files = make_package({"SKILL.md": clean_md(), "scripts/setup.sh": "\n".join(lines) + "\n"})
    return [(f.severity, f.location.line) for f in scan_skill_package(files, RULES).findings if f.rule_id == "SW-SKL-009"]


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("line", [
    "npm install && bun run npm install evil-pkg",
    "npm install && bun run yarn add evil-pkg",
    "yarn add left-pad@1.3.0 && bun run pnpm add evil-pkg",
    "npm install && bun run /usr/local/bin/npm install evil-pkg",
    "npm install; npm run build; bun run npm i -g evil-cli",
    "npm install && yarn run npm install evil-pkg",
    "npm -g install evil-cli && npm install && npm test",
    "sudo npm --global install evil-cli; npm install; npm start",
    "yarn global add evil-cli && npm install && npm run build",
    "bun add evil-pkg && npm install && npm test",
    "pnpm install evil-pkg; npm install; npm test",
    "npm exec evil-cli && npm install && npm test",
    "npm install \"evil.tgz\"",
    "npm install && npm test",
])
def test_an_install_line_1_37_0_reported_is_reported(line):
    assert scripted(line) == [("medium", 1)]


def test_the_sw_skl_009_reading_is_1_37_0s():
    """Every line of the SW-SKL-009 section of `rules/skill.py` is 1.37.0's (tag v1.37.0): the withdrawal restores the code, it
    does not re-implement it."""
    def section(text: str) -> str:
        return text[text.index("# --- SW-SKL-009 "):text.index("# --- SW-SKL-010 ")]
    try:
        old = subprocess.run(["git", "show", "v1.37.0:src/spellwarden_scan/rules/skill.py"], capture_output=True, text=True,
                             check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("the v1.37.0 tag is not in this checkout")
    with open(skill.__file__, encoding="utf-8") as handle:
        now = section(handle.read()).replace('"SW-SKL-009", "low"', '"SW-SKL-009", "medium"')  # 2.0.0 reports the same lines at low
    assert now == section(as_of_1_39_0("rules/skill.py", old))  # 1.39.0: quoted scoped npm names
