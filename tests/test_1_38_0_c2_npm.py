"""Engine 1.38.0 (precision pass spec 4.2, C2): the packages of an `npm install` end at a shell separator, and every install of a
line is read. `npm install && npm test` installs the project's own dependencies and names no package; `npm install && npm install
evil-pkg` still names one. Synthetic lines only."""
from __future__ import annotations

import pytest
from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules import skill

RULES = RuleSet.baseline()


def install(line: str):
    found = skill._unpinned_install(line, frozenset())
    return None if found is None else (found[0], set(found[1]))


@pytest.mark.parametrize(("line", "expected"), [
    ("npm install && npm test", None),
    ("npm install || npm test", None),
    ("npm install; npm test", None),
    ("npm install | tee log", None),
    ("`npm install`", None),
    ("npm ci && npm install", None),
    ("npm install left-pad && npm test", ("npm", {"left-pad"})),
    ("npm i left-pad; echo done", ("npm", {"left-pad"})),
    ("npm install left-pad | tee log", ("npm", {"left-pad"})),
    ("yarn add react || echo no", ("npm", {"react"})),
    ("npm i a b", ("npm", {"a", "b"})),
    ("npm install left-pad@1.0.0 && npm test", None),
    ("npm install -g left-pad@1.0.0", None),
    ("npm install ./local && npm test", None),
], ids=lambda value: value if isinstance(value, str) else "")
def test_the_packages_of_an_npm_install_end_at_a_shell_separator(line, expected):
    assert install(line) == expected


@pytest.mark.parametrize(("line", "name"), [
    ("npm install && npm install evil-pkg", "evil-pkg"),
    ("npm install && npm i evil-pkg", "evil-pkg"),
    ("npm i ; npm i evil-pkg", "evil-pkg"),
    ("npm install left-pad; npm install other", "other"),
    # the review of the hand fixes (finding 3): a later install 1.37.0 read as a word of the line
    ("npm install && npm -g install evil-cli", "evil-cli"),
    ("npm install lodash@4.17.21 && yarn global add evil-cli", "evil-cli"),
    ("npm install && bun add evil-cli", "evil-cli"),
    ("npm i x@1 && npm --global i evil-cli", "evil-cli"),
    ("npm install && sudo npm i evil-cli", "evil-cli"),
    ("npm install && npm exec evil-cli", "evil-cli"),
    ("npm install && bunx evil-cli", "evil-cli"),
    # the security review of 87e55a8: an option before a safe-looking verb, and any other command after the separator
    ("npm install && npm --prefix build install evil-cli", "evil-cli"),
    ("npm install && pnpm -C test add evil-cli", "evil-cli"),
    ("npm install && yarn --cwd build add evil-cli", "evil-cli"),
    ("npm install && npm -w test install evil-cli", "evil-cli"),
    ("npm install && npx evil-cli", "evil-cli"),
    ("npm install && pip install evil-cli", "evil-cli"),
    ("npm install && npm -v false install evil-cli", "evil-cli"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_later_command_that_can_install_is_read_as_1_37_0_read_it(line, name):
    found = install(line)
    assert found is not None and name in found[1]


@pytest.mark.parametrize(("line", "name"), [
    ('npm install --message="setup; done" evil-pkg', "evil-pkg"),
    ("npm install --message='a | b' evil-pkg", "evil-pkg"),
    ("npm install --message=a\\; evil-pkg", "evil-pkg"),
    ('npm install "x && y" evil-pkg', "evil-pkg"),
    ("npm install `echo ;` evil-pkg", "evil-pkg"),
], ids=["double-quoted", "single-quoted", "escaped", "quoted-and", "backtick"])
def test_a_quoted_or_escaped_separator_never_ends_the_install(line, name):
    """The security review of the C2 commit: a separator inside a quote, after a backslash or in a backtick is part of a word, so a
    line that holds one is read to its end, as 1.37.0 read it: the package after it is still found."""
    found = install(line)
    assert found is not None and name in found[1]


def scripted(*lines: str) -> list[tuple[str, int]]:
    files = make_package({"SKILL.md": clean_md(), "scripts/setup.sh": "\n".join(lines) + "\n"})
    return [(f.severity, f.location.line) for f in scan_skill_package(files, RULES).findings if f.rule_id == "SW-SKL-009"]


def test_a_script_that_installs_the_projects_own_dependencies_is_no_unpinned_install():
    assert scripted("npm install && npm test") == []
    assert scripted("npm install left-pad && npm test") == [("medium", 1)]
    assert scripted("npm install && npm install evil-pkg") == [("medium", 1)]
    assert scripted("npm install && npm test", "npm install evil-pkg") == [("medium", 2)]
