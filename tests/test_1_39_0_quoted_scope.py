"""Engine 1.39.0: SW-SKL-009 reads a quoted scoped npm name (`npm install "@scope/pkg"`) as an unpinned install. 1.37.0 and 1.38.1
skipped it: the quote hid the `@` that marks a scoped name, and the `/` in it read as a path. Every line 1.37.0 reported keeps its
finding (a quoted name that is not scoped, such as `"evil.tgz"`, is read as before). Synthetic lines only."""
from __future__ import annotations

import pytest
from conftest import clean_md, make_package
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan_skill_package

RULES = RuleSet.baseline()


def scripted(line: str) -> list[tuple[str, int]]:
    files = make_package({"SKILL.md": clean_md(), "scripts/setup.sh": line + "\n"})
    return [(f.severity, f.location.line) for f in scan_skill_package(files, RULES).findings if f.rule_id == "SW-SKL-009"]


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("line", ['npm install "@scope/pkg"', "npm install '@scope/pkg'", "npm install `@scope/pkg`",
                                  'npm i -g "@scope/cli"', 'npm install -D "@scope/pkg" "@other/tool"'])
def test_a_quoted_scoped_name_is_an_unpinned_install(line):
    assert scripted(line) == [("medium", 1)]


@pytest.mark.parametrize("line", ['npm install "@scope/pkg@1.2.3"', "npm install '@scope/pkg@2.0.0'", 'npm install "./local"',
                                  "npm install"])
def test_a_pinned_or_local_quoted_name_is_not(line):
    assert scripted(line) == []


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("line", ['npm install "evil.tgz"', 'npm install "evil-pkg"', "npm install @scope/pkg",
                                  'npm install "@scope/pkg" && npm test'])
def test_what_1_37_0_reported_is_still_reported(line):
    assert scripted(line) == [("medium", 1)]


def lines(*text: str) -> list[tuple[str, int]]:
    files = make_package({"SKILL.md": clean_md(), "scripts/setup.sh": "\n".join(text) + "\n"})
    return [(f.severity, f.location.line) for f in scan_skill_package(files, RULES).findings if f.rule_id == "SW-SKL-009"]


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("text", [
    ('npm install "@scope/pkg" evil-pkg', "npm install @scope/pkg"),
    ('npm install "@scope/pkg" && npm test', "npm install @scope/pkg"),
    ('npm install -g "@anthropic-ai/claude-code" typescript', "npm install -g @anthropic-ai/claude-code"),
])
def test_a_later_line_1_38_1_reports_is_kept(text):
    """Build review of 1.39.0, finding 1: the quoted name of a line already reported must not hide a later line."""
    assert lines(*text) == [("medium", 1), ("medium", 2)]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_a_quoted_line_does_not_move_the_finding_of_the_same_package():
    """The quoted line gets its own finding; the unquoted line keeps the one 1.38.1 gave it."""
    assert lines('npm install -g "@scope/cli"', "npm install -g @scope/cli") == [("medium", 1), ("medium", 2)]


# 1.41.0: `npm install "alias@npm:@scope/pkg"` was on this list; an alias whose target has no version is reported now
# (tests/test_1_41_0_skl_009_plain.py)
@pytest.mark.parametrize("line", ['npm install "@scope/pkg.tgz"', 'npm install "@"', "npm install '@scope'", 'npm install "@scope/"',
                                  'npm install "@scope/pkg@latest"'])
def test_a_quoted_token_that_is_no_scoped_name_without_a_version_is_not_read(line):
    assert lines(line) == []


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_a_mismatched_quote_is_read_by_the_unit_of_1_40_0():
    """1.40.0: `npm install "@a/b'` was held as unreported here; with its quote characters removed it is `@a/b`, an unpinned scoped
    install, which the SW-SKL-009 unit for quoted names reports (tests/test_1_40_0_skl_009_quoted.py). The six lines above stay out."""
    assert lines('npm install "@a/b\'') == [("medium", 1)]
