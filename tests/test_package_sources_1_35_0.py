"""Engine 1.35.0, package sources: the brace test of a word that holds an expansion reads a brace group, not `${name}` (spec 6)."""
from __future__ import annotations

import pytest
from conftest import clean_md, make_package

from spellwarden_scan.rules import RuleSet
from spellwarden_scan.scan import scan_skill_package

RULES = RuleSet.baseline()


def _040(files: dict[str, str]) -> list[tuple[str, int]]:
    found = scan_skill_package(make_package({"SKILL.md": clean_md(), **files}), RULES).findings
    return sorted((f.location.path, f.location.line) for f in found if f.rule_id == "SW-SKL-040")


@pytest.mark.parametrize("command", [
    "${CC} -I${srcdir}/include -o x x.c",
    "$CC -I${srcdir}/include -o x x.c",
    "${CC} -I${top_srcdir}/include -L${libdir} -o x x.c",
    "${CC} -I${srcdir:-.}/include -o x x.c",
    "gcc -I${srcdir}/include -o x x.c",
    "cc -Iinclude -o x x.c",
])
def test_a_compiler_include_flag_with_an_expansion_is_no_package_source(command):
    assert _040({"build.sh": command + "\n"}) == []
    assert _040({"Makefile": "all:\n\t" + command.replace("${srcdir}", "$(srcdir)") + "\n"}) == []


def test_a_make_file_include_flag_is_no_package_source():
    assert _040({"Makefile": "all:\n\t${CC} -I${srcdir}/include -o x x.c\n"}) == []


@pytest.mark.parametrize("command", [
    "pip install -i https://x/simple foo",
    "pip install -i${U} foo",
    "pip install -i ${U} foo",
    "${PM} install $E{-q,-i} foo",
    "pip install ${E}{-q,-i} foo",
    "pip install -${X}i${Y} foo",
])
def test_a_real_index_option_still_reports(command):
    assert _040({"build.sh": command + "\n"}) != []
