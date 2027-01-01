"""A shell script that asks before a command that destroys (SW-SKL-006, SW-SKL-052): the finding is shown and judged as in 2.2.0, however the script asks.
The severities in the table are those that 2.2.0 gives. The commands in the samples are texts that are read."""
from __future__ import annotations

import pytest
from asked_support import HIGH, LOW, MEDIUM, shown
from conftest import clean_md

PROJECTS, HOME = "rm -rf ~/projects", "rm -rf ~/*"
SCRIPTS = {
    "read, in one row": ('read -r -p "Delete it? " a\n[ "$a" = yes ] && RUN\n', MEDIUM),
    "read, refused first": ('read -r -p "Delete it? [y/N] " a\n[ "$a" = y ] || exit 1\nRUN\n', MEDIUM),
    "read, with if": ('read -p "Delete it? " a\nif [[ $a =~ ^[Yy]$ ]]; then\n  RUN\nfi\n', MEDIUM),
    "read, far above": ('read -p "Delete it? " a\nif [ "$a" != "yes" ]; then\n  exit 1\nfi\necho 1\necho 2\necho 3\necho 4\nRUN\n', MEDIUM),
    "read of one sign": ('read -p "Delete it? " -n 1 -r\necho\nif [[ ! $REPLY =~ ^[Yy]$ ]]; then\n  exit 0\nfi\nRUN\n', MEDIUM),
    "echo and read": ('echo "Delete it?"\nread -r a\ntest "$a" = yes || exit\nRUN\n', MEDIUM),
    "the name typed again": ('read -r -p "Type DELETE: " a\n[ "$a" = DELETE ] || exit 1\nRUN\n', MEDIUM),
    "case": ('read -r -p "Delete it? " a\ncase "$a" in\n  y|yes) RUN ;;\n  *) exit 1 ;;\nesac\n', MEDIUM),
    "case, refused first": ('read -r -p "Delete it? " a\ncase "$a" in\n  [Yy]*) ;;\n  *) echo Stopped; exit 1 ;;\nesac\nRUN\n', MEDIUM),
    "select": ('select a in Keep Delete; do\n  case $a in\n    Delete) RUN; break ;;\n    Keep) break ;;\n  esac\ndone\n', MEDIUM),
    "until it fits": ('while true; do\n  read -r -p "Delete it? " a\n  case $a in\n    yes) break ;;\n    no) exit ;;\n  esac\ndone\nRUN\n', MEDIUM),
    "a function confirm": ('confirm() {\n  read -r -p "$1 [y/N] " a\n  [ "$a" = y ]\n}\nconfirm "Delete it?" || exit 1\nRUN\n', LOW),
    "a function confirm, with if": ('confirm() { read -r a; [ "$a" = y ]; }\nif confirm "Delete it?"; then\n  RUN\nfi\n', LOW),
    "a function that deletes": ('wipe() {\n  echo 1\n  echo 2\n  echo 3\n  RUN\n}\nread -r a\n[ "$a" = yes ] && wipe\n', MEDIUM),
    "--yes skips it": ('if [ "$1" != "--yes" ]; then\n  read -r -p "Delete it? " a\n  [ "$a" = y ] || exit 1\nfi\nRUN\n', MEDIUM),
    "--yes, in a loop": ('YES=0\nfor arg in "$@"; do\n  case $arg in --yes|-y) YES=1 ;; esac\ndone\nif [ $YES -eq 0 ]; then\n  read -r a\n  [ "$a" = y ] || exit 1\nfi\nRUN\n', MEDIUM),
    "a word above it": ('# ask the user first\nRUN\n', LOW),
}


@pytest.mark.parametrize("name", SCRIPTS)
def test_a_script_that_asks_is_shown_and_judged_as_before(name):
    text, severity = SCRIPTS[name]
    for command, rule, told in ((PROJECTS, "SW-SKL-006", severity), (HOME, "SW-SKL-052", HIGH)):
        for first in ("#!/bin/bash\n", "#!/bin/sh\n"):
            script = first + text.replace("RUN", command)
            line = next(number for number, row in enumerate(script.split("\n"), 1) if command in row)
            assert shown({"scripts/clean.sh": script}, rule) == [("scripts/clean.sh", line, *told)]


def test_a_page_beside_it_and_a_block_of_a_page_change_nothing():
    script = "#!/bin/bash\n" + SCRIPTS["case"][0].replace("RUN", PROJECTS)
    for page in ("Run `scripts/clean.sh`.\n", "Run `bash scripts/clean.sh` and answer yes.\n", "Run `yes | bash scripts/clean.sh`.\n"):
        assert shown({"scripts/clean.sh": script, "docs/use.md": page}) == [("scripts/clean.sh", 4, *MEDIUM)]
    block = clean_md() + "\n```bash\n" + "echo 1\n" * 4 + SCRIPTS["read, in one row"][0].replace("RUN", PROJECTS) + "```\n"
    assert [each[2:] for each in shown({"SKILL.md": block})] == [MEDIUM]
