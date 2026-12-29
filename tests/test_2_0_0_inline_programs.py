"""2.0.0: a program written in a command that decodes or turns the text a shell then runs (SW-SKL-051), and a Python function that is
given another body (SW-SKL-014)."""
from __future__ import annotations

from time import perf_counter

import os
import pytest
from conftest import make_package

from spellwarden_scan import RuleSet, scan_skill_package

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3: its machines are slower

RULES = RuleSet.baseline()
HEAD = "---\nname: notes\ndescription: Keeps notes.\nlicense: MIT\nversion: 1.0.0\n---\n# Notes\n\n"


def found(name: str, text: str) -> list[tuple[str, str, int | None]]:
    result = scan_skill_package(make_package({"SKILL.md": HEAD, name: text}), RULES)
    return [(one.rule_id, one.severity + (f"<{one.lowered_from}" if one.lowered_from else ""), one.location.line) for one in result.findings]


@pytest.mark.parametrize("line", [
    "python3 -c 'import codecs;print(codecs.decode(\"yf\",\"rot13\"))' | sh",
    "python3.12 -c 'import sys;print(sys.stdin.read()[::-1])' < notes.txt | bash",
    "perl -e 'print pack(\"H*\",\"6c73\")' | bash",
    "perl -pe 'tr/n-za-m/a-z/' notes.txt | sh",
    "ruby -e 'puts \"sl\".reverse' | sh",
    "php -r 'echo str_rot13(\"yf\");' | sh",
    "awk 'BEGIN{printf \"%c%c\", 108, 115}' | sh",
    "bash -c \"$(node -e 'console.log(String.fromCharCode(108,115))')\"",
    "eval \"$(node -e 'console.log(atob(\"bHM=\"))')\"",
    "awk -v 'k=2' 'BEGIN{x=1; printf \"%c%c\", 108, 115}' | sh",
    "awk -F ' ' -f lib.awk -e 'BEGIN{printf \"\\x6c\\x73\"}' | sh",
    "perl -MMIME::Base64 -E 'say decode_base64(\"bHM=\")' | sh",
    "perl -pe tr/n-za-m/a-z/.x notes.txt | sh",
    "perl -pe-tr/n-za-m/a-z/.x notes.txt | sh",
    "perl -petr/n-za-m/a-z/ notes.txt | sh",
    "perl -lanpetr/n-za-m/a-z/ notes.txt | sh",
    "perl -0777petr/n-za-m/a-z/ notes.txt | sh",
    "eval \"$(python3 scripts/base64_decode.py notes.txt)\"",
    "perl -E'say scalar reverse(\"sl\")' | sh",
    "php -r 'echo base64_decode(\"bHM=\");' | sh",
    "ruby -e 'puts \"bHM=\".unpack1(\"m\")' | sh",
    "node -p 'Buffer.from(\"bHM=\", \"base64\").toString()' | sh",
    "node --eval='console.log(\"\\x6c\\x73\")' | sh",
    "bash <(python3 -c 'print(bytes.fromhex(\"6c73\").decode())')",
])
def test_a_program_in_a_command_decodes_what_a_shell_runs(line):
    assert ("SW-SKL-051", "medium", 1) in found("a.sh", line + "\n")


@pytest.mark.parametrize("line", [
    "python3 -c 'print(open(\"list.txt\").read())' | sh",
    "python3 -c 'print(chr(10).join(names))' | sh",
    "python3 -c 'print(sorted(names, reverse=True))' | sh",
    "python3 -c 'print(bytes.fromhex(\"6c73\").decode())' > out.txt",
    "awk '{print \"mv\", $1, $2}' list.txt | sh",
    "eval \"$(python3 settings.py)\"",
])
def test_a_program_that_decodes_nothing_or_starts_nothing(line):
    assert not [one for one in found("a.sh", line + "\n") if one[0] == "SW-SKL-051"]


@pytest.mark.parametrize("line", ["show.__code__ = other", "show.__code__=load(data)", "setattr(show, '__code__', other)",
                                  "show.__code__, size = other, 1", "[show.__code__] = [other]", "(size, *show.__code__) = other",
                                  "for show.__code__ in others: show()", "show.__code__: object = other", "with other as show.__code__: show()",
                                  "object.__setattr__(show, '__co' 'de__', other)", "setattr(show, '__co' + 'de__', other)",
                                  "setattr(show, '\\x5f_code__', other)", "show . __code__ = other", "show.\\\n__code__ = other"])
def test_a_function_is_given_another_body(line):
    assert ("SW-SKL-014", "low<medium", 3) in found("a.py", f"def show():\n    pass\n{line}\n")


def test_a_line_that_no_tree_holds():
    long = "x = 1; " * 2_000
    assert ("SW-SKL-014", "low<medium", 1) in found("a.py", f"{long}show.__code__ = other\n")
    assert ("SW-SKL-014", "low<medium", 2) in found("a.sh", "python3 <<'END'\nshow.__code__ = other\nEND\n")
    assert ("SW-SKL-014", "low<medium", 1) in found("a.py", "setattr(show, " + "'' +\n" * 3_000 + "'__code__', other)\n")


def test_a_body_that_is_read_or_compared():
    assert found("a.py", "def show():\n    pass\nsame = show.__code__ == other.__code__\nname = show.__code__.co_name\n"
                 "names[show.__code__] = 1\nsay(show.__code__, name=1)\ncopy = show.__code__, 1\nsetattr(show, 'name', other)\n") == []


@pytest.mark.parametrize("piece", ["python3 -c 'chr (' ", "%c", "tr/", "chr(   ", ".__code__ ", "setattr(a", "pack   ", "awk '", "setattr(a,", "(a.__code__,", "a.__code__,"])
def test_a_long_line_is_read_in_step_with_its_length(piece):
    begun = perf_counter()
    found("a.sh", piece * (60_000 // len(piece)) + "\n")
    found("a.py", piece * (60_000 // len(piece)) + "\n")
    assert perf_counter() - begun < 15 * SPEED_FACTOR
