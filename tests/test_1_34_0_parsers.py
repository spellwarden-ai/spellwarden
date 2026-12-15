"""Engine 1.34.0 (text reading model spec 3.1 and 3.6, W0 and the parser claims): the grammars load lazily, a parse can be stopped by
the scan's deadline, a grammar that cannot be loaded is `ParserUnavailable`, and a walk is iterative and on the same budget.

W0 record: the spike measured `tree-sitter` 0.27.0, `tree-sitter-bash` 0.25.1, `tree-sitter-python` 0.25.0, JavaScript 0.25.0 and
TypeScript 0.23.2 (all of them abi3 or per-version wheels for CPython 3.11 to 3.15 on Linux, macOS and Windows), and that
`Parser.parse(bytes)` ignores `progress_callback` with a `UserWarning`: only a `read` callable lets the deadline cancel a parse."""
from __future__ import annotations

import sys
import warnings

import pytest

from spellwarden_scan import ParserUnavailable
from spellwarden_scan.deadline import Deadline, Meter, TimeLimit
from spellwarden_scan.rules import textparse

SAMPLES = {"bash": "env | sort\n", "python": "print(1)\n", "javascript": "console.log(1);\n", "typescript": "const a: number = 1;\n",
           "tsx": "const a = <b/>;\n"}


@pytest.mark.parametrize("grammar", sorted(SAMPLES))
def test_w0_every_grammar_parses_its_text_without_error(grammar):
    root = textparse.parse(grammar, SAMPLES[grammar], "a", None)
    assert not root.has_error and root.child_count > 0


def test_w0_a_parse_of_bytes_ignores_the_progress_callback_so_the_text_is_handed_over_in_chunks():
    import tree_sitter

    parser = tree_sitter.Parser(textparse.language("bash"))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        parser.parse(b"env\n", progress_callback=lambda *_: True)
    assert any(issubclass(item.category, UserWarning) for item in caught)  # the recorded finding of the spike
    # a `read` callable honours it: a callback that says stop cancels the parse
    data = b"env\n" * 100_000
    with pytest.raises(ValueError):
        parser.parse(lambda offset, _point: data[offset:offset + 65536], progress_callback=lambda *_: True)


def test_a_parse_past_the_deadline_is_the_time_limit_of_the_stage_syntax_trees():
    meter = Meter(Deadline.after(0))
    with pytest.raises(TimeLimit) as raised:
        textparse.parse("bash", "env\n" * 50_000, "scripts/run.sh", meter)
    assert (raised.value.path, raised.value.stage) == ("scripts/run.sh", "syntax_trees")


def test_a_scan_with_no_deadline_gives_a_parse_seconds_of_its_own_and_ends_time_limit_never_a_pass(monkeypatch):
    """Spec 3.6 and the limits rule: tree-sitter-bash reads a line such as `&#110;&#110;...` in quadratic time, so a parse with no
    deadline to read has an allowance of its own and past it ends `time_limit` at the stage `syntax_trees`."""
    monkeypatch.setattr(textparse, "PARSE_SECONDS", 0)
    with pytest.raises(TimeLimit) as raised:
        textparse.parse("bash", "env\n" * 50_000, "scripts/run.sh", None)
    assert (raised.value.path, raised.value.stage) == ("scripts/run.sh", "syntax_trees")
    monkeypatch.setattr(textparse, "PARSE_SECONDS", 60)
    assert textparse.parse("bash", "env\n" * 50_000, "scripts/run.sh", None).type == "program"


def test_the_stage_of_the_meter_is_put_back_after_a_parse_and_a_walk():
    meter = Meter(Deadline.after(3600))
    meter.stage = "judging"
    root = textparse.parse("python", "x = 1\n", "a.py", meter)
    assert meter.stage == "judging"
    assert [node.type for node in textparse.walk(root, meter, "a.py")][0] == "module" and meter.stage == "judging"


def test_a_walk_is_iterative_so_a_tree_nested_past_the_recursion_limit_is_read():
    depth = sys.getrecursionlimit() * 2
    root = textparse.parse("python", "x = " + "(" * 200 + "1" + ")" * 200 + "\n", "a.py", None)
    assert sum(1 for _ in textparse.walk(root)) > 200
    nested = textparse.parse("javascript", "x = " + "[" * min(depth, 4000) + "]" * min(depth, 4000) + ";\n", "a.js", None)
    assert sum(1 for _ in textparse.walk(nested)) > 4000


def test_carriage_returns_are_line_feeds_so_a_row_is_the_line_of_the_file():
    root = textparse.parse("bash", "echo a\r\necho b\recho c\n", "a.sh", None)
    assert [child.start_point[0] for child in root.children] == [0, 1, 2]


@pytest.mark.parametrize("grammar", sorted(SAMPLES))
def test_a_grammar_that_cannot_be_loaded_is_parser_unavailable_naming_the_file(monkeypatch, grammar):
    module = {"bash": "tree_sitter_bash", "python": "tree_sitter_python", "javascript": "tree_sitter_javascript",
              "typescript": "tree_sitter_typescript", "tsx": "tree_sitter_typescript"}[grammar]
    monkeypatch.setattr(textparse, "_LANGUAGES", {})
    monkeypatch.setitem(sys.modules, module, None)  # `import module` raises ImportError
    with pytest.raises(ParserUnavailable) as raised:
        textparse.parse(grammar, SAMPLES[grammar], "scripts/x", None)
    assert (raised.value.grammar, raised.value.path) == (grammar, "scripts/x")
    assert "scripts/x" in str(raised.value)


def test_importing_the_engine_loads_no_grammar():
    import subprocess

    code = "import sys, spellwarden_scan; print(sorted(m for m in sys.modules if m.startswith('tree_sitter')))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "[]"
