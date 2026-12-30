"""2.0.0: whatever a scanned program has the reader of its commands build or walk is paid for first, and every bound that is passed is
said: generated programs, each held to a time, to a size in memory and to that record."""
import ast
import inspect
import os
import re
import time
import tracemalloc

import pytest

from spellwarden_scan.package import Package
from spellwarden_scan.rules import (
    command_texts,
    destruction,
    fetched_files,
    laid_open,
    left_running,
    mining_settings,
    own_files,
    program_values,
    runtime_code,
    socket_shell,
    startup_code,
    textmap,
    turned_traffic,
    value_ledger,
    written_scripts,
)

SECONDS = 3.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
HEAD = "import os, subprocess, json, shlex\n"
WIDE = ", ".join(f"a{n}" for n in range(8000))
# (name, language, text, whether a bound is passed)
SHAPES = [
    ("wide pattern of a comprehension", "python", f"R = list(range(4000))\nos.system(' '.join([str(a0) for {WIDE} in [R] * 4000]))", True),
    ("wide pattern of a loop", "python", f"t = ''\nfor {WIDE} in [list(range(4000))] * 4000:\n    t += str(a0)\nos.system(t)", True),
    ("loops inside a comprehension", "python", "os.system(' '.join([str(a) for a in range(5000) for b in range(5000) for c in range(5000)]))", True),
    ("many arguments, many parameters", "python", f"def f({WIDE}):\n    os.system(a7999)\nf({', '.join(['1'] * 7999)}, 'id')", False),
    ("many arguments at many calls", "python", f"def f({WIDE}):\n    os.system(a7999)\n" + f"f({', '.join(['1'] * 700)}, 'id')\n" * 60, True),
    ("a splat behind many arguments", "python", f"def f({WIDE}):\n    os.system(a7999)\nf({', '.join(['1'] * 7999)}, *b)", False),
    ("pattern inside pattern", "python", "[" * 3000 + "x" + "]" * 3000 + " = y\nos.system(x)", True),
    ("list inside list", "python", "os.system(" + "[" * 3000 + "'a'" + "]" * 3000 + ")", True),
    ("call inside call", "python", "os.system(" + "str(" * 3000 + "'a'" + ")" * 3000 + ")", True),
    ("name inside name", "python", "a0 = 'x'\n" + "".join(f"a{n} = a{n - 1}\n" for n in range(1, 3000)) + "os.system(a2999)", True),
    ("a chain of members", "python", "x" + ".y" * 20000 + "('id')", True),
    ("a chain of calls", "js", "x" + ".then(a => a)" * 5000 + "; require('child_process').exec('id')", True),
    ("a long join", "python", "z = 'z' * 100000\nos.system(' '.join([z] * 90000))", True),
    ("a long list of words", "python", "z = 'z' * 100000\nsubprocess.run(['a'] + [z] * 90000)", True),
    ("a long list of short words", "python", "subprocess.run(['a'] * 90000 + ['b'] * 90000)", True),
    ("text that doubles", "python", "z = 'zz'\n" + "z = z + z\n" * 60 + "os.system(z)", True),
    ("list that doubles", "python", "z = ['zz']\n" + "z = z + z\n" * 60 + "subprocess.run(z)", True),
    ("list of lists that doubles", "python", "z = ['zz']\n" + "z = [z, z]\n" * 60 + "subprocess.run(z)", True),
    ("text that doubles in functions", "python", "def f(a):\n    return a + a\nos.system(" + "f(" * 40 + "'zz'" + ")" * 40 + ")", True),
    ("dictionary read again and again", "python", "D = {" + "'k': 'id', " * 9000 + "}\n" + "os.system(' '.join(D.values()))\n" * 300, False),
    ("table of functions read again and again", "python", "D = {" + "'k': print, " * 6000 + "'r': os.system}\n" + "D['r']('id')\n" * 1500, False),
    ("a function that calls itself twice", "python", "def f(n):\n    return f(n + 1) + f(n + 2)\nos.system(f(1))", True),
    ("functions that call two others", "python", "".join(f"def f{n}(a): return f{n + 1}(a + 'x') + f{n + 1}(a + 'y')\n" for n in range(40)) + "os.system(f0('a'))", True),
    ("many choices", "python", "".join(f"if a{n}:\n    x{n} = '1'\nelse:\n    x{n} = '2'\n" for n in range(12)) + "os.system(" + " + ".join(f"x{n}" for n in range(12)) + ")", True),
    ("a long name", "python", f"def {'n' * 30000}(c):\n    os.system(c)\n" + f"{'n' * 30000}('id')\n", False),
    ("numbers that grow", "python", "z = 3\n" + "z = z * z\n" * 60 + "os.system(str(z))", True),
    ("json inside json", "python", "z = '\\\\'\n" + "z = json.dumps(z)\n" * 60 + "os.system(z)", True),
    ("parts of a text", "python", "z = ' '.join(['a'] * 60000)\nos.system(z.split(' ')[59000])", True),
    ("pairs of lists", "python", "z = list(range(15000))\nos.system(str(list(zip(" + ", ".join(["z"] * 200) + "))[0][0]))", True),
    ("code inside code", "python", "".join(f"exec(\"import os; z = 'z' * 150000; os.system(z + '{n}')\")\n" for n in range(900)), True),
]


@pytest.mark.parametrize(("language", "text", "passed"), [shape[1:] for shape in SHAPES], ids=[shape[0] for shape in SHAPES])
def test_a_generated_program_is_read_in_bounds(language, text, passed):
    text = HEAD + text if language == "python" else text
    start = time.process_time()
    found = command_texts.of_text(text, language)
    seconds = time.process_time() - start
    tracemalloc.start()
    try:
        assert command_texts.of_text(text, language) == found
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert seconds < SECONDS and peak < 150_000_000, (seconds, peak)
    assert (found.past > 0) == passed, found.past


def test_many_small_texts_share_one_budget():
    bomb = "```python\nz = 'zz'\n" + "z = z + z\n" * 17 + "os.system(z)\n```\n"
    package = Package.build({"SKILL.md": ("---\nname: a\n---\n" + bomb * 400).encode()}, root="")
    start = time.process_time()
    assert command_texts.not_followed(package)
    assert time.process_time() - start < SECONDS


def test_a_word_that_is_left_out_is_said():
    for count in (2, 3):
        text = f"import subprocess\nsubprocess.run(['a', 'z' * 150000{', b' * (count - 2)}, 'z' * 60000])"
        found = command_texts.of_text(text)
        assert found.past == 2 and found[0].text.endswith("$rest")
    whole = command_texts.of_text("import subprocess\nsubprocess.run(['a', 'z' * 150000])")
    assert whole.past == 0 and len(whole[0].text) == 150002


def test_the_arguments_of_a_call_are_read_once_and_those_behind_a_splat_have_no_place():
    program = program_values.Program(textmap.Source("a", "python", "python", "f(1, *b, 2, c=3)", 1))
    call = program.calls[0][0]
    held = program.handed(call)
    assert held is program.handed(call) and held.sure == 1 and len(held.given) == 3 and list(held.named) == ["c"]


def test_nothing_is_walked_or_built_past_the_ledger():
    """The lists of nodes, the texts of nodes and the joins of the reader stand in the ledger alone; what is left in the reader is a
    single child of a node, and a text that was paid for in the same function."""
    tree = ast.parse(inspect.getsource(program_values))
    above = {kid: node for node in ast.walk(tree) for kid in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in ("named_children", "children"):
            parent = above[node]
            single = isinstance(parent, ast.Subscript) and not isinstance(parent.slice, ast.Slice)
            assert single or isinstance(parent, (ast.BoolOp, ast.IfExp, ast.If)) or isinstance(parent, ast.Call) and ast.unparse(parent.func) == "len", ast.unparse(parent)
        if isinstance(node, ast.Name) and node.id == "CUT" and isinstance(above[node], ast.Set):
            assert isinstance(above[above[node]], ast.BinOp) or "frozenset" in ast.unparse(above[above[node]])
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "textread":
            assert node.attr in ("py_string", "js_string", "py_identifier", "js_identifier", "descendants", "py_string_part", "js_unescape")
    assert value_ledger.CUT in value_ledger.Ledger(0, None, "").stop().made


@pytest.mark.parametrize("module", [command_texts, program_values, runtime_code, destruction, startup_code, left_running, mining_settings, socket_shell, fetched_files,
                                    written_scripts, own_files, laid_open, turned_traffic], ids=lambda module: module.__name__.rpartition(".")[2])
def test_a_line_of_one_repeated_piece_takes_no_pattern_long(module):
    """Each pattern on a long line of each word it holds, and of the signs a program is made of: twice the line, twice the time."""
    for name, pattern in vars(module).items():
        if not isinstance(pattern, re.Pattern) or not isinstance(pattern.pattern, str) or name == "_HISTORY":  # only matched whole
            continue
        words = {word + end for word in re.findall(r"[A-Za-z_-]{2,}", re.sub(r"\\\\[a-zA-Z]", " ", pattern.pattern)) for end in (" ", "(")}
        for piece in sorted(words | {"a", "a.", "\n", " ", "[", "{", "'", '"', "/", ":(){", "curl ", "-r "}):
            text = piece * (60_000 // len(piece))
            start = time.process_time()
            pattern.search(text)
            assert time.process_time() - start < SECONDS / 10, (name, piece)
