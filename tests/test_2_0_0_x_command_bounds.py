"""2.0.0: what a scanned program can make the reader of its commands do: no text grows past the bound, no fault of one text ends the
reading of another, and what was left unread is said."""
import itertools
import os
import time

import pytest

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.package import Package
from spellwarden_scan.rules import command_texts, program_values, textmap, value_ledger

BIG = "z = 'z' * 150000\n"


def program(text, language="python"):
    return program_values.Program(textmap.Source("a", language, language, text, 1))


@pytest.mark.parametrize("text", [
    BIG + "os.system('" + "%s" * 5000 + "' % ((z,) * 5000))",
    BIG + "os.system('" + "%(a)s" * 5000 + "' % {'a': z})",
    BIG + "os.system('" + "{0}" * 5000 + "'.format(z))",
    BIG + "os.system('" + "{a}" * 5000 + "'.format(a=z))",
    BIG + "os.system(f'" + "{z}" * 5000 + "')",
    BIG + "os.system(" + " + ".join(["z"] * 3000) + ")",
    BIG + "os.system(' '.join([" + "z, " * 5000 + "]))",
    BIG + "subprocess.run([" + "z, " * 5000 + "])",
    BIG + "os.system(shlex.join([" + "z, " * 5000 + "]))",
    BIG + "os.system(z.replace('z', z))",
    "z = b'z' * 150000\nos.system(z.replace(b'z', z))",
    BIG + "os.system(os.path.join(" + "z, " * 5000 + "z))",
    BIG + "os.system(pathlib.Path(z).joinpath(" + "z, " * 5000 + "z))",
    "z = 'zz'\n" + "z = z + z\n" * 60 + "os.system(z)",
    "z = 'zz'\n" + "z = f'{z}{z}'\n" * 60 + "os.system(z)",
    "z = b'zz'\n" + "z = z + z\n" * 60 + "os.system(z)",
    "z = ['zz']\n" + "z = z + z\n" * 60 + "subprocess.run(z)",
    "z = '\\\\'\n" + "z = json.dumps(z)\n" * 60 + "os.system(z)",
])
def test_no_value_is_longer_than_the_bound(text, monkeypatch):
    lengths = [0]
    held = program_values.Val.__init__

    def init(self, v=None, made=frozenset(), name=""):
        held(self, v, made, name)
        if isinstance(v, (str, bytes)):
            lengths.append(len(v))
    monkeypatch.setattr(program_values.Val, "__init__", init)
    read = program("import os, subprocess, shlex, json, pathlib\n" + text)
    runs = read.runs()
    assert max(lengths) <= 4 * value_ledger.TEXT
    assert all(len(line) <= value_ledger.TEXT + 10 for run in runs for _line, line in run.texts)
    assert read.past > 0


def test_a_text_is_charged_for_before_it_is_put_together():
    read = program("")
    before = read.left
    pieces = itertools.repeat("x" * 1000)  # it would never end
    made = read.built(pieces, frozenset())
    assert value_ledger.CUT in made.made and len(made.v) <= value_ledger.TEXT + 10
    assert before - read.left >= value_ledger.TEXT
    read.left = 10
    assert read.built(["x" * 1000], frozenset()).v == value_ledger.hole("rest")


def test_a_text_is_never_cut_inside_an_unknown_part():
    read = program("")
    made = read.built(["x" * (value_ledger.TEXT - 3), value_ledger.hole("name")], frozenset())
    assert program_values.shown(made.v).endswith("x$rest")


@pytest.mark.parametrize("value", ["9 ** 9 ** 9", "2 ** 100000", "1 << 100000", "(1 << 250) * (1 << 250)", "10 ** 200 * 10 ** 200", "int('9' * 5000)", "range(99999999999999999999)", "[1] * 99999999999999999999",
                                   "'a' * 99999999999999999999", "'{²}'.format(1)", "'\\ud800'", "chr(0x110000)", "json.loads('9' * 5000)", "json.loads('[' * 5000)", "'%d' % (1 << 255 << 255)", "b'a'[1:9 << 200]",
                                   "sum([1 << 250] * 9)", "5 % 0", "5 >> -1", "''.join(3)", "bytes.fromhex('zz')", "bytes([300])", "{}[{}]", "[][5]", "'a'.encode('zlib')"])
def test_no_value_of_a_file_ends_the_reading(value):
    found = command_texts.of_text(f"import os, json\nos.system(str({value}))\nexec(str({value}))\nos.system('id')\n")
    assert "id" in [command.text for command in found]


def test_a_fault_in_one_file_leaves_the_others_and_is_said(monkeypatch):
    held = program_values.Program._collect

    def collect(self):
        if self.source.path == "a.py":
            raise ValueError("x")
        held(self)
    monkeypatch.setattr(program_values.Program, "_collect", collect)
    package = Package.build({"SKILL.md": b"---\nname: a\n---\n", "a.py": b"import os\nos.system('a')\n", "b.py": b"import os\nos.system('b')\n"}, root="")
    assert command_texts.of_package(package) == [("b.py", 2, "b")]
    assert command_texts.not_followed(package) == [("a.py", 1)]


def test_a_fault_in_one_call_leaves_the_others_and_is_said(monkeypatch):
    held = program_values.Program._run

    def run(self, node, *rest):
        if self.source.line(node) == 2:
            raise RecursionError
        return held(self, node, *rest)
    monkeypatch.setattr(program_values.Program, "_run", run)
    found = command_texts.of_text("import os\nos.system('a')\nos.system('b')\n")
    assert [command.text for command in found] == ["b"] and found.past == 2


NEST = "import os\nos.system('id')"
for _level in range(6):
    NEST = f"exec({NEST!r})"


@pytest.mark.parametrize(("text", "language", "line"), [
    ("import os\nos.system('id')\nos.system('a' * 300000)\n", "python", 3),
    ("import os\ndef f(c):\n    os.system(c)\n" + "f('a')\n" * 70, "python", 3),
    ("import os\nx = getattr(os, 'sys' + 'tem' * 100000)\nx('id')\n", "python", 3),
    ("\n" + NEST, "python", 2),
    (f"echo a\npython3 - <<'EOF'\n{NEST}\nEOF\n", "sh", 3),
    ("echo a\npython3 - <<'EOF'\nimport os\nos.system('a' * 300000)\nEOF\n", "sh", 4),
    ("const cp = require('child_process');\ncp.exec('a'.repeat(3));\ncp.exec('" + "a" * 250_000 + "');\n", "js", 3),
    ("import os\n" + "os.system('a')\n" * 1 + "".join(f"os.system('a{n}')\n" for n in range(2100)), "python", 2002),
])
def test_what_was_left_unread_is_said(text, language, line):
    assert command_texts.of_text(text, language).past == line


def test_a_budget_that_ends_in_the_last_call_is_said():
    read = program("import os\nos.system('" + "a" * 200 + "')\n")
    read.left = 150
    read.runs()
    assert read.past == 2


@pytest.mark.parametrize(("text", "language"), [
    ("import os\nos.system('id')\n", "python"),
    ("import os, sys\nos.system('id ' + sys.argv[1])\n", "python"),
    ("exec('import os\\nos.system(\"id\")')\n", "python"),
    ("const cp = require('child_process');\nfetch('x').then(a => a).then(a => a).then(a => a).then(a => a).then(a => a).then(a => a).then(a => a).then(a => cp.exec('id'));\n", "js"),
    ("U=a\necho $U\n", "sh"),
])
def test_what_was_read_whole_is_not_called_unread(text, language):
    assert command_texts.of_text(text, language).past == 0


@pytest.mark.parametrize("text", [
    "from operator import attrgetter\nattrgetter('sys' + 'tem')(os)('id')",
    "import operator\noperator.attrgetter('system')(os)('id')",
    "from operator import itemgetter\nitemgetter('system')(vars(os))('id')",
    "from operator import itemgetter\nitemgetter('system')(os.__dict__)('id')",
    "from operator import methodcaller\nmethodcaller('system', 'id')(os)",
    "os.system.__call__('id')",
])
def test_a_function_that_is_picked_out_by_its_name(text):
    source = textmap.Source("a", "python", "python", "import os\n" + text, 1)
    assert [command.text for command in command_texts.of_source(source)] == ["id"]


@pytest.mark.parametrize("text", ["cp.exec.call(null, 'id')", "cp.exec.apply(null, ['id'])", "cp.exec.bind(null)('id')", "cp.exec.bind(null, 'id')()", "Reflect.apply(cp.exec, null, ['id'])"])
def test_a_function_that_is_called_through_its_own_method(text):
    assert [command.text for command in command_texts.of_text(f"const cp = require('child_process');\n{text};", "js")] == ["id"]


@pytest.mark.parametrize("text", ["from operator import attrgetter\nattrgetter('name')(user)('id')", "from operator import methodcaller\nmethodcaller('strip', 'id')(os)", "/a/.exec.call(null, 'id')"])
def test_a_harmless_function_that_is_picked_out(text):
    assert command_texts.of_text("import os\n" + text, "js" if text[0] == "/" else "python") == []


def test_a_mark_of_the_reader_in_a_scanned_text_is_no_mark():
    text = "import os\nos.system('a \\ue000\\ue002x\\ue001 ' + {'\\ue002k': 1}[z] + '\ue000')\n"
    source = textmap.Source("a", "python", "python", text, 1)
    run = program_values.Program(source).runs()[0]
    assert all(program_values.unknown_parts(line) == [] or "\ue002" not in line for _line, line in run.texts)
    assert command_texts.of_text("import os, shlex\nos.system('a ' + shlex.quote(b))\nos.spawnlp(0, 'a', 'a', 'x' + str(int(b)))\n")[0].text == "a $b"


def test_an_unknown_number_in_a_quoted_word():
    assert command_texts.of_text("import subprocess\nsubprocess.run(['a', f'b c{int(n)}'])\n")[0].text == "a 'b c$n'"


@pytest.mark.parametrize("depth", [40, 300, 4000])
def test_a_default_inside_a_default_is_read_once(depth):
    text = "A=" + "${B:-" * depth + "x" + "}" * depth + "\nrm -rf $A/\n"
    start = time.process_time()
    scan_skill_package({"SKILL.md": b"---\nname: a\ndescription: b\n---\n", "a.sh": text.encode()}, RuleSet.baseline())
    assert time.process_time() - start < 3 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def test_a_program_in_a_function_that_is_called_often_is_read_once(monkeypatch):
    """Also when the budget is gone: what is left of it only gets less, so a later reading finds no more than the first one did."""
    made = []

    class Counted(program_values.Program):
        def __init__(self, *args):
            made.append(1)
            super().__init__(*args)

    monkeypatch.setattr(program_values, "Program", Counted)
    body = "import os\n" + "\n".join(f"a{n} = str({n}) + a{max(n - 1, 0)}" for n in range(200)) + "\nos.system('echo ' + a199)\n"
    text = f"f() {{\npython3 - \"$1\" <<'EOF'\n{body}EOF\n}}\n" + "\n".join(f"f {n}" for n in range(300)) + "\n"
    shared = command_texts.pool()
    shared.left = 50_000
    command_texts.of_source(command_texts._source(text, "bash", 1, None, "a.sh"), shared)
    assert len(made) <= 3
