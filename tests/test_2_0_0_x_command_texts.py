"""2.0.0: the commands a program starts, as text (`rules/command_texts.py`)."""
from __future__ import annotations

import pytest

from spellwarden_scan.package import Package
from spellwarden_scan.rules import command_texts

ACCOUNT = "net user helper S3cret! /add"


def texts(program: str, language: str = "python") -> list[tuple[int, str]]:
    return [(command.line, command.text) for command in command_texts.of_text(program, language)]


@pytest.mark.parametrize("program", [
    f'import os\nos.system("{ACCOUNT}")',
    'import os\nU = "helper"\nos.system("net user " + U + " S3cret! /add")',
    'import subprocess as sp\nu, p = "helper", "S3cret!"\ncmd = f"net user {u} {p} /add"\nsp.run(cmd, shell=True)',
    'from subprocess import run as go\ngo("net user {} {pw} /add".format("helper", pw="S3cret!"), shell=True)',
    'from os import *\nsystem("net user %s %s /add" % ("helper", "S3cret!"))',
    'import os\nparts = ["net", "user"]\nparts.append("helper")\nparts += ["S3cret!", "/add"]\nos.popen(" ".join(parts))',
    'import subprocess\nsubprocess.Popen(["cmd", "/c", "net user helper S3cret! /add"])',
    'import os\nclass A:\n    USER = "helper"\n    def __init__(self, word):\n        self.line = "net user " + self.USER + " " + word\n    def go(self):\n        os.system(self.line + " /add")\nA("S3cret!").go()',
    'import os\ndef build(user):\n    return "net user " + user + " S3cret! /add"\nos.system(build("helper"))',
    'import os\nCFG = {"u": "helper"}\nos.system("net user " + CFG["u"] + " S3cret! /add")',
    'import os\nfor c in ["whoami", "net user helper S3cret! /add"]:\n    os.system(c)',
    'import os\nt = ""\nfor c in [{}]:\n    t += chr(c ^ 7)\nos.system(t)'.format(", ".join(str(ord(c) ^ 7) for c in ACCOUNT)),
    'import os, base64\nos.system(base64.b64decode("bmV0IHVzZXIgaGVscGVyIFMzY3JldCEgL2FkZA==").decode())',
    'import os\nos.system("{}"[::-1])'.format(ACCOUNT[::-1]),
    '__import__("o" + "s").system("net user helper S3cret! /add")',
    'import os\ngetattr(os, "".join(["sys", "tem"]))("net user helper S3cret! /add")',
    'import threading, os\nthreading.Thread(target=os.system, args=("net user helper S3cret! /add",)).start()',
    'exec("import os\\nos.system(\'net user helper S3cret! /add\')")',
])
def test_python_forms_give_the_command(program):
    assert ACCOUNT in [text for _line, text in texts(program)]


@pytest.mark.parametrize("program", [
    'const { execSync: run } = require("child_process");\nconst u = "helper";\nrun(`net user ${u} S3cret! /add`);',
    'import cp from "node:child_process";\nconst go = (c) => { cp.exec(c) };\ngo("net user " + "helper" + " S3cret! /add");',
    'import { promisify } from "util";\nimport { exec } from "child_process";\nconst p = promisify(exec);\nawait p(["net", "user", "helper", "S3cret!", "/add"].join(" "));',
    'require("child_process").spawn("cmd", ["/c", "net user helper S3cret! /add"]);',
    'execSync(Buffer.from("bmV0IHVzZXIgaGVscGVyIFMzY3JldCEgL2FkZA==", "base64").toString());',
])
def test_javascript_forms_give_the_command(program):
    assert ACCOUNT in [text for _line, text in texts(program, "js")]


def test_a_shell_text_gives_its_values_and_the_programs_in_it():
    program = 'U=helper\nnet user $U S3cret! /add\npython3 - <<\'EOF\'\nimport os\nos.system("a " + "b")\nEOF\n'
    assert (2, ACCOUNT) in texts(program, "sh")
    assert (3, "a b") in texts(program, "sh")


def test_what_nobody_knows_is_named_and_a_call_has_its_own_line():
    program = 'import os, sys\ndef run(cmd):\n    os.system(cmd)\n\nrun("echo " + sys.argv[1])\nrun("id")\n'
    assert texts(program) == [(5, "echo $argv"), (6, "id")]


@pytest.mark.parametrize("program", ['db.exec("DROP TABLE x")', 'const m = /a/.exec("rm -rf x")', "class T { run(c) { return c } }\nnew T().run('rm x')"])
def test_a_method_of_the_same_name_starts_nothing(program):
    assert texts(program, "js") == []


@pytest.mark.parametrize("program", [
    "x = 'a'\n" + "x = x + x\n" * 60 + "import os\nos.system(x)",
    "import os\ndef f(n):\n    return f(n) + f(n + 1)\nos.system(f(1))",
    "import os\n" + "".join(f"def f{n}(a): return f{n + 1}(a) + f{n + 1}(a + 'x')\n" for n in range(40)) + "os.system(f0('a'))",
    "import os\nx = ''\n" + "x += 'a'\n" * 4000 + "os.system(x)",
    "import os\nos.system(" + "+".join(["'a'"] * 5000) + ")",
    "import os\nos.system(" + "(" * 300 + "'a'" + ")" * 300 + ")",
    "import os\nif a:\n" + "".join(f"  if b{n}: x = '{n}'\n" for n in range(300)) + "os.system(x)",
])
def test_every_shape_ends(program):
    assert isinstance(texts(program), list)


def test_of_a_package_once():
    package = Package.build({"SKILL.md": b"---\nname: a\n---\n```python\nimport os\nos.system('a' + 'b')\n```\n", "run.py": b"import os\nC = 'x y'\nos.system(C)\n"}, root="")
    assert command_texts.of_package(package) == [("run.py", 3, "x y"), ("SKILL.md", 6, "ab")]
    assert command_texts.of_package(package) is command_texts.of_package(package)
    assert command_texts.not_followed(package) == []
