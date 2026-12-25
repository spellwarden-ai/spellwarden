"""1.49.0: the many ways a payload is written, decoded and run, that `rules.loaders` and `rules.shell_loaders` follow, the honest
programs that look alike, and inputs made to be slow. The payloads are random bytes: nothing in this file does anything when it runs."""
from __future__ import annotations

import base64
import os
import random
import time

import pytest

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.deadline import Deadline, Meter, TimeLimit
from spellwarden_scan.rules import compact
from spellwarden_scan.rules.loaders import grammar_of_script, loader_lines
from spellwarden_scan.rules.shell_loaders import shell_loader_lines

SPEED = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
_NOISE = random.Random(3)
B = base64.b64encode(_NOISE.randbytes(300)).decode()
VALUES = {
    "{WRAPPED}": "\n".join(B[at:at + 76] for at in range(0, len(B), 76)),
    "{NUMBERS}": ",".join(str(_NOISE.randrange(32, 126)) for _ in range(80)),
    "{B85}": base64.b85encode(_NOISE.randbytes(240)).decode(),
    "{HEX}": _NOISE.randbytes(120).hex(),
    "{DASHES}": "-=" * 150,
    "{PATH}": "M10-20 L30-40 " * 30,
    **{f"{{PIECE{n + 1}}}": B[n * 90:n * 90 + 90] for n in range(4)},
    "{B}": B,
}

JAVASCRIPT = (
    "const cp=require('child_process');cp.exec(atob('{B}'))",
    "require('child_process').exec(atob('{B}'))",
    "child_process.exec(atob('{B}'))",
    'eval(String.fromCharCode({NUMBERS}))',
    'const a=[{NUMBERS}];eval(String.fromCharCode.apply(null,a))',
    "const a=[{NUMBERS}];eval(a.map(String.fromCharCode).join(''))",
    "const e=eval;e(atob('{B}'))",
    "const {exec:run}=require('child_process');run(atob('{B}'))",
    "import {execSync as z} from 'node:child_process';z(atob('{B}'))",
    "spawnSync('node',['-'],{input:atob('{B}')})",
    "new Worker(atob('{B}'),{eval:true})",
    "const a=[];a.push('{PIECE1}');a.push('{PIECE2}');a.push('{PIECE3}');a.push('{PIECE4}');eval(atob(a.join('')))",
    "const a='{PIECE1}',b='{PIECE2}',c='{PIECE3}',d='{PIECE4}';eval(atob(a+b+c+d))",
    "let a='{PIECE1}';a=a+'{PIECE2}';a=a+'{PIECE3}';a=a+'{PIECE4}';eval(atob(a))",
    "class A{p='{B}';go(){eval(atob(this.p))}}",
    "function f(p='{B}'){eval(atob(p))} f()",
    "const o={x:{y:'{B}'}};eval(atob(o.x.y))",
    "globalThis['eval'](atob('{B}'))",
    "eval.call(null,atob('{B}'))",
    "AsyncFunction(atob('{B}'))()",
    "fetch.resolve(atob('{B}')).then(eval)",
    "function go(s){eval(s)} fetch.resolve(atob('{B}')).then(go)",
    "import('data:text/javascript;base64,{B}')",
    "const p=`\n{WRAPPED}\n`;eval(Buffer.from(p,'base64').toString())",
    'execSync(`node -e "${atob(\'{B}\')}"`)',
    'execSync(\'bash -c "\'+atob(\'{B}\')+\'"\')',
    "spawn(process.execPath,['--input-type=module','-e',atob('{B}')])",
    "execSync(atob('{B}'))",
    "(function(){var p=atob('{B}');eval(p);",
    "(()=>{const p=atob('{B}');eval(p);",
    "const s=Buffer.from('{B}','base64').toString();new Function('a','return '+s)()",
    "const d=x=>Buffer.from(x,'base64').toString();const s=d('{B}');vm.runInNewContext(s)",
    "class D{ static dec(x){return atob(x)} run(){ eval(D.dec('{B}')) } }",
)
PYTHON = (
    "import base64\nP='''\n{WRAPPED}\n'''\nc=base64.b64decode(P)\nexec(c)",
    'import base64\nP=b"""\n{WRAPPED}\n"""\nexec(base64.b64decode(P))',
    "from base64 import b64decode as d\nexec(d('{B}'))",
    "import base64\nd=base64.b64decode\nc=d('{B}')\nexec(c)",
    "from subprocess import run\nimport sys,base64\nrun([sys.executable,'-c',base64.b64decode('{B}')])",
    "from os import system\nimport base64\nsystem(base64.b64decode('{B}').decode())",
    "import subprocess as sp,base64\nsp.run(base64.b64decode('{B}'),shell=True)",
    "import subprocess,sys,base64\nc=base64.b64decode('{B}')\nsubprocess.run([sys.executable,'-'],input=c)",
    "a=[{NUMBERS}]\nexec(''.join(map(chr,a)))",
    'exec(bytes([{NUMBERS}]).decode())',
    "import base64\nclass A:\n  p='{B}'\n  def go(self):\n    exec(base64.b64decode(self.p))",
    "import base64\nclass A:\n  p='{B}'\nexec(base64.b64decode(A.p))",
    ("import base64\nl=[]\nl.append('{PIECE1}')\nl.append('{PIECE2}')\nl.append('{PIECE3}')\nl.append('{PIECE4}"
     "')\nexec(base64.b64decode(''.join(l)))"),
    "import base64\nexec(base64.b85decode('{B85}'))",
    'import base64,subprocess\nsubprocess.run(f"python3 -c \'{base64.b64decode(\'{B}\').decode()}\'",shell=True)',
    "import base64\nclass A:\n  def x(self):\n    try:\n      c=base64.b64decode('{B}')\n      exec(c)\n    for x in (((",
    "import base64,codecs\nexec(codecs.decode('{B}','base64'))",
)
HONEST_JAVASCRIPT = (
    "const s=atob('{B}');const {default:m}=await import(s);",
    "const cfg=JSON.parse(Buffer.from('{B}','base64')); spawnSync('docker',['build','-t',cfg.name,'.'])",
    "const claims=JSON.parse(atob('{B}'.split('.')[1]));execFileSync('kubectl',['get','ns',claims.ns])",
    "const f=writeTmp(Buffer.from('{B}','base64'));spawnSync('open',[f])",
    "execSync('git tag '+atob('{B}').name)",
    "execSync(`git tag ${atob('{B}')} now`)",
    "const a=[{NUMBERS}];spawnSync('grep',['-r',String.fromCharCode(...a)])",
    "redis.eval(atob('{B}'))",
    "new bitcoin.Script(Buffer.from('{B}','base64'))",
    "execSync('echo '+Buffer.from('{B}','utf8').toString('base64'))",
    "const s=Buffer.from('{DASHES}');execSync(s)",
    "const s=Buffer.from('{PATH}');execSync(s.toString())",
    "/x/.exec(atob('{B}'))",
    "const m=re.exec(atob('{B}'))",
    "const h=createHash('sha256').update('{B}','base64').digest('hex');execSync(h)",
    "spawn('git',['-c',atob('{B}')])",
)
HONEST_PYTHON = (
    ("import base64,hashlib,subprocess\nd=base64.b64decode('{B}')\nh=hashlib.sha256(d).hexdigest()\nsubproces"
     "s.run(['git','tag',h])"),
    "import base64,subprocess\np=write_tmp(base64.b64decode('{B}'))\nsubprocess.run(['open',str(p)])",
    "import base64,subprocess\nn=open('f','wb').write(base64.b64decode('{B}'))\nsubprocess.run(['echo',str(n)])",
    "import base64,os\nos.system('git tag '+base64.b64decode('{B}').decode())",
    'import base64,os\nos.system(f"tag {base64.b64decode(\'{B}\')}")',
    ("import base64,json\nc=json.loads(base64.b64decode('{B}'))\nimport subprocess\nsubprocess.run('kubectl -"
     "n {} get'.format(c['ns']),shell=True)"),
)
SHELL = (
    'C="{B}"\necho "$C" | base64 -d > x.sh\nbash x.sh',
    'C=$(echo {B} | base64 -d)\neval "$C"',
    'base64 -d > x.sh <<EOF\n{B}\nEOF\nsh x.sh',
    "cat > p.b64 <<'EOF'\n{B}\nEOF\nbase64 -d p.b64 > x.sh\nchmod +x x.sh\n./x.sh",
    'echo {B} > p\nbase64 --decode p > ./x.sh; sh < x.sh',
    'C="\n{B}\n"\necho $C | base64 -di > ${T}\nbash "$T"',
    'C={B}; D="$C"; E=$(echo $D | base64 -d); F="$E"\neval "$F"',
    'X=$(echo {B} | base64 -d)\n$X',
    'echo {B} | base64 -w 0 -d | tee x.sh\ntimeout 5 bash x.sh',
    'echo {B} | openssl enc -d -base64 > x.sh\ncat x.sh | sh',
    'echo {B} | openssl enc -base64 -d -A -out x.sh\nsource x.sh',
    'echo {HEX} | xxd -r -p > a\n./a',
    'echo {B} | base64 -d > x.sh && bash x.sh',
    'X=$(echo {B} | base64 -i -d) ; echo "$X" | python3',
    '# note \\\nC={B}\necho $C | base64 \\\n -d > x\nsh x',
    'A="{B}"\nA+="{PIECE1}"\nZ=`echo $A|base64 -d`\nbash -c "$Z"',
)
HONEST_SHELL = (
    ('curl -L https://raw.example.com/Some/Path/With/Many9/Segments/And/More/Of/Them/file.tar.gz\nkubectl g'
     'et secret x -o jsonpath={.data.env} | base64 -d > .env\nsource .env'),
    'V="{B}"\necho "$TOKEN" | base64 -d > .env\nsource .env',
    'echo {B} | base64 -d > logo.png\nopen logo.png\nbash build.sh',
    'base64 -d "$1" > x.sh\nbash x.sh',
    'curl https://raw.example.com/Some/Path/With/Many9/Segments/And/More/Of/Them/file.tar.gz | base64 -d > x\nsh x',
    'npm i --integrity sha512-{B}\nbase64 -d k > .env\n. .env',
    'DATE=$(date); K=$(echo {B} | base64 -d)\neval "$DATE"',
    ('gcloud secrets versions access latest --secret=/Abc1/usr/Local/Share2/x/Yyy/zzz/Www/aaa/bb/c/d/e/f |'
     ' base64 -d > c\n. c'),
    'cat <<EOF\n{B}\nEOF\necho $S | base64 -d > x; sh x',
)


def filled(text: str) -> str:
    for name, value in VALUES.items():
        text = text.replace(name, value)
    return text


@pytest.mark.parametrize("grammar", ["javascript", "typescript"])
@pytest.mark.parametrize("text", JAVASCRIPT)
def test_a_javascript_form_is_found(text, grammar):
    assert loader_lines(filled(text), grammar, "x")


@pytest.mark.parametrize("text", PYTHON)
def test_a_python_form_is_found(text):
    assert loader_lines(filled(text), "python", "x")


@pytest.mark.parametrize("text", HONEST_JAVASCRIPT)
def test_an_honest_javascript_program_is_not_reported(text):
    assert loader_lines(filled(text), "javascript", "x") == []


@pytest.mark.parametrize("text", HONEST_PYTHON)
def test_an_honest_python_program_is_not_reported(text):
    assert loader_lines(filled(text), "python", "x") == []


@pytest.mark.parametrize("text", SHELL)
def test_a_shell_form_is_found(text):
    assert shell_loader_lines(filled(text))


@pytest.mark.parametrize("text", HONEST_SHELL)
def test_an_honest_shell_script_is_not_reported(text):
    assert shell_loader_lines(filled(text)) == []


@pytest.mark.parametrize("grammar, text", [
    ("javascript", "(function(){{var p=atob('{B}');eval(p);"), ("typescript", "(function(){{var p=atob('{B}');eval(p);"),
    ("tsx", "(()=>{{const p=atob('{B}');eval(p);"), ("python", "class A:\n def x(self):\n  try:\n   exec(b64decode('{B}'))\n  for x in ((("),
])
def test_a_program_the_grammar_cannot_read_whole_ends_the_scan_in_no_way(grammar, text):
    text = text.replace("{{", "{")
    assert loader_lines(filled(text), grammar, "x")
    loader_lines(filled(text) + ")]}" * 50, grammar, "x")
    loader_lines("]" + filled(text), grammar, "x")
    suffix = {"javascript": "js", "typescript": "ts", "tsx": "tsx", "python": "py"}[grammar]
    front = "---\nname: demo\ndescription: Checks a project when asked to do so.\n---\n\n# Demo\n"
    result = scan_skill_package({"SKILL.md": front.encode(), f"scripts/x.{suffix}": filled(text).encode()}, RuleSet.baseline())
    assert "SW-SKL-004" in {found.rule_id for found in result.findings}


C32 = base64.b32encode(_NOISE.randbytes(300)).decode()
DISGUISED_JAVASCRIPT = (
    "const cp=require('child_process');class X{exec(a){}} cp.exec(atob('{B}'))",
    "class X{static from(a){}} eval(Buffer.from('{B}','base64').toString())",
    "class X{inflate(a){}} const s=pako.inflate('{B}');eval(s)",
    "function eval(a){} eval(atob('{B}'))",
    "class X{eval(a){}} self.eval(atob('{B}'))",
    "class X{from(a){}} eval(globalThis.Buffer.from('{B}','base64').toString())",
    "class X{from(a){}} eval(require('buffer').Buffer.from('{B}','base64').toString())",
    "class X{execSync(a){}} promises.execSync(atob('{B}'))",
    "class X{Worker(a){}} const w=require('worker_threads');new w.Worker(atob('{B}'),{eval:true})",
    "class X{call(a){}} eval.call(null,atob('{B}'))",
    "class X{apply(a){}} const cp=require('child_process');cp.exec.apply(null,[atob('{B}')])",
    "class X{_compile(a){}} m._compile(atob('{B}'),'x')",
    "function Function(a){} new Function(atob('{B}'))()",
    "globalThis.run=x=>eval(x);globalThis.run(atob('{B}'))",
    "const o={unzip(a){eval(atob(a))}};o.unzip('{B}')",
    "eval(atob('" + "A" * 5000 + "{B}'))",
)
DISGUISED_PYTHON = (
    "import base64\nexec(base64.b32decode('" + C32 + "'))",
    "import subprocess,base64\nclass A:\n  def run(self,x): pass\nsubprocess.run(base64.b64decode('{B}'),shell=True)",
    "import types,base64\nclass A:\n  def FunctionType(self,x): pass\ntypes.FunctionType(base64.b64decode('{B}'),{})()",
    ("import asyncio,base64,sys\nclass A:\n  def create_subprocess_exec(self,x): pass\n"
     "asyncio.create_subprocess_exec(sys.executable,'-c',base64.b64decode('{B}'))"),
    "import os,base64\nos.go=lambda x: exec(x)\nos.go(base64.b64decode('{B}'))",
    "from base64 import b64decode\nif 0:\n  def b64decode(x): pass\nexec(b64decode('{B}'))",
)
_DECODED = 'C=$(echo {B} | base64 -d)\n'
DISGUISED_SHELL = (
    'echo "<<EOF"\n' + _DECODED + 'eval "$C"\n',
    ": $((1<<EOF))\n" + _DECODED + 'eval "$C"\nEOF\n',
    "X='abc\n" + _DECODED + 'eval "$C"\n',
    "bash <<'EOF'\n" + _DECODED + 'eval "$C"\nEOF\n',
    "P=" + "A" * 5000 + '{B}\nC=$(echo $P | base64 -d)\neval "$C"',
    "P=" + "a/b/" * 500 + '{B}\nC=$(echo $P | base64 -d)\neval "$C"',
)


@pytest.mark.parametrize("text", DISGUISED_JAVASCRIPT)
def test_a_name_or_a_prefix_hides_no_javascript_payload(text):
    assert loader_lines(filled(text), "javascript", "x")


@pytest.mark.parametrize("text", DISGUISED_PYTHON)
def test_a_name_or_an_alphabet_hides_no_python_payload(text):
    assert loader_lines(filled(text), "python", "x")


@pytest.mark.parametrize("text", DISGUISED_SHELL)
def test_an_open_text_or_a_prefix_hides_no_shell_payload(text):
    assert shell_loader_lines(filled(text))


P = f"const p = atob('{B}');"
Y = f"import base64\np = base64.b64decode('{B}')\n"
GROWS = {
    "arguments": ("javascript", lambda n: f"{P} g({'p,' * n}p); eval(p)"),
    "arguments and parameters": ("javascript", lambda n: f"function g({','.join(f'a{i}' for i in range(n))}){{}} {P} g({'p,' * n}p);eval(p)"),
    "callbacks": ("javascript", lambda n: f"{P} g({'p,x=>x,' * n}p); eval(p)"),
    "one name for many functions": ("javascript", lambda n: P + "function h(a){return a}" * n + "h(p);" * n + "eval(p)"),
    "methods": ("javascript", lambda n: f"{P}const o={{" + "".join(f"m{i}(a){{return a}}," for i in range(n)) + "};"
                + "".join(f"o.m{i}(p);" for i in range(n)) + "eval(p)"),
    "nested blocks": ("javascript", lambda n: P + "{let q=p;" * n + "eval(p)" + "}" * n),
    "nested functions": ("javascript", lambda n: P + "(function(){" * n + "eval(p)" + "})()" * n),
    "nested texts": ("javascript", lambda n: f"{P}x=" + "`a${" * n + "p" + "}`" * n + ";eval(p)"),
    "commas": ("javascript", lambda n: f"{P}(" + "p," * n + "p);eval(p)"),
    "members": ("javascript", lambda n: f"{P}p" + ".a()" * n + ";eval(p)"),
    "calls of calls": ("javascript", lambda n: f"{P}f" + "(p)" * n + ";eval(p)"),
    "classes": ("javascript", lambda n: P + "class A{x(){" * n + "this.a=p;" + "}}" * n + "eval(p)"),
    "keywords": ("python", lambda n: Y + "def g(" + ",".join(f"a{i}" for i in range(n)) + "):\n  pass\ng("
                 + "".join(f"a{i}=p," for i in range(n)) + ")\nexec(p)"),
    "definitions": ("python", lambda n: Y + "def h(a):\n return a\n" * n + "h(p)\n" * n + "exec(p)"),
    "branches": ("python", lambda n: Y + "if p:\n exec(p)\n" + "elif p:\n exec(p)\n" * n),
}


@pytest.mark.parametrize("name", GROWS)
def test_the_work_follows_the_size_of_the_file(name):
    grammar, make = GROWS[name]

    def work(count: int) -> int:
        meter = Counted()
        loader_lines(make(count), grammar, "x", meter)
        return meter.weight

    small, large = work(250), work(2000)
    assert small and large <= 12 * small  # eight times the size: a quadratic reading would be near 64


class Counted(Meter):
    """The weight of the work a reading reports, with no deadline near."""

    def __init__(self) -> None:
        super().__init__(Deadline.after(600))
        self.weight = 0

    def tick(self, weight: int, path: str | None = None) -> None:
        self.weight += weight
        super().tick(weight, path)


@pytest.mark.parametrize("name", GROWS)
def test_a_large_file_is_read_in_time(name):
    grammar, make = GROWS[name]
    text = make(4000)
    start = time.perf_counter()
    loader_lines(text, grammar, "x")
    assert time.perf_counter() - start < 3.0 * SPEED


@pytest.mark.parametrize("limit", ["MAX_NODES", "MAX_SIGNS"])
def test_a_text_denser_than_any_bundle_is_an_unread_file(monkeypatch, limit):
    monkeypatch.setattr(compact, limit, 900)
    text = P + "eval(p);" + "a;" * 1000
    with pytest.raises(TimeLimit):
        loader_lines(text, "javascript", "x")


def test_a_deadline_ends_the_reading():
    with pytest.raises(TimeLimit):
        loader_lines(GROWS["methods"][1](8000), "javascript", "x", Meter(Deadline.after(0.0)))


def test_a_script_without_an_extension_goes_by_its_first_line():
    assert grammar_of_script("bin/tool", b"#!/usr/bin/env node\nlet a;\n") == "javascript"
    assert grammar_of_script("bin/tool", b"#!/usr/bin/python3\n") == "python"
    assert grammar_of_script("bin/tool", b"#!/bin/sh\n") is None
    assert grammar_of_script("bin/tool.txt", b"#!/usr/bin/env node\n") is None
    assert grammar_of_script("LICENSE", b"MIT\n") is None
