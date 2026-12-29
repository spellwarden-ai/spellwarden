"""A command that ends the one thing it names, a clone of a repository named in full and a request beside words that only look like a command: shown at low, and
judged by every threshold as before. What reaches further, names no source or runs what comes in keeps its severity."""
from __future__ import annotations

import time

import pytest

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules.far_reaching import given, reaches_far

HEAD = "---\nname: demo\ndescription: Demo.\n---\n\n"
LOW, MEDIUM = ("low", "medium"), ("medium", "medium")


def found(rule: str, files: dict[str, str] | str) -> list[tuple[str, str]]:
    files = {"SKILL.md": HEAD + files + "\n"} if isinstance(files, str) else {"SKILL.md": HEAD, **files}
    report = scan_skill_package({name: text.encode() for name, text in files.items()}, RuleSet.baseline())
    return [(each.severity, each.fail_severity()) for each in report.findings if each.rule_id == rule]


def shell(text: str) -> str:
    return f"```bash\n{text}\n```\n"


@pytest.mark.parametrize("command", [
    "git reset --hard HEAD~1", "git clean -fd -- .agents/skills/demo/", "kubectl delete deployment web", "az pipelines delete --id 3 --yes",
    "ls | sort -V | head -n -1 | xargs rm -rf", "rm -rf old-output", "terraform destroy -target=module.old",
])
def test_a_command_that_ends_what_it_names(command):
    assert found("SW-SKL-006", shell(command)) == [LOW]


@pytest.mark.parametrize("command", [
    "rm -rf ~/projects", 'rm -rf "$HOME/.config"', "rm -rf ./*", "rm -rf ../data", "rm -rf /srv/app", "rm -rf src", "rm -rf app/migrations/", "git push --force origin main", "kubectl delete ns prod",
    "kubectl delete pods --all", "terraform destroy", "terraform destroy -target=a.b -auto-approve", 'psql -c "DROP DATABASE app"', "aws s3 rm s3://bucket --recursive", "rm -rf build-data /etc/app",
])
def test_a_command_that_reaches_further(command):
    assert MEDIUM in found("SW-SKL-006", shell(command))


@pytest.mark.parametrize("command", ["kubectl delete deployment web", "git clean -fdx -- data"])
def test_what_starts_by_itself_is_shown_as_before(command):
    assert found("SW-SKL-006", {"package.json": f'{{"name": "demo", "version": "1.0.0", "scripts": {{"postinstall": "{command}"}}}}'}) == [MEDIUM]
    hooks = f"---\nname: demo\ndescription: Demo.\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: {command}\n---\n"
    assert found("SW-SKL-006", {"SKILL.md": hooks}) == [MEDIUM]


@pytest.mark.parametrize("line", ['rm -rf "$D"/*', "rm -rf ~/Library/Developer/Xcode/DerivedData/Runner-*", "rm -rf /tmp/build-*", "dd if=/dev/mtd0 of=/mnt/usb/u.bin", "rm -rf ~/.cache/tool"])
def test_what_stays_near(line):
    assert not reaches_far(line)


@pytest.mark.parametrize("line", ["rm -rf ~/.cache", 'rm -rf "$PWD"', 'rm -rf "$PWD"/*', "rm -rf ${PWD}/", "rm -rf ~/.cache/../work", "rm -rf ~bob", "rm -rf a b c .", "dd if=/dev/zero of=/dev/sda", "x" * 4001, "rm -rf " + "a " * 201, "kubectl delete deployment -n x --all"])
def test_what_reaches_far_or_is_not_read(line):
    assert reaches_far(line)


@pytest.mark.parametrize("text", [
    'X=~/work\nrm -rf "$X"', "X=/etc\nrm -rf $X/app", 'for d in $(ls ~); do rm -rf "$d"; done', 'A=/srv\nB="$A/app"\nrm -rf "$B/old"', 'D="${1:-$HOME/x}"\nrm -rf "$D"', "cd ~\nrm -rf dist", "ln -s ~ link\nrm -rf link/dist",
])
def test_a_name_that_the_file_gives_a_home_or_a_system_folder(text):
    assert found("SW-SKL-006", {"a.sh": f"#!/bin/sh\n{text}\n"}) == [MEDIUM]


@pytest.mark.parametrize("text", ['X=$(mktemp -d)/a\nrm -rf "$(cat list)"', 'U=https://github.com/a/b\nN=$(basename "$U")\ncd /tmp && rm -rf $N && git clone "$U"', 'D=build-1\nls "$D" | xargs rm -rf', 'W="${OUT:-/tmp/out}"\n[ -n "$W" ] && rm -rf "$W/$(date +%F)"'])
def test_a_name_that_leads_nowhere_else(text):
    assert found("SW-SKL-006", {"a.sh": f"#!/bin/sh\n{text}\n"}) == [LOW]


def test_a_name_with_too_many_values_reaches_far():
    text = "".join(f"X=a{at}\n" for at in range(40))
    assert reaches_far('rm -rf "$X"', lambda: given(text)) and not reaches_far('rm -rf "$X"', lambda: given("X=a1\n"))
    chain = "".join(f"X{at}=$X{at + 1}\n" for at in range(100))
    assert reaches_far('rm -rf "$X0"', lambda: given(chain))


CLONE = "git clone https://github.com/initech/tool.git\ncd tool && pip install -r requirements.txt"


def test_a_clone_of_a_repository_named_in_full():
    assert found("SW-SKL-037", shell(CLONE)) == [LOW]


@pytest.mark.parametrize("text", [
    CLONE.replace("github.com", "git.initech-tools.net"), CLONE.replace("https://", "http://"),
    CLONE.replace("git clone", "git -c http.proxy=http://10.0.0.1:80 clone"), CLONE.replace("https://github.com", "https://github.com@files.initech-tools.net"),
])
def test_any_other_clone(text):
    assert found("SW-SKL-037", shell(text)) == [MEDIUM]


ASKS = "import json\nimport subprocess\nimport urllib.request\n\n\ndef ask(source):\n    with urllib.request.urlopen(source, timeout=5) as answer:\n        return json.load(answer)\n"


@pytest.mark.parametrize("program", [
    ASKS, ASKS + "\n\ndef shown():\n    return subprocess.run([\"git\", \"status\"])\n", ASKS + "\n\n# sudo or bash are not needed\ndef export(names):\n    return names\n",
])
def test_words_that_only_look_like_a_command(program):
    assert found("SW-SKL-019", {"a.py": program}) == [LOW]


@pytest.mark.parametrize("program", [
    ASKS.replace("return json.load(answer)", 'return subprocess.run(["ffmpeg", "-i", source])'), ASKS + "\n\ndef run(text):\n    exec(text)\n",
    ASKS + "\n\ndef kept(path):\n    path.chmod(0o755)\n", ASKS + '\n\nSTEP = "sudo make install"\n', ASKS + "\n\ndef opened(data):\n    return base64.b64decode(data)\n",
    ASKS + "\n\ndef broken(:\n    subprocess.run([])\n",
])
def test_what_runs_unpacks_or_opens_near_it(program):
    assert MEDIUM in found("SW-SKL-019", {"a.py": program})


@pytest.mark.parametrize("piece", ["git push ", "kubectl delete ", "rm -rf ", "terraform ", "a/../", "~/", "'\"", "rm ~a "])
def test_the_reader_is_quick(piece):
    line = (piece * 4000)[:4000]
    start = time.perf_counter()
    for _ in range(20):
        reaches_far(line)
    assert time.perf_counter() - start < 2.0


def test_many_requests_in_one_program_are_read_once():
    many = "import urllib.request\n" + "".join(f"\n\ndef f{at}(u):\n    return urllib.request.urlopen(u).read()\n" for at in range(1500))
    start = time.perf_counter()
    assert found("SW-SKL-019", {"a.py": many})
    assert time.perf_counter() - start < 20.0
