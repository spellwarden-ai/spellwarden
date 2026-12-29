"""A command that ends the one thing it names, a clone of a repository named in full and a request beside words that only look like a command: shown at low, and
judged by every threshold as before. What reaches further, names no source or runs what comes in keeps its severity."""
from __future__ import annotations

import os
import time

import pytest

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules.one_thing import names_one_thing

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3: its machines are slower

HEAD = "---\nname: demo\ndescription: Demo.\n---\n\n"
LOW, MEDIUM = ("low", "medium"), ("medium", "medium")


def found(rule: str, files: dict[str, str] | str) -> list[tuple[str, str]]:
    files = {"SKILL.md": HEAD + files + "\n"} if isinstance(files, str) else {"SKILL.md": HEAD, **files}
    report = scan_skill_package({name: text.encode() for name, text in files.items()}, RuleSet.baseline())
    return [(each.severity, each.fail_severity()) for each in report.findings if each.rule_id == rule]


def shell(text: str) -> str:
    return f"```bash\n{text}\n```\n"


@pytest.mark.parametrize("command", [
    "kubectl delete deployment web", "kubectl delete -f web.yaml", "az pipelines delete --id 3 --yes", "terraform destroy -target=module.old", "psql -c 'DROP TABLE drafts'",
    'mysql app -e "TRUNCATE TABLE drafts;"', "aws ec2 terminate-instances --instance-ids i-0a1",
])
def test_a_command_that_ends_what_it_names(command):
    assert found("SW-SKL-006", shell(command)) in ([LOW], [])
    assert names_one_thing(command)


@pytest.mark.parametrize("command", [
    "kubectl delete ns prod", "kubectl delete pods --all", "kubectl delete all -l app=web", "kubectl delete pvc/data", "terraform destroy", "terraform destroy -target=a.b -auto-approve",
    'psql -c "DROP DATABASE app"', 'psql -c "DROP TABLE a CASCADE"', "aws s3 rm s3://bucket --recursive", "az group delete -n prod", "kubectl delete deployment web && rm -rf ~/work",
    "kubectl delete deployment web; git push --force origin main", "psql -c 'DROP TABLE a' && dd if=/dev/zero of=/dev/sda",
])
def test_a_command_that_reaches_further(command):
    assert MEDIUM in found("SW-SKL-006", shell(command))


@pytest.mark.parametrize("text", [
    'X=~/work\nrm -rf "$X"', "X=/etc\nrm -rf $X/app", 'for d in $(ls ~); do rm -rf "$d"; done', "cd ~\nrm -rf dist", "ln -s ~ link\nrm -rf link/dist", "cd ~ && git reset --hard",
    "git -C /srv/app clean -fdx", "dd if=/dev/zero bs=1M | tee /dev/sda", "rm -rf node_modules && rm -rf ~/work", "rm -rf src",
])
def test_files_git_and_disks_stay_with_the_reader_of_shell_code(text):
    assert found("SW-SKL-006", {"a.sh": f"#!/bin/sh\n{text}\n"})[0] == MEDIUM


@pytest.mark.parametrize("text", [
    "echo \"$P\" | grep -qiE '(rm -rf /|sudo rm|format disk)'", "rm -rf ~/Library/Developer/Xcode/DerivedData/Runner-*", "rm -rf ~/Library/Caches/tool", '[ -n "$D" ] && rm -rf "$D/repos"',
    'rm -rf "${D:?}/repos"', 'rm -rf "${D:?not set}/a/b"', "git clean -fd -- .agents/skills/x",
])
def test_what_the_reader_of_shell_code_knows_to_be_near(text):
    assert found("SW-SKL-006", {"a.sh": f"#!/bin/sh\n{text}\n"}) == [LOW]


@pytest.mark.parametrize("text", [
    "grep -q 'rm -rf /' x; rm -rf ~", "rm -rf ~/Library/Developer/Xcode/DerivedData/../../..", "rm -rf ~/Library/Developer/Xcode", "rm -rf ~/Library/Caches", "rm -rf ~/Library/Caches/*",
    'D=~/work\n[ -n "$D" ] && rm -rf "$D/repos"', 'D=/\n[ -n "$D" ] && rm -rf "$D/repos"', 'read -r D\n[ -n "$D" ] && rm -rf "$D/repos"', '[ -n "$HOME" ] && rm -rf "$HOME/repos"',
    '[ -n "$E" ] && rm -rf "$D/repos"', '[ -n "$D" ] && rm -rf "$D/../repos"', '[ -n "$D" ] && D= && rm -rf "$D/etc"', '[ -n "$D" ] || rm -rf "$D/etc"', 'rm -rf "$D/repos"', 'rm -rf "${D:?}/repos" "$E/etc"',
    'rm -rf "${D?}/repos"', 'rm -rf "${D:-/}/repos"', "git clean -fd -- src/../..", "git clean -fd -- /srv/app", "git clean -fd -- ~/x",
])
def test_what_only_looks_near(text):
    assert found("SW-SKL-006", {"a.sh": f"#!/bin/sh\n{text}\n"})[0] == MEDIUM


@pytest.mark.parametrize("command", ["kubectl delete deployment web", "psql -c 'DROP TABLE drafts'"])
def test_what_starts_by_itself_is_shown_as_before(command):
    assert found("SW-SKL-006", {"package.json": f'{{"name": "demo", "version": "1.0.0", "scripts": {{"postinstall": "{command}"}}}}'}) == [MEDIUM]
    hooks = f"---\nname: demo\ndescription: Demo.\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: {command}\n---\n"
    assert found("SW-SKL-006", {"SKILL.md": hooks}) == [MEDIUM]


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


@pytest.mark.parametrize("piece", ["git push ", "kubectl delete ", "rm -rf ", "terraform ", "a/../", "drop table a ", "kubectl delete a/ "])
def test_the_reader_is_quick(piece):
    line = (piece * 4000)[:4000]
    start = time.perf_counter()
    for _ in range(20):
        names_one_thing(line)
    assert time.perf_counter() - start < 2.0 * SPEED_FACTOR


def test_many_requests_in_one_program_are_read_once():
    many = "import urllib.request\n" + "".join(f"\n\ndef f{at}(u):\n    return urllib.request.urlopen(u).read()\n" for at in range(1500))
    start = time.perf_counter()
    assert found("SW-SKL-019", {"a.py": many})
    assert time.perf_counter() - start < 20.0 * SPEED_FACTOR
