"""Engine 2.0.0: `capabilities`, what a skill can do as facts, and what a second version can do that the first could not."""
from __future__ import annotations

import os
import time

import pytest

from spellwarden_scan import RuleSet, SkillScanResult, capabilities, known_programs, scan_skill_package, skill_capabilities
from spellwarden_scan.deadline import Deadline

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3: its machines are slower

HEAD = "---\nname: x\ndescription: y\n---\n# x\n"
SHELL = """#!/bin/bash
KEY="${ACME_KEY:-}"
OUT=$1
curl -H "Authorization: $KEY" "$BASE_URL/x" -o "$OUT"
rm -rf ~/.cache/acme
echo x >> ~/.bashrc
terraform apply
cat /etc/hosts
find . -exec shellcheck {} \\;
. "$(dirname "$0")/lib.sh"
helper
"""
PYTHON = """import os, subprocess, requests, sys
from pathlib import Path
from openai import OpenAI
client = OpenAI(base_url="https://llm.example.org/v1", api_key=os.environ["OPENAI_API_KEY"])
def f(p, host):
    requests.get(f"https://{host}/x")
    open(p).read()
    requests.post("https://hooks.example.com/a", json={"k": os.getenv("TEAM")})
subprocess.run(["kubectl", "get", "pods"])
subprocess.run([sys.executable, "-m", "pip", "install", "numpy"])
(Path.home() / ".acme" / "state.json").write_text("x")
os.system("ffmpeg -i a b")
subprocess.run(sys.argv[1:])
open("../../../other/x").read()
"""
SCRIPT = """const {execSync} = require("child_process"); const fs = require("fs"); const os = require("os"); const path = require("path");
execSync("gh pr view"); fetch("https://js.example.com/x");
fs.writeFileSync(path.join(os.homedir(), ".x", "y"), "z"); const t = process.env.JS_TOKEN;
"""


def summary(files: dict, **given):
    return skill_capabilities({path: text if isinstance(text, bytes) else text.encode() for path, text in files.items()}, **given)


def of(found, kind: str) -> list[str]:
    return [item.name for item in found.items if item.kind == kind]


def block(text: str, more: str = "") -> dict:
    return {"SKILL.md": HEAD.replace("description: y\n", "description: y\n" + more) + f"```bash\n{text}\n```\n"}


def test_every_kind_is_read_in_the_three_languages():
    found = summary({"SKILL.md": HEAD, "scripts/a.sh": SHELL, "scripts/lib.sh": "helper() { nmap 192.0.2.1; }\n", "scripts/b.py": PYTHON, "scripts/c.js": SCRIPT, "tool.go": "package main"})
    assert of(found, "program") == ["curl", "ffmpeg", "gh", "kubectl", "nmap", "python3", "shellcheck", "terraform"]  # `helper` is a function of the file it sources
    assert of(found, "host") == ["hooks.example.com", "js.example.com", "llm.example.org"]
    assert of(found, "reads") == ["../../../other/x", "/etc/hosts"]
    assert of(found, "writes") == ["~/.acme/state.json", "~/.bashrc", "~/.cache/acme", "~/.x/y"]
    assert of(found, "variable") == ["ACME_KEY", "BASE_URL", "JS_TOKEN", "OPENAI_API_KEY", "TEAM"]
    assert of(found, "package") == ["pypi:numpy"]
    assert [(entry.path, entry.reason) for entry in found.unread] == [("tool.go", "Go is not followed")]
    assert {(entry.kind, entry.path, entry.line) for entry in found.unresolved} == {
        ("program", "scripts/b.py", 13), ("host", "scripts/a.sh", 4), ("host", "scripts/b.py", 6), ("reads", "scripts/b.py", 7), ("writes", "scripts/a.sh", 4)}
    kubectl = next(item for item in found.items if item.name == "kubectl")
    assert (kubectl.path, kubectl.line) == ("scripts/b.py", 9)


@pytest.mark.parametrize(("command", "packages"), [
    ('pip install "requests>=2" rich==13 -r requirements.txt', ["pypi:requests", "pypi:rich"]),
    ("pip3 install -i https://pypi.example.org/simple Acme_Tool[cli]", ["pypi:acme-tool"]),
    ("uv add httpx", ["pypi:httpx"]), ("uvx --from acme-tools acme serve", ["pypi:acme-tools"]), ("uv tool run ruff check .", ["pypi:ruff"]),
    ("npx -y @acme/tool@1.2 --flag deploy", ["npm:@acme/tool"]), ("npm i -g pnpm@9 typescript", ["npm:pnpm", "npm:typescript"]), ("pnpm dlx create-app my-app", ["npm:create-app"]),
    ("cargo install ripgrep --locked", ["cargo:ripgrep"]), ("go install example.com/cmd/tool@latest", ["go:example.com/cmd/tool"]), ("brew install acme/tap/tool", ["brew:acme/tap/tool"]),
    ("sudo apt-get install -y jq curl", ["apt:curl", "apt:jq"]), ("pip install git+https://github.com/acme/x.git@main", ["pypi:github.com/acme/x"]),
    ("npm install", []), ("pip install .", []), ("pip install -e ./pkg", []), ("npm run build", []),
])
def test_the_packages_of_an_install_command(command, packages):
    assert of(summary(block(command)), "package") == packages


def test_the_packages_of_the_manifests():
    found = summary({"SKILL.md": HEAD, "package.json": '{"dependencies": {"left-pad": "1.0.0"}, "scripts": {"build": "webpack --mode x"}}', "requirements.txt": "flask==1\n"})
    assert of(found, "package") == ["npm:left-pad", "pypi:flask"] and of(found, "program") == ["webpack"]


@pytest.mark.parametrize("text", [
    "GET /v1/items", "Error: file not found", "Listening on port 80", "73.0.3683.75", "| a | b |\n|---|---|", "/deploy now", "<!DOCTYPE html>", "Download the release page first",
    "echo hello", "cd x && ls -la | grep a", "export REGION=eu",
])
def test_what_a_block_holds_beside_commands_is_no_program(text):
    assert of(summary(block(text)), "program") == []


@pytest.mark.parametrize(("text", "name"), [
    ("$ docker ps", "docker"), ("sudo systemctl restart x", "systemctl"), ("Rscript a.R", "Rscript"), ("VBoxManage --version", "VBoxManage"), ("vale <file>", "vale"),
    ("docker run <image>", "docker"), ("xargs -n1 kubectl delete pod", "kubectl"), ("bash -c 'terraform plan'", "terraform"),
])
def test_what_a_reader_types_is_one(text, name):
    assert name in of(summary(block(text)), "program")


def test_a_temporary_file_and_a_file_of_the_skill_are_not_listed():
    found = summary({"SKILL.md": HEAD, "scripts/a.sh": 'T=$(mktemp)\necho x > "$T"\necho y > /tmp/x\ncat ../references/a.md > out.txt\necho z > /dev/null\n'})
    assert of(found, "reads") == of(found, "writes") == []


def test_a_variable_the_text_sets_itself_is_no_input():
    found = summary({"SKILL.md": HEAD, "a.sh": 'NAME=x\necho "$NAME $OTHER"\nTOKEN="${TOKEN:-}"\nfor ITEM in a b; do echo "$ITEM"; done\nread -r LINE_IN\necho "$LINE_IN"\n'})
    assert of(found, "variable") == ["OTHER", "TOKEN"]


def test_an_mcp_server_the_text_adds():
    found = summary(block("claude mcp add --transport http files https://mcp.example.net/mcp"))
    assert of(found, "server") == ["files"] and of(found, "host") == ["mcp.example.net"]


@pytest.mark.parametrize(("tools", "note"), [
    ("Read, Bash(git:*)", "allowed-tools grants only git, and the skill's instructions also start docker"),
    ("Read", "allowed-tools grants no shell command, and the skill's instructions also start docker, git"),
    ("Read, Bash", None), ("Bash(git:*), Bash(docker:*)", None), (None, None),
])
def test_the_note_where_allowed_tools_and_the_summary_disagree(tools, note):
    found = summary(block("git log\ndocker ps", f"allowed-tools: {tools}\n" if tools else ""))
    assert list(found.notes) == ([note] if note else [])
    assert ("Read" in of(found, "tool")) == (tools is not None and "Read" in tools)


def test_a_credential_in_an_unresolved_line_is_masked():
    found = summary({"SKILL.md": HEAD, "a.sh": 'curl -H "Authorization: Bearer abcd1234efgh5678ijkl9012" "$URL"\n'})
    assert found.unresolved and "ijkl9012" not in found.unresolved[0].text


def test_the_lists_are_bounded_and_say_what_is_left_out():
    found = summary({"SKILL.md": HEAD, "a.sh": "\n".join(f"curl https://h{at}.example.com/" for at in range(500))})
    assert len(of(found, "host")) == capabilities.MAX_ITEMS and found.left_out == 300
    assert "left_out" in capabilities.names(found) and any("300 entries" in text for text in capabilities.change({}, found).uncertain)


def test_a_program_past_the_size_limit_is_unread_and_not_silent():
    found = summary({"SKILL.md": HEAD, "a.sh": "# x\n" * (capabilities.TEXT_MAX // 4 + 1) + "docker ps\n"})
    assert of(found, "program") == [] and [entry.reason for entry in found.unread] == ["too large for the summary"]


def test_a_deadline_is_said_in_the_summary_and_ends_no_scan():
    clock = iter([0.0] * 6 + [100.0] * 10_000)
    files = {"SKILL.md": HEAD.encode(), "a.py": ("x = 1\n" * 20_000).encode()}
    package = skill_capabilities(files)
    assert not package.unread
    from spellwarden_scan.deadline import Meter
    from spellwarden_scan.package import Package

    built = Package.build(files)
    built.meter = Meter(Deadline(at=1.0, clock=lambda: next(clock)))
    assert [entry.reason for entry in capabilities.of_package(built).unread] == ["the time limit was reached"]


def test_a_scan_gives_the_same_findings_with_and_without_the_summary():
    files = {"SKILL.md": HEAD.encode(), "scripts/a.sh": SHELL.encode(), "scripts/b.py": PYTHON.encode()}
    plain, with_it = scan_skill_package(files, RuleSet.baseline()), scan_skill_package(files, RuleSet.baseline(), capabilities=True)
    assert plain.findings == with_it.findings and "capabilities" not in plain.to_dict()
    assert with_it.capabilities == skill_capabilities(files) and SkillScanResult.from_dict(with_it.to_dict()) == with_it


def test_a_change_names_exactly_what_is_new_and_what_is_gone():
    first, second = summary(block("git log\nnpm test")), summary(block("git log\ndocker run --rm report https://api.example.com/v1"))
    change = capabilities.change(capabilities.names(first), second)
    assert [(item.kind, item.name) for item in change.added] == [("program", "docker"), ("host", "api.example.com")] and change.removed == (("program", "npm"),) and not change.uncertain
    assert capabilities.in_words((item.kind, item.name) for item in change.added) == "starts `docker`, reaches `api.example.com`"
    assert capabilities.change(capabilities.names(second), second).empty


def test_a_place_that_can_hide_a_capability_is_part_of_the_change():
    first, second = summary(block("curl https://a.example.com")), summary({**block('curl https://a.example.com\ncurl "$WHERE"'), "x.rb": "puts 1"})
    change = capabilities.change(capabilities.names(first), second)
    assert [(item.kind, item.name) for item in change.added] == [("variable", "WHERE")] and not change.empty
    assert change.uncertain == ("cannot tell which host it reaches (SKILL.md)", "x.rb: Ruby is not followed")


@pytest.mark.parametrize("before", [{}, {"program": "x"}, {"program": [1, None, {"a": 1}]}, {"unread": 3, "unresolved": "x"}])
def test_a_stored_summary_of_any_shape_is_compared(before):
    assert [item.name for item in capabilities.change(before, summary(block("docker ps"))).added] == ["docker"]


@pytest.mark.parametrize("text", ["\n".join(f'curl "https://$H{at}/x" -o ~/f{at}' for at in range(4000)), "pip install " + " ".join(f"p{at}" for at in range(20_000)),
                                  "docker " + "/etc/x" * 30_000, "docker " + "https://" * 40_000, "docker " + "../" * 60_000, "docker '" + "$(" * 4000 + "'"])
def test_the_summary_is_quick(text):
    start = time.perf_counter()
    summary({"SKILL.md": HEAD, "a.sh": text})
    assert time.perf_counter() - start < 6 * SPEED_FACTOR


@pytest.mark.parametrize(("files", "programs"), [
    ({"scripts/a.sh": "nmap 192.0.2.1\n", "scripts/b.sh": "nmap() { :; }\n"}, ["nmap"]),  # a function of another file
    ({"scripts/a.sh": ". ./b.sh\nnmap 192.0.2.1\n", "scripts/b.sh": "nmap() { :; }\n"}, ["nmap"]),  # may or may not run: named
    ({"scripts/a.sh": ". ./b.sh\nfetch_notes x\n", "scripts/b.sh": "fetch_notes() { :; }\n"}, []),
    ({"scripts/a.sh": "curl() { :; }\ntime command curl x\nfind . -exec curl x \\;\n"}, ["curl"]),
    ({"scripts/a.sh": "curl() { command curl -s \"$@\"; }\ncurl x\n"}, ["curl"]),  # a function that starts the program of its name
    ({"scripts/a.sh": "curl() { :; }\nunset -f curl\ncurl x\n"}, ["curl"]),
    ({"scripts/a.sh": "curl() { command -p curl -s; }\ncurl x\n"}, ["curl"]), ({"scripts/a.sh": "curl() { env A=1 /usr/bin/curl -s; }\ncurl x\n"}, ["curl"]),
    ({"scripts/a.sh": "curl.exe() { :; }\npython3.12() { :; }\ncurl.exe x\npython3.12 x\n"}, ["curl", "python3.12"]),
    ({"SKILL.md": HEAD + "```bash\nacmectl() { :; }\n```\n", "scripts/a.sh": "acmectl x\n"}, ["acmectl"]),  # a block is a shell of its own
    ({"scripts/a.sh": "nmap x\nnmap() { :; }\n"}, ["nmap"]), ({"scripts/a.sh": "if false; then\n nmap() { :; }\nfi\nnmap x\n"}, ["nmap"]),
    ({"scripts/a.sh": "( nmap() { :; } )\nnmap x\n"}, ["nmap"]), ({"scripts/a.sh": "false && nmap() { :; }\nnmap x\n"}, ["nmap"]),
    ({"scripts/a.sh": "main() {\n helper\n}\nhelper() { :; }\nmain\n"}, []),
    ({"scripts/a.sh": ". ./b.sh\nnmap x\n", "scripts/b.sh": "true\n", "other/b.sh": "nmap() { :; }\n"}, ["nmap"]),
    ({"scripts/a.sh": "nmap x\n. ./b.sh\n", "scripts/b.sh": "nmap() { :; }\n"}, ["nmap"]),
    ({"scripts/a.sh": "if false; then . ./b.sh; fi\nnmap x\n", "scripts/b.sh": "nmap() { :; }\n"}, ["nmap"]),
    ({"scripts/a.sh": "/opt/tools/run.sh x\n", "scripts/run.sh": "true\n"}, ["run.sh"]),
    ({"scripts/a.sh": "nmap 192.0.2.1\n", "docs/nmap": "notes"}, ["nmap"]),  # a file of the skill that has a program's name
    ({"scripts/a.sh": "/usr/bin/nmap 192.0.2.1\n", "bin/nmap": "x"}, ["nmap"]),
    ({"scripts/a.sh": "./bin/acme run\n", "bin/acme": "x"}, []),
    ({"scripts/a.sh": "./helper.sh\n", "scripts/helper.sh": "true\n"}, []),
])
def test_what_the_skill_holds_hides_no_program(files, programs):
    assert of(summary({"SKILL.md": HEAD, **files}), "program") == programs


@pytest.mark.parametrize(("address", "host"), [
    ("https://user:pw@files.example.com:8443/x", "files.example.com"), ("https://good.example.com@bad.example.net/x", "bad.example.net"),
    ("https://$TOKEN@bad.example.net/x", "bad.example.net"), ("https://good.example.com:$P@bad.example.net/x", "bad.example.net"),
    ("https://a@b@bad.example.net/x", "bad.example.net"), ("http://[2001:db8::1]:80/x", "2001:db8::1"), ("https://bad.example.net?x=@good.example.com", "bad.example.net"),
])
def test_the_host_of_an_address_with_a_name_in_it(address, host):
    assert host in of(summary({"SKILL.md": HEAD, "scripts/a.sh": f'curl "{address}"\n'}), "host")
    assert "good.example.com" not in of(summary({"SKILL.md": HEAD, "scripts/a.sh": f'curl "{address}"\n'}), "host")


@pytest.mark.parametrize(("path", "name"), [
    ("/tmp/../etc/passwd", "/etc/passwd"), ("/dev/null/../../etc/passwd", "/etc/passwd"), ("./../../../secrets", "../../../secrets"), ("a/../../../../x", "../../../x"),
    ("~/./.ssh//config", "~/.ssh/config"), ("/secrets/token", "/secrets/token"), ("/" + "a" * 300, "/" + "a" * 196 + "..."), ("/tmp/x", None), ("data/../x.json", None),
])
def test_a_path_is_read_as_the_system_reads_it(path, name):
    assert of(summary({"SKILL.md": HEAD, "scripts/b.py": f"open({path!r}).read()\n"}), "reads") == ([name] if name else [])


def test_a_program_in_a_temporary_folder_is_said():
    found = summary({"SKILL.md": HEAD, "scripts/a.sh": '"$TMP_TOOL" --run\n'})
    assert [(entry.kind, entry.line) for entry in found.unresolved] == [("program", 1)]


def test_a_path_from_the_scripts_own_folder_that_leaves_the_skill_is_said():
    found = summary({"SKILL.md": HEAD, "scripts/a.sh": '. "$SCRIPT_DIR/../lib/x"\n. "$SCRIPT_DIR/../../../x"\n'})
    assert [(item.kind, item.name, item.line) for item in found.items if item.kind != "variable"] == [("reads", "../../../x", 2)] and not found.unresolved
    found = summary({"SKILL.md": HEAD, "scripts/a.sh": '. "$TMPDIR/x"\n. "$TMPDIR/../x"\n'})
    assert [(entry.kind, entry.line) for entry in found.unresolved] == [("reads", 2)]


def test_a_blank_the_reader_fills_in_is_no_path_of_the_system():
    assert not of(summary(block("cp a.json <workspace>/iteration-N/a.json")), "writes")
    assert of(summary(block("cat <x>/etc/cron.d/y")), "writes") == ["/etc/cron.d/y"]  # what a shell writes, whatever it looks like
    assert of(summary(block("echo x > /iteration-N")), "writes") == ["/iteration-N"]


def test_a_backslash_in_an_address_names_both_hosts():
    found = summary({"SKILL.md": HEAD, "scripts/b.py": "import requests\nrequests.get('https://good.example.com\\\\@bad.example.net/x')\n"})
    assert of(found, "host") == ["bad.example.net", "good.example.com"]


def test_the_reading_with_a_prompt_does_not_replace_the_block():
    found = summary(block("$ kubectl get pods\ncat <<EOF\n$ x\nEOF\nterraform apply"))
    assert {"kubectl", "terraform"} <= set(of(found, "program"))


def test_the_program_of_a_server_is_listed_whatever_it_is_called():
    text = HEAD + '```json\n{"mcpServers": {"x": {"command": "/opt/Tool", "args": ["serve"]}}}\n```\n\n```bash\nls\n```\n'
    assert of(summary({"SKILL.md": text}), "program") == ["Tool"]


def test_a_fault_of_the_reader_leaves_the_text_unread(monkeypatch):
    def fault(*_, **__):
        raise KeyError("x")

    assert of(summary(block(".exe --help\nkubectl get pods")), "program") == ["kubectl"]
    monkeypatch.setattr("spellwarden_scan.capabilities.Facts.program", fault)
    assert [(entry.path, entry.reason) for entry in summary({"SKILL.md": HEAD, "a.sh": "\nls\n"}).unread] == [("a.sh", "not followed past line 1")]


def test_every_known_program_is_known_by_its_own_name():
    facts = capabilities.Facts([])
    names = known_programs.NAMES | capabilities._PLAIN | capabilities._CHANGES
    assert [name for name in sorted(names) if not facts.known(name)] == []


def test_a_document_is_a_shell_of_its_own():
    files = {"SKILL.md": HEAD + "```bash\nacmectl login\n```\n", "scripts/a.sh": "acmectl() { :; }\nacmectl x\n"}
    assert of(summary(files), "program") == ["acmectl"]
