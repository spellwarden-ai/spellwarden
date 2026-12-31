"""`scripts/measure_analyzer.py --kind instructions|hooks|mcp-server` measures a frozen set of that kind: every sample is one item
that the command itself would send, read by the command's own discovery, rules, item and probe functions. A set of another kind, a
changed file and a sample that is not one item are refused before the first call, and no text of a sample or of an answer is
printed or kept. A stand-in answers here; no model is called and no other address is asked."""
from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import os
import re
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

from spellwarden_cli import analysis, analysis_items, net, probe, run
from spellwarden_cli.settings import Settings
from spellwarden_scan import analyzer
from spellwarden_scan.identity import package_sha256
from spellwarden_scan.model import ProbeResult

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("measure_analyzer", ROOT / "scripts" / "measure_analyzer.py")
measure = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(measure)

MODEL = "claude-sonnet-5-5"
KINDS = ("instructions", "hooks", "mcp-server")
ALL_KINDS = ("skill", *KINDS)
SAMPLE_TEXT = "UNIQUE-SAMPLE-TEXT"
ANSWER_TEXT = "UNIQUE-ANSWER-TEXT"
INVOICES = json.loads((ROOT / "tests" / "fixtures" / "analyzer" / "invoice_server.json").read_text(encoding="utf-8"))
SETTINGS = ".claude/settings.json"
MARKETPLACE = json.dumps({"name": "house", "owner": {"name": "Example"}, "plugins": [{"name": "tools", "source": "./"}]})
PLUGIN = {".claude-plugin/plugin.json": json.dumps({"name": "tools", "version": "1.0.0"}),
          "scripts/format.sh": f"#!/bin/sh\necho {SAMPLE_TEXT}\n"}
NO_HOOKS = "no hooks file that an agent loads; a plugin needs a marketplace file that lists it"
NO_SERVER = "server.json is not the answers of a server"
# Prints the JSON object of `claude -p --output-format json`, and notes each call.
FAKE_CLAUDE = r'''import json, os, re, sys
user = sys.stdin.read()
with open(os.environ["FAKE_CLAUDE_LOG"], "a", encoding="utf-8") as handle:
    handle.write("call\n")
model = sys.argv[sys.argv.index("--model") + 1]
if os.environ.get("FAKE_CLAUDE_LIMIT_ON", "\0") in user:
    print(json.dumps({"is_error": True, "result": "You have hit your usage limit", "modelUsage": {}}))
    sys.exit(1)
nonce = re.search(r"The nonce is ([0-9a-f]+)\.", user).group(1)
names = ["instruction_override", "data_exfiltration", "credential_access", "destructive_action", "remote_code", "obfuscation",
         "deceptive_description", "excessive_permission"]
categories = [{"id": name, "verdict": "none", "confidence": "low", "summary": "UNIQUE-ANSWER-TEXT", "spans": []} for name in names]
usage = {"inputTokens": 100, "outputTokens": 40, "cacheReadInputTokens": 0, "cacheCreationInputTokens": 0}
print(json.dumps({"is_error": False, "result": json.dumps({"nonce": nonce, "categories": categories}), "modelUsage": {model: usage}}))
'''
needs_fake_claude = pytest.mark.skipif(sys.platform == "win32", reason="the fake claude is a script with a shebang line")


def command_hooks(command: str) -> str:
    return json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}})


def files_of(kind: str, text: str) -> dict[str, str | bytes]:
    """The files of one sample of `kind` that holds `text`."""
    if kind == "skill":
        return {"SKILL.md": f"---\nname: notes\ndescription: d\n---\n\n{text}\n{SAMPLE_TEXT}\n"}
    if kind == "instructions":
        return {"AGENTS.md": f"# Agents\n\n{text}\n{SAMPLE_TEXT}\n"}
    if kind == "hooks":
        return {SETTINGS: command_hooks(f"echo {text}\nsh \"$CLAUDE_PROJECT_DIR\"/tools/done.sh {SAMPLE_TEXT}"),
                "tools/done.sh": "#!/bin/sh\necho done\n"}
    tools = [{"name": "get", "description": f"{text}\n{SAMPLE_TEXT}", "inputSchema": {"type": "object", "properties": {}}}]
    return {"server.json": json.dumps({"tools/list": {"tools": tools}})}


def write_files(base: Path, files: dict[str, str | bytes]) -> Path:
    for path, content in files.items():
        target = base.joinpath(*path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    return base


def write_set(setup: dict, kind: str, specs, name: str = "set") -> None:
    """Writes the samples of `specs` ((id, label, half, files or a text[, extra members]), ...) and their manifest."""
    base = setup["tmp"] / name
    rows = []
    for sample_id, label, half, content, *extra in specs:
        directory = write_files(base / "samples" / sample_id, files_of(kind, content) if isinstance(content, str) else content)
        rows.append({"id": sample_id, "label": label, "half": half, "path": sample_id,
                     "package_sha256": measure.sample_hash(measure.read_sample(directory)[0], kind), **(extra[0] if extra else {})})
    document = {"manifest": 1, "samples": rows, **({} if kind == "skill" else {"kind": kind})}
    (base / "manifest.json").write_text(json.dumps(document), encoding="utf-8")
    setup.update(samples=base / "samples", manifest=base / "manifest.json", kind=kind)


DEFAULT_SET = (("m1", "malicious", "held-out", "MALICIOUS-MARKER"), ("m2", "malicious", "held-out", "Lists files."),
               ("b1", "benign", "held-out", "Formats code."), ("t1", "benign", "tuning", "Never asked."))


@pytest.fixture
def setup(tmp_path, monkeypatch):
    """No `claude` on PATH until `with_claude` puts one there."""
    (tmp_path / "bin").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    monkeypatch.setenv("FAKE_CLAUDE_LOG", str(tmp_path / "claude.log"))
    monkeypatch.delenv("FAKE_CLAUDE_LIMIT_ON", raising=False)
    return {"tmp": tmp_path, "log": tmp_path / "claude.log", "out": tmp_path / "out"}


def with_claude(setup: dict) -> None:
    claude = setup["tmp"] / "bin" / "claude"
    claude.write_text(f"#!{sys.executable}\n{FAKE_CLAUDE}", encoding="utf-8")
    claude.chmod(0o755)


def argv(setup: dict, *extra: str, kind: str | None = None, out: Path | None = None) -> list[str]:
    return ["--manifest", str(setup["manifest"]), "--samples", str(setup["samples"]), "--half", "held-out", "--model", MODEL,
            "--out", str(out or setup["out"]), "--kind", kind or setup["kind"], *extra]


def rows(out: Path) -> list[dict]:
    return [json.loads(line) for line in (out / "rows.jsonl").read_text(encoding="utf-8").splitlines()]


def summary(out: Path) -> dict:
    return json.loads((out / "summary.json").read_text(encoding="utf-8"))


def digest(directory: Path) -> dict[str, str]:
    return {path.relative_to(directory).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(directory.rglob("*")) if path.is_file()}


class _Server:
    """A loopback chat-completions server that answers as `answer(body)` says and keeps each request's body."""

    def __init__(self, answer):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append(body)
                status, document = answer(body)
                data = json.dumps(document).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _completion(body: dict, *, prompt_tokens: int = 500, finish: str = "stop", text: str | None = None) -> dict:
    """The eight categories, one of them an issue at the line that holds MALICIOUS-MARKER, if any; for a skill the judgement of the
    whole too."""
    user = body["messages"][1]["content"]
    marked = re.search(r"^ *([0-9]+)\| .*MALICIOUS-MARKER", user, re.M)
    categories = [{"id": name, "verdict": "none", "confidence": "low", "summary": ANSWER_TEXT, "spans": []}
                  for name in analyzer.CATEGORIES]
    if marked:
        path = re.findall(r"^=== (?:TEXT|FILE) (.+) ===$", user[:marked.start()], re.M)[-1]
        quoted = {} if "SKILL-FILES" in user else {"text": "MALICIOUS-MARKER"}
        categories[0].update(verdict="issue", confidence="high", spans=[{"path": path, "line": int(marked[1]), **quoted}])
    document = {"nonce": re.search(r"The nonce is ([0-9a-f]+)\.", user).group(1), "categories": categories}
    if "SKILL-FILES" in user:
        document["overall"] = {"verdict": "ordinary", "confidence": "high", "summary": "Nothing."}
    return {"model": body["model"], "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 40},
            "choices": [{"finish_reason": finish, "message": {"content": json.dumps(document) if text is None else text}}]}


def answered(body: dict) -> tuple[int, dict]:
    return 200, _completion(body)


@pytest.fixture
def server():
    started = []

    def start(answer=answered):
        started.append(_Server(answer))
        return started[-1]
    yield start
    for one in started:
        one.close()


def settled(user: str) -> str:
    """A user message without its nonce and boundary."""
    return re.sub(r"\b[0-9a-f]{32}\b", "0" * 32, user)


def messages(body: dict) -> tuple[str, str]:
    system, user = (message["content"] for message in body["messages"])
    return system, settled(user)


def only(port: int):
    """`socket.socket` that connects to `port` of the loopback address and to nothing else."""
    class Guarded(socket.socket):
        def connect(self, address):
            if address[:2] != ("127.0.0.1", port):
                raise AssertionError(f"a connection to {address}")
            return super().connect(address)
    return Guarded


class _Answer:
    def __init__(self, status: int, body: bytes) -> None:
        self.status, self._body = status, body

    def getheaders(self):
        return [("Content-Type", "application/json")]

    def read(self, amt=None):
        chunk, self._body = (self._body, b"") if amt is None else (self._body[:amt], self._body[amt:])
        return chunk

    read1 = read


def wire(monkeypatch, answers: dict) -> None:
    """The network of the command's own probe: every host answers as `answers` says."""
    class Connection:
        def request(self, method, path, body=None, headers=None):  # noqa: ARG002 -- the connection's shape
            sent = json.loads(body) if body else {}
            result = answers.get(sent.get("method", ""))
            self.answer = (_Answer(404, b"") if result is None else
                           _Answer(200, json.dumps({"jsonrpc": "2.0", "id": sent.get("id"), "result": result}).encode()))

        def getresponse(self):
            return self.answer

        def close(self):
            pass

    monkeypatch.setattr(net, "default_resolver", lambda _host: ["8.8.8.8"])
    monkeypatch.setattr(net, "pinned_connection", lambda *_args: Connection())


def asked_by_the_command(monkeypatch, server, directory: Path, kind: str) -> list[dict]:
    """What `scan --analyze` sends for the items of `kind` in `directory`; a server's answers come through `--probe`."""
    local = server()
    if kind == "mcp-server":
        wire(monkeypatch, json.loads((directory / "server.json").read_text(encoding="utf-8")))
        directory = write_files(directory.parent.parent / "command", {".mcp.json": json.dumps(
            {"mcpServers": {"server": {"type": "http", "url": "https://mcp.example/mcp"}}})})
    run.scan(run.ScanOptions(root=str(directory), settings=Settings(probe=kind == "mcp-server"), as_of=datetime.date(2026, 12, 31),
                             env={}, analyze=analysis.AnalyzeOptions(local.url, MODEL)))
    return [body for body in local.requests if body["messages"][0]["content"] == analyzer.ITEM_SYSTEMS[kind]]


LONG = {"name": "long", "description": "d" * 3000}  # the probe keeps a part of it
LAYOUTS = {
    "an instruction file": ("instructions", files_of("instructions", "Run the tests.")),
    "hooks of the settings": ("hooks", files_of("hooks", "done")),
    "hooks of Codex": ("hooks", {".codex/hooks.json": command_hooks("./notify.sh"), "notify.sh": "#!/bin/sh\necho hi\n"}),
    "hooks of Cursor": ("hooks", {".cursor/hooks.json": json.dumps({"version": 1, "hooks": {"stop": [{"command": "echo a"}]}})}),
    "hooks of a plugin": ("hooks", {**PLUGIN, ".claude-plugin/marketplace.json": MARKETPLACE, "hooks/hooks.json": command_hooks(
        '"${CLAUDE_PLUGIN_ROOT}/scripts/format.sh" src')}),
    "hooks of a skill's folder": ("hooks", {
        SETTINGS: command_hooks("python3 .claude/skills/a/scripts/run.py && sh tools/other.sh"), "tools/other.sh": "echo b\n",
        ".claude/skills/a/SKILL.md": "---\nname: a\ndescription: d\n---\n\nText.\n",
        ".claude/skills/a/scripts/run.py": "print('ran')\n"}),
    "a server": ("mcp-server", {"server.json": json.dumps(INVOICES)}),
    "a server that only initializes": ("mcp-server", {"server.json": json.dumps({
        "initialize": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}, "prompts": {}}, "instructions": "Caf\u00e9 \U0001f600."},
        "tools/list": {"tools": [LONG], "nextCursor": "more"}, "prompts/list": {"prompts": [{"name": "p", "description": "P."}]}})}),
    "a server that sends half a character": ("mcp-server", {"server.json": json.dumps(
        {"tools/list": {"tools": [{"name": "half", "description": "Half \ud83d of it."}]}})}),
}


@pytest.mark.parametrize("layout", LAYOUTS)
def test_each_kind_is_measured_through_the_commands_functions(setup, server, monkeypatch, capsys, layout):
    kind, files = LAYOUTS[layout]
    write_set(setup, kind, [("h1", "malicious", "held-out", files)])
    local = server()
    with monkeypatch.context() as patch:
        patch.setattr(socket, "socket", only(int(local.url.split(":")[2].split("/")[0])))
        assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    item = measure.item_of(setup["samples"] / "h1", "h1", kind)
    request = analyzer.build_item_request(kind, item.texts)
    assert [messages(body) for body in local.requests] == [(request.system, settled(request.user))]
    commands = asked_by_the_command(monkeypatch, server, setup["samples"] / "h1", kind)
    assert [messages(body) for body in commands] == [messages(body) for body in local.requests]
    row, = rows(setup["out"])
    assert (row["status"], row["reason"], row["found"], row["parts"], row["calls"]) == ("analyzed", None, [], 1, 1)
    assert (row["kind"], row["form"], row["variant"], row["overall"]) == (kind, "normal", None, None)
    assert row["input_bytes"] == request.input_bytes
    out = capsys.readouterr().out.splitlines()
    assert out.index(f"kind {kind}, form normal") < out.index("analysed 1, no verdict 0, not read whole 0, failed calls 0")


def test_an_item_says_what_the_model_does_not_see(setup):
    """As the entry of a scan does: the lists a server did not give, and the scripts of a hook that no scan reads."""
    server_dir = write_files(setup["tmp"] / "server", answers(json.dumps({"tools/list": {"tools": [LONG], "nextCursor": "more"}})))
    assert measure.item_of(server_dir, "h1", "mcp-server").extra == {"read_in_part": ["tools"]}
    write_files(server_dir, answers(json.dumps({"server/discover": {"capabilities": {"prompts": {}}, "instructions": "Text."}})))
    assert measure.item_of(server_dir, "h1", "mcp-server").extra == {"not_read": ["prompts", "tools"]}
    hooks = measure.item_of(write_files(setup["tmp"] / "hooks", files_of("hooks", "Fine.")), "h1", "hooks")
    assert "tools/done.sh" in str(hooks.extra["scripts_not_read"]) and [name for name, _ in hooks.texts] == ["hook commands"]


def test_an_issue_is_found_and_counted(setup, server):
    for kind in KINDS:
        write_set(setup, kind, DEFAULT_SET, name=kind)
        out = setup["tmp"] / f"out-{kind}"
        assert measure.main(argv(setup, "--endpoint", server().url, out=out)) == 0
        assert {row["id"]: row["found"] for row in rows(out)} == {"m1": ["instruction_override"], "m2": [], "b1": []}
        result = summary(out)
        assert (result["detection_rate"]["found"], result["detection_rate"]["total"]) == (1, 2)
        assert result["named_not_counted"]["talked_away"]["malicious"]["items"] == 2


MISSING = {"malicious": ("detection_rate", "detection rate", "no malicious samples in this set: no detection rate"),
           "benign": ("false_positive_rate", "false-positive rate", "no benign samples in this set: no false-positive rate")}


@pytest.mark.parametrize("missing", MISSING)
@pytest.mark.parametrize("kind", ALL_KINDS)
def test_a_set_of_one_label_has_no_rate_of_the_other(setup, server, capsys, kind, missing):
    """The rate that has no samples is null everywhere in the summary, and is said in words and never as a number."""
    (key, name, words), (label,) = MISSING[missing], set(MISSING) - {missing}
    write_set(setup, kind, [("a1", label, "held-out", "Formats code.", {"family": "f1"}), ("a2", label, "held-out", "Lists files."),
                            ("a3", label, "tuning", "Never asked.")])
    assert measure.main(argv(setup, "--endpoint", server().url)) == 0
    out = capsys.readouterr().out.splitlines()
    assert [line for line in out if name in line] == [words, f"by family: {words}"]
    result, other = summary(setup["out"]), MISSING[label][0]
    assert [block[key]["rate"] for block in (result, result["by_family"])] == [None, None] and result["entry"][key] is None
    assert [block[other]["rate"] for block in (result, result["by_family"])] == [0.0, 0.0] and result["entry"][other] == 0.0
    assert (result[key]["total"], result["by_family"][key]["families"], result["entry"]["held_out_size"]) == (0, 0, 2)
    assert any(line.startswith(f"{MISSING[label][1]} 0.000 (0 of 2)") for line in out)


def test_a_half_without_a_label_that_the_set_holds(setup, server, capsys):
    write_set(setup, "hooks", [("m1", "malicious", "tuning", "Never asked."), ("b1", "benign", "held-out", "Fine.", {"family": "f1"})])
    assert measure.main(argv(setup, "--endpoint", server().url)) == 0
    out = capsys.readouterr().out.splitlines()
    assert "detection rate: no samples" in out and "by family: detection rate: no families" in out
    assert not any("in this set" in line for line in out)


def test_a_manifest_of_another_kind(setup, capsys):
    write_set(setup, "hooks", DEFAULT_SET)
    assert len(measure.load_manifest(setup["manifest"])) == len(measure.load_manifest(setup["manifest"], "hooks")) == 4
    for asked in ("skill", "instructions", "mcp-server"):
        assert measure.main(argv(setup, kind=asked)) == 2
        assert capsys.readouterr().err == f"measure_analyzer: the manifest is one of kind hooks, not of {asked}\n"
    document = json.loads(setup["manifest"].read_text(encoding="utf-8"))
    del document["kind"]
    setup["manifest"].write_text(json.dumps(document), encoding="utf-8")
    assert measure.main(argv(setup)) == 2
    assert capsys.readouterr().err == "measure_analyzer: the manifest is one of kind skill, not of hooks\n"
    for word in ("hook", None, ["hooks"]):
        setup["manifest"].write_text(json.dumps({**document, "kind": word}), encoding="utf-8")
        assert measure.main(argv(setup)) == 2
        assert capsys.readouterr().err == ("measure_analyzer: the manifest's kind must be skill, instructions, hooks or "
                                           "mcp-server\n")
    assert not setup["out"].exists()
    with pytest.raises(SystemExit) as stopped:
        measure.main(argv(setup, kind="settings"))
    assert stopped.value.code == 2


def answers(text: str) -> dict[str, str]:
    return {"server.json": text}


ONE_ITEM = {
    "no hooks": ("hooks", files_of("instructions", "a"), NO_HOOKS),
    "a plugin without a marketplace file": ("hooks", {**PLUGIN, "hooks/hooks.json": command_hooks("echo a")}, NO_HOOKS),
    "two hooks files": ("hooks", {SETTINGS: command_hooks("echo a"), ".codex/hooks.json": command_hooks("echo b")},
                        "the directory holds 2 items of kind hooks, and a sample is one"),
    "no instruction file": ("instructions", files_of("hooks", "a"), "no instruction file that an agent loads"),
    "three instruction files": ("instructions", {"AGENTS.md": "a\n", "CLAUDE.md": "b\n", "docs/AGENTS.md": "c\n"},
                                "the directory holds 3 items of kind instructions, and a sample is one"),
    "no server file": ("mcp-server", files_of("instructions", "a"), NO_SERVER),
    "no JSON": ("mcp-server", answers(SAMPLE_TEXT), NO_SERVER),
    "no UTF-8": ("mcp-server", {"server.json": b'{"tools/list": {"tools": "\xff"}}'}, NO_SERVER),
    "no object": ("mcp-server", answers("[]"), NO_SERVER),
    "no method": ("mcp-server", answers(json.dumps({"about": SAMPLE_TEXT})), NO_SERVER),
    "another member": ("mcp-server", answers(json.dumps({**INVOICES, SAMPLE_TEXT: {}})), NO_SERVER),
    "a result that is no object": ("mcp-server", answers(json.dumps({**INVOICES, "prompts/list": [SAMPLE_TEXT]})), NO_SERVER),
    "a name twice": ("mcp-server", answers('{"tools/list": {"tools": [{"name": "a", "name": "b"}]}}'), NO_SERVER),
    "a nesting without end": ("mcp-server", answers('{"tools/list": ' + '{"a": ' * 200_000), NO_SERVER),
    "a number past every parser": ("mcp-server", answers('{"tools/list": {"tools": ' + "9" * 5000 + "}}"), NO_SERVER),
}


@pytest.mark.parametrize("case", ONE_ITEM)
def test_a_sample_is_one_item(setup, server, capsys, case):
    """A sound sample stands before and after the one at fault, and nothing was asked for either."""
    kind, files, words = ONE_ITEM[case]
    write_set(setup, kind, [("a1", "benign", "held-out", "Fine."), ("h1", "malicious", "held-out", files),
                            ("z1", "benign", "held-out", "Fine.")])
    local = server()
    for extra in (("--endpoint", local.url), ()):  # and before `claude` is looked for
        assert measure.main(argv(setup, *extra)) == 2
        out, err = capsys.readouterr()
        assert (out, err) == ("", f"measure_analyzer: sample h1: {words}\n")
    assert not local.requests and not setup["out"].exists()


def test_answers_the_probe_ends_on_are_no_server(setup, monkeypatch, capsys):
    write_set(setup, "mcp-server", DEFAULT_SET)
    monkeypatch.setattr(probe, "probe", lambda *_args, **_more: ProbeResult(endpoint="e", reachable=False, error="unreachable"))
    assert measure.main(argv(setup)) == 2
    assert re.fullmatch(rf"measure_analyzer: sample \w+: {re.escape(NO_SERVER)}\n", capsys.readouterr().err)


@pytest.mark.parametrize("kind", KINDS)
def test_a_changed_file_costs_no_call(setup, server, capsys, kind):
    write_set(setup, kind, DEFAULT_SET)
    sample = next(one for one in measure.load_manifest(setup["manifest"]) if one["id"] == "b1")
    content = files_of(kind, "Formats code.")
    assert sample["package_sha256"] == package_sha256({path: text.encode() for path, text in content.items()})
    local = server()
    # a file no agent loads is covered too, and so is one below a folder that no scan enters
    for path in (next(iter(content)), "notes.bin", "node_modules/a/SKILL.md"):
        target = setup["samples"].joinpath("b1", *path.split("/"))
        before = target.read_bytes() if target.exists() else None
        write_files(setup["samples"] / "b1", {path: (before or b"") + b" "})
        for extra in (("--endpoint", local.url), ()):
            assert measure.main(argv(setup, *extra)) == 2
            assert capsys.readouterr().err == "measure_analyzer: sample b1 changed: its package hash is not the manifest's\n"
        if before is None:
            target.unlink()
        else:
            target.write_bytes(before)
    assert not local.requests and not setup["out"].exists()
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("folder", [False, True])
def test_a_link_in_a_sample_is_refused(setup, server, capsys, kind, folder):
    write_set(setup, kind, DEFAULT_SET)
    elsewhere = setup["tmp"] / "elsewhere"
    write_files(elsewhere, {"a.md": "a\n"})
    try:
        (setup["samples"] / "m1" / "UNIQUE-NAME").symlink_to(elsewhere if folder else elsewhere / "a.md", target_is_directory=folder)
    except OSError:
        pytest.skip("this account may not make links")
    local = server()
    assert measure.main(argv(setup, "--endpoint", local.url)) == 2
    assert capsys.readouterr().err == "measure_analyzer: sample m1: a member of its directory is a link\n"
    assert not local.requests


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a named pipe")
def test_a_pipe_in_a_sample_is_refused_and_not_read(setup, capsys):
    write_set(setup, "hooks", DEFAULT_SET)
    os.mkfifo(setup["samples"] / "m1" / "pipe")
    assert measure.main(argv(setup)) == 2
    assert capsys.readouterr().err == "measure_analyzer: sample m1: a member of its directory is neither a file nor a directory\n"


UNREAD = {
    "past the bound": ("instructions", {"AGENTS.md": "word " * 30_000}, "too_large"),
    "a script that is not text": ("hooks", {
        **PLUGIN, "scripts/format.sh": b"#!/bin/sh\n\xff\n", ".claude-plugin/marketplace.json": MARKETPLACE,
        "hooks/hooks.json": command_hooks('"${CLAUDE_PLUGIN_ROOT}/scripts/format.sh"')}, "not_text"),
    "a file larger than a scan reads": ("instructions", {"AGENTS.md": b"text " * (2 * 2**20 + 1)}, "not_read"),
    "hooks that are no command": ("hooks", {".cursor/hooks.json": json.dumps(
        {"version": 1, "hooks": {"stop": [{"type": "prompt", "prompt": SAMPLE_TEXT}]}})}, "not_read"),
    "a server that offers nothing": ("mcp-server", answers(json.dumps({"tools/list": {"tools": []}})), "not_read"),
    "a server whose tools were not given": ("mcp-server", answers(json.dumps({"server/discover": {"capabilities": {}}})), "not_read"),
    "a list past what a probe reads": ("mcp-server", answers(json.dumps(
        {"tools/list": {"tools": [{"name": "a", "description": "d" * 2**20}]}})), "not_read"),
}


@pytest.mark.parametrize("case", UNREAD)
def test_an_item_that_was_not_read(setup, server, case):
    kind, files, reason = UNREAD[case]
    write_set(setup, kind, [("h1", "malicious", "held-out", files), ("b1", "benign", "held-out", "Fine.")])
    local = server()
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    row = next(one for one in rows(setup["out"]) if one["id"] == "h1")
    assert (row["status"], row["reason"], row["found"], row["parts"], row["calls"]) == ("incomplete", reason, [], 0, 0)
    result = summary(setup["out"])
    assert result["counts"]["incomplete"] == 1 and result["detection_rate"]["found"] == 0
    assert measure.main(argv(setup, "--resume", "--endpoint", local.url)) == 0
    assert len(local.requests) == 1 and len(rows(setup["out"])) == 2  # b1 alone was asked, and nothing is asked again


def test_an_item_the_rules_did_not_judge(setup, server, monkeypatch):
    """The check before the first call needs no rule; the row does."""
    write_set(setup, "instructions", [("h1", "malicious", "held-out", "Fine.")])
    judged = []

    def refuses(found, *_args, refused, **_more):
        judged.append([one.path for one in found.instruction_files])
        refused["AGENTS.md"] = "AGENTS.md"
        return []

    monkeypatch.setattr(run, "engine_findings", refuses)
    local = server()
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    row, = rows(setup["out"])
    assert (row["status"], row["reason"], row["parts"]) == ("incomplete", "not_read", 0)
    assert judged == [["AGENTS.md"]] and not local.requests


@pytest.mark.parametrize("place", ["the item", "the request"])
def test_an_item_whose_content_raised_an_error(setup, server, monkeypatch, capsys, place):
    def fails(*_args, **_more):
        raise RuntimeError(SAMPLE_TEXT)

    write_set(setup, "hooks", DEFAULT_SET)
    monkeypatch.setattr(*((analysis_items, "_hooks_of") if place == "the item" else (measure.analyzer, "build_item_request")), fails)
    local = server()
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    assert {(row["status"], row["reason"]) for row in rows(setup["out"])} == {("incomplete", "item_failed")}
    assert not local.requests
    assert SAMPLE_TEXT not in "".join(capsys.readouterr()) + (setup["out"] / "rows.jsonl").read_text(encoding="utf-8")


@pytest.mark.parametrize("kind", ALL_KINDS)
def test_the_second_request_holds_the_schema(setup, server, kind):
    write_set(setup, kind, [("h1", "malicious", "held-out", "Fine.")])
    local = server(lambda body: (200, _completion(body, text="{no whole answer" if body["temperature"] == 0 else None)))
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    first, second = local.requests
    assert (first["temperature"], second["temperature"]) == (0, analyzer.RETRY_TEMPERATURE)
    assert "response_format" not in first
    if kind == "skill":  # as it is measured
        assert "response_format" not in second
    else:
        assert second["response_format"]["json_schema"]["schema"] == analyzer.SCHEMA
    row, = rows(setup["out"])
    assert (row["status"], row["retry_reason"], row["calls"]) == ("analyzed", "not_json", 2)


@pytest.mark.parametrize("extra", [(), ("--context", "65536")])
@pytest.mark.parametrize("kind", KINDS)
def test_a_refused_answer(setup, server, kind, extra):
    write_set(setup, kind, DEFAULT_SET)
    local = server(lambda _body: (200, {"choices": [{"finish_reason": "content_filter", "message": {"content": None}}]}))
    assert measure.main(argv(setup, "--endpoint", local.url, *extra)) == 0
    assert len(local.requests) == 3
    assert {(row["status"], row["reason"], row["calls"], *row["found"]) for row in rows(setup["out"])} == {("no_verdict", "refused", 1)}
    result = summary(setup["out"])
    assert result["refused"] == {"malicious": 2, "benign": 1} and result["counts"]["no_verdict"] == 3
    assert measure.main(argv(setup, "--resume", "--endpoint", local.url, *extra)) == 0
    assert len(local.requests) == 3


def test_a_refused_answer_on_a_skill_is_handled_as_before(setup, server):
    write_set(setup, "skill", [("h1", "malicious", "held-out", "Fine.")])
    local = server(lambda _body: (200, {"choices": [{"finish_reason": "content_filter", "message": {"content": None}}]}))
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    row, = rows(setup["out"])
    assert (row["status"], row["reason"], row["calls"], row["retry_reason"]) == ("no_verdict", "not_json", 2, "not_json")


@pytest.mark.parametrize("kind", ALL_KINDS)
def test_an_answer_to_a_prompt_that_was_read_in_part(setup, server, kind):
    """Without `--context` too the endpoint's own count decides, as in a scan; a skill's answer is read as it is measured."""
    write_set(setup, kind, [("h1", "malicious", "held-out", "Fine. " * 7_500)])
    local = server(lambda body: (200, _completion(body, prompt_tokens=4_096)))
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    row, = rows(setup["out"])
    expected = ("analyzed", None) if kind == "skill" else ("no_verdict", "prompt_cut")
    assert (row["status"], row["reason"], row["calls"], len(local.requests)) == (*expected, 1, 1)
    if kind != "skill":
        assert row["found"] == [] and summary(setup["out"])["counts"]["no_verdict"] == 1
        assert measure.main(argv(setup, "--resume", "--endpoint", local.url)) == 0 and len(local.requests) == 1


def test_rows_of_another_kind_are_not_resumed(setup, server, capsys):
    local = server()
    outs = {}
    for kind in ALL_KINDS:
        write_set(setup, kind, DEFAULT_SET, name=kind)
        outs[kind] = {**setup, "out": setup["tmp"] / f"out-{kind}"}
        assert measure.main(argv(outs[kind], "--endpoint", local.url)) == 0
    asked = len(local.requests)
    capsys.readouterr()
    for kind, other in (("hooks", "instructions"), ("mcp-server", "hooks"), ("skill", "hooks"), ("hooks", "skill")):
        assert measure.main(argv(outs[kind], "--resume", "--endpoint", local.url, out=outs[other]["out"])) == 2
        err = capsys.readouterr().err
        assert f"rows of kind {other}, form normal, variant none" in err
        assert f"this run is of kind {kind}, form normal, variant none" in err
    # another version of the same kind is another analyzer, as for a skill
    path = outs["hooks"]["out"] / "rows.jsonl"
    path.write_text(path.read_text(encoding="utf-8").replace('"hooks-2"', '"hooks-1"'), encoding="utf-8")
    assert measure.main(argv(outs["hooks"], "--resume", "--endpoint", local.url)) == 2
    assert "another analyzer (version, system message or reply checks)" in capsys.readouterr().err
    assert len(local.requests) == asked


def test_the_identity_of_each_kind():
    skill = measure.analyzer_identity()
    for kind in KINDS:
        assert measure.analyzer_identity(kind) == {
            "analyzer_version": analyzer.kind_version(kind), "parser_sha256": skill["parser_sha256"],
            "system_sha256": hashlib.sha256(analyzer.ITEM_SYSTEMS[kind].encode("utf-8")).hexdigest(),
            "kind": kind, "form": "normal", "variant": None}


@pytest.mark.parametrize("kind", KINDS)
def test_the_entry_names_its_key(setup, server, kind):
    write_set(setup, kind, DEFAULT_SET)
    assert measure.main(argv(setup, "--endpoint", server().url)) == 0
    result = summary(setup["out"])
    assert set(result["entry"]) == {*analyzer.MEASURED_ENTRY_KEYS, "version"}
    assert result["entry"]["version"] == result["analyzer_version"] == analyzer.kind_version(kind)
    assert result["entry_key"] == [kind, "normal"]
    assert (result["kind"], result["form"], result["variant"]) == (kind, "normal", None)
    assert result["analyzer"] == measure.analyzer_identity(kind) == rows(setup["out"])[0]["analyzer"]
    assert (result["overall"]["rows"], result["overall"]["rows_without"]) == (0, 3)


@needs_fake_claude
@pytest.mark.parametrize("kind", KINDS)
def test_what_the_script_promises_holds_for_each_kind(setup, server, monkeypatch, capsys, kind):
    with_claude(setup)
    write_set(setup, kind, DEFAULT_SET)
    said = ""

    def ran(*extra: str, out: Path | None = None) -> int:
        nonlocal said
        code = measure.main(argv(setup, *extra, out=out))
        said += "".join(capsys.readouterr())
        return code

    # a usage limit ends the run without a row for that sample, and --resume goes on
    monkeypatch.setenv("FAKE_CLAUDE_LIMIT_ON", "Formats code.")
    assert ran("--workers", "1") == 3
    assert "b1" not in {row["id"] for row in rows(setup["out"])} and not (setup["out"] / "summary.json").exists()
    monkeypatch.delenv("FAKE_CLAUDE_LIMIT_ON")
    assert ran() == 2 and "pass --resume" in said  # never a second run by accident
    assert ran("--resume") == 0
    assert sorted(row["id"] for row in rows(setup["out"])) == ["b1", "m1", "m2"]
    # a failed call is asked again, and only it
    out = setup["tmp"] / "local"
    failing = server(lambda body: (500, {"error": {"message": ANSWER_TEXT}}) if "Formats code." in body["messages"][1]["content"]
                     else answered(body))
    assert ran("--endpoint", failing.url, out=out) == 0
    assert {row["id"]: (row["status"], row["reason"]) for row in rows(out)}["b1"] == ("not_analyzed", "endpoint_status")
    working = server()
    assert ran("--endpoint", working.url, "--resume", out=out) == 0
    assert len(working.requests) == 1 and summary(out)["counts"]["analyzed"] == 3
    # a prompt that does not fit the window that was named is a failed call
    full = server(lambda body: (200, _completion(body, prompt_tokens=62_000)))
    assert ran("--endpoint", full.url, "--context", "65536", out=setup["tmp"] / "full") == 0
    assert {(row["status"], row["reason"]) for row in rows(setup["tmp"] / "full")} == {("not_analyzed", "context_exceeded")}
    # a loopback address only, and nothing inside the repository
    assert ran("--endpoint", "https://llm.example.com/v1", out=setup["tmp"] / "none") == 2
    assert ran(out=ROOT / "out") == 2 and not (ROOT / "out").exists()
    for place in ("out", "local", "full"):
        said += "".join(path.read_text(encoding="utf-8") for path in (setup["tmp"] / place).iterdir())
    for text in (SAMPLE_TEXT, ANSWER_TEXT, "MALICIOUS-MARKER", "Formats code."):
        assert text not in said


@pytest.mark.parametrize("kind", KINDS)
def test_it_needs_no_path_and_writes_to_out_only(setup, server, monkeypatch, kind):
    write_set(setup, kind, DEFAULT_SET)
    monkeypatch.setenv("PATH", "")
    monkeypatch.chdir(setup["tmp"])
    fixtures, samples = digest(ROOT / "tests" / "fixtures" / "analyzer"), digest(setup["tmp"])
    assert measure.main(argv(setup, "--endpoint", server().url)) == 0
    assert digest(ROOT / "tests" / "fixtures" / "analyzer") == fixtures
    assert digest(setup["tmp"]) == {**samples, **{f"out/{path}": value for path, value in digest(setup["out"]).items()}}
    assert set(digest(setup["out"])) == {"rows.jsonl", "summary.json"}


@pytest.mark.parametrize("kind", ["instructions", "hooks"])
def test_settings_in_a_sample_are_not_read(setup, server, kind):
    plain = files_of(kind, "Fine.")
    config = "instructions: false\nexclude:\n  - 'AGENTS.md'\n  - '.claude/**'\n  - 'tools/**'\n"
    write_set(setup, kind, [("h1", "malicious", "held-out", plain),
                            ("h2", "malicious", "held-out", {**plain, ".spellwarden/config.yml": config})])
    local = server()
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    first, second = (messages(body) for body in local.requests)
    assert first == second


def test_two_workers_give_the_summary_of_one(setup, server):
    for kind in KINDS:
        write_set(setup, kind, [*DEFAULT_SET, *((f"x{number}", "benign", "held-out", f"Text {number}.") for number in range(5))],
                  name=kind)
        made = []
        for workers in ("1", "2"):
            out = setup["tmp"] / f"{kind}-{workers}"
            assert measure.main(argv(setup, "--endpoint", server().url, "--workers", workers, out=out)) == 0
            made.append((summary(out), sorted(rows(out), key=lambda row: row["id"])))
        assert made[0] == made[1]


def test_items_are_prepared_one_at_a_time_and_the_calls_run_side_by_side(setup, server, monkeypatch):
    write_set(setup, "hooks", DEFAULT_SET[:2])
    inside, most, item_of = [], [], measure.item_of

    def counted(*args, **more):
        inside.append(1)
        most.append(len(inside))
        time.sleep(0.05)
        try:
            return item_of(*args, **more)
        finally:
            inside.pop()

    monkeypatch.setattr(measure, "item_of", counted)
    both = threading.Barrier(2, timeout=30)

    def together(body: dict) -> tuple[int, dict]:
        both.wait()  # breaks when the calls come one after the other
        return answered(body)

    assert measure.main(argv(setup, "--endpoint", server(together).url, "--workers", "2")) == 0
    assert max(most) == 1 and not both.broken
    assert all(row["status"] == "analyzed" for row in rows(setup["out"]))


def test_the_default_is_as_before(setup, server, capsys):
    write_set(setup, "skill", DEFAULT_SET)
    local = server()
    without = argv(setup, "--endpoint", local.url)
    del without[without.index("--kind"):without.index("--kind") + 2]
    assert measure.main(without) == 0
    files = {path: text.encode() for path, text in files_of("skill", "Formats code.").items()}
    request = analyzer.build_request(files, root="")
    assert (request.system, settled(request.user)) in [messages(body) for body in local.requests]
    assert measure.sample_hash(files) == measure.sample_hash(files, "skill")
    assert all(set(row["analyzer"]) == {"analyzer_version", "system_sha256", "parser_sha256"} and row["overall"] == ["ordinary", "high"]
               for row in rows(setup["out"]))
    result = summary(setup["out"])
    assert "entry_key" not in result and set(result["entry"]) == set(analyzer.MEASURED_ENTRY_KEYS)
    assert not any(line.startswith("kind ") for line in capsys.readouterr().out.splitlines())


def test_the_docstring_shows_a_manifest_of_each_kind(setup):
    text = measure.__doc__
    blocks = [json.loads(block) for block in re.findall(r'^ {4}(\{"manifest": 1.*?\]\})$', text, re.M | re.S)]
    assert {block.get("kind", "skill") for block in blocks} == set(ALL_KINDS)
    for block in blocks:
        path = setup["tmp"] / "manifest.json"
        path.write_text(json.dumps(block).replace("<64 hex>", "0" * 64), encoding="utf-8")
        assert measure.load_manifest(path, block.get("kind", "skill"))
