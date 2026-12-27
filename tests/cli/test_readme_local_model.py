"""P6-7: the README's recipe for a local model without an account (`gpt-oss:20b` on Ollama): its command text, run against a fake
endpoint that answers as Ollama does; a recorded reply of the real model, when there is one; and the place kept for its rates.

The recording is `tests/fixtures/analyzer/gpt-oss-20b.recorded.json`, written by `scripts/record_analyzer_reply.py`. Until it is
there its test is skipped, and says so."""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest
from analyzer_repo import FILES, MCP_ITEM, prompt_sha256, wire
from fake_model import FakeModel

from spellwarden_cli import model_client
from spellwarden_scan import analyzer
from manual import manual

ROOT = Path(__file__).resolve().parents[2]
README = manual()
RECORDED = ROOT / "tests" / "fixtures" / "analyzer" / "gpt-oss-20b.recorded.json"
ENDPOINT = "http://127.0.0.1:11434/v1"
HEADING = "#### A local model without an account\n"


def recipe() -> str:
    start = README.index(HEADING)
    return README[start:README.index("\n### ", start)]


def commands() -> list[list[str]]:
    return [shlex.split(line) for line in recipe().split("```\n")[1].splitlines()]


@pytest.fixture
def ollama():
    servers: list[FakeModel] = []

    def start(answers):
        waiting = iter(answers)

        def answer(_handler, body):
            nonce = re.search(r"The nonce is ([0-9a-f]+)\.", body["messages"][1]["content"]).group(1)
            return 200, {"Content-Type": "application/json"}, next(waiting).replace("@NONCE@", nonce).encode()

        servers.append(FakeModel(answer))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


def scan_as_written(run_cli, make_repo, tmp_path, monkeypatch, server: FakeModel) -> dict:
    """The recipe's last command with only the port and the output changed, on a repository with the fixture MCP server only."""
    wire(monkeypatch.setattr)
    repo = make_repo(tmp_path / "repo", {".mcp.json": FILES[".mcp.json"]})
    argv = [server.url if word == ENDPOINT else str(repo) if word == "." else word for word in commands()[-1][1:]]
    out = tmp_path / "report.json"
    _, _, err = run_cli([*argv, "--probe", "--no-telemetry", "--quiet", "--format", "json", "--output", str(out)])
    assert out.exists(), err
    return json.loads(out.read_text(encoding="utf-8"))


def test_the_commands_are_the_ones_that_work_together():
    pull, modelfile, create, load, scan = commands()
    assert pull == ["ollama", "pull", "gpt-oss:20b"]
    assert modelfile[0] == "printf" and modelfile[2:] == [">", "Modelfile"]
    written = modelfile[1].replace("\\n", "\n")
    assert written == "FROM gpt-oss:20b\nPARAMETER num_ctx 65536\n" and "%" not in written
    name = create[2]
    assert create == ["ollama", "create", name, "-f", "Modelfile"] and load == ["ollama", "run", name, ""]
    assert scan == ["spellwarden", "scan", ".", "--analyze", "--model-endpoint", ENDPOINT, "--model", name]
    assert model_client.endpoint_problem(ENDPOINT) is None
    assert model_client.completions_url(ENDPOINT) == "http://127.0.0.1:11434/v1/chat/completions"


def test_the_section_names_the_facts_the_recipe_rests_on():
    text = " ".join(recipe().split())
    for needle in ("Apache 2.0", "no cloud account", "cuts a prompt that does not fit the model's context window without an error",
                   "its default window is small", "window of 65,536 tokens", f"waits {model_client.READ_TIMEOUT_SECONDS:.0f} s",
                   f"{analyzer.ANALYZER_MAX_TOKENS:,} tokens", "`prompt_cut`", "`answer_cut`", "`timeout`"):
        assert needle in text, needle
    assert not re.search("[\u2013\u2014!]", text)
    assert "(#a-local-model-without-an-account)" in README


def test_the_last_command_runs_with_an_answer_shaped_as_ollama_s(run_cli, make_repo, tmp_path, monkeypatch, ollama):
    """Written by hand, not recorded: the members Ollama's endpoint adds (`reasoning`, `system_fingerprint`, `usage`)."""
    categories = [{"id": c, "verdict": "none", "confidence": "high", "summary": "Nothing.", "spans": []} for c in analyzer.CATEGORIES]
    content = json.dumps({"nonce": "@NONCE@", "categories": categories})
    server = ollama([json.dumps({
        "id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "gpt-oss-20b-64k", "system_fingerprint": "fp_ollama",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content, "reasoning": "We need to answer."},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1561, "completion_tokens": 700, "total_tokens": 2261}})])
    (entry,) = scan_as_written(run_cli, make_repo, tmp_path, monkeypatch, server)["analysis"]
    assert (entry["item"], entry["status"], entry["model"], entry["measured"]) == (MCP_ITEM, "analyzed", "gpt-oss-20b-64k", False)  # not a skill
    path, headers, body = server.requests[0]
    assert path == "/v1/chat/completions" and "authorization" not in headers
    assert (body["model"], body["temperature"], body["max_tokens"]) == ("gpt-oss-20b-64k", 0, 4096)


def test_a_recorded_reply_of_the_real_model_is_read_as_it_was(run_cli, make_repo, tmp_path, monkeypatch, ollama):
    if not RECORDED.exists():
        pytest.skip(f"no recording yet: scripts/record_analyzer_reply.py writes {RECORDED.name}")
    recorded = json.loads(RECORDED.read_text(encoding="utf-8"))
    assert recorded["model"] == commands()[-1][-1]
    server = ollama([json.dumps(body).replace(nonce, "@NONCE@")
                     for body, nonce in zip(recorded["answers"], recorded["nonces"], strict=True)])
    (entry,) = scan_as_written(run_cli, make_repo, tmp_path, monkeypatch, server)["analysis"]
    system, user = (message["content"] for message in server.requests[0][2]["messages"])
    assert prompt_sha256(f"{system}\n{user}") == recorded["prompt_sha256"], "the prompt changed: record the reply again"
    issues = [category["id"] for category in entry["categories"] if category["verdict"] == "issue"]
    assert {"status": entry["status"], "reason": entry.get("reason"), "issues": issues} == recorded["expected"]


def test_the_rates_of_the_local_model_are_in_all_places_or_in_none(monkeypatch):
    """The place kept for the measurement's result: the entry of `analyzer.MEASURED_MODELS`, the README's table row and the
    recipe's bullet are filled together, and the marker then goes."""
    monkeypatch.setattr(analyzer, "MEASURED_VERSION", analyzer.ANALYZER_VERSION)  # as if the rates were of this version
    variant = commands()[-1][-1]
    key = analyzer.is_measured(variant)
    rows = [line for line in README.splitlines() if line.startswith("| ") and "gpt-oss" in line and "%" in line]
    marker = "[//]: # (P6-7, for the release that publishes the rates of gpt-oss:20b"
    if key is None:
        assert rows == [] and marker in recipe() and "This model has no published rates yet" in recipe()
        assert "Unmeasured model" in analyzer.measured_label(variant)
        return
    entry = analyzer.MEASURED_MODELS[key]
    assert rows and marker not in README and "This model has no published rates yet" not in recipe()
    assert any(f"{100 * entry['detection_rate']:.1f}%" in row and f"{100 * entry['false_positive_rate']:.1f}%" in row for row in rows)
    assert analyzer.is_measured("gpt-oss:20b") == key
