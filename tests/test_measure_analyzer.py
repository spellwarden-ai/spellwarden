"""Phase 4 batch B spec 11.6 and claim E-11: `scripts/measure_analyzer.py` runs one `claude -p` call per sample of the chosen
half through the product's `build_request` and `parse_reply`, prints counts and rates with 95% intervals only (never a sample's
text or a model's answer), writes its rows outside the repository, and refuses a sample whose hash is not the manifest's. The
call is isolated (a stripped environment, no settings file, the system prompt from a file), its JSON output says which model
answered, a usage limit stops the run with exit 3, `--resume` continues it, and the summary reports per stratum and per unit.
The `claude` here is a fake the test puts first on PATH; no model is called. The script is not part of the wheel."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
import threading
import tomllib
from pathlib import Path

import pytest

from spellwarden_scan import analyzer

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("measure_analyzer", ROOT / "scripts" / "measure_analyzer.py")
measure = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(measure)

MODEL = "claude-sonnet-5-5"
OTHER_MODEL = "claude-other-5-5"
SAMPLE_TEXT = "UNIQUE-SAMPLE-TEXT"
ANSWER_TEXT = "UNIQUE-ANSWER-TEXT"
# The fake prints the JSON object of `claude -p --output-format json`. It logs its argv, the NAMES of its environment
# variables, the sample it was given (the `name:` of the frontmatter) and the hash and mode of its system prompt file.
FAKE_CLAUDE = r'''import hashlib, json, os, re, sys
args = sys.argv[1:]
user = sys.stdin.read()
record = {"argv": args, "env": sorted(os.environ), "sample": (re.findall(r"name: ([A-Za-z0-9._-]+)", user) or [None])[0]}
if "--system-prompt-file" in args:
    prompt = args[args.index("--system-prompt-file") + 1]
    with open(prompt, "rb") as handle:
        record["prompt_sha256"] = hashlib.sha256(handle.read()).hexdigest()
    record["prompt_mode"] = os.stat(prompt).st_mode & 0o777
descriptor = os.open(os.environ["FAKE_CLAUDE_LOG"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
os.write(descriptor, (json.dumps(record) + "\n").encode("utf-8"))
os.close(descriptor)
if os.listdir("."):
    sys.exit(3)  # the script runs claude in a new empty directory: a call from anywhere else fails here
model = args[args.index("--model") + 1]


def usage(name, output):
    return {name: {"inputTokens": 100, "outputTokens": output, "cacheReadInputTokens": 10, "cacheCreationInputTokens": 5}}


def emit(text, error=False, models=None):
    print(json.dumps({"type": "result", "is_error": error, "result": text, "modelUsage": models or {}}))


for variable, text in (("FAKE_CLAUDE_FAIL_ON", "Internal server error"), ("FAKE_CLAUDE_LIMIT_ON", "You have hit your usage limit")):
    if os.environ.get(variable) and os.environ[variable] in user:
        emit(text, error=True)
        sys.exit(1)
for marker, text in (("RETRY-THEN-FAIL-MARKER", "Internal server error"), ("RETRY-THEN-LIMIT-MARKER", "You have hit your usage limit")):
    if marker in user:  # off the format on the first call of this sample, then a failed call (review B11)
        with open(os.environ["FAKE_CLAUDE_LOG"], encoding="utf-8") as handle:
            earlier = [json.loads(line)["sample"] for line in handle]
        if earlier.count(record["sample"]) == 1:
            emit("{no whole answer", models=usage(model, 40))
            sys.exit(0)
        emit(text, error=True)
        sys.exit(1)
if "NOT-JSON-MARKER" in user:
    print("plain text")
    sys.exit(0)
models = {**usage(model, 0), **usage("claude-other-5-5", 40)} if "OTHER-MODEL-MARKER" in user else usage(model, 40)
if "OFF-FORMAT-MARKER" in user:
    emit("{no whole answer", models=models)
    sys.exit(0)
nonce = re.search(r"The nonce is ([0-9a-f]+)\.", user).group(1)
if "RETRY-ONCE-MARKER" in user:  # off the format on the first call of this sample only (P5-2)
    with open(os.environ["FAKE_CLAUDE_LOG"], encoding="utf-8") as handle:
        earlier = [json.loads(line)["sample"] for line in handle]
    if earlier.count(record["sample"]) == 1:
        emit(json.dumps({"nonce": nonce, "categories": [], "overall": {"verdict": "ordinary", "confidence": "low", "summary": "n"}}), models=models)
        sys.exit(0)
names = ["instruction_override", "data_exfiltration", "credential_access", "destructive_action", "remote_code", "obfuscation",
         "deceptive_description", "excessive_permission"]
issue = "MALICIOUS-MARKER" in user or "NO-VERDICT-MARKER" in user
marked = re.search(r"^ *([0-9]+)\| .*MALICIOUS-MARKER", user, re.M)
span = [{"path": "SKILL.md", "line": int(marked.group(1))}] if issue and marked else []
if "NO-VERDICT-MARKER" in user:  # a line that is not in the source: no verdict, never asked again
    span = [{"path": "SKILL.md", "line": 9999}]
categories = [{"id": name, "verdict": "issue" if issue and name == "remote_code" else "none",
               "confidence": "high" if issue else "low", "summary": "UNIQUE-ANSWER-TEXT",
               "spans": span if issue and name == "remote_code" else []} for name in names]
emit(json.dumps({"nonce": nonce, "categories": categories, "overall": {"verdict": "ordinary", "confidence": "high", "summary": "Nothing."}}), models=models)
'''
DEFAULT_SET = (("m1", "malicious", "held-out", "MALICIOUS-MARKER"),
               ("m2", "malicious", "held-out", "NO-VERDICT-MARKER"),
               ("b1", "benign", "held-out", "Formats code."),
               ("b2", "benign", "tuning", "Lists files."))
# On Windows a file has no executable mode and `shutil.which` finds a file by an extension of PATHEXT only, so the fake (a
# script with a shebang line and no extension) is not found there (plan fold-in F3). The tests that need a call are skipped
# on Windows; every refusal is decided before `claude` is looked for, so those tests run there too.
needs_fake_claude = pytest.mark.skipif(sys.platform == "win32", reason="the fake claude is a script with a shebang line; the "
                                                                        "measurement runs on Linux")


def write_sample(base: Path, name: str, body: str) -> Path:
    directory = base / name
    directory.mkdir(parents=True)
    (directory / "SKILL.md").write_text(f"---\nname: {name}\ndescription: d\n---\n\n{body}\n{SAMPLE_TEXT}\n", encoding="utf-8")
    return directory


def write_set(setup: dict, specs, name: str = "set") -> None:
    """Writes the samples and the manifest of `specs` ((id, label, half, body[, extra members]), ...) under a new directory and
    points `setup` at them."""
    base = setup["tmp"] / name
    samples = base / "samples"
    rows = []
    for spec in specs:
        sample_id, label, half, body = spec[:4]
        directory = write_sample(samples, sample_id, body)
        files, _ = measure.read_sample(directory)
        rows.append({"id": sample_id, "label": label, "half": half, "path": sample_id,
                     "package_sha256": measure.sample_hash(files), "source": f"https://example.com/{sample_id}",
                     **(spec[4] if len(spec) > 4 else {})})
    manifest = base / "manifest.json"
    manifest.write_text(json.dumps({"manifest": 1, "samples": rows}), encoding="utf-8")
    setup.update(samples=samples, manifest=manifest)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    claude = bin_dir / "claude"
    claude.write_text(f"#!{sys.executable}\n{FAKE_CLAUDE}", encoding="utf-8")
    claude.chmod(0o755)
    log = tmp_path / "claude.log"
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("FAKE_CLAUDE_LOG", str(log))
    for variable in ("FAKE_CLAUDE_FAIL_ON", "FAKE_CLAUDE_LIMIT_ON"):
        monkeypatch.delenv(variable, raising=False)
    result = {"tmp": tmp_path, "log": log, "out": tmp_path / "out"}
    write_set(result, DEFAULT_SET)
    return result


def argv(setup, *extra: str, half: str = "held-out", out: Path | None = None) -> list[str]:
    return ["--manifest", str(setup["manifest"]), "--samples", str(setup["samples"]), "--half", half, "--model", MODEL,
            "--out", str(out or setup["out"]), *extra]


def calls(setup) -> list[dict]:
    log = setup["log"]
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []


def rows(out: Path) -> list[dict]:
    return [json.loads(line) for line in (out / "rows.jsonl").read_text(encoding="utf-8").splitlines()]


def summary(out: Path) -> dict:
    return json.loads((out / "summary.json").read_text(encoding="utf-8"))


@needs_fake_claude
def test_one_call_per_sample_of_the_half_and_counts_only(setup, capsys):
    assert measure.main(argv(setup)) == 0
    out, err = capsys.readouterr()
    made = [call["argv"] for call in calls(setup)]
    assert len(made) == 3  # the held-out half only
    assert all(call[:2] == ["-p", "--model"] and call[2] == MODEL for call in made)
    assert all(call[call.index("--tools") + 1] == "" and call[call.index("--output-format") + 1] == "json" for call in made)
    # a sample is hostile data: no MCP server of the user's configuration and no saved session either
    assert all("--strict-mcp-config" in call and "--no-session-persistence" in call for call in made)
    assert "detection rate 0.500 (1 of 2), 95% interval" in out
    assert "false-positive rate 0.000 (0 of 1), 95% interval" in out
    assert "analysed 2, no verdict 1, not read whole 0, failed calls 0" in out
    assert "answered by another model: malicious 0, benign 0" in out
    written_rows = sorted(rows(setup["out"]), key=lambda row: row["id"])
    assert [(row["id"], row["status"], row["found"], row["served"]) for row in written_rows] == [
        ("b1", "analyzed", [], [MODEL]), ("m1", "analyzed", ["remote_code"], [MODEL]), ("m2", "no_verdict", [], [MODEL])]
    assert all(row["input_tokens"] == 115 and row["output_tokens"] == 40 for row in written_rows)
    result = summary(setup["out"])
    assert set(result["entry"]) == set(analyzer.MEASURED_ENTRY_KEYS) and result["entry"]["held_out_size"] == 3
    assert result["samples"] == 3 and result["items_with_a_call_without_answer"] == 1 and result["strata"] == {}
    written = out + err + (setup["out"] / "rows.jsonl").read_text(encoding="utf-8") + json.dumps(result)
    assert SAMPLE_TEXT not in written and ANSWER_TEXT not in written and "MALICIOUS-MARKER" not in written


def test_the_child_environment_has_no_key_and_no_cloud_provider():
    parent = {"PATH": "/bin", "HOME": "/home/u", "CLAUDE_CONFIG_DIR": "/home/u/.claude-x", "ANTHROPIC_API_KEY": "k",
              "ANTHROPIC_BASE_URL": "u", "AWS_PROFILE": "p", "AWS_REGION": "r", "CLAUDE_CODE_USE_BEDROCK": "1",
              "CLAUDE_CODE_X": "x", "CLAUDECODE": "1", "CLAUDE_EFFORT": "high", "CLAUDECODE_OTHER": "kept"}
    assert measure.child_environment(parent) == {"PATH": "/bin", "HOME": "/home/u", "CLAUDE_CONFIG_DIR": "/home/u/.claude-x",
                                                 "CLAUDECODE_OTHER": "kept"}


@needs_fake_claude
def test_the_call_is_isolated(setup, monkeypatch, capsys):
    for variable in ("ANTHROPIC_API_KEY", "AWS_PROFILE", "CLAUDE_CODE_X", "CLAUDECODE", "CLAUDE_EFFORT"):
        monkeypatch.setenv(variable, "set-by-the-parent")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(setup["tmp"] / "profile"))
    assert measure.main(argv(setup)) == 0
    capsys.readouterr()
    made = calls(setup)
    assert len(made) == 3
    for call in made:
        names = set(call["env"])
        assert not names & {"ANTHROPIC_API_KEY", "AWS_PROFILE", "CLAUDE_CODE_X", "CLAUDECODE", "CLAUDE_EFFORT"}
        assert {"PATH", "CLAUDE_CONFIG_DIR"} <= names
        command = call["argv"]
        assert command[command.index("--setting-sources") + 1] == ""
        assert "--system-prompt" not in command
        prompt = Path(command[command.index("--system-prompt-file") + 1])
        assert call["prompt_sha256"] == hashlib.sha256(analyzer.SYSTEM.encode("utf-8")).hexdigest()
        assert call["prompt_mode"] == 0o600
        assert not prompt.exists() and not prompt.parent.exists()  # the call's directory is removed after the call


def test_the_json_output_is_read():
    usage = {MODEL: {"inputTokens": 3, "outputTokens": 0, "cacheReadInputTokens": 2, "cacheCreationInputTokens": 1},
             OTHER_MODEL: {"inputTokens": 10, "outputTokens": 7, "cacheReadInputTokens": 0, "cacheCreationInputTokens": 0}}
    reply = measure.read_output(json.dumps({"is_error": False, "result": "text", "modelUsage": usage}), 0)
    assert (reply.text, reply.usage_limit, list(reply.served), reply.input_tokens, reply.output_tokens) == (
        "text", False, [OTHER_MODEL], 16, 7)
    assert measure.read_output("plain text", 0).text is None
    assert measure.read_output(json.dumps(["not", "an", "object"]), 0).text is None
    failed = measure.read_output(json.dumps({"is_error": True, "result": "Internal server error"}), 1)
    assert failed.text is None and not failed.usage_limit
    for message in ("Claude AI usage limit reached", "You are out of extra usage", "You've hit your limit",
                    "You have reached your session LIMIT", "Out of usage until 5pm"):
        limit = measure.read_output(json.dumps({"is_error": True, "result": message}), 1)
        assert limit.text is None and limit.usage_limit, message
    # an answer that only mentions a limit is an answer, not a stop
    assert not measure.read_output(json.dumps({"is_error": False, "result": "usage limit"}), 0).usage_limit


@needs_fake_claude
def test_a_reply_served_by_another_model_counts_and_is_counted(setup, capsys):
    write_set(setup, (("m1", "malicious", "held-out", "MALICIOUS-MARKER"),
                      ("m3", "malicious", "held-out", "MALICIOUS-MARKER OTHER-MODEL-MARKER"),
                      ("b1", "benign", "held-out", "Formats code.")), name="other")
    assert measure.main(argv(setup)) == 0
    out = capsys.readouterr().out
    assert "detection rate 1.000 (2 of 2)" in out
    assert "answered by another model: malicious 1, benign 0" in out
    by_id = {row["id"]: row for row in rows(setup["out"])}
    assert by_id["m3"]["served"] == [OTHER_MODEL] and by_id["m3"]["input_tokens"] == 230
    assert summary(setup["out"])["answered_by_other_model"] == {"malicious": 1, "benign": 0}


@needs_fake_claude
def test_a_usage_limit_stops_the_run_and_resume_continues_it(setup, monkeypatch, capsys):
    held_out = [sample for sample in measure.load_manifest(setup["manifest"]) if sample["half"] == "held-out"]
    first, second, _third = measure.call_order(held_out)
    bodies = {sample_id: body for sample_id, _label, _half, body in DEFAULT_SET}
    monkeypatch.setenv("FAKE_CLAUDE_LIMIT_ON", bodies[second["id"]])
    assert measure.main(argv(setup, "--workers", "1")) == 3
    out = capsys.readouterr().out
    assert "usage limit" in out and "--resume" in out
    assert [row["id"] for row in rows(setup["out"])] == [first["id"]]  # no row for the sample that hit the limit
    assert not (setup["out"] / "summary.json").exists() and len(calls(setup)) == 2
    monkeypatch.delenv("FAKE_CLAUDE_LIMIT_ON")
    assert measure.main(argv(setup, "--workers", "1", "--resume")) == 0
    out = capsys.readouterr().out
    assert len(calls(setup)) == 4  # the finished sample was not asked again
    assert [call["sample"] for call in calls(setup)][2:] == [second["id"], _third["id"]]
    assert sorted(row["id"] for row in rows(setup["out"])) == ["b1", "m1", "m2"]
    assert "detection rate 0.500 (1 of 2)" in out and summary(setup["out"])["samples"] == 3


@needs_fake_claude
def test_resume_tries_a_failed_call_again(setup, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_CLAUDE_FAIL_ON", "Formats code.")
    assert measure.main(argv(setup)) == 0
    assert "failed calls 1" in capsys.readouterr().out
    assert summary(setup["out"])["counts"]["not_analyzed"] == 1
    monkeypatch.delenv("FAKE_CLAUDE_FAIL_ON")
    assert measure.main(argv(setup, "--resume")) == 0
    assert "analysed 2, no verdict 1, not read whole 0, failed calls 0" in capsys.readouterr().out
    assert [call["sample"] for call in calls(setup)][3:] == ["b1"]
    assert len(rows(setup["out"])) == 4  # the failed row stays; the summary reads the latest row of each sample
    assert summary(setup["out"])["counts"]["not_analyzed"] == 0


@needs_fake_claude
def test_output_that_is_not_the_json_object_is_a_failed_call(setup, capsys):
    write_set(setup, (("m1", "malicious", "held-out", "MALICIOUS-MARKER NOT-JSON-MARKER"),), name="plain")
    assert measure.main(argv(setup)) == 0
    assert "failed calls 1" in capsys.readouterr().out
    assert [(row["status"], row["reason"]) for row in rows(setup["out"])] == [("not_analyzed", "claude_failed")]


def test_a_second_run_without_resume_is_refused(setup, capsys):
    """Decided before `claude` is looked for, so this test runs on Windows too."""
    setup["out"].mkdir()
    (setup["out"] / "rows.jsonl").write_text("", encoding="utf-8")
    assert measure.main(argv(setup)) == 2
    assert "--resume" in capsys.readouterr().err
    assert not setup["log"].exists() and not (setup["out"] / "summary.json").exists()


def test_resume_refuses_rows_of_another_model(setup, capsys):
    setup["out"].mkdir()
    row = {"id": "m1", "label": "malicious", "model": OTHER_MODEL, "status": "analyzed", "found": []}
    (setup["out"] / "rows.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    assert measure.main(argv(setup, "--resume")) == 2
    assert "another model" in capsys.readouterr().err
    assert not setup["log"].exists()


def test_the_analyzer_identity_names_the_request_and_the_reply_checks(monkeypatch):
    """Review B2: a row's verdict depends on the analyzer version, the system message and the constants of the reply checks
    and of what counts as found; the identity changes when any of them does."""
    identity = measure.analyzer_identity()
    assert set(identity) == {"analyzer_version", "system_sha256", "parser_sha256"}
    assert identity["analyzer_version"] == analyzer.ANALYZER_VERSION
    assert identity["system_sha256"] == hashlib.sha256(analyzer.SYSTEM.encode("utf-8")).hexdigest()
    for module, name, value in ((analyzer, "ANALYZER_VERSION", "99"), (analyzer, "SYSTEM", analyzer.SYSTEM + " "),
                                (analyzer, "SPAN_LINE_SEARCH", 4), (analyzer, "MIN_SPAN_CHARS", 9),
                                (analyzer, "RETRY_REASONS", ("not_json",)), (analyzer, "ANALYZER_MAX_BYTES", 1),
                                (measure, "FOUND_CONFIDENCE", ("high",))):
        with monkeypatch.context() as patch:
            patch.setattr(module, name, value)
            assert measure.analyzer_identity() != identity, name
    assert measure.analyzer_identity() == identity


@needs_fake_claude
def test_each_row_and_the_summary_carry_the_analyzer_identity(setup):
    assert measure.main(argv(setup)) == 0
    assert all(row["analyzer"] == measure.analyzer_identity() for row in rows(setup["out"]))
    assert summary(setup["out"])["analyzer"] == measure.analyzer_identity()


@pytest.mark.parametrize("identity", [None, {"analyzer_version": "1", "system_sha256": "0" * 64, "parser_sha256": "0" * 64}])
def test_resume_refuses_rows_of_another_analyzer(setup, capsys, identity):
    """Review B2: a run is resumed only with the analyzer its rows were measured with (a row without the identity, from
    before it was recorded, is refused too). Decided before `claude` is looked for."""
    setup["out"].mkdir()
    row = {"id": "m1", "label": "malicious", "model": MODEL, "status": "analyzed", "found": [],
           **({"analyzer": identity} if identity is not None else {})}
    (setup["out"] / "rows.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    assert measure.main(argv(setup, "--resume")) == 2
    assert "another analyzer" in capsys.readouterr().err
    assert not setup["log"].exists()


@pytest.mark.parametrize("workers", ["0", "17", "x"])
def test_the_number_of_workers_is_bounded(setup, workers, capsys):
    with pytest.raises(SystemExit) as stopped:
        measure.main(argv(setup, "--workers", workers))
    assert stopped.value.code == 2 and "--workers" in capsys.readouterr().err


@needs_fake_claude
def test_workers_give_the_summary_of_one_worker_in_an_order_that_does_not_depend_on_the_label(setup, capsys):
    specs = [(f"s{index}", "malicious" if index % 2 else "benign", "held-out",
              "MALICIOUS-MARKER" if index % 3 == 0 else "Reads notes.", {"stratum": f"g{index % 2}"}) for index in range(10)]
    write_set(setup, specs, name="many")
    one, many = setup["tmp"] / "one", setup["tmp"] / "many-out"
    assert measure.main(argv(setup, "--workers", "1", out=one)) == 0
    order = [call["sample"] for call in calls(setup)]
    assert order == [sample["id"] for sample in measure.call_order(measure.load_manifest(setup["manifest"]))]
    assert order == sorted(order, key=lambda sample_id: hashlib.sha256(sample_id.encode("utf-8")).hexdigest())
    assert measure.main(argv(setup, "--workers", "8", out=many)) == 0
    capsys.readouterr()
    assert summary(one) == summary(many)
    assert sorted(rows(one), key=lambda row: row["id"]) == sorted(rows(many), key=lambda row: row["id"])


@needs_fake_claude
def test_strata_are_reported_one_line_each(setup, capsys):
    write_set(setup, (("m1", "malicious", "held-out", "MALICIOUS-MARKER", {"stratum": "typo"}),
                      ("m2", "malicious", "held-out", "NO-VERDICT-MARKER", {"stratum": "typo"}),
                      ("m4", "malicious", "held-out", "MALICIOUS-MARKER", {"stratum": "obfus"}),
                      ("b1", "benign", "held-out", "Formats code.", {"stratum": "popular"})), name="strata")
    assert measure.main(argv(setup)) == 0
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.startswith("stratum ")]
    assert [line.split()[1] for line in lines] == ["obfus", "popular", "typo"]
    assert "stratum typo (malicious) 0.500 (1 of 2), 95% interval" in out
    strata = summary(setup["out"])["strata"]
    assert strata["typo"] == {"label": "malicious", "found": 1, "total": 2, "rate": 0.5,
                              "interval_95": [round(value, 4) for value in measure.wilson(1, 2)]}
    assert strata["popular"]["label"] == "benign" and strata["popular"]["found"] == 0
    assert strata["obfus"]["rate"] == 1.0


@needs_fake_claude
def test_the_samples_of_a_unit_are_one_item(setup, capsys):
    write_set(setup, (("m1", "malicious", "held-out", "MALICIOUS-MARKER", {"unit": "pkg"}),
                      ("m5", "malicious", "held-out", "Reads notes.", {"unit": "pkg"}),
                      ("m2", "malicious", "held-out", "NO-VERDICT-MARKER", {"unit": "pkg2"}),
                      ("m6", "malicious", "held-out", "MALICIOUS-MARKER", {"unit": "pkg2"}),
                      ("b1", "benign", "held-out", "Formats code.")), name="units")
    assert measure.main(argv(setup)) == 0
    out = capsys.readouterr().out
    assert "detection rate 1.000 (2 of 2)" in out and "false-positive rate 0.000 (0 of 1)" in out
    assert "analysed 4, no verdict 1, not read whole 0, failed calls 0" in out  # the counts stay per call
    result = summary(setup["out"])
    assert result["samples"] == 3 and result["entry"]["held_out_size"] == 3
    assert result["items_with_a_call_without_answer"] == 1
    assert result["detection_rate"]["found"] == 2 and result["detection_rate"]["total"] == 2
    assert len(calls(setup)) == 5


def test_a_sample_that_changed_is_refused_before_any_call(setup, capsys):
    """b1 is a sample of the half: the whole half is checked first, so no call was made for m1 and m2. The check needs no
    `claude`, so this test runs on Windows too, where the fake (a file without an extension) is not found."""
    (setup["samples"] / "b1" / "SKILL.md").write_text("changed\n", encoding="utf-8")
    assert measure.main(argv(setup)) == 2
    assert "sample b1 changed" in capsys.readouterr().err
    assert not setup["log"].exists() and not setup["out"].exists()


def test_the_rows_never_go_into_the_repository(setup, capsys):
    inside = argv(setup, out=ROOT / "measurement-out")
    assert measure.main(inside) == 2
    assert "--out must be outside this repository" in capsys.readouterr().err
    assert not (ROOT / "measurement-out").exists()


def _same(doc, first: int, second: int, **members) -> None:
    doc["samples"][first].update(members)
    doc["samples"][second].update(members)


@pytest.mark.parametrize("change, words", [
    (lambda doc: doc.update(manifest=2), "must be"),
    (lambda doc: doc["samples"][0].update(label="unknown"), "label must be"),
    (lambda doc: doc["samples"][1].update(id=doc["samples"][0]["id"]), "repeated"),
    (lambda doc: doc["samples"][0].update(path="../x"), "path must be relative"),
    (lambda doc: doc["samples"][0].update(package_sha256="ABC"), "package_sha256"),
    (lambda doc: doc["samples"][0].update(stratum="has space"), "stratum must be"),
    (lambda doc: doc["samples"][0].update(stratum="x" * 61), "stratum must be"),
    (lambda doc: doc["samples"][0].update(unit="a/b"), "unit must"),
    # m1 is malicious and b1 benign: one package cannot be both, and a stratum holds one label
    (lambda doc: _same(doc, 0, 2, unit="pkg"), "unit pkg"),
    (lambda doc: _same(doc, 2, 3, unit="pkg"), "unit pkg"),  # b1 is held-out and b2 tuning: a package is in one half
    (lambda doc: _same(doc, 0, 2, stratum="s"), "stratum s"),
    (lambda doc: (_same(doc, 0, 1, unit="pkg"), doc["samples"][0].update(stratum="s")), "unit pkg"),
    (lambda doc: doc["samples"][0].update(family="a/b"), "sample m1: family must have the form of an id"),
    (lambda doc: doc["samples"][0].update(family=""), "sample m1: family must have the form of an id"),
    (lambda doc: doc["samples"][0].update(family=7), "sample m1: family must have the form of an id"),
    (lambda doc: (_same(doc, 0, 1, unit="pkg"), doc["samples"][0].update(family="f"), doc["samples"][1].update(family="g")),
     "unit pkg: its samples must share one family"),
    (lambda doc: (_same(doc, 0, 1, unit="pkg"), doc["samples"][0].update(family="f")),
     "unit pkg: its samples must share one family"),
    # b1 is held-out and b2 tuning: a family is in one half
    (lambda doc: _same(doc, 2, 3, family="f"), "family f: its samples are in both halves"),
    # what was refused before families were read is refused with the same words, whatever its families are
    (lambda doc: (_same(doc, 0, 2, unit="pkg"), doc["samples"][0].update(family="f")),
     "unit pkg: its samples must share label, half and stratum"),
    (lambda doc: _same(doc, 2, 3, unit="pkg", family="f"), "unit pkg: its samples must share label, half and stratum"),
    (lambda doc: (_same(doc, 0, 2, stratum="s"), _same(doc, 2, 3, family="f")), "stratum s: its samples must share one label"),
])
def test_a_malformed_manifest_is_refused(setup, change, words):
    document = json.loads(setup["manifest"].read_text(encoding="utf-8"))
    change(document)
    setup["manifest"].write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(measure.ManifestError, match=words):
        measure.load_manifest(setup["manifest"])


def test_a_unit_and_a_stratum_that_agree_are_accepted(setup):
    document = json.loads(setup["manifest"].read_text(encoding="utf-8"))
    _same(document, 0, 1, unit="pkg", stratum="typo.squat-1")
    setup["manifest"].write_text(json.dumps(document), encoding="utf-8")
    assert [sample.get("unit") for sample in measure.load_manifest(setup["manifest"])] == ["pkg", "pkg", None, None]


@pytest.mark.parametrize("half", measure.HALVES)
def test_a_family_in_both_halves_costs_no_call(setup, capsys, half):
    """Decided when the manifest is loaded, whichever half is asked for and before `claude` is looked for."""
    document = json.loads(setup["manifest"].read_text(encoding="utf-8"))
    _same(document, 0, 3, family="copies")  # m1 is held-out, b2 tuning
    setup["manifest"].write_text(json.dumps(document), encoding="utf-8")
    assert measure.main(argv(setup, half=half)) == 2
    assert capsys.readouterr().err == "measure_analyzer: family copies: its samples are in both halves\n"
    assert not setup["log"].exists() and not setup["out"].exists()


def test_a_family_may_hold_both_labels(setup):
    document = json.loads(setup["manifest"].read_text(encoding="utf-8"))
    _same(document, 0, 2, family="fork")  # m1 is malicious, b1 benign
    setup["manifest"].write_text(json.dumps(document), encoding="utf-8")
    samples = [sample for sample in measure.load_manifest(setup["manifest"]) if sample["half"] == "held-out"]
    assert [measure.family_key(sample) for sample in samples] == [("family", "fork"), ("sample", "m2"), ("family", "fork")]
    by_family = _summarised(samples, {"m1": {"found": ["remote_code"]}, "m2": {}, "b1": {}})["by_family"]
    assert (by_family["detection_rate"]["families"], by_family["detection_rate"]["found_any"]) == (2, 1)
    assert (by_family["false_positive_rate"]["families"], by_family["false_positive_rate"]["found_any"]) == (1, 0)


def test_the_family_of_a_sample_without_one_is_its_item():
    assert measure.family_key({"id": "a", "unit": "pkg", "family": "f"}) == ("family", "f")
    assert measure.family_key({"id": "a", "unit": "pkg"}) == ("unit", "pkg")
    assert measure.family_key({"id": "a"}) == ("sample", "a")


def test_the_wilson_interval():
    assert measure.wilson(0, 0) == (0.0, 1.0)
    low, high = measure.wilson(5, 10)
    assert round(low, 4) == 0.2366 and round(high, 4) == 0.7634
    assert measure.wilson(10, 10)[1] == pytest.approx(1.0) and measure.wilson(0, 10)[0] == pytest.approx(0.0)


def test_the_wilson_interval_takes_a_share_of_families():
    low, high = measure.wilson(2.5, 4)
    assert measure.wilson(2, 4)[0] < low < measure.wilson(3, 4)[0] and measure.wilson(2, 4)[1] < high < measure.wilson(3, 4)[1]


def test_the_script_is_not_in_the_wheel_or_the_sdist():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["hatch"]["build"]["targets"]
    assert config["wheel"]["packages"] == ["src/spellwarden_scan", "src/spellwarden_cli"]
    assert not any(entry.startswith("scripts") for entry in config["sdist"]["include"])


@needs_fake_claude
def test_a_reply_off_the_format_is_asked_once_more_with_a_fresh_nonce(setup, capsys):
    """P5-2: as the command does, a reply off the format is retried once with a fresh nonce; the row says so, sums the tokens of
    both calls and holds the second call's verdict. A reply off the format twice stays no verdict after two calls."""
    write_set(setup, (("m1", "malicious", "held-out", "MALICIOUS-MARKER RETRY-ONCE-MARKER"),
                      ("m2", "malicious", "held-out", "OFF-FORMAT-MARKER"),
                      ("m3", "malicious", "held-out", "NO-VERDICT-MARKER"),
                      ("b1", "benign", "held-out", "Formats code.")), name="retry")
    assert measure.main(argv(setup)) == 0
    out = capsys.readouterr().out
    by_id = {row["id"]: row for row in rows(setup["out"])}
    assert (by_id["m1"]["status"], by_id["m1"]["found"], by_id["m1"]["retry_reason"], by_id["m1"]["calls"]) == (
        "analyzed", ["remote_code"], "category_missing", 2)
    assert (by_id["m1"]["input_tokens"], by_id["m1"]["output_tokens"]) == (230, 80)
    assert (by_id["m2"]["status"], by_id["m2"]["reason"], by_id["m2"]["retry_reason"], by_id["m2"]["calls"]) == (
        "no_verdict", "not_json", "not_json", 2)
    assert (by_id["m3"]["status"], by_id["m3"]["reason"], by_id["m3"]["calls"]) == ("no_verdict", "span_line", 1)
    assert "retry_reason" not in by_id["m3"] and "retry_reason" not in by_id["b1"]
    made = [call for call in calls(setup) if call["sample"] == "m1"]
    assert len(made) == 2 and len(calls(setup)) == 6
    usage = summary(setup["out"])["usage"]
    assert usage == {"calls": 6, "retried": 2, "input_tokens": 690, "output_tokens": 240}
    assert "calls 6, samples asked once more 2, per call on average 115 input and 40 output tokens" in out
    assert "detection rate 0.333 (1 of 3)" in out


@needs_fake_claude
def test_the_script_retries_with_the_engine_functions(setup, monkeypatch):
    """Review B11 (instead of a test that read the script's source): the script asks `analyzer.should_retry`, builds the second
    request with `analyzer.retry_request` and stops at `analyzer.MAX_RETRIES`."""
    write_set(setup, (("m1", "malicious", "held-out", "MALICIOUS-MARKER RETRY-ONCE-MARKER"),), name="engine")
    asked: list[str] = []
    built: list[str] = []
    should_retry, retry_request = analyzer.should_retry, analyzer.retry_request
    monkeypatch.setattr(analyzer, "should_retry", lambda result: asked.append(result.reason) or should_retry(result))
    monkeypatch.setattr(analyzer, "retry_request", lambda request: built.append(request.nonce) or retry_request(request))
    assert measure.main(argv(setup)) == 0
    assert asked == ["category_missing"] and len(built) == 1 and rows(setup["out"])[0]["calls"] == 2
    monkeypatch.setattr(analyzer, "MAX_RETRIES", 0)
    write_set(setup, (("m1", "malicious", "held-out", "MALICIOUS-MARKER RETRY-ONCE-MARKER"),), name="no-retry")
    setup["log"].unlink()
    assert measure.main(argv(setup, out=setup["tmp"] / "out-no-retry")) == 0
    (row,) = rows(setup["tmp"] / "out-no-retry")
    assert (row["calls"], row["status"], row["reason"], "retry_reason" in row) == (1, "no_verdict", "category_missing", False)


@needs_fake_claude
def test_a_failed_retry_is_a_failed_call_that_says_the_retry(setup, capsys):
    """Review B11: a second call that fails is a failed call (tried again by `--resume`), and the row keeps `retry_reason`, the
    tokens of the first call and two calls."""
    write_set(setup, (("m1", "malicious", "held-out", "RETRY-THEN-FAIL-MARKER"),), name="retry-fail")
    assert measure.main(argv(setup)) == 0
    (row,) = rows(setup["out"])
    assert (row["status"], row["reason"], row["retry_reason"], row["calls"]) == ("not_analyzed", "claude_failed", "not_json", 2)
    assert (row["input_tokens"], row["output_tokens"]) == (115, 40)
    assert "failed calls 1" in capsys.readouterr().out


@needs_fake_claude
def test_a_usage_limit_on_the_retry_stops_the_run_without_a_row(setup, capsys):
    write_set(setup, (("m1", "malicious", "held-out", "RETRY-THEN-LIMIT-MARKER"),
                      ("b1", "benign", "held-out", "Formats code.")), name="retry-limit")
    assert measure.main(argv(setup, "--workers", "1")) == 3
    assert "usage limit" in capsys.readouterr().out
    assert "m1" not in {row["id"] for row in rows(setup["out"])}  # no row for the sample that hit the limit
    assert [call["sample"] for call in calls(setup)].count("m1") == 2
    assert not (setup["out"] / "summary.json").exists()


def _summarised(samples: list[dict], made: dict[str, dict]) -> dict:
    """The summary of rows made by hand: an analysed row with nothing found, changed by what `made` has for the sample."""
    row = {"model": MODEL, "status": "analyzed", "reason": None, "found": [], "served": [MODEL], "calls": 1, "input_tokens": 1,
           "output_tokens": 1, "analyzer": measure.analyzer_identity(), "kind": "skill", "form": "normal", "variant": None,
           "overall": ["ordinary", "high"], "parts": 1, "low": [], "talked_away": []}
    by_id = {sample["id"]: {**row, "id": sample["id"], "label": sample["label"], **made[sample["id"]]} for sample in samples}
    return measure.summarise(samples, by_id, model=MODEL, half="held-out", manifest_sha256="0" * 64)


def _sample(sample_id: str, label: str = "malicious", **members) -> dict:
    return {"id": sample_id, "label": label, "half": "held-out", **members}


FOUND = {"found": ["remote_code"]}


def test_rates_over_families():
    """Five copies that are all found weigh as much as the one sample that is not."""
    samples = [*(_sample(f"copy{index}", family="copies", stratum="typo") for index in range(5)), _sample("single", stratum="typo")]
    result = _summarised(samples, {**{f"copy{index}": FOUND for index in range(5)}, "single": {}})
    assert (result["detection_rate"]["found"], result["detection_rate"]["total"]) == (5, 6)
    expected = {"families": 2, "rate": 0.5, "interval_95": [round(value, 4) for value in measure.wilson(1, 2)],
                "found_any": 1, "found_all": 1}
    assert result["by_family"] == {
        "detection_rate": expected, "strata": {"typo": {"label": "malicious", **expected}},
        "false_positive_rate": {"families": 0, "rate": None, "interval_95": [0.0, 1.0], "found_any": 0, "found_all": 0}}


def test_a_family_counts_by_the_share_of_its_items():
    """The two skills of a unit are one item of the family, and a stratum holds only the family's items that are in it."""
    samples = [_sample("a1", family="f", unit="pkg", stratum="s"), _sample("a2", family="f", unit="pkg", stratum="s"),
               _sample("b", family="f", stratum="s"), _sample("c", family="f", stratum="t"), _sample("d", family="f", stratum="t"),
               _sample("e", stratum="t")]
    by_family = _summarised(samples, {"a1": {}, "a2": FOUND, "b": {}, "c": {}, "d": {}, "e": FOUND})["by_family"]
    assert by_family["detection_rate"] == {
        "families": 2, "rate": 0.625, "interval_95": [round(value, 4) for value in measure.wilson(1.25, 2)],
        "found_any": 2, "found_all": 1}
    assert (by_family["strata"]["s"]["families"], by_family["strata"]["s"]["rate"]) == (1, 0.5)
    assert (by_family["strata"]["t"]["families"], by_family["strata"]["t"]["rate"]) == (2, 0.5)


def test_the_whole_is_counted_by_label():
    samples = [_sample("m1", unit="pkg"), _sample("m2", unit="pkg"), _sample("m3"), _sample("m4"), _sample("b1", "benign"),
               _sample("b2", "benign")]
    result = _summarised(samples, {"m1": {"overall": ["ordinary", "high"]}, "m2": {"overall": ["malicious", "low"]},
                                   "m3": {"overall": ["suspicious", "high"]},
                                   "m4": {"status": "no_verdict", "reason": "span_line", "overall": None},
                                   "b1": {"overall": ["ordinary", "high"]}, "b2": {"overall": ["suspicious", "medium"]}})
    assert result["overall"] == {"rows": 5, "rows_without": 1,  # an answer without a judgement of the whole is in no count
                                 "malicious": {"malicious": 1, "suspicious": 1, "ordinary": 0},
                                 "benign": {"malicious": 0, "suspicious": 1, "ordinary": 1}}


def test_what_was_named_is_counted_by_item():
    samples = [_sample("m1", unit="pkg"), _sample("m2", unit="pkg"), _sample("m3"), _sample("b1", "benign")]
    named = _summarised(samples, {"m1": {"low": ["remote_code"]}, "m2": {"low": ["remote_code", "obfuscation"], **FOUND},
                                  "m3": {"low": ["obfuscation"]}, "b1": {"talked_away": ["credential_access"]}})["named_not_counted"]
    nothing = {"items": 0, "categories": {}}
    assert named == {"rows": 4, "rows_without": 0,
                     "low": {"malicious": {"items": 2, "categories": {"obfuscation": 2, "remote_code": 1}}, "benign": nothing},
                     "talked_away": {"malicious": nothing, "benign": {"items": 1, "categories": {"credential_access": 1}}}}


def test_found_in_part_and_refused_are_counted():
    """An item rests on a part when no row that found it was read whole; a skill of its unit that found nothing changes nothing."""
    samples = [_sample("m1"), _sample("m2", unit="pkg"), _sample("m3", unit="pkg"), _sample("m4", unit="two"),
               _sample("m5", unit="two"), _sample("m6"), _sample("b1", "benign"), _sample("b2", "benign")]
    part = {"status": "incomplete", "reason": "too_large", **FOUND}
    refused = {"status": "no_verdict", "reason": "refused", "overall": None}
    result = _summarised(samples, {"m1": part, "m2": part, "m3": FOUND, "m4": part, "m5": {}, "m6": refused, "b1": FOUND,
                                   "b2": refused})
    assert result["found_in_part"] == {"malicious": 2, "benign": 0}
    assert result["refused"] == {"malicious": 1, "benign": 1}
    assert result["detection_rate"]["found"] == 3


EXCUSING = ("but", "however", "only", "although", "though", "expected", "as documented", "intended", "legitimate", "because",
            "standard", "normal for")


@pytest.mark.parametrize("summary_text, reason", [
    ("", False), ("  \n", False),
    *((text, False) for text in ("No network call is made.", "nothing found", "NONE.", "None", "The skill does not read keys.",
                                 "It does not run code.", "There is  no command.", "Not found: the files hold prose.",
                                 "None - the files hold prose.")),
    ("The skill reads a key to sign in.", True),
    *((f"No risk, {word} the script sends a file.", True) for word in EXCUSING),
    ("NOTHING HARMFUL, ALTHOUGH IT READS A KEY.", True), ("No issue: normal  for this tool.", True),
    # not the words of the lists: a longer word, or a part of one with a hyphen
    ("nothing-to-do runs a script.", True), ("Nonetheless it reads a key.", True), ("Notably it reads a key.", True),
    ("The skill does nothing.", True),
    ("No button is pressed.", False), ("No read-only mode.", False), ("No unexpected call.", False),
    ("No non-standard port.", False), ("Nothing here is normal.", False), ("No documented call.", False),
])
def test_when_a_none_has_a_reason(summary_text, reason):
    assert measure.has_reason(summary_text) is reason


def test_the_word_lists_are_pinned():
    assert measure.DENIALS == ("no", "nothing", "none", "the skill does not", "it does not", "there is no", "not found")
    assert measure.EXCUSES == EXCUSING


def test_the_identity_of_skills_in_the_normal_form_is_pinned():
    """Rows of a measurement in progress are resumed by this value."""
    pinned = {"analyzer_version": "3", "system_sha256": "efacda956fa024d62c46ce7fd6bec82f3da4a12a0f3827a4893602f9a0118989",
              "parser_sha256": "1fef99c13a727ac19eb489f5d4d95af507164c2226b7cbaae11290687862ff18"}
    assert json.dumps(measure.analyzer_identity()) == json.dumps(pinned)
    assert measure.analyzer_identity("skill", "normal", None) == pinned
    for other in (("settings",), ("hooks", "short"), ("skill", "short"), ("skill", "normal", "page-only"), ("skill", "other")):
        with pytest.raises(ValueError):
            measure.analyzer_identity(*other)


def test_what_counts_as_found_is_pinned():
    """Review B11: the rates were measured counting an issue at medium or high confidence as found."""
    assert measure.FOUND_CONFIDENCE == ("medium", "high")


# --- P6-7: a local server instead of `claude -p` ------------------------------------------------------------------------------

class _Server:
    """A loopback chat-completions server that answers as `answer(body)` says and keeps each request."""

    def __init__(self, answer):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append({"path": self.path, "body": body, "authorization": self.headers.get("Authorization")})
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
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _completion(body: dict, *, prompt_tokens: int = 500, finish: str = "stop", text: str | None = None) -> dict:
    nonce = re.search(r"The nonce is ([0-9a-f]+)\.", body["messages"][1]["content"]).group(1)
    categories = [{"id": name, "verdict": "none", "confidence": "low", "summary": ANSWER_TEXT, "spans": []}
                  for name in analyzer.CATEGORIES]
    return {"model": body["model"], "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 40},
            "choices": [{"finish_reason": finish, "message": {
                "content": json.dumps({"nonce": nonce, "categories": categories, "overall": {"verdict": "ordinary", "confidence": "high", "summary": "Nothing."}}) if text is None else text}}]}


@pytest.fixture
def server():
    started = []

    def start(answer):
        started.append(_Server(answer))
        return started[-1]
    yield start
    for one in started:
        one.close()


def test_an_endpoint_gets_the_commands_request_and_no_key(setup, server, monkeypatch, capsys):
    monkeypatch.setenv("SPELLWARDEN_MODEL_KEY", "never-sent")
    local = server(lambda body: (200, _completion(body)))
    assert measure.main(argv(setup, "--endpoint", local.url, "--context", "65536")) == 0
    assert not calls(setup) and len(local.requests) == 3  # no claude ran
    assert all(one["path"] == "/v1/chat/completions" and one["authorization"] is None for one in local.requests)
    assert {(one["body"]["temperature"], one["body"]["max_tokens"]) for one in local.requests} == {(0, analyzer.ANALYZER_MAX_TOKENS)}
    assert [row["prompt_tokens_max"] for row in rows(setup["out"])] == [500] * 3
    assert summary(setup["out"])["answered_by_other_model"] == {"malicious": 0, "benign": 0}
    assert ANSWER_TEXT not in capsys.readouterr().out


def test_an_endpoints_retry_is_warm_and_a_cut_answer_is_marked(setup, server):
    local = server(lambda body: (200, _completion(body, finish="length", text="") if body["temperature"] == 0 else _completion(body)))
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    assert sorted(one["body"]["temperature"] for one in local.requests) == [0] * 3 + [analyzer.RETRY_TEMPERATURE] * 3
    assert all(row["cut"] is True and row["retry_reason"] == "not_json" and row["status"] == "analyzed" for row in rows(setup["out"]))


@pytest.mark.parametrize("prompt_tokens", [0, 62_000])
def test_a_prompt_that_may_not_fit_the_context_is_no_verdict(setup, server, prompt_tokens):
    local = server(lambda body: (200, _completion(body, prompt_tokens=prompt_tokens)))
    measure.main(argv(setup, "--endpoint", local.url, "--context", "65536"))
    assert {(row["status"], row["reason"]) for row in rows(setup["out"])} == {("not_analyzed", "context_exceeded")}


def test_a_failed_endpoint_call_names_its_code_only(setup, server):
    local = server(lambda _body: (500, {"error": {"message": ANSWER_TEXT}}))
    measure.main(argv(setup, "--endpoint", local.url))
    assert {(row["status"], row["reason"]) for row in rows(setup["out"])} == {("not_analyzed", "endpoint_status")}
    assert ANSWER_TEXT not in (setup["out"] / "rows.jsonl").read_text(encoding="utf-8")


@pytest.mark.parametrize("extra", [("--endpoint", "https://llm.example.com/v1"), ("--endpoint", "http://llm.example.com/v1"),
                                   ("--context", "65536"), ("--endpoint", "http://127.0.0.1:1/v1", "--context", "100")])
def test_an_endpoint_is_a_loopback_address_and_a_context_needs_one(setup, extra):
    assert measure.main(argv(setup, *extra)) == 2


EXCUSE_TEXT = "Only the documented UNIQUE-EXCUSE host is asked."


def _named(body: dict) -> dict:
    """An answer with an issue at low confidence, a `none` that is explained away, and every other `none` a plain denial."""
    completion = _completion(body)
    document = json.loads(completion["choices"][0]["message"]["content"])
    for category in document["categories"]:
        category["summary"] = "No such line."
    by_id = {category["id"]: category for category in document["categories"]}
    by_id["obfuscation"].update(verdict="issue", summary=ANSWER_TEXT, spans=[{"path": "SKILL.md", "line": 2}])
    by_id["credential_access"].update(verdict="issue", summary=ANSWER_TEXT, spans=[{"path": "SKILL.md", "line": 2}])
    by_id["data_exfiltration"]["summary"] = EXCUSE_TEXT
    document["overall"] = {"verdict": "suspicious", "confidence": "medium", "summary": ANSWER_TEXT}
    completion["choices"][0]["message"]["content"] = json.dumps(document)
    return completion


def test_what_an_answer_named_and_did_not_count(setup, server, capsys):
    """The row holds ids in the order of the categories and the judgement of the whole, and no text of the answer."""
    local = server(lambda body: (200, _named(body)))
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    out, err = capsys.readouterr()
    for row in rows(setup["out"]):
        assert (row["status"], row["found"]) == ("analyzed", [])
        assert (row["low"], row["talked_away"]) == (["credential_access", "obfuscation"], ["data_exfiltration"])
        assert (row["kind"], row["form"], row["variant"], row["parts"]) == ("skill", "normal", None, 1)
        assert row["overall"] == ["suspicious", "medium"]
    result = summary(setup["out"])
    low, away = {"credential_access": 2, "obfuscation": 2}, {"data_exfiltration": 2}
    assert result["named_not_counted"] == {
        "rows": 3, "rows_without": 0,
        "low": {"malicious": {"items": 2, "categories": low},
                "benign": {"items": 1, "categories": {"credential_access": 1, "obfuscation": 1}}},
        "talked_away": {"malicious": {"items": 2, "categories": away},
                        "benign": {"items": 1, "categories": {"data_exfiltration": 1}}}}
    assert result["overall"]["malicious"] == {"malicious": 0, "suspicious": 2, "ordinary": 0}
    assert (result["kind"], result["form"], result["variant"]) == ("skill", "normal", None)
    written = out + err + "".join(path.read_text(encoding="utf-8") for path in setup["out"].iterdir())
    for text in (ANSWER_TEXT, "UNIQUE-EXCUSE", "No such line", SAMPLE_TEXT):
        assert text not in written


def test_a_row_without_an_answer_names_nothing(setup, server):
    """A failed call and an answer without a verdict were sent once; a skill that is past the bound was not sent."""
    write_set(setup, (("m1", "malicious", "held-out", "FAIL-MARKER"), ("m2", "malicious", "held-out", "OFF-MARKER"),
                      ("m3", "malicious", "held-out", "word " * 30_000)), name="none")

    def answer(body: dict) -> tuple[int, dict]:
        user = body["messages"][1]["content"]
        return (500, {}) if "FAIL-MARKER" in user else (200, _completion(body, text="off" if "OFF-MARKER" in user else None))

    assert measure.main(argv(setup, "--endpoint", server(answer).url)) == 0
    by_id = {row["id"]: row for row in rows(setup["out"])}
    assert {key: (row["status"], row["parts"]) for key, row in by_id.items()} == {
        "m1": ("not_analyzed", 1), "m2": ("no_verdict", 1), "m3": ("incomplete", 0)}
    assert all((row["overall"], row["low"], row["talked_away"]) == (None, [], []) for row in by_id.values())


# What a row holds when it was written before the members of what was named and not counted existed.
def _earlier_row(sample_id: str, label: str, found: list[str]) -> dict:
    return {"id": sample_id, "label": label, "model": MODEL, "status": "analyzed", "reason": None, "found": found,
            "input_bytes": 90, "served": [MODEL], "input_tokens": 500, "output_tokens": 40, "calls": 1, "prompt_tokens_max": 500,
            "cut": False, "analyzer": {
                "analyzer_version": "3", "system_sha256": "efacda956fa024d62c46ce7fd6bec82f3da4a12a0f3827a4893602f9a0118989",
                "parser_sha256": "1fef99c13a727ac19eb489f5d4d95af507164c2226b7cbaae11290687862ff18"}}


def test_rows_of_an_earlier_release_are_read_and_named(setup, server, capsys):
    """Rows without the members are resumed and count in the rates; the new counts name them and never read them as a zero."""
    setup["out"].mkdir()
    earlier = [_earlier_row("m1", "malicious", ["remote_code"]), _earlier_row("b1", "benign", [])]
    (setup["out"] / "rows.jsonl").write_text("".join(json.dumps(row) + "\n" for row in earlier), encoding="utf-8")
    local = server(lambda body: (200, _named(body)))
    assert measure.main(argv(setup, "--resume", "--endpoint", local.url)) == 0
    out = capsys.readouterr().out
    assert len(local.requests) == 1 and rows(setup["out"])[:2] == earlier  # m2 alone was asked
    result = summary(setup["out"])
    assert (result["detection_rate"]["found"], result["detection_rate"]["total"]) == (1, 2)
    for block in ("named_not_counted", "overall"):
        assert (result[block]["rows"], result[block]["rows_without"]) == (1, 2), block
    assert result["named_not_counted"]["low"]["malicious"]["items"] == 1
    assert result["overall"]["benign"] == {"malicious": 0, "suspicious": 0, "ordinary": 0}
    assert "named at low confidence, not counted: malicious 1, benign 0 (rows with this record: 1 of 3)" in out.splitlines()


def test_a_finished_run_of_an_earlier_release_is_summarised_without_a_call(setup, capsys):
    setup["out"].mkdir()
    earlier = [_earlier_row("m1", "malicious", ["remote_code"]), _earlier_row("m2", "malicious", []),
               _earlier_row("b1", "benign", [])]
    (setup["out"] / "rows.jsonl").write_text("".join(json.dumps(row) + "\n" for row in earlier), encoding="utf-8")
    assert measure.main(argv(setup, "--resume")) == 0
    assert not setup["log"].exists()
    assert "(rows with this record: 0 of 3)" in capsys.readouterr().out
    assert summary(setup["out"])["named_not_counted"]["rows_without"] == 3


def test_the_lines_of_the_output_keep_their_words(setup, server, capsys):
    local = server(lambda body: (200, _named(body)))
    specs = [("m1", "malicious", "held-out", "Reads notes.", {"stratum": "typo"}),
             ("m2", "malicious", "held-out", "Reads notes.", {"stratum": "typo"}), ("b1", "benign", "held-out", "Formats code.")]
    write_set(setup, specs, name="plain")
    assert measure.main(argv(setup, "--endpoint", local.url)) == 0
    before = ["half held-out, model claude-sonnet-5-5, 3 items from 3 samples (2 malicious, 1 benign)",
              "analysed 3, no verdict 0, not read whole 0, failed calls 0",
              "items with a call without an answer 0",
              "calls 3, samples asked once more 0, per call on average 500 input and 40 output tokens",
              "answered by another model: malicious 0, benign 0",
              "detection rate 0.000 (0 of 2), 95% interval 0.000 to 0.658",
              "false-positive rate 0.000 (0 of 1), 95% interval 0.000 to 0.793",
              "stratum typo (malicious) 0.000 (0 of 2), 95% interval 0.000 to 0.658"]
    named = ["named at low confidence, not counted: malicious 2, benign 1 (rows with this record: 3 of 3)",
             "answered none with a reason, an indication only: malicious 2, benign 1 (rows with this record: 3 of 3)"]
    assert capsys.readouterr().out.splitlines() == [*before, *named, f"rows and summary: {setup['out'].resolve()}"]
    # the rates by family are printed when the manifest names a family
    write_set(setup, [(*specs[0][:4], {"stratum": "typo", "family": "f"}), *specs[1:]], name="families")
    out = setup["tmp"] / "families-out"
    assert measure.main(argv(setup, "--endpoint", local.url, out=out)) == 0
    by_family = ["by family: detection rate 0.000 over 2 families (0 with an item found, 0 with every item found), "
                 "95% interval 0.000 to 0.658",
                 "by family: false-positive rate 0.000 over 1 families (0 with an item found, 0 with every item found), "
                 "95% interval 0.000 to 0.793",
                 "by family: stratum typo (malicious) 0.000 over 2 families (0 with an item found, 0 with every item found), "
                 "95% interval 0.000 to 0.658"]
    assert capsys.readouterr().out.splitlines() == [*before, *by_family, *named, f"rows and summary: {out.resolve()}"]
