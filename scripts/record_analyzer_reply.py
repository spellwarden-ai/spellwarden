"""Records what a real model answers about the fixture MCP server of `tests/fixtures/analyzer/invoice_server.json`, for the test
of the README's local recipe. Development only: not part of the wheel, never run by `make check` or CI.

    uv run --locked python scripts/record_analyzer_reply.py [--endpoint URL] [--model NAME] [--out FILE]

It runs `spellwarden scan --analyze --probe` on a repository that holds one `.mcp.json` only, with the MCP server replaced by the
fixture (no connection but the one to the endpoint), and writes the endpoint's answers as they came, one or two, with the hash
of the prompt and what the report said. `tests/cli/test_readme_local_model.py` replays the file, and fails when the prompt has
changed since: record again then. The content is the fixture's own text, so the file holds nothing private."""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests" / "cli"), str(ROOT / "tests")]
OUT = ROOT / "tests" / "fixtures" / "analyzer" / "gpt-oss-20b.recorded.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434/v1")
    parser.add_argument("--model", default="gpt-oss-20b-64k")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)

    from analyzer_repo import FILES, prompt_sha256, wire

    from spellwarden_cli import model_client
    from spellwarden_cli.main import main as spellwarden

    bodies: list[dict] = []
    users: list[str] = []
    read, complete = model_client.answer_text, model_client.ModelClient.complete

    def keep_body(body: bytes):
        bodies.append(json.loads(body))
        return read(body)

    def keep_prompt(self, system: str, user: str, **more):
        users.append(f"{system}\n{user}")
        return complete(self, system, user, **more)

    model_client.answer_text, model_client.ModelClient.complete = keep_body, keep_prompt
    wire(setattr)
    os.environ.pop("SPELLWARDEN_MODEL_KEY", None)
    with tempfile.TemporaryDirectory() as directory:
        repo, report = Path(directory) / "repo", Path(directory) / "report.json"
        repo.mkdir()
        (repo / ".mcp.json").write_text(FILES[".mcp.json"], encoding="utf-8")
        spellwarden(["scan", str(repo), "--no-telemetry", "--quiet", "--probe", "--analyze", "--model-endpoint", args.endpoint,
                     "--model", args.model, "--format", "json", "--output", str(report)])
        (entry,) = json.loads(report.read_text(encoding="utf-8"))["analysis"]
    if not bodies:
        print(f"no answer to record: {entry.get('endpoint')}", file=sys.stderr)
        return 1
    nonces = [re.findall(r"The nonce is ([0-9a-f]+)\.", user)[-1] for user in users]
    issues = [category["id"] for category in entry["categories"] if category["verdict"] == "issue"]
    recorded = {"model": args.model, "recorded_on": datetime.date.today().isoformat(), "prompt_sha256": prompt_sha256(users[0]),
                "expected": {"status": entry["status"], "reason": entry.get("reason"), "issues": issues},
                "nonces": nonces, "answers": bodies}
    args.out.write_text(json.dumps(recorded, indent=1, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"{entry['status']} {entry.get('reason') or ''} issues: {', '.join(issues) or 'none'}; wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
