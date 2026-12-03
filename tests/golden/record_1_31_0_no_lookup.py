"""Engine 1.31.0 (spec 10, claim A1; decision PA16): the JSON report of a directory that holds every manifest format the lookup
reads and two server launches, written by scanner 1.30.0, with only the scanner version and the rules version set to this
release's. tests/cli/test_dependency_phase.py scans the same files with this scanner and no lookup option and wants these bytes:
without `--osv` and `--osv-db` nothing of P6-8 runs.

Recorded once, from 1.30.0's engine and command source, with this tree's interpreter and dependencies:

    git archive v1.30.0 src | tar -x -C ~/work/spellwarden/.worktrees/tmp-1-30-0
    uv run --locked python tests/golden/record_1_31_0_no_lookup.py ~/work/spellwarden/.worktrees/tmp-1-30-0/src

The files are fictitious (`sw-fixture-*`, `example.com`) and name no agent framework, so 1.31.0's reading of framework code reads
nothing here either. The scan root is a plain directory (no git), so the file set is the directory walk."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

GOLDEN = Path(__file__).resolve().parent / "1.31.0" / "no-lookup.json"
AS_OF = "2026-12-03"
FILES = {
    "package-lock.json": json.dumps({"name": "sw-fixture-app", "lockfileVersion": 3, "packages": {
        "": {"name": "sw-fixture-app"}, "node_modules/sw-fixture-left": {"version": "1.2.0"}}}, indent=2) + "\n",
    "web/yarn.lock": "# yarn lockfile v1\n\nsw-fixture-left@^1.2.0:\n  version \"1.2.0\"\n",
    "web/pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  sw-fixture-left@1.2.0:\n    resolution: {integrity: x}\n",
    "py/requirements.txt": "sw-fixture-py==1.0\nsw-fixture-loose\n",
    "py/pyproject.toml": "[project]\nname = \"sw-fixture-py-app\"\ndependencies = [\"sw-fixture-py==1.0\"]\n",
    "uvapp/uv.lock": "version = 1\n\n[[package]]\nname = \"sw-fixture-py\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
    "poetryapp/poetry.lock": "[[package]]\nname = \"sw-fixture-py\"\nversion = \"1.0\"\n",
    "pipenvapp/Pipfile.lock": json.dumps({"default": {"sw-fixture-py": {"version": "==1.0"}}, "develop": {}}, indent=2) + "\n",
    ".mcp.json": json.dumps({"mcpServers": {
        "left": {"command": "npx", "args": ["-y", "sw-fixture-left@1.2.0"]},
        "loose": {"command": "uvx", "args": ["sw-fixture-loose"]},
        "remote": {"url": "http://api.example.com/mcp"}}}, indent=2) + "\n",
}


def write_files(root: Path) -> Path:
    for relative, text in FILES.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    return root


def as_current(text: str, scanner: str, rules: str) -> str:
    """The report with its `scanner_version` and `rules_version` set to `scanner` and `rules`."""
    document = json.loads(text)
    document["scanner_version"], document["rules_version"] = scanner, rules
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def main(argv: list[str]) -> int:
    source = argv[0]
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
    from spellwarden_scan import RULES_VERSION, __version__

    with tempfile.TemporaryDirectory() as tmp:
        root = write_files(Path(tmp) / "repo")
        environment = {key: value for key, value in os.environ.items() if not key.startswith(("SPELLWARDEN_", "GITHUB_", "CI"))}
        environment["PYTHONPATH"] = source
        run = subprocess.run([sys.executable, "-m", "spellwarden_cli", "scan", str(root), "--format", "json", "--no-telemetry",
                              "--as-of", AS_OF], capture_output=True, env=environment, check=False)
    report = json.loads(run.stdout)
    assert report["scanner_version"] == "1.30.0", report["scanner_version"]
    GOLDEN.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN.write_bytes(as_current(run.stdout.decode("utf-8"), __version__, RULES_VERSION).encode("utf-8"))
    print(f"recorded {GOLDEN.name}: exit {run.returncode}, {len(report['findings'])} findings")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
