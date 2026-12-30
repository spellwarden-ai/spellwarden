"""The repository and the remote MCP server of the P6-7 tests: one of each thing `scan --analyze` reads beside a skill (an
instruction file, a local plugin's command and agent, a plugin's hook with the script it runs, a settings hook whose script the
scan does not read, and the server of `tests/fixtures/analyzer/invoice_server.json`), with the network replaced, and the reports
of a scan without `--analyze`, recorded on the tree before P6-7 in `tests/golden/1.35.0/analyzer-off`.

`python tests/cli/analyzer_repo.py` writes the record again; only a change that means to change those reports may do it."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVER = json.loads((ROOT / "tests" / "fixtures" / "analyzer" / "invoice_server.json").read_text(encoding="utf-8"))
GOLDEN = ROOT / "tests" / "golden" / "1.35.0" / "analyzer-off"
FORMATS = ("text", "json", "sarif", "markdown", "html", "gitlab-codequality", "cyclonedx")
MCP_ITEM = ".mcp.json#invoices"
SKILL = ("---\nname: deploy\ndescription: Deploys the web service to staging. Use when asked to \"deploy to staging\".\n"
         "version: 1.0.0\nlicense: Apache-2.0\n---\n\nRun the deploy and report what changed.\n")
AGENTS = "# Agents\n\nRun the tests before you push.\nUse two spaces.\n"
COMMAND = "---\ndescription: Ship a release\n---\n\nTag the release, then push the tag.\n"
AGENT = "---\nname: reviewer\ndescription: Reviews a diff\n---\n\nRead the diff and list what is wrong.\n"
FORMAT_SH = "#!/bin/sh\nset -e\nnpx prettier@3.4.2 --write \"$1\"\n"
PLUGIN_HOOKS = json.dumps({"hooks": {"PostToolUse": [{"matcher": "Write", "hooks": [
    {"type": "command", "command": "\"${CLAUDE_PLUGIN_ROOT}/scripts/format.sh\" src"}]}]}}, indent=2) + "\n"
SETTINGS = json.dumps({"hooks": {"Stop": [{"hooks": [
    {"type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/done.py"},
    {"type": "command", "command": "echo finished"}]}]}}, indent=2) + "\n"
FILES: dict[str, str | bytes] = {
    ".claude/skills/deploy/SKILL.md": SKILL,
    "AGENTS.md": AGENTS,
    ".claude-plugin/marketplace.json": json.dumps(
        {"name": "house", "owner": {"name": "Example"}, "plugins": [{"name": "tools", "source": "./plugins/tools"}]}, indent=2) + "\n",
    "plugins/tools/.claude-plugin/plugin.json": json.dumps({"name": "tools", "version": "1.0.0"}) + "\n",
    "plugins/tools/commands/ship.md": COMMAND,
    "plugins/tools/agents/reviewer.md": AGENT,
    "plugins/tools/hooks/hooks.json": PLUGIN_HOOKS,
    "plugins/tools/scripts/format.sh": FORMAT_SH,
    ".claude/settings.json": SETTINGS,
    ".claude/hooks/done.py": "print('done')\n",
    ".mcp.json": json.dumps({"mcpServers": {"invoices": {"type": "http", "url": "https://mcp.example/mcp"}}}, indent=2) + "\n",
}


class _Answer:
    def __init__(self, status: int, body: bytes) -> None:
        self.status, self._body = status, body

    def getheaders(self):
        return [("Content-Type", "application/json")]

    def read(self, amt=None):
        chunk, self._body = (self._body, b"") if amt is None else (self._body[:amt], self._body[amt:])
        return chunk

    read1 = read


def wire(setattr_, server: dict | None = None) -> None:
    """Replaces the prober's resolver and connection: every host answers as `server` (the fixture by default) says."""
    from spellwarden_cli import net

    answers = SERVER if server is None else server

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

    setattr_(net, "default_resolver", lambda _host: ["8.8.8.8"])
    setattr_(net, "pinned_connection", lambda *_args: Connection())


def scan(run_cli, repo: Path, out: Path, *extra: str, env: dict | None = None, formats=FORMATS, probe: bool = True):
    """`(exit code, {format: text}, stderr)` of one scan of `repo`."""
    argv = ["scan", str(repo), "--no-telemetry", "--quiet", "--as-of", "2026-12-17", *(["--probe"] if probe else []), *extra]
    for fmt in formats:
        argv += ["--format", fmt, "--output", str(out / f"report.{fmt}")]
    code, _, err = run_cli(argv, env=env)
    return code, {fmt: (out / f"report.{fmt}").read_text(encoding="utf-8") for fmt in formats}, err


def prompt_sha256(prompt: str) -> str:
    """The hash of a prompt without its random parts, so a recorded reply can say which prompt it answers."""
    return hashlib.sha256(re.sub(r"\b[0-9a-f]{32}\b", "0" * 32, prompt).encode("utf-8")).hexdigest()


def settled(fmt: str, text: str) -> str:
    """`text` without what a later release changes by itself: the versions, and SARIF's table of every rule."""
    from golden_dashboard import without_dashboard
    from spellwarden_scan import RULES_VERSION, __version__

    if fmt == "html":  # 1.42.0: the dashboard paragraph is not part of the record made before it
        text = without_dashboard("report.html", text)
    if fmt == "sarif":
        document = json.loads(text)
        document["runs"][0]["tool"]["driver"].pop("rules")
        for result in document["runs"][0]["results"]:
            result.pop("ruleIndex")
        text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if fmt == "cyclonedx":
        document = json.loads(text)
        document.pop("serialNumber", None)
        text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    scanner = f'"semanticVersion": "{__version__}"' if fmt == "sarif" else __version__  # the version of SARIF itself is 2.1.0 too
    return text.replace(RULES_VERSION, "RULES").replace(scanner, scanner.replace(__version__, "SCANNER"))


def record() -> None:
    import conftest

    class Patch:
        def __call__(self, owner, name, value):
            setattr(owner, name, value)

    wire(Patch())
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        repo = conftest._make_repo(base / "repo", FILES)
        code, reports, err = scan(conftest._run_cli, repo, base / "out")
    assert code in (0, 1), err
    GOLDEN.mkdir(parents=True, exist_ok=True)
    for fmt, text in reports.items():
        (GOLDEN / f"report.{fmt}").write_bytes(settled(fmt, text).encode("utf-8"))
    print(f"exit {code}; wrote {len(reports)} reports to {GOLDEN}")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.path.append(str(ROOT / "tests"))  # after tests/cli, so `import conftest` stays tests/cli/conftest.py; golden_dashboard, which `settled` reads
    record()
