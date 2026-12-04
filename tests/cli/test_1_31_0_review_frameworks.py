"""Engine 1.31.0, the review of the framework-code reader (P6-13, findings F1 to F10), through the command: the time limit inside
one file, the notices and errors a finding's fix gives, the lock and the items. Every repository is made by the test; hosts are
reserved and packages fictitious."""
from __future__ import annotations

from conftest import scan_json
from deadline_clock import Clock

from spellwarden_scan import codeservers
from spellwarden_cli import run

PACKAGE_JSON = '{"name": "sw-fixture", "dependencies": {"@openai/agents": "^0.3.0"}}\n'
PYPROJECT = '[project]\nname = "sw-fixture"\nversion = "0.1.0"\ndependencies = ["openai-agents>=0.26"]\n'


def test_f1_the_time_limit_stops_a_slow_file_while_it_is_read(make_repo, tmp_path, monkeypatch, run_cli):
    # a file with no call, whose reading took seconds to hours before F1 while the clock was read three times in it
    deep = 'import { MCPServerStdio } from "@openai/agents";\nfunction f(x) {' + "{" * 400 + "return x;" * 400 + "}" * 400 + "}\n"
    clock = Clock()
    monkeypatch.setattr(run, "CLOCK", clock)
    real = codeservers.read_source

    def slow(path, content, **options):
        if path == "deep.js":
            clock.expire_after = clock.reads + 3  # the limit passes after three more reads of the clock, as a slow file does
        return real(path, content, **options)

    monkeypatch.setattr(codeservers, "read_source", slow)
    repo = make_repo(tmp_path / "repo", {"package.json": PACKAGE_JSON, "deep.js": deep})
    code, report, _, err = scan_json(run_cli, repo, None, "--time-limit", "60")
    assert code == 2, err
    errors = [(error["code"], error["path"]) for error in report["errors"]]
    assert ("time_limit", "deep.js") in errors, errors
