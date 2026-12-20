"""Helpers of the AgentCore export tests (engine 1.41.0): the generated planner loaded as a module, run in process with its output
captured, and small builders for tool lists, plans and pages."""
from __future__ import annotations

import dataclasses
import io
import json
import types
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from spellwarden_scan.exports.agentcore import PLANNER_PATH, agentcore_files
from spellwarden_scan.packs import baseline_pack

ARN = "arn:aws:bedrock-agentcore:eu-central-1:123456789012:gateway/demo-gw-1234567890"
OTHER_ARN = "arn:aws:bedrock-agentcore:eu-central-1:123456789012:gateway/other-gw-0987654321"
BUILT = "2026-12-20T10:00:00Z"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "agentcore"
MIXED = json.loads((FIXTURES / "tools-mixed.json").read_text(encoding="utf-8"))
MIXED_NAMES = [tool["name"] for tool in MIXED["tools"]]
MIXED_DENIED = sorted([
    "db___DROP", "Db___PurgeCache", "Db___drop_table", "Db___list-reset", "Db___reset_", "Db___resetter",
    "Db___x___delete", "Docs___DeleteAll", "Docs___Remove-Item", "Docs___delete_page", "Docs___forceful", "Docs___get_force_flag",
    "Mixed___Destroyer", "Mixed___read_wipe_data", "Mixed___tErMiNaTe_now", "Mixed___truncate", "Mixed___wiped", "delete_top",
])


def pack_with(**more):
    return dataclasses.replace(baseline_pack(), **more)


def pack_without_gw_006():
    pack = baseline_pack()
    return dataclasses.replace(pack, rules=tuple((i, i != "SW-GW-006" and on) for i, on in pack.rules))


def planner_source(doc=None) -> str:
    return agentcore_files(doc or baseline_pack(), built_at=BUILT)[PLANNER_PATH].decode("ascii")


def load_planner(doc=None) -> types.ModuleType:
    module = types.ModuleType("spellwarden_agentcore")
    module.__file__ = "spellwarden_agentcore.py"
    exec(compile(planner_source(doc), "spellwarden_agentcore.py", "exec"), module.__dict__)
    return module


def run(module, *argv: str) -> tuple[int, str, str]:
    """`(exit code, stdout, stderr)` of one run of the planner's `main`; a `plan` given no last plan says that it is the first."""
    if argv[0] == "plan" and "--previous" not in argv and "--first-plan" not in argv:
        argv = (*argv, "--first-plan")
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = module.main(list(argv))
        except SystemExit as stop:  # argparse
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def tools_file(path: Path, names, pages: int = 1) -> Path:
    """A tools file as `fetch` writes it (`pages` is ignored) or, with `pages` above 1, an array of that many pages."""
    tools = [{"name": name, "description": "does something"} for name in names]
    if pages <= 1:
        path.write_text(json.dumps({"tools": tools}), encoding="utf-8")
    else:
        size = -(-len(tools) // pages)
        answers = [{"jsonrpc": "2.0", "id": n + 1, "result": {"tools": tools[n * size:(n + 1) * size],
                                                              **({"nextCursor": f"c{n}"} if n < pages - 1 else {})}} for n in range(pages)]
        path.write_text(json.dumps(answers), encoding="utf-8")
    return path


def plan(module, tmp_path: Path, names, *extra: str, arn: str = ARN, out: str = "out", tools: str = "tools.json"):
    """Run `plan` on `names`; the plan folder is `tmp_path / out`."""
    tools_file(tmp_path / tools, names)
    return run(module, "plan", "--gateway-arn", arn, "--tools", str(tmp_path / tools), "--out", str(tmp_path / out), *extra)


def written(folder: Path) -> dict:
    return json.loads((folder / "plan.json").read_text(encoding="ascii"))
