"""What `spellwarden guard` adds (engine 1.31.0 spec 10, README "`spellwarden guard`"): the median of 20 starts of the fixture
MCP server through the guard and without it, from starting the process to reading its `initialize` answer, and the median of
20 reads of a 1 MiB tool result through the guard and without it. The guard is started as users start it, through the
`spellwarden` console script beside this interpreter. Run by hand, never by pytest:

    uv run --locked python tests/guard_timing.py

It prints the two numbers and the README sentence that states them."""
from __future__ import annotations

import json
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

from spellwarden_scan import ProbeResult, mcp_entries, pins, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "tests" / "fixtures" / "gateways" / "server.py"
MISBEHAVING = ROOT / "tests" / "fixtures" / "guard" / "misbehaving.py"
ITEM = ".mcp.json#fixture"
RUNS = 20
INITIALIZE = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                     "clientInfo": {"name": "guard-timing", "version": "1"}}}) + "\n").encode("utf-8")
CALL = (json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "read_order", "arguments": {"id": "7"}}}) + "\n").encode("utf-8")


def write_lock(directory: Path) -> Path:
    tools = json.loads(json.dumps(__import__("runpy").run_path(str(SERVER))["TOOLS"]))
    probe = ProbeResult(reachable=True, initialize={}, tools_source="probe", tools_complete=True,
                        tools=tuple(mcp_entries.tool_info(tool, NO_CAPS) for tool in tools))
    path = directory / ".spellwarden" / "lock.json"
    path.parent.mkdir(parents=True)
    pin = pins.approved_pin_item(ITEM, toolhash.listing_of(probe), definitions={"tools": pins.definition_pairs("tools", tools)})
    path.write_text(json.dumps({"lock_version": 1, "items": [pin]}), encoding="utf-8")
    return path


def guarded(lock: Path, command: list[str]) -> list[str]:
    script = shutil.which("spellwarden", path=str(Path(sys.executable).parent))
    if script is None:
        raise SystemExit("no spellwarden console script beside this interpreter: run uv sync --locked first")
    return [script, "guard", "--item", ITEM, "--lock", str(lock), "--", *command]


def until_initialized(argv: list[str], cwd: Path) -> float:
    started = time.perf_counter()
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=cwd)
    process.stdin.write(INITIALIZE)
    process.stdin.flush()
    process.stdout.readline()
    elapsed = time.perf_counter() - started
    process.stdin.close()
    process.wait(timeout=60)
    return elapsed


def one_result(argv: list[str], cwd: Path) -> float:
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=cwd)
    process.stdin.write(INITIALIZE)
    process.stdin.flush()
    process.stdout.readline()
    started = time.perf_counter()
    process.stdin.write(CALL)
    process.stdin.flush()
    process.stdout.readline()
    elapsed = time.perf_counter() - started
    process.stdin.close()
    process.wait(timeout=60)
    return elapsed


def median_ms(measure, argv: list[str], cwd: Path) -> float:
    return statistics.median(measure(argv, cwd) for _ in range(RUNS)) * 1000


def machine() -> str:
    text = f"{platform.system()} {platform.release()} on {platform.machine()}"
    return " ".join(text.replace(",", " ").replace("(", " ").replace(")", " ").split())


def main() -> int:
    with tempfile.TemporaryDirectory() as scratch:
        cwd = Path(scratch)
        lock = write_lock(cwd)
        server = [sys.executable, "-I", str(SERVER), "--stdio"]
        big = [sys.executable, "-I", str(MISBEHAVING), "--result-bytes", str(2**20)]
        start_with, start_without = median_ms(until_initialized, guarded(lock, server), cwd), median_ms(until_initialized, server, cwd)
        result_with, result_without = median_ms(one_result, guarded(lock, big), cwd), median_ms(one_result, big, cwd)
    added_start, added_result = max(0, round(start_with - start_without)), max(0, round(result_with - result_without))
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    print(f"start: {added_start} ms added (through the guard {start_with:.0f} ms, without it {start_without:.0f} ms)")
    print(f"1 MiB tool result: {added_result} ms added (through the guard {result_with:.0f} ms, without it {result_without:.0f} ms)")
    print(f"README: Measured with `tests/guard_timing.py`, the guard adds about {added_start} ms to a server's start (median of "
          f"{RUNS} starts of the fixture server, Python {version}, on {machine()}, measured on {date.today().isoformat()}) and "
          f"about {added_result} ms to a 1 MiB tool result.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
