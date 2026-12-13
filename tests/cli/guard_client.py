"""A fake MCP client for the tests of `spellwarden guard` and `lock --approve` (engine 1.31.0 spec 11, B1 to B14): it starts a
process with pipes (the guard, or a fixture server alone), writes JSON-RPC lines to it and reads what comes back with a time-out
on every read, so a failing test fails instead of hanging. Also the fixture paths and `approved_lock`, which writes a lock with
one pin approving a list of tools, as `lock --approve` would."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

from spellwarden_scan import ProbeResult, mcp_entries, pins, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable
SERVER = str(ROOT / "tests" / "fixtures" / "gateways" / "server.py")
MISBEHAVING = str(ROOT / "tests" / "fixtures" / "guard" / "misbehaving.py")
SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
TIMEOUT = 20 * SPEED_FACTOR
# The guard as a process, without the console entry point: `spellwarden_cli.guard.main` reads the words after the program.
GUARD = [PY, "-c", "import sys; from spellwarden_cli.guard import main; sys.exit(main(sys.argv[1:]))"]
INITIALIZE = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "guard-test-client", "version": "1"}}
_EOF = object()


def guard_argv(item: str, *, lock: Path | str | None = None, command: list[str]) -> list[str]:
    words = [*GUARD, "--item", item]
    if lock is not None:
        words += ["--lock", str(lock)]
    return [*words, "--", *command]


def _module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def server_module():
    return _module("guard_gateway_fixture_server", SERVER)


def misbehaving_module():
    return _module("guard_misbehaving_fixture", MISBEHAVING)


def approved_lock(path: Path, item: str, tools, *, instructions: str | None = None, fmt: int = 2) -> Path:
    """Write at `path` a lock of version 1 holding one `mcp-tools` pin of `item` that approves `tools` (MCP tool objects) and
    `instructions`, read uncut as the guard reads them, with each whole definition's hash; `fmt` 1 writes the kind hashes only,
    as `lock --probe` does."""
    probe = ProbeResult(reachable=True, initialize={}, instructions=instructions, tools_source="probe", tools_complete=True,
                        tools=tuple(mcp_entries.tool_info(tool, NO_CAPS) for tool in tools))
    pin = pins.approved_pin_item(item, toolhash.listing_of(probe), definitions={"tools": pins.definition_pairs("tools", tools)})
    if fmt == 1:
        pin = {"kind": "mcp-tools", "path": item, "format": 1, "kinds": pin["kinds"]}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"lock_version": 1, "items": [pin]}, indent=2) + "\n", encoding="utf-8")
    return path


class _Client:
    """Lines from `reader` go into a bounded queue (a slow test applies back-pressure); messages go to `writer`."""

    def __init__(self, *, writer, reader) -> None:
        self.writer = writer
        self.lines: queue.Queue = queue.Queue(maxsize=64)
        self.next_id = 0
        self.notifications: list[dict] = []
        threading.Thread(target=self._read, args=(reader,), daemon=True).start()

    def _read(self, reader) -> None:
        with contextlib.suppress(OSError, ValueError):
            for data in reader:
                self.lines.put(data)
        self.lines.put(_EOF)

    def send_bytes(self, data: bytes) -> None:
        self.writer.write(data)
        self.writer.flush()

    def send(self, message: dict) -> None:
        self.send_bytes((json.dumps(message) + "\n").encode("utf-8"))

    def line(self, timeout: float = TIMEOUT) -> bytes:
        try:
            item = self.lines.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError(f"no line within {timeout} seconds") from None
        if item is _EOF:
            self.lines.put(_EOF)
            raise AssertionError("the output ended")
        return item

    def message(self, timeout: float = TIMEOUT) -> dict:
        return json.loads(self.line(timeout))

    def request(self, method: str, params: dict | None = None) -> dict:
        """Send a request with the next integer id and return the response with that id; messages read before it that are
        not that response are kept in `notifications`."""
        self.next_id += 1
        ident = self.next_id
        self.send({"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}})
        while True:
            message = self.message()
            if message.get("id") == ident and ("result" in message or "error" in message):
                return message
            self.notifications.append(message)

    def initialize(self) -> dict:
        answer = self.request("initialize", INITIALIZE)
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return answer

    def tool_names(self) -> list[str]:
        return [tool["name"] for tool in self.request("tools/list")["result"]["tools"]]

    def expect_end(self, timeout: float = TIMEOUT) -> None:
        try:
            item = self.lines.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError(f"the output did not end within {timeout} seconds") from None
        assert item is _EOF, item


class GuardClient(_Client):
    """A process (`argv`) with pipes for stdin, stdout and stderr."""

    def __init__(self, argv: list[str], *, cwd, env: dict | None = None) -> None:
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        cwd=str(cwd), env=env)
        self._stderr: list[str] = []
        self._stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._stderr_thread.start()
        super().__init__(writer=self.process.stdin, reader=self.process.stdout)

    def _read_stderr(self) -> None:
        for data in self.process.stderr:
            self._stderr.append(data.decode("utf-8", "replace"))

    def close(self, timeout: float = TIMEOUT) -> int:
        """Close the process's stdin (the client goes away) and return its exit code."""
        with contextlib.suppress(OSError, ValueError):
            self.process.stdin.close()
        code = self.process.wait(timeout=timeout)
        self._stderr_thread.join(timeout)
        return code

    @property
    def stderr(self) -> str:
        return "".join(self._stderr)


class InProcessGuard(_Client):
    """`guard.session` run in a thread of this process, with pipes for its stdin and stdout (claims B9 and B11): a test can
    count this process's threads and replace a function the guard calls. Signals are not forwarded (not the main thread)."""

    def __init__(self, args, *, cwd, state=None, now=None) -> None:
        from spellwarden_cli import guard

        guard_in, client_out = os.pipe()
        client_in, guard_out = os.pipe()
        self._guard_stdin = open(guard_in, "rb")
        guard_stdout = open(guard_out, "wb")
        self._stderr_stream = io.StringIO()
        self.code: int | None = None

        def run() -> None:
            self.code = guard.session(args, stdin=self._guard_stdin, stdout=guard_stdout, stderr=self._stderr_stream,
                                      cwd=str(cwd), state=state, now=now)

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        super().__init__(writer=open(client_out, "wb"), reader=open(client_in, "rb"))

    def close(self, timeout: float = TIMEOUT) -> int:
        """Close the guard's stdin (the client goes away), wait for the session and return its exit code."""
        with contextlib.suppress(OSError, ValueError):
            self.writer.close()
        self.thread.join(timeout)
        assert not self.thread.is_alive(), "the guard's session did not end"
        self._guard_stdin.close()
        return self.code

    @property
    def stderr(self) -> str:
        return self._stderr_stream.getvalue()
