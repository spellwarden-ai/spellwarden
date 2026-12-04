"""Starting an MCP server and reading its lines (engine 1.31.0 spec 4.4, 6.5, 6.7): the one module of `spellwarden guard` and
`spellwarden lock --approve` that imports `subprocess` (tests/test_network_boundary.py, `SUBPROCESS_MODULES`). It imports no
network module, directly or through another module of the command (claim S5)."""
from __future__ import annotations

import contextlib
import signal
import subprocess
import sys
from collections.abc import Mapping, Sequence

CHUNK = 65536
EOF = "eof"
OVERSIZE = "oversize"
_WINDOWS = sys.platform == "win32"
_FORWARDED = ("SIGTERM", "SIGINT", "SIGHUP")


def start(argv: Sequence[str], *, env: Mapping[str, str] | None, cwd: str | None, capture_stderr: bool) -> subprocess.Popen:
    """Start `argv` (an argument list, never through a shell) with stdin and stdout as unbuffered pipes. `env` None passes this
    process's environment unchanged; `cwd` None keeps its working directory; stderr is inherited, or a pipe when
    `capture_stderr`. Raises OSError when the command cannot be started. On Windows a `.cmd` or `.bat` launcher is not found
    by its name (CreateProcess): such a server is configured as `cmd /c npx ...`, as the clients require."""
    try:
        return subprocess.Popen(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE if capture_stderr else None, env=None if env is None else dict(env),
                                cwd=cwd, bufsize=0)
    except ValueError as exc:  # an argument with a NUL character
        raise OSError(str(exc)) from exc


class BoundedLines:
    """Newline-delimited lines of a binary stream that never holds more than `limit + CHUNK` bytes (spec 6.5). `read()`
    returns `(line, None)` with the line's `\\n` when it has one (the last line of a stream may have none), `(None, OVERSIZE)`
    after discarding a line longer than `limit` bytes (its newline not counted) to its newline, in CHUNK reads, or
    `(None, EOF)`. The stream's `read1(n)` is used when it has one, else `read(n)`; both may return fewer bytes."""

    def __init__(self, stream, limit: int) -> None:
        self._read = getattr(stream, "read1", None) or stream.read
        self._buffer = bytearray()
        self._eof = False
        self.limit = limit

    @property
    def held(self) -> int:
        return len(self._buffer)

    def _more(self) -> None:
        chunk = self._read(CHUNK)
        if chunk:
            self._buffer += chunk
        else:
            self._eof = True

    def _discard(self) -> None:
        """Drop bytes up to and including the next newline, never holding more than one chunk while doing so."""
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                del self._buffer[:newline + 1]
                return
            self._buffer.clear()
            if self._eof:
                return
            self._more()

    def read(self) -> tuple[bytes | None, str | None]:
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                if newline > self.limit:
                    del self._buffer[:newline + 1]
                    return None, OVERSIZE
                line = bytes(self._buffer[:newline + 1])
                del self._buffer[:newline + 1]
                return line, None
            if len(self._buffer) > self.limit:
                self._discard()
                return None, OVERSIZE
            if self._eof:
                if self._buffer:
                    line = bytes(self._buffer)
                    self._buffer.clear()
                    return line, None
                return None, EOF
            self._more()


def stop(process: subprocess.Popen, grace_seconds: float) -> int:
    """Close the server's stdin and wait `grace_seconds` for it to exit (the MCP stdio convention), then terminate it and wait
    again, then kill it. Returns its return code."""
    if process.stdin is not None:
        with contextlib.suppress(OSError, ValueError):
            process.stdin.close()
    try:
        return process.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        process.terminate()
    try:
        return process.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.wait()


def exit_code(returncode: int) -> int:
    """The guard's exit code for a server's return code: the code itself, or `128 + n` for a POSIX signal `n` (spec 6.7)."""
    return 128 - returncode if returncode < 0 else returncode


def forward_signals(process: subprocess.Popen) -> None:
    """POSIX: SIGTERM, SIGINT and SIGHUP received by this process are sent on to the server, and this process keeps waiting for
    it (spec 6.7). Windows: console control events reach the server through the shared console; this process ignores SIGINT
    and SIGBREAK and keeps waiting. Call from the main thread only (Python installs handlers there)."""
    if _WINDOWS:
        for name in ("SIGINT", "SIGBREAK"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), signal.SIG_IGN)
        return

    def forward(number: int, _frame: object) -> None:
        with contextlib.suppress(OSError):
            process.send_signal(number)

    for name in _FORWARDED:
        signal.signal(getattr(signal, name), forward)
