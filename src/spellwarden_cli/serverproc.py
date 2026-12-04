"""Starting an MCP server and reading its lines (engine 1.31.0 spec 4.4, 6.5, 6.7): the one module of `spellwarden guard` and
`spellwarden lock --approve` that imports `subprocess` (tests/test_network_boundary.py, `SUBPROCESS_MODULES`). It imports no
network module, directly or through another module of the command (claim S5)."""
from __future__ import annotations

import contextlib
import ctypes
import signal
import subprocess
import sys
from collections.abc import Mapping, Sequence

CHUNK = 65536
EOF = "eof"
OVERSIZE = "oversize"
_WINDOWS = sys.platform == "win32"
_FORWARDED = ("SIGTERM", "SIGINT", "SIGHUP")


# Windows job objects (1.31.0 review m6), through ctypes: no new dependency. The structures of winnt.h, built from ctypes
# types only so that their size is checked on every platform (tests/cli/test_serverproc.py).
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
CREATE_SUSPENDED = 0x00000004


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_uint32), ("SchedulingClass", ctypes.c_uint32)]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                                     "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class ExtendedLimitInformation(ctypes.Structure):
    """JOBOBJECT_EXTENDED_LIMIT_INFORMATION."""
    _fields_ = [("BasicLimitInformation", _BasicLimitInformation), ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _Job:
    """A job object handle that kills every process in it when it is closed: when this process ends, however it ends (the
    handle is never inherited), or when the server's `Popen` object is collected after the server exited."""

    def __init__(self, kernel32, handle: int) -> None:
        self._kernel32, self.handle = kernel32, handle

    def close(self) -> None:
        if self.handle:
            handle, self.handle = self.handle, 0
            self._kernel32.CloseHandle(ctypes.c_void_p(handle))

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()


def _kill_on_close_job():
    """A new job object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and kernel32, or None when Windows refuses one (the guard then
    runs the server as before)."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.CreateJobObjectW.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p)
    kernel32.SetInformationJobObject.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    kernel32.AssignProcessToJobObject.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel32.CreateJobObjectW(None, None)
    if not handle:
        return None
    job = _Job(kernel32, handle)
    info = ExtendedLimitInformation()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(ctypes.c_void_p(handle), JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                                            ctypes.byref(info), ctypes.sizeof(info)):
        job.close()
        return None
    return job


def _start_in_job(popen) -> subprocess.Popen:
    """Windows (review m6): start the server suspended, put it in a kill-on-close job before it runs a single instruction (so
    every process it starts is in the job too), then resume it. A guard killed outright (the TypeScript SDK's client calls
    TerminateProcess on it) closes the job's last handle, and Windows ends the server and its children. When no job can be
    made or the server cannot be put in it, the server runs as before; when it cannot be resumed it is killed and the start
    fails (OSError)."""
    job = _kill_on_close_job()
    if job is None:
        return popen(0)
    process = popen(CREATE_SUSPENDED)
    handle = ctypes.c_void_p(int(process._handle))  # noqa: SLF001 (Popen keeps the process handle there on Windows)
    assigned = bool(job._kernel32.AssignProcessToJobObject(ctypes.c_void_p(job.handle), handle))  # noqa: SLF001
    ntdll = ctypes.WinDLL("ntdll")  # type: ignore[attr-defined]
    ntdll.NtResumeProcess.argtypes = (ctypes.c_void_p,)
    if ntdll.NtResumeProcess(handle) != 0:
        with contextlib.suppress(OSError):
            process.kill()
        process.wait()
        job.close()
        raise OSError("the server was started suspended and could not be resumed")
    if assigned:
        process.spellwarden_job = job  # held as long as the process object: closed when this process ends
    else:
        job.close()
    return process


def start(argv: Sequence[str], *, env: Mapping[str, str] | None, cwd: str | None, capture_stderr: bool) -> subprocess.Popen:
    """Start `argv` (an argument list, never through a shell) with stdin and stdout as unbuffered pipes. `env` None passes this
    process's environment unchanged; `cwd` None keeps its working directory; stderr is inherited, or a pipe when
    `capture_stderr`. Raises OSError when the command cannot be started. On Windows a `.cmd` or `.bat` launcher is not found
    by its name (CreateProcess): such a server is configured as `cmd /c npx ...`, as the clients require; and the server runs
    in a job object that ends it when this process ends (`_start_in_job`, review m6)."""
    def popen(creationflags: int) -> subprocess.Popen:
        return subprocess.Popen(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE if capture_stderr else None, env=None if env is None else dict(env),
                                cwd=cwd, bufsize=0, creationflags=creationflags)

    try:
        return _start_in_job(popen) if _WINDOWS else popen(0)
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


def exit_code(returncode: int, *, windows: bool = _WINDOWS) -> int:
    """The guard's exit code for a server's return code: the code itself, or `128 + n` for a POSIX signal `n` (spec 6.7). On
    Windows a code above 2**31 - 1 (an NTSTATUS such as 0xC000013A) is passed as its signed 32-bit value, which `sys.exit` can
    pass there and the OS reports as the same unsigned code (review m6)."""
    if returncode < 0:
        return 128 - returncode
    return returncode - 2**32 if windows and returncode > 0x7FFFFFFF else returncode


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
