"""Engine 1.31.0 spec 4.4, 6.5, 6.7 and claim B8: the one new module that starts a process reads a server's lines with bounded
memory (never more than the limit plus one chunk held), stops a server gently then firmly, and maps a POSIX signal to 128 + n."""
from __future__ import annotations

import sys
import time

import pytest

from spellwarden_cli import serverproc

LIMIT = 16 * 2**20


class Endless:
    """A stream that sends `total` bytes of `x` without a newline, then ends, recording each size asked for and what the
    reader held at each call."""

    def __init__(self, total: int) -> None:
        self.left, self.asked, self.held, self.reader = total, [], [], None

    def read(self, size: int) -> bytes:
        self.asked.append(size)
        if self.reader is not None:
            self.held.append(self.reader.held)
        part = min(size, self.left)
        self.left -= part
        return b"x" * part


class Chunks:
    def __init__(self, *parts: bytes) -> None:
        self.parts = list(parts)

    def read(self, _size: int) -> bytes:
        return self.parts.pop(0) if self.parts else b""


def test_200_mib_without_a_newline_is_oversize_and_never_held_past_the_limit_plus_one_chunk():
    stream = Endless(200 * 2**20)
    lines = serverproc.BoundedLines(stream, LIMIT)
    stream.reader = lines
    assert lines.read() == (None, serverproc.OVERSIZE)
    assert lines.read() == (None, serverproc.EOF)
    assert max(stream.asked) <= serverproc.CHUNK
    assert max(stream.held) <= LIMIT + serverproc.CHUNK and lines.held == 0


def test_lines_keep_their_bytes_across_chunks_and_an_oversize_line_does_not_eat_the_next():
    lines = serverproc.BoundedLines(Chunks(b'{"a":', b' 1}\r\n{"b"', b": 2}\n" + b"y" * 40 + b"\nlast"), 32)
    assert lines.read() == (b'{"a": 1}\r\n', None)
    assert lines.read() == (b'{"b": 2}\n', None)
    assert lines.read() == (None, serverproc.OVERSIZE)
    assert lines.read() == (b"last", None)
    assert lines.read() == (None, serverproc.EOF)


def test_an_oversize_line_split_over_chunks_is_discarded_to_its_newline():
    lines = serverproc.BoundedLines(Chunks(b"z" * 40, b"z" * 40, b"zz\n", b'{"ok": true}\n'), 32)
    assert lines.read() == (None, serverproc.OVERSIZE)
    assert lines.read() == (b'{"ok": true}\n', None)


def test_exit_codes_follow_the_shell_convention():
    assert [serverproc.exit_code(code) for code in (0, 3, -15, -9)] == [0, 3, 143, 137]


def test_start_passes_the_pipes_and_stop_closes_the_input_first():
    program = "import sys; data = sys.stdin.buffer.read(); sys.stdout.buffer.write(data[::-1])"
    process = serverproc.start([sys.executable, "-c", program], env=None, cwd=None, capture_stderr=True)
    process.stdin.write(b"abc")
    assert serverproc.stop(process, 10) == 0
    assert process.stdout.read() == b"cba"
    process.stdout.close()
    process.stderr.close()


def test_stop_terminates_a_server_that_ignores_the_end_of_its_input():
    process = serverproc.start([sys.executable, "-c", "import time; time.sleep(60)"], env=None, cwd=None, capture_stderr=False)
    started = time.monotonic()
    assert serverproc.stop(process, 0.5) != 0
    assert time.monotonic() - started < 30
    process.stdout.close()


def test_a_command_that_cannot_start_is_an_oserror(tmp_path):
    with pytest.raises(OSError):
        serverproc.start([str(tmp_path / "no-such-program")], env=None, cwd=None, capture_stderr=False)
    with pytest.raises(OSError):
        serverproc.start(["nul\x00byte"], env=None, cwd=None, capture_stderr=False)


def test_a_windows_exit_code_above_the_signed_32_bit_range_is_passed_so_windows_reports_it_unchanged():
    """1.31.0 review m6: Windows gives a server ended by an NTSTATUS (0xC000013A after Ctrl+C, 0xC0000005) an unsigned code
    that `sys.exit` cannot pass as a C long there; the guard passes its signed 32-bit value, which the OS reports as the same
    unsigned code. POSIX codes are unchanged."""
    assert serverproc.exit_code(0xC000013A, windows=True) == 0xC000013A - 2**32
    assert serverproc.exit_code(0xFFFFFFFF, windows=True) == -1
    assert serverproc.exit_code(0x7FFFFFFF, windows=True) == 0x7FFFFFFF
    assert serverproc.exit_code(3, windows=True) == 3 and serverproc.exit_code(-15, windows=False) == 143


def test_the_job_limit_structure_has_the_size_windows_expects():
    """The structure `start` hands to SetInformationJobObject on Windows (JOBOBJECT_EXTENDED_LIMIT_INFORMATION): 144 bytes on
    a 64-bit build, 112 on a 32-bit one, as winnt.h lays it out; checked on every platform, built from ctypes types only."""
    import ctypes

    size = ctypes.sizeof(serverproc.ExtendedLimitInformation)
    assert size == (144 if ctypes.sizeof(ctypes.c_void_p) == 8 else 112)


WINDOWS_ONLY = pytest.mark.skipif(sys.platform != "win32", reason="Windows job objects and NTSTATUS exit codes")


def _alive(pid: int, seconds: float) -> bool:
    """Whether the Windows process `pid` is still running after waiting up to `seconds` for it to end."""
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = ctypes.c_void_p
    handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return False
    try:
        return kernel32.WaitForSingleObject(ctypes.c_void_p(handle), int(seconds * 1000)) != 0  # WAIT_OBJECT_0
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))


@WINDOWS_ONLY
def test_windows_a_killed_guard_takes_its_server_with_it(tmp_path):
    """Review m6: the guard starts the server in a job object that kills it when the job's last handle closes, so a client
    that terminates the guard (TerminateProcess) ends a server that ignores the end of its input."""
    import subprocess

    from guard_client import PY, guard_argv

    pid_file = tmp_path / "server.pid"
    server = [PY, "-c", "import os, sys, time; open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(120)", str(pid_file)]
    guard = subprocess.Popen(guard_argv(".mcp.json#s", command=server), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, cwd=str(tmp_path))
    deadline = time.monotonic() + 30
    while not (pid_file.exists() and pid_file.read_text()) and time.monotonic() < deadline:
        time.sleep(0.05)
    pid = int(pid_file.read_text())
    assert _alive(pid, 0)
    guard.kill()
    guard.wait(30)
    assert not _alive(pid, 15)


@WINDOWS_ONLY
def test_windows_the_guard_exits_with_the_server_s_ntstatus_code(tmp_path):
    import subprocess

    from guard_client import PY, guard_argv

    server = [PY, "-c", "import ctypes; ctypes.windll.kernel32.ExitProcess(0xC0000005)"]
    done = subprocess.run(guard_argv(".mcp.json#s", command=server), input=b"", capture_output=True, cwd=str(tmp_path),
                          timeout=60)
    assert done.returncode == 0xC0000005, done.stderr
