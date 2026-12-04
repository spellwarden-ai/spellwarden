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
