"""Containment and safe opening (spec 6.13). `contain` is the engine's pure
rule (plan decision P2); `read_contained` opens a scan-root-relative path one
component at a time without following a symbolic link anywhere, and returns
the bytes and the mode of the handle it actually read."""
from __future__ import annotations

import errno
import os
import stat
import sys
from collections.abc import Callable, Iterator

from spellwarden_scan.relpath import UnsafePath, contain

from spellwarden_cli import distant_links

_HAS_DIR_FD: bool = os.open in os.supports_dir_fd
_WINDOWS: bool = sys.platform == "win32"
_BEFORE_OPEN: Callable[[str], None] | None = None  # test hook: called with the relative path just before opening
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_BINARY = getattr(os, "O_BINARY", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)  # a FIFO planted in a checkout must not block the open
_CHUNK = 65536


class TooLarge(ValueError):
    """The file holds more than `max_bytes`."""


def read_contained(root: str, relative: str, *, max_bytes: int) -> tuple[bytes, int]:
    """`(content, st_mode)` of the regular file `relative` under `root`. Raises `UnsafePath` for a path the
    containment rule refuses, a symbolic link at any component ("symlink") or anything but a regular file,
    `TooLarge` past `max_bytes`, and `OSError` when the file cannot be opened or read."""
    contained = contain("", relative)
    if _BEFORE_OPEN is not None:
        _BEFORE_OPEN(contained)
    fd = _open_walk(root, contained) if _HAS_DIR_FD else _open_checked(root, contained)
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise UnsafePath(f"{contained}: not a regular file")
        return _read(fd, max_bytes, contained), mode
    finally:
        os.close(fd)


def read_prefix(root: str, relative: str, count: int) -> bytes:
    """1.34.0 (engine 1.34.0 spec 9): the first `count` bytes of the regular file `relative` under `root`, opened as
    `read_contained` opens it (a symbolic link at any component, or anything but a regular file, is `UnsafePath`; `OSError`
    when it cannot be opened). Used to see whether a large document-named file starts as a ZIP without reading it."""
    contained = contain("", relative)
    fd = _open_walk(root, contained) if _HAS_DIR_FD else _open_checked(root, contained)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafePath(f"{contained}: not a regular file")
        return os.read(fd, count)
    finally:
        os.close(fd)


def read_parts(root: str, relative: str, size: int) -> Iterator[bytes]:
    """The content of the regular file `relative` under `root` in parts of at most `size` bytes, opened as `read_contained` opens
    it: for a file of any length of which only a part has to stay in memory."""
    contained = contain("", relative)
    fd = _open_walk(root, contained) if _HAS_DIR_FD else _open_checked(root, contained)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafePath(f"{contained}: not a regular file")
        while part := os.read(fd, size):
            yield part
    finally:
        os.close(fd)


def _is_link(name: str, dir_fd: int) -> bool:
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def read_link(root: str, relative: str, *, max_bytes: int) -> bytes:
    """The target text of the symbolic link `relative` under `root`: `os.readlink` when the working tree holds a
    link, else the bytes of the regular file there (a checkout without symlink support, `core.symlinks=false`,
    writes the target as a plain file). The parent directories are opened as `read_contained` opens them, so a
    symlinked component is refused; over `max_bytes` raises `TooLarge`. On Windows a real link's backslashes are
    separators (Git for Windows writes the target `..\\.mcp.json`) and become `/`, so the link reads as on Linux;
    drive and UNC forms stay refused by containment. A plain-file target, the text git stored, is never converted
    (r2:F9)."""
    contained = contain("", relative)
    parent, _, name = contained.rpartition("/")
    target: str | None = None
    if _HAS_DIR_FD:
        dir_fd = _open_dirs(root, parent.split("/") if parent else [], contained)
        try:
            if _is_link(name, dir_fd):
                target = os.readlink(name, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
    else:
        base = distant_links.real(root)
        directory = os.path.join(base, *parent.split("/")) if parent else base
        if os.path.normcase(distant_links.real(directory)) != os.path.normcase(directory):
            raise UnsafePath(f"{contained}: symlink")
        if os.path.islink(os.path.join(directory, name)):
            target = os.readlink(os.path.join(directory, name))
    if target is None:
        return read_contained(root, contained, max_bytes=max_bytes)[0]
    if _WINDOWS:
        target = target.replace("\\", "/")
    raw = os.fsencode(target)
    if len(raw) > max_bytes:
        raise TooLarge(f"{contained}: more than {max_bytes} bytes")
    return raw


def _open_dirs(root: str, parts: list[str], relative: str) -> int:
    """A descriptor of the directory `parts` under `root`, each component opened relative to its parent with
    `O_NOFOLLOW`; a symbolic link at any component is `UnsafePath`."""
    dir_fd = os.open(root, os.O_RDONLY | _DIRECTORY)
    try:
        for part in parts:
            try:
                next_fd = os.open(part, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=dir_fd)
            except OSError as exc:
                if _is_link(part, dir_fd):
                    raise UnsafePath(f"{relative}: symlink") from exc
                raise
            os.close(dir_fd)
            dir_fd = next_fd
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd


def _open_walk(root: str, relative: str) -> int:
    """Linux and macOS: each directory is opened relative to its parent's descriptor with `O_NOFOLLOW`, so a
    component swapped for a link after listing is refused, never followed (no stat-then-open)."""
    parts = relative.split("/")
    dir_fd = _open_dirs(root, parts[:-1], relative)
    try:
        try:
            return os.open(parts[-1], os.O_RDONLY | _NOFOLLOW | _NONBLOCK | _BINARY, dir_fd=dir_fd)
        except OSError as exc:
            if _is_link(parts[-1], dir_fd):
                raise UnsafePath(f"{relative}: symlink") from exc
            raise
    finally:
        os.close(dir_fd)


def _say_what_is_there(base: str, relative: str, exc: OSError) -> None:
    """1.47.0: Windows says "no such file" of a link that leads nowhere and of a path below a file, which would make either an
    absent file. Raise what `_open_walk` raises for them; return when the path is really absent."""
    path, parts = base, relative.split("/")
    for index, part in enumerate(parts):
        path = os.path.join(path, part)
        if os.path.islink(path):
            raise UnsafePath(f"{relative}: symlink") from exc
        if index < len(parts) - 1 and os.path.isfile(path):
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), relative) from exc


def _open_checked(root: str, relative: str) -> int:
    """Windows (no `dir_fd`): open, then require that the real path of what was opened is the expected path
    and that the handle and that path are one file; a link anywhere makes the real path differ."""
    if distant_links.followed_away(os.path.join(root, *relative.split("/"))):  # 2.3.0: before anything follows it
        raise UnsafePath(f"{relative}: symlink")
    base = distant_links.real(root)
    expected = os.path.join(base, *relative.split("/"))
    try:
        fd = os.open(expected, os.O_RDONLY | _BINARY)
    except OSError as exc:
        _say_what_is_there(base, relative, exc)
        raise
    try:
        actual = distant_links.real(expected)
        if os.path.normcase(actual) != os.path.normcase(expected):
            raise UnsafePath(f"{relative}: symlink")
        opened, named = os.fstat(fd), os.stat(actual, follow_symlinks=False)
        if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise UnsafePath(f"{relative}: symlink")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read(fd: int, max_bytes: int, relative: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(_CHUNK, max_bytes + 1 - total))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise TooLarge(f"{relative}: more than {max_bytes} bytes")


__all__ = ["TooLarge", "UnsafePath", "contain", "read_contained", "read_link", "read_parts", "read_prefix"]


def readable_by_others(path: str) -> None:
    """Give a new output file the permissions of an ordinary file. `tempfile` makes files that only their owner may read, and
    a later job of a pipeline often runs as another user. The umask still decides, and others never get to write."""
    mask = os.umask(0o077)  # the only way to read it is to set it
    os.umask(mask)
    os.chmod(path, 0o644 & ~mask)
