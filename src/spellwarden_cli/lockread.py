"""Reading `.spellwarden/lock.json` (spec 6.6; engine 1.31.0 spec 4.5). Moved from `lockfile._read` so that `spellwarden
guard` reads the lock without the scanner's import graph: this module imports the standard library, `spellwarden_cli.paths`
and `spellwarden_scan.pins` only (tests/cli/test_lockread.py, tests/test_network_boundary.py). `lockfile` re-exports its
names, so every existing importer keeps working."""
from __future__ import annotations

import json
from collections.abc import Callable

from spellwarden_scan import pins

from spellwarden_cli import paths

LOCK_PATH = ".spellwarden/lock.json"
LOCK_VERSION = 1
# The largest lock file read: `files.FILE_MAX`, the largest file of agent content a scan reads (a test keeps them equal).
LOCK_MAX_BYTES = 10 * 2**20
# The item kinds `compute_lock` writes; a stored lock holding any other kind is unreadable (spec 6.6, 6.13). Moved from
# `report.py` (1.31.0), which re-exports it.
LOCK_ITEM_KINDS = ("document", "mcp-server", "plugin", "plugin-dir", "skill", "instructions", "mcp-tools")
KINDS = frozenset(LOCK_ITEM_KINDS)
PIN_KIND = pins.PIN_KIND


class LockUnreadable(ValueError):
    """The lock file exists but cannot be used (spec 6.6: exit 2)."""


def read_lock(root: str, read: Callable[[str, int], bytes] | None = None, *, path: str = LOCK_PATH) -> dict | None:
    """The stored lock, or None when the file is absent. The file is read contained and bounded (a regular file, no link at
    any component, at most LOCK_MAX_BYTES), and anything but a lock of version 1 whose items all have a known kind and whose
    pins `pins.parse_pin` accepts is refused with LockUnreadable. `read(relative, max_bytes)` (1.19.0, the git index under
    `scan --staged`) supplies the bytes when given, with the contract of `paths.read_contained`. `path` (1.31.0, the guard's
    `--lock`) is the file's name under `root`; the messages name it."""
    try:
        if read is not None:
            data = read(path, LOCK_MAX_BYTES)
        else:
            data, _mode = paths.read_contained(root, path, max_bytes=LOCK_MAX_BYTES)
    except FileNotFoundError:
        return None
    except (OSError, paths.UnsafePath, paths.TooLarge) as exc:
        raise LockUnreadable(f"{path} cannot be read: {exc}") from exc
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise LockUnreadable(f"{path} is not valid JSON") from exc
    version = document.get("lock_version") if isinstance(document, dict) else None
    if type(version) is not int or version != LOCK_VERSION or not isinstance(document.get("items"), list):
        raise LockUnreadable(f"{path} is not a lock file of version {LOCK_VERSION}")
    for item in document["items"]:
        if not isinstance(item, dict) or not isinstance(item.get("kind"), str) or not isinstance(item.get("path"), str):
            raise LockUnreadable(f"{path} holds an item without a kind and a path")
        if item["kind"] not in KINDS:
            raise LockUnreadable(f"{path} holds an item of an unknown kind; the kinds are {', '.join(sorted(KINDS))}")
        if item["kind"] == PIN_KIND:
            try:
                pins.parse_pin(item)
            except pins.PinError as exc:
                raise LockUnreadable(f"{path} holds an mcp-tools item that is not of format 1 or 2, or whose items do not "
                                     "give its kind hashes") from exc
    return document
