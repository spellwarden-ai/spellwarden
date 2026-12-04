"""Engine 1.31.0 spec 4.5: the lock reader moved from `lockfile._read` to `spellwarden_cli.lockread`, which the guard imports
without the scanner's import graph; it reads format 1 and format 2 pins, refuses a format 2 pin whose items do not give its
kind hashes, and the old names are the same objects."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

from spellwarden_scan import ProbeResult, mcp_entries, pins, toolhash
from spellwarden_scan.mcp_entries import NO_CAPS
from spellwarden_cli import files, lockfile, lockread, report

FORMAT_1 = {"kind": "mcp-tools", "path": ".mcp.json#open", "format": 1, "kinds": {"tools": "a" * 64}}


def format_2() -> dict:
    probe = ProbeResult(reachable=True, initialize={}, tools_source="probe", tools_complete=True,
                        tools=tuple(mcp_entries.tool_info({"name": name}, NO_CAPS) for name in ("read_order", "delete_order")))
    return pins.approved_pin_item(".mcp.json#orders", toolhash.listing_of(probe))


def write(directory: Path, name: str, items: list) -> None:
    (directory / name).write_text(json.dumps({"lock_version": 1, "items": items}), encoding="utf-8")


def test_the_reader_moved_and_the_old_names_are_the_same_objects():
    assert lockfile.LockUnreadable is lockread.LockUnreadable and lockfile._read is lockread.read_lock
    assert report.LOCK_ITEM_KINDS is lockread.LOCK_ITEM_KINDS and lockfile.KINDS is lockread.KINDS
    assert (lockfile.LOCK_PATH, lockfile.LOCK_VERSION, lockfile.PIN_KIND) == (".spellwarden/lock.json", 1, "mcp-tools")
    assert lockread.LOCK_MAX_BYTES == files.FILE_MAX


def test_read_lock_reads_both_formats_from_the_file_it_is_given(tmp_path):
    write(tmp_path, "custom.json", [FORMAT_1, format_2()])
    document = lockread.read_lock(str(tmp_path), path="custom.json")
    assert [item["format"] for item in document["items"]] == [1, 2]
    assert lockread.read_lock(str(tmp_path)) is None  # no .spellwarden/lock.json there


def test_a_format_2_pin_whose_items_do_not_give_its_hash_makes_the_lock_unreadable(tmp_path):
    broken = format_2()
    broken["items"]["tools"] = broken["items"]["tools"][1:]
    write(tmp_path, "custom.json", [broken])
    with pytest.raises(lockread.LockUnreadable) as caught:
        lockread.read_lock(str(tmp_path), path="custom.json")
    assert str(caught.value) == ("custom.json holds an mcp-tools item that is not of format 1 or 2, or whose items do not give "
                                 "its kind hashes")


def test_a_lock_over_10_mib_is_unreadable(tmp_path):
    (tmp_path / "big.json").write_bytes(b" " * (lockread.LOCK_MAX_BYTES + 1))
    with pytest.raises(lockread.LockUnreadable):
        lockread.read_lock(str(tmp_path), path="big.json")


def test_the_reader_imports_the_standard_library_paths_and_pins_only():
    tree = ast.parse(Path(lockread.__file__).read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    outside = {name for name in names if name.split(".")[0] not in sys.stdlib_module_names}
    assert outside <= {"spellwarden_scan", "spellwarden_scan.pins", "spellwarden_cli", "spellwarden_cli.paths"}


def test_a_pin_key_with_a_lone_surrogate_makes_the_lock_unreadable_for_every_lock_command(tmp_path, run_cli):
    """1.31.0 review m1: `lock --check`, `scan --locked` and `lock` read such a lock as unreadable (exit 2 with one line, or,
    for `lock`, a warning and a lock written again), never as an internal error."""
    import json as _json

    item = {"kind": "mcp-tools", "path": ".mcp.json#orders", "format": 2, "kinds": {"tools": "0" * 64},
            "items": {"tools": [["tool:\ud800", "0" * 64]]}}
    (tmp_path / ".spellwarden").mkdir()
    (tmp_path / ".spellwarden" / "lock.json").write_text(_json.dumps({"lock_version": 1, "items": [item]}), encoding="utf-8")
    with pytest.raises(lockread.LockUnreadable):
        lockread.read_lock(str(tmp_path))
    code, _out, err = run_cli(["lock", "--check", str(tmp_path)])
    assert code == 2 and "internal error" not in err and "holds an mcp-tools item" in err, err
    code, out, err = run_cli(["scan", "--locked", "--format", "json", str(tmp_path)])
    assert code == 2 and "crash" not in out and "lock_unreadable" in out, (out, err)
    code, _out, err = run_cli(["lock", str(tmp_path)])
    assert code == 0 and "internal error" not in err, err
