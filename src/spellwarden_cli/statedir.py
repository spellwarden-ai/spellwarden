"""The workstation's state directory (engine 1.34.0 spec 12.2 E6; moved from `workstation.py`, which re-exports it): where the
install id (`workstation.json`), the organisation's approved pins (`org-pins.json`) and the guard's events
(`guard-events.jsonl`) are kept. A module of its own so that `spellwarden guard`, whose import graph holds no network module
(tests/test_network_boundary.py), can find the directory without importing the upload."""
from __future__ import annotations

import os
from collections.abc import Mapping

from spellwarden_cli import clients


def state_directory(sys_platform: str, env: Mapping[str, str], home: str) -> str:
    """`$XDG_CONFIG_HOME/spellwarden` on Linux, `~/Library/Application Support/spellwarden` on macOS, `%APPDATA%\\spellwarden`
    on Windows (11.4); an unset or relative variable is its default."""
    system = clients.platform_of(sys_platform)
    if system == "macos":
        return os.path.join(home, "Library", "Application Support", "spellwarden")
    variable, default = ("APPDATA", ("AppData", "Roaming")) if system == "windows" else ("XDG_CONFIG_HOME", (".config",))
    value = env.get(variable, "")
    base = value if value and os.path.isabs(value) else os.path.join(home, *default)
    return os.path.join(base, "spellwarden")
