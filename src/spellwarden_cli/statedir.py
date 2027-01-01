"""The workstation's state directories (engine 1.34.0 spec 12.2 E6; moved from `workstation.py`, which re-exports
`state_directory`). A module of its own so that `spellwarden guard`, whose import graph holds no network module
(tests/test_network_boundary.py), can find them without importing the upload.

- `state_directory`: the install id and the device label (`workstation.json`), where 1.14.0 kept them, from the platform's
  variables (`scan --user --upload` runs in the user's own shell).
- `org_directory`: the organisation's approved pins (`org-pins.json`) and the guard's events (`guard-events.jsonl`). Spec 24, E6
  amended (S-H3): a guard runs with the environment of a server entry, whose `env` block a repository can write, so this
  directory comes from the user's account only (POSIX: the password database's home; Windows: the RoamingAppData known folder),
  never from `HOME`, `XDG_CONFIG_HOME`, `APPDATA` or `USERPROFILE`; `inside_working_directory` says when it must be refused."""
from __future__ import annotations

import os
from collections.abc import Mapping

from spellwarden_cli import clients, distant_links

APP = "spellwarden"


class AccountUnknown(Exception):
    """The account's own directory cannot be found (no password database entry, no RoamingAppData folder)."""


def state_directory(sys_platform: str, env: Mapping[str, str], home: str) -> str:
    """`$XDG_CONFIG_HOME/spellwarden` on Linux, `~/Library/Application Support/spellwarden` on macOS, `%APPDATA%\\spellwarden`
    on Windows (11.4); an unset or relative variable is its default."""
    system = clients.platform_of(sys_platform)
    if system == "macos":
        return os.path.join(home, "Library", "Application Support", APP)
    variable, default = ("APPDATA", ("AppData", "Roaming")) if system == "windows" else ("XDG_CONFIG_HOME", (".config",))
    value = env.get(variable, "")
    base = value if value and os.path.isabs(value) else os.path.join(home, *default)
    return os.path.join(base, APP)


def account_home() -> str | None:
    """POSIX: the home directory the password database gives the process's real user, never `HOME`; None when there is none."""
    try:
        import pwd
    except ImportError:
        return None
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError):
        return None
    return home if home and os.path.isabs(home) else None


def roaming_app_data() -> str | None:
    """Windows: the RoamingAppData known folder (`SHGetKnownFolderPath(FOLDERID_RoamingAppData)`), which the system reads from
    the user's profile, never `APPDATA`; None anywhere else or when the call fails."""
    try:
        import ctypes
        from ctypes import wintypes
    except ImportError:
        return None
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    folder = GUID(0x3EB685DB, 0x65F9, 0x4CF6, (ctypes.c_ubyte * 8)(0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D))
    found = ctypes.c_wchar_p()
    try:
        get = windll.shell32.SHGetKnownFolderPath
        get.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
        get.restype = ctypes.c_long
        result = get(ctypes.byref(folder), 0, None, ctypes.byref(found))
        path = found.value
    except (AttributeError, OSError):
        return None
    finally:
        try:
            windll.ole32.CoTaskMemFree(found)
        except (AttributeError, OSError):
            pass
    return path if result == 0 and path and os.path.isabs(path) else None


def account_base(sys_platform: str) -> str:
    """The account's own directory the organisation directory is under: RoamingAppData on Windows, the home elsewhere. Raises
    `AccountUnknown`."""
    base = roaming_app_data() if clients.platform_of(sys_platform) == "windows" else account_home()
    if base is None:
        raise AccountUnknown("the directory of this user's account cannot be found (no home directory in the password database, "
                             "or no RoamingAppData folder)")
    return base


def org_directory(sys_platform: str) -> str:
    """`<home>/.config/spellwarden` on Linux, `<home>/Library/Application Support/spellwarden` on macOS,
    `<RoamingAppData>\\spellwarden` on Windows, from the account alone (see the module docstring). Raises `AccountUnknown`."""
    base = account_base(sys_platform)
    system = clients.platform_of(sys_platform)
    if system == "macos":
        return os.path.join(base, "Library", "Application Support", APP)
    return os.path.join(base, APP) if system == "windows" else os.path.join(base, ".config", APP)


def _within(path: str, parent: str) -> bool:
    try:
        return os.path.commonpath([path, parent]) == parent
    except ValueError:  # another drive on Windows
        return False


def inside_working_directory(directory: str, cwd: str, base: str) -> bool:
    """Whether the organisation directory `directory` lies inside the working directory `cwd`, which a server's project
    controls, all three resolved through links: true when it does, unless `cwd` is `base` (the account's directory) or above it
    (a client that starts its servers in the home directory or the root, where no project supplies the file)."""
    real, here, own = (os.path.normcase(distant_links.real(path)) for path in (directory, cwd, base))
    return _within(real, here) and not _within(own, here)


def org_state(platform: str, cwd: str) -> tuple[str | None, str | None]:
    """The directory of `--org-pins` (the pins file and the guard's events), or the reason the guard refuses to start.

    Spec 24, E6 amended (S-H3): it comes from the user's account alone (`org_directory`), never from a variable, since a
    server entry's `env` block, which a repository can write, sets this process's environment (`XDG_CONFIG_HOME` or `APPDATA`
    pointing into the project would let it bring its own approvals); and one inside the working directory is refused
    (`inside_working_directory`)."""
    try:
        directory = org_directory(platform)
        base = account_base(platform)
    except AccountUnknown as exc:
        return None, str(exc)
    if inside_working_directory(directory, cwd, base):
        return None, (f"the organisation's pins directory {directory} is inside the working directory {cwd}, which the server's "
                      "project controls; start it from another directory")
    return directory, None
