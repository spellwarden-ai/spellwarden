"""Spec 2 invariant 2 and claim C16 (O3 spec 6.11): of both packages, only `spellwarden_cli/net.py` (the probe),
`ping.py` (the usage ping), `forge.py` (the comment), `api.py` (the connected API) and, since 1.17.0, `model_client.py` (the
model endpoint of `--analyze`, Phase 4 batch B spec 11.3) import `socket`, `ssl`, `http` or `urllib.request`; since 1.31.0 `osv_api.py` (the online OSV lookup) and `osv_db.py` (the download of the offline database) reach the network through `net.Fetcher` only; only `files.py` and
`ci.py` (git) and, since 1.31.0, `serverproc.py` (the MCP server `spellwarden guard` and `lock --approve` start, engine 1.31.0
spec 4.4) import `subprocess`, and the guard's modules reach no network module through any import (claim S5); nothing imports
modules by name at run time to get around this."""
from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
PACKAGES = ("spellwarden_scan", "spellwarden_cli")
NETWORK = ("socket", "ssl", "http", "urllib.request")
NETWORK_MODULES = {"spellwarden_cli/net.py", "spellwarden_cli/ping.py", "spellwarden_cli/forge.py", "spellwarden_cli/api.py",
                   # 1.17.0 (Phase 4 batch B spec 11.3): the model endpoint the user names for --analyze, imported only under it
                   "spellwarden_cli/model_client.py"}
SUBPROCESS_MODULES = {"spellwarden_cli/files.py", "spellwarden_cli/ci.py",
                      # 1.45.0: git, to compare the checkout with the commit before a statement is written in a GitLab job
                      "spellwarden_cli/attest_files.py",
                      # 1.31.0 (engine 1.31.0 spec 4.4): starts the MCP server of `spellwarden guard` and `lock --approve`
                      "spellwarden_cli/serverproc.py"}
# 1.31.0 (claim S5): the modules of a `spellwarden guard` process, whose whole `spellwarden_cli` import graph must hold no network
# module and import no network root.
# 1.34.0 (engine 1.34.0 spec 12.2 E6, claims S5 and B12 extended): the organisation's pin source, the events reporter and the state
# directory of `spellwarden guard --org-pins [--report]`
GUARD_MODULES = ("spellwarden_cli/guard.py", "spellwarden_cli/serverproc.py", "spellwarden_cli/lockread.py",
                 "spellwarden_cli/orgpins.py", "spellwarden_cli/guardreport.py", "spellwarden_cli/statedir.py")


def modules():
    for package in PACKAGES:
        for path in sorted((SRC / package).rglob("*.py")):
            yield path.relative_to(SRC).as_posix(), ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def imported(tree: ast.AST) -> set[str]:
    """Every dotted name a module imports: `import a.b` gives `a.b`; `from a import b` gives `a` and `a.b`."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def reaches(names: set[str], roots: tuple[str, ...]) -> set[str]:
    return {name for name in names if any(name == root or name.startswith(root + ".") for root in roots)}


def test_only_five_modules_reach_the_network():
    offenders = {name: sorted(reaches(imported(tree), NETWORK)) for name, tree in modules()
                 if reaches(imported(tree), NETWORK) and name not in NETWORK_MODULES}
    assert offenders == {}


def test_the_network_modules_are_the_ones_that_exist_and_need_it():
    present = {name for name, _ in modules()}
    assert NETWORK_MODULES <= present
    assert len(NETWORK_MODULES) == 5
    for name, tree in modules():
        if name in NETWORK_MODULES:
            assert reaches(imported(tree), NETWORK), f"{name} is allowed the network but does not use it"


def test_only_the_named_modules_run_subprocesses():
    offenders = sorted(name for name, tree in modules() if reaches(imported(tree), ("subprocess",)) and name not in SUBPROCESS_MODULES)
    assert offenders == []
    assert len(SUBPROCESS_MODULES) == 4


def _local_module(name: str, trees: dict) -> str | None:
    """The module path of a dotted `spellwarden_cli` name (a module, or a package's `__init__.py`), or None."""
    for candidate in (name.replace(".", "/") + ".py", name.replace(".", "/") + "/__init__.py"):
        if candidate in trees:
            return candidate
    return None


def test_the_guard_modules_reach_no_network_module_through_any_import():
    """Claim S5: from each guard module, every `spellwarden_cli` module reachable by an import anywhere in a module (top level
    or inside a function) imports no network root, and none is a network module. The engine reaches none (tests/test_pure.py)."""
    trees = dict(modules())
    for start in GUARD_MODULES:
        seen: set[str] = set()
        pending = [start]
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            names = imported(trees[current])
            assert not reaches(names, NETWORK), f"{current}, reached from {start}, imports the network"
            pending.extend(path for name in names if name.startswith("spellwarden_cli")
                           and (path := _local_module(name, trees)) is not None)
        assert not seen & NETWORK_MODULES, f"{start} reaches {sorted(seen & NETWORK_MODULES)}"


def test_nothing_imports_by_name_at_run_time():
    for name, tree in modules():
        assert not reaches(imported(tree), ("importlib",)), f"{name} imports importlib"
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                assert node.id != "__import__", f"{name} calls __import__"


def test_api_py_reaches_the_network_through_socket_ssl_and_http_client_only():
    tree = dict(modules())["spellwarden_cli/api.py"]
    names = imported(tree)
    assert {"socket", "ssl", "http.client"} <= names
    assert not reaches(names, ("urllib.request",)) and "urllib" not in names


def test_connected_settings_report_and_outputs_import_nothing_network_shaped():
    for name, tree in modules():
        if name.startswith("spellwarden_cli/output/") or name in ("spellwarden_cli/settings.py", "spellwarden_cli/report.py",
                                                                    "spellwarden_cli/connected.py"):
            assert not reaches(imported(tree), ("socket", "ssl", "http", "urllib.request")), name


def test_model_client_py_reaches_the_network_through_socket_and_http_client_only():
    names = imported(dict(modules())["spellwarden_cli/model_client.py"])
    assert {"socket", "http.client"} <= names
    assert not reaches(names, ("urllib.request",)) and "ssl" not in names


def _module_level_imports(tree: ast.AST) -> set[str]:
    """The dotted names a module imports in statements at its top level (not inside a function, a class or an `if`)."""
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def test_the_analyzer_modules_are_imported_only_inside_a_function():
    """Phase 4 batch B spec 11.3: without `--analyze` no module of the model client is imported on the scan path. Every module
    that imports `analysis` or `model_client` does it inside a function, which only `--analyze` reaches."""
    lazy = ("spellwarden_cli.analysis", "spellwarden_cli.analysis_short", "spellwarden_cli.model_client")
    for name, tree in modules():
        found = {imported_name for imported_name in _module_level_imports(tree)
                 if imported_name in lazy or imported_name.startswith(tuple(f"{module}." for module in lazy))}
        assert not found, f"{name} imports {sorted(found)} at its top level"


def test_the_osv_modules_reach_the_network_through_net_only():
    """Engine 1.31.0 (spec 4.3, D31): the online lookup (`osv_api.py`) and the download of the offline database (`osv_db.py`)
    reach the network through `net.Fetcher` alone; neither imports a network module itself, so `NETWORK_MODULES` stays at five.
    (The first test of this file already says so; this one keeps the intent written down.)"""
    trees = dict(modules())
    for name in ("spellwarden_cli/osv_api.py", "spellwarden_cli/osv_db.py"):
        names = imported(trees[name])
        assert not reaches(names, NETWORK), name
        assert "spellwarden_cli.net" in names, name


def test_only_jws_verify_imports_cryptography():
    """1.34.0 (engine 1.34.0 spec 11, claim C-F1): `cryptography` is imported by `spellwarden_cli/jws_verify.py` and by no other
    module of either package, so a command that checks no signature runs where the package cannot be imported."""
    importers = {name for name, tree in modules() if reaches(imported(tree), ("cryptography",))}
    assert importers == {"spellwarden_cli/jws_verify.py"}
