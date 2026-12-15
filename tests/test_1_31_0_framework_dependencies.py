"""Engine 1.31.0 (spec 4.1, 4.2, Q3; claim A26 in part): `packaging` and tree-sitter with its two grammars are runtime dependencies,
recorded with their licence in the README, pinned in the lock and in the image's hash-checked wheelhouse, and allowed in the engine
on purpose; `import spellwarden_scan` never loads the C extension (it is imported at the first JavaScript or TypeScript file)."""
from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NEW = ("packaging", "tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript", "tree-sitter-bash", "tree-sitter-python")


def test_pyproject_lists_the_packages_with_their_floors_and_the_two_grammars_of_1_34_0_exactly():
    """1.34.0 (text reading model spec 3.1, D70): the runtime has an upper bound (a tree-sitter 0.28 may change the parse call the
    deadline relies on) and the two new grammars are pinned to the versions the reading model was measured with."""
    dependencies = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    assert dependencies == ["PyYAML>=6.0", "cryptography>=45.0.0", "packaging>=24.0", "tree-sitter>=0.25,<0.28",
                            "tree-sitter-bash==0.25.1", "tree-sitter-javascript>=0.23", "tree-sitter-python==0.25.0",
                            "tree-sitter-typescript>=0.23"]


def test_the_lock_and_the_wheelhouse_requirements_hold_them():
    locked = {package["name"] for package in tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]}
    assert set(NEW) <= locked
    requirements = (ROOT / "docker" / "requirements.deps.txt").read_text(encoding="utf-8")
    for name in NEW:
        assert re.search(rf"^{re.escape(name)}==\S+ \\$", requirements, re.M), name


def test_the_engine_may_import_the_four_and_nothing_else_new():
    source = (ROOT / "tests" / "test_pure.py").read_text(encoding="utf-8")
    assert ('ALLOWED_THIRD_PARTY = {"yaml", "packaging", "tree_sitter", "tree_sitter_javascript", "tree_sitter_typescript", '
            '"tree_sitter_bash",\n                       "tree_sitter_python"}' in source)


def test_importing_the_engine_does_not_load_tree_sitter():
    code = "import sys, spellwarden_scan, spellwarden_cli.main\nassert 'tree_sitter' not in sys.modules, sorted(sys.modules)\n"
    subprocess.run([sys.executable, "-I", "-c", code], check=True)


def test_the_readme_names_the_packages_their_licence_and_the_platform_without_a_wheel():
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert ("The runtime dependencies are PyYAML; `cryptography`, which verifies the signatures on A2A agent cards; and, since "
            "1.31.0, `tree-sitter` with its grammars `tree-sitter-javascript` and `tree-sitter-typescript` (MIT), which parse the "
            "JavaScript and TypeScript files of a framework project") in readme
    assert "publish no wheel for musl on aarch64 (Alpine Linux on arm64)" in readme
    assert "builds the two from source and needs a C compiler, or use the Docker image" in readme
    assert "glibc and musl, x86_64 and aarch64" not in readme
    assert ("and `packaging` (Apache-2.0 OR BSD-2-Clause), PyPA's reference implementation of Python version ordering, with which "
            "the lookup of known vulnerabilities compares PyPI versions") in readme
