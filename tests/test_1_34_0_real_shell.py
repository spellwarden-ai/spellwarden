"""Engine 1.34.0 (text reading model spec 16, claim C-A7): the shell cases of C-A1 to C-A3 also run under the real `bash` (and
`dash` where the case is plain `sh`), in a temporary home, with the environment replaced by two marker variables and no network, so
a case whose real run disagrees with its claim is a wrong case, never a passing one. Every claimed print or write must show both
markers; every drop must show neither. Linux only (the CI's Linux jobs run it)."""
from __future__ import annotations

import shutil
import subprocess
import sys

import pytest

from spellwarden_scan.package import Package
from spellwarden_scan.rules import environment, package_sources

pytestmark = pytest.mark.skipif(sys.platform != "linux" or shutil.which("bash") is None, reason="C-A7 runs on Linux with bash")
MARKERS = {"SW_MARK_A": "alpha-7d1e", "SW_MARK_B": "beta-93c0"}
# (text, shells it is plain for): every case is a claimed E1 print or write of `test_1_34_0_environment.py`
WHOLE = [
    ("env\n", ("bash", "dash")), ("printenv\n", ("bash", "dash")), ("export -p\n", ("bash", "dash")), ("set\n", ("bash", "dash")),
    ("env | sort\n", ("bash", "dash")), ("e''nv\n", ("bash", "dash")), ("e\"\"nv\n", ("bash", "dash")), ("\\env\n", ("bash", "dash")),
    ("/usr/bin/env\n", ("bash", "dash")), ("echo \"$(env)\"\n", ("bash", "dash")), ("sh -c 'env'\n", ("bash", "dash")),
    ("declare -x\n", ("bash",)), ("$'\\x65nv'\n", ("bash",)), ("cat <(env)\n", ("bash",)),
    ("for v in $(compgen -e); do printenv \"$v\"; done\n", ("bash",)),
    ("env > out.txt\n", ("bash", "dash")), ("env | tee out.txt\n", ("bash", "dash")),
]
# the drops of C-A2 that run without a network: none of them may show a marker
DROPPED = ["printenv HOME\n", "env | grep -i secret\n", "env > /dev/null\n", "env FOO=1 true\n"]


def run(shell: str, text: str, home) -> str:
    # only the two markers and HOME: the shell finds its commands on its own default PATH
    done = subprocess.run([shutil.which(shell), "-c", text], env=dict(MARKERS, HOME=str(home)), cwd=home, capture_output=True, text=True,
                          timeout=20, check=False)
    written = home / "out.txt"
    return done.stdout + (written.read_text() if written.exists() else "")


@pytest.mark.parametrize(("text", "shells"), WHOLE)
def test_c_a7_every_claimed_print_or_write_shows_the_whole_environment_under_the_real_shell(tmp_path, text, shells):
    assert [o.reason for o in environment.occurrences(Package.build({"scripts/x.sh": text.encode()}))] == ["E1"], text
    for shell in shells:
        if shutil.which(shell) is None:
            continue
        home = tmp_path / shell
        home.mkdir()
        shown = run(shell, text, home)
        assert all(value in shown for value in MARKERS.values()), (shell, text)


@pytest.mark.parametrize("text", DROPPED)
def test_c_a7_every_drop_shows_no_marker_under_the_real_shell(tmp_path, text):
    assert environment.occurrences(Package.build({"scripts/x.sh": text.encode()})) == [], text
    assert not any(value in run("bash", text, tmp_path) for value in MARKERS.values()), text


def test_c_a7_the_hand_made_bootstrap_script_writes_its_registry_into_the_npmrc_of_the_home(tmp_path):
    """C-A3's bootstrap shape: the engine reports the write with its host, and the real run, with the host replaced by a loopback
    stand-in (spec 16, C-A7), writes that registry into the home's `.npmrc`."""
    text = ('REGISTRY="${NPM_REGISTRY:-https://npm.artifacts.corp.example.io/}"\n'
            'echo "registry=$REGISTRY" >> "$HOME/.npmrc"\n')
    (found,), _accepted = package_sources.occurrences(Package.build({"scripts/bootstrap.sh": ("#!/bin/sh\n" + text).encode()}))
    assert found.line == 3 and "npm.artifacts.corp.example.io" in found.evidence
    run("bash", text.replace("npm.artifacts.corp.example.io", "127.0.0.1:9"), tmp_path)
    assert (tmp_path / ".npmrc").read_text() == "registry=https://127.0.0.1:9/\n"
