"""Engine 1.34.0 (text reading model spec 10; claims C-E1 to C-E3): the constant subscripts and slices CPython folds, so a string a
3.14 or 3.15 cache holds that no token of its source spells is no divergence when a subscript of a constant makes it. Caches of
3.13, 3.14 and 3.15 under fixtures/bytecode/*-subscripts/ are written by those interpreters (`scripts/make_bytecode_fixtures.py`)."""
from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from spellwarden_scan import bytecode

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "bytecode"
MAGICS = {"3.13": 3571, "3.14": 3627, "3.15": 3666}
RELEASES = {"3.13": (3, 13), "3.14": (3, 14), "3.15": (3, 15)}
SLICING = ("3.14", "3.15")  # the releases that fold a constant slice


def _folded(source: str) -> set[object]:
    return {value for value in bytecode._folded_and_annotations(source) if isinstance(value, (str, bytes))}


def _judged(release: str, stem: str) -> bytecode.Divergence:
    directory = FIXTURES / f"{release}-subscripts"
    body = bytecode.read_body((directory / f"{stem}.flags0.pyc").read_bytes(), RELEASES[release])
    assert body.error is None and body.trailing == 0
    return bytecode.names_test(body, (directory / f"{stem}.py").read_text(encoding="utf-8"), RELEASES[release])


@pytest.mark.parametrize("release", sorted(RELEASES))
def test_c_e_the_subscript_caches_are_the_releases_own_and_match_their_sums(release):
    """C-E1: each cache is written by its release's interpreter (the magic says so), is in SHA256SUMS, and every file of the
    directory is listed; git ignores none of them."""
    directory = FIXTURES / f"{release}-subscripts"
    sums = dict(reversed(line.split("  ")) for line in (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines())
    assert set(sums) == {path.name for path in directory.glob("*.pyc")} == {f"{path.stem}.flags0.pyc" for path in directory.glob("*.py")}
    assert {path.name for path in (FIXTURES / "source-subscripts").glob("*.py")} == {path.name for path in directory.glob("*.py")}
    for name, digest in sums.items():
        data = (directory / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest, name
        assert bytecode.read_header(data).magic == MAGICS[release], name
    shipped = [f"fixtures/bytecode/{release}-subscripts/{path.name}" for path in sorted(directory.glob("*.pyc"))]
    if not (ROOT / ".git").exists():
        pytest.skip("no git work tree (an sdist): the ignore half needs git")
    done = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "--no-index", "--stdin"], input="\n".join(shipped) + "\n",
                          capture_output=True, text=True)
    assert done.returncode == 1 and done.stdout == "", f"ignored by .gitignore: {done.stdout.split()}"


@pytest.mark.parametrize("release", SLICING)
def test_c_e1_the_slices_and_the_index_3_14_and_3_15_fold_are_no_divergence(release):
    """C-E1: `"abcdefghijklmnop"[1:]`, `("ab" + "cdefgh")[2:6]` and `"abcdefghijklmnop"[-1]` are held in the cache and spelled by no
    token; `[::-1]` is not folded by CPython, so the cache holds only the base."""
    body = bytecode.read_body((FIXTURES / f"{release}-subscripts" / "slices.flags0.pyc").read_bytes(), RELEASES[release])
    held = {text for code in body.codes for text in code.strings}
    assert {"bcdefghijklmnop", "cdef", "abcdefgh"} <= held
    found = _judged(release, "slices")
    assert not found.found, found


@pytest.mark.parametrize("release", sorted(RELEASES))
def test_c_e2_a_chain_of_two_slices_is_not_modelled_so_it_diverges(release):
    """C-E2: chains are not modelled: a literal that only a chain of subscripts would give is a divergence (reason B), as before."""
    found = _judged(release, "slices_chain")
    assert found.found and found.strings == ("bcdefghij",)


def test_c_e1_r1_f1_a_3_13_cache_keeps_the_folded_base_of_a_slice_and_it_is_no_divergence():
    """C-E1 (r1:F1): 3.13 does not fold a slice; it folds `("ab" + "cdefgh")` to `"abcdefgh"`, keeps that constant and slices it at
    run time. The fold of the subscript must not hide its base's own folded value from the vocabulary (the vocabulary only widens),
    or a genuine 3.13 cache of the source diverges."""
    body = bytecode.read_body((FIXTURES / "3.13-subscripts" / "slices.flags0.pyc").read_bytes(), RELEASES["3.13"])
    held = {text for code in body.codes for text in code.strings}
    assert "abcdefgh" in held and "cdef" not in held
    assert {"abcdefgh", "cdef"} <= _folded('cut_sum = ("ab" + "cdefgh")[2:6]\n')
    found = _judged("3.13", "slices")
    assert not found.found, found


def test_c_e_s_e_a_folded_sum_cut_by_a_subscript_is_charged_to_the_time_budget():
    """Spec 13 (E, bytecode): the joined length of a folded sum that a subscript cuts is charged to the time budget, so a chain of
    4,096-character products (1,000 times the source's own length) under a one-character cut cannot defeat the deadline."""
    terms = 200
    source = "x = (" + " + ".join(["('a' * 4096)"] * terms) + ")[0]\n"
    charged = []
    bytecode._folded_and_annotations(source, charged.append)
    assert sum(charged) >= terms * 4096

    class Spent(Exception):
        pass

    budget = [100_000]

    def tiny(weight: int) -> None:
        budget[0] -= weight
        if budget[0] < 0:
            raise Spent

    with pytest.raises(Spent):
        bytecode._folded_and_annotations(source, tiny)


def test_c_e3_the_model_folds_what_cpython_folds_and_nothing_else():
    """C-E3: what CPython 3.8 to 3.15 fold, checked against each interpreter's `compile` (the evidence is in the commit that set
    it): an integer index of a `str`, the integer an `int` or `bool` constant or any nesting of unary minus and plus on one spells
    (all releases); a slice whose bounds are absent, `None`, or `int` or `bool` constants with a step that is not 0 (3.14 and
    3.15, which never fold a bound under a unary minus or plus, so never a negative step); a folded sum as the base. Never a
    chain (only its inner slice), a tuple, an index out of range, a step of 0, an index of `bytes`, a name, or a stored
    subscript."""
    assert _folded('a = "abcdef"[1:]\nb = "abcdef"[2:4]\nc = "abcdef"[::2]\nd = "abcdef"[-1]\ne = "abc"[1]\n') == {
        "bcdef", "cd", "ace", "f", "b"}
    assert _folded('x = ("ab" + "cdef")[2:]\n') == {"abcdef", "cdef"}  # the base's own fold stays (r1:F1)
    assert _folded('x = b"abcd"[1:3]\n') == {b"bc"}
    assert _folded('x = "abcdef"[True:3]\ny = "abcdef"[None:2]\nz = "abcdef"[1:5:True]\n') == {"bc", "ab", "bcde"}
    assert _folded('a = "abcdef"[True]\nb = "abcdef"[False]\nc = "abcdef"[--1]\nd = "abcdef"[-+1]\ne = "abcdef"[+2]\n') == {
        "b", "a", "f", "c"}
    assert _folded('x = "abcdef"[1:][0:3]\n') == {"bcdef"}  # a chain: the inner slice only, never "bcd"
    for source in ('x = ("abc", "def")[0]\n', 'x = "abcdef"[9]\n', 'x = "abcdef"[::0]\n', 'x = b"abcd"[1]\n', 'x = y[1:]\n',
                   'x = "abcdef"[::-1]\n', 'x = "abcdef"[3:1:-1]\n', 'x = "abcdef"[-3:]\n', 'x = "abcdef"[:-1]\n',
                   'x = "abcdef"[+1:]\n', 'x = "abcdef"[1:3:+1]\n'):
        assert _folded(source) == set(), source
    assert _folded('x = "abcdef"[1:3]\nx[1:2] = "q"\n') == {"bc"}


@pytest.mark.parametrize("signs", [1_000, 3_000, 20_000])
def test_c_e3_item_19_a_deep_chain_of_signs_is_no_crash_and_no_widening(signs):
    """C-E3 (item 19): an index under thousands of unary signs once recursed in the fold and raised `RecursionError` out of the
    source comparison. It now folds nothing (no widening), and the vocabulary of the source is still read from its tokens."""
    source = 'x = "abcdef"[' + "-" * signs + "1]\ny = 'kept'\n"
    assert _folded(source) == set()
    words = bytecode.vocabulary(source)
    assert words is not None and "kept" in words.strings


def test_c_e3_item_19_signs_up_to_the_cap_fold_as_cpython_folds_them():
    """C-E3 (item 19): up to `SIGNS_MAX` signs the index folds with the sign applied once (`--...-1`, an even count, is 1)."""
    even, odd = bytecode.SIGNS_MAX, bytecode.SIGNS_MAX - 1
    assert _folded('x = "abcdef"[' + "-" * even + "1]\n") == {"b"}
    assert _folded('x = "abcdef"[' + "-" * odd + "1]\n") == {"f"}
    assert _folded('x = "abcdef"[' + "-" * (even + 2) + "1]\n") == set()
