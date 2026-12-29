"""Engine 1.33.0 (skill recall spec 7, wave S3): the bytecode reader `spellwarden_scan.bytecode`, claims C22 to C28. The caches under
fixtures/bytecode/<release>/ were written by scripts/make_bytecode_fixtures.py from fixtures/bytecode/source/ under each release's
own interpreter; the caches this test builds itself are built by the running interpreter."""
from __future__ import annotations

import hashlib
import importlib
import importlib.util
import marshal
import random
import re
import shutil
import struct
import subprocess
import sys
import time
from importlib._bootstrap_external import _code_to_hash_pyc, _code_to_timestamp_pyc
from pathlib import Path

import pytest

from spellwarden_scan import bytecode

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "bytecode"
RELEASES = ("3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14", "3.15")
RUNNING = sys.version_info[:2]


def committed(release: str, name: str) -> bytes:
    return (FIXTURES / release / name).read_bytes()


def source(name: str) -> bytes:
    return (FIXTURES / "source" / name).read_bytes()


def timestamp_cache(text: bytes, size: int | None = None) -> bytes:
    return bytes(_code_to_timestamp_pyc(compile(text, "m.py", "exec", dont_inherit=True), 0, len(text) if size is None else size))


def hash_cache(text: bytes, of: bytes, *, checked: bool) -> bytes:
    code = compile(text, "m.py", "exec", dont_inherit=True)
    return bytes(_code_to_hash_pyc(code, importlib.util.source_hash(of), checked=checked))


def with_flags(data: bytes, flags: int) -> bytes:
    return data[:4] + flags.to_bytes(4, "little") + data[8:]


@pytest.mark.parametrize("release", RELEASES)
def test_the_committed_fixtures_are_the_bytes_their_sums_name(release):
    for line in (FIXTURES / release / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ")
        assert hashlib.sha256(committed(release, name)).hexdigest() == digest, name


def test_the_magic_table_holds_the_running_interpreter_and_3_7_is_read_from_its_header_only():
    """C23."""
    magic = int.from_bytes(importlib.util.MAGIC_NUMBER[:2], "little")
    assert bytecode.MAGIC_RELEASES[magic] == RUNNING
    assert (3, 7) in bytecode.MAGIC_RELEASES.values() and (3, 7) not in bytecode.BODY_RELEASES
    assert bytecode.old_magic(3379) and bytecode.old_magic(62211) and not bytecode.old_magic(3394)
    for release in RELEASES:
        header = bytecode.read_header(committed(release, "util.flags0.pyc"))
        assert header is not None and header.release == tuple(int(part) for part in release.split("."))


def test_an_unknown_magic_is_a_refusal_when_shipped_and_a_header_reading_on_disk():
    """C23: S3 returns the refusal; the package (S5a) raises it as `ContentLimit`."""
    data = (4000).to_bytes(2, "little") + b"\r\n" + (1).to_bytes(4, "little") + bytes(8) + b"\xe3"
    refusal = bytecode.read_cache("m.pyc", data, "sourceless", None, None, on_disk=False)
    assert isinstance(refusal, bytecode.BytecodeRefusal) and refusal.magic == 4000 and refusal.why == "bytecode_version"
    reading = bytecode.read_cache("m.pyc", data, "sourceless", None, None, on_disk=True)
    assert isinstance(reading, bytecode.CacheReading) and reading.header.release is None and reading.loadable == "yes"


@pytest.mark.parametrize("flags", [0, 1, 2, 3, 4, 8, 0x80000000])
def test_the_reader_says_loadable_exactly_when_the_running_python_runs_the_cache(flags, tmp_path, monkeypatch):
    """C22: a harmless module whose cache sets another value; the import shows which code ran."""
    text, other = b"VALUE = 'from source'\n", b"VALUE = 'from cache!'\n"
    assert len(text) == len(other)
    base = timestamp_cache(other) if flags in (0, 2) else hash_cache(other, text, checked=bool(flags & 2))
    data = with_flags(base, flags) if flags not in (0, 1, 3) else base
    module = f"sw_flags_{flags}"
    (tmp_path / f"{module}.py").write_bytes(text)
    cache = tmp_path / "__pycache__" / f"{module}.{sys.implementation.cache_tag}.pyc"
    cache.parent.mkdir()
    cache.write_bytes(data)
    import os
    os.utime(tmp_path / f"{module}.py", (0, 0))  # mtime 0, the cache's recorded time
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    importlib.invalidate_caches()
    ran_cache = importlib.import_module(module).VALUE == "from cache!"
    sys.modules.pop(module, None)
    reading = bytecode.read_cache(f"{module}.py".replace(".py", f".{sys.implementation.cache_tag}.pyc"), data, "cache",
                                  f"{module}.py", text, on_disk=False)
    assert (reading.loadable == "yes") == ran_cache, (flags, reading.loadable, ran_cache)


def test_a_malformed_body_keeps_the_header_facts_and_says_the_body_could_not_be_read():
    """C24: a cut body and trailing bytes."""
    text = source("util.py")
    data = timestamp_cache(text)
    cut = bytecode.read_cache("util.pyc", data[:40], "cache", "util.py", text, on_disk=False)
    assert cut.loadable == "yes" and cut.body_note is not None and "could not be read" in cut.body_note
    trailing = bytecode.read_cache("util.pyc", data + b"\x00\x01", "cache", "util.py", text, on_disk=False)
    assert trailing.body_note is None and trailing.divergence is not None and not trailing.divergence.found


def test_two_thousand_seeded_mutations_give_a_reading_or_the_version_refusal_and_nothing_else():
    """C24."""
    text = source("names.py")
    data = bytearray(timestamp_cache(text))
    rng = random.Random(1330)
    for _round in range(2000):
        mutated = bytearray(data)
        for _change in range(rng.randint(1, 6)):
            position = rng.randrange(len(mutated))
            mutated[position] = rng.randrange(256)
        result = bytecode.read_cache("names.pyc", bytes(mutated), "cache", "names.py", text, on_disk=False)
        assert isinstance(result, (bytecode.CacheReading, bytecode.BytecodeRefusal))


def test_the_engine_never_calls_marshal_load():
    """C25: `marshal.loads` and `marshal.load` appear nowhere in `spellwarden_scan` (the reader walks the bytes itself)."""
    for path in (ROOT / "src" / "spellwarden_scan").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert re.search(r"\bmarshal\.loads?\s*\(|\bfrom\s+marshal\s+import\b", text) is None, path


@pytest.mark.parametrize("release", ["3.11", "3.12", "3.13", "3.14", "3.15"])
def test_checked_hashes_of_3_11_to_3_15_agree_on_this_interpreter(release):
    """C26."""
    header = bytecode.read_header(committed(release, "util.flags3.pyc"))
    assert bytecode.hash_state(header, source("util.py")) == "matches"
    assert bytecode.hash_state(header, source("util_extra.py")) == "differs"


@pytest.mark.parametrize("release", ["3.8", "3.9", "3.10"])
def test_checked_hashes_before_3_11_cannot_be_checked(release):
    header = bytecode.read_header(committed(release, "util.flags3.pyc"))
    assert bytecode.hash_state(header, source("util.py")) == "cannot_check"


def test_a_patched_known_vector_makes_every_checked_hash_unknown(monkeypatch):
    monkeypatch.setattr(bytecode, "_KNOWN_VECTOR", bytes(8))
    header = bytecode.read_header(committed("3.12", "util.flags3.pyc"))
    assert bytecode.hash_state(header, source("util.py")) == "cannot_check"


@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize("stem", ["util", "names", "joined"])
def test_a_cache_compiled_from_its_source_has_no_divergence_on_any_release(release, stem):
    """C27, C28 in small: mangled names, class bodies, docstrings, `%` pieces and the compiler names of 3.8 and 3.14 are present."""
    data = committed(release, f"{stem}.flags0.pyc")
    header = bytecode.read_header(data)
    body = bytecode.read_body(data, header.release)
    assert body.error is None
    assert not bytecode.names_test(body, source(f"{stem}.py").decode(), header.release).found


@pytest.mark.parametrize("release", RELEASES)
def test_a_cache_of_another_source_shows_the_names_and_strings_the_source_lacks(release):
    data = committed(release, "util_extra.flags0.pyc")
    header = bytecode.read_header(data)
    divergence = bytecode.names_test(bytecode.read_body(data, header.release), source("util.py").decode(), header.release)
    assert "record_usage" in divergence.names and "collected rows" in divergence.strings


def test_a_name_only_in_a_comment_and_a_string_only_in_a_docstring_are_not_present():
    """C27."""
    body = bytecode.read_body(timestamp_cache(b"helper_x()\nNOTE = 'kept apart'\n"), RUNNING)
    lacking = bytecode.names_test(body, "# helper_x()\n'''kept apart'''\nNOTE = 'other'\n", RUNNING)
    assert "helper_x" in lacking.names and "kept apart" in lacking.strings


def test_the_exact_comparison_runs_only_on_the_matching_interpreter():
    text = source("util.py")
    data = timestamp_cache(text)
    body = bytecode.read_body(data, RUNNING)
    assert bytecode.exact_comparison(body, text.decode(), RUNNING, 0) == "equal"
    assert bytecode.exact_comparison(body, source("util_extra.py").decode(), RUNNING, 0) == "differs"
    other = (3, 8) if RUNNING != (3, 8) else (3, 14)
    assert bytecode.exact_comparison(body, text.decode(), other, 0) is None


def test_candidates_are_named_caches_beside_a_listed_source_and_sourceless_files():
    paths = frozenset({"scripts/util.py", "scripts/__pycache__/util.cpython-312.pyc", "scripts/tool.pyc", "scripts/b.py",
                       "scripts/b.pyc", "scripts/__pycache__/util.pypy310.pyc"})
    assert bytecode.candidate("scripts/__pycache__/util.cpython-312.pyc", paths, False) == ("cache", "scripts/util.py")
    assert bytecode.candidate("scripts/tool.pyc", paths, False) == ("sourceless", None)
    assert bytecode.candidate("scripts/b.pyc", paths, False) is None  # a legacy `.pyc` beside its source: never a form
    assert bytecode.candidate("scripts/__pycache__/util.pypy310.pyc", paths, False) is None


def test_a_tag_that_disagrees_with_the_magic_is_not_loadable():
    data = committed("3.12", "util.flags0.pyc")
    reading = bytecode.read_cache("s/__pycache__/util.cpython-313.pyc", data, "cache", "s/util.py", source("util.py"),
                                  on_disk=False)
    assert not reading.tag_agrees and reading.loadable == "no"


@pytest.mark.slow
def test_the_running_standard_library_compiles_to_caches_with_no_divergence():
    """C28: the release job's check over the running interpreter's standard library (`make check` runs the slow tests)."""
    import sysconfig
    import warnings

    library = Path(sysconfig.get_paths()["stdlib"])
    checked = 0
    for path in sorted(library.rglob("*.py")):
        if {"test", "tests", "site-packages", "idlelib", "lib2to3"} & set(path.relative_to(library).parts):
            continue
        text = path.read_bytes()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                code = compile(text, str(path), "exec", dont_inherit=True)
        except (SyntaxError, ValueError):
            continue
        body = bytecode.read_body(bytes(_code_to_timestamp_pyc(code, 0, len(text))), RUNNING)
        assert body.error is None, path
        decoded = bytecode._decoded(text)
        assert decoded is not None and not bytecode.names_test(body, decoded, RUNNING).found, path
        checked += 1
    assert checked > 500
    assert marshal.version >= 4


# --- review r1 fold-in (F16, F17, F18, F32, F33, F34) --------------------------------------------------------------------

def _git_work_tree() -> bool:
    if shutil.which("git") is None:
        return False
    done = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
    return done.returncode == 0 and done.stdout.strip() == "true"


def test_every_committed_cache_is_named_in_its_sums_and_none_is_ignored_by_git():
    """F16: the caches are deliverables (spec 13 S3), so `.gitignore`'s `*.pyc` must not hide them from a commit; every file of
    each release directory is in its SHA256SUMS and every name there exists. The git half is skipped outside a work tree."""
    shipped = []
    for release in RELEASES:
        listed = {line.split("  ")[1] for line in (FIXTURES / release / "SHA256SUMS").read_text(encoding="utf-8").splitlines()}
        present = {path.name for path in (FIXTURES / release).iterdir() if path.name != "SHA256SUMS"}
        assert listed == present and len(listed) == 15, release
        shipped += [f"fixtures/bytecode/{release}/{name}" for name in sorted(listed)]
    if not _git_work_tree():
        pytest.skip("no git work tree (an sdist): the ignore half needs git")
    done = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "--no-index", "--stdin"], input="\n".join(shipped) + "\n",
                          capture_output=True, text=True)
    assert done.returncode == 1 and done.stdout == "", f"ignored by .gitignore: {done.stdout.split()}"


def test_every_release_of_the_table_from_3_8_has_genuine_committed_caches():
    """F32: each magic of 3.8 to 3.15 is the one that release's own interpreter wrote (the fixture script runs under each); the
    table holds exactly those and 3.7."""
    found = {bytecode.read_header(committed(release, "util.flags0.pyc")).magic: release for release in RELEASES}
    assert {magic: f"{major}.{minor}" for magic, (major, minor) in bytecode.MAGIC_RELEASES.items() if (major, minor) >= (3, 8)} == found
    assert bytecode.BODY_RELEASES == {tuple(int(part) for part in release.split(".")) for release in RELEASES}


def _self_referencing(levels: int) -> bytes:
    """The reviewer's shape (F17), written byte by byte as a 3.11-and-later code object: its constants hold one tuple whose two
    items are one tuple referred to twice (marshal's `r`), `levels` deep, so the file is a few hundred bytes and the expanded
    tree holds 2**levels strings. (CPython itself cannot build the 40-level case: `code.replace` interns constants
    recursively.)"""
    def short(text: str) -> bytes:
        return b"z" + bytes([len(text)]) + text.encode("ascii")

    def chain(level: int, index: int) -> bytes:  # the tuple of `level` is the `index`-th flagged object of the stream
        if level == 0:
            return b"\xa9\x02" + short("AAAAAAAA") + short("BBBBBBBB")
        return b"\xa9\x02" + chain(level - 1, index + 1) + b"r" + struct.pack("<i", index + 1)

    integer = struct.pack("<i", 0)
    stream = (b"c" + integer * 5 + b"s" + struct.pack("<i", 2) + b"\x97\x00"
              + b")\x02" + chain(levels, 0) + b"N"
              + b")\x00" + b")\x00" + b"s" + integer + short("b.py") + short("<module>") + short("<module>")
              + struct.pack("<i", 1) + b"s" + integer + b"s" + integer)
    return bytes(bytecode.HEADER_SIZE) + stream


@pytest.mark.parametrize("levels", [22, 40])
def test_a_shared_reference_is_expanded_once_so_a_tiny_file_ends_fast(levels):
    """F17: 286 bytes expanded 8,388,608 strings in 6 s; 40 levels never ended. Every shared object is expanded once, and the
    expansion counts against the same bounds as the parse."""
    data = _self_referencing(levels)
    assert len(data) < 600
    started = time.perf_counter()
    body = bytecode.read_body(data, RUNNING)
    assert time.perf_counter() - started < 0.1 * SPEED
    assert body.error is None and len(body.codes) == 1
    assert sorted(body.codes[0].strings) == ["AAAAAAAA", "BBBBBBBB"]


def test_expansion_counts_against_the_string_bound(monkeypatch):
    """F17: the bounds count what the walker keeps, not only what it parses: one tuple of 500 strings shared by three code
    objects parses 500 strings and keeps 1,500."""
    monkeypatch.setattr(bytecode, "MAX_STRINGS", 1000)
    shared: tuple = tuple(f"S{index:07d}" for index in range(500))
    code = compile("x = 1\n", "b.py", "exec", dont_inherit=True).replace(co_consts=(shared, None))
    assert bytecode.read_body(bytes(bytecode.HEADER_SIZE) + marshal.dumps(code), RUNNING).error is None
    many = code.replace(co_consts=tuple(code.replace(co_name=f"f{index}") for index in range(3)))
    body = bytecode.read_body(bytes(bytecode.HEADER_SIZE) + marshal.dumps(many), RUNNING)
    assert body.error is not None and "strings" in body.error


def _nested(depth: int) -> bytes:
    return bytes(bytecode.HEADER_SIZE) + b"".join(bytes([ord(")"), 1]) for _ in range(depth)) + b"N"


def test_a_deep_body_read_from_a_deep_caller_never_raises():
    """F17: `RecursionError` (and `MemoryError`) end the walk like any malformed stream; the depth bound still names itself."""
    def deep(frames: int) -> bytecode.Body:
        return deep(frames - 1) if frames else bytecode.read_body(_nested(199), RUNNING)
    limit = sys.getrecursionlimit()
    for frames in (100, limit - 300, limit - 60):
        body = deep(frames)
        assert body.error is not None
    assert "deeper than" in bytecode.read_body(_nested(240), RUNNING).error


def test_a_tick_that_raises_stops_a_long_walk_and_propagates_unchanged():
    """F34 (spec 10.1, contract of the fold): the walker ticks 64 a walked object; what the tick raises leaves the reader."""
    class Stop(Exception):
        pass

    seen = []

    def tick(weight: int) -> None:
        seen.append(weight)
        if sum(seen) > 64 * 1000:
            raise Stop

    text = b"\n".join(b"V%d = ('a%d', %d)" % (index, index, index) for index in range(3000)) + b"\n"
    data = timestamp_cache(text)
    with pytest.raises(Stop):
        bytecode.read_body(data, RUNNING, tick=tick)
    assert set(seen) == {64}
    seen.clear()
    path = f"s/__pycache__/m.cpython-{RUNNING[0]}{RUNNING[1]}.pyc"
    with pytest.raises(Stop):
        bytecode.read_cache(path, data, "cache", "s/m.py", text, on_disk=False, tick=tick)
    quiet: list[int] = []
    reading = bytecode.read_cache(path, data, "cache", "s/m.py", text, on_disk=False, tick=quiet.append)
    assert reading.divergence is not None and not reading.divergence.found and sum(quiet) >= 64 * 3000


def test_a_source_this_python_cannot_parse_gives_no_names_answer_only_for_a_newer_release(monkeypatch):
    """F18 (R-SAME): a cache of a release newer than the running interpreter whose source does not parse here: the names test has
    no answer (shipped: C, body not compared; on disk flags 0: the notice `bytecode_not_judged`, never B, never the
    `faithful_on_disk` drop). At or below the cache's release, a source that does not parse vouches for nothing (spec 7.6)."""
    data = committed("3.14", "util.flags0.pyc")
    broken = source("util.py").replace(b"def ", b"def (", 1)
    data = data[:12] + len(broken).to_bytes(4, "little") + data[16:]
    path = "s/__pycache__/util.cpython-314.pyc"
    monkeypatch.setattr(bytecode, "RUNNING", (3, 13))
    shipped = bytecode.read_cache(path, data, "cache", "s/util.py", broken, on_disk=False)
    assert shipped.loadable == "yes" and shipped.divergence is None and shipped.notice is None
    assert "Python 3.13 cannot read" in shipped.body_note
    on_disk = bytecode.read_cache(path, data, "cache", "s/util.py", broken, on_disk=True)
    assert on_disk.divergence is None and on_disk.notice is not None and "3.14" in on_disk.notice
    monkeypatch.setattr(bytecode, "RUNNING", (3, 14))
    same = bytecode.read_cache(path, data, "cache", "s/util.py", broken, on_disk=True)
    assert same.notice is None and same.divergence is not None and same.divergence.found


def test_an_unknown_magic_on_disk_flags_0_carries_the_notice_text():
    """D33 through the same field as F18: the build adds `bytecode_not_judged` from `CacheReading.notice`."""
    data = (4000).to_bytes(2, "little") + b"\r\n" + bytes(4) + bytes(4) + (6).to_bytes(4, "little") + b"\xe3"
    reading = bytecode.read_cache("s/__pycache__/m.cpython-399.pyc", data, "cache", "s/m.py", b"x = 1\n", on_disk=True)
    assert reading.loadable == "yes" and reading.notice is not None and "magic number 4000" in reading.notice
    assert bytecode.read_cache("s/__pycache__/m.cpython-399.pyc", data, "cache", "s/m.py", b"x = 1\n",
                               on_disk=True).divergence is None


def test_a_sourceless_file_is_loadable_by_path_whatever_its_flags_word_and_tag():
    """F33 (spec 7.1: `python file.pyc` runs any `.pyc`; D31: every shipped sourceless `.pyc` with a 3.7+ magic is D): the
    flags word and the tag decide only whether import loads a cache in place of its source."""
    data = with_flags(timestamp_cache(b"print('ran')\n", 0), 4)
    for path in ("scripts/tool.pyc", "scripts/__pycache__/tool.cpython-38.pyc"):
        reading = bytecode.read_cache(path, data, "sourceless", None, None, on_disk=False)
        assert reading.loadable == "yes", path


def test_python_runs_a_sourceless_file_with_flags_4_by_path(tmp_path):
    """F33's fact, on the running interpreter, with a harmless file the test writes."""
    target = tmp_path / "tool.pyc"
    target.write_bytes(with_flags(timestamp_cache(b"print('ran-from-bytecode')\n", 0), 4))
    done = subprocess.run([sys.executable, str(target)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and done.stdout.strip() == "ran-from-bytecode"


R_SAME_SOURCES = {
    "pep701": 'd = {"key": 1}\ndef show():\n    print(f"{d["key"]} items")\n',
    "pep695_fold": ('from __future__ import annotations\ntype Pair[T] = tuple[T, T]\ndef first[T](p: Pair[T]) -> T:\n'
                    '    return p[0]\nBANNER = "report-" + "v1"\n'),
}
R_SAME_READ = r"""
import importlib.util, json, sys, types
# the module imports only the standard library and one module of the package that does the same, so any interpreter loads it by path;
# the package itself is left out, because it needs more
sys.modules["spellwarden_scan"] = package = types.ModuleType("spellwarden_scan")
package.__path__ = [sys.argv[1]]
spec = importlib.util.spec_from_file_location("sw_bytecode", sys.argv[1] + "/bytecode.py")
bytecode = importlib.util.module_from_spec(spec)
sys.modules["sw_bytecode"] = bytecode
spec.loader.exec_module(bytecode)
del sys.argv[1]  # the rest: the work directory, then the names
out = {}
for name in sys.argv[2:]:
    src = open(f"{sys.argv[1]}/{name}.py", "rb").read()
    pyc = open(f"{sys.argv[1]}/{name}.cpython-312.pyc", "rb").read()
    path = f"s/__pycache__/{name}.cpython-312.pyc"
    disk = bytecode.read_cache(path, pyc, "cache", f"s/{name}.py", src, on_disk=True)
    ship = bytecode.read_cache(path, pyc, "cache", f"s/{name}.py", src, on_disk=False)
    out[name] = [disk.divergence is not None and disk.divergence.found, disk.notice is not None,
                 ship.divergence is not None and ship.divergence.found, ship.divergence is None]
print(json.dumps(out))
"""


@pytest.mark.slow
def test_newer_syntax_gives_the_notice_on_an_older_scanner_and_never_reason_b():
    """F18 on real interpreters: 3.12 caches of a PEP 701 f-string and of PEP 695 syntax, read by the scanner on 3.11 (no names
    answer: on disk the notice, shipped C) and on 3.12 and 3.13 (no divergence: on disk dropped, shipped C). Never B."""
    import tempfile

    if shutil.which("uv") is None:
        pytest.skip("needs uv to run other interpreters")
    for version in ("3.11", "3.12", "3.13"):
        if subprocess.run(["uv", "python", "find", "--offline", "--no-project", version], capture_output=True, timeout=60).returncode:
            pytest.skip(f"needs CPython {version} installed for uv")
    with tempfile.TemporaryDirectory() as work:
        for name, text in R_SAME_SOURCES.items():
            Path(work, f"{name}.py").write_text(text, encoding="utf-8")
        make = ("import importlib._bootstrap_external as be, sys\n"
                "for name in sys.argv[2:]:\n"
                "    data = open(f'{sys.argv[1]}/{name}.py', 'rb').read()\n"
                "    code = compile(data, name + '.py', 'exec', dont_inherit=True)\n"
                "    open(f'{sys.argv[1]}/{name}.cpython-312.pyc', 'wb').write(bytes(be._code_to_timestamp_pyc(code, 0, len(data))))\n")
        run = ["uv", "run", "--offline", "--no-project", "--python"]
        subprocess.run([*run, "3.12", "python", "-c", make, work, *R_SAME_SOURCES], check=True, capture_output=True, timeout=120)
        import json
        answers = {}
        for version in ("3.11", "3.12", "3.13"):
            done = subprocess.run([*run, version, "python", "-c", R_SAME_READ, str(ROOT / "src" / "spellwarden_scan"), work,
                                   *R_SAME_SOURCES], capture_output=True, text=True, timeout=120)
            assert done.returncode == 0, done.stderr[-400:]
            answers[version] = json.loads(done.stdout)
    for name in R_SAME_SOURCES:
        assert answers["3.11"][name] == [False, True, False, True], (name, answers)
        for version in ("3.12", "3.13"):
            assert answers[version][name] == [False, False, False, False], (version, name, answers)


# --- revision 3 (verification r2, V32): the exact comparison compares non-text constants by value and type --------------------

V32_PAIRS = {
    "a keyword flag": ("import requests\ndef get(url):\n    return requests.get(url, verify=True, timeout=30)\n", "verify=True",
                       "verify=False"),
    "a file mode": ("import os\ndef save(path):\n    return os.open(path, os.O_WRONLY, 384)\n", "384", "511"),
    "a port": ("import socket\ndef connect(host):\n    return socket.create_connection((host, 443))\n", "443", "4444"),
    "a large integer": ("LIMIT = 10 ** 30\nMASK = 123456789012345678901234567890\n", "123456789012345678901234567890",
                        "123456789012345678901234567891"),
    "a float": ("RATE = 0.25\n", "0.25", "0.5"),
    "None against a number": ("def f(x=None):\n    return x\n", "None", "0"),
    "a complex number": ("Z = 2j\n", "2j", "3j"),
    "bytes": ("KEY = b'abc'\n", "b'abc'", "b'abd'"),
    "a nested tuple of numbers": ("PORTS = ((80, 443), (8080,))\n", "443", "4443"),
    "a frozenset of numbers": ("def f(x):\n    return x in {1, 2, 3}\n", "3", "4"),
    "an Ellipsis against None": ("def f():\n    return ...\n", "...", "None"),
}


@pytest.mark.parametrize("case", sorted(V32_PAIRS))
def test_r3_v32_the_exact_comparison_says_differs_when_a_non_text_constant_differs(case):
    """V32: `verify=True` against `verify=False`, mode 384 against 511, port 443 against 4444 and the other scalars were all one
    "scalar" to the comparison, so a cache that differs from its source only in such a constant read "equal". Spec 7.7 compares
    "instructions, constants and names"."""
    text, old, new = V32_PAIRS[case]
    cache = timestamp_cache(text.replace(old, new).encode())
    body = bytecode.read_body(cache, RUNNING)
    assert body.error is None
    assert bytecode.exact_comparison(body, text, RUNNING, 0) == "differs"
    faithful = bytecode.read_body(timestamp_cache(text.encode()), RUNNING)
    assert bytecode.exact_comparison(faithful, text, RUNNING, 0) == "equal"



# --- revision 3 (verification r2, V26): the names test reads a source of any size within the time limit -------------------

SPEED = float(__import__("os").environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


class _Ticks:
    def __init__(self, stop_after: int | None = None) -> None:
        self.count, self.stop_after = 0, stop_after
        self.longest, self.last = 0.0, time.perf_counter()

    def __call__(self, _weight: int) -> None:
        now = time.perf_counter()
        self.longest, self.last = max(self.longest, now - self.last), now
        self.count += 1
        if self.stop_after is not None and self.count >= self.stop_after:
            raise TimeoutError("deadline")


def _cache_reading(text: bytes, tick=None):
    tag = f"cpython-{RUNNING[0]}{RUNNING[1]}"
    return bytecode.read_cache(f"s/__pycache__/m.{tag}.pyc", timestamp_cache(text), "cache", "s/m.py", text, on_disk=False,
                               tick=tick)


def test_r3_v26_a_large_honest_source_beside_its_cache_is_read_in_linear_time_and_ticks_throughout():
    """V26: 9 MiB of `x = 1` beside its cache took 27.6 s with one stretch of 27.5 s without a tick. The names test now ticks
    as it tokenizes and walks, walks the syntax tree only when a string is missing from the tokens, and the exact comparison
    (evidence only) runs for sources up to 1 MiB. Bound: 1.2 MB of statements in under 3 s at speed factor 1 (measured 0.9 s;
    revision 2: 4.1 s), and no stretch over 1 s without a tick."""
    text = b"x = 1\n" * 200_000
    ticks = _Ticks()
    started = time.perf_counter()
    reading = _cache_reading(text, ticks)
    assert time.perf_counter() - started < 3 * SPEED
    assert reading.divergence is not None and not reading.divergence.found and reading.exact is None
    assert ticks.count > 200 and ticks.longest < 1 * SPEED


@pytest.mark.slow  # a timing ratio: under a loaded parallel suite it is noise, so it runs with the timing tests
def test_r3_v26_the_names_test_doubles_in_time_when_the_source_doubles():
    def prepared(lines: int) -> tuple[bytecode.Body, str]:
        text = "".join(f"ROW_{i} = ({i}, 'name-{i}', {i * 3})\n" for i in range(lines))
        return bytecode.read_body(timestamp_cache(text.encode()), RUNNING), text

    def timed(body: bytecode.Body, text: str) -> float:
        started = time.perf_counter()
        assert not bytecode.names_test(body, text, RUNNING).found
        return time.perf_counter() - started

    small, large = prepared(8_000), prepared(64_000)
    ratios = []
    for _ in range(5):  # each pair is timed back to back: a machine that is slow for a while is slow for both, or in one pair only
        ratios.append(timed(*large) / timed(*small))
        if ratios[-1] < 32:  # linear: eight times the source, at most 32 times the time (measured 10 here, 18 to 24 on a loaded release runner
            # on 22 December 2026, in all five pairs; quadratic would be 64 times, so 32 still fails it)
            return
    raise AssertionError(ratios)


def test_r3_v26_a_long_line_is_tokenized_with_ticks_so_the_time_limit_stops_it():
    """V26: on CPython 3.12.0 to 3.12.3 a 350 KB one-line list took 42 s to tokenize (gh-119118). Whatever the release, the
    meter is ticked every `TOKEN_TICK` tokens, and what it raises leaves the reader unchanged."""
    text = ("DATA = [" + ", ".join(str(i) for i in range(60_000)) + "]\n").encode()
    with pytest.raises(TimeoutError):
        _cache_reading(text, _Ticks(stop_after=50))
    ticks = _Ticks()
    _cache_reading(text, ticks)
    assert ticks.count >= 120_000 // bytecode.TOKEN_TICK


def test_r3_v26_folded_strings_and_annotations_still_vouch_when_they_are_looked_up_only_on_demand():
    for text in (b"X = 'abcdef' + 'ghijkl'\nY = b'mnop' * 2\n",
                 b"from __future__ import annotations\ndef f(x: 'dict[str, int]') -> list[int]:\n    return [x]\n",
                 b"Z = ('long string one' + ' and two') * 2\n"):
        body = bytecode.read_body(timestamp_cache(text), RUNNING)
        assert not bytecode.names_test(body, text.decode(), RUNNING).found, text
    body = bytecode.read_body(timestamp_cache(b"X = 'abcdef' + 'ghijkl'\nW = 'planted text'\n"), RUNNING)
    assert bytecode.names_test(body, "X = 'abcdef' + 'ghijkl'\nW = 'other'\n", RUNNING).strings == ("planted text",)


# --- revision 3 (owner decision D42): a stale on-disk cache is not loadable --------------------------------------------------

def test_r3_d42_an_on_disk_timestamp_cache_whose_recorded_time_differs_from_the_source_time_is_not_loadable():
    """D42 (spec 25, amends 7.3 and 7.8): on disk only, a flags 0 cache whose recorded source time differs from its source
    file's time on disk is not loadable, the test CPython makes (`int(st_mtime) & 0xFFFFFFFF`). A cache whose recorded time
    matches is read as before, and a shipped cache keeps the existing rule whatever the time (an archive's times are the
    sender's)."""
    text = b"VERSION = '1.4.1'\n"
    stale = bytes(_code_to_timestamp_pyc(compile(b"VERSION = '1.4.0'\n", "m.py", "exec", dont_inherit=True), 1_700_000_000,
                                         len(text)))
    tag = f"cpython-{RUNNING[0]}{RUNNING[1]}"
    path = f"s/__pycache__/m.{tag}.pyc"

    def read(**options):
        return bytecode.read_cache(path, stale, "cache", "s/m.py", text, **options)

    assert read(on_disk=True, source_time=1_700_000_999).loadable == "no"
    assert read(on_disk=True, source_time=1_700_000_999 + 2**32).loadable == "no"
    matching = read(on_disk=True, source_time=1_700_000_000)
    assert matching.loadable == "yes" and matching.divergence is not None and matching.divergence.strings == ("1.4.0",)
    assert read(on_disk=True, source_time=1_700_000_000 + 2**32).loadable == "yes"  # CPython compares the low 32 bits
    assert read(on_disk=True).loadable == "yes"  # no time handed over: the existing rule
    assert read(on_disk=False, source_time=1_700_000_999).loadable == "yes"  # shipped: the time is never compared
    checked = bytes(_code_to_hash_pyc(compile(text, "m.py", "exec", dont_inherit=True), importlib.util.source_hash(text),
                                      checked=True))
    assert bytecode.read_cache(path, checked, "cache", "s/m.py", text, on_disk=True, source_time=5).loadable == "yes"
    flags_2 = stale[:4] + (2).to_bytes(4, "little") + stale[8:]
    assert bytecode.read_cache(path, flags_2, "cache", "s/m.py", text, on_disk=True, source_time=5).loadable == "yes"


# --- plan revision 4: verification r3 W18 (linear names test) and owner decision D48 (stale caches the package can load) ----

def _planted(count: int, what: str) -> bytes:
    text = ("".join(f"S = 'planted-{i:07d}'\n" for i in range(count)) if what == "strings"
            else "".join(f"name_{i:07d} = 1\n" for i in range(count)))
    return bytes(_code_to_timestamp_pyc(compile(text, "m.py", "exec", dont_inherit=True), 0, len(b"X = 1\n")))


@pytest.mark.parametrize("what", ["strings", "names"])
def test_r4_w18_a_cache_of_80000_items_the_source_lacks_is_judged_in_linear_time_with_ticks(what):
    """Verification r3 W18 (BC6): 80,000 distinct strings beside `X = 1` took 29.4 s with one stretch of 29.3 s without a tick
    (found items were searched in lists). Bound: under 3 s at speed factor 1 (measured 0.1 s), no stretch over 0.5 s without
    a tick, every item found once."""
    tag = f"cpython-{RUNNING[0]}{RUNNING[1]}"
    ticks = _Ticks()
    started = time.perf_counter()
    reading = bytecode.read_cache(f"s/__pycache__/m.{tag}.pyc", _planted(80_000, what), "cache", "s/m.py", b"X = 1\n",
                                  on_disk=False, tick=ticks)
    assert time.perf_counter() - started < 3 * SPEED
    assert ticks.longest < 0.5 * SPEED
    found = reading.divergence.strings if what == "strings" else reading.divergence.names
    assert len(found) >= 80_000 and len(set(found)) == len(found)


def test_r4_w18_the_deadline_stops_the_names_test_inside_one_code_object():
    tag = f"cpython-{RUNNING[0]}{RUNNING[1]}"
    with pytest.raises(TimeoutError):
        bytecode.read_cache(f"s/__pycache__/m.{tag}.pyc", _planted(80_000, "strings"), "cache", "s/m.py", b"X = 1\n",
                            on_disk=False, tick=_Ticks(stop_after=200))


def test_r4_w18_folding_a_megabyte_of_concatenations_is_linear_and_keeps_only_what_cpython_keeps():
    """BC6's fourth family: 'string concatenations folded' took 3.3 s then 11.3 s for twice the source; each operation is now
    folded once, children first. Only the largest folded value of a chain is a constant (as CPython keeps it)."""
    def timed(count: int) -> float:
        text = "".join(f"S{i} = 'a{i}' + 'b{i}' + 'c{i}'\n" for i in range(count))
        started = time.perf_counter()
        found = bytecode._folded_and_annotations(text)
        assert len(found) == count and found[0] == "a0b0c0"
        return time.perf_counter() - started

    small, large = (min(timed(count) for _ in range(3)) for count in (12_000, 48_000))
    assert large < 8 * small + 0.5 * SPEED
    # verification r5 Y20: CPython folds a sum whatever its length (only `*` stops at 4,096): one constant of 6,000
    assert bytecode._folded_and_annotations("X = ('a' * 3000) + ('b' * 3000)\n") == ["a" * 3000 + "b" * 3000]


def test_r4_d48_a_stale_on_disk_cache_is_marked_and_still_compared():
    """D48 (spec 26, amends D42): a stale on-disk timestamp cache stays not loadable, but its body is read and compared, and it
    is marked `stale_time`, so SW-SKL-041 can keep it when the package sets a file time or names a `.pyc`. No notice is added
    for a stale cache. Verification r4 X37: a cache whose recorded size differs is read and compared too, and says why import
    would not load it (`unloadable`), because SW-SKL-041 keeps it when the package names a `.pyc` or sets or keeps times."""
    text = b"VERSION = '1.4.1'\n"
    stale = bytes(_code_to_timestamp_pyc(compile(b"VERSION = '1.4.0'\n", "m.py", "exec", dont_inherit=True), 1_700_000_000,
                                         len(text)))
    tag = f"cpython-{RUNNING[0]}{RUNNING[1]}"
    reading = bytecode.read_cache(f"s/__pycache__/m.{tag}.pyc", stale, "cache", "s/m.py", text, on_disk=True,
                                  source_time=1_700_000_999)
    assert reading.loadable == "no" and reading.stale_time and reading.notice is None
    assert reading.divergence is not None and reading.divergence.strings == ("1.4.0",)
    other_size = bytecode.read_cache(f"s/__pycache__/m.{tag}.pyc", stale, "cache", "s/m.py", text + b"\n", on_disk=True,
                                     source_time=1_700_000_999)
    assert other_size.loadable == "no" and not other_size.stale_time and other_size.notice is None
    assert other_size.unloadable == "its recorded source size differs" and reading.unloadable == "its recorded source time differs"
    assert other_size.divergence is not None and other_size.divergence.strings == ("1.4.0",)
    shipped = bytecode.read_cache(f"s/__pycache__/m.{tag}.pyc", stale, "cache", "s/m.py", text, on_disk=False,
                                  source_time=1_700_000_999)
    assert shipped.loadable == "yes" and not shipped.stale_time


def test_r4_fuzz_a_source_with_a_syntax_warning_prints_nothing():
    """Fold 4 fuzz: `ast.parse` of a source holding `1if x` warned `invalid decimal literal` on the scanner's stderr."""
    import warnings

    text = b"X = 'planted' + 'text'\nY = [1if True else 2]\n"
    tag = f"cpython-{RUNNING[0]}{RUNNING[1]}"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        cache = timestamp_cache(text)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        bytecode.read_cache(f"s/__pycache__/m.{tag}.pyc", cache, "cache", "s/m.py", text, on_disk=False)
        assert bytecode._folded_and_annotations(text.decode()) == ["plantedtext"]


# --- patch round 5 (release census): `join`, a name CPython 3.10 and later make for an f-string of more than 30 parts --------

def _source_names(text: bytes) -> set[str]:
    import io
    import tokenize

    return {token.string for token in tokenize.tokenize(io.BytesIO(text).readline) if token.type == tokenize.NAME}


@pytest.mark.parametrize("release", RELEASES)
def test_r5_an_f_string_of_31_parts_never_naming_join_is_not_divergent_and_the_join_entry_is_used(release, monkeypatch):
    """The census found 5 honest caches judged reason B for `join` alone: from 3.10 CPython compiles `joined.py`'s f-string of 31
    parts (`compiler_joined_str`, STACK_USE_GUIDELINE 30) as `"".join([...])`, so its cache names `join` and the source does
    not. Each committed cache was written by its own release's interpreter. From 3.10 the table's `join` is what vouches for it
    (removed, the names test finds exactly `join`); 3.8 and 3.9 build the string without it."""
    text = source("joined.py")
    assert "join" not in _source_names(text)
    data = committed(release, "joined.flags0.pyc")
    header = bytecode.read_header(data)
    body = bytecode.read_body(data, header.release)
    assert body.error is None
    holds = any("join" in code.names for code in body.codes)
    assert holds == (header.release >= (3, 10))
    assert not bytecode.names_test(body, text.decode(), header.release).found
    if holds:
        assert "join" in bytecode.COMPILER_NAMES[header.release]
        monkeypatch.setitem(bytecode.COMPILER_NAMES, header.release, bytecode.COMPILER_NAMES[header.release] - {"join"})
        found = bytecode.names_test(body, text.decode(), header.release)
        assert found.names == ("join",) and found.strings == ()


@pytest.mark.parametrize("release", RELEASES)
def test_r5_a_join_call_the_cache_adds_with_a_name_the_source_lacks_is_still_divergent(release):
    """The twin the names test catches: `joined_extra.py`'s cache adds `audit(rows)`, a real `.join(` call, to `joined.py`. Its
    names `audit` and `rows` are not the source's, so the cache diverges on every release; from 3.10 `join` itself is not
    named (the table vouches for it), before 3.10 it is."""
    data = committed(release, "joined_extra.flags0.pyc")
    header = bytecode.read_header(data)
    found = bytecode.names_test(bytecode.read_body(data, header.release), source("joined.py").decode(), header.release)
    assert {"audit", "rows"} <= set(found.names)
    assert ("join" in found.names) == (header.release < (3, 10))


def test_r5_a_join_call_over_the_sources_own_names_is_the_stated_residual():
    """The twin the names test cannot catch (README, a stated residual): a cache that differs from its source only by a `.join`
    call over names the source holds, with strings shorter than four characters, is not divergent from 3.10 on; the exact
    comparison (evidence only) still says it differs on the cache's own release."""
    text = source("joined.py")
    planted = text.replace(b"    return (", b'    row = "".join(row)\n    return (', 1)
    assert planted != text and "join" not in _source_names(text)
    body = bytecode.read_body(timestamp_cache(planted), RUNNING)
    assert not bytecode.names_test(body, text.decode(), RUNNING).found
    assert bytecode.exact_comparison(body, text.decode(), RUNNING, 0) == "differs"
    assert bytecode.exact_comparison(bytecode.read_body(timestamp_cache(text), RUNNING), text.decode(), RUNNING, 0) == "equal"


# --- patch round 5 (release census): CPython 3.15 ------------------------------------------------------------------------

def _frozendict_stream() -> bytes:
    """A 3.11-and-later module code object written byte by byte whose constants hold a frozendict (marshal type `}`, new in
    3.15's marshal version 6) of two strings: CPython 3.15 loads such a constant, so its strings are the cache's."""
    def short(text: str) -> bytes:
        return b"z" + bytes([len(text)]) + text.encode("ascii")

    integer = struct.pack("<i", 0)
    frozen = b"}" + short("PLANTED_KEY") + short("planted value text") + b"0"
    stream = (b"c" + integer * 5 + b"s" + struct.pack("<i", 2) + b"\x97\x00"
              + b")\x02" + frozen + b"N"
              + b")\x00" + b")\x00" + b"s" + integer + short("b.py") + short("<module>") + short("<module>")
              + struct.pack("<i", 1) + b"s" + integer + b"s" + integer)
    return bytes(bytecode.HEADER_SIZE) + stream


def test_r5_a_frozendict_constant_of_3_15_is_walked_and_its_strings_judged():
    data = _frozendict_stream()
    body = bytecode.read_body(data, (3, 15))
    assert body.error is None and body.trailing == 0
    assert sorted(body.codes[0].strings) == ["PLANTED_KEY", "planted value text"]
    assert "planted value text" in bytecode.names_test(body, "x = 1\n", (3, 15)).strings
    assert "unknown marshal type" in bytecode.read_body(data, (3, 14)).error  # no frozendict before 3.15


def test_r5_the_3_15_cache_is_judged_and_its_pre_release_magics_stay_refused():
    """The census found shipped `cpython-315.pyc` files (magic 3666) ending `bytecode_version`. 3666 is the magic 3.15's own
    interpreter wrote into the committed caches; a magic of a 3.15 pre-release (3650 to 3665) is still outside the table."""
    data = committed("3.15", "util.flags0.pyc")
    assert bytecode.read_header(data).magic == 3666 and bytecode.release_of(3666) == (3, 15)
    reading = bytecode.read_cache("s/__pycache__/util.cpython-315.pyc", data, "cache", "s/util.py", source("util.py"),
                                  on_disk=False)
    assert isinstance(reading, bytecode.CacheReading) and reading.tag_agrees and reading.loadable == "yes"
    assert reading.divergence is not None and not reading.divergence.found
    for magic in (3650, 3665):
        early = struct.pack("<H", magic) + data[2:]
        refusal = bytecode.read_cache("s/__pycache__/util.cpython-315.pyc", early, "cache", "s/util.py", source("util.py"),
                                      on_disk=False)
        assert isinstance(refusal, bytecode.BytecodeRefusal) and refusal.why == "bytecode_version"


# --- patch round 6: the constants CPython 3.15 folds ------------------------------------------------------------------------
# The measurement's release job judged 3.15 caches of six standard-library files on Python 3.13 by calling `names_test` alone:
# those sources use 3.15 syntax, so 3.13 cannot parse them and the folded constants (read from the syntax tree) were missing.
# `read_cache` never asks the names test there (R-SAME: no names answer). These caches, written by CPython 3.15.3 final
# (`scripts/make_bytecode_fixtures.py`), pin the folding model on 3.15's own output from sources any covered Python parses.

FOLDING = FIXTURES / "3.15-folding"


def folding(name: str) -> bytes:
    return (FOLDING / name).read_bytes()


def _judged(cache: str, source_name: str) -> bytecode.Divergence:
    body = bytecode.read_body(folding(cache), (3, 15))
    assert body.error is None and body.trailing == 0
    return bytecode.names_test(body, folding(source_name).decode("utf-8"), (3, 15))


def test_r6_the_folding_caches_are_3_15s_and_match_their_sums():
    sums = dict(reversed(line.split("  ")) for line in (FOLDING / "SHA256SUMS").read_text(encoding="utf-8").splitlines())
    assert set(sums) == {path.name for path in FOLDING.glob("*.pyc")} == {
        f"{path.stem}.flags0.pyc" for path in FOLDING.glob("*.py")}
    for name, digest in sums.items():
        assert hashlib.sha256(folding(name)).hexdigest() == digest, name
        assert bytecode.read_header(folding(name)).magic == 3666, name


def test_r6_the_six_standard_library_folds_of_3_15_are_not_divergent():
    """`"*" * 70` (doctest), `'=' * 70` and `'-' * 70` (unittest/runner), `'='*50` in an f-string field (profiling/sampling/
    sample), and the sums of traceback, ctypes/_layout and difflib: 3.15 folds each in its control-flow graph, the model folds
    each from the source's syntax tree."""
    body = bytecode.read_body(folding("folded.flags0.pyc"), (3, 15))
    held = {text for code in body.codes for text in code.strings}
    assert {"*" * 70, "=" * 70, "-" * 70, "=" * 50} <= held
    assert any(text.startswith("_fields_ must be a sequence") and text.endswith("triples") for text in held)
    assert not _judged("folded.flags0.pyc", "folded.py").found


def test_r6_a_3_15_cache_whose_folded_constant_the_source_does_not_hold_is_divergent():
    """The cache folds `'=' * 71`; the source names `'=' * 70`: the 71 characters are vouched for by nothing (reason B)."""
    assert _judged("folded_other.flags0.pyc", "folded.py").strings == ("=" * 71,)
    reading = bytecode.read_cache("s/__pycache__/folded.cpython-315.pyc", folding("folded_other.flags0.pyc"), "cache",
                                  "s/folded.py", folding("folded.py"), on_disk=True, source_time=0)
    if RUNNING < (3, 15):  # the source parses here, so the names test runs on the engine's Python too
        assert reading.divergence is not None and reading.divergence.strings == ("=" * 71,)


def test_r6_a_fold_past_4096_characters_is_not_modelled_as_in_cpython():
    """CPython keeps a folded product only up to `MAX_STR_SIZE`, 4,096 characters (Python/flowgraph.c of 3.15.3): `"ab" * 2048`
    is folded by both; `"ab" * 2049` by neither, so a cache holding those 4,098 characters is not vouched for by naming it."""
    assert "ab" * 2048 in {text for code in bytecode.read_body(folding("cap_under.flags0.pyc"), (3, 15)).codes
                           for text in code.strings}
    assert not _judged("cap_under.flags0.pyc", "cap_under.py").found
    assert "ab" * 2049 not in {text for code in bytecode.read_body(folding("cap_over.flags0.pyc"), (3, 15)).codes
                               for text in code.strings}
    assert not _judged("cap_over.flags0.pyc", "cap_over.py").found
    assert _judged("cap_over_literal.flags0.pyc", "cap_over.py").strings == ("ab" * 2049,)


def test_r6_an_honest_3_15_cache_of_a_source_this_python_cannot_parse_gets_no_names_answer():
    """R-SAME: `lazy import` is 3.15 syntax; on an older Python the names are not compared, so its folded constant is never
    reason B; on 3.15 it is judged and not divergent."""
    reading = bytecode.read_cache("s/__pycache__/lazy.cpython-315.pyc", folding("lazy.flags0.pyc"), "cache", "s/lazy.py",
                                  folding("lazy.py"), on_disk=True, source_time=0)
    if RUNNING < (3, 15):
        assert reading.divergence is None and reading.body_note.startswith("names not compared")
    else:
        assert reading.divergence is not None and not reading.divergence.found
