"""Write the committed `.pyc` fixtures of engine 1.33.0 (skill recall spec 14.1): for each source under fixtures/bytecode/source/,
a timestamp cache (flags 0, mtime 0), an unchecked hash cache (flags 1) and a checked hash cache (flags 3) compiled by the
running interpreter, into fixtures/bytecode/<major.minor>/, with a SHA256SUMS file. Run it once per covered release (3.8 to 3.15,
the releases of `bytecode.MAGIC_RELEASES` whose body the reader walks), with only the standard library, for example
`uv run --no-project --python 3.9 python scripts/make_bytecode_fixtures.py`; the output is the same bytes on every run. The caches
are committed (`.gitignore` excepts `fixtures/bytecode/*/*.pyc` from its `*.pyc`) under a `-text` path, and tests/test_bytecode.py
checks them against SHA256SUMS on every interpreter, checks that git ignores none of them, and checks that each release's magic
number in `bytecode.MAGIC_RELEASES` is the one that release's own interpreter wrote. Under 3.15 it also writes the caches of
fixtures/bytecode/3.15-folding/ (patch round 6). Under 3.13, 3.14 and 3.15 it also writes
fixtures/bytecode/<release>-subscripts/ (1.34.0, engine spec 10): a timestamp cache of each source under
fixtures/bytecode/source-subscripts/, the constant slices 3.14 and 3.15 fold (3.13 keeps a slice's folded base instead), and, for
`slices_chain.py`, the cache of a hand-made stand-in that holds the literal a chain of two slices would give."""
from __future__ import annotations

import hashlib
import importlib.util
import sys
from importlib._bootstrap_external import _code_to_hash_pyc, _code_to_timestamp_pyc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "fixtures" / "bytecode"


def main() -> int:
    release = f"{sys.version_info[0]}.{sys.version_info[1]}"
    out = ROOT / release
    out.mkdir(parents=True, exist_ok=True)
    sums = []
    for source in sorted((ROOT / "source").glob("*.py")):
        data = source.read_bytes()
        code = compile(data, source.name, "exec", dont_inherit=True)
        digest = importlib.util.source_hash(data)
        written = {f"{source.stem}.flags0.pyc": _code_to_timestamp_pyc(code, 0, len(data)),
                   f"{source.stem}.flags1.pyc": _code_to_hash_pyc(code, digest, checked=False),
                   f"{source.stem}.flags3.pyc": _code_to_hash_pyc(code, digest, checked=True)}
        for name, payload in written.items():
            (out / name).write_bytes(bytes(payload))
            sums.append(f"{hashlib.sha256(bytes(payload)).hexdigest()}  {name}")
    with open(out / "SHA256SUMS", "w", encoding="utf-8", newline="\n") as handle:  # `write_text(newline=)` is 3.10 and later
        handle.write("\n".join(sums) + "\n")
    print(f"wrote {len(sums)} caches for Python {release} to {out}")
    if release == "3.15":
        folding()
    if release in ("3.13", "3.14", "3.15"):
        subscripts(release)
    return 0


def folding() -> None:
    """Patch round 6: under CPython 3.15 (3.15.3 final wrote the committed files), a timestamp cache of each source under
    fixtures/bytecode/3.15-folding/, the constants 3.15 folds and its size cap, with their own SHA256SUMS."""
    out = ROOT / "3.15-folding"
    sums = []
    for source in sorted(out.glob("*.py")):
        data = source.read_bytes()
        payload = bytes(_code_to_timestamp_pyc(compile(data, source.name, "exec", dont_inherit=True), 0, len(data)))
        (out / f"{source.stem}.flags0.pyc").write_bytes(payload)
        sums.append(f"{hashlib.sha256(payload).hexdigest()}  {source.stem}.flags0.pyc")
    with open(out / "SHA256SUMS", "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(sums) + "\n")
    print(f"wrote {len(sums)} folding caches to {out}")


# the cache of `slices_chain.py` holds what the chain would give, written by hand as a literal the source does not hold (spec 10)
STAND_INS = {"slices_chain": 'tail = "bcdefghij"\n'}


def subscripts(release: str) -> None:
    """Under CPython 3.13, 3.14 and 3.15: a timestamp cache of each source of fixtures/bytecode/source-subscripts/, into
    fixtures/bytecode/<release>-subscripts/ with its sources and its own SHA256SUMS."""
    out = ROOT / f"{release}-subscripts"
    out.mkdir(parents=True, exist_ok=True)
    sums = []
    for source in sorted((ROOT / "source-subscripts").glob("*.py")):
        data = source.read_bytes()
        (out / source.name).write_bytes(data)
        built = STAND_INS.get(source.stem, data.decode("utf-8")).encode("utf-8")
        payload = bytes(_code_to_timestamp_pyc(compile(built, source.name, "exec", dont_inherit=True), 0, len(data)))
        (out / f"{source.stem}.flags0.pyc").write_bytes(payload)
        sums.append(f"{hashlib.sha256(payload).hexdigest()}  {source.stem}.flags0.pyc")
    with open(out / "SHA256SUMS", "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(sums) + "\n")
    print(f"wrote {len(sums)} subscript caches to {out}")


if __name__ == "__main__":
    raise SystemExit(main())
