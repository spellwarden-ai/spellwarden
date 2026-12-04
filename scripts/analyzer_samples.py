"""Writes one set of the rule benchmark as skill directories and a manifest for `scripts/measure_analyzer.py` (P5-2). Development
only: not part of the wheel, never run by `make check` or CI.

    uv run --locked python scripts/analyzer_samples.py --set NAME [--half tuning|held-out] --samples DIR --manifest-out FILE \\
        [--cache DIR]

The samples come from the benchmark's cache (`benchmarks/rule_benchmark.py`: `--cache`, else `SPELLWARDEN_BENCHMARK_CACHE`, else
the per-user cache directory; `rule_benchmark.py fetch` fills it). Every file is rebuilt by `rule_benchmark.rebuild`, so it is
checked byte by byte and root by root against `benchmarks/manifest.json` before it is written. Each skill root of an item becomes
the directory `<samples>/<item id>/<root number>/`. An item with one root is the sample `<item id>`; an item with several roots
is one sample per root, `<item id>.<root number>`, joined by `unit` (the item id), so the measurement counts the item once, found
when any of its roots is found, as the benchmark does. Each sample carries the item's stratum, the stratum's label, the half
and its root's package hash, which `measure_analyzer.py` compares again before any call. The half follows the set's role in
`benchmarks/manifest.json` (`ROLE_HALF`: a `tuning` set is the half `tuning`, a `test` set the half `held-out`); `--half` may be
left out, and a `--half` that disagrees with the role is refused (review B4), so a test set is never written as a tuning half.

A sample is hostile data. Nothing is printed but counts and paths; no file is run; files are written with mode 0600 in
directories of mode 0700, without an executable mode (the benchmark records none, so a script is chosen by its directory and
extension, as on Windows). `--samples` and `--manifest-out` must be outside this repository, and `--samples` must be a new or
empty directory. The test sets (benchmarks/README.md "Tuning and test") may be written here for a measurement, never opened."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
HALVES = ("tuning", "held-out")
ROLE_HALF = {"tuning": "tuning", "test": "held-out"}


def load_benchmark():
    """`benchmarks/rule_benchmark.py` as a module."""
    path = REPOSITORY / "benchmarks" / "rule_benchmark.py"
    spec = importlib.util.spec_from_file_location("analyzer_samples_rule_benchmark", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # a dataclass reads its module from sys.modules
    spec.loader.exec_module(module)
    return module


def inside_repository(path: Path) -> bool:
    resolved = path.resolve()
    return resolved == REPOSITORY or REPOSITORY in resolved.parents


def samples_of(manifest, objects, rebuild, set_name: str, half: str | None) -> list[tuple[dict, dict[str, bytes]]]:
    """The (manifest sample, files) pairs of one benchmark set, in the manifest's item order, in the half of the set's role
    (`ROLE_HALF`); a `half` given that is not the role's is a `ValueError`."""
    if set_name not in manifest.sets:
        raise ValueError(f"the benchmark has no set {set_name!r}")
    role = manifest.sets[set_name].get("role")
    if role not in ROLE_HALF:
        raise ValueError(f"the set {set_name!r} has no role tuning or test")
    if half is not None and half != ROLE_HALF[role]:
        raise ValueError(f"the set {set_name!r} has the role {role}: its samples are the half {ROLE_HALF[role]}, not {half}")
    half = ROLE_HALF[role]
    strata = manifest.sets[set_name]["strata"]
    pairs: list[tuple[dict, dict[str, bytes]]] = []
    for item in manifest.items:
        if item["set"] != set_name:
            continue
        roots = rebuild(item, objects)
        several = len(roots) > 1
        for number, (files, root) in enumerate(zip(roots, item["roots"], strict=True), start=1):
            sample = {"id": f"{item['id']}.{number}" if several else item["id"], "label": strata[item["stratum"]]["label"],
                      "half": half, "path": f"{item['id']}/{number}", "package_sha256": root["package_sha256"],
                      "stratum": item["stratum"]}
            if several:
                sample["unit"] = item["id"]
            pairs.append((sample, files))
    return pairs


def write_sample(directory: Path, files: dict[str, bytes]) -> None:
    """Writes one skill root under `directory`: mode 0700 directories, mode 0600 files, never through a link."""
    for relative, data in files.items():
        target = directory.joinpath(*relative.split("/"))
        if directory.resolve() not in target.resolve().parents:
            raise ValueError("a path of the manifest leaves its sample directory")
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
                             | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="analyzer_samples.py",
                                     description="Write a benchmark set as samples and a manifest for measure_analyzer.py.")
    parser.add_argument("--set", required=True, dest="set_name")
    parser.add_argument("--half", choices=HALVES, help="the half of the set's role; refused when it is another")
    parser.add_argument("--samples", required=True, type=Path)
    parser.add_argument("--manifest-out", required=True, type=Path)
    parser.add_argument("--cache", type=Path)
    args = parser.parse_args(argv)
    if inside_repository(args.samples) or inside_repository(args.manifest_out):
        print("analyzer_samples: --samples and --manifest-out must be outside this repository", file=sys.stderr)
        return 2
    if args.samples.exists() and (not args.samples.is_dir() or any(args.samples.iterdir())):
        print("analyzer_samples: --samples must be a new or empty directory", file=sys.stderr)
        return 2
    benchmark = load_benchmark()
    try:
        manifest = benchmark.load_manifest(REPOSITORY / "benchmarks" / "manifest.json")
        cache = benchmark.Cache(benchmark.cache_directory(args.cache, os.environ, windows=os.name == "nt"))
        pairs = samples_of(manifest, benchmark.Objects(manifest, cache), benchmark.rebuild, args.set_name, args.half)
    except (benchmark.BenchmarkError, ValueError) as exc:
        print(f"analyzer_samples: {exc}", file=sys.stderr)
        return 2
    args.samples.mkdir(mode=0o700, parents=True, exist_ok=True)
    for sample, files in pairs:
        write_sample(args.samples / sample["path"], files)
    document = {"manifest": 1, "set": args.set_name, "benchmark_manifest_sha256": manifest.sha256,
                "samples": [sample for sample, _ in pairs]}
    args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
    args.manifest_out.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    items = len({sample.get("unit", sample["id"]) for sample, _ in pairs})
    print(f"set {args.set_name}: {items} items, {len(pairs)} samples written to {args.samples}; manifest {args.manifest_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
