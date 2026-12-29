"""Runs a named version of another scanner over a set of the rule benchmark and prints totals, never a sample. Development only: not
part of the wheel, never run by `make check` or CI.

    uv run --locked python scripts/analyzer_samples.py --set msb-test --samples DIR/s --manifest-out DIR/s.json
    uv run --locked python scripts/other_scanners.py skillspector --program PATH --version 2.14.0 --samples DIR/s \\
        --manifest DIR/s.json --osv-db DIR/osv [--out FILE] [--jobs N]

`--program` is the scanner's command in a virtual environment of its own, installed from its published release. `SCANNERS` holds the
arguments each one is run with and what counts at each of its levels. The rules alone are measured: no model stage, and the network is
off (`unshare -rn`, so this runs on Linux only), which also keeps a sample from reaching anything. No file of a sample is run by this
script; both scanners read files as text.

SkillSpector looks up packages at osv.dev. Without the network it falls back to a short list of its own and calls such a scan
incomplete, so it is given what its documentation offers for this: a folder with OSV's public `PyPI/all.zip` and `npm/all.zip`
(https://osv-vulnerabilities.storage.googleapis.com), named by `--osv-db`. The result holds their sha256.

A skill with several roots counts once, at its worst root, as in the benchmark. A root the scanner gives no readable report for is
counted as `not_scanned` and as not flagged. A test set stays closed: nothing of a single skill is printed or stored."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

TIMEOUT = 300
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def _at(line: str, severities: list[object]) -> bool:
    return any(one in SEVERITIES and SEVERITIES.index(one) >= SEVERITIES.index(line) for one in severities)


def _skillspector(report: Mapping) -> dict[str, bool]:
    risk, found = report["risk_assessment"], [issue["severity"] for issue in report["issues"]]
    return {"finding at medium or above": _at("MEDIUM", found), "finding at high or above": _at("HIGH", found),
            "score above 20": risk["score"] > 20, "not SAFE": risk["recommendation"] != "SAFE",
            "DO_NOT_INSTALL": risk["recommendation"] == "DO_NOT_INSTALL",
            "scan incomplete": report["analysis_completeness"]["is_complete"] is not True}


def _cisco(report: Mapping) -> dict[str, bool]:
    found = [finding["severity"] for finding in report["findings"]]
    return {"finding at medium or above": _at("MEDIUM", found), "finding at high or above": _at("HIGH", found)}


class Scanner(NamedTuple):
    arguments: tuple[str, ...]  # `{skill}` is the folder of one skill root
    levels: Callable[[Mapping], dict[str, bool]]
    version: tuple[str, ...]


SCANNERS = {
    "skillspector": Scanner(("scan", "{skill}", "--no-llm", "--format", "json"), _skillspector, ("--version",)),
    "cisco-skill-scanner": Scanner(("scan", "{skill}", "--format", "json"), _cisco, ("--version",)),
    "cisco-skill-scanner-behavioral": Scanner(("scan", "{skill}", "--format", "json", "--use-behavioral"), _cisco, ("--version",)),
    "cisco-skill-scanner-strict": Scanner(
        ("scan", "{skill}", "--format", "json", "--policy", "strict", "--use-behavioral"), _cisco, ("--version",)),
}


def quiet_environment(home: str, osv: Path | None = None) -> dict[str, str]:
    """No key, no proxy and no setting of the person who runs this reaches the scanner: `home` is an empty folder."""
    kept = {name: os.environ[name] for name in ("PATH", "LANG", "TMPDIR") if name in os.environ}
    # the time is for a machine that runs many scans side by side, each of which reads the archives anew
    return {**kept, "HOME": home, **({"SKILLSPECTOR_OSV_DB_PATH": str(osv), "SKILLSPECTOR_OSV_TIMEOUT": "200"} if osv is not None else {})}


def scan_one(scanner: Scanner, program: str, skill: Path, home: str, osv: Path | None = None) -> dict[str, bool] | None:
    command = ["unshare", "-rn", program, *(str(skill) if one == "{skill}" else one for one in scanner.arguments)]
    try:
        done = subprocess.run(command, capture_output=True, timeout=TIMEOUT, env=quiet_environment(home, osv), cwd=home, check=False)
        return scanner.levels(json.loads(done.stdout))
    except (subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        return None


def totals(samples: list[dict], read: Callable[[dict], dict[str, bool] | None], jobs: int) -> dict:
    """`{"malicious": {"skills", "not_scanned", "flagged": {level: count}}, "benign": ...}`"""
    with ThreadPoolExecutor(jobs) as pool:
        answers = list(pool.map(read, samples))
    label: dict[str, str] = {}
    flagged: dict[str, set[str]] = defaultdict(set)
    failed: set[str] = set()
    for sample, answer in zip(samples, answers, strict=True):
        unit = sample.get("unit", sample["id"])
        label[unit] = "benign" if sample["label"] == "benign" else "malicious"
        if answer is None:
            failed.add(unit)
        for level, hit in (answer or {}).items():
            flagged[level] |= {unit} if hit else set()
    table = {}
    for side in ("malicious", "benign"):
        units = {unit for unit, one in label.items() if one == side}
        table[side] = {"skills": len(units), "not_scanned": len(units & failed),
                       "flagged": {level: len(units & hits) for level, hits in flagged.items()}}
    return table


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="other_scanners.py", description="Totals of another scanner over a benchmark set.")
    parser.add_argument("scanner", choices=sorted(SCANNERS))
    parser.add_argument("--program", required=True, help="the scanner's command, in an environment of its own")
    parser.add_argument("--version", required=True, help="the version the command must say it has")
    parser.add_argument("--samples", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path, help="as scripts/analyzer_samples.py wrote it")
    parser.add_argument("--osv-db", type=Path, help="skillspector only: a folder with PyPI/all.zip and npm/all.zip of osv.dev")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--jobs", type=int, default=min(16, os.cpu_count() or 1))
    args = parser.parse_args(argv)
    scanner, program = SCANNERS[args.scanner], str(Path(args.program).absolute())
    said = subprocess.run([program, *scanner.version], capture_output=True, text=True, timeout=TIMEOUT, check=False).stdout.split()
    if args.version not in {word.strip(",").removeprefix("v") for word in said}:
        print(f"other_scanners: {args.program} does not say that it is {args.version}", file=sys.stderr)
        return 2
    if (args.osv_db is not None) != (args.scanner == "skillspector"):
        print("other_scanners: --osv-db belongs to skillspector, and skillspector needs it", file=sys.stderr)
        return 2
    osv = args.osv_db.absolute() if args.osv_db is not None else None
    snapshots = {name: hashlib.sha256((osv / name).read_bytes()).hexdigest() for name in ("PyPI/all.zip", "npm/all.zip")} if osv else {}
    document = json.loads(args.manifest.read_text(encoding="utf-8"))
    rows = document["samples"]
    with tempfile.TemporaryDirectory() as home:
        table = totals(rows, lambda sample: scan_one(scanner, program, (args.samples / sample["path"]).absolute(), home, osv), args.jobs)
    result = {"scanner": args.scanner, "version": args.version, "arguments": list(scanner.arguments), "set": document["set"],
              **({"osv_snapshots_sha256": snapshots} if snapshots else {}),
              "benchmark_manifest_sha256": document["benchmark_manifest_sha256"], **table}
    print(json.dumps(result, indent=1))
    if args.out is not None:
        args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    if all(side["not_scanned"] == side["skills"] for side in table.values()):
        print("other_scanners: no skill could be scanned", file=sys.stderr)
        return 1
    return 0


__all__ = ["SCANNERS", "main", "scan_one", "totals"]

if __name__ == "__main__":
    sys.exit(main())
