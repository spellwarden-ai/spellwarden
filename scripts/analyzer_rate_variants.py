"""Recomputes the published rates of the model-assisted analyzer from a finished measurement (P5-2). Development only: not part
of the wheel or the sdist, never run by `make check` or CI, and it calls no model.

    uv run --locked python scripts/analyzer_rate_variants.py --manifest FILE --rows FILE --model NAME [--half held-out] [--json]

`--manifest` is the manifest `scripts/measure_analyzer.py` measured and `--rows` its `rows.jsonl`. The latest row of each
sample of the half counts, as in that script's summary; the samples of one `unit` are one item, found when any of them is
found; every rate counts items, with its 95% Wilson interval. Three variants:

- `measured_model` (the headline): a sample counts as found only when it was found and every output token of its calls came
  from `--model` (its row's `served` is exactly `[--model]`). A subscription can answer a call with another model than the one
  asked; such an answer is not a result of the measured model, so it counts as not found.
- `as_run`: a sample counts as found when it was found, whoever answered (the figure of the script's `summary.json`).
- `without_retry`: as `measured_model`, and a sample whose reply was asked once more (its row holds `retry_reason`) counts as
  not found: the lower bound for a product whose second call samples differently from the measurement.

The script prints counts and rates only: never a sample's text, never a model's answer. With `--json` it prints one JSON object
instead of lines."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from collections.abc import Callable
from pathlib import Path

_spec = importlib.util.spec_from_file_location("measure_analyzer", Path(__file__).resolve().parent / "measure_analyzer.py")
measure = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(measure)

VARIANTS = ("measured_model", "as_run", "without_retry")


def _counts(model: str) -> dict[str, Callable[[dict], bool]]:
    """For each variant, whether a sample's row counts as found."""
    def by_model(row: dict) -> bool:
        return bool(row.get("found")) and row.get("served") == [model]

    return {"measured_model": by_model, "as_run": lambda row: bool(row.get("found")),
            "without_retry": lambda row: by_model(row) and row.get("retry_reason") is None}


def _block(found: int, total: int) -> dict:
    low, high = measure.wilson(found, total)
    return {"found": found, "total": total, "rate": found / total if total else None,
            "interval_95": [round(low, 4), round(high, 4)]}


def variants(samples: list[dict], rows_by_id: dict[str, dict], model: str) -> dict:
    """The detection and false-positive rate of each variant over the items of `samples`. Every sample has a row."""
    missing = [sample["id"] for sample in samples if sample["id"] not in rows_by_id]
    if missing:
        raise ValueError(f"{len(missing)} samples have no row")
    result: dict = {}
    for name, counts in _counts(model).items():
        items: dict[tuple[str, str], dict] = {}
        for sample in samples:
            item = items.setdefault(measure.item_key(sample), {"label": sample["label"], "found": False})
            item["found"] = item["found"] or counts(rows_by_id[sample["id"]])
        result[name] = {}
        for label, key in (("malicious", "detection_rate"), ("benign", "false_positive_rate")):
            mine = [item for item in items.values() if item["label"] == label]
            result[name][key] = _block(sum(1 for item in mine if item["found"]), len(mine))
    rows = [rows_by_id[sample["id"]] for sample in samples]
    other = {label: sum(1 for sample in samples if sample["label"] == label
                        and rows_by_id[sample["id"]]["status"] in ("analyzed", "no_verdict")
                        and rows_by_id[sample["id"]].get("served") != [model]) for label in measure.LABELS}
    counts = {status: sum(1 for row in rows if row["status"] == status)
              for status in ("analyzed", "no_verdict", "incomplete", "not_analyzed")}
    return {"model": model, "samples": len(samples), "items": len(items), "counts": counts,
            "answered_by_other_model": other, "retried": sum(1 for row in rows if row.get("retry_reason") is not None),
            **result}


def _line(name: str, block: dict) -> str:
    if block["rate"] is None:
        return f"{name}: no items"
    low, high = block["interval_95"]
    return (f"{name} {100 * block['rate']:.1f}% ({block['found']} of {block['total']}; "
            f"{100 * low:.1f}% to {100 * high:.1f}%)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="analyzer_rate_variants.py", description="Recompute the analyzer's rate variants.")
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--rows", required=True, type=Path)
    parser.add_argument("--model", required=True)
    parser.add_argument("--half", choices=measure.HALVES, default="held-out")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    args = parser.parse_args(argv)
    try:
        samples = [sample for sample in measure.load_manifest(args.manifest) if sample["half"] == args.half]
        rows_by_id, _ = measure.read_rows(args.rows)
        result = variants(samples, rows_by_id, args.model)
    except (measure.ManifestError, OSError, ValueError) as exc:
        print(f"analyzer_rate_variants: {exc}", file=sys.stderr)
        return 2
    result["set"] = hashlib.sha256(args.manifest.read_bytes()).hexdigest()
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    print(f"model {args.model}, half {args.half}, {result['items']} items from {result['samples']} samples, set {result['set']}")
    print(f"answered by another model: malicious {result['answered_by_other_model']['malicious']}, "
          f"benign {result['answered_by_other_model']['benign']}; samples asked once more {result['retried']}")
    for name in VARIANTS:
        print(f"{name}: {_line('detection', result[name]['detection_rate'])}, "
              f"{_line('false positives', result[name]['false_positive_rate'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
