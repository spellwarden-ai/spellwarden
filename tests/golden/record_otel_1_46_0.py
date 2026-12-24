"""What `spellwarden_scan.otel` of 1.46.0 gives, as digests: a later release that learns new spans must give every span it
already read the same record. `tests/golden/1.46.0/otel-records.json` holds, for every vector of the five files below (in JSON
and in protobuf) and for every fixture body, with content off and on, the SHA-256 of the normalised result as JSON text.

It must record the source of 1.46.0 and never the tree it lies in: the version number of that tree stays 1.46.0 until the next
release is cut, so a record made there after a change would look right and prove nothing. It therefore takes the root of an
unpacked commit 4ee145bf, whose `src` is that of the tag v1.46.0, and refuses a scanner that is not 1.46.0's. It was run from the
repository root with

    tmp=$(mktemp -d); git archive 4ee145bf src tests | tar -x -C "$tmp"
    uv run --locked python tests/golden/record_otel_1_46_0.py "$tmp"

The vectors and the fixture bodies come from that commit too. `tests/otel/test_otel_golden_1_46_0.py` computes the same digests
on the tree it runs in and compares them."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

GOLDEN = Path(__file__).resolve().parent / "1.46.0" / "otel-records.json"
RECORDED_VERSION = "1.46.0"
RECORDED_DIALECTS = ("claude_code", "claude_platform", "openinference", "genai_legacy", "genai", "mcp")
VECTOR_FILES = ("claude_code", "content", "dialects", "fields", "identifiers")


def case_digests() -> dict[str, str]:
    """The digest of every case, by id: `vector/<file>/<vector>/<json|protobuf>/<off|on>` and `body/<fixture body>/<off|on>`,
    where off and on say whether content was asked for."""
    from otel_support import build_request, fixture_bodies, json_bytes, reference_protobuf, vectors

    from spellwarden_scan.otel import decode, normalise

    found: dict[str, str] = {}

    def add(case: str, body: bytes, signal: str, encoding: str) -> None:
        for name, content in (("off", False), ("on", True)):
            result = normalise(decode(body, signal=signal, encoding=encoding), content=content)
            # the keys stay in the order `to_dict` gives them: a record must not change its bytes, order included
            text = json.dumps(result.to_dict(content=True), ensure_ascii=False)
            found[f"{case}/{name}"] = hashlib.sha256(text.encode("utf-8")).hexdigest()

    for stem in VECTOR_FILES:
        for vector in vectors(f"{stem}.json"):
            document, signal = build_request(vector), vector["signal"]
            add(f"vector/{stem}/{vector['name']}/json", json_bytes(document), signal, "json")
            add(f"vector/{stem}/{vector['name']}/protobuf", reference_protobuf(document, signal), signal, "protobuf")
    for name, signal, encoding, body in fixture_bodies():
        add(f"body/{name}", body, signal, encoding)
    return found


def import_release(root: Path) -> None:
    """Puts the scanner and the test helpers of `root` in front of the import path (the environment's own install of this
    checkout would be found otherwise) and refuses to go on when another scanner than 1.46.0's is imported."""
    sys.path[:0] = [str(root / "src"), str(root / "tests" / "otel")]
    import spellwarden_scan

    imported = Path(spellwarden_scan.__file__).resolve()
    if not imported.is_relative_to(root):
        raise SystemExit(f"refused: the scanner imported is {imported}, which does not lie under {root}")
    if spellwarden_scan.__version__ != RECORDED_VERSION:
        raise SystemExit(f"refused: the scanner's version is {spellwarden_scan.__version__}, not {RECORDED_VERSION}")
    from spellwarden_scan.otel import DIALECTS

    if DIALECTS != RECORDED_DIALECTS:
        raise SystemExit(f"refused: the scanner's dialects are {', '.join(DIALECTS)}, not those of {RECORDED_VERSION}")


def record(root: Path) -> None:
    import_release(root)
    document = {"recorded_with": RECORDED_VERSION, "records": case_digests()}
    GOLDEN.parent.mkdir(exist_ok=True)
    text = json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    GOLDEN.write_bytes(text.encode("utf-8"))
    print(f"wrote {GOLDEN}: {len(document['records'])} cases")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: record_otel_1_46_0.py <root of an unpacked commit 4ee145bf>")
    record(Path(sys.argv[1]).resolve())
