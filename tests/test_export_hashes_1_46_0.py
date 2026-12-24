"""1.47.0: the enforcement rules that came with delegation policies change no export of a pack that has none. A pack document of
schema 1 lists the eight rules it always listed, so every file of its export is the file 1.46.0 wrote, for all eight targets, but
for how the guard of the Docker MCP Gateway export takes the NFKC form of a text (`tests/export_restore.py` puts that back).
`fixtures/export_hashes_1.46.0.json` holds the SHA-256 of every file of every export of every valid fixture pack (the Claude Code
hooks in both modes, the Cloudflare sandbox egress export without a registry snapshot), recorded with the exports of 1.46.0, before
the first new rule existed:

    uv run --locked python tests/test_export_hashes_1_46_0.py record      (only on a tree whose exports are those of 1.46.0)

A failure here means that an export changed, not that the record is old: the record is never made again. The Zuplo export writes the
engine version and the rules version into its files, and two digests of them; those are written as placeholders before hashing, as in
tests/test_export_hashes_1_40_0.py. A fixture pack added after 1.46.0 is not in the file and is not checked here."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
from export_restore import with_the_older_guard

from spellwarden_scan import RULES_VERSION, __version__
from spellwarden_scan.exports import build
from spellwarden_scan.packs import validate_pack

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "fixtures" / "packs" / "valid"
HASHES = ROOT / "fixtures" / "export_hashes_1.46.0.json"
BUILT = "2026-12-01T10:00:00Z"
VARIANTS = (("claude-code-hooks", "project"), ("claude-code-hooks", "managed"), ("kong", "project"), ("zuplo", "project"),
            ("toolhive", "project"), ("docker-mcp-gateway", "project"), ("agentgateway", "project"),
            ("agentcore-policy", "project"), ("cloudflare-egress", "project"))
NAMES = ("all-off", "baseline", "names-quotes", "names-unicode", "with-org-rules", "with-zuplo-rules")
_DIGEST = re.compile(rb"[0-9a-f]{64}")
_ZUPLO_DIGESTS = ("SHA256SUMS", "zuplo/config/spellwarden-policies.json")


def normalised(target: str, path: str, content: bytes) -> bytes:
    """`content` as hashed: unchanged, except the Zuplo export's versions and the digests that cover them."""
    if target != "zuplo":
        return content
    content = content.replace(__version__.encode("ascii"), b"<engine version>")
    content = content.replace(RULES_VERSION.encode("ascii"), b"<rules version>")
    return _DIGEST.sub(b"<sha256>", content) if path in _ZUPLO_DIGESTS else content


def hashes_of(name: str) -> dict[str, dict[str, str]]:
    doc = validate_pack(json.loads((PACKS / f"{name}.json").read_text(encoding="utf-8")))
    result: dict[str, dict[str, str]] = {}
    for target, mode in VARIANTS:
        files = with_the_older_guard(build(doc, target, built_at=BUILT, mode=mode))
        result[f"{target}:{mode}"] = {path: hashlib.sha256(normalised(target, path, content)).hexdigest()
                                      for path, content in sorted(files.items())}
    return result


def recorded() -> dict:
    return json.loads(HASHES.read_text(encoding="utf-8"))


def test_the_record_holds_every_valid_fixture_for_every_target():
    assert sorted(recorded()) == list(NAMES)
    assert set(NAMES) <= {path.stem for path in PACKS.glob("*.json")}  # a pack added later is not recorded and not checked
    for name in NAMES:
        assert sorted(recorded()[name]) == sorted(f"{target}:{mode}" for target, mode in VARIANTS)


@pytest.mark.parametrize("name", NAMES)
def test_every_export_of_a_schema_1_pack_is_the_one_of_1_46_0(name):
    assert hashes_of(name) == recorded()[name]


if __name__ == "__main__":
    if sys.argv[1:] != ["record"]:
        raise SystemExit("usage: python tests/test_export_hashes_1_46_0.py record")
    HASHES.write_text(json.dumps({name: hashes_of(name) for name in NAMES}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("recorded", ", ".join(NAMES))
