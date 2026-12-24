"""Engine 1.41.0: adding the `agentcore-policy` and `cloudflare-egress` targets changes no file of the six targets that existed
before them, but for one sentence. `fixtures/export_hashes_1.40.0.json` holds the SHA-256 of every file of every export of every
valid fixture pack to `claude-code-hooks` (both modes), `kong`, `zuplo`, `toolhive`, `docker-mcp-gateway` and `agentgateway`,
recorded with the exports of 1.40.0, before the new targets existed:

    uv run --locked python tests/test_export_hashes_1_40_0.py record      (only on a tree whose six exports are those of 1.40.0)

The six exports now say, for SW-EG-005, that the Cloudflare sandbox egress export enforces it, where 1.40.0 said a sandbox egress
proxy was not in the version; `tests/export_restore.py` puts the old sentence back, and the one change of 1.47.0 to the guard of the Docker MCP Gateway
export (and writes `SHA256SUMS` again from the files so restored), before the files are hashed, so every other byte counts. The Zuplo export writes the engine version and the rules
version into its files, and two digests of them; those are written as placeholders before hashing, as in
tests/test_export_hashes_1_31_0.py. A fixture pack added after 1.40.0 is not in the file and is not checked here."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
from export_restore import restored, with_the_older_guard

from spellwarden_scan import RULES_VERSION, __version__
from spellwarden_scan.exports import build
from spellwarden_scan.packs import validate_pack

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "fixtures" / "packs" / "valid"
HASHES = ROOT / "fixtures" / "export_hashes_1.40.0.json"
BUILT = "2026-12-01T10:00:00Z"
VARIANTS = (("claude-code-hooks", "project"), ("claude-code-hooks", "managed"), ("kong", "project"), ("zuplo", "project"),
            ("toolhive", "project"), ("docker-mcp-gateway", "project"), ("agentgateway", "project"))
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


def hashes_of(name: str, *, restore: bool = True) -> dict[str, dict[str, str]]:
    doc = validate_pack(json.loads((PACKS / f"{name}.json").read_text(encoding="utf-8")))
    result: dict[str, dict[str, str]] = {}
    for target, mode in VARIANTS:
        files = build(doc, target, built_at=BUILT, mode=mode)
        files = restored(files) if restore else with_the_older_guard(files)
        result[f"{target}:{mode}"] = {path: hashlib.sha256(normalised(target, path, content)).hexdigest()
                                      for path, content in sorted(files.items())}
    return result


def recorded() -> dict:
    return json.loads(HASHES.read_text(encoding="utf-8"))


def test_the_recorded_fixtures_are_the_valid_fixtures():
    assert sorted(recorded()) == list(NAMES)
    assert set(NAMES) <= {path.stem for path in PACKS.glob("*.json")}  # a pack added later is not recorded and not checked


@pytest.mark.parametrize("name", NAMES)
def test_the_six_existing_targets_export_the_recorded_files_but_for_the_one_sentence(name):
    assert hashes_of(name) == recorded()[name]


def test_the_sentence_really_changed_and_only_where_the_rule_is_on():
    """The restoring above is not a no-op: the baseline pack has SW-EG-005 on, and the all-off pack does not."""
    assert hashes_of("baseline", restore=False) != recorded()["baseline"]
    assert hashes_of("all-off", restore=False) == recorded()["all-off"]


if __name__ == "__main__":
    if sys.argv[1:] != ["record"]:
        raise SystemExit("usage: python tests/test_export_hashes_1_40_0.py record")
    HASHES.write_text(json.dumps({name: hashes_of(name, restore=False) for name in NAMES}, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    print("recorded", ", ".join(NAMES))
