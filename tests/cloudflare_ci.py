"""The files the Node tests of the Cloudflare sandbox egress export run against, written from the engine's own output:

    uv run --locked python tests/cloudflare_ci.py write DIR

writes under DIR `registry/` (the proxy, its decision module and a policy that holds the origins of `ORIGINS`) and `empty/` (the
same with no registry snapshot: a policy that holds no host). The Node tests read DIR from the environment variable
SPELLWARDEN_CLOUDFLARE_DIR. Nothing here opens the network."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from spellwarden_scan.exports.cloudflare import EgressSnapshot, egress_origin, policy_ts
from spellwarden_scan.exports.cloudflare_proxy import DECIDE_TS, EGRESS_TS, EXAMPLE_TS

BUILT = "2026-12-20T10:00:00Z"
URLS = (
    "https://mcp.example.com/mcp", "https://tools.example.org:8443/mcp", "http://plain.example.net/mcp",
    "http://10.0.0.7:8080/mcp", "https://10.0.0.8/mcp", "http://nonstandard.example.net:8081/mcp",
)
ORIGINS = tuple(sorted({egress_origin(url) for url in URLS}))


def write(out: Path) -> None:
    shutil.rmtree(out, ignore_errors=True)
    for name, snapshot in (("registry", EgressSnapshot(ORIGINS, 7, BUILT)), ("empty", None)):
        folder = out / name
        folder.mkdir(parents=True)
        (folder / "spellwarden-egress-decide.ts").write_bytes(DECIDE_TS.encode("ascii"))
        (folder / "spellwarden-egress.ts").write_bytes(EGRESS_TS.encode("ascii"))
        (folder / "example-sandbox.ts").write_bytes(EXAMPLE_TS.encode("ascii"))
        (folder / "spellwarden-egress-policy.ts").write_bytes(policy_ts("Demo Pack", "1.0", BUILT, snapshot))


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "write":
        print("usage: cloudflare_ci.py write DIR", file=sys.stderr)
        return 2
    write(Path(argv[1]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
