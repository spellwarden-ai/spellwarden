"""The requests of a whole `scan --analyze --probe` in the normal form, held at the bytes of 2.2.0: what is sent of each item,
in which order, with which parameters, and the second request after an answer off the format, which carries the schema."""
from __future__ import annotations

import hashlib
import json
import re

from analyzer_repo import FILES, scan, wire
from fake_model import FakeModel, completion
from test_analysis_kinds import reply

# Before `wire` replaces `net`'s functions: the model client keeps the real connection to the fake endpoint's loopback address.
from spellwarden_cli import model_client
from spellwarden_scan import analyzer

RANDOM = re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")  # a nonce or a boundary
assert model_client

# The SHA-256 of each request body, in the order received: the skill and its second request, the three instruction files, the
# two hooks documents with the second request of the first one, and the MCP server.
BODIES = [
    "530b7b50c28211a8115ca040a4692dfa9809d60636e9eee73c2b89011dc2f0ed",
    "8897044cb441e5a258c54dbb4b605825b9bbfe4023c0f97f3fbc6b6a1197d611",
    "b18d170563898dc0f7719146448ec541adf3aa4bbd743bee003dc2675013af34",
    "68725fa517382a40777a250ef0c05688b76ac0424229529d01edc774f6200418",
    "86ba997e4fcc136c734e636f8fd1fc4fa1c8caec5b0b31ba8e6cdb4a810f5983",
    "012f8e2878a5d1e5d3572bcb1a6df8ec2da52bb70763974bfa02a46d235ec5b0",
    "5f3c0e7925f824491ab04b120c812f2352e6db209efba28d9346720b37f86be7",
    "c4b9bfab40cc95947f3e449fd38be98ab5eda11fcb72862a903b1cc721adde59",
    "7bef300fc4a87acb59f59de3ffa7370eb7efda5804cd688c61551be23a91dfb1",
]


def body_sha256(body: dict) -> str:
    return hashlib.sha256(RANDOM.sub("0" * 32, json.dumps(body, sort_keys=True)).encode("utf-8")).hexdigest()


def test_the_request_bodies_of_a_whole_scan_are_unchanged(make_repo, run_cli, tmp_path, monkeypatch):
    broken: set[str] = set()

    def answer(_handler, body):
        """The first answer about the skill and about a hooks document is no JSON, every other one is whole."""
        system, user = (message["content"] for message in body["messages"])
        off = system in (analyzer.SYSTEM, analyzer.ITEM_SYSTEMS["hooks"]) and system not in broken
        broken.add(system)
        return 200, {"Content-Type": "application/json"}, completion("I found nothing." if off else reply(user, {}))

    wire(monkeypatch.setattr)
    server = FakeModel(answer)
    try:
        code, reports, err = scan(run_cli, make_repo(tmp_path / "repo", FILES), tmp_path / "out", "--analyze", "--model-endpoint",
                                  server.url, "--model", "test-model", formats=("json",))
    finally:
        server.close()
    assert code == 1, err  # the finding of the probe, as without --analyze
    assert {entry["status"] for entry in json.loads(reports["json"])["analysis"]} == {"analyzed"}
    sent = [body for _, _, body in server.requests]
    assert [number for number, body in enumerate(sent) if "response_format" in body] == [1, 6]
    assert [body_sha256(body) for body in sent] == BODIES
