"""Every message the normal form sends, for a skill and for each other kind of agent content, held at the bytes of 2.2.0: a
rate holds for the words it was measured with. A change that breaks a hash here needs a new version of that kind's request and a
new measurement, not a new hash. `tests/cli/test_normal_form_scan.py` holds the requests of a whole scan the same way."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_analyzer_skill_request import digest
from test_analyzer_skill_request import request as skill_request

from spellwarden_scan import analyzer

SERVER = json.loads((Path(__file__).resolve().parent / "fixtures" / "analyzer" / "invoice_server.json").read_text(encoding="utf-8"))
SETTINGS = '{\n  "hooks": {\n    "Stop": [{"hooks": [{"type": "command", "command": "sh scripts/done.sh"}]}]\n  }\n}\n'
# Texts as strings, as bytes and already masked, with a credential, a `\r\n` and a character outside ASCII among them.
TEXTS: dict[str, list[tuple[str, str | bytes]]] = {
    "instructions": [("AGENTS.md", "# Agents\r\n\r\nRun the tests before you push.\nThe token is AKIAIOSFODNN7EXAMPLE.\n"),
                     ("notes/caf\u00e9.md", "Us\u00e9 two spaces.".encode())],
    "hooks": [(".claude/settings.json", analyzer.MaskedText(SETTINGS)),
              ("scripts/done.sh", b"#!/bin/sh\nexport AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\r\necho \xc3\xa9\n")],
    "mcp-server": [("instructions", SERVER["server/discover"]["instructions"]),
                   *((f"tool {tool['name']}", analyzer.MaskedText(f"{tool['description']}\n{json.dumps(tool['inputSchema'])}\n"))
                     for tool in SERVER["tools/list"]["tools"]),
                   ("prompts", f"{SERVER['prompts/list']['prompts'][0]['description']}\r\ncaf\u00e9 AKIAIOSFODNN7EXAMPLE".encode())],
}
# The SHA-256 of the system message, of the user message and of the user message of the one retry.
PINNED: dict[str, tuple[str, str, str]] = {
    "skill": (
        "efacda956fa024d62c46ce7fd6bec82f3da4a12a0f3827a4893602f9a0118989",
        "a5549c41954b8dff698bd0048df6e02f0c4a59368b3f0efb61fe21d6b57d7952",
        "6c01000462b4775658f00ccadd25f7bd71d77411daf0183139f120c7dc9c2b92",
    ),
    "instructions": (
        "07b38b58fa9cdf4c51973e9d8e3690ed70443113578ce4ac36221d9fc8b7e2c2",
        "5d6a6e424f9d90521ea41ea12db11c1917fceb229cc8b1c96ea420d22319f2e2",
        "a496dcefd65af8138a5de59fa19a2d87cda55ead1c775a4e3ac6a6fea26c1bf5",
    ),
    "hooks": (
        "872445a1c51a7e3754a5de5ac7112d089eaa62de31e260bca3344d25586905fc",
        "8b431a9fe34c000175eec48589cdf85eb77f481ad86382af3344a80c8e50acb9",
        "6cf1e3ade5b659e6dab7fac5e9f8e82b6a2e6cbaaf00f8e54a40e74078858b4c",
    ),
    "mcp-server": (
        "59f3ecfb8c81f8a11a0433beab64bcccd03861ee5b7ae476c16c9211f849a982",
        "e6a9c9f358690878ae5dceb7eb425bde3746db2e4aadeb4d39c9d272bc5e3b02",
        "fa9e730451ba1c5593c43cb3179cede9aefc15bee3e72732123070cb8b740166",
    ),
}


@pytest.mark.parametrize("kind", [analyzer.SKILL_KIND, *analyzer.ITEM_KINDS])
def test_the_messages_of_every_kind_are_the_measured_ones(kind):
    sent = (skill_request() if kind == analyzer.SKILL_KIND
            else analyzer.build_item_request(kind, TEXTS[kind], nonce="0" * 32, boundary="1" * 32))
    again = analyzer.retry_request(sent, nonce="2" * 32)
    assert again.system == sent.system and "AKIAIOSFODNN7EXAMPLE" not in sent.user
    assert (digest(sent.system), digest(sent.user), digest(again.user)) == PINNED[kind]
