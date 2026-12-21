"""Engine 1.43.0: each digest a statement names has a function that returns the bytes it is the SHA-256 of, so a file written from
them (`spellwarden hash --write`) and the hash the gates compute cannot drift apart. The hash functions are unchanged and call
the same definitions."""
from __future__ import annotations

import hashlib

import pytest

from spellwarden_scan import jcs_canonicalize, toolhash
from spellwarden_scan.canonical import canonical_chunks, canonical_sha256
from spellwarden_scan.identity import (
    CommandIdentity, LinkRefused, command_identity, command_identity_bytes, package_hashes, package_preimage,
    plugin_identity_digest, server_identity, server_identity_preimage,
)

SKILL = b"---\nname: x\ndescription: A test skill\nversion: 1.0.0\nlicense: MIT\n---\nRead the plan and summarise it.\n"
FILES = {"skills/x/SKILL.md": SKILL, "skills/x/refs/c.md": b"See the plan.\n", "README.md": b"repo\n"}
LINKS = [("skills/x/.agents/skills", "skills/x/refs")]


def _sha(chunks) -> str:
    digest = hashlib.sha256()
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest()


def test_the_canonical_chunks_are_what_the_canonical_hash_hashes():
    files = {"b.md": b"two", "a.md": b"one", "\u00e9.md": "caf\u00e9".encode()}
    assert b"".join(canonical_chunks(files)) == b"a.md\x00one\x00b.md\x00two\x00\xc3\xa9.md\x00caf\xc3\xa9\x00"
    assert _sha(canonical_chunks(files)) == canonical_sha256(files)
    assert list(canonical_chunks({})) == []


@pytest.mark.parametrize("url", ["https://Example.com:443/mcp?b=2&a=1", "https://example.com/mcp", "https://u:p@example.com/mcp?z=%7e&a="])
def test_the_server_preimage_is_what_the_server_identity_hashes(url):
    preimage = server_identity_preimage(url)
    assert preimage is not None and "u:p" not in preimage
    assert hashlib.sha256(preimage.encode("utf-8")).hexdigest() == server_identity(url)


def test_the_server_preimage_sorts_the_query_and_is_none_where_the_identity_is():
    assert server_identity_preimage("https://example.com/mcp?b=2&a=1") == "https://example.com/mcp?a=1&b=2"
    assert server_identity_preimage("https://example.com/${PATH}") is None and server_identity("https://example.com/${PATH}") is None
    assert server_identity_preimage("not a url") is None


def test_the_command_bytes_are_the_identity_as_utf8_and_none_without_one():
    found = command_identity("npx", ["-y", "@scope/pkg@1.2.3"], {})
    assert found.identity is not None
    assert command_identity_bytes(found) == found.identity.encode("utf-8")
    assert command_identity_bytes(CommandIdentity(None, "unpinned")) is None


def test_the_plugin_digest_is_the_sha256_of_the_gate_identity_string():
    gate_identity = "git:https://github.com/acme/tools@" + "ab" * 20
    assert plugin_identity_digest(gate_identity) == hashlib.sha256(gate_identity.encode()).hexdigest()


def test_the_kinds_preimage_is_the_jcs_form_the_kinds_digest_hashes():
    kinds = {"tools": "a" * 64, "prompts": "b" * 64}
    assert toolhash.kinds_digest_preimage(kinds) == jcs_canonicalize({"format": 1, "kinds": kinds})
    assert toolhash.kinds_digest_preimage(kinds).startswith(b'{"format":1,"kinds":{"prompts":')
    assert hashlib.sha256(toolhash.kinds_digest_preimage(kinds)).hexdigest() == toolhash.kinds_digest(kinds)


def test_the_package_preimage_without_links_hashes_to_the_package_identity():
    form, chunks = package_preimage(FILES, "skills/x", (), ())
    assert form == "spellwarden-package-v1"
    assert _sha(chunks) == package_hashes(FILES, "skills/x", (), ()).package_sha256


def test_the_package_preimage_with_a_link_is_the_base_hash_a_line_feed_and_the_link_input():
    form, chunks = package_preimage(FILES, "skills/x", (), LINKS)
    pieces = list(chunks)
    assert form == "spellwarden-package-links-v1"
    base = package_hashes(FILES, "skills/x", (), ()).package_sha256
    assert pieces[0] == base.encode("ascii") + b"\n" and pieces[1].startswith(b"spellwarden-directory-links/1\nlink\t")
    assert _sha(pieces) == package_hashes(FILES, "skills/x", (), LINKS).package_sha256 != base


def test_the_package_preimage_ignores_a_link_that_belongs_to_a_nested_skill():
    files = {**FILES, "skills/x/inner/SKILL.md": SKILL, "skills/x/inner/notes/n.md": b"note\n"}
    form, chunks = package_preimage(files, "skills/x", ("skills/x/inner",), [("skills/x/inner/shared", "skills/x/inner/notes")])
    assert form == "spellwarden-package-v1"
    assert _sha(chunks) == package_hashes(files, "skills/x", ("skills/x/inner",), []).package_sha256


def test_the_package_preimage_is_none_for_an_unhashable_package_and_refuses_what_the_hash_refuses():
    assert package_preimage({**FILES, "skills/x/node_modules/a/i.js": b"x"}, "skills/x", (), ()) is None
    with pytest.raises(LinkRefused):
        package_preimage(FILES, "skills/x", (), [("skills/x/.DS_Store", "skills/x/refs")])
