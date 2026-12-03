"""Engine 1.30.0 (spec 5.19; claims C37, C38): `archive_links.link_digest_input` gives a host the deterministic bytes of an archive's
accepted directory links (each link, its target and the size and SHA-256 of every file below the target) to fold into a package
hash, so a change behind a link changes the hash. Pure: no disk, no discovery; `judge` and `unpack_zip` are unchanged."""
from __future__ import annotations

import hashlib

import pytest

from spellwarden_cli.archive_links import DIGEST_HEADER, link_digest_input

FILES = {"skills/a/SKILL.md": b"---\nname: a\n---\n", "skills/a/ref/b.md": b"B\n", "skills/b.txt": b"x", "other.md": b"o"}
LINKS = [(".agents/skills", "skills")]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_c37_the_documented_bytes():
    expected = (f"{DIGEST_HEADER}\n"
                "link\t.agents/skills\tskills\t3\n"
                f"file\ta/SKILL.md\t16\t{_sha(FILES['skills/a/SKILL.md'])}\n"
                f"file\ta/ref/b.md\t2\t{_sha(FILES['skills/a/ref/b.md'])}\n"
                f"file\tb.txt\t1\t{_sha(b'x')}\n").encode()
    assert DIGEST_HEADER == "spellwarden-directory-links/1"
    assert link_digest_input(FILES, LINKS) == expected


def test_c37_a_change_behind_the_link_changes_it_and_the_input_order_does_not():
    base = link_digest_input(FILES, LINKS)
    assert link_digest_input({**FILES, "skills/b.txt": b"y"}, LINKS) != base
    assert link_digest_input({**FILES, "skills/c.md": b"c"}, LINKS) != base
    assert link_digest_input({**FILES, "other.md": b"changed"}, LINKS) == base  # not behind the link
    assert link_digest_input(FILES, [(".agents/skills", "skills/a")]) != base
    assert link_digest_input(dict(reversed(list(FILES.items()))), LINKS) == base
    two = [(".agents/skills", "skills"), (".claude/skills", "skills")]
    assert link_digest_input(FILES, two) == link_digest_input(FILES, two[::-1])


def test_c38_unsafe_names_raise_and_an_empty_target_is_written():
    for links in ([("../x", "skills")], [(".agents/sk\tills", "skills")], [(".agents/skills", "/etc")],
                  [(".agents/skills", "skills/b.txt")]):
        with pytest.raises(ValueError):
            link_digest_input(FILES, links)
    with pytest.raises(ValueError):
        link_digest_input({"skills/a\nb": b"x"}, LINKS)
    with pytest.raises(ValueError):
        link_digest_input(FILES, [("pkg/.agents/skills", "pkg/skills")], root="other")
    assert link_digest_input(FILES, [(".agents/empty", "nothing")]) == f"{DIGEST_HEADER}\nlink\t.agents/empty\tnothing\t0\n".encode()
