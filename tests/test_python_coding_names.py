"""Every codec name a Python coding line can declare (the 1.34.0 review, 2026-12-15): on Python 3.14 and later
`tokenize.detect_encoding` itself checks the codec, and `# coding: undefined` raised `UnicodeError` there, which crashed the
whole scan. A coding Python cannot use makes one file unreadable, naming the coding, on every Python version."""
from __future__ import annotations

import encodings
import encodings.aliases

from spellwarden_scan.codeservers import framework_module_named, read_source

BODY = b"from agents.mcp import MCPServerStdio\nserver = MCPServerStdio(name='x', params={'command': 'uvx', 'args': ['a']})\n"


def coding_names() -> set[str]:
    names = set(encodings.aliases.aliases) | set(encodings.aliases.aliases.values())
    return names | {"undefined", "rot13", "hex", "base64", "zlib", "bz2", "uu", "quopri", "unicode_escape", "utf-7", "mbcs"}


def test_no_coding_name_raises_from_the_framework_readers():
    for name in sorted(coding_names()):
        content = f"# coding: {name}\n".encode("ascii") + BODY
        framework_module_named("agent.py", content)  # must not raise
        result = read_source("agent.py", content)  # must not raise: a document or a named error
        assert result.error is None or result.error in ("encoding", "not_utf8") or result.error_detail, (name, result.error)


def test_the_undefined_codec_is_unreadable_naming_the_coding():
    result = read_source("agent.py", b"# coding: undefined\n" + BODY)
    assert result.error == "encoding" and "undefined" in result.error_detail, (result.error, result.error_detail)
