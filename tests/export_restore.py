"""What later releases changed on purpose in exports that existed before them, put back as it was, so the tests that hold the files to
recorded hashes still prove that nothing else in those files moved.

- 1.41.0: every export names the rule SW-EG-005 among those it cannot enforce, with a reason. Until 1.40.0 the reason was `OLD`; since
  1.41.0 the Cloudflare sandbox egress export enforces the rule, so the six older targets say `NEW`.
- 1.47.0: the guard of the Docker MCP Gateway export puts runs of combining marks in order itself before it takes the NFKC form of a
  text (`GUARD_CHANGES`: each part as it is now and as it was).

`restored` puts both back, `with_the_older_guard` the second alone. Both write the lines of `SHA256SUMS` again from the files so
restored, because a file that holds a digest of a changed file would otherwise differ for that change alone."""
from __future__ import annotations

import hashlib
import re

from spellwarden_scan.exports.docker_gateway_guard import TEMPLATE

NEW = b"enforced by the Cloudflare sandbox egress export, for an organisation with a private registry"
OLD = b"a sandbox egress proxy is not in this version"

_NFKC = re.search(r"^def nfkc\(text\):\n(?:    .*\n)+\n\n", TEMPLATE, re.M)
assert _NFKC is not None
GUARD = "docker-mcp-gateway/spellwarden_gateway_guard.py"
GUARD_CHANGES = ((b"import itertools\n", b""), (_NFKC[0].encode("ascii"), b""),
                 (b"nfkc(text).split()", b'unicodedata.normalize("NFKC", text).split()'))


def _with_sums(files: dict[str, bytes]) -> dict[str, bytes]:
    sums = files.get("SHA256SUMS")
    if sums is not None:
        lines = []
        for line in sums.decode("ascii").splitlines():
            _digest, path = line.split("  ", 1)
            lines.append(f"{hashlib.sha256(files[path]).hexdigest()}  {path}")
        files["SHA256SUMS"] = ("\n".join(lines) + "\n").encode("ascii")
    return files


def _older_guard(files: dict[str, bytes]) -> dict[str, bytes]:
    out = dict(files)
    if GUARD in out:
        for now, before in GUARD_CHANGES:
            assert out[GUARD].count(now) == 1, now
            out[GUARD] = out[GUARD].replace(now, before)
    return out


def with_the_older_guard(files: dict[str, bytes]) -> dict[str, bytes]:
    """`files` as 1.46.0 wrote them, when the only difference is the guard's NFKC form."""
    return _with_sums(_older_guard(files)) if GUARD in files else files


def restored(files: dict[str, bytes]) -> dict[str, bytes]:
    """`files` as 1.40.0 wrote them, when the only differences are the sentence of SW-EG-005 and the guard's NFKC form."""
    return _with_sums({path: content.replace(NEW, OLD) for path, content in _older_guard(files).items()})
