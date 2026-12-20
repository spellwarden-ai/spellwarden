"""The one sentence the six older exports change in 1.41.0, put back as it was in 1.40.0, so the tests that hold their files
to recorded hashes still prove that nothing else in those files moved.

Every export names the rule SW-EG-005 among those it cannot enforce, with a reason. Until 1.40.0 the reason was
`OLD`; since 1.41.0 the Cloudflare sandbox egress export enforces the rule, so the six older targets say `NEW`. `restored`
replaces `NEW` with `OLD` in every file and writes the lines of `SHA256SUMS` again from the files so restored, because a file
that holds a digest of the README would otherwise differ for that one sentence alone."""
from __future__ import annotations

import hashlib

NEW = b"enforced by the Cloudflare sandbox egress export, for an organisation with a private registry"
OLD = b"a sandbox egress proxy is not in this version"


def restored(files: dict[str, bytes]) -> dict[str, bytes]:
    """`files` as 1.40.0 wrote them, when the only difference is the sentence of SW-EG-005."""
    out = {path: content.replace(NEW, OLD) for path, content in files.items()}
    sums = out.get("SHA256SUMS")
    if sums is not None:
        lines = []
        for line in sums.decode("ascii").splitlines():
            _digest, path = line.split("  ", 1)
            lines.append(f"{hashlib.sha256(out[path]).hexdigest()}  {path}")
        out["SHA256SUMS"] = ("\n".join(lines) + "\n").encode("ascii")
    return out
