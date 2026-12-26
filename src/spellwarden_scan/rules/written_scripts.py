"""2.0.0: shell scripts that a Python, JavaScript or TypeScript program holds as a text, to write them to a file or to hand them to a
shell: a text that begins with the `#!` line of a shell. Their commands are read like those of a script file."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textread

_BEGINS = re.compile(r"[A-Za-z]{0,3}(?:\"\"\"|'''|[\"'`])\\?\s*#!\s*/[\w/]*(?:env\s+(?:-S\s+)?)?(?:ba|z|da|k|a)?sh\b")


def found(package: Package) -> Iterator[tuple[str, int, str, bool]]:
    """`(path, line, text, whether its lines are lines of the file too)`."""
    for source in textmap.sources(package):
        if source.is_tree and source.lang != "bash" and "#!" in source.text and (root := source.root) is not None:
            for node in textread.descendants(root, meter=source.meter, path=source.path):
                if node.type not in ("string", "template_string") or _BEGINS.match(raw := textread.text(node)) is None:
                    continue
                start = raw.index("#!")
                body = raw[start:].rstrip("\"'`")
                line = source.line(node) + raw.count("\n", 0, start)
                yield source.path, line, body if "\n" in body else body.replace("\\n", "\n").replace('\\"', '"').replace("\\'", "'"), "\n" in body
