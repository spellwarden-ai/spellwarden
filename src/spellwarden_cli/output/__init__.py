"""The output formats (spec 6.9): each a pure function of a `Report`; and how text reaches stdout (D54)."""
from __future__ import annotations

from typing import TextIO

from spellwarden_cli.output import attestation, codequality, cyclonedx, html, json_out, markdown, sarif, text

FORMATS = {
    "text": text.render,
    "json": json_out.render,
    "sarif": sarif.render,
    "markdown": markdown.render,
    "gitlab-codequality": codequality.render,
    "cyclonedx": cyclonedx.render,  # phase 3 batch 2a spec 11.5
    "html": html.render,  # 1.18.0: one self-contained file, inert when opened
    "attestation": attestation.render,  # 1.43.0: the in-toto statement a CI job signs; the one output that holds a time
    # 1.45.0: the parts of that statement a CI signer reads, each from the same statement when one run writes several
    "attestation-predicate": attestation.render_predicate,
    "attestation-type": attestation.render_type,
    "attestation-subjects": attestation.render_subjects,
}


def write_stdout(text: str, stdout: TextIO) -> None:
    """`text` as UTF-8 with `\n` line ends on every OS: the console's code page and Windows' `\r\n` stay out."""
    buffer = getattr(stdout, "buffer", None)
    if buffer is not None:
        stdout.flush()
        buffer.write(text.encode("utf-8"))
        buffer.flush()
    else:
        stdout.write(text)
