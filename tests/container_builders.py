"""Engine 1.33.0 (skill recall spec 14.1): containers built in memory for the tests, with fixed timestamps, so no binary
container is committed. Every builder returns bytes; nothing here is a sample of a benchmark test set."""
from __future__ import annotations

import io
import zipfile

FIXED = (2026, 1, 1, 0, 0, 0)
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
CONTENT_TYPES = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                 '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                 '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                 '<Default Extension="xml" ContentType="application/xml"/>'
                 '<Override PartName="/word/document.xml" '
                 'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                 '</Types>')
RELS = ('<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/></Relationships>')


def word_body(*paragraphs: str, prefix: str = "w") -> str:
    """`word/document.xml` holding one paragraph per argument, with the given namespace prefix."""
    runs = "".join(f"<{prefix}:p><{prefix}:r><{prefix}:t>{text}</{prefix}:t></{prefix}:r></{prefix}:p>" for text in paragraphs)
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<{prefix}:document xmlns:{prefix}="{W}"><{prefix}:body>{runs}'
            f'</{prefix}:body></{prefix}:document>')


def zip_bytes(members: dict[str, bytes | str], *, modes: dict[str, int] | None = None, prefix: bytes = b"") -> bytes:
    """A ZIP of `members` (stored, fixed timestamps), each with mode 0644 unless `modes` names another, behind `prefix`."""
    buffer = io.BytesIO()
    buffer.write(prefix)
    with zipfile.ZipFile(buffer, "a" if prefix else "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            info = zipfile.ZipInfo(name, FIXED)
            info.create_system = 3  # Unix, as the modes are: Python writes the system it runs on, and Windows gave other bytes
            info.external_attr = ((modes or {}).get(name, 0o100644)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content.encode("utf-8") if isinstance(content, str) else content)
    return buffer.getvalue()


def docx(*paragraphs: str, extra: dict[str, bytes | str] | None = None, modes: dict[str, int] | None = None,
         content_types: str = CONTENT_TYPES, prefix: str = "w", document: str | bytes | None = None) -> bytes:
    """A minimal Word document: content types, the package relationship, `word/document.xml`, and `extra` members."""
    members: dict[str, bytes | str] = {"[Content_Types].xml": content_types, "_rels/.rels": RELS,
                                       "word/document.xml": document if document is not None else word_body(*paragraphs, prefix=prefix)}
    members.update(extra or {})
    return zip_bytes(members, modes=modes)


def stored_zip(members: list[tuple[str, bytes]], *, prefix: bytes = b"", version_needed: int = 20) -> bytes:
    """A ZIP of stored members written header by header (no `zipfile`), so a directory of 100,000 entries costs a fraction of a
    second; names may repeat. `version_needed` is written into every central directory header. The end record counts at most
    65,535 entries, as a writer without ZIP64 does (`zipfile` reads the directory by its size, not by that count)."""
    import struct
    import zlib

    local, central = bytearray(prefix), bytearray()
    for name, data in members:
        raw = name.encode("utf-8")
        crc = zlib.crc32(data)
        offset = len(local)
        local += struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, 0, 0x5C21, crc, len(data), len(data), len(raw), 0)
        local += raw + data
        central += struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 0x0314, version_needed, 0, 0, 0, 0x5C21, crc, len(data), len(data),
                               len(raw), 0, 0, 0, 0, 0o100644 << 16, offset)
        central += raw
    count = min(len(members), 0xFFFF)
    end = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, count, count, len(central), len(local), 0)
    return bytes(local + central + end)
