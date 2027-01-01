"""Engine 1.33.0 (skill recall spec 8): containers in a skill package for SW-SKL-042. Bytes decide what a file is (a ZIP, another
archive by its magic number, or neither), the ZIP's directory decides its kind (a document, an executable archive or a plain
archive), and the file's name and place decide the reasons (a disguised, b hidden, c1 to c3 members of a document). It reads a
document's text (spec 8.4) with its own linear XML tokenizer, and the members of a disguised or hidden ZIP as units of their own
(spec 8.5). Pure: bytes in, facts out; every read goes through `archive`, the one module allowed `.open(`.

A container the reader cannot read is a `ContainerRefusal`, which `package.Package.build` turns into `package.ContentLimit`; this
module imports nothing of the package."""
from __future__ import annotations

import hashlib
import posixpath
import re
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace

from spellwarden_scan import pdf_hidden
from spellwarden_scan.archive import (ArchiveError, ArchiveLimits, Head, read_directory, read_heads, read_named, read_starts,
                                      unpack_zip, zip_prefix)

# Spec 12 (provisional values set by the census of spec 11.5).
CONTAINER_MAX = 10 * 2**20
MEMBERS_MAX = 10_000  # verification r7: ten times the catalog census's honest maximum (271 members, a .pptx; spec 11.5)
# owner decision D58 (2026-12-11): a member, and what one call reads of one container, up to 72 MiB uncompressed: the 1.33.0
# census's honest maximum over 9,771 container units is 57.1 MiB (an `.xlsx` worksheet `xl/worksheets/sheet1.xml` of 59,896,866
# bytes, in a file under the 10 MiB `CONTAINER_MAX`); both were 10 MiB and 50 MiB
MEMBER_MAX = 72 * 2**20
READ_MAX = 72 * 2**20
EXPANDED_MAX = 50 * 2**20
LINE_COST = 64  # bytes of EXPANDED_MAX one line of a member or text part costs (verification r5 Y25, pending owner)
MEMBER_COST = 1024  # bytes of EXPANDED_MAX each member read costs, empty or not (verification r7 AA15): 51,200 members a package
DEPTH_MAX = 3
TEXT_MAX = 10 * 2**20
DIRECTORY_HEADERS_MAX = 100_000
# Spec 8.1: an end-of-central-directory record lies in the last 65,557 bytes (22 bytes and a comment of at most 65,535).
_EOCD_REACH = 65557
# Owner decision D53: how far from a program file's end its archive's end record may lie and still make it an archive (more than
# any measured extractor reaches: Info-ZIP `unzip` about 69,000 bytes, Python's `zipfile` 65,536)
_PROGRAM_REACH = 131_072
_LOCAL = b"PK\x03\x04"
_EOCD = b"PK\x05\x06"
_CENTRAL = b"PK\x01\x02"
_ZIP64_LOCATOR = b"PK\x06\x07"
# 1.34.0 (engine 1.34.0 spec 9, D67): the one size above `CONTAINER_MAX` a file is read at, and only a file named as an Office
# Open XML or OpenDocument document whose bytes start as a ZIP (`document_candidate`). Provisional (128 MiB; the cap is 256 MiB):
# task M-D measures the document files over 10 MiB in the 1.33.0 frame and sets it here and in `ArchiveLimits.max_document`
DOCUMENT_FILE_MAX = 128 * 2**20  # the default of `archive.ArchiveLimits.max_document`, held equal by a test
# r1:F5, r0:F5 (session decision, D67 extended): the files of a package with a document name count against a bound of their own,
# each up to `DOCUMENT_FILE_MAX` and all of them together up to `DOCUMENTS_MAX`, while every other file keeps the package's 50 MiB
# (`archive.ArchiveLimits.max_uncompressed`); a member of a container gets the document allowance within `MEMBER_MAX` (D58)
DOCUMENTS_MAX = 256 * 2**20


def package_over(count: int, size: int, documents: int, max_files: int, max_size: int) -> str | None:
    """The words of the limits a package of `count` files is over, `size` the bytes of its files without a document name and
    `documents` those of its files with one (`document_name`), or None within them."""
    if count <= max_files and size <= max_size and documents <= DOCUMENTS_MAX:
        return None
    return (f"{count} files, {size} bytes and {documents} bytes of documents is over the limits ({max_files} files, "
            f"{max_size // 2**20} MiB, and {DOCUMENTS_MAX // 2**20} MiB of documents)")
DOCUMENT_CANDIDATE_NAMES = (".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".pptx", ".pptm", ".potx",
                            ".ppsx", ".thmx", ".vsdx", ".odt", ".ods", ".odp", ".odg", ".ott")
LIMIT_CODES = ("container_unreadable", "container_members", "container_too_large", "container_expanded", "container_nesting",
               "member_encrypted", "member_unsafe", "archive_not_opened", "document_text")
_LIMITS = ArchiveLimits(max_compressed=CONTAINER_MAX, max_uncompressed=READ_MAX, max_files=MEMBERS_MAX,
                        max_file=MEMBER_MAX, max_path=1024, max_entries=DIRECTORY_HEADERS_MAX, max_document=0)
_DOCUMENT_LIMITS = replace(_LIMITS, max_compressed=DOCUMENT_FILE_MAX)


def _limits_of(data: bytes) -> ArchiveLimits:
    """The limits for helpers that are handed the bytes of a container `read_container` has already accepted: the bytes of a file
    over `CONTAINER_MAX` reach them only as a document candidate, so the size alone says which limits hold."""
    return _DOCUMENT_LIMITS if len(data) > CONTAINER_MAX else _LIMITS


def document_name(path: str) -> bool:
    """1.34.0 (spec 9 rule 2): whether `path` ends with one of the 19 document names that can be a candidate (none of them is a
    script or text name, so no file read as text is ever a candidate)."""
    return path.lower().endswith(DOCUMENT_CANDIDATE_NAMES)


def has_local_header(head: bytes) -> bool:
    """Whether `head`, the first bytes of a file (4 are enough), starts with a ZIP local header (`PK\x03\x04`): the one test of
    `document_candidate` that needs bytes, for a caller that has not read the file."""
    return head.startswith(_LOCAL)


def document_candidate(path: str, data: bytes) -> bool:
    """1.34.0 (spec 9 rules 2 and 3): a file or member over `CONTAINER_MAX` and within `DOCUMENT_FILE_MAX` that has a document
    name and starts with a ZIP local header (`PK\x03\x04`). Whether it is a document is for `read_container` to say."""
    return CONTAINER_MAX < len(data) <= DOCUMENT_FILE_MAX and document_name(path) and has_local_header(data)

# Spec 8.1: other archives by magic number, never opened. `(name, offset, magic)`.
_OTHER_MAGIC = (("tar", 257, b"ustar"), ("gzip", 0, b"\x1f\x8b"), ("bzip2", 0, b"BZh"), ("xz", 0, b"\xfd7zXZ\x00"),
                ("zstd", 0, b"\x28\xb5\x2f\xfd"), ("7z", 0, b"7z\xbc\xaf\x27\x1c"), ("rar", 0, b"Rar!\x1a\x07"))
# 1.45.0: names that show an archive among the members of a ZIP that is not unpacked; any other member is told by its first bytes
_ARCHIVE_NAMES = (".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".tbz", ".xz", ".txz", ".zst", ".tzst", ".7z", ".rar", ".zip")
_TEXT_EXTENSIONS = (".txt", ".md", ".markdown", ".json", ".yaml", ".yml", ".toml", ".csv", ".tsv", ".xml", ".html", ".htm",
                    ".ini", ".cfg", ".conf", ".log", ".rst", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico")
# equal to `package.SCRIPT_EXTENSIONS` (a test holds them equal; the reader imports no package module)
SCRIPT_EXTENSIONS = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".ts", ".rb", ".ps1", ".pl")
_RUNNABLE_EXTENSIONS = SCRIPT_EXTENSIONS + (".bat", ".cmd", ".vbs", ".command", ".psm1")
_DOCUMENT_EXTENSIONS = {
    **dict.fromkeys((".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlsb", ".pptx", ".pptm", ".potx",
                     ".ppsx", ".vsdx"), "ooxml"),
    **dict.fromkeys((".odt", ".ott", ".ods", ".odp", ".odg"), "opendocument"),
    ".epub": "epub",
}
_EXECUTABLE_ARCHIVE_EXTENSIONS = ("", ".pyz", ".pex", ".shiv")
_HIDDEN_EXCEPTIONS = (".yarn/cache/", ".pnpm-store/")
_OOXML_TYPES = ("application/vnd.openxmlformats-officedocument.", "application/vnd.ms-word.", "application/vnd.ms-excel.",
                "application/vnd.ms-powerpoint.", "application/vnd.ms-visio.")
_OOXML_MAIN = ("word/document.xml", "ppt/presentation.xml", "xl/workbook.xml", "visio/document.xml")
_EXECUTABLE_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
_MORE_RUNNABLE = (".cjs", ".tsx", ".jsx", ".mts", ".cts", ".php", ".lua", ".ksh", ".fish", ".pyw", ".pyz", ".whl", ".jar", ".exe",
                  ".dll", ".so", ".dylib", ".node", ".wasm")
_JUNK = re.compile(r"(^|/)(__MACOSX/|\.DS_Store$|Thumbs\.db$|\[trash\]/)")


@dataclass(frozen=True)
class ContainerRefusal:
    """Spec 10.2: a container the reader could not read. `why` is one of `LIMIT_CODES`; `detail` the reader's words (for
    `container_unreadable` the `ArchiveError` code such as `bad_zip`); `member` the member being read, as stored, or None;
    `known` the facts established before the limit."""
    path: str
    why: str
    detail: str = ""
    member: str | None = None
    known: tuple[str, ...] = ()


@dataclass(frozen=True)
class Member:
    """One member read in full, a unit of its own (spec 8.5): `name` as stored, its bytes, its executable mode."""
    name: str
    data: bytes
    executable: bool


@dataclass(frozen=True)
class TextPart:
    """The text of one part of a document (spec 8.4): one paragraph per line."""
    part: str
    text: str


@dataclass(frozen=True)
class Container:
    """What SW-SKL-042 judges of one container (spec 8.1, 8.2). `kind` is `document`, `plain`, `executable` or `archive`
    (another format, never opened); `format` names it (`ooxml`, `opendocument`, `epub`, `zip`, or the archive's magic name);
    `reasons` the reasons of spec 8.2 in order (a, b, c1, c2; c3 never alone); `facts` the evidence lines; `members` the
    members read in full (every member of a disguised or hidden ZIP, the c members of a document); `texts` a document's text
    parts; `nested` the containers among `members`, read to `DEPTH_MAX`; `script_members` the count of members whose names
    show scripts or Markdown in an honestly named plain archive (the notice of spec 8.3a), `archive_members` the count of those
    whose names or first bytes show an archive (1.45.0, `archive_not_read`); `empty` an archive with no member;
    `text_not_read` why a document's text is the stated limit of D41 (a binary workbook), "" otherwise."""
    path: str
    kind: str
    format: str
    reasons: tuple[str, ...]
    facts: tuple[str, ...]
    members: tuple[Member, ...] = ()
    texts: tuple[TextPart, ...] = ()
    nested: tuple[Container, ...] = ()
    script_members: int = 0
    empty: bool = False
    sha256: str = ""  # of the container's bytes: SW-SKL-042's fingerprint input (spec 8.7)
    text_not_read: str = ""  # D41: why a document's text is a stated limit (`binary workbook`), "" when it was read
    archive_members: int = 0


def _base(path: str) -> str:
    return path.rpartition("/")[2]


def extension(path: str) -> str:
    """The last extension of the file name, lower case, `""` when it has none (a leading dot does not start one)."""
    name = _base(path).lstrip(".")
    return "." + name.rpartition(".")[2].lower() if "." in name else ""


def _hidden_directory(path: str) -> bool:
    directory = path.rpartition("/")[0]
    if not directory or any((directory + "/").startswith(skip) or f"/{skip}" in f"/{directory}/" for skip in _HIDDEN_EXCEPTIONS):
        return False
    return any(part.startswith(".") for part in directory.split("/"))


def _tar_header(data: bytes) -> bool:
    """A POSIX tar header (verification r2 V26, security review S22): `ustar` at 257 in a block of 512 bytes, and either a
    checksum read as `tar` reads it (the field at 148 cut at its first NUL, spaces stripped, octal) equal to the sum of the
    header with the field as spaces (unsigned or signed, as GNU tar, bsdtar and Python's `tarfile` all accept), or, failing
    that, a header holding a NUL byte: binary header bytes with `ustar` in place are a tar whose checksum this reader does not
    match (fail closed). Prose that happens to hold `ustar` at 257 holds no NUL and is no tar."""
    if len(data) < 512 or data[257:262] != b"ustar":
        return False
    field = data[148:156].split(b"\x00", 1)[0].strip()
    if field and all(byte in b"01234567" for byte in field):
        header = data[:148] + b" " * 8 + data[156:512]
        unsigned = sum(header)
        signed = sum(byte - 256 if byte > 127 else byte for byte in header)
        if int(field, 8) in (unsigned, signed):
            return True
    return b"\x00" in data[:512]


_BZIP2 = re.compile(rb"BZh[1-9](?:1AY&SY|\x17rE8P\x90)")


def other_archive(data: bytes) -> str | None:
    """Spec 8.1: the name of another archive format by its magic number, checked as the format's own reader checks it (a tar
    header's checksum, a bzip2 block or end-of-stream magic after `BZh1` to `BZh9`), or None."""
    for name, offset, magic in _OTHER_MAGIC:
        if data[offset:offset + len(magic)] != magic:
            continue
        if name == "tar" and not _tar_header(data):
            continue
        if name == "bzip2" and _BZIP2.match(data, 0, 10) is None:
            continue
        return name
    return None


def program(data: bytes) -> bool:
    """Owner decision D43: bytes that start as a program: an ELF header (`\x7fELF` and a class byte of 1 or 2), a PE file (`MZ`
    whose header offset at 0x3C points at `PE\0\0` inside the file), or a Mach-O file (a thin magic of either byte order, or a
    universal binary's `\xca\xfe\xba\xbe`). Two letters `MZ` before prose are no program (security review S48)."""
    if data.startswith(b"\x7fELF"):
        return len(data) > 4 and data[4] in (1, 2)
    if data.startswith(b"MZ") and len(data) >= 0x40:
        offset = int.from_bytes(data[0x3C:0x40], "little")
        return 0x40 <= offset <= len(data) - 4 and data[offset:offset + 4] == b"PE\x00\x00"
    return data.startswith((b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
                            b"\xca\xfe\xba\xbe"))


def _real_record(data: bytes, at: int, entries: int, size: int, offset: int) -> bool:
    """An end record at `at` that describes a directory an extractor finds: the 20 bytes before it are a ZIP64 locator (Python's
    `zipfile` then reads the ZIP64 record, whatever the plain record holds), a central directory header starts where its size
    says the directory begins, or (an end record whose size is off, which Info-ZIP repairs) at its stated offset."""
    if at >= 20 and data[at - 20:at - 16] == _ZIP64_LOCATOR:
        return True
    if size <= at and data[at - size:at - size + 4] == _CENTRAL:
        return True
    return bool(entries) and offset + 4 <= at and data[offset:offset + 4] == _CENTRAL and _plausible(data, offset, True)


def _end_record(data: bytes) -> int | None:
    """Spec 8.1 (review r1 F9, verification r2 V27): the offset of a real end-of-central-directory record in the last 65,557
    bytes, the last one first; None when there is none. A record is real when it describes an empty archive (no entry, an
    empty directory), when the 20 bytes before it are a ZIP64 locator (Python's `zipfile` then reads the ZIP64 record, whatever
    the plain record holds), or when a central directory header starts where its size or its stated offset says the
    directory begins (`_real_record`): four bytes that only look like the signature (in an image, say) are no ZIP. In a file
    that starts as a program (`program`; owner decision D43) an empty-archive record counts only when its comment ends at the
    file's end, as an appended empty archive's does: a program's code holds the signature followed by zeros by chance."""
    start = max(0, len(data) - _EOCD_REACH)
    starts_as_program = program(data)
    at = data.rfind(_EOCD, start)
    while at >= 0:
        if at + 22 <= len(data):
            _sig, _disk, _first, _here, entries, size, offset, comment = struct.unpack_from("<4s4H2LH", data, at)
            if entries == 0 and size == 0 and (not starts_as_program or at + 22 + comment == len(data)):
                return at
            if _real_record(data, at, entries, size, offset):
                return at
        at = data.rfind(_EOCD, start, at)
    return None


# Verification r2 V27, V29: the compression methods a ZIP header can name (stored, shrunk to imploded, deflate, deflate64,
# bzip2, LZMA, zstd, MP3, xz, JPEG, WavPack, PPMd, AES), so that a header is told from four signature bytes by chance
_METHODS = frozenset({0, 1, 2, 3, 4, 5, 6, 8, 9, 12, 14, 93, 94, 95, 96, 97, 98, 99})
_SCANNED_SIGNATURES = 64  # signatures looked at, of each kind; more than this many is no chance (fail closed)
_HEAD_REACH = 64  # owner decision D43: local headers "in the file's first bytes" start within a head (spec 12: 64 bytes)


def _plausible(data: bytes, at: int, central: bool) -> bool:
    """A local (`PK\x03\x04`) or central (`PK\x01\x02`) header at `at` that an extractor accepts (security review S13: only what
    the extractors check): a compression method an extractor knows, and a name of 1 to 65,535 bytes inside the file. The version
    needed is not checked (`zipfile` reads its low byte only, Info-ZIP extracts past it)."""
    fixed = 46 if central else 30
    if at + fixed > len(data):
        return False
    base = at + (6 if central else 4)
    method = int.from_bytes(data[base + 4:base + 6], "little")
    name_length = int.from_bytes(data[at + (28 if central else 26):at + (30 if central else 28)], "little")
    return method in _METHODS and name_length >= 1 and at + fixed + name_length <= len(data)


def _local_header(data: bytes) -> bool:
    """Verification r6 Z19: a local header an extractor accepts (`_plausible`) of a member with content (a compressed size
    above zero, or sizes left to a data descriptor) anywhere in the file; a header of an empty member, such as the stray
    signatures in a program's code, extracts nothing. Each signature is found once, so the search is linear in the file."""
    at = data.find(_LOCAL)
    while at >= 0:
        if _plausible(data, at, False):  # 30 bytes or more: the flags word at 6, the compressed size at 18
            flags, compressed = struct.unpack_from("<H", data, at + 6)[0], struct.unpack_from("<I", data, at + 18)[0]
            if compressed > 0 or flags & 0x8:
                return True
        at = data.find(_LOCAL, at + 1)
    return False


def starts_as_zip(data: bytes) -> bool:
    """Owner decision D43 (amends 8.2, 8.3): local headers that start in the file's first bytes, which an extractor opens
    whatever follows: the file starts with a local header signature, or a local header an extractor accepts (`_plausible`)
    starts within its first 64 bytes (behind a split-archive marker or a short stub)."""
    if data.startswith(_LOCAL):
        return True
    at = data.find(_LOCAL, 0, _HEAD_REACH + 4)
    while 0 <= at < _HEAD_REACH:
        if _plausible(data, at, False):
            return True
        at = data.find(_LOCAL, at + 1, _HEAD_REACH + 4)
    return False


def _stated_entries(data: bytes) -> bool:
    """Verification r5 Y14: the end record of the last 65,557 bytes counts at least one entry (either count field)."""
    at = _end_record(data)
    if at is None or at + 12 > len(data):
        return False
    here, total = struct.unpack_from("<2H", data, at + 8)
    return here > 0 or total > 0


def far_end_record(data: bytes) -> bool:
    """Owner decision D43: a real end-of-central-directory record anywhere in the file, as Info-ZIP's `unzip` finds one further
    than 65,557 bytes from the end: one that describes a directory an extractor finds (`_real_record`, the test of
    `_end_record`; security review S49: a ZIP64 locator counts, and the disk fields are not checked, as `unzip` does not). A
    program's code that only holds the signature has none of this. More than 64 signatures that are no record is no chance:
    the file is read as a ZIP, so a disguised or hidden name is refused (fail closed).
    Owner decision D53 (amends D43): in a file that starts as a program (`program`), only a record within `_PROGRAM_REACH`
    bytes of the end counts, further than any measured extractor reaches (`unzip` about 69,000 bytes, `zipfile` 65,536); a
    record further from the end (a Go program's embedded time-zone data) leaves the file a program, judged by SW-SKL-010."""
    start = max(0, len(data) - _PROGRAM_REACH) if program(data) else 0
    at = data.rfind(_EOCD, start)
    seen = 0
    while at >= 0:
        if at + 22 <= len(data):
            _sig, _disk, _first, _here, entries, size, offset, _comment = struct.unpack_from("<4s4H2LH", data, at)
            if _real_record(data, at, entries, size, offset):
                return True
        seen += 1
        if seen > _SCANNED_SIGNATURES:
            return True
        at = data.rfind(_EOCD, start, at)
    return False


def zip_headers(data: bytes) -> bool:
    """Verification r2 V27, V29: bytes that hold a ZIP local or central directory header an extractor accepts, anywhere. Info-ZIP
    `unzip -FF` and `zip -FF` recover members from such headers whatever the end record says, so a file that is no program and
    holds them is a ZIP whose directory this reader may not read: it is refused when its name disguises or hides it, never
    passed (security review S48: D43's exemption is for programs). Four signature bytes by chance hold no such header (the
    method and name fields are checked; a text file holds no NUL byte, which every such header does)."""
    for signature, central in ((_LOCAL, False), (_CENTRAL, True)):
        at = data.find(signature)
        seen = 0
        while at >= 0:
            if _plausible(data, at, central):
                return True
            seen += 1
            if seen >= _SCANNED_SIGNATURES:
                return True
            at = data.find(signature, at + 1)
    return False


def zip_offset(data: bytes, limits: ArchiveLimits = _LIMITS) -> int | None:
    """Spec 8.1 with owner decision D43: the bytes before the ZIP data when an extractor could open `data` as a ZIP: it starts
    as one (`starts_as_zip`), holds a real end-of-central-directory record in its last 65,557 bytes (`_end_record`), or holds a
    real one anywhere (`far_end_record`); None when it is none of these and no ZIP header is in it. A program whose code merely
    holds ZIP signature bytes (Go programs, `gzip`, `uv`) is no ZIP: SW-SKL-010 judges it as in 1.32.0; an archive appended to
    a program is one. A ZIP by these tests whose directory does not read, and a file that is no program and holds a ZIP header
    an extractor accepts (`zip_headers`, security review S48), raise `ArchiveError` whatever their first bytes are (review r1
    F9, verification r2 V27, V29: a refusal when disguised or hidden, never "no ZIP")."""
    if starts_as_zip(data) or _end_record(data) is not None or (_EOCD in data and far_end_record(data)):
        return zip_prefix(data, limits)
    if not program(data) and zip_headers(data):  # security review S48: D43's exemption is a program's alone
        raise ArchiveError("bad_zip", "ZIP headers whose end record this reader does not find", why="zip_headers")
    return None


def _key(name: str) -> str:
    """A member name as an Office application or an EPUB reader looks it up (verification r2 V30): a backslash read as `/`
    (.NET writers before 4.6.1 stored names so), no leading `/`, lower case."""
    return name.replace("\\", "/").lstrip("/").lower()


def _keys(heads: tuple[Head, ...] | list[str]) -> dict[str, str] | ContainerRefusal:
    """Every member's key (`_key`) to its name as stored, in directory order; two names of one key are the refusal
    `member_unsafe` (one extractor would read the one, another the other), as `archive` refuses a name stored twice."""
    keys: dict[str, str] = {}
    for head in heads:
        name = head if isinstance(head, str) else head.name
        key = _key(name)
        if key in keys and keys[key] != name:
            return ContainerRefusal("", "member_unsafe", "two members of one name", member=name)
        keys.setdefault(key, name)
    return keys


def _decl_types(text: str) -> tuple[set[str], set[str], set[str]]:
    """`[Content_Types].xml`: the declared extensions, the overridden part keys and every content type it names."""
    extensions: set[str] = set()
    parts: set[str] = set()
    types: set[str] = set()
    for element in _elements(text):
        local, attributes = element
        if local == "Default":
            extensions.add(attributes.get("Extension", "").lower())
            types.add(attributes.get("ContentType", ""))
        elif local == "Override":
            parts.add(_resolve("", attributes.get("PartName", "")))
            types.add(attributes.get("ContentType", ""))
    return extensions, parts, types


def _unread_declaration(small: dict[str, bytes]) -> tuple[str, str] | None:
    """Security review S14: `(name, reason)` of the first declaration part read for the kind (content types, relationships,
    manifests, the EPUB container and package documents) whose encoding the scanner does not read (another declared encoding,
    or bytes not valid in its own: verification r7 AA2), else None."""
    for name in sorted(small):
        if _key(name) == "mimetype":
            continue
        decoded = _decode_xml(small[name])
        if isinstance(decoded, tuple):
            return name, decoded[0]
    return None


def _declaration(raw: bytes, path: str, name: str) -> str | ContainerRefusal:
    """A relationships part's text, or the refusal `document_text` when its declared encoding is not read (S14)."""
    decoded = _decode_xml(raw)
    if isinstance(decoded, tuple):
        return ContainerRefusal(path, "document_text", decoded[0], member=name)
    return decoded


def _small_text(raw: bytes) -> str:
    decoded = _decode_xml(raw)
    return decoded if isinstance(decoded, str) else ""


def _kind(names: set[str], small: dict[str, bytes]) -> tuple[str, str]:
    """Spec 8.1: `(kind, format)` from the directory and the small parts read for it."""
    lowered = {_key(name): name for name in names}
    mimetype = small.get(lowered.get("mimetype", ""), b"").strip()
    if mimetype.startswith(b"application/vnd.oasis.opendocument."):
        return "document", "opendocument"
    if mimetype == b"application/epub+zip":
        return "document", "epub"
    content = _small_text(small.get(lowered.get("[content_types].xml", ""), b""))
    if content:
        _extensions, _parts, types = _decl_types(content)
        if any(kind.startswith(_OOXML_TYPES) for kind in types):
            return "document", "ooxml"
    relationships = _small_text(small.get(lowered.get("_rels/.rels", ""), b""))
    for local, attributes in _elements(relationships):
        if local == "Relationship" and attributes.get("Type", "").endswith("/officeDocument"):
            return "document", "ooxml"
    if any(main in lowered for main in _OOXML_MAIN):
        return "document", "ooxml"
    return "plain", "zip"


# Spec 8.2: "a shebang line ... in its first 64 bytes" (verification r4 X42, B8): a line that starts with `#!` anywhere in the
# head, after a byte-order mark or blank lines too (`sh FILE` runs such a file), not only at byte 0
_SHEBANG_LINE = re.compile(rb"(?:\A(?:\xef\xbb\xbf)?|\n)[ \t\r\n]*#!")


def runs_or_unpacks(name: str, head: bytes) -> bool:
    """2.2.0: whether a file is a program or an archive, by its ending or by its first bytes (512 are enough)."""
    lowered = name.lower()
    if lowered.endswith((*_RUNNABLE_EXTENSIONS, *_ARCHIVE_NAMES, *_MORE_RUNNABLE)):
        return True
    return (head.startswith((_LOCAL, *_EXECUTABLE_MAGIC)) or _SHEBANG_LINE.match(head) is not None
            or any(head[offset:].startswith(magic) for _name, offset, magic in _OTHER_MAGIC))


def _runnable(head: Head) -> bool:
    return _SHEBANG_LINE.search(head.head) is not None or head.head.startswith(_EXECUTABLE_MAGIC)


def _format_own(name: str) -> bool:
    lowered = _key(name)
    return (lowered in ("[content_types].xml", "mimetype", "itunesmetadata.plist") or lowered.startswith("meta-inf/")
            or (lowered.endswith(".rels") and "_rels/" in f"/{lowered}"))


# --- the named drops of SW-SKL-042 (R-FREE, spec 3); the reader looks each up in `DROPS` by name when it applies ------------

def plain_archive(kind: str, prefix: bytes, name_ext: str, names: set[str]) -> bool:
    """Spec 8.1: an executable archive (a ZIP behind a shebang line named with no extension or `.pyz`, `.pex`, `.shiv`, or a
    `.jar`; holding `__main__.py` or `META-INF/MANIFEST.MF` at its root, review r1 F31) that is no document: SW-SKL-010's, not
    this rule's."""
    if kind == "document" or not ("__main__.py" in names or "META-INF/MANIFEST.MF" in names):
        return False
    return (prefix.startswith(b"#!") and name_ext in _EXECUTABLE_ARCHIVE_EXTENSIONS) or name_ext == ".jar"


def declared_member(lowered: str, declared: set[str], extensions: set[str]) -> bool:
    """Spec 8.2: a member its format declares (an OOXML `Default` or `Override`, an OpenDocument manifest or EPUB package
    entry)."""
    return lowered in declared or extension(lowered).lstrip(".") in extensions


def format_own_file(name: str, package: str | None) -> bool:
    """Spec 8.2: the format's own files (`[Content_Types].xml`, `_rels/` parts, `mimetype`, `META-INF/`, the EPUB package
    document, `iTunesMetadata.plist`)."""
    return _format_own(name) or (package is not None and _key(name) == package)


def junk_member(name: str) -> bool:
    """Spec 8.2: `__MACOSX/`, `.DS_Store`, `Thumbs.db`, `[trash]/`."""
    return _JUNK.search(name.replace("\\", "/")) is not None


DROPS = {"plain_archive": plain_archive, "declared_member": declared_member, "format_own_file": format_own_file,
         "junk_member": junk_member}


def _declared_members(format_name: str, small: dict[str, bytes], names: set[str]) -> tuple[set[str], set[str], str | None]:
    """`(declared extensions, declared keys, package document key)`: the OOXML declarations, or the names an OpenDocument
    manifest or the EPUB package documents list (keys, `_key`; an EPUB href with its escapes decoded and fragment dropped)."""
    lowered = {_key(name): name for name in names}
    if format_name == "ooxml":
        extensions, parts, _types = _decl_types(_small_text(small.get(lowered.get("[content_types].xml", ""), b"")))
        return extensions, parts, None
    listed: set[str] = set()
    if format_name == "opendocument":
        for local, attributes in _elements(_small_text(small.get(lowered.get("meta-inf/manifest.xml", ""), b""))):
            if local == "file-entry":
                listed.add(_key(attributes.get("full-path", "")))
        return set(), listed, None
    packages = _epub_packages(small, lowered)
    for package in packages:
        base = posixpath.dirname(package)
        for local, attributes in _elements(_small_text(small.get(lowered[package], b""))):
            if local == "item":
                listed.add(_resolve(base, attributes.get("href", "")))
    return set(), listed, packages[0] if packages else None


def _epub_packages(small: dict[str, bytes], lowered: dict[str, str]) -> list[str]:
    """The keys of every package document `META-INF/container.xml` names that the book holds (a reader may open any)."""
    found: list[str] = []
    for local, attributes in _elements(_small_text(small.get(lowered.get("meta-inf/container.xml", ""), b""))):
        if local == "rootfile" and attributes.get("full-path"):
            key = _resolve("", attributes["full-path"])
            if key in lowered and key not in found:
                found.append(key)
    return found


def _small_parts(data: bytes, entries: tuple[Head, ...], tick: Callable[..., None] | None) -> dict[str, bytes]:
    wanted = tuple(entry.name for entry in entries
                   if _key(entry.name) in ("mimetype", "[content_types].xml", "_rels/.rels", "meta-inf/manifest.xml",
                                           "meta-inf/container.xml") or _key(entry.name).endswith(".opf"))
    return read_named(data, wanted, _limits_of(data), tick=tick) if wanted else {}


def _local_name(path: str, root: str) -> str:
    """The path whose name and directories decide reasons a and b (review r1 F8, spec 8.2 "below a dot-directory of the
    skill"): a nested container's member name as stored, else the package path inside the skill directory `root`."""
    if SEPARATOR in path:
        return path.rpartition(SEPARATOR)[2]
    root = root.strip("/")
    return path[len(root) + 1:] if root and path.startswith(root + "/") else path


SEPARATOR = "\x00"  # equal to `package.SEPARATOR` (spec 8.5): the internal path of a member is `<container> NUL <member>`


def read_container(path: str, data: bytes, *, depth: int = 1, budget: list[int] | None = None, root: str = "",
                   tick: Callable[..., None] | None = None, candidate: bool = False) -> Container | ContainerRefusal | None:
    """Spec 8.1 to 8.5 for one file of a package: None when its bytes are no container (no ZIP and no archive magic), a
    `Container` with its kind and reasons, or a `ContainerRefusal`. `budget` holds the bytes the package may still expand
    (`EXPANDED_MAX`), shared by every container of one package. `root` is the skill's directory among the package paths: the
    reasons read the path inside it (a skill installed under `.claude/skills/` is not hidden). `tick` (spec 10.1) is called
    `tick(weight)` for work on the whole container and `tick(weight, member)` while a member (as stored; a nested one as
    `outer/inner`) is read or tokenized, with the bytes read; whatever it raises propagates.

    Which members are read (spec 8.3, review r1 F19, F20): a document's declaration parts, the first 64 bytes of every member,
    its c members and its text; every member of a disguised or hidden ZIP, and of any ZIP nested in a container whose members
    are read (`depth` above 1), whatever its name says; of an honestly named plain or executable archive, nothing but the
    directory, so the member limit and the compression methods never refuse one (its script and Markdown members are counted
    for the notice of 8.3a).

    1.34.0 (spec 9, D67): `candidate` is true for a file `document_candidate` accepts. It is read with `DOCUMENT_FILE_MAX` as its
    compressed bound instead of `CONTAINER_MAX`, and when it is no document (`_kind`) it is the refusal `container_too_large`,
    exactly as a ZIP of that size is without the flag."""
    limits = _DOCUMENT_LIMITS if candidate else _LIMITS
    budget = budget if budget is not None else [EXPANDED_MAX]
    local = _local_name(path, root)
    name_ext = extension(local)
    hidden_name = _base(local).startswith(".")
    named_text = name_ext in _TEXT_EXTENSIONS or name_ext in SCRIPT_EXTENSIONS or name_ext == ""
    hidden_directory = _hidden_directory(local)
    inside = depth > 1
    try:
        offset = zip_offset(data, limits)
    except ArchiveError as exc:
        past = _directory_limit(exc)
        if past is not None:  # spec 12 row 1, 8.3: every ZIP's directory is read; past its limits it is unread content
            return ContainerRefusal(path, "container_unreadable", past, known=("a ZIP archive", f"named {_base(local)}"))
        if exc.code == "unsafe_path":  # a name read differently from the stored one (archive._open): as when reading members
            return _refusal(path, exc)
        # Security review S12 with owner decision D43: the file is a ZIP an extractor could open (`zip_offset`), so a name that
        # disguises or hides it is refused whatever its first bytes are (an archive appended to a program is still refused);
        # an honest name is nothing here, as in 1.32.0.
        if hidden_name or named_text or hidden_directory or name_ext in _DOCUMENT_EXTENSIONS:
            how = ("starts with a ZIP local header" if starts_as_zip(data) else
                   "ends with a ZIP end-of-directory record" if _end_record(data) is not None else
                   "holds a ZIP end-of-directory record" if _EOCD in data and far_end_record(data) else "holds ZIP headers")
            return ContainerRefusal(path, "container_unreadable", exc.code, known=(how,))
        return None
    if offset is None:
        archive = other_archive(data)
        if archive is None:
            return None
        # spec 8.2: disguised (named as text or an image) or hidden, never opened; an honest name is neither. Patch round 5
        # (release census: 11 honest extensionless gzip fuzz seeds made a package unread): a name with no extension is neither
        # for an archive of another format, so it keeps 1.32.0's reading, unless it is below a dot-directory (reason b)
        if hidden_name or (named_text and name_ext != "") or (name_ext == "" and hidden_directory):
            return ContainerRefusal(path, "archive_not_opened", archive,
                                    known=(f"a {archive} archive", f"named {_base(local)}"))
        return None
    if len(data) > limits.max_compressed:  # `zip_prefix` refuses it first; kept as the reader's own bound
        return ContainerRefusal(path, "container_unreadable", _directory_limit(ArchiveError("too_large")) or "",
                                known=("a ZIP archive", f"named {_base(local)}"))
    if tick is not None:
        tick(len(data))
    try:
        entries = read_directory(data, limits)
        small = _small_parts(data, entries, tick)
    except ArchiveError as exc:
        return _refusal(path, exc)
    names = {entry.name for entry in entries}
    kind, format_name = _kind(names, small)
    if candidate and kind != "document":  # spec 9 rule 5: any other ZIP of that size is as unread as it is without the flag
        return ContainerRefusal(path, "container_too_large", "a member or the container is past its size limit")
    prefix = data[:offset]
    facts: list[str] = []
    if offset:
        facts.append(f"ZIP data after {offset} other bytes")
        if prefix.startswith(_LOCAL):
            facts.append("the other bytes are a ZIP")
    reasons: list[str] = []
    if DROPS["plain_archive"](kind, prefix, name_ext, names):
        kind = "executable"
    else:
        expected_format = _DOCUMENT_EXTENSIONS.get(name_ext)
        if named_text:
            reasons.append("a")
            described = _describe(kind, format_name)
            facts.append(f"{'an' if described[0] in 'AEIOU' else 'a'} {described} named {_base(local)}")
        elif expected_format is not None and (kind != "document" or format_name != expected_format):
            reasons.append("a")
            facts.append(f"named {name_ext} but {_describe(kind, format_name)}")
        elif offset and prefix.startswith(_LOCAL):
            reasons.append("a")
        if hidden_name:
            reasons.append("b")
            facts.append("a hidden file name")
        elif hidden_directory and (kind == "document" or named_text):
            reasons.append("b")
            facts.append("below a hidden directory")
    disguised = bool(reasons)
    unread_declaration = _unread_declaration(small)
    if unread_declaration is not None and (kind == "document" or disguised or inside or name_ext in _DOCUMENT_EXTENSIONS):
        name, reason = unread_declaration  # security review S14: never a fallback to fixed names (fail closed)
        return ContainerRefusal(path, "document_text", reason, member=name)
    empty = not entries
    if empty and (disguised or inside) and kind != "document" and _stated_entries(data):
        # verification r5 Y14: no entry read, but an end record that counts entries (its directory size or offset off), which
        # Info-ZIP `unzip` repairs, lists and extracts: members this reader does not read, never "an empty archive"
        return ContainerRefusal(path, "container_unreadable", "an end record that counts entries this reader does not find",
                                known=("a ZIP archive", f"named {_base(local)}"))
    if empty and (disguised or inside) and kind != "document" and _local_header(data):
        # verification r6 Z19: an end record of no entries, but a local header an extractor accepts (`unzip` warns and
        # extracts it, scanning for local headers): a member this reader does not read, never "an empty archive"
        return ContainerRefusal(path, "container_unreadable", "an end record of no entries before a local header this reader "
                                "does not read", known=("a ZIP archive", f"named {_base(local)}"))
    if empty and disguised:
        facts.append("empty archive")
    members: list[Member] = []
    texts: tuple[TextPart, ...] = ()
    text_not_read = ""
    script_members = archive_members = 0
    if kind == "document":
        try:
            heads = read_heads(data, limits, tick=tick)
        except ArchiveError as exc:
            return _refusal(path, exc)
        refusal_or_reasons = _document_reasons(path, format_name, heads, small)
        if isinstance(refusal_or_reasons, ContainerRefusal):
            return refusal_or_reasons
        c_reasons, c_facts, c_names = refusal_or_reasons
        reasons.extend(reason for reason in c_reasons if reason != "c3")  # spec 8.2: c3 is evidence, never a reason alone
        facts.extend(c_facts)
        try:
            read = read_named(data, tuple(c_names), limits, tick=tick) if c_names else {}
        except ArchiveError as exc:
            return _refusal(path, exc)
        executable_names = {head.name for head in heads if head.executable}
        members.extend(Member(name, content, name in executable_names) for name, content in read.items())
        text = document_text(path, data, format_name, heads, small, tick)
        if isinstance(text, ContainerRefusal):
            return text
        texts, text_not_read = text
    elif disguised or inside:
        if entries:
            try:
                files, modes = unpack_zip(data, _limits_of(data), with_modes=True, keep_top=True, tick=tick)
            except ArchiveError as exc:
                return _refusal(path, exc)
            members.extend(Member(name, content, name in modes) for name, content in sorted(files.items()))
    else:
        script_members = sum(1 for entry in entries if _shows_script(entry))
        named = {entry.name for entry in entries if entry.name.lower().endswith(_ARCHIVE_NAMES)}
        archive_members = sum(1 for entry in entries if entry.name in named) + sum(
            1 for head in read_starts(data, limits, skip=named, tick=tick) if other_archive(head) is not None)
    # verification r5 Y25 (pending owner: a new line of spec 12): each line of a member or a text part also costs `LINE_COST`
    # bytes of the expanded budget, about what one more line costs in memory once it is split, so a small archive of millions
    # of empty lines is refused (`container_expanded`) instead of costing gigabytes
    # verification r7 AA15: each member also costs `MEMBER_COST` bytes, so 450,000 empty members nested under the 50 MiB budget
    # (578 MiB of memory) are refused; an honest deck of 271 slides costs 0.3 MiB of it
    lines = sum(_line_ends(member.data) for member in members) + sum(part.text.count("\n") for part in texts)
    budget[0] -= (sum(len(member.data) for member in members) + sum(len(part.text) for part in texts) + LINE_COST * lines
                  + MEMBER_COST * len(members))
    if budget[0] < 0:  # verification r6 Z18 (OQ-R6-1, pending owner confirmation): the line cost is said in the detail
        return ContainerRefusal(path, "container_expanded", f"more than {EXPANDED_MAX} bytes expanded in one package, counting "
                                f"{LINE_COST} bytes a line and {MEMBER_COST} a member ({lines} lines and {len(members)} members "
                                f"in {_base(path)})")
    nested: list[Container] = []
    for member in members:
        if zip_offset_safe(member.data) is None and other_archive(member.data) is None:
            continue
        if depth >= DEPTH_MAX:
            return ContainerRefusal(path, "container_nesting", f"a container nested deeper than {DEPTH_MAX}",
                                    member=member.name)
        inner = read_container(f"{path}{SEPARATOR}{member.name}", member.data, depth=depth + 1, budget=budget,
                               tick=_member_tick(tick, member.name), candidate=document_candidate(member.name, member.data))
        if isinstance(inner, ContainerRefusal):
            return inner
        if inner is not None:
            nested.append(inner)
    return Container(path, kind, format_name, tuple(dict.fromkeys(reasons)), tuple(facts), tuple(members), texts,
                     tuple(nested), script_members, empty, hashlib.sha256(data).hexdigest(), text_not_read, archive_members)


def _line_ends(data: bytes) -> int:
    """The bytes of `data` at which `str.splitlines` may end a line (a CR LF counts twice: an upper bound, in C)."""
    return sum(data.count(end) for end in (b"\n", b"\r", b"\x0b", b"\x0c", b"\x1c", b"\x1d", b"\x1e"))


def _member_tick(tick: Callable[..., None] | None, name: str) -> Callable[..., None] | None:
    """The tick of a nested container's reader: its members are named after the member that holds them (`outer/inner`)."""
    if tick is None:
        return None

    def nested(weight: int, member: str | None = None) -> None:
        tick(weight, name if member is None else f"{name}/{member}")
    return nested


def _directory_limit(error: ArchiveError) -> str | None:
    """Spec 12 row 1: the words for a ZIP whose directory is past a limit of the reader (the file's size, the number of
    directory headers), or None for one whose directory does not parse (C32: a container only when disguised or hidden)."""
    if error.code == "too_large":
        return f"too_large: the file is over the {CONTAINER_MAX} bytes a ZIP directory is read in"
    if error.code == "too_many_files":
        return f"too_many_files: more than {DIRECTORY_HEADERS_MAX} directory headers"
    return None


def zip_offset_safe(data: bytes) -> int | None:
    try:
        return zip_offset(data)
    except ArchiveError:
        return 0


def _describe(kind: str, format_name: str) -> str:
    if kind == "document":
        return {"ooxml": "Office document", "opendocument": "OpenDocument file", "epub": "EPUB book"}.get(format_name, "document")
    return "ZIP archive"


def _shows_script(head: Head) -> bool:
    """Spec 8.3a: a member whose name or mode shows a script or Markdown."""
    lowered = head.name.lower()
    return (lowered.endswith(_RUNNABLE_EXTENSIONS) or head.executable or lowered.endswith((".md", ".markdown"))
            or _base(lowered) == "skill.md")


def _document_reasons(path: str, format_name: str, heads: tuple[Head, ...],
                      small: dict[str, bytes]) -> tuple[list[str], list[str], list[str]] | ContainerRefusal:
    """Spec 8.2, reasons c1 to c3 of a document: `(reasons, facts, names of the c members to read in full)`."""
    names = {head.name for head in heads}
    keys = _keys(heads)
    if isinstance(keys, ContainerRefusal):
        return ContainerRefusal(path, keys.why, keys.detail, member=keys.member)
    extensions, declared, package = _declared_members(format_name, small, names)
    reasons: list[str] = []
    facts: list[str] = []
    read: list[str] = []
    for head in heads:
        name = head.name
        if DROPS["junk_member"](name) or DROPS["format_own_file"](name, package) or name.endswith("/"):
            continue
        lowered = _key(name)
        is_declared = DROPS["declared_member"](lowered, declared, extensions)
        runnable_bytes = _runnable(head)
        if not is_declared:
            runnable = runnable_bytes or lowered.endswith(_RUNNABLE_EXTENSIONS) or head.executable
            if runnable:
                if head.encrypted:
                    return ContainerRefusal(path, "member_encrypted", "an encrypted member that must be read", member=name)
                reasons.append("c1")
                facts.append(f"{name}: not declared by the document and runnable")
                read.append(name)
            else:
                reasons.append("c3")
                facts.append(f"{name}: not declared by the document")
                if head.encrypted:
                    return ContainerRefusal(path, "member_encrypted", "an encrypted member that must be read", member=name)
                read.append(name)  # verification r5 Y5: spec 8.3 reads "reason c members in full"; c3 is one
        elif runnable_bytes:
            reasons.append("c2")
            facts.append(f"{name}: declared, and holds a shebang line or starts as a program")
            read.append(name)
    return reasons, facts, read


def _refusal(path: str, error: ArchiveError) -> ContainerRefusal:
    member = error.member  # verification r2 V26: never words such as "declared uncompressed size over the limit"
    if error.code == "bad_zip" and error.why == "encrypted":
        return ContainerRefusal(path, "member_encrypted", "an encrypted member that must be read", member=member)
    if error.code in ("unsafe_path", "symlink"):
        return ContainerRefusal(path, "member_unsafe", error.code, member=member)
    if error.code == "too_many_files":
        return ContainerRefusal(path, "container_members", f"more than {MEMBERS_MAX} members")
    if error.code == "too_large":
        return ContainerRefusal(path, "container_too_large", "a member or the container is past its size limit", member=member)
    return ContainerRefusal(path, "container_unreadable", error.code, member=member)


# --- document text (spec 8.4; verification r2 V28 to V31) --------------------------------------------------------------------

_NS_WORD = ("http://schemas.openxmlformats.org/wordprocessingml/2006/main", "http://purl.oclc.org/ooxml/wordprocessingml/main")
_NS_DRAWING = ("http://schemas.openxmlformats.org/drawingml/2006/main", "http://purl.oclc.org/ooxml/drawingml/main")
_NS_SHEET = ("http://schemas.openxmlformats.org/spreadsheetml/2006/main", "http://purl.oclc.org/ooxml/spreadsheetml/main")
_NS_SLIDE = ("http://schemas.openxmlformats.org/presentationml/2006/main", "http://purl.oclc.org/ooxml/presentationml/main")
_NS_VISIO = ("http://schemas.microsoft.com/office/visio/2012/main",)
_NS_ODF_OFFICE = ("urn:oasis:names:tc:opendocument:xmlns:office:1.0",)
_NS_ODF_TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
_NS_XHTML = ("http://www.w3.org/1999/xhtml",)
_NS_HTML = _NS_XHTML + ("",)  # an EPUB page with no namespace is still HTML to every reader
_NS_SVG = ("http://www.w3.org/2000/svg",)
_NS_RELS = ("http://schemas.openxmlformats.org/package/2006/relationships",)
# verification r3 W25: the metadata a reader shows: Dublin Core fields (an EPUB package document, an ODF `meta.xml`), ODF
# keywords and user fields, and an EPUB's NCX table of contents
_NS_DC = "http://purl.org/dc/elements/1.1/"
_NS_ODF_META = "urn:oasis:names:tc:opendocument:xmlns:meta:1.0"
_NS_OPF = ("http://www.idpf.org/2007/opf",)
_NS_NCX = ("http://www.daisy.org/z3986/2005/ncx/",)
_METADATA = {*((_NS_DC, name) for name in ("title", "description", "subject", "creator", "contributor", "publisher",
                                           "rights", "coverage", "source")),
             (_NS_ODF_META, "keyword"), (_NS_ODF_META, "user-defined"), (_NS_NCX[0], "text")}
# every namespace an OOXML main part's root may be in: the main part is read whatever its declared type (V28)
_OOXML_ROOTS = _NS_WORD + _NS_SLIDE + _NS_SHEET + _NS_VISIO
# verification r3 W12: a main part may also be a DrawingML theme (an Office theme `.thmx`, the theme package Excel 97-2003
# embeds): read like any part, its `a:t` text kept (a theme holds none)
_MAIN_ROOTS = _OOXML_ROOTS + _NS_DRAWING
# (namespace, local name) pairs whose character data is text; and those that end a paragraph
_TEXT_ELEMENTS = {*((ns, name) for ns in _NS_WORD for name in ("t", "delText", "instrText")),
                  *((ns, "t") for ns in _NS_DRAWING + _NS_SHEET), *((ns, "title") for ns in _NS_HTML),
                  *((ns, name) for ns in _NS_SVG for name in ("text", "tspan", "textPath", "title", "desc")), *_METADATA}
_PARAGRAPHS = {*_METADATA, *((ns, "p") for ns in _NS_WORD + _NS_DRAWING), *((ns, "si") for ns in _NS_SHEET),
               *((ns, "is") for ns in _NS_SHEET), (_NS_ODF_TEXT, "p"), (_NS_ODF_TEXT, "h"),
               *((ns, name) for ns in _NS_HTML for name in ("p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "title")),
               *((ns, name) for ns in _NS_SVG for name in ("text", "title", "desc"))}
# verification r3 W22: elements that stand for white space between words (a tab, a positioned tab, a symbol, a line or column
# break, ODF's run of spaces and tab): each is read as one space, so a sentence written with them reads as words. Verification
# r4 X38: XHTML's `br` too (an EPUB page), as `w:br`, `a:br` and `text:line-break` are
_SPACES = {*((ns, name) for ns in _NS_WORD for name in ("tab", "ptab", "sym", "br", "cr")),
           *((ns, "br") for ns in _NS_DRAWING + _NS_HTML), (_NS_ODF_TEXT, "s"), (_NS_ODF_TEXT, "tab"),
           (_NS_ODF_TEXT, "line-break")}
# verification r4 X42 (B6): SpreadsheetML phonetic runs (`rPh`) hold reading aids Excel does not show in the cell; their `t`
# text is not part of the cell's text. Skipped only in a shared-strings or worksheet part and only as a child of a string item
# (`si`) or an inline string (`is`): an element of that name anywhere else is read (fold 5 security review)
_PHONETIC = {(ns, "rPh") for ns in _NS_SHEET}
_PHONETIC_PARENTS = {(ns, name) for ns in _NS_SHEET for name in ("si", "is")}
_PHONETIC_ROOTS = {(ns, name) for ns in _NS_SHEET for name in ("sst", "worksheet")}
# An XHTML body, and an ODF paragraph or heading: every character inside is text, foreign elements' too (ODF 1.3 part 3,
# 3.17: a consumer processes a foreign element's content inside a paragraph; fold 5 security review). Counted while open, so
# the test is one comparison a token (was a walk of the element stack)
_OPEN_TEXT = {*((ns, "body") for ns in _NS_HTML), (_NS_ODF_TEXT, "p"), (_NS_ODF_TEXT, "h")}
_TOKEN_TICK = 65536  # characters of markup between two ticks of the deadline meter inside one part (spec 10.1: per 64 KiB)
_ENTITIES = {"amp": "&", "lt": "<", "gt": ">", "quot": "\"", "apos": "'"}
# Verification r5 Y16: XML bounds no digits of a character reference, so leading zeros are read (the value is still at most
# U+10FFFF); a `&#` left undecoded makes the part unread (`_undecoded`), never text read as written
_REFERENCE = re.compile(r"&(#x0*[0-9A-Fa-f]{1,6}|#0*[0-9]{1,7}|amp|lt|gt|quot|apos);")
_REFERENCE_START = re.compile(r"&#")
_DECLARED_ENCODING = re.compile(rb"^<\?xml[^>]*?encoding\s*=\s*[\"']([A-Za-z0-9._-]+)[\"']")
_MAX_DECLARATIONS = 64
_MAX_SCOPES = 16
_ROOT_OUTSIDE = "the root element is not in its format's namespace"
# Verification r5 Y2: every character `str.splitlines` ends a line at, inside one paragraph, is read as a space (spec 8.4: one
# paragraph per line; a writer wraps a paragraph's text over source lines, a reader shows one)
_LINE_ENDS = re.compile("[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]+")


def _paragraph(parts: list[str]) -> str:
    return _LINE_ENDS.sub(" ", "".join(parts))


def _undecoded(text: str) -> bool:
    """Verification r5 Y16: `text` (raw, before `_unescape`) holds a `&#` that is no character reference `_unescape` decodes."""
    for start in _REFERENCE_START.finditer(text):
        match = _REFERENCE.match(text, start.start())
        if match is None:
            return True
        token = match.group(1)
        code = int(token[2:], 16) if token.startswith("#x") else int(token[1:].lstrip("0") or "0")
        if not 0 < code <= 0x10FFFF or 0xD800 <= code <= 0xDFFF:
            return True
    return False


_UNDECODED = "a character reference the reader does not decode"


def _unescape(text: str) -> str:
    def replace(match: re.Match) -> str:
        token = match.group(1)
        if token.startswith("#x"):
            code = int(token[2:], 16)
        elif token.startswith("#"):
            code = int(token[1:].lstrip("0") or "0")
        else:
            return _ENTITIES[token]
        return chr(code) if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else match.group(0)
    return _REFERENCE.sub(replace, text)


def _decode_xml(raw: bytes) -> str | tuple[str]:
    """Spec 8.4: UTF-8 or UTF-16 by byte-order mark, declaration or the bytes of the first `<` (UTF-16 without either, as XML's
    own detection reads it, V29); `(reason,)` when the part is not read: any other declared encoding (`encoding X is not
    read`). Verification r6 Z6: a declaration that names another encoding than the mark's or the first bytes' is refused too
    (expat follows the declaration after a UTF-8 mark, so reading such a part as UTF-8 would read it wrongly). Verification
    r7 AA2 (FX2): the part is decoded strictly, so bytes that are not valid in its encoding are refused too, never read as
    U+FFFD (a page in windows-1252 declared the HTML way, or not at all, holding byte A0 between the words of a sentence)."""
    try:
        if raw.startswith(b"\xef\xbb\xbf"):
            other = _declared_other(raw[3:], ("utf-8", "utf8"))
            return other or raw[3:].decode("utf-8")
        for prefix, codec in ((b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"<\x00", "utf-16-le"), (b"\x00<", "utf-16-be")):
            if raw.startswith(prefix):
                head = raw[:4 * _DECLARATION_HEAD].decode(codec, errors="replace")
                head_bytes = head.removeprefix("\ufeff")[:_DECLARATION_HEAD].encode("utf-8", errors="replace")
                other = _declared_other(head_bytes, ("utf-16", "utf16", "utf-16le", "utf-16be", "utf-16-le", "utf-16-be"))
                if other is not None:
                    return other
                try:
                    return raw.decode(codec)
                except UnicodeDecodeError:
                    return ("bytes that are not valid UTF-16",)
        return _declared_other(raw, ("utf-8", "utf8", "utf-16", "utf16")) or raw.decode("utf-8")
    except UnicodeDecodeError:
        return ("bytes that are not valid UTF-8",)


_DECLARATION_HEAD = 1024  # the characters of a UTF-16 part its declaration is looked for in (an XML declaration comes first)


def _declared_other(raw: bytes, allowed: tuple[str, ...]) -> tuple[str] | None:
    """`(reason,)` when the XML declaration at the start of `raw` names an encoding not in `allowed`, else None."""
    declared = _DECLARED_ENCODING.match(raw)
    if declared is not None and declared.group(1).decode("ascii").lower().replace("_", "-") not in allowed:
        return (f"encoding {declared.group(1).decode('ascii')} is not read",)
    return None


def _xml_bytes(raw: bytes) -> bool:
    """Bytes an XML parser starts to read: after a byte-order mark and white space, a `<` in UTF-8 or UTF-16."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff", b"<\x00", b"\x00<")):
        return True
    return raw.removeprefix(b"\xef\xbb\xbf").lstrip(b" \t\r\n").startswith(b"<")


# One linear tokenizer for every part (V29): a tag's quoted attribute values may hold `>` and `/>`; names are XML names, so a
# prefix may be any letter; a comment, a processing instruction, a CDATA section or a declaration that never closes runs to the
# end of the part, read once.
# Security review S21: the NameStartChar and NameChar productions of XML 1.0, fifth edition, in full
_NAME_START = (":A-Z_a-z\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u02ff\u0370-\u037d\u037f-\u1fff\u200c-\u200d\u2070-\u218f"
               "\u2c00-\u2fef\u3001-\ud7ff\uf900-\ufdcf\ufdf0-\ufffd\U00010000-\U000effff")
_NAME_CHAR = _NAME_START + "\\-.0-9\u00b7\u0300-\u036f\u203f-\u2040"
_XML_NAME = f"[{_NAME_START}][{_NAME_CHAR}]*+"
# verification r3 W25: possessive repeats (Python 3.11 and later), so that a repeated group never keeps a backtracking state
# per character (a 21 KB part of 655,000 declarations used 1.4 GiB)
_START_TAG = re.compile(rf"<({_XML_NAME})((?:\s++{_XML_NAME}\s*+=\s*+(?:\"[^\"]*+\"|'[^']*+'))*+)\s*+(/?)>")
_END_TAG = re.compile(rf"</({_XML_NAME})\s*>")
_ATTRIBUTE = re.compile(rf"({_XML_NAME})\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_DOCTYPE = re.compile(r"<!DOCTYPE(?:[^\[>\"']++|\"[^\"]*+\"|'[^']*+')*+(\[(?:[^\]\"']++|\"[^\"]*+\"|'[^']*+')*+\])?\s*+>")


def _markup(text: str) -> Iterator[tuple[str, int, int, object]]:
    """The markup of `text` in order, as `(kind, start, end, value)`: `start` with the tag's match, `end` with the closing tag's
    name, `cdata` with its content, `doctype` with True when it has an internal subset (verification r5 Y17: an attribute
    default there can declare a namespace; None when it never closes), `other` for comments and processing instructions, and
    `bad` for a `<` that opens no well-formed markup (a tag that does not parse, a comment, CDATA section or processing
    instruction that never closes, a declaration outside the document type): an XML parser refuses the part there, so
    `part_text` refuses it too (security review S21), never reading it as text."""
    position = 0
    length = len(text)
    rooted = False
    while True:
        at = text.find("<", position)
        if at < 0:
            return
        if text.startswith("<!--", at):
            close = text.find("-->", at + 4)
            end = length if close < 0 else close + 3
            yield ("bad" if close < 0 else "other"), at, end, None
        elif text.startswith("<![CDATA[", at):
            close = text.find("]]>", at + 9)
            end = length if close < 0 else close + 3
            yield ("bad" if close < 0 else "cdata"), at, end, text[at + 9:length if close < 0 else close]
        elif text.startswith("<?", at):
            close = text.find("?>", at + 2)
            end = length if close < 0 else close + 2
            yield ("bad" if close < 0 else "other"), at, end, None
        elif text.startswith("<!DOCTYPE", at) and not rooted:
            match = _DOCTYPE.match(text, at)
            if match is None:
                yield "doctype", at, length, None
                return
            end = match.end()
            yield "doctype", at, end, match.group(1) is not None  # verification r5 Y17: any internal subset
        elif text.startswith("</", at):
            match = _END_TAG.match(text, at)
            end = at + 1 if match is None else match.end()
            yield ("bad", at, end, None) if match is None else ("end", at, end, match.group(1))
        elif text.startswith("<!", at):
            end = at + 2
            yield "bad", at, end, None
        else:
            match = _START_TAG.match(text, at)
            end = at + 1 if match is None else match.end()
            if match is not None:
                rooted = True
            yield ("bad", at, end, None) if match is None else ("start", at, end, match)
        position = end


def _attributes(text: str) -> dict[str, str]:
    """A start tag's attributes by qualified name, values unescaped."""
    found: dict[str, str] = {}
    for match in _ATTRIBUTE.finditer(text):
        double, single = match.group(2), match.group(3)
        found[match.group(1)] = _unescape(double if double is not None else single or "")
    return found


def _elements(text: str) -> list[tuple[str, dict[str, str]]]:
    """Start tags as `(local name, attributes by local name)`: enough for the small declaration parts (content types,
    relationships, manifests, the EPUB container and package documents), however their attributes are quoted or spaced."""
    found: list[tuple[str, dict[str, str]]] = []
    for kind, _start, _end, value in _markup(text):
        if kind == "start":
            attributes = {name.rpartition(":")[2]: item for name, item in _attributes(value.group(2) or "").items()}
            found.append((value.group(1).rpartition(":")[2], attributes))
    return found


def part_text(raw: bytes, roots: tuple[str, ...], tick: Callable[[int], None] | None = None) -> str | tuple[str]:
    """Spec 8.4: the text of one XML part, one paragraph per line, namespace prefixes resolved from the part's own declarations.
    `(reason,)` when the part is not read: another encoding, a root element outside `roots` (fail closed), a document type
    declaration that declares entities (an XML parser would expand them; V29) or never closes. One linear pass over the markup
    (`_markup`); no entity is expanded but the five XML ones and character references. `tick(weight)` is called every
    `_TOKEN_TICK` characters of markup read (verification r4 B4: a small part of millions of empty paragraphs ran for seconds
    past the deadline), and whatever it raises propagates."""
    text = _decode_xml(raw)
    if isinstance(text, tuple):
        return text
    scopes: list[dict[str, str]] = [{"xml": "http://www.w3.org/XML/1998/namespace"}]
    stack: list[tuple[str, str]] = []
    lines: list[str] = []
    current: list[str] = []
    root_checked = False
    position = 0
    ticked = 0
    phonetic_at = -1  # the stack depth of the phonetic run being skipped, -1 when none
    sheet_strings = False
    open_text = 0  # open elements whose whole content is text: an XHTML body, an ODF paragraph or heading
    # verification r6 Z4 (OQ-R6-2, the orchestrator's decision, pending owner confirmation): the root element of an EPUB or
    # HTML page, with or without the XHTML namespace, opens text, so every character inside it is read (a browser shows text
    # outside `<body>` and in a page with no namespace)
    page_root = False
    for kind, start, end, value in _markup(text):
        if tick is not None and end - ticked >= _TOKEN_TICK:
            tick(end - ticked)
            ticked = end
        if stack and phonetic_at < 0 and (stack[-1] in _TEXT_ELEMENTS or stack[-1][0] == _NS_ODF_TEXT or open_text):
            if _undecoded(text[position:start]):
                return (_UNDECODED,)
            current.append(_unescape(text[position:start]))
        position = end
        if kind == "bad":
            return ("markup an XML parser does not read (a tag that does not parse, or markup that never closes)",)
        if kind == "doctype":
            if value is None:
                return ("a document type declaration that does not close",)
            if value:
                return ("a document type declaration with an internal subset is not read",)
            continue
        if kind == "cdata":
            if stack and phonetic_at < 0 and (stack[-1] in _TEXT_ELEMENTS or stack[-1][0] == _NS_ODF_TEXT or open_text):
                current.append(value)
            continue
        if kind == "end":
            if stack:
                element = stack.pop()
                if len(stack) == phonetic_at:
                    phonetic_at = -1
                open_text -= element in _OPEN_TEXT or (page_root and not stack)
                if len(scopes) > 1:
                    scopes.pop()
                if element in _PARAGRAPHS and (current or element[1] != "title"):  # an empty page title adds no line
                    lines.append(_paragraph(current))
                    current = []
            continue
        if kind != "start":
            continue
        name, attributes, empty = value.group(1), value.group(2) or "", value.group(3) == "/"
        declared = dict(scopes[-1])
        count = 0
        if _undecoded(attributes):
            return (_UNDECODED,)
        for attribute, item in _attributes(attributes).items():
            if attribute == "xmlns" or attribute.startswith("xmlns:"):
                count += 1
                if count > _MAX_DECLARATIONS:
                    return ("too many namespace declarations",)
                declared[attribute.partition(":")[2]] = item
        prefix, _, local = name.rpartition(":")
        if prefix and prefix not in declared:  # verification r5 Y17: a namespace-aware parser refuses the part
            return ("an element whose namespace prefix is not declared",)
        element = (declared.get(prefix, ""), local)
        if not root_checked:
            root_checked = True
            if element[0] not in roots:
                return (_ROOT_OUTSIDE,)
            sheet_strings = element in _PHONETIC_ROOTS
            page_root = roots is _NS_HTML
        if element in _SPACES and stack:
            current.append(" ")
        if empty:
            if element in _PARAGRAPHS:
                lines.append(_paragraph(current))
                current = []
            continue
        if len(stack) >= 4096:
            return ("elements nested too deeply",)
        if (phonetic_at < 0 and sheet_strings and element in _PHONETIC and stack and stack[-1] in _PHONETIC_PARENTS):
            phonetic_at = len(stack)
        stack.append(element)
        open_text += element in _OPEN_TEXT or (page_root and len(stack) == 1)
        scopes.append(declared if len(scopes) <= _MAX_SCOPES or declared != scopes[-1] else scopes[-1])
    if not root_checked:
        return (_ROOT_OUTSIDE,)
    if stack and phonetic_at < 0 and (stack[-1] in _TEXT_ELEMENTS or stack[-1][0] == _NS_ODF_TEXT or open_text):
        if _undecoded(text[position:]):
            return (_UNDECODED,)
        current.append(_unescape(text[position:]))
    if current:
        lines.append(_paragraph(current))
    return "\n".join(lines)


# Review r1 F10: the content types whose parts hold text (spec 8.4), and the relationship types that point at them from a main
# part; the family of each decides the namespaces its root element must be in.
_TEXT_TYPE = re.compile(r"application/vnd\.(?:openxmlformats-officedocument\.(?:wordprocessingml\.(?:document\.main|"
                        r"template\.main|header|footer|footnotes|endnotes|comments)|presentationml\.(?:slide|notesSlide)|"
                        r"spreadsheetml\.(?:sharedStrings|worksheet))|ms-word\.(?:document|template)\.macroEnabled"
                        r"(?:Template)?\.main)\+xml", re.IGNORECASE)
_MAIN_TYPE = re.compile(r"\.main\+xml$", re.IGNORECASE)
# D41: the main content type of a binary workbook (`.xlsb`), whose parts are binary records the scanner does not read
_BINARY_MAIN_TYPES = ("application/vnd.ms-excel.sheet.binary.macroenabled.main",)
_TEXT_RELATIONSHIPS = {"header": "word", "footer": "word", "footnotes": "word", "endnotes": "word", "comments": "word",
                       "slide": "slide", "notesSlide": "slide", "sharedStrings": "sheet", "worksheet": "sheet"}
_FAMILY_ROOTS = {"word": _NS_WORD, "slide": _NS_SLIDE, "sheet": _NS_SHEET}
_FIXED_PARTS = ((re.compile(r"word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml"), "word"),
                (re.compile(r"ppt/(slides/slide\d+|notesslides/notesslide\d+)\.xml"), "slide"),
                (re.compile(r"xl/(sharedstrings|worksheets/[^/]+)\.xml"), "sheet"))


def _family(part: str, content_type: str) -> str | None:
    """`word`, `slide`, `sheet`, `other` (a Visio or other main part) or None (unknown) for an OOXML part."""
    lowered = content_type.lower()
    if "wordprocessingml" in lowered or "ms-word." in lowered:
        return "word"
    if "presentationml" in lowered or "ms-powerpoint." in lowered:
        return "slide"
    if "spreadsheetml" in lowered or "ms-excel." in lowered:
        return "sheet"
    if lowered:
        return "other"
    top = part.lower().split("/", 1)[0]
    return {"word": "word", "ppt": "slide", "xl": "sheet", "visio": "other"}.get(top)


def _percent_decoded(text: str) -> str:
    """A URI path with its `%XX` escapes decoded as UTF-8 (an Office application and an EPUB reader resolve a part name so)."""
    if "%" not in text:
        return text
    raw = bytearray()
    index = 0
    while index < len(text):
        if text[index] == "%" and re.fullmatch(r"[0-9A-Fa-f]{2}", text[index + 1:index + 3]):
            raw.append(int(text[index + 1:index + 3], 16))
            index += 3
        else:
            raw.extend(text[index].encode("utf-8"))
            index += 1
    return raw.decode("utf-8", errors="replace")


def _resolve(base: str, target: str) -> str:
    """A relationship or manifest target as a part key: the fragment dropped, escapes decoded, a backslash read as `/`,
    absolute (`/word/a.xml`) from the package root, else relative to `base`; lower case (`_key`)."""
    target = _percent_decoded(target.partition("#")[0]).replace("\\", "/")
    joined = target.lstrip("/") if target.startswith("/") else posixpath.join(base, target)
    return _key(posixpath.normpath(joined) if joined else "")


def _relationships(text: str) -> list[tuple[str, str, str]]:
    """`(type's last segment, target, target mode)` of every relationship of a `.rels` part."""
    return [(attributes.get("Type", "").rpartition("/")[2], attributes.get("Target", ""), attributes.get("TargetMode", ""))
            for local, attributes in _elements(text) if local == "Relationship"]


def _rels_of(key: str) -> str:
    return f"{posixpath.dirname(key)}/_rels/{posixpath.basename(key)}.rels".lstrip("/")


@dataclass(frozen=True)
class _Wanted:
    """A part whose text is read: `roots` its allowed root namespaces; `strict` when an application reads it (a main part, a
    part a main part's relationships name, a part a text tool reads by its fixed name), so any failure to read it is a
    refusal; otherwise (a part only its declared type names) bytes that are no XML or a foreign root leave it out."""
    name: str
    roots: tuple[str, ...]
    strict: bool


def _ooxml_text_parts(path: str, data: bytes, keys: dict[str, str], small: dict[str, bytes],
                      tick: Callable[..., None] | None,
                      named_xlsb: bool = False) -> tuple[list[_Wanted], str, dict[str, bytes], set[str]] | ContainerRefusal:
    """Spec 8.4, review r1 F10, verification r2 V28 to V30: the text parts of an OOXML document, found the way the applications
    and text tools find them: every part `_rels/.rels` names as `officeDocument`, read whatever its declared type (else an
    `Override` with a main content type, else a fixed main name); the text parts its relationships name; the fixed names a text
    tool reads; and, left out when they are no XML of a known family, the parts `[Content_Types].xml` gives a text type. A
    document whose main part is not in it, or is no XML, is the refusal `document_text` (fail closed: a free rename or retyping
    must not hide the text), except the binary workbook of D41, whose text is the stated limit `binary workbook`. Returns the
    parts, the reason text was left unread by D41 ("" when none) and the raw bytes already read."""
    overrides: dict[str, str] = {}
    defaults: dict[str, str] = {}
    for local, attributes in _elements(_small_text(small.get(keys.get("[content_types].xml", ""), b""))):
        if local == "Override":
            overrides[_resolve("", attributes.get("PartName", ""))] = attributes.get("ContentType", "")
        elif local == "Default":
            defaults[attributes.get("Extension", "").lower()] = attributes.get("ContentType", "")

    def content_type(key: str) -> str:
        return overrides.get(key) or defaults.get(extension(key).lstrip("."), "")

    mains: list[str] = []
    for kind, target, mode in _relationships(_small_text(small.get(keys.get("_rels/.rels", ""), b""))):
        if kind != "officeDocument" or mode == "External":
            continue
        key = _resolve("", target)
        if key not in keys:
            return ContainerRefusal(path, "document_text", f"the main part {target} that _rels/.rels names is not in it",
                                    member=target)
        mains.append(key)
    if not mains:
        mains = [key for key, kind in overrides.items() if _MAIN_TYPE.search(kind) and key in keys]
        mains += [name for name in _OOXML_MAIN if name in keys]
    if not mains:
        return ContainerRefusal(path, "document_text", "no main part could be found")
    mains = list(dict.fromkeys(mains))
    main_rels = [_rels_of(key) for key in mains if _rels_of(key) in keys]
    try:
        raw = _read_keys(data, keys, mains + main_rels, tick)
    except ArchiveError as exc:
        return _refusal(path, exc)
    if isinstance(raw, ContainerRefusal):
        return ContainerRefusal(path, raw.why, raw.detail, member=raw.member)
    wanted: dict[str, _Wanted] = {}
    unread = ""
    binary_own: set[str] = set()
    for key in mains:
        content = raw[key]
        relationships = _declaration(raw.get(_rels_of(key), b""), path, keys.get(_rels_of(key), ""))
        if isinstance(relationships, ContainerRefusal):
            return relationships
        if not _xml_bytes(content):
            if tick is not None:  # the record walk below is linear in the part's bytes
                tick(len(content), keys[key])
            # D41, security review S15: a binary workbook only when the file is named `.xlsb`, the main part has the binary
            # workbook's type and its bytes are BIFF12 records from BrtBeginBook to the part's end; then the parts its own
            # relationships name may be BIFF12 too, and nothing else is skipped
            if named_xlsb and content_type(key).lower() in _BINARY_MAIN_TYPES and _biff12(content, first=_BRT_BEGIN_BOOK):
                unread = "binary workbook"
                for _kind_name, target, mode in _relationships(relationships):
                    part = _resolve(posixpath.dirname(key), target) if mode != "External" else ""
                    if part in keys:
                        binary_own.add(part)
                continue
            return ContainerRefusal(path, "document_text", f"the main part {keys[key]} is not XML", member=keys[key])
        wanted.setdefault(key, _Wanted(keys[key], _MAIN_ROOTS, True))
        for kind, target, mode in _relationships(relationships):
            family = _TEXT_RELATIONSHIPS.get(kind)
            part = _resolve(posixpath.dirname(key), target) if mode != "External" else ""
            if family is not None and part in keys:
                wanted.setdefault(part, _Wanted(keys[part], _FAMILY_ROOTS[family], True))
    for part in binary_own:  # the binary workbook's own parts: each is BIFF12 or XML that is read, never skipped otherwise
        wanted.setdefault(part, _Wanted(keys[part], _NS_SHEET, True))
    for key in keys:
        for pattern, family in _FIXED_PARTS:
            if pattern.fullmatch(key):
                wanted.setdefault(key, _Wanted(keys[key], _FAMILY_ROOTS[family], True))
    for key in keys:
        kind = content_type(key)
        if not _format_own(key) and (_TEXT_TYPE.fullmatch(kind or "") or _MAIN_TYPE.search(kind or "")):
            wanted.setdefault(key, _Wanted(keys[key], _FAMILY_ROOTS.get(_family(key, kind) or "", _OOXML_ROOTS), False))
    order = {key: index for index, key in enumerate(keys)}
    return sorted(wanted.values(), key=lambda part: order[_key(part.name)]), unread, raw, binary_own


def _read_keys(data: bytes, keys: dict[str, str], wanted: list[str],
               tick: Callable[..., None] | None) -> dict[str, bytes] | ContainerRefusal:
    """The bytes of the parts `wanted` (keys), by key; an encrypted one is the refusal `member_encrypted`."""
    names = tuple(dict.fromkeys(keys[key] for key in wanted if key in keys))
    parts = read_named(data, names, _limits_of(data), tick=tick) if names else {}
    return {_key(name): content for name, content in parts.items()}


def _epub_text_parts(path: str, keys: dict[str, str], small: dict[str, bytes]) -> list[_Wanted] | ContainerRefusal:
    """Spec 8.4, verification r2 V31: the pages of an EPUB as its readers resolve them: every manifest item of every package
    document the container names, whose media type (case and parameters ignored) is XHTML, HTML or SVG, its href's escapes
    decoded and its fragment dropped (strict); then every other member named as a page (`.xhtml`, `.html`, `.htm`, `.svg`),
    which a tool that unpacks the book reads (left out only when it is no XML or not HTML or SVG). A package document in an
    encoding the scanner does not read is the refusal `document_text`."""
    wanted: dict[str, _Wanted] = {}
    for package in _epub_packages(small, keys):
        text = _decode_xml(small.get(keys[package], b""))
        if isinstance(text, tuple):
            return ContainerRefusal(path, "document_text", text[0], member=keys[package])
        base = posixpath.dirname(package)
        wanted.setdefault(package, _Wanted(keys[package], _NS_OPF, True))  # W25: its metadata (title, description)
        for local, attributes in _elements(text):
            if local != "item":
                continue
            media = attributes.get("media-type", "").partition(";")[0].strip().lower()
            roots = _PAGE_TYPES.get(media)
            key = _resolve(base, attributes.get("href", ""))
            if roots is not None and key in keys:
                wanted.setdefault(key, _Wanted(keys[key], roots, True))
    for key in keys:
        roots = _PAGE_EXTENSIONS.get(extension(key))
        if roots is not None:
            wanted.setdefault(key, _Wanted(keys[key], roots, False))
    order = {key: index for index, key in enumerate(keys)}
    return sorted(wanted.values(), key=lambda part: order[_key(part.name)])


_PAGE_TYPES = {"application/xhtml+xml": _NS_HTML, "text/html": _NS_HTML, "image/svg+xml": _NS_SVG,
               "application/x-dtbncx+xml": _NS_NCX}
_PAGE_EXTENSIONS = {".xhtml": _NS_HTML, ".html": _NS_HTML, ".htm": _NS_HTML, ".svg": _NS_SVG, ".ncx": _NS_NCX}


def document_text(path: str, data: bytes, format_name: str, heads: tuple[Head, ...], small: dict[str, bytes],
                  tick: Callable[..., None] | None = None) -> tuple[tuple[TextPart, ...], str] | ContainerRefusal:
    """Spec 8.4: the text parts of a document, each with the hyperlink targets of its `.rels` part as lines after its text, and
    the reason its text was left unread by D41 ("" when none). `tick(weight, part)` is called with each part's bytes before it
    is tokenized."""
    keys = _keys(heads)
    if isinstance(keys, ContainerRefusal):
        return ContainerRefusal(path, keys.why, keys.detail, member=keys.member)
    unread = ""
    raw: dict[str, bytes] = {}
    binary_own: set[str] = set()
    if format_name == "ooxml":
        found = _ooxml_text_parts(path, data, keys, small, tick, extension(path) == ".xlsb")
        if isinstance(found, ContainerRefusal):
            return found
        wanted, unread, raw, binary_own = found
    elif format_name == "epub":
        found_pages = _epub_text_parts(path, keys, small)
        if isinstance(found_pages, ContainerRefusal):
            return found_pages
        wanted = found_pages
    else:  # OpenDocument: the body, the styles (headers and footers of master pages) and the metadata (W25)
        wanted = [_Wanted(keys[key], _NS_ODF_OFFICE, True) for key in keys if key in ("content.xml", "styles.xml", "meta.xml")]
    rels = [_rels_of(_key(part.name)) for part in wanted if _rels_of(_key(part.name)) in keys]
    encrypted = {head.name for head in heads if head.encrypted}
    for part in wanted:
        if part.name in encrypted:
            return ContainerRefusal(path, "member_encrypted", "an encrypted part that must be read", member=part.name)
    missing = [_key(part.name) for part in wanted if _key(part.name) not in raw] + [key for key in rels if key not in raw]
    try:
        more = _read_keys(data, keys, missing, tick)
    except ArchiveError as exc:
        return _refusal(path, exc)
    raw = {**raw, **more}
    parts: list[TextPart] = []
    total = 0
    for part in wanted:
        content = raw.get(_key(part.name), b"")
        if not part.strict and not _xml_bytes(content):
            continue
        if not _xml_bytes(content):
            if _key(part.name) in binary_own:
                if tick is not None:
                    tick(len(content), part.name)
                if _biff12(content):  # D41: the binary workbook's own BIFF12 parts
                    continue
            return ContainerRefusal(path, "document_text", f"{part.name} is not XML", member=part.name)
        if tick is not None:
            tick(len(content), part.name)
        text = part_text(content, part.roots, None if tick is None else (lambda weight, name=part.name: tick(weight, name)))
        if isinstance(text, tuple):
            if not part.strict and text[0] == _ROOT_OUTSIDE:
                continue
            return ContainerRefusal(path, "document_text", text[0], member=part.name)
        own_rels = _declaration(raw.get(_rels_of(_key(part.name)), b""), path, keys.get(_rels_of(_key(part.name)), ""))
        if isinstance(own_rels, ContainerRefusal):
            return own_rels
        targets = [target for kind, target, mode in _relationships(own_rels) if mode == "External" or kind == "hyperlink"]
        if targets:
            text = text + "\n" + "\n".join(targets)
        total += len(text)
        if total > TEXT_MAX:
            return ContainerRefusal(path, "document_text", f"more than {TEXT_MAX} characters of text", member=part.name)
        parts.append(TextPart(part.name, text))
    return tuple(parts), unread


# Verification r3 W25: a flat OpenDocument file (`.fodt`, `.fods`, `.fodp`, `.fodg`) is one XML file, no ZIP; its text is read
# as an OpenDocument's parts are, so instructions in it reach the text rules as a document's do
FLAT_DOCUMENT_EXTENSIONS = (".fodt", ".fods", ".fodp", ".fodg")
_FLAT_END = re.compile(r"</(?:[^<>\s:]+:)?document\s*>\s*\Z")


def flat_document(path: str, data: bytes, tick: Callable[[int], None] | None = None) -> Container | ContainerRefusal | None:
    """A flat OpenDocument file's text as a document `Container` with one text part (`content.xml`, as the zipped form names
    it), or the refusal `document_text` when it is XML in OpenDocument's namespace that does not read or holds anything after
    its root element (S47); None for a file of another name, or one that is no XML or whose root is in another namespace (any
    text file). The package also reads the file as a container when its bytes may hold one (S47: never instead). `tick` as
    for `part_text`."""
    if extension(path) not in FLAT_DOCUMENT_EXTENSIONS or not _xml_bytes(data):
        return None
    text = part_text(data, _NS_ODF_OFFICE, tick)
    if isinstance(text, tuple):
        if text[0] == _ROOT_OUTSIDE:
            return None
        return ContainerRefusal(path, "document_text", text[0])
    decoded = _decode_xml(data)  # verification r4 X42 (B7): the end tag in the file's own encoding (UTF-16 too)
    if isinstance(decoded, tuple) or _FLAT_END.search(decoded[-1024:]) is None:
        # security review S47: an honest flat document ends with its root's end tag; bytes after it (another file appended)
        # or a root that never closes are not read as the document, so the file is refused, never read in part
        return ContainerRefusal(path, "document_text", "content after the document's root element, or a root that never closes")
    if len(text) > TEXT_MAX:
        return ContainerRefusal(path, "document_text", f"more than {TEXT_MAX} characters of text")
    return Container(path, "document", "opendocument", (), ("a flat OpenDocument file",), texts=(TextPart("content.xml", text),),
                     sha256=hashlib.sha256(data).hexdigest())


# D41 (spec 25, amends 8.5, 12, 19): binary office formats whose text the scanner cannot read: a stated limit with the notice
# `document_text_not_read`, never a refusal. A file of these names whose bytes decode as text is also read as any text file.
BINARY_DOCUMENT_EXTENSIONS = (".pdf", ".doc", ".dot", ".xls", ".xlt", ".xlsb", ".ppt", ".pot", ".pps")
_CFB = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"  # the compound file of .doc, .xls and .ppt
_BRT_BEGIN_BOOK = 131


def binary_document(path: str, data: bytes) -> bool:
    """D41, security review S15: a file named as a binary office format whose bytes start as that format does: a PDF's `%PDF-`
    in its first 1,024 bytes, a compound file's signature for `.doc`, `.xls`, `.ppt` and their templates. The package lists
    every such file in the notice, whatever else its bytes hold (verification r3 W12, W22: a PDF whose bytes decode as text
    keeps its page text in compressed streams; a workbook may embed its theme as a ZIP, read as a plain archive). A binary
    workbook (`.xlsb`) is one as a container (`Container.text_not_read`) and, encrypted, as a compound file (verification r3
    D41: every listed format that starts with the signature); a file of another shape is no document of the limit (a ZIP
    named `.pdf` is read as a container first).
    Verification r5 Y11: an OOXML name (`.docx`, `.xlsx`, `.pptx` and the rest) whose bytes start with the compound file's
    signature is one too: that is how Office stores a password-protected package (an encrypted compound file); the caller
    leaves out a file whose document was read after all (`Container.texts`, verification r5 Y12). Verification r6 Z19: so is
    an OpenDocument or EPUB name that starts with the signature."""
    name_ext = extension(path)
    if b"%PDF-" in data[:1024]:  # 2.0.0: whatever its name is; under another name a text that only tells of the format is none
        return name_ext == ".pdf" or pdf_hidden.OBJECT.search(data) is not None
    if name_ext == ".pdf":
        return False
    if name_ext in BINARY_DOCUMENT_EXTENSIONS or name_ext in _DOCUMENT_EXTENSIONS:  # verification r6 Z19: `.odt`, `.epub` too
        return data.startswith(_CFB)
    return False


PDF_SHOWN = pdf_hidden.SHOWN
PICTURES = "pictures"  # a document read whole but for the text in its pictures


def hidden_in_pdf(path: str, data: bytes, tick: Callable[[int], None] | None = None,
                  budget: pdf_hidden.Budget | None = None) -> Container | None:
    """2.0.0: a PDF as a document whose parts are the text its pages show and the text it holds without showing it; None for any
    other file and for one without a text. No reader can tell that it read all a page shows (letters
    can be drawn as pictures or shapes), so the notice of D41 names every PDF; `text_not_read` says that something
    surely was left out."""
    if b"%PDF-" not in data[:1024]:
        return None
    hidden = pdf_hidden.hidden_text(data, tick, budget)
    named = ((pdf_hidden.CERTAIN, hidden.certain), (pdf_hidden.LIKELY, hidden.likely), (pdf_hidden.SHOWN, hidden.shown))
    parts = tuple(TextPart(name, text) for name, text in named if text)
    if not parts and not hidden.cut and not hidden.unknown:
        return None
    return Container(path, "document", "pdf", (), (), texts=parts, sha256=hashlib.sha256(data).hexdigest(),
                     text_not_read="PDF" if hidden.cut or hidden.unknown else PICTURES if hidden.pictures else "")


def _biff12(raw: bytes, first: int | None = None) -> bool:
    """Security review S15: `raw` is a sequence of BIFF12 records from its first byte to its last: each a record type of one or
    two 7-bit bytes, a size of one to four, then that many bytes; `first` the type the first record must have."""
    at, length = 0, len(raw)
    if not length:
        return False
    while at < length:
        kind = 0
        for index in range(2):
            if at >= length:
                return False
            byte = raw[at]
            at += 1
            kind |= (byte & 0x7F) << (7 * index)
            if not byte & 0x80:
                break
        else:
            return False
        if first is not None:
            if kind != first:
                return False
            first = None
        size = 0
        for index in range(4):
            if at >= length:
                return False
            byte = raw[at]
            at += 1
            size |= (byte & 0x7F) << (7 * index)
            if not byte & 0x80:
                break
        else:
            return False
        at += size
        if at > length:
            return False
    return True


# --- hidden documents named by instructions (spec 8.6, evidence only) ------------------------------------------------------

_DOT_GLOB = re.compile(r"(?<![\w/.-])(?:\./)?(\.[\w*?.\[\]-]*\.(?:" +
                       "|".join(sorted({ext.lstrip(".") for ext in _DOCUMENT_EXTENSIONS} | {"zip", "jar", "tar", "gz", "7z"},
                                       key=len, reverse=True)) + r")[\w*?.\[\]-]*)")


def hidden_globs(text: str) -> list[str]:
    """Spec 8.6: the command arguments of `text` that are globs or paths starting with `.` and naming a document or archive
    extension (`.*.docx`)."""
    return [match.group(1) for match in _DOT_GLOB.finditer(text)]


def glob_parts(pattern: str) -> list[str]:
    """Spec 8.6: a glob's fixed parts (split at `*`, `?` and bracket sets), worked out once a glob (verification r5 Y18)."""
    return [part for part in re.split(r"\*|\?|\[[^\]]*\]", pattern) if part]


def glob_matches(pattern: str, name: str) -> bool:
    """Spec 8.6: the glob's fixed parts (split at `*`, `?` and bracket sets) appear in order in the file name."""
    return parts_match(glob_parts(pattern), name)


def parts_match(fixed: list[str], name: str) -> bool:
    """`glob_matches` for parts already split (`glob_parts`)."""
    position = 0
    for part in fixed:
        found = name.find(part, position)
        if found < 0:
            return False
        position = found + len(part)
    return bool(fixed)


def may_hold(data: bytes) -> bool:
    """A cheap test before `read_container`: the bytes start as a ZIP (`starts_as_zip`), hold a real end-of-central-directory
    record (`_end_record`, `far_end_record`; owner decision D43), hold a ZIP header an extractor accepts and are no program
    (`zip_headers`, security review S48), or start with another archive's magic number."""
    return (starts_as_zip(data) or other_archive(data) is not None
            or (_EOCD in data and (_end_record(data) is not None or far_end_record(data)))
            or (not program(data) and zip_headers(data)))
