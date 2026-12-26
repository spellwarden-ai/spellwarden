"""Zip unpacking with the safety rules of spec 5.6. The archive is bytes in
memory; nothing touches the file system."""
from __future__ import annotations

import io
import lzma
import posixpath
import re
import stat
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Collection, Iterable, Iterator
from typing import NamedTuple
from dataclasses import dataclass

from spellwarden_scan._unicode import normal_form

_DRIVE = re.compile(r"^[A-Za-z]:")
_CHUNK = 65536
# what a corrupt or unsupported entry stream raises while it is opened or read; every one is `bad_zip`
# Python 3.14 reads Zstandard members (its `zipfile` holds `compression.zstd` as `zstd`), and a corrupt one raises its own error,
# which is no other stream error's subclass; up to 3.13 such a member is an unsupported method (`NotImplementedError`)
_ZstdError = getattr(getattr(zipfile, "zstd", None), "ZstdError", zlib.error)
_STREAM_ERRORS = (zipfile.BadZipFile, RuntimeError, EOFError, ValueError, OSError, zlib.error, lzma.LZMAError, _ZstdError)
# P6-10 spec 7.4.1, D10 (1.23.0): the four bytes that open a central directory header; `zipfile` builds one entry per header
_CENTRAL_HEADER = b"PK\x01\x02"
# P6-10 spec 7.2.2, D8 (1.23.0): the most bytes a symbolic link entry's target text may hold, declared and real
LINK_MAX = 4096


@dataclass(frozen=True)
class ArchiveLimits:
    max_compressed: int = 20 * 2**20
    max_uncompressed: int = 50 * 2**20
    max_files: int = 2000
    max_file: int = 10 * 2**20
    max_path: int = 255
    # P6-10 spec 7.4.1, D10 (1.23.0): the most central directory headers the whole archive may hold, whatever `root` is
    max_entries: int = 100_000
    # 1.34.0 (engine 1.34.0 spec 9 rule 7, D67): the most bytes one member named as an Office Open XML or OpenDocument document
    # may hold when its first bytes are a ZIP local header, in place of `max_file` (0: none, the 1.33.0 rule). The default is
    # `containers.DOCUMENT_FILE_MAX` (a test holds them equal); `max_uncompressed` bounds the whole archive, so a hosted archive
    # (`REPOSITORY_LIMITS`, the hosted upload limits) reads documents up to its own 50 MiB only.
    max_document: int = 128 * 2**20


DEFAULT_LIMITS = ArchiveLimits()
_DOCUMENT_NAMES = (".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".pptx", ".pptm", ".potx", ".ppsx",
                   ".thmx", ".vsdx", ".odt", ".ods", ".odp", ".odg", ".ott")  # `containers.DOCUMENT_CANDIDATE_NAMES` (a test)


def _entry_limit(info: zipfile.ZipInfo, limits: ArchiveLimits) -> int:
    """The most bytes `info` may hold: `max_file`, or `max_document` for a member with a document name (the head is checked when
    its first chunk is read: `_read_entry`)."""
    if limits.max_document > limits.max_file and info.filename.lower().endswith(_DOCUMENT_NAMES):
        return limits.max_document
    return limits.max_file
# P6-10 spec 7.4.2, D11 (1.23.0): a repository's archive read under a named root (the hosted git source); every other field
# is the default, and `DEFAULT_LIMITS` keeps 20 MiB
REPOSITORY_LIMITS = ArchiveLimits(max_compressed=50 * 2**20)


class ArchiveError(ValueError):
    """`code` is one of `too_large`, `too_many_files`, `unsafe_path`, `symlink`, `bad_zip`, `empty`. `why` (1.23.0, P6-10
    spec 7.6) names the case: for `symlink` one of `special`, `unsafe_target`, `outside`, `dangling`, `chain`, `directory`,
    `through_link`; for `too_many_files` `archive_entries` (the whole archive's headers) or `""` (`max_files`); for `bad_zip`
    `encrypted` (1.33.0, skill recall spec 8.3: an entry whose general purpose flag says it is encrypted) or `""`; `""` for
    every other code."""

    def __init__(self, code: str, detail: str = "", why: str = "", member: str | None = None) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.why = why
        # 1.33.0 (skill recall verification r2 V26): the entry the error is about, as stored, or None when it is about the whole
        # archive (`detail` then holds words, never a name)
        self.member = member


def _unsafe(name: str, limits: ArchiveLimits, *, length: bool = True) -> bool:
    """`length=False` (1.23.0, P6-10 spec 7.3, D9) for a raw entry name, which may hold the forge's top directory: the
    255-character bound is measured on the stripped name, the path inside the repository."""
    if not name or "\x00" in name or "\\" in name or _DRIVE.match(name) or name.startswith("/"):
        return True
    if length and len(name) > limits.max_path:
        return True
    parts = name.split("/")
    # `.` and `..` anywhere, and empty parts (`a//b`): every consumer must read the same path the scan read.
    return any(part in ("..", ".", "") for part in parts[:-1]) or parts[-1] in ("..", ".")


def _platform_unsafe(name: str) -> bool:
    """A part ending in a dot or a space, or holding `:`, is renamed or refused by Windows extractors (`run.sh.`
    becomes `run.sh`): checked only under the scanned root (a repository may hold `docs/10:00.md` elsewhere)."""
    return any(part.endswith((".", " ")) or ":" in part for part in name.split("/"))


def _folded(name: str) -> str:
    """The key two names collide on in a case-insensitive, normalising file system (Windows, macOS): NFC and
    `lower()` (not `casefold()`, which maps `ß` to `ss` where NTFS and APFS do not)."""
    return normal_form("NFC", name).lower()


def _platform_key(name: str) -> str:
    """The path as a case-insensitive, normalising Windows or macOS extractor writes it: each segment without its
    trailing dots and spaces, NFC, lower-cased."""
    return "/".join(_folded(part.rstrip(". ")) for part in name.split("/"))


def _under(name: str, root: str | None) -> bool:
    """Whether `name` lands under the scanned root on some file system: decided on the platform key, so
    `Skill/SKILL.md` or `skill./x` is under `skill` too (a macOS or Windows extractor merges them)."""
    if root is None:
        return False
    if not root:
        return True
    key, scope = _platform_key(name), _platform_key(root)
    return key == scope or key.startswith(scope + "/")


def _in_scope(name: str, scope: str) -> bool:
    """Whether an entry's stripped `name` is under the non-empty `scope`, decided conservatively: it is under if the
    name itself, its `normpath` (`other/../skill/x`) or its platform key (`Skill/x`, `skill./x`) equals the scope or
    starts with `scope/`, and so does the name as a Windows extractor reads it (`\\` as `/`, no leading `/`, no drive:
    `skill\\x`, `/skill/x`, `C:skill/x`). A name that might land under the scope on any reading keeps every rule."""
    scope_key = _platform_key(scope)
    extracted = _DRIVE.sub("", name.replace("\\", "/").lstrip("/")).lstrip("/")
    candidates = []
    for variant in (name, posixpath.normpath(name), extracted, posixpath.normpath(extracted)):
        candidates.append((variant, scope))
        candidates.append((_platform_key(variant), scope_key))
    return any(candidate == wanted or candidate.startswith(wanted + "/") for candidate, wanted in candidates)


def _suspicious(raw: str) -> bool:
    """A raw entry name that some extractor reads differently from the scan: a backslash, a NUL, a leading `/` or `//`
    (UNC), a drive, or a `.`, `..` or empty segment anywhere. Python's `zipfile` and Info-ZIP drop `..`, `.` and empty
    segments, Windows tools read `\\` as `/` and strip drives and UNC prefixes, so such a name may land under the scanned
    root wherever it seems to point (`repo-main/../skill/x` is written as `repo-main/skill/x`). With a non-empty root
    such an entry is treated as under it, fail closed, and refused by the unsafe-name rule; a forge archive never
    holds one."""
    name = raw.rstrip("/")
    if not name or "\x00" in name or "\\" in name or name.startswith("/") or _DRIVE.match(name):
        return True
    return any(part in ("..", ".", "") for part in name.split("/"))


def _is_special(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)


def _is_link(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _is_executable(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return bool(mode & stat.S_IXUSR)


def _is_junk(name: str) -> bool:
    """What macOS adds to a hand-made zip of a directory: a `__MACOSX/` tree beside it and `.DS_Store` files."""
    return name.startswith("__MACOSX/") or name.rpartition("/")[2] == ".DS_Store"


def _strip_common_top(names: list[str]) -> str:
    """The single top-level directory every entry shares, or an empty string. `__MACOSX/` entries and `.DS_Store` files
    are not looked at, so a hand-made zip of one skill directory strips like a forge archive."""
    names = [name for name in names if not _is_junk(name)]
    tops = {name.split("/", 1)[0] for name in names}
    if len(tops) != 1:
        return ""
    top = tops.pop()
    return top if all("/" in name for name in names) else ""


def _open(data: bytes, limits: ArchiveLimits) -> tuple[zipfile.ZipFile, list[zipfile.ZipInfo]]:
    """The archive and its central directory, after the two whole-archive bounds: the compressed size, then the number of
    central directory headers its bytes hold (P6-10 spec 7.4.1, D10), counted before `zipfile` parses one. `zipfile`
    ignores the count the end record declares and builds one entry per header it finds, and it refuses a header without
    the signature, so the count bounds what it builds; it can only be higher than the real number of entries (the same
    four bytes stored in file data), which fails closed."""
    if len(data) > limits.max_compressed:
        raise ArchiveError("too_large", "compressed size over the limit")
    if data.count(_CENTRAL_HEADER) > limits.max_entries:
        raise ArchiveError("too_many_files", f"more than {limits.max_entries} entries in the archive", why="archive_entries")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, ValueError, EOFError, RuntimeError, OSError) as exc:
        # `NotImplementedError` (a `RuntimeError`) for an unsupported "version needed to extract" in the central directory.
        raise ArchiveError("bad_zip", str(exc)) from exc
    for info in infos:
        # one name for every reader: `zipfile` turns `\\` into `/` on Windows only, and 3.12 and later take a Unicode Path
        # extra field's name in place of the stored one, which 3.11 and other extractors may not; any such entry is refused
        if info.filename != info.orig_filename.split("\x00", 1)[0]:
            raise ArchiveError("unsafe_path", info.orig_filename, member=info.orig_filename)
    offsets: set[int] = set()
    for info in infos:
        # 1.33.0 (skill recall fold 4, fuzz): two directory entries that point at one local header overlap; `zipfile` warns and
        # reads one of them on Python 3.12 and later and reads both on earlier releases, other extractors differ: no honest
        # tool writes it (a zip-bomb technique), so it is refused on every release
        if info.header_offset in offsets:
            raise ArchiveError("bad_zip", f"overlapped entries: {info.filename}", member=info.filename)
        offsets.add(info.header_offset)
    return archive, infos


def unpack_zip(data: bytes, limits: ArchiveLimits = DEFAULT_LIMITS, *, with_modes: bool = False, root: str | None = "",
               directory_links: list[tuple[str, str]] | None = None, keep_top: bool = False,
               tick: Callable[[int, str], None] | None = None):
    """`{path: bytes}` of a zip held in memory; with `with_modes=True`,
    `(files, executable_paths)`. Raises `ArchiveError` (spec 5.6).

    The whole-archive compressed limit is checked first, then the number of central directory headers (`max_entries`,
    1.23.0). Everywhere in the archive, a repeated name, a `.`, `..` or empty segment, a file that is also a directory
    and an entry whose path passes through a symbolic link or shares its name are `unsafe_path` (every extractor reads
    them differently). Under `root` (the directory that will be scanned, relative to the stripped top; `""` is the whole
    archive, `None` none of it), two names equal after NFC normalisation and lower-casing and a segment Windows renames or
    refuses are `unsafe_path` as well: outside it they belong to another directory of a repository. The 255-character
    path bound is measured on the stripped name, the path inside the repository (1.23.0).

    With a non-empty `root`, every limit and rule above applies to the entries under it only (`max_files`, the
    declared and real sizes, links and special files, unsafe names, collisions). An entry outside it is skipped:
    never opened, never returned, never reported as executable. An entry counts as under the root when its stripped
    name, its `normpath` or its platform key equals the root or starts with `root/`, so `other/../skill/x` and
    `Skill/run.sh` for `skill` keep every rule, and so does a name read the way a Windows extractor does (`skill\\x`,
    `/skill/x`, `C:skill/x`). Fail closed, any raw name with a backslash, a leading `/`, a drive or a `.`, `..` or
    empty segment counts as under the root (`_suspicious`) and is refused as `unsafe_path`. No file under the root is
    `empty`. `root=""` and `root=None` read the whole archive as before.

    A symbolic link under the root (1.23.0, P6-10 spec 7.2) is read when its target, judged from its text alone, is a
    regular file of the tree (the root's directory, the whole stripped archive for `""` and `None`) reached through
    directories of the tree only: the link's path then holds the target's bytes, executable when the target is, and the
    target's size counts again toward `max_uncompressed`. Every other link is `symlink`, with `why` saying which case; a
    device, FIFO or socket is `symlink` with `why="special"`.

    1.29.1 (owner decision 2, review of 1.29.0 item c): `directory_links` is opt-in and keyword-only. With a list, a link to a
    directory is recorded in it as `(link, directory)`, the link's stripped path and the directory's, and left out of the
    result, instead of refused, when all of these hold: the directory is not the tree's root and does not hold the link; it is
    no link itself; no link entry of the tree lies under it at any depth; it holds a regular file; every name under it on the
    platform key (NFC, lower-cased) is under it byte for byte; the link's own stripped name is not one Windows renames or
    refuses (`_platform_unsafe`); and fewer than `MAX_DIRECTORY_LINKS` links have been recorded. Every other link is judged as
    above and raises. The recorded links are unjudged: this function holds the archive, not the repository scan's rules, and a
    package hash computed from the returned files does not cover a recorded link. A caller must judge every one with
    `spellwarden_cli.archive_links.judge` before it trusts the files. The default, `directory_links=None`, keeps refusing every
    link to a directory (`why="directory"`), as in 1.29.0.

    1.33.0 (skill recall spec 8.5): `keep_top=True` keeps the names as stored, the common top directory included (a member of a
    container inside a package is reported by its stored name). An entry whose general purpose flag marks it encrypted is
    `bad_zip` with `why="encrypted"` (until 1.32.0 a `RuntimeError` folded into `bad_zip` with no `why`). `tick` (1.33.0, spec
    10.1) is called `tick(weight, name)` for each chunk read, with the decompressed bytes and the entry's stored name; whatever
    it raises (a scan's deadline) propagates unchanged."""
    scope = None if root is None else root.strip("/")
    archive, infos = _open(data, limits)
    all_files = [info for info in infos if not info.is_dir()]
    top = "" if keep_top else _strip_common_top([info.filename for info in all_files])

    def stripped(name: str) -> str:
        return name[len(top) + 1:] if top and name.startswith(top + "/") else name

    _check_symlink_paths(infos, stripped)  # every root (1.23.0, P6-10 spec 7.2.6): a link may now be followed anywhere
    directory_infos = [info for info in infos if info.is_dir()]
    entries = all_files
    if scope:  # a non-empty root: only what is under it is read, counted and checked
        def under(raw: str) -> bool:
            return _suspicious(raw) or _in_scope(stripped(raw.rstrip("/")), scope)

        directory_infos = [info for info in directory_infos if under(info.filename)]
        entries = [info for info in all_files if under(info.filename)]
        if not entries:
            raise ArchiveError("empty", f"nothing under {scope}")
    for info in directory_infos:
        raw = info.filename.rstrip("/")
        if _unsafe(raw, limits, length=False) or len(stripped(raw)) > limits.max_path:
            raise ArchiveError("unsafe_path", info.filename, member=info.filename)
    if not entries:  # no file at all: checked after the directory names, as it always was
        raise ArchiveError("empty")
    directories = [stripped(info.filename.rstrip("/")) for info in directory_infos]
    if len(entries) > limits.max_files:
        raise ArchiveError("too_many_files", str(len(entries)))
    for info in entries:
        if _unsafe(info.filename, limits, length=False):
            raise ArchiveError("unsafe_path", info.filename, member=info.filename)
        if _is_special(info) and not _is_link(info):
            raise ArchiveError("symlink", info.filename, why="special", member=info.filename)
    _check_declared(entries, limits)
    files: dict[str, bytes] = {}
    links: dict[str, zipfile.ZipInfo] = {}
    executable: set[str] = set()
    folded: set[str] = set()
    total = 0
    for info in entries:
        name = stripped(info.filename)
        if _unsafe(name, limits) or posixpath.normpath(name) != name or name in files or name in links:
            raise ArchiveError("unsafe_path", info.filename, member=info.filename)
        if _under(name, scope):
            # Under the scanned root, a name that differs only in case or normalisation, or that Windows renames,
            # would let an extractor install a file the scan never read; so would a name an extractor merges into the
            # root that is not under it byte for byte (`Skill/run.sh` for `skill`: the scan reads `skill/` only).
            exact = not scope or name == scope or name.startswith(scope + "/")
            if not exact or _platform_unsafe(name) or _platform_key(name) in folded:
                raise ArchiveError("unsafe_path", f"colliding {info.filename}", member=info.filename)
            folded.add(_platform_key(name))
        if _is_link(info):
            links[name] = info  # resolved below, once every regular file of the tree is read (7.2.7)
            continue
        content, total = _read_entry(archive, info, limits, total, tick)
        files[name] = content
        if _is_executable(info):
            executable.add(name)
    _follow_links(archive, links, files, executable, directories, scope or "", limits, total, directory_links)
    _check_file_directory_clash(files, directories, scope)
    if with_modes:
        return files, frozenset(executable)
    return files


def _follow_links(archive: zipfile.ZipFile, links: dict[str, zipfile.ZipInfo], files: dict[str, bytes], executable: set[str],
                  directories: list[str], tree: str, limits: ArchiveLimits, total: int,
                  directory_links: list[tuple[str, str]] | None = None) -> None:
    """P6-10 spec 7.1.2, 7.2.3 to 7.2.5 (1.23.0): each link of the tree, in sorted order of its stripped name, is followed
    into `files` (and `executable`) or refused with the first case that applies: a target through a link, a target whose
    text walks through a name that is no directory of the tree (`dangling`: a file, or nothing, so no file system reaches
    the target), then a regular file (followed), a link (`chain`), a directory, nothing (`dangling`). A followed link's
    target size counts again toward `max_uncompressed` (D5), so links never multiply the bytes the engine judges past the
    limit. 1.29.1 (item c): a link to a directory is recorded in `directory_links`, not refused, when that list is given and
    the link passes `_directory_link_skippable` (`unpack_zip`)."""
    regular = frozenset(files)
    named = frozenset(links)
    held = {"", *directories}  # every directory of the tree: directory entries and every proper prefix of a name
    for name in (*regular, *named, *directories):
        parts = name.split("/")
        held.update("/".join(parts[:depth]) for depth in range(1, len(parts)))
    for name in sorted(links):
        info = links[name]
        target, passed, total = _link_target(archive, info, name, tree, limits, total)
        parts = target.split("/")
        if not named.isdisjoint((*passed, *("/".join(parts[:depth]) for depth in range(1, len(parts))))):
            why = "through_link"
        elif not held.issuperset(passed):
            # 7.1.2: a target is reached through real directories only (`missing/../x.md`, `file/../x.md`, `file/.`)
            why = "dangling"
        elif target in regular:
            content = files[target]
            total += len(content)
            if total > limits.max_uncompressed:
                raise ArchiveError("too_large", info.filename, member=info.filename)
            files[name] = content
            if target in executable:
                executable.add(name)
            continue
        elif target in named:
            why = "chain"
        elif target in held:
            if (directory_links is not None and len(directory_links) < MAX_DIRECTORY_LINKS and not _platform_unsafe(name)
                    and _directory_link_skippable(name, target, tree, regular, named)):
                directory_links.append((name, target))
                continue
            why = "directory"
        else:
            why = "dangling"
        raise ArchiveError("symlink", info.filename, why=why, member=info.filename)


# 1.29.1 (item c): the most links to a directory one archive may have recorded in `directory_links`; a link past it is refused as
# before (`why="directory"`). The judge (`spellwarden_cli.archive_links.judge`) walks the tree once for all of them, but each link
# is a directory the repository scan reads again, so the cap keeps a crafted archive of many links to one large directory (each
# within `max_files`) from costing links x files readings.
MAX_DIRECTORY_LINKS = 64


def _directory_link_skippable(name: str, target: str, tree: str, regular: frozenset[str], named: frozenset[str]) -> bool:
    """1.29.1 (item c): the conditions `unpack_zip` checks itself before it records a link, each on the platform key as a
    case-insensitive, normalising extractor writes the names (`_platform_key`), so a case or NFC variant of the target cannot
    hold a file or a link the raw names place elsewhere: the target is not the tree's root and does not hold the link; no link
    entry lies under it at any depth; it holds at least one regular file; and every name under it on the platform key is under
    it byte for byte."""
    key = _platform_key(target)
    if key == _platform_key(tree) or _platform_key(name).startswith(key + "/"):
        return False
    prefix = target + "/"
    holds_file = False
    for other in (*regular, *named):
        folded_under = _platform_key(other).startswith(key + "/")
        if folded_under != other.startswith(prefix):
            return False
        if folded_under and other in named:
            return False
        holds_file = holds_file or folded_under
    return holds_file


def _link_target(archive: zipfile.ZipFile, info: zipfile.ZipInfo, name: str, tree: str, limits: ArchiveLimits,
                 total: int) -> tuple[str, list[str], int]:
    """The stripped name a link entry's text names, resolved lexically against the link's directory (P6-10 spec 7.2.2,
    7.2.3, D4, D8), the names the text walks through on the way (each must be a real directory of the tree, which
    `_follow_links` judges: spec 7.1.2), and the running total of real bytes. The text is at most `LINK_MAX` bytes,
    UTF-8, not empty, with no NUL and no backslash, not absolute and with no drive, no empty segment and no segment of
    only dots and spaces other than `.` and `..`, after one leading `./` and one trailing `/` are dropped: otherwise
    `unsafe_target`. A walk that leaves `tree` at any step, even when a later segment comes back in, is `outside`."""
    if info.file_size > LINK_MAX:
        raise ArchiveError("symlink", info.filename, why="unsafe_target", member=info.filename)
    raw, total = _read_entry(archive, info, limits, total)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ArchiveError("symlink", info.filename, why="unsafe_target", member=info.filename) from None
    if text.startswith("./"):
        text = text[2:]
    if text.endswith("/"):
        text = text[:-1]
    segments = text.split("/")
    if (len(raw) > LINK_MAX or not text or "\x00" in text or "\\" in text or text.startswith("/") or _DRIVE.match(text)
            or any(not segment.strip(". ") and segment not in (".", "..") for segment in segments)):
        raise ArchiveError("symlink", info.filename, why="unsafe_target", member=info.filename)
    floor = len(tree.split("/")) if tree else 0
    walk = name.split("/")[:-1]
    passed: list[str] = []  # every name the text enters before its last segment: a file system reads each as a directory
    for index, segment in enumerate(segments):
        if segment == "..":
            if len(walk) <= floor:
                raise ArchiveError("symlink", info.filename, why="outside", member=info.filename)
            walk.pop()
        elif segment != ".":
            walk.append(segment)
            if index < len(segments) - 1:
                passed.append("/".join(walk))
    return "/".join(walk), passed, total


def list_zip(data: bytes, limits: ArchiveLimits = REPOSITORY_LIMITS) -> frozenset[str]:
    """The stripped names of every file and symbolic link entry of a zip held in memory (no directory entry), read from the
    central directory only: no entry is opened (1.23.0, P6-10 spec 7.5, D13). It applies the checks `unpack_zip` applies to
    the whole archive when a root is named, and no other: `max_compressed`, `max_entries`, `bad_zip`, a suspicious raw name
    (`unsafe_path`) and an entry through a link or sharing its name (`unsafe_path`). Each name is read later, if at all, by
    `unpack_zip` with its own root, where every rule applies. No file at all is `empty`. Devices, FIFOs and sockets are not
    listed."""
    _archive, infos = _open(data, limits)
    for info in infos:
        if _suspicious(info.filename):
            raise ArchiveError("unsafe_path", info.filename, member=info.filename)
    all_files = [info for info in infos if not info.is_dir()]
    top = _strip_common_top([info.filename for info in all_files])

    def stripped(name: str) -> str:
        return name[len(top) + 1:] if top and name.startswith(top + "/") else name

    _check_symlink_paths(infos, stripped)
    names = frozenset(stripped(info.filename) for info in all_files if _is_link(info) or not _is_special(info))
    if not names:
        raise ArchiveError("empty")
    return names


def _check_symlink_paths(infos: list[zipfile.ZipInfo], stripped) -> None:
    """A symbolic link (or other special entry) is allowed, but not one that another entry's path passes through
    (`link` -> `skill` and `link/evil.sh`, also `Link` and `link/evil.sh`) or that another entry shares its name with
    (`link` written again as a file): an extractor that follows the link it has just written puts that file under the
    root unscanned. Checked over the whole archive for every root since 1.23.0 (P6-10 spec 7.2.6). Header metadata only;
    nothing is opened."""
    special = [info for info in infos if not info.is_dir() and _is_special(info)]
    if not special:
        return
    # Compared on the platform key, so `Link` and `link/evil.sh` meet as a case-insensitive extractor merges them.
    # A trie of the links' segments (review r0:F2): an entry's path is walked once, one segment at a time, and the walk ends
    # where the trie does, so the work is linear in the entry's length. Joining every prefix of the path again was quadratic
    # in its depth, and the guard runs for every root and for `list_zip`, before any name-length check.
    trie: dict = {}
    for info in special:
        node = trie
        for part in _platform_key(stripped(info.filename.rstrip("/"))).split("/"):
            node = node.setdefault(part, {})
        node[None] = True  # a link ends here
    # By identity, in one step (1.23.0): the guard must not compare every entry with every special entry (20,000 links
    # beside 20,000 files took 9 seconds that way).
    own_entries = {id(info) for info in special}
    for info in infos:
        parts = _platform_key(stripped(info.filename.rstrip("/"))).split("/")
        # Every proper prefix; and the entry's own path unless it is the symlink itself: a file written after a link
        # of the same name is written through it, and a directory entry `link/` is the link's own path.
        last = len(parts) - (1 if id(info) in own_entries else 0)
        node = trie
        for depth, part in enumerate(parts, 1):
            node = node.get(part)
            if node is None or depth > last:
                break
            if None in node:
                raise ArchiveError("unsafe_path", f"through a symlink {info.filename}", member=info.filename)


def _check_file_directory_clash(files: dict[str, bytes], directories: list[str], scope: str | None) -> None:
    """`a/b` as a file and `a/b/c` (or a directory entry `a/b/`) as another: no file system holds both, so an
    extractor keeps one of them. Exact names everywhere; under the scanned root also case- and NFC-folded."""
    exact = set(files)
    folded = {_platform_key(name) for name in files if _under(name, scope)}
    directory_set = set(directories)
    for name in list(files) + directories:
        parts = name.split("/")
        for depth in range(1, len(parts) + (name in directory_set)):
            prefix = "/".join(parts[:depth])
            if prefix in exact or (_under(prefix, scope) and _platform_key(prefix) in folded):
                raise ArchiveError("unsafe_path", f"file and directory {name}", member=name)


def _check_declared(entries: list[zipfile.ZipInfo], limits: ArchiveLimits) -> None:
    """The sizes the headers declare (`file_size`, `compress_size`), checked before any entry is
    opened: a declared size over a limit is `too_large` without reading a byte. The declared
    sizes are not trusted for the opposite case; `_read_entry` counts the real bytes."""
    declared = 0
    for info in entries:
        if info.file_size > _entry_limit(info, limits) or info.compress_size > limits.max_compressed:
            raise ArchiveError("too_large", info.filename, member=info.filename)
        declared += info.file_size
        if declared > limits.max_uncompressed:
            raise ArchiveError("too_large", "declared uncompressed size over the limit")


def _read_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limits: ArchiveLimits, total: int,
                tick: Callable[[int, str], None] | None = None) -> tuple[bytes, int]:
    """Reads one entry in chunks and counts the real decompressed bytes: `too_large` is raised the
    moment the entry or the running total exceeds its limit, before `zipfile` reaches the CRC check.
    `zipfile` never yields more than the declared size, so a header that understates the size ends
    in a size or CRC mismatch, which is `bad_zip`. `tick` (1.33.0) is called after each chunk, outside every `except` clause,
    so what it raises reaches the caller unchanged."""
    chunks: list[bytes] = []
    size = 0
    limit = _entry_limit(info, limits)
    if info.flag_bits & 0x1:
        raise ArchiveError("bad_zip", info.filename, why="encrypted", member=info.filename)
    try:
        handle = archive.open(info)
    except _STREAM_ERRORS as exc:
        raise ArchiveError("bad_zip", info.filename, member=info.filename) from exc
    with handle:
        while True:
            try:
                chunk = handle.read(_CHUNK)
            except _STREAM_ERRORS as exc:
                # A corrupt stream surfaces as `zlib.error` (deflate), `OSError` (bzip2) or `LZMAError`, and an
                # unsupported method as `NotImplementedError` (a `RuntimeError`): all are `bad_zip`, the one code callers catch.
                raise ArchiveError("bad_zip", info.filename, member=info.filename) from exc
            if not chunk:
                break
            if size == 0 and _entry_limit(info, limits) > limits.max_file and not chunk.startswith(b"PK\x03\x04"):
                limit = limits.max_file  # a document name over `max_file` is read only when its bytes start as a ZIP
            size += len(chunk)
            total += len(chunk)
            if size > limit or total > limits.max_uncompressed:
                raise ArchiveError("too_large", info.filename, member=info.filename)
            chunks.append(chunk)
            if tick is not None:
                tick(len(chunk), info.filename)
    return b"".join(chunks), total


HEAD_SIZE = 64  # 1.33.0 (skill recall spec 8.3): the first bytes of every member of a document that SW-SKL-042 reads


@dataclass(frozen=True)
class Head:
    """1.33.0 (skill recall spec 8.3): one regular entry of a zip as `read_heads` saw it: the name as stored, its first
    `HEAD_SIZE` bytes (empty for an encrypted entry), its declared size, whether its mode is executable and whether it is
    encrypted."""
    name: str
    head: bytes
    size: int
    executable: bool
    encrypted: bool


def _regular(infos: list[zipfile.ZipInfo]) -> list[zipfile.ZipInfo]:
    return [info for info in infos if not info.is_dir() and not _is_special(info)]


def _no_repeat(infos: list[zipfile.ZipInfo]) -> None:
    """1.33.0 (skill recall review r1 F10): a name stored twice is `unsafe_path`, as `unpack_zip` refuses it: `zipfile` reads the
    last of two entries of one name, another extractor the first, so the bytes judged would not be the bytes used."""
    seen: set[str] = set()
    for info in infos:
        if info.filename in seen:
            raise ArchiveError("unsafe_path", info.filename, member=info.filename)
        seen.add(info.filename)


def read_directory(data: bytes, limits: ArchiveLimits = DEFAULT_LIMITS) -> tuple[Head, ...]:
    """1.33.0 (skill recall spec 8.3, review r1 F19): the regular entries of a zip held in memory as its central directory lists
    them (names as stored, declared sizes, modes, the encryption flag), with `head` empty: no entry is opened, so an honestly
    named plain archive is judged from its directory alone. Only the whole-archive bounds of `_open` apply. Raises
    `ArchiveError` as `_open` does."""
    _archive, infos = _open(data, limits)
    return tuple(Head(info.filename, b"", info.file_size, _is_executable(info), bool(info.flag_bits & 0x1))
                 for info in _regular(infos))


def read_heads(data: bytes, limits: ArchiveLimits = DEFAULT_LIMITS, size: int = HEAD_SIZE, *,
               tick: Callable[[int, str], None] | None = None) -> tuple[Head, ...]:
    """1.33.0 (skill recall spec 8.3): the first `size` bytes of every regular entry of a zip held in memory, in directory order,
    names as stored. The whole-archive bounds of `_open` apply and `max_files`; no entry is read past `size` bytes, so a member
    of any declared size costs at most `size` decompressed bytes. Directory entries, links and special entries are left out.
    Raises `ArchiveError` as `_open` does, `too_many_files` past `max_files`, and `unsafe_path` for a name stored twice. `tick`
    is called `tick(size, name)` before each entry is opened."""
    archive, infos = _open(data, limits)
    entries = _regular(infos)
    if len(entries) > limits.max_files:
        raise ArchiveError("too_many_files", str(len(entries)))
    _no_repeat(entries)
    heads: list[Head] = []
    for info in entries:
        if tick is not None:
            tick(size, info.filename)
        if info.flag_bits & 0x1:
            heads.append(Head(info.filename, b"", info.file_size, _is_executable(info), True))
            continue
        try:
            with archive.open(info) as handle:
                head = handle.read(size)
        except _STREAM_ERRORS as exc:
            raise ArchiveError("bad_zip", info.filename, member=info.filename) from exc
        heads.append(Head(info.filename, head, info.file_size, _is_executable(info), False))
    return tuple(heads)


START_SIZE = 512  # 1.45.0: what tells an archive of another format; a tar header is the longest


def read_starts(data: bytes, limits: ArchiveLimits = DEFAULT_LIMITS, size: int = START_SIZE, *, skip: Collection[str] = (),
                tick: Callable[[int, str], None] | None = None) -> Iterator[bytes]:
    """1.45.0: the first `size` bytes of every regular entry of a zip held in memory, without the names in `skip`. For a notice
    about an archive that is not unpacked, so an entry that is encrypted or cannot be read is passed over and is never an error.
    So is one that is neither stored nor deflated: `zipfile` bounds what a read of the other methods expands to by the compressed
    bytes alone, and a few KiB of LZMA hold tens of MiB.
    Raises `ArchiveError` as `_open` does, which also bounds the number of entries. `tick` is called `tick(size, name)` before
    each entry is opened."""
    archive, infos = _open(data, limits)
    for info in _regular(infos):
        if info.filename in skip or info.flag_bits & 0x1 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            continue
        if tick is not None:
            tick(size, info.filename)
        try:
            with archive.open(info) as handle:
                yield handle.read(size)
        except _STREAM_ERRORS:
            continue


def read_named(data: bytes, names: tuple[str, ...], limits: ArchiveLimits = DEFAULT_LIMITS, *,
               tick: Callable[[int, str], None] | None = None) -> dict[str, bytes]:
    """1.33.0 (skill recall spec 8.3): the bytes of the named regular entries (names as stored) of a zip held in memory, each
    read in chunks under `max_file` and all of them together under `max_uncompressed`; a name the archive does not hold is left
    out. Raises `ArchiveError`: `too_large` past a bound, `bad_zip` (`why="encrypted"` for an encrypted entry) for a stream
    that does not read, `unsafe_path` for a wanted name stored twice. `tick` as for `unpack_zip`."""
    archive, infos = _open(data, limits)
    wanted = set(names)
    chosen = [info for info in _regular(infos) if info.filename in wanted]
    _no_repeat(chosen)
    found: dict[str, bytes] = {}
    total = 0
    for info in chosen:
        if info.file_size > _entry_limit(info, limits):
            raise ArchiveError("too_large", info.filename, member=info.filename)
        found[info.filename], total = _read_entry(archive, info, limits, total, tick)
    return found


# 2.0.0: an archive of a package registry. Past one of the bounds the archive is not read at all, and the caller says so
PACKAGE_LIMITS = ArchiveLimits(max_compressed=64 * 2**20, max_uncompressed=300 * 2**20, max_files=20_000, max_file=10 * 2**20,
                               max_path=1000, max_entries=60_000, max_document=0)


class PackageFiles(NamedTuple):
    """`files`: `(name, content)` as they stand in the archive. `links`: it holds links, which are never followed; npm leaves
    them out as well, pip makes them."""
    files: tuple[tuple[str, bytes], ...]
    links: bool


def read_package(data: bytes, wanted: Callable[[Iterable[str]], Collection[str]],
                 limits: ArchiveLimits = PACKAGE_LIMITS) -> PackageFiles:
    """The files of an npm or PyPI archive (a gzip-compressed tar or a zip) that `wanted` picks from their names, held in memory.
    `(name, content)` pairs as they stand in it: a name can stand twice, and installers differ on which one wins. A file
    over `limits.max_file` is cut to its first bytes past the bound, so the caller sees that it is too large. Raises
    `ArchiveError` for an archive that is damaged, encrypted or past a bound, never for a name: nothing is written anywhere."""
    if data[:4] == b"PK\x03\x04":
        archive, infos = _open(data, limits)
        regular = _regular(infos)
        if len(regular) > limits.max_files:
            raise ArchiveError("too_many_files", f"more than {limits.max_files} files")
        chosen, held, total = wanted([info.filename for info in regular]), [], 0
        for info in regular:
            if info.filename in chosen:
                content, total = _read_entry(archive, info, limits, total)
                held.append((info.filename, content))
        return PackageFiles(tuple(held), False)
    if len(data) > limits.max_compressed:
        raise ArchiveError("too_large", "compressed size over the limit")
    raw = _gunzip(data, limits.max_uncompressed)
    try:
        tar = tarfile.TarFile(fileobj=io.BytesIO(raw), mode="r")
        members, seen, links = [], 0, False
        for member in tar:
            seen += 1
            if seen > limits.max_files:
                raise ArchiveError("too_many_files", f"more than {limits.max_files} files")
            if member.isreg():
                members.append(member)
            links = links or member.issym() or member.islnk()
        if raw[tar.offset:].strip(b"\0"):
            raise ArchiveError("bad_zip", "the archive goes on after its end")  # another reader can see files there
        chosen = wanted([member.name for member in members])
        held = []
        for member in members:
            if member.name in chosen:
                file = tar.extractfile(member)
                held.append((member.name, file.read(limits.max_file + 1) if file is not None else b""))
    except (tarfile.TarError, ValueError, EOFError, OSError, RecursionError, OverflowError) as exc:
        if isinstance(exc, ArchiveError):
            raise
        raise ArchiveError("bad_zip", "the tar archive is damaged") from exc
    return PackageFiles(tuple(held), links)


def _gunzip(data: bytes, limit: int) -> bytes:
    """Every member of a gzip stream, as installers read it, within `limit` bytes."""
    parts, size, rest = [], 0, data
    while rest.strip(b"\0"):
        reader = zlib.decompressobj(31)
        try:
            part = reader.decompress(rest, limit - size + 1)
        except zlib.error as exc:
            raise ArchiveError("bad_zip", "the archive is no gzip stream") from exc
        size += len(part)
        if size > limit:
            raise ArchiveError("too_large", "uncompressed size over the limit")
        if not reader.eof:
            raise ArchiveError("bad_zip", "the archive ends early")
        parts.append(part)
        rest = reader.unused_data
    return b"".join(parts)


def zip_prefix(data: bytes, limits: ArchiveLimits = DEFAULT_LIMITS) -> int:
    """1.33.0 (skill recall spec 8.1): how many bytes stand before the zip data of `data` (0 for a zip that starts at its first
    byte): the smallest local header offset of its entries, or the offset `zipfile` computed for an archive with no entry.
    Raises `ArchiveError` as `_open` does."""
    archive, infos = _open(data, limits)
    if infos:
        return min(info.header_offset for info in infos)
    return max(0, getattr(archive, "start_dir", 0))
