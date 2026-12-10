"""What skill rules see (spec 5.3): decoded text files, binary files, the
fenced code blocks of every Markdown file, the metadata and the executable
paths. Built once per scan."""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from functools import cached_property

from spellwarden_scan import bytecode, containers, normalise
from spellwarden_scan.deadline import Lines, Meter
from spellwarden_scan.frontmatter import metadata_of
from spellwarden_scan.model import Metadata, ScanNotice

# 1.22.0 (P6-4 spec 6.7): text is read up to 10 MiB, the command's `FILE_MAX` and the archive reader's `max_file`; a larger file
# whose first `TEXT_HEAD` bytes pass the text test is `TextLimit`, never a binary file that no text rule reads
TEXT_MAX = 10 * 2**20
TEXT_HEAD = 2**20
REPLACEMENT_SHARE = 0.05
SCRIPT_EXTENSIONS = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".ts", ".rb", ".ps1", ".pl")
SHELL_LANGUAGES = ("sh", "bash", "shell", "zsh", "console")
CODE_LANGUAGES = SHELL_LANGUAGES + ("python", "js", "javascript", "ts", "typescript", "powershell")

# 1.28.0 (spec D13): the interpreter a fenced block's tag or a `#!` line names: "shell", "python", "js", or "" for any other.
# `prose_script` and SW-SKL-037 share them, so a tag and a `#!` line are read the same way everywhere.
_JS_LANGUAGES = ("js", "javascript", "ts", "typescript")
_SHEBANG_SHELLS = ("sh", "bash", "zsh", "dash", "ksh", "pwsh")
_SHEBANG_JS = ("node", "deno", "bun")
# The options of env(1) that take their value as the next word (GNU coreutils and BSD env); `-S` splits the rest instead.
_ENV_VALUE_OPTIONS = frozenset({"-u", "--unset", "-C", "--chdir", "-P"})


def language_kind(language: str) -> str:
    """The interpreter a fenced block's tag names: a shell tag or `powershell` is shell, `python` is Python, a JavaScript or
    TypeScript tag is JavaScript; empty for any other tag."""
    if language in SHELL_LANGUAGES or language == "powershell":
        return "shell"
    if language == "python":
        return "python"
    return "js" if language in _JS_LANGUAGES else ""


def shebang_kind(first_line: str) -> str:
    """The language a `#!` line names: sh, bash, zsh, dash, ksh or pwsh are shell, python* is Python, node, deno or bun is
    JavaScript (also behind `/usr/bin/env`, with its options). Empty when there is no shebang or it names another program."""
    if not first_line.startswith("#!"):
        return ""
    words = first_line[2:].split()
    if words and words[0].rsplit("/", 1)[-1] == "env":
        kept: list[str] = []
        skip = False
        for word in words[1:]:
            if skip:  # the value of `-u NAME`, `-C DIR` or `-P PATH` given as its own word (review r1:F2 of 1.27.0)
                skip = False
            elif word in _ENV_VALUE_OPTIONS:
                skip = True
            elif not word.startswith("-") and "=" not in word:
                kept.append(word)
        words = kept
    if not words:
        return ""
    name = words[0].rsplit("/", 1)[-1].lower()
    if name in _SHEBANG_SHELLS:
        return "shell"
    if name.startswith("python"):
        return "python"
    return "js" if name in _SHEBANG_JS else ""
_SHELL_STARTS = ("$ ", "curl", "wget", "pip", "npm", "npx", "git", "rm", "sudo")
# CommonMark fences: an opener is three or more backticks or tildes and any info string (a backtick fence's info
# string holds no backtick); the language is the info string's first word, braces and dots stripped (`{bash}`,
# `.sh`, `bash title=run.sh`). A closing fence is the opening character, at least as long, with nothing after it.
_OPENER = re.compile(r"^(`{3,}(?=[^`]*$)|~{3,})(.*)$")
_CLOSER = re.compile(r"^(`{3,}|~{3,})$")
_LANGUAGE = re.compile(r"[A-Za-z0-9_+-]+")


def _indent(line: str) -> int:
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip(" "))


_NEWLINE = re.compile(r"\r\n|\r|\n")


def split_lines(text: str) -> tuple[str, ...]:
    """The file's lines as CommonMark and an editor number them: ended by `\\r\\n`, `\\r` or `\\n`, nothing
    else. `str.splitlines()` also breaks at `\\x0b`, `\\x0c`, `\\x1c`-`\\x1e`, `\\x85`, U+2028 and U+2029,
    which shifts every line number after one of them (spec 5.3: line numbers are the file's)."""
    lines = _NEWLINE.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    return tuple(lines)


@dataclass(frozen=True)
class TextFile:
    path: str
    text: str
    lines: tuple[str, ...]
    head: bytes = b""  # the raw first eight bytes: SW-SKL-010 reads magic numbers here, never from re-encoded text
    # 1.27.0 (scan feedback fixes spec 5.3), 1.28.0 (spec 4.2): listed executable, and not read as Markdown or read as Markdown
    # with a `#!` first line, so the script rules read it whatever its name; false for an executable Markdown file without that
    # line, whose fenced blocks are its scripts
    mode_script: bool = False
    # 1.27.0 (review r1:F1, r1:F2): the `#!` line of a mode-script file as built (a leading byte order mark dropped), empty
    # otherwise; both views carry it, since the folded view drops the mark and the decoded view holds only payloads
    shebang: str = ""


def is_script_file(unit: TextFile) -> bool:
    """1.27.0 (scan feedback fixes spec 5.3): a script by its extension, or by its executable mode (`TextFile.mode_script`):
    listed executable, and not read as Markdown or read as Markdown with a `#!` first line (1.28.0, spec 4.2)."""
    return unit.mode_script or unit.path.lower().endswith(SCRIPT_EXTENSIONS)


@dataclass(frozen=True)
class BinaryFile:
    path: str
    head: bytes
    size: int


@dataclass(frozen=True)
class CodeBlock:
    path: str
    language: str
    text: str
    first_line: int
    # 1.24.0 (speed and deadline spec 7.3): the scan's time meter; with one, `lines` ticks it as it is iterated
    meter: Meter | None = field(default=None, compare=False, repr=False)

    # built on each read and dropped after it, never kept: a package of many small blocks held for its whole life cost 63 per cent
    # more peak memory with a deadline (r1:F1); a small `Lines` is cheap to build (one tick, no cuts, deadline.py)
    @property
    def lines(self) -> tuple[str, ...]:
        lines = split_lines(self.text)
        return lines if self.meter is None else Lines(lines, self.meter, self.path)

    @cached_property
    def line_count(self) -> int:
        """The number of `lines`, worked out once and kept as one number: the readers that only count a block's lines (the fenced
        line sets, a folded block's slice) build no `Lines` for it."""
        return len(split_lines(self.text))


def prose_script(file: TextFile, blocks: Collection[CodeBlock], *, meter: Meter | None = None) -> TextFile:
    """1.28.0 (spec 4.3): the prose unit of a mode-script file read as Markdown. The same path, `head`, `mode_script` and
    `shebang`, and the same number of lines, where each body line of a block of the same path whose language is in
    `CODE_LANGUAGES` and names the interpreter the `#!` line names (`language_kind` equal to `shebang_kind`) is an empty string:
    those lines are read through their blocks. Fence lines, prose, the body of any other block (`text`, `json`) and the body of
    a block whose tag names another interpreter (a `python` block under `#!/bin/sh`, spec D13) stay: the `#!` interpreter runs
    them, so they are read as it reads them, and a block of another interpreter is also read as its own unit, as in 1.27.0
    (`run_rules` keeps a finding both reads give once). With the scan's time meter its lines tick it as any `Lines` does;
    building it does not (a slice of `Lines` is a plain tuple)."""
    lines = list(file.lines[:])
    interpreter = shebang_kind(file.shebang)
    for block in blocks:
        if block.path == file.path and block.language in CODE_LANGUAGES and language_kind(block.language) == interpreter:
            start = block.first_line - 1
            lines[start:start + block.line_count] = [""] * block.line_count
    blanked = tuple(lines)
    return TextFile(file.path, "\n".join(blanked), blanked if meter is None else Lines(blanked, meter, file.path), file.head,
                    file.mode_script, file.shebang)


class TextLimit(Exception):
    """1.22.0 (P6-4 spec 6.7.2): a text file over `TEXT_MAX`, which the engine does not read. `path` names the file and `size` is
    its size in bytes. Content left unread is the caller's error to report, never a pass: `scan_skill_package` returns no finding
    of such a package."""

    def __init__(self, path: str, size: int) -> None:
        super().__init__(f"{path} is {size} bytes of text, over the {TEXT_MAX} bytes the rules read")
        self.path = path
        self.size = size


# 1.33.0 (skill recall spec 10.2): the limits a container or a bytecode cache can reach, and how each is said
CONTENT_LIMITS = (*containers.LIMIT_CODES, "bytecode_version")
_LIMIT_WORDS = {
    "container_unreadable": "its ZIP directory could not be read",
    "container_members": f"it holds more than {containers.MEMBERS_MAX} members",
    "container_too_large": "a member or the whole container is past the size the scanner reads",
    "container_expanded": f"the package's containers expand to more than {containers.EXPANDED_MAX} bytes",
    "container_nesting": f"containers are nested deeper than {containers.DEPTH_MAX}",
    "member_encrypted": "a member that must be read is encrypted",
    "member_unsafe": "a member has a name or type an extractor reads differently",
    "archive_not_opened": "it is an archive the scanner does not open, disguised or hidden",
    "bytecode_version": "it is Python bytecode of a release this scanner does not know; a newer scanner reads it",
    "document_text": "its document text could not be read",
}
SEPARATOR = "\x00"  # spec 8.5: internal paths of members and document text units


class ContentLimit(TextLimit):
    """1.33.0 (skill recall spec 10.2, D23): content of a container or a bytecode cache that the engine does not read: an
    error, and the package returns no findings, as for `TextLimit`, which it subclasses so that a caller that only knows
    `TextLimit` still fails closed. `path` names the file (the container, never an internal path), `size` its size in bytes,
    `limit` one of `CONTENT_LIMITS`, `why` the reader's words, `member` the member being read (as stored) or None, `known` the
    facts established before the limit."""

    def __init__(self, path: str, size: int, limit: str, why: str, member: str | None = None,
                 known: tuple[str, ...] = ()) -> None:
        if limit not in CONTENT_LIMITS:
            raise ValueError(f"limit must be one of {', '.join(CONTENT_LIMITS)}, not {limit!r}")
        where = path if member is None else f"{path} (member {member})"
        detail = f" ({why})" if why else ""
        Exception.__init__(self, f"{where} was not read: {_LIMIT_WORDS[limit]}{detail}")
        self.path = path
        self.size = int(size)
        self.limit = limit
        self.why = why
        self.member = member
        self.known = tuple(known)


@dataclass(frozen=True)
class MemberUnit:
    """1.33.0 (skill recall spec 8.5): what an internal path stands for. `container` is the package path of the outermost
    container; `member` the member as stored (nested members joined with `/` after their container's member name), or the part
    name of a document text unit; `text` is true for a document text unit, whose lines count extracted paragraphs."""
    container: str
    member: str
    text: bool = False


# Owner decision D55 (ships in 1.33.0): text with a UTF-32 or UTF-16 byte order mark is decoded as that encoding (UTF-32 first:
# its little-endian mark starts with UTF-16's)
_BOMS = ((b"\xff\xfe\x00\x00", "utf-32-le"), (b"\x00\x00\xfe\xff", "utf-32-be"), (b"\xff\xfe", "utf-16-le"),
         (b"\xfe\xff", "utf-16-be"))
# what text decoded through a byte order mark does not hold: C0 and C1 controls other than white space, private-use characters
# and noncharacters of the first plane (a binary file that starts with the mark decodes to many of them)
_NOT_TEXT = re.compile("[\x00-\x08\x0e-\x1f\x7f-\x9f\ue000-\uf8ff\ufdd0-\ufdef\ufffe\uffff]")
_SURROGATE = re.compile("[\ud800-\udfff]")
# D55: a file with one of these names is never dropped as binary without a finding or an error (`Package.build`); verification
# r6 Z3 adds the other script and text extensions the rules read, the text files known by their whole name, and any file whose
# first line starts with `#!` (`_text_named`)
TEXT_NAMES = SCRIPT_EXTENSIONS + (".bat", ".cmd", ".psm1", ".md", ".markdown", ".mdc", ".txt", ".rst", ".json", ".yaml", ".yml",
                                  ".toml", ".ini", ".cfg", ".conf", ".env", ".xml", ".html", ".htm", ".csv", ".tsv", ".log",
                                  ".ksh", ".fish", ".csh", ".command", ".cjs", ".jsx", ".tsx", ".mts", ".cts", ".mdx", ".ipynb",
                                  ".jsonc", ".jsonl", ".php", ".lua", ".awk", ".vbs", ".psd1", ".svg", ".css", ".sql", ".tf",
                                  ".xhtml")
TEXT_FILE_NAMES = frozenset(("makefile", "dockerfile", "readme", "license", "justfile", "rakefile", "gemfile", "procfile",
                             ".cursorrules", ".windsurfrules", ".npmrc", ".bashrc", ".zshrc", ".profile"))
# verification r6 Z9 extension (orchestrator's decision, pending owner confirmation): the names of image, font, audio, video,
# archive, compiled, office and PDF files. A file under one of them keeps exactly 1.32.0's text test (`_read_as_before`): D55
# reads text that was skipped, it never turns a binary into text (a PNG re-encoded as UTF-8 holds hundreds of U+FFFD)
BINARY_NAMES = (".png", ".jpg", ".jpeg", ".jpe", ".gif", ".bmp", ".ico", ".icns", ".cur", ".webp", ".tif", ".tiff", ".psd",
                ".heic", ".heif", ".avif", ".jxl",  # images
                ".ttf", ".otf", ".ttc", ".woff", ".woff2", ".eot", ".pfb", ".pfm",  # fonts
                ".mp3", ".wav", ".ogg", ".oga", ".opus", ".flac", ".m4a", ".aac", ".wma", ".mid", ".midi",  # audio
                ".mp4", ".m4v", ".mov", ".avi", ".mkv", ".webm", ".wmv", ".flv", ".mpg", ".mpeg",  # video
                ".zip", ".jar", ".war", ".ear", ".whl", ".egg", ".apk", ".aab", ".ipa", ".xpi", ".crx", ".vsix", ".nupkg",
                ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".lz", ".lz4", ".lzma", ".7z", ".rar", ".tar", ".cab",
                ".deb", ".rpm", ".dmg", ".iso", ".msi",  # archives
                ".so", ".dll", ".dylib", ".exe", ".o", ".a", ".obj", ".lib", ".class", ".pyc", ".pyo", ".pyd", ".wasm",
                ".node",  # compiled
                ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xlsb", ".xltx", ".xltm", ".pptx", ".pptm", ".potx",
                ".ppsx", ".thmx", ".vsdx", ".doc", ".dot", ".xls", ".xlt", ".ppt", ".pot", ".pps", ".odt", ".ods", ".odp",
                ".odg", ".ott", ".epub", ".pages", ".numbers", ".key", ".pdf")  # office and PDF
_EXECUTABLE_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
# verification r6 Z9 with the security review of the patch round (orchestrator's decisions, pending owner confirmation): the
# magic numbers of image, font, audio, video, archive, compressed, document, database, array and model files. A file under any
# name but a text or script name that starts with one (after a byte order mark or a run of U+FFFD: a re-encoded file) keeps
# 1.32.0's text test. A text or script name is read whatever it starts with (PHP, JavaScript, Python, Lua, Ruby, Perl, batch
# and PowerShell all run past a binary header), and is named in the notice `binary_named_as_text`
_DATA_MAGIC = (
    b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"II*\x00", b"MM\x00*", b"\x00\x00\x01\x00", b"\x00\x00\x02\x00",
    b"RIFF", b"OggS", b"fLaC", b"ID3", b"\x1aE\xdf\xa3",  # images, icons, audio and video
    b"wOFF", b"wOF2", b"\x00\x01\x00\x00", b"OTTO", b"ttcf", b"%PDF-",  # fonts and PDF
    b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"7z\xbc\xaf'\x1c", b"(\xb5/\xfd", b"\x04\"M\x18", b"LZIP",
    b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"Rar!\x1a\x07", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",  # archives, compound files
    b"SQLite format 3\x00", b"\x93NUMPY", b"\x89HDF\r\n\x1a\n", b"PAR1", b"GGUF", b"\x00asm",  # data, arrays, models, WebAssembly
    b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")  # Python pickles
# the same signatures after one UTF-8 decode and re-encode, where each invalid byte became U+FFFD (EF BF BD)
_REENCODED_MAGIC = (b"PNG\r\n\x1a\n", b"\x00\x10JFIF", b"Exif\x00", b"\x1f\xef\xbf\xbd\x08", b"HDF\r\n\x1a\n",
                    b"\x02", b"\x03", b"\x04", b"\x05")  # PNG, JPEG, gzip, HDF5, pickles
_LEAD_MARKS = (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")
_NUL_REACH = 8192  # verification r6 Z9 extension: a NUL byte in the first 8 KiB of a file with no mark and no text name


def _data_format(content: bytes) -> bool:
    """Verification r6 Z9: whether `content` starts as an image, font, media, archive, document, database or model file, also
    after a byte order mark or after the U+FFFD (EF BF BD) a UTF-8 decode and re-encode left for each invalid byte."""
    for mark in _LEAD_MARKS:
        if content.startswith(mark):
            content = content[len(mark):]
            break
    replaced = 0
    while content.startswith(b"\xef\xbf\xbd", replaced) and replaced < 24:
        replaced += 3
    rest = content[replaced:]
    if rest.startswith(_DATA_MAGIC) or rest[4:8] == b"ftyp" or rest[257:262] == b"ustar":
        return True
    return replaced > 0 and rest.startswith(_REENCODED_MAGIC)


def _read_as_before(path: str, content: bytes) -> bool:
    """Verification r6 Z9 extension: whether a file that is not text-named keeps exactly 1.32.0's text test: a binary name
    (`BINARY_NAMES`), a data format's magic (`_data_format`), or a NUL byte in its first 8 KiB with no byte order mark."""
    return (path.lower().endswith(BINARY_NAMES) or _data_format(content)
            or (not content.startswith(_LEAD_MARKS) and b"\x00" in content[:_NUL_REACH]))


def _before(text: str, content: bytes) -> bool:
    """1.32.0's text test failed: more than `REPLACEMENT_SHARE` of the bytes decode to U+FFFD, the file's own counted too."""
    return bool(content) and text.count("\ufffd") > len(content) * REPLACEMENT_SHARE


@dataclass(frozen=True)
class _Text:
    """How the bytes of one file or member read (`_read_text`): `text` is the reading the rules judge. `damaged` is true for a
    UTF-8 reading 1.32.0's text test refused (`_before`): on its lines that hold U+FFFD, a hidden character of two UTF-8 bytes
    can be a byte pair of another encoding or of binary data, and SW-SKL-002 does not judge it there (every character of three
    or four bytes, and every line without U+FFFD, is judged). `second` is the other reading of a file that starts with a UTF-16
    or UTF-32 byte order mark, `second_damaged` its flag. `held_binary` is true when 1.32.0 held the file as binary: SW-SKL-010
    keeps such a file listed executable. `utf16` names the codec of a UTF-16 reading (`Package.utf16_paths`: a line of it that is
    UTF-8 text read as UTF-16 is not judged by SW-SKL-002, `utf8_read_as_utf16`); `second_unjudged` says the second reading is the
    wide reading of bytes that are UTF-8 text with no NUL, which SW-SKL-002 does not judge (`Package.unjudged_paths`)."""
    text: str
    damaged: bool = False
    second: str | None = None
    second_damaged: bool = False
    held_binary: bool = False
    utf16: str = ""
    second_unjudged: bool = False


def _utf8(content: bytes) -> tuple[str, bool]:
    """`content` as UTF-8 with replacement, and whether it passes the text test: only real decoding errors count, more than
    `REPLACEMENT_SHARE` of the bytes is too damaged; U+FFFD the file holds never counts (owner decision D55)."""
    text = content.decode("utf-8", errors="replace")
    errors = text.count("\ufffd") - content.count(b"\xef\xbf\xbd")  # EF BF BD always starts a character: U+FFFD itself
    return text, not (content and errors > len(content) * REPLACEMENT_SHARE)


def _read_file(path: str, content: bytes, named: bool) -> _Text | None:
    """The readings of a file or member (verification r6 Z9 extension): a file that is not `named` and keeps 1.32.0's text test
    (`_read_as_before`) reads exactly as in 1.32.0, with no wide decoding; every other file reads as `_read_text` says."""
    if not named and _read_as_before(path, content):
        text = content.decode("utf-8", errors="replace")
        return None if _before(text, content) else _Text(text)
    return _read_text(content, named)


def _read_text(content: bytes, named: bool) -> _Text | None:
    """The readings of `content` (owner decision D55 with verification r6, Z1, Z2, Z9); None when it is binary. The caller checks
    the size first (`TEXT_MAX`). `named` is true for a file read as text whatever its bytes (a text or script name,
    `_text_named`).

    - A UTF-32 or UTF-16 byte order mark (UTF-32 first: its little-endian mark starts with UTF-16's) decodes the file as that
      encoding, errors replaced, the mark kept as the first character. The reading is refused when its errors and the characters
      text does not hold (`_NOT_TEXT`) pass the share, unless the file is `named` (Z2: an attacker sets the share; never for the
      UTF-32 try, so `FF FE 00 00` and UTF-16 text falls through to UTF-16). Such a file is read both ways: when the bytes after
      the mark are UTF-8 text with no NUL (an ASCII file with a stray mark, which 1.32.0 read), the UTF-8 reading is the one
      judged, exactly as in 1.32.0 (Z1), and the wide reading is the second, not judged by SW-SKL-002 (every hidden character
      it could hold is two ASCII bytes the UTF-8 reading shows and judges); else the wide reading is judged and the UTF-8
      reading is the second.
    - Else UTF-8 text that passes the text test reads as in 1.32.0.
    - Else a `named` file is read as UTF-8 with its bad bytes replaced (Z9: text in a legacy encoding such as Shift-JIS,
      GB18030, Big5, EUC-KR, cp1251 or cp1252 keeps every ASCII byte, so the rules read its commands and English text).
    A UTF-8 reading 1.32.0's text test refused is `damaged` (see `_Text`).
    - Else it is binary, as in 1.32.0 (a file under any other name with more than `REPLACEMENT_SHARE` bad bytes)."""
    utf8, clean = _utf8(content)
    before = _before(utf8, content)
    for mark, codec in _BOMS:
        if not content.startswith(mark):
            continue
        body = content[len(mark):]
        wide, past = _decode_marked(body, codec)
        if past and (not named or codec == "utf-32-le"):
            continue
        if clean and b"\x00" not in body:
            return _Text(utf8, before, "\ufeff" + wide, held_binary=before, second_unjudged=True)
        return _Text("\ufeff" + wide, False, utf8, before, before, codec if codec.startswith("utf-16") else "")
    if clean or named:
        return _Text(utf8, before, held_binary=before)
    return None


def _genuine_replacements(body: bytes, cut: int, unit: bytes) -> int:
    """D55: how many four-byte units of `body[:cut]` are U+FFFD itself (`unit`, its UTF-32 bytes). The pattern overlaps no shifted
    copy of itself, so one forward search finds every occurrence; only those on a unit boundary count."""
    count, at = 0, body.find(unit, 0, cut)
    while at >= 0:
        count += at % 4 == 0
        at = body.find(unit, at + 1, cut)
    return count


def _decode_marked(body: bytes, codec: str) -> tuple[str, bool]:
    """D55: `body` (after its byte order mark) as UTF-16 or UTF-32, errors replaced, and whether it is too damaged: its errors
    and the characters text does not hold pass `REPLACEMENT_SHARE` of its characters."""
    width = 4 if codec.startswith("utf-32") else 2
    cut = len(body) - len(body) % width
    errors = 1 if cut < len(body) else 0
    if width == 2:
        text = body[:cut].decode(codec, errors="surrogatepass")  # a lone surrogate is the only error left but a cut unit
        errors += len(_SURROGATE.findall(text))
        text = _SURROGATE.sub("\ufffd", text)
    else:
        text = body[:cut].decode(codec, errors="replace")
        errors += text.count("\ufffd") - _genuine_replacements(body, cut, "\ufffd".encode(codec))
    if errors:
        text += "\ufffd" if cut < len(body) else ""
    return text, errors + len(_NOT_TEXT.findall(text)) > max(len(text), 1) * REPLACEMENT_SHARE


def _text_named(path: str, head: bytes, markdown: bool) -> bool:
    """D55: a file whose name says it is text or a script (`TEXT_NAMES`, a name of `TEXT_FILE_NAMES`, read as Markdown, or a
    first line that starts with `#!`) and that does not start with an executable magic number (a program, SW-SKL-010): it is
    read as text whatever its bytes, so it is never dropped without a finding or an error. Verification r6 (OQ-V6-1, the
    orchestrator's decision, pending owner confirmation): the executable bit no longer stops it; SW-SKL-010 keeps such a file
    that 1.32.0 held as binary (`Package.held_binary`)."""
    lowered = path.lower()
    return ((markdown or lowered.endswith(TEXT_NAMES) or lowered.rpartition("/")[2] in TEXT_FILE_NAMES
             or head.startswith(b"#!")) and not head.startswith(_EXECUTABLE_MAGIC))


def _code_blocks(path: str, lines: tuple[str, ...], meter: Meter | None = None) -> list[CodeBlock]:
    blocks: list[CodeBlock] = []
    fence: str | None = None
    width = 0
    language = ""
    start = 0
    body: list[str] = []

    def finish() -> None:
        nonlocal language
        if not language:
            first = next((b for b in body if b.strip()), "")
            if first.strip().startswith(_SHELL_STARTS):
                language = "sh"
        blocks.append(CodeBlock(path, language, "\n".join(body), start, meter))

    indent = 0
    for number, line in enumerate(lines, start=1):
        if fence is None:
            # Any indentation opens a block (a fence inside a list item is still code an agent runs).
            opener = _OPENER.match(line.strip())
            if opener:
                fence, width, indent = opener.group(1)[0], len(opener.group(1)), _indent(line)
                word = _LANGUAGE.search(opener.group(2))
                language, start, body = (word.group(0).lower() if word else ""), number + 1, []
            continue
        # CommonMark: a closing fence repeats the opening character, is at least as long, has no info string
        # and is indented less than four spaces more than the opener (a deeper one is content).
        closer = _CLOSER.match(line.strip())
        if closer and closer.group(1)[0] == fence and len(closer.group(1)) >= width and _indent(line) < indent + 4:
            finish()
            fence = None
            continue
        body.append(line)
    if fence is not None:
        finish()  # an unclosed fence runs to the end of the file, as an agent reads it
    return blocks


class Package:
    """The package view. Build it with `Package.build(files, root=..., executable_paths=...)`."""

    def __init__(self, root: str, text_files: tuple[TextFile, ...], binary_files: tuple[BinaryFile, ...],
                 code_blocks: tuple[CodeBlock, ...], metadata: Metadata, executable_paths: frozenset[str],
                 markdown_paths: frozenset[str] = frozenset(), shared: dict | None = None, meter: Meter | None = None, *,
                 caches: tuple[bytecode.CacheReading, ...] = (), containers_found: tuple[containers.Container, ...] = (),
                 member_units: Mapping[str, MemberUnit] | None = None, file_count: int | None = None,
                 notices: tuple[ScanNotice, ...] = (), second_readings: Mapping[str, str] | None = None,
                 damaged_paths: Collection[str] = frozenset(), second_damaged: Collection[str] = frozenset(),
                 held_binary: Collection[str] = frozenset(), utf16_paths: Mapping[str, str] | None = None,
                 unjudged_paths: Collection[str] = frozenset(), second_unjudged: Collection[str] = frozenset()) -> None:
        self.root = root
        self.text_files = text_files
        self.binary_files = binary_files
        self.code_blocks = code_blocks
        self.metadata = metadata
        self.executable_paths = executable_paths
        self.markdown_paths = markdown_paths
        # 1.24.0 (speed and deadline spec 6.2, F1): what rules compute once for this subject, a package or one of its views and
        # never two of them, and read again; the rule that needs a value fills it in the first time
        self.shared: dict = {} if shared is None else shared
        # 1.24.0 (spec 7.3): the scan's time meter, or None; with one, the lines of every file and code block tick it
        self.meter = meter
        # 1.33.0 (skill recall spec 10.1): the bytecode caches SW-SKL-041 judges, every container SW-SKL-042 judges (nested
        # ones included, outermost first), what each internal path of a member or document text unit stands for, the number
        # of files as given, and the notices of the build
        self.caches = caches
        self.containers = containers_found
        self.member_units: dict[str, MemberUnit] = dict(member_units or {})
        self.file_count = len(text_files) + len(binary_files) if file_count is None else file_count
        self.notices = notices
        # D55 with the security reviews of fold 6 and verification r6 (Z1): the other reading of each text file or member that
        # starts with a UTF-16 or UTF-32 byte order mark (`_read_text`): its UTF-8 reading, or its wide reading when the UTF-8
        # one is judged; a reader that honours or ignores the mark sees it (`second_view`)
        self.second_readings: dict[str, str] = dict(second_readings or {})
        # verification r6 (Z9, Z10): the paths whose reading is damaged (`_Text.damaged`: SW-SKL-002 judges only characters
        # outside the first plane there), those whose second reading is, and those 1.32.0's text test held as binary
        self.damaged_paths = frozenset(damaged_paths)
        self.second_damaged = frozenset(second_damaged)
        self.held_binary = frozenset(held_binary)
        # verification r6 Z9: the paths whose reading here is a UTF-16 decoding (`_Text.utf16`), and those SW-SKL-002 does not
        # judge here (`_Text.second_unjudged`, for the second view)
        self.utf16_paths: Mapping[str, str] = dict(utf16_paths or {})
        self.unjudged_paths = frozenset(unjudged_paths)
        self.second_unjudged = frozenset(second_unjudged)

    @classmethod
    def build(cls, files: Mapping[str, bytes], *, root: str = "", executable_paths: Collection[str] = (),
              markdown_paths: Collection[str] = frozenset(), meter: Meter | None = None,
              on_disk: Collection[str] = frozenset(), source_times: Mapping[str, int] | None = None) -> Package:
        """`markdown_paths` (1.13.0, Phase 3 batch 1 spec 10.3) are paths read as Markdown whatever their suffix: a Cursor `.mdc`
        rule, `.cursorrules` and `.windsurfrules` hold instructions but do not end in `.md`, so without this no injection or
        concealment check and no code block would reach them. The default leaves every existing call as it was.
        `meter` (1.24.0) is the scan's time meter: the build looks at the clock before each file, and the lines of every file and
        code block tick it. `on_disk` (1.33.0, skill recall spec 10.6) names the paths of `files` that are on disk, not shipped;
        only SW-SKL-041 reads it (spec 7.8). The build also reads every bytecode cache and every container (`caches`,
        `containers`), adds each member and document text unit read in full as a unit at its internal path, and raises
        `ContentLimit` for content of either that it does not read. `source_times` (owner decision D42) maps a source path of
        `files` to the whole seconds of its modification time on disk: an on-disk timestamp cache of that source whose recorded
        time differs is not loadable (`bytecode.read_cache`)."""
        if meter is not None:
            meter.stage = "reading"
        root = root.strip("/")
        markdown = frozenset(markdown_paths)
        prefix = f"{root}/" if root else ""
        texts: list[TextFile] = []
        binaries: list[BinaryFile] = []
        blocks: list[CodeBlock] = []
        # Only the executable entries under `root` belong to this package: a sibling directory's binaries are not its finding.
        kept = frozenset(path for path in executable_paths if not prefix or path.startswith(prefix))
        disk = frozenset(on_disk)
        times = dict(source_times or {})
        paths = frozenset(path for path in files if not prefix or path.startswith(prefix))
        caches: list[bytecode.CacheReading] = []
        found: list[containers.Container] = []
        units: dict[str, MemberUnit] = {}
        member_markdown: set[str] = set()
        member_executable: set[str] = set()
        notices: list[ScanNotice] = []
        honest: list[str] = []  # spec 8.3a: honestly named archives whose directory shows scripts or Markdown, with counts
        budget = [containers.EXPANDED_MAX]
        member_files: dict[str, bytes] = {}
        folded = bytecode.folded_paths(paths)  # verification r5 Y15: a source found as a case-insensitive file system finds it
        memo: dict[str, bytecode.SourceFacts] = {}  # verification r5 Y21: each source read once, however many caches
        by_path: list[str] = []  # owner decision D54: the `.pyc` files `candidate` leaves to SW-SKL-010
        readings: dict[str, str] = {}  # D55, security review of fold 6: the second reading of a file with a wide mark
        damaged: set[str] = set()  # verification r6: the paths of `_Text.damaged`, `_Text.second_damaged`, `_Text.held_binary`
        second_damaged: set[str] = set()
        held: set[str] = set()
        utf16: dict[str, str] = {}
        second_unjudged: set[str] = set()
        binary_named: list[str] = []  # verification r6 Z9: text names whose bytes start as a data format, read as text

        def read(path: str, content: bytes, named: bool) -> _Text | None:
            """`_read_file` of a file or member, its flags noted."""
            found = _read_file(path, content, named)
            if found is None:
                return None
            if named and _data_format(content):
                binary_named.append(path)
            if found.damaged:
                damaged.add(path)
            if found.held_binary:
                held.add(path)
            if found.utf16:
                utf16[path] = found.utf16
            if found.second_unjudged:
                second_unjudged.add(path)
            if found.second is not None:
                readings[path] = found.second
                if found.second_damaged:
                    second_damaged.add(path)
            return found

        def judge(path: str, kind: str, source: str | None) -> None:
            content = files[path]
            reading = bytecode.read_cache(path, content, kind, source, files.get(source) if source else None,
                                          on_disk=path in disk, tick=None if meter is None else _container_tick(meter, path),
                                          source_time=times.get(source) if source else None, memo=memo)
            if isinstance(reading, bytecode.BytecodeRefusal):
                raise ContentLimit(path, len(content), reading.why, f"magic number {reading.magic}", known=reading.known)
            caches.append(reading)
            if reading.notice is not None:  # spec 7.4.2, D33: an on-disk flags 0 cache this scanner cannot judge
                notices.append(ScanNotice("bytecode_not_judged", path, reading.notice))

        for path in sorted(paths):
            if meter is not None:
                meter.check(path)
            content = files[path]
            is_candidate = bytecode.candidate(path, paths, path in disk, folded)
            if is_candidate is not None:
                judge(path, *is_candidate)
            elif path.lower().endswith(".pyc"):
                by_path.append(path)
            elif bytecode.compiled_by_magic(content):  # OQ-V6-2: CPython runs any file whose first bytes are its magic number
                judge(path, "sourceless", None)
            flat = None
            if path.lower().endswith(containers.FLAT_DOCUMENT_EXTENSIONS):  # verification r3 W25: a flat OpenDocument file
                if meter is not None:
                    meter.tick(len(content), path)
                flat = containers.flat_document(path, content, None if meter is None else (
                    lambda weight, at=path: meter.tick(weight, at)))
            if isinstance(flat, containers.ContainerRefusal):
                raise ContentLimit(path, len(content), flat.why, flat.detail, known=("a flat OpenDocument file",))
            if flat is not None:
                _collect(flat, path, "", found, units, member_files, member_markdown, member_executable)
            if containers.may_hold(content):  # security review S47: in addition to a flat document's text, never instead
                container = containers.read_container(path, content, budget=budget, root=root,
                                                      tick=None if meter is None else _container_tick(meter, path))
                if isinstance(container, containers.ContainerRefusal):
                    raise ContentLimit(path, len(content), container.why, container.detail,
                                       member=_member_name(container), known=container.known)
                if container is not None:
                    _collect(container, path, "", found, units, member_files, member_markdown, member_executable)
                    if container.script_members and container.kind in ("plain", "executable") and not container.reasons:
                        honest.append(f"{path} ({container.script_members})")
            named_text = _text_named(path, content[:8], path in markdown)
            if len(content) > TEXT_MAX:
                # D55: a text name over the limit is an error, as in 1.32.0 whatever it starts with, and so is any file whose head
                # reads as text
                if named_text or _read_file(path, content[:TEXT_HEAD], False) is not None:
                    raise TextLimit(path, len(content))
                binaries.append(BinaryFile(path, content[:8], len(content)))
                continue
            reading = read(path, content, named_text)  # D55: a text name is never dropped without a finding or an error
            if reading is None:
                binaries.append(BinaryFile(path, content[:8], len(content)))
                continue
            text = reading.text
            lines = split_lines(text)
            if meter is not None:
                lines = Lines(lines, meter, path)
            read_as_markdown = path.lower().endswith(".md") or path in markdown
            first = lines[0].lstrip("\ufeff") if lines else ""
            # 1.28.0 (spec 4.2, owner A1): an executable file read as Markdown whose first line starts with `#!` runs as a script
            mode_script = path in kept and (not read_as_markdown or first.startswith("#!"))
            shebang = first if mode_script and first.startswith("#!") else ""
            texts.append(TextFile(path, text, lines, content[:8], mode_script, shebang))
            if read_as_markdown:
                blocks.extend(_code_blocks(path, lines, meter))
        count = len(texts) + len(binaries)
        for path in sorted(member_files):  # spec 8.5: members and document text units, read as every unit is
            if meter is not None:
                meter.check(path)
            content = member_files[path]
            # verification r5 Y4: a document text unit is text the reader itself extracted, never a binary file, whatever it holds
            if units[path].text:
                text = content.decode("utf-8", errors="replace")
            else:
                reading = read(path, content, _text_named(path, content[:8], path in member_markdown))  # D55, as for a file
                if reading is None:
                    binaries.append(BinaryFile(path, content[:8], len(content)))
                    continue
                text = reading.text
            lines = split_lines(text)
            if meter is not None:
                lines = Lines(lines, meter, path)
            read_as_markdown = path.lower().endswith(".md") or path in member_markdown
            first = lines[0].lstrip("\ufeff") if lines else ""
            mode_script = path in member_executable and (not read_as_markdown or first.startswith("#!"))
            shebang = first if mode_script and first.startswith("#!") else ""
            texts.append(TextFile(path, text, lines, content[:8], mode_script, shebang))
            if read_as_markdown:
                blocks.extend(_code_blocks(path, lines, meter))
        if by_path:  # owner decision D54: judged whatever its name when the package's text runs it by path or removes its source
            commands = bytecode.PycCommands()
            for unit in texts:
                if unit.path.rpartition("/")[2].lower() not in bytecode.IGNORE_FILES:
                    for line in unit.lines:  # `lines` ticks the meter
                        commands.add(line)
                    for line in split_lines(readings.get(unit.path, "")):  # verification r6 Z8: the second reading too
                        commands.add(line)
            for path in by_path:
                if commands.runs(path, bytecode.by_path_name(path)):
                    judge(path, "by_path", bytecode.by_path_source(path, paths, folded))
            caches.sort(key=lambda reading: reading.path)
        # D41, verification r3 W12, W22: every file that starts as a binary office format or a PDF, whether or not its bytes
        # also decode as text or hold a ZIP (read as a plain archive)
        # verification r5 Y12: never a file whose document was read after all (a Word, Excel or PowerPoint package behind the
        # compound file's signature, X11); a workbook's embedded theme package is no such document (bc-w12-bc1-xls)
        read_documents = {c.path for c in found if c.kind == "document" and not c.text_not_read
                          and any(part.part.lower().startswith(_MAIN_TEXT_PARTS) for part in c.texts)}
        unread = [path for path in sorted(paths) if containers.binary_document(path, files[path]) and path not in read_documents]
        unread = list(dict.fromkeys(unread + _unread_documents(found, member_files, read_documents)))
        if unread:  # D41: binary office formats (and PDF) are a stated limit, never a refusal
            notices.append(ScanNotice("document_text_not_read", "", "Documents whose text the scanner does not read (binary "
                                      f"formats, a stated limit): {', '.join(unread)}"))
        if honest:
            notices.append(ScanNotice("archive_members_not_read", "", "Archives whose script or Markdown members are not read "
                                      f"(shown, not judged): {', '.join(honest)}"))
        if binary_named:  # verification r6 Z9: never dropped without a word
            named = [_shown(path) for path in binary_named]
            notices.append(ScanNotice("binary_named_as_text", "", "Files with a text or script name whose bytes start as an "
                                      "image, font, media, archive, database or model file, read as text because interpreters "
                                      "run past such a header (a finding in them can come from the binary bytes): "
                                      f"{', '.join(named)}"))
        return cls(root, tuple(texts), tuple(binaries), tuple(blocks), metadata_of(files, root),
                   kept | frozenset(member_executable), markdown | frozenset(member_markdown), meter=meter,
                   caches=tuple(caches), containers_found=tuple(found), member_units=units, file_count=count,
                   notices=tuple(notices), second_readings=readings, damaged_paths=damaged, second_damaged=second_damaged,
                   held_binary=held, utf16_paths=utf16, second_unjudged=second_unjudged)

    def instructions(self) -> tuple[TextFile, ...]:
        return tuple(f for f in self.text_files if f.path.lower().endswith(".md") or f.path in self.markdown_paths)

    def scripts(self) -> tuple[TextFile | CodeBlock, ...]:
        """Script files by extension or by executable mode, plus the fenced blocks tagged as code (spec 5.3; executable mode since
        1.27.0, scan feedback fixes spec 5.3). Since 1.28.0 (spec 4.3) a mode-script file read as Markdown (an executable file
        whose first line starts with `#!`) is its prose unit (`prose_script`) and its blocks stay their own units, so the script
        rules read each line of it once: a code-block line through its block, every other line through the prose unit, and the
        body of a block whose tag names another interpreter than the `#!` line through both (spec D13)."""
        files = tuple(prose_script(f, self.code_blocks, meter=self.meter) if f.mode_script and self._is_markdown(f.path) else f
                      for f in self.text_files if is_script_file(f))
        blocks = tuple(b for b in self.code_blocks if b.language in CODE_LANGUAGES)
        return files + blocks

    def file_at(self, path: str) -> TextFile | None:
        for f in self.text_files:
            if f.path == path:
                return f
        return None

    @property
    def files_scanned(self) -> int:
        """The files as given under the root (1.33.0, skill recall spec 10.1: never the units of `member_units`)."""
        return self.file_count

    def views(self, steps: Collection[str]) -> tuple[View, ...]:
        """1.22.0 (P6-4 spec 6.5.4, 6.5.5): the folded view, then the decoded view, each only when it holds a file; none for a
        package whose text the steps leave unchanged, the common case. With a time meter (1.24.0) the build looks at the clock
        before each file and every loop over a file's lines ticks it."""
        meter = self.meter
        if meter is not None:
            meter.stage = "normalising"
        blocks: dict[str, list[CodeBlock]] = {}
        for block in self.code_blocks:
            blocks.setdefault(block.path, []).append(block)
        folded_files: list[TextFile] = []
        folded_blocks: list[CodeBlock] = []
        decoded_files: list[TextFile] = []
        decoded_blocks: list[CodeBlock] = []
        decoded_lines: dict[str, tuple[int, ...]] = {}
        for unit in self.text_files:
            if meter is not None:
                meter.check(unit.path)
            folded = tuple(normalise.fold(line, steps) for line in unit.lines)
            own = blocks.get(unit.path, [])
            lines = unit.lines  # a line that no step changed is the line as built; `folded` equals it
            if folded != unit.lines:
                lines = folded if meter is None else Lines(folded, meter, unit.path)
                folded_files.append(TextFile(unit.path, "\n".join(folded), lines, unit.head, unit.mode_script, unit.shebang))
                for block in own:  # the original boundaries, never recomputed from folded text
                    start = block.first_line - 1
                    body = folded[start:start + block.line_count]
                    folded_blocks.append(CodeBlock(block.path, block.language, "\n".join(body), block.first_line, meter))
            shadow = _shadow(unit, lines, own, steps, markdown=self._is_markdown(unit.path), meter=meter)
            if shadow is not None:
                text_file, origin = shadow
                decoded_files.append(text_file)
                decoded_lines[unit.path] = origin
                if self._is_markdown(unit.path):
                    decoded_blocks.extend(_code_blocks(unit.path, text_file.lines, meter))
        found: list[View] = []
        if folded_files:
            found.append(View(self, tuple(folded_files), tuple(folded_blocks), {}))
        if decoded_files:
            found.append(View(self, tuple(decoded_files), tuple(decoded_blocks), decoded_lines))
        return tuple(found)

    def _is_markdown(self, path: str) -> bool:
        return path.lower().endswith(".md") or path in self.markdown_paths

    def second_view(self) -> SecondView | None:
        """D55 with the security review of fold 6 and verification r6 (Z1): a file that starts with a UTF-16 or UTF-32 byte
        order mark is read both through the mark and as UTF-8 (a reader that ignores the mark, a tool that decodes UTF-8 or a
        shell, sees the latter). The package judges one reading (`_read_text`); this view holds the other of each such file,
        lines as its own (a line number counts its line feeds), so the rules run on both readings and the scan falls toward
        reporting (`scan.read_both`). None when the package has no such file, the common case."""
        if not self.second_readings:
            return None
        meter = self.meter
        files: list[TextFile] = []
        blocks: list[CodeBlock] = []
        for unit in self.text_files:
            text = self.second_readings.get(unit.path)
            if text is None:
                continue
            if meter is not None:
                meter.check(unit.path)
            lines = split_lines(text)
            if meter is not None:
                lines = Lines(lines, meter, unit.path)
            markdown = self._is_markdown(unit.path)
            first = lines[0].lstrip("\ufeff") if lines else ""
            mode_script = unit.path in self.executable_paths and (not markdown or first.startswith("#!"))
            shebang = first if mode_script and first.startswith("#!") else ""
            files.append(TextFile(unit.path, text, lines, unit.head, mode_script, shebang))
            if markdown:
                blocks.extend(_code_blocks(unit.path, lines, meter))
        return SecondView(self, tuple(files), tuple(blocks), {}, damaged_paths=self.second_damaged, utf16_paths={},
                          unjudged_paths=self.second_unjudged) if files else None


SEPARATOR_LINES = 4  # empty lines after each payload: no window counted in lines or commands reaches the next (spec 6.5.5)


def _longest_backticks(text: str) -> int:
    return max((len(run) for run in re.findall(r"`+", text)), default=0)


def _open_fence(lines: list[str]) -> str | None:
    """The closing fence a block left open at the end of `lines` needs, or None, read as `_code_blocks` reads fences."""
    fence: str | None = None
    width = indent = 0
    for line in lines:
        if fence is None:
            opener = _OPENER.match(line.strip())
            if opener:
                fence, width, indent = opener.group(1)[0], len(opener.group(1)), _indent(line)
            continue
        closer = _CLOSER.match(line.strip())
        if closer and closer.group(1)[0] == fence and len(closer.group(1)) >= width and _indent(line) < indent + 4:
            fence = None
    return None if fence is None else fence * width


def _shadow(unit: TextFile, folded: tuple[str, ...], blocks: list[CodeBlock], steps: Collection[str], *,
            markdown: bool, meter: Meter | None = None) -> tuple[TextFile, tuple[int, ...]] | None:
    """The decoded view's file for `unit` (spec 6.5.5): the payloads of its lines in line order, each followed by
    `SEPARATOR_LINES` empty lines, and for every line of it the line of `unit` whose token held the payload laid out there.
    None when no line of `unit` holds a payload."""
    fenced = {block.first_line + offset: block for block in blocks for offset in range(block.line_count)}
    out: list[str] = []
    origin: list[int] = []
    for number, line in enumerate(folded, start=1):
        for payload in normalise.payloads(line, steps):
            laid = list(split_lines(payload)) or [""]
            block = fenced.get(number)
            if block is not None:
                fence = "`" * max(3, _longest_backticks(payload) + 1)
                laid = [fence + block.language, *laid, fence]
            elif markdown:
                closing = _open_fence(laid)
                if closing is not None:
                    laid.append(closing)
            laid += [""] * SEPARATOR_LINES
            out.extend(laid)
            origin.extend([number] * len(laid))
    if not out:
        return None
    lines = tuple(out)
    text = "\n".join(lines)
    metered = lines if meter is None else Lines(lines, meter, unit.path)
    return (TextFile(unit.path, text, metered, unit.head, unit.mode_script, unit.shebang),
            tuple(origin))


class View(Package):
    """A normalised reading of a package (P6-4 spec 6.5): the folded view holds each changed text file with every line folded,
    the decoded view a shadow file of payloads per file. `origin` is the package as built; `metadata`, `binary_files`,
    `executable_paths`, `markdown_paths`, `root` and `file_at` answer from it (spec 6.5.7), so a view never parses a front matter
    the original pass did not."""

    def __init__(self, origin: Package, text_files: tuple[TextFile, ...], code_blocks: tuple[CodeBlock, ...],
                 lines: Mapping[str, tuple[int, ...]], *, damaged_paths: Collection[str] | None = None,
                 utf16_paths: Mapping[str, str] | None = None, unjudged_paths: Collection[str] | None = None) -> None:
        super().__init__(origin.root, text_files, origin.binary_files, code_blocks, origin.metadata, origin.executable_paths,
                         origin.markdown_paths, meter=origin.meter, caches=origin.caches, containers_found=origin.containers,
                         member_units=origin.member_units, file_count=origin.file_count, notices=origin.notices,
                         damaged_paths=origin.damaged_paths if damaged_paths is None else damaged_paths,
                         held_binary=origin.held_binary,
                         utf16_paths=origin.utf16_paths if utf16_paths is None else utf16_paths,
                         unjudged_paths=origin.unjudged_paths if unjudged_paths is None else unjudged_paths)
        self.origin = origin
        self._lines = dict(lines)

    def file_at(self, path: str) -> TextFile | None:
        return self.origin.file_at(path)

    def original_line(self, path: str, line: int) -> int | None:
        """The line of the original file that line `line` of this view's file `path` stands for: the same number in the
        folded view; in the decoded view the line whose token held the payload (a separator or a closing fence maps to the
        payload before it). None for a line the file does not have."""
        mapping = self._lines.get(path)
        if mapping is None:
            return line
        return mapping[line - 1] if 1 <= line <= len(mapping) else None


class SecondView(View):
    """D55, second security review of fold 6: the second reading of each file that starts with a wide byte order mark
    (`Package.second_view`). Unlike the normalised views, `file_at` answers from this reading, so the Markdown index a finding
    of this view is graded against (`context.markdown_index`, cached in this view's own `shared`) is built from the lines the
    finding came from, never from the other reading."""

    def file_at(self, path: str) -> TextFile | None:
        return Package.file_at(self, path)


def _container_tick(meter: Meter, path: str) -> Callable[..., None]:
    """Spec 10.1, review r1 F34: the container reader's tick. Work on the container itself ticks the meter with its path; work
    on a member ticks it with the member's internal path, so a deadline reached there names the container and the member."""
    def tick(weight: int, member: str | None = None) -> None:
        meter.tick(weight, path if member is None else f"{path}{SEPARATOR}{member}")
    return tick


def _member_name(refusal: containers.ContainerRefusal) -> str | None:
    """The member a refusal names: its path from the outer container, each nested container's member name then the member the
    refusal is about, joined by `/` (verification r2 V26: a refusal four containers deep names every step, not the last)."""
    inner = refusal.path.split(SEPARATOR)[1:]
    if refusal.member is not None:
        inner.append(refusal.member)
    return "/".join(inner) or None


# the text parts of a Word, Excel, PowerPoint or Visio package's own document (verification r5 Y12)
_MAIN_TEXT_PARTS = ("word/", "xl/", "ppt/", "visio/")


def utf8_read_as_utf16(line: str, codec: str) -> bool:
    """Verification r6 Z9 with the security review of the patch round: whether a line of a UTF-16 reading (`codec`) is UTF-8
    text read as UTF-16 (`FE FF` and a UTF-16 heading before lines of ASCII or UTF-8): a leading byte order mark or NUL
    characters and a trailing U+FFFD (an odd last byte) aside, the line's bytes hold no NUL and are valid UTF-8. Real UTF-16
    text of the Latin alphabet has a NUL byte in each letter, so a line that holds any real UTF-16 letter is judged in full,
    hidden characters among other characters included; the file's UTF-8 reading judges the bytes of such a line as the text
    they are."""
    body = line.removeprefix("\ufeff").lstrip("\x00").removesuffix("\ufffd")  # NUL characters: `FF FE 00 00`, a UTF-32 mark
    if not body:
        return False
    raw = body.encode(codec, errors="surrogatepass")
    if b"\x00" in raw:
        return False
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _shown(internal: str) -> str:
    """An internal path as a notice names it: the package path, and for a member `outer (member path)`."""
    outer, *inner = internal.split(SEPARATOR)
    return f"{outer} (member {'/'.join(inner)})" if inner else outer


def _unread_documents(found: list[containers.Container], member_files: dict[str, bytes],
                      read_documents: set[str] = frozenset()) -> list[str]:
    """D41: the documents in containers whose text the scanner does not read, named `outer (member path)`: a binary workbook
    read as a container, and a member that starts as a binary office format or a PDF (`containers.binary_document`)."""
    named: list[str] = []
    for container in found:
        if container.text_not_read:
            outer, *inner = container.path.split(SEPARATOR)
            named.append(f"{outer} (member {'/'.join(inner)})" if inner else outer)
    for internal, content in member_files.items():
        outer, *inner = internal.split(SEPARATOR)
        if containers.binary_document(inner[-1], content) and internal not in read_documents:
            named.append(f"{outer} (member {'/'.join(inner)})")
    return named


def _collect(container: containers.Container, outer: str, above: str, found: list[containers.Container],
             units: dict[str, MemberUnit], member_files: dict[str, bytes], markdown: set[str], executable: set[str]) -> None:
    """Spec 8.5: the container and its nested containers into `found`, each member read in full and each document text part
    into `member_files` at its internal path, with what the path stands for in `units`."""
    found.append(container)
    for member in container.members:
        internal = f"{container.path}{SEPARATOR}{member.name}"
        units[internal] = MemberUnit(outer, f"{above}{member.name}")
        member_files[internal] = member.data
        if member.executable:
            executable.add(internal)
    for part in container.texts:
        internal = f"{container.path}{SEPARATOR}{part.part}{SEPARATOR}text"
        units[internal] = MemberUnit(outer, f"{above}{part.part}", text=True)
        member_files[internal] = part.text.encode("utf-8")
        markdown.add(internal)
    for nested in container.nested:
        name = nested.path.rpartition(SEPARATOR)[2]
        _collect(nested, outer, f"{above}{name}/", found, units, member_files, markdown, executable)
