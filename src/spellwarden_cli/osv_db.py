"""The offline OSV database (engine 1.31.0 spec 5.11): `spellwarden osv download DIR` builds `DIR/osv.sqlite` from Google's
`osv-vulnerabilities` bucket, and `scan --osv-db DIR` reads it with no network.

The download reaches the network through `net.Fetcher.download` only (this module imports no network module): one
`<ecosystem>/all.zip` per ecosystem into a temporary file in DIR, at most 1 GiB, 30 minutes, 60 seconds without a byte. The MD5
the server states in `X-Goog-Hash` must equal the MD5 of the bytes received, the file must open as a zip whose every entry is a
flat `<ID>.json` and reads with its CRC checked, within 2,000,000 entries, 16 MiB an entry and 8 GiB in all. Each entry is
reduced by `osv.parse_record`; one that does not parse is counted and skipped, a withdrawn one is counted and dropped. The
database is written to a temporary file and moved over `osv.sqlite` only when every requested ecosystem succeeded; the
ecosystems not requested are copied from the database already there. On any failure the old database is left as it was and the
command exits 2.

Nothing of OSV enters the wheel or the repository: each user's machine downloads the data from the bucket (README "Known
vulnerabilities" carries the attribution of each source)."""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import zipfile
import zlib
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from spellwarden_scan import osv
from spellwarden_scan.version import __version__

from spellwarden_cli import escape, net

# Python 3.14 reads Zstandard members (its `zipfile` holds `compression.zstd` as `zstd`), and a corrupt one raises its own error,
# which is no other stream error's subclass; up to 3.13 such a member is an unsupported method (`NotImplementedError`)
_ZstdError = getattr(getattr(zipfile, "zstd", None), "ZstdError", zlib.error)

DATABASE = "osv.sqlite"
FORMAT = "1"
ECOSYSTEMS = ("npm", "PyPI")
SOURCE_URL = "https://storage.googleapis.com/osv-vulnerabilities/{}/all.zip"
DOWNLOAD_MAX = 2**30
DOWNLOAD_SECONDS = 30 * 60
IDLE_SECONDS = 60.0
ZIP_MAX_ENTRIES = 2_000_000
ENTRY_MAX = 16 * 2**20
UNCOMPRESSED_MAX = 8 * 2**30
_ENTRY_NAME = re.compile(r"[A-Za-z0-9._:-]+\.json")
_SCHEMA = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE sources (ecosystem TEXT PRIMARY KEY, url TEXT, downloaded_at TEXT, last_modified TEXT, etag TEXT, md5 TEXT, "
    "records INTEGER, withdrawn INTEGER, refused INTEGER)",
    "CREATE TABLE records (ecosystem TEXT, name TEXT, id TEXT, modified TEXT, body BLOB)",
    "CREATE INDEX records_package ON records (ecosystem, name)",
)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fetcher() -> net.Fetcher:
    return net.Fetcher()


# Seams the tests replace: the fetcher of the download and the clock of `downloaded_at`.
FETCHER: Callable[[], object] = _fetcher
NOW: Callable[[], str] = _now


class DownloadFailed(Exception):
    """`osv download` stops: exit 2, the message printed, the old database untouched."""


class OsvDbUnusable(Exception):
    """`--osv-db DIR` names no OSV database of format 1 (the error `osv_db_unusable`, exit 2)."""


@dataclass(frozen=True)
class SourceRow:
    ecosystem: str
    url: str
    downloaded_at: str
    last_modified: str | None
    etag: str | None
    md5: str
    records: int
    withdrawn: int
    refused: int


class _HashingSink:
    """A binary file that the download writes into, and the MD5 of what was written."""

    def __init__(self, handle) -> None:
        self.handle = handle
        self.md5 = hashlib.md5(usedforsecurity=False)

    def write(self, data: bytes) -> int:
        self.md5.update(data)
        return self.handle.write(data)


def stated_md5(header: str | None) -> bytes | None:
    """The MD5 digest among the comma-separated values of `X-Goog-Hash` (`crc32c=...,md5=...`, base64), None when absent or
    not base64."""
    for part in (header or "").split(","):
        name, _, value = part.strip().partition("=")
        if name.strip().lower() == "md5" and value:
            try:
                return base64.b64decode(value.strip(), validate=True)
            except ValueError:
                return None
    return None


def _download(ecosystem: str, directory: Path, fetcher) -> tuple[Path, net.Response, str]:
    url = SOURCE_URL.format(ecosystem)
    handle = tempfile.NamedTemporaryFile(dir=directory, prefix=".osv-download-", suffix=".zip", delete=False)
    path = Path(handle.name)
    try:
        with handle:
            sink = _HashingSink(handle)
            try:
                response = fetcher.download(url, sink, max_bytes=DOWNLOAD_MAX, total_seconds=DOWNLOAD_SECONDS,
                                            idle_seconds=IDLE_SECONDS)
            except net.FetchError as error:
                detail = f": {error.detail}" if error.detail else ""
                raise DownloadFailed(f"{ecosystem}: the download failed ({error.code}{detail})") from None
        if response.status != 200:
            raise DownloadFailed(f"{ecosystem}: the server answered {response.status}, not 200")
        stated = stated_md5(response.header("x-goog-hash"))
        if stated is None:
            raise DownloadFailed(f"{ecosystem}: the server sent no MD5; the download cannot be checked")
        if stated != sink.md5.digest():
            raise DownloadFailed(f"{ecosystem}: the MD5 of the bytes received differs from the one the server stated")
        return path, response, base64.b64encode(stated).decode("ascii")
    except BaseException:
        with contextlib.suppress(OSError):
            path.unlink()
        raise


def _import(ecosystem: str, archive_path: Path, database: sqlite3.Connection) -> tuple[int, int, int]:
    """`(records, withdrawn, refused)` of one `all.zip`, its records inserted into `database`."""
    try:
        archive = zipfile.ZipFile(archive_path)
    except (zipfile.BadZipFile, OSError, ValueError):
        raise DownloadFailed(f"{ecosystem}: the download is not a zip archive") from None
    stored = withdrawn = refused = 0
    total = 0
    with archive:
        entries = archive.infolist()
        if len(entries) > ZIP_MAX_ENTRIES:
            raise DownloadFailed(f"{ecosystem}: the archive holds more than {ZIP_MAX_ENTRIES:,} entries")
        for info in entries:
            if info.is_dir() or _ENTRY_NAME.fullmatch(info.filename) is None:
                raise DownloadFailed(f"{ecosystem}: the archive holds an entry that is not a flat <ID>.json file")
            if info.file_size > ENTRY_MAX:
                raise DownloadFailed(f"{ecosystem}: an entry is larger than {ENTRY_MAX // 2**20} MiB")
            try:
                with archive.open(info) as stream:
                    data = stream.read(ENTRY_MAX + 1)
            except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, EOFError, zlib.error, _ZstdError):
                raise DownloadFailed(f"{ecosystem}: an entry of the archive does not read (damaged or not checked by its CRC)"
                                     ) from None
            total += len(data)
            if len(data) > ENTRY_MAX or total > UNCOMPRESSED_MAX:
                raise DownloadFailed(f"{ecosystem}: the archive is larger than its bounds when uncompressed")
            try:
                record = osv.parse_record(data)
            except osv.OsvRefused:
                refused += 1
                continue
            if record.withdrawn:
                withdrawn += 1
                continue
            body = zlib.compress(json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8"))
            names = {osv.normalise(entry.ecosystem, entry.name) for entry in record.affected if entry.ecosystem == ecosystem}
            database.executemany("INSERT INTO records (ecosystem, name, id, modified, body) VALUES (?, ?, ?, ?, ?)",
                                 [(ecosystem, name, record.id, record.modified, body) for name in sorted(names)])
            stored += 1
    return stored, withdrawn, refused


def build(directory: str | os.PathLike, ecosystems: Sequence[str] = ECOSYSTEMS, *, fetcher=None) -> list[SourceRow]:
    """Downloads each of `ecosystems` and replaces `directory/osv.sqlite` with a database of them plus the other ecosystems the
    existing database holds. Raises `DownloadFailed`; then nothing in `directory` has changed."""
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    fetcher = fetcher if fetcher is not None else FETCHER()
    target = folder / DATABASE
    temporary = folder / f".osv-{secrets.token_hex(8)}.sqlite"
    downloads: list[Path] = []
    rows: list[SourceRow] = []
    try:
        database = sqlite3.connect(temporary)
        try:
            for statement in _SCHEMA:
                database.execute(statement)
            database.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", [("format", FORMAT), ("scanner", __version__)])
            for ecosystem in ecosystems:
                archive, response, md5 = _download(ecosystem, folder, fetcher)
                downloads.append(archive)
                stored, withdrawn, refused = _import(ecosystem, archive, database)
                if not stored:  # review osv m3: a change of the source's format must never make every scan read clean
                    raise DownloadFailed(f"{ecosystem}: the archive holds no record the scanner can use ({refused:,} not "
                                         f"parsed, {withdrawn:,} withdrawn); the source's format may have changed")
                row = SourceRow(ecosystem, SOURCE_URL.format(ecosystem), NOW(), response.header("last-modified"),
                                response.header("etag"), md5, stored, withdrawn, refused)
                database.execute("INSERT INTO sources VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (
                    row.ecosystem, row.url, row.downloaded_at, row.last_modified, row.etag, row.md5, row.records, row.withdrawn,
                    row.refused))
                rows.append(row)
            if target.exists():
                _copy_others(target, database, ecosystems)
            database.commit()
        finally:
            database.close()
        os.replace(temporary, target)
    except DownloadFailed:
        raise
    except (OSError, sqlite3.Error) as error:
        raise DownloadFailed(f"the database could not be written ({type(error).__name__}: {error})") from None
    finally:
        for path in [*downloads, temporary]:
            with contextlib.suppress(OSError):
                path.unlink()
    return rows


def _copy_others(target: Path, database: sqlite3.Connection, ecosystems: Sequence[str]) -> None:
    """The ecosystems of the existing database that this download did not request, copied as they are; an existing file
    that is not a database of format 1 is replaced whole."""
    try:
        old = OsvDatabase.open(target.parent)
    except OsvDbUnusable:
        return
    try:
        for row in old.connection.execute("SELECT * FROM sources"):
            if row[0] in ecosystems:
                continue
            database.execute("INSERT INTO sources VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", tuple(row))
            database.executemany("INSERT INTO records (ecosystem, name, id, modified, body) VALUES (?, ?, ?, ?, ?)",
                                 old.connection.execute("SELECT ecosystem, name, id, modified, body FROM records WHERE "
                                                        "ecosystem = ?", (row[0],)))
    finally:
        old.close()


class OsvDatabase:
    """A database `build` wrote, opened read-only for a scan."""

    def __init__(self, connection: sqlite3.Connection, sources: dict[str, str], refused: dict[str, int] | None = None) -> None:
        self.connection = connection
        self.sources = sources  # ecosystem -> downloaded_at
        self.refused = refused or {}  # ecosystem -> records that did not parse at download (review osv m3)

    @classmethod
    def open(cls, directory: str | os.PathLike) -> OsvDatabase:
        path = Path(directory) / DATABASE
        unusable = f"{directory} holds no OSV database of format {FORMAT}: run `spellwarden osv download {directory}`"
        if not path.is_file():
            raise OsvDbUnusable(unusable)
        try:
            connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        except sqlite3.Error:
            raise OsvDbUnusable(unusable) from None
        try:
            found = connection.execute("SELECT value FROM meta WHERE key = 'format'").fetchone()
            if found is None or found[0] != FORMAT:
                raise sqlite3.DatabaseError("format")
            rows = connection.execute("SELECT ecosystem, downloaded_at, refused FROM sources").fetchall()
        except sqlite3.Error:
            connection.close()
            raise OsvDbUnusable(unusable) from None
        sources = {str(row[0]): str(row[1]) for row in rows}
        return cls(connection, sources, {str(row[0]): row[2] for row in rows if isinstance(row[2], int) and row[2] > 0})

    def records(self, ecosystem: str, name: str) -> list[osv.OsvRecord]:
        """The records stored for one `(ecosystem, normalised name)`. Raises `OsvDbUnusable` for a row that does not read."""
        try:
            rows = self.connection.execute("SELECT body FROM records WHERE ecosystem = ? AND name = ? ORDER BY id",
                                           (ecosystem, name)).fetchall()
            return [osv.OsvRecord.from_dict(json.loads(zlib.decompress(row[0]))) for row in rows]
        except (sqlite3.Error, zlib.error, ValueError, osv.OsvRefused):
            raise OsvDbUnusable("the OSV database holds a record that does not read: run `spellwarden osv download` "
                                "again") from None

    # how a notice names this source (`dependencies.check_files`): its own words, and it adds the age notice of a database
    label = "the database"
    unheld_code = "osv_not_looked_up"
    ages = True
    shortfalls: tuple[str, ...] = ()

    def records_many(self, keys: Collection[tuple[str, str]]) -> dict[tuple[str, str], list[osv.OsvRecord]]:
        """1.34.0 (`dependencies.RecordSource`): `records` for each key of a held ecosystem, in key order; a key of another
        ecosystem is left out (the database was not asked about it). Raises `OsvDbUnusable` as `records` does."""
        return {key: self.records(*key) for key in sorted(keys) if key[0] in self.sources}

    def close(self) -> None:
        self.connection.close()


def add_parser(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("osv", help="Keep an offline copy of the OSV database for `scan --osv-db`.")
    actions = parser.add_subparsers(dest="osv_command", required=True, parser_class=type(parser))
    download = actions.add_parser("download", help="Download the OSV data of npm and PyPI into DIR/osv.sqlite.")
    download.add_argument("directory", metavar="DIR")
    download.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS, dest="ecosystems",
                          help="npm or PyPI; repeatable (default: both)")
    download.set_defaults(handler=cmd_download)


def cmd_download(args: argparse.Namespace) -> int:
    ecosystems = tuple(dict.fromkeys(args.ecosystems or ECOSYSTEMS))
    try:
        rows = build(args.directory, ecosystems)
    except DownloadFailed as error:
        print(f"spellwarden: error: {escape.terminal(str(error))}; the database in {escape.terminal(args.directory)} was not "
              "changed", file=sys.stderr)
        return 2
    for row in rows:
        print(f"{row.ecosystem}: {row.records:,} records, {row.withdrawn:,} withdrawn dropped, {row.refused:,} not parsed, "
              f"downloaded {row.downloaded_at}")
    return 0


__all__ = ["DATABASE", "ECOSYSTEMS", "FORMAT", "DownloadFailed", "OsvDatabase", "OsvDbUnusable", "SourceRow", "add_parser",
           "build", "cmd_download", "stated_md5"]
