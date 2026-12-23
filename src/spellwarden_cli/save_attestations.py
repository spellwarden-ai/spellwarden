"""`scan --save-attestations DIR` (1.45.0): ask Spellwarden for the signed statements of a run's items and store them as files.
It reaches the network through the run's `ApiClient` only (this module imports no network module): `POST
/v1/orgs/{slug}/ci/attestations` with `{"identities": [{"kind", "identity"}]}`, 200 a call and at most 60 calls a run. The answer
is `{"schema": 1, "items": [{"kind", "identity", "admission", "scan"}]}`, each statement the text of its bundle file, `scan` null
when there is none; other members are ignored. `attestation_files` checks each bundle and gives the file its name.

An answer over the client's 2 MiB, or a 413, halves the call. Everything else that goes wrong is a notice, never an error and
never a reason for another exit code: `attestations_not_saved` once for each reason, with the items left out for it, and
`attestation_not_available` for an item the service has no statement for. The two never mix: an item a failure left out is not
said to have none. A file is whole or absent, and nothing that has a statement's file name is ever replaced: not another statement
of the run, not a file the run finds in the directory, not a link."""
from __future__ import annotations

import contextlib
import hashlib
import os
import stat
import tempfile
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import PurePath
from typing import Protocol

from spellwarden_cli import escape, paths
from spellwarden_cli.advisories import in_checkout
from spellwarden_cli.api import ApiError
from spellwarden_cli.attestation_files import InvalidBundle, NamedFile, Wanted, admission_file, scan_file
from spellwarden_cli.report import Notice

IDENTITIES_MAX = 3600  # what the route takes in one call; a run with more goes on in further calls
BATCH = 200  # identities in one call: about 1 MiB of answer, half of what the client reads
CALLS_MAX = 60  # calls in one run, the halved ones included
NOT_AVAILABLE_MAX = 50  # items without a statement that are named; the others are counted
LINKS_MAX = 40  # links followed on the way to the directory: what Linux follows in one path
NOT_AVAILABLE = "Spellwarden has no current attestation for {path}."
NOT_SAVED = "Spellwarden's attestations could not be fetched: {reason}. The scan result does not change."
NOT_OFFERED = "this Spellwarden server does not offer them yet"
NOT_UNDERSTOOD = "the answer was not understood"
TOO_LARGE = "an answer was larger than 2 MiB"
CALLS_SPENT = f"the limit of {CALLS_MAX} calls in one run was reached"


class _Client(Protocol):
    def post(self, path: str, body: dict, *, retry: bool = True) -> dict: ...


class _Unwritable(Exception):
    """The directory or a file in it could not be made or written; the message is the reason."""


def not_saved(reason: str) -> Notice:
    return Notice("attestations_not_saved", "", NOT_SAVED.format(reason=reason))


def not_available(item: str) -> Notice:
    """`item` is a report's item key. The notice has no path: with one, a statement would count it as content of the item that
    the scan did not judge."""
    return Notice("attestation_not_available", "", NOT_AVAILABLE.format(path=item))


def through_a_link(directory: str, root: str, env: Mapping[str, str]) -> str | None:
    """Why nothing may be written to `directory` (as given, from the current directory), None when nothing is against it. It must
    not be a symbolic link, nor be reached through one that lies where a commit of the scanned repository can put files
    (`advisories.in_checkout`): whoever made the commit would choose where the files go. Any other link on the way, such as
    `/tmp` on macOS, is followed one step at a time, so neither `link/..` nor a link to a link is a way around it."""
    given = PurePath(directory)
    names = given.parts[1:] if given.anchor else given.parts
    left = deque((name, os.path.join(given.anchor, *names[:number])) for number, name in enumerate(names, 1))
    place = given.anchor or os.getcwd()
    followed = 0
    while left:
        name, shown = left.popleft()  # `shown`: `directory` as given, up to the part this name comes from
        step = os.path.dirname(place) if name == ".." else os.path.join(place, name)
        if name == ".." or not os.path.islink(step):
            place = step
            continue
        if not left:
            return f"the directory {directory} is a symbolic link"
        if in_checkout(place, root, env):
            return f"the directory {directory} is reached through the symbolic link {shown}"
        followed += 1
        if followed > LINKS_MAX:
            return f"the directory {directory} is reached through too many symbolic links"
        target = PurePath(os.readlink(step))
        left.extendleft((part, shown) for part in reversed(target.parts[1:] if target.anchor else target.parts))
        place = target.anchor or place
    return None


def _entries(answer: object) -> dict[tuple[str, str], dict] | None:
    """The entries of `answer` by kind and identity, the first of each; None when it is not an answer of this route. The caller
    looks up what it asked for, so an entry nobody asked for is never read."""
    if not isinstance(answer, dict) or answer.get("schema") != 1 or answer["schema"] is True:
        return None
    if not isinstance(answer.get("items"), list):
        return None
    found: dict[tuple[str, str], dict] = {}
    for entry in answer["items"]:
        if not isinstance(entry, dict):
            continue
        kind, identity = entry.get("kind"), entry.get("identity")
        if isinstance(kind, str) and isinstance(identity, str):
            found.setdefault((kind, identity), entry)
    return found


def _failure(error: ApiError) -> str:
    if error.status == 404 and error.code == "connected_unavailable":  # the route is not there; another 404 says what is missing
        return NOT_OFFERED
    return error.message.rstrip().removesuffix(".") or error.code


def _holds(target: str, content: bytes) -> bool:
    """Whether `target` is a regular file, not a link to one, with exactly these bytes."""
    try:
        there = os.lstat(target)
        if not stat.S_ISREG(there.st_mode) or there.st_size != len(content):
            return False
        with open(target, "rb") as file:
            return file.read(len(content) + 1) == content
    except OSError:
        return False


def _create(directory: str, name: str, content: bytes) -> bool:
    """Make the file `name` in `directory`, whole or not at all, in the place of nothing. True when the file is there with these
    bytes, also when it was there before; False when anything else has the name, which stays as it is. Raises `OSError` or
    `ValueError` when it cannot be written."""
    target = os.path.join(directory, name)
    if os.path.lexists(target):
        return _holds(target, content)
    os.makedirs(directory, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(dir=directory, prefix=".spellwarden-", delete=False)
    try:
        with handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        paths.readable_by_others(handle.name)
        try:
            os.link(handle.name, target)  # unlike a rename, it fails when something has the name by now
            return True
        except FileExistsError:
            return _holds(target, content)
        except OSError:  # a file system without hard links
            return _create_exclusively(target, content)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(handle.name)


def _create_exclusively(target: str, content: bytes) -> bool:
    """`_create` where no hard link can be made: the name is taken first, then the file is written, and removed if that fails."""
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
    except FileExistsError:
        return _holds(target, content)
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(content)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(target)
        raise
    return True


class _Saved:
    """What one run saved and what it could not: file names, counts and item keys, never an answer."""

    def __init__(self, org: str, directory: str) -> None:
        self._org = org
        self._directory = directory
        self.files: dict[str, str] = {}  # the name of each file saved (or found with the same content) to its SHA-256
        self.answered = False  # the service gave at least one answer that was understood
        self.missing: set[str] = set()  # the items it has no statement for
        self._left: dict[str, set[str]] = {}  # why items were left out, in the order met, to those items
        self._invalid = 0
        self._no_scan = 0  # admissions saved without the scan statement they name, because the answer did not hold it
        self._same_name = 0
        self._first_same_name = ""
        self._taken = 0
        self._first_taken = ""

    def leave(self, reason: str, *batches: Iterable[Wanted]) -> None:
        self._left.setdefault(reason, set()).update(key for batch in batches for one in batch for key in one.items)

    def keep(self, batch: Sequence[Wanted], entries: Mapping[tuple[str, str], dict]) -> None:
        """Write what an answer holds for `batch`. Raises `_Unwritable` when a file could not be written, with what the answer
        still held recorded as left out for that reason."""
        self.answered = True
        # an entry without an admission says what no entry says: there is no current statement
        held = [one for one in batch if entries.get((one.kind, one.identity), {}).get("admission") is not None]
        self.missing.update(key for one in batch if one not in held for key in one.items)
        for position, one in enumerate(held):
            try:
                self._keep_one(one, entries[one.kind, one.identity])
            except _Unwritable as failure:
                self.leave(str(failure), held[position:])
                raise

    def _keep_one(self, asked: Wanted, entry: Mapping[str, object]) -> None:
        """The admission, then the scan statement it names. A scan statement next to an admission that is not valid is nothing
        anyone vouched for, so it is not looked at."""
        try:
            admission, scan_id = admission_file(entry.get("admission"), asked, self._org)
        except InvalidBundle:
            self._invalid += 1
            return
        self._write(admission)
        if entry.get("scan") is None:
            self._no_scan += scan_id is not None
            return
        try:
            scan = scan_file(entry["scan"], scan_id)
        except InvalidBundle:
            self._invalid += 1
            return
        self._write(scan)

    def _write(self, file: NamedFile) -> None:
        digest = hashlib.sha256(file.content).hexdigest()
        written = self.files.get(file.name)
        if written is None:
            try:
                saved = _create(self._directory, file.name, file.content)
            except (OSError, ValueError) as error:  # ValueError: a path no system takes, such as one with a NUL
                why = getattr(error, "strerror", None) or type(error).__name__
                raise _Unwritable(f"the directory {self._directory} could not be written ({why})") from None
            if saved:
                self.files[file.name] = digest
            else:  # what this run did not write is not its to replace
                self._taken += 1
                self._first_taken = self._first_taken or file.name
        elif written != digest:  # the name holds the first subject's digest only, which two statements can share
            self._same_name += 1
            self._first_same_name = self._first_same_name or file.name

    def notices(self) -> list[Notice]:
        reasons = [reason + self._count(len(items)) for reason, items in self._left.items()]
        if self._invalid:
            reasons.append(f"{self._invalid} of the answered attestations {'was' if self._invalid == 1 else 'were'} not valid")
        if self._no_scan:
            reasons.append(f"{self._no_scan} scan attestation{'' if self._no_scan == 1 else 's'} named by a saved admission "
                           f"{'was' if self._no_scan == 1 else 'were'} not in the answer")
        if self._same_name == 1:
            reasons.append(f"1 attestation was not written because another has its file name ({self._first_same_name})")
        elif self._same_name:
            reasons.append(f"{self._same_name} attestations were not written because others have their file names (the first is "
                           f"{self._first_same_name})")
        if self._taken == 1:
            reasons.append("1 attestation was not written because its file name is already taken in the directory "
                           f"({self._first_taken})")
        elif self._taken:
            reasons.append(f"{self._taken} attestations were not written because their file names are already taken in the "
                           f"directory (the first is {self._first_taken})")
        missing = sorted(self.missing)
        said = [not_available(item) for item in missing[:NOT_AVAILABLE_MAX]]
        rest = len(missing) - len(said)
        if rest:
            # a report sorts its notices by their words, so this one can stand between the named items: it says what it counts
            said.append(not_available(f"{rest} other item{', which is' if rest == 1 else 's, which are'} not named"))
        return [*map(not_saved, reasons), *said]

    def _count(self, left: int) -> str:
        """How many items a reason left out, when others were answered; without any answer the reason says it all."""
        if not self.answered or not left:
            return ""
        return f"; {left} item{' was' if left == 1 else 's were'} left out"


def save(client: _Client, org: str, asked: Sequence[Wanted], unaskable: Sequence[str], directory: str, *,
         log: Callable[[str], None]) -> list[Notice]:
    """Ask for the statements of `asked`, write those that are what was asked for into `directory`, and return the notices for all
    that was not saved; `unaskable` are the items that have no identity to ask by. The files of a call are written before the next
    call, so a later failure loses nothing. Raises nothing for a failure of the service or of the file system."""
    saved = _Saved(org, directory)
    saved.missing.update(unaskable)
    pending = deque(asked[start:start + BATCH] for start in range(0, len(asked), BATCH))
    calls = 0
    while pending:
        if calls == CALLS_MAX:
            saved.leave(CALLS_SPENT, *pending)
            break
        batch = pending.popleft()
        calls += 1
        try:
            answer = client.post(f"/v1/orgs/{org}/ci/attestations",
                                 {"identities": [{"kind": one.kind, "identity": one.identity} for one in batch]})
        except ApiError as error:
            if error.reason != "too_large" and error.status != 413:  # an outage or a refusal: the rest would meet it too
                saved.leave(_failure(error), batch, *pending)
                break
            if len(batch) == 1:
                saved.leave(TOO_LARGE, batch)
            else:
                middle = len(batch) // 2
                pending.extendleft((batch[middle:], batch[:middle]))
            continue
        except RecursionError:  # the client's JSON reader, on an answer nested thousands of levels deep
            answer = None
        entries = _entries(answer)
        if entries is None:
            saved.leave(NOT_UNDERSTOOD, batch)
            continue
        try:
            saved.keep(batch, entries)
        except _Unwritable as failure:
            saved.leave(str(failure), *pending)
            break
    if saved.files:
        count = len(saved.files)
        log(f"attestations saved: {count} file{'' if count == 1 else 's'} in {escape.terminal(directory)}")
    return saved.notices()


__all__ = ["BATCH", "CALLS_MAX", "IDENTITIES_MAX", "NOT_AVAILABLE", "NOT_AVAILABLE_MAX", "NOT_SAVED", "not_available",
           "not_saved", "save", "through_a_link"]
