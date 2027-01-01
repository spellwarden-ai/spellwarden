"""`scan --follow-references` (2.0.0): what a skill or an instruction file tells the agent to fetch and follow, or to run, is
fetched once, one step deep, and judged by the skill rules.

The addresses come from `spellwarden_scan.references`. They are fetched through `net.Fetcher` (this module imports no network
module): https, public addresses only, no credential sent, at most `BYTES` a file, `MOST` files and `SECONDS` for all of them.
Nothing fetched is written to disk or run, and an address inside a fetched file is not followed. On a pull or merge request
from a fork nothing is fetched, as with `--probe`: whoever opened it chose the addresses.

A finding in a fetched file stands at the line that names the address, with the address as its `member` and the line in the
fetched file as its `member_line`. What another host does or does not send is never the repository's fault: a file that could
not be fetched or judged is a notice, never an error, and the finding about the reference itself stays whatever the file held,
since it can hold something else tomorrow. `lock --follow-references` keeps the hash of each file in the lock's block
`references`, beside `items`."""

from __future__ import annotations

import dataclasses
import hashlib
import queue
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from spellwarden_scan import RuleSet, mask_credentials, references, scan_skill_package
from spellwarden_scan.deadline import Deadline, TimeLimit
from spellwarden_scan.evidence import fingerprint
from spellwarden_scan.frontmatter import FrontmatterLimit
from spellwarden_scan.model import SEVERITY_RANK, Finding, Location
from spellwarden_scan.package import TextLimit
from spellwarden_scan.rules.textparse import ParserUnavailable

from spellwarden_cli import lockread, net
from spellwarden_cli.report import LockState, Notice, ReportFinding

BLOCK = "references"
MOST = 40
BYTES = 2**20
SECONDS = 60.0
PARALLEL = 4
_PAGE = re.compile(rb"\s{0,200}(?:<!--.{0,2000}?-->\s{0,200})?<(?:!doctype\s+html|html|head|body)\b", re.IGNORECASE | re.DOTALL)
_REASONS = {
    "not_https": "it leads to an address that is not https",
    "private_address": "it leads to an address that is not public",
    "too_large": f"the file is larger than {BYTES:,} bytes",
    "too_many_redirects": "it redirects too often",
}


def shown(url: str) -> str:
    """`url` with its credentials masked, each part of the path and each pair of the query on its own: a long path in one piece
    reads like a random token, and so does the commit that pins a file. A sign-in before the host is masked whole."""
    scheme, mark, rest = url.partition("://")
    end = next((at for at, letter in enumerate(rest) if letter in "/?#"), len(rest))
    sign_in, at_sign, _host = rest[:end].rpartition("@")
    if at_sign:
        rest = "***" + rest[len(sign_in) :]
    parts = re.split(r"([/?&#])", scheme + mark + rest)
    return "".join(part if re.fullmatch(r"[/?&#]?|[0-9a-f]{40}", part) else mask_credentials(part) for part in parts)


@dataclasses.dataclass(frozen=True)
class Followed:
    """One reference of one item: `content` is what was fetched, None with the `reason` when it was not."""

    item: str
    reference: references.Reference
    content: bytes | None = None
    reason: str | None = None

    @property
    def shown(self) -> str:
        return shown(self.reference.url)

    @property
    def sha256(self) -> str | None:
        return hashlib.sha256(self.content).hexdigest() if self.content is not None else None


def of_items(found: Any, deadline: Deadline | None = None) -> tuple[list[tuple[str, references.Reference]], list[Notice]]:
    """`(item, reference)` for the skills and the instruction files of a discovery, and a notice for each item whose text was
    not read to its end."""
    listed: list[tuple[str, references.Reference]] = []
    unread: list[Notice] = []

    def add(item: str, texts: Callable[[], dict[str, str]]) -> None:
        if deadline is not None and deadline.clock() >= deadline.at:
            unread.append(Notice("reference_not_judged", item, "what it refers to was not read: the time limit was reached"))
            return
        named = references.find(texts())
        listed.extend((item, reference) for reference in named)
        if len(named) >= references.MOST:
            unread.append(
                Notice(
                    "reference_not_judged", item, f"it names {references.MOST} addresses or more, and the others were not read"
                )
            )

    def of_skill(skill: Any) -> dict[str, str]:
        files = skill.engine_files().items()
        return {skill.as_written(path): data.decode("utf-8", "replace") for path, data in files if b"\0" not in data}

    for skill in found.skills:
        add(skill.path, lambda skill=skill: of_skill(skill))
    for file in found.instruction_files:
        add(file.path, lambda file=file: {file.path: file.content.decode("utf-8", "replace")})
    return listed, unread


def _read(fetcher: Any, address: str) -> tuple[bytes | None, str | None]:
    try:
        answer = fetcher.get(address, max_bytes=BYTES, accept="text/plain, text/markdown, */*;q=0.5")
    except net.FetchError as exc:
        return None, _REASONS.get(exc.code, "it could not be fetched")
    except Exception:  # noqa: BLE001 -- an address of the content must not end the scan
        return None, "it could not be fetched"
    if answer.status != 200:
        return None, f"the host answered {answer.status}"
    if (answer.header("content-type") or "").lower().startswith(("text/html", "application/xhtml")) or _PAGE.match(answer.body):
        return None, "it is a web page and not a text file or a script"
    if b"\0" in answer.body:
        return None, "it is not a text file"
    return answer.body, None


def fetch(
    addresses: Iterable[str], *, make_fetcher: Callable[[], Any], seconds: float
) -> dict[str, tuple[bytes | None, str | None]]:
    """What each address holds, `PARALLEL` at a time. The threads are not waited for past `seconds`: looking up a name has no
    limit of its own."""
    jobs: queue.SimpleQueue = queue.SimpleQueue()
    done: queue.SimpleQueue = queue.SimpleQueue()
    wanted = list(dict.fromkeys(addresses))
    for address in wanted:
        jobs.put(address)
    end = time.monotonic() + seconds

    def work() -> None:
        while time.monotonic() < end:
            try:
                address = jobs.get_nowait()
            except queue.Empty:
                return
            done.put((address, _read(make_fetcher(), address)))

    for _ in range(min(PARALLEL, len(wanted))):
        threading.Thread(target=work, name="references", daemon=True).start()
    got: dict[str, tuple[bytes | None, str | None]] = {}
    while len(got) < len(wanted):
        try:
            address, answer = done.get(timeout=max(0.0, end - time.monotonic()))
        except queue.Empty:
            break
        got[address] = answer
    return {address: got.get(address, (None, "the time for all fetched files was used up")) for address in wanted}


def follow(
    found: Any,
    notices: list[Notice],
    *,
    make_fetcher: Callable[[], Any] = net.Fetcher,
    deadline: Deadline | None = None,
    seconds: float = SECONDS,
) -> list[Followed]:
    """Every reference of the content, fetched or with the reason it was not. One that holds a credential is not fetched."""
    listed, unread = of_items(found, deadline)
    notices.extend(unread)
    listed = [
        (item, ref)
        if ref.problem is not None or shown(ref.url) == ref.url
        else (item, dataclasses.replace(ref, problem="the address holds a credential"))
        for item, ref in listed
    ]
    # 2.3.0: the addresses of what only the setting `dependency_folders` finds come last
    added = {skill.path for skill in found.skills if skill.added} | {
        file.path for file in found.instruction_files if file.path in found.added}
    ordered = sorted(listed, key=lambda row: row[0] in added)
    chosen = list(dict.fromkeys(ref.address for _item, ref in ordered if ref.problem is None))[:MOST]
    if deadline is not None:
        seconds = max(0.0, min(seconds, deadline.at - deadline.clock()))
    got = fetch(chosen, make_fetcher=make_fetcher, seconds=seconds) if chosen else {}
    past = (None, f"a scan follows at most {MOST} addresses")
    return [
        Followed(item, ref, reason=ref.problem) if ref.problem is not None else Followed(item, ref, *got.get(ref.address, past))
        for item, ref in listed
    ]


# what `references.find` knows a line to give a file to
_LANGUAGES = ("sh", "py", "js", "ps1", "pl", "rb", "php")


def _ranks(finding: Finding) -> tuple[int, int]:
    """As a threshold judges it, and as it is shown."""
    return SEVERITY_RANK[finding.fail_severity()], SEVERITY_RANK[finding.severity]


def _judge(
    entry: Followed, rules: RuleSet, deadline: Deadline | None, scan: Mapping[str, Any]
) -> tuple[list[ReportFinding], str | None]:
    """The findings of one fetched file, moved to the line that names it, and why it was not judged to its end. What a reading
    found stays when another part, or the other reading, could not be read.

    The file is read in every way it could be meant: as a text, by its name, and in every language of `_LANGUAGES`. The agent
    can read it or give it to any interpreter, and neither its name, its first line nor the line that names it is proof of
    which. Read in the wrong language an ordinary file gives a few lesser findings, so a reading in a language that the name
    does not say reports from medium up, and from high up for a file of prose. Every one counts when a line of the item runs
    the address: that can only add findings, so nothing the item says takes one away. A line that two readings report is one
    finding, at the more severe of the two."""
    ref, content = entry.reference, entry.content or b""
    name = re.sub(r"[^\w.-]", "_", ref.address.partition("?")[0].rsplit("/", 1)[-1])[-100:] or "file"
    script = references.SCRIPT.search(name) is not None
    readings = [(name, True, "low")]  # the name it is read under, whether as a text, and the least severity that counts
    if script or content.startswith(b"#!"):
        readings.append((name, False, "low"))
    least = "low" if ref.run else "medium" if references.PROSE.search(name) is None else "high"
    readings += [(f"{name}.{ending}", False, least) for ending in _LANGUAGES]
    rows: dict[tuple, ReportFinding] = {}
    reason = None
    for path, as_text, least in readings:
        try:
            result = scan_skill_package(
                {path: content},
                rules,
                root="",
                kind="instructions",
                markdown_paths=frozenset({path}) if as_text else frozenset(),
                executable_paths=frozenset() if as_text else frozenset({path}),
                **scan,
                **({"deadline": deadline} if deadline is not None else {}),
            )
        except TimeLimit:
            reason = "the time limit was reached"
            break
        except (FrontmatterLimit, TextLimit, ParserUnavailable):
            reason = "it is past what the scanner reads of one file"
            continue
        if result.programs_unread or result.org_rules_incomplete:
            reason = "a part of it could not be read"
        for finding in result.findings:
            if SEVERITY_RANK[finding.fail_severity()] > SEVERITY_RANK[least]:
                continue
            key = (finding.rule_id, finding.location.line, finding.evidence)
            before = rows.get(key)
            if before is not None and _ranks(before.finding) <= _ranks(finding):
                continue
            place = Location(ref.path, ref.line, entry.shown, finding.location.line)
            own = fingerprint(finding.rule_id, ref.path, f"{ref.url}\0{finding.fingerprint}")
            if before is not None:
                own = before.finding.fingerprint
            rows[key] = ReportFinding(dataclasses.replace(finding, location=place, fingerprint=own, reviewed=None), entry.item)
    by_line: dict[tuple[str, int | None], list[Finding]] = {}  # by rule and line of the fetched file
    for (rule_id, line, _evidence), row in rows.items():
        by_line.setdefault((rule_id, line), []).append(row.finding)

    def said_in_full(finding: Finding, others: list[Finding]) -> bool:
        """What one reading only marks, while another shows it as more severe and is judged at least as severely."""
        judged, shown = _ranks(finding)
        return any(_ranks(one)[0] <= judged and _ranks(one)[1] < shown for one in others)

    kept = [row for (rule_id, line, _evidence), row in rows.items() if not said_in_full(row.finding, by_line[rule_id, line])]
    return kept, reason


def run_phase(
    followed: list[Followed],
    rules: RuleSet,
    findings: list[ReportFinding],
    notices: list[Notice],
    *,
    deadline: Deadline | None = None,
    scan: Mapping[str, Any] | None = None,
) -> tuple[dict, ...]:
    """Judges what was fetched. Appends the findings and one notice for each file that was not judged, and one for those that
    are not pinned; returns the report's `references` block, one entry per reference."""
    block = []
    loose = 0
    for entry in followed:
        ref, reason, rows = entry.reference, entry.reason, []
        if reason is None:
            rows, reason = _judge(entry, rules, deadline, scan or {})
        findings.extend(rows)
        if reason is not None:
            notices.append(
                Notice(
                    "reference_not_judged", ref.path, f"line {ref.line} refers to {entry.shown}, which was not judged: {reason}"
                )
            )
        elif not ref.pinned:
            loose += 1
        block.append(
            {
                "item": entry.item,
                "path": ref.path,
                "line": ref.line,
                "url": entry.shown,
                "pinned": ref.pinned,
                "status": "judged" if reason is None else "not_judged",
                "reason": reason,
                "sha256": entry.sha256,
                "findings": len(rows),
            }
        )
    if loose:
        many = "1 fetched file is" if loose == 1 else f"{loose} fetched files are"
        notices.append(
            Notice(
                "reference_not_pinned",
                "",
                f"{many} not pinned to a commit, so what this scan judged can change afterwards: "
                "name a commit in the address, or add the file to the skill",
            )
        )
    return tuple(block)


# --- the lock file ------------------------------------------------------------------------------


def _key(entry: Followed) -> tuple[str, str]:
    return entry.item, entry.shown


def stored(lock: Mapping | None) -> dict[tuple[str, str], str] | None:
    """The hashes a lock holds, by item and address; None for a lock without the block, or with one that is not of its form."""
    block = lock.get(BLOCK) if lock is not None else None
    if not isinstance(block, dict):
        return None
    return {
        (item, url): digest
        for item, held in block.items()
        if isinstance(held, dict)
        for url, digest in held.items()
        if isinstance(digest, str)
    }


def lock_block(followed: Iterable[Followed], before: Mapping[tuple[str, str], str] | None) -> dict:
    """What `lock` writes: the hash of each file fetched, and for one that was not fetched the hash the lock held before."""
    block: dict[str, dict[str, str]] = {}
    for entry in followed:
        digest = entry.sha256 or (before or {}).get(_key(entry))
        if digest is not None:
            block.setdefault(entry.item, {})[entry.shown] = digest
    return {item: dict(sorted(held.items())) for item, held in sorted(block.items())}


def against_lock(
    followed: Iterable[Followed], root: str, state: LockState, notices: list[Notice], *, locked: bool, read: Any = None
) -> LockState:
    """The fetched files against the lock: under `--locked` a file that changed makes the lock stale, without it it is a
    notice. A lock that holds none, and a file the lock does not hold, are said and change nothing."""
    try:
        held = stored(lockread.read_lock(root, read))
    except lockread.LockUnreadable:
        return state  # `check_lock` says so under `--locked`
    fetched = [entry for entry in followed if entry.content is not None]
    if held is None:
        if locked and fetched and state.status != "absent":
            notices.append(
                Notice(
                    "reference_not_locked",
                    lockread.LOCK_PATH,
                    "the lock holds no hash of a file on another host: `spellwarden lock --follow-references` adds them",
                )
            )
        return state
    changed = sorted({entry.shown for entry in fetched if _key(entry) in held and held[_key(entry)] != entry.sha256})
    for entry in fetched:
        if _key(entry) not in held:
            notices.append(Notice("reference_not_locked", entry.reference.path, f"the lock holds no hash of {entry.shown}"))
    if not locked:
        notices.extend(
            Notice(
                "reference_changed",
                lockread.LOCK_PATH,
                f"{url} holds something else than when the lock was written; a run with --locked "
                "fails on this, and `spellwarden lock --follow-references` accepts what it holds now",
            )
            for url in changed
        )
        return state
    if not changed:
        return state
    entries = tuple({"kind": "reference", "path": url} for url in changed)
    return dataclasses.replace(state, status="stale", changed=(*state.changed, *entries))
