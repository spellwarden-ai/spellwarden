"""`scan --save-attestations` (1.45.0): the calls that ask Spellwarden for the statements of a run's items, the files they become
and the notices for whatever was not saved. The service is a double that records each body; the bundles are signed with a key of
the test's own, which nothing here checks. No test opens a socket."""
from __future__ import annotations

import base64
import errno
import functools
import hashlib
import os
from pathlib import Path

import pytest
from attestation_support import SHA_A, SHA_B, TestKey, admission_facts, item, scan_facts, signed_bundle
from fake_api import FakeApi, FakeClock

from spellwarden_cli import api
from spellwarden_cli import save_attestations as saving
from spellwarden_cli.api import ApiError
from spellwarden_cli.attestation_files import Wanted
from spellwarden_scan import attestation as att

PATH = "/v1/orgs/acme/ci/attestations"
SAVED = "Spellwarden's attestations could not be fetched: {}. The scan result does not change."
MISSING = "Spellwarden has no current attestation for {}."
TOO_LARGE = ApiError("connected_unavailable", "the Spellwarden service could not be reached (too_large)", reason="too_large")
OUTAGE = ApiError("connected_unavailable", "the Spellwarden service could not be reached (timeout)", reason="timeout")
NOT_OFFERED = ApiError("connected_unavailable", "Connected mode is not available yet on this server", status=404)


# --- the service and what it answers ---------------------------------------------------------------------------------------

@functools.cache
def key() -> TestKey:
    return TestKey()


def digest_of(number: int) -> str:
    return hashlib.sha256(str(number).encode("ascii")).hexdigest()


def statement_id(seed: str) -> str:
    return "att_" + base64.b32encode(hashlib.sha256(seed.encode("utf-8")).digest()).decode("ascii").lower()[:26]


def skill(digest: str, *items: str) -> Wanted:
    return Wanted("skill", digest, digest, "skill", items or (f"skills/{digest[:12]}",))


def skills(count: int, start: int = 0) -> list[Wanted]:
    return [skill(digest_of(number), f"skills/s{number:05d}") for number in range(start, start + count)]


def admission(asked: Wanted, name: str = "deploy", names_scan: str | None = None, **over) -> str:
    facts = {"scan_statement_id": names_scan, "open_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0}}
    prefix = "mcp-server" if asked.statement_kind == "mcp-server" else "skill"
    fields = {"subject": f"{prefix}:{name}", "digest": asked.digest, "subject_kind": asked.statement_kind, "facts": facts,
              "statement_id": statement_id(f"admission {asked.identity}")}
    return signed_bundle(att.admission_statement(admission_facts(**{**fields, **over})), key()).decode("utf-8")


def skill_scan(asked: Wanted, ident: str, name: str = "deploy") -> str:
    facts = scan_facts([item(f"skill:{name}", asked.digest, name=name)], signer="spellwarden", statement_id=ident,
                       run={"where": "spellwarden"})
    return signed_bundle(att.scan_statement(facts), key()).decode("utf-8")


def server_scan(asked: Wanted, ident: str, tools_digest: str, name: str = "search") -> str:
    probed = item(f"mcp-server:{asked.identity}", tools_digest, kind="mcp-server", name=name, digest_form="spellwarden-tools-v1",
                  identity=asked.identity)
    facts = scan_facts([probed], signer="spellwarden", statement_id=ident, run={"where": "spellwarden"})
    return signed_bundle(att.scan_statement(facts), key()).decode("utf-8")


def entry(asked: Wanted, admitted: object, scan: object = None) -> dict:
    return {"kind": asked.kind, "identity": asked.identity, "admission": admitted, "scan": scan}


def of(*entries: object) -> dict:
    return {"schema": 1, "items": list(entries)}


class Service:
    """The client `save` is given: it records each call and answers with `answer(body)`, which may raise an `ApiError`."""

    def __init__(self, answer) -> None:
        self._answer = answer
        self.calls: list[tuple[str, dict]] = []

    def post(self, path: str, body: dict, *, retry: bool = True) -> dict:  # noqa: ARG002 -- the client's signature
        self.calls.append((path, body))
        return self._answer(body)

    @property
    def sizes(self) -> list[int]:
        return [len(body["identities"]) for _path, body in self.calls]


def in_turn(*steps):
    """An answer function: each call takes the next step (an answer, an error to raise or a function); then empty answers."""
    left = list(steps)

    def answer(body: dict) -> object:
        step = left.pop(0) if left else of()
        if isinstance(step, Exception):
            raise step
        return step(body) if callable(step) else step

    return answer


def holding(*entries: dict):
    """An answer function of a service that holds `entries` and answers those a call asks for."""
    def answer(body: dict) -> dict:
        asked = {(one["kind"], one["identity"]) for one in body["identities"]}
        return of(*(one for one in entries if (one["kind"], one["identity"]) in asked))

    return answer


def save(service, asked, directory, unaskable=()) -> tuple[list[str], list[str], list[str]]:
    """The messages of `attestations_not_saved`, those of `attestation_not_available`, and the lines that were logged."""
    lines: list[str] = []
    notices = saving.save(service, "acme", asked, unaskable, str(directory), log=lines.append)
    assert {notice.path for notice in notices} <= {""}
    assert {notice.code for notice in notices} <= {"attestations_not_saved", "attestation_not_available"}
    return ([notice.message for notice in notices if notice.code == "attestations_not_saved"],
            [notice.message for notice in notices if notice.code == "attestation_not_available"], lines)


def files(directory: Path) -> dict[str, str]:
    return {path.name: path.read_bytes().decode("utf-8") for path in directory.iterdir()} if directory.is_dir() else {}


# --- the request ------------------------------------------------------------------------------------------------------------

def test_the_body_and_the_path_are_the_contracts(tmp_path):
    service = Service(in_turn())
    command = "npx:left-pad@1.3.0"
    asked = [Wanted("command", command, hashlib.sha256(command.encode("utf-8")).hexdigest(), "mcp-command", (".mcp.json#pad",)),
             skill(SHA_A)]
    save(service, asked, tmp_path / "out")
    assert service.calls == [("/v1/orgs/acme/ci/attestations", {"identities": [
        {"kind": "command", "identity": command}, {"kind": "skill", "identity": SHA_A}]})]


def test_nothing_to_ask_makes_no_call_and_no_directory(tmp_path):
    service = Service(in_turn())
    assert save(service, [], tmp_path / "out") == ([], [], [])
    assert save(service, [], tmp_path / "out", unaskable=[".mcp.json#loose"]) == ([], [MISSING.format(".mcp.json#loose")], [])
    assert service.calls == [] and not (tmp_path / "out").exists()


def test_201_identities_are_two_calls_and_3600_are_18(tmp_path):
    service = Service(in_turn())
    asked = skills(201)
    save(service, asked, tmp_path / "out")
    assert service.sizes == [200, 1]
    assert [one["identity"] for _path, body in service.calls for one in body["identities"]] == [one.identity for one in asked]
    service = Service(in_turn())
    save(service, skills(3600), tmp_path / "out")
    assert service.sizes == [200] * 18


def test_more_than_3600_identities_go_on_in_calls_of_200_and_no_call_passes_the_cap(tmp_path):
    service = Service(in_turn())
    refused, _missing, _lines = save(service, skills(3601), tmp_path / "out")
    assert refused == [] and len(service.calls) == 19 and sum(service.sizes) == 3601
    assert max(service.sizes) <= saving.BATCH <= saving.IDENTITIES_MAX == 3600


# --- the files --------------------------------------------------------------------------------------------------------------

def test_each_answered_bundle_is_a_file_and_two_items_of_one_name_are_two(tmp_path):
    first, second = skill(SHA_A), skill(SHA_B)
    ident = statement_id("scan of the first")
    admitted, scanned, other = admission(first, names_scan=ident), skill_scan(first, ident), admission(second)
    service = Service(in_turn(of(entry(first, admitted, scanned), entry(second, other))))
    out = tmp_path / "deep" / "er" / "out"  # made with its parents
    refused, missing, lines = save(service, [first, second], out)
    assert files(out) == {"spellwarden-admission-skill-deploy-aaaaaaaaaaaa-20261220.sigstore.json": admitted,
                          "spellwarden-scan-skill-deploy-aaaaaaaaaaaa-20261221.sigstore.json": scanned,
                          "spellwarden-admission-skill-deploy-bbbbbbbbbbbb-20261220.sigstore.json": other}
    assert refused == [] and missing == []
    assert len(lines) == 1 and "3 files" in lines[0] and str(out) in lines[0]


def test_the_line_of_a_run_that_saved_is_escaped_for_a_terminal(tmp_path):
    asked = skill(SHA_A)
    out = tmp_path / "o\u200but"  # a zero-width space, which every file system takes
    _refused, _missing, lines = save(Service(in_turn(of(entry(asked, admission(asked))))), [asked], out)
    assert len(lines) == 1 and "1 file " in lines[0] and "o\\u{200B}ut" in lines[0] and "\u200b" not in lines[0]


NAME = "spellwarden-admission-skill-deploy-aaaaaaaaaaaa-20261220.sigstore.json"  # of the admission of `skill(SHA_A)`
TAKEN = f"1 attestation was not written because its file name is already taken in the directory ({NAME})"


def test_a_second_run_leaves_the_same_files_and_other_files_alone(tmp_path):
    asked = skill(SHA_A)
    out = tmp_path / "out"
    out.mkdir()
    (out / "README.txt").write_text("mine", encoding="utf-8")
    (out / "spellwarden-admission-skill-deploy-cccccccccccc-20261101.sigstore.json").write_text("older", encoding="utf-8")
    admitted = admission(asked)
    kept = {"README.txt": "mine", "spellwarden-admission-skill-deploy-cccccccccccc-20261101.sigstore.json": "older", NAME: admitted}
    for _run in range(2):  # the second finds the very file it would write, which counts as saved
        refused, _missing, lines = save(Service(in_turn(of(entry(asked, admitted)))), [asked], out)
        assert refused == [] and files(out) == kept and "1 file " in lines[0]  # and no temporary file is left


@pytest.mark.parametrize("size", ["other", "same"])
def test_a_file_the_run_did_not_write_is_never_replaced(tmp_path, size):
    first, second = skill(SHA_A), skill(SHA_B)
    entries = entry(first, admission(first)), entry(second, admission(second))
    mine = "mine" if size == "other" else "x" * len(entries[0]["admission"])
    out = tmp_path / "out"
    out.mkdir()
    (out / NAME).write_text(mine, encoding="utf-8")
    refused, missing, lines = save(Service(in_turn(of(*entries))), [first, second], out)
    other = NAME.replace("a" * 12, "b" * 12)
    assert files(out) == {NAME: mine, other: entries[1]["admission"]}  # the next one is saved all the same
    assert refused == [SAVED.format(TAKEN)] and missing == [] and "1 file " in lines[0]


def test_every_taken_name_is_counted_and_the_first_is_named(tmp_path):
    asked = skills(3)
    names = [NAME.replace("a" * 12, one.digest[:12]) for one in asked]
    out = tmp_path / "out"
    out.mkdir()
    for name in names[1:]:
        (out / name).write_text("mine", encoding="utf-8")
    refused, _missing, _lines = save(Service(holding(*(entry(one, admission(one)) for one in asked))), asked, out)
    assert refused == [SAVED.format("2 attestations were not written because their file names are already taken in the directory "
                                    f"(the first is {names[1]})")]


@pytest.mark.parametrize("target", ["a file", "the same content", "nothing", "a directory"])
def test_a_link_of_the_files_name_is_neither_followed_nor_replaced(tmp_path, target):
    asked = skill(SHA_A)
    admitted = admission(asked)
    out, elsewhere = tmp_path / "out", tmp_path / "elsewhere"
    out.mkdir()
    if target == "a directory":
        elsewhere.mkdir()
    elif target != "nothing":
        elsewhere.write_text(admitted if target == "the same content" else "not to be written", encoding="utf-8", newline="")
    before = elsewhere.read_bytes() if elsewhere.is_file() else None
    try:
        os.symlink(elsewhere, out / NAME, target_is_directory=target == "a directory")
    except (OSError, NotImplementedError):
        pytest.skip("this system makes no symbolic link")
    refused, _missing, lines = save(Service(in_turn(of(entry(asked, admitted)))), [asked], out)
    assert refused == [SAVED.format(TAKEN)] and lines == []
    assert [path.name for path in out.iterdir()] == [NAME] and (out / NAME).is_symlink()
    assert (elsewhere.read_bytes() if elsewhere.is_file() else None) == before and elsewhere.exists() is (target != "nothing")


def test_a_directory_of_the_files_name_is_left_and_the_rest_is_saved(tmp_path):
    asked = skill(SHA_A)
    ident = statement_id("scan")
    out = tmp_path / "out"
    (out / NAME).mkdir(parents=True)
    scanned = skill_scan(asked, ident)
    refused, _missing, lines = save(Service(in_turn(of(entry(asked, admission(asked, names_scan=ident), scanned)))), [asked], out)
    assert refused == [SAVED.format(TAKEN)] and "1 file " in lines[0] and list((out / NAME).iterdir()) == []
    assert [path.read_bytes().decode("utf-8") for path in out.iterdir() if path.is_file()] == [scanned]


@pytest.mark.parametrize("links", ["with hard links", "without"])
def test_a_file_that_appears_while_saving_is_not_replaced(tmp_path, monkeypatch, links):
    """Two runs write into one directory at once: whoever comes second finds the name taken after it looked."""
    asked = skill(SHA_A)
    admitted, out, real = admission(asked), tmp_path / "out", os.link

    def link(source, target, **options):
        if there is not None:
            Path(target).write_text(there, encoding="utf-8", newline="")
        if links == "without":
            raise PermissionError(1, "Operation not permitted")
        return real(source, target, **options)

    monkeypatch.setattr(os, "link", link)
    for number, (there, said) in enumerate(((None, []), ("mine", [SAVED.format(TAKEN)]), (admitted, []))):
        directory = out / str(number)
        refused, _missing, _lines = save(Service(in_turn(of(entry(asked, admitted)))), [asked], directory)
        assert refused == said and files(directory) == {NAME: admitted if there is None else there}


@pytest.mark.parametrize("step", ["fsync", "write"])
def test_a_write_that_fails_leaves_no_part_of_a_file(tmp_path, monkeypatch, step):
    asked = skill(SHA_A)

    def full(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    def opened(descriptor: int, _mode: str) -> None:
        os.close(descriptor)
        full()

    if step == "fsync":  # while the temporary file is written
        monkeypatch.setattr(os, "fsync", full)
    else:  # while the file itself is written, on a file system without hard links
        monkeypatch.setattr(os, "link", full)
        monkeypatch.setattr(os, "fdopen", opened)
    refused, _missing, lines = save(Service(in_turn(of(entry(asked, admission(asked))))), [asked], tmp_path / "out")
    assert len(refused) == 1 and "could not be written (No space left on device); 1 item was left out" in refused[0] and lines == []
    assert list((tmp_path / "out").iterdir()) == []


def test_two_statements_of_one_file_name_never_replace_each_other(tmp_path):
    """Two addresses of one server offer one tool list, so their scan statements have one name and different content."""
    here, there = (Wanted("server", digest, digest, "mcp-server", (f".mcp.json#{name}",))
                   for digest, name in ((SHA_A, "here"), (SHA_B, "there")))
    tools = digest_of(7)
    ids = statement_id("here"), statement_id("there")
    scans = server_scan(here, ids[0], tools), server_scan(there, ids[1], tools)
    admitted = admission(here, "search", ids[0]), admission(there, "search", ids[1])
    out = tmp_path / "out"
    service = Service(in_turn(of(entry(here, admitted[0], scans[0]), entry(there, admitted[1], scans[1]))))
    refused, missing, lines = save(service, [here, there], out)
    shared = f"spellwarden-scan-mcp-server-search-{tools[:12]}-20261221.sigstore.json"
    assert files(out) == {f"spellwarden-admission-mcp-server-search-{'a' * 12}-20261220.sigstore.json": admitted[0],
                          f"spellwarden-admission-mcp-server-search-{'b' * 12}-20261220.sigstore.json": admitted[1],
                          shared: scans[0]}
    assert refused == [SAVED.format(f"1 attestation was not written because another has its file name ({shared})")]
    assert missing == [] and "3 files" in lines[0]


def test_every_statement_left_for_its_name_is_counted_and_the_first_is_named(tmp_path):
    servers = [Wanted("server", digest_of(n), digest_of(n), "mcp-server", (f".mcp.json#{n}",)) for n in range(5)]
    ids = [statement_id(str(n)) for n in range(5)]
    entries = [entry(one, admission(one, name, ident), server_scan(one, ident, SHA_A, name))
               for one, ident, name in zip(servers, ids, ("search", "search", "search", "maps", "maps"), strict=True)]
    # the five are answered in two calls: the names are the run's, not one call's
    service = Service(in_turn(TOO_LARGE, *(holding(*entries) for _ in range(9))))
    refused, _missing, _lines = save(service, servers, tmp_path / "out")
    name = "spellwarden-scan-mcp-server-search-aaaaaaaaaaaa-20261221.sigstore.json"
    assert service.sizes == [5, 2, 3] and files(tmp_path / "out")[name] == entries[0]["scan"]
    assert refused == [SAVED.format(f"3 attestations were not written because others have their file names (the first is {name})")]


def test_one_statement_answered_for_two_items_is_one_file_and_no_problem(tmp_path):
    first, second = skill(SHA_A), skill(SHA_B)
    ident = statement_id("both")
    facts = scan_facts([item("skill:one", SHA_A, name="one"), item("skill:two", SHA_B, name="two")], signer="spellwarden",
                       statement_id=ident, run={"where": "spellwarden"})
    both = signed_bundle(att.scan_statement(facts), key()).decode("utf-8")
    service = Service(in_turn(of(entry(first, admission(first, "one", ident), both), entry(second, admission(second, "two", ident), both))))
    refused, _missing, lines = save(service, [first, second], tmp_path / "out")
    assert refused == [] and "3 files" in lines[0]
    assert files(tmp_path / "out")["spellwarden-scan-skill-one-aaaaaaaaaaaa-20261221.sigstore.json"] == both


# --- items without a statement ----------------------------------------------------------------------------------------------

def test_an_item_without_an_answer_is_not_available_by_every_place_it_has(tmp_path):
    held, twice = skill(SHA_A), skill(SHA_B, "skills/zeta", "skills/mid")
    service = Service(holding(entry(held, admission(held))))
    refused, missing, _lines = save(service, [held, twice], tmp_path / "out", unaskable=[".mcp.json#loose", "skills/alpha"])
    assert refused == []
    assert missing == [MISSING.format(key) for key in (".mcp.json#loose", "skills/alpha", "skills/mid", "skills/zeta")]


@pytest.mark.parametrize("answered", [{"admission": None, "scan": None}, {}, {"admission": None, "scan": "{}"}])
def test_an_entry_without_an_admission_is_an_item_without_a_statement(tmp_path, answered):
    held, none = skill(SHA_A), skill(SHA_B, "skills/zeta")
    bare = {"kind": none.kind, "identity": none.identity, **answered}
    refused, missing, _lines = save(Service(in_turn(of(entry(held, admission(held)), bare))), [held, none], tmp_path / "out")
    assert (refused, missing) == ([], [MISSING.format("skills/zeta")]) and len(files(tmp_path / "out")) == 1


def test_a_scan_statement_an_admission_names_and_the_answer_lacks_is_counted(tmp_path):
    one, two, plain = skill(SHA_A), skill(SHA_B), skill("c" * 64)
    ident = statement_id("gone")
    first = of(entry(one, admission(one, "one", ident)), entry(plain, admission(plain, "plain")))
    refused, missing, _lines = save(Service(in_turn(first)), [one, plain], tmp_path / "a")
    assert missing == [] and len(files(tmp_path / "a")) == 2  # an admission that names no scan statement lacks none
    assert refused == [saving.not_saved("1 scan attestation named by a saved admission was not in the answer").message]
    both = of(entry(one, admission(one, "one", ident)), entry(two, admission(two, "two", ident)))
    refused, _missing, _lines = save(Service(in_turn(both)), [one, two], tmp_path / "b")
    assert refused == [saving.not_saved("2 scan attestations named by a saved admission were not in the answer").message]


def test_at_most_fifty_items_without_a_statement_are_named_and_the_rest_are_counted(tmp_path):
    def missing_of(count: int, unaskable=()) -> list[str]:
        return save(Service(in_turn()), skills(count), tmp_path / "out", unaskable)[1]

    names = [MISSING.format(f"skills/s{number:05d}") for number in range(50)]
    assert missing_of(50) == names
    assert missing_of(51) == [*names, "Spellwarden has no current attestation for 1 other item, which is not named."]
    assert missing_of(262) == [*names, "Spellwarden has no current attestation for 212 other items, which are not named."]
    # what could not be asked for is sorted and counted with the others
    assert missing_of(50, ["a/first"]) == [MISSING.format("a/first"), *names[:49],
                                           "Spellwarden has no current attestation for 1 other item, which is not named."]


# --- what was not saved is said ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("too_large", [TOO_LARGE, ApiError("connected_unavailable", "too large", status=413)],
                         ids=["over the client's cap", "status 413"])
def test_a_too_large_answer_is_halved_until_it_fits_and_nothing_is_lost(tmp_path, too_large):
    asked = skills(5)
    entries = [entry(one, admission(one)) for one in asked]
    held = holding(*entries)

    def answer(body: dict) -> dict:
        if len(body["identities"]) > 2:
            raise too_large
        return held(body)

    service = Service(answer)
    refused, missing, lines = save(service, asked, tmp_path / "out")
    assert service.sizes == [5, 2, 3, 1, 2]
    assert refused == [] and missing == [] and "5 files" in lines[0]
    assert sorted(files(tmp_path / "out").values()) == sorted(one["admission"] for one in entries)


def test_one_identity_too_large_is_said_and_the_rest_is_saved(tmp_path):
    asked = skills(3)
    held = holding(*(entry(one, admission(one)) for one in asked))

    def answer(body: dict) -> dict:
        if asked[1].identity in {one["identity"] for one in body["identities"]}:
            raise TOO_LARGE
        return held(body)

    refused, missing, lines = save(Service(answer), asked, tmp_path / "out")
    assert refused == [SAVED.format("an answer was larger than 2 MiB; 1 item was left out")]
    assert missing == [] and "2 files" in lines[0] and len(files(tmp_path / "out")) == 2


def test_the_calls_end_at_sixty(tmp_path):
    def too_large(_body: dict) -> dict:
        raise TOO_LARGE

    service = Service(too_large)
    refused, missing, lines = save(service, skills(400), tmp_path / "out")
    assert len(service.calls) == 60 == saving.CALLS_MAX
    # nothing was answered at all, so the reasons stand without a count
    assert refused == [SAVED.format("an answer was larger than 2 MiB"),
                       SAVED.format("the limit of 60 calls in one run was reached")]
    assert missing == [] and lines == [] and not (tmp_path / "out").exists()
    service = Service(in_turn())
    refused, missing, _lines = save(service, skills(12_201), tmp_path / "out")
    assert len(service.calls) == 60
    assert refused == [SAVED.format("the limit of 60 calls in one run was reached; 201 items were left out")]
    assert missing[-1] == MISSING.format("11950 other items, which are not named")  # 12,000 were answered for, 50 are named


@pytest.mark.parametrize(("error", "reason"), [
    (NOT_OFFERED, "this Spellwarden server does not offer them yet"),
    (ApiError("connected_forbidden", "This organisation's plan has no attestations.", status=403),
     "This organisation's plan has no attestations"),
    (ApiError("connected_auth", "Unknown organisation", status=404), "Unknown organisation"),
    (ApiError("connected_unavailable", "the Spellwarden service answered 500", status=500), "the Spellwarden service answered 500"),
    (OUTAGE, "the Spellwarden service could not be reached (timeout)"),
    (ApiError("connected_unavailable", "the time allowed for connected calls in one run (150 seconds) is spent"),
     "the time allowed for connected calls in one run (150 seconds) is spent"),
    (ApiError("connected_rate_limited"), "connected_rate_limited"),
], ids=["404", "403", "404 of the organisation", "500", "no connection", "the budget", "no message"])
def test_a_404_a_403_and_a_connection_failure_are_one_notice_each_with_the_reason(tmp_path, error, reason):
    service = Service(in_turn(error))
    refused, missing, lines = save(service, skills(450), tmp_path / "out")
    assert refused == [SAVED.format(reason)] and service.sizes == [200]  # no further call is made
    assert missing == [] and lines == [] and not (tmp_path / "out").exists()


def test_what_was_saved_before_a_failure_stays_and_the_rest_is_counted(tmp_path):
    first = skills(200)
    rest = [skill(digest_of(900), "skills/x", "skills/copy-of-x"), *skills(249, start=300)]  # two calls, of which one is made
    service = Service(in_turn(holding(entry(first[0], admission(first[0]))), OUTAGE))
    refused, missing, lines = save(service, [*first, *rest], tmp_path / "out", unaskable=["a/loose"])
    assert service.sizes == [200, 200]
    assert refused == [SAVED.format("the Spellwarden service could not be reached (timeout); 251 items were left out")]
    assert len(files(tmp_path / "out")) == 1 and "1 file " in lines[0]
    # nobody said there is none for what was left out: only the 199 the first call had no entry for, and the one not asked for
    assert missing[0] == MISSING.format("a/loose") and missing[-1] == MISSING.format("150 other items, which are not named")
    assert not any(name in message for message in missing for name in ("skills/x", "skills/copy-of-x", "skills/s003"))


@pytest.mark.parametrize("answer", [[], [{"schema": 1}], {}, {"schema": 1}, {"schema": 2, "items": []}, {"schema": True, "items": []},
                                    {"schema": "1", "items": []}, {"items": []}, {"schema": 1, "items": "none"},
                                    {"schema": 1, "items": None}, {"schema": 1, "items": {}}, None])
def test_an_answer_of_another_shape_is_said_and_never_raises(tmp_path, answer):
    service = Service(in_turn(answer))
    refused, missing, _lines = save(service, skills(201), tmp_path / "out")
    assert service.sizes == [200, 1]  # the next call is made
    assert refused == [SAVED.format("the answer was not understood; 200 items were left out")]
    assert missing == [MISSING.format("skills/s00200")]
    alone = save(Service(in_turn(answer)), skills(1), tmp_path / "out")
    assert alone == ([SAVED.format("the answer was not understood")], [], [])


def test_an_answer_too_deep_to_read_is_not_understood(tmp_path):
    """The client's JSON reader gives up on an answer nested some thousand levels deep, which a service can send."""
    fake = FakeApi(FakeClock())
    client = api.ApiClient("https://dash.spellwarden.ai/api", None, release="1.45.0", opener=fake.opener, resolver=fake.resolver,
                           clock=FakeClock())
    fake.script("POST", f"/api{PATH}", 200, b'{"schema": 1, "items": ' + b"[" * 500_000)
    fake.script("POST", f"/api{PATH}", 200, of())
    refused, missing, _lines = save(client, skills(201), tmp_path / "out")
    assert refused == [SAVED.format("the answer was not understood; 200 items were left out")]
    assert missing == [MISSING.format("skills/s00200")]


def test_entries_nobody_asked_for_are_ignored(tmp_path):
    asked, stranger = skill(SHA_A), skill(SHA_B)
    admitted = admission(asked)
    answer = of(7, None, "skill", [], {}, {"kind": ["skill"], "identity": {}}, {"kind": "skill"}, {"identity": SHA_A},
                {"kind": "server", "identity": SHA_A, "admission": admission(asked, "server"), "scan": None},
                entry(stranger, admission(stranger)), entry(asked, admitted), entry(asked, admission(asked, "second")),
                entry(asked, 7))
    assert save(Service(in_turn({**answer, "next": None})), [asked], tmp_path / "out")[:2] == ([], [])
    assert files(tmp_path / "out") == {"spellwarden-admission-skill-deploy-aaaaaaaaaaaa-20261220.sigstore.json": admitted}


def test_a_bundle_that_is_not_valid_is_counted_and_not_written(tmp_path):
    asked = skills(4)
    idents = [statement_id(str(number)) for number in range(4)]
    good = [admission(one, names_scan=ident) for one, ident in zip(asked, idents, strict=True)]
    scans = [skill_scan(one, ident) for one, ident in zip(asked, idents, strict=True)]
    out = tmp_path / "out"
    # the second's scan is the third's: its admission is kept
    service = Service(in_turn(of(entry(asked[0], good[0], scans[0]), entry(asked[1], good[1], scans[2]))))
    refused, missing, lines = save(service, asked[:2], out)
    assert refused == [SAVED.format("1 of the answered attestations was not valid")] and missing == []
    assert sorted(files(out).values()) == sorted([good[0], scans[0], good[1]]) and "3 files" in lines[0]
    # an admission of another item, or something that is no text: nothing is written for the item, its scan statement included
    service = Service(in_turn(of(entry(asked[2], good[3], scans[2]), entry(asked[3], 7, scans[3]))))
    refused, missing, lines = save(service, asked[2:], tmp_path / "other")
    assert refused == [SAVED.format("2 of the answered attestations were not valid")]
    assert missing == [] and lines == [] and not (tmp_path / "other").exists()


def test_a_directory_that_cannot_be_written_is_a_notice(tmp_path):
    asked = skills(203)
    blocked = tmp_path / "a-file"
    blocked.write_text("here first", encoding="utf-8")
    service = Service(holding(*(entry(one, admission(one)) for one in (*asked[:2], asked[202]))))
    refused, missing, lines = save(service, asked, blocked)
    assert len(refused) == 1 and service.sizes == [200] and lines == []  # no further call is made
    assert refused[0].startswith(f"Spellwarden's attestations could not be fetched: the directory {blocked} could not be written (")
    # the two that had a statement and the three of the call that was not made
    assert refused[0].endswith("); 5 items were left out. The scan result does not change.")
    assert missing[-1] == MISSING.format("148 other items, which are not named")  # the service said there is none for 198
    assert blocked.read_text(encoding="utf-8") == "here first"


def test_a_file_that_cannot_be_written_leaves_the_earlier_ones(tmp_path, monkeypatch):
    asked = skills(3)
    ident = statement_id("second")
    entries = [entry(asked[0], admission(asked[0])), entry(asked[1], admission(asked[1], names_scan=ident), skill_scan(asked[1], ident)),
               entry(asked[2], admission(asked[2]))]
    out = tmp_path / "out"
    left, real = [True, True, False], os.fsync  # the disk is full at the third file, the second item's scan statement

    def fsync(descriptor: int) -> None:
        if not left.pop(0):
            raise OSError(errno.ENOSPC, "No space left on device")
        real(descriptor)

    monkeypatch.setattr(os, "fsync", fsync)
    refused, _missing, lines = save(Service(in_turn(of(*entries))), asked, out)
    assert len(refused) == 1 and refused[0].endswith("; 2 items were left out. The scan result does not change.")
    assert sorted(path.name for path in out.iterdir()) == sorted(
        f"spellwarden-admission-skill-deploy-{one.digest[:12]}-20261220.sigstore.json" for one in asked[:2])
    assert "2 files" in lines[0]


def test_a_directory_name_no_system_takes_is_a_notice(tmp_path):
    asked = skill(SHA_A)
    refused, _missing, _lines = save(Service(in_turn(of(entry(asked, admission(asked))))), [asked], f"{tmp_path}/a\0b")
    assert len(refused) == 1 and "could not be written (ValueError); 1 item was left out" in refused[0]


def test_a_too_large_answer_of_the_real_client_is_halved(tmp_path):
    """The one place the client's own error decides: `ApiError.reason` for an answer over its 2 MiB."""
    asked = [skill(SHA_A), skill(SHA_B)]
    fake = FakeApi(FakeClock())
    client = api.ApiClient("https://dash.spellwarden.ai/api", None, release="1.45.0", opener=fake.opener, resolver=fake.resolver,
                           clock=FakeClock())
    fake.script("POST", f"/api{PATH}", 200, b'{"schema": 1, "items": [], "pad": "' + b"a" * api.RESPONSE_MAX + b'"}')
    fake.script("POST", f"/api{PATH}", 200, holding(*(entry(one, admission(one)) for one in asked)), times=2)
    refused, missing, lines = save(client, asked, tmp_path / "out")
    assert [len(body["identities"]) for _method, _path, _headers, body in fake.requests] == [2, 1, 1]
    assert refused == [] and missing == [] and "2 files" in lines[0]


def test_the_messages_have_no_dash_and_no_exclamation_mark(tmp_path):
    first, second = skill(SHA_A), skill(SHA_B)
    servers = [Wanted("server", digest_of(n), digest_of(n), "mcp-server", (f".mcp.json#{n}",)) for n in range(3)]
    ids = [statement_id(str(n)) for n in range(3)]
    clash = [entry(one, admission(one, "search", ident), server_scan(one, ident, SHA_A))
             for one, ident in zip(servers, ids, strict=True)]
    blocked, held = tmp_path / "file", tmp_path / "held"
    blocked.write_text("x", encoding="utf-8")
    held.mkdir()
    for one in (first, second):
        (held / NAME.replace("a" * 12, one.digest[:12])).write_text("mine", encoding="utf-8")

    def too_large(_body: dict) -> dict:
        raise TOO_LARGE

    said: list[str] = []
    for number, (answer, asked, directory) in enumerate([
            (in_turn(NOT_OFFERED), [first], None), (in_turn(OUTAGE), [first], None), (in_turn({}), [first], None),
            (in_turn({}), skills(201), None), (too_large, skills(400), None),
            (in_turn(of(entry(first, admission(first)), entry(second, 7))), [first, second], None),
            (in_turn(of(entry(first, 7), entry(second, 7))), [first, second], None),
            (in_turn(of(*clash[:2])), servers[:2], None), (in_turn(of(*clash)), servers, None),
            (in_turn(of(entry(first, admission(first)))), [first], held),
            (in_turn(of(entry(first, admission(first)), entry(second, admission(second)))), [first, second], held),
            (in_turn(of(entry(first, admission(first)))), [first], blocked), (in_turn(), skills(52), None)]):
        for part in save(Service(answer), asked, directory or tmp_path / str(number)):
            said.extend(part)
    said.append(saving.not_saved("this run was not connected to Spellwarden").message)
    text = "\n".join(said)
    for words in ("does not offer them yet", "could not be reached", "was not understood", "200 items were left out", "2 MiB",
                  "60 calls", "attestations was not valid", "attestations were not valid", "another has its file name",
                  "others have their file names", "its file name is already taken", "their file names are already taken",
                  "could not be written", "1 item was left out", "2 other items, which are not named", "not connected"):
        assert words in text, words
    assert not [mark for mark in ("\u2014", "\u2013", "!") if mark in text]


def test_the_two_notices_and_their_words():
    refused, missing = saving.not_saved("a {b} c"), saving.not_available("skills/{x}")
    assert (refused.code, refused.path, refused.message) == (
        "attestations_not_saved", "",
        "Spellwarden's attestations could not be fetched: a {b} c. The scan result does not change.")
    assert (missing.code, missing.path, missing.message) == (
        "attestation_not_available", "", "Spellwarden has no current attestation for skills/{x}.")
