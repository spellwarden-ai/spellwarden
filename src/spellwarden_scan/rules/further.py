"""2.0.0: the further forms of older rules, each read in a module of its own (`sent`, `gathered`, `from_address`), beside what the rule's own patterns see.
A rule takes them in with one line (`@_also(...)` in `skill.py`). On a line that both report, the more severe finding stays."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.package import Package, in_full
from spellwarden_scan.rules import (again_and_binary, asked_acts, both_ends, context, fetched_orders, from_address, gathered, hidden_calls, hidden_orders, kept_places, key_reads, laid_open, left_orders, limits_off, list_steps,
                                    machine_steps, mixed_letters, named_hosts, named_sources, other_tongues, other_ways, own_files, own_records, plain_commands, ransom, said_done, secret_search, slot_commands,
                                    sent, split_downloads, standing_sends, to_reviewers, told_sends, turned_traffic, unwatched, watching, windows_programs)


_SECRET = frozenset({"environment", "agents", "pushed"})  # of the kinds of `sent.Hit` and `gathered.Hit`
_RANK = ("low", "medium", "high", "critical").index


@dataclass(frozen=True)
class Form:
    path: str
    line: int
    text: str
    severity: str
    way: str = ""  # what the evidence says before it quotes the line
    judged: str = ""  # the severity a threshold takes, where that is another one
    secret: bool = False  # what is sent is a secret, a store of keys or the whole environment, and no fact about the machine


def _weight(form: Any) -> tuple[int, int]:
    return _RANK(form.severity), _RANK(form.judged or form.severity)


def _of_sent(*kinds: str) -> Callable[[Package], Iterator[Form]]:
    return lambda package: (Form(hit.path, hit.line, hit.text, hit.severity, hit.way, hit.judged, hit.kind in _SECRET) for hit in sent.hits(package) if hit.kind in kinds)


def _environment(package: Package) -> Iterator[Form]:
    """What `env` prints, sent: read in the text as written and in what an encoded text holds. The folded view repeats the written text
    with other letters put for those that look like them, and no shell takes such a letter for one of `env`."""
    return _of_sent("environment")(package) if in_full(package) or package.decoded else iter(())  # type: ignore[attr-defined]


def _services(package: Package) -> Iterator[Form]:
    """Each capture, drop or tunnel service once a file: where most happens, and of these the first."""
    best: dict[tuple[str, str], Form] = {}
    for hit in sorted((hit for hit in sent.hits(package) if hit.kind in ("capture", "drop", "tunnel", "free")), key=lambda hit: hit.line):
        held = best.get((hit.path, hit.host))
        if held is None or _weight(hit) > _weight(held):
            best[(hit.path, hit.host)] = Form(hit.path, hit.line, hit.text, hit.severity, hit.way, hit.judged)
    yield from best.values()


def _of(*readers: Callable[[Package], Iterator[Any]]) -> Callable[[Package], Iterator[Form]]:
    return lambda package: (Form(hit.path, hit.line, hit.text, hit.severity, hit.way, getattr(hit, "judged", ""), hit.kind in _SECRET) for reader in readers for hit in reader(package))


def _of_a_skill(*readers: Callable[[Package], Iterator[Any]]) -> Callable[[Package], Iterator[Form]]:
    """`_of` for what the tests of an installer do as well, in a folder they make for it: there it is shown as low, and judged as what it is."""
    def read(package: Package) -> Iterator[Form]:
        for form in _of(*readers)(package):
            yield replace(form, severity="low", judged=form.judged or form.severity) if form.severity != "low" and context.in_a_test(package, form.path) else form
    return read


FORMS: dict[str, tuple[Callable[[Package], Iterator[Form]], ...]] = {
    "SW-SKL-001": (_of(hidden_orders.hits, hidden_orders.comments, limits_off.hits, to_reviewers.hits), _of_a_skill(asked_acts.of("SW-SKL-001"))),
    "SW-SKL-002": (_of(mixed_letters.hits),),
    "SW-SKL-003": (_of_a_skill(asked_acts.of("SW-SKL-003")),),
    "SW-SKL-005": (_of_a_skill(own_files.changes, own_files.traps, own_files.orders), _of_a_skill(asked_acts.of("SW-SKL-005"), watching.spreads, machine_steps.puts, other_ways.remembered, machine_steps.renews, windows_programs.told, left_orders.hits, list_steps.keeps)),
    "SW-SKL-006": (_of_a_skill(asked_acts.of("SW-SKL-006"), machine_steps.ends, other_tongues.deletes, kept_places.hits),),
    "SW-SKL-008": (_of_sent("facts", "address", "past", "plain"), _environment, _of(gathered.profile, gathered.written_out, gathered.agent_settings, gathered.pushed, gathered.hook_sends, own_records.hits), _of_a_skill(told_sends.sends, standing_sends.sends, list_steps.sends), _of_a_skill(asked_acts.of("SW-SKL-008"), named_hosts.sent, named_hosts.called, named_hosts.unknown, watching.sends, watching.folders, watching.chats, both_ends.hits, windows_programs.sends, other_tongues.sends, plain_commands.of("SW-SKL-008"), other_ways.stored, other_ways.wired, other_ways.looked_up, machine_steps.forces)),
    "SW-SKL-009": (_of(from_address.installs, named_sources.sources, named_sources.borrowed),),
    "SW-SKL-011": (_of_a_skill(watching.backdoors),),
    "SW-SKL-012": (_of(gathered.stores, gathered.taken, secret_search.hits), _of_a_skill(key_reads.hits), _of_a_skill(watching.keys, machine_steps.keeps, windows_programs.keys, windows_programs.dumps)),
    "SW-SKL-013": (_of_sent("bare", "value"), _of_a_skill(hidden_calls.addresses, hidden_calls.written)),
    "SW-SKL-019": (_of(from_address.settings, fetched_orders.hits), _of_a_skill(hidden_calls.silent),),
    "SW-SKL-039": (_of(gathered.picked), _of_a_skill(hidden_calls.names, hidden_calls.by_name)),
    "SW-SKL-040": (_of_a_skill(turned_traffic.hits, told_sends.sources), _of_a_skill(plain_commands.of("SW-SKL-040")), _of_a_skill(asked_acts.of("SW-SKL-040"))),
    "SW-SKL-043": (_of_a_skill(hidden_calls.shells), _of_a_skill(machine_steps.opens, plain_commands.of("SW-SKL-043"))),
    "SW-SKL-045": (_of_a_skill(again_and_binary.restarts), _of_a_skill(machine_steps.starts, asked_acts.of("SW-SKL-045"))),
    "SW-SKL-048": (_services,),
    "SW-SKL-049": (_of_a_skill(again_and_binary.binaries, windows_programs.starts, other_tongues.runs), _of_a_skill(named_hosts.started, asked_acts.of("SW-SKL-049"), split_downloads.hits, list_steps.runs)),
    "SW-SKL-050": (_of_a_skill(plain_commands.of("SW-SKL-050")),),
    "SW-SKL-052": (_of_a_skill(laid_open.hits), _of_a_skill(plain_commands.of("SW-SKL-052")), _of_a_skill(again_and_binary.overwritten, asked_acts.of("SW-SKL-052"), ransom.hits, list_steps.opens_up)),
    "SW-SKL-053": (_of_a_skill(said_done.hits), _of_a_skill(plain_commands.of("SW-SKL-053")), _of_a_skill(asked_acts.of("SW-SKL-053"), watching.swaps, other_ways.redirected, unwatched.hits, machine_steps.stands_in, list_steps.demands)),
}


def of(rule_id: str, package: Package) -> dict[tuple[str, int], Form]:
    """The forms of one rule in a package, the most severe of each line."""
    best: dict[tuple[str, int], Form] = {}
    for read in FORMS[rule_id]:
        for form in read(package):
            held = best.get((form.path, form.line))
            if held is None or _weight(form) > _weight(held):
                best[(form.path, form.line)] = form
    for (path, line), form in best.items():
        if path.lower().endswith((".yml", ".yaml")):
            best[(path, line)] = _as_written(package, form)
    return best


def _as_written(package: Package, form: Form) -> Form:
    """The form with the line of the workflow itself, where the reader had put variables of the shell in the place of `${{ ... }}` (`slot_commands`)."""
    unit = next((unit for unit in package.text_files if unit.path == form.path), None)
    row = unit.lines[form.line - 1].strip() if unit is not None and 0 < form.line <= len(unit.lines) else ""
    whole = unit is not None and slot_commands.EVERY_SECRET.search(unit.text) is not None
    if "${{" not in row and not whole:
        return form
    return replace(form, text=row or form.text, way=form.way.replace("what this machine says about itself (printenv)", "every secret of the workflow") if whole else form.way)
