"""Engine 1.34.0 (text reading model spec 3.2, 3.4): linking a whole-environment form to a sink on a syntax tree, for any language.
A language gives its `Adapter` (the forms, the sinks, what an assignment binds, what a reference looks like); this module applies
the one rule: a form and a sink in one unit are linked, a binding reaches the sinks that use its name, a loop links the sinks of its
body that use the loop's variable, and a function defined in the same file is followed one call deep. What cannot be proven is
`unproven`, never silent (D51).

Pure; no bound of its own. Every walk is iterative and ticks the scan's meter."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.rules import textread


@dataclass
class Form:
    """One place that gives the environment as a value. `node` is the expression that is the form, `kind` is `whole` (the
    values), `names` (the keys only) or `indexed` (a value read by a name that is a key of the environment, spec 4: the names-only
    form whose name then indexes the environment). `drop` is the name of the drop that applies where the form stands (spec 3.3),
    or None; `why` words the evidence ("os.environ")."""
    node: Any
    kind: str = "whole"
    drop: str | None = None
    why: str = ""
    uncertain: bool = False  # the command that gives the form was reached through a wrapper option the reader does not know: never high


@dataclass
class Sink:
    """One place that prints, writes or sends. `kind` is `print`, `write` or `send`; `node` is the call or the command."""
    node: Any
    kind: str
    why: str = ""


class Scope:
    """A run of units of one statement list, `members[lo:hi]`, shared with every other run of that list and never copied, so a
    binding costs nothing to start however long its list is (spec 3.6: a file of many bound forms is linear). `starts` holds the
    start byte of each member, for a search by position."""

    __slots__ = ("members", "starts", "lo", "hi")

    def __init__(self, members: list[Any], starts: list[int], lo: int = 0, hi: int | None = None) -> None:
        self.members, self.starts, self.lo = members, starts, lo
        self.hi = len(members) if hi is None else hi

    def __iter__(self) -> Iterator[Any]:
        for index in range(self.lo, self.hi):
            yield self.members[index]

    def __len__(self) -> int:
        return max(0, self.hi - self.lo)

    @property
    def first_start(self) -> int:
        return self.members[self.lo].start_byte

    @property
    def last_end(self) -> int:
        return self.members[self.hi - 1].end_byte

    def unit_at(self, start: int, end: int) -> int | None:
        """The index of the member that holds the bytes `start` to `end`, None when no member of the run does."""
        index = bisect_right(self.starts, start, self.lo, self.hi) - 1
        if index < self.lo or self.members[index].end_byte < end:
            return None
        return index

    def through(self, last: int) -> Scope:
        """The run up to and including the member at index `last`."""
        return Scope(self.members, self.starts, self.lo, last + 1)


def scope_of(units: list[Any]) -> Scope:
    """A run of exactly `units` (the body of a loop or of a function)."""
    return Scope(units, [unit.start_byte for unit in units])


@dataclass
class Binding:
    """A name that an assignment, a loop or a call gives a form. `unit` is the unit of the assignment (or the loop), `scope` the
    nodes whose sinks it reaches: the later units of its statement list (an assignment), the body of the loop, the body of the
    function a form is passed to."""
    name: str
    unit: Any
    scope: Scope
    kind: str  # "assign", "loop" or "param"
    passed: bool = False  # an assignment of the result of a call out of reach that took the form (spec 3.2): never proof of a drop
    # 1.35.0 (spec 5.3): a parameter of a callback over the form. It links the sinks of the callback's body that use it, never
    # resolves the form (D108: the form's other bindings decide, as in 1.34.0), and makes it unproven where a use of it leaves the
    # callback (`Adapter.leaves`)
    callback: bool = False


@dataclass
class Link:
    """A form linked to a sink, by `how`: `unit`, `binding`, `loop` or `call`; `narrow` names the narrowing that applies to this
    pair (spec 5.4: `literal_filter`, `literal_key_guard`), or None."""
    form: Form
    sink: Sink
    how: str
    narrow: str | None = None


@dataclass
class Resolution:
    """What the engine found for one form: `links` (empty when none), `resolved` when the form is proven dropped or there is
    nothing to prove, and `reasons` why an unlinked form is unproven (spec 3.4)."""
    form: Form
    links: list[Link] = field(default_factory=list)
    resolved: bool = False
    reasons: list[str] = field(default_factory=list)


class Adapter:
    """What the engine asks of a language. A subclass fills `forms` and `sinks` when it is built and answers the questions below;
    `lang` is the tree's language and `root` its root node."""

    lang = ""

    def __init__(self, root: Any) -> None:
        self.root = root
        self.forms: list[Form] = []
        self.sinks: list[Sink] = []
        self._assigned: dict[tuple[int, int], frozenset[str]] = {}
        self._refs: dict[tuple[int, int], frozenset[str]] = {}
        self._lists: dict[int, tuple[list[Any], list[int]]] = {}
        self._assigners: dict[int, dict[str, list[int]]] = {}
        self._uses: dict[str, list[tuple[Any, str | None]]] | None = None
        self._loops: dict[str, list[Any]] | None = None
        self._loop_starts: dict[str, list[int]] = {}

    def unit(self, node: Any) -> Any:
        """The unit `node` stands in (spec 6: an adapter with a parent index and a unit memo overrides this to climb through them)."""
        return textread.unit_of(self.lang, node)

    def _tick(self) -> None:
        """Reads the scan's clock; a language that has a meter overrides this."""

    def _index_uses(self) -> dict[str, list[tuple[Any, str | None]]]:
        """Every reference that is a use and not a definition, by name, in document order, each with the drop of its position."""
        raise NotImplementedError

    def _index_loops(self) -> dict[str, list[Any]]:
        """Every loop a binding of a name makes the loop's own variables from, by that name, in document order."""
        raise NotImplementedError

    def _loop_binding(self, loop: Any) -> list[Binding]:
        """The bindings the targets of `loop` get."""
        raise NotImplementedError

    def bindings_of(self, form: Form) -> list[Binding]:
        """The bindings a form starts: assignments whose value holds it, loops whose iterable holds it, and calls of a function
        of the file that take it as an argument."""
        raise NotImplementedError

    def refs_in(self, node: Any) -> frozenset[str]:
        """The names referenced in a node's subtree."""
        raise NotImplementedError

    def assigned_in(self, node: Any) -> frozenset[str]:
        """The names a node's subtree assigns, not entering a function."""
        raise NotImplementedError

    def narrowing(self, form: Form, sink: Sink) -> str | None:  # noqa: ARG002
        """The narrowing that applies to a form flowing to a sink (spec 5.4), or None."""
        return None

    def leaves(self, binding: Binding) -> bool:  # noqa: ARG002
        """Whether a use of a callback parameter (`Binding.callback`) takes its value out of the callback where no link follows it;
        a language that reads callbacks answers it, any other says yes (fail closed)."""
        return True

    def uses_of(self, name: str) -> list[tuple[Any, str | None]]:
        """Every reference to `name` that is a use and not a definition, with the drop of its position or None. The tree is read
        once for every name (spec 3.6)."""
        if self._uses is None:
            self._tick()
            self._uses = self._index_uses()
        return self._uses.get(name, [])

    def _members(self, parent: Any) -> tuple[list[Any], list[int]]:
        found = self._lists.get(parent.id)
        if found is None:
            members = [child for child in textread.kids(parent) if textread.list_child(self.lang, parent, child)]
            found = self._lists[parent.id] = (members, [member.start_byte for member in members])
        return found

    def tail_after(self, unit: Any) -> Scope:
        """The units of the statement list of `unit` that come after it, as one shared run (`textread.siblings_after`)."""
        parent = textread.list_of(self.lang, unit)
        if parent is None:
            return Scope([], [])
        members, starts = self._members(parent)
        return Scope(members, starts, bisect_left(starts, unit.end_byte))

    def first_assigning(self, scope: Scope, name: str) -> int | None:
        """The index of the first member of `scope` whose subtree assigns `name`, None when none does."""
        key = id(scope.members)
        positions = self._assigners.get(key)
        if positions is None:
            positions = self._assigners[key] = defaultdict(list)
            for index, member in enumerate(scope.members):
                self._tick()
                for assigned in self.assigned(member):
                    positions[assigned].append(index)
        found = positions.get(name)
        if not found:
            return None
        index = bisect_left(found, scope.lo)
        return found[index] if index < len(found) and found[index] < scope.hi else None

    def derived(self, name: str, scope: Scope, binding_kind: str = "assign") -> list[Binding]:
        """The bindings a loop over `name` in `scope` gives its targets, for the loops that no function of the scope hides (a loop
        in a nested function is not reached) and, for an assignment, up to the first unit that assigns `name` again."""
        if self._loops is None:
            self._tick()
            self._loops = self._index_loops()
        loops = self._loops.get(name)
        if not loops or not len(scope):
            return []
        if binding_kind == "assign":
            last = self.first_assigning(scope, name)
            if last is not None:
                scope = scope.through(last)
        found: list[Binding] = []
        starts = self._loop_starts.get(name)
        if starts is None:
            starts = self._loop_starts[name] = [loop.start_byte for loop in loops]
        for index in range(bisect_left(starts, scope.first_start), len(loops)):
            loop = loops[index]
            if loop.start_byte >= scope.last_end:
                break
            self._tick()
            at = scope.unit_at(loop.start_byte, loop.end_byte)
            if at is None:
                continue
            hidden = textread.function_of(self.lang, loop)
            home = scope.members[at]
            if hidden is not None and hidden != home and home.start_byte <= hidden.start_byte and hidden.end_byte <= home.end_byte:
                continue
            found.extend(self._loop_binding(loop))
        return found

    def assigned(self, node: Any) -> frozenset[str]:
        key = (node.start_byte, node.end_byte)
        found = self._assigned.get(key)
        if found is None:
            found = self._assigned[key] = self.assigned_in(node)
        return found

    def refs(self, node: Any) -> frozenset[str]:
        key = (node.start_byte, node.end_byte)
        found = self._refs.get(key)
        if found is None:
            found = self._refs[key] = self.refs_in(node)
        return found


def resolve(adapter: Adapter, kinds: Iterable[str] | None = None) -> list[Resolution]:
    """Link every form of `adapter` to the sinks of `kinds` (all kinds when None). One `Resolution` for each form.

    A form with a drop, and a names-only form, is resolved at once. A whole or indexed form is linked when a sink is in its unit,
    or a binding of it reaches a sink that uses the bound name, or the function it is passed to uses it in a sink. A form that is
    not linked is resolved when it is bound and every use of the bound name is in a drop position; otherwise it is unproven."""
    wanted = None if kinds is None else frozenset(kinds)
    sinks = [sink for sink in adapter.sinks if wanted is None or sink.kind in wanted]
    by_unit: dict[tuple[int, int], list[Sink]] = {}
    for sink in sinks:
        unit = adapter.unit(sink.node)
        by_unit.setdefault((unit.start_byte, unit.end_byte), []).append(sink)
    users: dict[str, list[tuple[int, Sink]]] = defaultdict(list)
    for order, sink in enumerate(sinks):
        for name in adapter.refs(sink.node):
            users[name].append((order, sink))
    by_name: dict[str, tuple[list[tuple[int, Sink]], list[int]]] = {}
    for name, candidates in users.items():  # the sinks that use each name, by position, with their start bytes for a search
        candidates.sort(key=lambda item: (item[1].node.start_byte, item[0]))
        by_name[name] = (candidates, [sink.node.start_byte for _order, sink in candidates])
    results: list[Resolution] = []
    undropped: dict[str, bool] = {}
    for form in adapter.forms:
        result = Resolution(form)
        results.append(result)
        if form.drop is not None:
            result.resolved = True
            continue
        unit = adapter.unit(form.node)
        for sink in by_unit.get((unit.start_byte, unit.end_byte), ()):
            result.links.append(Link(form, sink, "unit", adapter.narrowing(form, sink)))
        bindings = adapter.bindings_of(form)
        for binding in bindings:
            result.links.extend(_reached(adapter, form, binding, by_name))
        if not result.links:
            _classify(adapter, bindings, result, undropped)
    return results


def _reached(adapter: Adapter, form: Form, binding: Binding,
             by_name: dict[str, tuple[list[tuple[int, Sink]], list[int]]]) -> list[Link]:
    """The sinks `binding` reaches that use its name: in the units of its scope, in order, up to the first unit that assigns the
    name again (spec 3.2: no assignment lies on the way, so a use after one is unproven). The sinks that use the name are read from
    an index, so a binding costs what it reaches and not what its scope holds (spec 3.6)."""
    scope = binding.scope
    found_by_name = by_name.get(binding.name)
    if found_by_name is None or not len(scope):
        return []
    candidates, starts = found_by_name
    if binding.kind == "assign":
        last = adapter.first_assigning(scope, binding.name)
        if last is not None:
            scope = scope.through(last)
    home = textread.function_of(adapter.lang, binding.unit)
    how = {"assign": "binding", "loop": "loop", "param": "call"}[binding.kind]
    found: list[tuple[int, int, Link]] = []
    for index in range(bisect_left(starts, scope.first_start), len(candidates)):
        order, sink = candidates[index]
        if sink.node.start_byte >= scope.last_end:
            break
        adapter._tick()
        at = scope.unit_at(sink.node.start_byte, sink.node.end_byte)
        if at is None:
            continue
        if binding.kind != "param" and textread.function_of(adapter.lang, sink.node) != home:
            continue  # the use may not be in another function
        found.append((at, order, Link(form, sink, how, adapter.narrowing(form, sink))))
    found.sort(key=lambda item: item[:2])
    return [link for _at, _order, link in found]


def _classify(adapter: Adapter, bindings: list[Binding], result: Resolution, undropped: dict[str, bool]) -> None:
    """A form no sink is linked to is resolved when it is bound and every use of the bound names is in a drop position (or there
    is none); it is unproven otherwise (spec 3.4): not bound at all, or a use the link did not prove."""
    plain = [binding for binding in bindings if not binding.callback]  # a callback's parameters never resolve the form (D108)
    if not plain:
        result.reasons.append("the form is not in the unit of a print, write or send, and is not bound to a name")
        return
    for binding in plain:
        if binding.passed:  # the form went into a call the link cannot follow: what the result is kept in proves nothing
            result.reasons.append(f"the form is passed to a call out of reach and its result is kept in {binding.name}")
            return
        if binding.name not in undropped:  # one answer for each name, however many forms are bound to it
            undropped[binding.name] = any(drop is None for _use, drop in adapter.uses_of(binding.name))
        if undropped[binding.name]:
            result.reasons.append(f"the value of {binding.name} is used where the link cannot be proven (assigned again, "
                                  "in another function, or passed on)")
            return
    for binding in bindings:  # what the other bindings resolve stays unproven where a parameter's value leaves its callback
        if binding.callback and adapter.leaves(binding):
            result.reasons.append(f"the value of {binding.name} is used where the link cannot be proven (assigned again, "
                                  "in another function, or passed on)")
            return
    result.resolved = True
