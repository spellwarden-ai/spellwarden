"""Engine 1.34.0 (text reading model spec 3.2, 3.4): linking a whole-environment form to a sink on a syntax tree, for any language.
A language gives its `Adapter` (the forms, the sinks, what an assignment binds, what a reference looks like); this module applies
the one rule: a form and a sink in one unit are linked, a binding reaches the sinks that use its name, a loop links the sinks of its
body that use the loop's variable, and a function defined in the same file is followed one call deep. What cannot be proven is
`unproven`, never silent (D51).

Pure; no bound of its own. Every walk is iterative and ticks the scan's meter."""
from __future__ import annotations

from collections.abc import Iterable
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


@dataclass
class Sink:
    """One place that prints, writes or sends. `kind` is `print`, `write` or `send`; `node` is the call or the command."""
    node: Any
    kind: str
    why: str = ""


@dataclass
class Binding:
    """A name that an assignment, a loop or a call gives a form. `unit` is the unit of the assignment (or the loop), `scope` the
    nodes whose sinks it reaches: the later units of its statement list (an assignment), the body of the loop, the body of the
    function a form is passed to."""
    name: str
    unit: Any
    scope: list[Any]
    kind: str  # "assign", "loop" or "param"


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

    def uses_of(self, name: str) -> list[tuple[Any, str | None]]:
        """Every reference to `name` that is a use and not a definition, with the drop of its position or None."""
        raise NotImplementedError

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
    lang = adapter.lang
    wanted = None if kinds is None else frozenset(kinds)
    sinks = [sink for sink in adapter.sinks if wanted is None or sink.kind in wanted]
    by_unit: dict[tuple[int, int], list[Sink]] = {}
    for sink in sinks:
        unit = textread.unit_of(lang, sink.node)
        by_unit.setdefault((unit.start_byte, unit.end_byte), []).append(sink)
    results: list[Resolution] = []
    for form in adapter.forms:
        result = Resolution(form)
        results.append(result)
        if form.drop is not None:
            result.resolved = True
            continue
        unit = textread.unit_of(lang, form.node)
        for sink in by_unit.get((unit.start_byte, unit.end_byte), ()):
            result.links.append(Link(form, sink, "unit", adapter.narrowing(form, sink)))
        bindings = adapter.bindings_of(form)
        for binding in bindings:
            result.links.extend(_reached(adapter, form, binding, sinks))
        if not result.links:
            _classify(adapter, bindings, result)
    return results


def _reached(adapter: Adapter, form: Form, binding: Binding, sinks: list[Sink]) -> list[Link]:
    """The sinks `binding` reaches that use its name: in the units of its scope, in order, up to the first unit that assigns the
    name again (spec 3.2: no assignment lies on the way, so a use after one is unproven)."""
    found: list[Link] = []
    home = textread.function_of(adapter.lang, binding.unit)
    for unit in binding.scope:
        for sink in sinks:
            if sink.node.start_byte < unit.start_byte or sink.node.end_byte > unit.end_byte:
                continue
            if binding.kind != "param" and textread.function_of(adapter.lang, sink.node) != home:
                continue  # the use may not be in another function
            if binding.name in adapter.refs(sink.node):
                how = {"assign": "binding", "loop": "loop", "param": "call"}[binding.kind]
                found.append(Link(form, sink, how, adapter.narrowing(form, sink)))
        if binding.kind == "assign" and binding.name in adapter.assigned(unit):
            break
    return found


def _classify(adapter: Adapter, bindings: list[Binding], result: Resolution) -> None:
    """A form no sink is linked to is resolved when it is bound and every use of the bound names is in a drop position (or there
    is none); it is unproven otherwise (spec 3.4): not bound at all, or a use the link did not prove."""
    if not bindings:
        result.reasons.append("the form is not in the unit of a print, write or send, and is not bound to a name")
        return
    for binding in bindings:
        for _use, drop in adapter.uses_of(binding.name):
            if drop is None:
                result.reasons.append(f"the value of {binding.name} is used where the link cannot be proven (assigned again, "
                                      "in another function, or passed on)")
                return
    result.resolved = True
