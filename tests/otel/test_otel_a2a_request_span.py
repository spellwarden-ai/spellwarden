"""The two fields of a `kong_a2a` record that stand on another span: the route of the request span above it, and the parent
of that span. The lookup goes by trace id and span id inside one request, at most 8 levels up. Level 1 is the span that
`parent_span_id` names, level 2 the parent of that one. Kong's own tree is in `tests/vectors/otel/a2a.json`; here are the
ids, links and sizes a sender can choose."""
from __future__ import annotations

import os
import time

import pytest

from otel_support import TRACE_ID, build_request, json_bytes, reference_protobuf
from spellwarden_scan.otel import decode, normalise

BUDGET_S = 2.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
CALL, PLUGIN, REQUEST, CALLER, ABOVE = (f"{number:016x}" for number in (0xC1, 0xB1, 0xA1, 0xF1, 0xF2))
OTHER_TRACE = "0af7651916cd43dd8448eb211c80319c"
NO_IDS = ("", "0" * 16)
NEITHER = (None, None)


def _span(span_id: str, parent: str = "", *, name: str = "above", trace: str = TRACE_ID, **attributes: object) -> dict:
    """A span as an item of a vector; `route=` is its `http.route`, any value."""
    if "route" in attributes:
        attributes["http.route"] = attributes.pop("route")
    return {"name": name, "trace_id": trace, "span_id": span_id, "parent_span_id": parent, "attributes": attributes}


def _call(parent: str = PLUGIN, *, span_id: str = CALL, **more: object) -> dict:
    return _span(span_id, parent, name="kong.a2a", **{"kong.a2a.operation": "message/send", **more})


def _document(items: list[dict]) -> dict:
    return build_request({"signal": "traces", "resource": {"service.name": "kong"}, "items": items})


def _records(document: dict) -> list:
    """The records of the request, the same from OTLP/JSON and from protobuf."""
    read = [normalise(decode(body, signal="traces", encoding=encoding), content=False).records
            for body, encoding in ((json_bytes(document), "json"), (reference_protobuf(document, "traces"), "protobuf"))]
    assert read[0] == read[1]
    return list(read[0])


def _found(*items: dict) -> tuple[str | None, str | None]:
    """`(a2a_route, a2a_request_parent_span_id)` of the one record of `items`."""
    (record,) = _records(_document(list(items)))
    assert record.dialect == "kong_a2a"
    return record.a2a_route, record.a2a_request_parent_span_id


# --- where the span above is looked for -----------------------------------------------------------------------------

def test_the_request_span_is_found_in_another_resource_or_scope_and_after_the_call():
    call, plugin, request = _call(), _span(PLUGIN, REQUEST), _span(REQUEST, CALLER, route="/a2a/billing")
    apart = _document([call])
    apart["resourceSpans"] += _document([plugin])["resourceSpans"] + _document([request])["resourceSpans"]
    scopes = _document([call])
    for item in (plugin, request):
        scopes["resourceSpans"][0]["scopeSpans"] += _document([item])["resourceSpans"][0]["scopeSpans"]
    for document in (apart, scopes, _document([call, plugin, request]), _document([request, call, plugin])):
        (record,) = _records(document)
        assert (record.a2a_route, record.a2a_request_parent_span_id) == ("/a2a/billing", CALLER)


def test_each_call_of_a_request_gets_the_route_of_its_own_request_span():
    items = []
    for number in range(1, 4):
        request, plugin, call = (f"{number}{level:015x}" for level in (1, 2, 3))
        items += [_call(plugin, span_id=call), _span(plugin, request), _span(request, f"{number}{9:015x}", route=f"/a2a/{number}")]
    assert [(record.a2a_route, record.a2a_request_parent_span_id) for record in _records(_document(items))] == [
        (f"/a2a/{number}", f"{number}{9:015x}") for number in range(1, 4)]


def _chain(levels: int) -> list[dict]:
    """A call below `levels` spans, of which only the top one carries a route."""
    ids = [CALL, *(f"{0xE0 + level:016x}" for level in range(1, levels + 1))]
    spans = [_span(ids[level], ids[level + 1]) for level in range(1, levels)]
    return [_call(ids[1]), *spans, _span(ids[levels], CALLER, route="/top")]


def test_a_route_is_found_eight_levels_up_and_not_nine():
    assert _found(*_chain(1)) == ("/top", CALLER)
    assert _found(*_chain(8)) == ("/top", CALLER)
    assert _found(*_chain(9)) == NEITHER


def test_a_parent_id_of_another_trace_is_no_parent():
    assert _found(_call(REQUEST), _span(REQUEST, CALLER, trace=OTHER_TRACE, route="/other")) == NEITHER
    # The same span id in both traces: the one of the call's own trace.
    assert _found(_span(REQUEST, ABOVE, trace=OTHER_TRACE, route="/other"), _call(REQUEST), _span(REQUEST, CALLER, route="/own")) == ("/own", CALLER)


# --- ids that lead nowhere ------------------------------------------------------------------------------------------

def test_a_cycle_ends_the_lookup():
    assert _found(_call(CALL)) == NEITHER  # its own parent
    assert _found(_call(CALL, **{"http.route": "/own"})) == NEITHER
    assert _found(_call(PLUGIN), _span(PLUGIN, PLUGIN)) == NEITHER
    assert _found(_call(PLUGIN), _span(PLUGIN, REQUEST), _span(REQUEST, PLUGIN)) == NEITHER
    assert _found(_call(PLUGIN), _span(PLUGIN, REQUEST), _span(REQUEST, ABOVE), _span(ABOVE, PLUGIN)) == NEITHER
    # Through the call itself, whose own route is not that of a request span.
    assert _found(_call(PLUGIN, **{"http.route": "/own"}), _span(PLUGIN, REQUEST), _span(REQUEST, CALL)) == NEITHER


def test_a_request_span_whose_parent_is_below_it_has_a_route_and_no_caller():
    assert _found(_call(REQUEST), _span(REQUEST, REQUEST, route="/r")) == ("/r", None)
    assert _found(_call(REQUEST), _span(REQUEST, CALL, route="/r")) == ("/r", None)
    assert _found(_call(PLUGIN), _span(PLUGIN, REQUEST), _span(REQUEST, CALL, route="/r")) == ("/r", None)
    assert _found(_call(PLUGIN), _span(PLUGIN, REQUEST), _span(REQUEST, PLUGIN, route="/r")) == ("/r", None)


@pytest.mark.parametrize("none", NO_IDS)
def test_an_id_that_is_empty_or_all_zero_matches_nothing(none):
    no_trace = none * 2
    route = {"route": "/r"}
    assert _found({**_call(REQUEST), "trace_id": no_trace}, _span(REQUEST, CALLER, trace=no_trace, **route)) == NEITHER
    assert _found(_call(none), _span(none, CALLER, **route)) == NEITHER
    assert _found(_call(REQUEST, span_id=none), _span(REQUEST, CALLER, **route)) == NEITHER
    assert _found(_call(PLUGIN), _span(PLUGIN, none), _span(none, CALLER, **route)) == NEITHER
    assert _found(_call(REQUEST), _span(REQUEST, CALLER, trace=no_trace, **route)) == NEITHER
    assert _found(_call(REQUEST), _span(REQUEST, none, **route)) == ("/r", None)


# --- which span counts ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["", "\x00\x1f", 5, 1.5, True, ["/a2a/billing"], {"route": "/a2a/billing"}, {"$bytes": "L2E="}, None])
def test_a_route_that_is_no_usable_text_ends_the_lookup_there(value):
    assert _found(_call(PLUGIN), _span(PLUGIN, REQUEST, route=value), _span(REQUEST, CALLER, route="/further-up")) == (None, REQUEST)


def test_two_spans_of_one_id_count_as_one_when_equal_and_as_none_when_not():
    call, first = _call(REQUEST), _span(REQUEST, CALLER, route="/r")
    alike = _span(REQUEST, CALLER, name="sent again", route="/r", **{"http.status_code": 200})
    other_parent, other_route = _span(REQUEST, ABOVE, route="/r"), _span(REQUEST, CALLER, route="/other")
    no_route, unusable = _span(REQUEST, CALLER), _span(REQUEST, CALLER, route=5)
    assert _found(call, first, alike, alike) == ("/r", CALLER)
    assert _found(call, unusable, unusable) == (None, CALLER)
    for other in (other_parent, other_route, no_route, unusable):
        assert _found(call, first, other) == _found(other, call, first) == NEITHER
        assert _found(call, first, other, first) == _found(call, first, other, other) == NEITHER  # a third one settles nothing
    # On the way up it is the same: the id between is not in the request.
    way = [_call(PLUGIN), _span(PLUGIN, REQUEST), first]
    assert _found(*way, _span(PLUGIN, REQUEST)) == ("/r", CALLER)
    assert _found(*way, _span(PLUGIN, ABOVE)) == NEITHER


def test_a_route_is_cleaned_and_cut_to_256_characters():
    def route(sent: str) -> str | None:
        return _found(_call(REQUEST), _span(REQUEST, route=sent))[0]

    assert route("/a\x002a\x1b/cafe\u0301\x85") == "/a2a/caf\u00e9"
    whole = "/" + "r" * 255
    assert route(whole) == whole
    assert route(whole + "s") == whole[:255] + "\u2026"
    assert route("/dana@example.com") == "/dana@example.com"  # as sent


# --- sizes ----------------------------------------------------------------------------------------------------------

def _within_the_budget(items: list[dict]) -> list:
    request = decode(json_bytes(_document(items)), signal="traces", encoding="json")
    started = time.perf_counter()
    result = normalise(request, content=False)
    elapsed = time.perf_counter() - started
    assert elapsed < BUDGET_S, f"{elapsed:.2f} s for {len(items)} spans (budget {BUDGET_S:.1f} s)"
    return [record for record in result.records if record.dialect == "kong_a2a"]


def test_a_route_that_is_a_long_run_of_combining_marks():
    """NFC puts the marks below a letter (U+0316) before those above it (U+0301)."""
    (record,) = _within_the_budget([_span(REQUEST, CALLER, route="\u0301\u0316" * 100_000), _call(REQUEST)])
    assert (record.a2a_route, record.a2a_request_parent_span_id) == ("\u0316" * 255 + "\u2026", CALLER)


@pytest.mark.slow
def test_a_large_route_shared_by_many_spans():
    calls = [_call(REQUEST, span_id=f"{number:016x}") for number in range(0x1000, 0x1000 + 5_000)]
    records = _within_the_budget([_span(REQUEST, CALLER, route="/" + "r" * ((1 << 20) - 1)), *calls])
    assert len(records) == 5_000
    assert {(record.a2a_route, record.a2a_request_parent_span_id) for record in records} == {("/" + "r" * 254 + "\u2026", CALLER)}


@pytest.mark.slow
def test_one_long_chain():
    """20,000 spans, each the parent of the next; the first carries a route, so the eight below it find it."""
    calls = [_call(f"{number - 1:016x}", span_id=f"{number:016x}") for number in range(2, 20_001)]
    records = _within_the_budget([_call("", span_id=f"{1:016x}", **{"http.route": "/top"}), *calls])
    assert len(records) == 20_000
    assert [record.a2a_route for record in records] == [None] + ["/top"] * 8 + [None] * 19_991


@pytest.mark.slow
def test_many_spans_under_one_id():
    calls = [_call(REQUEST, span_id=f"{number:016x}") for number in range(0x1000, 0x1000 + 10_000)]
    for routes, expected in (([f"/{number}" for number in range(10_000)], NEITHER), (["/r"] * 10_000, ("/r", CALLER))):
        records = _within_the_budget([*(_span(REQUEST, CALLER, route=route) for route in routes), *calls])
        assert len(records) == 10_000
        assert {(record.a2a_route, record.a2a_request_parent_span_id) for record in records} == {expected}
