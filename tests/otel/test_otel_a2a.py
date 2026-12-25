"""Agent-to-agent calls (`a2a` and `kong_a2a`) beyond the shared vectors of `tests/vectors/otel/a2a.json`: the length of
each field, odd values, content, requests that mix these spans with others, ids shaped like an email address, and
that no other dialect and no log record gains anything from an A2A attribute."""
from __future__ import annotations

import ast
import hashlib
import inspect
import json
import math
import os
import time
from pathlib import Path

import pytest

from otel_support import build_request, json_bytes, reference_protobuf, vectors
from spellwarden_scan.otel import decode, dialects, normalise

A2A_DIALECTS = ("a2a", "kong_a2a")
A2A_FIELDS = ("a2a_method", "a2a_message_id", "a2a_task_id", "a2a_context_id", "a2a_task_state", "a2a_protocol_version",
              "a2a_route", "a2a_request_parent_span_id", "a2a_balancer_span_id", "agent_id", "agent_version")
SPAN_OF = {
    "a2a": {"name": "SendMessage", "kind": 3, "attributes": {"a2a.method.name": "SendMessage"}},
    "kong_a2a": {"name": "kong.a2a", "kind": 1, "attributes": {"kong.a2a.operation": "message/send"}},
}
# (field, its limit, the dialect, the attribute it is read from there)
SOURCES = (
    ("a2a_method", 64, "a2a", "a2a.method.name"),
    ("a2a_method", 64, "kong_a2a", "kong.a2a.operation"),
    ("a2a_message_id", 128, "a2a", "a2a.message.id"),
    ("a2a_message_id", 128, "kong_a2a", "a2a.message.id"),
    ("a2a_task_id", 128, "a2a", "a2a.task.id"),
    ("a2a_task_id", 128, "a2a", "kong.a2a.task.id"),
    ("a2a_task_id", 128, "kong_a2a", "a2a.task.id"),
    ("a2a_task_id", 128, "kong_a2a", "kong.a2a.task.id"),
    ("a2a_context_id", 128, "a2a", "gen_ai.conversation.id"),
    ("a2a_context_id", 128, "a2a", "kong.a2a.context.id"),
    ("a2a_context_id", 128, "kong_a2a", "kong.a2a.context.id"),
    ("a2a_task_state", 32, "a2a", "a2a.task.state"),
    ("a2a_task_state", 32, "kong_a2a", "kong.a2a.task.state"),
    ("a2a_protocol_version", 16, "a2a", "a2a.protocol.version"),
    ("a2a_protocol_version", 16, "kong_a2a", "kong.a2a.protocol.version"),
    ("agent_id", 128, "a2a", "gen_ai.agent.id"),
    ("agent_id", 128, "kong_a2a", "gen_ai.agent.id"),
    ("agent_version", 64, "a2a", "gen_ai.agent.version"),
    ("agent_version", 64, "kong_a2a", "gen_ai.agent.version"),
)
EACH_SOURCE = pytest.mark.parametrize(("field", "limit", "dialect", "attribute"), SOURCES,
                                      ids=[f"{dialect}:{attribute}" for _, _, dialect, attribute in SOURCES])
ID_SOURCES = tuple(row for row in SOURCES if row[0] in ("a2a_message_id", "a2a_task_id", "a2a_context_id", "agent_id"))
BUDGET_S = 2.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def _traces(items: list[dict], *, service: str = "orders-agent") -> dict:
    return build_request({"signal": "traces", "resource": {"service.name": service}, "items": items})


def _normalised(document: dict, *, signal: str = "traces", content: bool = False):
    return normalise(decode(json_bytes(document), signal=signal, encoding="json"), content=content)


def _a2a_record(dialect: str, attributes: dict) -> dict:
    """The one record of a span of `dialect` that also carries `attributes`."""
    span = SPAN_OF[dialect]
    result = _normalised(_traces([{**span, "attributes": {**span["attributes"], **attributes}}]))
    (record,) = result.records
    assert record.dialect == dialect and record.kind == "delegation"
    return record.to_dict()


# --- the fields -----------------------------------------------------------------------------------------------------

@EACH_SOURCE
def test_a_limit_is_kept_whole_and_one_past_it_is_cut(field, limit, dialect, attribute):
    whole = "x" * limit
    assert _a2a_record(dialect, {attribute: whole})[field] == whole
    assert _a2a_record(dialect, {attribute: whole + "y"})[field] == "x" * (limit - 1) + "…"


@EACH_SOURCE
def test_a_field_loses_its_control_characters_and_is_nfc(field, limit, dialect, attribute):  # noqa: ARG001
    assert _a2a_record(dialect, {attribute: "a\x00\x1b\x85e\u0301"})[field] == "a\u00e9"


@pytest.mark.parametrize("dialect", A2A_DIALECTS)
def test_a_one_mebibyte_value_is_cut(dialect):
    own = {attribute: "x" * (1 << 20) for _, _, of, attribute in SOURCES if of == dialect}
    record = _a2a_record(dialect, own)
    for field, limit, of, _ in SOURCES:
        if of == dialect:
            assert record[field] == "x" * (limit - 1) + "…", field


@pytest.mark.parametrize(("value", "expected"), [
    (1.0, "1"), (7, "7"), (0, "0"), (-3.0, "-3"), (-0.0, "0"), (9007199254740991.0, "9007199254740991"),
    (-9007199254740991.0, "-9007199254740991"), (9007199254740993, "9007199254740993"), ("1.0", "1.0"),
    (9007199254740992.0, None), (-9007199254740992.0, None), (1e300, None), (1.5, None), (math.nan, None),
    (math.inf, None), (-math.inf, None), (True, None), (False, None), ([1.0], None), ({"id": 1}, None),
    ({"$bytes": "MQ=="}, None), (None, None), ("", None),
])
def test_numbers_as_a_task_id(value, expected):
    # JSON only: the reference package takes NaN and the infinities as quoted text, `build_request` writes them bare.
    assert _a2a_record("kong_a2a", {"kong.a2a.task.id": value}).get("a2a_task_id") == expected


@pytest.mark.parametrize("attribute", ["a2a.message.id", "a2a.task.id", "a2a.task.state", "a2a.protocol.version", "kong.a2a.context.id",
                                       "kong.a2a.task.state", "kong.a2a.protocol.version", "gen_ai.agent.id", "gen_ai.agent.version"])
@pytest.mark.parametrize("value", [7, 1.0, True, ["completed"], {"id": "x"}, {"$bytes": "eA=="}, None, "", "\x00"])
def test_a_value_that_is_no_text_leaves_its_field_absent(attribute, value):
    for dialect in A2A_DIALECTS:
        record = _a2a_record(dialect, {attribute: value})
        assert set(record) & set(A2A_FIELDS) == {"a2a_method"}


# --- the error Kong names -------------------------------------------------------------------------------------------

def test_the_error_kong_names_is_the_error_type_of_the_call():
    record = _a2a_record("kong_a2a", {"kong.a2a.error": "task_not_found"})
    assert (record["error_type"], record["status"]) == ("task_not_found", "error")
    assert _a2a_record("kong_a2a", {"kong.a2a.error": "task\x00_not\x1b_found\x85"})["error_type"] == "task_not_found"
    assert _a2a_record("kong_a2a", {"kong.a2a.error": "e\u0301"})["error_type"] == "\u00e9"
    assert _a2a_record("kong_a2a", {"kong.a2a.error": "x" * 64})["error_type"] == "x" * 64
    assert _a2a_record("kong_a2a", {"kong.a2a.error": "x" * 65})["error_type"] == "x" * 63 + "…"


def test_the_error_type_every_dialect_reads_goes_before_the_one_of_kong():
    both = {"kong.a2a.error": "internal_error", "error.type": "timeout"}
    assert _a2a_record("kong_a2a", both)["error_type"] == "timeout"
    for unusable in ("", "\x00", " ", "\u200b", 5, None, ["timeout"]):
        assert _a2a_record("kong_a2a", {**both, "error.type": unusable})["error_type"] == "internal_error", unusable


@pytest.mark.parametrize("value", ["", "\x00\x1f", " ", "\u200b", 7, 1.0, True, ["task_not_found"], {"code": "x"}, {"$bytes": "eA=="}, None])
def test_an_error_of_kong_that_is_no_usable_text_is_none(value):
    record = _a2a_record("kong_a2a", {"kong.a2a.error": value})
    assert "error_type" not in record and record["status"] == "unset"


def test_the_error_kong_names_is_read_on_its_own_span_only():
    record = _a2a_record("a2a", {"kong.a2a.error": "task_not_found"})
    assert "error_type" not in record and record["status"] == "unset"


# --- ids shaped like an email address -------------------------------------------------------------------------------

@pytest.mark.parametrize(("field", "limit", "dialect", "attribute"), ID_SOURCES,
                         ids=[f"{dialect}:{attribute}" for _, _, dialect, attribute in ID_SOURCES])
def test_an_id_shaped_like_an_email_address_reads_as_a_session_id_does(field, limit, dialect, attribute):
    hashed = "sha256:" + hashlib.sha256(b"dana@example.com").hexdigest()[:32]
    for sent, kept in (("dana@example.com", hashed), ("dana@exam\x00ple.com", hashed), ("dana@host", "dana@host"),
                       ("a b@example.com", "a b@example.com"), ("task-1", "task-1"), ("x" * 129, "x" * (limit - 1) + "…")):
        assert _a2a_record(dialect, {attribute: sent})[field] == kept, sent
        assert _a2a_record(dialect, {"session.id": sent})["session_value"] == kept, sent


def test_the_other_fields_are_as_sent_when_shaped_like_an_email_address():
    for field, _, dialect, attribute in SOURCES:
        if field in ("a2a_method", "a2a_task_state", "a2a_protocol_version", "agent_version"):
            assert _a2a_record(dialect, {attribute: "d@example.com"})[field] == "d@example.com"


@pytest.mark.parametrize("sent", ["a@" + "." * 65_536 + " ", "a@" + ".b" * 32_768 + "@", "a@" + "b" * 65_536, "@" * 65_536])
def test_a_long_id_is_read_in_time_that_follows_its_length(sent):
    started = time.perf_counter()
    record = _a2a_record("a2a", {"a2a.message.id": sent})
    assert time.perf_counter() - started < BUDGET_S
    assert record["a2a_message_id"] == sent[:127] + "…"


@pytest.mark.parametrize("dialect", A2A_DIALECTS)
def test_long_runs_of_combining_marks_are_read_in_time_that_follows_their_length(dialect):
    """In every field at once; NFC puts the marks below a letter (U+0316) before those above it (U+0301)."""
    own = {attribute: "\u0301\u0316" * 32_768 for _, _, of, attribute in SOURCES if of == dialect}
    started = time.perf_counter()
    record = _a2a_record(dialect, own)
    assert time.perf_counter() - started < BUDGET_S
    for field, limit, of, _ in SOURCES:
        if of == dialect:
            assert record[field] == "\u0316" * (limit - 1) + "…", field


# --- content and counts ---------------------------------------------------------------------------------------------

def test_content_only_from_the_closed_list_and_only_when_on():
    extra = {"gen_ai.input.messages": "listed input", "gen_ai.output.messages": "listed output", "input.value": "no", "output.value": "no",
             "a2a.message.parts": "no", "a2a.task.id": "task-1", "kong.a2a.payload": "no", "kong.a2a.task.id": "task-1"}
    events = [{"name": "gen_ai.user.message", "attributes": {"content": "listed event"}},
              {"name": "a2a.message", "attributes": {"content": "no"}}]
    items = [{**span, "attributes": {**span["attributes"], **extra}, "events": events} for span in SPAN_OF.values()]
    off = _normalised(_traces(items))
    assert off.stats.content_items == 0 and [record.content for record in off.records] == [(), ()]
    on = _normalised(_traces(items), content=True)
    assert [record.dialect for record in on.records] == ["a2a", "kong_a2a"]
    for record in on.records:
        assert [(item.kind, item.text) for item in record.content] == [
            ("input", "listed input"), ("output", "listed output"), ("input", '{"content":"listed event"}')]


CHAIN = {"name": "chain", "attributes": {"openinference.span.kind": "CHAIN"}}
TOOL = {"name": "tool", "attributes": {"openinference.span.kind": "TOOL"}}


@pytest.mark.parametrize("dialect", A2A_DIALECTS)
def test_delegations_do_not_widen_the_allowance_for_other_records(dialect):
    def others(result) -> int:
        return sum(1 for record in result.records if record.kind == "other")

    floor = _normalised(_traces([CHAIN] * 150 + [SPAN_OF[dialect]] * 100))
    assert (others(floor), floor.stats.counted, floor.stats.kept, floor.stats.ignored) == (100, 100, 200, 50)
    scaled = _normalised(_traces([CHAIN] * 200 + [TOOL] * 60 + [SPAN_OF[dialect]] * 50))
    assert (others(scaled), scaled.stats.counted) == (120, 110)
    assert scaled.stats.by_dialect == {dialect: 50, "openinference": 180}


# --- the other dialects ---------------------------------------------------------------------------------------------

TRACE_VECTORS = [vector for name in ("claude_code.json", "content.json", "dialects.json", "fields.json", "identifiers.json")
                 for vector in vectors(name) if vector["signal"] == "traces"]


def _foreign_spans(number: int) -> list[dict]:
    """An `a2a` span and Kong's tree of three spans, as OTLP/JSON, in a trace and with span ids of their own."""
    trace = f"{number:032x}"
    items = [
        {**SPAN_OF["a2a"], "trace_id": trace, "span_id": f"{number}a00000000000001", "attributes": {
            "a2a.method.name": "SendMessage", "a2a.message.id": "message-1", "gen_ai.conversation.id": "ctx-1", "gen_ai.input.messages": "hi"}},
        {"name": "kong", "kind": 2, "trace_id": trace, "span_id": f"{number}a00000000000002", "attributes": {"http.route": "/a2a/billing"}},
        {"name": "kong.access.plugin.ai-a2a-proxy", "trace_id": trace, "span_id": f"{number}a00000000000003",
         "parent_span_id": f"{number}a00000000000002"},
        {**SPAN_OF["kong_a2a"], "trace_id": trace, "span_id": f"{number}a00000000000004", "parent_span_id": f"{number}a00000000000003"},
    ]
    return _traces(items)["resourceSpans"][0]["scopeSpans"][0]["spans"]


@pytest.mark.parametrize("vector", TRACE_VECTORS, ids=[vector["name"] for vector in TRACE_VECTORS])
@pytest.mark.parametrize("encoding", ["json", "protobuf"])
def test_a2a_spans_change_no_record_of_another_dialect(vector, encoding):
    def records(document: dict, content: bool) -> list[dict]:
        body = json_bytes(document) if encoding == "json" else reference_protobuf(document, "traces")
        return [record.to_dict(content=True) for record in normalise(decode(body, signal="traces", encoding=encoding), content=content).records]

    mixed = build_request(vector)
    scope = mixed["resourceSpans"][0]["scopeSpans"][0]
    scope["spans"] = _foreign_spans(1) + scope["spans"] + _foreign_spans(2)
    for content in (False, True):
        alone, together = records(build_request(vector), content), records(mixed, content)
        assert [record["dialect"] for record in together[:2] + together[-2:]] == ["a2a", "kong_a2a"] * 2
        assert json.dumps(together[2:-2]) == json.dumps(alone)


# Every attribute the new fields are read from but the one that makes a span an `a2a` span and the one that is also the
# session of any span, and the route of a request span: each with a value found nowhere else.
FOREIGN = {name: f"foreign-{index}-value" for index, name in enumerate((
    "a2a.message.id", "a2a.task.id", "a2a.task.state", "a2a.protocol.version", "kong.a2a.operation", "kong.a2a.task.id",
    "kong.a2a.task.state", "kong.a2a.context.id", "kong.a2a.protocol.version", "gen_ai.agent.id", "gen_ai.agent.version",
    "http.route", "kong.a2a.error"))}
METHOD = {"a2a.method.name": "foreign-method-value"}
OTHER_SPANS = {
    "claude_code": ("claude-code", {"name": "claude_code.tool", "attributes": {"tool_name": "Read", "tool_input": "{}"}}),
    "claude_platform": ("claude-platform", {"name": "anthropic.messages", "attributes": {"gen_ai.operation.name": "chat", "gen_ai.input.messages": "hi"}}),
    "openinference": ("oi-app", {"name": "llm", "attributes": {"openinference.span.kind": "LLM", "input.value": "hi"}}),
    "genai_legacy": ("legacy-app", {"name": "chat", "attributes": {"gen_ai.system": "openai", "gen_ai.operation.name": "chat", "gen_ai.prompt": "hi"}}),
    "genai": ("genai-app", {"name": "invoke_agent planner", "attributes": {"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": "planner",
                                                                           "gen_ai.input.messages": "hi"}}),
    "mcp": ("mcp-server", {"name": "tools/call", "kind": 2, "attributes": {"mcp.method.name": "tools/call", "gen_ai.tool.call.arguments": "{}"}}),
}
OTHER_LOGS = {
    "tool_result": ("claude-code", {"event_name": "claude_code.tool_result", "attributes": {"tool_name": "Bash", "tool_parameters": "{}"}}),
    "tool_decision": ("claude-code", {"event_name": "claude_code.tool_decision", "attributes": {"decision": "accept", "source": "hook"}}),
    "message event": ("legacy-app", {"event_name": "gen_ai.user.message", "body": {"content": "hi"}}),
    "operation details": ("genai-app", {"event_name": "gen_ai.client.inference.operation.details", "attributes": {"gen_ai.input.messages": "hi"}}),
}


def _leaves_no_trace(signal: str, service: str, item: dict, extra: dict, content: bool) -> dict | None:
    """The record of `item`, after asserting that `extra` changes nothing in it; None when it gives none."""
    def result(attributes: dict):
        document = build_request({"signal": signal, "resource": {"service.name": service}, "items": [{**item, "attributes": attributes}]})
        return _normalised(document, signal=signal, content=content)

    own = item.get("attributes", {})
    plain, carrying = result(own), result({**own, **extra})
    text = json.dumps(carrying.to_dict(content=True))
    assert text == json.dumps(plain.to_dict(content=True))
    assert [value for value in extra.values() if value in text] == []
    if not carrying.records:
        return None
    (record,) = carrying.records
    assert set(record.to_dict()) & set(A2A_FIELDS) == set()
    return record.to_dict(content=True)


def test_the_foreign_attributes_are_those_of_the_tables():
    sources = {source.attribute for field in dialects.A2A_FIELD_SOURCES.values() for source in field.sources}
    assert sources - {"a2a.method.name", "gen_ai.conversation.id"} == set(FOREIGN) - {"http.route", "kong.a2a.error"}


@pytest.mark.parametrize("content", [False, True])
def test_the_a2a_attributes_leave_no_trace_on_another_dialect(content):
    for dialect, (service, span) in OTHER_SPANS.items():
        record = _leaves_no_trace("traces", service, span, FOREIGN, content)
        assert record["dialect"] == dialect and ("content" in record) == content
        if dialect in ("claude_code", "claude_platform"):
            assert _leaves_no_trace("traces", service, span, {**FOREIGN, **METHOD}, content)["dialect"] == dialect
    for name, (service, log) in OTHER_LOGS.items():
        for extra in (FOREIGN, {**FOREIGN, **METHOD}):
            record = _leaves_no_trace("logs", service, log, extra, content)
            # Without content a GenAI event gives no record at all.
            assert (record is not None) == (content or service == "claude-code"), name


def test_no_log_record_is_a_delegation_record():
    attributes = {**METHOD, "kong.a2a.operation": "message/send", "event.name": "kong.a2a"}
    logs = [{"event_name": name, "body": "kong.a2a", "attributes": attributes} for name in ("kong.a2a", "a2a.method.name", "")]
    document = build_request({"signal": "logs", "resource": {"service.name": "kong"}, "items": logs})
    result = _normalised(document, signal="logs", content=True)
    assert (result.records, result.stats.ignored, result.stats.counted) == ((), 3, 0)


# --- where the names stand ------------------------------------------------------------------------------------------

def test_the_a2a_attribute_names_stand_in_the_tables():
    tree = ast.parse(Path(inspect.getsourcefile(normalise)).read_text(encoding="utf-8"))
    docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                  if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and ast.get_docstring(node, clean=False) is not None}
    constants = [node.value for node in ast.walk(tree)
                 if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings]
    assert "gen_ai.agent.name" in constants  # the walk does read the names the shared fields use
    assert [text for text in constants if text.startswith(("a2a.", "kong.a2a"))
            or text in ("gen_ai.agent.id", "gen_ai.agent.version", "http.route")] == []


# Text that shows nothing: white space, a hidden character, both, and white space beside a control character.
BLANK = {"space": " ", "spaces": "   ", "space-and-controls": " \t\n", "no-break-space": "\u00a0", "em-space": "\u2003",
         "zero-width-space": "\u200b", "spaces-and-hidden": " \u200b\ufeff "}


@pytest.mark.parametrize("value", ["", "\x00\x1f", 7, True, None, ["SendMessage"], {"name": "SendMessage"}, *BLANK.values()],
                         ids=["empty", "controls", "number", "boolean", "null", "list", "object", *BLANK])
def test_a_method_that_is_no_usable_text_does_not_make_a_span_a_delegation(value):
    """Such a span is what its other attributes say, as if the method were not there, and is ignored when they say nothing."""
    named = {"openinference.span.kind": "TOOL", "tool.name": "search"}
    with_method, without = (_normalised(_traces([{"name": "call", "kind": 3, "attributes": attributes}]))
                            for attributes in ({**named, "a2a.method.name": value}, named))
    assert [(record.dialect, record.kind) for record in with_method.records] == [("openinference", "tool")]
    assert with_method.records == without.records
    assert _normalised(_traces([{"name": "call", "kind": 3, "attributes": {"a2a.method.name": value}}])).records == ()


@pytest.mark.parametrize("blank", BLANK.values(), ids=BLANK)
def test_a_blank_value_does_not_take_the_place_of_the_one_kong_sent(blank):
    """A field is read from the first of its attributes that says something; without one the record lacks the field."""
    kong = {"kong.a2a.operation": "message/send", "kong.a2a.task.id": "task-1"}
    (record,) = _normalised(_traces([{"name": "kong.a2a", "attributes": {
        "a2a.method.name": blank, "a2a.task.id": blank, **kong}}])).records
    assert (record.dialect, record.a2a_method, record.a2a_task_id) == ("kong_a2a", "SendMessage", "task-1")
    (record,) = _normalised(_traces([{"name": "kong.a2a", "attributes": dict.fromkeys(kong, blank)}])).records
    assert (record.dialect, record.a2a_method, record.a2a_task_id) == ("kong_a2a", None, None)


@pytest.mark.parametrize("blank", BLANK.values(), ids=BLANK)
def test_a_blank_route_above_a_call_through_kong_is_no_route(blank):
    record = _normalised(_traces([
        {"name": "POST", "kind": 2, "span_id": "0000000000000a01", "attributes": {"http.route": blank}},
        {"name": "kong.a2a", "parent_span_id": "0000000000000a01", "attributes": {"kong.a2a.operation": "message/send"}},
    ])).records[-1]
    assert (record.dialect, record.a2a_method, record.a2a_route) == ("kong_a2a", "SendMessage", None)


def test_a_method_with_white_space_or_a_hidden_character_beside_its_text_stays_as_sent():
    for sent in (" SendMessage ", "Send Message", "Send\u200bMessage", "."):
        (record,) = _normalised(_traces([{"name": "call", "kind": 3, "attributes": {"a2a.method.name": sent}}])).records
        assert (record.dialect, record.a2a_method) == ("a2a", sent)
