"""Invariants 1 and 2, claims E5 and E6: an allow-list, never a deny-list. 1,000 generated spans and log records of
every dialect carry extra attributes, resource attributes and events whose values are unique sentinels; with content
off no sentinel reaches the output, and with content on only the sentinels of the content attributes of 4.6 do, as
content items. The spans include agent-to-agent calls, whose records take three values from other spans of the request: a tree of
Kong's spans with a sentinel in everything the others carry shows that nothing else of those reaches a record."""
from __future__ import annotations

import json
import random

import pytest

from otel_support import build_request, json_bytes
from spellwarden_scan.otel import decode, normalise

# 4.6, every named content attribute (the flattened families by one member each).
CONTENT_ATTRIBUTES = (
    "gen_ai.system_instructions", "gen_ai.input.messages", "gen_ai.prompt", "gen_ai.prompt.0.content", "llm.input_messages.0.content",
    "input.value", "gen_ai.output.messages", "gen_ai.completion", "gen_ai.completion.0.content", "llm.output_messages.0.content",
    "output.value", "gen_ai.tool.call.arguments", "tool_call.function.arguments", "tool_parameters", "tool_input",
    "gen_ai.tool.call.result", "prompt", "prompt_text", "user_prompt", "response",
)
# Invariant 2: never on the allow-list.
IDENTITY_ATTRIBUTES = ("user.id", "user.email", "user.account_uuid", "enduser.id", "organization.id", "client.address",
                       "client.port", "host.name", "host.id", "host.ip", "host.arch", "os.type", "process.owner")
OTHER_ATTRIBUTES = ("gen_ai.tool.definitions", "gen_ai.request.temperature", "http.request.header.authorization",
                    "db.statement", "exception.stacktrace", "mcp.session.id", "jsonrpc.request.id", "prompt.id",
                    "event.sequence", "terminal.type", "gen_ai.response.id", "mcp.resource.uri", "classifier_verdict",
                    # `http.route` is read from a span above a call through Kong only, and every generated span stands alone.
                    "a2a.tenant", "gen_ai.agent.description", "rpc.method", "rpc.system", "http.route",
                    "http.url", "http.client_ip", "net.peer.ip")
DIALECT_SPANS = (
    ("claude-code", "claude_code.tool", {"tool_name": "Read"}),
    ("claude-code", "claude_code.interaction", {}),
    ("claude-platform", "anthropic.messages", {"gen_ai.operation.name": "chat", "gen_ai.provider.name": "anthropic"}),
    ("oi-app", "llm", {"openinference.span.kind": "LLM"}),
    ("oi-app", "tool", {"openinference.span.kind": "TOOL"}),
    ("oi-app", "chain", {"openinference.span.kind": "CHAIN"}),
    ("legacy", "chat", {"gen_ai.system": "openai", "gen_ai.operation.name": "chat"}),
    ("genai", "execute_tool x", {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "x"}),
    ("genai", "invoke_agent", {"gen_ai.operation.name": "invoke_agent"}),
    ("mcp-server", "tools/call y", {"mcp.method.name": "tools/call"}),
    ("orders-agent", "SendMessage", {"a2a.method.name": "SendMessage"}),
    ("kong", "kong.a2a", {"kong.a2a.operation": "message/send"}),
)
DIALECT_LOGS = (
    ("claude-code", "claude_code.tool_result", {"tool_name": "Bash"}),
    ("claude-code", "claude_code.user_prompt", {}),
    ("claude-code", "claude_code.tool_decision", {"decision": "reject", "source": "hook"}),
    ("legacy", "gen_ai.user.message", {}),
    ("genai", "gen_ai.client.inference.operation.details", {}),
)


def _generate(seed: int) -> tuple[list[tuple[dict, str]], set[str], set[str]]:
    """`(requests, every sentinel, the sentinels placed under a content attribute)`."""
    rng = random.Random(seed)
    counter = iter(range(10**9))
    every: set[str] = set()
    content: set[str] = set()

    def sentinel(is_content: bool = False) -> str:
        value = f"xtra-{next(counter)}-{rng.getrandbits(48):012x}"
        every.add(value)
        if is_content:
            content.add(value)
        return value

    def extras() -> dict:
        values = {name: sentinel(True) for name in rng.sample(CONTENT_ATTRIBUTES, 6)}
        values.update({name: sentinel() for name in rng.sample(IDENTITY_ATTRIBUTES, 4)})
        values.update({name: sentinel() for name in rng.sample(OTHER_ATTRIBUTES, 3)})
        values[f"x.custom.{next(counter)}"] = sentinel()
        values[f"x.nested.{next(counter)}"] = {"inner": [sentinel(), {"deep": sentinel()}]}
        values["a2a.message.reference_task_ids"] = [sentinel(), sentinel()]
        return values

    requests = []
    for _ in range(100):
        service, name, base = rng.choice(DIALECT_SPANS)
        items = []
        for _ in range(8):
            events = [{"name": "exception", "attributes": {"exception.message": sentinel()}},
                      {"name": f"custom.{next(counter)}", "attributes": {"k": sentinel()}}]
            items.append({"name": name, "kind": rng.choice([1, 2, 3]), "attributes": {**base, **extras()}, "events": events})
        resource = {"service.name": service, **{attribute: sentinel() for attribute in IDENTITY_ATTRIBUTES}}
        requests.append((build_request({"signal": "traces", "resource": resource, "items": items}), "traces"))
    for _ in range(25):
        service, event, base = rng.choice(DIALECT_LOGS)
        # The body of a deprecated GenAI message event is that message (4.6); every other body is dropped.
        items = [{"event_name": event, "attributes": {**base, **extras()}, "body": sentinel(event.startswith("gen_ai."))}
                 for _ in range(8)]
        resource = {"service.name": service, "host.name": sentinel()}
        requests.append((build_request({"signal": "logs", "resource": resource, "items": items}), "logs"))
    return requests, every, content


def _found(text: str, sentinels: set[str]) -> set[str]:
    return {value for value in sentinels if value in text}


def test_no_sentinel_reaches_the_output_with_content_off():
    requests, every, _ = _generate(1)
    dialects = set()
    assert sum(len(doc["resourceSpans" if signal == "traces" else "resourceLogs"][0]["scopeSpans" if signal == "traces" else "scopeLogs"][0]
                   ["spans" if signal == "traces" else "logRecords"]) for doc, signal in requests) == 1000
    for document, signal in requests:
        result = normalise(decode(json_bytes(document), signal=signal, encoding="json"), content=False)
        assert result.records or signal == "logs"
        dialects |= set(result.stats.by_dialect)
        assert _found(json.dumps(result.to_dict(content=True)), every) == set()
    assert {"a2a", "kong_a2a"} <= dialects


def test_with_content_on_only_content_sentinels_appear_and_only_as_content():
    requests, every, content = _generate(2)
    seen: set[str] = set()
    for document, signal in requests:
        result = normalise(decode(json_bytes(document), signal=signal, encoding="json"), content=True)
        fields_only = json.dumps(result.to_dict(content=False))
        assert _found(fields_only, every) == set()
        items = " ".join(item.text for record in result.records for item in record.content)
        found = _found(items, every)
        assert found <= content
        seen |= found
    assert seen, "some content sentinels must be kept"


# Attributes that are kept when a span carries them itself: a call must not take them from a span above it either.
KEPT_ATTRIBUTES = ("a2a.message.id", "a2a.task.id", "a2a.task.state", "a2a.protocol.version", "kong.a2a.operation", "kong.a2a.task.id",
                   "kong.a2a.task.state", "kong.a2a.context.id", "kong.a2a.protocol.version", "gen_ai.agent.id", "gen_ai.agent.version",
                   "gen_ai.agent.name", "gen_ai.conversation.id", "session.id", "server.address", "url.full", "error.type", "kong.a2a.error",
                   "gen_ai.request.model", "gen_ai.tool.name")


@pytest.mark.parametrize("content", [False, True])
def test_nothing_of_another_span_reaches_a_record_but_a_route_and_two_ids(content):
    counter = iter(range(10**9))
    every: set[str] = set()

    def sentinel() -> str:
        value = f"above-{next(counter)}-sentinel"
        every.add(value)
        return value

    def upper(span_id: str, parent: str, **more: object) -> dict:
        names = [name for name in CONTENT_ATTRIBUTES + IDENTITY_ATTRIBUTES + OTHER_ATTRIBUTES + KEPT_ATTRIBUTES if name != "http.route"]
        values = {**{name: sentinel() for name in names}, "x.nested": {"inner": [sentinel()]},
                  "a2a.message.reference_task_ids": [sentinel()], **more}
        events = [{"name": "gen_ai.user.message", "attributes": {"content": sentinel()}}, {"name": sentinel(), "attributes": {"k": sentinel()}}]
        return {"name": f"kong {sentinel()}", "kind": 2, "span_id": span_id, "parent_span_id": parent, "attributes": values, "events": events,
                "status": {"code": 2, "message": sentinel()}}

    request, plugin, caller = "00000000000000a1", "00000000000000b1", "00f067aa0ba902b7"
    call = {"name": "kong.a2a", "span_id": "00000000000000c1", "parent_span_id": plugin,
            "attributes": {"kong.a2a.operation": "message/send", "gen_ai.input.messages": "of the call itself"}}

    def records(items: list[dict]) -> list[dict]:
        document = build_request({"signal": "traces", "resource": {"service.name": "kong"}, "items": items})
        result = normalise(decode(json_bytes(document), signal="traces", encoding="json"), content=content)
        return result.to_dict(content=True)["records"]

    (alone,) = records([call])
    beside = {**upper("00000000000000d1", request), "name": "kong.balancer"}
    (below,) = records([call, upper(plugin, request), upper(request, caller, **{"http.route": "/a2a/billing"}), beside])
    assert below == {**alone, "a2a_route": "/a2a/billing", "a2a_request_parent_span_id": caller, "a2a_balancer_span_id": "00000000000000d1"}
    assert ("content" in below) == content
    assert _found(json.dumps(below), every | {request}) == set()


@pytest.mark.parametrize("content", [False, True])
def test_the_tenant_the_referenced_tasks_and_the_client_address_never_survive(content):
    dropped = {"a2a.tenant": "tenant-sentinel", "a2a.message.reference_task_ids": ["task-sentinel-1", "task-sentinel-2"],
               "client.address": "client-sentinel"}
    items = [{"name": name, "attributes": {attribute: value, "gen_ai.input.messages": "hi", **dropped}}
             for name, attribute, value in (("SendMessage", "a2a.method.name", "SendMessage"), ("kong.a2a", "kong.a2a.operation", "message/send"))]
    document = build_request({"signal": "traces", "resource": {"service.name": "orders-agent"}, "items": items})
    result = normalise(decode(json_bytes(document), signal="traces", encoding="json"), content=content)
    assert [(record.dialect, len(record.content)) for record in result.records] == [("a2a", int(content)), ("kong_a2a", int(content))]
    assert "sentinel" not in json.dumps(result.to_dict(content=True))
