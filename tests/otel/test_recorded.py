"""Claim E10: each recording of the release gate (spec 7.1) normalises to its committed expected output,
`<body>.expected.json`, written by `tests/otel/write_expected.py`."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from otel_support import FIXTURES, VECTORS, build_request, json_bytes, recorded_bodies, recorded_encoding, recorded_signal, vectors
from spellwarden_scan.otel import decode, normalise

BODIES = recorded_bodies()


def expected_path(body: Path) -> Path:
    return body.with_name(body.name + ".expected.json")


def actual(body: Path) -> dict:
    request = decode(body.read_bytes(), signal=recorded_signal(body), encoding=recorded_encoding(body))
    return normalise(request, content=True).to_dict(content=True)


@pytest.mark.skipif(not BODIES, reason="no recordings yet: the release gate (spec 7.1) adds them")
@pytest.mark.parametrize("body", BODIES, ids=[path.name for path in BODIES])
def test_a_recording_normalises_to_its_expected_output(body):
    assert actual(body) == json.loads(expected_path(body).read_text(encoding="utf-8"))


def test_every_expected_output_has_its_recording():
    root = Path(__file__).resolve().parents[1] / "fixtures" / "otel" / "recorded"
    for path in root.rglob("*.expected.json"):
        assert path.with_name(path.name[: -len(".expected.json")]).exists(), path


# --- agent-to-agent calls -------------------------------------------------------------------------------------------

RECORDED = FIXTURES / "recorded"
A2A_BODIES = {  # the vector of `a2a.json` that holds the same spans, for the bodies that have one
    "a2a-python-sdk/0001.traces.pb": "recorded: the client of the A2A Python SDK, SendMessage and GetTask",
    "a2a-python-sdk/0002.traces.pb": "recorded: the server of the A2A Python SDK, SendMessage and GetTask",
    "kong-a2a/0001.traces.pb": "recorded: Kong 3.17, a message and the fetch of an agent card",
    "kong-a2a/0002.traces.pb": "recorded: Kong 3.17, a message whose answer holds a numeric task id",
    "kong-a2a/0003.traces.pb": None,
    "kong-a2a/0004.traces.pb": None,
}
SDK_TASK = "3f0c8a52-6d1e-4b7a-9c35-2e8f41d7b690"
SDK_CONTEXT = "b7e2d4c1-05a9-4f63-8d1b-7a6c90e3f254"


def spans_with_types(request) -> list:
    """The spans of a request, each with the types of its attribute values: 1 and 1.0 are equal in Python."""
    return [(span, {key: type(value) for key, value in span.attributes.items()})
            for resource in request.resources for scope in resource.scopes for span in scope.spans]


@pytest.mark.parametrize(("body", "name"), [(body, name) for body, name in A2A_BODIES.items() if name])
def test_the_recorded_vectors_hold_the_spans_of_the_recorded_bodies(body, name):
    vector = next(vector for vector in vectors("a2a.json") if vector["name"] == name)
    from_vector = decode(json_bytes(build_request(vector)), signal="traces", encoding="json")
    from_body = decode((RECORDED / body).read_bytes(), signal="traces", encoding="protobuf")
    assert spans_with_types(from_vector) == spans_with_types(from_body)
    assert [resource.attributes for resource in from_vector.resources] == [resource.attributes for resource in from_body.resources]
    assert [[scope.name for scope in resource.scopes] for resource in from_vector.resources] == \
        [[scope.name for scope in resource.scopes] for resource in from_body.resources]


def test_the_a2a_recordings_give_the_records_they_should():
    """Written by hand from what each producer sent: `write_expected.py` cannot change it."""
    results = {body: actual(RECORDED / body) for body in A2A_BODIES}
    ids = {"a2a_task_id": SDK_TASK, "a2a_context_id": SDK_CONTEXT, "session_value": SDK_CONTEXT, "session_source": "conversation"}
    common = {"resource": 0, "signal": "span", "dialect": "a2a", "kind": "delegation", "counted": True, "status": "unset",
              "a2a_protocol_version": "1.0", "a2a_task_state": "TASK_STATE_COMPLETED", "agent_name": "billing_agent",
              "agent_version": "1.0.0", "scope": "a2a-python-sdk.otel", **ids}
    own = ("trace_id", "span_id", "parent_span_id", "start_ns", "end_ns", "duration_ms")

    client, server = results["a2a-python-sdk/0001.traces.pb"], results["a2a-python-sdk/0002.traces.pb"]
    methods = [{"name": "SendMessage", "a2a_method": "SendMessage", "a2a_message_id": "message-1"},
               {"name": "GetTask", "a2a_method": "GetTask"}]
    address = {"server_address": "billing.example.com", "server_port": 9100}
    assert [without(record, own) for record in client["records"]] == [{**common, **method, **address, "side": "client"} for method in methods]
    assert [without(record, own) for record in server["records"]] == [{**common, **method, "side": "server"} for method in methods]
    assert [record["duration_ms"] for record in client["records"]] == [6, 2]
    assert all("parent_span_id" not in record for record in client["records"])
    assert [(record["trace_id"], record["parent_span_id"]) for record in server["records"]] == \
        [(record["trace_id"], record["span_id"]) for record in client["records"]]

    call = {"resource": 0, "signal": "span", "dialect": "kong_a2a", "kind": "delegation", "counted": True, "status": "unset",
            "name": "kong.a2a", "scope": "kong-internal", "side": "gateway", "a2a_method": "SendMessage",
            "a2a_protocol_version": "1.0", "a2a_route": "/a2a/billing"}
    task = {"a2a_task_id": "task-1", "a2a_context_id": "ctx-1", "a2a_task_state": "TASK_STATE_COMPLETED"}
    # The balancer span under which the agent's own span would hang, read from the bodies by hand.
    balancer = {"0001": "64f558d9945d35cf", "0002": "00ab05c1873200f4", "0003": "441bac93935e6c18", "0004": "1cff836058cdccce"}
    for body, fields, spans in (("0001", task, 20), ("0002", {"a2a_task_id": "1"}, 11),
                                ("0003", task, 20), ("0004", {"a2a_task_id": "1"}, 11)):
        result = results[f"kong-a2a/{body}.traces.pb"]
        assert [without(record, own) for record in result["records"]] == [{**call, **fields, "a2a_balancer_span_id": balancer[body]}], body
        stats = result["stats"]
        assert (stats["kept"], stats["ignored"], stats["counted"]) == (1, spans - 1, 1), body


def without(record: dict, names: tuple[str, ...]) -> dict:
    return {key: value for key, value in record.items() if key not in names}


def test_the_a2a_recordings_hold_invented_addresses_and_ids_only():
    files = [path for producer in ("a2a-python-sdk", "kong-a2a") for path in (RECORDED / producer).iterdir()]
    assert len(files) == 14
    for path in [*files, VECTORS / "a2a.json"]:
        data = path.read_bytes()
        # an address, or the version of Kong
        assert set(re.findall(rb"\d+\.\d+\.\d+\.\d+", data)) <= {b"192.0.2.1", b"192.0.2.2", b"3.17.0.0", b"3.16.0.5"}, path
        assert set(re.findall(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", data)) <= {SDK_TASK.encode(), SDK_CONTEXT.encode()}, path
        assert not re.search(rb"/(?:home|Users|root)/|localhost", data), path
    for body in A2A_BODIES:
        request = decode((RECORDED / body).read_bytes(), signal="traces", encoding="protobuf")
        assert [resource.attributes["service.instance.id"] for resource in request.resources] == ["redacted"], body
