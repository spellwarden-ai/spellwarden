"""An address of a record names one host. A web client reads a backslash before the path as a slash, other readers do not, so a
value with one there names a host to the first and another to the second: no field that a reader takes a host from keeps it."""
from __future__ import annotations

import pytest

from otel_support import build_request, json_bytes
from spellwarden_scan.identity import server_identity
from spellwarden_scan.otel import decode, normalise
from spellwarden_scan.otel.normalise import kept_skill_uri, kept_url

TWO_HOSTS = [
    "https://docs.example.com\\@tools.example.com/mcp", "https://docs.example.com\\.tools.example.com/mcp",
    "https://docs.example.com\\tools.example.com", "https://\\tools.example.com/mcp", "https://user\\name:pw@tools.example.com/mcp",
    "http://docs.example.com:8080\\@tools.example.com:9090/mcp", "https://docs.example.com\\?x=1", "https://docs.example.com\\#x",
    "https://[::1]\\@tools.example.com/mcp", "wss://docs.example.com\\@tools.example.com",
    # one slash or none after the scheme, or backslashes there: a web client reads each as `https://`
    "https:/docs.example.com\\@tools.example.com/mcp", "https:docs.example.com\\@tools.example.com/mcp", "https:\\docs.example.com/mcp",
    "https:\\\\docs.example.com/mcp", "https:/\\docs.example.com/mcp", "https:///docs.example.com\\@tools.example.com/mcp",
]
ONE_HOST = [
    ("https://tools.example.com/a\\b", "https://tools.example.com/a\\b"), ("https://tools.example.com/\\a", "https://tools.example.com/\\a"),
    ("https://tools.example.com/mcp?x=\\", "https://tools.example.com/mcp"), ("https://tools.example.com?x=\\", "https://tools.example.com"),
    ("https://tools.example.com#\\", "https://tools.example.com"),
]


def _record(attributes: dict, *above: dict, name: str = "tools/call search"):
    items = [{"name": name, "span_id": "00000000000000c1", "parent_span_id": "00000000000000a1", "attributes": attributes}, *above]
    document = build_request({"signal": "traces", "resource": {"service.name": "app"}, "items": items})
    return normalise(decode(json_bytes(document), signal="traces", encoding="json"), content=False).records[0]


@pytest.mark.parametrize("url", TWO_HOSTS)
def test_a_url_with_a_backslash_before_its_path_is_not_kept(url):
    assert kept_url(url) is None and kept_url(f"  {url} ") is None
    assert kept_skill_uri(url) is None
    record = _record({"mcp.method.name": "tools/call", "url.full": url, "gen_ai.skill.source.uri": url})
    assert (record.url, record.server_identity, record.skill_source_uri) == (None, None, None)


@pytest.mark.parametrize(("url", "kept"), ONE_HOST)
def test_a_backslash_after_the_host_changes_nothing(url, kept):
    assert kept_url(url) == kept_skill_uri(url) == kept
    record = _record({"mcp.method.name": "tools/call", "url.full": url})
    assert (record.url, record.server_identity) == (kept, server_identity(url))


@pytest.mark.parametrize("uri", ["file:\\\\tools.example.com\\skills\\x", "file:/\\tools.example.com/x", "skills://a\\b/x", "git\\x://a/b"])
def test_a_skill_uri_without_a_host_of_its_own_gains_none(uri):
    assert kept_skill_uri(uri) is None


@pytest.mark.parametrize("uri", ["skills:code\\review", "file:///opt/skills\\x", "file:///opt/skills/review"])
def test_a_skill_uri_that_names_no_host_stays_as_it_was(uri):
    assert kept_skill_uri(uri) == uri


@pytest.mark.parametrize("address", [
    "docs.example.com\\@tools.example.com", "docs.example.com\\", "\\tools.example.com", "\\\\tools.example.com", "/\\tools.example.com",
    "//docs.example.com\\@tools.example.com/x", "https://docs.example.com\\@tools.example.com/mcp", "docs.example.com:8080\\x",
    "docs.example.com\\\x00", " https://docs.example.com\\@tools.example.com", "docs.example.com\\" + "x" * 300, "x" * 300 + "\\",
    "https:/docs.example.com\\@tools.example.com/x", "https:docs.example.com\\@tools.example.com", "https:\\tools.example.com",
    "https:////docs.example.com\\@tools.example.com",
])
def test_an_address_with_a_backslash_in_its_host_is_not_kept(address):
    record = _record({"mcp.method.name": "tools/call", "server.address": address, "server.port": 443})
    assert (record.server_address, record.server_port) == (None, 443)  # the port is an attribute of its own and names no host


@pytest.mark.parametrize("address", ["tools.example.com", "192.0.2.1", "::1", "[::1]", "/run/mcp.sock", "/run/a\\b.sock", "bücher.example",
                                     "https://tools.example.com/a\\b", "https:/tools.example.com/a\\b", "unix:/run/a\\b.sock"])
def test_any_other_address_is_kept_as_it_was(address):
    assert _record({"mcp.method.name": "tools/call", "server.address": address}).server_address == address


@pytest.mark.parametrize(("route", "kept"), [
    ("/a2a/billing", "/a2a/billing"), ("~/a2a/(?<id>\\d+)$", "~/a2a/(?<id>\\d+)$"), ("/a2a/\\d+", "/a2a/\\d+"),
    ("docs.example.com\\@tools.example.com/a2a", None), ("https://docs.example.com\\@tools.example.com/a2a", None),
    ("//docs.example.com\\@tools.example.com/a2a", None), ("https:/docs.example.com\\@tools.example.com/a2a", None), ("/\\tools.example.com", None),
    ("~/\\d+", "~/\\d+"),
])
def test_a_route_that_names_a_host_is_held_to_the_same(route, kept):
    record = _record({"kong.a2a.operation": "message/send"}, {"name": "kong", "kind": 2, "span_id": "00000000000000a1",
                     "parent_span_id": "00000000000000f1", "attributes": {"http.route": route}}, name="kong.a2a")
    assert (record.a2a_route, record.a2a_request_parent_span_id) == (kept, "00000000000000f1")
