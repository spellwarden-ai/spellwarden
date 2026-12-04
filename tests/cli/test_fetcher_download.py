"""Engine 1.31.0 (spec 4.3; claim A17 in part): `net.Fetcher.download` streams a body to a file with the fetcher's rules (https,
a checked public address, the pinned connection, no `Authorization`), refuses a redirect, enforces its byte cap while reading
and joins a header sent more than once, as Google sends `X-Goog-Hash`. No socket is opened: the opener and the resolver are
injected."""
from __future__ import annotations

import io

import pytest

from spellwarden_cli import net
from spellwarden_cli.net import FetchError, Fetcher

URL = "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip"


class Answer:
    def __init__(self, status: int, headers: list[tuple[str, str]], chunks: list[bytes]) -> None:
        self.status, self._headers, self._chunks = status, headers, list(chunks)

    def getheaders(self):
        return list(self._headers)

    def read(self, amt=None):
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        if amt is not None and len(chunk) > amt:
            self._chunks.insert(0, chunk[amt:])
            return chunk[:amt]
        return chunk


class Opener:
    """The `opener` of `Fetcher`: records each connection's request and answers with `answer`."""

    def __init__(self, answer: Answer) -> None:
        self.answer, self.calls = answer, []

    def __call__(self, host, ip, port, timeout):  # noqa: ARG002 -- the shape of `net.pinned_connection`
        opener = self

        class Connection:
            sock = None

            def request(self, method, path, body=None, headers=None):  # noqa: ARG002
                opener.calls.append({"method": method, "host": host, "ip": ip, "path": path, "headers": dict(headers or {}),
                                     "timeout": timeout})

            def getresponse(self):
                return opener.answer

            def close(self):
                pass

        return Connection()


def fetcher(answer: Answer) -> tuple[Fetcher, Opener]:
    opener = Opener(answer)
    return Fetcher(resolver=lambda _host: ["8.8.8.8"], opener=opener), opener


def test_the_body_is_streamed_and_repeated_headers_are_joined():
    chunks = [b"a" * 70000, b"b" * 10]
    answer = Answer(200, [("Content-Type", "application/zip"), ("x-goog-hash", "crc32c=AAAAAA=="), ("x-goog-hash", "md5=BBBB"),
                          ("ETag", '"e1"')], chunks)
    sink = io.BytesIO()
    found, opener = fetcher(answer)
    response = found.download(URL, sink, max_bytes=2**20, total_seconds=60, idle_seconds=5)
    assert response.status == 200 and response.body == b"" and sink.getvalue() == b"a" * 70000 + b"b" * 10
    assert response.header("X-Goog-Hash") == "crc32c=AAAAAA==, md5=BBBB" and response.header("etag") == '"e1"'
    (call,) = opener.calls
    assert call["method"] == "GET" and call["path"] == "/osv-vulnerabilities/npm/all.zip" and call["ip"] == "8.8.8.8"
    assert call["headers"]["User-Agent"] == net.USER_AGENT and "authorization" not in {name.lower() for name in call["headers"]}
    assert call["timeout"] == 5


def test_a_redirect_is_refused_and_its_location_never_requested():
    found, opener = fetcher(Answer(302, [("Location", "https://example.com/elsewhere.zip")], [b""]))
    with pytest.raises(FetchError) as caught:
        found.download(URL, io.BytesIO(), max_bytes=100, total_seconds=60, idle_seconds=5)
    assert caught.value.code == "too_many_redirects" and len(opener.calls) == 1


def test_a_body_over_the_cap_is_too_large_and_another_status_streams_nothing():
    found, _opener = fetcher(Answer(200, [], [b"x" * 101]))
    with pytest.raises(FetchError) as caught:
        found.download(URL, io.BytesIO(), max_bytes=100, total_seconds=60, idle_seconds=5)
    assert caught.value.code == "too_large"
    sink = io.BytesIO()
    found, _opener = fetcher(Answer(404, [], [b"not found"]))
    assert found.download(URL, sink, max_bytes=100, total_seconds=60, idle_seconds=5).status == 404 and sink.getvalue() == b""


def test_the_address_rules_hold():
    found, _opener = fetcher(Answer(200, [], [b""]))
    with pytest.raises(FetchError) as caught:
        found.download("http://storage.googleapis.com/x.zip", io.BytesIO(), max_bytes=1, total_seconds=1, idle_seconds=1)
    assert caught.value.code == "not_https"
    private = Fetcher(resolver=lambda _host: ["10.0.0.1"], opener=Opener(Answer(200, [], [b""])))
    with pytest.raises(FetchError) as caught:
        private.download(URL, io.BytesIO(), max_bytes=1, total_seconds=1, idle_seconds=1)
    assert caught.value.code == "private_address"
