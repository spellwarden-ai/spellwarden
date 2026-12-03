"""A test double of OSV.dev for the online lookup (engine 1.31.0 spec 10, claims A3, A4, A13, A14, A16): `OsvServer` answers
`POST /v1/querybatch` and `GET /v1/vulns/{id}` from records written in the test, with a reference implementation of the OSV
schema's evaluation (`_affected`, written apart from `spellwarden_scan.osv` on purpose, so the two can disagree), and records
every request. Like `fake_net.FakeFetcher` it keeps the real fetcher's refusals (an `http://` address, the byte cap), so a test
cannot pass a request the product would refuse (plan decision PA27). `osv_zip` builds the `all.zip` the offline download reads,
`goog_hash` its `X-Goog-Hash` value. No socket is opened and no real advisory is used: the records come from
`tests/osv_records.py`."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile

from packaging.version import InvalidVersion, Version

from spellwarden_cli.net import JSON_MAX, MAX_REDIRECTS, FetchError, Response

API = "https://api.osv.dev"
_SEMVER = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def _semver(text: str):
    match = _SEMVER.fullmatch(text)
    if match is None:
        return None
    pre = match.group(4)
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else None
    return tuple(int(match.group(i)) for i in (1, 2, 3)) + ((1, ()) if parts is None else (0, parts))


def _key(ecosystem: str, text: str):
    if text == "0":
        return "zero"
    if ecosystem == "PyPI":
        try:
            return Version(text)
        except InvalidVersion:
            return None
    return _semver(text)


def _below(a, b) -> bool:
    return a == "zero" and b != "zero" or (a != "zero" and b != "zero" and a < b)


def _name(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def _affected(document: dict, ecosystem: str, name: str, version: str | None) -> bool:
    """The OSV schema's evaluation, written for the test: listed in `versions`, or inside a range walked event by event; a query
    without a version is answered with every record of the package, as OSV.dev does."""
    if document.get("withdrawn"):
        return False
    for entry in document.get("affected", []):
        package = entry["package"]
        if package["ecosystem"] != ecosystem or _name(ecosystem, package["name"]) != _name(ecosystem, name):
            continue
        if version is None or version in entry.get("versions", []):
            return True
        target = _key(ecosystem, version)
        if target is None:
            continue
        for osv_range in entry.get("ranges", []):
            events = [(kind, value) for event in osv_range["events"] for kind, value in event.items()]
            keyed = [(_key(ecosystem, value), kind) for kind, value in events if kind != "limit"]
            if any(key is None for key, _kind in keyed):
                continue
            inside = False
            for key, kind in sorted(keyed, key=lambda pair: (pair[0] != "zero", pair[0] if pair[0] != "zero" else ())):
                if kind == "introduced" and not _below(target, key):
                    inside = True
                elif kind == "fixed" and not _below(target, key):
                    inside = False
                elif kind == "last_affected" and _below(key, target):
                    inside = False
            limits = [_key(ecosystem, value) for kind, value in events if kind == "limit" and value != "*"]
            if inside and all(limit is not None and _below(target, limit) for limit in limits):
                return True
    return False


def _capped(response: Response, max_bytes: int) -> Response:
    """The real fetcher's byte cap: an answer longer than the caller's cap is `too_large`."""
    if len(response.body) > max_bytes:
        raise FetchError("too_large")
    return response


class OsvServer:
    """`post_json` and `get` of `net.Fetcher` against records. `page_size` splits an answer into pages; `fail` maps a request
    kind (`querybatch` or a record id) to the `FetchError` code to raise or an HTTP status to answer. An address that is not
    `https://` is `not_https` and an answer over `max_bytes` is `too_large`, as with the real fetcher."""

    def __init__(self, *contents: bytes, page_size: int | None = None, fail: dict | None = None) -> None:
        self.records = [json.loads(content) for content in contents]
        self.page_size = page_size
        self.fail = dict(fail or {})
        self.requests: list[dict] = []

    def post_json(self, url: str, body: dict, headers: dict[str, str], *, max_bytes: int = JSON_MAX) -> Response:
        self.requests.append({"method": "POST", "url": url, "headers": dict(headers), "body": body})
        if not url.startswith("https://"):
            raise FetchError("not_https")
        if url != f"{API}/v1/querybatch":
            raise FetchError("unreachable", url)
        failure = self.fail.get("querybatch")
        if failure == "malformed":
            return Response(200, {}, b'{"results": "x"}', url)
        if isinstance(failure, str):
            raise FetchError(failure)
        if isinstance(failure, int):
            return Response(failure, {}, b"{}", url)
        results = []
        for query in body["queries"]:
            package = query["package"]
            found = [{"id": d["id"], "modified": d["modified"]} for d in self.records
                     if _affected(d, package["ecosystem"], package["name"], query.get("version"))]
            start = int(query.get("page_token", "0"))
            if self.page_size is None:
                page, more = found, False
            else:
                page, more = found[start:start + self.page_size], start + self.page_size < len(found)
            entry: dict = {"vulns": page} if page else {}
            if more:
                entry["next_page_token"] = str(start + self.page_size)
            results.append(entry)
        return _capped(Response(200, {"Content-Type": "application/json"}, json.dumps({"results": results}).encode(), url),
                       max_bytes)

    def get(self, url: str, *, max_bytes: int, accept: str = "*/*", headers: dict[str, str] | None = None,  # noqa: ARG002
            redirects: int = MAX_REDIRECTS) -> Response:  # noqa: ARG002 -- the shape of the real fetcher
        self.requests.append({"method": "GET", "url": url, "headers": dict(headers or {}), "body": None})
        if not url.startswith("https://"):
            raise FetchError("not_https")
        identifier = url.rsplit("/", 1)[1]
        failure = self.fail.get(identifier)
        if isinstance(failure, str):
            raise FetchError(failure)
        if isinstance(failure, int):
            return Response(failure, {}, b"", url)
        for document in self.records:
            if document["id"] == identifier:
                return _capped(Response(200, {"Content-Type": "application/json"}, json.dumps(document).encode(), url), max_bytes)
        return Response(404, {}, b"", url)

    def calls(self, method: str) -> list[dict]:
        return [request for request in self.requests if request["method"] == method]


def osv_zip(*contents: bytes, names: list[str] | None = None) -> bytes:
    """`all.zip` as the bucket serves it: one `<ID>.json` per record (or the names given)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for index, content in enumerate(contents):
            name = names[index] if names else json.loads(content)["id"] + ".json"
            archive.writestr(name, content)
    return buffer.getvalue()


def goog_hash(body: bytes) -> str:
    """The `X-Goog-Hash` value Google sends: `crc32c=<base64>,md5=<base64>` (the CRC is not checked, so it is a placeholder)."""
    return f"crc32c=AAAAAA==,md5={base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode()}"


class Downloads:
    """`download` of `net.Fetcher` serving `all.zip` bodies: `bodies` maps an ecosystem to `(status, header lines, body)`."""

    def __init__(self, bodies: dict[str, tuple[int, list[tuple[str, str]], bytes]]) -> None:
        self.bodies = bodies
        self.urls: list[str] = []

    def download(self, url, sink, *, max_bytes, total_seconds, idle_seconds):  # noqa: ARG002 -- the shape of the real fetcher
        self.urls.append(url)
        ecosystem = url.split("/")[-2]
        if ecosystem not in self.bodies:
            raise FetchError("fetch_failed", "unreachable")
        status, lines, body = self.bodies[ecosystem]
        if len(body) > max_bytes:
            raise FetchError("too_large")
        joined: dict[str, str] = {}
        for name, value in lines:
            joined[name] = f"{joined[name]}, {value}" if name in joined else value
        if status == 200:
            sink.write(body)
        return Response(status, joined, b"", url)
