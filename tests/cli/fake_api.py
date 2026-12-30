"""The test double of the connected API (O3 spec 6.3, plan Task 6): a scripted answer table behind the `opener`
and `resolver` seams of `spellwarden_cli.api.ApiClient`, so no test opens a socket. It records every request,
the token endpoint's and the exchange's included, as `(method, path, headers, body)`: `path` is the request target
as sent (query string included), `headers` is a copy of what the client sent plus the `Host` that `http.client`
adds, `body` is the decoded JSON body or None.

`script(method, path, status, body, ...)` answers requests whose path, without its query, equals `path`, `times`
times in a row (an unscripted request fails the test with an AssertionError, never a connection). `status=0`
scripts a connection that fails before the request is sent (it is not recorded as a request). `delay` is the time the answer takes on the injected
clock: past the request's timeout it is a timeout. `FakeClock` is the clock to inject; its `sleep` is what the
client waits with, so a retry costs no real time."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass

PUBLIC_IP = "93.184.216.34"
TOKEN_HOST = "token.actions.example"


class FakeClock:
    """`clock()` is the time; `sleep(seconds)` moves it; `advance` moves it without a wait (time passing elsewhere)."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def advance(self, seconds: float) -> None:
        self.now += seconds


_REPO_IDENTITY = re.compile(r"(github|gitlab|other):[a-z0-9.-]+(:[0-9]{2,5})?(/[A-Za-z0-9._-]+){1,64}")
_SCOPE = re.compile(r"([A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*)?")
_SHA = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
_CHECK_LISTS = {"skills": None, "servers": None, "agents": None, "stdio": "cmd:", "plugins": "git:", "marketplaces": "git:"}


def registry_check_fault(body: object, *, token: bool) -> str | None:
    """2.0.0: why the service would refuse this registry check, as its own reader judges the body; None when it takes it. An answer
    of 200 is given to no other body, so a request that production refuses fails the test that sends it. With a CI key the
    repository identity may be null, which is what a scan outside CI sends; a CI token's run always names one."""
    if not isinstance(body, dict) or body.get("schema") != 1 or not isinstance(body.get("repository"), dict):
        return "schema or repository"
    repository = body["repository"]
    identity = repository.get("identity")
    if identity is None and token:
        return "repository.identity: a token names its repository"
    if identity is not None and (not isinstance(identity, str) or len(identity) > 512 or not _REPO_IDENTITY.fullmatch(identity)):
        return "repository.identity"
    if not isinstance(repository.get("scope"), str) or not _SCOPE.fullmatch(repository["scope"]):
        return "repository.scope"
    head = repository.get("head_sha")
    if head is not None and (not isinstance(head, str) or not _SHA.fullmatch(head)):
        return "repository.head_sha"
    if repository.get("visibility") not in ("public", "private"):
        return "repository.visibility"
    for name, prefix in _CHECK_LISTS.items():
        for index, item in enumerate(body.get(name) or []):
            named = item.get("identity")
            shaped = isinstance(named, str) and (re.fullmatch("[0-9a-f]{64}", named) if prefix is None
                                                 else named.startswith(prefix) and len(named) <= 1024)
            if not shaped or not isinstance(item.get("name"), str) or not item.get("path") or len(item["path"]) > 1024:
                return f"{name}[{index}]"
    return None


@dataclass
class _Answer:
    method: str
    path: str
    status: int
    body: object
    headers: dict[str, str]
    delay: float
    left: int


def _bytes_of(body: object) -> bytes:
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode("utf-8")
    return json.dumps(body).encode("utf-8")


class _Response:
    def __init__(self, status: int, headers: dict[str, str], data: bytes) -> None:
        self.status = status
        self._headers = headers
        self._data = data

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers.items())

    def read(self, amt: int | None = None) -> bytes:
        take = self._data if amt is None else self._data[:amt]
        self._data = self._data[len(take):]
        return take


class _Connection:
    sock = None  # the watchdog looks for a socket to shut; there is none

    def __init__(self, api: FakeApi, host: str, ip: str | None, port: int, timeout: float, options: dict) -> None:
        self._api = api
        self.host, self.ip, self.port, self.timeout, self.options = host, ip, port, timeout, options
        self._answer: _Answer | None = None
        self._sent: object = None

    def connect(self) -> None:
        """A status-0 answer fails the connection that is opened while it is the first answer not yet used."""
        for answer in self._api._answers:
            if answer.left > 0:
                if answer.status == 0:
                    answer.left -= 1
                    raise ConnectionRefusedError("scripted: refused before the request was sent")
                break

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> None:
        sent = dict(headers or {})
        sent.setdefault("Host", self.host if self.port in (80, 443) else f"{self.host}:{self.port}")
        self._sent = json.loads(body) if body else None
        self._api.requests.append((method, path, sent, self._sent))
        self._api.raw_bodies.append(body)
        bare = path.split("?", 1)[0]
        for answer in self._api._answers:
            if answer.method == method and answer.path == bare and answer.left > 0 and answer.status != 0:
                if answer.status == 200 and bare.endswith("/ci/registry-check"):
                    exchanged = any(asked == "/api/public/ci/token" for _, asked, _, _ in self._api.requests)
                    fault = registry_check_fault(self._sent, token=exchanged)
                    assert fault is None, f"the service would refuse this registry check: {fault}"
                answer.left -= 1
                self._answer = answer
                return
        raise AssertionError(f"unscripted request {method} {path}")

    def getresponse(self) -> _Response:
        answer = self._answer
        assert answer is not None
        clock = self._api._clock
        if answer.delay >= self.timeout:
            clock.advance(self.timeout)
            raise TimeoutError("timed out")
        clock.advance(answer.delay)
        headers = {"Content-Type": "application/json", **answer.headers}
        content = answer.body(self._sent) if callable(answer.body) else answer.body
        return _Response(answer.status, headers, _bytes_of(content))

    def close(self) -> None:
        return None


class FakeApi:
    def __init__(self, clock: FakeClock | None = None) -> None:
        self.requests: list[tuple[str, str, dict[str, str], object]] = []
        self.raw_bodies: list[bytes | None] = []  # each request's body as sent, in the order of `requests`
        self._answers: list[_Answer] = []
        self._clock = clock or FakeClock()

    def script(self, method: str, path: str, status: int, body: object = None, headers: dict[str, str] | None = None,
               delay: float = 0.0, times: int = 1) -> None:
        self._answers.append(_Answer(method.upper(), path, status, {} if body is None else body, dict(headers or {}),
                                     delay, times))

    def token_endpoint(self, status: int, body: object) -> str:
        """Scripts the GitHub token endpoint and returns the request URL a runner would hold in
        `ACTIONS_ID_TOKEN_REQUEST_URL` (it carries a query already, as GitHub's does)."""
        self.script("GET", "/idtoken", status, body)
        return f"https://{TOKEN_HOST}/idtoken?api-version=2.0"

    @property
    def opener(self) -> Callable[..., _Connection]:
        def open_connection(host: str, ip: str | None, port: int, timeout: float, **options) -> _Connection:
            return _Connection(self, host, ip, port, timeout, options)

        return open_connection

    @property
    def resolver(self) -> Callable[[str], list[str]]:
        return lambda _host: [PUBLIC_IP]
