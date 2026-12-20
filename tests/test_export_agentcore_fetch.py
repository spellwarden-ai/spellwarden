"""Engine 1.41.0, AWS AgentCore Policy export: the planner's `fetch` command against a local fake gateway (a test HTTP server)."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from agentcore_support import ARN, load_planner, run

TOKEN = "tok-secret-123456"
PAGES = [["A___read", "A___delete_one"], [], ["B___drop_two", "B___list"]]  # the second page holds no tool but has a nextCursor


class Gateway:
    """A fake gateway. `mode` is `new` (takes the form of 2026-07-28) or `old` (refuses it and wants `initialize`); `stream` answers
    with an event stream; `raw` is the whole answer as bytes, then `drip` more bytes, one every 0.05 s; `log` records
    `(method, headers)` of every request."""

    def __init__(self, mode="new", stream=False, pages=PAGES, skipped=None, error_on=None, infinite=False, delay=0.0, big=False,
                 status=None, location=None, raw=None, drip=0):
        self.mode, self.stream, self.pages, self.skipped, self.error_on = mode, stream, pages, skipped, error_on
        self.infinite, self.delay, self.big, self.status, self.location = infinite, delay, big, status, location
        self.raw, self.drip, self.dripped = raw, drip, 0
        self.log: list[tuple[str, dict]] = []
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):  # noqa: N802
                gateway.handle(self)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/mcp"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def reply(self, handler, status, body=b"", headers=None):
        handler.send_response(status)
        for key, value in (headers or {}).items():
            handler.send_header(key, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def answer(self, handler, request, result=None, error=None):
        message = {"jsonrpc": "2.0", "id": request.get("id")}
        message.update({"error": error} if error else {"result": result})
        text = json.dumps(message)
        if self.stream:
            body = f"event: message\ndata: {json.dumps({'jsonrpc': '2.0', 'method': 'notifications/x'})}\n\nevent: message\ndata: {text}\n\n".encode()
            self.reply(handler, 200, body, {"Content-Type": "text/event-stream"})
        else:
            self.reply(handler, 200, text.encode(), {"Content-Type": "application/json"})

    def handle(self, handler):
        length = int(handler.headers.get("Content-Length", "0"))
        request = json.loads(handler.rfile.read(length) or b"{}")
        headers = {key.lower(): value for key, value in handler.headers.items()}
        self.log.append((request.get("method", ""), headers))
        if self.delay:
            time.sleep(self.delay)
        if self.raw is not None:
            self.send_raw(handler)
            return
        if self.status:
            self.reply(handler, self.status, b"", {"Location": self.location} if self.location else {})
            return
        if headers.get("authorization") != f"Bearer {TOKEN}":
            self.reply(handler, 401, b"{}")
            return
        method = request.get("method")
        if self.big:
            self.reply(handler, 200, b"x" * (64 * 1024 * 1024 + 1), {"Content-Type": "application/json"})
            return
        if self.mode == "new":
            ok = (headers.get("mcp-protocol-version") == "2026-07-28" and headers.get("mcp-method") == method
                  and {"io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientCapabilities"} <= set(request["params"].get("_meta", {})))
            if not ok:
                self.reply(handler, 400, b'{"error":"unsupported version"}')
                return
        else:
            if method == "initialize":
                text = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {"protocolVersion": "2025-11-25", "capabilities": {}}})
                self.reply(handler, 200, text.encode(), {"Content-Type": "application/json", "Mcp-Session-Id": "session-1"})
                return
            if method == "notifications/initialized":
                self.reply(handler, 202)
                return
            if headers.get("mcp-session-id") != "session-1" or headers.get("mcp-protocol-version") != "2025-11-25":
                self.reply(handler, 400, b'{"error":"no session"}')
                return
        if method == "initialize" and self.mode == "new":
            self.reply(handler, 400)
            return
        cursor = request.get("params", {}).get("cursor")
        index = int(cursor[1:]) if cursor else 0
        if self.infinite:
            self.answer(handler, request, {"tools": [], "nextCursor": f"c{index + 1}"})
            return
        if self.error_on == index:
            self.answer(handler, request, error={"code": -32000, "message": "bad\x1b[31m"})
            return
        result = {"tools": [{"name": name, "description": "secret description", "inputSchema": {}} for name in self.pages[index]]}
        if index + 1 < len(self.pages):
            result["nextCursor"] = f"c{index + 1}"
        if self.skipped and index == len(self.pages) - 1:
            result["_meta"] = {"skippedTargets": self.skipped}
        self.answer(handler, request, result)

    def send_raw(self, handler):
        handler.close_connection = True
        try:
            handler.wfile.write(self.raw)
            for _ in range(self.drip):
                time.sleep(0.05)
                handler.wfile.write(b" ")
                self.dripped += 1
        except OSError:
            pass  # the planner hung up

    def sent_token(self):
        return [headers.get("authorization") for _method, headers in self.log]


@pytest.fixture
def fetch(tmp_path, monkeypatch):
    monkeypatch.setenv("GW_TOKEN", TOKEN)
    module = load_planner()
    started: list[Gateway] = []

    def go(url=None, **options):
        gateway = options.pop("gateway", None)
        if gateway is None:
            gateway = Gateway(**options)
            started.append(gateway)
        out = tmp_path / "tools.json"
        code, text, err = run(module, "fetch", "--url", url or gateway.url, "--token-env", "GW_TOKEN", "--out", str(out))
        return gateway, code, text, err, out

    go.module = module
    yield go
    for gateway in started:
        gateway.close()


@pytest.mark.parametrize("mode", ["new", "old"])
@pytest.mark.parametrize("stream", [False, True])
def test_fetch_follows_every_page_with_the_form_the_gateway_takes_and_writes_names_only(fetch, mode, stream):
    gateway, code, out, err, path = fetch(mode=mode, stream=stream)
    assert code == 0 and "4 tools read from 3 pages" in out
    document = json.loads(path.read_text(encoding="ascii"))
    assert document == {"tools": [{"name": n} for page in PAGES for n in page]}
    assert "secret description" not in path.read_text() and TOKEN not in out + err + path.read_text()
    methods = [method for method, _headers in gateway.log]
    if mode == "new":
        assert methods == ["tools/list"] * 3
        assert all(headers["mcp-method"] == "tools/list" and headers["mcp-protocol-version"] == "2026-07-28" for _m, headers in gateway.log)
    else:
        assert methods == ["tools/list", "initialize", "notifications/initialized", "tools/list", "tools/list", "tools/list"]
        assert all(headers.get("mcp-session-id") == "session-1" for method, headers in gateway.log[3:])
    assert set(gateway.sent_token()) == {f"Bearer {TOKEN}"}
    assert all("accept" in headers and "text/event-stream" in headers["accept"] for _m, headers in gateway.log)


@pytest.mark.parametrize("end", ["\n", "\r\n", "\r"], ids=["lf", "crlf", "cr"])
def test_an_event_stream_line_ends_at_lf_crlf_or_cr_and_at_no_other_character(end):
    planner = load_planner()
    answer = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "A___x", "description": "a\u2028b\u2029c\u0085d\x1ce".replace("\x1c", "")}]}}
    body = f"event: message{end}data: {json.dumps(answer, ensure_ascii=False)}{end}{end}".encode()
    assert planner.message_of(body, "text/event-stream", 1) == answer


def test_a_401_does_not_start_the_second_form(fetch, monkeypatch):
    monkeypatch.setenv("GW_TOKEN", "wrong")
    gateway, code, _out, err, path = fetch(mode="new")
    assert code == 2 and "HTTP 401" in err and [m for m, _h in gateway.log] == ["tools/list"] and not path.exists()


def test_a_skipped_target_and_an_error_page_exit_2_and_leave_no_file(fetch):
    gateway, code, _out, err, path = fetch(skipped=[{"name": "T\x1b1", "reason": "TIMEOUT", "message": "x" * 5000}])
    assert code == 2 and "while listing" in err and "\x1b" not in err and not path.exists()
    gateway, code, _out, err, path = fetch(error_on=2)
    assert code == 2 and "error from the gateway" in err and "\x1b" not in err and not path.exists()


def test_it_refuses_a_url_that_is_not_https_or_loopback_before_any_request_is_sent(fetch, monkeypatch):
    monkeypatch.setattr(fetch.module, "Gateway", lambda *_args: pytest.fail("a request was about to be sent"))
    for url in ("http://example.com/mcp", "http://192.168.1.5/mcp", "ftp://x/y", "https://user:pw@example.com/mcp", "example.com", "https:///mcp",
                "https://[bad/mcp"):
        _g, code, _out, err, path = fetch(url=url, mode="new")
        assert code == 2 and "No request was sent." in err and not path.exists(), url


def test_the_token_for_a_gateway_on_this_machine_never_goes_to_a_proxy_of_the_environment(fetch, monkeypatch):
    proxy = Gateway()
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("http_proxy", proxy.url)
    gateway, code, _out, _err, _path = fetch(mode="new")
    proxy.close()
    assert code == 0 and len(gateway.log) == 3 and proxy.log == []


@pytest.mark.parametrize("raw, words", [(b"garbage\r\n\r\n", "The request to the gateway failed"),
                                        (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + b"[" * 200_000, "nested too deeply")])
def test_an_answer_that_is_not_http_or_is_nested_too_deeply_exits_2(fetch, raw, words):
    _g, code, _out, err, path = fetch(raw=raw)
    assert code == 2 and words in err and not path.exists()


def test_a_redirect_is_refused_and_the_second_server_receives_no_request(fetch):
    second = Gateway()
    first, code, _out, err, path = fetch(status=302, location=second.url)
    second.close()
    assert code == 2 and "HTTP 302" in err and second.log == [] and not path.exists()


def test_a_token_variable_that_is_empty_or_holds_a_line_break_is_refused(fetch, monkeypatch):
    monkeypatch.setenv("GW_TOKEN", "")
    assert fetch(mode="new")[1] == 2
    monkeypatch.setenv("GW_TOKEN", "a\nb")
    gateway, code, _out, err, _path = fetch(mode="new")
    assert code == 2 and "line break" in err and gateway.log == []


def test_it_stops_at_1000_pages(fetch):
    gateway, code, _out, err, path = fetch(infinite=True)
    assert code == 2 and "more than 1000 pages" in err and len(gateway.log) == 1000 and not path.exists()


def test_it_stops_at_a_64_mib_answer(fetch):
    _g, code, _out, err, path = fetch(big=True)
    assert code == 2 and "over the limit of 64 MiB" in err and not path.exists()


def test_it_stops_at_a_request_that_takes_too_long(fetch):
    fetch.module.REQUEST_SECONDS = 1
    _g, code, _out, err, path = fetch(delay=3.0)
    assert code == 2 and "within 1 seconds" in err and not path.exists()


def test_it_stops_at_an_answer_that_arrives_too_slowly(fetch):
    fetch.module.REQUEST_SECONDS = 1
    gateway, code, _out, err, path = fetch(raw=b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n", drip=200)
    assert code == 2 and "did not finish its answer within 1 seconds" in err and not path.exists()
    assert gateway.dripped < 200  # it hung up while bytes still came, one every 0.05 s


def test_the_list_it_writes_is_read_by_plan_and_check(fetch, tmp_path):
    _g, code, _out, _err, path = fetch(mode="new")
    assert code == 0
    module = fetch.module
    assert run(module, "plan", "--gateway-arn", ARN, "--tools", str(path), "--out", str(tmp_path / "o"))[0] == 0
    assert run(module, "check", "--plan", str(tmp_path / "o" / "plan.json"), "--tools", str(path))[0] == 0


def test_a_head_that_never_ends_is_stopped_at_the_request_limit(monkeypatch):
    planner = load_planner()
    monkeypatch.setattr(planner, "REQUEST_SECONDS", 1)
    gateway = Gateway(raw=b"HTTP/1.1 200 OK\r\nX-Slow: ", drip=200)
    monkeypatch.setenv("GATEWAY_TOKEN", TOKEN)
    started = time.monotonic()
    try:
        code, _out, err = run(planner, "fetch", "--url", gateway.url, "--token-env", "GATEWAY_TOKEN", "--out", "unused.json")
    finally:
        gateway.close()
    assert code == 2 and "within 1 seconds" in err and time.monotonic() - started < 5


def pages_answer(*results):
    """A stand-in for `Gateway.request` that gives each result in turn, then repeats the last, and records the parameters."""
    calls = []

    def request(_self, _method, params, _extra):
        calls.append(params)
        return 200, {}, {"jsonrpc": "2.0", "id": 1, "result": results[min(len(calls), len(results)) - 1]}

    return request, calls


def test_an_empty_cursor_is_followed_and_a_cursor_that_is_no_text_is_refused(monkeypatch):
    planner = load_planner()
    request, calls = pages_answer({"tools": [{"name": "A___x"}], "nextCursor": ""}, {"tools": [{"name": "A___delete_y"}], "nextCursor": None})
    monkeypatch.setattr(planner.Gateway, "request", request)
    assert planner.fetch_pages("https://gw.example/mcp", TOKEN) == [["A___x"], ["A___delete_y"]] and calls[1]["cursor"] == ""
    for bad in (0, False, ["c"]):
        monkeypatch.setattr(planner.Gateway, "request", pages_answer({"tools": [], "nextCursor": bad})[0])
        with pytest.raises(planner.Refusal, match="not a text"):
            planner.fetch_pages("https://gw.example/mcp", TOKEN)


def test_the_tool_limit_stops_the_reading_at_the_page_that_passes_it(monkeypatch):
    planner = load_planner()
    monkeypatch.setattr(planner, "MAX_TOOLS", 5)
    request, calls = pages_answer({"tools": [{"name": "A___x"}] * 3, "nextCursor": "more"})
    monkeypatch.setattr(planner.Gateway, "request", request)
    with pytest.raises(planner.Refusal, match="more than 5 tools"):
        planner.fetch_pages("https://gw.example/mcp", TOKEN)
    assert len(calls) == 2


def test_the_whole_list_has_a_time_limit_of_its_own(monkeypatch):
    planner = load_planner()
    gateway = planner.Gateway("https://gw.example/mcp", TOKEN)
    monkeypatch.setattr(planner, "FETCH_SECONDS", -1)
    monkeypatch.setattr(planner.Gateway, "send", lambda *_args: pytest.fail("a request was sent"))
    with pytest.raises(planner.Refusal, match="not read to its end"):
        gateway.request("tools/list", {}, {})


def test_an_answer_that_gives_a_member_twice_is_refused_as_json_and_in_a_stream():
    planner = load_planner()
    text = '{"id":1,"result":{"tools":[{"name":"A___delete_x"}],"tools":[]}}'
    for body, kind in ((text, "application/json"), (f"data: {text}\n\n", "text/event-stream")):
        with pytest.raises(planner.Refusal, match="twice"):
            planner.message_of(body.encode(), kind, 1)


@pytest.mark.parametrize("token", ["a b", "a\tb", "tok\u00e9n", "tok\u2026"])
def test_a_token_with_a_space_or_a_character_outside_ascii_is_refused_and_never_shown(monkeypatch, token):
    monkeypatch.setenv("GATEWAY_TOKEN", token)
    code, out, err = run(load_planner(), "fetch", "--url", "https://gw.example/mcp", "--token-env", "GATEWAY_TOKEN", "--out", "unused.json")
    assert code == 2 and "Put the token alone" in err and token not in out + err and "\\xe9" not in err and "\\u2026" not in err
