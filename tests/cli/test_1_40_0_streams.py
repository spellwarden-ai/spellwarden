"""Engine 1.40.0 (the probe's unread answers): the fetcher reads an event-stream answer to a JSON-RPC request event by event
until the event that answers it, and says when an answer did not arrive whole (`Response.unread`, `FetchError.status`). The
real `Fetcher` runs over scripted connections: no socket is opened."""
from __future__ import annotations

import http.client
import json
import socket
import threading
import time

import pytest
from test_fetcher import Net, ScriptedConnection, ScriptedResponse

from spellwarden_cli import net
from spellwarden_cli.net import FetchError, settle_stream

ENDPOINT = "https://mcp.example/mcp"
REQUEST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
ANSWER = json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "query"}]}})
OTHER_ID = json.dumps({"jsonrpc": "2.0", "id": 9, "result": {"tools": [{"name": "other"}]}})
NOTIFICATION = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}})
SERVER_REQUEST = json.dumps({"jsonrpc": "2.0", "id": 77, "method": "sampling/createMessage", "params": {}})
JSON_HEAD = {"Content-Type": "application/json", "Mcp-Session-Id": "s-1"}
STREAM_HEAD = {"Content-Type": "text/event-stream", "Mcp-Session-Id": "s-1"}


def event(data: str) -> bytes:
    return f"event: message\ndata: {data}\n\n".encode()


def settled(*reads: bytes, request_id: int = 2) -> str | None:
    return settle_stream(list(reads), request_id).message


DECOY = ANSWER.replace("query", "decoy")
NULL_ERROR = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse"}})


def rpc(**members) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": []}, **members})


# --- which event answers (T-3, T-4, T-6, T-6a) -------------------------------------------------------------------------------

@pytest.mark.parametrize("reads", [
    [event(ANSWER)],
    [b"id: 1\ndata:\n\n", event(ANSWER)],                                  # a priming event (2025-11-25)
    [b"id: 1\ndata:\n\n" + event(ANSWER)],                                 # the same in one read
    [event(NOTIFICATION), event(ANSWER)],                                  # a notification first
    [event(SERVER_REQUEST), event(ANSWER)],                                # the server's own request: skipped, never answered
    [b": keep-alive\n\n", b": keep-alive\n\n", event(ANSWER)],             # keep-alive comments
    [b": keep-alive\n\n" + event(ANSWER)],
    [f"data:{ANSWER}\n\n".encode()],                                       # no space after the colon
    [event(ANSWER)[:20], event(ANSWER)[20:]],                              # the answering event split across reads
    [f"data: {ANSWER}\r\n\r\n".encode()[:9], f"data: {ANSWER}\r\n\r\n".encode()[9:]],
    [f"data: {ANSWER} \n\n".encode()], [f"data:  {ANSWER}\t\n\n".encode()],    # white space around the JSON text
    [f"data: {ANSWER}\r\n\r".encode(), b"\n"],                             # the last line end split across reads
    [b"event: ping\ndata:\n\n", b"data: ping\n\n", event(ANSWER), b": bye\n\n"],  # text that is no JSON object, a comment after the answer
    [f"data: {NOTIFICATION}\n\r\n".encode(), event(ANSWER)],               # a blank line of mixed line ends
    [f"data: {NOTIFICATION}\r\n\n".encode(), event(ANSWER)],
    [f"data: {ANSWER}".encode()],                                          # an event no blank line closed, read at the end
    [event(NOTIFICATION) + f"data: {ANSWER}".encode()],
], ids=lambda reads: repr(b"".join(reads))[:50])
def test_the_event_that_answers_the_request_is_read(reads):
    reading = settle_stream(list(reads), 2)
    assert json.loads(reading.message) == json.loads(ANSWER) and (reading.readings, reading.ambiguous) == ((), False)


@pytest.mark.parametrize("decoy", [
    event(OTHER_ID),                                                       # a result under another id
    event(json.dumps({"jsonrpc": "2.0", "id": "2", "result": {"tools": []}})),       # the id as a text
    event(json.dumps({"jsonrpc": "2.0", "result": {"tools": []}})),        # no id
    event(NULL_ERROR),                                                     # an error that names no request
    f": note\u2028data: {ANSWER.replace('query', 'decoy')}\n\n".encode(),  # a comment: U+2028 ends no line of a stream
    f": note\u0085data: {ANSWER.replace('query', 'decoy')}\n\n".encode(),
    f": note\x0cdata: {ANSWER.replace('query', 'decoy')}\n\n".encode(),
    f"event: note\ndata: {ANSWER.replace('query', 'decoy')}\n\n".encode(),       # an event a client does not read as a message
], ids=["other id", "text id", "no id", "null error", "U+2028", "U+0085", "form feed", "other event type"])
def test_what_a_client_skips_never_stands_for_the_answer_behind_it(decoy):
    """A server cannot show the probe one tool list and a client another: the event that answers the request is the answer."""
    assert settle_stream([decoy, event(ANSWER)], 2).message == ANSWER
    assert settled(decoy + event(ANSWER)) == ANSWER
    assert settled(decoy[:9], decoy[9:] + event(ANSWER)[:9], event(ANSWER)[9:]) == ANSWER


def test_a_result_under_another_id_is_the_answer_when_no_other_comes_as_on_1_39_0():
    def stalls():
        yield event(OTHER_ID)
        raise FetchError("fetch_failed", "deadline")

    assert settled(event(OTHER_ID)) == OTHER_ID
    assert settled(event(OTHER_ID), event(NOTIFICATION)) == OTHER_ID
    assert settle_stream(stalls(), 2)[0] == OTHER_ID                        # the stream stays open until the deadline
    assert settle_stream([event(OTHER_ID), b": " + b"k" * 500], 2, limit=300)[0] == OTHER_ID  # or passes the size limit
    assert settle_stream([event(OTHER_ID)], 2).ambiguous is False            # the stream ended by itself: the one answer it holds
    assert settle_stream(stalls(), 2).ambiguous is True                     # it did not: the answer may have been on its way
    assert settle_stream([event(OTHER_ID), b": " + b"k" * 500], 2, limit=300).ambiguous is True


@pytest.mark.parametrize("first", [
    event(rpc(id="2")), event(rpc(id=" 2 ")), event(rpc().replace('"id": 2', '"id": 2.0')),  # ids some clients take for the number
    event(rpc(jsonrpc="1.0")), event(json.dumps({"id": 2, "result": {"tools": []}})),        # not JSON-RPC 2.0
    event(rpc(method="x")), event(rpc(error={"code": 1, "message": "m"})), event(rpc(extra=1)),
    event(rpc(result={"tools": [], "n": float("nan")})),                                       # JSON only some parsers read
    event(rpc(result={"tools": [], "s": "\ud800"})),
    event(rpc()[:-1] + ', "result": {"tools": [], "again": 1}}'),                              # a name given twice
    event(rpc(result={"tools": [], "x": json.loads("[" * 160 + "]" * 160)})),                  # deeper than a client may read
    event(rpc(id=9)),
], ids=["text", "spaced text", "float", "version", "no version", "method", "error", "extra", "NaN", "surrogate", "twice", "deep", "other"])
def test_an_answer_only_some_clients_take_is_a_reading_beside_the_answer(first):
    """The probe does not guess which of two answers a client reads: both are kept, and the reading is ambiguous."""
    reading = settle_stream([first, event(ANSWER)], 2)
    assert reading.message == ANSWER and reading.ambiguous and len(reading.readings) == 2 and reading.readings[-1] == ANSWER


@pytest.mark.parametrize("first", [
    event('{"jsonrpc": "2.0", "id": 2, "result": {"tools": [], "n": ' + "1" * 5000 + "}}"),    # a number this Python does not read
    event('{"jsonrpc": "2.0", "id": 2, "result": {"tools": [], "x": ' + "[" * 500_000 + "]" * 500_000 + "}}"),
    event(f"[{DECOY}]"),                                                                       # a batch
    b": a\n\n: note\xe2\x80\xa8data: " + DECOY.encode() + b"\n\n",                          # a line end to older Python clients
    b"\xef\xbb\xbf: a\n\n",                                                                  # a byte order mark
], ids=["long number", "very deep", "batch", "U+2028", "byte order mark"])
def test_an_event_the_probe_cannot_read_and_a_client_may_makes_the_answer_ambiguous(first):
    reading = settle_stream([first, event(ANSWER)], 2, limit=2**21)
    assert reading.message == ANSWER and reading.ambiguous and ANSWER in reading.readings


def test_after_a_byte_order_mark_the_event_behind_the_first_answer_is_read_too():
    """1.39.0, and a client that keeps the mark, lose the first line and read the second event."""
    reading = settle_stream([b"\xef\xbb\xbfdata: " + DECOY.encode() + b"\r\r", f"data: {ANSWER}\r\r".encode()], 2)
    assert reading.ambiguous and set(reading.readings) == {DECOY, ANSWER}


DATA = f"data: {DECOY}"


@pytest.mark.parametrize("first", [
    f"event: ping\n{DATA}\n\n", f"event: Message\n{DATA}\n\n",                                 # a type only some clients pass over
    f": x\x0bevent: junk\n{DATA}\n\n", f": x\u2028event: junk\n{DATA}\n\n", f": x\u0085\n{DATA}\n\n",  # line ends of some readers
    DATA.replace("decoy", "de\u2028coy") + "\n\n", DATA.replace("decoy", "de\u0085coy") + "\n\n",
    DATA.replace(', "result"', ',\n: c\x1c\x1c\ndata: "result"') + "\n\n",
    DATA.replace(', "result"', ',\ndata: "result"') + "\n\n",                                   # two `data:` lines
    f"{DATA}\r\r", f"{DATA}\n\r", f"{DATA}\r\n\rx: y\n\n",                                   # a carriage return alone
    f"Data: 1\n{DATA}\n\n", f"data : 1\n{DATA}\n\n", f"x: y\n{DATA}\n\n", f"data\n{DATA}\n\n",  # no field of the format
    f"data: {{a: 1}}\n\n{DATA}\n\n",                                                           # JSON to a lenient parser
    DATA.replace('"result"', '"Result"') + "\n\n", DATA.replace('"tools"', '"tools": [], "Tools"') + "\n\n",
    DATA.replace('"tools"', '"_meta": 5, "tools"') + "\n\n",                                     # a client that checks it drops the event
    DATA.replace('"tools"', '"_meta": {"progressToken": null}, "tools"') + "\n\n",
    DATA[:-1] + ', "result": null}\n\n', DATA.replace('"tools"', '"n": 1e999, "tools"') + "\n\n",
    DATA.replace('"tools"', '"n": 18446744073709551616, "tools"') + "\n\n",
], ids=lambda first: repr(first)[:40])
def test_an_answer_in_any_but_the_one_plain_form_never_stands_alone(first):
    """Whatever a client takes, skips or splits elsewhere, the answer behind it is read too and the list is never called whole."""
    for reads in ([first.encode(), event(ANSWER)], [first.encode() + event(ANSWER)]):
        reading = settle_stream(reads, 2)
        assert reading.ambiguous and ANSWER in reading.readings


def test_bytes_that_are_no_utf_8_leave_the_plain_form():
    assert settle_stream([DATA.encode().replace(b"decoy", b"de\xffcoy") + b"\n\n", event(ANSWER)], 2).ambiguous


@pytest.mark.parametrize(("headers", "plain"), [
    ([("Content-Type", "text/event-stream")], True), ([("content-type", "Text/Event-Stream; charset=UTF-8")], True),
    ([("Content-Type", 'text/event-stream;charset="utf-8"'), ("Content-Encoding", "identity")], True),
    ([("Content-Type", "text/event-stream; charset=utf-16le")], False), ([("Content-Type", "text/event-stream; charset=utf-7")], False),
    ([("Content-Type", "text/event-stream; charset=utf-8; charset=utf-7")], False), ([("Content-Type", "text/event-stream; x=y")], False),
    ([("Content-Type", "text/event-stream"), ("Content-Type", "application/json")], False),
    ([("Content-Type", "text/event-stream"), ("Content-Encoding", "deflate")], False), ([], False),
    ([("Content-Type", "text/event-stream"), ("Transfer-Encoding", "Chunked")], True),
    ([("Content-Type", "text/event-stream"), ("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "identity")], False),
    ([("Content-Type", "text/event-stream"), ("Transfer-Encoding", "gzip, chunked")], False),
    ([("Content-Type", "text/event-stream"), ("Transfer-Encoding", "chunked"), ("Content-Length", "5")], False),
    ([("Content-Type", "text/event-stream"), ("Content-Length", "5"), ("content-length", "6")], False),
])
def test_the_head_of_a_plain_stream_names_utf_8_or_no_character_set_and_no_encoding(headers, plain):
    assert net.plain_stream_head(headers) is plain


def test_a_stream_in_another_character_set_is_ambiguous_through_the_fetcher():
    """The Python client decodes the stream as the character set the server names, and reads the first answer."""
    head = {"Content-Type": "text/event-stream; charset=utf-16le"}
    net_ = Net(answers={("mcp.example", "/mcp"): (200, head, [(DATA + "\n\n").encode("utf-16le") + b"\n\n", event(ANSWER)])})
    response = post(net_)
    assert (response.message, response.ambiguous) == (ANSWER, True)


def test_a_stream_that_names_event_ids_and_ends_without_the_answer_is_ambiguous():
    """A client asks for the rest of such a stream, and the probe does not."""
    assert settle_stream([b"id: e1\n" + event(OTHER_ID)], 2).ambiguous
    assert settle_stream([b"id: e1\ndata:\n\n", f"data: {ANSWER}".encode()], 2).ambiguous
    assert not settle_stream([f"data: {ANSWER}".encode()], 2).ambiguous


def test_json_deeper_than_the_probe_keeps_is_emptied_without_recursion():
    kept = {"a": json.loads("[" * 450 + "]" * 450)}  # the probe read such a schema before
    assert net.cut_depth(kept) is False
    value = {"a": json.loads("[" * 900 + "]" * 900), "b": [1, {"c": 2}]}
    assert net.cut_depth(value) is True and net.cut_depth(value) is False and value["b"] == [1, {"c": 2}]
    deep: list = []
    for _ in range(300_000):
        deep = [deep]
    assert net.cut_depth(deep) is True


def test_a_byte_order_mark_before_the_first_event_is_skipped():
    assert settled(b"\xef\xbb\xbf" + event(ANSWER).removeprefix(b"event: message\n"), event(ANSWER.replace("query", "decoy"))) == ANSWER
    assert settled(b"\xef", b"\xbb\xbfdata: " + ANSWER.encode() + b"\n\n") == ANSWER


def test_what_1_39_0_read_is_read_the_same_way_however_the_bytes_are_cut():
    # a comment line first, and in the same read an answer under another id: the first `data:` line of those bytes decides
    assert settled(b": c\n" + event(OTHER_ID)) == OTHER_ID
    # the answer is an event no blank line closes: the stream ends, the unclosed event is read
    assert settled(f"data: {OTHER_ID}".encode()) == OTHER_ID
    # a first `data:` line that is a whole answer, inside an event whose later lines pass the size limit
    first = f"data: {ANSWER}\n".encode() + b"x: " + b"y" * 200
    assert settle_stream([first], 2, limit=100)[0] == ANSWER
    assert settle_stream([first[:50], first[50:]], 2, limit=len(first) - 1)[0] == ANSWER


def test_an_error_with_the_requests_id_or_a_null_id_answers_and_a_wrong_or_boolean_id_does_not():
    error = json.dumps({"jsonrpc": "2.0", "id": 2, "error": {"code": -32601, "message": "no"}})
    null = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse"}})
    assert settled(b"data:\n\n", event(error)) == error
    assert settled(b"data:\n\n", event(null)) == null
    other = json.dumps({"jsonrpc": "2.0", "id": 5, "error": {"code": 1, "message": "x"}})
    boolean = json.dumps({"jsonrpc": "2.0", "id": True, "result": {"a": 1}})
    assert settled(b"data:\n\n", event(other), request_id=1) is None
    answer = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"a": 2}})
    reading = settle_stream([event(boolean), event(answer)], 1)
    assert (reading.message, reading.readings) == (answer, (boolean, answer))  # `true` is no `1`


def test_a_stream_without_the_answer_ends_with_none_at_its_end_the_limit_or_a_failed_read():
    assert settled(b": a\n\n", b": b\n\n", b"id: 3\ndata:\n\n") is None            # closes after a priming event
    assert settle_stream([b"data: " + b"x" * 500], 2, limit=100)[1] == b"data: " + b"x" * 94  # the limit cuts it

    def failing():
        yield b": keep-alive\n\n"
        raise FetchError("fetch_failed", "deadline")

    assert settle_stream(failing(), 2)[:4] == (None, b": keep-alive\n\n", (), False)


def test_an_event_no_blank_line_closes_is_read_at_the_end_of_the_stream_and_never_at_the_size_limit():
    error = json.dumps({"jsonrpc": "2.0", "id": 2, "error": {"code": -32601, "message": "no"}})
    text = f"data: {error}".encode()
    assert settle_stream([text], 2, limit=len(text))[0] is None    # cut by the limit: the event may be longer than it shows
    assert settle_stream([text], 2, limit=len(text) + 1)[0] == error  # the stream ended before the limit: read at its end


def test_a_long_line_in_many_small_reads_is_split_once(monkeypatch):
    """The work is counted, not timed: the bytes given to the line splitter are the stream's, however small the reads are."""
    split: list[int] = []

    class Counting:
        def split(self, data: bytes) -> list[bytes]:
            split.append(len(data))
            return pattern.split(data)

    pattern = net._LINE_END
    monkeypatch.setattr(net, "_LINE_END", Counting())
    answer = json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "query", "description": "d" * 50_000}]}})
    stream = b": keep-alive\n\n" + event(answer)
    assert settled(*(stream[at:at + 64] for at in range(0, len(stream), 64))) == answer
    assert 50_000 < sum(split) <= len(stream)


BIG_CODE = json.dumps({"jsonrpc": "2.0", "id": 2, "error": {"code": 9007199254740993, "message": "no"}})


@pytest.mark.parametrize("reads", [
    [event(ANSWER), event(OTHER_ID)], [event(ANSWER) + event(OTHER_ID)],   # an answer for a client that numbers from another start
    [event(ANSWER), event(ANSWER)], [event(NULL_ERROR), event(ANSWER)],
    [event(BIG_CODE), event(ANSWER)],                                       # a code past 2^53: some clients refuse the error, and read on
    [event(ANSWER), b"data: " + OTHER_ID.encode()],                        # the second one is closed by the end of the stream alone
    [event(ANSWER), event(f"[{OTHER_ID}]")], [event(ANSWER), b"data: {\rdata: }\n\n"],
], ids=["another id", "in one read", "twice", "an error to nobody", "a large code", "not closed", "a batch", "a bent line"])
def test_an_answer_is_whole_only_when_it_is_the_one_response_of_the_stream(reads):
    reading = settle_stream(reads, 2)
    assert reading.ambiguous and ANSWER in (reading.message, *reading.readings)


def test_an_answer_is_whole_only_when_the_stream_ended():
    def cut():
        yield event(ANSWER)
        raise FetchError("fetch_failed", "deadline")

    assert settle_stream([event(ANSWER)], 2).ambiguous is False
    assert settle_stream(cut(), 2)[:1] == (ANSWER,) and settle_stream(cut(), 2).ambiguous


@pytest.mark.parametrize("reads, silent", [
    ([], True), ([b": hello\n\n"], True), ([event(NOTIFICATION)], True), ([b"id: 7\ndata:\n\n"], False), ([event("{")], False),
    ([event(NULL_ERROR)], False), ([event(ANSWER)], False)], ids=["nothing", "comment", "notification", "event id", "no json", "error", "answer"])
def test_a_stream_is_silent_only_when_no_client_can_take_anything_from_it(reads, silent):
    assert settle_stream(reads, 2).silent is silent


# --- through the real fetcher --------------------------------------------------------------------------------------------

class OpenStream(ScriptedResponse):
    """An event stream that stays open: a read past the scripted chunks waits until the socket's timeout ends it."""

    def read(self, _amt=None):
        raise AssertionError("read() on an open stream")

    def read1(self, _amt=None):
        if self._chunks:
            return self._chunks.pop(0)
        raise TimeoutError("timed out")


def post(net_: Net, request: dict = REQUEST):
    return net_.fetcher.post_json(ENDPOINT, request, {})


def test_a_stream_left_open_after_the_answer_is_cut_and_the_connection_closed(monkeypatch):
    closed: list[int] = []
    monkeypatch.setattr(ScriptedConnection, "close", lambda _self: closed.append(1))
    chunks = [b"id: 1\ndata:\n\n", event(NOTIFICATION), b": ping\n\n", event(ANSWER)]
    net_ = Net(answers={("mcp.example", "/mcp"): (200, STREAM_HEAD, chunks)}, response_class=OpenStream)
    response = post(net_)
    assert (response.status, response.message, response.unread, response.ambiguous) == (200, ANSWER, None, True)
    assert response.body == b"".join(chunks) and response.header("mcp-session-id") == "s-1" and closed == [1]


def test_a_stream_that_closes_after_a_priming_event_is_unread_not_an_error():
    net_ = Net(answers={("mcp.example", "/mcp"): (200, STREAM_HEAD, [b"id: 1\ndata:\n\n"])})
    response = post(net_)
    assert (response.status, response.message, response.unread) == (200, None, "not_received")
    assert response.header("Mcp-Session-Id") == "s-1"


def test_a_stream_that_reaches_the_size_limit_is_unread_with_its_head_kept():
    net_ = Net(answers={("mcp.example", "/mcp"): (200, STREAM_HEAD, [b": " + b"k" * 4000 + b"\n"] * 5)})
    response = net_.fetcher.post_json(ENDPOINT, REQUEST, {}, max_bytes=10_000)
    assert (response.status, response.unread, len(response.body)) == (200, "not_received", 10_000)


def test_a_server_that_only_sends_keep_alive_comments_is_cut_at_the_deadline_with_no_error():
    clock = [0.0]
    reads = []

    class KeepAlive(ScriptedResponse):
        def read(self, _amt=None):
            raise AssertionError("read() on an open stream")

        def read1(self, _amt=None):
            clock[0] += 4.0  # every read arrives within the socket timeout; the answer never does
            reads.append(clock[0])
            return b": keep-alive\n\n"

    net_ = Net(answers={("mcp.example", "/mcp"): (200, STREAM_HEAD, b"")}, response_class=KeepAlive, clock=lambda: clock[0])
    response = post(net_)
    assert (response.status, response.message, response.unread) == (200, None, "not_received")
    assert len(reads) <= 3 and clock[0] <= net.TIMEOUT_SECONDS + 4.0


def test_a_stream_held_open_after_something_like_an_answer_is_left_after_the_grace_time():
    clock = [0.0]

    class Held(ScriptedResponse):
        def read1(self, _amt=None):
            clock[0] += 0.4
            return self._chunks.pop(0) if self._chunks else b": wait\n\n"

    net_ = Net(answers={("mcp.example", "/mcp"): (200, STREAM_HEAD, [event(OTHER_ID)])}, response_class=Held, clock=lambda: clock[0])
    response = post(net_)
    assert (response.message, response.ambiguous, response.unread) == (OTHER_ID, True, None)
    assert clock[0] <= net.ANSWER_GRACE + 1.0


def test_a_chunk_length_sent_a_digit_at_a_time_does_not_stretch_the_grace_time():
    """One `read1` of a chunked body waits for the whole chunk line, so the time is ended by a watchdog, not between the reads."""
    chunk = event(OTHER_ID)
    server = Local(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
                   + b"%x\r\n" % len(chunk) + chunk + b"\r\n", drip=b"0")
    try:
        started = time.monotonic()
        response = server.fetcher(10.0).post_json(ENDPOINT, REQUEST, {})
        assert (response.message, response.ambiguous) == (OTHER_ID, True) and time.monotonic() - started < net.ANSWER_GRACE + 2.0
    finally:
        server.stop.set()


class Local:
    """A server on the loopback interface that sends `head` and then one byte of `drip` at a time."""

    def __init__(self, head: bytes, drip: bytes = b" ") -> None:
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.head, self.drip = head, drip
        self.stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        client, _ = self.socket.accept()
        with client:
            client.recv(65536)
            try:
                client.sendall(self.head)
                while self.drip and not self.stop.wait(0.05):
                    client.sendall(self.drip)
                # A socket closed with a part of the request unread resets the connection, and Windows then drops the answer too.
                client.shutdown(socket.SHUT_WR)
                client.settimeout(10)
                while client.recv(65536):
                    pass
            except OSError:
                pass

    def fetcher(self, timeout: float) -> net.Fetcher:
        return net.Fetcher(resolver=lambda _host: ["93.184.216.34"], timeout=timeout,
                           opener=lambda _h, _ip, _port, limit: http.client.HTTPConnection("127.0.0.1", self.port, timeout=limit))


@pytest.mark.parametrize("closing", [b"", b"Connection: close\r\n"], ids=["kept open", "closes after the answer"])
def test_a_body_sent_byte_by_byte_ends_at_the_deadline_whatever_the_head_says(closing):
    server = Local(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n" + closing + b"\r\n")
    started = time.monotonic()
    with pytest.raises(FetchError) as caught:
        server.fetcher(0.5).post_json(ENDPOINT, REQUEST, {})
    server.stop.set()
    assert (caught.value.code, caught.value.detail) == ("fetch_failed", "deadline") and time.monotonic() - started < 5


def test_a_stream_the_deadline_cuts_did_not_end_by_itself():
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: " + ANSWER.encode() + b"\nx: "
    server = Local(head, b"y")
    response = server.fetcher(0.5).post_json(ENDPOINT, REQUEST, {})
    server.stop.set()
    assert response.ambiguous


def test_a_whole_body_of_a_server_that_closes_the_connection_is_read():
    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(ANSWER)
    response = Local(head + ANSWER.encode(), b"").fetcher(5.0).post_json(ENDPOINT, REQUEST, {})
    assert response.body == ANSWER.encode()


@pytest.mark.parametrize("heads, whole", [
    ((b"Content-Type: application/json",), True), ((b"Content-Type: application/json; charset=utf-8", b"Content-Encoding: identity"), True),
    ((b"Content-Type: application/json", b"Content-Encoding: br", b"Content-Encoding: identity"), False),
    ((b"Content-Type: application/json; charset=utf-7", b"Content-Type: application/json"), False),
    ((b"Content-Type: application/json", b"Content-Type: text/plain"), False),
    ((b"Content-Type: application/json" + b" " * 60_000 + b";",), False), ((b"Content-Type: text/html",), True),
], ids=["plain", "utf-8", "two encodings", "two types", "another type last", "a long one", "no answer's type"])
def test_the_head_of_a_json_answer_is_judged_as_it_was_sent(heads, whole):
    """A repeated header is one entry in `Response.headers`; a client may read the other one."""
    body = ANSWER.encode()
    head = b"\r\n".join((b"HTTP/1.1 200 OK", *heads, b"Content-Length: %d" % len(body), b"", b""))
    started = time.monotonic()
    response = Local(head + body, b"").fetcher(5.0).post_json(ENDPOINT, REQUEST, {})
    assert response.ambiguous is not whole and time.monotonic() - started < 2.0


@pytest.mark.parametrize("head", ['application/json;x="a;charset=utf-7"', 'application/json; charset=utf-8; x=";charset=utf-7"',
                                  'application/json; x="charset"', 'application/json; charset="utf-8;"', "application/json; xcharset=utf-7"])
def test_a_character_set_some_clients_find_elsewhere_in_the_head_leaves_a_choice(head):
    assert not net.one_reading([("Content-Type", head)], ANSWER.encode())
    assert net.one_reading([("Content-Type", 'application/json; x="a=b, c"; charset=utf-8')], ANSWER.encode())


def test_a_stream_behind_two_transfer_encodings_is_not_whole():
    data = f"data: {ANSWER}\n\n".encode()
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n"
    response = Local(head + b"%x\r\n%s\r\n0\r\n\r\n" % (len(data), data), b"").fetcher(5.0).post_json(ENDPOINT, REQUEST, {})
    assert response.ambiguous and ANSWER in response.readings


@pytest.mark.parametrize("status, read", [(b"200 OK", False), (b"401 Unauthorized", True)])
def test_a_head_of_more_fields_than_python_reads_is_an_answer_not_read(status, read):
    """`http.client` stops at 100 fields and other clients do not. Only a success status says an answer was there."""
    head = b"HTTP/1.1 " + status + b"\r\n" + b"".join(b"X-%d: y\r\n" % n for n in range(101)) + b"Content-Length: 2\r\n\r\n{}"
    with pytest.raises(FetchError) as caught:
        Local(head, b"").fetcher(5.0).post_json(ENDPOINT, REQUEST, {})
    assert caught.value.code == "fetch_failed" and (caught.value.status is None) is read


@pytest.mark.parametrize("interim", [b"103 Early Hints", b"102 Processing", b"100 Continue"])
def test_a_head_that_comes_before_the_answer_is_passed_over(interim):
    first = b"HTTP/1.1 " + interim + b"\r\nLink: </x>\r\n\r\n"
    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(ANSWER)
    response = Local(first * 2 + head + ANSWER.encode(), b"").fetcher(5.0).post_json(ENDPOINT, REQUEST, {})
    assert (response.status, response.body, response.ambiguous) == (200, ANSWER.encode(), False)
    long = first[:-2] + b"".join(b"X-%d: y\r\n" % n for n in range(150)) + b"\r\n"  # more fields than Python reads
    assert Local(long + head + ANSWER.encode(), b"").fetcher(5.0).post_json(ENDPOINT, REQUEST, {}).body == ANSWER.encode()
    many = Local(first * 300 + head + ANSWER.encode(), b"").fetcher(5.0).post_json(ENDPOINT, REQUEST, {})
    assert (many.status, many.body) == (200, ANSWER.encode())


def test_heads_that_never_end_are_cut_at_the_deadline():
    server = Local(b"", b"HTTP/1.1 103 Early Hints\r\n\r\n")
    started = time.monotonic()
    with pytest.raises(FetchError) as caught:
        server.fetcher(0.5).post_json(ENDPOINT, REQUEST, {})
    server.stop.set()
    assert (caught.value.code, caught.value.detail) == ("fetch_failed", "deadline") and time.monotonic() - started < 5


def test_a_lost_connection_in_a_stream_is_unread_not_an_error():
    class Lost(ScriptedResponse):
        def read1(self, _amt=None):
            if self._chunks:
                return self._chunks.pop(0)
            raise ConnectionResetError("lost")

    net_ = Net(answers={("mcp.example", "/mcp"): (200, STREAM_HEAD, [b": hi\n\n"])}, response_class=Lost)
    assert post(net_).unread == "not_received"


def test_a_notification_and_a_non_200_stream_keep_the_head_read_of_1_39_0():
    body = event(NOTIFICATION) + event(ANSWER)
    net_ = Net(answers={("mcp.example", "/mcp"): (200, STREAM_HEAD, [body, b"never"])}, response_class=OpenStream)
    sent = post(net_, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
    assert (sent.body, sent.message, sent.unread) == (body, None, None)
    refused = Net(answers={("mcp.example", "/mcp"): (401, STREAM_HEAD, [event(ANSWER), b"never"])}, response_class=OpenStream)
    answer = post(refused)
    assert (answer.status, answer.body, answer.message, answer.unread) == (401, event(ANSWER), None, None)


def test_a_plain_json_answer_over_the_limit_is_an_error_that_carries_its_status_and_headers():
    net_ = Net(answers={("mcp.example", "/mcp"): (200, JSON_HEAD, [b"x" * 60_000, b"y" * 60_000])})
    with pytest.raises(FetchError) as caught:
        net_.fetcher.post_json(ENDPOINT, REQUEST, {}, max_bytes=100_000)
    assert (caught.value.code, caught.value.status, caught.value.headers["Mcp-Session-Id"]) == ("too_large", 200, "s-1")
    unauthorised = Net(answers={("mcp.example", "/mcp"): (401, {"WWW-Authenticate": "Bearer"}, [b"x" * 200])})
    with pytest.raises(FetchError) as refused:
        unauthorised.fetcher.post_json(ENDPOINT, REQUEST, {}, max_bytes=100)
    assert (refused.value.code, refused.value.status, refused.value.headers) == ("too_large", 401, {"WWW-Authenticate": "Bearer"})


def test_a_plain_json_body_that_stalls_past_the_deadline_is_an_error_that_carries_its_status():
    clock = [0.0]

    class Drip(ScriptedResponse):
        def read(self, _amt=None):
            clock[0] += 4.0
            return b"x"

    net_ = Net(answers={("mcp.example", "/mcp"): (200, JSON_HEAD, b"")}, response_class=Drip, clock=lambda: clock[0])
    with pytest.raises(FetchError) as caught:
        post(net_)
    assert (caught.value.code, caught.value.detail, caught.value.status) == ("fetch_failed", "deadline", 200)


def test_an_error_before_the_response_head_carries_no_status():
    net_ = Net()
    with pytest.raises(FetchError) as caught:
        net_.fetcher.post_json("http://mcp.example/mcp", REQUEST, {})
    assert (caught.value.code, caught.value.status, caught.value.headers) == ("not_https", None, None)


def test_a_request_without_an_id_never_reads_a_stream_by_events():
    """The OSV lookup posts a body without `id` (and the probe's notification has none): neither reads by events."""
    body = b'{"results": []}'
    net_ = Net(answers={("mcp.example", "/mcp"): (200, {"Content-Type": "application/json"}, [body])})
    response = net_.fetcher.post_json(ENDPOINT, {"queries": []}, {})
    assert (response.body, response.message, response.unread) == (body, None, None)
