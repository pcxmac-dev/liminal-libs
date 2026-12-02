"""What every app's server shares (liminal_libs.web): an answer with no body, and the server class.

- send_json: a 202 or a 204 whose data is None goes with no body and no Content-Type (MCP's "202 Accepted with no
  body"). The 202 says Content-Length 0, the 204 no length (RFC 9110, 8.6). Every other answer is JSON as before.
- Server: the standard ThreadingHTTPServer, but its port is its own. On Windows it sets SO_EXCLUSIVEADDRUSE before its
  bind and no SO_REUSEADDR; elsewhere SO_REUSEADDR; never SO_REUSEPORT.
- A refused request's body (1.112.1): drain says whether it read all of it; what it could not read by its length
  (no length, one over MAX_BODY, a Transfer-Encoding, less than said) is read after the answer by linger, from a
  stand-in connection here: the answer's end first, then what the client still sends until its end, twice MAX_BODY
  and LINGER_SECONDS at the most (a stand-in clock). refuse and refuse_json do both.
- drain within its time (1.112.2): LINGER_SECONDS for the whole body, not for each read (a stand-in clock), and on a
  real connection (a client that said 10 bytes and sent 3); the connection's own timeout put back, and the connection
  ended with its request whenever something of the body is left. A body by chunks (a Transfer-Encoding) is refused
  411 and read after the answer (by_length); one by its length, or none, goes on untouched.

The answers are written by a real request handler into memory and read back by http.client, as a client reads them.
The server's options are asked of a stand-in socket, for each system. Every test here asks for the shared guard
(no_outside) but two: the real check of the server's terms, on 127.0.0.1, port 0 (a free one), in a thread, as the
frame's tests run theirs (test_apps.py), and drain's time on a real connection (a socket pair, which the guard
refuses). No test starts a process or uses one of the four apps' ports."""
from __future__ import annotations

import io
import json
import os
import socket
import threading
import time
from http import HTTPStatus
from http.client import HTTPConnection, HTTPMessage, HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from liminal_libs import web

guarded = pytest.mark.usefixtures("no_outside")
EXCLUSIVE = -5  # Windows' SO_EXCLUSIVEADDRUSE (~SO_REUSEADDR), so another system can stand in for Windows


class Quiet(BaseHTTPRequestHandler):
    """A request handler that keeps no log of its own (the standard one writes each request to stderr)."""

    def log_message(self, format, *args):  # noqa: A002 - the standard library's name
        pass


class Hello(Quiet):
    """The real check's handler: the request's body read and dropped first, then a 202 with no body, as MCP's."""

    def do_POST(self):
        web.drain(self)
        web.send_json(self, None, HTTPStatus.ACCEPTED, [("Mcp-Session-Id", "s1")])


class Wire:
    """The bytes an answer wrote, as the socket a client reads them from (http.client asks it for makefile alone)."""

    def __init__(self, raw: bytes):
        self.raw = raw

    def makefile(self, mode, *args, **kwargs):
        return io.BytesIO(self.raw)


def answered(send, method: str = "POST"):
    """What a client reads of the answer `send(handler)` writes: a real handler writing into memory, with no request
    and no socket, its bytes read back by http.client. Returns (the response, its body, the bytes written)."""
    handler = Quiet.__new__(Quiet)  # only its answer is used: nothing is read from a request
    handler.wfile = io.BytesIO()
    handler.request_version, handler.command = "HTTP/1.0", method
    handler.requestline = f"{method} /api/machines/mcp/rpc HTTP/1.0"
    send(handler)
    raw = handler.wfile.getvalue()
    response = HTTPResponse(Wire(raw), method=method)
    response.begin()
    return response, response.read(), raw


def header_names(raw: bytes) -> list[str]:
    """The answer's header names in the order they were written."""
    head = raw.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]
    return [line.split(b":", 1)[0].decode("ascii") for line in head]


# -- send_json: no body for a 202 or a 204 whose data is None ----------------------------------------------------------
@guarded
@pytest.mark.parametrize("status", [202, HTTPStatus.ACCEPTED], ids=["int", "HTTPStatus"])
def test_a_202_whose_data_is_none_has_no_body_and_says_a_length_of_0(status):
    response, body, raw = answered(lambda h: web.send_json(h, None, status, [("Mcp-Session-Id", "s1")]))
    assert response.status == 202 and body == b"" and raw.endswith(b"\r\n\r\n")  # nothing after the headers
    assert response.getheader("Content-Length") == "0" and response.getheader("Content-Type") is None
    assert response.getheader("Mcp-Session-Id") == "s1"  # what the caller gives still goes
    assert response.getheader("Cache-Control") == "no-store"
    assert response.getheader("X-Content-Type-Options") == "nosniff"
    assert header_names(raw) == ["Server", "Date", "Content-Length", "Cache-Control", "X-Content-Type-Options",
                                 "Mcp-Session-Id"]


@guarded
@pytest.mark.parametrize("status", [204, HTTPStatus.NO_CONTENT], ids=["int", "HTTPStatus"])
def test_a_204_whose_data_is_none_has_no_body_and_says_no_length(status):
    response, body, raw = answered(lambda h: web.send_json(h, None, status, {"Mcp-Session-Id": "s1"}), "DELETE")
    assert response.status == 204 and body == b"" and raw.endswith(b"\r\n\r\n")
    assert response.getheader("Content-Length") is None and response.getheader("Content-Type") is None
    assert header_names(raw) == ["Server", "Date", "Cache-Control", "X-Content-Type-Options", "Mcp-Session-Id"]


@guarded
def test_every_other_answer_is_json_as_before_none_among_them():
    # a 202 with data is still JSON (every 202 the apps answer today carries a dict) ...
    response, body, raw = answered(lambda h: web.send_json(h, {"job": "j1"}, 202))
    assert (response.status, json.loads(body), response.getheader("Content-Type")) == (202, {"job": "j1"},
                                                                                       "application/json")
    assert response.getheader("Content-Length") == str(len(body))
    assert header_names(raw) == ["Server", "Date", "Content-Type", "Content-Length", "Cache-Control",
                                 "X-Content-Type-Options"]
    # ... a 200 with None is still "null", and so is any status but the two
    for status in (200, 201, 400):
        response, body, _ = answered(lambda h: web.send_json(h, None, status))
        assert (response.status, body, response.getheader("Content-Length")) == (status, b"null", "4")
        assert response.getheader("Content-Type") == "application/json"


@guarded
def test_send_writes_its_headers_as_before_and_a_header_given_wins_over_a_default():
    response, body, raw = answered(lambda h: web.send(h, 200, b"hi", "text/plain", {"Cache-Control": "max-age=5"}))
    assert body == b"hi" and response.getheader("Cache-Control") == "max-age=5"
    assert header_names(raw) == ["Server", "Date", "Content-Type", "Content-Length", "X-Content-Type-Options",
                                 "Cache-Control"]


# -- a refused request's body: read before the answer (drain), or after it (linger, 1.112.1) ---------------------------
class Conn:
    """A connection's stand-in for linger: what it was asked, in order, and what the client still sends (`sends`, in
    turn: bytes, or an error raised), then the client's end (b""). Its timeout is the last one set (none at first)."""

    def __init__(self, *sends):
        self.sends, self.asked, self.timeout = list(sends), [], None

    def shutdown(self, how):
        self.asked.append(("shutdown", how))

    def settimeout(self, seconds):
        self.asked.append(("timeout", seconds))
        self.timeout = seconds

    def gettimeout(self):
        return self.timeout

    def recv(self, size):
        self.asked.append(("recv", size))
        if not self.sends:
            return b""
        given = self.sends.pop(0)
        if isinstance(given, BaseException):
            raise given
        if len(given) > size:
            self.sends.insert(0, given[size:])
        return given[:size]


def refused(conn: Conn | None = None, body: bytes = b"", headers: dict | None = None):
    """A real handler standing for a refused request, with no socket: its headers, the body as sent (read by drain),
    its connection (a Conn, for linger), its answer written into memory."""
    handler = Quiet.__new__(Quiet)
    handler.headers = HTTPMessage()
    for name, value in (headers or {}).items():
        handler.headers[name] = value
    handler.rfile, handler.wfile = io.BytesIO(body), io.BytesIO()
    handler.connection, handler.close_connection = conn or Conn(), False
    handler.request_version, handler.command, handler.requestline = "HTTP/1.0", "POST", "POST /api/x HTTP/1.0"
    return handler


def status_of(handler) -> tuple[int, bytes]:
    """The answer a stand-in handler wrote, as a client reads it: its status and its body."""
    response = HTTPResponse(Wire(handler.wfile.getvalue()), method="POST")
    response.begin()
    return response.status, response.read()


@guarded
def test_linger_ends_the_answer_then_reads_what_the_client_still_sends_until_its_end():
    conn = Conn(b"ab", b"cde")
    handler = refused(conn)
    web.send_json(handler, {"error": "bad Content-Length"}, 400)
    assert web.linger(handler) == 5
    # the answer's end first (the client reads the answer, then its end), then what still comes, until the client's end
    assert conn.asked[0] == ("shutdown", socket.SHUT_WR)
    assert [a for a in conn.asked if a[0] == "recv"] == [("recv", 65536)] * 3 and conn.sends == []
    assert handler.close_connection is True  # the request's last on its connection
    assert status_of(handler) == (400, b'{"error": "bad Content-Length"}')
    for error in (ConnectionResetError(), ConnectionAbortedError(), TimeoutError()):  # gone, or nothing more in time
        assert web.linger(refused(Conn(b"ab", error))) == 2


@guarded
def test_linger_reads_at_most_twice_max_body_and_leaves_the_rest_to_the_close(monkeypatch):
    monkeypatch.setattr(web, "MAX_BODY", 4)
    conn = Conn(b"x" * 6, b"y" * 6)
    assert web.linger(refused(conn)) == 8
    assert [a for a in conn.asked if a[0] == "recv"] == [("recv", 8), ("recv", 2)]
    assert conn.sends == [b"y" * 4]  # never read: the close cuts it off
    assert web.linger(refused(Conn(b"z" * 10)), most=3) == 3  # or as many as said


@guarded
def test_linger_stops_at_its_time_and_waits_each_read_only_for_what_is_left_of_it():
    ticks = iter([100.0, 100.0, 103.0, 106.0])
    conn = Conn(b"a", b"b", b"c")
    assert web.linger(refused(conn), seconds=5.0, clock=lambda: next(ticks)) == 2
    assert [a for a in conn.asked if a[0] == "timeout"] == [("timeout", 5.0), ("timeout", 2.0)]
    assert conn.sends == [b"c"]
    assert web.LINGER_SECONDS == 5.0


@guarded
@pytest.mark.parametrize("headers, body", [({"Content-Length": "-5"}, b""), ({"Content-Length": "2x"}, b""),
                                           ({"Content-Length": "5242881"}, b""),
                                           ({"Transfer-Encoding": "chunked"}, b""),
                                           ({"Content-Length": "5"}, b"ab")],
                         ids=["negative", "no-number", "over-max-body", "chunked", "less-than-said"])
@pytest.mark.parametrize("refuse", ["refuse", "refuse_json"])
def test_a_refusal_reads_after_its_answer_a_body_it_could_not_read_by_its_length(headers, body, refuse):
    """drain reads a body by its length before the answer (1.61.1). One it cannot (a Content-Length that is no length,
    one over MAX_BODY, a Transfer-Encoding, a body shorter than said) is read after the answer, until the client's end
    (linger): the refusal answers, then reads the rest. Since 1.112.2 drain itself ends the connection with its request
    (close_connection): what is left of the body is never read as the next request."""
    alone = refused(body=body, headers=headers)
    assert web.drain(alone) is False and alone.close_connection is True
    conn = Conn(b"{}")
    handler = refused(conn, body, headers)
    if refuse == "refuse":
        web.refuse(handler, HTTPStatus.FORBIDDEN, b"forbidden")
        assert status_of(handler) == (403, b"forbidden")
    else:
        web.refuse_json(handler, {"error": "request too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        assert status_of(handler) == (413, b'{"error": "request too large"}')
    asked = [a for a in conn.asked if a[0] != "timeout"]  # (drain waits on the connection's timeout, 1.112.2)
    assert asked[0] == ("shutdown", socket.SHUT_WR) and ("recv", 65536) in asked and conn.sends == []


@guarded
@pytest.mark.parametrize("headers, body", [({}, b""), ({"Content-Length": "0"}, b""), ({"Content-Length": "2"}, b"{}")],
                         ids=["none", "empty", "read"])
@pytest.mark.parametrize("refuse", ["refuse", "refuse_json"])
def test_a_refusal_whose_body_was_read_by_its_length_or_had_none_answers_and_nothing_more(headers, body, refuse):
    """A body read by its length before the answer (drain), or none at all (a GET refused): the refusal answers and
    reads nothing after it; the connection closes as before."""
    assert web.drain(refused(body=body, headers=headers)) is True
    conn = Conn(b"more")
    handler = refused(conn, body, headers)
    if refuse == "refuse":
        web.refuse(handler, HTTPStatus.FORBIDDEN, b"forbidden")
    else:
        web.refuse_json(handler, {"error": "no"}, HTTPStatus.BAD_REQUEST)
    asked = [a for a in conn.asked if a[0] != "timeout"]  # (drain waits on the connection's timeout, 1.112.2)
    assert asked == [] and conn.timeout is None and handler.close_connection is False and handler.rfile.read() == b""


class Trickle:
    """A body as a slow client sends it: one byte at each read (read1), then the client's end (b"")."""

    def __init__(self, body: bytes):
        self.body = body

    def read1(self, size):
        given, self.body = self.body[:1], self.body[1:]
        return given


@guarded
def test_drain_counts_its_time_from_its_start_not_from_each_read():
    """drain's time is the whole body's, not each read's (1.112.2): a client that sends a byte every few seconds never
    lets a read wait its time out, and would hold the handler's thread until it is done. On a stand-in clock: reads at
    0 s and 3 s, each waiting for what is left of 5 s (5, then 2); at 6 s its time is out, a byte still to come. The
    connection's own timeout (none here) is put back after, and the connection ends with its request."""
    ticks = iter([100.0, 100.0, 103.0, 106.0])
    conn = Conn()
    handler = refused(conn, headers={"Content-Length": "3"})
    handler.rfile = Trickle(b"abc")
    assert web.drain(handler, seconds=5.0, clock=lambda: next(ticks)) is False
    assert conn.asked == [("timeout", 5.0), ("timeout", 2.0), ("timeout", None)]
    assert handler.rfile.body == b"c" and handler.close_connection is True
    assert web.LINGER_SECONDS == 5.0  # its time when none is said, the same as linger's


def test_drain_reads_within_its_time_on_a_real_connection_and_puts_its_timeout_back():
    """1.112.2: drain read a body by its length with no time limit, so a client that said 10 bytes and sent 3, then
    nothing, held the handler's thread for as long as it kept its connection open. On a real connection (a socket
    pair: this test does without the guard, which refuses one), the 3 bytes are read and nothing more after its time
    (0.3 s here); the connection ends with its request, and its own timeout (30 s) is put back. A body sent whole in
    time is read whole, and the connection goes on."""
    server, client = socket.socketpair()
    server.settimeout(30.0)
    handler = refused(headers={"Content-Length": "10"})
    handler.connection, handler.rfile = server, server.makefile("rb")
    got: list = []
    reader = threading.Thread(target=lambda: got.append(web.drain(handler, seconds=0.3)), daemon=True)
    try:
        client.sendall(b"abc")  # 3 of the 10 said, then nothing
        began = time.monotonic()
        reader.start()
        reader.join(5)
        took, waiting, own = time.monotonic() - began, reader.is_alive(), server.gettimeout()
    finally:
        client.close()  # the client's end: a drain still waiting reads it, and returns
        if reader.ident is not None:
            reader.join(5)
        handler.rfile.close()
        server.close()
    assert not waiting, "drain waited past its time for a body that was not coming"
    assert got == [False] and took < 3 and handler.close_connection is True and own == 30.0
    server, client = socket.socketpair()
    with server, client:
        handler = refused(headers={"Content-Length": "10"})
        handler.connection, handler.rfile = server, server.makefile("rb")
        client.sendall(b"0123456789")
        try:
            assert web.drain(handler, seconds=5.0) is True and handler.close_connection is False
            assert server.gettimeout() is None  # none before, none after
        finally:
            handler.rfile.close()


@guarded
@pytest.mark.parametrize("headers", [{"Transfer-Encoding": "chunked"}, {"Transfer-Encoding": "gzip, chunked"},
                                     {"Transfer-Encoding": "chunked", "Content-Length": "2"}],
                         ids=["chunked", "gzip-chunked", "chunked-and-a-length"])
def test_a_body_by_chunks_is_refused_411_and_read_after_the_answer(headers):
    """1.112.2: a body sent with a Transfer-Encoding has no length to read it by (one said beside it does not count),
    and no server here reads one by its chunks: a front passed it on as no body at all and left it unread. by_length
    refuses it, 411 Length Required, and reads it after the answer (refuse_json, linger): the answer's end first, then
    what the client still sends, until its end."""
    conn = Conn(b"2\r\n{}\r\n0\r\n\r\n")
    handler = refused(conn, b"", headers)
    assert web.by_length(handler) is False
    assert status_of(handler) == (411, b'{"error": "Content-Length required"}')
    asked = [a for a in conn.asked if a[0] != "timeout"]
    assert asked[0] == ("shutdown", socket.SHUT_WR) and conn.sends == [] and handler.close_connection is True


@guarded
@pytest.mark.parametrize("lines, status, said", [(["gzip"], 400, "bad Transfer-Encoding"),
                                                 (["chunked, gzip"], 400, "bad Transfer-Encoding"),
                                                 (["chunked", "gzip"], 400, "bad Transfer-Encoding"),
                                                 (["gzip", "chunked"], 411, "Content-Length required")],
                         ids=["gzip", "gzip-last", "gzip-on-the-last-line", "chunked-on-the-last-line"])
def test_a_transfer_encoding_is_judged_by_its_last_coding_on_every_line(lines, status, said):
    """RFC 9112 (6.3): a request whose last transfer coding is not chunked leaves no telling where its body ends, and is
    answered 400, the connection then closed; one whose last coding is chunked, 411 (by_length). Every line of the
    header counts, in order, as one list (RFC 9110, 5.3): headers.get gives one line of several. Read after the answer
    either way."""
    conn = Conn(b"something")
    handler = refused(conn)
    for line in lines:
        handler.headers["Transfer-Encoding"] = line  # (a line more, not one in place of another)
    assert web.by_length(handler) is False
    assert status_of(handler) == (status, json.dumps({"error": said}).encode())
    asked = [a for a in conn.asked if a[0] != "timeout"]
    assert asked[0] == ("shutdown", socket.SHUT_WR) and conn.sends == [] and handler.close_connection is True


@guarded
@pytest.mark.parametrize("headers", [{}, {"Content-Length": "2"}, {"Content-Length": "-5"}],
                         ids=["none", "a-length", "a-bad-length"])
def test_a_body_by_its_length_or_none_goes_on_untouched(headers):
    """by_length lets every other request through, asking, reading and answering nothing: a length its caller reads
    by, or refuses (a bad one: 400, as before), or none at all."""
    conn = Conn(b"more")
    handler = refused(conn, b"{}", headers)
    assert web.by_length(handler) is True
    assert handler.wfile.getvalue() == b"" and conn.asked == [] and handler.rfile.read() == b"{}"
    assert handler.close_connection is False


# -- a used body: read by its length within its time (read_body, 1.112.6) ---------------------------------------------
@guarded
@pytest.mark.parametrize("headers, body, read", [({}, b"", b""), ({"Content-Length": "0"}, b"", b""),
                                                 ({"Content-Length": "2"}, b"{}", b"{}"),
                                                 ({"Content-Length": "3"}, b"abcdef", b"abc")],
                         ids=["none", "empty", "whole", "only-its-length"])
def test_read_body_reads_a_body_by_its_length_and_answers_nothing(headers, body, read):
    """1.112.6: a body that is used, read by its length: no more than said, nothing answered, the connection on."""
    conn = Conn()
    handler = refused(conn, body, headers)
    assert web.read_body(handler) == read
    assert handler.wfile.getvalue() == b"" and handler.close_connection is False
    assert conn.timeout is None  # put back as it was


@guarded
@pytest.mark.parametrize("headers, status, said", [
    ({"Transfer-Encoding": "chunked"}, 411, "Content-Length required"),
    ({"Transfer-Encoding": "gzip"}, 400, "bad Transfer-Encoding"),
    ({"Content-Length": "-5"}, 400, "bad Content-Length"),
    ({"Content-Length": "2x"}, 400, "bad Content-Length"),
    ({"Content-Length": "5242881"}, 413, "request too large")],
    ids=["chunked", "gzip", "negative", "no-number", "over-max-body"])
def test_read_body_refuses_a_body_it_cannot_read_by_its_length_and_reads_it_after_the_answer(headers, status, said):
    """1.112.6: the refusals of the library's (by_length, refuse_json): answered, then what the client still sends read
    until its end (linger), the connection closed. The charts data API answered 400 and 413 with the body unread, and
    read a chunked write as {}."""
    conn = Conn(b"2\r\n{}\r\n0\r\n\r\n")
    handler = refused(conn, b"", headers)
    assert web.read_body(handler) is None
    assert status_of(handler) == (status, json.dumps({"error": said}).encode())
    asked = [a for a in conn.asked if a[0] != "timeout"]
    assert asked[0] == ("shutdown", socket.SHUT_WR) and conn.sends == [] and handler.close_connection is True


@guarded
def test_read_body_refuses_a_slow_sender_408_within_its_time_and_holds_nothing_more():
    """1.112.6: a used body was read with no time limit, so a client sending a byte every few seconds held the
    handler's thread until it was done. Its time is the whole body's (as drain's): reads at 0 s and 3 s, each waiting
    for what is left of 5 s; at 6 s its time is out, a byte still to come. Answered 408, the connection ended with its
    request, nothing read after the answer (no linger: the thread is not held a second time), its timeout put back."""
    ticks = iter([100.0, 100.0, 103.0, 106.0])
    conn = Conn()
    handler = refused(conn, headers={"Content-Length": "3"})
    handler.rfile = Trickle(b"abc")
    assert web.read_body(handler, seconds=5.0, clock=lambda: next(ticks)) is None
    assert conn.asked == [("timeout", 5.0), ("timeout", 2.0), ("timeout", None)]
    assert handler.rfile.body == b"c" and handler.close_connection is True
    assert status_of(handler) == (408, b'{"error": "the body did not come within 5 s"}')


@guarded
@pytest.mark.parametrize("connection", [None, object()], ids=["none", "no-timeouts"])
def test_read_body_reads_a_stand_ins_body_in_memory_with_no_timeout_to_set(connection):
    """1.112.6: a handler with no connection, or one with no timeout to set (a test's stand-in: the platform's
    test_rpc_route has a Wire with neither), has its body read as it is, as rfile.read read it before."""
    handler = refused(body=b'{"a": 1}', headers={"Content-Length": "8"})
    if connection is None:
        del handler.connection
    else:
        handler.connection = connection
    assert web.read_body(handler) == b'{"a": 1}' and handler.wfile.getvalue() == b""


def test_content_length_reads_any_number_of_digits_without_converting_too_many():
    """1.112.6: `raw.isdecimal()` then `int(raw)` raised ValueError for more than 4,300 digits (Python's limit on
    converting them; leading zeros count), and the handler ended with no answer. content_length strips the leading
    zeros and counts the digits before converting."""
    assert [web.content_length(x) for x in (None, "", "0", "00", "17", "0017")] == [0, 0, 0, 0, 17, 17]
    assert [web.content_length(x) for x in ("-5", "2x", " 3", "+3", "1e3", "0x10")] == [None] * 6
    assert web.content_length("0" * 4301 + "5") == 5
    assert web.content_length("9" * 5000) == web.MAX_BODY + 1
    assert web.content_length(str(web.MAX_BODY)) == web.MAX_BODY
    assert web.content_length(str(web.MAX_BODY + 1)) == web.MAX_BODY + 1
    assert web.content_length("1" + "0" * len(str(web.MAX_BODY))) == web.MAX_BODY + 1  # one digit more: not read


@guarded
def test_read_body_and_drain_take_a_length_of_thousands_of_digits_and_answer():
    """1.112.6: a Content-Length of 4,302 digits, leading zeros among them, is its value (5 here: read as such), and one
    of 5,000 nines is too large (413), read after the answer; drain takes both without raising."""
    handler = refused(body=b"hello", headers={"Content-Length": "0" * 4301 + "5"})
    assert web.read_body(handler) == b"hello"
    assert web.drain(refused(body=b"hello", headers={"Content-Length": "0" * 4301 + "5"})) is True
    conn = Conn(b"x" * 10)
    handler = refused(conn, b"", {"Content-Length": "9" * 5000})
    assert web.read_body(handler) is None
    assert status_of(handler) == (413, b'{"error": "request too large"}') and handler.close_connection is True
    assert web.drain(refused(headers={"Content-Length": "9" * 5000})) is False


@guarded
def test_read_body_answers_400_for_a_body_that_ends_before_its_length():
    """1.112.6: a client that said 5 bytes and ended after 2: answered 400, not read as a whole body of 2."""
    handler = refused(body=b"ab", headers={"Content-Length": "5"})
    assert web.read_body(handler) is None and handler.close_connection is True
    assert status_of(handler) == (400, b'{"error": "the body ended before its Content-Length"}')


def test_read_body_gives_up_on_a_real_connection_within_its_time():
    """1.112.6, on a real connection (a socket pair: this test does without the guard, which refuses one): 3 of the 10
    bytes said, then nothing. read_body answers 408 after its time (0.3 s here), not when the client ends, and puts the
    connection's own timeout (30 s) back. A body sent whole in time is read whole."""
    server, client = socket.socketpair()
    server.settimeout(30.0)
    handler = refused(headers={"Content-Length": "10"})
    handler.connection, handler.rfile = server, server.makefile("rb")
    got: list = []
    reader = threading.Thread(target=lambda: got.append(web.read_body(handler, seconds=0.3)), daemon=True)
    try:
        client.sendall(b"abc")
        began = time.monotonic()
        reader.start()
        reader.join(5)
        took, waiting, own = time.monotonic() - began, reader.is_alive(), server.gettimeout()
    finally:
        client.close()
        if reader.ident is not None:
            reader.join(5)
        handler.rfile.close()
        server.close()
    assert not waiting, "read_body waited past its time for a body that was not coming"
    assert got == [None] and took < 3 and handler.close_connection is True and own == 30.0
    assert status_of(handler)[0] == 408
    server, client = socket.socketpair()
    with server, client:
        handler = refused(headers={"Content-Length": "10"})
        handler.connection, handler.rfile = server, server.makefile("rb")
        client.sendall(b"0123456789")
        try:
            assert web.read_body(handler, seconds=5.0) == b"0123456789" and handler.close_connection is False
        finally:
            handler.rfile.close()


# -- Server: its port its own ------------------------------------------------------------------------------------------
class Unbound:
    """A stand-in socket: what is asked of it, in order. It binds nothing and listens on nothing."""

    def __init__(self):
        self.asked: list[tuple] = []

    def setsockopt(self, level, option, value):
        self.asked.append(("setsockopt", level, option, value))

    def bind(self, address):
        self.asked.append(("bind", address))

    def getsockname(self):
        return ("127.0.0.1", 50123)

    def close(self):
        self.asked.append(("close",))


@guarded
@pytest.mark.parametrize("windows", [True, False], ids=["windows", "elsewhere"])
def test_the_server_sets_its_systems_options_before_it_binds(monkeypatch, windows):
    monkeypatch.setattr(web, "_windows", lambda: windows)
    monkeypatch.setattr(socket, "SO_EXCLUSIVEADDRUSE", getattr(socket, "SO_EXCLUSIVEADDRUSE", EXCLUSIVE), raising=False)
    monkeypatch.setattr(socket, "getfqdn", lambda name="": "here")  # the name the standard bind looks up after it
    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: Unbound())  # no socket of this system's is made
    server = web.Server(("127.0.0.1", 0), Quiet, bind_and_activate=False)
    unbound = server.socket
    assert isinstance(unbound, Unbound) and unbound.asked == []
    server.server_bind()
    option = socket.SO_EXCLUSIVEADDRUSE if windows else socket.SO_REUSEADDR
    # one option, set before the bind; never both (Windows refuses the pair) and never SO_REUSEPORT
    assert unbound.asked == [("setsockopt", socket.SOL_SOCKET, option, 1), ("bind", ("127.0.0.1", 0))]
    assert server.allow_reuse_address is (not windows)
    assert (server.server_address, server.server_port, server.server_name) == (("127.0.0.1", 50123), 50123, "here")
    server.server_close()
    assert unbound.asked[-1] == ("close",)


@guarded
def test_the_class_says_this_systems_choice_and_is_the_standard_threading_server():
    assert issubclass(web.Server, ThreadingHTTPServer) and web.Server.daemon_threads is True
    assert web.Server.allow_reuse_address is (os.name != "nt") and web.Server.allow_reuse_port is False
    assert web._windows() is (os.name == "nt")


# A note kept beside this test (the build notes of 2026-11-18, L16). The exclusive bind has one documented cost:
# Microsoft says a port bound with SO_EXCLUSIVEADDRUSE may not be bound again at once while a connection its closed
# listener accepted is still winding down. On Windows 11 Pro 26H2 build 26300.9974 (the development machine,
# 2026-11-18), a new exclusive listener bound 127.0.0.1 and 0.0.0.0 with the old listener's connection in TIME_WAIT, in
# FIN_WAIT_2, and still ESTABLISHED with its accepted socket open, from the same process and from a second one; a live
# listener was refused every time (WinError 10048) (wf_70c82024-e96's socket-semantics lens). The apps' handlers are
# HTTP/1.0 (no protocol_version is set anywhere), so no connection is kept alive between requests: what is open when an
# app's process ends are its streams and held reads (the charts' /api/stream, the platform's job and terminal reads).
# Still to come: the trial on the real path, once, on an app the user runs, and only with the user's yes for that
# restart (its task ended and run again within a second, a browser tab open on it). If the new process cannot bind
# there, the answer is a short bounded retry of the bind on the same port, never another port, keeping the exclusive
# bind. This test does not rebind after the close: what Windows does then is for that trial to show.
def test_a_real_server_holds_its_port_alone_while_it_serves():
    """The one real check the server's terms allow, and the one test here without the guard: a server on 127.0.0.1,
    port 0, in a thread. It answers a real request (a 202 with no body, read by a real client). Its socket says its
    system's option. While it serves, a second server on its port is refused, on every system: another of these, and
    the standard one, which sets SO_REUSEADDR (on Windows that once took a port in use)."""
    server = web.Server(("127.0.0.1", 0), Hello)
    thread = threading.Thread(target=server.serve_forever, name="test-web-server", daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/api/machines/mcp/rpc", body=b'{"jsonrpc": "2.0", "method": "notifications/initialized"}',
                     headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        got = (r.status, r.read(), r.getheader("Content-Type"), r.getheader("Content-Length"),
               r.getheader("Mcp-Session-Id"))
        conn.close()
        assert got == (202, b"", None, "0", "s1")
        if os.name == "nt":
            assert server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE) == 1
            assert server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0
        else:
            assert server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) != 0
        for make in (web.Server, ThreadingHTTPServer):
            try:
                second = make(("127.0.0.1", port), Quiet)
            except OSError:
                continue
            second.server_close()
            pytest.fail(f"{make.__name__} bound port {port} while a web.Server served it")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
    assert not thread.is_alive()
