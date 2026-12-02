"""The apps' frame (liminal_libs.apps): an app served at a free port answers its own pages alone,
serves its files and the library's (the icons, the theme), its tray and its routes; the login
client's calls and errors against a stand-in login app. No process starts: servers run in threads
on port 0."""
from __future__ import annotations

import json
import socket
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from liminal_libs import ui, web
from liminal_libs.apps import (App, LoginClient, LoginRefused, LoginUnreachable, Refused, TrayItem,
                               SESSION_HEADER, make_handler)


class DemoApp(App):
    NAME, TITLE, ICON = "demo", "Demo", "plug"
    PORT_VAR = "LIMINAL_DEMO_PORT"

    def items(self):
        return (TrayItem("things", "key", "Things: the demo's plugin", app="demo"),)

    def api(self, handler, method, path, query, body):
        if path == "/api/echo" and method == "GET":
            return 200, {"q": query, "cookie": web.cookie(handler, "demo")}
        if path == "/api/echo" and method == "POST":
            return 201, {"got": body}, [("Set-Cookie", "demo=1; Path=/")]
        if path == "/api/refuse":
            raise Refused(418, "no")
        if path == "/api/boom":
            raise RuntimeError("a secret the page must not see")
        if path == "/api/odd":
            return 200  # not (status, data): the app's fault, like a route that raises
        return super().api(handler, method, path, query, body)


def _port(url: str) -> int:
    return int(url.split("127.0.0.1:", 1)[1].split("/", 1)[0])


def _get(port, path, headers=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path, headers=headers or {})
    r = conn.getresponse()
    return r.status, r.read(), r


def _send(port, method, path, body=None, headers=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    conn.request(method, path, body=data, headers=headers or {})
    r = conn.getresponse()
    return r.status, r.read(), r


def _answered_after_its_body(port, path, headers, wait=0.3):
    """A write sent in two parts, the second held back `wait` seconds: whether nothing at all came back before the
    whole of it was sent, and the status that came then. A server that refuses a write reads its body first: answered
    and closed with the body unread, a connection is reset on Windows and the answer lost. Many large writes sent in
    the hope that one is lost say so most runs; this says so every run, on every system."""
    body = json.dumps({"pad": "x" * 4000}).encode()
    lines = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "Content-Length": str(len(body)),
             **headers}
    head = f"POST {path} HTTP/1.1\r\n" + "".join(f"{name}: {value}\r\n" for name, value in lines.items()) + "\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(head.encode() + body[:100])
        s.settimeout(wait)
        try:
            s.recv(1)
            return False, 0  # an answer, or its end, with most of the body still to come
        except TimeoutError:
            pass  # nothing yet: the server is reading
        except OSError:
            return False, 0  # reset: answered and closed with the body unread
        s.settimeout(5)
        s.sendall(body[100:])
        answer = b""
        while b"\r\n" not in answer:
            chunk = s.recv(4096)
            if not chunk:
                break
            answer += chunk
    return True, int(answer.split()[1]) if answer else 0


@pytest.fixture
def demo(tmp_path):
    (tmp_path / "index.html").write_text("<html><title>Demo</title><nav id=\"rail\"></nav></html>", encoding="utf-8")
    DemoApp.STATIC = tmp_path
    lines: list[str] = []
    app = DemoApp(log=lines.append)
    app.start(0)
    yield app, _port(app.served), lines
    app.stop()


def test_a_write_nested_too_deep_is_answered_400_and_the_next_request_is_answered_too(demo):
    """A body nested deeper than Python's JSON reader recurses makes json.loads raise RecursionError, not ValueError.
    The frame caught ValueError alone, so such a write got no answer at all and its thread printed a traceback. It is
    answered 400 as any body that is not JSON, and a request after it, on a new connection, is answered as before
    (2026-11-19, found by the review of the platform's MCP route). The body is made here: 100,000 brackets each way."""
    app, port, _ = demo
    write = {"Content-Type": "application/json", web.WRITE_HEADER: "1"}
    deep = b"[" * 100_000 + b"]" * 100_000
    status, body, _ = _send(port, "POST", "/api/echo", deep, write)
    assert status == 400 and json.loads(body) == {"error": "the body is not JSON"}
    status, body, _ = _send(port, "POST", "/api/echo", {"a": 1}, write)
    assert status == 201 and json.loads(body) == {"got": {"a": 1}}


def test_a_refused_write_is_answered_and_never_lost_with_its_connection(demo):
    """A write the frame refuses (another site's page, another host's name, no write header, no such route) has a body
    it does not use. Answered and closed with that body unread, or still arriving, the connection is reset on Windows
    and the client reads no answer at all, where a 403 was sent (seen 2026-11-16 as two tests failing on a busy
    machine: ConnectionAbortedError in place of the 403). The body is read and dropped first (web.drain), at most
    MAX_BODY of it."""
    app, port, _ = demo
    body = json.dumps({"pad": "x" * 600_000}).encode()  # still arriving when a server that does not read it would close
    write = {"Content-Type": "application/json", web.WRITE_HEADER: "1"}
    refused = (({**write, "Sec-Fetch-Site": "cross-site"}, "/api/echo", 403, b"forbidden: not from this app's pages"),
               ({**write, "Origin": "http://evil.example"}, "/api/echo", 403, b"forbidden: not from this app's pages"),
               ({**write, "Host": "evil.example"}, "/api/echo", 403, b"forbidden"),
               ({"Content-Type": "application/json"}, "/api/echo", 403, b"missing request header"),
               (write, "/elsewhere", 404, b"not found"))
    # sent in two parts, a refused write is not answered before all of it is there (no race in this: it fails every
    # run where a body is left unread) ...
    for headers, path, status, _ in refused:
        assert _answered_after_its_body(port, path, headers) == (True, status), (headers, path)
    # ... and so no answer is lost, however many and however large (left unread, some are: most still arrive)
    for _ in range(12):
        for headers, path, status, said in refused:
            got = _send(port, "POST", path, body, headers)
            assert (got[0], got[1]) == (status, said), (headers, path)
    # and the app still answers what it takes: a write of its own page's, with the same body
    status, answer, _ = _send(port, "POST", "/api/echo", body, write)
    assert status == 201 and len(json.loads(answer)["got"]["pad"]) == 600_000
    # one larger than it will read is refused unread (its size is the reason): nothing of it is taken in
    huge = {"Content-Length": str(web.MAX_BODY + 1), **write}
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest("POST", "/api/echo")
    for name, value in huge.items():
        conn.putheader(name, value)
    conn.endheaders()
    assert conn.getresponse().status == 413
    conn.close()


CHUNKED = b"2\r\n{}\r\n0\r\n\r\n"  # a body by chunks: {} in one chunk, then the last (an empty one)


def _head_alone_then_body(app, path: str, head: str, late: bytes):
    """A write to `app`'s frame, in order, with no race: its head goes alone (`head`: the line that says its body's
    length, or its Transfer-Encoding) and its answer is read by its length; then `late` (its body, still arriving after
    the answer) and the client's end; only then does the frame's handler, about to close, look at what is unread there.
    Returns the answer's status and body (JSON), and what the handler found: [b""] when nothing was unread and the
    client had ended, else the bytes, or the error. The look is waited for: a ThreadingHTTPServer's handlers are daemon
    threads, which its server_close does not wait for."""
    sent, looked, left = threading.Event(), threading.Event(), []

    class Peeking(make_handler(app)):
        def finish(self):
            try:
                sent.wait(5)
                self.connection.settimeout(2)
                left.append(self.connection.recv(65536, socket.MSG_PEEK))
            except OSError as e:
                left.append(e)
            finally:
                looked.set()
            super().finish()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Peeking)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    answer = client.makefile("rb")
    try:
        client.sendall(f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n"
                       f"{head}\r\n{web.WRITE_HEADER}: 1\r\n\r\n".encode())
        status, size = int(answer.readline().split()[1]), 0
        while line := answer.readline().strip():
            name, _, value = line.decode("latin-1").partition(":")
            size = int(value) if name.lower() == "content-length" else size
        body = json.loads(answer.read(size))
        client.sendall(late)  # the body, still arriving after the answer
        client.shutdown(socket.SHUT_WR)  # and the client's end
    finally:
        sent.set()
        answer.close()
        client.close()
        looked.wait(10)
        server.shutdown()
        server.server_close()
    return status, body, left


@pytest.mark.parametrize("head, late, status, said", [("Content-Length: -5", b"{}", 400, "bad Content-Length"),
                                                      ("Content-Length: 65", b"x" * 65, 413, "request too large"),
                                                      ("Transfer-Encoding: chunked", CHUNKED, 411,
                                                       "Content-Length required")],
                         ids=["no-length", "too-large", "chunked"])
def test_a_write_refused_for_its_length_reads_its_body_after_the_answer_before_the_connection_closes(monkeypatch, head,
                                                                                                   late, status,
                                                                                                   said):
    """The frame's own 400 and 413 (a Content-Length that is no length, or one over MAX_BODY: 64 here), as a front's
    (tests/test_binding.py). Answered and closed with the body unread, or still arriving, a connection is reset on
    Windows and the answer may be lost. Since 1.112.1 the body is read after the answer, until the client's end
    (web.refuse_json). A body by chunks (a Transfer-Encoding) has no length to read it by: refused 411 the same way
    since 1.112.2 (web.by_length), where the frame answered it as a write with no body (201 here, {} as its body) and
    left the chunks unread. In order, with no race (_head_alone_then_body)."""
    monkeypatch.setattr(web, "MAX_BODY", 64)
    got, body, left = _head_alone_then_body(DemoApp(log=lambda line: None), "/api/echo", head, late)
    assert (got, body) == (status, {"error": said})
    assert left == [b""]  # nothing unread when it closed: the client's end alone, where the body was


def slow_write(port: int, path: str, said: int = 10, sent: bytes = b"abc") -> tuple[int, dict, float]:
    """A write that says `said` bytes and sends `sent` of them, then nothing (the client keeps its connection open).
    Returns the answer's status and body, and how long it took to come."""
    client = socket.create_connection(("127.0.0.1", port), timeout=10)
    answer = client.makefile("rb")
    try:
        began = time.monotonic()
        client.sendall(f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n"
                       f"Content-Length: {said}\r\n{web.WRITE_HEADER}: 1\r\n\r\n".encode() + sent)
        status, size = int(answer.readline().split()[1]), 0
        while line := answer.readline().strip():
            name, _, value = line.decode("latin-1").partition(":")
            size = int(value) if name.lower() == "content-length" else size
        return status, json.loads(answer.read(size)), time.monotonic() - began
    finally:
        answer.close()
        client.close()


def test_a_write_whose_body_comes_too_slowly_is_refused_408_within_its_time(monkeypatch):
    """1.112.6: a body the frame uses was read with no time limit, so a client that said 10 bytes and sent 3, then
    nothing, held a handler's thread for as long as it kept its connection open. Now it comes whole within
    web.LINGER_SECONDS (0.3 s here: web.read_body) or is refused, 408, and the connection closed."""
    monkeypatch.setattr(web, "LINGER_SECONDS", 0.3)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(DemoApp(log=lambda line: None)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        status, body, took = slow_write(server.server_address[1], "/api/echo")
    finally:
        server.shutdown()
        server.server_close()
    assert (status, body) == (408, {"error": "the body did not come within 0.3 s"}) and took < 5


def test_a_request_whose_head_stalls_is_closed_within_its_time_and_its_body_keeps_its_own(monkeypatch):
    """1.112.6: the frame's handler read a request's line and headers with no time limit, so a client that sent part
    of them, then nothing, held a handler's thread for as long as it kept its connection open. They come within
    web.HEAD_SECONDS (10 s; 0.3 s here: web.HeadTimeout) or the connection is closed, nothing answered (the standard
    handler's TimeoutError). Once the headers are read the timeout is off: a body sent 0.6 s after them is still read
    (read_body's own 5 s), and answered."""
    monkeypatch.setattr(web.HeadTimeout, "timeout", 0.3)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(DemoApp(log=lambda line: None)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        for partial in (b"POST /api/ec", b"POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Le"):
            with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
                began = time.monotonic()
                client.sendall(partial)
                try:
                    got = client.recv(65536)  # the server's end, once the head's time is out
                except (ConnectionResetError, ConnectionAbortedError):
                    got = b""  # its end, as Windows may put it

                took = time.monotonic() - began
            assert got == b"" and took < 5, (partial, got, took)
        with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
            client.sendall(f"POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n"
                           f"Content-Length: 2\r\n{web.WRITE_HEADER}: 1\r\n\r\n".encode())
            time.sleep(0.6)  # past the head's 0.3 s: the body has its own time
            client.sendall(b"{}")
            answer = client.makefile("rb")
            status = int(answer.readline().split()[1])
            answer.close()
        assert status == 201
    finally:
        server.shutdown()
        server.server_close()


def test_the_head_timeout_is_off_once_the_headers_are_read(monkeypatch):
    """1.112.6: HeadTimeout's time is the request line's and the headers' alone: once parse_request has read them the
    connection has no timeout again, so an answer that takes long (an event stream) and the body (read_body's own
    time) are as before."""
    monkeypatch.setattr(web.HeadTimeout, "timeout", 0.3)
    seen: list = []

    class Seeing(web.HeadTimeout, BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append(self.connection.gettimeout())
            web.send(self, 200, b"ok", "text/plain")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Seeing)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        conn = HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        conn.request("GET", "/")
        assert conn.getresponse().read() == b"ok"
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
    assert seen == [None]


def test_the_head_timeout_is_set_only_on_a_connection_that_has_one():
    """1.112.6: a connection with no timeout to set (a test's stand-in, its request in memory: the platform's Wire)
    is read as it is; one that has one is given the head's time, then none."""

    class Conn:
        def __init__(self):
            self.set = []

        def settimeout(self, seconds):
            self.set.append(seconds)

    handler = web.HeadTimeout.__new__(web.HeadTimeout)
    handler.connection = object()
    handler._wait(10.0)  # nothing to set: nothing raised
    handler.connection = Conn()
    handler._wait(web.HEAD_SECONDS)
    handler._wait(None)
    assert handler.connection.set == [10.0, None] and web.HEAD_SECONDS == 10.0 == web.HeadTimeout.timeout


class LoginLess(DemoApp):
    """An app that inherits the login and holds none (its class could not be made), or is ending (`ending`)."""

    ending = False

    @property
    def stopping(self) -> bool:
        return self.ending

    def inherits_login(self) -> bool:
        return True

    def login_object(self):
        return None


@pytest.mark.parametrize("ending, said", [(True, "demo is ending"),
                                          (False, "demo inherits the login, but it could not be made here (see its "
                                                  "log)")],
                         ids=["ending", "no-login"])
def test_the_frames_refusal_of_its_login_reads_a_body_after_the_answer(ending, said):
    """The frame's two 503s for the login it inherits (the app ending; the login not made) read a body by its length
    (web.drain) and answered, and left one they could not read so (by chunks, here) unread when the connection closed.
    Since 1.112.2 they are refusals as every other is (web.refuse_json): what is left is read after the answer. In
    order, with no race (_head_alone_then_body)."""
    app = LoginLess(log=lambda line: None)
    app.ending = ending
    assert _head_alone_then_body(app, "/login/api/sign-in", "Transfer-Encoding: chunked", CHUNKED) == \
        (503, {"error": said}, [b""])


def test_an_app_serves_its_page_the_librarys_files_its_tray_and_its_routes(demo):
    app, port, lines = demo
    assert any(m.startswith("demo: its page at http://127.0.0.1:") for m in lines)
    status, body, r = _get(port, "/")
    assert status == 200 and b"<title>Demo</title>" in body and r.getheader("Cache-Control") == "no-store"
    status, body, r = _get(port, "/icons.js")  # the library's, beside the app's own files
    assert status == 200 and b"window.LiminalIcons" in body and b"user:" in body and "javascript" in r.getheader("Content-Type")
    assert b"#rail" in _get(port, "/liminal.css")[1]
    status, body, r = _get(port, "/touch.js")  # touch and the on-screen keyboard (1.42.0), for every app's page
    assert status == 200 and b"window.LiminalTouch" in body and "javascript" in r.getheader("Content-Type")
    assert _get(port, "/../pyproject.toml")[0] == 404 and _get(port, "/nothing.js")[0] == 404
    status, body, _ = _get(port, "/api/tray")
    tray = json.loads(body)
    assert status == 200 and tray["app"] == "demo" and tray["icon"] == "plug"
    assert [(i["id"], i["kind"]) for i in tray["items"]] == [("demo", "app"), ("things", "plugin")]
    assert json.loads(_get(port, "/api/app")[1])["url"] == app.served
    status, body, _ = _get(port, "/api/echo?x=1&y=2")
    assert status == 200 and json.loads(body) == {"q": {"x": "1", "y": "2"}, "cookie": None}
    assert json.loads(_get(port, "/api/echo", {"Cookie": "demo=7"})[1])["cookie"] == "7"
    assert _get(port, "/api/missing")[0] == 404
    # another site's page is refused, before any route runs
    assert _get(port, "/api/echo", {"Origin": "http://evil.example"})[0] == 403
    assert _get(port, "/api/echo", {"Host": "evil.example"})[0] == 403
    # a write needs the app's own header and a JSON object; its answer's headers go through
    assert _send(port, "POST", "/api/echo", {"a": 1}, {"Content-Type": "application/json"})[0] == 403
    status, body, r = _send(port, "POST", "/api/echo", {"a": 1}, {"Content-Type": "application/json", web.WRITE_HEADER: "1"})
    assert status == 201 and json.loads(body) == {"got": {"a": 1}} and r.getheader("Set-Cookie") == "demo=1; Path=/"
    assert _send(port, "POST", "/api/echo", b"[1]", {web.WRITE_HEADER: "1"})[0] == 400
    assert _send(port, "POST", "/api/echo", b"{not json", {web.WRITE_HEADER: "1"})[0] == 400
    assert _send(port, "POST", "/api/echo", None, {web.WRITE_HEADER: "1", "Content-Length": str(web.MAX_BODY + 1)})[0] == 413
    assert _send(port, "POST", "/other", None, {web.WRITE_HEADER: "1"})[0] == 404
    status, body, _ = _get(port, "/api/refuse")
    assert status == 418 and json.loads(body) == {"error": "no"}
    status, body, _ = _get(port, "/api/boom")
    assert status == 500 and b"secret" not in body and any("GET /api/boom failed: RuntimeError" in m for m in lines)
    status, body, _ = _get(port, "/api/odd")  # an answer that is not (status, data): said the same way (1.61.2)
    assert status == 500 and json.loads(body) == {"error": "demo could not answer; see its log"}
    assert any("GET /api/odd failed: TypeError" in m for m in lines)


def test_an_app_takes_its_port_from_its_variable_and_stops_when_told(tmp_path, monkeypatch):
    DemoApp.STATIC = tmp_path
    monkeypatch.setenv("LIMINAL_DEMO_PORT", "0")
    app = DemoApp(log=lambda m: None)
    assert app.port() == 0 and app.url(8795) == "http://127.0.0.1:8795/"
    monkeypatch.setenv("LIMINAL_DEMO_PORT", "8795")
    assert app.port() == 8795
    monkeypatch.setenv("LIMINAL_DEMO_PORT", "none")
    assert app.port() == 0
    stop = threading.Event()
    done: list[str] = []
    threading.Thread(target=lambda: done.append(app.serve(0, stop=stop)), daemon=True).start()
    end = threading.Event()
    for _ in range(100):
        if app.served:
            break
        end.wait(0.05)
    port = _port(app.served)
    assert web.listening(port) and _get(port, "/api/tray")[0] == 200
    stop.set()
    for _ in range(100):
        if done:
            break
        end.wait(0.05)
    assert done == [app.served] and not web.listening(port)


# -- the login client against a stand-in login app ------------------------------------------------

class FakeLogin(BaseHTTPRequestHandler):
    """What the login app answers, as far as the client is concerned; it records what it got."""

    seen: list = []

    def log_message(self, *a):
        pass

    def _json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self, body=None):
        self.seen.append((self.command, self.path, self.headers.get(SESSION_HEADER), self.headers.get(web.WRITE_HEADER), body))

    def do_GET(self):
        self._record()
        if self.headers.get(SESSION_HEADER) != "tok-1":
            return self._json(401, {"error": "not signed in"})
        if self.path == "/api/me":
            return self._json(200, {"name": "ada"})
        if self.path == "/api/pairs":
            return self._json(200, {"pairs": [{"name": "massive-account-api-key", "kind": "key"}]})
        if self.path == "/api/pairs/massive-account-api-key":
            return self._json(200, {"name": "massive-account-api-key", "value": "the-key"})
        if self.path == "/api/pairs/odd%20name":
            return self._json(200, {"name": "odd name", "value": "v"})
        self._json(404, {"error": "no such pair"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        self._record(body)
        if self.path == "/api/sign-in":
            if body == {"name": "ada", "password": "pw"}:
                return self._json(200, {"token": "tok-1", "user": {"name": "ada"}})
            return self._json(401, {"error": "wrong name or password"})
        if self.path == "/api/sign-out":
            return self._json(200, {"signedOut": True})
        self._json(404, {"error": "not found"})

    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._record(json.loads(self.rfile.read(n)))
        self._json(200, {"name": "x", "kind": "account"})

    def do_DELETE(self):
        self._record()
        self._json(200, {"removed": True})


@pytest.fixture
def fake_login():
    FakeLogin.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeLogin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_the_login_client_signs_in_keeps_the_session_and_asks_for_vectors(fake_login, monkeypatch):
    monkeypatch.setenv("LIMINAL_LOGIN_URL", fake_login + "/")
    client = LoginClient()
    assert client.url == fake_login and not client.signed_in
    with pytest.raises(LoginRefused) as e:
        client.user()
    assert e.value.status == 401 and e.value.reason == "not signed in"
    with pytest.raises(LoginRefused) as e:
        client.sign_in("ada", "nope")
    assert e.value.status == 401 and "wrong name" in e.value.reason and not client.signed_in
    assert client.sign_in("ada", "pw") == {"name": "ada"} and client.token == "tok-1"
    assert client.user() == {"name": "ada"} and client.pairs() == [{"name": "massive-account-api-key", "kind": "key"}]
    assert client.key("massive") == "the-key" and client.vector("odd name") == "v"
    with pytest.raises(LoginRefused) as e:
        client.account("massive")
    assert e.value.status == 404
    assert client.put("x", "v", "account", "Acme") == {"name": "x", "kind": "account"} and client.remove("x") == {"removed": True}
    client.sign_out()
    assert not client.signed_in
    # what travelled: the session on every call after sign-in, the write header on every write, never on a GET
    methods = [(m, p, tok, w) for m, p, tok, w, _ in FakeLogin.seen]
    assert methods[0] == ("GET", "/api/me", None, None)
    assert ("POST", "/api/sign-in", None, "1") in methods
    assert ("GET", "/api/pairs/massive-account-api-key", "tok-1", None) in methods
    assert ("GET", "/api/pairs/odd%20name", "tok-1", None) in methods
    assert ("PUT", "/api/pairs/x", "tok-1", "1") in methods and ("DELETE", "/api/pairs/x", "tok-1", "1") in methods
    assert ("POST", "/api/sign-out", "tok-1", "1") in methods
    assert [b for m, p, _, _, b in FakeLogin.seen if p == "/api/pairs/x" and m == "PUT"] == [{"value": "v", "kind": "account", "label": "Acme"}]
    # a token given to another program stands in for its sign-in
    other = LoginClient(fake_login, token="tok-1")
    assert other.signed_in and other.user() == {"name": "ada"}


def test_the_login_client_says_when_no_login_app_answers():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeLogin)
    port = srv.server_address[1]
    srv.server_close()  # a port nothing answers at
    client = LoginClient(f"http://127.0.0.1:{port}", timeout=1)
    with pytest.raises(LoginUnreachable):
        client.status()
    assert ui.STATIC.joinpath("icons.js").is_file() and ui.STATIC.joinpath("liminal.css").is_file()
