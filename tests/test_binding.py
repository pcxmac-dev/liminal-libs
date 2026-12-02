"""The apps bound together (liminal_libs.apps.binding): a front passes its pages' requests on to a
bound app and its answers and cookies back, reads the bound app's tray, starts the app when nothing
answers (a stand-in Popen here), waits for it; an app served until quiet ends on its own. No process
starts: servers run in threads on port 0."""
from __future__ import annotations

import json
import socket
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from liminal_libs import web
from liminal_libs.apps import App, Binding, TrayItem, forward, tray_of, wait_for
from liminal_libs.apps import binding as binding_mod


class Upstream(BaseHTTPRequestHandler):
    """A bound app's server, as far as a front needs one: it echoes what it got, sets a cookie, streams."""

    def log_message(self, *a):
        pass

    def _json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "liminal_login=tok; Path=/; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for i in range(2):
                self.wfile.write(f"data: {i}\n\n".encode())
                self.wfile.flush()
                time.sleep(0.05)
            return
        self._json(200, {"path": self.path, "origin": self.headers.get("Origin"), "host": self.headers.get("Host"),
                         "cookie": self.headers.get("Cookie"), "session": self.headers.get("X-Liminal-Session")})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._json(202, {"got": json.loads(self.rfile.read(n) or b"{}"), "write": self.headers.get(web.WRITE_HEADER)})


def _front(url: str):
    """A super app's front: /demo/... passed on to the bound app at `url`."""

    class Front(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _go(self, method):
            if not web.local_only(self) or not web.from_this_app(self):
                return
            if not self.path.startswith("/demo/"):
                return web.send(self, 404, b"not found", "text/plain")
            forward(self, method, url, self.path[len("/demo"):], cookie_path="/demo", drop_cookies=("other_",),
                    unavailable="demo is away")

        def do_GET(self):
            self._go("GET")

        def do_POST(self):
            self._go("POST")

    return Front


def _get(port, path, headers=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path, headers=headers or {})
    r = conn.getresponse()
    return r.status, r.read(), r


def test_a_front_passes_its_pages_requests_on_and_the_answers_and_cookies_back():
    up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{up.server_address[1]}"
    front = ThreadingHTTPServer(("127.0.0.1", 0), _front(url))
    threading.Thread(target=front.serve_forever, daemon=True).start()
    port = front.server_address[1]
    try:
        status, body, r = _get(port, "/demo/api/echo?x=1", {"Cookie": "other_app=1; liminal_login=tok; other_two=2",
                                                           "Origin": f"http://127.0.0.1:{port}",
                                                           "Sec-Fetch-Site": "same-origin", "X-Liminal-Session": "tok"})
        j = json.loads(body)
        assert status == 200 and j["path"] == "/api/echo?x=1" and j["cookie"] == "liminal_login=tok" and j["session"] == "tok"
        assert json.loads(_get(port, "/demo/api/echo", {"Cookie": "other_app=1"})[1])["cookie"] is None  # none left: no header
        assert j["origin"] is None and j["host"] == url.split("//", 1)[1]  # where it came from stays here
        assert r.getheader("Set-Cookie") == "liminal_login=tok; Path=/demo; HttpOnly; SameSite=Strict"  # the cookie's path narrowed
        assert _get(port, "/demo/api/echo", {"Origin": "http://evil.example"})[0] == 403
        assert _get(port, "/other")[0] == 404
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/demo/api/x", body=json.dumps({"a": 1}), headers={"Content-Type": "application/json", web.WRITE_HEADER: "1"})
        r = conn.getresponse()
        assert r.status == 202 and json.loads(r.read()) == {"got": {"a": 1}, "write": "1"}
        status, body, r = _get(port, "/demo/api/stream")
        assert status == 200 and body == b"data: 0\n\ndata: 1\n\n" and r.getheader("Content-Type").startswith("text/event-stream")
        # a Content-Length that is no length is refused (400), here sent alone. Sent with a 2-byte body, that answer was
        # lost 24 to 31 times in 1,000 on Windows (2026-11-30): the body is read after the answer since 1.112.1, and
        # test_a_refused_body_still_arriving_after_the_answer_is_read_before_the_connection_closes says so every run
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/demo/api/x", headers={"Content-Length": "-5", web.WRITE_HEADER: "1"})
        assert conn.getresponse().status == 400
        conn.close()
        up.shutdown()
        up.server_close()
        status, body, _ = _get(port, "/demo/api/echo")
        assert status == 503 and json.loads(body) == {"error": "demo is away"}
    finally:
        front.shutdown()
        front.server_close()
    assert binding_mod._repath("a=1; Path=/; HttpOnly", "/login") == "a=1; Path=/login; HttpOnly"
    assert binding_mod._repath("a=1; HttpOnly", "/login") == "a=1; Path=/login; HttpOnly"
    assert binding_mod._repath("a=1; Path=/", None) == "a=1; Path=/"


class DemoApp(App):
    NAME, TITLE, ICON = "demo", "Demo", "plug"

    def items(self):
        return (TrayItem("things", "key", "Things", app="demo"),)


def _peeking_front(url: str, sent: threading.Event, left: list, looked: threading.Event):
    """The front, its handler looking at its connection once its request is answered and before it closes: when the
    client has sent all it will (`sent`), what is still unread there, read without taking it (`left`: b"" when nothing
    is and the client has ended, the bytes otherwise, or the error); then `looked` is set. A ThreadingHTTPServer's
    handlers are daemon threads, which its server_close does not wait for: a test waits for `looked`."""

    class Peeking(_front(url)):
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

    return Peeking


CHUNKED = b"2\r\n{}\r\n0\r\n\r\n"  # a body by chunks: {} in one chunk, then the last (an empty one)


def _head_alone_then_body(port: int, head: str, late: bytes, sent: threading.Event) -> tuple[int, dict]:
    """A write whose head goes alone (`head`: the line that says its body's length, or its Transfer-Encoding). Its
    answer is read by its length, then `late` is sent (its body, still arriving after the answer) and the client's end,
    then `sent` is set. Returns the answer's status and body."""
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    answer = client.makefile("rb")
    try:
        client.sendall(f"POST /demo/api/x HTTP/1.1\r\nHost: 127.0.0.1\r\n{head}\r\n"
                       f"{web.WRITE_HEADER}: 1\r\n\r\n".encode())
        status, size = int(answer.readline().split()[1]), 0
        while line := answer.readline().strip():
            name, _, value = line.decode("latin-1").partition(":")
            size = int(value) if name.lower() == "content-length" else size
        body = json.loads(answer.read(size))
        client.sendall(late)
        client.shutdown(socket.SHUT_WR)
        return status, body
    finally:
        sent.set()
        answer.close()
        client.close()


@pytest.mark.parametrize("head, late, status, said", [("Content-Length: -5", b"{}", 400, "bad Content-Length"),
                                                      ("Content-Length: 65", b"x" * 65, 413, "request too large"),
                                                      ("Transfer-Encoding: chunked", CHUNKED, 411,
                                                       "Content-Length required")],
                         ids=["no-length", "too-large", "chunked"])
def test_a_refused_body_still_arriving_after_the_answer_is_read_before_the_connection_closes(monkeypatch, head,
                                                                                             late, status, said):
    """A front refuses a body it will not pass on: one whose Content-Length is no length (400), or is over MAX_BODY
    (413; MAX_BODY is 64 here). Closed with that body unread, or still arriving, a connection is reset on Windows and
    the client may read no answer at all: the 400 sent with a 2-byte body was lost 24 to 31 times in 1,000 (2026-11-30,
    the first test's step). Since 1.112.1 the front reads it after its answer, until the client's end (web.linger),
    twice MAX_BODY at the most. A body by chunks (a Transfer-Encoding: no length to pass it on by) is refused 411 the
    same way since 1.112.2 (web.by_length): until then the front passed the request on with no body, the bound app
    answered it (202 here), and the chunks were left unread. In order, with no race: the write's head goes alone and
    its answer is read, then its body and the client's end; only then does the front's handler, about to close, look
    at what is unread there."""
    monkeypatch.setattr(web, "MAX_BODY", 64)
    up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    sent, left, looked = threading.Event(), [], threading.Event()
    handler = _peeking_front(f"http://127.0.0.1:{up.server_address[1]}", sent, left, looked)
    front = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=front.serve_forever, daemon=True).start()
    try:
        got = _head_alone_then_body(front.server_address[1], head, late, sent)
    finally:
        looked.wait(10)  # the front's handler has looked (server_close does not wait for it)
        front.shutdown()
        front.server_close()
        up.shutdown()
        up.server_close()
    assert got == (status, {"error": said})
    assert left == [b""]  # nothing unread when it closed: the client's end alone, where the body was


def test_a_body_that_comes_too_slowly_is_refused_408_and_never_passed_on(monkeypatch):
    """1.112.6: a body forward passes on was read with no time limit, so a client that said 10 bytes and sent 3, then
    nothing, held the front's thread for as long as it kept its connection open. Now it comes whole within
    web.LINGER_SECONDS (0.3 s here: web.read_body) or is refused, 408, the connection closed and nothing passed on."""
    monkeypatch.setattr(web, "LINGER_SECONDS", 0.3)
    reached: list = []

    class Counting(Upstream):
        def do_POST(self):
            reached.append(self.path)
            super().do_POST()

    up = ThreadingHTTPServer(("127.0.0.1", 0), Counting)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    front = ThreadingHTTPServer(("127.0.0.1", 0), _front(f"http://127.0.0.1:{up.server_address[1]}"))
    threading.Thread(target=front.serve_forever, daemon=True).start()
    client = socket.create_connection(("127.0.0.1", front.server_address[1]), timeout=10)
    answer = client.makefile("rb")
    try:
        began = time.monotonic()
        client.sendall(f"POST /demo/api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n"
                       f"{web.WRITE_HEADER}: 1\r\n\r\nabc".encode())
        status = int(answer.readline().split()[1])
        took = time.monotonic() - began
    finally:
        answer.close()
        client.close()
        front.shutdown()
        front.server_close()
        up.shutdown()
        up.server_close()
    assert status == 408 and took < 5 and reached == []


def test_a_linked_apps_tray_is_read_and_an_absent_app_is_never_started(tmp_path, monkeypatch, stand_in_environment):
    DemoApp.STATIC = tmp_path
    app = DemoApp(log=lambda m: None)
    url = app.start(0).rstrip("/")
    port = int(url.rsplit(":", 1)[1])
    try:
        b = Binding("demo", url, "demo_module")
        assert b.port == port and b.prefix == "/demo" and b.reachable()
        tray = b.tray()
        assert tray["app"] == "demo" and [i["id"] for i in tray["items"]] == ["demo", "things"]
        assert wait_for(port, 1) is True
    finally:
        app.stop()
    assert tray_of(url) is None and not Binding("demo", url).reachable() and wait_for(port, 0.3, 0.05) is False
    # an app that does not answer is not running, and nothing here starts it (1.52.0; the user, 2026-11-14: "don't
    # start any of the applications in the background"): start_app is gone
    assert not hasattr(binding_mod, "start_app")


class Looks:
    """serve's stop as a test drives it: each of serve's waits (a look every 0.5 s) is taken when the test says (look),
    and moves the app's clock on by its 0.5 s; no real time passes. A served app's quiet end was timed by real sleeps
    against real 0.5 s looks until 2026-11-25, and a slow runner failed it."""

    BOUND_S = 60.0  # a last resort only: a look serve never reaches fails the test, it does not hang it

    def __init__(self, clock: list):
        self.clock, self._go, self._waiting, self._set = clock, threading.Semaphore(0), threading.Semaphore(0), False

    def wait(self, timeout=None):
        if self._set:
            return True
        self._waiting.release()  # serve waits here: the test may act, then look
        assert self._go.acquire(timeout=self.BOUND_S), "the test never looked"
        self.clock[0] += timeout
        return self._set

    def set(self):
        self._set = True

    def is_set(self):
        return self._set

    def waiting(self) -> None:
        """Until serve waits for its next look."""
        assert self._waiting.acquire(timeout=self.BOUND_S), "serve never waited for its next look"

    def look(self) -> None:
        """serve's next look, taken now."""
        self._go.release()


def test_an_app_served_until_quiet_ends_once_no_page_has_been_in_touch(tmp_path, monkeypatch, stand_in_environment):
    from liminal_libs.apps import app as app_mod

    clock = [0.0]

    class Clock:  # the app's time: its monotonic the test's, the rest the real module's
        monotonic = staticmethod(lambda: clock[0])

        def __getattr__(self, name):
            return getattr(time, name)
    monkeypatch.setattr(app_mod, "time", Clock())
    DemoApp.STATIC = tmp_path
    lines: list[str] = []
    app = DemoApp(log=lines.append)
    done: list[str] = []
    looks = Looks(clock)
    thread = threading.Thread(target=lambda: done.append(app.serve(0, stop=looks, until_quiet=0.6)), daemon=True)
    thread.start()
    looks.waiting()  # served, touched at 0.0, waiting for its first look
    port = int(app.served.rstrip("/").rsplit(":", 1)[1])
    looks.look()  # 0.5: quiet for 0.5 s, not yet 0.6
    looks.waiting()
    assert _get(port, "/api/tray")[0] == 200  # in touch at 0.5: the clock starts again
    looks.look()  # 1.0: quiet for 0.5 s since the touch (1.0 s since it began: it would have ended here without it)
    looks.waiting()
    assert web.listening(port) and not done
    looks.look()  # 1.5: quiet for 1.0 s: it ends
    thread.join(Looks.BOUND_S)
    assert not thread.is_alive(), "the app did not end once quiet"
    assert done == [app.served] and not web.listening(port) and any("no page has been in touch" in m for m in lines)


def test_a_link_is_reached_at_its_own_address_on_another_machine_too(monkeypatch):
    """1.53.0 (the user, 2026-11-14: "linking vs including the objects, is so that parts of the code can be executed
    remotely"): a loopback link asks this machine's port; another machine's address is asked over the network, briefly;
    nothing is started either way."""
    import socket as socket_mod

    asked: list = []

    class Answer:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def connect(address, timeout=None):
        asked.append((address, timeout))
        if address[0] == "down.example":
            raise OSError("no route to host")
        return Answer()
    monkeypatch.setattr(socket_mod, "create_connection", connect)
    assert Binding("platform", "http://box.example:8775").reachable() is True
    assert Binding("platform", "http://down.example:8775").reachable(timeout=0.5) is False
    assert asked == [(("box.example", 8775), binding_mod.REACH_SECONDS), (("down.example", 8775), 0.5)]
    seen: list = []
    monkeypatch.setattr(binding_mod.web, "listening", lambda port: seen.append(port) or False)
    assert Binding("platform", "http://127.0.0.1:8775").reachable() is False and seen == [8775] and len(asked) == 2
    assert Binding("x", "https://box.example").port == 443 and Binding("x", "http://box.example").port == 80
    assert Binding("x", "http://box.example:9").host == "box.example" and Binding("x", "http://[::1]:8775").host == "::1"


def test_a_link_passes_on_only_the_linked_apps_own_cookies_when_told():
    """1.53.0 (keep_cookies): what reaches a linked app, which may be on another machine, is its own cookies and nothing
    else of the browser's (the front's own login and profile stay here); drop_cookies still drops by name."""

    class Keeping(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            forward(self, "GET", url, self.path[len("/demo"):], cookie_path="/demo", keep_cookies=("liminal_login_demo",),
                    drop_cookies=("liminal_login_demo_old",))

    up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{up.server_address[1]}"
    front = ThreadingHTTPServer(("127.0.0.1", 0), Keeping)
    threading.Thread(target=front.serve_forever, daemon=True).start()
    try:
        cookie = "liminal_login_charts=c; mc_profile=3; liminal_login=own; liminal_login_demo=d; liminal_login_demo_old=x"
        j = json.loads(_get(front.server_address[1], "/demo/api/echo", {"Cookie": cookie})[1])
        assert j["cookie"] == "liminal_login_demo=d"  # its own alone
        assert json.loads(_get(front.server_address[1], "/demo/api/echo", {"Cookie": "mc_profile=3"})[1])["cookie"] is None
    finally:
        front.shutdown()
        front.server_close()
        up.shutdown()
        up.server_close()


def test_a_bound_apps_wait_is_passed_back_with_its_answer():
    """1.98.0 (PASSED_BACK gains Retry-After): liminal-login answers 429 with Retry-After once too many sign-ins have
    failed, and an app's front that passes its pages' requests on (the charts' front, with the platform's login behind
    it) dropped the header, so the wait was in the answer's words alone. It is passed back with the status and the
    body, as the bound app said it; an answer that says none gets none."""

    class Busy(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            wait = self.path == "/api/sign-in"
            body = json.dumps({"error": "too many failed sign-ins: try again in 60 s"} if wait else {"signedOut": True}).encode()
            self.send_response(429 if wait else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if wait:
                self.send_header("Retry-After", "60")
            self.end_headers()
            self.wfile.write(body)

    up = ThreadingHTTPServer(("127.0.0.1", 0), Busy)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    front = ThreadingHTTPServer(("127.0.0.1", 0), _front(f"http://127.0.0.1:{up.server_address[1]}"))
    threading.Thread(target=front.serve_forever, daemon=True).start()

    def post(path):
        conn = HTTPConnection("127.0.0.1", front.server_address[1], timeout=5)
        try:
            conn.request("POST", path, body=b"{}", headers={"Content-Type": "application/json", web.WRITE_HEADER: "1"})
            r = conn.getresponse()
            return r.status, json.loads(r.read()), r.getheader("Retry-After")
        finally:
            conn.close()

    try:
        assert post("/demo/api/sign-in") == (429, {"error": "too many failed sign-ins: try again in 60 s"}, "60")
        assert post("/demo/api/sign-out") == (200, {"signedOut": True}, None)
    finally:
        front.shutdown()
        front.server_close()
        up.shutdown()
        up.server_close()


def test_an_orders_idempotency_key_is_passed_on_to_the_bound_app(monkeypatch):
    """1.109.0 (item 14, apps A1): the Trading Desk sends its order's key only as the Idempotency-Key header, and the
    front's forward dropped it, so every order from the charts' page (8765) was refused 400 by the integrator. It is
    passed on with the others; what is not in FORWARDED still is not. No socket: the connection is a stand-in."""
    import io
    from email.message import Message

    sent = {}

    class Connection:
        def __init__(self, host, port, timeout=None):
            sent["to"] = (host, port)
            self.sock = type("Sock", (), {"settimeout": lambda self, t: None})()

        def connect(self):
            pass

        def request(self, method, path, body=None, headers=None):
            sent.update(method=method, path=path, body=body, headers=dict(headers or {}))

        def getresponse(self):
            msg = Message()
            msg["Content-Type"] = "application/json"
            return type("Answer", (), {"status": 201, "msg": msg, "getheader": lambda self, n: msg.get(n),
                                       "read": lambda self: b'{"placed": true}'})()

        def close(self):
            pass

    class Page:  # the front's handler, as the charts' page asked it
        def __init__(self, headers):
            self.headers = Message()
            for name, value in headers.items():
                self.headers[name] = value
            self.rfile, self.wfile, self.status = io.BytesIO(b"{}"), io.BytesIO(), None

        def send_response(self, status, *_):
            self.status = status

        def send_header(self, *_):
            pass

        def end_headers(self):
            pass

    monkeypatch.setattr(binding_mod.http.client, "HTTPConnection", Connection)
    page = Page({"Content-Length": "2", "Content-Type": "application/json", web.WRITE_HEADER: "1",
                 "Idempotency-Key": "desk-pv1-abc", "X-Not-Passed": "x"})
    forward(page, "POST", "http://127.0.0.1:8785", "/v1/orders", drop_cookies=("liminal_login",))
    assert sent["path"] == "/v1/orders" and sent["to"] == ("127.0.0.1", 8785) and page.status == 201
    assert sent["headers"]["Idempotency-Key"] == "desk-pv1-abc"
    assert "X-Not-Passed" not in sent["headers"]
