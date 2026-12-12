"""A request a front handed on, told from one a program on this machine sent (liminal_libs.web; LOG-C1, 2026-11-23: the
Docker login let anyone who reached its front in without a password, since the front connects from 127.0.0.1 too).

- from_this_machine: a loopback peer, and no front's mark (X-Liminal-Front, whatever its value, empty too); a peer
  elsewhere, or none known, is not this machine. Nor is a request that carries a front's word on where the browser was
  or how it came (X-Forwarded-For, X-Forwarded-Proto) with no mark: the net under the mark, for a front set up
  without it (the review of LOG-C1's fix, 2026-11-25).
- peer: the socket's address; for a request a front handed on, the address the front says (the last X-Forwarded-For,
  of its last line when the front added its own under a client's).
- forwarded_https: the browser reached the front over https (X-Forwarded-Proto), so a cookie set then may be Secure.
- An app's front (apps.binding.forward) marks every request, preserving an earlier mark and its address chain.
- A login an app holds (apps.serve_object) is asked with the request's own peer and mark.

The helpers are asked of stand-in handlers (their peer and headers, nothing else); the real ones run on 127.0.0.1,
port 0 (a free one), in threads, as the frame's tests run theirs. No test starts a process or uses an app's port."""
from __future__ import annotations

import json
import threading
from http.client import HTTPConnection, HTTPMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from liminal_libs import peers, web
from liminal_libs.apps import FORWARDED, App, binding, forward


def _handler(peer="127.0.0.1", headers=()):
    """A request as the helpers see it: its peer (client_address) and its headers, read as the server reads them."""
    message = HTTPMessage()
    for name, value in headers:
        message[name] = value
    return SimpleNamespace(client_address=(peer, 50123) if peer is not None else None, headers=message)


MARK = (web.FRONT_HEADER, "1")


@pytest.mark.parametrize("peer", ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"])
def test_a_program_here_is_from_this_machine(peer, monkeypatch):
    monkeypatch.setattr(web, "this_account", lambda handler: True)  # a stand-in has no socket to ask (test_peers.py)
    assert web.loopback(peer) and web.from_this_machine(_handler(peer))
    assert not web.handed_on(_handler(peer))


@pytest.mark.parametrize("value", ["1", "0", "", "no", "false"])
def test_whatever_the_mark_says_a_request_a_front_handed_on_is_not(value):
    """A front sets its mark on every request it hands on, over a client's; any mark at all, empty too, is a front's."""
    assert web.handed_on(_handler(headers=[(web.FRONT_HEADER, value)]))
    assert not web.from_this_machine(_handler(headers=[(web.FRONT_HEADER, value)]))
    assert not web.from_this_machine(_handler(headers=[("x-liminal-front", value)]))  # a header's name in any case


@pytest.mark.parametrize("name, value", [("X-Forwarded-For", "198.51.100.7"), ("X-Forwarded-For", "127.0.0.1"),
                                         ("X-Forwarded-For", ""), ("x-forwarded-for", "198.51.100.7"),
                                         ("X-Forwarded-Proto", "https"), ("X-Forwarded-Proto", "http"),
                                         ("X-Forwarded-Proto", ""), ("x-forwarded-proto", "https")])
def test_a_request_that_carries_a_fronts_word_is_not_from_this_machine_though_unmarked(name, value):
    """The net under the mark: a front set up without it, which says where the browser was or how it came as Caddy does
    unasked, hands nothing on as a program's here. Whatever the word says, empty too. It is not a marked front's
    (handed_on), and its word on the address is not believed (peer): the request is only not this machine's."""
    handler = _handler("127.0.0.1", [(name, value)])
    assert not web.from_this_machine(handler) and not web.handed_on(handler)
    assert web.peer(handler) == "127.0.0.1"
    # Both headers are on the allowlist for forwarding a marked request.
    assert name.lower() in {said.lower() for said in web.FRONT_SAYS} and set(web.FRONT_SAYS) <= set(FORWARDED)
    plain = SimpleNamespace(client_address=("127.0.0.1", 50123), headers={web.FRONT_SAYS[0]: value})  # a plain dict's
    assert not web.from_this_machine(plain)


@pytest.mark.parametrize("peer", ["192.168.1.20", "10.0.0.5", "100.64.1.2", "203.0.113.7", "::ffff:192.168.1.20",
                                  "2001:db8::1", "fe80::1%3", "", "not an address", None])
def test_a_peer_elsewhere_or_none_known_is_not_this_machine(peer):
    assert not web.from_this_machine(_handler(peer))
    assert not web.loopback(peer)


def test_the_peer_is_the_sockets_and_for_a_front_the_address_it_says():
    assert web.peer(_handler("127.0.0.1")) == "127.0.0.1"
    # a program here saying another address is not believed: only a front's word counts
    assert web.peer(_handler("127.0.0.1", [("X-Forwarded-For", "198.51.100.7")])) == "127.0.0.1"
    assert web.peer(_handler("127.0.0.1", [MARK, ("X-Forwarded-For", "198.51.100.7")])) == "198.51.100.7"
    # a chain: the last is what the front itself wrote (anything before it, a client may have sent)
    assert web.peer(_handler("127.0.0.1", [MARK, ("X-Forwarded-For", "10.9.9.9, 198.51.100.7")])) == "198.51.100.7"
    # the same when the front adds a line of its own under a client's (HAProxy's forwardfor): the last line's last
    two = [MARK, ("X-Forwarded-For", "10.9.9.9"), ("X-Forwarded-For", "10.8.8.8, 198.51.100.7")]
    assert web.header_lines(_handler(headers=two), "x-forwarded-for") == ["10.9.9.9", "10.8.8.8, 198.51.100.7"]
    assert web.peer(_handler("127.0.0.1", two)) == "198.51.100.7"
    # a front whose own line says nothing: its own address, never the line a client sent above it
    silent = [MARK, ("X-Forwarded-For", "10.9.9.9"), ("X-Forwarded-For", "")]
    assert web.peer(_handler("127.0.0.1", silent)) == "127.0.0.1"
    assert web.peer(_handler("127.0.0.1", [MARK])) == "127.0.0.1"  # a front that says nothing: its own
    assert len(web.peer(_handler("127.0.0.1", [MARK, ("X-Forwarded-For", "x" * 500)]))) == 64  # bounded
    assert web.peer(_handler(None)) == ""
    # a stand-in whose headers are a plain dict, as the apps' tests make them: the one line it has
    plain = SimpleNamespace(client_address=("127.0.0.1", 50123),
                            headers={web.FRONT_HEADER: "1", "X-Forwarded-For": "198.51.100.7"})
    assert web.header_lines(plain, "X-Forwarded-For") == ["198.51.100.7"] and web.header_lines(plain, "Cookie") == []
    assert web.peer(plain) == "198.51.100.7"


@pytest.mark.parametrize("said, https", [("https", True), ("HTTPS", True), (" https ", True), ("https, http", True),
                                         ("http", False), ("http, https", False), ("", False), (None, False)])
def test_the_front_says_whether_the_browser_came_over_https(said, https):
    headers = [("X-Forwarded-Proto", said)] if said is not None else []
    assert web.forwarded_https(_handler(headers=headers)) is https


class _Asks(BaseHTTPRequestHandler):
    """A real server's handler: says what the helpers make of the request it got."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        web.send_json(self, {"here": web.from_this_machine(self), "peer": web.peer(self), "https": web.forwarded_https(self),
                             "mark": self.headers.get(web.FRONT_HEADER), "for": self.headers.get("X-Forwarded-For"),
                             "proto": self.headers.get("X-Forwarded-Proto")})


def _serve(handler) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _get(port, path="/", headers=()):
    """A GET with its headers as given: a dict, or pairs when one header goes on several lines."""
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.putrequest("GET", path)
        for name, value in (headers.items() if isinstance(headers, dict) else headers):
            conn.putheader(name, value)
        conn.endheaders()
        r = conn.getresponse()
        return r.status, json.loads(r.read())
    finally:
        conn.close()


def test_a_real_request_from_here_and_one_a_front_marked():
    server = _serve(_Asks)
    port = server.server_address[1]
    try:
        assert _get(port)[1] == {"here": True, "peer": "127.0.0.1", "https": False, "mark": None, "for": None, "proto": None}
        said = _get(port, headers={web.FRONT_HEADER: "1", "X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"})[1]
        assert (said["here"], said["peer"], said["https"]) == (False, "198.51.100.7", True)
        # X-Forwarded-For on two lines, as a front that adds its own under a client's sends it: the last line counts
        said = _get(port, headers=[MARK, ("X-Forwarded-For", "10.9.9.9"), ("X-Forwarded-For", "198.51.100.7")])[1]
        assert (said["here"], said["peer"]) == (False, "198.51.100.7")
        # no mark, but a front's word on where the browser was, or on how it came: not from here, its address its own
        said = _get(port, headers={"X-Forwarded-For": "198.51.100.7"})[1]
        assert (said["here"], said["peer"], said["mark"]) == (False, "127.0.0.1", None)
        said = _get(port, headers={"X-Forwarded-Proto": "https"})[1]
        assert (said["here"], said["peer"], said["https"]) == (False, "127.0.0.1", True)
    finally:
        server.shutdown()
        server.server_close()


def _socket(port):
    sock = Mock()
    sock.getsockname.return_value = ("127.0.0.1", port)
    sock.getpeername.return_value = ("127.0.0.1", 50123)
    return sock


def _forwarded(monkeypatch, original):
    """The request Platform receives from a stand-in Charts front. No listener, Login or real peer lookup."""
    conn = Mock()
    reply = conn.getresponse.return_value
    reply.msg = HTTPMessage()
    reply.getheader = reply.msg.get
    monkeypatch.setattr(binding.http.client, "HTTPConnection", Mock(return_value=conn))
    monkeypatch.setattr(web, "send", Mock())
    forward(original, "POST", "http://127.0.0.1:8780", "/login/api/sign-in/secret")
    received = _handler(headers=conn.request.call_args.kwargs["headers"].items())
    received.connection = _socket(8780)
    return received


@pytest.mark.usefixtures("no_outside")
@pytest.mark.parametrize("caller", ["foreign", "unknown", "owner"])
def test_a_forwarded_request_cannot_borrow_the_fronts_account(monkeypatch, caller):
    monkeypatch.setattr(peers, "same_account", lambda local, peer: local[1] == 8780 or caller == "owner")
    original = _handler(headers=[("Host", "127.0.0.1:8765"), (web.WRITE_HEADER, "1")])
    if caller != "unknown":
        original.connection = _socket(8765)
    assert web.local_only(original) and web.from_this_app(original)
    assert web.from_this_machine(original) is (caller == "owner")
    received = _forwarded(monkeypatch, original)
    assert not web.from_this_machine(received)
    assert not web.this_account(received)
    assert web.handed_on(received)


@pytest.mark.usefixtures("no_outside")
@pytest.mark.parametrize("name", [web.FRONT_HEADER, *web.FRONT_SAYS])
def test_a_cached_owner_cannot_vouch_for_a_forwarded_request(monkeypatch, name):
    monkeypatch.setattr(peers, "same_account", lambda local, peer: True)
    handler = _handler()
    handler.connection = _socket(8780)
    assert web.from_this_machine(handler)
    handler.headers[name] = ""
    assert not web.this_account(handler)
    assert not web.from_this_machine(handler)
    del handler.headers[name]
    assert not web.from_this_machine(handler)  # D61: the server stays hosted until restart


@pytest.mark.usefixtures("no_outside")
def test_forward_preserves_a_marked_chain_without_promoting_an_unmarked_address(monkeypatch):
    chain = [("X-Forwarded-For", "10.9.9.9"), ("X-Forwarded-For", "198.51.100.7"), ("X-Forwarded-Proto", "https")]
    marked = _forwarded(monkeypatch, _handler(headers=[(web.FRONT_HEADER, ""), *chain]))
    assert marked.headers[web.FRONT_HEADER] == "" and web.forwarded_https(marked)
    assert marked.headers["X-Forwarded-For"] == "10.9.9.9, 198.51.100.7" and web.peer(marked) == "198.51.100.7"
    unmarked = _forwarded(monkeypatch, _handler(headers=chain))
    assert web.handed_on(unmarked) and web.forwarded_https(unmarked)
    assert web.peer(unmarked) == "127.0.0.1"


class _HeldLogin(App):
    """A login an app holds, as far as these tests need one: it says what the helpers make of a request it is asked."""

    NAME, TITLE, ICON = "login", "Login", "lambda"

    def __init__(self, log=print, superclass=None):
        super().__init__(log)

    def api(self, handler, method, path, query, body):
        if method == "GET" and path == "/api/asked":
            return 200, {"here": web.from_this_machine(handler), "peer": web.peer(handler),
                         "https": web.forwarded_https(handler)}
        return super().api(handler, method, path, query, body)


class _Holds(App):
    NAME, TITLE, ICON = "holds", "Holds", "chip"
    LOGIN, LOGIN_CLASS = True, _HeldLogin


@pytest.mark.usefixtures("no_outside")
def test_a_login_an_app_holds_is_asked_only_until_a_front_is_seen(monkeypatch):
    """The first forwarded request and every later request are refused before reaching the held login."""
    from liminal_libs.apps.app import make_handler

    app = _Holds(log=lambda m: None)
    cls = make_handler(app)
    request = cls.__new__(cls)
    request.path = "/login/api/asked"
    request.client_address = ("127.0.0.1", 8765)
    request.connection = _socket(8780)
    request.headers = {"Host": "127.0.0.1"}
    sent, refused = Mock(), Mock()
    monkeypatch.setattr(web, "send_json", sent)
    monkeypatch.setattr(web, "refuse", refused)
    monkeypatch.setattr(peers, "same_account", lambda *args: True)
    request.do_GET()
    assert sent.call_args.args[1] == {"here": True, "peer": "127.0.0.1", "https": False}
    request.headers[web.FRONT_HEADER] = "1"
    request.do_GET()
    del request.headers[web.FRONT_HEADER]
    request.do_GET()
    assert sent.call_count == 1
    assert [call.args[1] for call in refused.call_args_list] == [403, 403]
