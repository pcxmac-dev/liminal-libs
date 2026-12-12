"""What every app's server shares (the user, 2026-11-01: "make sure that the library calls
contribute to code reuse"; 2026-11-04: "the library basically facilitates the interprocess
communication, the way the apps can bind to each other, or interoperate"): the chart front, the
integrator's page and data API, the login app and every app to come answer only requests addressed
to this machine from their own pages, serve their page's files from their own folder and the
library's (ui.STATIC: the icons, the theme), and send bodies the same way. Moved here from the
charts app's gui/web.py (liminal-libs 1.7.0); the apps' frame on top of it is apps/app.py.

The server class is here too (`Server`): the standard library's, but holding its port alone on
Windows as well, where the standard one lets a second server share it.

Nothing here opens a database."""
from __future__ import annotations

import ipaddress
import json
import mimetypes
import os
import socket
import time
import weakref
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from pathlib import Path

from . import deployment

MAX_BODY = 5 * 1024 * 1024
# How long a refused request's body is still read after its answer, at the most (linger, 1.112.1), and before it
# (drain, 1.112.2); and how long a used body may take to come whole (read_body, 1.112.6)
LINGER_SECONDS = 5.0
WRITE_HEADER = "X-Liminal-Charts"  # every write carries it: no other site's page can send it without a preflight
PROFILE_COOKIE = "mc_profile"  # the chart app's profile this browser signed in as (profiles keep things apart)
# The profile a page loaded as, sent with its writes: a tab left open as one profile while another
# tab signed in as a second (or out) wrote its lists over the second's (the cookie names the newest)
PROFILE_HEADER = "X-Liminal-Profile"
# A front (a reverse proxy beside an app, its TLS end: liminal-login's docker/Caddyfile) sets it on every request it hands
# on, over whatever a client sent. It connects from this machine too, so its mark tells the requests of anyone who
# reaches the front from those of a program here (from_this_machine). An app linking to another app
# (apps.binding) keeps the mark it was handed or sets one itself.
FRONT_HEADER = "X-Liminal-Front"
# A front's word on where the browser was and how it came: peer trusts the address only with a mark, and
# forwarded_https reads the scheme. Caddy writes both unasked, and no page or program of Liminal's sends
# either, so a request that carries one was handed on by something, marked or not (from_this_machine)
FRONT_SAYS = ("X-Forwarded-For", "X-Forwarded-Proto")
_FRONT_NAMES = frozenset(name.lower() for name in
                         (FRONT_HEADER, *FRONT_SAYS, "Forwarded", "Via", "X-Real-IP", "CF-Connecting-IP"))
LOCAL_HOSTS = ("127.0.0.1", "localhost")
ALWAYS = (("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"))
NO_BODY = (HTTPStatus.ACCEPTED, HTTPStatus.NO_CONTENT)  # send_json sends these with no body when their data is None


def listening(port: int) -> bool:
    """Whether something answers on 127.0.0.1:`port` already. The standard HTTPServer's own bind
    cannot tell on Windows: it binds with SO_REUSEADDR, which there lets a second server take a port
    in use (the fetcher's page took the integrator's front's port and the front proxied to itself).
    `Server` binds its port alone, so there its bind is refused too. This check stays: it is asked
    before the bind, and the app says in words that the port is taken."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        try:
            s.connect(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _windows() -> bool:
    """Whether this is Windows. Asked each time a server binds, so a test can stand in for the other system."""
    return os.name == "nt"


class Server(ThreadingHTTPServer):
    """The server an app answers on: the standard library's ThreadingHTTPServer, but its port is its own.

    The standard one sets SO_REUSEADDR on every system. On Windows that lets a later socket bind a port an app already
    serves, and Windows then hands each connection to either of them. So on Windows this one sets SO_EXCLUSIVEADDRUSE
    before its bind, and not SO_REUSEADDR: while it is open, every other bind of its port is refused.

    Elsewhere it keeps SO_REUSEADDR. There it never lets two servers share a port someone listens on, and a restart
    needs it: these servers close each connection first (HTTP/1.0), so the last ones wait in TIME_WAIT on the app's
    port, and a restart within a minute would be refused ("address already in use"). It never sets SO_REUSEPORT, which
    would let a second server share the port on Linux.

    Microsoft documents one cost on Windows: a port bound this way may not be bound again at once while a connection
    the closed server accepted is still winding down. tests/test_web.py says what was seen when it was tried."""

    allow_reuse_address = not _windows()  # this system's; server_bind decides again from _windows(), when it binds
    allow_reuse_port = False

    def server_bind(self) -> None:
        """The socket's options, then the standard bind: on Windows SO_EXCLUSIVEADDRUSE, set before the bind as
        Windows asks; elsewhere SO_REUSEADDR, which the standard bind sets from allow_reuse_address."""
        deployment.start_serving(address=self.server_address[0])
        windows = _windows()
        self.allow_reuse_address = not windows
        if windows:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


# How long a request's line and headers may take to come (HeadTimeout, 1.112.6): the body's own time is read_body's
HEAD_SECONDS = 10.0


class HeadTimeout:
    """A request's line and headers come within `timeout` (HEAD_SECONDS), or its connection is closed (1.112.6): until
    then a client that sent part of a request line or of its headers, then nothing, held a handler's thread for as long
    as it kept its connection open. Put before BaseHTTPRequestHandler among a handler class's bases (the frame's,
    apps.app.make_handler; the charts front's and data API's).

    The standard handler sets its class `timeout` on the connection when it begins (StreamRequestHandler.setup), and
    handle_one_request answers nothing and ends the connection on a TimeoutError. Here it is set again before each
    request's line (a kept-alive connection's next request too), and taken off as soon as the headers are read
    (parse_request): the body comes within read_body's own time, and an answer (an event stream) as long as it takes, as
    before. A connection with no timeout to set (a test's stand-in, its request in memory) is read as it is."""

    timeout = HEAD_SECONDS

    def setup(self) -> None:
        own, self.timeout = self.timeout, None  # set here instead (_wait), on a connection that has a timeout
        try:
            super().setup()
        finally:
            self.timeout = own

    def _wait(self, seconds) -> None:
        settimeout = getattr(getattr(self, "connection", None), "settimeout", None)
        if callable(settimeout):
            try:
                settimeout(seconds)
            except OSError:
                pass  # the connection is gone already: the read that follows says so

    def handle_one_request(self) -> None:
        self._wait(self.timeout)
        super().handle_one_request()

    def parse_request(self) -> bool:
        ok = super().parse_request()
        self._wait(None)  # the headers are read: the body and the answer keep their own times
        if ok:
            _observe_front(self)
        return ok


def _head(handler, status: int, framing, headers) -> None:
    """An answer's status and headers: `framing` first (the body's type and length, as pairs), then no
    caching and no sniffing unless `headers` (pairs, or a dict) say otherwise, then whatever they carry."""
    given = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
    names = {name.lower() for name, _ in given}
    handler.send_response(status)
    for name, value in framing:
        handler.send_header(name, value)
    for name, value in ALWAYS:
        if name.lower() not in names:
            handler.send_header(name, value)
    for name, value in given:
        handler.send_header(name, value)
    handler.end_headers()


def send(handler, status: int, body: bytes, ctype: str, headers=None) -> None:
    """An answer with `body`: its type and length, no caching and no sniffing unless `headers`
    (pairs, or a dict) say otherwise, and whatever else they carry (a cookie, say)."""
    _head(handler, status, (("Content-Type", ctype), ("Content-Length", str(len(body)))), headers)
    handler.wfile.write(body)


def send_json(handler, data, status: int = 200, headers=None) -> None:
    """An answer in JSON. A 202 or a 204 whose data is None has no body at all, and no Content-Type. The 202 says
    Content-Length 0; the 204 says no length, as RFC 9110 (8.6) asks. That is MCP's "202 Accepted with no body".
    Every other answer is JSON, a None among them ("null")."""
    if data is None and status in NO_BODY:
        framing = () if status == HTTPStatus.NO_CONTENT else (("Content-Length", "0"),)
        return _head(handler, status, framing, headers)
    send(handler, status, json.dumps(data, allow_nan=False).encode(), "application/json", headers)


def content_length(raw) -> int | None:
    """A Content-Length's bytes (none said: 0); None when it is no length (not decimal digits alone). One longer than
    MAX_BODY's digits, leading zeros aside, is MAX_BODY + 1 without being read as a number (1.112.6): int() refuses a
    string of more than 4,300 digits (Python's limit on converting them), and its ValueError ended the handler with no
    answer at all. drain, read_body and the charts front's preferences ask it."""
    raw = "0" if raw is None or raw == "" else str(raw)
    if not raw.isdecimal():
        return None
    digits = raw.lstrip("0") or "0"
    if len(digits) > len(str(MAX_BODY)):
        return MAX_BODY + 1
    return int(digits)


def drain(handler, seconds: float = LINGER_SECONDS, clock=time.monotonic) -> bool:
    """A request's body read and dropped, before an answer that does not use it (a refusal). Answered and closed with
    its body unread, or still arriving, a connection is reset on Windows, and the client reads no answer at all where
    a 403 was sent (1.61.1: seen as a ConnectionAbortedError in place of the refusal, on a busy machine). At most
    MAX_BODY is read: a larger body is not taken in. Called before anything else has read the body, and once.

    Whether nothing of the body is left (1.112.1). Not so for a body it cannot read by its length: a Content-Length
    that is no length, or one over MAX_BODY, a Transfer-Encoding, or a client that went away or sent less than it
    said. A refusal reads that after its answer (linger: refuse, refuse_json).

    Read within `seconds` at the most (LINGER_SECONDS, 1.112.2), however the client sends it: until then a client that
    said a length and sent less, slowly or not at all, held the handler's thread for as long as it kept its connection
    open. What is not read by then is left, as a body it cannot read by its length is: a refusal reads it after its
    answer. Each read waits for what is left of that time, and the connection's own timeout is put back after. Whenever
    something is left, the connection ends with this request (close_connection): what is left of a body must never be
    read as the next request. `clock`: the time, for a test to stand in for."""
    if _codings(handler):
        return _left(handler)  # a body with no length to read it by
    left = content_length(handler.headers.get("Content-Length"))
    if left is None or left > MAX_BODY:
        return _left(handler)
    if left == 0:
        return True
    sock = handler.connection
    own = sock.gettimeout()
    end = clock() + seconds
    try:
        while left and (wait := end - clock()) > 0:
            sock.settimeout(wait)
            chunk = handler.rfile.read1(min(left, 65536))
            if not chunk:
                break  # the client's end, before all it said
            left -= len(chunk)
    except (OSError, ValueError):
        pass  # the client went away, or sent nothing more in time: the answer is sent all the same
    finally:
        try:
            sock.settimeout(own)
        except OSError:
            pass  # the connection is gone already
    return True if not left else _left(handler)


def _left(handler) -> bool:
    """Something of a request's body left unread (drain, 1.112.2): its connection ends with this request. False."""
    handler.close_connection = True
    return False


def linger(handler, most: int | None = None, seconds: float = LINGER_SECONDS, clock=time.monotonic) -> int:
    """After the answer to a refused request whose body drain could not read (1.112.1): the answer sent, the
    connection half closed (its end follows the answer) and kept the request's last, and what the client still sends
    read and dropped until it ends: `most` bytes at the most (twice MAX_BODY unless said), for `seconds` at the most.
    Closed with that body unread or still arriving, a connection is reset on Windows, and the client may read no
    answer at all: a front's 400 for a Content-Length of -5 with a 2-byte body was lost so 24 to 31 times in 1,000
    (2026-11-30, tests/test_binding.py). A larger body, or one still coming after `seconds`, is cut off with its
    connection. `clock`: the time, for a test to stand in for. Returns how many bytes were read."""
    handler.close_connection = True
    most = 2 * MAX_BODY if most is None else most
    sock = handler.connection
    got = 0
    try:
        handler.wfile.flush()
        sock.shutdown(socket.SHUT_WR)
        end = clock() + seconds
        while got < most and (left := end - clock()) > 0:
            sock.settimeout(left)
            chunk = sock.recv(min(65536, most - got))
            if not chunk:
                break  # the client's end: nothing left unread
            got += len(chunk)
    except (OSError, ValueError):
        pass  # the client went away, or sent nothing more in time: the connection closes as it is
    return got


def refuse(handler, status: int, body: bytes, ctype: str = "text/plain") -> None:
    """A refusal of a request whose body is not used: the body dropped (drain), then the answer; what drain could not
    read by its length is read after it, before the connection closes (linger, 1.112.1)."""
    whole = drain(handler)
    send(handler, status, body, ctype)
    if not whole:
        linger(handler)


def refuse_json(handler, data, status: int) -> None:
    """refuse, its answer in JSON (send_json): a front's 400 and 413 (apps.binding.forward), 1.112.1."""
    whole = drain(handler)
    send_json(handler, data, status)
    if not whole:
        linger(handler)


def by_length(handler) -> bool:
    """Whether the request's body, if it has one, comes by its length (1.112.2). One sent with a Transfer-Encoding
    (chunked) has no length to read it by, and no server here reads one: refused, 411 Length Required, and read after
    the answer as every refusal's is (refuse_json), so that the answer is not lost to a reset. Until then a front
    (apps.binding.forward) passed such a request on as one with no body: the bound app answered it so, and the body
    was left unread on the connection. The frame's writes did the same. A Transfer-Encoding whose last coding is not
    chunked leaves no telling where the body ends: 400, as RFC 9112 (6.3) asks, read after the answer the same way.
    Asked before a body is read; False when refused."""
    codings = _codings(handler)
    if not codings:
        return True
    if codings[-1] == "chunked":
        refuse_json(handler, {"error": "Content-Length required"}, HTTPStatus.LENGTH_REQUIRED)
    else:
        refuse_json(handler, {"error": "bad Transfer-Encoding"}, HTTPStatus.BAD_REQUEST)
    return False


def read_body(handler, seconds: float | None = None, clock=time.monotonic) -> bytes | None:
    """A request's body that is used, read by its length within `seconds` (LINGER_SECONDS, drain's time, when None:
    read at each call), 1.112.6; None when it was refused, its answer sent. Until then a body that was used was read
    with no time limit: a client that said a length and sent less, slowly or not at all, held the handler's thread for
    as long as it kept its connection open, as a refused one did before drain had its time (1.112.2).

    Refused as every refusal is (refuse_json: what is left of the body read after the answer, then the connection
    closed): a Transfer-Encoding (by_length: 411, or 400), a Content-Length that is no length (400), one over MAX_BODY
    (413). A body that ends before its length (the client's end) is answered 400; one not all come within `seconds`,
    408 Request Timeout. Either way the connection ends with its request (close_connection) and nothing more of it is
    read: a client that sends that slowly is not waited on a second time (linger would hold the thread for `seconds`
    more). Each read waits for what is left of the time, and the connection's own timeout is put back after.
    `clock`: the time, for a test to stand in for. Called before anything else has read the body, and once."""
    seconds = LINGER_SECONDS if seconds is None else seconds
    if not by_length(handler):
        return None
    left = content_length(handler.headers.get("Content-Length"))
    if left is None:
        refuse_json(handler, {"error": "bad Content-Length"}, HTTPStatus.BAD_REQUEST)
        return None
    if left > MAX_BODY:
        refuse_json(handler, {"error": "request too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        return None
    if left == 0:
        return b""
    parts: list[bytes] = []
    sock = getattr(handler, "connection", None)
    if not (callable(getattr(sock, "settimeout", None)) and callable(getattr(sock, "gettimeout", None))):
        sock = None  # no socket's timeout to set: a stand-in's body in memory, read as it is
    own = sock.gettimeout() if sock is not None else None
    read = getattr(handler.rfile, "read1", None) or handler.rfile.read  # what has come, not all said
    end = clock() + seconds
    ended = False
    try:
        while left and (wait := end - clock()) > 0:
            if sock is not None:
                sock.settimeout(wait)
            chunk = read(min(left, 65536))
            if not chunk:
                ended = True  # the client's end, before all it said
                break
            parts.append(chunk)
            left -= len(chunk)
    except (OSError, ValueError):
        pass  # the client went away, or sent nothing more in time
    finally:
        try:
            if sock is not None:
                sock.settimeout(own)
        except OSError:
            pass  # the connection is gone already
    if not left:
        return b"".join(parts)
    handler.close_connection = True  # what is left of the body must never be read as the next request
    try:
        if ended:
            send_json(handler, {"error": "the body ended before its Content-Length"}, HTTPStatus.BAD_REQUEST)
        else:
            send_json(handler, {"error": f"the body did not come within {seconds:g} s"}, HTTPStatus.REQUEST_TIMEOUT)
    except OSError:
        pass  # the client is gone: nothing to answer
    return None


def _codings(handler) -> list[str]:
    """The transfer codings a request names, in order: every line of its Transfer-Encoding, read as one list (RFC 9110,
    5.3; header_lines). [] when it names none."""
    return [c.strip().lower() for line in header_lines(handler, "Transfer-Encoding") for c in line.split(",")
            if c.strip()]


def _observe_front(handler) -> None:
    headers = getattr(handler, "headers", {})
    if any(name.lower() in _FRONT_NAMES or name.lower().startswith("x-forwarded-") for name in headers):
        deployment.front_seen()


def local_only(handler) -> bool:
    """Desktop Host check against DNS rebinding. Hosted ingress needs its own authenticated front."""
    _observe_front(handler)
    host = (handler.headers.get("Host") or "").split(":")[0]
    if deployment.hosted() or host not in LOCAL_HOSTS:
        refuse(handler, HTTPStatus.FORBIDDEN, b"forbidden")
        return False
    return True


def from_this_app(handler) -> bool:
    """Whether an /api/ request comes from this app's own pages (or the address bar, or a program on
    this machine). A browser says where a request comes from (Sec-Fetch-Site) and, for most, the
    page's origin (Origin); a GET needs no header, so another site's page could otherwise reach the
    routes that start work or write (an <img> asking /api/inventory for one ticker after another,
    each a thread; /api/trading filling paper orders). A request saying neither (not from a browser,
    or one too old to say) passes: writes still need WRITE_HEADER, which no other page can send."""
    site = handler.headers.get("Sec-Fetch-Site")
    origin = handler.headers.get("Origin")
    if (site is None or site in ("same-origin", "none")) \
            and (origin is None or origin == f"http://{handler.headers.get('Host')}"):
        return True
    refuse(handler, HTTPStatus.FORBIDDEN, b"forbidden: not from this app's pages")
    return False


def loopback(address) -> bool:
    """Whether an address is this machine's own: 127.0.0.0/8, ::1, or an IPv4 one written as IPv6 (::ffff:127.0.0.1)."""
    try:
        ip = ipaddress.ip_address(str(address or "").split("%", 1)[0])
    except ValueError:
        return False
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


def handed_on(handler) -> bool:
    """Whether a front handed the request on: it carries the front's mark (FRONT_HEADER), whatever its value, empty too."""
    _observe_front(handler)
    return handler.headers.get(FRONT_HEADER) is not None


def from_this_machine(handler) -> bool:
    """Whether a request was sent by a program on this machine itself: from a loopback address, and not handed on by a
    front. A front beside an app connects from loopback as well (Caddy in the app's own network, docker/), so what it
    hands on, the requests of anyone who reaches it, is told apart by its mark (FRONT_HEADER). A net under the mark: a
    request that carries a front's word on where the browser was or how it came (FRONT_SAYS), whatever it says, empty
    too, is not from this machine either, so a front set up without the mark that writes them, as Caddy does unasked,
    still lets nobody be someone at the machine. The mark stays what a front must set: nginx's plain proxy_pass and a
    TCP forward write neither, and what they hand on reads as a program's here. What only someone at the machine may do
    asks this: a sign-in without a password, an account made without a session (liminal-login). A request with no peer
    known (a stand-in handler) is not from this machine.

    1.119.0 (Grok Bot's G1): and sent by this OS account. Every account on the machine reaches 127.0.0.1, so a
    loopback peer is asked who it is (peers.same_account: the socket table's owner of the other end), once per
    connection, the answer kept with the connection itself."""
    _observe_front(handler)
    address = getattr(handler, "client_address", None) or ("",)
    return not deployment.hosted() and loopback(address[0]) and this_account(handler)


_ACCOUNT: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()  # a connection's socket -> whether it is ours


def this_account(handler) -> bool:
    """Whether the request came directly from this process's OS account. A front's own socket can only
    identify the front. Check the request before consulting the ownership cached for the connection."""
    _observe_front(handler)
    if deployment.hosted():
        return False
    conn = getattr(handler, "connection", None)
    if conn is None or not hasattr(conn, "getsockname"):
        return False
    try:
        return _ACCOUNT[conn]
    except (KeyError, TypeError):
        pass
    from . import peers

    try:
        ours = peers.same_account(conn.getsockname()[:2], conn.getpeername()[:2])
    except OSError:
        ours = False
    try:
        _ACCOUNT[conn] = ours
    except TypeError:  # a socket that cannot be weakly referred to: asked again next time
        pass
    return ours


def header_lines(handler, name: str) -> list[str]:
    """Every line a request carries of one header, in the order sent. `headers.get` gives one of several and does not
    promise which, and several read as one list (RFC 9110, 5.3): a front may add its own line under a client's where
    another writes one line (X-Forwarded-For: HAProxy's forwardfor). A stand-in's plain dict of headers has one."""
    every = getattr(handler.headers, "get_all", None)
    found = every(name) if every is not None else [handler.headers.get(name)]
    return [str(value) for value in found or () if value is not None]


def peer(handler) -> str:
    """Where a request came from, as far as an app can tell: the address it was sent from; for one a front handed on,
    the address the front says it was reached from (the last of X-Forwarded-For, of its last line when it has several:
    the one the front writes itself, whatever a client sent before it), else the front's own. What a sign-in's throttle
    counts by (liminal-login)."""
    address = getattr(handler, "client_address", None) or ("",)
    if handed_on(handler):
        said = ",".join(header_lines(handler, "X-Forwarded-For")).rsplit(",", 1)[-1].strip()
        if said:
            return said[:64]
    return str(address[0])


def forwarded_https(handler) -> bool:
    """Whether the browser reached a front over https, as the front says (X-Forwarded-Proto: the scheme the first of
    them was reached by, which Caddy writes itself over whatever a client sent). A cookie set then is Secure, so that the
    browser sends it over https alone; a program on this machine reaches an app over http and says no such thing."""
    _observe_front(handler)
    said = (handler.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
    return said == "https"


def cookie(handler, name: str) -> str | None:
    """The value of the request's cookie `name`, or None."""
    for part in (handler.headers.get("Cookie") or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == name:
            return value
    return None


def profile_cookie(handler) -> int | None:
    """The chart app's profile this browser signed in as, by its cookie: decimal digits only, of a
    size SQLite holds ('²' passed isdigit and failed int). Whether it still exists is the data API's
    to check."""
    value = cookie(handler, PROFILE_COOKIE)
    if value is not None and value.isdecimal() and len(value) <= 9:
        return int(value)
    return None


def static_target(rel: str, dirs) -> Path | None:
    """The file `static_file` serves for `rel`: in the first of `dirs` holding it, as this machine's file system finds
    it (on Windows another case, a trailing dot or a stream's name finds the same file), never one outside them; None
    for none (1.46.1)."""
    for folder in dirs:
        if folder is None:
            continue
        root = Path(folder).resolve()
        target = (root / rel).resolve()
        if root in target.parents and target.is_file():
            return target
    return None


def static_file(handler, rel: str, dirs) -> None:
    """One of a page's files (index.html, a script, a stylesheet, a vendored library) from the first
    of `dirs` holding it (an app's own folder first, then the library's ui.STATIC: icons.js,
    liminal.css), never a file outside them."""
    target = static_target(rel, dirs)
    if target is None:
        return send(handler, HTTPStatus.NOT_FOUND, b"not found", "text/plain")
    ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
    if ctype.startswith("text/") or ctype == "application/javascript":
        ctype += "; charset=utf-8"
    send(handler, HTTPStatus.OK, target.read_bytes(), ctype)
