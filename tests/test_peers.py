"""Who is at the other end of a loopback connection (liminal_libs.peers, web.this_account; Grok Bot's G1, 2026-12-10:
any local OS account could sign in to the login without a password, since every account reaches 127.0.0.1).

- Windows: the other end's row in GetExtendedTcpTable, its process's token user against this process's: this process,
  another process of this account and one of another account; Idle/System; no row; a token that cannot be read.
- Linux: the other end's uid in /proc/net/tcp(6): this uid, another's, a row no program holds (inode 0), no row; the
  server's own row (the same two ends the other way round) is never taken for the client's.
- No such table here (another system): not ours.
- web.this_account asks once per connection, keeps the answer with the socket (never by address and port), and a
  stand-in handler with no socket is not ours; from_this_machine needs it.
- Live: a request this process sends to a server of its own, on 127.0.0.1, is ours (test_web_front's real servers too).

Stand-ins for the tables; the live test runs a server on port 0 in a thread. No test starts a process."""
from __future__ import annotations

import socket
import threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

from liminal_libs import peers, web

HERE, THERE = ("127.0.0.1", 8795), ("127.0.0.1", 50123)


class _Api:
    def __init__(self, rows4=(), rows6=(), status=0):
        self.tables = {"tcp4": (status, list(rows4)), "tcp6": (status, list(rows6))}

    def table(self, name):
        return self.tables[name]


def _row(pid, local=THERE, remote=HERE):
    return {"local": local[0], "local_port": local[1], "remote": remote[0], "remote_port": remote[1], "pid": pid}


def _win(api, sids=None, **kw):
    sids = sids or {}

    def sid_of(pid):
        if pid not in sids:
            raise OSError(5, "access denied")
        return sids[pid]

    return peers.same_account(HERE, THERE, system="windows", api=api, pid=100, sid_of=sid_of, my_sid="S-1-5-21-1-1001",
                              **kw)


def test_windows_this_process_and_this_accounts_other_programs_are_ours():
    assert _win(_Api([_row(100)]))  # a request this process sent itself
    assert _win(_Api([_row(200)]), {200: "S-1-5-21-1-1001"})  # the browser, as this account


def test_windows_another_account_system_and_an_unreadable_token_are_not():
    assert not _win(_Api([_row(300)]), {300: "S-1-5-21-1-1002"})  # another OS account
    assert not _win(_Api([_row(4)]), {4: "S-1-5-21-1-1001"})  # System holds no one's program
    assert not _win(_Api([_row(400)]))  # another account's elevated process: its token cannot be read from here


def test_windows_finds_the_other_end_in_either_family_and_not_the_servers_own_row():
    server_side = _row(100, local=HERE, remote=THERE)  # the accepted socket: this process, the same ends reversed
    assert not _win(_Api([server_side]))
    assert not _win(_Api([server_side, _row(300)]), {300: "S-1-5-21-1-1002"})
    six = _Api([], [_row(200)])
    assert _win(six, {200: "S-1-5-21-1-1001"})
    assert not _win(_Api([_row(100)], status=5))  # no table read: nothing is believed
    assert not _win(_Api())  # no row for the connection


class _Files:
    def __init__(self, tcp="", tcp6=""):
        self.text = {"/proc/net/tcp": tcp, "/proc/net/tcp6": tcp6}

    def read(self, path):
        return self.text.get(path, "")


HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _line(local, remote, uid, inode=4242):
    def end(e):
        return f"{socket.inet_aton(e[0])[::-1].hex().upper()}:{e[1]:04X}"

    return f"   0: {end(local)} {end(remote)} 01 00000000:00000000 00:00000000 00000000 {uid:5d}        0 {inode} 1 0\n"


def _lin(text, uid=1000):
    return peers.same_account(HERE, THERE, system="linux", files=_Files(HEAD + text), my_uid=uid)


def test_linux_the_other_ends_uid_decides():
    assert _lin(_line(THERE, HERE, 1000))
    assert not _lin(_line(THERE, HERE, 1001))  # another account
    assert not _lin(_line(THERE, HERE, 1000, inode=0))  # no program holds it
    assert not _lin(_line(HERE, THERE, 1000))  # the server's own socket only
    assert not _lin("")
    assert _lin(_line(HERE, THERE, 1001) + _line(THERE, HERE, 1000))


def test_another_system_and_a_bad_address_are_not_ours():
    assert not peers.same_account(HERE, THERE, system="darwin")
    assert not peers.same_account(("nowhere",), THERE, system="linux", files=_Files())


class _Conn:
    """A connection's socket, as this_account asks it."""

    def getsockname(self):
        return HERE

    def getpeername(self):
        return THERE


def test_this_account_asks_once_per_connection_and_a_stand_in_is_not_ours(monkeypatch):
    asked = []
    monkeypatch.setattr(peers, "same_account", lambda local, peer: asked.append((local, peer)) or True)
    one, two = _Conn(), _Conn()
    assert web.this_account(SimpleNamespace(connection=one)) and web.this_account(SimpleNamespace(connection=one))
    assert asked == [(HERE, THERE)]
    assert web.this_account(SimpleNamespace(connection=two)) and len(asked) == 2  # same ends, another connection
    assert not web.this_account(SimpleNamespace())  # no socket
    headers = {}
    monkeypatch.setattr(peers, "same_account", lambda local, peer: False)
    other = SimpleNamespace(connection=_Conn(), client_address=THERE, headers=headers)
    assert not web.from_this_machine(other)  # loopback, unmarked, another account's


class _Asks(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        web.send_json(self, {"ours": web.this_account(self), "here": web.from_this_machine(self)})


def test_live_a_request_this_process_sends_is_ours():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Asks)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        conn = HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        conn.request("GET", "/")
        import json

        assert json.loads(conn.getresponse().read()) == {"ours": True, "here": True}
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_an_owner_key_is_made_once_owner_only_and_kept(tmp_path):
    """host.owner_key (1.119.0, for the login's sealing key, G2): made once, the same after, never replaced while whole;
    off Windows the file is 0600 and a new folder 0700 (Windows: the profile's own list, as the IPC key's)."""
    import os
    import stat

    from liminal_libs import host

    path = tmp_path / "seal" / "key"
    first = host.owner_key(path)
    assert len(first) == 64 and host.owner_key(path) == first
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
