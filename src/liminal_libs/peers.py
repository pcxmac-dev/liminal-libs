"""1.119.0 (Grok Bot's G1, 2026-12-10): who is at the other end of a loopback TCP connection, as an OS account.

Every account on a machine can reach 127.0.0.1, so "from loopback" says a program here sent a request, not that this
account's program did. `same_account` answers the second: the socket at the other end of the connection is looked up
in the system's own table and its owner compared with this process's.

- Windows: GetExtendedTcpTable (sockets.WindowsApi) gives the process that holds the other end; that process's token
  user (winacl.process_sid) is compared with this process's (winacl.user_sid). A process whose token cannot be read
  from here (another account's elevated one) is not ours.
- Linux (WSL too): /proc/net/tcp and tcp6 list each socket's uid; the other end's is compared with this process's
  effective uid. A row with no holder (inode 0, closing) is not ours.
- Anything else: not ours (no way to tell, so no trust).

Nothing is cached here: a caller that asks once per connection keeps the answer with the connection itself (web.py),
never by address and port, which another account can bind on purpose once the first connection has closed.
"""
from __future__ import annotations

import os
import sys

from . import sockets


def same_account(local: tuple, peer: tuple, *, system: str | None = None, api=None, files=None,
                 proc: str = "/proc", pid: int | None = None, sid_of=None, my_sid=None, my_uid: int | None = None) -> bool:
    """Whether the TCP connection whose end here is `local` (address, port) and whose other end is `peer` was made by a
    process of this OS account. The keywords are stand-ins for tests: `api` (sockets.WindowsApi), `files`
    (sockets.ProcFiles), `pid` (this process), `sid_of` (pid -> SID), `my_sid`, `my_uid`."""
    system = system or ("windows" if sys.platform == "win32" else "linux" if sys.platform.startswith("linux") else "")
    try:
        here = (sockets._address(local[0]) or str(local[0]), int(local[1]))
        there = (sockets._address(peer[0]) or str(peer[0]), int(peer[1]))
    except (TypeError, ValueError, IndexError):
        return False
    try:
        if system == "windows":
            return _windows(here, there, api, os.getpid() if pid is None else pid, sid_of, my_sid)
        if system == "linux":
            return _linux(here, there, files or sockets.ProcFiles(), proc,
                          os.geteuid() if my_uid is None else my_uid)
    except OSError:
        return False
    return False


def _windows(here, there, api, pid, sid_of, my_sid) -> bool:
    api = api or sockets.WindowsApi()
    for table in ("tcp4", "tcp6"):
        status, rows = api.table(table)
        if status:
            continue
        for row in rows:
            if (row["local"], row["local_port"]) == there and (row["remote"], row["remote_port"]) == here:
                owner = int(row["pid"])
                if owner == pid:
                    return True
                if owner <= sockets.SYSTEM_PID:  # Idle, System: no program of anyone's
                    return False
                if sid_of is None or my_sid is None:
                    from .logbook import winacl

                    sid_of, my_sid = sid_of or winacl.process_sid, my_sid or winacl.user_sid()
                return sid_of(owner) == (my_sid() if callable(my_sid) else my_sid)
    return False


def _linux(here, there, files, proc, uid) -> bool:
    for name, v6 in (("tcp", False), ("tcp6", True)):
        text = files.read(f"{proc}/net/{name}")
        for line in (text or "").splitlines()[1:]:
            got = sockets._proc_row(line, "tcp", v6)
            if got is None:
                continue
            row, owner, _timer = got
            if (row["local"], row["local_port"]) == there and (row["remote"], row["remote_port"]) == here:
                return bool(row["inode"]) and owner == uid
    return False
