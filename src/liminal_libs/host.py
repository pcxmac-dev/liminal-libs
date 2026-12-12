"""Resident hosts: a process that runs only while a client is attached to it.

The user, 2026-11-01: nothing of the app runs or keeps a database open when they are not using the
app or a plugin directly; "the plugins should have some sort of resident IPC mechanism that tells
them when the client process is no longer attached, and then presto, the plugin gracefully shuts
down after all data is secured".

A host (the live recorder, the keeper of the MongoDB server, a feed's fetching run) listens on a
local pipe named for the host and the database. A client attaches by connecting and holds the
connection for as long as it uses the host; the host counts its attachments and takes a connection
closing, or its client's process ending (the system closes a dead process's handles, and the id
is looked at as well), as a detach. Once its last client is gone it waits IDLE_SECONDS for another,
then sets its stop event: the hosted work ends, secures its data (its own flush and close), and the
process exits. A client that finds no host starts one (no window, detached from its console) and
attaches when it answers; a host that nobody attaches to within START_SECONDS exits too.

The pipe is this user's: a key under LIMINAL_IPC_DIR (~/.liminal/ipc by default), made once and
readable by its owner alone, authenticates both ends (multiprocessing.connection's challenge).
Nothing leaves this machine: a named pipe on Windows, a socket file in the same folder elsewhere.
"""
from __future__ import annotations

import hashlib
import os
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from multiprocessing.connection import AuthenticationError, Client, Listener
from pathlib import Path
from typing import Callable, Iterator

from .logbook import CURRENT
from .terminal import Terminal
from . import config
from .proc import pid_alive

IDLE_SECONDS = 60.0  # a host ends this long after its last client detached (LIMINAL_IDLE_SECONDS)
START_SECONDS = 30.0  # a new host waits this long for its first client; a client this long for a host it started
CHECK_SECONDS = 5.0  # how often a host makes sure each client's process is still there
GONE_SECONDS = 5.0  # a host whose last client's process is gone (killed, crashed) ends this long after (1.87.0)
HELLO_SECONDS = 5.0  # a connection that has not said which host it wants by then is dropped
API = 1


def ipc_dir() -> Path:
    return Path(config.setting("LIMINAL_IPC_DIR") or Path.home() / ".liminal" / "ipc")


def key() -> bytes:
    """This user's key, made once: both ends of every pipe prove they hold it."""
    return owner_key(ipc_dir() / "key")


def owner_key(path: Path) -> bytes:
    """1.119.0: the key in the file `path` (64 hex characters of 32 random bytes), made once, owner-only from the start
    and never replaced while whole; masked in every record. The IPC key's way, for any key this account keeps (the
    login's sealing key, Grok Bot's G2)."""
    path = Path(path)
    try:
        data = path.read_bytes().strip()
        if len(data) >= 32:
            _masked(data)
            return data
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)  # 1.119.0: a new folder this account's alone
    data = os.urandom(32).hex().encode("ascii")
    tmp = path.with_name(f"key.{os.getpid()}.new")
    # Made owner-only from the start (O_EXCL, mode 0600) and put in place by a link, which never replaces a key
    # there: written at the umask and chmodded after (a failed chmod ignored), the key was readable by others for a
    # moment, and two first starts replaced each other's (the review of 2026-11-21, item 26). The second start reads
    # the first's, whole (linked only once written).
    tmp.unlink(missing_ok=True)  # one this process id left before
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    try:
        os.link(tmp, path)
    except FileExistsError:  # another start's key (or a short one left: replaced, as before)
        try:
            if len(path.read_bytes().strip()) < 32:
                os.replace(tmp, path)
        except OSError:
            pass
    except OSError:  # no hard links here (a FAT drive): put in place by a rename
        try:
            os.replace(tmp, path)
        except OSError:
            pass
    tmp.unlink(missing_ok=True)
    return _masked(path.read_bytes().strip())


def _masked(data: bytes) -> bytes:
    """The key file's text masked in every record (D23 §3.9)."""
    from .logbook import redact

    redact.register(data.decode("ascii", "replace"))
    return data


def _digest(db_path: Path) -> str:
    """What names a database in a pipe's or a socket's name: its path as this system compares paths (1.53.1: the
    case folded on Windows alone, as before there; it was folded everywhere, so on Linux two databases whose paths
    differ only in case shared one host)."""
    return hashlib.sha1(os.path.normcase(str(Path(db_path).resolve())).encode("utf-8")).hexdigest()[:10]


def address(name: str, db_path: Path) -> str:
    """Where the host `name` of this database listens: a pipe (Windows) or a socket file."""
    if sys.platform == "win32":
        return rf"\\.\pipe\liminal-{name}-{_digest(db_path)}"
    return str(ipc_dir() / f"{name}-{_digest(db_path)}.sock")


def family() -> str:
    return "AF_PIPE" if sys.platform == "win32" else "AF_UNIX"


def _clear_stale(where: str) -> bool:
    """A socket file left by a host that ended without closing it (killed, a crash, the power): nothing listens on
    it, yet the next host's bind fails on it ("address already in use"), which read as another host answering, so no
    host came up until the file was removed by hand (1.53.1). Removed when a connection to it is refused; left when
    something answers (a live host: the bind then fails, as it should) or when that cannot be told. A pipe on Windows
    goes with its process: nothing to clear. Returns whether a file was removed."""
    if sys.platform == "win32" or not os.path.exists(where):
        return False
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(1.0)
        probe.connect(where)
    except (ConnectionRefusedError, FileNotFoundError):
        try:
            os.unlink(where)
            return True
        except OSError:
            return False
    except OSError:
        return False  # busy, or not this user's to judge: left
    finally:
        probe.close()
    return False


@contextmanager
def _binding(where: str) -> Iterator[None]:
    """One process at a time clears a stale socket and binds it: two hosts starting at once would each find it
    stale, and the second's removal would take the first's new socket, leaving two hosts for one name. A lock file
    beside the socket, held for the moment of the bind (flock: the folder is this user's, on this machine's disk)."""
    if sys.platform == "win32":
        yield
        return
    import fcntl

    Path(where).parent.mkdir(parents=True, exist_ok=True)
    with open(where + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def idle_seconds() -> float:
    try:
        return float(config.setting("LIMINAL_IDLE_SECONDS") or IDLE_SECONDS)
    except ValueError:
        return IDLE_SECONDS


class Host(Terminal):
    """One resident process: run `work(stop)` while clients are attached (serve). A Terminal (D23 §1.2:
    `terminal_identity()`, `log` its emitter)."""

    def __init__(self, name: str, db_path: Path, idle: float | None = None, start: float = START_SECONDS, log=print):
        self.name, self.db_path = name, Path(db_path)
        self.idle = idle_seconds() if idle is None else idle
        self.start_wait = start  # a new host waits this long for its first client
        from . import logbook

        # its emitter (D23, 1.116.0): source host-<name>; a given callable stays an extra output (logbook.frame)
        self.log = logbook.frame(f"host-{name}", "host", log)
        self.stop = threading.Event()  # set once the clients are gone (or the work must end): the work ends
        self.attached: dict[int, int] = {}  # each attachment -> its client's process id
        self.reason = ""  # why the host stopped
        self._lock = threading.Lock()
        self._listener = None
        self._ever = False  # whether a client ever attached
        self._idle_since: float | None = None
        self._touched: float | None = None  # when a page last touched this host (touch)
        self._seq = 0
        self._arriving: set[int] = set()  # 1.110.0: connections accepted whose hello is not read yet (_accepted)
        self.handle: Callable[[dict], object] | None = None  # answers a client's `ask` (a status, say)
        self._last_left = ""  # how the last client went (1.87.0): "detach" (it said so), "gone" (its process ended)

    @classmethod
    def start(cls, name: str, db_path: Path) -> None:
        """Start the host `name` as a process of its own: no window, outliving this process, on this
        database (LIMINAL_DB in its environment). The hosts' code is the app's (APP_MODULE). Off Windows it gets a
        session of its own (1.53.1): left in its starter's, a terminal closing or a Ctrl+C there ended the host with
        no chance to secure its data, where on Windows it is detached from its console."""
        exe = Path(sys.executable)
        pythonw = exe.with_name("pythonw.exe") if os.name == "nt" and exe.with_name("pythonw.exe").exists() else exe
        flags = 0x00000008 | 0x00000200 | 0x08000000 if os.name == "nt" else 0  # DETACHED | NEW_GROUP | NO_WINDOW
        from .child_env import command_env

        env = {**command_env(), "LIMINAL_DB": str(db_path)}
        # written in the process ledger (1.86.0, lifecycle.spawn: owner host:NAME), so liminal-stop finds it; not tied
        # to its starter, which it outlives by design (it ends when its last client has gone). 1.88.4: a host keeps
        # data (the recorder's trades, the fetcher's requests, the MongoDB keeper's server), so it is written as holding
        # data: never forced, never in a job that ends it with its starter
        from . import lifecycle

        lifecycle.spawn([str(pythonw), "-m", APP_MODULE, "host", name], owner=f"host:{name}", kind="host", tied=False,
                        holds_data=True, creationflags=flags, close_fds=True, env=env, stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=os.name != "nt")

    def clients(self) -> list[int]:
        with self._lock:
            return sorted(set(self.attached.values()))

    def touch(self) -> None:
        """A page of this host's own is in touch (the fetcher's page, served in its process): it
        counts as a client for the idle time, without a pipe."""
        with self._lock:
            self._touched = time.monotonic()
            self._ever = True

    def held(self) -> bool:
        """Whether a client is attached, or a page was in touch within the idle time."""
        with self._lock:
            return bool(self.attached) or (self._touched is not None and time.monotonic() - self._touched < self.idle)

    def serve(self, work: Callable[[threading.Event], None], secure: Callable[[], None] | None = None,
              handle: Callable[[dict], object] | None = None) -> str:
        """Listen for clients and run `work(stop)` here, until the clients are gone (stop set, work
        returns); then `secure()` (the host's flush and close), listening no more. Returns why it
        stopped. A host already listening for this name: nothing runs here."""
        self.handle = handle
        where = address(self.name, self.db_path)
        try:
            with _binding(where):
                if _clear_stale(where):
                    self.log(f"host {self.name}: a socket file left by a host that ended without closing it was removed")
                self._listener = Listener(where, family(), authkey=key())
        except OSError as e:
            self.reason = f"another host answers for {self.name} ({e})"
            self.log(f"host {self.name}: {self.reason}")
            return self.reason
        threading.Thread(target=self._accept_loop, name=f"host-{self.name}-accept", daemon=True).start()
        threading.Thread(target=self._watch, name=f"host-{self.name}-watch", daemon=True).start()
        self.log(f"host {self.name}: up for {self.db_path.name} (pid {os.getpid()})")
        from . import lifecycle

        restore = lifecycle.install_handlers(self)  # SIGTERM (SIGBREAK on Windows): signal(TERM), on the main thread
        from .logs import timed

        try:
            with timed(self.log, f"host {self.name}: its work"):  # how long it was up (libs 1.115.0)
                work(self.stop)
        except BaseException as e:
            # said with its traceback before it goes on up (1.87.0; the shutdown audit of 2026-11-24): a host's stderr
            # goes nowhere, and the history host had died every hour since 2026-11-22 without a line of why
            self.reason = self.reason or f"its work failed: {type(e).__name__}: {e}"
            # 1.118.2 (the T41 verify's not-blocking 5, the O17 review's 5): an uncaught failure, so `error`
            # (D23 §3.2), no longer at info; its traceback the record's `exc` (16 KiB), so a long one never loses its
            # last line, the exception, to `msg`'s cut from the end; the exception's line in `msg` (an extra output's
            # text)
            self.log.exception(f"host {self.name}: its work failed: {type(e).__name__}: {e}")
            raise
        finally:
            self.end(self.reason or "its work ended")
            try:
                self._listener.close()
            except OSError:
                pass
            try:
                if secure is not None:
                    secure()
            finally:
                # what it started ends after its data is secured (1.86.0): TERM, and what has not ended by its
                # deadline is reported, never killed (1.88.4)
                lifecycle.end_owned(None, lifecycle.Signal.TERM, lifecycle.deadline_in(lifecycle.STOP_DEADLINE_S))
                restore()
        self.log(f"host {self.name}: down ({self.reason})")
        return self.reason

    def end(self, reason: str) -> None:
        """End the work now (the clients are told nothing: they see the pipe close)."""
        if not self.reason:
            self.reason = reason
        self.stop.set()

    def signal(self, sig, deadline: float, sender=None) -> dict:  # noqa: ARG002 - the lifecycle's signature
        """Told to end (1.86.0; liminal_libs.lifecycle): TERM ends the work at once, whoever is attached, and serve
        secures its data (its `secure`) and ends what it started, as when its last client has gone; KILL ends what it
        started with its trees now (never what holds data, which is asked to end cleanly: 1.88.4), then the work. A
        host is on demand: it never stays for nobody."""
        from . import lifecycle

        sig = lifecycle.Signal.of(sig)
        ended = lifecycle.end_owned(None, lifecycle.Signal.KILL, deadline) if sig is lifecycle.Signal.KILL else []
        self.end(f"signalled {sig.value}")
        return {"host": self.name, "signal": sig.value, "processes": ended}

    # -- clients -------------------------------------------------------------------------------
    def _accept_loop(self) -> None:
        while not self.stop.is_set():
            try:
                conn = self._listener.accept()
            except AuthenticationError:
                continue  # not this user's
            except (OSError, EOFError):
                if self.stop.is_set():
                    return
                time.sleep(0.1)
                continue
            n = self._accepted()
            threading.Thread(target=self._client, args=(conn, n), name=f"host-{self.name}-client-{n}", daemon=True).start()

    def _accepted(self) -> int:
        """1.110.0 (item 14, libs-rest P3-1): a connection accepted, its number; until its hello is read (or it says
        nothing) it holds the host as a client does, so a host whose last client has just let it go does not end under
        a client that is attaching (the fetcher letting a feed go and taking it again for its next job)."""
        with self._lock:
            self._seq += 1
            self._arriving.add(self._seq)
            return self._seq

    def _client(self, conn, n: int) -> None:
        pid, how = 0, "gone"
        try:
            if not conn.poll(HELLO_SECONDS):
                return  # said nothing: not a client
            hello = conn.recv()
            if not isinstance(hello, dict) or hello.get("attach") != self.name:
                conn.send({"ok": False, "host": self.name, "why": "not this host"})
                return
            pid = int(hello.get("pid") or 0)
            with self._lock:
                self.attached[n] = pid
                self._arriving.discard(n)
                self._ever = True
                self._idle_since = None
            self.log(f"host {self.name}: client {pid} attached ({len(self.attached)} attached)")
            conn.send({"ok": True, "host": self.name, "pid": os.getpid(), "api": API})
            while not self.stop.is_set():
                if conn.poll(CHECK_SECONDS):
                    msg = conn.recv()  # EOFError: detached
                    if msg == "detach":
                        how = "detach"
                        return
                    if isinstance(msg, dict) and "ask" in msg:
                        conn.send(self.handle(msg) if self.handle is not None else {"error": "nothing to ask here"})
                elif pid and not pid_alive(pid):
                    return  # its process is gone (a launcher's handle may hold the pipe open)
        except (EOFError, OSError):
            return  # detached, or its process ended: the system closed its end
        finally:
            with self._lock:
                self._arriving.discard(n)
                gone = self.attached.pop(n, None) is not None
                left = len(self.attached)
                if gone:
                    self._last_left = how
            try:
                conn.close()
            except OSError:
                pass
            if gone:
                self.log(f"host {self.name}: client {pid} detached ({left} attached)")

    def idle_for(self) -> float:
        """How long it waits once nobody holds it (1.87.0; the shutdown audit of 2026-11-24): nothing after a last
        client that let it go ("detach": a feed host, the MongoDB keeper, once the fetcher has done with them, ends at
        once, not 60 s later); GONE_SECONDS after one whose process ended without a word (killed: a restart's own
        client may come back); the idle time when no client ever came by the pipe (a page of its own in touch counts
        as held for the idle time after its last touch, check_idle)."""
        with self._lock:
            how = self._last_left
        if how == "detach":
            return 0.0
        if how == "gone":
            return min(GONE_SECONDS, self.idle)
        return self.idle

    def _watch(self) -> None:
        """Ends the work once the last client has been gone for its idle time (idle_for), or none came."""
        while not self.stop.wait(0.25):
            self.check_idle()

    def check_idle(self, now: float | None = None) -> bool:
        """One look (the watch's, every quarter second): the work ended when nobody has held it for its idle time, or
        nobody came within the start wait. Whether it was ended."""
        now = time.monotonic() if now is None else now
        with self._lock:
            touched = self._touched is not None and now - self._touched < self.idle
            attached, ever = len(self.attached) or len(self._arriving) or touched, self._ever
            if attached:
                self._idle_since = None
                return False
            if self._idle_since is None:
                self._idle_since = now
            waited = now - self._idle_since
        idle = self.idle_for()
        if ever and waited >= idle:
            self.end(f"its last client let it go" if idle == 0 else f"no client attached for {idle:g} s")
            return True
        if not ever and waited >= self.start_wait:
            self.end(f"no client came within {self.start_wait:g} s")
            return True
        return False


# -- the clients' side ---------------------------------------------------------------------------
class Attachment:
    """A client's hold on a host: detach() (or leave the `with`) lets it wind down."""

    def __init__(self, name: str, db_path: Path, conn, host_pid: int):
        self.name, self.db_path, self.host_pid = name, Path(db_path), host_pid
        self._conn = conn
        self._lock = threading.Lock()
        self.detached = False

    def alive(self) -> bool:
        """Whether the host is still at the other end."""
        with self._lock:
            if self.detached:
                return False
            try:
                while self._conn.poll(0):
                    self._conn.recv()  # anything unasked for is dropped (the host sends nothing unasked)
            except (EOFError, OSError):
                return False
            return True

    def ask(self, **what) -> object:
        """A question to the host (its handle), and its answer."""
        with self._lock:
            self._conn.send({"ask": True, **what})
            return self._conn.recv()

    def detach(self) -> None:
        with self._lock:
            if self.detached:
                return
            self.detached = True
            try:
                self._conn.send("detach")
            except (OSError, ValueError):
                pass
            try:
                self._conn.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.detach()
        return False

    @classmethod
    def to(cls, name: str, db_path: Path, start: Callable[[], None] | None = None, wait: float = START_SECONDS,
           log=CURRENT, again: bool = True) -> "Attachment | None":
        """Attach to the host `name` of this database: the one answering, or else one started by
        `start` (None: no host answers and none was started, or the started one never answered). 1.110.0 (item 14):
        a host that answered and then closed the pipe before attaching (it was ending, its last client gone) is asked
        once more with `start`, so a new one is started once the old has let go (`again`: whether that is still to
        come)."""
        conn = _connect(name, db_path)
        if conn is None and start is not None:
            start()
            end = time.monotonic() + wait
            while conn is None and time.monotonic() < end:
                time.sleep(0.25)
                conn = _connect(name, db_path)
        if conn is None:
            return None
        try:
            conn.send({"attach": name, "pid": os.getpid(), "api": API})
            if not conn.poll(wait):
                raise EOFError("no answer")
            answer = conn.recv()
            if not (isinstance(answer, dict) and answer.get("ok")):
                raise EOFError(f"refused: {answer}")
        except (EOFError, OSError) as e:
            conn.close()
            if again and start is not None:
                log(f"host {name}: could not attach ({e}): it may be ending; asked once more")
                return cls.to(name, db_path, start, wait, log, again=False)
            log(f"host {name}: could not attach ({e})")
            return None
        return cls(name, db_path, conn, int(answer.get("pid") or 0))


def _connect(name: str, db_path: Path):
    try:
        return Client(address(name, db_path), family(), authkey=key())
    except (OSError, AuthenticationError, EOFError):
        return None


def attach(name: str, db_path: Path, start: Callable[[], None] | None = None, wait: float = START_SECONDS,
           log=CURRENT) -> Attachment | None:
    """Attach to the host `name` of this database, the one answering or one started by `start`:
    Attachment.to(...)."""
    return Attachment.to(name, db_path, start, wait, log)


APP_MODULE = "liminal_charts"  # the app's package: `python -m liminal_charts host NAME` runs a host (its cli, cmd_host)


def start_host(name: str, db_path: Path) -> None:
    """Start the host `name` as a process of its own on this database: Host.start(name, db_path)."""
    Host.start(name, db_path)


def attach_or_start(name: str, db_path: Path, log=CURRENT) -> Attachment | None:
    """Attach to the host `name`, starting it if none answers."""
    return attach(name, db_path, start=lambda: start_host(name, db_path), log=log)


# -- the hosts every program of Liminal knows --------------------------------------------------
FETCHER = "fetcher"  # the fetcher (liminal-integrator): the requests, the passes, the page and the data API
HISTORY = "history"  # the closed months' copy to DuckDB


def feed_host(name: str) -> str:
    """The host of a feed's run."""
    return f"feed-{name}"


def feed_run(name: str, db_path: Path, log=CURRENT) -> Attachment | None:
    """Attach to feed `name`'s run of this database (the host feed-NAME, started if none answers:
    `--source NAME sync --only --fetch-only` under a host, no window). Its pass goes on while
    something holds it; let go, it stops at its next request. None: no answer."""
    return attach_or_start(feed_host(name), db_path, log=log)


def history_run(db_path: Path, log=CURRENT) -> Attachment | None:
    """Attach to the `history run` of this database (the host history, started if none answers):
    the closed months' copy, ended after the month in hand once let go."""
    return attach_or_start(HISTORY, db_path, log=log)


def attach_fetcher(db_path: Path, log=CURRENT) -> Attachment | None:
    """Attach to this database's fetcher (the host FETCHER), started if none answers."""
    return attach_or_start(FETCHER, db_path, log=log)


def wait_for_fetcher(held: Attachment, log=CURRENT, every: float = 2.0) -> None:
    """Wait here while the fetcher has something going on (its status says so). Ctrl+C lets it go."""
    try:
        time.sleep(every)  # its pass starts at its next tick
        while held.alive():
            status = held.ask(status=True)
            if not (isinstance(status, dict) and status.get("busy")):
                break
            time.sleep(every)
    except KeyboardInterrupt:
        held.detach()
        log("sync: the fetcher let go; its runs stop at their next request unless something else holds it")
        raise


def wait_for_requests(db_path: Path, ids: list[int], held: Attachment, log=CURRENT, every: float = 2.0) -> None:
    """Wait here until each request of `ids` has ended (done, failed or cancelled), reporting each."""
    from .storage import Store
    from .storage.requests import OPEN

    left = set(ids)
    try:
        while left and held.alive():
            with Store(db_path) as store:
                for rid in sorted(left):
                    r = store.request_get(rid)
                    if r is None or r["state"] not in OPEN:
                        left.discard(rid)
                        if r is not None:
                            log(f"sync: {r['symbol']}: {r['state']} ({r['detail'] or ''})")
            if left:
                time.sleep(every)
    except KeyboardInterrupt:
        held.detach()
        log("sync: the fetcher let go; the requests stay on its stack")
        raise
