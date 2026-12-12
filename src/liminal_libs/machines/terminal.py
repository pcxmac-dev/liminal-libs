"""An interactive terminal into a machine for the platform's page (the user, 2026-11-07: "the plugin also allows for a user
to login through a terminal in to the environment"): a process (a login shell in a WSL distribution of Liminal's own,
given a terminal inside Linux by `script`) whose output is kept for the page to read from an offset, and the keys the page
sends written to it. `Job` output (an install, a package update) uses the same reading. Windowless; the last MAX_KEPT
characters are kept."""
from __future__ import annotations

import codecs
import os
import subprocess
import threading
import time
from collections.abc import Callable
from typing import Protocol

from .. import deployment
from ..child_env import inherited, require_desktop

MAX_KEPT = 256 * 1024


def _seconds(timeout: float | None) -> float | None:
    """A wait's seconds as threading takes them: None stays None (no end); a number is held between 0 and
    threading.TIMEOUT_MAX (a longer one would raise there, OverflowError), and one that is no number (NaN) is 0."""
    if timeout is None:
        return None
    seconds = float(timeout)
    if seconds != seconds:
        return 0.0
    return min(max(0.0, seconds), threading.TIMEOUT_MAX)


class Cancelled(Exception):
    """Work stopped because its user cancelled it (a job's Cancel): nothing went wrong, and what was asked for was
    not finished."""


class Output:
    """Text that grows (a terminal's, a job's), read from an offset: what a page has not seen yet. A job's work may
    be cancelled through it (1.62.0): `cancel()` sets a flag the work looks at (`cancelled`) between its steps."""

    def __init__(self, max_kept: int = MAX_KEPT):
        self.max_kept = max_kept
        self._text = ""
        self._base = 0  # the offset of the first character kept
        self._lock = threading.Lock()
        self._grew = threading.Condition(self._lock)  # told of every write, of the end, and of a cancel
        self.finished = False
        self._cancelled = False
        self._discarded = False
        self._claimed = False

    def _claim(self) -> None:
        """A buffer belongs to just one terminal or job, even after it leaves the registry."""
        with self._lock:
            if self._claimed:
                raise ValueError("each terminal and job needs its own output")
            self._claimed = True

    def write(self, text: str) -> None:
        if not text:
            return
        with self._lock:
            if self._discarded:
                return
            self._text += text
            over = len(self._text) - self.max_kept
            if over > 0:
                self._text = self._text[over:]
                self._base += over
            self._grew.notify_all()

    def finish(self) -> None:
        """No more text will come (the process ended): whoever waits is told now."""
        with self._lock:
            self.finished = True
            self._grew.notify_all()

    def cancel(self) -> None:
        """The work writing here is asked to stop: the flag is set for it to see, and whoever waits is told now.
        Asking twice, or after the end, changes nothing."""
        with self._lock:
            self._cancelled = True
            self._grew.notify_all()

    def discard(self) -> None:
        """Sign-out. Release waiting readers, erase kept text and ignore late writes."""
        with self._grew:
            self._cancelled = self.finished = self._discarded = True
            self._text, self._base = "", 0
            self._grew.notify_all()

    @property
    def cancelled(self) -> bool:
        """Whether a cancel was asked: the work looks at it between its steps and stops by itself (Cancelled)."""
        with self._lock:
            return self._cancelled

    def wait_cancelled(self, timeout: float | None) -> bool:
        """Until a cancel is asked or `timeout` seconds pass (None: until a cancel, however long that is): whether
        one was. A wait the work may take between two tries, ended at once by a cancel; a wait longer than threading
        can take (threading.TIMEOUT_MAX: 49 days on Windows) is held to that."""
        with self._grew:
            self._grew.wait_for(lambda: self._cancelled, timeout=_seconds(timeout))
            return self._cancelled

    def wait(self, since: int, timeout: float | None) -> bool:
        """Until there is text after `since`, the end, or `timeout` seconds (held as wait_cancelled holds them):
        whether there is text (a page's read held until there is something to show: its echo at once, one read at a
        time)."""
        with self._grew:
            self._grew.wait_for(lambda: self._base + len(self._text) > since or self.finished,
                                timeout=_seconds(timeout))
            return self._base + len(self._text) > since

    def __call__(self, line: str) -> None:  # a log line (a setup's step)
        self.write(f"{line}\n")

    @property
    def end(self) -> int:
        with self._lock:
            return self._base + len(self._text)

    def read(self, since: int = 0) -> tuple[str, int, int]:
        """(the text after `since`, where it starts, where it ends); from the oldest kept when `since` is older."""
        with self._lock:
            start = max(int(since), self._base)
            return self._text[start - self._base:], start, self._base + len(self._text)

    @property
    def text(self) -> str:
        with self._lock:
            return self._text


class Pty:
    """A process with its standard input and output (and errors) for a page: `read(since)`, `write(keys)`, `close()`.
    Named Terminal until liminal-libs 1.116.0, when D23's base took that name (liminal_libs.terminal.Terminal):
    `Terminal` stays an alias here for one release (Q17)."""

    def __init__(self, argv: list[str], popen=None, title: str = "", *, is_admin: bool = False):
        require_desktop()
        if deployment.serving() and is_admin is not True:
            raise PermissionError("the platform terminal requires an admin")
        self.argv = list(argv)
        self.title = title
        self.started = time.time()
        self.seen = time.monotonic()  # the last time the page read it: an unread terminal is closed (Platform)
        self.output = Output()
        # Only the allowlist plus WSL's fixed encoding switch.
        env = dict(inherited(), WSL_UTF8="1")
        self.proc = (popen or subprocess.Popen)(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                                bufsize=0, env=env, **_no_window())
        self._reader = threading.Thread(target=self._read, daemon=True, name="terminal")
        self._reader.start()

    def _read(self) -> None:
        decode = codecs.getincrementaldecoder("utf-8")("replace")
        while True:
            try:
                chunk = self.proc.stdout.read(4096)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            self.output.write(decode.decode(chunk))
        self.output.write(decode.decode(b"", final=True))
        self.output.finish()

    @property
    def alive(self) -> bool:
        return self.proc.poll() is None

    def read(self, since: int = 0, wait: float = 0.0) -> dict:
        """What it printed after `since`; with `wait`, held until there is some (or the end, or so many seconds)."""
        require_desktop()
        self.seen = time.monotonic()
        if wait > 0 and self.alive:
            self.output.wait(since, wait)
            self.seen = time.monotonic()
        require_desktop()
        text, start, end = self.output.read(since)
        return {"text": text, "from": start, "offset": end, "alive": self.alive, "title": self.title}

    def write(self, data: str) -> None:
        """Keys typed on the page, as the terminal sends them (Enter as \\r, the arrows as escape sequences)."""
        require_desktop()
        if self.output.cancelled or not self.alive:
            raise OSError("the terminal has ended")
        self.proc.stdin.write(data.encode("utf-8"))
        self.proc.stdin.flush()

    def close(self) -> bool:
        """The terminal let go (1.88.4, "all shutdowns need to be clean"): its shell's input closed (it ends there, as
        at an exit typed), then, if it has not, asked to end (proctree.ask_end); one still running is left, never
        killed. Whether it ended."""
        if not self.alive:
            return True
        from .. import proctree

        try:
            self.proc.stdin.close()
        except (OSError, ValueError, AttributeError):
            pass
        try:
            self.proc.wait(timeout=2)
        except Exception:  # noqa: BLE001 - still running: asked
            pass
        if not self.alive:
            return True
        return proctree.ask_end(self.proc, 5)


def _no_window() -> dict:
    return {"creationflags": 0x08000000} if os.name == "nt" else {}


Terminal = Pty  # (1.116.0: the old name, for one release; liminal_libs.terminal.Terminal is D23's base)


class Job(Protocol):
    """The parts of Platform's Setup needed for ownership and graceful shutdown."""
    output: Output
    thread: threading.Thread
    running: bool

    def cancel(self) -> bool: ...


class WorkRegistry:
    """One per app. Only the server binds a request, sweeps or ends sessions.

    Use canonical, authenticated user IDs from Login. A name from the request
    can select a resource, never the caller or the admin proof.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: dict[str, object] = {}
        self._terms: dict[tuple[str, str], Pty] = {}
        self._jobs: dict[tuple[str, str], Job] = {}

    def for_user(self, user: str, *, is_admin: bool = False, owner: str | None = None) -> UserWork:
        owner = user if owner is None else owner
        if not all(isinstance(u, str) and u.strip() for u in (user, owner)):
            raise PermissionError("a signed-in user is required")
        if user != owner and is_admin is not True:
            raise PermissionError("another user's work requires explicit admin access")
        with self._lock:
            sessions = {u: self._sessions.setdefault(u, object()) for u in (user, owner)}
        return UserWork(self, owner, sessions, is_admin is True)

    def sign_out(self, user: str) -> None:
        """Called by Login on every session end, including expiry. Revoke before closing."""
        with self._lock:
            self._sessions.pop(user, None)
            terms = [self._terms.pop(k) for k in list(self._terms) if k[0] == user]
            jobs = [self._jobs.pop(k) for k in list(self._jobs) if k[0] == user]
            for term in terms:
                term.output.discard()
            for job in jobs:
                job.output.cancel()
        # No waiting on a process or its worker with the registry locked.
        failed = 0
        for job in jobs:
            try:
                job.cancel()
            except Exception:
                failed += 1
            finally:
                job.output.discard()
        for term in terms:
            try:
                if term.close() is False:
                    failed += 1
            except Exception:
                failed += 1
        if failed:
            raise RuntimeError(f"{failed} terminal or job closures failed")

    def close_idle(self, now: float, idle: float) -> None:
        with self._lock:
            gone = [key for key, t in self._terms.items() if not t.alive or now - t.seen > idle]
            terms = [self._terms.pop(key) for key in gone]
        for term in terms:
            term.close()

    def shutdown(self) -> None:
        """The app has stopped accepting requests. Revoke all remaining work."""
        with self._lock:
            users = list(self._sessions)
        failed = False
        for user in users:
            try:
                self.sign_out(user)
            except RuntimeError:
                failed = True
        if failed:
            raise RuntimeError("some terminals or jobs did not close cleanly")


class UserWork:
    """A request's access to one user's terminals and jobs, invalidated at sign-out."""

    def __init__(self, registry: WorkRegistry, owner: str, sessions: dict, admin: bool):
        self._registry, self._owner, self._sessions, self._admin = registry, owner, sessions, admin

    def _key(self, name: str, *, terminal: bool = False) -> tuple[str, str]:
        # Always under the registry lock. A re-login cannot revive an old request.
        if any(self._registry._sessions.get(u) is not s for u, s in self._sessions.items()):
            raise PermissionError("session ended")
        if terminal:
            require_desktop()
            if not self._admin:
                raise PermissionError("the platform terminal requires an admin")
        return self._owner, name

    def open_terminal(self, name: str, argv: list[str], title: str = "", *, factory=None, keep=MAX_KEPT) -> dict:
        registry = self._registry
        with registry._lock:
            key = self._key(name, terminal=True)
            old = registry._terms.get(key)
            if old is not None and old.alive and old.argv == argv:
                return old.read(max(0, old.output.end - keep))
            term = factory(argv, title) if factory else Pty(argv, title=title, is_admin=True)
            term.output._claim()
            registry._terms[key] = term
        if old is not None:
            old.close()
        return self.read(name)

    def read(self, name: str, since: int = 0, wait: float = 0.0) -> dict:
        registry = self._registry
        with registry._lock:
            term = registry._terms[self._key(name, terminal=True)]
        result = term.read(since, wait)
        with registry._lock:
            if registry._terms.get(self._key(name, terminal=True)) is not term:
                raise PermissionError("terminal closed")
        return result

    def write(self, name: str, data: str) -> None:
        with self._registry._lock:
            term = self._registry._terms[self._key(name, terminal=True)]
        term.write(data)

    def close_terminal(self, name: str) -> bool:
        with self._registry._lock:
            term = self._registry._terms.pop(self._key(name, terminal=True), None)
        if term is None:
            return False
        term.close()
        return True

    def job(self, name: str, *, since: int = 0, wait: float = 0) -> Job | None:
        """For the server's describe or cancel call. Check again after a poll, before handing back any result."""
        with self._registry._lock:
            job = self._registry._jobs.get(self._key(name))
        if job is not None and wait > 0:
            job.output.wait(since, wait)
            with self._registry._lock:
                if self._registry._jobs.get(self._key(name)) is not job:
                    return None
        return job

    def start_job(self, name: str, job: Job) -> Callable[[], None]:
        """Start a fresh job atomically. Return a rollback for an immediate hook refusal."""
        registry = self._registry
        with registry._lock:
            key = self._key(name)
            previous = registry._jobs.get(key)
            if previous is not None and previous.running:
                raise RuntimeError("the job is busy")
            job.output._claim()
            job.thread.start()
            registry._jobs[key] = job

        def rollback() -> None:
            with registry._lock:
                if registry._jobs.get(self._key(name)) is job:
                    if previous is None:
                        del registry._jobs[key]
                    else:
                        registry._jobs[key] = previous

        return rollback
