"""The emitter (D23 §3.2, step 1): what `log("text")`, `log.warn(...)` and the bridges call, on any thread.

The caller:
- checks the source's threshold first: below it nothing is made, so a debug line costs nothing;
- makes the record, with its three times (logs.record_time), and puts it in the process's queue without waiting
  (Queue: 2,048 records or 2 MiB, 256 places kept for warn and above; when full, the oldest record of the lowest
  level goes, and is counted);
- catches everything but SystemExit and KeyboardInterrupt, and counts it as a drop;
- a thread-local guard drops (and counts) a record made while the same thread is already inside the emitter, so the
  `logging` bridge, the stdout capture and the echo cannot loop (an emitter's own console copy, caught by the stdout
  capture, is its echo: left out, not counted).

`current()` is the emitter of the innermost Terminal in the call (a contextvars variable the app sets around its calls
into a plugin), else the process's main one. `CURRENT` writes to `current()`: the libraries' `log=` default. Before
any frame starts the process's Terminal, an emitter behaves as `print` does today: it prints when stdout goes
somewhere, writes no file and reaches no one."""
from __future__ import annotations

import contextvars
import os
import sys
import threading
import time
import traceback
from collections import Counter, deque
from contextlib import contextmanager

from . import records

_guard = threading.local()
_current: contextvars.ContextVar = contextvars.ContextVar("liminal_log_current", default=None)
_trace: contextvars.ContextVar = contextvars.ContextVar("liminal_log_trace", default=None)
_STATE = None  # the process's Terminal once a frame started it (logbook.terminal_start): a logbook._State
_counts = Counter()  # drops counted before a Terminal started, or by the emitter itself: {reason: n}
_counts_lock = threading.Lock()


def state():
    return _STATE


def _set_state(value) -> None:
    global _STATE
    _STATE = value


def count(reason: str, level: str = "info", n: int = 1) -> None:
    """A record dropped by the emitter (never raises)."""
    try:
        st = _STATE
        if st is not None:
            st.queue.count(reason, level, n)
        else:
            with _counts_lock:
                _counts[reason] += n
    except Exception:  # noqa: BLE001
        pass


def _where(depth: int) -> str | None:
    try:
        f = sys._getframe(depth)
        return f"{os.path.basename(f.f_code.co_filename)}:{f.f_lineno}"
    except (ValueError, AttributeError):
        return None


def _printed(text: str) -> None:
    """`print` as it is today: to stdout when there is one (pythonw has none)."""
    out = sys.stdout
    if out is None:
        return
    try:
        print(text, file=out, flush=True)
    except (OSError, ValueError, UnicodeError):
        pass


class Emitter:
    """A source's emitter: callable as `log("text")` (info), with `.trace` `.debug` `.info` `.warn` `.error` `.fatal`
    (text, **fields), `.exception(text)` (error, with the exception being handled), `.bind(**fields)`, `.span(name)`
    and `.timed(label)`. `extras`: callables given the text too (a given `print`, a test's list), as `log=` callables
    were before D23; `echoed`: a console copy is made by the caller already (logs.Logger's), so the log thread does
    not echo it again."""

    liminal_emitter = True  # (how the shims and the frames tell an emitter from any callable)

    def __init__(self, source: str, *, app: str | None = None, kind: str = "app", target: str | None = None,
                 fields: dict | None = None, extras: tuple = (), echoed: bool = False):
        self.source = str(source)
        self.app = app
        self.kind = kind
        self.target = target
        self.fields = dict(fields or {})
        self.extras = tuple(e for e in extras if e is not None)
        self.echoed = echoed

    def __repr__(self) -> str:
        return f"<Emitter {self.source}{f' in {self.app}' if self.app else ''}>"

    # -- the calls ------------------------------------------------------------------------------------------------
    def __call__(self, *args, **kwargs) -> None:
        sep = kwargs.get("sep", " ")
        self._emit("info", args[0] if len(args) == 1 else (sep or " ").join(records.text_of(a) for a in args))

    def trace(self, text, **fields) -> None:
        self._emit("trace", text, fields)

    def debug(self, text, **fields) -> None:
        self._emit("debug", text, fields)

    def info(self, text, **fields) -> None:
        self._emit("info", text, fields)

    def warn(self, text, **fields) -> None:
        self._emit("warn", text, fields)

    warning = warn

    def error(self, text, **fields) -> None:
        self._emit("error", text, fields)

    def fatal(self, text, **fields) -> None:
        self._emit("fatal", text, fields)

    def exception(self, text, **fields) -> None:
        kind, value, tb = sys.exc_info()
        exc = "".join(traceback.format_exception(kind, value, tb)).rstrip() if kind is not None else None
        self._emit("error", text, fields, exc=exc)

    def log(self, level, text, **fields) -> None:
        """A record at `level` (ours, Python's name or number, mongod's)."""
        self._emit(records.level_of(level), text, fields)

    def bind(self, **fields) -> "Emitter":
        """The same source, these fields in each of its records."""
        return Emitter(self.source, app=self.app, kind=self.kind, target=self.target, fields={**self.fields, **fields},
                       extras=self.extras, echoed=self.echoed)

    def with_extras(self, *extras, echoed: bool | None = None) -> "Emitter":
        return Emitter(self.source, app=self.app, kind=self.kind, target=self.target, fields=self.fields,
                       extras=self.extras + tuple(extras), echoed=self.echoed if echoed is None else echoed)

    @contextmanager
    def span(self, name: str):
        """A child span of the trace in hand (a new trace when there is none), for the records made inside."""
        before = _trace.get()
        made = {"id": (before or {}).get("id") or os.urandom(16).hex(), "span": os.urandom(8).hex()}
        if before and before.get("span"):
            made["parent"] = before["span"]
        token = _trace.set(made)
        try:
            yield made
        finally:
            _trace.reset(token)

    def timed(self, label: str, clock=None):
        from ..logs import timed

        return timed(self, label, clock)

    # -- making the record ----------------------------------------------------------------------------------------
    def _emit(self, level: str, msg, fields: dict | None = None, exc: str | None = None, target: str | None = None,
              times: dict | None = None, depth: int = 3) -> None:
        try:
            g = _guard
            if getattr(g, "inside", False):
                if not getattr(g, "echo", False):
                    count("the emitter was entered again on its own thread", level)
                return
            g.inside = True
            try:
                st = _STATE
                if st is None or st.ended:
                    if not self.extras:
                        _printed(records.text_of(msg))
                elif records.NUMBERS[level] >= st.threshold(self.source):
                    from ..logs import record_time

                    rec = records.make(
                        self.source, level, msg, times=times or record_time(), target=target or self.target,
                        app=self.app, fields={**self.fields, **fields} if fields else (self.fields or None),
                        trace=_trace.get(), exc=exc,
                        src=_where(depth) if level != "info" and level != "trace" else None)
                    st.put(rec, echoed=self.echoed or bool(self.extras))
                else:
                    return
                if self.extras:
                    g.echo, before = True, getattr(g, "echo", False)
                    try:
                        for extra in self.extras:
                            try:
                                extra(msg)
                            except Exception:  # noqa: BLE001 - a given output that fails changes nothing
                                pass
                    finally:
                        g.echo = before
            finally:
                g.inside = False
        except (SystemExit, KeyboardInterrupt):
            raise
        except BaseException:  # noqa: BLE001 - never into the caller
            count("the emitter failed", level)

    # (the record path for bridges that bring their own time, level and fields: logging, the capture)
    def record(self, level, msg, *, fields=None, exc=None, target=None, times=None, src=None) -> None:
        try:
            g = _guard
            if getattr(g, "inside", False):
                if not getattr(g, "echo", False):
                    count("the emitter was entered again on its own thread", records.level_of(level))
                return
            g.inside = True
            try:
                st = _STATE
                lv = records.level_of(level)
                if st is None or st.ended or records.NUMBERS[lv] < st.threshold(self.source):
                    return
                from ..logs import record_time

                rec = records.make(self.source, lv, msg, times=times or record_time(), target=target or self.target,
                                   app=self.app, fields={**self.fields, **(fields or {})} or None,
                                   trace=_trace.get(), exc=exc, src=src)
                st.put(rec, echoed=self.echoed)
            finally:
                g.inside = False
        except (SystemExit, KeyboardInterrupt):
            raise
        except BaseException:  # noqa: BLE001
            count("the emitter failed", records.level_of(level))


@contextmanager
def echoing():
    """The calls inside are an emitter's own console copy: a record the stdout capture would make of them is left out,
    not counted."""
    g = _guard
    before = getattr(g, "echo", False)
    g.echo = True
    try:
        yield
    finally:
        g.echo = before


def inside() -> bool:
    return bool(getattr(_guard, "inside", False))


# -- the current Terminal ----------------------------------------------------------------------------------------------
DEFAULT = Emitter("liminal", kind="command")  # before a frame starts the Terminal: prints, as print does


def current() -> Emitter:
    """The emitter of the innermost Terminal in the call; else the process's main one (on a thread other than the
    main one, with `fields.thread`, the thread's name: §1.2, a thread a plugin starts itself lands under the main
    source); before any frame started the process's Terminal, one that prints."""
    got = _current.get()
    if got is not None and got is not CURRENT:
        return got
    st = _STATE
    if st is None or st.ended:
        return DEFAULT
    t = threading.current_thread()
    if t is threading.main_thread():
        return st.main
    cached = getattr(_guard, "bound", None)
    if cached is not None and cached[0] is st.main and cached[1] == t.name:
        return cached[2]
    em = st.main.bind(thread=t.name)
    _guard.bound = (st.main, t.name, em)
    return em


@contextmanager
def use(emitter: Emitter | None):
    """`emitter` is current() inside (an app around its calls into a plugin). CURRENT stands for the emitter current
    now (the T37 review's m3: never CURRENT itself, which would call itself)."""
    if emitter is CURRENT:
        emitter = current()
    if emitter is None or not getattr(emitter, "liminal_emitter", False):
        yield
        return
    token = _current.set(emitter)
    try:
        yield
    finally:
        _current.reset(token)


class _Current:
    """CURRENT: callable as `log("text")`, writing to current(); never None (the libraries' `log=` default)."""

    liminal_emitter = True

    def __call__(self, *args, **kwargs) -> None:
        current()(*args, **kwargs)

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return getattr(current(), name)

    def __repr__(self) -> str:
        return "logbook.CURRENT"

    def __bool__(self) -> bool:
        return True


CURRENT = _Current()


# -- the bounded queue -------------------------------------------------------------------------------------------------
def size_of(rec: dict) -> int:
    return 160 + len(rec.get("msg") or "") + len(rec.get("exc") or "") + (64 * len(rec.get("fields") or ()))


_FULL = {lv: ("the queue was full", lv) for lv in records.LEVELS}  # (made once: no tuple made under the lock)
_WARN = records.NUMBERS["warn"]


class Queue:
    """The process's queue: at most `most` records or `most_bytes`, `reserve` places kept for warn and above. Full:
    the oldest record of the lowest level goes, and is counted. `put` never waits.

    The T37 review's B1: the lock is re-entrant, and nothing under it makes a container object (the item is made before
    it, the drop keys are made once, the fresh `dropped` dict before it), so a GC pass under the lock is rare; when one
    runs a finalizer that logs (asyncio's "Task was destroyed but it is pending!"), the record re-enters on the same
    thread and takes the lock again instead of waiting on itself for good. One deque a level (each item numbered in
    arrival order), so the oldest of the lowest level is found at once and `take` merges the levels in order (m2: no
    scan of the whole queue under the lock)."""

    def __init__(self, most: int = 2048, most_bytes: int = 2 << 20, reserve: int = 256):
        self.most, self.most_bytes, self.reserve = int(most), int(most_bytes), int(reserve)
        self._levels: dict[str, deque] = {lv: deque() for lv in records.LEVELS}  # [order, record, size, echoed, low]
        self._order = 0
        self._len = 0
        self._low = 0  # records below warn
        self._bytes = 0
        self._lock = threading.RLock()
        self.wake = threading.Event()
        self.dropped: dict[tuple[str, str], int] = {}  # (reason, level) -> n, until the log thread takes them
        self.accepted = 0

    def __len__(self) -> int:
        return self._len

    def count(self, reason: str, level: str, n: int = 1) -> None:
        key = (reason, level)
        with self._lock:
            self.dropped[key] = self.dropped.get(key, 0) + n

    def put(self, rec: dict, echoed: bool = False) -> None:
        size = size_of(rec)
        level = rec["level"] if rec.get("level") in self._levels else "info"
        low = records.NUMBERS[level] < _WARN
        item = [0, rec, size, echoed, low]
        with self._lock:
            item[0] = self._order
            self._order += 1
            self._levels[level].append(item)
            self._len += 1
            self._low += low
            self._bytes += size
            self.accepted += 1
            self._trim()
        self.wake.set()

    def _drop_lowest(self, at_most: str | None = None) -> bool:
        for lv in records.LEVELS:
            if at_most is not None and records.NUMBERS[lv] > records.NUMBERS[at_most]:
                return False
            d = self._levels[lv]
            if d:
                item = d.popleft()
                self._len -= 1
                self._low -= item[4]
                self._bytes -= item[2]
                key = _FULL[lv]
                self.dropped[key] = self.dropped.get(key, 0) + 1
                return True
        return False

    def _trim(self) -> None:
        while True:
            over = self._len > self.most or self._bytes > self.most_bytes
            low_over = self._len > self.most - self.reserve and self._low > self.most - self.reserve
            if not (over or low_over):
                return
            if not self._drop_lowest(None if over else "info"):
                return

    def _oldest(self):
        """The level whose first record is the oldest. Each head read once, and an emptied deque passed over: a
        finalizer run here (a GC pass under the lock) may put a record whose trim empties a deque already looked at
        (the T37 verify: an IndexError ended the cycle, 1.116.2)."""
        best, first = None, None
        for d in self._levels.values():
            try:
                order = d[0][0]
            except IndexError:
                continue
            if first is None or order < first:
                best, first = d, order
        return best

    def take(self, most: int, most_bytes: int) -> tuple[list, dict]:
        """Up to `most` records or `most_bytes`, in order (each [record, size, echoed]), and the drops counted since
        the last take. A level emptied between finding it and taking from it (a finalizer's put trimmed it) is looked
        for again."""
        out, size, fresh = [], 0, {}
        with self._lock:
            while len(out) < most:
                d = self._oldest()
                if d is None:
                    break
                try:
                    if out and size + d[0][2] > most_bytes:
                        break
                    item = d.popleft()
                except IndexError:
                    continue
                self._len -= 1
                self._low -= item[4]
                self._bytes -= item[2]
                size += item[2]
                out.append(item)
            dropped, self.dropped = self.dropped, fresh
            if not self._len:
                self.wake.clear()
        return [item[1:4] for item in out], dropped


def monotonic_ns() -> int:
    return time.perf_counter_ns()
