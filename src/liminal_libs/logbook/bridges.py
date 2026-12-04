"""The bridges into records (D23 §3.6), installed by a process's first Terminal and taken out at its end.

- **Python's `logging`:** one handler on the root logger, marked `liminal_installed` (it replaces 1.115.0's, whatever
  other handlers the root has). The logger's name becomes the target, `levelno` the level (never the text),
  `exc_info` the `exc`, `extra`'s plain values the fields. A library's logger (any not named liminal*, plugin_*,
  __main__ or the root) passes at warn and above only. The root's level is lowered to the lowest threshold in the
  process, or logging would drop a record before the bridge saw it; never raised (a root set to DEBUG by a debug run
  stays so: the T37 review's m10). Warnings become `warn` records.
- **Uncaught exceptions** (sys.excepthook, threading.excepthook): an `error` record, the hook waiting up to 2 s for
  the log thread; the traceback still goes to a stderr that goes somewhere, in logs.line's form.
- **A windowless process's stdout and stderr** (Q18): set to line writers only when they go nowhere (None, or the
  null device: plugin nodes and hosts start so). Both become `info`; a traceback on stderr becomes `error`. A console a
  person reads is never taken over. They keep the file API a library may use (m6): `fileno()` (the replaced stream's,
  so faulthandler and a child's `stdout=sys.stdout` still reach the null device), `buffer`, `reconfigure`, `errors`.
  A write re-entered on the same thread (a finalizer that prints, run by a GC pass inside a write) is taken after the
  outer one, never waited on (the review's B1). Its lines are split under the writer's lock and their records put
  after it is let go, and the `logging` handler holds no lock of its own around `emit` (1.116.2): no thread waits for
  the queue's lock while holding a lock a finalizer under the queue's lock would wait for (the verify's two-thread B1).
- The copies on a stream that is a file (the excepthook's stderr copy) are masked as records are (the review's L1)."""
from __future__ import annotations

import io
import logging
import os
import stat
import sys
import threading

from . import emitter as emitter_
from . import records

_OURS = ("liminal", "plugin_", "__main__")
_PLAIN = (str, int, float, bool, type(None))
_STANDARD = set(vars(logging.LogRecord("x", 0, "x", 0, "x", None, None))) | {"message", "asctime", "taskName"}
_saved: dict = {}  # what install replaced: {"excepthook", "threadhook", "stdout", "stderr", "level", "warnings"}


def _level_number(level: str) -> int:
    return {"trace": 5, "debug": logging.DEBUG, "info": logging.INFO, "warn": logging.WARNING,
            "error": logging.ERROR, "fatal": logging.CRITICAL}[level]


class _NoLock:
    """The bridge handler's lock: none (1.116.2). `logging.Handler.handle` holds a handler's lock around `emit`, and
    `emit` here waits for the queue's lock: a thread holding the queue's lock whose finalizer logs through `logging`
    (a GC pass there) would wait for this lock while its holder waits for the queue's, for good (the T37 verify's
    two-thread B1). `emit` is thread-safe without it: all it shares is behind the queue's lock."""

    def acquire(self, *args, **kwargs) -> bool:  # noqa: ARG002
        return True

    def release(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> bool:
        return False

    def _at_fork_reinit(self) -> None:  # (logging remakes every handler's lock in a forked child)
        pass


class Handler(logging.Handler):
    """The `logging` module's records as ours. No lock of its own around `emit` (_NoLock)."""

    def __init__(self):
        super().__init__(logging.NOTSET)
        self.liminal_installed = True

    def createLock(self) -> None:
        self.lock = _NoLock()

    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno >= logging.WARNING or record.name.startswith(_OURS) or record.name == "root"

    def emit(self, record: logging.LogRecord) -> None:
        try:
            exc = None
            if record.exc_info:
                exc = logging.Formatter().formatException(record.exc_info)
            fields = {k: v for k, v in vars(record).items() if k not in _STANDARD and isinstance(v, _PLAIN)
                      and not k.startswith("_")}
            level = records.level_of(record.levelno)
            src = f"{record.filename}:{record.lineno}" if level != "info" and level != "trace" else None
            emitter_.current().record(level, record.getMessage(), fields=fields or None, exc=exc, target=record.name,
                                      src=src)
        except Exception:  # noqa: BLE001 - a record that cannot be made is dropped, as logging does
            emitter_.count("a logging record could not be made", "info")


def goes_nowhere(stream) -> bool:
    """Whether a standard stream goes nowhere: None (pythonw), or the null device (a character device that is no
    terminal)."""
    if stream is None:
        return True
    try:
        fd = stream.fileno()
    except (AttributeError, ValueError, OSError, io.UnsupportedOperation):
        return False
    try:
        if not stat.S_ISCHR(os.fstat(fd).st_mode):
            return False
    except OSError:
        return False
    if os.name == "nt":  # (Windows calls NUL a terminal too: a console is a character device that has a console mode)
        return not _console_mode(fd)
    try:
        return not os.isatty(fd)
    except OSError:
        return False


def _console_mode(fd: int) -> bool:
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetConsoleMode.restype = wintypes.BOOL
        mode = wintypes.DWORD()
        return bool(k32.GetConsoleMode(msvcrt.get_osfhandle(fd), ctypes.byref(mode)))
    except (OSError, ImportError, AttributeError, ValueError):
        return True  # (cannot tell: never take a console over)


class _Buffer(io.RawIOBase):
    """A LineWriter's `buffer`: bytes decoded (UTF-8, replaced) and written through its line splitter."""

    def __init__(self, owner: "LineWriter"):
        super().__init__()
        self._owner = owner

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:
        try:
            self._owner.write(bytes(data).decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            pass
        return len(data)

    def fileno(self) -> int:
        return self._owner.fileno()


class LineWriter(io.TextIOBase):
    """A windowless process's stdout or stderr: each line a record of the current Terminal (target `stdout` or
    `stderr`); on stderr a traceback (from `Traceback (most recent call last):` to its exception's line) one `error`
    record. An emitter's own console copy written here is its echo, left out. `replaced`: the stream it stands for
    (None under pythonw), whose descriptor `fileno()` gives."""

    MOST = 16 * 1024

    def __init__(self, name: str, replaced=None):
        super().__init__()
        self.name = name
        self._buf = ""
        self._tb: list[str] | None = None
        self._lock = threading.RLock()
        self._here = threading.local()  # (this thread is inside a write: a write re-entered is queued in _late)
        self._late: list[str] = []
        self._made: list[tuple] = []  # (level, msg, exc) of the lines split under the lock, put after it is let go
        self._replaced = replaced
        self.buffer = _Buffer(self)

    @property
    def encoding(self):  # noqa: D401 - io's attribute
        return "utf-8"

    @property
    def errors(self):  # noqa: D401 - io's attribute
        return "replace"

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        """The replaced stream's descriptor (the null device): faulthandler and a child's output reach it as before."""
        if self._replaced is None:
            raise io.UnsupportedOperation("fileno")
        return self._replaced.fileno()

    def reconfigure(self, *args, **kwargs) -> None:  # noqa: ARG002 - accepted and left as it is
        return None

    def write(self, text) -> int:
        n = 0
        try:
            text = text if isinstance(text, str) else str(text)
            n = len(text)
            g = emitter_._guard
            if getattr(g, "echo", False):
                return n
            if getattr(g, "inside", False):
                emitter_.count("the emitter was entered again on its own thread", "info")
                return n
            if getattr(self._here, "on", False):
                self._late.append(text)  # (re-entered on this thread: taken by the outer write, never waited on)
                return n
            self._here.on = True
            try:
                while True:
                    self._split(text)
                    text = ""
                    if not self._late:
                        break
            finally:
                self._here.on = False
        except Exception:  # noqa: BLE001 - a print never fails for its log
            pass
        return n

    def _split(self, text: str) -> None:
        """The lines split under the lock, their records made and put after it is let go (1.116.2): a thread holding
        the queue's lock whose finalizer prints (the log thread in `take`) never waits for a writer that waits for the
        queue's lock (the T37 verify's two-thread B1)."""
        with self._lock:
            self._take(text)
            while self._late:
                self._take(self._late.pop(0))
            made, self._made = self._made, []
        for level, msg, exc in made:
            emitter_.current().record(level, msg, exc=exc, target=self.name)

    def _take(self, text: str) -> None:
        self._buf += text
        if len(self._buf) > self.MOST:
            self._buf, rest = "", self._buf
            self._line(rest)
        while "\n" in self._buf:
            one, self._buf = self._buf.split("\n", 1)
            self._line(one.rstrip("\r"))

    def _line(self, one: str) -> None:
        if self.name == "stderr":
            if self._tb is None and one.startswith("Traceback (most recent call last):"):
                self._tb = [one]
                return
            if self._tb is not None:
                self._tb.append(one)
                ended = bool(one.strip()) and one[:1] not in (" ", "\t")
                if not ended and sum(len(x) for x in self._tb) <= self.MOST:
                    return
                block, self._tb = self._tb, None
                self._made.append(("error", block[-1], "\n".join(block)))
                return
        if one.strip():
            self._made.append(("info", one, None))

    def flush(self) -> None:
        if getattr(self._here, "on", False):
            return
        with self._lock:
            if self._tb:
                block, self._tb = self._tb, None
                self._made.append(("error", block[-1], "\n".join(block)))
            if self._buf.strip():
                rest, self._buf = self._buf, ""
                self._made.append(("info", rest, None))
            made, self._made = self._made, []
        for level, msg, exc in made:  # (put after the lock is let go, as a write's)
            emitter_.current().record(level, msg, exc=exc, target=self.name)


def _said(kind, value, tb, where: str = "") -> None:
    import traceback

    words = f"uncaught {kind.__name__}{where}"
    exc = "".join(traceback.format_exception(kind, value, tb)).rstrip()
    st = emitter_.state()
    em = st.main if st is not None else emitter_.current()
    em.record("error", f"{words}: {records.text_of(value)}", exc=exc, target="excepthook")
    err = _saved.get("stderr", sys.stderr)
    if err is not None and not isinstance(err, LineWriter) and not goes_nowhere(err):
        try:
            from ..logs import line
            from . import redact

            text = f"{words}:\n{exc}"
            if not _is_tty(err):
                text = redact.text(text)  # (a stream that is a file keeps what it is given: masked as a record is)
            err.write(line(em.source, text) + "\n")
            err.flush()
        except (OSError, ValueError, AttributeError):
            pass
    from . import flush

    flush(2.0)


def _is_tty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _main_hook(kind, value, tb) -> None:
    if issubclass(kind, KeyboardInterrupt):
        sys.__excepthook__(kind, value, tb)
        return
    _said(kind, value, tb)


def _thread_hook(args) -> None:
    if args.exc_type is SystemExit:
        return
    name = getattr(args.thread, "name", "") if args.thread is not None else ""
    _said(args.exc_type, args.exc_value, args.exc_traceback, f" in thread {name}" if name else "")


def _lowered(ours: int) -> int:
    """The root's level: ours, or the level it had before the bridge when that is lower (never raised: m10)."""
    before = _saved.get("level")
    if isinstance(before, int) and before != logging.NOTSET:
        return min(before, ours)
    return ours


def relevel(s) -> None:
    root = logging.getLogger()
    if any(getattr(h, "liminal_installed", False) and isinstance(h, Handler) for h in root.handlers):
        root.setLevel(_lowered(_level_number(s.lowest())))


def install(st, capture=goes_nowhere) -> None:
    """The bridges, for the Terminal `st`: logging's handler (1.115.0's and any earlier one of ours taken out), the
    root's level, warnings, the two excepthooks, and the windowless capture where a stream goes nowhere."""
    root = logging.getLogger()
    for old in [h for h in root.handlers if getattr(h, "liminal_installed", False)]:
        root.removeHandler(old)
    _saved.setdefault("level", root.level)
    root.addHandler(Handler())
    root.setLevel(_lowered(_level_number(st.settings.lowest())))
    logging.captureWarnings(True)
    _saved.setdefault("excepthook", sys.excepthook)
    _saved.setdefault("threadhook", threading.excepthook)
    sys.excepthook = _main_hook
    threading.excepthook = _thread_hook
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        _saved.setdefault(name, stream)
        if not isinstance(stream, LineWriter) and capture(stream):
            setattr(sys, name, LineWriter(name, stream))


def uninstall(st=None) -> None:  # noqa: ARG001
    root = logging.getLogger()
    for old in [h for h in root.handlers if isinstance(h, Handler)]:
        root.removeHandler(old)
    if "level" in _saved:
        root.setLevel(_saved.pop("level"))
    if sys.excepthook is _main_hook:
        sys.excepthook = _saved.get("excepthook") or sys.__excepthook__
    if threading.excepthook is _thread_hook:
        threading.excepthook = _saved.get("threadhook") or threading.__excepthook__
    _saved.pop("excepthook", None)
    _saved.pop("threadhook", None)
    for name in ("stdout", "stderr"):
        now = getattr(sys, name)
        if isinstance(now, LineWriter):
            try:
                now.flush()
            except Exception:  # noqa: BLE001
                pass
            setattr(sys, name, _saved.get(name))
        _saved.pop(name, None)
