"""The log every program of Liminal writes: logs/liminal.log beside the database, rotated.

Every line starts with one form (the user, 2026-12-04: "Make sure timestamps on all logs for performance review"):
ISO 8601 local time with microseconds and the UTC offset, then the writing process's id and its source in brackets,
e.g. ``2026-12-04T00:49:16.123456-08:00 [pid 1234 integrator] fetcher: pass: 812.4 ms``. A message's further lines are
indented by two spaces, so a traceback or a child's text never reads as a line of its own. `timed` measures a slow
step (`label: 123.4 ms`); `parse` reads both this form and the older one (seconds, no offset, no pid)."""
from __future__ import annotations

import functools
import json
import logging
import os
import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, NamedTuple

LOG_MAX_BYTES = 20 * 1024 * 1024  # a log file is moved to a new dated name past this (`move_aside`)
LOG_KEEP = 5  # (1.115.1: caps nothing; every moved file is kept. The name stays: liminal-charts imports it)
SOURCE_VAR = "LIMINAL_LOG_SOURCE"  # a process's source name when its Logger is given none
INDENT = "  "  # a message's further lines

# a stamp: date, time, an optional fraction (up to nanoseconds: Docker's, kubectl's) and an optional offset or Z
_STAMP = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?"
STAMPED = re.compile(rf"^{_STAMP}(?=[ \t]|$)")  # a line that already starts with a stamp (any form)
# a line in our own form, as far as its pid's word: a stamp with microseconds and an offset, then `[pid ` (only this
# form is left unprefixed in a child's log; a child's own stamp of any other form gets ours before it)
OURS = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d \[pid ")
OURS_LENGTH = len("2026-12-04T00:49:16.123456-08:00 [pid ")  # the bytes OURS needs to decide
_NEW = re.compile(rf"^({_STAMP}) \[pid (\d+) ([^\]]*)\](?: (.*))?$", re.S)
_ANY = re.compile(rf"^({_STAMP})(?: (.*))?$", re.S)


def stamp(now: datetime | None = None) -> str:
    """The time now (or `now`) in the logs' form: local, microseconds, with its UTC offset."""
    when = now if now is not None else datetime.now()
    return when.astimezone().isoformat(timespec="microseconds")


def prefix(source: str, pid: int | None = None, now: datetime | None = None) -> str:
    """A line's start: `<stamp> [pid N source]` (this process's id unless `pid` is given)."""
    return f"{stamp(now)} [pid {os.getpid() if pid is None else int(pid)} {source}]"


def line(source: str, msg: str, pid: int | None = None, now: datetime | None = None) -> str:
    """`msg` as a log's text: one prefixed line, its further lines indented by two spaces (no line feed at its end)."""
    first, *rest = str(msg).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join([f"{prefix(source, pid, now)} {first}", *(INDENT + more for more in rest)])


class Logger:
    """Print and append to a log file next to the database, rotated at LOG_MAX_BYTES. Each line starts with the
    standard prefix (`stamp`, the pid, `source`), on the console as in the file. `source`: given, else the
    LIMINAL_LOG_SOURCE variable, else the file's name (liminal, platform, login)."""

    def __init__(self, path: Path | None, source: str | None = None):
        self.source = source or os.environ.get(SOURCE_VAR) or (Path(path).stem if path else "liminal")
        if path and _another_systems(path):
            # beside a database on another system's drive (the suite inside WSL on Windows' data): a file of this
            # system's own, logs/liminal-linux.log, so two systems never append to one file
            path = path.with_name(f"{path.stem}-{_system()}{path.suffix}")
        self.path = path
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, msg: str) -> None:
        self.write(msg)

    def write(self, msg: str, console: bool = True) -> None:
        """`msg` as one stamped entry: printed (unless `console` is False) and appended to the file."""
        text = line(self.source, msg)
        if console:
            try:
                print(text, flush=True)
            except (OSError, ValueError, UnicodeError):
                pass  # no console (pythonw), or a closed one: the file still gets it
        if self.path:
            self._rotate()
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(text + "\n")
            except OSError:
                pass

    def _rotate(self) -> None:
        """Past LOG_MAX_BYTES, the file moved to a new dated name (`move_aside`: never over another file, never cut).
        One that cannot be moved now (another process rotated it a moment ago, or holds it open) is written on, and
        tried again at the next line."""
        try:
            if self.path.stat().st_size < LOG_MAX_BYTES:
                return
        except OSError:
            return  # not there yet: write on
        move_aside(self.path)


# -- moving a full log aside (1.115.1, T47: "Keep all logs until an agent analyzes them") -----------------------------
# A full log moves to `<stem>.<its end, UTC>.<suffix>` (liminal.log -> liminal.20261204T091530.123456Z.log) by a rename
# that never replaces a file; nothing here removes, replaces or cuts a log. The names before 1.115.1 (liminal.log.1 to
# .5, x.log.1) are left as they are, and read as older than every dated one.
MOVED_STAMP = "%Y%m%dT%H%M%S.%fZ"  # a moved file's end time in its name: UTC, microseconds (sorts as it reads)
_MOVED_TIME = r"\d{8}T\d{6}\.\d{6}Z"


def moved_name(path: Path | str, at: datetime | None = None, n: int = 0) -> Path:
    """The name `path` moves to when it ends at `at` (now): `<stem>.<UTC stamp>[-n].<suffix>`, beside it."""
    path = Path(path)
    when_ = (at or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime(MOVED_STAMP)
    return path.with_name(f"{path.stem}.{when_}{f'-{n}' if n else ''}{path.suffix}")


def _rename_new(source: Path, target: Path) -> None:
    """`source` renamed to `target`, which must not exist yet (FileExistsError when it does): never a replacement.
    Windows' rename never replaces; elsewhere a hard link and then the old name's removal (the bytes stay under the
    new name), or, on a file system without hard links, a rename after a look."""
    if os.name == "nt":
        os.rename(source, target)
        return
    try:
        os.link(source, target)
    except FileExistsError:
        raise
    except OSError as e:
        import errno

        if e.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS, errno.EXDEV, errno.EMLINK,
                           errno.EACCES):
            raise
        if os.path.lexists(target):
            raise FileExistsError(target) from None
        os.rename(source, target)
        return
    os.unlink(source)


def move_aside(path: Path | str, at: datetime | None = None) -> Path | None:
    """`path` moved to its new dated name (`moved_name`), never over another file: a name already taken gets `-1`,
    `-2`, ... The new path; None when it could not be moved (not there: another process moved it a moment ago; held
    open: tried again later by its writer). Never raises, never removes, replaces or cuts."""
    path = Path(path)
    at = at or datetime.now(timezone.utc)
    for n in range(100):
        target = moved_name(path, at, n)
        try:
            _rename_new(path, target)
            return target
        except FileExistsError:
            continue
        except OSError:
            return None
    return None


def rotated(path: Path | str) -> list[Path]:
    """The files `path` was moved to, newest first: its dated ones (1.115.1) by their end time, then the numbered ones
    of before (`<name>.1` newest), which are older than every dated one."""
    path = Path(path)
    dated = re.compile(rf"^{re.escape(path.stem)}\.({_MOVED_TIME})(?:-(\d+))?{re.escape(path.suffix)}$")
    numbered = re.compile(rf"^{re.escape(path.name)}\.(\d+)$")
    found_dated, found_numbered = [], []
    try:
        names = os.listdir(path.parent)
    except OSError:
        return []
    for name in names:
        if m := dated.match(name):
            found_dated.append(((m.group(1), int(m.group(2) or 0)), path.with_name(name)))
        elif m := numbered.match(name):
            found_numbered.append((int(m.group(1)), path.with_name(name)))
    return ([p for _, p in sorted(found_dated, key=lambda kv: kv[0], reverse=True)]
            + [p for _, p in sorted(found_numbered, key=lambda kv: kv[0])])


def files_of(path: Path | str) -> list[Path]:
    """A log and every file it was moved to, newest first (the log itself first, when it is there)."""
    path = Path(path)
    return ([path] if path.exists() else []) + rotated(path)


def tail(path: Path | str, lines: int = 200, most_bytes: int = 64 * 1024) -> list[str]:
    """A log's last `lines` lines, the oldest first, read from the ends of its files (at most `most_bytes` of each):
    from the newest moved file too when the log itself was moved a moment ago. A line a read began inside is left
    out."""
    want, out = max(0, int(lines)), []
    for file in files_of(path):
        if len(out) >= want:
            break
        try:
            with open(file, "rb") as f:
                size = f.seek(0, os.SEEK_END)
                f.seek(max(0, size - most_bytes))
                data = f.read().decode("utf-8", errors="replace")
        except OSError:
            continue
        got = data.splitlines()
        if size > most_bytes:
            got = got[1:]
        out = got[-(want - len(out)):] + out if want > len(out) else out
    return out


def _another_systems(path: Path) -> bool:
    from . import mounts

    return mounts.foreign(path)


def _system() -> str:
    return "windows" if sys.platform == "win32" else "macos" if sys.platform == "darwin" else "linux"


def log_to(db_path: Path | str, source: str | None = None) -> Logger:
    """The log of the database at `db_path` (logs/liminal.log beside it), its lines from `source`."""
    return Logger(Path(db_path).parent / "logs" / "liminal.log", source=source)


def console(source: str) -> Logger:
    """A log printed only (no file), its lines stamped: a stamped stand-in for `print` as a default."""
    return Logger(None, source=source)


# -- timing ------------------------------------------------------------------------------------------------------------
class timed:
    """A slow step measured with time.perf_counter: `with timed(log, "derive"):` or `@timed(log, "derive")` logs
    `derive: 123.4 ms`, or `derive: failed after 123.4 ms (TypeError)` when the step raises (raised on). Used once
    per step, never per row. `log` None: measured, not logged (`ms` holds it). `clock` stands in for perf_counter."""

    def __init__(self, log: Callable[[str], object] | None, label: str, clock: Callable[[], float] | None = None):
        self.log, self.label = log, label
        self.clock = clock or time.perf_counter
        self.ms: float | None = None
        self._began = 0.0

    def __enter__(self) -> "timed":
        self._began = self.clock()
        return self

    def __exit__(self, kind, value, tb) -> bool:
        self.ms = (self.clock() - self._began) * 1000.0
        if self.log is not None:
            words = (f"{self.label}: {self.ms:.1f} ms" if kind is None
                     else f"{self.label}: failed after {self.ms:.1f} ms ({kind.__name__})")
            try:
                self.log(words)
            except Exception:  # noqa: BLE001 - a log that fails never changes the step's outcome
                pass
        return False

    def __call__(self, fn: Callable) -> Callable:
        @functools.wraps(fn)
        def run(*args, **kwargs):
            with timed(self.log, self.label, self.clock):
                return fn(*args, **kwargs)

        return run


# -- reading -----------------------------------------------------------------------------------------------------------
class Entry(NamedTuple):
    """A log line read: its time (aware; None when it has none), the writer's pid and source (None in the older
    form), and its text."""

    at: datetime | None
    pid: int | None
    source: str | None
    text: str


def when(text: str) -> datetime | None:
    """A stamp read as an aware time: an offset or Z kept; none (the older form) taken as this machine's local time;
    fractions past microseconds (Docker's nanoseconds) cut. None when it is not a stamp."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:[.,](\d{1,9}))?(Z|[+-]\d\d:?\d\d)?", text.strip())
    if not m:
        return None
    try:
        at = datetime.fromisoformat(m.group(1))
        if m.group(2):
            at = at.replace(microsecond=int(m.group(2)[:6].ljust(6, "0")))
        zone = m.group(3)
        if zone is None:
            try:
                return at.astimezone()  # naive: this machine's local time
            except (OSError, OverflowError, ValueError):  # before 1970 on Windows, year 1 or 9999: read as UTC
                return at.replace(tzinfo=timezone.utc)
        if zone == "Z":
            return at.replace(tzinfo=timezone.utc)
        sign = -1 if zone[0] == "-" else 1
        digits = zone[1:].replace(":", "")
        return at.replace(tzinfo=timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))))
    except (OverflowError, ValueError):  # an offset of 24 hours or more, a date out of range
        return None


def parse(text: str) -> Entry | None:
    """See _parse; never raises (a line that cannot be read is an Entry with no time)."""
    try:
        return _parse(text)
    except Exception:  # noqa: BLE001 - a reader of logs never stops at one odd line
        return Entry(None, None, None, str(text).rstrip("\r\n"))


def _parse(text: str) -> Entry | None:
    """A log line read, in any form the logs have held: the standard one (`stamp [pid N source] text`), the older one
    (`2026-12-04T00:49:16 text`: seconds, no offset, taken as local time), mongod's JSON (`t.$date`), a calls log's
    JSON row (`at`, `pid`), and Docker's or kubectl's `...Z` stamps. A continuation line (indented) is None: it belongs
    to the line before. A line with no stamp is an Entry whose time is None."""
    raw = text.rstrip("\r\n")
    if raw[:1] in (" ", "\t"):
        return None
    m = _NEW.match(raw)
    if m and (at := when(m.group(1))) is not None:
        return Entry(at, int(m.group(2)), m.group(3), m.group(4) or "")
    m = _ANY.match(raw)
    if m and (at := when(m.group(1))) is not None:
        return Entry(at, None, None, m.group(2) or "")
    if raw.startswith("{"):
        try:
            row = json.loads(raw)
        except ValueError:
            row = None
        if isinstance(row, dict):
            t = row.get("t")
            got = t.get("$date") if isinstance(t, dict) else row.get("at")
            at = when(got) if isinstance(got, str) else None
            if at is not None:
                pid = row.get("pid")
                what = row.get("msg")
                return Entry(at, pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
                             row.get("c") if isinstance(row.get("c"), str) else None,
                             what if isinstance(what, str) else raw)
    return Entry(None, None, None, raw)


def shown(text: str) -> str:
    """A stamp shown in the logs' form (local, microseconds, offset): Docker's and kubectl's UTC nanosecond stamps.
    Text that is not a stamp is returned as it is."""
    at = when(text) if isinstance(text, str) else None
    if at is None:
        return text
    try:
        return stamp(at)
    except (OSError, OverflowError, ValueError):  # local time out of reach (before 1970 on Windows, year 1): UTC
        return at.astimezone(timezone.utc).isoformat(timespec="microseconds")


def record_time() -> dict:
    """A record's time (D23): `t` wall-clock nanoseconds since 1970 (UTC), `tz` this machine's offset then
    (`-08:00`), `mono` monotonic nanoseconds for durations (time.perf_counter_ns: the fine clock on every Python;
    time.monotonic_ns ticks every 15.6 ms on Windows before 3.13)."""
    t = time.time_ns()
    offset = datetime.fromtimestamp(t / 1e9).astimezone().strftime("%z")
    return {"t": t, "tz": f"{offset[:3]}:{offset[3:]}", "mono": time.perf_counter_ns()}


# -- a process's other writers -----------------------------------------------------------------------------------------
_OURS = ("liminal", "plugin_", "__main__")  # loggers kept at INFO; every other one (a library's) at WARNING


class _Handler(logging.Handler):
    """The `logging` module's records written as the log's lines."""

    def __init__(self, log: Callable[[str], object] | None, source: str):
        super().__init__(logging.INFO)
        self.log, self.source = log, source
        self.liminal_installed = True

    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno >= logging.WARNING or record.name.startswith(_OURS) or record.name == "root"

    def emit(self, record: logging.LogRecord) -> None:
        try:
            words = f"{record.levelname} {record.name}: {record.getMessage()}"
            if record.exc_info:
                words += "\n" + logging.Formatter().formatException(record.exc_info)
            if self.log is not None:
                self.log(words)
            else:
                sys.stderr.write(line(self.source, words) + "\n")
                sys.stderr.flush()
        except Exception:  # noqa: BLE001 - a record that cannot be written is dropped, as logging does
            pass


def install(source: str, log: Callable[[str], object] | None = None) -> None:
    """A process's other writers stamped (once; installing again replaces the earlier): the `logging` module's
    records go to `log` (else to stderr) at INFO for our own loggers and WARNING for a library's, and an uncaught
    exception's traceback (the main thread's and any thread's) is written to stderr in the standard form, and to
    `log`'s file when it has one, so a boot log or a host's log holds it dated."""
    root = logging.getLogger()
    for old in [h for h in root.handlers if getattr(h, "liminal_installed", False)]:
        root.removeHandler(old)
    root.addHandler(_Handler(log, source))
    if root.level == logging.NOTSET or root.level > logging.INFO:
        root.setLevel(logging.INFO)
    logging.captureWarnings(True)  # a library's warnings (pandas' FutureWarning) stamped too, not raw on stderr

    def said(kind, value, tb, where: str = "") -> None:
        import traceback

        words = f"uncaught {kind.__name__}{where}:\n" + "".join(traceback.format_exception(kind, value, tb)).rstrip()
        try:
            sys.stderr.write(line(source, words) + "\n")
            sys.stderr.flush()
        except (OSError, ValueError, AttributeError):
            pass  # no stderr (pythonw)
        write = getattr(log, "write", None)
        if callable(write) and getattr(log, "path", None):
            write(words, console=False)

    def main_hook(kind, value, tb) -> None:
        if issubclass(kind, KeyboardInterrupt):
            sys.__excepthook__(kind, value, tb)
            return
        said(kind, value, tb)

    def thread_hook(args) -> None:
        if args.exc_type is SystemExit:
            return
        name = getattr(args.thread, "name", "") if args.thread is not None else ""
        said(args.exc_type, args.exc_value, args.exc_traceback, f" in thread {name}" if name else "")

    sys.excepthook = main_hook
    threading.excepthook = thread_hook
