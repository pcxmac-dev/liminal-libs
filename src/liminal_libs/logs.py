"""The log every program of Liminal writes: logs/liminal.log beside the database, rotated.

Every line starts with one form (the user, 2026-12-04: "Make sure timestamps on all logs for performance review"):
ISO 8601 local time with microseconds and the UTC offset, then the writing process's id and its source in brackets,
e.g. ``2026-12-04T00:49:16.123456-08:00 [pid 1234 integrator] fetcher: pass: 812.4 ms``. A message's further lines are
indented by two spaces, so a traceback or a child's text never reads as a line of its own. `timed` measures a slow
step (`label: 123.4 ms`); `parse` reads both this form and the older one (seconds, no offset, no pid)."""
from __future__ import annotations

import errno
import functools
import json
import logging
import ntpath
import os
import re
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, NamedTuple

LOG_MAX_BYTES = 20 * 1024 * 1024  # a log file is moved to a new dated name past this (`move_aside`)
LOG_KEEP = 5  # (1.115.1: caps nothing; every moved file is kept. The name stays: liminal-charts imports it)
RETRY_S = 5.0  # a full log that could not be moved (held open, a move half done) is tried again this long after
_clock = time.monotonic  # the clock RETRY_S is counted on (a test's stand-in)
SOURCE_VAR = "LIMINAL_LOG_SOURCE"  # a process's source name when its Logger is given none
INDENT = "  "  # a message's further lines
NS_LEAST = 10 ** 17  # 1.116.3: a process file's `t` (ns since 1970) is past this (1973); seconds, ms and µs are not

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
    """1.116.0 (D23, T37): a shim. Its lines go to the process's Terminal (liminal_libs.logbook): its process file,
    log/<main source>/<main source>.<start>-<pid>.jsonl, as records with their three times; the file it names
    (liminal.log, platform.log, login.log) is no longer written, and stays where it is (Q13 moves the old files;
    nothing removes them). The first file Logger of a process starts its Terminal; its source is 1.115.0's short name
    mapped by D23's table (logbook.source_of: charts -> app-charts; sync, history, auditor -> app-<NAME> with the
    command in fields.command; fetcher -> host-fetcher; host-*, plugin-* as they are; `.short` keeps the name given). The console copy still prints logs.line's form.
    A shim never rotates, moves or removes a file. `Logger(None, source)` (console): printed only, as before."""

    liminal_shim = True  # (logbook.frame: a shim stands for the frame's own source, no extra output)

    def __init__(self, path: Path | None, source: str | None = None):
        name = source or os.environ.get(SOURCE_VAR) or (Path(path).stem if path else "liminal")
        # beside a database on another system's drive (the suite inside WSL on Windows' data): the file of this
        # system's own that 1.115.0 wrote, logs/liminal-linux.log (named for the panels that read it): own_file
        self.path = own_file(path) if path else None
        self.short = name
        from . import logbook

        src, kind, fields = logbook.source_of(name, logbook.app_of_caller(2))
        self.source = src
        self._emitter = None
        if self.path is not None:
            logbook.terminal_start(logbook.Identity(src, kind, None, fields))
            logbook.register_legacy(self.path)
            self._emitter = logbook.emitter_for(src, kind=kind, fields=fields or None, echoed=True)

    @property
    def emitter(self):
        """Its emitter (None for a console Logger)."""
        return self._emitter

    def __call__(self, msg: str) -> None:
        self.write(msg)

    def warn(self, msg: str) -> None:
        """1.118.2 (the O17 review's 6): `msg` at warn, as an emitter's `.warn`, so what is said as a warning where
        the log has levels (auditing's mismatching pull) is one through a shim too."""
        self.write(msg, level="warn")

    warning = warn

    def write(self, msg: str, console: bool = True, level: str = "info", fields: dict | None = None) -> None:
        """`msg` as one record of its source (`level`, `fields`), and printed in logs.line's form unless `console` is
        False. Never raises."""
        if console:
            from .logbook.emitter import echoing

            try:
                shown = msg
                out = sys.stdout
                if out is not None and not _a_terminal(out):
                    from .logbook import redact  # (a stdout that is a file keeps the copy: masked as the record is, L1)

                    shown = redact.text(records_text(msg))
                with echoing():
                    print(line(self.source, shown), flush=True)
            except (OSError, ValueError, UnicodeError, AttributeError):
                pass  # no console (pythonw), or a closed one: the record still gets it
        if self._emitter is not None:
            self._emitter._emit(level if level in ("trace", "debug", "info", "warn", "error", "fatal") else "info",
                                msg, fields)


def _a_terminal(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def records_text(msg) -> str:
    from .logbook import records

    return records.text_of(msg)


def as_bytes(text: str) -> bytes:
    """A log's text as its file holds it: UTF-8, each line feed this system's line end (as a text-mode file wrote it
    before `append_only`: CR LF on Windows)."""
    return (text.replace("\n", os.linesep) if os.linesep != "\n" else text).encode("utf-8", "replace")


# -- appending (T47 review H2) -----------------------------------------------------------------------------------------
_K32 = None  # kernel32, its CreateFileW and CloseHandle declared (Windows; made at the first use)


def _kernel32():
    global _K32
    if _K32 is None:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        _K32 = k32
    return _K32


def append_only(path: Path | str, *, read: bool = False, share_delete: bool = True, buffering: int = -1):
    """`path` opened (made when it is not there) to be appended to, binary, every write landing at the file's end in
    one step, so writers at once (threads, processes, a child given the handle) never write over each other's lines.
    Windows: a handle with FILE_APPEND_DATA and no FILE_WRITE_DATA, as Python's "a" mode seeks to the end and then
    writes, two steps in which another writer's line is lost (the T47 review's P5: 44.6% of the bytes of two writers);
    `share_delete` lets a rotation move the file while it is open (a short-lived writer's line then lands in the moved
    file, kept), off for a handle held for a child's whole life. Elsewhere O_APPEND (`open(path, "ab")`). `read`:
    readable too (a+b). 1.118.3 (T47b): off Windows, a path on another system's drive is never appended to: the file
    opened is this system's own copy of it (`own_path`), so the handle's name may differ from `path`. A caller that
    maps the name itself first makes the copy's folder with `own_path_made`, owner-only too (the T47b review's m1)."""
    mode = "a+b" if read else "ab"
    if os.name != "nt":
        own = own_path(path)
        if own != Path(path):  # (given the name: the copy's folder made owner-only here, as the log folder's are)
            from .logbook import files

            files.make_folder(own.parent)
            path = own
        return open(path, mode, buffering=buffering)
    import ctypes
    import msvcrt

    k32 = _kernel32()
    access = 0x0004 | 0x0080 | 0x00100000  # FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    if read:
        access |= 0x00120089  # FILE_GENERIC_READ
    share = 0x1 | 0x2 | (0x4 if share_delete else 0)  # FILE_SHARE_READ | FILE_SHARE_WRITE (| FILE_SHARE_DELETE)
    handle = k32.CreateFileW(str(path), access, share, None, 4, 0x80, None)  # OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL
    if not handle or handle == ctypes.c_void_p(-1).value:
        code = ctypes.get_last_error()
        raise OSError(0, ctypes.FormatError(code), str(path), code)
    try:
        fd = msvcrt.open_osfhandle(handle, (os.O_RDWR if read else os.O_WRONLY) | os.O_BINARY)  # no _O_APPEND
    except OSError:
        k32.CloseHandle(handle)
        raise
    try:
        return os.fdopen(fd, mode, buffering=buffering)
    except BaseException:
        os.close(fd)
        raise


# -- a log on another system's drive (1.118.3, T47b) --------------------------------------------------------------------
# The O17 probe (Desktop/planning/logs/2026-12-07/O17-followups/probe/o_append.md): over WSL's 9p mount of Windows'
# drive (/mnt/c), O_APPEND is not atomic across Linux processes (73.6% of four writers' bytes lost, no write short, no
# error), and a Linux writer does not see where a Windows writer's appends end (all of the Windows writer's lines lost
# to two Linux ones, flock or not); on WSL's own ext4 four writers lost nothing. So Linux appends to no file on another
# system's drive: such a log is written as this system's own copy, on its own disk (D23 §5.5, Q15: "Linux's processes
# write ~/liminal/log/, ... never through /mnt/c"). A lock was not taken: flock covers only the Linux processes of one
# WSL kernel (a second distribution untested), never a Windows writer, made each write about four times slower, and a
# holder that hangs stops every writer. A file of each process's own was not taken either: a file can have two writers
# in one process tree (the link's helper words and its notes, a keeper's command and its notes), and a start per file
# is the T47 review's M2. When no root of this system's own is to be had (the log folder and the home both on a share:
# a Linux host with a network home; never in WSL), the name itself, as 1.118.2 did (the T47b review's M1, its way (b)):
# one file for every writer, mover and reader, as on that share before; a file per process there broke all three.
FOREIGN = "foreign"  # under the log folder: this system's own copies of logs named on another system's drive


def shared_drive(path: Path | str) -> bool:
    """1.118.3 (T47b): whether `path` is a file this system must not append to: off Windows, one on another system's
    drive (`mounts.foreign`: /mnt/c seen from WSL, a share). On Windows False: its FILE_APPEND_DATA handle (`append_only`)
    lost nothing on NTFS (the probe's control); a share seen from Windows is not judged here."""
    return os.name != "nt" and _another_systems(Path(path))


def _own_roots():
    """Where this system keeps its own copies of logs named on another system's drive, in the order tried: the log
    folder's `foreign/` (logbook.folder: LIMINAL_LOG_DIR, else log/ in the project folder; a test's own under pytest),
    then ~/.liminal/logs/foreign (link.py's way out too)."""
    from . import logbook

    try:
        yield logbook.folder() / FOREIGN
    except Exception:  # noqa: BLE001 - no log folder to be had: the next root
        pass
    try:
        yield Path.home() / ".liminal" / "logs" / FOREIGN
    except (RuntimeError, KeyError, OSError):  # (no home to be found)
        pass


def own_path(path: Path | str) -> Path:
    """1.118.3 (T47b): the file this system appends to for the log `path` names. `path` itself on this system's own
    disk, and always on Windows. Off Windows, for a path on another system's drive (`shared_drive`): this system's own
    copy on its own disk, where O_APPEND holds, the file's whole path kept below the root (`<log folder>/foreign/mnt/c/
    users/.../logs/link-linux.log`), so two such logs never share a file and every writer and reader of one finds the
    same. The path kept is the file's, not its spelling (`_one_name`: links followed; on a Windows drive seen from WSL,
    whose folders ignore case, Windows' name in one case), so a writer and a reader that spell one file differently
    meet (the T47b review's m2). The root is the calling process's log folder: processes that share a log need the
    same LIMINAL_LOG_DIR, as they do for their process files. When neither root is this system's own: `path` itself,
    as 1.118.2 wrote (the T47b review's M1). The same answer for the same path, and `own_path(own_path(p)) ==
    own_path(p)`, so a writer, its rotation and its readers agree."""
    path = Path(path)
    if not shared_drive(path):
        return path
    for root in _own_roots():
        try:
            if not shared_drive(root):
                return root.joinpath(*_one_name(path).parts[1:])
        except OSError:
            continue
    return path  # (M1: a file of the process's own here was named again by every caller that maps twice)


def _one_name(path: Path) -> Path:
    """1.118.3 (the T47b review's m2): one name for one file on another system's drive, whatever its spelling: links
    followed (os.path.realpath, as mounts.foreign judges it); on a Windows drive seen from WSL (drvfs/9p, its folders
    ignoring case) Windows' name in one case, given back through the drive's own mount point (/mnt/C/Users/X and
    /mnt/c/users/x are /mnt/c/users/x). A folder of Windows' made case-sensitive would have two such files share a
    copy; none of Liminal's is."""
    from . import mounts

    real = os.path.realpath(path)
    try:
        owner = mounts.owner_path(real)
        here = mounts.here_path(ntpath.normcase(owner)) if owner is not None else None
    except (OSError, ValueError):
        here = None
    return Path(here if here is not None else real)


def own_path_made(path: Path | str) -> Path:
    """1.118.3: `own_path(path)`, its folder made: a copy's owner-only (`logbook.files.make_folder`, 0700 off Windows,
    as the log folder's are; the second root sits under ~/.liminal, which is 0755), the name's own as before (a plain
    mkdir). For a caller that maps the name itself before `append_only` (keep's notes and command, the link's error
    file): append_only is then handed a path already its own and makes no folder (the T47b review's m1). Raises
    OSError as mkdir does."""
    path = Path(path)
    own = own_path(path)
    if own != path:
        from .logbook import files

        files.make_folder(own.parent)
    else:
        own.parent.mkdir(parents=True, exist_ok=True)
    return own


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


_NO_LINKS = (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS, errno.EXDEV, errno.EMLINK, errno.EACCES)
_NO_RENAMEAT2 = (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP, errno.ENOTSUP)  # a file system or kernel without it
_RENAMEAT2 = None  # libc's renameat2 once looked for (False: there is none)


def _renameat2(source: Path, target: Path) -> bool:
    """Linux: `source` renamed to `target` in one step that never replaces a file (renameat2 with RENAME_NOREPLACE,
    glibc 2.28 and later): True. FileExistsError when `target` is there; False when this system or file system has no
    such rename (the caller's fallback then)."""
    global _RENAMEAT2
    if not sys.platform.startswith("linux"):
        return False
    import ctypes

    if _RENAMEAT2 is None:
        try:
            fn = ctypes.CDLL(None, use_errno=True).renameat2
            fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            fn.restype = ctypes.c_int
            _RENAMEAT2 = fn
        except (AttributeError, OSError, TypeError):
            _RENAMEAT2 = False
    if not _RENAMEAT2:
        return False
    at_fdcwd, noreplace = -100, 1  # AT_FDCWD, RENAME_NOREPLACE
    if _RENAMEAT2(at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(target), noreplace) == 0:
        return True
    code = ctypes.get_errno()
    if code == errno.EEXIST:
        raise FileExistsError(code, os.strerror(code), str(target))
    if code in _NO_RENAMEAT2:
        return False
    raise OSError(code, os.strerror(code), str(source))


def _same(one: Path, other: Path) -> bool:
    """Whether two names are one file (False when either is not there)."""
    try:
        a, b = os.stat(one), os.stat(other)
    except OSError:
        return False
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _unlink_if_same(source: Path, target: Path) -> None:
    """The old name of a file linked to its new one removed, only while both still name one file (the bytes stay under
    the new name). Never a file that has no other name."""
    if _same(source, target):
        os.unlink(source)


def _rename_new(source: Path, target: Path) -> None:
    """`source` renamed to `target`, which must not exist yet (FileExistsError when it does): never a replacement.
    Windows' rename never replaces; Linux's renameat2 with RENAME_NOREPLACE; elsewhere (and where that has no such
    rename) a hard link, then the old name's removal while both name one file; on a file system without hard links,
    the new name made first (O_EXCL: never one that is there) and the log renamed onto that empty file of its own.
    Outside Windows it runs under `_rotation_lock` (`move_aside`)."""
    if os.name == "nt":
        os.rename(source, target)
        return
    if _renameat2(source, target):
        return
    try:
        os.link(source, target)
    except FileExistsError:
        raise
    except OSError as e:
        if e.errno not in _NO_LINKS:
            raise
        os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))  # FileExistsError when it is taken
        os.rename(source, target)  # over the empty name it made just now (and that alone)
        return
    _unlink_if_same(source, target)


@contextmanager
def _rotation_lock(path: Path):
    """Outside Windows, one rotator of a log at a time across processes and threads (T47 review B1: two rotators' link
    and unlink could remove the fresh log): an exclusive lock on `.<name>.rotating` beside it, a file with nothing in
    it, made once and never removed."""
    fd = os.open(path.with_name(f".{path.name}.rotating"), os.O_RDWR | os.O_CREAT, 0o644)
    try:
        try:
            import fcntl
        except ImportError:  # (a POSIX branch run on Windows: the tests' stand-in for `os`)
            fcntl = None
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        yield
    finally:
        os.close(fd)  # (the lock goes with it)


def _half_moved(path: Path) -> Path | None:
    """A move that made its new name and could not remove the old one (refused: a Windows program holding the file over
    drvfs): the dated name that is this same file, the old name now removed, only while both name one file (raises
    when it is refused again). None when there is none: the log has no second name."""
    try:
        if os.stat(path).st_nlink < 2:
            return None
    except OSError:
        return None
    for moved in rotated(path):
        if _same(path, moved):
            _unlink_if_same(path, moved)
            return moved
    return None


def _after_newest(path: Path, at: datetime) -> datetime:
    """1.118.2 (the T47 review's L6): the time a move names, never before the newest dated name already there (one
    microsecond after it then), so that the names sort as the files were moved even where the wall clock stepped back
    between two moves (NTP, a hand): `rotated()` and `tail()` read the newest first. A tie (the same microsecond) is
    the name's `-n`, as before. Its cost: after a clock set forward and then back, the names run ahead of the clock
    until it catches up. Never raises (`move_aside` never does; the O17 review's 1): a stray name in the dated form
    that is no time (a month 13) is passed over, and one at the last time a datetime holds leaves the clock's time."""
    newest = None
    for moved in rotated(path):
        if m := re.search(rf"\.({_MOVED_TIME})(?:-\d+)?{re.escape(path.suffix)}$", moved.name):
            try:
                newest = datetime.strptime(m.group(1), MOVED_STAMP).replace(tzinfo=timezone.utc)
            except ValueError:
                continue  # (no time: not a name a move made; the next one down)
        break  # (the first is the newest dated name, where there is one)
    if newest is None or at.astimezone(timezone.utc) >= newest:
        return at
    try:
        return newest + timedelta(microseconds=1)
    except OverflowError:
        return at  # (no time after it: the clock's, which sorts before it; rotated() then reads the stray name first)


def _move(path: Path, at: datetime, most: int | None) -> Path | None:
    if most is not None:
        try:
            if os.stat(path).st_size < most:
                return None  # moved a moment ago by another writer: this one is fresh
        except OSError:
            return None
    if os.name != "nt" and (done := _half_moved(path)) is not None:
        return done
    at = _after_newest(path, at)
    for n in range(100):
        target = moved_name(path, at, n)
        try:
            _rename_new(path, target)
            return target
        except FileExistsError:
            continue
    return None


def move_aside(path: Path | str, at: datetime | None = None, most: int | None = None) -> Path | None:
    """`path` moved to its new dated name (`moved_name`), never over another file: a name already taken gets `-1`,
    `-2`, ... The new path; None when it could not be moved (not there: another process moved it a moment ago; held
    open: tried again later by its writer). `most`: moved only while it is still that many bytes or more, looked at
    again just before the move, so a writer that found it full after another one moved it writes on. Outside
    Windows the move runs under the log's rotation lock, and finishes a move half done before it makes another name.
    Never raises, never removes, replaces or cuts a log. 1.118.3 (T47b): off Windows, a log named on another system's
    drive is its own copy (`own_path`), the one `append_only` writes, and that is what is moved."""
    path = Path(path)
    at = at or datetime.now(timezone.utc)
    try:
        path = own_path(path)
        if most is not None and os.stat(path).st_size < most:
            return None  # (looked at before the lock too: a log under its size takes no lock)
        if os.name == "nt":
            return _move(path, at, most)
        with _rotation_lock(path):
            return _move(path, at, most)
    except OSError:
        return None


def rotated(path: Path | str) -> list[Path]:
    """The files `path` was moved to, newest first: its dated ones (1.115.1) by their end time, then the numbered ones
    of before (`<name>.1` newest), which are older than every dated one. 1.118.2 (the T47 review's L6): a dated name is
    never before the newest one there as it is made (`_after_newest`), so this order is the order of the moves even
    where the clock stepped back between them; a tie is broken by its `-n`. (Names made before 1.118.2 under a clock
    stepped back keep their order.) The name as given, never mapped: off Windows the moved files of a log named on
    another system's drive are `rotated(own_path(name))` (1.118.3)."""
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


def _moved(path: Path) -> list[Path]:
    """`rotated`, without a name that is the log itself (a move half done)."""
    moved = rotated(path)
    try:
        half = os.stat(path).st_nlink > 1
    except OSError:
        half = False
    return [p for p in moved if not _same(path, p)] if half else moved


def files_of(path: Path | str) -> list[Path]:
    """A log and every file it was moved to, newest first (the log itself first, when it is there); a name that is
    the log itself (a move half done) once. 1.118.3: off Windows, for a name on another system's drive, this system's
    own copy and its moved files first, then the name's (as `newest_first`)."""
    path = Path(path)
    out = []
    for name in _names_of(path):
        out += ([name] if name.exists() else []) + _moved(name)
    return out


def newest_first(path: Path | str):
    """The log, then the files it was moved to, newest first, as an iterator: the folder is listed only when a reader
    goes past the log itself (T47 review M2). The log comes first even when it is not there (its reader skips it).
    1.118.3 (the T47b review's m3, m4): off Windows, for a name on another system's drive, this system's own copy
    (`own_path`, where its writers write now) and its moved files, then the name itself and its moved files (what was
    written there before 1.118.3, or since by a writer on an older library), so every reader of a name (logs.tail, an
    app's panel, children.last_lines) shows the same lines. `rotated` takes the name as given."""
    for name in _names_of(Path(path)):
        yield name
        yield from _moved(name)


def _names_of(path: Path) -> list[Path]:
    """The files a reader of the log `path` reads, the newest written first: this system's own copy, then the name
    itself when that is another (off Windows, on another system's drive); else the name alone."""
    own = own_path(path)
    return [own] if own == path else [own, path]


def tail(path: Path | str, lines: int = 200, most_bytes: int = 64 * 1024, follow: bool = True) -> list[str]:
    """A log's last `lines` lines, the oldest first, read from the ends of its files (at most `most_bytes` of each):
    from the newest moved file too when the log itself, read whole, holds fewer (moved a moment ago). Once a read was
    cut (a file larger than `most_bytes`), no older file is read: its end would come before lines that were never
    read (T47 review M1). A line a read began inside is left out. 1.116.0 (D23, T37): the processes that wrote this
    file write their process files now, so their newest records (those whose header names this file) are merged in
    by time, shown in logs.line's form (logbook.recent): the apps' panels keep showing current lines. 1.117.0 (T42):
    `follow` False, the text file and its moved files alone (a panel that reads its sources' records itself, by
    logbook.recent.lines_of)."""
    from .logbook import recent

    old = _tail_file(path, lines, most_bytes)
    if not follow:
        return old
    return recent.merged(old, recent.records_for(path, max(0, int(lines)), most_bytes), max(0, int(lines)))


def _tail_file(path: Path | str, lines: int = 200, most_bytes: int = 64 * 1024) -> list[str]:
    """`tail` of the text file and its moved files alone (1.115.1's)."""
    want, out = max(0, int(lines)), []
    for file in newest_first(path):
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
        cut = size > most_bytes
        if cut:
            got = got[1:]
        out = got[-(want - len(out)):] + out
        if cut or len(out) >= want:  # (asked before the next file: the folder is listed only for more)
            break
    return out


def own_file(path: Path | str) -> Path:
    """1.117.0 (T42): this system's own text log for `path`: `path` itself, or beside a database on another system's
    drive (the WSL suite on Windows' data) `<stem>-<system><suffix>` (logs/liminal-linux.log), the file 1.115.0 wrote
    there and Logger's records name as their old file. A panel reads that one, never the other system's."""
    path = Path(path)
    return path.with_name(f"{path.stem}-{_system()}{path.suffix}") if _another_systems(path) else path


def _another_systems(path: Path) -> bool:
    from . import mounts

    return mounts.foreign(path)


def _system() -> str:
    return "windows" if sys.platform == "win32" else "macos" if sys.platform == "darwin" else "linux"


def log_to(db_path: Path | str, source: str | None = None) -> Logger:
    """The log of the database at `db_path`, its lines from `source`: 1.116.0, a shim (Logger) writing the process's
    Terminal; logs/liminal.log beside the database is the old file its records stand for (logbook.recent)."""
    return Logger(Path(db_path).parent / "logs" / "liminal.log", source=source)


def console(source: str) -> Logger:
    """A log printed only (no file, no record), its lines stamped: a stamped stand-in for `print` as a default."""
    return Logger(None, source=source)


# -- timing ------------------------------------------------------------------------------------------------------------
class timed:
    """A slow step measured with time.perf_counter: `with timed(log, "derive"):` or `@timed(log, "derive")` logs
    `derive: 123.4 ms`, or `derive: failed after 123.4 ms (TypeError)` when the step raises (raised on). Used once
    per step, never per row. `log` None: measured, not logged (`ms` holds it). `clock` stands in for perf_counter.
    1.116.0 (D23): given an emitter (or a shim), an `info` record with `fields.ms` and `fields.label`; a step that
    raised, `warn` with `fields.raised`. Given a plain callable, it is called with the text, as before."""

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
            fields = {"ms": round(self.ms, 3), "label": self.label}
            if kind is not None:
                fields["raised"] = kind.__name__
            level = "info" if kind is None else "warn"
            try:
                if getattr(self.log, "liminal_emitter", False):  # (an emitter, CURRENT: a record with fields.ms)
                    getattr(self.log, level)(words, **fields)
                elif getattr(self.log, "liminal_shim", False):
                    self.log.write(words, level=level, fields=fields)
                else:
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
    JSON row (`at`, `pid`), a process file's line (1.116.3: its `at`; one written before has `t` and `tz` alone, read
    the same; its `source` kept), and Docker's or kubectl's `...Z` stamps. A continuation line (indented) is None: it
    belongs to the line before. A line with no stamp is an Entry whose time is None."""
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
            # (1.116.3, the T37b review's n5: a `t` in nanoseconds alone, never another program's seconds or ms)
            if not isinstance(got, str) and isinstance(t, int) and not isinstance(t, bool) and t >= NS_LEAST \
                    and isinstance(row.get("tz"), str):
                from .logbook import records  # (a process file's line written before 1.116.3: `t` and `tz`, no `at`)

                got = records.iso_at(t, row["tz"])
            at = when(got) if isinstance(got, str) else None
            if at is not None:
                pid = row.get("pid")
                what = row.get("msg")
                source = row.get("c") if isinstance(row.get("c"), str) else \
                    row.get("source") if isinstance(t, int) and "level" in row else None  # (a record's own)
                return Entry(at, pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
                             source if isinstance(source, str) else None,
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


def install(source: str, log: Callable[[str], object] | None = None) -> None:
    """1.116.0 (D23, T37): a shim. The process's Terminal is started when no frame did (its source `source`, mapped by
    D23's table), and its bridges installed (again: installing again replaces the earlier): the `logging` module's
    records (ours at INFO, a library's at WARNING), warnings and uncaught exceptions (the main thread's and any
    thread's) become its records, a traceback still written to a stderr that goes somewhere; a windowless process's
    stdout and stderr become records too (logbook.bridges). `log`: a Logger whose old file its records stand for."""
    from . import logbook
    from .logbook import bridges
    from .logbook.emitter import state

    src, kind, fields = logbook.source_of(source, logbook.app_of_caller(2))
    logbook.terminal_start(logbook.Identity(src, kind, None, fields))
    path = getattr(log, "path", None)
    if path:
        logbook.register_legacy(path)
    st = state()
    if st is not None:
        bridges.install(st)
