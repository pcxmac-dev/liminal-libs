"""A process file (D23 §3.3, your Q9 answer: one JSON-lines file per process, which is also the backlog).

- **Its name:** `<folder>/<main source>/<main source>.<start, UTC, yyyymmddThhmmssZ>-<pid>.jsonl`; past its size
  (8 MiB) the next is `...-<pid>.2.jsonl`, and so on. A name already there (the same process starting its Terminal
  again within a second) is never written into: the next number is taken. A writer never renames its files, never
  cuts them and never removes them.
- **One record per line.** The first line of each file is its header: `{"v": 1, "format": 1, "t", "at", "tz",
  "proc": {...}, "sources": [...], "ships": ..., "folder": ..., "scope": ..., "sink": ...}` (and `"legacy"`: the old
  text files whose lines this process's shims wrote before D23, so the apps' panels follow them: logbook.recent),
  written again at the head of each continuation file. A later `{"t", "at", "tz", "sources": [...]}` or
  `{"t", "at", "tz", "legacy": [...]}` line adds what was registered after.
- **The `end` line:** a graceful end writes `{"end": {"t", "at", "tz", "seq", "dropped"}}` last. A file of an ended
  process without it ended uncleanly.
- **Every line's time** (1.116.3, the user, 2026-12-04): `t` (ns since 1970, UTC), `tz` (the writer's offset) and `at`
  (the same time as ISO 8601 local time with microseconds and that offset: 2026-12-04T11:06:36.861111-08:00, made from
  that `t` and `tz` on the log thread). Files written before 1.116.3 have lines without `at` (and, before 1.116.1,
  without `t`): every reader here takes both.
- **Permissions:** on Linux the folders 0700 and the files 0600; on Windows each folder made with its own protected
  list (you, SYSTEM, Administrators: winacl, the T37 review's security M2), the files inheriting it; the open file
  shared for reading and writing, never for deletion (no program may move or remove it while it is written: L9).
- **A short write** (a disk that fills takes part of a batch) is written on until done; when the write that follows
  fails, the lines written whole stay, the cut one is said and counted (PartialWrite), and the next write to that file
  begins with a line feed, so no record is ever glued to a torn line (the review's M4).
- **A folder gone** (removed while the process ran) is made again and a new file begun (m5); on Linux a file moved
  away while open is noticed at the next sync, and a new file begun where the folder is named.
- **A source's name** becomes a folder and file name in a file-safe form (`safe_name`); the record keeps it as it is.
- **The format mark** (§4.5, the review's m8): `FORMAT.json` in the log folder (`format`, `system`, `created`, `t`,
  `at`, `tz` and, from 1.116.3, `lines`: the line format in words, LINES), made once by the first process that
  writes there: written to a temporary file, synced, then given its name by a move that never replaces (Windows'
  MoveFileExW without its replace flag; elsewhere a hard link, then the temporary name let go), so processes that start
  together never tear it. One that is there is never touched."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SUFFIX = ".jsonl"


def scope_digest(folder: Path) -> str:
    """The sink's scope (§4.3): the first 10 hex of the SHA-1 of the folder's resolved path, case folded on Windows
    (host._digest, liminal-net's address::digest)."""
    try:
        text = str(Path(folder).resolve())
    except OSError:
        text = str(Path(folder).absolute())
    return hashlib.sha1(os.path.normcase(text).encode("utf-8")).hexdigest()[:10]


def sink_address(folder: Path) -> str:
    """Where the sink xiu-log of this folder listens (liminal-net's address): a pipe on Windows, a socket file in the
    IPC folder elsewhere."""
    digest = scope_digest(folder)
    if sys.platform == "win32":
        return rf"\\.\pipe\liminal-net-xiu-log-{digest}"
    ipc = os.environ.get("LIMINAL_IPC_DIR") or str(Path.home() / ".liminal" / "ipc")
    return str(Path(ipc) / f"net-xiu-log-{digest}.sock")


def start_label(t0_ns: int) -> str:
    return datetime.fromtimestamp(t0_ns / 1e9, timezone.utc).strftime("%Y%m%dT%H%M%SZ")


_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))}


def safe_name(source: str) -> str:
    """`source` as a folder and file name on any system: letters, digits, `.`, `_` and `-` only (anything else `_`),
    never `.` or `..`, never a name Windows keeps (CON, NUL, COM1 ...), at most 64 characters (the T37 review's n3,
    L8)."""
    name = _UNSAFE.sub("_", str(source or ""))[:64].strip(".") or "_"
    if name.split(".", 1)[0].lower() in _RESERVED:
        name = "_" + name
    return name


def name_of(source: str, t0_ns: int, pid: int, n: int = 1) -> str:
    return f"{safe_name(source)}.{start_label(t0_ns)}-{pid}{'' if n <= 1 else f'.{n}'}{SUFFIX}"


FORMAT = "FORMAT.json"
FORMAT_VERSION = 1
LINES = ("one JSON object a line, UTF-8, keys in their order. Every line carries t (ns since 1970, UTC), tz (the "
         "writer's UTC offset) and at (t as ISO 8601 local time with microseconds and that offset, made from t and tz; "
         "lines written before liminal-libs 1.116.3 have no at). Line one of each file is its header (v, format, t, "
         "at, tz, proc, sources, ships, folder, scope, sink, legacy); then records (t, at, tz, mono, source, level, "
         "msg, target, seq, app, fields, trace, user, src, exc), {t, at, tz, sources} and {t, at, tz, legacy} lines; a "
         "graceful end writes {\"end\": {t, at, tz, seq, dropped}} last. liminal-libs docs/LOGGING.md")


def _move_new(source: Path, target: Path) -> None:
    """`source` given the name `target`, never replacing a file there (FileExistsError)."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        k32.MoveFileExW.restype = wintypes.BOOL
        if not k32.MoveFileExW(str(source), str(target), 0x8):  # MOVEFILE_WRITE_THROUGH, never REPLACE_EXISTING
            code = ctypes.get_last_error()
            if code in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
                raise FileExistsError(17, "already there", str(target))
            raise OSError(0, ctypes.FormatError(code), str(target), code)
        return
    os.link(source, target)  # (FileExistsError when there)
    os.unlink(source)


def ensure_format(folder: Path) -> bool:
    """The log folder's format mark made when it is not there (True when this call made it). Never replaces one;
    raises nothing but OSError (the caller goes on: the mark is not a record)."""
    folder = Path(folder)
    target = folder / FORMAT
    if target.exists():
        return False
    from ..logs import record_time
    from . import records

    now = record_time()
    body = json.dumps(records.timed({"format": FORMAT_VERSION, "system": "windows" if os.name == "nt" else "linux",
                                     "created": records.stamp_of(now), "t": now["t"], "tz": now["tz"],
                                     "lines": LINES})) + "\n"
    tmp = folder / f".{FORMAT}.{os.getpid()}.{now['mono']}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, body.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        _move_new(tmp, target)
        return True
    except FileExistsError:
        return False  # (another process made it first: its mark stands; the temporary file is ours)
    finally:
        if tmp.exists():
            try:
                os.unlink(tmp)  # (our own temporary copy, never a log)
            except OSError:
                pass


class PartialWrite(OSError):
    """A write that failed after part of its data was written: `lines` whole lines are in the file, and `torn` (one
    line cut, or none) follows them."""

    def __init__(self, lines: int, torn: bool, why: BaseException):
        super().__init__(f"a write failed after {lines} whole line(s){' and part of one' if torn else ''}: {why}")
        self.lines, self.torn, self.why = lines, torn, why


def _open_append(path: Path):
    """`path` made (never one that is there: FileExistsError) and opened to append, binary, unbuffered: on Windows
    through logs.append_only (one step at the end, others may read and move it), elsewhere 0600."""
    if os.name == "nt":
        from .. import logs

        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)
        os.close(fd)
        return logs.append_only(path, buffering=0, share_delete=False)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
    return os.fdopen(fd, "ab", buffering=0)


def make_folder(folder: Path) -> None:
    """`folder` and its missing parents made: on Linux 0700; on Windows each with its own protected list (winacl:
    you, SYSTEM, Administrators); a plain `mkdir` only when that list cannot be made."""
    folder = Path(folder)
    if folder.is_dir():  # (1.118.0, the T43 review's n5: one look, not one at every parent for each calls-log line)
        return
    for p in reversed([folder, *folder.parents]):
        if p.exists():
            continue
        try:
            if os.name == "nt":
                try:
                    from . import winacl

                    winacl.make_private(p)
                    continue
                except FileExistsError:
                    continue
                except (OSError, AttributeError, ValueError):
                    pass
                p.mkdir()
            else:
                p.mkdir(mode=0o700)
        except FileExistsError:
            pass


class ProcessFile:
    """One process's files under `folder/<source>/`. `header()` gives each new file's first line. Not thread-safe:
    only the log thread writes it."""

    def __init__(self, folder: Path, source: str, t0_ns: int, pid: int, header, limit: int):
        self.folder, self.source, self.t0, self.pid = Path(folder), source, int(t0_ns), int(pid)
        self.header = header
        self.limit = int(limit)
        self.n = 0  # the number of the file being written (0: none opened yet)
        self.path: Path | None = None
        self.paths: list[Path] = []  # every file this process wrote, in order
        self._f = None
        self._size = 0
        self._head = 0  # the header's bytes in the file being written
        self._unsynced = False
        self._torn = False  # the file being written ends in a cut line (a failed write after a short one)
        self._ino = None  # (Linux) the open file's (device, inode), to notice it moved away

    def _next(self) -> None:
        self.close()
        place = self.folder / safe_name(self.source)
        make_folder(place)
        try:
            ensure_format(self.folder)
        except OSError:
            pass
        for n in range(self.n + 1, self.n + 1000):
            path = place / name_of(self.source, self.t0, self.pid, n)
            try:
                self._f = _open_append(path)
            except FileExistsError:
                continue
            self.n, self.path, self._size, self._torn = n, path, 0, False
            self.paths.append(path)
            self._note_ino()
            self._all((json.dumps(self.header(), ensure_ascii=False, separators=(",", ":"), default=str)
                       + "\n").encode("utf-8", "replace"))
            self._head = self._size
            return
        raise OSError(f"no free name for {self.source}'s file in {place}")

    def _note_ino(self) -> None:
        if os.name != "nt" and self._f is not None:
            try:
                st = os.fstat(self._f.fileno())
                self._ino = (st.st_dev, st.st_ino)
            except OSError:
                self._ino = None

    def _all(self, data: bytes) -> int:
        """`data` written until done (a raw file may take part of it); the bytes written. A failure after some were
        written leaves the file torn (its last line cut)."""
        view, done = memoryview(data), 0
        while done < len(data):
            try:
                n = self._f.write(view[done:])
            except BaseException:
                if done:
                    self._torn = True
                raise
            if not n:
                if done:
                    self._torn = True
                raise OSError(28, "the write took nothing (a full disk)")
            done += n
            self._size += n
            self._unsynced = True
        if data:
            self._torn = not data.endswith(b"\n")
        return done

    def _ends_cut(self) -> bool:
        """Whether the file being written ends in a cut line (no line feed last)."""
        if self._torn:
            return True
        try:
            with open(self.path, "rb") as f:
                f.seek(0, os.SEEK_END)
                if f.tell() == 0:
                    return False
                f.seek(-1, os.SEEK_END)
                return f.read(1) != b"\n"
        except OSError:
            return False

    def _reopen(self) -> None:
        """The file being written opened again after a failure closed it (appended to, never made anew); a line feed
        first when it ends in a cut line, so the next record is never glued to it. A folder that is gone is made
        again and a new file begun there (m5)."""
        if not self.path.parent.exists():
            self._next()
            return
        torn = self._ends_cut()
        if os.name == "nt":
            from .. import logs

            self._f = logs.append_only(self.path, buffering=0, share_delete=False)
        else:
            self._f = os.fdopen(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "ab", buffering=0)
        self._note_ino()
        try:
            self._size = os.stat(self.path).st_size
        except OSError:
            pass
        if torn:
            self._all(b"\n")

    def write(self, lines: list[str]) -> None:
        """Lines appended (each a record's JSON, or a `sources`/`legacy`/`end` line), a new file begun first when the
        current one would pass its size. Raises OSError when it cannot write (the log thread counts that), and
        PartialWrite when part was written: how many whole lines, and whether one was cut."""
        if not lines:
            return
        data = [(x + "\n").encode("utf-8", "replace") for x in lines]
        size = sum(len(d) for d in data)
        if self._f is None and self.path is not None and self._size + size <= self.limit:
            self._reopen()
        if self._f is None or (self._size > self._head and self._size + size > self.limit):
            self._next()
        before = self._size
        try:
            self._all(b"".join(data))
        except BaseException as e:
            done = self._size - before
            if not done:
                raise
            whole, run = 0, 0
            for d in data:
                if run + len(d) > done:
                    break
                run += len(d)
                whole += 1
            raise PartialWrite(whole, run < done, e) from e

    def sync(self) -> None:
        if self._f is not None and self._unsynced:
            os.fsync(self._f.fileno())
            self._unsynced = False
        if self._f is not None and self._ino is not None and self._moved():
            self.close()  # (the next write begins a new file where the folder is named)
            self.path = None

    def _moved(self) -> bool:
        """(Linux) whether the open file is no longer at its path: its folder moved away or removed."""
        try:
            st = os.stat(self.path)
        except OSError:
            return True
        return (st.st_dev, st.st_ino) != self._ino

    @property
    def unsynced(self) -> bool:
        return self._unsynced

    @property
    def opened(self) -> bool:
        return self._f is not None

    def close(self) -> None:
        f, self._f = self._f, None
        if f is not None:
            try:
                if self._unsynced:
                    os.fsync(f.fileno())
            except OSError:
                pass
            try:
                f.close()
            except OSError:
                pass
            self._unsynced = False


def read_header(path: Path) -> dict | None:
    """A process file's header (its first line), None when it has none that can be read."""
    try:
        with open(path, "rb") as f:
            first = f.readline(64 * 1024)
        row = json.loads(first.decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None
    return row if isinstance(row, dict) and row.get("format") is not None and "proc" in row else None
