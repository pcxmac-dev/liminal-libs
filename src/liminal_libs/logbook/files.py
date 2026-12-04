"""A process file (D23 §3.3, your Q9 answer: one JSON-lines file per process, which is also the backlog).

- **Its name:** `<folder>/<main source>/<main source>.<start, UTC, yyyymmddThhmmssZ>-<pid>.jsonl`; past its size
  (8 MiB) the next is `...-<pid>.2.jsonl`, and so on. A name already there (the same process starting its Terminal
  again within a second) is never written into: the next number is taken. A writer never renames its files, never
  cuts them and never removes them.
- **One record per line.** The first line of each file is its header: `{"v": 1, "format": 1, "proc": {...},
  "sources": [...], "ships": ..., "folder": ..., "scope": ..., "sink": ...}` (and `"legacy"`: the old text files whose
  lines this process's shims wrote before D23, so the apps' panels follow them: logbook.recent). A later
  `{"sources": [...]}` or `{"legacy": [...]}` line adds what was registered after.
- **The `end` line:** a graceful end writes `{"end": {"t", "tz", "seq", "dropped"}}` last. A file of an ended process
  without it ended uncleanly.
- **Permissions:** on Linux the folders 0700 and the files 0600; on Windows the project folder's access list."""
from __future__ import annotations

import hashlib
import json
import os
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


def name_of(source: str, t0_ns: int, pid: int, n: int = 1) -> str:
    return f"{source}.{start_label(t0_ns)}-{pid}{'' if n <= 1 else f'.{n}'}{SUFFIX}"


def _open_append(path: Path):
    """`path` made (never one that is there: FileExistsError) and opened to append, binary, unbuffered: on Windows
    through logs.append_only (one step at the end, others may read and move it), elsewhere 0600."""
    if os.name == "nt":
        from .. import logs

        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)
        os.close(fd)
        return logs.append_only(path, buffering=0)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
    return os.fdopen(fd, "ab", buffering=0)


def make_folder(folder: Path) -> None:
    if os.name == "nt":
        folder.mkdir(parents=True, exist_ok=True)
        return
    for p in reversed([folder, *folder.parents]):
        if not p.exists():
            try:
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

    def _next(self) -> None:
        self.close()
        place = self.folder / self.source
        make_folder(place)
        for n in range(self.n + 1, self.n + 1000):
            path = place / name_of(self.source, self.t0, self.pid, n)
            try:
                self._f = _open_append(path)
            except FileExistsError:
                continue
            self.n, self.path, self._size = n, path, 0
            self.paths.append(path)
            self._raw(json.dumps(self.header(), ensure_ascii=False, separators=(",", ":"), default=str))
            self._head = self._size
            return
        raise OSError(f"no free name for {self.source}'s file in {place}")

    def _raw(self, line: str) -> None:
        data = (line + "\n").encode("utf-8", "replace")
        self._f.write(data)
        self._size += len(data)
        self._unsynced = True

    def _reopen(self) -> None:
        """The file being written opened again after a failure closed it (appended to, never made anew)."""
        if os.name == "nt":
            from .. import logs

            self._f = logs.append_only(self.path, buffering=0)
        else:
            self._f = os.fdopen(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "ab", buffering=0)
        try:
            self._size = os.stat(self.path).st_size
        except OSError:
            pass

    def write(self, lines: list[str]) -> None:
        """Lines appended (each a record's JSON, or a `sources`/`legacy`/`end` line), a new file begun first when the
        current one would pass its size. Raises OSError when it cannot write (the log thread counts that)."""
        if not lines:
            return
        size = sum(len(x.encode("utf-8", "replace")) + 1 for x in lines)
        if self._f is None and self.path is not None and self._size + size <= self.limit:
            self._reopen()
        if self._f is None or (self._size > self._head and self._size + size > self.limit):
            self._next()
        self._f.write(("\n".join(lines) + "\n").encode("utf-8", "replace"))
        self._size += size
        self._unsynced = True

    def sync(self) -> None:
        if self._f is not None and self._unsynced:
            os.fsync(self._f.fileno())
            self._unsynced = False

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
