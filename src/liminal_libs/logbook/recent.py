"""The newest lines for the apps' log panels (N10 (a): kept; read only): charts' activity tail and its plugins' status
lines read `liminal.log` through logs.tail. From T37 the processes that wrote that file write their process files
instead, so the old file stops growing; `logs.tail` then follows the process files whose header (or a later
`{"legacy": [...]}` line) names that old file, and merges their newest records, shown as text in logs.line's form,
with the old file's own last lines by time.

1.116.3: every line form a process file has held is read: records with `at` (1.116.3) and without; `sources` and
`legacy` lines as 1.116.0 wrote them (`{"legacy": ...}` first), as 1.116.1 and 1.116.2 did (`{"t": ..., "tz": ...,
"legacy": ...}`: their later `legacy` lines were not followed, and their `sources` lines were shown as empty records)
and as 1.116.3 does (`at` beside `t`). Only a record (a `level` and a `source`) is shown.

Bounded (the RAM rule): at most FILES_MOST files looked at a read, `most_bytes` of each read from its end, a cache of
CACHE_MOST files' names. Nothing here writes, moves or removes a file. Who may see the panels (the admin only, N10) is
the page's to decide (T42).

1.117.0 (D23 §1.3, T42): `lines_of`, the newest lines of named sources (the design's `recent`): only the folders of
those sources are listed, so a read no longer grows with every other source's folder (the T37 review's L4), and it
does not depend on the name an old file had on a system (the Linux suite's panels named Windows' `liminal.log`, while
Linux's processes named `liminal-linux.log`: they froze, the T37 review's L12). It reads at most READ_MOST bytes in
all a call, and lets a caller keep only the records it shows (`keep`)."""
from __future__ import annotations

import fnmatch
import json
import os
import threading
from pathlib import Path

from . import records
from .files import SUFFIX, read_header

FILES_MOST = 256
CACHE_MOST = 4096
SCAN_MOST = 16 << 20  # a file larger than this is not scanned whole for its legacy lines (its header still counts)
READ_MOST = 4 << 20  # lines_of: at most this many bytes read in all, a call (the RAM rule)

_cache: dict[str, list] = {}  # path -> [bytes scanned, set of legacy paths, pid]
_pids: dict[str, int | None] = {}  # lines_of: a process file's pid, read once from its header
_lock = threading.Lock()


def key_of(path) -> str:
    try:
        return os.path.normcase(str(Path(path).resolve()))
    except (OSError, ValueError):
        return os.path.normcase(str(path))


def _scan(path: Path, size: int) -> tuple[set, int | None]:
    """The legacy paths a file names (its header's and its later lines'), read on from where it was last read."""
    k = str(path)
    with _lock:
        got = _cache.get(k)
    if got is None:
        head = read_header(path)
        if head is None:
            return set(), None
        legacy = set(head.get("legacy") or [])
        pid = (head.get("proc") or {}).get("pid")
        got = [0, legacy, pid if isinstance(pid, int) else None]
    if size > got[0] and size <= SCAN_MOST:
        try:
            with open(path, "rb") as f:
                f.seek(got[0])
                data = f.read(size - got[0])
        except OSError:
            data = b""
        end = data.rfind(b"\n")
        if end >= 0:
            for raw in data[:end].split(b"\n"):
                got[1].update(_legacy_of(raw))
            got[0] += end + 1
    with _lock:
        if len(_cache) >= CACHE_MOST:
            _cache.clear()
        _cache[k] = got
    return got[1], got[2]


def _legacy_of(raw: bytes) -> list:
    """The paths a `legacy` line names, in any of its forms (with or without its time first); none for another line (a
    record whose fields hold a `legacy` is a record: it has a `level`)."""
    if b'"legacy"' not in raw:
        return []
    try:
        row = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(row, dict) or "level" in row or not isinstance(row.get("legacy"), list):
        return []
    return [p for p in row["legacy"] if isinstance(p, str)]


def is_record(row) -> bool:
    """Whether a line read is a record (not a header, a `sources`, `legacy` or `end` line): a number `t`, a `level`
    and a `source`, with `at` or without."""
    return (isinstance(row, dict) and isinstance(row.get("t"), int) and isinstance(row.get("level"), str)
            and isinstance(row.get("source"), str))


def _files(folder: Path, sources=None) -> list[tuple[float, Path]]:
    """The process files under `folder`, the newest first; with `sources` (names or fnmatch patterns: `host-*`), only
    those of the folders whose names match (1.117.0)."""
    out = []
    try:
        entries = list(os.scandir(folder))
    except OSError:
        return out
    wanted = None if sources is None else [str(s) for s in sources if s]
    for d in entries:
        try:
            if d.name.startswith(".") or (wanted is not None and not any(fnmatch.fnmatchcase(d.name, w)
                                                                         for w in wanted)):
                continue
            if not d.is_dir():
                continue
            for e in os.scandir(d.path):
                if e.name.endswith(SUFFIX) and e.is_file():
                    out.append((e.stat().st_mtime, Path(e.path)))
        except OSError:
            continue
    out.sort(key=lambda x: x[0], reverse=True)
    return out


def _tail_records(path: Path, most_bytes: int) -> list[dict]:
    try:
        with open(path, "rb") as f:
            size = f.seek(0, os.SEEK_END)
            f.seek(max(0, size - most_bytes))
            data = f.read()
    except OSError:
        return []
    rows = data.split(b"\n")
    if size > most_bytes:
        rows = rows[1:]
    out = []
    for raw in rows:
        if not raw.startswith(b'{"t":'):
            continue
        try:
            rec = json.loads(raw)
        except ValueError:
            continue  # (a partial last line, still being written)
        if is_record(rec):
            out.append(rec)
    return out


def records_for(legacy_path, lines: int = 200, most_bytes: int = 64 * 1024, folder: Path | None = None) -> list:
    """The newest `lines` records written by processes whose shims stood for `legacy_path`, oldest first, each as
    (t, line). Never raises."""
    try:
        from . import folder as log_folder

        where = Path(folder) if folder is not None else log_folder()
        want = key_of(legacy_path)
        got: list[tuple[int, str]] = []
        oldest = None
        for n, (mtime, path) in enumerate(_files(where)):
            if n >= FILES_MOST:
                break
            if len(got) >= lines and oldest is not None and mtime * 1e9 < oldest:
                break  # (an older file holds only older records)
            try:
                size = path.stat().st_size
            except OSError:
                continue
            legacy, pid = _scan(path, size)
            if want not in legacy:
                continue
            for rec in _tail_records(path, most_bytes):
                got.append((rec["t"], records.line(rec, pid=pid if pid is not None else 0, levels=False)))
            got.sort(key=lambda x: x[0])
            got = got[-lines:] if lines > 0 else []
            oldest = got[0][0] if got else None
        return got
    except Exception:  # noqa: BLE001 - a panel never fails for its lines
        return []


def _pid_of(path: Path) -> int | None:
    """A process file's pid, from its header (read once, kept for CACHE_MOST files)."""
    k = str(path)
    with _lock:
        if k in _pids:
            return _pids[k]
    head = read_header(path)
    pid = (head.get("proc") or {}).get("pid") if head is not None else None
    pid = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
    with _lock:
        if len(_pids) >= CACHE_MOST:
            _pids.clear()
        _pids[k] = pid
    return pid


def lines_of(sources, lines: int = 200, most_bytes: int = 64 * 1024, folder: Path | None = None, keep=None,
             read_most: int = READ_MOST) -> list:
    """1.117.0 (D23 §1.3, T42): the newest `lines` records of the processes whose main sources are `sources` (their
    folders' names, or fnmatch patterns: `host-*`), oldest first, each as (t, line) in logs.line's form without the
    info level (as `records_for`). Only the records `keep(record)` keeps (all when None). Only the matching folders
    are listed; at most FILES_MOST files are looked at, `most_bytes` of each read from its end, `read_most` bytes in
    all. Read only, for the admin's panels (who may see them is the caller's to decide). Never raises."""
    try:
        from . import folder as log_folder

        where = Path(folder) if folder is not None else log_folder()
        want = max(0, int(lines))
        got: list[tuple[int, str]] = []
        oldest, spent = None, 0
        for n, (mtime, path) in enumerate(_files(where, list(sources))):
            if n >= FILES_MOST or spent >= read_most or want == 0:
                break
            if len(got) >= want and oldest is not None and mtime * 1e9 < oldest:
                break  # (an older file holds only older records)
            try:
                spent += min(path.stat().st_size, most_bytes)
            except OSError:
                continue
            pid = _pid_of(path)
            for rec in _tail_records(path, most_bytes):
                if keep is not None and not keep(rec):
                    continue
                got.append((rec["t"], records.line(rec, pid=pid if pid is not None else 0, levels=False)))
            got.sort(key=lambda x: x[0])
            got = got[-want:]
            oldest = got[0][0] if len(got) >= want else None
        return got
    except Exception:  # noqa: BLE001 - a panel never fails for its lines
        return []


def merged(old_lines: list[str], new: list[tuple[int, str]], lines: int) -> list[str]:
    """The old file's last lines and the process files' records, by time (a line with no time stays after the one
    before it), the newest `lines`."""
    if not new:
        return old_lines[-lines:] if lines > 0 else []
    from ..logs import parse

    groups: list[tuple[int, int, list[str]]] = []
    t_last = -(1 << 62)
    for i, text in enumerate(old_lines):
        entry = parse(text)
        if entry is not None and entry.at is not None:
            try:
                t_last = int(entry.at.timestamp() * 1e9)
            except (OverflowError, OSError, ValueError):
                pass
            groups.append((t_last, i, [text]))
        elif groups:
            groups[-1][2].append(text)
        else:
            groups.append((t_last, i, [text]))
    base = len(old_lines)
    for j, (t, text) in enumerate(new):
        groups.append((t, base + j, text.split("\n")))
    groups.sort(key=lambda g: (g[0], g[1]))
    out = [x for _, _, texts in groups for x in texts]
    return out[-lines:] if lines > 0 else []
