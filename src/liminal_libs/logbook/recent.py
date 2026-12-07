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
those sources are listed, and it does not depend on the name an old file had on a system (the Linux suite's panels
named Windows' `liminal.log`, while Linux's processes named `liminal-linux.log`: they froze, the T37 review's L12). It
reads at most READ_MOST bytes in all a call, lets a caller keep only the records it shows (`keep`), and only the
processes of one database (`legacy_dir`: the folder of the old file they name; several integrators on their own
databases share one log folder).

The listing (the T37 review's L4, the T42 review's M1): a folder holds a file for every process its source ran (the
hosts start some 290 a day, kept until T44 moves taken files away). A listing keeps only a folder's newest FILES_MOST
as it goes (a `Path` made for those alone), and is kept LIST_KEEP_S: a read in between stats the folder and the files
kept, and lists the folder again at once when its own time changed (a process started in it) or changed within
RACY_NS of the listing (a file system's coarse clock could hide a second change). A poll then costs one stat a folder
and FILES_MOST at most, however large a folder grows; a long-running process's file that fell out of the kept files
and writes again is seen at the next listing, within LIST_KEEP_S."""
from __future__ import annotations

import fnmatch
import heapq
import json
import os
import threading
import time
from pathlib import Path

from . import records
from .files import SUFFIX, read_header

FILES_MOST = 256
CACHE_MOST = 4096
SCAN_MOST = 16 << 20  # a file larger than this is not scanned whole for its legacy lines (its header still counts)
READ_MOST = 4 << 20  # lines_of: at most this many bytes read in all, a call (the RAM rule)
LIST_KEEP_S = 60.0  # a folder's newest files kept this long between its listings (the T42 review's M1)
RACY_NS = 2 * 10**9  # a folder whose time is this close to its listing's is listed again at every read

_cache: dict[str, list] = {}  # path -> [bytes scanned, set of legacy paths, pid]
_pids: dict[str, tuple] = {}  # lines_of: a process file's (pid, its header's legacy paths), read once from its header
_lists: dict[str, tuple] = {}  # a folder -> (its mtime_ns, listed at: monotonic, ns; most, [(mtime, path)])
_lock = threading.Lock()


def key_of(path) -> str:
    try:
        return os.path.normcase(str(Path(path).resolve()))
    except (OSError, ValueError):
        return os.path.normcase(str(path))


def _scan(path: Path, size: int) -> tuple[frozenset, int | None]:
    """The legacy paths a file names (its header's and its later lines'), read on from where it was last read.
    1.118.2 (the T42 verify's P11): two polls looking through one file at once (the servers are threaded) each read
    from the position they took, and the position is set under `_lock` from it (never added to twice: a `legacy` line
    in the bytes skipped would never be read). The paths given are a copy taken under `_lock` (the O17 review's 8):
    the shared set, looped over by a poll while another one adds to it, would raise."""
    k = str(path)
    with _lock:
        got = _cache.get(k)
    if got is None:
        head = read_header(path)
        if head is None:
            return frozenset(), None
        legacy = set(head.get("legacy") or [])
        pid = (head.get("proc") or {}).get("pid")
        got = [0, legacy, pid if isinstance(pid, int) else None]
    with _lock:
        start = got[0]
    if size > start and size <= SCAN_MOST:
        try:
            with open(path, "rb") as f:
                f.seek(start)
                data = f.read(size - start)
        except OSError:
            data = b""
        end = data.rfind(b"\n")
        if end >= 0:
            found = [p for raw in data[:end].split(b"\n") for p in _legacy_of(raw)]
            with _lock:
                got[1].update(found)
                got[0] = max(got[0], start + end + 1)
    with _lock:
        if len(_cache) >= CACHE_MOST:
            _cache.clear()
        _cache[k] = got
        return frozenset(got[1]), got[2]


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


def _first(x):
    return x[0]


def _files(folder: Path, sources=None, most: int | None = None) -> list[tuple[float, Path]]:
    """The process files under `folder`, the newest first; with `sources` (names or fnmatch patterns: `host-*`), only
    those of the folders whose names match (1.117.0); with `most`, the newest `most` alone, each folder's listing kept
    between reads (`_newest_in`, the T42 review's M1)."""
    out: list[tuple[float, str]] = []
    try:
        entries = list(os.scandir(folder))
    except OSError:
        return []
    wanted = None if sources is None else [str(s) for s in sources if s]
    for d in entries:
        try:
            if d.name.startswith(".") or (wanted is not None and not any(fnmatch.fnmatchcase(d.name, w)
                                                                         for w in wanted)):
                continue
            if not d.is_dir():
                continue
            out.extend(_newest_in(d.path, most))
        except OSError:
            continue
    if most is None:
        out.sort(key=_first, reverse=True)
    else:
        out = heapq.nlargest(most, out, key=_first)
    return [(mtime, Path(p)) for mtime, p in out]


def _listed(where: str):
    """(mtime, path) of each process file directly in `where`, as the listing goes (a file gone meanwhile left out)."""
    with os.scandir(where) as it:
        for e in it:
            try:
                if e.name.endswith(SUFFIX) and e.is_file():
                    yield e.stat().st_mtime, e.path
            except OSError:
                continue


def _newest_in(where: str, most: int | None) -> list[tuple[float, str]]:
    """The newest `most` process files in the folder `where` (all when None), as (mtime, path), the newest first. Kept
    LIST_KEEP_S: until then a read stats only the files kept (their times move as they are written), unless the
    folder's own time changed, or is within RACY_NS of the listing (two changes in one tick of a coarse clock)."""
    if most is None:
        return sorted(_listed(where), key=_first, reverse=True)
    key = os.path.normcase(where)
    now = time.monotonic()
    stamp = os.stat(where).st_mtime_ns
    with _lock:
        got = _lists.get(key)
    if (got is not None and got[0] == stamp and now - got[1] < LIST_KEEP_S and got[2] - got[0] >= RACY_NS
            and got[3] >= most):
        fresh = []
        for _, p in got[4]:
            try:
                fresh.append((os.stat(p).st_mtime, p))
            except OSError:
                continue  # (gone: moved away, or a test's)
        return heapq.nlargest(most, fresh, key=_first)
    listed_ns = time.time_ns()
    kept = heapq.nlargest(most, _listed(where), key=_first)
    with _lock:
        if len(_lists) >= CACHE_MOST:
            _lists.clear()
        _lists[key] = (stamp, now, listed_ns, most, kept)
    return kept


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
        for n, (mtime, path) in enumerate(_files(where, most=FILES_MOST)):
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


def _head_of(path: Path) -> tuple:
    """A process file's pid and its header's legacy paths (read once, kept for CACHE_MOST files). 1.118.2 (the T42
    verify's P9): a file listed before its header is written (none read yet) keeps nothing, as `_scan` keeps
    nothing: its header is read again at the next poll, so its lines are never shown as pid 0's for good."""
    k = str(path)
    with _lock:
        if k in _pids:
            return _pids[k]
    head = read_header(path)
    if head is None:
        return None, frozenset()
    pid = (head.get("proc") or {}).get("pid") if head is not None else None
    pid = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
    legacy = head.get("legacy") if head is not None else None
    got = (pid, frozenset(p for p in legacy if isinstance(p, str)) if isinstance(legacy, list) else frozenset())
    with _lock:
        if len(_pids) >= CACHE_MOST:
            _pids.clear()
        _pids[k] = got
    return got


def _pid_of(path: Path) -> int | None:
    """A process file's pid, from its header (read once, kept for CACHE_MOST files)."""
    return _head_of(path)[0]


def _in_dir(paths, want_dir: str) -> bool:
    return any(os.path.normcase(os.path.dirname(p)) == want_dir for p in paths)


def _names_dir(path: Path, size: int, want_dir: str) -> tuple[bool, int | None]:
    """Whether a process file names an old file in the folder `want_dir` (key_of's form), in its header or a later
    `legacy` line, whatever the old file's name (liminal.log, liminal-linux.log); and its pid. The header alone when it
    names one (a process names its database's as it starts); else its later lines too (`_scan`: read on from where it
    was last read, at most SCAN_MOST a file; not counted in a read's budget)."""
    pid, head = _head_of(path)
    if _in_dir(head, want_dir):
        return True, pid
    legacy, _ = _scan(path, size)
    return _in_dir(legacy, want_dir), pid


def lines_of(sources, lines: int = 200, most_bytes: int = 64 * 1024, folder: Path | None = None, keep=None,
             read_most: int = READ_MOST, legacy_dir=None) -> list:
    """1.117.0 (D23 §1.3, T42): the newest `lines` records of the processes whose main sources are `sources` (their
    folders' names, or fnmatch patterns: `host-*`; one name as a str), oldest first, each as (t, line) in logs.line's
    form without the info level (as `records_for`). Only the records `keep(record)` keeps (all when None); with
    `legacy_dir`, only the processes whose header (or a later `legacy` line) names an old file in that folder (one
    database's: logs/ beside it). Only the matching folders are listed, their newest FILES_MOST files looked at (the
    listing kept between reads: `_newest_in`), `most_bytes` of each read from its end, at most `read_most` bytes in
    all (the first file is read whatever its size; no later one that would pass the budget; a file whose header names
    no old file in `legacy_dir` is looked through for a later `legacy` line besides, `_names_dir`). Read only, for the
    admin's panels (who may see them is the caller's to decide). Never raises."""
    try:
        from . import folder as log_folder

        where = Path(folder) if folder is not None else log_folder()
        want = max(0, int(lines))
        names = [sources] if isinstance(sources, str) else list(sources)
        want_dir = key_of(legacy_dir) if legacy_dir is not None else None
        got: list[tuple[int, str]] = []
        oldest, spent, read = None, 0, 0
        for mtime, path in _files(where, names, FILES_MOST):
            if want == 0:
                break
            if len(got) >= want and oldest is not None and mtime * 1e9 < oldest:
                break  # (an older file holds only older records)
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if want_dir is not None:
                mine, pid = _names_dir(path, size, want_dir)
                if not mine:
                    continue  # (another database's process)
            else:
                pid = _pid_of(path)
            cost = min(size, most_bytes)
            if read and spent + cost > read_most:
                break  # (the budget is an upper bound once a file was read: the T42 review's n1)
            spent, read = spent + cost, read + 1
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
