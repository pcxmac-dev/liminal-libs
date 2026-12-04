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
the page's to decide (T42)."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from . import records
from .files import SUFFIX, read_header

FILES_MOST = 256
CACHE_MOST = 4096
SCAN_MOST = 16 << 20  # a file larger than this is not scanned whole for its legacy lines (its header still counts)

_cache: dict[str, list] = {}  # path -> [bytes scanned, set of legacy paths, pid]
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


def _files(folder: Path) -> list[tuple[float, Path]]:
    out = []
    try:
        sources = list(os.scandir(folder))
    except OSError:
        return out
    for d in sources:
        try:
            if not d.is_dir() or d.name.startswith("."):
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
