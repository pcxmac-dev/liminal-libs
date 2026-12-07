"""1.117.0 (D23 §1.3, T42; Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md, N10 (a)): the newest lines
of named sources for the apps' log panels (logbook.recent.lines_of), read only; the old text log alone
(logs.tail(follow=False)); this system's own old file beside a path (logs.own_file). No process starts and no port
opens; every folder is the test's own; each test fails with its change undone (logs/2026-12-05/t42/undo.log)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from liminal_libs import logbook, logs
from liminal_libs.logbook import recent, records


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """The test's own log folder, pinned; the process's Terminal ended before and after."""
    logbook.terminal_end(2.0)
    where = tmp_path / "log"
    monkeypatch.setenv("LIMINAL_LOG_DIR", str(where))
    monkeypatch.setenv("LIMINAL_LOG_PINNED", "1")
    yield where
    logbook.terminal_end(2.0)


T0 = 1_764_900_000_000_000_000  # 2025-12-05, in nanoseconds


def _file(where: Path, source: str, pid: int, msgs: list[tuple[int, str]], others: tuple = ()) -> Path:
    """A process file of `source` (pid `pid`) under `where`, its records `msgs` ((seconds after T0, text)), and
    `others` ((source, seconds, text)) written by other sources of the same process."""
    path = where / source / f"{source}.20251205T000000Z-{pid}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    head = {"v": 1, "format": 1, "proc": {"pid": pid}, "sources": [source], "legacy": []}
    out = [json.dumps(head)]
    rows = [(source, s, m) for s, m in msgs] + list(others)
    for n, (src, s, m) in enumerate(sorted(rows, key=lambda r: r[1]), 1):
        rec = records.make(src, "info", m, times={"t": T0 + s * 10**9, "tz": "+00:00", "mono": s})
        out.append(records.dumps({**rec, "seq": n}))
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return path


def _texts(got) -> list[str]:
    return [logs.parse(line).text for _, line in got]


def test_only_the_named_sources_folders_are_read_and_their_lines_merged_by_time(folder, monkeypatch):
    """The panels' lines are those of the processes named, a pattern (`host-*`) naming every host; another source's
    folder is never listed into, so a read no longer grows with every folder (the T37 review's L4), and a line is
    shown with its own process's pid."""
    _file(folder, "app-charts", 11, [(1, "charts one"), (4, "charts two")])
    _file(folder, "host-feed-massive", 22, [(2, "sync massive: 3 rows saved")])
    _file(folder, "app-platform", 33, [(3, "the platform's, not the panel's")])
    _file(folder, "plugin-b3", 44, [(5, "a served plugin's, not the panel's")])
    read = []
    real = recent._tail_records
    monkeypatch.setattr(recent, "_tail_records", lambda path, most: read.append(path.parent.name) or real(path, most))
    got = recent.lines_of(["app-charts", "host-*"], 10, folder=folder)
    assert _texts(got) == ["charts one", "sync massive: 3 rows saved", "charts two"]
    assert sorted(read) == ["app-charts", "host-feed-massive"]
    assert [logs.parse(line).pid for _, line in got] == [11, 22, 11]
    assert [t for t, _ in got] == [T0 + 10**9, T0 + 2 * 10**9, T0 + 4 * 10**9]


def test_keep_picks_the_records_and_the_newest_lines_are_kept(folder):
    """`keep` leaves out what a panel does not show (a plugin's status lines: its own sources and words) before the
    newest `lines` are taken, so lines kept are never crowded out by others."""
    _file(folder, "app-charts", 11, [(s, f"line {s}") for s in range(3, 11)],
          others=(("plugin-b3", 1, "b3: imported"), ("plugin-b3", 2, "b3: another")))
    keep = (lambda rec: rec["source"] == "plugin-b3")  # (its records older than every other: never crowded out)
    assert _texts(recent.lines_of(["app-charts"], 2, folder=folder, keep=keep)) == ["b3: imported", "b3: another"]
    assert _texts(recent.lines_of(["app-charts"], 3, folder=folder)) == ["line 8", "line 9", "line 10"]
    assert recent.lines_of(["app-charts"], 0, folder=folder) == []


def test_a_read_stops_at_its_byte_budget(folder, monkeypatch):
    """At most `read_most` bytes in all a call (the RAM rule): once spent, no further file is read."""
    for pid in range(1, 6):
        p = _file(folder, "app-charts", pid, [(pid, f"from {pid}")])
        stamp = T0 / 1e9 + pid
        os.utime(p, (stamp, stamp))
    read = []
    real = recent._tail_records
    monkeypatch.setattr(recent, "_tail_records", lambda path, most: read.append(path) or real(path, most))
    size = next(iter((folder / "app-charts").iterdir())).stat().st_size
    got = recent.lines_of(["app-charts"], 100, folder=folder, read_most=2 * size)
    assert len(read) == 2 and _texts(got) == ["from 4", "from 5"]  # the newest two files, then the budget is spent
    # an upper bound (the T42 review's n1): a file that would pass it is not read, though the budget is not spent;
    # the first file is read whatever its size
    for budget in (size + 1, 2 * size - 1, 1):
        read.clear()
        assert _texts(recent.lines_of(["app-charts"], 100, folder=folder, read_most=budget)) == ["from 5"]
        assert len(read) == 1


def test_a_read_never_raises_and_a_missing_folder_has_no_lines(folder, tmp_path):
    assert recent.lines_of(["app-charts"], 10, folder=tmp_path / "nowhere") == []
    assert recent.lines_of(None, 10, folder=folder) == []  # (not a list of sources: nothing, never an error)
    _file(folder, "app-charts", 11, [(1, "kept")])
    assert recent.lines_of(["app-charts"], 10, folder=folder, keep=lambda rec: 1 / 0) == []


def test_the_old_text_log_alone_follows_no_process_file(folder, tmp_path):
    """logs.tail(follow=False): the old file's own lines, without the records of the processes that name it (a panel
    that reads its sources itself would show them twice)."""
    old = tmp_path / "store" / "data" / "logs" / "liminal.log"
    old.parent.mkdir(parents=True)
    old.write_text(logs.line("charts", "an old line, before T37") + "\n", encoding="utf-8")
    log = logs.log_to(old.parent.parent / "liminal.db", source="charts")
    log.write("a new line, after T37", console=False)
    assert logbook.flush(2.0)
    assert [logs.parse(x).text for x in logs.tail(old, 10)] == ["an old line, before T37", "a new line, after T37"]
    assert [logs.parse(x).text for x in logs.tail(old, 10, follow=False)] == ["an old line, before T37"]


def test_own_file_is_this_systems_old_log_beside_another_systems_data(folder, monkeypatch, tmp_path):
    """The WSL suite on Windows' data wrote logs/liminal-linux.log there (1.115.0): its panels read that one, not
    Windows' liminal.log (the T37 review's L12); a Logger names the same file."""
    path = tmp_path / "logs" / "liminal.log"
    assert logs.own_file(path) == path and logs.own_file(str(path)) == path
    monkeypatch.setattr(logs, "_another_systems", lambda p: True)
    monkeypatch.setattr(logs, "_system", lambda: "linux")
    assert logs.own_file(path) == tmp_path / "logs" / "liminal-linux.log"
    assert logs.Logger(path, source="charts").path == tmp_path / "logs" / "liminal-linux.log"  # (the same rule)


# -- the T42 review's fixes --------------------------------------------------------------------------------------------
def test_a_folders_listing_keeps_its_newest_alone_and_is_kept_between_reads(folder, monkeypatch):
    """M1: a hosts' folder holds a file for every process it ran (some 290 a day until T44): a listing makes a `Path`
    for its newest FILES_MOST alone, and is kept between reads (one stat of the folder and of the files kept), the
    folder listed again at once when a process starts in it (its own time changes)."""
    where = folder / "host-feed-x"
    where.mkdir(parents=True)
    head = json.dumps({"v": 1, "format": 1, "proc": {"pid": 1}, "sources": ["host-feed-x"], "legacy": []}) + "\n"
    for n in range(2000):
        p = where / f"host-feed-x.20251204T000000Z-{n}.jsonl"
        p.write_text(head, encoding="utf-8")
        os.utime(p, (T0 / 1e9 - 10_000 + n, T0 / 1e9 - 10_000 + n))
    _file(folder, "host-feed-x", 5000, [(1, "the newest")])
    os.utime(where, (T0 / 1e9, T0 / 1e9))  # (the folder's own time long before the listing)
    made, listed = [], []
    real_path, real_scandir = recent.Path, os.scandir
    monkeypatch.setattr(recent, "Path", lambda *a: made.append(a) or real_path(*a))
    here = os.path.normcase(str(where))
    monkeypatch.setattr(os, "scandir", lambda p=".": (listed.append(1) if os.path.normcase(str(p)) == here else None)
                        or real_scandir(p))
    assert _texts(recent.lines_of(["host-*"], 5, folder=folder)) == ["the newest"]
    assert len(made) <= recent.FILES_MOST + 1 and len(listed) == 1
    assert _texts(recent.lines_of(["host-*"], 5, folder=folder)) == ["the newest"]
    assert len(listed) == 1  # (the kept listing: not listed again)
    _file(folder, "host-feed-x", 6000, [(2, "a process started since")])
    assert _texts(recent.lines_of(["host-*"], 5, folder=folder)) == ["the newest", "a process started since"]
    assert len(listed) == 2


def test_a_folder_changed_twice_in_one_tick_of_its_clock_is_listed_again(folder):
    """A file system's clock is coarse (a few milliseconds on Linux): a folder changed again within the tick its time
    was read in keeps that time, so a listing made close to the folder's time is never trusted; one name is a source
    (n2: never its characters)."""
    _file(folder, "app-charts", 1, [(1, "first")])
    where = folder / "app-charts"
    stamp = os.stat(where).st_mtime_ns
    assert _texts(recent.lines_of("app-charts", 10, folder=folder)) == ["first"]
    _file(folder, "app-charts", 2, [(2, "second")])
    os.utime(where, ns=(stamp, stamp))  # (the second change in the same tick: the folder's time as it was)
    assert _texts(recent.lines_of("app-charts", 10, folder=folder)) == ["first", "second"]


def _named(where: Path, source: str, pid: int, msg: str, s: int, head_legacy=(), later_legacy=()) -> None:
    """A process file naming `head_legacy` in its header and `later_legacy` in a later `legacy` line."""
    path = where / source / f"{source}.20251205T000000Z-{pid}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [json.dumps({"v": 1, "format": 1, "proc": {"pid": pid}, "sources": [source],
                        "legacy": [recent.key_of(p) for p in head_legacy]})]
    if later_legacy:
        rows.append(json.dumps({"t": T0, "at": "x", "tz": "+00:00",
                                "legacy": [recent.key_of(p) for p in later_legacy]}))
    rec = records.make(source, "info", msg, times={"t": T0 + s * 10**9, "tz": "+00:00", "mono": s})
    rows.append(records.dumps({**rec, "seq": 1}))
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def test_one_databases_lines_are_its_own_processes_alone(folder, tmp_path, monkeypatch):
    """m3: several integrators, each on its own database, write one log folder: a database's panel shows the processes
    that name an old file beside it (whatever its name: liminal.log, liminal-linux.log; in the header or a later
    line), never another database's or one that names none; a file whose header names it is never read further."""
    main, other = tmp_path / "main" / "logs", tmp_path / "other" / "logs"
    _named(folder, "app-integrator", 11, "fetcher: the main database's pass", 1, head_legacy=[main / "liminal.log"])
    _named(folder, "app-integrator", 22, "fetcher: the other's pass", 2, head_legacy=[other / "liminal.log"])
    _named(folder, "host-feed-massive", 33, "sync massive: the other's rows", 3, head_legacy=[other / "liminal.log"])
    _named(folder, "host-feed-massive", 44, "sync massive: the main's rows (Linux)", 4,
           later_legacy=[main / "liminal-linux.log"])
    _named(folder, "app-charts", 55, "a test's line, no database", 5)
    sources = ["app-charts", "app-integrator", "host-*"]
    scanned = []
    real = recent._scan
    monkeypatch.setattr(recent, "_scan", lambda path, size: scanned.append(path.name) or real(path, size))
    assert _texts(recent.lines_of(sources, 10, folder=folder, legacy_dir=main)) == [
        "fetcher: the main database's pass", "sync massive: the main's rows (Linux)"]
    assert scanned and not [n for n in scanned if n.endswith("-11.jsonl")]  # (its header names the database's)
    assert _texts(recent.lines_of(sources, 10, folder=folder, legacy_dir=str(other))) == [
        "fetcher: the other's pass", "sync massive: the other's rows"]
    assert len(recent.lines_of(sources, 10, folder=folder)) == 5  # (no database named: every process's)


# -- 1.118.2: the T42 verify's not-blocking 2, 3 and 4 (Desktop/planning/logs/2026-12-05/t42/verify.md) ---------------
def _clock(monkeypatch) -> list:
    """recent's monotonic clock, the test's own (time.time_ns as it is): [seconds]."""
    import time as real_time
    from types import SimpleNamespace

    now = [1000.0]
    monkeypatch.setattr(recent, "time", SimpleNamespace(monotonic=lambda: now[0], time_ns=real_time.time_ns))
    return now


def _old_files(where: Path, source: str, pids, base_s: float) -> list[Path]:
    """Process files of `source`, one record each ("from <pid>"), their times base_s + n (older first), the folder's
    own time long before the listing (so a listing is kept)."""
    made = []
    for n, pid in enumerate(pids):
        p = _file(where, source, pid, [(n, f"from {pid}")])
        os.utime(p, (base_s + n, base_s + n))
        made.append(p)
    os.utime(where / source, (base_s - 10_000, base_s - 10_000))
    return made


def test_a_kept_listing_is_listed_again_after_list_keep_s(folder, monkeypatch):
    """UL5: a folder's listing is kept LIST_KEEP_S (60 s) at most: a long-running process's file that fell out of the
    newest kept and writes again (its folder's time unchanged: a write lists nothing) is seen at the next listing once
    that time is past, not before. Undone (the expiry not looked at), it is never seen while nothing starts there."""
    now = _clock(monkeypatch)
    monkeypatch.setattr(recent, "FILES_MOST", 3)
    base = T0 / 1e9
    files = _old_files(folder, "host-feed-k", [1, 2, 3, 4], base)  # (pid 1 the oldest: not among the 3 kept)
    assert _texts(recent.lines_of(["host-*"], 10, folder=folder)) == ["from 2", "from 3", "from 4"]
    os.utime(files[0], (base + 100, base + 100))  # (pid 1 writes again: its file the newest now)
    os.utime(folder / "host-feed-k", (base - 10_000, base - 10_000))
    now[0] += recent.LIST_KEEP_S - 1
    assert "from 1" not in _texts(recent.lines_of(["host-*"], 10, folder=folder))  # (the kept listing)
    now[0] += 2  # (past LIST_KEEP_S since the listing)
    assert "from 1" in _texts(recent.lines_of(["host-*"], 10, folder=folder))


def test_a_kept_listing_of_fewer_files_than_asked_is_listed_again(folder, monkeypatch):
    """UL6: a listing kept for the newest 2 files does not answer a read that asks for 4: the folder is listed again.
    Undone (a kept listing used whatever it holds), the read gets 2 files' lines where 4 are there."""
    _clock(monkeypatch)
    _old_files(folder, "host-feed-f", [1, 2, 3, 4], T0 / 1e9)
    monkeypatch.setattr(recent, "FILES_MOST", 2)
    assert _texts(recent.lines_of(["host-*"], 10, folder=folder)) == ["from 3", "from 4"]
    monkeypatch.setattr(recent, "FILES_MOST", 4)
    assert _texts(recent.lines_of(["host-*"], 10, folder=folder)) == ["from 1", "from 2", "from 3", "from 4"]


def test_records_for_keeps_its_folders_listing_between_reads(folder, tmp_path, monkeypatch):
    """UL12: records_for (logs.tail's merge, the panels of 0.2.34 and before) lists each folder's newest FILES_MOST
    alone and keeps the listing between reads, as lines_of does: two reads list the folder once. Undone (every file
    listed at every read), the folder is listed at each."""
    _clock(monkeypatch)
    old = tmp_path / "store" / "logs" / "liminal.log"
    for n in range(5):
        _named(folder, "app-integrator", 10 + n, f"pass {n}", n, head_legacy=[old])
    os.utime(folder / "app-integrator", (T0 / 1e9 - 10_000, T0 / 1e9 - 10_000))
    here = os.path.normcase(str(folder / "app-integrator"))
    listed = []
    real = os.scandir
    monkeypatch.setattr(os, "scandir", lambda p=".": (listed.append(1) if os.path.normcase(str(p)) == here else None)
                        or real(p))
    want = [f"pass {n}" for n in range(5)]
    assert [logs.parse(x).text for _, x in recent.records_for(old, 10, folder=folder)] == want
    assert [logs.parse(x).text for _, x in recent.records_for(old, 10, folder=folder)] == want
    assert len(listed) == 1


def test_a_file_listed_before_its_header_is_written_shows_its_pid_once_it_is(folder):
    """P9: a process file listed while it is still empty (its header not written yet) keeps no header: once the
    header is there, its lines show its own pid. Undone (the missing header kept for good), they show pid 0 (with
    `legacy_dir` too: its file is still taken for its database's, by `_scan`, which reads the header itself)."""
    where = folder / "app-charts"
    where.mkdir(parents=True)
    path = where / "app-charts.20251205T000000Z-77.jsonl"
    path.write_bytes(b"")  # (made by the process, its header a moment later)
    assert recent.lines_of(["app-charts"], 10, folder=folder) == []
    _file(folder, "app-charts", 77, [(1, "after its header")])
    got = recent.lines_of(["app-charts"], 10, folder=folder)
    assert _texts(got) == ["after its header"] and logs.parse(got[0][1]).pid == 77


def test_two_polls_scanning_one_file_at_once_advance_it_once(folder, tmp_path, monkeypatch):
    """P11, by its order: a second poll scans a file while the first is between its read and its advance (the threaded
    servers); the position is then the file's size, not twice what was read, and a `legacy` line written after is
    read. Undone (each poll adds what it read to the shared position), the position passes the file's end and the
    later line naming the database is never read."""
    path = folder / "host-feed-p" / "host-feed-p.20251205T000000Z-9.jsonl"
    path.parent.mkdir(parents=True)
    head = json.dumps({"v": 1, "format": 1, "proc": {"pid": 9}, "sources": ["host-feed-p"], "legacy": []}) + "\n"
    path.write_bytes(head.encode())
    recent._scan(path, path.stat().st_size)  # (cached: the header read)
    rows = "".join(json.dumps({"t": T0 + n, "level": "info", "source": "host-feed-p", "msg": f"r{n}"}) + "\n"
                   for n in range(20))
    with open(path, "ab") as f:
        f.write(rows.encode())
    size = path.stat().st_size
    real_open = open
    inner = []

    class Between:  # (the first poll's file: the second poll runs whole once the first has read)
        def __init__(self, f):
            self.f = f

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return self.f.__exit__(*a)

        def seek(self, n):
            return self.f.seek(n)

        def read(self, n):
            data = self.f.read(n)
            if not inner:
                inner.append(1)
                recent._scan(path, size)
            return data

    with monkeypatch.context() as m:
        m.setattr(recent, "open", lambda p, mode="r", *a, **k: Between(real_open(p, mode, *a, **k)), raising=False)
        recent._scan(path, size)
    assert inner and recent._cache[str(path)][0] == size
    other = tmp_path / "other" / "logs" / "liminal.log"
    with open(path, "ab") as f:
        f.write((json.dumps({"t": T0 + 99, "legacy": [recent.key_of(other)]}) + "\n").encode())
    legacy, pid = recent._scan(path, path.stat().st_size)
    assert recent.key_of(other) in legacy and pid == 9


# -- 1.118.2: the O17 review's 8 (Desktop/planning/logs/2026-12-07/O17-followups/libs/review.md) ----------------------
def test_a_scans_paths_are_a_copy_no_later_scan_changes(tmp_path):
    """The review's 8, by its order: the paths one poll's `_scan` gives are a copy taken under the lock, so a second
    poll that finds a new `legacy` line while the first is still looking through them (`_in_dir`) changes nothing it
    holds (a set changed while looped over raises). Undone (the shared set given), the first poll's paths grow."""
    path = tmp_path / "f" / "host-x.20251205T000000Z-9.jsonl"
    path.parent.mkdir(parents=True)
    head = {"v": 1, "format": 1, "proc": {"pid": 9}, "sources": ["host-x"], "legacy": []}
    path.write_text(json.dumps(head) + "\n", encoding="utf-8")
    first, pid = recent._scan(path, path.stat().st_size)
    assert first == frozenset() and pid == 9
    other = recent.key_of(tmp_path / "other" / "logs" / "liminal.log")
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"t": T0, "legacy": [other]}) + "\n")
    later, _ = recent._scan(path, path.stat().st_size)
    assert other in later and other not in first and first == frozenset()
