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
