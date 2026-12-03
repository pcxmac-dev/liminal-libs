"""1.113.0: stored_series' bars listed in full at a feed's first listing in a process (unless the cache file beside
the feed files vouches for the file), then kept up to date from each feed's change log (feeds._Listing), and listed
in full again where the log cannot vouch. Before, the listing was made again in full (a seek per series through
massive.db's 1 TB) after every minute another process wrote and after every wake from quiet; the live app's symbol
list took 22-34 s cold (2026-12-02), a time not reproduced here. Each test holds the listing against a full scan of
the files made the old way (the truth), on stand-in files only."""
from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest

from liminal_libs.storage import Store, feeds
from liminal_libs.storage.common import _distinct

pytestmark = pytest.mark.usefixtures("stand_in_environment")  # its code reads this process's environment

TABLES = feeds._BAR_TABLES


@pytest.fixture
def scans(monkeypatch):
    """The full listings made (a loose index scan of a bar table), counted; every listing asked afresh."""
    seen: list[str] = []
    real = feeds._distinct

    def counted(conn, table, cols, rest):
        if table in TABLES:
            seen.append(table)
        return real(conn, table, cols, rest)
    monkeypatch.setattr(feeds, "_distinct", counted)
    monkeypatch.setattr(feeds, "STORED_SERIES_S", 0.0)
    return seen


def _rows(conn, table: str, rows: list[tuple], stored_at: int | None = None) -> None:
    extra = ", derivation" if table == "built_bars" else ""
    with conn:
        conn.executemany(f"INSERT OR REPLACE INTO {table} (ticker, timespan, multiplier, ts, close, stored_at{extra}) "
                         f"VALUES (?, ?, ?, ?, 1.0, ?{', 1' if extra else ''})",
                         [(*r, stored_at if stored_at is not None else int(time.time() * 1000)) for r in rows])


def _truth(store: Store) -> set[tuple]:
    """Every (feed, ticker, timespan) with multiplier-1 bars, own or built: the loose index scans, as before 1.113.0."""
    return {(f.name, t, ts) for f in store._open_feeds() for table in TABLES
            for t, ts, m in _distinct(f.conn, table, ("ticker", "timespan", "multiplier"), ("ts",)) if m == 1}


def _listed(store: Store) -> set[tuple]:
    got = [s for s in store.stored_series() if s[2] != "trades"]
    assert len(got) == len(set(got)), "a series listed twice"
    return set(got)


def _pair(tmp_path):
    w = Store(tmp_path / "s.db", check_same_thread=False)  # another process writing
    w._feed("massive", create=True)
    w._feed("alpaca", create=True)
    r = Store(tmp_path / "s.db", check_same_thread=False)  # the chart app reading
    return w, r


def test_another_writers_new_and_removed_series_are_listed_without_a_second_full_listing(tmp_path, scans):
    w, r = _pair(tmp_path)
    rnd = random.Random(1128)
    m, a = w._feed("massive").conn, w._feed("alpaca").conn
    _rows(m, "bars", [(f"T{i}", "minute", 1, 60_000 * j) for i in range(40) for j in range(3)])
    _rows(m, "built_bars", [(f"T{i}", "second", 1, 1_000) for i in range(0, 40, 3)])
    _rows(a, "bars", [("T1", "day", 1, 0), ("X", "minute", 5, 0)])
    assert _listed(r) == _truth(w) and len(scans) == 4  # the first: in full, both tables of both feeds
    for step in range(60):
        conn = rnd.choice([m, a])
        table = rnd.choice(TABLES)
        t, span = f"T{rnd.randrange(60)}", rnd.choice(["minute", "second", "day", "hour"])
        what = rnd.random()
        if what < 0.45:  # a new series, or more bars of one
            _rows(conn, table, [(t, span, rnd.choice([1, 1, 5]), 60_000 * rnd.randrange(10))])
        elif what < 0.8:  # a whole series removed from one table
            with conn:
                conn.execute(f"DELETE FROM {table} WHERE ticker=? AND timespan=?", (t, span))
        else:  # some of its bars removed
            with conn:
                conn.execute(f"DELETE FROM {table} WHERE ticker=? AND timespan=? AND ts < ?", (t, span, 120_000))
        assert _listed(r) == _truth(w), f"step {step}"
    assert len(scans) == 4, "listed in full again"
    w.close(); r.close()


def test_a_store_opened_again_starts_from_the_listing(tmp_path, scans):
    w, r = _pair(tmp_path)
    _rows(w._feed("massive").conn, "bars", [("AAA", "minute", 1, 0), ("BBB", "day", 1, 0)])
    assert _listed(r) == _truth(w)
    first = len(scans)
    r.close()  # the chart app quiet: its stores closed, opened again at the next page
    _rows(w._feed("massive").conn, "bars", [("CCC", "minute", 1, 0)])
    with Store(tmp_path / "s.db", check_same_thread=False) as again, \
            Store(tmp_path / "s.db", check_same_thread=False) as reader:  # (a reader beside it too)
        assert _listed(again) == _truth(w) == _listed(reader)
        assert ("massive", "CCC", "minute") in _listed(again)
    assert len(scans) == first
    w.close()


def test_a_late_write_stamped_long_before_the_last_look_is_listed(tmp_path, scans):
    # a pull file loaded late keeps the time it was written: its new series is logged at that minute
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0)])
    assert _listed(r) == _truth(w)
    _rows(m, "bars", [("LATE", "minute", 1, 0)], stored_at=int(time.time() * 1000) - 3 * 86_400_000)
    assert ("massive", "LATE", "minute") in _listed(r)
    assert _listed(r) == _truth(w) and len(scans) == 4


def test_a_series_removed_then_written_again_with_an_older_stamp_is_listed_again(tmp_path, scans):
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0), ("GONE", "minute", 1, 0)])
    assert ("massive", "GONE", "minute") in _listed(r)
    with m:
        m.execute("DELETE FROM bars WHERE ticker='GONE'")
    assert ("massive", "GONE", "minute") not in _listed(r)
    feeds._listing(r._feed("massive")).minute += 60  # an hour on: the removal long before the last look
    _rows(m, "bars", [("GONE", "minute", 1, 60_000)], stored_at=int(time.time() * 1000) - 86_400_000)
    assert ("massive", "GONE", "minute") in _listed(r)
    assert _listed(r) == _truth(w) and len(scans) == 4


def test_a_removal_stamped_by_a_clock_behind_the_last_look_is_seen(tmp_path, scans):
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0), ("BBB", "minute", 1, 0)])
    assert _listed(r) == _truth(w)
    listing = feeds._listing(r._feed("massive"))
    assert feeds.SERIES_RECHECK_MIN > 5
    listing.minute += 5  # the reader's last look by a clock five minutes ahead of the remover's
    with m:
        m.execute("DELETE FROM bars WHERE ticker='BBB'")
    assert ("massive", "BBB", "minute") not in _listed(r)
    assert _listed(r) == _truth(w)


def test_a_log_pruned_past_the_last_look_is_listed_in_full(tmp_path, scans):
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0), ("BBB", "minute", 1, 0)])
    assert _listed(r) == _truth(w)
    first = len(scans)
    with m:
        m.execute("DELETE FROM bars WHERE ticker='BBB'")
    w.prune_changes(keep_ms=0, now_ms=int(time.time() * 1000) + 86_400_000)  # the removal's entry gone with it
    assert m.execute("SELECT COUNT(*) FROM changes").fetchone()[0] == 0
    assert _listed(r) == _truth(w) and ("massive", "BBB", "minute") not in _listed(r)
    assert len(scans) > first  # (both feeds' logs were pruned past it)


def test_a_feed_unchanged_since_the_last_look_is_not_asked(tmp_path, scans):
    w, r = _pair(tmp_path)
    _rows(w._feed("massive").conn, "bars", [("AAA", "minute", 1, 0)])
    _rows(w._feed("alpaca").conn, "bars", [("AAA", "minute", 1, 0)])
    assert _listed(r) == _truth(w)
    _rows(w._feed("massive").conn, "bars", [("NEW", "minute", 1, 0)])
    asked: list[str] = []
    r._feed("alpaca").conn.set_trace_callback(asked.append)
    try:
        assert ("massive", "NEW", "minute") in _listed(r)
    finally:
        r._feed("alpaca").conn.set_trace_callback(None)
    assert asked and all(s.strip().upper().startswith("PRAGMA") for s in asked), asked


def test_a_file_put_in_place_of_another_is_listed_afresh(tmp_path, scans):
    w, r = _pair(tmp_path)
    _rows(w._feed("massive").conn, "bars", [("OLD", "minute", 1, 0)])
    assert ("massive", "OLD", "minute") in _listed(r)
    w.close(); r.close()
    other = tmp_path / "other"
    other.mkdir()
    with Store(other / "s.db", check_same_thread=False) as o:
        conn = o._feed("massive", create=True).conn
        _rows(conn, "bars", [("NEW", "minute", 1, 0)])
        with conn:  # a backup's log, begun long before: it vouches for the time since the last look
            conn.execute("UPDATE changes_since SET ms = ?", (int(time.time() * 1000) - 86_400_000,))
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    feeds_dir = tmp_path / "feeds"
    for f in feeds_dir.glob("massive.db*"):
        f.unlink()
    for f in (other / "feeds").glob("massive.db*"):
        f.replace(feeds_dir / f.name)  # (the same path: a backup put back, say)
    with Store(tmp_path / "s.db", check_same_thread=False) as again:
        got = _listed(again)
        assert ("massive", "NEW", "minute") in got and ("massive", "OLD", "minute") not in got
        assert got == _truth(again)


def test_a_store_in_memory_keeps_a_listing_of_its_own(scans):
    with Store(":memory:") as one, Store(":memory:") as two:
        _rows(one._feed("massive", create=True).conn, "bars", [("AAA", "minute", 1, 0)])
        _rows(two._feed("massive", create=True).conn, "bars", [("BBB", "minute", 1, 0)])
        assert _listed(one) == {("massive", "AAA", "minute")}
        assert _listed(two) == {("massive", "BBB", "minute")}
        _rows(one._feed("massive").conn, "built_bars", [("AAA", "second", 1, 0)])
        one._wrote()  # its own write: listed at once
        assert _listed(one) == {("massive", "AAA", "minute"), ("massive", "AAA", "second")}


# Round 2 (the review of 780caa1): cases where the listing kept from the change log could part from the files
# for good. Each fails on 780caa1. Round 3 (the review of 5eb1465): the safety net's tests on stand-in clocks, a
# backup holding the newest entries, the log read row by row.

DAY = 86_400_000


def test_a_series_found_without_bars_written_again_after_a_prune_in_the_same_shape_is_listed(tmp_path, scans):
    # Found without bars, a series was remembered by (COUNT(*), SUM(n)) of its log entries; a prune between two
    # looks removes old entries, and a write after it can make the same pair: it was never asked again.
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    now = int(time.time() * 1000)
    # the log's newest entries (the anchors a look keeps) written after the prune's horizon below, so they stay:
    # only the prune itself can tell this reader that K's entries went
    _rows(m, "bars", [(f"A{i}", "minute", 1, 0) for i in range(feeds.__dict__.get("SERIES_ANCHORS", 32) + 8)],
          stored_at=now + 2 * DAY)
    assert _listed(r) == _truth(w)
    _rows(m, "bars", [("K", "minute", 1, 0)], stored_at=now - 2 * DAY)  # one bar (1 entry, n 1) ...
    with m:
        m.execute("DELETE FROM bars WHERE ticker='K'")  # ... removed (1 more entry, n 1): (2, 2)
    assert ("massive", "K", "minute") not in _listed(r)  # asked, found without bars
    feeds._listing(r._feed("massive")).minute += 3 * 1440  # the last look three days on
    w.prune_changes(keep_ms=0, now_ms=now + DAY + 60_000)  # K's entries go; the log's start stays before the look
    _rows(m, "bars", [("K", "minute", 1, 60_000)], stored_at=now + 3 * DAY + 60_000)  # two bars, two minutes:
    _rows(m, "bars", [("K", "minute", 1, 120_000)], stored_at=now + 3 * DAY + 120_000)  # (2, 2) again
    assert ("massive", "K", "minute") in _truth(w)
    assert _listed(r) == _truth(w)
    w.close(); r.close()


def test_a_new_series_loaded_late_and_pruned_before_the_next_look_is_listed(tmp_path, scans):
    # A rows file loaded with the stamp it was written at (auditing._load), older than CHANGES_KEEP_MS: derive's
    # pass ends with a prune, which can take the series' only entry before a look names it.
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    now = int(time.time() * 1000)
    with m:  # a log begun a month ago, as the live files' are
        m.execute("UPDATE changes_since SET ms = ?", (now - 30 * DAY,))
    _rows(m, "bars", [("AAA", "minute", 1, 0)])
    assert _listed(r) == _truth(w)
    _rows(m, "bars", [("LATE", "minute", 1, 0)], stored_at=now - 8 * DAY)
    assert w.prune_changes() > 0  # (seven days kept)
    assert m.execute("SELECT COUNT(*) FROM changes WHERE ticker='LATE'").fetchone()[0] == 0
    assert ("massive", "LATE", "minute") in _truth(w)
    assert _listed(r) == _truth(w)
    w.close(); r.close()


def test_a_backup_copied_over_the_file_in_place_is_listed_afresh(tmp_path, scans):
    # A copy over the path in place (shutil.copyfile, copy2, open "wb": a restore) keeps the file's identity
    # (st_dev, st_ino, st_birthtime_ns) on Windows, and here its log starts at the same moment as the file's
    # before: only what the log holds tells the files apart.
    import shutil

    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("OLD", "minute", 1, 0)])
    assert ("massive", "OLD", "minute") in _listed(r)
    since = m.execute("SELECT MAX(ms) FROM changes_since").fetchone()[0]
    w.close(); r.close()  # the chart app quiet: its stores closed, the process's listing kept
    other = tmp_path / "other"
    other.mkdir()
    with Store(other / "s.db", check_same_thread=False) as o:
        conn = o._feed("massive", create=True).conn
        _rows(conn, "bars", [("NEW", "minute", 1, 0)], stored_at=int(time.time() * 1000) - DAY)
        with conn:
            conn.execute("UPDATE changes_since SET ms = ?", (since,))
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    feeds_dir = tmp_path / "feeds"
    for f in feeds_dir.glob("massive.db-*"):
        f.unlink()
    ident = feeds._file_ident(feeds_dir / "massive.db")
    shutil.copyfile(other / "feeds" / "massive.db", feeds_dir / "massive.db")  # copied over, in place
    if feeds._file_ident(feeds_dir / "massive.db") != ident:
        pytest.skip("this file system gives a file copied over in place another identity")
    with Store(tmp_path / "s.db", check_same_thread=False) as again:
        got = _listed(again)
        assert ("massive", "NEW", "minute") in got and ("massive", "OLD", "minute") not in got
        assert got == _truth(again)


@pytest.fixture
def clocks(monkeypatch):
    """Stand-in clocks no look resets: the log's clock (SQLite's 'now', what a look keeps as its minute) an hour
    ahead of the triggers' (so a series written before the first look is never within SERIES_RECHECK_MIN of a
    later look), and the monotonic clock of the full listings, moved only by the test."""
    real = feeds._Listing._clock
    monkeypatch.setattr(feeds._Listing, "_clock", staticmethod(lambda conn: real(conn) + 60))
    now = [1_000_000.0]
    monkeypatch.setattr(feeds, "_monotonic", lambda: now[0])
    return now


def _missed_removal(conn, ticker: str) -> None:
    """A removal the log does not name: its trigger away while it is made."""
    trigger = conn.execute("SELECT sql FROM sqlite_master WHERE name='bars_logged_delete'").fetchone()[0]
    with conn:
        conn.execute("DROP TRIGGER bars_logged_delete")
        conn.execute("DELETE FROM bars WHERE ticker=?", (ticker,))
        conn.execute(trigger)


def test_a_change_the_log_missed_is_listed_at_the_first_look_after_series_relist_s(tmp_path, scans, clocks):
    # The safety net: whatever the log missed (here a removal while its trigger was away; a removal committed more
    # than SERIES_RECHECK_MIN after its statement began would be another) stays through the looks after it, and
    # the first look once SERIES_RELIST_S have passed since the last full listing lists in full again.
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0), ("BBB", "minute", 1, 0)])
    assert _listed(r) == _truth(w)
    first = len(scans)
    _missed_removal(m, "BBB")
    _rows(m, "bars", [("AAA", "minute", 1, 60_000)])
    assert ("massive", "BBB", "minute") in _listed(r)  # the drift: the log never named the removal
    _rows(m, "bars", [("AAA", "minute", 1, 120_000)])
    assert ("massive", "BBB", "minute") in _listed(r)  # and it outlives a look
    assert len(scans) == first
    clocks[0] += feeds.SERIES_RELIST_S - 1
    _rows(m, "bars", [("AAA", "minute", 1, 180_000)])
    assert ("massive", "BBB", "minute") in _listed(r)  # (not yet)
    clocks[0] += 1
    _rows(m, "bars", [("AAA", "minute", 1, 240_000)])
    assert _listed(r) == _truth(w) and ("massive", "BBB", "minute") not in _listed(r)
    assert len(scans) > first
    w.close(); r.close()


def test_the_safety_net_acts_on_a_feed_not_written_since(tmp_path, scans, clocks):
    # A store asks a feed again only once its file changed (data_version, its own writes): the net is asked for
    # too, so a drift on a feed nobody writes after it is put right at the first stored_series() past
    # SERIES_RELIST_S, not at the next write.
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0), ("BBB", "minute", 1, 0)])
    assert _listed(r) == _truth(w)
    _missed_removal(m, "BBB")
    assert ("massive", "BBB", "minute") in _listed(r)  # the removal's commit looked at: the drift begins
    clocks[0] += feeds.SERIES_RELIST_S
    assert _listed(r) == _truth(w), "past SERIES_RELIST_S, the feed unchanged since: the drift kept"
    w.close(); r.close()


def test_a_backup_copied_over_in_place_that_holds_the_newest_entries_is_listed_afresh(tmp_path, scans):
    # A backup taken, then a rows file loaded with an old stamp (auditing._load) that a look sees, then the backup
    # copied back over the file in place: the same identity, the same changes_since, the look's newest entries
    # all there; only the log's rows in all (fewer than the look counted) tell the files apart.
    import shutil

    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    now = int(time.time() * 1000)
    _rows(m, "bars", [(f"A{i}", "minute", 1, 0) for i in range(feeds.SERIES_ANCHORS + 8)])
    assert _listed(r) == _truth(w)
    m.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    feeds_dir = tmp_path / "feeds"
    backup = tmp_path / "backup-massive.db"
    shutil.copyfile(feeds_dir / "massive.db", backup)  # the backup
    _rows(m, "bars", [("LATE", "minute", 1, 0)], stored_at=now - 3 * DAY)  # loaded late, with its old stamp
    assert ("massive", "LATE", "minute") in _listed(r)  # seen by a look
    w.close(); r.close()  # the chart app quiet: stores closed, the process's listing kept
    for f in feeds_dir.glob("massive.db-*"):
        f.unlink()
    shutil.copyfile(backup, feeds_dir / "massive.db")  # the backup put back, in place
    with Store(tmp_path / "s.db", check_same_thread=False) as again:
        assert ("massive", "LATE", "minute") not in _truth(again)
        assert _listed(again) == _truth(again), "the restored file's listing kept a series it does not hold"


def test_the_log_is_read_row_by_row(tmp_path, scans):
    # A look reads the grouped log row by row: what it holds is the series it names that the listing lacks and
    # the SERIES_ANCHORS newest entries (a bounded heap), not the whole log (67,000 rows for massive.db).
    import tracemalloc

    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    old = int(time.time() * 1000) - DAY
    _rows(m, "bars", [(f"T{i:05}", "minute", 1, 0) for i in range(20_000)], stored_at=old)
    assert len(_listed(r)) == 20_000
    listing = feeds._listing(r._feed("massive"))
    _rows(m, "bars", [("T00001", "minute", 1, 60_000)], stored_at=old)  # a change no look asks about again
    newest = sorted(((t, ts, mm, n) for t, ts, mm, n, _, _ in feeds._Listing._log(m)),
                    key=lambda e: (e[2], e[0], e[1], e[3]), reverse=True)[:feeds.SERIES_ANCHORS]
    tracemalloc.start()
    try:
        listing.refresh(r._feed("massive").conn)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert listing.full == 1 and len(listing.series) == 20_000
    assert listing.anchors == newest
    assert peak < 1_000_000, f"{peak / 2**20:.1f} MiB held while reading a log of 20,000 series"
    w.close(); r.close()


# Round 3: the cache file (SERIES_CACHE beside the feed files). A process starting up resumes each feed's listing
# from it where it vouches for the file, and lists in full where it does not.

def _new_process(monkeypatch) -> None:
    """What a process starting up has: no listing, no cache file read yet."""
    monkeypatch.setattr(feeds, "_LISTINGS", {})
    monkeypatch.setattr(feeds, "_CACHES", {})


def _cache(tmp_path):
    return tmp_path / "feeds" / feeds.SERIES_CACHE


def _three(tmp_path):
    """A writer on two feeds, each with series, listed once by a reader (which saves the cache file); closed."""
    w, r = _pair(tmp_path)
    _rows(w._feed("massive").conn, "bars", [("AAA", "minute", 1, 0), ("BBB", "minute", 1, 0)])
    _rows(w._feed("massive").conn, "built_bars", [("AAA", "second", 1, 0)])
    _rows(w._feed("alpaca").conn, "bars", [("CCC", "day", 1, 0)])
    assert _listed(r) == _truth(w)
    r.close()
    return w


def test_a_cache_file_that_vouches_is_resumed_from_at_a_process_start(tmp_path, scans, monkeypatch):
    w = _three(tmp_path)
    doc = json.loads(_cache(tmp_path).read_text(encoding="utf-8"))
    assert set(doc["feeds"]) == {"massive.db", "alpaca.db"}
    assert not list((tmp_path / "feeds").glob("*.tmp"))
    m = w._feed("massive").conn
    _rows(m, "bars", [("NEW", "minute", 1, 0)])  # the writer goes on while no reader runs
    with m:
        m.execute("DELETE FROM bars WHERE ticker='BBB'")
    _new_process(monkeypatch)
    first = len(scans)
    with Store(tmp_path / "s.db", check_same_thread=False) as r:
        assert _listed(r) == _truth(w)
        assert ("massive", "NEW", "minute") in _listed(r) and ("massive", "BBB", "minute") not in _listed(r)
        for name in ("massive", "alpaca"):
            listing = feeds._listing(r._feed(name))
            assert (listing.resumed, listing.full) == (1, 0), name
    assert len(scans) == first, "listed in full though the cache file vouched"
    w.close()


def test_a_feed_the_cache_file_does_not_vouch_for_is_listed_in_full_and_the_others_resumed(tmp_path, scans,
                                                                                         monkeypatch):
    w = _three(tmp_path)
    w.close()
    other = tmp_path / "other"
    other.mkdir()
    with Store(other / "s.db", check_same_thread=False) as o:  # another massive.db, put in place of it
        conn = o._feed("massive", create=True).conn
        _rows(conn, "bars", [("ZZZ", "minute", 1, 0)])
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for f in (tmp_path / "feeds").glob("massive.db*"):
        f.unlink()
    for f in (other / "feeds").glob("massive.db*"):
        f.replace(tmp_path / "feeds" / f.name)
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as r:
        assert _listed(r) == _truth(r) == {("massive", "ZZZ", "minute"), ("alpaca", "CCC", "day")}
        massive, alpaca = feeds._listing(r._feed("massive")), feeds._listing(r._feed("alpaca"))
        assert (massive.resumed, massive.full) == (0, 1)
        assert (alpaca.resumed, alpaca.full) == (1, 0)
    doc = json.loads(_cache(tmp_path).read_text(encoding="utf-8"))
    assert doc["feeds"]["massive.db"]["series"] == {"ZZZ": ["minute"]}  # written afresh for the file it lists


def test_a_file_put_in_place_with_the_same_log_is_not_resumed(tmp_path, scans, monkeypatch):
    # A copy of the file changed without the log (a series removed with its trigger away), put in its place: the
    # same changes_since, the same newest entries, as many rows in the log; only the file's identity differs.
    import shutil
    import sqlite3

    w = _three(tmp_path)
    w.close()
    feeds_dir = tmp_path / "feeds"
    copy = tmp_path / "copy.db"
    shutil.copyfile(feeds_dir / "massive.db", copy)
    conn = sqlite3.connect(copy)
    _missed_removal(conn, "BBB")
    conn.close()
    for f in feeds_dir.glob("massive.db-*"):
        f.unlink()
    copy.replace(feeds_dir / "massive.db")
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as r:
        assert ("massive", "BBB", "minute") not in _truth(r)
        assert _listed(r) == _truth(r)
        assert feeds._listing(r._feed("massive")).resumed == 0


@pytest.mark.parametrize("copy", ["copyfile", "copy2"])
def test_a_backup_copied_over_the_file_in_place_is_not_resumed(tmp_path, scans, monkeypatch, copy):
    # The cache file saved after a look that saw a rows file loaded late; the backup taken before it then copied
    # back over the file in place (its identity kept on Windows; copy2 keeps the backup's mtime too).
    import shutil

    monkeypatch.setattr(feeds, "SERIES_CACHE_S", 0.0)  # every look saved
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    now = int(time.time() * 1000)
    _rows(m, "bars", [(f"A{i}", "minute", 1, 0) for i in range(feeds.SERIES_ANCHORS + 8)])
    assert _listed(r) == _truth(w)
    m.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    feeds_dir = tmp_path / "feeds"
    backup = tmp_path / "backup-massive.db"
    getattr(shutil, copy)(feeds_dir / "massive.db", backup)
    _rows(m, "bars", [("LATE", "minute", 1, 0)], stored_at=now - 3 * DAY)
    assert ("massive", "LATE", "minute") in _listed(r)
    assert "LATE" in json.loads(_cache(tmp_path).read_text(encoding="utf-8"))["feeds"]["massive.db"]["series"]
    w.close(); r.close()
    for f in feeds_dir.glob("massive.db-*"):
        f.unlink()
    getattr(shutil, copy)(backup, feeds_dir / "massive.db")
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as again:
        assert ("massive", "LATE", "minute") not in _truth(again)
        assert _listed(again) == _truth(again), "resumed from a cache file made from another file"


@pytest.mark.parametrize("spoil", ["corrupt", "foreign", "malformed", "aged"])
def test_a_cache_file_that_cannot_vouch_is_ignored_and_written_afresh(tmp_path, scans, monkeypatch, spoil):
    w = _three(tmp_path)
    m = w._feed("massive").conn
    _missed_removal(m, "BBB")  # a change no log names: only a full listing sees it
    path = _cache(tmp_path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    if spoil == "corrupt":
        path.write_bytes(b"\x00{not json" + path.read_bytes()[:40])
    else:
        if spoil == "foreign":  # made for another folder (copied from elsewhere)
            doc["folder"] = doc["folder"] + "-elsewhere"
        elif spoil == "malformed":
            doc["feeds"]["massive.db"]["series"]["BBB"] = "minute"  # (a list of timespans, not a string)
        else:  # its full listings older than SERIES_RELIST_S
            for entry in doc["feeds"].values():
                entry["listed_wall"] -= feeds.SERIES_RELIST_S + 1
        path.write_text(json.dumps(doc), encoding="utf-8")
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as r:
        assert _listed(r) == _truth(w) and ("massive", "BBB", "minute") not in _listed(r)
        assert feeds._listing(r._feed("massive")).resumed == 0
    again = json.loads(path.read_text(encoding="utf-8"))
    assert again["format"] == feeds._SERIES_CACHE_FORMAT
    assert again["feeds"]["massive.db"]["series"] == {"AAA": ["minute", "second"]}
    w.close()


def test_a_process_that_reads_only_writes_no_cache_file_and_resumes_from_one(tmp_path, scans, monkeypatch):
    from liminal_libs.storage import common

    monkeypatch.setattr(feeds, "SERIES_CACHE_S", 0.0)
    w, r = _pair(tmp_path)
    _rows(w._feed("massive").conn, "bars", [("AAA", "minute", 1, 0)])
    r.close()
    path = _cache(tmp_path)
    _new_process(monkeypatch)
    monkeypatch.setattr(common, "_READ_ONLY", [True])  # LIMINAL_READONLY
    with Store(tmp_path / "s.db", check_same_thread=False) as ro:
        assert _listed(ro) == _truth(w)
        _rows(w._feed("massive").conn, "bars", [("BBB", "minute", 1, 0)])
        assert _listed(ro) == _truth(w)
    assert not path.exists(), "a process that reads only wrote the cache file"
    monkeypatch.setattr(common, "_READ_ONLY", [False])
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as rw:
        assert _listed(rw) == _truth(w)
    saved = path.read_bytes()
    _new_process(monkeypatch)
    monkeypatch.setattr(common, "_READ_ONLY", [True])
    first = len(scans)
    with Store(tmp_path / "s.db", check_same_thread=False) as ro:
        _rows(w._feed("massive").conn, "bars", [("CCC", "minute", 1, 0)])
        assert _listed(ro) == _truth(w)
        assert feeds._listing(ro._feed("massive")).resumed == 1
    assert len(scans) == first and path.read_bytes() == saved
    w.close()


@pytest.mark.parametrize("start", ["kept", "new process"])
def test_a_smaller_backup_restored_and_written_past_the_last_look_is_listed_afresh(tmp_path, scans, monkeypatch,
                                                                                  start):
    # The backup put back in place (its identity kept, its mtime new) and written again before the next look, so
    # its log holds the last look's newest entries and as many rows in all: only the file's own stamp (smaller
    # than the file the last look saw) tells them apart. In this process (the listing kept), and at a process
    # start (the cache file).
    import shutil

    monkeypatch.setattr(feeds, "SERIES_CACHE_S", 0.0)
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    now = int(time.time() * 1000)
    _rows(m, "bars", [(f"A{i}", "minute", 1, 0) for i in range(feeds.SERIES_ANCHORS + 8)])
    assert _listed(r) == _truth(w)
    m.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    feeds_dir = tmp_path / "feeds"
    backup = tmp_path / "backup-massive.db"
    shutil.copyfile(feeds_dir / "massive.db", backup)
    _rows(m, "bars", [("LATE", "minute", 1, 60_000 * i) for i in range(300)], stored_at=now - 3 * DAY)
    m.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # (the file grown by it)
    assert ("massive", "LATE", "minute") in _listed(r)
    assert (feeds_dir / "massive.db").stat().st_size > backup.stat().st_size
    w.close(); r.close()
    for f in feeds_dir.glob("massive.db-*"):
        f.unlink()
    shutil.copyfile(backup, feeds_dir / "massive.db")
    with Store(tmp_path / "s.db", check_same_thread=False) as w2:  # written again: as many rows in the log
        _rows(w2._feed("massive").conn, "bars", [("NEW", "minute", 1, 60_000 * i) for i in range(300)],
              stored_at=now - 3 * DAY)
        if start == "new process":
            _new_process(monkeypatch)
        with Store(tmp_path / "s.db", check_same_thread=False) as again:
            assert ("massive", "LATE", "minute") not in _truth(again)
            assert _listed(again) == _truth(again), "the restored file's listing kept a series it does not hold"


def test_a_log_pruned_since_the_cache_file_was_saved_is_listed_in_full(tmp_path, scans, monkeypatch):
    # A rows file loaded late (its stamp older than CHANGES_KEEP_MS) after the cache file was saved, its only entry
    # pruned before the next process starts: the log's newest entries and its rows in all are as saved; only
    # changes_since, moved by the prune, says the log no longer vouches for the time since.
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    now = int(time.time() * 1000)
    with m:
        m.execute("UPDATE changes_since SET ms = ?", (now - 30 * DAY,))
    _rows(m, "bars", [(f"A{i}", "minute", 1, 0) for i in range(feeds.SERIES_ANCHORS + 8)])
    assert _listed(r) == _truth(w)
    r.close()
    _rows(m, "bars", [("LATE", "minute", 1, 0)], stored_at=now - 8 * DAY)
    assert w.prune_changes() > 0
    assert m.execute("SELECT COUNT(*) FROM changes WHERE ticker='LATE'").fetchone()[0] == 0
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as again:
        assert ("massive", "LATE", "minute") in _truth(again)
        assert _listed(again) == _truth(again)
    w.close()


# Round 4: the feed file is never opened outside SQLite (on Linux and macOS closing any handle on a file drops the
# process's locks on it, SQLite's included), and no cache file is written into another system's folder.

FEED_FILES = ("massive.db", "alpaca.db")


@pytest.fixture
def refuse_feed_opens(monkeypatch):
    """open()/io.open/os.open of a feed file (or its -wal, -shm, -journal) refused and recorded, while `on[0]`."""
    import builtins
    import io
    import os

    tried: list[str] = []
    on = [False]

    def guard(real):
        def refusing(file, *args, **kwargs):
            name = os.path.basename(os.fsdecode(file)) if isinstance(file, (str, bytes, os.PathLike)) else ""
            if on[0] and name.startswith(FEED_FILES):
                tried.append(name)
                raise AssertionError(f"{name} opened outside SQLite")  # (not an OSError: no fallback hides it)
            return real(file, *args, **kwargs)
        return refusing
    monkeypatch.setattr(builtins, "open", guard(builtins.open))
    monkeypatch.setattr(io, "open", guard(io.open))
    monkeypatch.setattr(os, "open", guard(os.open))
    return on, tried


def test_no_look_opens_a_feed_file_outside_sqlite(tmp_path, scans, monkeypatch, refuse_feed_opens):
    on, tried = refuse_feed_opens
    clock = [1_000_000.0]  # the full listings' monotonic clock, moved only by the test
    monkeypatch.setattr(feeds, "_monotonic", lambda: clock[0])
    monkeypatch.setattr(feeds, "SERIES_CACHE_S", 0.0)  # every look saved
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0), ("BBB", "minute", 1, 0)])
    _rows(w._feed("alpaca").conn, "bars", [("CCC", "day", 1, 0)])
    on[0] = True
    assert _listed(r) == _truth(w)  # the full listing, saved
    _rows(m, "bars", [("NEW", "minute", 1, 0)])
    assert _listed(r) == _truth(w)  # kept, brought up to date from the log
    r.close()
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as again:  # resumed from the cache file
        with m:
            m.execute("DELETE FROM bars WHERE ticker='BBB'")
        assert _listed(again) == _truth(w)
        assert feeds._listing(again._feed("massive")).resumed == 1
        clock[0] += feeds.SERIES_RELIST_S
        assert _listed(again) == _truth(w)  # due: listed in full again
        assert feeds._listing(again._feed("massive")).full == 1
    on[0] = False
    assert tried == []
    w.close()


def test_feeds_py_opens_no_file_but_its_cache_file():
    """The source's own word: no open()/io.open/os.open/os.fdopen/mmap anywhere in feeds.py, and a Path read or
    write only in the cache file's two functions (its folder's stored-series.cache.json and its .tmp)."""
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(feeds))
    path_io = {"read_bytes", "read_text", "write_bytes", "write_text"}
    found = []

    def walk(node, where):
        for child in ast.iter_child_nodes(node):
            inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else where
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in child.names] + [getattr(child, "module", None) or ""]
                if any(n.split(".")[0] in ("mmap", "io") for n in names):
                    found.append((child.lineno, "import of mmap/io", where))
            if isinstance(child, ast.Call):
                f = child.func
                name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
                if name in ("open", "fdopen", "open_code"):
                    found.append((child.lineno, name, where))
                elif name in path_io and where not in ("_cache_load", "_cache_put"):
                    found.append((child.lineno, name, where))
            walk(child, inner)
    walk(tree, "<module>")
    assert found == [], f"feeds.py opens files outside SQLite: {found}"


def test_no_cache_file_is_written_into_another_systems_folder(tmp_path, scans, monkeypatch):
    # The feeds folder another system's (mounts.foreign, as a WSL process sees Windows' files over /mnt/c): its
    # files' layout is that system's, so no cache file and no temporary file is written there, whatever the looks.
    real = feeds.own_files
    feeds_dir = (tmp_path / "feeds").resolve()
    monkeypatch.setattr(feeds, "own_files", lambda p: False if Path(p).resolve().parent == feeds_dir else real(p))
    monkeypatch.setattr(feeds, "SERIES_CACHE_S", 0.0)  # every look would be saved
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0)])
    assert _listed(r) == _truth(w)  # a full listing
    _rows(m, "bars", [("BBB", "minute", 1, 0)])
    assert _listed(r) == _truth(w)  # a look kept
    r.close()

    def nothing_written():
        assert not _cache(tmp_path).exists(), "a cache file written into another system's folder"
        assert [f.name for f in (tmp_path / "feeds").iterdir() if "cache" in f.name or f.suffix == ".tmp"] == []
    nothing_written()
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as again:
        assert _listed(again) == _truth(w)
    nothing_written()
    monkeypatch.setattr(feeds, "own_files", real)  # (the control: the same looks on this system's own folder save)
    _new_process(monkeypatch)
    with Store(tmp_path / "s.db", check_same_thread=False) as again:
        assert _listed(again) == _truth(w)
    assert _cache(tmp_path).exists()
    w.close()


@pytest.mark.parametrize("start", ["kept", "new process"])
def test_a_backup_restored_the_same_size_on_disk_with_fewer_pages_is_listed_afresh(tmp_path, scans, monkeypatch,
                                                                                    start):
    # The last look made while a late rows file's pages were still in the write-ahead log: the file on disk was the
    # backup's size then. The backup put back in place (its identity kept, its mtime new, as large on disk) and
    # written again (the same row rewritten: the log's rows grow, its pages barely), so its log holds the last
    # look's newest entries and as many rows in all: only SQLite's page count (fewer than the last look saw)
    # tells them apart.
    import shutil

    monkeypatch.setattr(feeds, "SERIES_CACHE_S", 0.0)
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    now = int(time.time() * 1000)
    _rows(m, "bars", [(f"A{i}", "minute", 1, 0) for i in range(feeds.SERIES_ANCHORS + 8)])
    m.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    feeds_dir = tmp_path / "feeds"
    backup = tmp_path / "backup-massive.db"
    shutil.copyfile(feeds_dir / "massive.db", backup)
    late = 2000
    _rows(m, "bars", [("LATE", "minute", 1, 60_000 * i) for i in range(late)], stored_at=now - 3 * DAY)
    assert ("massive", "LATE", "minute") in _listed(r)  # (no checkpoint: the pages in the write-ahead log)
    listing = feeds._listing(r._feed("massive"))
    assert listing.stamp["size"] == backup.stat().st_size
    pages_seen = listing.stamp["pages"]
    w.close(); r.close()
    for f in feeds_dir.glob("massive.db-*"):
        f.unlink()
    shutil.copyfile(backup, feeds_dir / "massive.db")
    with Store(tmp_path / "s.db", check_same_thread=False) as w2:  # written again: as many rows in the log
        conn = w2._feed("massive").conn
        for _ in range(late):
            _rows(conn, "bars", [("NEW", "minute", 1, 0)], stored_at=now - 3 * DAY)
        assert conn.execute("SELECT SUM(n) FROM changes WHERE ticker='NEW'").fetchone()[0] >= late
        assert conn.execute("PRAGMA page_count").fetchone()[0] < pages_seen
        assert (feeds_dir / "massive.db").stat().st_size >= backup.stat().st_size
        if start == "new process":
            _new_process(monkeypatch)
        with Store(tmp_path / "s.db", check_same_thread=False) as again:
            assert ("massive", "LATE", "minute") not in _truth(again)
            assert _listed(again) == _truth(again), "the restored file's listing kept a series it does not hold"
