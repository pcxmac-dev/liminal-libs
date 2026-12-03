"""1.112.8: stored_series' bars listed in full once a process, then kept up to date from each feed's change log
(feeds._Listing). Before, the listing was made again in full (a seek per series through massive.db's 1 TB) after
every minute another process wrote and after every wake from quiet; the live app's symbol list took 22-34 s cold
(2026-12-02), a time not reproduced here. Each test holds the listing against a full scan of the files made the old
way (the truth), on stand-in files only."""
from __future__ import annotations

import random
import time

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
    """Every (feed, ticker, timespan) with multiplier-1 bars, own or built: the loose index scans, as before 1.112.8."""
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
# for good. Each fails on 780caa1.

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


def test_a_change_the_log_missed_is_listed_at_the_next_full_listing_within_series_relist_s(tmp_path, scans):
    # The safety net: whatever the log missed (here a removal while its trigger was away; a removal committed
    # more than SERIES_RECHECK_MIN after its statement began would be another), the listing is made in full again
    # at the first look once SERIES_RELIST_S have passed since the last full listing.
    w, r = _pair(tmp_path)
    m = w._feed("massive").conn
    _rows(m, "bars", [("AAA", "minute", 1, 0), ("BBB", "minute", 1, 0)])
    assert _listed(r) == _truth(w)
    first = len(scans)
    listing = feeds._listing(r._feed("massive"))
    listing.minute += 60  # an hour on: BBB's write long before the last look
    trigger = m.execute("SELECT sql FROM sqlite_master WHERE name='bars_logged_delete'").fetchone()[0]
    with m:
        m.execute("DROP TRIGGER bars_logged_delete")
        m.execute("DELETE FROM bars WHERE ticker='BBB'")
        m.execute(trigger)
    _rows(m, "bars", [("AAA", "minute", 1, 60_000)])
    assert ("massive", "BBB", "minute") in _listed(r)  # the drift: the log never named the removal
    assert len(scans) == first
    listing.listed_at = getattr(listing, "listed_at", 0.0) - feeds.__dict__.get("SERIES_RELIST_S", 0.0) - 1
    _rows(m, "bars", [("AAA", "minute", 1, 120_000)])
    assert _listed(r) == _truth(w) and ("massive", "BBB", "minute") not in _listed(r)
    assert len(scans) > first
    w.close(); r.close()
