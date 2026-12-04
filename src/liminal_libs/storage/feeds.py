"""Market data in each feed's own files: bars (feeds/<feed>.db), ticks (feeds/<feed>-ticks.db), the composite model's bars and deviation, and the old single-file layout's detection.

What was known when: each bar records when this version was stored (`stored_at`; NULL for bars
stored before tracking began). A download that brings the same values leaves the bar untouched; one
that brings different values (a correction) replaces it, and the replaced version is kept in
`bar_revisions` with the time it was replaced. `bars_window(..., as_of=...)` rebuilds a series as
it stood at a moment: only bars the feed had published by then (by its plan's rule, see
freshness.published_at), each in the version in effect then. The composite model's file keeps no
revisions: its bars are derived, rebuilt from the exchanges' bars.

Raw apart from derived: `bars` holds what the feed published; bars built here from the feed's own
ticks are derived and live apart in `built_bars`, each pointing to the derivation record that made
it (provenance.py). Reads combine the two, built bars first (they replace the feed's own for the
spans its ticks cover, as the coverage ledger records)."""

from __future__ import annotations

import heapq
import json
import os
import sqlite3
import sys
import threading
import time
from datetime import date, datetime, timedelta, timezone, tzinfo
from datetime import time as dtime
from pathlib import Path
from typing import Iterable, Sequence

import pandas as pd

from ..logbook import CURRENT
from .. import spool
from . import history
from .common import (BUSY_TIMEOUT_S, Behind, _date_ms, _distinct, _feed_name, _now, _per_ticker, add_column, own_files,
                     owners_layout, read_only, seal, write_transaction)
from .link import connect, frame


# A feed's own files, in the `feeds` folder beside the main file: <feed>.db holds its bars (the
# composite model's file also their deviation stats) and <feed>-ticks.db its trades, attached as
# `ticks`. Ticks get a file of their own: at about 1.5 GB a day for a hundred stocks they would
# otherwise make the bars slow to back up.
FEED_SCHEMA = """
CREATE TABLE IF NOT EXISTS bars (
    ticker       TEXT    NOT NULL,
    timespan     TEXT    NOT NULL,
    multiplier   INTEGER NOT NULL,
    ts           INTEGER NOT NULL,   -- bar start, ms since epoch (UTC)
    open REAL, high REAL, low REAL, close REAL,
    volume REAL, vwap REAL, transactions INTEGER,
    stored_at    INTEGER,            -- ms: when this version was stored (NULL: before tracking)
    PRIMARY KEY (ticker, timespan, multiplier, ts)
) WITHOUT ROWID;
-- Bars built here (from the feed's ticks, or its finer bars for the time frames it does not send):
-- derived, apart from what the feed published. A rebuild replaces them; a bar the feed sends for
-- the same time replaces them for good (bars_replace_built). Where the feed's own bar is bad data
-- (pruned), one is built beside it for the filtered view. `derivation` is the record of how
-- (derivations table, main file).
CREATE TABLE IF NOT EXISTS built_bars (
    ticker       TEXT    NOT NULL,
    timespan     TEXT    NOT NULL,
    multiplier   INTEGER NOT NULL,
    ts           INTEGER NOT NULL,
    open REAL, high REAL, low REAL, close REAL,
    volume REAL, vwap REAL, transactions INTEGER,
    derivation   INTEGER NOT NULL,
    stored_at    INTEGER,
    PRIMARY KEY (ticker, timespan, multiplier, ts)
) WITHOUT ROWID;
-- Bad data (docs/ARCHITECTURE.md, "Bad data"): bars taken out of the filtered view, as they were,
-- with the rule that caught them and what it compared. Source data is never deleted: a feed's own
-- bar stays in `bars`, only left out of filtered reads (excludes=1); a bar built here that a
-- rebuild replaced is kept here alone (excludes=0). Released: back in the filtered view, the record
-- kept.
CREATE TABLE IF NOT EXISTS pruned (
    ticker       TEXT    NOT NULL,
    timespan     TEXT    NOT NULL,
    multiplier   INTEGER NOT NULL,
    ts           INTEGER NOT NULL,
    open REAL, high REAL, low REAL, close REAL,
    volume REAL, vwap REAL, transactions INTEGER,
    stored_at    INTEGER,            -- the pruned version's
    derivation   INTEGER,            -- built here: its derivation record; NULL: the feed's own
    rule         TEXT    NOT NULL,   -- malformed | spike | inconsistent | rebuilt | out_of_line
    excludes     INTEGER NOT NULL,   -- 1: the stored bar at this time is left out of filtered reads
    evidence     TEXT,               -- JSON: what the rule compared
    pruned_at    INTEGER NOT NULL,   -- ms
    code         TEXT,               -- the code version that pruned it
    released_at  INTEGER,            -- ms: put back in the filtered view
    PRIMARY KEY (ticker, timespan, multiplier, ts, rule, pruned_at)
) WITHOUT ROWID;
-- A symbol's newest entries, and its counts by rule, without sorting or reading millions of entries
-- (a rebuild keeps every bar it replaces: 3.8 million for one stock's year of seconds).
CREATE INDEX IF NOT EXISTS pruned_by_time ON pruned (ticker, ts);
CREATE INDEX IF NOT EXISTS pruned_by_rule ON pruned (ticker, rule, released_at);
"""


# A pruned entry (alias p) leaves out the bar it was made of only while that version is the one
# stored: the feed's own by when it was stored (a corrected bar the feed sends later is stored anew,
# and only a changed bar is), one built here by its derivation (a repair builds it anew). By time
# alone, a correction or a repair stayed hidden for good. A new version is judged again when written
# (the change log).
_STILL_STORED = (
    "(CASE WHEN p.derivation IS NULL THEN EXISTS (SELECT 1 FROM bars v WHERE v.ticker=p.ticker AND "
    "v.timespan=p.timespan AND v.multiplier=p.multiplier AND v.ts=p.ts AND v.stored_at IS p.stored_at) "
    "ELSE EXISTS (SELECT 1 FROM built_bars v WHERE v.ticker=p.ticker AND v.timespan=p.timespan AND "
    "v.multiplier=p.multiplier AND v.ts=p.ts AND v.derivation IS p.derivation) END)")


def _excluded(conn: sqlite3.Connection, ticker: str, timespan: str, multiplier: int, lo_ms: int | None = None,
              hi_ms: int | None = None) -> dict[str, set]:
    """Times of a series' bars left out of the filtered view (bad data, pruned and not released,
    the version pruned still stored), per table: {"bars": the feed's own, "built_bars": those built
    here} (an entry of a bar built here carries its derivation). A built bar beside a feed's own that
    was left out is not."""
    sql = ("SELECT DISTINCT ts, derivation IS NOT NULL FROM pruned p WHERE ticker=? AND timespan=? AND multiplier=? "
           "AND excludes=1 AND released_at IS NULL AND " + _STILL_STORED)
    args: list = [ticker.upper(), timespan, multiplier]
    if lo_ms is not None:
        sql += " AND ts >= ?"
        args.append(int(lo_ms))
    if hi_ms is not None:
        sql += " AND ts < ?"
        args.append(int(hi_ms))
    out: dict[str, set] = {table: set() for table in _BAR_TABLES}
    for ts, built in conn.execute(sql, args):
        out["built_bars" if built else "bars"].add(ts)
    return out


# What the feed sent first: a bar built here is used only where the feed sent none for that time,
# or where the feed's own is left out of the filtered view (bad data): there the filtered view
# takes the built bar, and the unfiltered view still the feed's own.
_BAR_TABLES = ("bars", "built_bars")

# Corrections: the version a re-download replaced, with when it was stored and when it was replaced.
# A write stores a batch under one stored_at, so a bar written twice in one batch (or in two writes
# within a millisecond) gives two versions replaced at the same moment: the first is kept, the
# version readers saw before; the one in between lived only inside the batch. The guard is the
# WHERE: a trigger's own OR IGNORE / OR REPLACE gives way to the conflict rule of the statement
# that fired it, and the upsert's is ABORT, so such a batch failed whole ("UNIQUE constraint
# failed: bar_revisions...") and was stored not at all.
REVISED_TRIGGER = """CREATE TRIGGER IF NOT EXISTS bars_revised BEFORE UPDATE ON bars
BEGIN
    INSERT OR IGNORE INTO bar_revisions (ticker, timespan, multiplier, ts, open, high, low, close, volume, vwap,
        transactions, stored_at, replaced_at) SELECT old.ticker, old.timespan, old.multiplier, old.ts, old.open,
        old.high, old.low, old.close, old.volume, old.vwap, old.transactions, old.stored_at, new.stored_at
    WHERE NOT EXISTS (SELECT 1 FROM bar_revisions WHERE ticker=old.ticker AND timespan=old.timespan
        AND multiplier=old.multiplier AND ts=old.ts AND replaced_at=new.stored_at);
END"""
REVISIONS_SCHEMA = """
CREATE TABLE IF NOT EXISTS bar_revisions (
    ticker       TEXT    NOT NULL,
    timespan     TEXT    NOT NULL,
    multiplier   INTEGER NOT NULL,
    ts           INTEGER NOT NULL,
    open REAL, high REAL, low REAL, close REAL,
    volume REAL, vwap REAL, transactions INTEGER,
    stored_at    INTEGER,            -- ms: when the replaced version was stored (NULL: before tracking)
    replaced_at  INTEGER NOT NULL,   -- ms: when the correction replaced it
    derivation   INTEGER,            -- a version built here (derivations table); NULL: the feed's own
    PRIMARY KEY (ticker, timespan, multiplier, ts, replaced_at)
) WITHOUT ROWID;
""" + REVISED_TRIGGER + ";\n"

TICKS_SCHEMA = """
CREATE TABLE IF NOT EXISTS ticks.trades (
    ticker     TEXT    NOT NULL,
    ts_ns      INTEGER NOT NULL,     -- SIP timestamp, ns since epoch (UTC)
    seq        INTEGER NOT NULL,     -- sequence number
    price      REAL    NOT NULL,
    size       REAL    NOT NULL,
    exchange   INTEGER,              -- exchange id, see the exchanges table
    conditions TEXT,                 -- comma-separated condition codes
    trade_id   TEXT,
    tape       INTEGER,
    PRIMARY KEY (ticker, ts_ns, seq)
) WITHOUT ROWID;
"""
_TICK_TABLES = ("trades",)  # what a tick file must hold to be attached where it cannot be made (another system's)

# Composite model of an asset traded on several exchanges (the bars of the 'composite' feed): the
# deviation across exchanges per bar (see composite.py). Kept in the composite's own file.
COMPOSITE = "composite"

COMPOSITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS composite_stats (
    ticker    TEXT    NOT NULL,
    timespan  TEXT    NOT NULL,
    ts        INTEGER NOT NULL,
    venues    INTEGER,           -- exchanges in the bar
    sd_bps    REAL,              -- weighted standard deviation of their closes, bps
    range_bps REAL,              -- highest minus lowest close, bps
    env_h     REAL,              -- highest high of any exchange
    env_l     REAL,              -- lowest low of any exchange
    members   TEXT,              -- the exchanges, comma-separated
    outliers  TEXT,              -- exchanges far from the others' composite
    derivation INTEGER,          -- the derivation record of the build (provenance.py)
    PRIMARY KEY (ticker, timespan, ts)
) WITHOUT ROWID;
"""

# The composite model's bars carry their derivation; every rebuild sets it.
_UPSERT_COMPOSITE = """
INSERT INTO bars (ticker, timespan, multiplier, ts, open, high, low, close, volume, vwap, transactions, stored_at,
                  derivation)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (ticker, timespan, multiplier, ts) DO UPDATE SET
    open=excluded.open, high=excluded.high, low=excluded.low, close=excluded.close, volume=excluded.volume,
    vwap=excluded.vwap, transactions=excluded.transactions, stored_at=excluded.stored_at, derivation=excluded.derivation
"""

BAR_COLUMNS = ["open", "high", "low", "close", "volume", "vwap", "transactions"]

MISSING_RECHECK_S = 5.0  # a feed found without files is looked for again after this long
HISTORY_CHOICE_S = 10.0  # a feed's bars store (SQLite, or DuckDB for its closed months) looked up again after this
STORED_SERIES_S = 60.0  # another process's writes show in stored_series() within this
# A series the change log names at or after the minute of the last look, less this, is looked at again for whether
# it still has bars (a removal is logged at the remover's clock; writers' clocks differ, WSL's by seconds at times).
SERIES_RECHECK_MIN = 10
SERIES_RELIST_S = 6 * 3600.0  # the listing kept from the change log is made in full again after this (_Listing)
SERIES_ANCHORS = 32  # the log's newest entries a look keeps, to tell at the next that the log is the same
SERIES_CACHE = "stored-series.cache.json"  # the listings saved beside the feed files, for a process starting up
SERIES_CACHE_S = 600.0  # a listing kept from the change log is saved there again at most this often
_SERIES_CACHE_FORMAT = "liminal-libs stored-series cache 1"

# Only a bar whose values changed is rewritten (and so revised); the same values leave it as stored.
_UPSERT_BAR = """
INSERT INTO bars (ticker, timespan, multiplier, ts, open, high, low, close, volume, vwap, transactions, stored_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (ticker, timespan, multiplier, ts) DO UPDATE SET
    open=excluded.open, high=excluded.high, low=excluded.low, close=excluded.close,
    volume=excluded.volume, vwap=excluded.vwap, transactions=excluded.transactions, stored_at=excluded.stored_at
WHERE bars.open IS NOT excluded.open OR bars.high IS NOT excluded.high OR bars.low IS NOT excluded.low
   OR bars.close IS NOT excluded.close OR bars.volume IS NOT excluded.volume OR bars.vwap IS NOT excluded.vwap
   OR bars.transactions IS NOT excluded.transactions
"""


# A bar the feed sends replaces the one built here for the same time: the built one is kept as the
# version it replaced (for what was known when), then removed. A revision already kept for that
# moment is kept (see REVISED_TRIGGER).
REPLACE_TRIGGER = """CREATE TRIGGER IF NOT EXISTS bars_replace_built AFTER INSERT ON bars
BEGIN
    INSERT OR IGNORE INTO bar_revisions (ticker, timespan, multiplier, ts, open, high, low, close, volume, vwap,
        transactions, stored_at, replaced_at, derivation)
    SELECT d.ticker, d.timespan, d.multiplier, d.ts, d.open, d.high, d.low, d.close, d.volume, d.vwap, d.transactions,
        d.stored_at, MAX(COALESCE(new.stored_at, 0), COALESCE(d.stored_at, 0)), d.derivation FROM built_bars d
    WHERE d.ticker=new.ticker AND d.timespan=new.timespan AND d.multiplier=new.multiplier AND d.ts=new.ts
      AND NOT EXISTS (SELECT 1 FROM bar_revisions r WHERE r.ticker=d.ticker AND r.timespan=d.timespan
        AND r.multiplier=d.multiplier AND r.ts=d.ts
        AND r.replaced_at=MAX(COALESCE(new.stored_at, 0), COALESCE(d.stored_at, 0)));
    DELETE FROM built_bars WHERE ticker=new.ticker AND timespan=new.timespan AND multiplier=new.multiplier AND ts=new.ts;
END"""
REPLACE_SCHEMA = REPLACE_TRIGGER + ";\n"

# Triggers whose text changed, by name: a file made before keeps the old one (CREATE ... IF NOT
# EXISTS), so it is replaced where it lacks `marker`, a part of the current text.
_TRIGGER_UPGRADES = (("bars_revised", REVISED_TRIGGER, "NOT EXISTS"),
                     ("bars_replace_built", REPLACE_TRIGGER, "NOT EXISTS"))


# The change log: what was written when, per series and minute of stored_at (a removal: the minute
# it was removed), with the earliest and latest bar time written then. Whether a series changed,
# and what changed since a moment, are then a seek or two here instead of reading the series: the
# chart's live check counted a stock's 13 million bars (11 s) and its trades (31 GB of the tick
# file held in Windows' file cache) every few seconds while the sync wrote. Kept by triggers, so
# every writer keeps it whatever its code version; complete from `changes_since` on (set when it
# was made, moved up when old minutes are pruned: CHANGES_KEEP_MS).
CHANGES_KEEP_MS = 7 * 86_400_000  # about a million entries with the live recorder writing forty symbols
CHANGES_PRUNE_MS = 3_600_000  # pruned at most this often (a pass reads the whole log)
CHANGES_SCHEMA = """
CREATE TABLE IF NOT EXISTS changes (
    ticker       TEXT    NOT NULL,
    timespan     TEXT    NOT NULL,
    multiplier   INTEGER NOT NULL,
    minute       INTEGER NOT NULL,   -- stored_at // 60,000 of the rows written (a removal: when removed)
    lo           INTEGER NOT NULL,   -- the earliest bar time written in it (ms)
    hi           INTEGER NOT NULL,   -- the latest
    n            INTEGER NOT NULL,   -- rows written (inserted, changed or removed)
    PRIMARY KEY (ticker, timespan, multiplier, minute)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS changes_since (ms INTEGER NOT NULL);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_logged_{event} AFTER {event.upper()} ON {table}
BEGIN
    INSERT INTO changes VALUES ({row}.ticker, {row}.timespan, {row}.multiplier, {minute}, {row}.ts, {row}.ts, 1)
    ON CONFLICT (ticker, timespan, multiplier, minute) DO UPDATE SET
        lo = MIN(lo, excluded.lo), hi = MAX(hi, excluded.hi), n = n + 1;
END;
""" for table in ("bars", "built_bars") for event, row, minute in (
    ("insert", "new", "COALESCE(new.stored_at, CAST(strftime('%s', 'now') AS INTEGER) * 1000) / 60000"),
    ("update", "new", "COALESCE(new.stored_at, CAST(strftime('%s', 'now') AS INTEGER) * 1000) / 60000"),
    ("delete", "old", "CAST(strftime('%s', 'now') AS INTEGER) / 60")))

# A change no trigger sees: a bar put on the pruned list, or released from it, changes the
# filtered view without a bar being written. It is logged as the triggers log a write (at the
# minute it happened, its bar time as lo and hi), so derive.py rebuilds the frames above it and
# every reader of the change log or of series_fingerprint (the chart's caches) sees it.
_LOG_CHANGE = ("INSERT INTO changes VALUES (?, ?, ?, ?, ?, ?, 1) ON CONFLICT (ticker, timespan, multiplier, minute) "
               "DO UPDATE SET lo = MIN(lo, excluded.lo), hi = MAX(hi, excluded.hi), n = n + 1")


def _log_changes(conn: sqlite3.Connection, ticker: str, timespan: str, multiplier: int, times: Iterable[int],
                 now_ms: int) -> None:
    conn.executemany(_LOG_CHANGE, [(ticker, timespan, multiplier, now_ms // 60_000, int(t), int(t)) for t in times])


class _Listing:
    """One feed file's stored series (its own and built bars, multiplier 1): {ticker: (timespans, sorted)}, listed
    in full (the loose index scans, a seek per series and table: about 127,000 seeks for massive.db's 67,000
    series in its 1 TB), then kept up to date from the feed's change log, which its triggers keep for every
    writer whatever its code version: a series the log names that the listing lacks, or a listed one it names
    since the last look (a removal is logged when it is made), is looked at again, two seeks, in one statement.
    One per file in a process (_LISTINGS), so a store opened again (the chart app's wake from quiet) or a reader
    beside it starts from it; 1.7 MB held for massive.db's 10,000 tickers. The log is read row by row (only the
    series it names that the listing lacks are held, and its SERIES_ANCHORS newest entries in a bounded heap).

    Saved to the cache file beside the feed files (SERIES_CACHE: after a full listing, else at most once a
    SERIES_CACHE_S; never from a process that reads only, LIMINAL_READONLY, nor into another system's folder),
    so a process starting up resumes from it (_resume) where it vouches for the file, under the same checks as a
    listing kept in a process, and lists in full where it does not.

    Kept only while all of these hold at a look, else listed in full again:
    - the log was not pruned since the last look (changes_since did not move: a prune comes at most once a
      CHANGES_PRUNE_MS, at the end of derive's pass). A prune can take entries no look has seen yet (a rows file
      loaded with a stamp older than CHANGES_KEEP_MS: a new series' only write), and the entries a series found
      without bars was remembered by (`gone`), so a write after it could look like none;
    - the file goes on from the one of the last look (_stamp, _goes_on; os.stat and SQLite's page count, the
      file never opened outside SQLite): the same identity (st_dev, st_ino, birth time; a file put in its place
      has another), and its size, mtime and page count none of them lower (a backup older than the last look
      copied over it in place may be smaller on disk, hold fewer pages, or, copied with its times, keep an older
      mtime; one that is none of these is caught, if at all, by the next point);
    - the log still holds its newest entries of the last look (`anchors`), each with at least the rows it counted
      then, and at least as many rows (SUM(n)) in all (`total`): between two prunes a write only adds to the log.
      A backup copied over the file in place keeps its identity on Windows; one that lacks an entry the last look
      saw is told apart here. A file whose log holds all of these and more (another file grown past it, not a
      backup of this one) is not, and is put right by the next point or a prune;
    - SERIES_RELIST_S have not passed since the last full listing: at the first stored_series() after that the
      listing is made in full again (whether or not the feed changed since), which puts right what the log
      missed (a removal committed more than SERIES_RECHECK_MIN after its statement began, a writer without the
      triggers). A feed nobody lists in that time keeps the drift until it is next listed."""

    def __init__(self, ident, path: Path | None = None, saved: dict | None = None):
        self.ident = ident
        self.path = path  # the feed file (None: a store in memory)
        self.saved = saved  # its entry in the cache file, taken at the first look if it vouches for the file
        self.lock = threading.Lock()
        self.series: dict[str, tuple[str, ...]] | None = None
        self.minute: int | None = None  # the log's clock (minutes) at the last look
        self.since: int | None = None  # from when the log was complete then (changes_since, ms)
        self.gone: dict[tuple[str, str], tuple] = {}  # a series the log names without bars: its entries then
        self.anchors: list[tuple] = []  # the log's newest entries at the last look: (ticker, timespan, minute, n)
        self.total = 0  # the log's rows (SUM(n)) at the last look
        self.stamp: dict | None = None  # the file at the last look (_stamp)
        self.listed_at = 0.0  # _monotonic() of the last full listing
        self.listed_wall = 0.0  # time.time() of it (the cache file's, across processes)
        self.saved_at: float | None = None  # _monotonic() of the last save to the cache file
        self.generation = 0  # counts the looks that changed the listing
        self.full = 0  # full listings made (the loose index scans)
        self.resumed = 0  # listings taken from the cache file

    def due(self) -> bool:
        """Whether SERIES_RELIST_S have passed since the last full listing (the next look lists in full)."""
        return self.series is not None and _monotonic() - self.listed_at >= SERIES_RELIST_S

    def refresh(self, conn: sqlite3.Connection) -> dict[str, tuple[str, ...]]:
        with self.lock:
            try:
                since = conn.execute("SELECT MAX(ms) FROM changes_since").fetchone()[0]
            except sqlite3.OperationalError:  # no change log (an older file): listed in full each time
                since = None
            stamp = _stamp(self.path, conn)
            kept = self.series is not None or self._resume(since, stamp)
            if not (kept and since is not None and self.minute is not None and since == self.since
                    and not self.due() and (stamp is None or self.stamp is None or _goes_on(self.stamp, stamp))
                    and self._same_log(conn) and self._update(conn)):
                self._full(conn, since is not None)
                full = True
            else:
                full = False
            self.since, self.stamp = since, stamp
            self._save(full)
            return self.series

    @staticmethod
    def _clock(conn: sqlite3.Connection) -> int:
        # SQLite's own 'now', as the removal triggers stamp it (on the system holding the file, through the link)
        return conn.execute("SELECT CAST(strftime('%s', 'now') AS INTEGER) / 60").fetchone()[0]

    @staticmethod
    def _log(conn: sqlite3.Connection):
        # per series, row by row: its newest minute, the rows counted in that minute (the row the MAX is taken
        # from), and its entries' count and rows (between two prunes these only grow: a write always adds to them)
        return conn.execute("SELECT ticker, timespan, MAX(minute), n, COUNT(*), SUM(n) FROM changes "
                            "WHERE multiplier=1 GROUP BY ticker, timespan")

    @staticmethod
    def _keep(heap: list, newest: int, ticker: str, timespan: str, last: int) -> None:
        """One of the log's entries into the heap of its SERIES_ANCHORS newest (a bounded heap: memory stays
        SERIES_ANCHORS entries whatever the log's size)."""
        entry = (newest, ticker, timespan, last)
        if len(heap) < SERIES_ANCHORS:
            heapq.heappush(heap, entry)
        elif entry > heap[0]:
            heapq.heapreplace(heap, entry)

    @staticmethod
    def _anchors(heap: list) -> list[tuple]:
        return [(t, ts, newest, last) for newest, t, ts, last in sorted(heap, reverse=True)]

    def _same_log(self, conn: sqlite3.Connection) -> bool:
        """Whether the log still holds its newest entries of the last look, each with at least the rows it
        counted then (a write only adds to an entry; only a prune, which moves changes_since, removes one)."""
        if not self.anchors:
            return True
        held = conn.execute(
            "SELECT COUNT(*) FROM json_each(?) j JOIN changes c ON c.ticker = json_extract(j.value, '$[0]') "
            "AND c.timespan = json_extract(j.value, '$[1]') AND c.multiplier = 1 "
            "AND c.minute = json_extract(j.value, '$[2]') WHERE c.n >= json_extract(j.value, '$[3]')",
            (json.dumps(self.anchors),)).fetchone()[0]
        return held == len(self.anchors)

    def _resume(self, since, stamp: dict | None) -> bool:
        """The listing from this file's entry in the cache file, when it vouches for the file as it is now: the
        file goes on from the one it was saved from (_goes_on), its log begins at the same moment (no prune
        since) and its full listing is younger than SERIES_RELIST_S. refresh then holds it to the same checks
        as a listing kept in this process (the anchors, the log's rows) and brings it up to date from the log,
        or lists in full. A malformed entry is not taken."""
        saved, self.saved = self.saved, None
        if saved is None or stamp is None or since is None:
            return False
        try:
            then, series, anchors = saved["stamp"], saved["series"], saved["anchors"]
            minute, total, wall = saved["minute"], saved["total"], float(saved["listed_wall"])
            age = time.time() - wall
            if not (isinstance(then, dict) and _goes_on(then, stamp) and saved["since"] == since
                    and type(minute) is int and type(total) is int and 0 <= age < SERIES_RELIST_S
                    and isinstance(series, dict) and isinstance(anchors, list)
                    and all(isinstance(t, str) and isinstance(ks, list) and ks and all(isinstance(k, str) for k in ks)
                            for t, ks in series.items())
                    and all(isinstance(a, list) and len(a) == 4 and isinstance(a[0], str) and isinstance(a[1], str)
                            and type(a[2]) is int and type(a[3]) is int for a in anchors)):
                return False
        except (KeyError, TypeError, ValueError):
            return False
        self.series = {t: tuple(sorted({sys.intern(k) for k in ks})) for t, ks in series.items()}
        self.minute, self.since, self.total, self.gone = minute, since, total, {}
        self.anchors = [tuple(a) for a in anchors]
        self.stamp = then
        self.listed_wall, self.listed_at = wall, _monotonic() - age
        self.saved_at = _monotonic()
        self.generation += 1
        self.resumed += 1
        return True

    def _full(self, conn: sqlite3.Connection, logged: bool) -> None:
        minute = self._clock(conn) if logged else None  # before the scan: what is removed meanwhile is logged after
        heap: list = []
        total = 0
        if logged:
            for t, ts, newest, last, _, n in self._log(conn):
                total += n
                self._keep(heap, newest, t, ts, last)
        found: dict[str, set] = {}
        for table in _BAR_TABLES:
            for t, ts, m in _distinct(conn, table, ("ticker", "timespan", "multiplier"), ("ts",)):
                if m == 1:
                    found.setdefault(t, set()).add(ts)
        self.series = {t: tuple(sorted(sys.intern(k) for k in ks)) for t, ks in found.items()}
        self.minute, self.gone, self.anchors, self.total = minute, {}, self._anchors(heap), total
        self.listed_at, self.listed_wall = _monotonic(), time.time()
        self.generation += 1
        self.full += 1

    def _update(self, conn: sqlite3.Connection) -> bool:
        """Brought up to date from the log; False (nothing changed) when the log holds fewer rows than at the last
        look, which no write makes: not the log the listing was kept from."""
        minute = self._clock(conn)
        floor = self.minute - SERIES_RECHECK_MIN
        series, gone = self.series, self.gone
        ask, entries = [], {}
        heap: list = []
        total = 0
        for t, ts, newest, last, rows, n in self._log(conn):
            total += n
            self._keep(heap, newest, t, ts, last)
            if ts in series.get(t, ()):
                if newest >= floor:  # listed, and written or removed since the last look
                    ask.append((t, ts))
            else:
                key = (t, ts)
                entries[key] = (rows, n)
                if gone.get(key) != (rows, n):  # not listed: new, or written again since it was found without bars
                    ask.append(key)
        if total < self.total:
            return False
        held: dict[tuple[str, str], bool] = {}
        if ask:
            on = ("ticker = json_extract(j.value, '$[0]') AND timespan = json_extract(j.value, '$[1]') "
                  "AND multiplier = 1")
            held = {(t, ts): bool(h) for t, ts, h in conn.execute(
                "SELECT json_extract(j.value, '$[0]'), json_extract(j.value, '$[1]'), "
                + " OR ".join(f"EXISTS (SELECT 1 FROM {table} WHERE {on})" for table in _BAR_TABLES)
                + " FROM json_each(?) j", (json.dumps(ask),))}
        new = series
        for (t, ts), h in held.items():
            spans = new.get(t, ())
            if h != (ts in spans) and new is series:
                new = dict(series)  # a new dict, made at the first change: a reader holding the last one goes on
            if h and ts not in spans:  # reading it unchanged
                new[t] = tuple(sorted((*spans, sys.intern(ts))))
            elif not h and ts in spans:
                left = tuple(k for k in spans if k != ts)
                if left:
                    new[t] = left
                else:
                    del new[t]
        # a series the log names without bars, remembered with its entries, so it is asked again only once written
        # (sound between two prunes only: a prune lists in full, which forgets them)
        self.gone = {k: e for k, e in entries.items() if k[1] not in new.get(k[0], ())}
        self.anchors, self.total = self._anchors(heap), total
        if new is not series:
            self.series = new
            self.generation += 1
        self.minute = minute
        return True

    def _save(self, full: bool) -> None:
        """Into the cache file beside the feed files: after a full listing at once, else at most once a
        SERIES_CACHE_S. Not from a process that reads only (LIMINAL_READONLY: it writes nothing, a cache file
        included), nor into another system's folder (its files' layout is that system's), nor for a file that
        cannot be stamped (it could not be vouched for)."""
        if self.path is None or self.stamp is None or self.since is None or self.minute is None or read_only() \
                or not own_files(self.path):
            return
        now = _monotonic()
        if not full and self.saved_at is not None and now - self.saved_at < SERIES_CACHE_S:
            return
        self.saved_at = now
        _cache_put(self.path, {"stamp": self.stamp, "since": self.since, "minute": self.minute,
                               "total": self.total, "anchors": [list(a) for a in self.anchors],
                               "listed_wall": self.listed_wall,
                               "series": {t: list(ks) for t, ks in self.series.items()}})


_LISTINGS: dict[str, _Listing] = {}  # a feed file's path -> its listing, for every store of this process
_LISTINGS_LOCK = threading.Lock()


def _monotonic() -> float:
    return time.monotonic()  # (one place, so a test can stand a clock in for it)


def _file_ident(path: Path) -> tuple | None:
    """Which file a path is (a file put in its place is another), or None when it cannot be told."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino, getattr(st, "st_birthtime_ns", None)


def _stamp(path: Path | None, conn: sqlite3.Connection) -> dict | None:
    """What a feed file is now: from os.stat alone, its identity (st_dev, st_ino, birth time), size and mtime_ns,
    and from SQLite through the feed's own connection its page count (the database's size as SQLite sees it, the
    write-ahead log's committed pages included). The file is never opened here: on Linux and macOS a process's
    locks on a file belong to the process, and closing any handle on it drops them all, SQLite's included, so a
    process holding connections on the feed file opens it only through SQLite (SQLite's 'How To Corrupt An SQLite
    Database File', 2.2). data_version is a connection's own, of no use across processes. None when it cannot be
    told (in memory, no file, not readable from here)."""
    if path is None:
        return None
    try:
        st = os.stat(path)
        pages = conn.execute("PRAGMA main.page_count").fetchone()[0]
    except (OSError, sqlite3.Error):
        return None
    return {"ident": [st.st_dev, st.st_ino, getattr(st, "st_birthtime_ns", None)], "size": st.st_size,
            "mtime_ns": st.st_mtime_ns, "pages": int(pages)}


def _goes_on(then: dict | None, now: dict | None) -> bool:
    """Whether the file stamped `now` is the one stamped `then`, gone on from it: the same identity, and its size,
    mtime and page count none of them lower (writes only raise them; a VACUUM, which can lower the size and the
    page count, is listed in full after). False when either cannot be told."""
    if then is None or now is None:
        return False
    return (list(then["ident"]) == list(now["ident"]) and now["size"] >= then["size"]
            and now["mtime_ns"] >= then["mtime_ns"] and now["pages"] >= then["pages"])


# The cache file: each feed file's listing (_Listing), so a process starting up need not list them in full. One
# per feeds folder, beside the feed files, written whole through a temporary file and a rename (a reader sees the
# old or the new, never a part). Each entry is stamped with the file it was made from and is taken only for that
# file gone on from it (_Listing._resume); a cache file that is corrupt or another folder's is ignored, and written afresh
# at the next save.
_CACHES: dict[str, dict] = {}  # a feeds folder -> its cache file's entries not yet taken, read once in a process
_CACHE_LOCK = threading.Lock()


def _cache_key(folder: Path) -> str:
    return os.path.normcase(str(folder.resolve()))


def _cache_load(folder: Path) -> dict:
    """The cache file's entries ({feed file name: entry}); {} when there is none, or it is corrupt, or made for
    another folder (copied from elsewhere)."""
    try:
        doc = json.loads((folder / SERIES_CACHE).read_bytes())
    except (OSError, ValueError):
        return {}
    if not isinstance(doc, dict) or doc.get("format") != _SERIES_CACHE_FORMAT \
            or doc.get("folder") != _cache_key(folder) or not isinstance(doc.get("feeds"), dict):
        return {}
    return {name: entry for name, entry in doc["feeds"].items() if isinstance(entry, dict)}


def _cache_entry(path: Path) -> dict | None:
    """A feed file's entry in its folder's cache file, offered once in a process (to its first listing)."""
    key = _cache_key(path.parent)
    with _CACHE_LOCK:
        if key not in _CACHES:
            _CACHES[key] = _cache_load(path.parent)
        return _CACHES[key].pop(path.name, None)


def _cache_put(path: Path, entry: dict) -> None:
    """A feed file's entry into its folder's cache file, the other files' entries kept (each is vouched for when
    it is taken); written to a temporary file and renamed over it. A failure leaves the old file (a cache)."""
    folder = path.parent
    target = folder / SERIES_CACHE
    tmp = folder / f"{SERIES_CACHE}.{os.getpid()}-{threading.get_ident()}.tmp"
    with _CACHE_LOCK:
        entries = _cache_load(folder)
        entries[path.name] = entry
        try:
            tmp.write_text(json.dumps({"format": _SERIES_CACHE_FORMAT, "folder": _cache_key(folder),
                                       "feeds": entries}, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, target)
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass


def _listing(feed: "_Feed") -> _Listing:
    """The listing of a feed's file, shared by this process's stores on it (a store in memory: its own); the first
    in a process is offered the file's entry in the cache file."""
    if feed.path is None:
        if feed.__dict__.get("listing") is None:
            feed.listing = _Listing(None)
        return feed.listing
    key, ident = str(feed.path.resolve()), _file_ident(feed.path)
    with _LISTINGS_LOCK:
        listing = _LISTINGS.get(key)
        if listing is None or (ident is not None and listing.ident != ident):
            listing = _LISTINGS[key] = _Listing(ident, feed.path, _cache_entry(feed.path) if listing is None else None)
        return listing


class TicksBlocked(RuntimeError):
    """Bars-only mode (BARS_ONLY, config.py): this process does not open the tick files."""


# Whether a Store opens the feeds' tick files when it is not told (Store(ticks=...)): a process
# sets it once it knows its mode (cli.py: off in bars-only mode, where only the live recorder,
# which records the streams' trades, opens them).
_TICKS_DEFAULT = [True]


def set_tick_access(allowed: bool) -> None:
    _TICKS_DEFAULT[0] = bool(allowed)


def tick_access() -> bool:
    return _TICKS_DEFAULT[0]


def _stored_ms() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1000)


def _trade_row(ticker: str, t: dict) -> tuple:
    """A trade in the common shape as a row of ticks.trades."""
    return (ticker, int(t["sip_timestamp"]), int(t.get("sequence_number") or 0), t["price"], t["size"],
            t.get("exchange"), ",".join(str(c) for c in t.get("conditions") or []) or None, t.get("id"), t.get("tape"))


def _archive_table(conn: sqlite3.Connection, archive: str, table: str) -> None:
    """The archive of a table (archive_before, withdraw_trades): its columns, then when and why."""
    conn.execute(f"CREATE TABLE IF NOT EXISTS {archive} AS SELECT *, 0 AS archived_at, '' AS reason FROM {table} WHERE 0")


def _day_bounds(start: date | None, end: date | None, zone: tzinfo | None) -> tuple[int | None, int | None]:
    """[from, to) in ms of a read from `start` to `end` (dates, either open). In `zone`, the
    series' day zone: from start's midnight to the midnight after end there (an export of a
    stock's days from New York midnight, not 19:00 or 20:00 the evening before). Without a zone,
    the bounds callers have relied on (gui/bars.py cuts its cached tail at the UTC midnight):
    from start's UTC midnight, to two days after end's (the caller keeps end's New York date)."""
    if zone is None:
        return (_date_ms(start) if start else None, _date_ms(end) + 2 * 86_400_000 if end else None)
    midnight = lambda d: int(datetime.combine(d, dtime(0), tzinfo=zone).timestamp() * 1000)
    return (midnight(start) if start else None, midnight(end + timedelta(days=1)) if end else None)


def _bar_row(ticker: str, timespan: str, multiplier: int, bar: dict, stored_at: int) -> tuple:
    return (
        ticker, timespan, multiplier, int(bar["t"]),
        bar.get("o"), bar.get("h"), bar.get("l"), bar.get("c"),
        bar.get("v"), bar.get("vw"), bar.get("n"), stored_at,
    )


def feeds_backup_dir(dest: Path) -> Path:
    """Where a backup's feed files go: a folder beside it, named after it (open the backup with
    Store(dest, feeds_dir=feeds_backup_dir(dest), datasets_dir=datasets_backup_dir(dest)))."""
    return dest.with_name(dest.stem + "-feeds")


class OldLayout(RuntimeError):
    """The database still has every feed's data in the main file and one ticks.db."""


def old_layout(conn: sqlite3.Connection, path: Path | None) -> list[str]:
    """What is left of the single-file layout (every feed's bars in the main file, every feed's
    ticks in one ticks.db beside it): the places still holding data, empty when there is nothing
    to move. Leftover tables with no rows are dropped."""
    found = []
    for table in ("bars", "composite_stats", "trades"):
        if not conn.execute("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
            continue
        if conn.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone():
            found.append(f"{table} in {path.name if path else 'the main file'}")
        else:
            with conn:
                conn.execute(f"DROP TABLE main.{table}")
    if path is not None and path.with_name("ticks.db").exists():
        found.append("ticks.db")
    return found


# A write-ahead log is cut back to this once checkpointed (left alone it keeps its largest size:
# 1.3 GB beside alpaca.db, 0.76 GB beside massive-ticks.db).
WAL_LIMIT = 64 * 2**20


def _ascending(rows: list[tuple]) -> list[tuple]:
    """Bar rows (ticker, timespan, multiplier, ts, ...) oldest first. Feeds send history newest
    first, and a WITHOUT ROWID table filled from the left splits its pages half empty: the same
    bars written in descending order took 1.76 times the pages (8,007 against 4,553 for 200,000).
    The sort is stable: of two rows for one time in a write, the later still wins."""
    return sorted(rows, key=lambda r: r[3])


class _Feed:
    """One feed's files: its bars in this connection's main database and its ticks attached as
    `ticks` once it has any (both in memory when the store is)."""

    def __init__(self, name: str, folder: Path | None, check_same_thread: bool, ticks: bool = True):
        self.name = name
        self.ticks_allowed = ticks
        self.path = folder / f"{name}.db" if folder else None
        self.ticks_path = folder / f"{name}-ticks.db" if folder else None
        self.conn = connect(str(self.path) if self.path else ":memory:", check_same_thread=check_same_thread,
                            timeout=BUSY_TIMEOUT_S)
        try:
            with owners_layout(self.conn, self.path):  # (a file on another system's drive is never altered here)
                self._layout(name)
        except Behind:
            self.conn.close()
            raise
        seal(self.conn)  # read-only (LIMINAL_READONLY): no write from here on
        self.ticks = False
        self._lock = threading.Lock()
        self.has_ticks()

    def _layout(self, name: str) -> None:
        """The file's tables and triggers as this software has them: made in a new file, an older file upgraded."""
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute(f"PRAGMA journal_size_limit={WAL_LIMIT}")
        # Upgrades of an older file are looked for without a lock, then made under the write lock
        # (and looked for again there): the processes opening a file on the day of an upgrade race.
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(bars)")}
        if cols and "stored_at" not in cols:
            with write_transaction(self.conn):  # a file from before versioning: a column only, the bars are not rewritten
                add_column(self.conn, "bars", "stored_at", "INTEGER")
        self.conn.executescript(FEED_SCHEMA + (COMPOSITE_SCHEMA if name == COMPOSITE else REVISIONS_SCHEMA))
        if name != COMPOSITE:
            if "derivation" not in {r[1] for r in self.conn.execute("PRAGMA table_info(bar_revisions)")}:
                with write_transaction(self.conn):  # a replaced version that was built here says so (NULL: the feed's own)
                    add_column(self.conn, "bar_revisions", "derivation", "INTEGER")
                    self.conn.execute("DROP TRIGGER IF EXISTS bars_revised")  # it named no columns
                self.conn.executescript(REVISIONS_SCHEMA)
            self.conn.executescript(REPLACE_SCHEMA)
            self._upgrade_triggers()
        if name == COMPOSITE:  # the derived model's rows point to their derivation (columns only)
            tables = [t for t in ("bars", "composite_stats")
                      if "derivation" not in {r[1] for r in self.conn.execute(f"PRAGMA table_info({t})")}]
            if tables:
                with write_transaction(self.conn):
                    for table in tables:
                        add_column(self.conn, table, "derivation", "INTEGER")
        self.conn.executescript(CHANGES_SCHEMA)
        if self.conn.execute("SELECT 1 FROM changes_since").fetchone() is None:  # a write only the first time
            with self.conn:  # complete from now: the triggers exist, so every write after this is logged
                self.conn.execute("INSERT INTO changes_since SELECT ? WHERE NOT EXISTS (SELECT 1 FROM changes_since)",
                                  (_stored_ms(),))

    def _upgrade_triggers(self) -> None:
        """Replace triggers made by an older version whose text changed (_TRIGGER_UPGRADES): dropped
        and made again in one transaction, so no write runs between without one."""
        def stale() -> list:
            found = dict(self.conn.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'"))
            return [(n, sql) for n, sql, marker in _TRIGGER_UPGRADES if n in found and marker not in found[n]]
        if not stale():
            return
        with write_transaction(self.conn):
            for trigger, sql in stale():
                self.conn.execute(f"DROP TRIGGER {trigger}")
                self.conn.execute(sql)

    def has_ticks(self) -> bool:
        """Whether the feed has a tick file, attaching it when one has appeared (another process
        may have written the feed's first ticks). Never in bars-only mode."""
        if self.ticks_allowed and not self.ticks and self.ticks_path is not None and self.ticks_path.exists():
            self.attach_ticks()
        return self.ticks

    def attach_ticks(self) -> None:
        if not self.ticks_allowed:
            raise TicksBlocked(f"bars-only mode: {self.name}'s tick file is not opened here (BARS_ONLY=off allows it)")
        with self._lock:
            if self.ticks:
                return
            self.conn.execute("ATTACH DATABASE ? AS ticks", (str(self.ticks_path) if self.ticks_path else ":memory:",))
            self.conn.execute("PRAGMA ticks.journal_mode=WAL")
            self.conn.execute(f"PRAGMA ticks.journal_size_limit={WAL_LIMIT}")
            if self.ticks_path is None or own_files(self.ticks_path):
                self.conn.executescript(TICKS_SCHEMA)
            else:  # another system's file: looked at, never altered (this connection may be writing bars meanwhile)
                have = {r[0] for r in self.conn.execute("SELECT name FROM ticks.sqlite_master WHERE type='table'")}
                lacks = [t for t in _TICK_TABLES if t not in have]
                if lacks:
                    self.conn.execute("DETACH DATABASE ticks")
                    raise Behind(f"{self.ticks_path} is on another system's drive and behind this software (no table "
                                 f"{', '.join(lacks)}): its tables are brought up to date by the system that holds it, "
                                 "and nothing of it is changed from here")
            self.ticks = True

    def version(self) -> tuple:
        bars = self.conn.execute("PRAGMA data_version").fetchone()[0]
        return (bars, self.conn.execute("PRAGMA ticks.data_version").fetchone()[0]) if self.ticks else (bars,)

    def files(self) -> list[Path]:
        if self.path is None:
            return []
        return [f for base in (self.path, self.ticks_path) for f in (base, base.with_name(base.name + "-wal"))
                if f.exists()]


class FeedStore:
    """Store methods: market data in each feed's own files: bars (feeds/<feed>.db), ticks (feeds/<feed>-ticks.db), the composite model's bars and deviation, and the old single-file layout's detection."""

    # -- feed files ----------------------------------------------------------

    def _scan_feeds(self) -> None:
        """Open the files of feeds that appeared since the last look (another process may have
        written a feed's first data). Only when the folder has changed: one stat per call."""
        if self.feeds_dir is None or not self.feeds_dir.is_dir():
            return
        seen = self.feeds_dir.stat().st_mtime_ns
        if seen == self._feeds_seen:
            return
        self._feeds_seen = seen
        for f in self.feeds_dir.glob("*.db"):
            name = f.stem.removesuffix("-ticks")
            if _feed_name(name):
                self._missing.pop(name, None)  # it has files now, whatever a look a moment ago found
                self._feed(name)

    def _feed(self, name: str, create: bool = False) -> _Feed | None:
        """A feed's files, opened on first use. None for a feed without files unless `create`."""
        feed = self._feeds.get(name)
        if feed is not None:
            return feed
        if not _feed_name(name):
            if create:
                raise ValueError(f"not a feed name: {name!r}")
            return None
        if not create:
            # A feed without files is looked for again only after a few seconds: asked about for every
            # symbol (thousands per page), checking the disk each time cost seconds.
            seen = self._missing.get(name)
            if seen is not None and time.monotonic() - seen < MISSING_RECHECK_S:
                return None
            if self.feeds_dir is None or not any(
                    (self.feeds_dir / f).exists() for f in (f"{name}.db", f"{name}-ticks.db")):
                self._missing[name] = time.monotonic()
                return None
        self._missing.pop(name, None)
        with self._feeds_lock:
            feed = self._feeds.get(name)
            if feed is None:
                if self.feeds_dir is not None:
                    self.feeds_dir.mkdir(parents=True, exist_ok=True)
                feed = self._feeds[name] = _Feed(name, self.feeds_dir, self._check_same_thread, self.ticks_allowed)
        return feed

    def _open_feeds(self, scan: bool = True) -> list[_Feed]:
        """Every feed with files, by name."""
        if scan:
            self._scan_feeds()
        with self._feeds_lock:
            return [f for _, f in sorted(self._feeds.items())]

    def feed_names(self) -> list[str]:
        return [f.name for f in self._open_feeds()]

    def _bars(self, source: str) -> sqlite3.Connection | None:
        """The connection holding a feed's bars, or None if the feed has no files."""
        feed = self._feed(source)
        return feed.conn if feed else None

    def _ticks(self, source: str) -> sqlite3.Connection | None:
        """The connection a feed's ticks are attached to (as `ticks`), or None if it has none."""
        feed = self._feed(source)
        return feed.conn if feed and feed.has_ticks() else None

    # -- trades (ticks) ----------------------------------------------------

    def upsert_trades(self, source: str, ticker: str, trades: Iterable[dict]) -> int:
        ticker = ticker.upper()
        rows = sorted((_trade_row(ticker, t) for t in trades), key=lambda r: (r[1], r[2]))  # oldest first: see _ascending
        feed = self._feed(source, create=True)
        feed.attach_ticks()
        # through the pull that is open (1.82.0: the live recorder's minute of a stream), as bars are
        rows, cached = self._through_cache(source, rows, _stored_ms(), table="trades")
        with feed.conn:
            feed.conn.executemany("INSERT OR REPLACE INTO ticks.trades VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        self._cache_loaded(cached)
        self._wrote()
        self.rows_saved += len(rows)
        return len(rows)

    def withdraw_trades(self, source: str, ticker: str, withdrawals: Iterable[dict], since_ns: int,
                        unstored: Iterable[dict] = ()) -> list[int]:
        """Take trades the exchange withdrew (canceled, or replaced by a correction) out of the series,
        into ticks.archived_trades with why (kept: source data is never deleted; they were). Each
        withdrawal names its trade by sequence number, price and size and takes the newest stored
        match from `since_ns` on: the exchange's trade ids are unique within a day only, and an id
        alone took yesterday's trade with it. `unstored`: trades withdrawn in the batch that brought
        them, archived as they came. Returns the times (ns) of the trades taken out of the series."""
        unstored = list(unstored)
        feed = self._feed(source, create=bool(unstored))
        if feed is None or not (unstored or feed.has_ticks()):
            return []
        feed.attach_ticks()
        conn, ticker, gone, at = feed.conn, ticker.upper(), [], _stored_ms()
        with conn:
            _archive_table(conn, "ticks.archived_trades", "ticks.trades")
            for w in withdrawals:
                key = (ticker, since_ns, int(w.get("sequence_number") or 0), w["price"], w["size"])
                row = conn.execute("SELECT ts_ns, seq FROM ticks.trades WHERE ticker=? AND ts_ns>=? AND seq=? "
                                   "AND price=? AND size=? ORDER BY ts_ns DESC LIMIT 1", key).fetchone()
                if row is None:
                    continue
                conn.execute("INSERT INTO ticks.archived_trades SELECT *, ?, 'withdrawn' FROM ticks.trades "
                             "WHERE ticker=? AND ts_ns=? AND seq=?", (at, ticker, *row))
                conn.execute("DELETE FROM ticks.trades WHERE ticker=? AND ts_ns=? AND seq=?", (ticker, *row))
                gone.append(row[0])
            conn.executemany("INSERT INTO ticks.archived_trades VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'withdrawn')",
                             [(*_trade_row(ticker, t), at) for t in unstored])
        self._wrote()
        return gone

    def trade_range(self, source: str, ticker: str) -> tuple[int, int] | None:
        """(oldest ns, newest ns) stored for a ticker's trades, or None."""
        conn = self._ticks(source)
        if conn is None:
            return None
        # two statements: SQLite answers a lone MIN or MAX from the index, both together by a scan
        lo = conn.execute("SELECT MIN(ts_ns) FROM ticks.trades WHERE ticker=?", (ticker.upper(),)).fetchone()[0]
        if lo is None:
            return None
        return lo, conn.execute("SELECT MAX(ts_ns) FROM ticks.trades WHERE ticker=?", (ticker.upper(),)).fetchone()[0]

    def load_trades(
        self,
        ticker: str,
        source: str | None = None,
        start: date | None = None,
        end: date | None = None,
        exchanges: Sequence[int] | None = None,
        zone: tzinfo | None = None,
    ) -> pd.DataFrame:
        """Trades with a `time` column in US/Eastern (ns precision) and the exchange name. With
        `zone` (the series' day zone, derive.day_zone), from `start`'s midnight to the end of
        `end` there; without, as callers have relied on: from `start`'s UTC midnight to the end of
        `end` in New York."""
        sql = "SELECT ts_ns, seq, price, size, exchange, conditions FROM ticks.trades WHERE ticker=?"
        params: list = [ticker.upper()]
        lo, hi = _day_bounds(start, end, zone)
        if lo is not None:
            sql += " AND ts_ns >= ?"
            params.append(lo * 1_000_000)
        if hi is not None:
            sql += " AND ts_ns < ?"
            params.append(hi * 1_000_000)
        if exchanges:
            sql += f" AND exchange IN ({','.join('?' * len(exchanges))})"
            params += list(exchanges)
        frames = []
        for feed in [self._feed(source)] if source else self._open_feeds():
            if feed is not None and feed.has_ticks():
                frames.append(frame(sql + " ORDER BY ts_ns, seq", feed.conn, params=params))
                frames[-1].insert(0, "source", feed.name)
        cols = ["source", "time", "price", "size", "exchange", "exchange_name", "conditions", "seq"]
        if not frames:
            return pd.DataFrame(columns=cols)
        df = pd.concat(frames, ignore_index=True)
        if len(frames) > 1:
            df = df.sort_values(["ts_ns", "seq"], kind="stable", ignore_index=True)
        names = {(s, i): n for s, i, n in self.conn.execute("SELECT source, id, name FROM exchanges")}
        df["exchange_name"] = [None if pd.isna(e) else names.get((s, int(e)))
                               for s, e in zip(df["source"], df["exchange"])]
        df["time"] = pd.to_datetime(df.pop("ts_ns"), unit="ns", utc=True).dt.tz_convert("America/New_York")
        if end and zone is None:
            df = df[df["time"].dt.date <= end]
        return df[cols].reset_index(drop=True)

    # -- bars --------------------------------------------------------------

    def upsert_bars(self, source: str, ticker: str, timespan: str, multiplier: int, bars: Iterable[dict]) -> int:
        ticker = ticker.upper()
        stored = _stored_ms()
        rows = _ascending([_bar_row(ticker, timespan, multiplier, b, stored) for b in bars])
        rows, cached = self._through_cache(source, rows, stored)
        conn = self._feed(source, create=True).conn
        with conn:
            conn.executemany(_UPSERT_BAR, rows)
        self._cache_loaded(cached)
        self._wrote()
        self.rows_saved += len(rows)
        return len(rows)

    @staticmethod
    def _through_cache(source: str, rows: list[tuple], stored: int, table: str = "bars") -> tuple[list[tuple], tuple | None]:
        """Rows about to be written, through the pull that is open (1.64.0; spool.py, storage/pulls.py): written
        to a rows file in its folder and read back, so that what is written to the database is what the cache
        holds. Bar rows, or trades (`table`, 1.82.0). With no pull open (a test's writes), the rows as given.
        Returns the rows to write and what to say once they are in (_cache_loaded)."""
        pull = spool.current()
        if pull is None or not rows:
            return rows, None
        rows, seq = pull.rows(source, rows, stored) if table == "bars" else pull.rows(source, rows, stored, table=table)
        return rows, (pull, seq)

    @staticmethod
    def _cache_loaded(cached: tuple | None) -> None:
        """The rows of a rows file are in the database: its pull is told (the copy audit checks only what was loaded)."""
        if cached is not None:
            cached[0].loaded(cached[1])

    def upsert_built_bars(self, source: str, ticker: str, timespan: str, multiplier: int, bars: Iterable[dict],
                          derivation: int) -> int:
        """Bars built here (derived: from the feed's ticks, or its finer bars): kept apart from its
        own, replacing an earlier build of the same bars, each pointing to `derivation`. None goes
        where the feed sent a bar for that time, unless the feed's bar is left out of the filtered
        view (pruned, not released): there the built bar fills the filtered view's hole (NVDA's
        2024-06-10 daily, pruned, left the day out of every frame above it) and unfiltered reads
        still give the feed's own. Returns bars stored."""
        ticker = ticker.upper()
        stored = _stored_ms()
        rows = _ascending([(*_bar_row(ticker, timespan, multiplier, b, stored)[:11], derivation, stored) for b in bars])
        conn = self._feed(source, create=True).conn
        with conn:  # the statement's own rows (total_changes would count the change log's too)
            n = conn.executemany(
                "INSERT OR REPLACE INTO built_bars SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS "
                "(SELECT 1 FROM bars b WHERE ticker=? AND timespan=? AND multiplier=? AND ts=? AND NOT EXISTS "
                "(SELECT 1 FROM pruned p WHERE p.ticker=b.ticker AND p.timespan=b.timespan AND p.multiplier=b.multiplier "
                "AND p.ts=b.ts AND p.excludes=1 AND p.released_at IS NULL AND p.derivation IS NULL "
                "AND p.stored_at IS b.stored_at))",
                [(*r, *r[:4]) for r in rows]).rowcount
        self._wrote()
        return max(0, n)

    def close_before(self, source: str, ticker: str, timespan: str, before_ms: int) -> float | None:
        """The close of a series' last bar before `before_ms` (the feed's own or built): what a
        window of bars built from ticks starts from (ticks.build_bars' prior_close)."""
        conn = self._bars(source)
        if conn is None:
            return None
        best = None
        for table in _BAR_TABLES:
            row = conn.execute(f"SELECT ts, close FROM {table} WHERE ticker=? AND timespan=? AND multiplier=1 AND ts<? "
                               "ORDER BY ts DESC LIMIT 1", (ticker.upper(), timespan, before_ms)).fetchone()
            if row and (best is None or row[0] > best[0]):
                best = row
        return best[1] if best else None

    def drop_built_frame(self, source: str, ticker: str, timespan: str, multiplier: int, lo_ms: int, hi_ms: int) -> int:
        """Remove a frame's built bars in [lo, hi) ms (before building them again: a bin whose base
        bars are gone must go too). Returns bars removed."""
        conn = self._bars(source)
        if conn is None:
            return 0
        with conn:
            n = conn.execute("DELETE FROM built_bars WHERE ticker=? AND timespan=? AND multiplier=? AND ts>=? AND ts<?",
                             (ticker.upper(), timespan, multiplier, lo_ms, hi_ms)).rowcount
        self._wrote()
        return n

    def drop_built_between(self, source: str, ticker: str, timespans: Sequence[str], lo_ms: int, hi_ms: int) -> int:
        """Remove a series' built bars in [lo, hi) ms, before they are built again from ticks some of
        which were withdrawn (a bar left without trades must not stay). Returns bars removed."""
        conn = self._bars(source)
        if conn is None:
            return 0
        marks = ",".join("?" * len(timespans))
        with conn:
            n = conn.execute(f"DELETE FROM built_bars WHERE ticker=? AND timespan IN ({marks}) AND multiplier=1 "
                             "AND ts>=? AND ts<?", (ticker.upper(), *timespans, lo_ms, hi_ms)).rowcount
        self._wrote()
        return n

    def drop_superseded_built(self, source: str) -> int:
        """Built bars the feed has since sent its own for (from before bars_replace_built): kept
        as the versions they were, then removed. Returns bars removed. (Not those beside a feed bar
        left out of the filtered view: they fill its place there, upsert_built_bars.)"""
        conn = self._bars(source)
        if conn is None:
            return 0
        same = ("b.ticker=d.ticker AND b.timespan=d.timespan AND b.multiplier=d.multiplier AND b.ts=d.ts AND NOT EXISTS "
                "(SELECT 1 FROM pruned p WHERE p.ticker=b.ticker AND p.timespan=b.timespan AND p.multiplier=b.multiplier "
                "AND p.ts=b.ts AND p.excludes=1 AND p.released_at IS NULL AND p.derivation IS NULL "
                "AND p.stored_at IS b.stored_at)")
        with conn:
            conn.execute(
                "INSERT OR IGNORE INTO bar_revisions (ticker, timespan, multiplier, ts, open, high, low, close, volume, "
                "vwap, transactions, stored_at, replaced_at, derivation) SELECT d.ticker, d.timespan, d.multiplier, d.ts, "
                "d.open, d.high, d.low, d.close, d.volume, d.vwap, d.transactions, d.stored_at, "
                f"MAX(COALESCE(b.stored_at, 0), COALESCE(d.stored_at, 0), 1), d.derivation FROM built_bars d JOIN bars b ON {same}")
            n = conn.execute(f"DELETE FROM built_bars AS d WHERE EXISTS (SELECT 1 FROM bars b WHERE {same})").rowcount
        self._wrote()
        return n

    def bars_window(self, sources: Sequence[str], ticker: str, timespan: str, lo_ms: int, hi_ms: int,
                    as_of: int | None = None, published=None, filtered: bool = True) -> pd.DataFrame:
        """Bars of a series in [lo, hi) ms from the given feeds (an index range scan per feed), with
        a `time` column in US/Eastern like load_bars: filtered (bad data left out, the pruned
        list; a bar built here takes the place of a feed's own left out), or with `filtered=False`
        all of them (the feed's own first). With `as_of` (ms): the series as it stood
        then: only bars published by then (`published(ts array) -> ms array`, the feed's rule; all
        if None), each in the version in effect then (the earliest stored if none was stored yet),
        bad data included (it was there)."""
        if as_of is not None:
            frames = [self._bars_as_of(src, ticker, timespan, lo_ms, hi_ms, as_of, published) for src in sources]
            frames = [f for f in frames if f is not None]
        else:
            frames = []
            for src, conn in ((src, self._bars(src)) for src in sources):
                if conn is None:
                    continue
                gone = _excluded(conn, ticker, timespan, 1, lo_ms, hi_ms) if filtered else {}
                months = self._archived(src, conn, timespan, lo_ms, hi_ms)
                for table in _BAR_TABLES:
                    f = self._bar_frame(
                        src, conn, table, months,
                        f"SELECT ts, open, high, low, close, volume, vwap, transactions, {int(table == 'built_bars')} "
                        "AS derived FROM {table} WHERE ticker=? AND timespan=? AND multiplier=1 AND ts >= ? AND ts < ?",
                        (ticker.upper(), timespan, int(lo_ms), int(hi_ms)), ["ts"])
                    out = gone.get(table)  # each table's own bad data: a built bar beside a feed's left out stays
                    frames.append(f[~f["ts"].isin(out)] if out else f)
        frames = [f for f in frames if len(f)]  # an empty read has untyped columns: it would turn numbers to objects
        df = pd.concat(frames) if frames else pd.DataFrame(
            columns=["ts", "open", "high", "low", "close", "volume", "vwap", "transactions", "derived"])
        df = df.sort_values("ts", kind="stable").drop_duplicates("ts")  # one feed per span: no real duplicates
        df["time"] = pd.to_datetime(df["ts"], unit="ms", utc=True).dt.tz_convert("America/New_York")  # ts kept: ms
        return df.reset_index(drop=True)

    def _bars_as_of(self, source: str, ticker: str, timespan: str, lo_ms: int, hi_ms: int, as_of: int,
                    published) -> pd.DataFrame | None:
        feed = self._feed(source)
        if feed is None:
            return None
        cols = ["ts", *BAR_COLUMNS]
        args = (ticker.upper(), timespan, int(lo_ms), int(hi_ms))
        cur, built = (frame(f"SELECT {', '.join(cols)}, stored_at FROM {table} WHERE ticker=? AND "
                                        "timespan=? AND multiplier=1 AND ts >= ? AND ts < ?", feed.conn, params=args)
                      for table in ("bars", "built_bars"))
        cur["until"], cur["prio"] = float("inf"), 0  # the feed's own first where both were in effect
        built["until"], built["prio"] = float("inf"), 1
        has_revisions = feed.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bar_revisions'").fetchone()
        rev = frame(f"SELECT {', '.join(cols)}, stored_at, replaced_at AS until, derivation FROM bar_revisions "
                                "WHERE ticker=? AND timespan=? AND multiplier=1 AND ts >= ? AND ts < ?",
                                feed.conn, params=args) if has_revisions else cur.iloc[0:0].assign(derivation=None)
        rev["prio"] = rev.pop("derivation").notna().astype(int)  # a replaced built version ranks as built
        versions = pd.concat([f for f in (built, cur, rev) if len(f)] or [cur], ignore_index=True)
        if versions.empty:
            return versions[cols]
        since = versions["stored_at"].astype("float").fillna(float("-inf"))
        versions["effective"] = (since <= as_of) & (versions["until"] > as_of)
        versions["order"] = versions["until"]  # the earliest version: the one replaced first
        versions = versions.sort_values(["ts", "effective", "prio", "order"], ascending=[True, False, True, True])
        out = versions.drop_duplicates("ts")
        if published is not None:
            out = out[published(out["ts"].to_numpy()) <= as_of]
        return out[cols].sort_values("ts").reset_index(drop=True)

    # -- closed history (storage/history.py) -------------------------------------------------------

    @property
    def _history(self) -> history.Reader:
        reader = self.__dict__.get("_history_reader")
        if reader is None:
            reader = self.__dict__["_history_reader"] = history.Reader(self.history_dir)
        return reader

    def history_on(self, source: str) -> bool:
        """Whether a feed's closed months are read from DuckDB (its plugin's bars store, stores.py:
        DuckDB unless SQLite was picked; never the composite model's, nor without duckdb here). Looked
        up again at most every HISTORY_CHOICE_S."""
        if self.history_dir is None or source == COMPOSITE or not history.available():
            return False
        hit = self._cache.get(("history_on", source))
        now = time.monotonic()
        if hit is not None and now - hit[0] < HISTORY_CHOICE_S:
            return hit[1]
        on = (self.kv_get(f"store:feed:{source}:bars") or "duckdb") == "duckdb"
        self._cache[("history_on", source)] = (now, on)
        return on

    def _archived(self, source: str, conn: sqlite3.Connection, timespan: str, lo_ms: int | None,
                  hi_ms: int | None) -> list:
        """The feed's current archived months in [lo, hi), read from DuckDB; none if it keeps its
        bars in SQLite, nor for the weeks, months and years (history.CALENDAR: never archived)."""
        if timespan in history.CALENDAR or not self.history_on(source):
            return []
        try:
            return history.current(conn, lo_ms, hi_ms)
        except sqlite3.Error:
            return []

    def _bar_frame(self, source: str, conn: sqlite3.Connection, table: str, months: list, sql: str,
                   params: Sequence, order: list[str]) -> pd.DataFrame:
        """`sql` (FROM {table}) over a bar table: from SQLite outside the archived months, from their
        DuckDB files in them, in `order`."""
        not_in, extra = history.outside(months)
        f = frame(sql.format(table=table) + not_in + f" ORDER BY {', '.join(order)}", conn,
                              params=(*params, *extra))
        if not months:
            return f
        q = sql.format(table="{t_" + table + "}") + f" ORDER BY {', '.join(order)}"
        parts = [p for p in (f, *(self._history.frame(source, file, q, params) for _, _, file in months)) if len(p)]
        if len(parts) < 2:
            return parts[0] if parts else f
        return pd.concat(parts, ignore_index=True).sort_values(order, kind="stable", ignore_index=True)

    def history_months(self, source: str) -> list[dict]:
        """A feed's archived months (the manifest, newest first)."""
        conn = self._bars(source)
        return history.manifest(conn) if conn is not None else []

    def bar_revisions(self, source: str, ticker: str, timespan: str = "minute") -> pd.DataFrame:
        """Every replaced version of a series' bars, with when it was stored and replaced."""
        conn = self._bars(source)
        if conn is None or not conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bar_revisions'").fetchone():
            return pd.DataFrame(columns=["ts", *BAR_COLUMNS, "stored_at", "replaced_at"])
        return frame(
            f"SELECT ts, {', '.join(BAR_COLUMNS)}, stored_at, replaced_at FROM bar_revisions WHERE ticker=? "
            "AND timespan=? AND multiplier=1 ORDER BY ts, replaced_at", conn, params=(ticker.upper(), timespan))

    def bar_rows(self, source: str, ticker: str, timespan: str, lo_ms: int, hi_ms: int) -> list[tuple]:
        """(ts, open, high, low, close, volume, vwap, transactions) of one feed's series in [lo, hi) ms."""
        conn = self._bars(source)
        if conn is None:
            return []
        rows: dict[int, tuple] = {}
        months = self._archived(source, conn, timespan, lo_ms, hi_ms)
        not_in, extra = history.outside(months)
        sql = ("SELECT ts, open, high, low, close, volume, vwap, transactions FROM {table} "
               "WHERE ticker=? AND timespan=? AND multiplier=1 AND ts >= ? AND ts < ?")
        args = (ticker.upper(), timespan, lo_ms, hi_ms)
        for table in reversed(_BAR_TABLES):  # the feed's own last, so they replace any built here
            for r in conn.execute(sql.format(table=table) + not_in, (*args, *extra)):
                rows[r[0]] = r
            for _, _, file in months:  # the archived months' from DuckDB
                for r in self._history.rows(source, file, sql.format(table="{t_" + table + "}"), args):
                    rows[r[0]] = r
        return [rows[t] for t in sorted(rows)]

    def bar_range(self, source: str, ticker: str, timespan: str, multiplier: int = 1) -> tuple[int, int] | None:
        """(oldest ts, newest ts) in ms stored for a series, or None if empty."""
        return self.bar_edges(source, ticker, timespan, multiplier)

    def load_bars(
        self,
        tickers: Sequence[str] | None = None,
        timespan: str = "day",
        multiplier: int = 1,
        start: date | None = None,
        end: date | None = None,
        source: str | None = None,
        filtered: bool = True,
        zone: tzinfo | None = None,
    ) -> pd.DataFrame:
        """Bars with a `time` column in US/Eastern time: filtered (bad data left out, the pruned
        list; a bar built here takes the place of a feed's own left out), or with `filtered=False`
        all of them. `start` and `end` as load_trades takes them (`zone`: the series' day zone)."""
        where = " WHERE timespan=? AND multiplier=?"
        params: list = [timespan, multiplier]
        if tickers:
            where += f" AND ticker IN ({','.join('?' * len(tickers))})"
            params += [t.upper() for t in tickers]
        lo, hi = _day_bounds(start, end, zone)
        if lo is not None:
            where += " AND ts >= ?"
            params.append(lo)
        if hi is not None:
            where += " AND ts < ?"
            params.append(hi)
        sql = "SELECT ticker, ts, " + ", ".join(BAR_COLUMNS) + " FROM {table}" + where
        frames = []
        for feed in [self._feed(source)] if source else self._open_feeds():
            if feed is not None:
                gone = frame("SELECT DISTINCT ticker, ts, derivation IS NOT NULL AS built FROM pruned p" + where
                                         + " AND excludes=1 AND released_at IS NULL AND " + _STILL_STORED, feed.conn,
                                         params=params) if filtered else None
                months = self._archived(feed.name, feed.conn, timespan, lo, hi)
                for table in _BAR_TABLES:
                    f = self._bar_frame(feed.name, feed.conn, table, months, sql, params, ["ticker", "ts"])
                    # each table's own bad data (as bars_window: a built bar beside a feed's left out stays)
                    out = gone[gone["built"] == int(table == "built_bars")] if gone is not None and len(gone) else None
                    if out is not None and len(out) and len(f):
                        keys = pd.MultiIndex.from_frame(f[["ticker", "ts"]])
                        f = f[~keys.isin(pd.MultiIndex.from_frame(out[["ticker", "ts"]]))].copy()
                    frames.append(f)
                    frames[-1].insert(0, "source", feed.name)
                    frames[-1]["derived"] = table == "built_bars"
        frames = [f for f in frames if len(f)]  # an empty read has untyped columns
        if not frames:
            return pd.DataFrame(columns=["source", "ticker", "time", *BAR_COLUMNS, "derived"])
        df = pd.concat(frames, ignore_index=True).drop_duplicates(["source", "ticker", "ts"])  # the feed's own first
        if len(frames) > 1:
            df = df.sort_values(["ticker", "ts"], kind="stable", ignore_index=True)
        df["time"] = pd.to_datetime(df.pop("ts"), unit="ms", utc=True).dt.tz_convert("America/New_York")
        if end and zone is None:
            df = df[df["time"].dt.date <= end]
        return df[["source", "ticker", "time", *BAR_COLUMNS, "derived"]].reset_index(drop=True)

    # -- grouped (whole-market daily) --------------------------------------

    def save_grouped_day(self, source: str, day: date, bars: list[dict]) -> int:
        stored = _stored_ms()
        rows = [_bar_row(b["T"].upper(), "day", 1, b, stored) for b in bars if b.get("T")]
        if rows:
            rows, cached = self._through_cache(source, rows, stored)
            conn = self._feed(source, create=True).conn
            with conn:
                conn.executemany(_UPSERT_BAR, rows)
            self._cache_loaded(cached)
        with self.conn:  # marked after the bars are in: a failure between means fetching the day again
            self._mark_day(source, day, "ok" if rows else "empty", len(rows))
        self._wrote()
        return len(rows)

    def save_market_day(self, source: str, day: date, bars: list[dict], start_ms: int, end_ms: int) -> int:
        """Chosen stocks' bars of `day` from a whole-market daily file (each `t` the day's start),
        each recorded held for [start_ms, end_ms) in the coverage ledger (its own pass then asks
        nothing for the day), and the day marked asked. Returns bars saved."""
        stored = _stored_ms()
        rows = [_bar_row(b["T"].upper(), "day", 1, b, stored) for b in bars if b.get("T")]
        if rows:
            rows, cached = self._through_cache(source, rows, stored)
            conn = self._feed(source, create=True).conn
            with conn:
                conn.executemany(_UPSERT_BAR, rows)
            self._cache_loaded(cached)
            self.rows_saved += len(rows)
        with write_transaction(self.conn):  # marked after the bars are in: a failure between means asking again
            for r in rows:
                self._add_coverage(source, r[0], "day", start_ms, end_ms, "download")
            self._mark_day(source, day, "ok", len(rows))
        self._wrote()
        return len(rows)

    def mark_grouped_day(self, source: str, day: date, status: str) -> None:
        with self.conn:
            self._mark_day(source, day, status, 0)

    def _mark_day(self, source: str, day: date, status: str, count: int) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO grouped_days VALUES (?, ?, ?, ?, ?)",
            (source, day.isoformat(), status, count, _now()),
        )

    def grouped_days(self, source: str) -> dict[date, str]:
        cur = self.conn.execute("SELECT day, status FROM grouped_days WHERE source=?", (source,))
        return {date.fromisoformat(d): s for d, s in cur}

    def clear_denied(self, source: str) -> int:
        """Forget the market days a plan refused (asked again after a plan change, or by
        `admin reset-denied`). Returns days."""
        with self.conn:
            return self.conn.execute(
                "DELETE FROM grouped_days WHERE source=? AND status='denied'", (source,)
            ).rowcount

    def archive_before(self, source: str, ticker: str, cutoff_ns: int | None = None, reason: str = "") -> int:
        """Move a ticker's ticks and bars older than cutoff_ns (all of them if None) out of its series
        into the feed's archive tables (archived_bars, archived_built_bars, ticks.archived_trades, each
        row with when and why): another instrument's data under the same symbol, no longer shown or
        built from, and never deleted (they were: a new FIGI or listing date wiped every feed's history
        and the recorded trades, which can never be downloaded again). Returns the rows moved."""
        ticker = ticker.upper()
        cutoff_ns = cutoff_ns if cutoff_ns is not None else 2**62
        feed = self._feed(source)
        if feed is None:
            return 0
        # Asked weekly for every listed symbol, and almost always nothing is older: a seek per frame
        # first (a DELETE on the ticker alone read every bar it has, under a write lock).
        cutoff_ms = cutoff_ns // 10**6
        frames = [(f["table"], f["timespan"], f["multiplier"]) for f in self.frame_inventory(source, ticker, counts=False)
                  if f["first"] is not None and f["first"] < cutoff_ms]
        ticks = feed.has_ticks() and feed.conn.execute(
            "SELECT 1 FROM ticks.trades WHERE ticker=? AND ts_ns < ? LIMIT 1", (ticker, cutoff_ns)).fetchone() is not None
        if not frames and not ticks:
            return 0
        at = _stored_ms()
        with feed.conn:
            n = 0
            if ticks:
                _archive_table(feed.conn, "ticks.archived_trades", "ticks.trades")
                feed.conn.execute("INSERT INTO ticks.archived_trades SELECT *, ?, ? FROM ticks.trades "
                                  "WHERE ticker=? AND ts_ns < ?", (at, reason, ticker, cutoff_ns))
                n += feed.conn.execute("DELETE FROM ticks.trades WHERE ticker=? AND ts_ns < ?",
                                       (ticker, cutoff_ns)).rowcount
            for table, timespan, multiplier in frames:  # a range of the key: ticker, frame, then time
                key = (ticker, timespan, multiplier, cutoff_ms)
                where = "WHERE ticker=? AND timespan=? AND multiplier=? AND ts < ?"
                _archive_table(feed.conn, f"archived_{table}", table)
                feed.conn.execute(f"INSERT INTO archived_{table} SELECT *, ?, ? FROM {table} {where}", (at, reason, *key))
                n += feed.conn.execute(f"DELETE FROM {table} {where}", key).rowcount
        self._wrote()
        return n

    def archived_rows(self, source: str, ticker: str) -> int:
        """Rows of a ticker moved to the feed's archive tables (archive_before)."""
        feed = self._feed(source)
        if feed is None:
            return 0
        tables = {r[0] for r in feed.conn.execute("SELECT name FROM sqlite_master WHERE name LIKE 'archived_%'")}
        n = sum(feed.conn.execute(f"SELECT COUNT(*) FROM {t} WHERE ticker=?", (ticker.upper(),)).fetchone()[0]
                for t in sorted(tables))
        if feed.has_ticks() and feed.conn.execute(
                "SELECT 1 FROM ticks.sqlite_master WHERE name='archived_trades'").fetchone():
            n += feed.conn.execute("SELECT COUNT(*) FROM ticks.archived_trades WHERE ticker=?",
                                   (ticker.upper(),)).fetchone()[0]
        return n

    def series_fingerprint(self, source: str, ticker: str) -> tuple:
        """Value that changes whenever a ticker's stored data changes (for caching).
        Recomputed only after that feed's files have changed: the live recorder writing one
        feed every few seconds must not make every other feed count its rows again."""
        feed = self._feed(source)
        version = (feed.version() if feed is not None else None, self._writes)
        key = ("fp", source, ticker.upper())
        hit = self._cache.get(key)
        if hit is not None and hit[0] == version:
            return hit[1]
        value = self._fingerprint(source, ticker)
        self._cache[key] = (version, value)
        return value

    @staticmethod
    def _logged_since(conn: sqlite3.Connection) -> int | None:
        """From when the change log is complete (ms), or None without one."""
        row = conn.execute("SELECT MAX(ms) FROM changes_since").fetchone()
        return row[0] if row else None

    def prune_changes(self, keep_ms: int = CHANGES_KEEP_MS, now_ms: int | None = None) -> int:
        """Forget the change log's minutes older than `keep_ms` in every feed (a reader further
        behind reads the series' stored_at instead, once). Returns entries removed."""
        horizon = (now_ms if now_ms is not None else _stored_ms()) - keep_ms
        n = 0
        for feed in self._open_feeds():
            if (self._logged_since(feed.conn) or 0) >= horizon - CHANGES_PRUNE_MS:
                continue
            with feed.conn:
                n += feed.conn.execute("DELETE FROM changes WHERE minute < ?", (horizon // 60_000,)).rowcount
                feed.conn.execute("UPDATE changes_since SET ms=?", (horizon // 60_000 * 60_000,))
        return n

    def changed_span(self, source: str, ticker: str, timespan: str, stored_after: int) -> tuple[int, int] | None:
        """(first, last) start in ms of a series' bars, its own or built, stored after
        `stored_after` (ms) (or removed since: from the change log, which may also name the rest of
        that minute's writes): the span a build from them has to redo. None if nothing changed."""
        conn = self._bars(source)
        if conn is None:
            return None
        since = self._logged_since(conn)
        if since is not None and stored_after >= since:
            lo, hi = conn.execute("SELECT MIN(lo), MAX(hi) FROM changes WHERE ticker=? AND timespan=? AND multiplier=1 "
                                  "AND minute >= ?", (ticker.upper(), timespan, stored_after // 60_000)).fetchone()
            return None if lo is None else (lo, hi)
        spans = [conn.execute(f"SELECT MIN(ts), MAX(ts) FROM {table} WHERE ticker=? AND timespan=? AND multiplier=1 "
                              "AND stored_at > ?", (ticker.upper(), timespan, stored_after)).fetchone()
                 for table in _BAR_TABLES]
        spans = [s for s in spans if s[0] is not None]
        return (min(s[0] for s in spans), max(s[1] for s in spans)) if spans else None

    def count_bars(self, source: str, ticker: str, timespan: str, multiplier: int = 1) -> int:
        """Bars one feed holds for a series at one level, its own and built (a range count each)."""
        conn = self._bars(source)
        if conn is None:
            return 0
        key = (ticker.upper(), timespan, multiplier)
        return sum(conn.execute(f"SELECT COUNT(*) FROM {t} WHERE ticker=? AND timespan=? AND multiplier=?", key).fetchone()[0]
                   for t in _BAR_TABLES)

    def frame_inventory(self, source: str, ticker: str, counts: bool = True) -> list[dict]:
        """Every frame one feed holds for a symbol, as stored: {table (bars: the feed's own,
        built_bars: built here), timespan, multiplier, first, last (bar starts, ms), rows,
        derivation (of the newest built bar)}. Index seeks and range counts only; without
        `counts`, seeks only (rows None): a count runs through every bar of a frame, twenty
        seconds for a stock's millions of seconds and minutes."""
        conn = self._bars(source)
        if conn is None:
            return []
        t = ticker.upper()
        out = []
        for table in _BAR_TABLES:
            frame = conn.execute(f"SELECT timespan, multiplier FROM {table} WHERE ticker=? "
                                 "ORDER BY timespan, multiplier LIMIT 1", (t,)).fetchone()
            while frame is not None:  # one seek per frame (a loose index scan within the ticker)
                key = (t, *frame)
                where = f"FROM {table} WHERE ticker=? AND timespan=? AND multiplier=?"
                if counts:
                    first, last, rows = conn.execute(f"SELECT MIN(ts), MAX(ts), COUNT(*) {where}", key).fetchone()
                else:  # each an index seek when asked alone
                    first = conn.execute(f"SELECT MIN(ts) {where}", key).fetchone()[0]
                    last, rows = conn.execute(f"SELECT MAX(ts) {where}", key).fetchone()[0], None
                derivation = None
                if table == "built_bars":
                    derivation = conn.execute(f"SELECT derivation {where} ORDER BY ts DESC LIMIT 1", key).fetchone()[0]
                out.append({"table": table, "timespan": frame[0], "multiplier": frame[1], "first": first,
                            "last": last, "rows": rows, "derivation": derivation})
                # the next frame: a larger multiplier of this timespan, else the next timespan (two range
                # seeks; one row-value comparison walked through every bar of the frame, 0.5 s for a
                # stock's minutes)
                frame = conn.execute(f"SELECT timespan, multiplier FROM {table} WHERE ticker=? AND timespan=? "
                                     "AND multiplier > ? ORDER BY multiplier LIMIT 1", key).fetchone() \
                    or conn.execute(f"SELECT timespan, multiplier FROM {table} WHERE ticker=? AND timespan > ? "
                                    "ORDER BY timespan, multiplier LIMIT 1", (t, frame[0])).fetchone()
        return out

    def feeds_holding(self, ticker: str) -> list[str]:
        """The feeds with bars or trades of a symbol (a seek each: stored_series reads every symbol
        of every feed, again whenever any file changes)."""
        t = ticker.upper()
        out = []
        for feed in self._open_feeds():
            held = any(feed.conn.execute(f"SELECT 1 FROM {table} WHERE ticker=? LIMIT 1", (t,)).fetchone()
                       for table in _BAR_TABLES)
            if not held and feed.has_ticks():
                held = feed.conn.execute("SELECT 1 FROM ticks.trades WHERE ticker=? LIMIT 1", (t,)).fetchone() is not None
            if held:
                out.append(feed.name)
        return out

    def bars_changed_since(self, source: str, ticker: str, timespans: Sequence[str], stored_after: int) -> dict:
        """Per timespan, (earliest bar time, newest stored_at) of the ticker's bars, its own or
        built, stored after `stored_after` (ms): what a cached series has to load again."""
        feed = self._feed(source)
        out: dict[str, tuple[int, int]] = {}
        if feed is None or not timespans:
            return out
        marks = ",".join("?" * len(timespans))
        since = self._logged_since(feed.conn)
        if since is not None and stored_after >= since:  # the change log: the minute's end for the newest
            for span, lo, minute in feed.conn.execute(
                    f"SELECT timespan, MIN(lo), MAX(minute) FROM changes WHERE ticker=? AND timespan IN ({marks}) "
                    "AND multiplier=1 AND minute >= ? GROUP BY timespan",
                    (ticker.upper(), *timespans, stored_after // 60_000)):
                out[span] = (lo, minute * 60_000 + 59_999)
            return out
        for table in _BAR_TABLES:
            rows = feed.conn.execute(
                f"SELECT timespan, MIN(ts), MAX(stored_at) FROM {table} WHERE ticker=? AND timespan IN ({marks})"
                " AND multiplier=1 AND stored_at > ? GROUP BY timespan",
                (ticker.upper(), *timespans, stored_after)).fetchall()
            for span, lo, hi in rows:
                if lo is None:
                    continue
                was = out.get(span)
                out[span] = (min(was[0], lo), max(was[1], hi)) if was else (lo, hi)
        return out

    def _fingerprint(self, source: str, ticker: str) -> tuple:
        # From the change log (a seek), never by reading the series: its writes, corrections and
        # removals since the log began (its start too: pruning it changes every fingerprint once).
        # Ticks: the newest one (an index seek), where this process opens tick files at all.
        feed = self._feed(source)
        if feed is None:
            return (None, 0, None, None)
        t = ticker.upper()
        n, newest = feed.conn.execute("SELECT SUM(n), MAX(minute) FROM changes WHERE ticker=?", (t,)).fetchone()
        tick = feed.conn.execute("SELECT MAX(ts_ns) FROM ticks.trades WHERE ticker=?", (t,)).fetchone()[0] \
            if feed.has_ticks() else None
        return (self._logged_since(feed.conn), n or 0, newest, tick)

    def stored_series(self) -> list[tuple]:
        """(source, ticker, kind) for every series with data, kind = trades | second | minute | ...
        Listed again at once after this store's own writes; after another process's, at most once
        a STORED_SERIES_S (a new series is rare). A feed's bars are listed in full (a seek per series,
        some 200 MB of index pages for a large feed) at its first listing in a process unless the cache
        file vouches for it, and again where the change log cannot vouch (_Listing: after a prune, a
        file not gone on from the last look, a log with less than it held, SERIES_RELIST_S since the
        last full listing); between those it is brought up to date from its change log: a feed
        unchanged since is not looked at, a changed one asks only the series its log names. The sync
        and the live recorder write every few seconds (the chart app's status poll relisted them every
        two seconds, reading 110 MB/s)."""
        self._scan_feeds()  # one stat: a feed's first file (another process wrote it) is listed at once
        with self._feeds_lock:
            feeds = tuple(sorted(self._feeds))
        hit = self._cache.get("stored_series")
        now = time.monotonic()
        relist_at = self._cache.get("series_relist_at", float("inf"))  # a feed's listing due then: asked again
        if hit is not None and hit[0][-1] == self._writes and hit[3] == feeds and _monotonic() < relist_at:
            if now - hit[2] < STORED_SERIES_S:
                return hit[1]
            version = self._version()
            if version == hit[0]:
                self._cache["stored_series"] = (version, hit[1], now, feeds)
                return hit[1]
        version = self._version()
        value = self._stored_series()
        self._cache["stored_series"] = (version, value, now, feeds)
        return value

    def _stored_series(self) -> list[tuple]:
        # Ticks: a loose index scan (one primary-key seek per ticker). Bars: each feed's listing (_Listing), asked
        # again only when the feed's file changed since this store last asked it (another connection's commit,
        # or this store's own writes); a store opened again starts from the listing this process already has.
        trades, bars = [], []
        relist_at = float("inf")  # the first moment a feed's listing is due to be made in full again
        for feed in self._open_feeds():
            if feed.has_ticks():
                trades += [(feed.name, t, "trades") for (t,) in _distinct(feed.conn, "ticks.trades", ("ticker",),
                                                                           ("ts_ns", "seq"))]
            listing = _listing(feed)
            mark = ("listed", feed.name)
            seen = (feed.conn.execute("PRAGMA data_version").fetchone()[0], self._writes)
            hit = self._cache.get(mark)
            series = listing.series
            if hit is None or hit[0] != seen or hit[1] is not listing or series is None or listing.due():
                series = listing.refresh(feed.conn)
                self._cache[mark] = (seen, listing)
            bars += [(feed.name, t, ts) for t in sorted(series) for ts in series[t]]
            relist_at = min(relist_at, listing.listed_at + SERIES_RELIST_S)
        self._cache["series_relist_at"] = relist_at
        return trades + bars

    def trade_edges(self, source: str, ticker: str) -> tuple[int, int] | None:
        """(oldest, newest) tick in ns: two index seeks."""
        conn = self._ticks(source)
        if conn is None:
            return None
        key = (ticker.upper(),)
        lo = conn.execute("SELECT MIN(ts_ns) FROM ticks.trades WHERE ticker=?", key).fetchone()[0]
        if lo is None:
            return None
        return lo, conn.execute("SELECT MAX(ts_ns) FROM ticks.trades WHERE ticker=?", key).fetchone()[0]

    def trades_between(self, source: str, ticker: str, start_ns: int, end_ns: int) -> pd.DataFrame:
        """Ticks in [start, end) for building bars: ts_ns, price, size, exchange, conditions, tape."""
        conn = self._ticks(source)
        if conn is None:
            return pd.DataFrame(columns=["ts_ns", "price", "size", "exchange", "conditions", "tape"])
        return frame(
            "SELECT ts_ns, price, size, exchange, conditions, tape FROM ticks.trades WHERE ticker=? "
            "AND ts_ns >= ? AND ts_ns < ? ORDER BY ts_ns, seq", conn, params=(ticker.upper(), start_ns, end_ns))

    def ticks_bytes(self) -> int:
        """Size of the feeds' tick files (and their write-ahead logs)."""
        if self.feeds_dir is None or not self.feeds_dir.is_dir():
            return 0
        return sum(f.stat().st_size for f in self.feeds_dir.iterdir() if f.name.endswith(("-ticks.db", "-ticks.db-wal")))

    def feed_bytes(self) -> dict[str, int]:
        """{feed: bytes of its bar file and its write-ahead log}."""
        return {f.name: sum(p.stat().st_size for p in f.files() if "-ticks.db" not in p.name) for f in self._open_feeds()}

    def series_holders(self) -> dict[tuple[str, str], list[str]]:
        """{(ticker, kind): [feeds holding it]}, from one look at the stored series: callers asking
        about thousands of symbols take it once (each stored_series() call checks every feed file
        for changes, and a sync writing meanwhile makes each check rebuild the list)."""
        out: dict[tuple[str, str], list[str]] = {}
        for s, t, k in self.stored_series():
            out.setdefault((t, k), []).append(s)
        return out

    def newest_any(self, ticker: str, timespan: str, holders: dict | None = None) -> tuple[str, int] | None:
        """(feed, ms) of the newest bar of a series in any feed: one index seek per feed holding it
        (`holders`: series_holders() taken once by a caller asking about many symbols)."""
        ticker = ticker.upper()
        best = None
        feeds = (holders.get((ticker, timespan), ()) if holders is not None
                 else {s for s, t, k in self.stored_series() if t == ticker and k == timespan})
        for src in feeds:
            newest = max((m for m in (self._bars(src).execute(  # MAX alone is answered from the index's last entry
                f"SELECT MAX(ts) FROM {table} WHERE ticker=? AND timespan=? AND multiplier=1",
                (ticker, timespan)).fetchone()[0] for table in _BAR_TABLES) if m is not None), default=None)
            if newest is not None and (best is None or newest > best[1]):
                best = (src, newest)
        return best

    def newest_many(self, tickers: Iterable[str], timespan: str,
                    holders: dict | None = None) -> dict[str, tuple[str, int]]:
        """newest_any for many tickers: {ticker as given: (feed, ms)}, one statement per feed holding any of them
        (index seeks, as newest_any's), not one a ticker and feed (Monday list item 16, as bar_edges_many). A tie
        between feeds goes to the first in `holders`' order, as newest_any's does."""
        holders = holders if holders is not None else self.series_holders()
        names = {t: t.upper() for t in tickers}
        feeds = {src: None for key in names.values() for src in holders.get((key, timespan), ())}
        newest: dict[str, dict[str, int]] = {}
        for src in feeds:
            conn = self._bars(src)
            if conn is None:
                continue
            asked = {key for key in names.values() if src in holders.get((key, timespan), ())}
            for key, ends in _per_ticker(conn, asked, [
                    f"(SELECT MAX(ts) FROM {table} WHERE ticker=t.value AND timespan=?1 AND multiplier=1)"
                    for table in _BAR_TABLES], (timespan,)).items():
                m = max((v for v in ends if v is not None), default=None)
                if m is not None:
                    newest.setdefault(key, {})[src] = m
        out = {}
        for given, key in names.items():
            best = None
            for src in holders.get((key, timespan), ()):
                m = newest.get(key, {}).get(src)
                if m is not None and (best is None or m > best[1]):
                    best = (src, m)
            if best is not None:
                out[given] = best
        return out

    # -- composite model and quality -----------------------------------------

    def save_composite(self, ticker: str, timespan: str, comp: pd.DataFrame, derivation: int | None = None,
                       span: tuple[int, int] | None = None) -> int:
        """Composite bars (the 'composite' feed) and their deviation across exchanges, together, both
        pointing to the build's derivation record. With `span` [lo, hi) ms, the build of that whole
        span: composite bars in it that the build no longer makes (an exchange's bar gone, fewer than
        two exchanges left) are removed with their deviation."""
        ticker = ticker.upper()
        conn = self._feed(COMPOSITE, create=True).conn if len(comp) else self._bars(COMPOSITE)
        if conn is None:
            return 0
        stored = _stored_ms()
        bars = _ascending([_bar_row(ticker, timespan, 1, {
            "t": int(t), "o": r.o, "h": r.h, "l": r.l, "c": r.c, "v": r.v,
            "vw": None if pd.isna(r.vw) else r.vw, "n": None if pd.isna(r.n) else int(r.n)}, stored) + (derivation,)
            for t, r in zip(comp.index, comp.itertuples())])
        rows = [(ticker, timespan, int(t), int(r.venues), float(r.sd_bps), float(r.range_bps), float(r.env_h),
                 float(r.env_l), r.members, r.outliers, derivation) for t, r in zip(comp.index, comp.itertuples())]
        with write_transaction(conn):  # one transaction: no reader sees the span half rebuilt
            if span is not None:
                held = {ts for table, frame in (("bars", " AND multiplier=1"), ("composite_stats", "")) for (ts,) in
                        conn.execute(f"SELECT ts FROM {table} WHERE ticker=? AND timespan=?{frame} AND ts >= ? AND ts < ?",
                                     (ticker, timespan, int(span[0]), int(span[1])))}
                stale = [(ticker, timespan, ts) for ts in sorted(held - {int(t) for t in comp.index})]
                conn.executemany("DELETE FROM bars WHERE ticker=? AND timespan=? AND multiplier=1 AND ts=?", stale)
                conn.executemany("DELETE FROM composite_stats WHERE ticker=? AND timespan=? AND ts=?", stale)
            conn.executemany(_UPSERT_COMPOSITE, bars)
            conn.executemany("INSERT OR REPLACE INTO composite_stats (ticker, timespan, ts, venues, sd_bps, range_bps, "
                             "env_h, env_l, members, outliers, derivation) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        self._wrote()
        return len(rows)

    def drop_single_exchange_composites(self) -> int:
        """Composite bars built from one exchange only (they are copies of it): removed."""
        conn = self._bars(COMPOSITE)
        if conn is None:
            return 0
        with conn:
            rows = conn.execute("SELECT ticker, timespan, ts FROM composite_stats WHERE venues < 2").fetchall()
            conn.executemany("DELETE FROM bars WHERE ticker=? AND timespan=? AND multiplier=1 AND ts=?", rows)
            conn.execute("DELETE FROM composite_stats WHERE venues < 2")
        self._wrote()
        return len(rows)

    def composite_stats(self, ticker: str, timespan: str, lo_ms: int | None = None, hi_ms: int | None = None) -> pd.DataFrame:
        cols = ["ts", "venues", "sd_bps", "range_bps", "env_h", "env_l", "members", "outliers"]
        conn = self._bars(COMPOSITE)
        if conn is None:
            return pd.DataFrame(columns=cols)
        sql = f"SELECT {', '.join(cols)} FROM composite_stats WHERE ticker=? AND timespan=?"
        args: list = [ticker.upper(), timespan]
        if lo_ms is not None:
            sql += " AND ts >= ?"
            args.append(lo_ms)
        if hi_ms is not None:
            sql += " AND ts < ?"
            args.append(hi_ms)
        return frame(sql + " ORDER BY ts", conn, params=args)

    def series_moves(self, source: str, tickers: Iterable[str]) -> dict[str, dict]:
        """Latest daily change of stored series from their own day bars: {ticker: {day (UTC date
        of the newest bar), close, prevClose, changePct}}. Tickers without two day bars are left out."""
        out = {}
        conn = self._bars(source)
        for t in tickers if conn is not None else ():
            rows = conn.execute(
                "SELECT ts, close FROM bars WHERE ticker=? AND timespan='day' AND multiplier=1 "
                "ORDER BY ts DESC LIMIT 2", (t.upper(),)).fetchall()
            if len(rows) == 2 and rows[0][1] and rows[1][1]:
                day = datetime.fromtimestamp(rows[0][0] / 1000, timezone.utc).date().isoformat()
                out[t] = {"day": day, "close": rows[0][1], "prevClose": rows[1][1],
                          "changePct": (rows[0][1] / rows[1][1] - 1) * 100}
        return out

    def daily_snapshot(self, source: str | None = None, sessions: int = 30) -> dict[str, dict]:
        """Per ticker from local daily bars: average dollar volume over the last `sessions`
        sessions (volume x VWAP, close when VWAP is missing), last close and the one before, and the
        last session's volume (shares)."""
        def compute():
            out: dict[str, dict] = {}
            for src, ticker, kind in self.stored_series():
                if kind != "day" or (source and src != source) or ticker in out:
                    continue
                rows = self._bars(src).execute(
                    "SELECT close, volume * COALESCE(vwap, close), volume FROM bars WHERE ticker=? "
                    "AND timespan='day' AND multiplier=1 ORDER BY ts DESC LIMIT ?", (ticker, sessions)).fetchall()
                if rows:
                    out[ticker] = {"close": rows[0][0], "prevClose": rows[1][0] if len(rows) > 1 else None,
                                   "dollarVolume": sum(v or 0.0 for _, v, _ in rows) / len(rows), "volume": rows[0][2]}
            return out
        return self._cached(("daily_snapshot", source, sessions), compute)

    def last_days(self, source: str, tickers: list[str], n: int = 2) -> dict[str, list[tuple]]:
        """{ticker: [(ts, close, volume), ...]}: each ticker's newest `n` daily bars on a feed, newest
        first (one index seek a ticker: a filter on the date alone scanned every minute and second
        bar the feed holds)."""
        conn = self._bars(source)
        if conn is None:
            return {}
        out = {}
        for t in tickers:
            rows = conn.execute("SELECT ts, close, volume FROM bars WHERE ticker=? AND timespan='day' AND multiplier=1 "
                                "ORDER BY ts DESC LIMIT ?", (t.upper(), n)).fetchall()
            if rows:
                out[t.upper()] = rows
        return out

    def bar_edges(self, source: str, ticker: str, timespan: str = "minute", multiplier: int = 1,
                  received_only: bool = False) -> tuple | None:
        """(first, last) bar start in ms for one series (with `received_only`, of what the feed sent,
        not bars built here). Two index lookups, however much is stored."""
        conn = self._bars(source)
        if conn is None:
            return None
        key = (ticker.upper(), timespan, multiplier)
        edges = []
        for table in ("bars",) if received_only else _BAR_TABLES:
            where = f"FROM {table} WHERE ticker=? AND timespan=? AND multiplier=?"
            first = conn.execute(f"SELECT MIN(ts) {where}", key).fetchone()[0]
            if first is not None:
                edges.append((first, conn.execute(f"SELECT MAX(ts) {where}", key).fetchone()[0]))
        return (min(e[0] for e in edges), max(e[1] for e in edges)) if edges else None

    def bar_edges_many(self, source: str, tickers: Iterable[str], timespan: str = "minute",
                       multiplier: int = 1) -> dict[str, tuple[int, int]]:
        """bar_edges for many series of one feed in one statement: {ticker as given: (first, last)}, tickers
        without bars left out. Each ticker's ends are still index seeks (a MIN or MAX alone in a correlated
        subquery is answered from the index's end), not a scan of the feed's bars. Monday list item 16
        (2026-11-24): the charts' symbol list asked two to four statements a symbol, about 230,000 for 33,145
        symbols: 11 s on Windows and two minutes from Linux, where each statement crosses the link."""
        conn = self._bars(source)
        names = {t: t.upper() for t in tickers}
        if conn is None or not names:
            return {}
        found = _per_ticker(conn, set(names.values()), [
            f"(SELECT {agg}(ts) FROM {table} WHERE ticker=t.value AND timespan=?1 AND multiplier=?2)"
            for table in _BAR_TABLES for agg in ("MIN", "MAX")], (timespan, multiplier))
        out = {}
        for given, key in names.items():
            ends = found.get(key, ())
            edges = [(ends[i], ends[i + 1]) for i in range(0, len(ends), 2) if ends[i] is not None]
            if edges:
                out[given] = (min(e[0] for e in edges), max(e[1] for e in edges))
        return out

    def separate_built_bars(self, log=CURRENT) -> int:
        """One-off: bars built from ticks before they were kept apart (in the feed's own bars, over the
        spans the coverage ledger marks as built from ticks) move to built_bars, under one derivation
        record per series whose settings are unknown. Returns bars moved."""
        moved = 0
        spans = self.conn.execute("SELECT source, ticker, timespan, start_ms, end_ms FROM coverage "
                                  "WHERE origin='ticks' ORDER BY source, ticker, timespan, start_ms").fetchall()
        for src, ticker, timespan, a, b in spans:
            conn = self._bars(src)
            if conn is None:
                continue
            where = "WHERE ticker=? AND timespan=? AND multiplier=1 AND ts >= ? AND ts < ?"
            args = (ticker, timespan, a, b)
            n = conn.execute(f"SELECT COUNT(*) FROM bars {where}", args).fetchone()[0]
            if not n:
                continue
            did = self.record_derivation(
                "bars-from-ticks", f"{src}:{ticker}:{timespan}", "before-provenance",
                {"note": "built before provenance was recorded; settings not known"},
                {"ticks": f"{src}:{ticker}", "moved_from": "the feed's bars"}, (a, b), n)
            with conn:
                conn.execute(f"INSERT OR REPLACE INTO built_bars SELECT ticker, timespan, multiplier, ts, open, high, "
                             f"low, close, volume, vwap, transactions, ?, stored_at FROM bars {where}", (did, *args))
                conn.execute(f"DELETE FROM bars {where}", args)
            moved += n
            log(f"{src} {ticker} {timespan}: {n:,} bars built from ticks kept apart (derivation {did})")
        self._wrote()
        return moved
