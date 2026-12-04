"""The collector and a manual feed (plugin API 2.5, liminal-libs 1.114.0): a source that answers only from the files the
person imported says which spans it holds (DataSource.held_spans), and the collector asks only those, records coverage
only there and leaves the rest as gaps for a later run; a file not imported yet (errors.NotHeld) is a symbol waiting,
never a failure; a request a manual source was asked to send (errors.ManualOnly) stops the run without a strike."""
from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone

import pytest

from liminal_libs import collector, killswitch
from liminal_libs.collector import ET, Collector, StopRun, sync_bars
from liminal_libs.config import Tier
from liminal_libs.coverage import FeedProfile, ms
from liminal_libs.errors import ManualOnly, NotHeld
from liminal_libs.models import Instrument
from liminal_libs.sources import manual
from liminal_libs.sources.base import DataSource
from liminal_libs.storage import Store

pytestmark = pytest.mark.usefixtures("stand_in_environment")

NOW = datetime(2026, 10, 21, 12, 0, tzinfo=ET)  # a Wednesday, midday
PLAN = Tier("files", requests_per_minute=10, history_years=2)
QUIET = lambda *_: None  # noqa: E731


def stamp(d: date) -> int:
    return ms(datetime(d.year, d.month, d.day, tzinfo=ET))


def weekdays(a: date, b: date) -> list[date]:
    return [a + timedelta(days=i) for i in range((b - a).days + 1) if (a + timedelta(days=i)).weekday() < 5]


class Files(DataSource):
    """A manual feed's source: the days of the files held answer, a weekday not held is NotHeld."""

    name = "hand"

    def __init__(self, held: list[date], landed: datetime | None = None):
        self.held = set(held)
        self.landed = landed
        self.asked: list[tuple[date, date]] = []

    @property
    def requests_made(self) -> int:
        return 0

    def held_spans(self, timespan):
        if timespan != "day":
            return []
        return manual.runs_ms(manual.day_runs(sorted(self.held), [], lambda d: None), stamp)

    def held_since(self, when):
        return self.landed is not None and when is not None and self.landed > when

    def is_entitled(self, resolution, ticker, asset="stock"):
        return resolution == "day"

    def resolutions(self, asset):
        return ("day",)

    def bar_pages(self, ticker, start, end, timespan, multiplier=1, descending=False, asset="stock"):
        a, b = start.date(), (end - timedelta(microseconds=1)).date()
        self.asked.append((a, b))
        for d in weekdays(a, b):
            if d not in self.held:
                raise NotHeld("hand", f"FILE_{d:%d%m%Y}.ZIP")
        yield [{"t": stamp(d), "o": 1.0, "h": 1.0, "l": 1.0, "c": 1.0, "v": 1.0} for d in sorted(self.held)
               if a <= d <= b]

    def trade_pages(self, *a, **k):
        raise AssertionError("no ticks")

    def exchanges(self):
        return []

    def instrument(self, ticker, resolve_exchange=True):
        return Instrument(ticker)


@pytest.fixture
def store():
    with Store(":memory:") as s:
        yield s


@pytest.fixture
def quiet_stages(monkeypatch):
    for name in ("sync_exchanges", "refresh_calendars", "market_days", "fetch_market_moves", "daily_first"):
        monkeypatch.setattr(collector, name, lambda *a, _n=name, **k: (0, None) if _n == "daily_first" else 0)


def _feeds():
    me = FeedProfile("hand", PLAN, frozenset({"stock"}), 0)
    return me, {"hand": me}


def test_only_the_spans_held_are_asked_and_recorded(store):
    me, feeds = _feeds()
    src = Files(weekdays(date(2026, 10, 5), date(2026, 10, 16)))
    left: list = []
    n = sync_bars(src, store, "AAA", "day", date(2026, 9, 1), NOW, me=me, feeds=feeds, log=QUIET, left_out=left)
    assert n == 10 and src.asked and all(date(2026, 10, 5) <= a and b <= date(2026, 10, 16) for a, b in src.asked)
    held = store.coverage("AAA", "day", source="hand", include_none=True)["hand"]
    assert held == [(stamp(date(2026, 10, 5)), stamp(date(2026, 10, 17)))]  # nothing recorded outside the files
    assert left and min(a for a, _ in left) <= stamp(date(2026, 9, 1)) and any(a == stamp(date(2026, 10, 17))
                                                                                 for a, _ in left)
    # two more sessions' files land: the next run reads them, and only them
    src2 = Files(weekdays(date(2026, 10, 5), date(2026, 10, 20)))
    n = sync_bars(src2, store, "AAA", "day", date(2026, 9, 1), NOW, me=me, feeds=feeds, log=QUIET, left_out=[])
    assert n == 2 and all(a >= date(2026, 10, 17) for a, _ in src2.asked)
    assert store.bar_range("hand", "AAA", "day") == (stamp(date(2026, 10, 5)), stamp(date(2026, 10, 20)))
    # a source that is not manual is asked every gap, as before
    left = []

    class Plain(Files):
        def held_spans(self, timespan):
            return None

    plain = Plain(weekdays(date(2026, 9, 1), date(2026, 10, 20)))
    sync_bars(plain, store, "BBB", "day", date(2026, 9, 1), NOW, me=me, feeds=feeds, log=QUIET, left_out=left)
    assert left == [] and min(a for a, _ in plain.asked) <= date(2026, 9, 1)


def test_a_symbol_with_spans_left_out_stays_backfilling_and_a_new_file_makes_it_due(store, quiet_stages):
    store.watch("hand", ["AAA"], "day", asset="stock")
    src = Files(weekdays(date(2026, 10, 5), date(2026, 10, 20)))
    said: list[str] = []
    c = Collector(src, store, PLAN, now=NOW, log=said.append)
    result = c.run()
    assert result.stopped is None and result.rows > 0
    row = store.watchlist("hand")[0]
    assert row["backfilled_to"] is None and row["synced_at"] is not None  # never marked complete: years not held
    assert any("1 symbols wait for files not imported yet" in line for line in said)
    # a later run: it is still backfilling, so it is never skipped; with nothing new it asks only the gaps held
    again = Files(weekdays(date(2026, 10, 5), date(2026, 10, 20)))
    Collector(again, store, PLAN, now=NOW + timedelta(hours=1), log=QUIET).run()
    assert again.asked == []  # everything held is in: nothing asked
    # held_since: a symbol synced and complete is due once a file lands after its sync
    synced = store.watchlist("hand")[0]["synced_at"]
    assert collector._held_since(Files([], landed=synced + timedelta(minutes=1)), synced)
    assert not collector._held_since(Files([], landed=synced - timedelta(minutes=1)), synced)
    assert not collector._held_since(object(), synced)


def test_a_file_not_held_is_a_symbol_waiting_never_a_failure(store, quiet_stages):
    class Unheld(Files):
        def held_spans(self, timespan):
            return None  # it says it holds everything: the run asks, and the file is not there

    store.watch("hand", ["AAA", "BBB"], "day", asset="stock")
    said: list[str] = []
    result = Collector(Unheld([]), store, PLAN, now=NOW, log=said.append).run()
    assert result.stopped is None
    rows = {r["key"]: r for r in store.queue_rows("hand")}
    assert rows["AAA"]["state"] == "waiting" and "not here yet" in rows["AAA"]["error"]
    assert store.kv_json("refusals:hand", {}) == {}  # no refusal counted
    assert killswitch.killed(store, "hand", "fetch", NOW) is None  # no strike
    assert sum("2 symbols wait for files not imported yet" in line for line in said) == 1


def test_a_request_a_manual_source_was_asked_to_send_stops_the_run_without_a_strike(store):
    def pages():
        raise ManualOnly("hand", "its terms forbid automated collection")
        yield []  # noqa: unreachable - a generator

    with pytest.raises(StopRun, match="nothing is downloaded automatically") as e:
        list(collector._guard(pages()))
    assert e.value.strike is False
    with pytest.raises(StopRun) as e:
        collector._guard_call(lambda: (_ for _ in ()).throw(ManualOnly("hand", "terms")))
    assert e.value.strike is False


class Listed(Files):
    """A manual feed's source as a plugin builds one (1.114.1): its client the library's ManualClient (it sends
    nothing), its listings read from the files it holds."""

    def __init__(self, held, codes=("AAA",)):
        super().__init__(held)
        self.client = manual.ManualClient("hand", "its terms forbid automated collection")
        self.codes = list(codes)
        self.listed = 0

    def serves(self, asset):
        return asset == "stock"

    def listings(self, exchange):
        self.listed += 1
        return [{"ticker": f"{c}.SA", "name": f"{c} SA", "exchange": "BVMF", "type": "CS", "figi": None, "kind": "stock"}
                for c in self.codes]


def _imported(store, at: str) -> None:
    store.kv_set(manual.LEDGER.format(feed="hand"), '{"imports": [], "last": "%s"}' % at)


def test_a_manual_feeds_listings_reach_the_directory_from_its_files_on_no_request_budget(store, quiet_stages,
                                                                                       monkeypatch):
    """1.114.1: B3's listings never reached the directory (searching PETR4 found only the US ADRs): the directory's
    placeholders wait for a run's leftover requests (its daily cap less DAILY_RESERVE), and B3's 400 a day were all
    reserve. A manual feed's listings are read from its files (no request) before its symbols, at once after an
    import, and its run is held until they were."""
    monkeypatch.setattr(collector, "directory_exchanges", lambda feed: ("BVMF",))
    src = Listed(weekdays(date(2026, 10, 5), date(2026, 10, 16)), codes=("PETR4", "VALE3"))
    _imported(store, "2026-10-21T15:00:00+00:00")
    assert manual.awaiting_load(store, "hand")  # imported, never listed
    result = Collector(src, store, PLAN, now=NOW, log=QUIET).run(directory_allowance=0)
    assert result.stopped is None and src.listed == 1
    assert sorted(r["ticker"] for r in store.directory("hand")) == ["PETR4.SA", "VALE3.SA"]
    assert {r["exchange"] for r in store.directory("hand")} == {"BVMF"}
    assert manual.directory_due(store, "hand") is None
    store.conn.execute("INSERT INTO runs (source, command, started_at, status) VALUES (?, ?, ?, ?)",
                       ("hand", "sync", "2026-10-21T16:00:00+00:00", "ok"))
    assert not manual.awaiting_load(store, "hand")  # read, and listed
    # the same day, nothing new imported: not read again
    Collector(src, store, PLAN, now=NOW + timedelta(hours=1), log=QUIET).run()
    assert src.listed == 1
    # a file imported since: read again at once, the same day, by a run for chosen symbols too
    src.codes.append("BBAS3")
    _imported(store, "2026-10-21T17:00:00+00:00")
    assert manual.awaiting_load(store, "hand")  # its run is held again to list it, though one began after the import
    Collector(src, store, PLAN, now=NOW + timedelta(hours=2), log=QUIET).run(only={"PETR4.SA"})
    assert src.listed == 2 and "BBAS3.SA" in {r["ticker"] for r in store.directory("hand")}
    store.conn.execute("INSERT INTO runs (source, command, started_at, status) VALUES (?, ?, ?, ?)",
                       ("hand", "sync", "2026-10-21T18:00:00+00:00", "ok"))
    assert not manual.awaiting_load(store, "hand")
    Collector(src, store, PLAN, now=NOW + timedelta(hours=3), log=QUIET).run(only={"PETR4.SA"})
    assert src.listed == 2  # a run for chosen symbols reads them only when a file landed
    # a feed that sends requests keeps the budget's rule: no allowance, no placeholders
    plain = Listed([])
    plain.client = object()
    assert collector.manual_directory(plain, store, NOW.date()) is False


def test_the_daily_bars_a_run_stored_first_are_counted_in_its_rows(store, monkeypatch):
    """1.114.1: "sync b3: 0 rows saved" after "PETR4.SA day: 1 rows (daily bars first)": the run's rows left out the
    bars its daily-bars-first sweep stored. Every bar the run stored counts."""
    for name in ("sync_exchanges", "refresh_calendars", "market_days", "fetch_market_moves"):
        monkeypatch.setattr(collector, name, lambda *a, **k: 0)
    store.watch("hand", ["AAA"], "day", asset="stock")
    said: list[str] = []
    result = Collector(Files(weekdays(date(2026, 10, 5), date(2026, 10, 16))), store, PLAN, now=NOW,
                       log=said.append).run()
    stored = store.count_bars("hand", "AAA", "day")
    assert stored == 10 and any("AAA day: 10 rows (daily bars first)" in line for line in said), said
    assert result.rows == stored


class Clock:
    """The stores' clock (storage.common.utc_now: the watchlist's rows and a run's start are stamped with it)."""

    def __init__(self, at: datetime):
        self.at = at

    def __call__(self) -> datetime:
        return self.at

    def tick(self, **delta) -> datetime:
        self.at += timedelta(**delta)
        return self.at


def _run_row(store, at: datetime) -> None:
    store.conn.execute("INSERT INTO runs (source, command, started_at, status) VALUES (?, ?, ?, ?)",
                       ("hand", "sync", at.isoformat(timespec="seconds"), "ok"))


def test_a_listing_watched_since_the_feeds_last_run_makes_it_due_with_nothing_new_imported(store, quiet_stages,
                                                                                           monkeypatch):
    """1.114.1, the review's finding: the fetcher's pass holds a manual feed's run only when manual.awaiting_load says
    so, and that weighed only the imports: a listing watched from the directory after the latest import (its chart not
    opened) stayed empty until the next import. Now a stock watched since the feed's last full run and never synced
    makes it due, once: a run that could not serve it does not hold it again pass after pass."""
    from liminal_libs.storage import common

    clock = Clock(datetime(2026, 10, 21, 15, 0, tzinfo=ET).astimezone(timezone.utc))
    monkeypatch.setattr(common, "utc_now", clock)
    monkeypatch.setattr(collector, "directory_exchanges", lambda feed: ("BVMF",))
    src = Listed(weekdays(date(2026, 10, 5), date(2026, 10, 16)), codes=("PETR4", "VALE3"))
    _imported(store, "2026-10-21T14:00:00+00:00")
    _run_row(store, clock())
    result = Collector(src, store, PLAN, now=NOW, log=QUIET).run()  # its run after the import: listed, nothing watched
    assert result.stopped is None and manual.directory_due(store, "hand") is None
    assert store.kv_get(manual.FULL_RUN_MARK.format(feed="hand")) == clock().isoformat(timespec="seconds")
    assert not manual.awaiting_load(store, "hand", tier=PLAN)  # nothing new
    # PETR4.SA watched from the directory a minute later, nothing imported: its run is due for it
    clock.tick(minutes=1)
    store.watch("hand", ["PETR4.SA"], "day", exchange="BVMF", asset="stock")
    assert "PETR4.SA" in (manual.watch_due(store, "hand", tier=PLAN) or "")
    assert manual.awaiting_load(store, "hand", tier=PLAN)
    clock.tick(minutes=1)
    _run_row(store, clock())
    result = Collector(src, store, PLAN, now=NOW + timedelta(minutes=2), log=QUIET).run()
    assert result.stopped is None and store.count_bars("hand", "PETR4.SA", "day") == 10 and result.rows == 10
    assert not manual.awaiting_load(store, "hand", tier=PLAN)  # read
    # a listing its run could not serve (never synced) is not asked again pass after pass: the run began after it
    store.conn.execute("UPDATE watchlist SET synced_at=NULL WHERE ticker='PETR4.SA'")
    assert manual.watch_due(store, "hand", tier=PLAN) is None and not manual.awaiting_load(store, "hand", tier=PLAN)
    # a run for chosen symbols (the chart's) is not a run through all of them: the mark stays
    clock.tick(minutes=1)
    store.watch("hand", ["VALE3.SA"], "day", exchange="BVMF", asset="stock")
    Collector(src, store, PLAN, now=NOW + timedelta(minutes=3), log=QUIET).run(only={"PETR4.SA"})
    assert manual.awaiting_load(store, "hand", tier=PLAN)  # VALE3.SA still waits for the pass's run
    # a feed that is not manual keeps no mark
    clock.tick(minutes=1)
    plain = Files(weekdays(date(2026, 10, 5), date(2026, 10, 16)))
    Collector(plain, store, PLAN, now=NOW + timedelta(minutes=4), log=QUIET).run()
    assert store.kv_get(manual.FULL_RUN_MARK.format(feed="hand")) == "2026-10-21T19:02:00+00:00"


def test_a_held_session_published_since_the_feeds_last_run_makes_it_due_with_nothing_new_imported(store):
    """1.114.1, the review's finding: B3's 2026 file held the session of Thursday Dec 3, and its run at 02:03 ET took
    PETR4.SA through Dec 2 (an end-of-day plan publishes a session at 04:00 ET the day after). Nothing held its run
    again: the session it held was never read until the next import. Now a held session its plan publishes since the
    feed's last full run makes it due, once."""
    b3 = Tier("b3", requests_per_minute=10, history_years=None)
    store.watch("hand", ["PETR4.SA"], "day", exchange="BVMF", asset="stock")
    utc = timezone.utc
    ran = datetime(2026, 12, 4, 2, 3, tzinfo=ET).astimezone(utc)
    store.set_synced("hand", "PETR4.SA", ran)
    store.kv_set(manual.LEDGER.format(feed="hand"), json.dumps({
        "imports": [{"name": "FILE_A2026.ZIP", "kind": "yearly", "first": "2026-01-01", "last": "2026-12-03"},
                    {"name": "FILE_A2025.ZIP", "kind": "yearly", "first": "2025-01-01", "last": "2025-12-30"}],
        "last": "2026-12-03T23:00:00+00:00"}))
    assert manual.newest_held_day(store, "hand") == date(2026, 12, 3)
    manual.directory_listed(store, "hand", "2026-12-03T23:00:00+00:00")  # its listings read after it
    _run_row(store, ran)
    manual.full_run_began(store, "hand", ran)
    early = datetime(2026, 12, 4, 3, 30, tzinfo=ET)
    assert not manual.awaiting_load(store, "hand", now=early, tier=b3)  # not published yet: its run took Dec 2
    later = datetime(2026, 12, 4, 4, 30, tzinfo=ET)
    assert "Dec 03" in (manual.watch_due(store, "hand", now=later, tier=b3) or "")
    assert manual.awaiting_load(store, "hand", now=later, tier=b3)
    # its run (through all its watched symbols) began after: read
    manual.full_run_began(store, "hand", later)
    assert not manual.awaiting_load(store, "hand", now=later + timedelta(hours=1), tier=b3)
    # nothing watched on it: nothing to read for
    store.unwatch("hand", ["PETR4.SA"])
    manual.full_run_began(store, "hand", ran)
    assert manual.watch_due(store, "hand", now=later, tier=b3) is None
