"""The collector and a manual feed (plugin API 2.5, liminal-libs 1.114.0): a source that answers only from the files the
person imported says which spans it holds (DataSource.held_spans), and the collector asks only those, records coverage
only there and leaves the rest as gaps for a later run; a file not imported yet (errors.NotHeld) is a symbol waiting,
never a failure; a request a manual source was asked to send (errors.ManualOnly) stops the run without a strike."""
from __future__ import annotations

from datetime import date, datetime, timedelta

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
