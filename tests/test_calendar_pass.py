"""One pass's memo of the calendar's sessions (1.112.0, sessions.calendar_pass): the charts' symbol list asked the
calendar some 61,000 times for its 9,454 symbols (2026-11-30), the same few days each time. Within a pass each
question is worked out once; the answers are the ones the calendar gives without it, the memo goes with the pass,
and an answer never outlives the schedules it was worked out from (a new day, a holiday taken since)."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest

from liminal_libs import freshness, sessions
from liminal_libs.config import Tier
from liminal_libs.sessions import ET, MarketCalendar, Overrides, calendar_pass


@pytest.fixture
def counted(monkeypatch):
    """The calendar's own working out of sessions, counted."""
    calls = []
    real = MarketCalendar._sessions

    def count(self, *a):
        calls.append(a)
        return real(self, *a)

    monkeypatch.setattr(MarketCalendar, "_sessions", count)
    return calls


@pytest.fixture(autouse=True)
def fresh_expectations():
    """freshness.expected's own cache (by moment) holds no answer of these tests' calendars for other tests."""
    freshness.expected.cache_clear()
    yield
    freshness.expected.cache_clear()


ADVANCED, FREE = Tier("advanced", None, None), Tier("free", 5, 2)  # a real-time plan, an end-of-day plan


QUESTIONS = [  # (asset, start, end, product, exchange): around Thanksgiving 2026, a weekend, abroad, futures
    ("stock", date(2026, 11, 20), date(2026, 12, 1), None, None),
    ("stock", date(2026, 11, 26), date(2026, 11, 27), None, "XNAS"),
    ("stock", date(2026, 11, 20), date(2026, 12, 1), None, "XLON"),
    ("stock", date(2026, 11, 28), date(2026, 11, 29), None, "XTKS"),
    ("index", date(2026, 11, 20), date(2026, 12, 1), None, None),
    ("overnight", date(2026, 11, 20), date(2026, 12, 1), None, None),
    ("future", date(2026, 11, 20), date(2026, 12, 1), "NQ", None),
    ("future", date(2026, 11, 20), date(2026, 12, 1), "CL", None),
    ("fx", date(2026, 11, 20), date(2026, 12, 1), None, None),
    ("crypto", date(2026, 11, 28), date(2026, 11, 30), None, None),
]


def test_within_a_pass_each_question_is_worked_out_once_and_answered_as_without_it(counted):
    cal = MarketCalendar()
    plain = [cal.sessions(a, s, e, product=p, exchange=x) for a, s, e, p, x in QUESTIONS]
    assert len(counted) == len(QUESTIONS)
    counted.clear()
    with calendar_pass():
        first = [cal.sessions(a, s, e, product=p, exchange=x) for a, s, e, p, x in QUESTIONS]
        again = [cal.sessions(a, s, e, product=p, exchange=x) for a, s, e, p, x in QUESTIONS]
        first[0].clear()  # an answer is the caller's own list: changing it changes no other answer
        assert cal.sessions(*QUESTIONS[0][:3], product=None, exchange=None) == plain[0]
    assert len(counted) == len(QUESTIONS)  # the second round and the last question came from the memo
    assert again == plain and first[1:] == plain[1:]
    assert any(s.close.astimezone(ET).hour == 17 for s in plain[0])  # the early close after Thanksgiving is in it
    assert date(2026, 11, 26) not in {s.day for s in plain[0]}  # Thanksgiving is not


def test_the_memo_goes_with_the_pass_and_a_new_day_or_a_holiday_since_is_answered_fresh(counted, monkeypatch):
    cal = MarketCalendar()
    monkeypatch.setattr(freshness, "CALENDAR", cal)
    adv = ADVANCED
    friday, monday = datetime(2026, 12, 4, 23, 30, tzinfo=ET), datetime(2026, 12, 7, 21, 0, tzinfo=ET)

    def answers(now):  # what the symbol list asks of the calendar for one moment
        return (freshness.history_horizon("stock", adv, now), freshness.history_horizon("stock", adv, now, "XLON"),
                freshness.expected("stock", FREE, now).latest, freshness.last_open_minute("stock", now))

    with calendar_pass():
        before = answers(friday)
        memo = sessions._PASS.get()
        assert memo  # the pass's answers are kept while it lasts ...
    assert sessions._PASS.get() is None  # ... and go with it
    freshness.expected.cache_clear()
    with calendar_pass():
        assert sessions._PASS.get() is not memo and not sessions._PASS.get()  # a new pass starts empty
        after = answers(monday)  # across the weekend: the next day's answers, worked out for it
    freshness.expected.cache_clear()
    assert after == answers(monday) and before == answers(friday)  # each as the calendar gives it without a pass
    assert after[0] > before[0]
    # Official schedules taken since (freshness.use_official: an unscheduled closure, Monday 2026-12-07):
    # a pass answers from the calendar's schedules as they are now, within a pass too.
    with calendar_pass():
        open_monday = cal.sessions("stock", date(2026, 12, 7), date(2026, 12, 7))
        cal.overrides = Overrides(us={date(2026, 12, 7): ("closed", None, None)})
        assert open_monday and cal.sessions("stock", date(2026, 12, 7), date(2026, 12, 7)) == []
    with calendar_pass():
        assert cal.sessions("stock", date(2026, 12, 7), date(2026, 12, 7)) == []
        assert freshness.last_open_minute("stock", datetime(2026, 12, 7, 21, 0, tzinfo=ET)) == \
            datetime(2026, 12, 4, 19, 59, tzinfo=ET)  # Friday's last minute: Monday was closed


def test_a_pass_inside_another_is_the_outer_ones(counted):
    cal = MarketCalendar()
    with calendar_pass():
        cal.sessions("stock", date(2026, 11, 30), date(2026, 11, 30))
        with calendar_pass():
            cal.sessions("stock", date(2026, 11, 30), date(2026, 11, 30))
        assert sessions._PASS.get()  # the inner pass ended without taking the outer one's memo with it
    assert len(counted) == 1 and sessions._PASS.get() is None


def test_a_pass_keeps_at_most_its_cap(counted, monkeypatch):
    monkeypatch.setattr(sessions, "PASS_ENTRIES", 3)
    cal = MarketCalendar()
    days = [date(2026, 11, 2) + timedelta(days=i) for i in range(6)]
    with calendar_pass():
        for _ in range(2):
            for d in days:
                cal.sessions("stock", d, d)
        assert len(sessions._PASS.get()) == 3
    assert len(counted) == 6 + 3  # the three past the cap were worked out again


def test_the_answers_are_the_same_with_the_official_schedules(counted):
    """With official schedules (an early close and a closure, a futures product's own day), in a pass and out."""
    t = lambda h, m: datetime(2026, 11, 27, h, m, tzinfo=ET).astimezone(timezone.utc)  # noqa: E731
    o = Overrides(us={date(2026, 11, 27): ("early-close", t(9, 30), t(13, 0)), date(2026, 12, 1): ("closed", None, None)},
                  futures={"ES": {date(2026, 11, 30): [(datetime(2026, 11, 29, 18, 0, tzinfo=ET),
                                                        datetime(2026, 11, 30, 16, 0, tzinfo=ET))]}})
    cal = MarketCalendar(o)
    asks = [("stock", date(2026, 11, 24), date(2026, 12, 2), None), ("future", date(2026, 11, 24), date(2026, 12, 2), "ES"),
            ("index", date(2026, 11, 24), date(2026, 12, 2), None)]
    plain = [cal.sessions(a, s, e, product=p) for a, s, e, p in asks]
    with calendar_pass():
        assert [cal.sessions(a, s, e, product=p) for a, s, e, p in asks] == plain
        assert [cal.sessions(a, s, e, product=p) for a, s, e, p in asks] == plain
    assert len(counted) == 2 * len(asks)
